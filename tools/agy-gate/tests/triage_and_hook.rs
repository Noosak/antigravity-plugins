use agy_gate::cst;
use agy_gate::hook::{self, CommitIntent, detect_git_commit_intent, evaluate_hook_json_with_options};
use agy_gate::triage::{
    self, StampReceipt, cap_utf8_bytes, classify_manifest_gates, compute_staging_invariant_digest,
    discover_policy_overrides, discover_policy_overrides_full, format_audit_pack,
    format_audit_pack_shard, format_human_report, format_human_report_full, is_stamp_valid,
    load_coarse_routes_checked, match_coarse_routes, parse_focus_args, parse_triage_args,
    read_last_model_name, route_skills, write_triage_stamp_receipt_to_dir,
    write_triage_stamp_to_dir,
};
use agy_gate::types::{
    CoarseRouteRule, CoarseRoutesConfig, FocalSlice, GateFinding, GateRuleSpec, ModelTier,
    RopeContext, RoutedSkill, TriageConfig, TriageReport, TriageThresholds,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "agy_gate_s12b_{label}_{}_{}_{}",
            std::process::id(),
            id,
            nanos
        ));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_git_repo(repo: &Path) {
    fs::create_dir_all(repo).expect("mkdir repo");
    git(repo, &["init", "-b", "main"]);
    git(repo, &["config", "user.name", "Test"]);
    git(repo, &["config", "user.email", "test@example.invalid"]);
    fs::write(repo.join("a.txt"), "base\n").expect("write a.txt");
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "init"]);
}

fn real_config_dir() -> PathBuf {
    triage::resolve_default_config_dir()
}

fn pre_tool_use_cmd(cwd: &Path, cmd: &str, conv_id: Option<&str>, model: Option<&str>) -> String {
    let mut obj = json!({
        "hookEventName": "PreToolUse",
        "cwd": cwd.to_string_lossy(),
        "toolCall": {
            "name": "run_command",
            "args": { "CommandLine": cmd }
        }
    });
    if let Some(c) = conv_id {
        obj["conversationId"] = json!(c);
    }
    if let Some(m) = model {
        obj["modelName"] = json!(m);
    }
    obj.to_string()
}

fn decision_of(raw_json: &str) -> serde_json::Value {
    serde_json::from_str(raw_json).expect("valid hook JSON")
}

#[test]
fn cli_arg_parsing_triage_and_focus() {
    let t_args: Vec<String> = [
        "--repo",
        "sub/repo",
        "--base",
        "HEAD~1",
        "--query",
        "usb bulk",
        "--json",
        "--shard",
        "2",
        "--tier",
        "lite",
        "--config-dir",
        "cfg",
        "--fail-on-triggers",
        "--no-stamp",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let parsed = parse_triage_args(&t_args).expect("parse triage args");
    assert_eq!(parsed.repo, PathBuf::from("sub/repo"));
    assert_eq!(parsed.base.as_deref(), Some("HEAD~1"));
    assert_eq!(parsed.query.as_deref(), Some("usb bulk"));
    assert!(parsed.json);
    assert!(parsed.audit_pack);
    assert_eq!(parsed.shard, Some(2));
    assert_eq!(parsed.tier.as_deref(), Some("lite"));
    assert_eq!(parsed.config_dir, Some(PathBuf::from("cfg")));
    assert!(parsed.fail_on_triggers);
    assert!(parsed.no_stamp);

    assert!(parse_triage_args(&["--shard=0".into()]).unwrap_err().contains("1-based"));
    assert!(parse_triage_args(&["--shard".into(), "abc".into()]).unwrap_err().contains("invalid --shard"));
    assert!(parse_triage_args(&["--tier".into(), "bogus".into()]).unwrap_err().contains("invalid --tier 'bogus'"));

    let f_args: Vec<String> = [
        "--repo=.",
        "--file=src/lib.rs",
        "--symbol=foo",
        "--tier=deep",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let f = parse_focus_args(&f_args).expect("parse focus args");
    assert_eq!(f.file, "src/lib.rs");
    assert_eq!(f.symbol, "foo");
    assert_eq!(f.tier.as_deref(), Some("deep"));
    assert!(parse_focus_args(&["--repo".into(), ".".into()]).unwrap_err().contains("requires --file"));
}

#[test]
fn non_git_umbrella_root_fails_closed() {
    let tmp = TempDirGuard::new("umbrella");
    init_git_repo(&tmp.path().join("child_a"));
    init_git_repo(&tmp.path().join("group").join("child_b"));

    let opts = parse_triage_args(&[
        "--repo".into(),
        tmp.path().to_string_lossy().into_owned(),
    ])
    .expect("args");
    let cfg = TriageConfig::default();
    let err = triage::analyze_repo(&opts, &tmp.path().join("missing_cfg"), &cfg)
        .expect_err("umbrella root must fail closed");
    assert_eq!(err.0, 1);
    assert!(err.1.contains("not a Git repository"), "{}", err.1);
    assert!(err.1.contains("child_a"), "{}", err.1);
    assert!(err.1.contains("group/child_b"), "{}", err.1);

    let stamps = tmp.path().join("stamps");
    let payload = pre_tool_use_cmd(tmp.path(), "git commit -m \"oops\"", None, None);
    let out = evaluate_hook_json_with_options(&payload, &stamps, None, 1800);
    assert_eq!(decision_of(&out)["decision"], "deny", "{out}");
}

#[test]
fn test_path_and_manifest_classification() {
    assert!(cst::is_test_path("tests/CMakeLists.txt"));
    assert!(cst::is_test_path("benches/throughput.rs"));
    assert!(cst::is_test_path("bench/latency.c"));
    assert!(cst::is_test_path("tools/live-bench/hil_probe.py"));
    assert!(cst::is_test_path("src/test_helper.rs"));
    assert!(cst::is_test_path("src/foo_test.c"));
    assert!(cst::is_test_path("src/tests.rs"));
    assert!(cst::is_test_path("bench_latency.py"));
    assert!(!cst::is_test_path("src/usb_core.c"));
    assert!(!cst::is_test_path("CMakeLists.txt"));

    let test_cmake = classify_manifest_gates("tests/CMakeLists.txt");
    assert_eq!(test_cmake.iter().map(|x| x.0).collect::<Vec<_>>(), vec!["CG-17"]);

    let prod_gates: Vec<&str> = classify_manifest_gates("Cargo.toml").into_iter().map(|x| x.0).collect();
    assert!(prod_gates.contains(&"CG-15"));
    assert!(prod_gates.contains(&"CG-16"));
    assert_eq!(classify_manifest_gates("linker/esp32s3.ld")[0].0, "CG-17");
    assert_eq!(classify_manifest_gates("patches/0001-fix.patch")[0].0, "CG-17");
}

#[test]
fn coarse_routes_and_skill_cap_zero_keyword_scraping() {
    let cfg = CoarseRoutesConfig {
        schema_version: 1,
        max_rules: None,
        routes: vec![
            CoarseRouteRule { id: "r_rs".into(), extensions: vec!["rs".into()], filenames: vec![], globs: vec![], skill: "rust-c-cpp-engineering".into(), mcp_hint: None },
            CoarseRouteRule { id: "r_hil".into(), extensions: vec![], filenames: vec![], globs: vec!["hil/**".into()], skill: "simulation-testing".into(), mcp_hint: None },
            CoarseRouteRule { id: "r_tla".into(), extensions: vec!["tla".into()], filenames: vec![], globs: vec![], skill: "protocol-model-checking".into(), mcp_hint: None },
            CoarseRouteRule { id: "r_pcb".into(), extensions: vec!["kicad_pcb".into()], filenames: vec![], globs: vec![], skill: "kicad-audit-gate".into(), mcp_hint: None },
        ],
        query_routes: BTreeMap::from([("usb".into(), vec![agy_gate::types::QueryRouteTarget::Skill("embedded-usb-debug".into())])]),
    };
    let files = vec!["src/app.rs".into(), "hil/run.py".into(), "formal/Spec.tla".into(), "hw/board.kicad_pcb".into()];
    let (routed, hint) = route_skills(&[], &match_coarse_routes(&cfg, &files, None), &files, None, 3);
    assert_eq!(routed.len(), 3);
    assert!(hint.as_deref().unwrap_or("").contains("WAVE_SPLIT"));
    assert!(!routed.iter().any(|s| s.skill == "systems-architecture"));

    let (q_routed, _) = route_skills(&[], &match_coarse_routes(&cfg, &[], Some("debug usb bulk")), &["docs/adr/0001.md".into()], Some("debug usb bulk"), 3);
    assert!(q_routed.iter().any(|s| s.skill == "embedded-usb-debug"));
    assert!(q_routed.iter().any(|s| s.skill == "systems-architecture"));
}

#[test]
fn machine_native_output_4096_cap_and_no_mid_ident_truncation() {
    let mut findings = Vec::new();
    for i in 0..80 {
        findings.push(GateFinding {
            gate: format!("CG-{:02}", (i % 6) + 1),
            rule: "cg09.panic".into(),
            reason: "unwrap".into(),
            evidence: format!("src/module/sub/file_{i}.rs:{i}:very_long_callable_name_{i}"),
            is_appeasement: false,
        });
    }
    let gates = vec![GateRuleSpec {
        id: "CG-01".into(),
        title: "Cognitive".into(),
        checklist: "Check nesting.".into(),
        check_short: "nesting<5; arity<8".into(),
    }];
    let report = TriageReport {
        repo: "R:/sample".into(),
        model_tier: ModelTier::Lite,
        changed_files: vec!["src/lib.rs".into()],
        policy_overrides: vec!["AGENTS.md".into()],
        exempt_gates: BTreeMap::from([("CG-15".into(), "single-crate".into())]),
        push_on_commit: Some(false),
        dirty_submodules: vec!["vendor/sub".into()],
        routed_skills: vec![RoutedSkill {
            skill: "rust-c-cpp-engineering".into(),
            score: 0.85,
            evidence: "coarse:r_rs".into(),
            mcp_hint: Some("serena".into()),
        }],
        wave_split_hint: None,
        local_docs: vec!["docs/local.md".into()],
        compile_dbs: vec!["build/compile_commands.json".into()],
        kb_mounts: vec![],
        co_mutated_contracts: vec!["tests/foo.rs".into()],
        unresolved_appeasements: 0,
        findings,
        rope: RopeContext {
            appeasements: vec![],
            field_peers: vec![],
            hop2_callers: vec!["caller_a".into()],
            lifecycle_pairs: vec![],
            weighted_routes: vec![],
            distant_layer_notes: vec![],
        },
        cognitive: vec![],
        checklist_slices: BTreeMap::new(),
        focal_slices: vec![FocalSlice {
            file: "src/lib.rs".into(),
            symbol: "run".into(),
            start_line: 10,
            end_line: 15,
            related_locations: vec![],
            content: "fn run() {}".into(),
        }],
        audit_shards: vec![],
    };
    let thresholds = TriageThresholds::default();
    let human = format_human_report_full(&report, &gates, &["LintGag".into()], &thresholds, true);
    assert!(human.len() <= 4096, "human report exceeded 4096B: {}", human.len());
    assert!(human.starts_with("TRIAGE repo=R:/sample tier=Lite files=1 findings=80 appeasements=0 stamp=ok\n"), "{human}");
    assert!(human.contains("POLICY AGENTS.md exempt:CG-15=single-crate allow_appeasements:LintGag push_on_commit=false"), "{human}");
    assert!(human.contains("SKILLS [rust-c-cpp-engineering:0.85:coarse:r_rs:mcp=serena]"), "{human}");
    assert!(human.contains("CO_MUTATED_CONTRACTS [tests/foo.rs]"), "{human}");
    assert!(human.contains("WARN dirty_submodules=[vendor/sub]"), "{human}");
    assert!(human.contains("GATE CG-01 rule=cg09.panic n="), "{human}");
    assert!(human.contains("CHECK CG-01 nesting<5; arity<8"), "{human}");
    assert!(human.contains("(+"), "expected intact (+K): {human}");
    assert!(!human.contains("..."), "must not emit mid-identifier ellipsis: {human}");

    let capped = cap_utf8_bytes(&"你好世界\n".repeat(1000), 4096);
    assert!(capped.len() <= 4096);
    assert!(capped.contains("truncated to 4096B budget"));

    let pack = format_audit_pack(&report, &thresholds);
    assert!(pack.len() <= 16384, "audit pack index exceeded 16384B: {}", pack.len());
    assert!(pack.starts_with("AUDIT_PACK index shards=2 "), "{pack}");
    assert!(pack.contains("SHARD 1/2"), "{pack}");
    assert!(pack.contains("SHARD 2/2"), "{pack}");
}

#[test]
fn detect_git_commit_intent_wrappers_escapes_and_lookalikes() {
    let cases = [
        ("pwsh -Command \"if ($true) { git commit -m x }\"", true, false, false, false),
        ("cd \"C:\\dir\\\"; git commit -m x", true, false, false, false),
        ("git commit --no-verify -m x", true, false, true, false),
        ("git commit -an -m x", true, false, true, false),
        ("git commit -m \"--no-verify\"", true, false, false, false),
        ("git commit -m \"--help\"", true, false, false, false),
        ("env -S \"git commit -m x\"", true, false, false, false),
        ("wsl git commit -m x", true, false, false, false),
        ("$out = &\"git\" commit --amend", true, false, false, true),
        ("git commit --allow-empty -m e", true, false, false, true),
        ("iex \"git commit -m x\"", false, true, false, false),
        ("echo x | Invoke-Expression", false, true, false, false),
        ("pwsh -EncodedCommand SQBFAFgA", false, true, false, false),
        ("pwsh -enc ABC", false, true, false, false),
        ("pwsh -ec ABC", false, true, false, false),
        ("echo \"git commit\"", false, false, false, false),
        ("git log --grep=\"git commit\"", false, false, false, false),
        ("git commit --help", false, false, false, false),
        ("git commit --version", false, false, false, false),
        ("git commit-tree abc", false, false, false, false),
        ("echo ok # git commit --no-verify", false, false, false, false),
    ];
    for (cmd, is_commit, is_dyn, no_ver, amend) in cases {
        let got: CommitIntent = detect_git_commit_intent(cmd);
        assert_eq!(
            (got.is_commit, got.is_dynamic_exec, got.has_no_verify, got.has_amend_or_allow_empty),
            (is_commit, is_dyn, no_ver, amend),
            "cmd={cmd} got={got:?}"
        );
    }
    let with_dirs = detect_git_commit_intent("git -C \"my repo\" --work-tree wt commit -m hi");
    assert_eq!(with_dirs.explicit_dirs, vec!["my repo".to_string(), "wt".to_string()]);
    assert!(detect_git_commit_intent("git -C $DIR commit -m hi").explicit_dirs.is_empty());

    assert_eq!(detect_git_commit_intent("env -C /tmp/r git commit -m x").explicit_dirs, vec!["/tmp/r".to_string()]);
    assert_eq!(detect_git_commit_intent("env --chdir=/tmp/r git commit -m x").explicit_dirs, vec!["/tmp/r".to_string()]);
    assert_eq!(detect_git_commit_intent("env -C/tmp/r git commit -m x").explicit_dirs, vec!["/tmp/r".to_string()]);
    assert_eq!(detect_git_commit_intent("wsl --cd /mnt/c/r git commit -m x").explicit_dirs, vec!["/mnt/c/r".to_string()]);
    assert_eq!(detect_git_commit_intent("wsl --cd=/mnt/c/r git commit -m x").explicit_dirs, vec!["/mnt/c/r".to_string()]);
    assert_eq!(detect_git_commit_intent("sudo -D /tmp/r git commit -m x").explicit_dirs, vec!["/tmp/r".to_string()]);
    assert!(detect_git_commit_intent("sudo -C 4 git commit -m x").explicit_dirs.is_empty());
    assert!(detect_git_commit_intent("eval \"git commit -m x\"").is_dynamic_exec);
}

#[test]
fn hook_hard_denies_no_verify_dynamic_exec_and_allows_clean_amend() {
    let tmp = TempDirGuard::new("hook_hard");
    let repo = tmp.path().join("proj");
    let stamps = tmp.path().join("stamps");
    init_git_repo(&repo);
    fs::write(repo.join("a.txt"), "dirty\n").expect("dirty");
    write_triage_stamp_to_dir(&repo, &[], 1800, &stamps).expect("stamp");

    for blocked in [
        "git commit --no-verify -m x",
        "git commit -n -m x",
        "iex \"git commit -m x\"",
        "eval \"git commit -m x\"",
        "pwsh -EncodedCommand SQBFAFgA",
    ] {
        let out = evaluate_hook_json_with_options(&pre_tool_use_cmd(&repo, blocked, None, None), &stamps, None, 1800);
        assert_eq!(decision_of(&out)["decision"], "deny", "{blocked}: {out}");
    }

    let clean = tmp.path().join("clean");
    init_git_repo(&clean);
    let unstamped = tmp.path().join("unstamped");
    init_git_repo(&unstamped);
    fs::write(unstamped.join("a.txt"), "dirty\n").expect("dirty");
    for bypass in [
        format!("env -C \"{}\" git commit -m bypass", unstamped.display()),
        format!("env --chdir=\"{}\" git commit -m bypass", unstamped.display()),
        format!("sudo -D \"{}\" git commit -m bypass", unstamped.display()),
    ] {
        let out = evaluate_hook_json_with_options(&pre_tool_use_cmd(&clean, &bypass, None, None), &stamps, None, 1800);
        assert_eq!(decision_of(&out)["decision"], "deny", "{bypass}: {out}");
    }
    for allowed in ["git commit --amend --no-edit", "git commit --allow-empty -m e", "echo \"git commit\""] {
        let out = evaluate_hook_json_with_options(&pre_tool_use_cmd(&clean, allowed, None, None), &stamps, None, 1800);
        assert_eq!(decision_of(&out)["decision"], "allow", "{allowed}: {out}");
    }
    assert_eq!(evaluate_hook_json_with_options("", &stamps, None, 1800), "{}");
    assert_eq!(
        evaluate_hook_json_with_options(&json!({"hookEventName": "UnknownEvent"}).to_string(), &stamps, None, 1800),
        "{}"
    );
}

#[test]
fn staging_invariant_digest_and_stamp_ttl_mismatch() {
    let tmp = TempDirGuard::new("digest");
    let repo = tmp.path().join("proj");
    let stamps = tmp.path().join("stamps");
    init_git_repo(&repo);

    assert!(compute_staging_invariant_digest(&repo).expect("clean").is_empty());
    write_triage_stamp_to_dir(&repo, &[], 1800, &stamps).expect("noop");
    assert!(!triage::stamp_path_for(&repo, &stamps).exists());

    fs::write(repo.join("a.txt"), "v2\n").expect("v2");
    let unstaged = compute_staging_invariant_digest(&repo).expect("unstaged");
    write_triage_stamp_to_dir(&repo, &[], 1800, &stamps).expect("stamp");
    let stamp: triage::TriageStamp = serde_json::from_str(
        &fs::read_to_string(triage::stamp_path_for(&repo, &stamps)).expect("read"),
    )
    .expect("json");
    let head = triage::git_head_sha(&repo);
    git(&repo, &["add", "a.txt"]);
    let staged = compute_staging_invariant_digest(&repo).expect("staged");
    assert_eq!(unstaged, staged);
    assert!(is_stamp_valid(&stamp, &head, &staged, stamp.ts + 10.0, 1800).is_ok());

    let allow = evaluate_hook_json_with_options(&pre_tool_use_cmd(&repo, "git commit -m ok", None, None), &stamps, None, 1800);
    assert_eq!(decision_of(&allow)["decision"], "allow", "{allow}");

    assert!(is_stamp_valid(&stamp, &head, &staged, stamp.ts + 1801.0, 1800).unwrap_err().contains("expired"));
    assert!(is_stamp_valid(&stamp, "deadbeef", &staged, stamp.ts + 5.0, 1800).unwrap_err().contains("HEAD mismatch"));

    fs::write(repo.join("a.txt"), "v3\n").expect("v3");
    let deny = evaluate_hook_json_with_options(&pre_tool_use_cmd(&repo, "git commit -m ok", None, None), &stamps, None, 1800);
    assert_eq!(decision_of(&deny)["decision"], "deny", "{deny}");
}

#[test]
fn hook_blocks_unresolved_appeasements_until_waived() {
    let tmp = TempDirGuard::new("appease_block");
    let repo = tmp.path().join("proj");
    let stamps = tmp.path().join("stamps");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::write(repo.join("src/lib.rs"), "#[allow(dead_code)]\npub fn f() {}\n").expect("write lib.rs");

    // Stamp with unresolved_appeasements=1 MUST deny.
    write_triage_stamp_receipt_to_dir(
        &repo,
        &StampReceipt {
            unresolved_appeasements: 1,
            ttl_hint: 1800,
            ..StampReceipt::default()
        },
        &stamps,
    )
    .expect("write stamp");
    let deny = evaluate_hook_json_with_options(&pre_tool_use_cmd(&repo, "git commit -m x", None, None), &stamps, None, 1800);
    let dv = decision_of(&deny);
    assert_eq!(dv["decision"], "deny", "{deny}");
    assert!(dv["reason"].as_str().unwrap_or("").contains("allow_appeasements"), "{deny}");

    // End-to-end: waiver in .agy.toml clears unresolved_appeasements in report and stamp.
    let cfg_dir = real_config_dir();
    let cfg = triage::load_triage_config_checked(&cfg_dir).expect("load cfg");
    let opts = parse_triage_args(&["--repo".into(), repo.to_string_lossy().into_owned(), "--no-stamp".into()]).expect("args");
    let rep_unwaived = triage::analyze_repo(&opts, &cfg_dir, &cfg).expect("triage unwaived");
    assert!(rep_unwaived.unresolved_appeasements > 0, "{:?}", rep_unwaived.rope.appeasements);

    fs::write(repo.join(".agy.toml"), "[policy]\nallow_appeasements = [\"LintGag\"]\n").expect("write waiver");
    let rep_waived = triage::analyze_repo(&opts, &cfg_dir, &cfg).expect("triage waived");
    assert_eq!(rep_waived.unresolved_appeasements, 0, "{:?}", rep_waived.rope.appeasements);

    write_triage_stamp_receipt_to_dir(
        &repo,
        &StampReceipt {
            unresolved_appeasements: rep_waived.unresolved_appeasements,
            ttl_hint: 1800,
            ..StampReceipt::default()
        },
        &stamps,
    )
    .expect("write waived stamp");
    let allow = evaluate_hook_json_with_options(&pre_tool_use_cmd(&repo, "git commit -m x", None, None), &stamps, None, 1800);
    assert_eq!(decision_of(&allow)["decision"], "allow", "{allow}");
}

#[test]
fn hook_per_conversation_last_model_isolation() {
    let tmp = TempDirGuard::new("model_iso");
    let repo = tmp.path().join("proj");
    let stamps = tmp.path().join("stamps");
    init_git_repo(&repo);
    fs::write(repo.join("a.txt"), "dirty\n").expect("dirty");

    let deep_set = pre_tool_use_cmd(&repo, "git commit -m x", Some("conv-coord"), Some("orchestrator-neon"));
    let lite_set = pre_tool_use_cmd(&repo, "git commit -m x", Some("conv-sub"), Some("flash-lite"));
    let d1 = decision_of(&evaluate_hook_json_with_options(&deep_set, &stamps, None, 1800));
    let l1 = decision_of(&evaluate_hook_json_with_options(&lite_set, &stamps, None, 1800));
    assert!(d1["reason"].as_str().unwrap_or("").contains("--tier deep"), "{d1}");
    assert!(l1["reason"].as_str().unwrap_or("").contains("--tier lite"), "{l1}");
    let per_conv_files: Vec<_> = fs::read_dir(&stamps)
        .expect("read stamps dir")
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with("last_model_") && n.ends_with(".json")
        })
        .collect();
    assert_eq!(per_conv_files.len(), 2, "expected 2 isolated last_model_<hash>.json files");

    // Follow-up without modelName still preserves per-conversation tier!
    let deep_next = pre_tool_use_cmd(&repo, "git commit -m x", Some("conv-coord"), None);
    let lite_next = pre_tool_use_cmd(&repo, "git commit -m x", Some("conv-sub"), None);
    let d2 = decision_of(&evaluate_hook_json_with_options(&deep_next, &stamps, None, 1800));
    let l2 = decision_of(&evaluate_hook_json_with_options(&lite_next, &stamps, None, 1800));
    assert!(d2["reason"].as_str().unwrap_or("").contains("--tier deep"), "{d2}");
    assert!(l2["reason"].as_str().unwrap_or("").contains("--tier lite"), "{l2}");

    // Without conversationId, falls back to last_model.json.
    let no_conv = pre_tool_use_cmd(&repo, "git commit -m x", None, Some("flash-lite"));
    let _ = evaluate_hook_json_with_options(&no_conv, &stamps, None, 1800);
    assert_eq!(read_last_model_name(&stamps).as_deref(), Some("flash-lite"));
}

#[test]
fn rule_scope_loop_or_hot_disable_rules_and_cg03_dedup() {
    let tmp = TempDirGuard::new("scopes");
    let repo = tmp.path().join("proj");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::write(
        repo.join("src/cold.rs"),
        "pub fn cold_cli() { let _v: Vec<u8> = Vec::new(); }\n",
    )
    .expect("cold");
    fs::write(
        repo.join("src/looped.rs"),
        "pub fn run() { for _ in 0..4 { let _v: Vec<u8> = Vec::new(); } }\n",
    )
    .expect("looped");
    fs::write(
        repo.join("src/hot_mod.rs"),
        "pub fn step() { let _v: Vec<u8> = Vec::new(); }\n",
    )
    .expect("hot_mod");
    fs::write(
        repo.join("src/guarded.rs"),
        "#[cfg(target_os = \"linux\")]\npub fn os_fn() {}\n",
    )
    .expect("guarded");
    fs::write(repo.join(".agy.toml"), "hot_paths = [\"src/hot_mod.rs\"]\n").expect("hot cfg");

    let cfg_dir = real_config_dir();
    let cfg = triage::load_triage_config_checked(&cfg_dir).expect("load cfg");
    let opts = parse_triage_args(&["--repo".into(), repo.to_string_lossy().into_owned(), "--no-stamp".into()]).expect("args");
    let rep = triage::analyze_repo(&opts, &cfg_dir, &cfg).expect("analyze");

    let cg10: Vec<&GateFinding> = rep.findings.iter().filter(|f| f.gate == "CG-10").collect();
    assert!(cg10.iter().any(|f| f.evidence.starts_with("src/looped.rs:")), "expected looped hit: {cg10:?}");
    assert!(cg10.iter().any(|f| f.evidence.starts_with("src/hot_mod.rs:")), "expected hot_paths hit: {cg10:?}");
    assert!(!cg10.iter().any(|f| f.evidence.starts_with("src/cold.rs:")), "unexpected cold hit: {cg10:?}");

    // CG-03 guard MUST NOT double-emit under CG-17.
    assert!(rep.findings.iter().any(|f| f.gate == "CG-03" && f.evidence.starts_with("src/guarded.rs:")));
    assert!(!rep.findings.iter().any(|f| f.gate == "CG-17" && f.evidence.starts_with("src/guarded.rs:")));

    // disable_rules suppresses cg10.loop_alloc.
    fs::write(
        repo.join(".agy.toml"),
        "hot_paths = [\"src/hot_mod.rs\"]\ndisable_rules = [\"cg10.loop_alloc\"]\n",
    )
    .expect("disable cfg");
    let rep_dis = triage::analyze_repo(&opts, &cfg_dir, &cfg).expect("analyze disabled");
    assert!(!rep_dis.findings.iter().any(|f| f.rule == "cg10.loop_alloc"), "{:?}", rep_dis.findings);
}

#[test]
fn co_mutated_contracts_and_audit_pack_shard_cap() {
    let tmp = TempDirGuard::new("comut");
    let repo = tmp.path().join("proj");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::create_dir_all(repo.join("tests")).expect("mkdir tests");
    let mut big_src = String::new();
    for i in 0..80 {
        big_src.push_str(&format!("pub fn f{i}() {{ let _ = Some({i}).unwrap(); }}\n"));
    }
    fs::write(repo.join("src/lib.rs"), &big_src).expect("lib.rs");
    fs::write(repo.join("tests/sample_test.rs"), "#[test]\nfn t() { assert_eq!(1, 1); }\n").expect("test.rs");

    let cfg_dir = real_config_dir();
    let cfg = triage::load_triage_config_checked(&cfg_dir).expect("load cfg");
    let opts = parse_triage_args(&["--repo".into(), repo.to_string_lossy().into_owned(), "--no-stamp".into()]).expect("args");
    let rep = triage::analyze_repo(&opts, &cfg_dir, &cfg).expect("analyze");
    assert_eq!(rep.co_mutated_contracts, vec!["tests/sample_test.rs".to_string()]);
    let human = format_human_report(&rep, &cfg.thresholds);
    assert!(human.contains("CO_MUTATED_CONTRACTS [tests/sample_test.rs]"), "{human}");

    let shard1 = format_audit_pack_shard(&rep, &cfg.thresholds, 1, None).expect("shard 1");
    assert!(shard1.len() <= 6144, "shard 1 exceeded 6144B: {}", shard1.len());
    assert!(shard1.starts_with("AUDIT_PACK shard=1/"), "{shard1}");
    let index = format_audit_pack(&rep, &cfg.thresholds);
    assert!(index.len() <= 16384, "index exceeded 16384B: {}", index.len());
}

#[test]
fn plugin_spi_auto_discovery_merges_coarse_routes() {
    let tmp = TempDirGuard::new("spi");
    let cfg_dir = tmp.path().join("config");
    let plugin_dir = tmp.path().join("demo-plugin");
    fs::create_dir_all(&cfg_dir).expect("mkdir config");
    fs::create_dir_all(&plugin_dir).expect("mkdir plugin");
    fs::write(cfg_dir.join("coarse_routes.toml"), "schema_version = 1\nroutes = []\n").expect("coarse");
    fs::write(
        plugin_dir.join("agy_plugin.toml"),
        "name = \"demo-plugin\"\n[[coarse_routes]]\nid = \"demo-ext\"\nextensions = [\".demo\"]\nskill = \"demo-skill\"\nmcp_hint = \"demo_mcp\"\n",
    )
    .expect("spi manifest");

    let coarse_cfg = load_coarse_routes_checked(&cfg_dir).expect("load coarse + spi");
    let routed = match_coarse_routes(&coarse_cfg, &["foo/bar.demo".into()], None);
    assert_eq!(routed.len(), 1, "{routed:?}");
    assert_eq!(routed[0].skill, "demo-skill");
    assert_eq!(routed[0].mcp_hint.as_deref(), Some("demo_mcp"));
}

#[test]
fn policy_override_and_exempt_gates_discovery() {
    let tmp = TempDirGuard::new("policy");
    let repo = tmp.path().join("child");
    fs::create_dir_all(repo.join(".agy")).expect("mkdir .agy");
    fs::write(tmp.path().join("AGENTS.md"), "# ws\n").expect("ws AGENTS");
    fs::write(repo.join("GEMINI.md"), "# repo\n").expect("repo GEMINI");
    fs::write(tmp.path().join(".agy.toml"), "[policy.exempt_gates]\nCG-16 = \"ws-default\"\nCG-15 = \"ws-old\"\n").expect("ws");
    fs::write(repo.join(".agy/project.toml"), "[policy.exempt_gates]\ncg-15 = \"repo-override\"\n").expect("repo");

    let (files, exempts) = discover_policy_overrides(&repo);
    assert!(files.contains(&"GEMINI.md".to_string()));
    assert!(files.contains(&"../AGENTS.md".to_string()));
    assert_eq!(exempts.get("CG-16").map(String::as_str), Some("ws-default"));
    assert_eq!(exempts.get("CG-15").map(String::as_str), Some("repo-override"));
}

#[test]
fn hook_post_tool_use_and_stop_preserves_siblings_and_respects_continuation() {
    let tmp = TempDirGuard::new("stop");
    let (r1, r2, r_doc, stamps) = (tmp.path().join("r1"), tmp.path().join("r2"), tmp.path().join("r_doc"), tmp.path().join("stamps"));
    init_git_repo(&r1);
    init_git_repo(&r2);
    init_git_repo(&r_doc);
    fs::create_dir_all(r1.join("src")).expect("r1/src");
    fs::create_dir_all(r2.join("src")).expect("r2/src");
    fs::write(r1.join("src/lib.rs"), "pub fn f() { let _ = Some(1).unwrap(); }\n").expect("r1");
    fs::write(r2.join("src/lib.rs"), "pub fn g() { let _ = Some(2).unwrap(); }\n").expect("r2");
    fs::write(r_doc.join("notes.md"), "doc only\n").expect("doc");

    for (r, rel) in [(&r1, "src/lib.rs"), (&r2, "src/lib.rs"), (&r_doc, "notes.md")] {
        let post = json!({
            "hookEventName": "PostToolUse",
            "conversationId": "conv-1",
            "toolCall": { "name": "edit_file", "args": { "Path": r.join(rel).to_string_lossy() } }
        });
        assert_eq!(evaluate_hook_json_with_options(&post.to_string(), &stamps, None, 1800), "{}");
    }
    let cont = json!({"hookEventName": "Stop", "conversationId": "conv-1", "terminationReason": "NO_TOOL_CALL", "continuationActive": true});
    assert_eq!(decision_of(&evaluate_hook_json_with_options(&cont.to_string(), &stamps, None, 1800))["decision"], "allow");

    let stop = json!({"hookEventName": "Stop", "conversationId": "conv-1", "terminationReason": "NO_TOOL_CALL"});
    let v1 = decision_of(&evaluate_hook_json_with_options(&stop.to_string(), &stamps, None, 1800));
    assert_eq!(v1["decision"], "continue", "{v1}");
    assert!(v1["reason"].as_str().unwrap().contains("r1"), "{v1}");

    let v2 = decision_of(&evaluate_hook_json_with_options(&stop.to_string(), &stamps, None, 1800));
    assert_eq!(v2["decision"], "continue", "{v2}");
    assert!(v2["reason"].as_str().unwrap().contains("r2"), "{v2}");

    let v3 = decision_of(&evaluate_hook_json_with_options(&stop.to_string(), &stamps, None, 1800));
    assert_eq!(v3["decision"], "allow", "{v3}");
}

#[test]
fn copy_digest_invariance_rename_and_deleted_test_appeasement() {
    let tmp = TempDirGuard::new("copy_del_ren");
    let repo = tmp.path().join("proj");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("tests")).expect("mkdir tests");
    fs::write(repo.join("tests/sample_test.rs"), "#[test]\nfn keeps_value() {\n    assert_eq!(1, 1);\n    assert_eq!(2, 2);\n}\n").expect("test");
    fs::write(repo.join("orig.txt"), "hello copy\n").expect("orig");
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-m", "add test and orig"]);

    fs::write(repo.join("copy.txt"), "hello copy\n").expect("copy");
    let d_unstaged = compute_staging_invariant_digest(&repo).expect("unstaged");
    git(&repo, &["add", "copy.txt"]);
    assert_eq!(d_unstaged, compute_staging_invariant_digest(&repo).expect("staged"));
    git(&repo, &["commit", "-m", "commit copy"]);

    git(&repo, &["rm", "tests/sample_test.rs"]);
    let cfg_dir = real_config_dir();
    let cfg = triage::load_triage_config_checked(&cfg_dir).expect("cfg");
    let opts = parse_triage_args(&["--repo".into(), repo.to_string_lossy().into_owned(), "--no-stamp".into()]).expect("args");
    let rep_del = triage::analyze_repo(&opts, &cfg_dir, &cfg).expect("del");
    assert!(rep_del.findings.iter().any(|f| f.gate == "CG-18" && f.is_appeasement), "{:?}", rep_del.findings);

    git(&repo, &["reset", "--hard", "HEAD"]);
    git(&repo, &["mv", "tests/sample_test.rs", "tests/renamed_test.rs"]);
    fs::write(repo.join("tests/renamed_test.rs"), "#[test]\nfn keeps_value() {}\n").expect("weaken");
    git(&repo, &["add", "tests/renamed_test.rs"]);
    let rep_ren = triage::analyze_repo(&opts, &cfg_dir, &cfg).expect("ren");
    assert!(rep_ren.findings.iter().any(|f| f.gate == "CG-18" && f.is_appeasement), "{:?}", rep_ren.findings);
}

#[test]
fn structural_submodule_detection_ignores_patch_text_and_catches_untracked() {
    let tmp = TempDirGuard::new("submod");
    let (sub_src, super_repo) = (tmp.path().join("sub_origin"), tmp.path().join("super"));
    init_git_repo(&sub_src);
    init_git_repo(&super_repo);
    fs::write(super_repo.join("triage_fake.rs"), "let x = \"Subproject commit\";\nlet y = \"mode 160000\";\n").expect("fake");

    let cfg = TriageConfig::default();
    let opts = parse_triage_args(&["--repo".into(), super_repo.to_string_lossy().into_owned(), "--no-stamp".into()]).expect("args");
    let rep_clean = triage::analyze_repo(&opts, &tmp.path().join("missing_cfg"), &cfg).expect("clean");
    assert!(rep_clean.dirty_submodules.is_empty(), "{:?}", rep_clean.dirty_submodules);

    let add_out = Command::new("git")
        .arg("-C")
        .arg(&super_repo)
        .args(["-c", "protocol.file.allow=always", "submodule", "add", &sub_src.to_string_lossy(), "vendor/sub"])
        .output()
        .expect("submodule add");
    assert!(add_out.status.success(), "{}", String::from_utf8_lossy(&add_out.stderr));
    git(&super_repo, &["commit", "-m", "add sub"]);

    fs::write(super_repo.join("vendor/sub/untracked.txt"), "inside\n").expect("dirty sub");
    let rep_dirty = triage::analyze_repo(&opts, &tmp.path().join("missing_cfg"), &cfg).expect("dirty");
    assert!(rep_dirty.dirty_submodules.iter().any(|s| s == "vendor/sub"), "{:?}", rep_dirty.dirty_submodules);
}

#[test]
fn declarative_config_fields_and_query_mode_policy_loading() {
    let tmp = TempDirGuard::new("decl_cfg");
    let umbrella = tmp.path().join("umbrella");
    let repo = umbrella.join("app");
    fs::create_dir_all(repo.join("sub")).expect("mkdir sub");
    init_git_repo(&repo);
    fs::write(umbrella.join(".agy.toml"), "subrepos = [\"declared_child\"]\n[policy]\npush_on_commit = true\n").expect("umbrella");
    fs::write(
        repo.join(".agy.toml"),
        "[policy]\npush_on_commit = false\n\n[[routes]]\npaths = [\"sub/**\"]\nskills = [\"rust-c-cpp-engineering\"]\nlocal_docs = [\"sub/README.md\"]\ncompile_db = \"build/compile_commands.json\"\n",
    )
    .expect("repo");
    fs::write(repo.join("sub/.agy.toml"), "[policy.exempt_gates]\ncg-09 = \"subdir-legacy\"\n").expect("sub");
    fs::write(repo.join("sub/main.rs"), "pub fn f() { let _ = Some(1).unwrap(); }\n").expect("main.rs");

    let cfg = TriageConfig::default();
    let u_opts = parse_triage_args(&["--repo".into(), umbrella.to_string_lossy().into_owned()]).expect("u");
    assert!(triage::analyze_repo(&u_opts, &tmp.path().join("missing_cfg"), &cfg).unwrap_err().1.contains("declared_child"));

    let r_opts = parse_triage_args(&["--repo".into(), repo.to_string_lossy().into_owned(), "--no-stamp".into()]).expect("r");
    let rep = triage::analyze_repo(&r_opts, &tmp.path().join("missing_cfg"), &cfg).expect("rep");
    assert_eq!(rep.push_on_commit, Some(false));
    assert_eq!(rep.exempt_gates.get("CG-09").map(String::as_str), Some("subdir-legacy"));
    assert_eq!(rep.compile_dbs, vec!["build/compile_commands.json".to_string()]);
    assert!(rep.findings.iter().all(|f| f.gate != "CG-09"));

    let q_opts = parse_triage_args(&["--repo".into(), repo.to_string_lossy().into_owned(), "--query".into(), "usb".into()]).expect("q");
    let q_rep = triage::analyze_repo(&q_opts, &tmp.path().join("missing_cfg"), &cfg).expect("q rep");
    assert_eq!(q_rep.push_on_commit, Some(false));
    assert!(q_rep.policy_overrides.iter().any(|p| p == ".agy.toml"));

    let policy = discover_policy_overrides_full(&repo, &["sub/main.rs".into()], 0.5);
    assert_eq!(policy.push_on_commit, Some(false));
    assert!(hook::detect_git_commit_intent("git commit -m ok").is_commit);
}

#[test]
fn lexical_policy_isolation_and_subdir_hot_path_prefixing() {
    let tmp = TempDirGuard::new("lex_iso");
    let repo = tmp.path().join("proj");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("examples/sandbox")).expect("mkdir sandbox");
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::create_dir_all(repo.join("crates/io")).expect("mkdir io");

    fs::write(
        repo.join("examples/sandbox/.agy.toml"),
        "disable_rules = [\"cg09.panic\"]\n[policy]\nallow_appeasements = [\"LintGag\"]\n[policy.exempt_gates]\nCG-09 = \"sandbox-demo\"\n",
    )
    .expect("sandbox policy");
    fs::write(
        repo.join("examples/sandbox/demo.rs"),
        "#[allow(dead_code)]\npub fn demo() { let _ = Some(1).unwrap(); }\n",
    )
    .expect("demo.rs");
    fs::write(
        repo.join("src/auth.rs"),
        "#[allow(dead_code)]\npub fn auth() { let _ = Some(2).unwrap(); }\n",
    )
    .expect("auth.rs");
    fs::write(repo.join("crates/io/.agy.toml"), "hot_paths = [\"ring.rs\"]\n").expect("io policy");
    fs::write(
        repo.join("crates/io/ring.rs"),
        "pub fn push() { let _b: Vec<u8> = Vec::new(); }\n",
    )
    .expect("io ring.rs");
    fs::write(
        repo.join("src/ring.rs"),
        "pub fn cold_push() { let _b: Vec<u8> = Vec::new(); }\n",
    )
    .expect("src ring.rs");

    let cfg_dir = real_config_dir();
    let mut bundle = agy_gate::config_spi::load_workspace_bundle(&cfg_dir).expect("bundle");
    let opts = parse_triage_args(&["--repo".into(), repo.to_string_lossy().into_owned(), "--no-stamp".into()]).expect("args");
    let rep = triage::analyze_repo_with_bundle(&opts, &mut bundle).expect("analyze");

    assert!(
        !rep.findings.iter().any(|f| f.gate == "CG-09" && f.evidence.starts_with("examples/sandbox/demo.rs:")),
        "sandbox CG-09 should be exempted: {:?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| f.gate == "CG-09" && f.rule == "cg09.panic" && f.evidence.starts_with("src/auth.rs:")),
        "src/auth.rs must NOT inherit sandbox exemption/disable: {:?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| f.gate == "CG-09" && f.is_appeasement && f.evidence.starts_with("src/auth.rs:")),
        "src/auth.rs LintGag appeasement must NOT be waived by sandbox: {:?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| f.gate == "CG-10" && f.evidence.starts_with("crates/io/ring.rs:")),
        "crates/io/ring.rs should inherit prefixed hot_paths: {:?}",
        rep.findings
    );
    assert!(
        !rep.findings.iter().any(|f| f.gate == "CG-10" && f.evidence.starts_with("src/ring.rs:")),
        "src/ring.rs must NOT match crates/io/.agy.toml hot_paths: {:?}",
        rep.findings
    );

    let idx = agy_gate::config_spi::ScopedPolicyIndex::load_checked(
        &repo,
        &["examples/sandbox/demo.rs".into(), "src/auth.rs".into(), "crates/io/ring.rs".into()],
    )
    .expect("index");
    let base_th = TriageThresholds::default();
    assert!(idx.effective_for("examples/sandbox/demo.rs", &base_th).is_gate_exempt("CG-09"));
    assert!(!idx.effective_for("src/auth.rs", &base_th).is_gate_exempt("CG-09"));
    assert_eq!(idx.effective_for("crates/io/ring.rs", &base_th).hot_paths, vec!["crates/io/ring.rs".to_string()]);
}

#[test]
fn plugin_spi_full_bundle_kb_docs_headers_and_query_mcp_inheritance() {
    let tmp = TempDirGuard::new("full_spi");
    let root = tmp.path();
    let cfg_dir = root.join("config");
    let plugin_dir = root.join("zephyr-demo");
    fs::create_dir_all(cfg_dir.join("queries")).expect("cfg queries");
    fs::create_dir_all(plugin_dir.join("queries")).expect("plugin queries");

    fs::write(
        cfg_dir.join("triage_rules.toml"),
        "schema_version = 1\n\n[[gates]]\nid = \"CG-01\"\ntitle = \"Cog\"\nchecklist = \"Check.\"\n",
    )
    .expect("triage_rules");
    fs::write(
        cfg_dir.join("coarse_routes.toml"),
        "schema_version = 1\n[[routes]]\nid = \"z\"\nextensions = [\".c\"]\nskill = \"zephyr-dev\"\nmcp_hint = \"zephyr_docs\"\n[query_routes]\nzephyr = [\"zephyr-dev\"]\n",
    )
    .expect("coarse");
    fs::write(
        plugin_dir.join("agy_plugin.toml"),
        r#"schema_version = 1
name = "zephyr-demo"
queries_dir = "queries"

[[gates]]
id = "ZEP-01"
title = "Zephyr custom gate"
checklist = "Verify DT binding."
check_short = "check DT"

[[rules]]
id = "zep01.forbidden_call"
gate = "ZEP-01"
title = "Forbidden vendor call"
scope = "non_test"

[[kb_providers]]
id = "zep-spi-kb"
title = "Zephyr SPI KB"
match_paths = ["zephyr_drv"]
match_tokens = ["ZEPHYR_MAGIC"]
query_tags = ["zepdemo"]
[[kb_providers.sources]]
kind = "mcp_tool"
server = "zephyr_docs"
"#,
    )
    .expect("agy_plugin.toml");
    fs::write(
        plugin_dir.join("queries/c.scm"),
        "((call_expression function: (identifier) @_fn) @rule.zep01.forbidden_call (#eq? @_fn \"banned_zep_fn\"))\n",
    )
    .expect("c.scm");
    fs::write(
        plugin_dir.join("kb_providers.json"),
        json!({
            "schema_version": 1,
            "providers": [{
                "id": "zep-json-kb",
                "match_tokens": ["JSON_KB_TOKEN"],
                "sources": [{ "kind": "mcp_tool", "server": "fw_context" }]
            }]
        })
        .to_string(),
    )
    .expect("kb json");

    let repo = root.join("app");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("zephyr_drv")).expect("mkdir drv");
    fs::write(
        repo.join(".agy.toml"),
        "[[routes]]\npaths = [\"zephyr_drv/**\"]\nskills = [\"zephyr-dev\"]\nlocal_docs = [\"zephyr_drv/README.md\"]\ncompile_db = \"build/compile_commands.json\"\n",
    )
    .expect("repo agy.toml");
    fs::write(
        repo.join("zephyr_drv/driver.c"),
        "int init(void) { int JSON_KB_TOKEN = 1; banned_zep_fn(); return JSON_KB_TOKEN; }\n",
    )
    .expect("driver.c");

    let mut bundle = agy_gate::config_spi::load_workspace_bundle(&cfg_dir).expect("bundle");
    let opts = parse_triage_args(&["--repo".into(), repo.to_string_lossy().into_owned(), "--no-stamp".into()]).expect("args");
    let rep = triage::analyze_repo_with_bundle(&opts, &mut bundle).expect("analyze");

    assert!(rep.findings.iter().any(|f| f.gate == "ZEP-01" && f.rule == "zep01.forbidden_call"), "{:?}", rep.findings);
    assert!(rep.kb_mounts.iter().any(|k| k.id == "zep-spi-kb"), "{:?}", rep.kb_mounts);
    assert!(rep.kb_mounts.iter().any(|k| k.id == "zep-json-kb"), "{:?}", rep.kb_mounts);

    let human = format_human_report_full(&rep, &bundle.triage_cfg.gates, &[], &bundle.triage_cfg.thresholds, false);
    assert!(human.len() <= 4096, "len={}", human.len());
    assert!(human.contains("KB ["), "{human}");
    assert!(human.contains("zep-spi-kb:zephyr_docs"), "{human}");
    assert!(human.contains("DOCS [zephyr_drv/README.md]"), "{human}");
    assert!(human.contains("COMPILE_DB [build/compile_commands.json]"), "{human}");

    // Real config --query esp-idf must inherit mcp_hint=espressif_docs from coarse routes.
    let real_cfg = real_config_dir();
    let mut real_bundle = agy_gate::config_spi::load_workspace_bundle(&real_cfg).expect("real bundle");
    let q_opts = parse_triage_args(&["--repo".into(), repo.to_string_lossy().into_owned(), "--query".into(), "esp-idf".into()]).expect("q opts");
    let q_rep = triage::analyze_repo_with_bundle(&q_opts, &mut real_bundle).expect("q rep");
    let esp_skill = q_rep.routed_skills.iter().find(|s| s.skill == "esp-idf-dev").expect("esp-idf-dev skill");
    assert_eq!(esp_skill.mcp_hint.as_deref(), Some("espressif_docs"), "{q_rep:?}");
    let q_human = format_human_report_full(&q_rep, &real_bundle.triage_cfg.gates, &[], &real_bundle.triage_cfg.thresholds, false);
    assert!(q_human.contains(":mcp=espressif_docs"), "{q_human}");
}

#[test]
fn schema_version_fail_closed_and_stamp_version_invalidation() {
    let tmp = TempDirGuard::new("schema_fc");
    let missing_cfg = tmp.path().join("no_cfg");
    assert!(agy_gate::config_spi::load_workspace_bundle(&missing_cfg).unwrap_err().contains("triage_rules.toml"));

    let cfg_dir = tmp.path().join("config");
    fs::create_dir_all(&cfg_dir).expect("mkdir cfg");
    fs::write(cfg_dir.join("triage_rules.toml"), "schema_version = 2\n").expect("bad triage");
    assert!(agy_gate::config_spi::load_workspace_bundle(&cfg_dir).unwrap_err().contains("schema_version 2"));

    fs::write(cfg_dir.join("triage_rules.toml"), "schema_version = 1\n").expect("ok triage");
    fs::write(cfg_dir.join("coarse_routes.toml"), "schema_version = 2\n").expect("bad coarse");
    assert!(agy_gate::config_spi::load_workspace_bundle(&cfg_dir).unwrap_err().contains("schema_version 2"));

    fs::write(cfg_dir.join("coarse_routes.toml"), "schema_version = 1\n").expect("ok coarse");
    let bad_plugin = tmp.path().join("bad-plugin");
    fs::create_dir_all(&bad_plugin).expect("mkdir bad plugin");
    fs::write(bad_plugin.join("agy_plugin.toml"), "schema_version = 2\nname = \"bad\"\n").expect("bad spi");
    assert!(agy_gate::config_spi::load_workspace_bundle(&cfg_dir).unwrap_err().contains("schema_version 2"));

    fs::remove_file(bad_plugin.join("agy_plugin.toml")).expect("rm spi");
    fs::write(bad_plugin.join("kb_providers.json"), r#"{"schema_version": 2, "providers": []}"#).expect("bad kb");
    assert!(agy_gate::config_spi::load_workspace_bundle(&cfg_dir).unwrap_err().contains("schema_version 2"));

    let repo = tmp.path().join("repo");
    let stamps = tmp.path().join("stamps");
    init_git_repo(&repo);
    fs::write(repo.join("a.txt"), "dirty\n").expect("dirty");
    write_triage_stamp_to_dir(&repo, &[], 1800, &stamps).expect("stamp");
    let mut stamp: triage::TriageStamp = serde_json::from_str(
        &fs::read_to_string(triage::stamp_path_for(&repo, &stamps)).expect("read"),
    )
    .expect("json");
    assert_eq!(stamp.schema_version, agy_gate::types::SCHEMA_VERSION);
    let head = triage::git_head_sha(&repo);
    let digest = compute_staging_invariant_digest(&repo).expect("digest");
    stamp.schema_version = 0;
    assert!(is_stamp_valid(&stamp, &head, &digest, stamp.ts + 1.0, 1800).unwrap_err().contains("schema_version"));
    assert!(triage::is_path_scoped_stamp_valid(&stamp, &head, &repo, &["a.txt".into()], stamp.ts + 1.0, 1800).unwrap_err().contains("schema_version"));

    fs::write(repo.join(".agy.toml"), "schema_version = 2\n").expect("bad local");
    assert!(agy_gate::config_spi::ScopedPolicyIndex::load_checked(&repo, &[]).unwrap_err().contains("schema_version 2"));
    fs::write(repo.join(".agy.toml"), "broken = [\n").expect("corrupt local");
    assert!(agy_gate::config_spi::ScopedPolicyIndex::load_checked(&repo, &[]).unwrap_err().contains("invalid TOML"));

    // Formal weakening on Tier-2 contract file (.lean) must be counted once (no double-count).
    let lean_repo = tmp.path().join("lean_proj");
    init_git_repo(&lean_repo);
    fs::write(lean_repo.join("Spec.lean"), "theorem ok : True := by trivial\n").expect("lean v1");
    git(&lean_repo, &["add", "Spec.lean"]);
    git(&lean_repo, &["commit", "-q", "-m", "lean"]);
    fs::write(lean_repo.join("Spec.lean"), "theorem ok : True := by sorry\n").expect("lean v2");
    let cfg_dir = real_config_dir();
    let cfg = triage::load_triage_config_checked(&cfg_dir).expect("cfg");
    let opts = parse_triage_args(&["--repo".into(), lean_repo.to_string_lossy().into_owned(), "--no-stamp".into()]).expect("args");
    let rep = triage::analyze_repo(&opts, &cfg_dir, &cfg).expect("analyze lean");
    assert_eq!(rep.rope.appeasements.len(), 1, "expected single Lean appeasement: {:?}", rep.rope.appeasements);
    assert_eq!(rep.unresolved_appeasements, 1);
}

#[test]
fn path_scoped_commit_allows_sibling_edit_and_denies_all_or_target_edit() {
    let i_scoped = detect_git_commit_intent("git commit -m \"w1\" -- a.txt b.txt");
    assert!(!i_scoped.has_all_flag);
    assert_eq!(i_scoped.pathspecs, vec!["a.txt".to_string(), "b.txt".to_string()]);
    assert!(detect_git_commit_intent("git commit -a -m \"all\"").has_all_flag);
    assert!(detect_git_commit_intent("git commit --all -m \"all\"").has_all_flag);
    assert!(detect_git_commit_intent("git commit -am \"all\"").has_all_flag);
    assert!(detect_git_commit_intent("git commit -i -m \"inc\" -- a.txt").has_all_flag);
    assert!(detect_git_commit_intent("git commit --include -m \"inc\" -- a.txt").has_all_flag);
    assert!(detect_git_commit_intent("git commit -im \"inc\" -- a.txt").has_all_flag);
    assert!(!detect_git_commit_intent("git commit -ma \"msg\"").has_all_flag);
    assert_eq!(detect_git_commit_intent("git commit -am \"msg\" -- a.txt").pathspecs, vec!["a.txt".to_string()]);

    let tmp = TempDirGuard::new("path_scoped");
    let repo = tmp.path().join("proj");
    let stamps = tmp.path().join("stamps");
    init_git_repo(&repo);
    fs::write(repo.join("a.txt"), "a-v1\n").expect("a-v1");
    fs::write(repo.join("b.txt"), "b-v1\n").expect("b-v1");
    write_triage_stamp_to_dir(&repo, &[], 1800, &stamps).expect("stamp");

    // Edit sibling b.txt post-triage.
    fs::write(repo.join("b.txt"), "b-v2\n").expect("b-v2");
    let allow_a = evaluate_hook_json_with_options(
        &pre_tool_use_cmd(&repo, "git commit -m \"w1\" -- a.txt", None, None),
        &stamps,
        None,
        1800,
    );
    assert_eq!(decision_of(&allow_a)["decision"], "allow", "{allow_a}");

    let deny_all = evaluate_hook_json_with_options(
        &pre_tool_use_cmd(&repo, "git commit -a -m \"all\"", None, None),
        &stamps,
        None,
        1800,
    );
    assert_eq!(decision_of(&deny_all)["decision"], "deny", "{deny_all}");

    let deny_inc = evaluate_hook_json_with_options(
        &pre_tool_use_cmd(&repo, "git commit -i -m \"inc\" -- a.txt", None, None),
        &stamps,
        None,
        1800,
    );
    assert_eq!(decision_of(&deny_inc)["decision"], "deny", "{deny_inc}");

    // Now edit a.txt itself post-triage -> must deny!
    fs::write(repo.join("a.txt"), "a-v2\n").expect("a-v2");
    let deny_a = evaluate_hook_json_with_options(
        &pre_tool_use_cmd(&repo, "git commit -m \"w1\" -- a.txt", None, None),
        &stamps,
        None,
        1800,
    );
    assert_eq!(decision_of(&deny_a)["decision"], "deny", "{deny_a}");
}

#[test]
fn disable_rules_covers_structural_rules_and_appeasement_symmetry() {
    let tmp = TempDirGuard::new("disable_sym");
    let repo = tmp.path().join("proj");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::create_dir_all(repo.join("tests")).expect("mkdir tests");
    fs::write(
        repo.join("tests/sample_test.rs"),
        "#[test]\nfn keeps_value() {\n    assert_eq!(1, 1);\n    assert_eq!(2, 2);\n}\n",
    )
    .expect("test init");
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-m", "add test"]);

    fs::write(
        repo.join("src/wide.rs"),
        "#[allow(dead_code)]\npub fn wide(a: i32, b: i32, c: i32, d: i32, e: i32, f: i32, g: i32, h: i32) -> i32 { a + b + c + d + e + f + g + h }\n",
    )
    .expect("wide.rs");
    fs::write(
        repo.join("tests/sample_test.rs"),
        "#[test]\nfn keeps_value() {}\n",
    )
    .expect("weaken test");

    let cfg_dir = real_config_dir();
    let mut bundle = agy_gate::config_spi::load_workspace_bundle(&cfg_dir).expect("bundle");
    let opts = parse_triage_args(&["--repo".into(), repo.to_string_lossy().into_owned(), "--no-stamp".into()]).expect("args");
    let rep_base = triage::analyze_repo_with_bundle(&opts, &mut bundle).expect("base");
    assert!(rep_base.findings.iter().any(|f| f.rule == "cg01.high_arity"), "{:?}", rep_base.findings);
    assert!(rep_base.findings.iter().any(|f| f.is_appeasement && f.rule == "lint_gag"), "{:?}", rep_base.findings);
    assert!(rep_base.findings.iter().any(|f| f.is_appeasement && f.rule == "assertion_weakening"), "{:?}", rep_base.findings);

    fs::write(
        repo.join(".agy.toml"),
        "disable_rules = [\"cg01.high_arity\", \"cg09.lint_gag\"]\n[policy]\nallow_appeasements = [\"AssertionWeakening\"]\n",
    )
    .expect("agy.toml");
    let mut bundle2 = agy_gate::config_spi::load_workspace_bundle(&cfg_dir).expect("bundle2");
    let rep_after = triage::analyze_repo_with_bundle(&opts, &mut bundle2).expect("after");

    assert!(!rep_after.findings.iter().any(|f| f.rule == "cg01.high_arity"), "{:?}", rep_after.findings);
    assert!(
        rep_after.findings.iter().any(|f| f.is_appeasement && f.rule == "lint_gag"),
        "disable_rules must NOT silence LintGag AppeasementDelta: {:?}",
        rep_after.findings
    );
    assert_eq!(rep_after.unresolved_appeasements, 1, "{:?}", rep_after.rope.appeasements);
    assert!(
        !rep_after.findings.iter().any(|f| f.rule == "assertion_weakening"),
        "waived AssertionWeakening must be removed from report.findings too: {:?}",
        rep_after.findings
    );
}

#[test]
fn batch_diff_cat_file_and_round_robin_import_neighbor_sampling() {
    let sample_diff = "diff --git a/my dir/file one.rs b/my dir/file one.rs\n+++ b/my dir/file one.rs\n@@ -2,0 +3,2 @@\n+line3\n+line4\ndiff --git a/src/b.rs b/src/b.rs\n+++ b/src/b.rs\n@@ -1 +1 @@\n+mod\n";
    let parsed_diff = triage::parse_batch_diff_added_lines(sample_diff);
    assert_eq!(parsed_diff.get("my dir/file one.rs").unwrap().iter().copied().collect::<Vec<_>>(), vec![3, 4]);
    assert_eq!(parsed_diff.get("src/b.rs").unwrap().iter().copied().collect::<Vec<_>>(), vec![1]);

    let tmp = TempDirGuard::new("rr_imp");
    let repo = tmp.path().join("proj");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("alpha")).expect("mkdir alpha");
    fs::create_dir_all(repo.join("zeta")).expect("mkdir zeta");
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::create_dir_all(repo.join("shared")).expect("mkdir shared");

    for i in 1..=25 {
        fs::write(
            repo.join(format!("alpha/a{i:02}.rs")),
            format!("pub fn alpha_fn_{i}() {{}}\n"),
        )
        .expect("alpha file");
    }
    fs::write(
        repo.join("alpha/a01.rs"),
        "pub struct Alpha { pub alpha_slot: i32 }\npub fn touch_a(a: &mut Alpha) { a.alpha_slot = 1; }\n",
    )
    .expect("alpha a01");
    fs::write(
        repo.join("zeta/z.rs"),
        "pub struct Zeta { pub zeta_slot: i32 }\npub fn touch_z(z: &mut Zeta) { z.zeta_slot = 1; }\n",
    )
    .expect("zeta z");
    fs::write(
        repo.join("zeta/z_helper.rs"),
        "pub fn help_z(z: &mut crate::Zeta) { z.zeta_slot += 1; }\n",
    )
    .expect("zeta helper");
    fs::write(
        repo.join("shared/peer.h"),
        "typedef struct { int cross_dir_slot; } Shared;\nstatic inline void bump_peer(Shared *s) { s->cross_dir_slot += 1; }\n",
    )
    .expect("shared peer.h");
    fs::write(
        repo.join("src/caller.c"),
        "#include \"../shared/peer.h\"\nvoid call_it(Shared *s) { s->cross_dir_slot = 1; }\n",
    )
    .expect("src caller.c");
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-m", "layout"]);

    // Modify alpha/a01.rs, zeta/z.rs, and src/caller.c.
    fs::write(
        repo.join("alpha/a01.rs"),
        "pub struct Alpha { pub alpha_slot: i32 }\npub fn touch_a(a: &mut Alpha) { a.alpha_slot = 2; }\n",
    )
    .expect("mod a01");
    fs::write(
        repo.join("zeta/z.rs"),
        "pub struct Zeta { pub zeta_slot: i32 }\npub fn touch_z(z: &mut Zeta) { z.zeta_slot = 2; }\n",
    )
    .expect("mod z");
    fs::write(
        repo.join("src/caller.c"),
        "#include \"../shared/peer.h\"\nvoid call_it(Shared *s) { s->cross_dir_slot = 2; }\n",
    )
    .expect("mod caller");

    let cfg_dir = real_config_dir();
    let mut bundle = agy_gate::config_spi::load_workspace_bundle(&cfg_dir).expect("bundle");
    let opts = parse_triage_args(&["--repo".into(), repo.to_string_lossy().into_owned(), "--no-stamp".into()]).expect("args");
    let rep = triage::analyze_repo_with_bundle(&opts, &mut bundle).expect("analyze");

    assert!(
        rep.rope.field_peers.iter().any(|p| p.file == "zeta/z_helper.rs"),
        "alpha/a01..a25 must not starve zeta/z_helper.rs: {:?}",
        rep.rope.field_peers
    );
    assert!(
        rep.rope.field_peers.iter().any(|p| p.file == "shared/peer.h"),
        "1-hop local import must pull in shared/peer.h: {:?}",
        rep.rope.field_peers
    );
}
