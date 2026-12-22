use agy_gate::hook::{
    self, evaluate_commit_plan, evaluate_hook_json_with_options, parse_git_commit_tokens,
    resolve_commit_plan_from_clauses, split_clauses_fallback, tokenize_shell, unwrap_shell_wrapper,
};
use agy_gate::triage::{
    self, cap_utf8_bytes, classify_manifest_gates, compute_staging_invariant_digest,
    discover_policy_overrides, discover_policy_overrides_full, format_audit_pack,
    format_human_report, is_stamp_valid, is_test_or_bench_path, match_coarse_routes,
    parse_focus_args, parse_triage_args, read_last_model_name, route_skills,
    write_triage_stamp_to_dir,
};
use agy_gate::types::{
    CoarseRouteRule, CoarseRoutesConfig, FocalSlice, GateFinding, ModelTier, RopeContext,
    RoutedSkill, TriageConfig, TriageReport, TriageThresholds,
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
            "agy_gate_w1b_{label}_{}_{}_{}",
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
        "--audit-pack",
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
    assert_eq!(parsed.tier.as_deref(), Some("lite"));
    assert_eq!(parsed.config_dir, Some(PathBuf::from("cfg")));
    assert!(parsed.fail_on_triggers);
    assert!(parsed.no_stamp);

    let tier_err = parse_triage_args(&["--tier".into(), "bogus".into()]).unwrap_err();
    assert!(tier_err.contains("invalid --tier 'bogus'"), "{tier_err}");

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
    let focus_err = parse_focus_args(&["--repo".into(), ".".into()]).unwrap_err();
    assert!(focus_err.contains("requires --file"), "{focus_err}");
}

#[test]
fn non_git_umbrella_root_fails_closed() {
    let tmp = TempDirGuard::new("umbrella");
    let c1 = tmp.path().join("child_a");
    let c2 = tmp.path().join("group").join("child_b");
    init_git_repo(&c1);
    init_git_repo(&c2);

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
    assert!(err.1.contains("run per child repo"), "{}", err.1);

    // Hook PreToolUse on non-git umbrella with no resolvable repo also denies.
    let stamp_dir = tmp.path().join("stamps");
    let clauses = split_clauses_fallback("git commit -m \"oops\"");
    let plan = resolve_commit_plan_from_clauses(&clauses, &tmp.path().to_string_lossy());
    let decision = evaluate_commit_plan(&plan, &tmp.path().to_string_lossy(), &stamp_dir, None, 1800);
    let v: serde_json::Value = serde_json::from_str(&decision).expect("json");
    assert_eq!(v["decision"], "deny", "{decision}");
}

#[test]
fn test_or_bench_and_manifest_classification() {
    assert!(is_test_or_bench_path("tests/CMakeLists.txt"));
    assert!(is_test_or_bench_path("benches/throughput.rs"));
    assert!(is_test_or_bench_path("bench/latency.c"));
    assert!(is_test_or_bench_path("tools/live-bench/hil_probe.py"));
    assert!(is_test_or_bench_path("src/test_helper.rs"));
    assert!(is_test_or_bench_path("src/foo_test.c"));
    assert!(is_test_or_bench_path("src/tests.rs"));
    assert!(is_test_or_bench_path("bench_latency.py"));
    assert!(is_test_or_bench_path("verify_flash.py"));
    assert!(is_test_or_bench_path("hil/common_test_support.py"));
    assert!(!is_test_or_bench_path("src/usb_core.c"));
    assert!(!is_test_or_bench_path("CMakeLists.txt"));

    let test_cmake = classify_manifest_gates("tests/CMakeLists.txt");
    assert_eq!(test_cmake.iter().map(|x| x.0).collect::<Vec<_>>(), vec!["CG-17"]);

    let prod_cargo = classify_manifest_gates("Cargo.toml");
    let prod_gates: Vec<&str> = prod_cargo.iter().map(|x| x.0).collect();
    assert!(prod_gates.contains(&"CG-15"));
    assert!(prod_gates.contains(&"CG-16"));

    let ld = classify_manifest_gates("linker/esp32s3.ld");
    assert_eq!(ld.iter().map(|x| x.0).collect::<Vec<_>>(), vec!["CG-17"]);

    let patch = classify_manifest_gates("patches/0001-fix.patch");
    assert_eq!(patch.iter().map(|x| x.0).collect::<Vec<_>>(), vec!["CG-17"]);
}

#[test]
fn coarse_routes_and_skill_cap_zero_keyword_scraping() {
    let cfg = CoarseRoutesConfig {
        schema_version: 1,
        max_rules: None,
        routes: vec![
            CoarseRouteRule {
                id: "r_c".into(),
                extensions: vec!["c".into()],
                filenames: vec![],
                globs: vec![],
                skill: "rust-c-cpp-engineering".into(),
                mcp_hint: None,
            },
            CoarseRouteRule {
                id: "r_rs".into(),
                extensions: vec!["rs".into()],
                filenames: vec![],
                globs: vec![],
                skill: "rust-c-cpp-engineering".into(),
                mcp_hint: None,
            },
            CoarseRouteRule {
                id: "r_hil".into(),
                extensions: vec![],
                filenames: vec![],
                globs: vec!["hil/**".into()],
                skill: "simulation-testing".into(),
                mcp_hint: None,
            },
            CoarseRouteRule {
                id: "r_tla".into(),
                extensions: vec!["tla".into()],
                filenames: vec![],
                globs: vec![],
                skill: "protocol-model-checking".into(),
                mcp_hint: None,
            },
            CoarseRouteRule {
                id: "r_pcb".into(),
                extensions: vec!["kicad_pcb".into()],
                filenames: vec![],
                globs: vec![],
                skill: "kicad-audit-gate".into(),
                mcp_hint: None,
            },
        ],
        query_routes: BTreeMap::from([("usb".into(), vec!["embedded-usb-debug".into()])]),
    };

    let files = vec![
        "src/app.rs".into(),
        "hil/run.py".into(),
        "formal/Spec.tla".into(),
        "hw/board.kicad_pcb".into(),
    ];
    let coarse = match_coarse_routes(&cfg, &files, None);
    let (routed, hint) = route_skills(&[], &coarse, &files, None, 3);
    assert_eq!(routed.len(), 3);
    assert!(hint.as_deref().unwrap_or("").contains("[Wave Split Hint]"));
    assert!(!routed.iter().any(|s| s.skill == "systems-architecture"));

    // Explicit --query matches query_routes and ADR path triggers systems-architecture.
    let q_coarse = match_coarse_routes(&cfg, &[], Some("debug usb bulk"));
    let (q_routed, _) = route_skills(&[], &q_coarse, &["docs/adr/0001.md".into()], Some("debug usb bulk"), 3);
    assert!(q_routed.iter().any(|s| s.skill == "embedded-usb-debug"));
    assert!(q_routed.iter().any(|s| s.skill == "systems-architecture"));
}

#[test]
fn output_grouping_and_4096_byte_hard_cap_and_audit_pack() {
    let mut findings = Vec::new();
    for i in 0..80 {
        findings.push(GateFinding {
            gate: format!("CG-{:02}", (i % 6) + 1),
            rule: String::new(),
            reason: "Repeated trigger with descriptive text that expands report size".into(),
            evidence: format!("src/very/long/module/path/file_{i}.rs:{i}"),
            is_appeasement: false,
        });
    }
    let report = TriageReport {
        repo: "R:/sample".into(),
        model_tier: ModelTier::Lite,
        changed_files: vec!["src/lib.rs".into()],
        policy_overrides: vec!["AGENTS.md".into()],
        exempt_gates: BTreeMap::from([("CG-15".into(), "single-crate".into())]),
        push_on_commit: None,
        dirty_submodules: vec!["+vendor/sub".into()],
        routed_skills: vec![RoutedSkill {
            skill: "rust-c-cpp-engineering".into(),
            score: 0.9,
            evidence: "coarse:r_rs".into(),
            mcp_hint: None,
        }],
        wave_split_hint: None,
        local_docs: vec![],
        compile_dbs: vec![],
        findings,
        rope: RopeContext {
            appeasements: vec![],
            field_peers: vec![],
            lifecycle_pairs: vec![],
            weighted_routes: vec![],
            distant_layer_notes: vec![],
        },
        cognitive: vec![],
        checklist_slices: BTreeMap::new(),
        focal_slices: vec![],
        audit_shards: vec![],
    };

    let thresholds = TriageThresholds::default();
    let human = format_human_report(&report, &thresholds);
    assert!(human.len() <= 4096, "human report exceeded 4096B: {}", human.len());
    assert!(human.contains("(+"), "expected grouped (+K more): {human}");
    assert!(human.contains("WARNING: dirty submodules"));

    // UTF-8 boundary truncation test.
    let multi = "你好世界\n".repeat(1000);
    let capped = cap_utf8_bytes(&multi, 4096);
    assert!(capped.len() <= 4096);
    assert!(capped.contains("truncated to 4096B budget"));

    // Blind audit-pack has shards <= 3 gates each.
    let pack = format_audit_pack(&report, &thresholds);
    assert!(pack.contains("## Policy Overrides"));
    assert!(pack.contains("## Exempt Gates"));
    assert!(pack.contains("## Audit Shards"));
    assert!(pack.contains("### Shard 1"));
    assert!(pack.contains("### Shard 2"));
}

#[test]
fn staging_invariant_digest_and_stamp_ttl_mismatch() {
    let tmp = TempDirGuard::new("digest");
    let repo = tmp.path().join("proj");
    let stamps = tmp.path().join("stamps");
    init_git_repo(&repo);

    // Clean repo => empty digest and no stamp file written.
    let clean_d = compute_staging_invariant_digest(&repo).expect("clean digest");
    assert!(clean_d.is_empty());
    write_triage_stamp_to_dir(&repo, &[], 1800, &stamps).expect("clean stamp noop");
    assert!(
        !triage::stamp_path_for(&repo, &stamps).exists(),
        "must not write stamp on clean tree"
    );

    // Modify file => non-empty digest.
    fs::write(repo.join("a.txt"), "v2\n").expect("write v2");
    let unstaged_d = compute_staging_invariant_digest(&repo).expect("unstaged digest");
    assert!(!unstaged_d.is_empty());

    // Write stamp before `git add`.
    write_triage_stamp_to_dir(&repo, &[], 1800, &stamps).expect("write stamp");
    let stamp: triage::TriageStamp = serde_json::from_str(
        &fs::read_to_string(triage::stamp_path_for(&repo, &stamps)).expect("read stamp"),
    )
    .expect("parse stamp");
    let head = triage::git_head_sha(&repo);
    assert!(is_stamp_valid(&stamp, &head, &unstaged_d, stamp.ts + 5.0, 1800).is_ok());

    // Stage with `git add` => digest MUST remain identical (staging-invariant)!
    git(&repo, &["add", "a.txt"]);
    let staged_d = compute_staging_invariant_digest(&repo).expect("staged digest");
    assert_eq!(unstaged_d, staged_d);
    assert!(is_stamp_valid(&stamp, &head, &staged_d, stamp.ts + 10.0, 1800).is_ok());

    // Verify commit plan allows with valid stamp after `git add`.
    let clauses = split_clauses_fallback("git commit -m \"ok\"");
    let plan = resolve_commit_plan_from_clauses(&clauses, &repo.to_string_lossy());
    let allow_out = evaluate_commit_plan(&plan, &repo.to_string_lossy(), &stamps, None, 1800);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&allow_out).unwrap()["decision"],
        "allow",
        "{allow_out}"
    );

    // TTL expiration & HEAD mismatch & post-triage edit all deny.
    let ttl_err = is_stamp_valid(&stamp, &head, &staged_d, stamp.ts + 1801.0, 1800).unwrap_err();
    assert!(ttl_err.contains("expired"), "{ttl_err}");
    let head_err = is_stamp_valid(&stamp, "deadbeef", &staged_d, stamp.ts + 5.0, 1800).unwrap_err();
    assert!(head_err.contains("HEAD mismatch"), "{head_err}");

    fs::write(repo.join("a.txt"), "v3-sneaky\n").expect("write v3");
    let edited_d = compute_staging_invariant_digest(&repo).expect("edited digest");
    assert_ne!(staged_d, edited_d);
    let deny_out = evaluate_commit_plan(&plan, &repo.to_string_lossy(), &stamps, None, 1800);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&deny_out).unwrap()["decision"],
        "deny",
        "{deny_out}"
    );
}

#[test]
fn policy_override_and_exempt_gates_discovery() {
    let tmp = TempDirGuard::new("policy");
    let repo = tmp.path().join("child");
    fs::create_dir_all(repo.join(".agy")).expect("mkdir .agy");
    fs::write(tmp.path().join("AGENTS.md"), "# ws\n").expect("ws AGENTS");
    fs::write(repo.join("GEMINI.md"), "# repo\n").expect("repo GEMINI");
    fs::write(
        tmp.path().join(".agy.toml"),
        "[policy.exempt_gates]\nCG-16 = \"ws-default\"\nCG-15 = \"ws-old\"\n",
    )
    .expect("ws agy.toml");
    fs::write(
        repo.join(".agy/project.toml"),
        "[policy.exempt_gates]\ncg-15 = \"repo-override\"\n",
    )
    .expect("repo project.toml");

    let (files, exempts) = discover_policy_overrides(&repo);
    assert!(files.contains(&"GEMINI.md".to_string()));
    assert!(files.contains(&"../AGENTS.md".to_string()));
    assert_eq!(exempts.get("CG-16").map(String::as_str), Some("ws-default"));
    assert_eq!(exempts.get("CG-15").map(String::as_str), Some("repo-override"));
}

#[test]
fn hook_shell_wrappers_cumulative_c_and_ignored_commit_lookalikes() {
    // Non-commits ignored.
    assert!(parse_git_commit_tokens(&tokenize_shell("git commit --help")).is_none());
    assert!(parse_git_commit_tokens(&tokenize_shell("git commit --version")).is_none());
    assert!(parse_git_commit_tokens(&tokenize_shell("git commit-tree abc")).is_none());
    assert!(parse_git_commit_tokens(&tokenize_shell("echo \"git commit -m fake\"")).is_none());

    // Quoted "--help" inside commit message STILL counts as a real commit!
    assert!(parse_git_commit_tokens(&tokenize_shell("git commit -m \"--help\"")).is_some());

    // Shell wrappers unwrapped.
    assert_eq!(
        unwrap_shell_wrapper("pwsh -NoProfile -Command \"git commit -m hi\"").as_deref(),
        Some("git commit -m hi")
    );
    assert_eq!(
        unwrap_shell_wrapper("pwsh -Command git -C \"my repo\" commit -m hi").as_deref(),
        Some("git -C \"my repo\" commit -m hi")
    );
    assert_eq!(
        unwrap_shell_wrapper("cmd /c \"cd sub && git commit -m hi\"").as_deref(),
        Some("cd sub && git commit -m hi")
    );
    assert_eq!(
        unwrap_shell_wrapper("bash -c 'git commit -m hi'").as_deref(),
        Some("git commit -m hi")
    );
    assert_eq!(
        unwrap_shell_wrapper("& { Push-Location sub; git commit -m hi }").as_deref(),
        Some("Push-Location sub; git commit -m hi")
    );
    let pipe_clauses = split_clauses_fallback("echo msg | git commit -F -");
    assert_eq!(pipe_clauses.len(), 2);
    assert!(parse_git_commit_tokens(&tokenize_shell(&pipe_clauses[1])).is_some());
    let nested_block = split_clauses_fallback("pwsh -Command \"& { cd sub; git commit -m hi }\"");
    let nested_plan = resolve_commit_plan_from_clauses(&nested_block, "R:/ws");
    assert!(nested_plan.saw_real_commit);
    assert_eq!(
        nested_plan.targets,
        vec![hook::TargetSpec::Path(PathBuf::from("R:/ws").join("sub"))]
    );

    // Cumulative -C a -C b + Push-Location / Pop-Location tracking.
    let clauses = split_clauses_fallback(
        "Push-Location alpha; git -C sub1 -C sub2 commit -m ok; Pop-Location",
    );
    let plan = resolve_commit_plan_from_clauses(&clauses, "R:/ws");
    assert!(plan.saw_real_commit);
    assert_eq!(
        plan.targets,
        vec![hook::TargetSpec::Path(
            PathBuf::from("R:/ws").join("alpha").join("sub1").join("sub2")
        )]
    );

    // Unknown/empty event prints {} and never crashes.
    let tmp = TempDirGuard::new("events");
    let stamps = tmp.path().join("stamps");
    assert_eq!(evaluate_hook_json_with_options("", &stamps, None, 1800), "{}");
    assert_eq!(
        evaluate_hook_json_with_options(
            &json!({"hookEventName": "UnknownEvent"}).to_string(),
            &stamps,
            None,
            1800
        ),
        "{}"
    );
}

#[test]
fn hook_post_tool_use_and_stop_preserves_siblings_and_respects_continuation() {
    let tmp = TempDirGuard::new("stop");
    let r1 = tmp.path().join("r1");
    let r2 = tmp.path().join("r2");
    let r_doc = tmp.path().join("r_doc");
    let stamps = tmp.path().join("stamps");
    init_git_repo(&r1);
    init_git_repo(&r2);
    init_git_repo(&r_doc);
    fs::create_dir_all(r1.join("src")).expect("mkdir r1/src");
    fs::create_dir_all(r2.join("src")).expect("mkdir r2/src");
    fs::write(r1.join("src/lib.rs"), "pub fn f() { let _ = Some(1).unwrap(); }\n").expect("dirty r1");
    fs::write(r2.join("src/lib.rs"), "pub fn g() { let _ = Some(2).unwrap(); }\n").expect("dirty r2");
    fs::write(r_doc.join("notes.md"), "doc only\n").expect("dirty r_doc");

    for (r, rel) in [(&r1, "src/lib.rs"), (&r2, "src/lib.rs"), (&r_doc, "notes.md")] {
        let post = json!({
            "hookEventName": "PostToolUse",
            "conversationId": "conv-1",
            "toolCall": { "name": "edit_file", "args": { "Path": r.join(rel).to_string_lossy() } }
        });
        assert_eq!(evaluate_hook_json_with_options(&post.to_string(), &stamps, None, 1800), "{}");
    }

    // continuationActive == true allows immediately without dropping tracked repos.
    let stop_cont = json!({
        "hookEventName": "Stop",
        "conversationId": "conv-1",
        "terminationReason": "NO_TOOL_CALL",
        "continuationActive": true
    });
    let out_cont = evaluate_hook_json_with_options(&stop_cont.to_string(), &stamps, None, 1800);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&out_cont).unwrap()["decision"],
        "allow"
    );

    // First normal Stop nudges r1 while preserving r2 and skipping 0-gate r_doc.
    let stop_1 = json!({
        "hookEventName": "Stop",
        "conversationId": "conv-1",
        "terminationReason": "NO_TOOL_CALL"
    });
    let out_1 = evaluate_hook_json_with_options(&stop_1.to_string(), &stamps, None, 1800);
    let v1: serde_json::Value = serde_json::from_str(&out_1).unwrap();
    assert_eq!(v1["decision"], "continue", "{out_1}");
    assert!(v1["reason"].as_str().unwrap().contains("r1"), "{out_1}");
    assert!(v1["reason"].as_str().unwrap().contains("--tier "), "{out_1}");

    // Second Stop nudges sibling r2.
    let out_2 = evaluate_hook_json_with_options(&stop_1.to_string(), &stamps, None, 1800);
    let v2: serde_json::Value = serde_json::from_str(&out_2).unwrap();
    assert_eq!(v2["decision"], "continue", "{out_2}");
    assert!(v2["reason"].as_str().unwrap().contains("r2"), "{out_2}");

    // Third Stop allows because r1/r2 were already nudged and r_doc has 0 gate findings.
    let out_3 = evaluate_hook_json_with_options(&stop_1.to_string(), &stamps, None, 1800);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&out_3).unwrap()["decision"],
        "allow",
        "{out_3}"
    );
}

#[test]
fn hook_blocks_subshell_leak_command_prefixes_and_pwsh_workdir() {
    let tmp = TempDirGuard::new("hook_bypasses");
    let stamped = tmp.path().join("stamped");
    let unstamped = tmp.path().join("unstamped");
    init_git_repo(&stamped);
    init_git_repo(&unstamped);
    fs::write(stamped.join("a.txt"), "changed\n").expect("write stamped");
    fs::write(unstamped.join("b.txt"), "changed\n").expect("write unstamped");
    let stamps = tmp.path().join("stamps");
    write_triage_stamp_to_dir(&stamped, &[], 1800, &stamps).expect("stamp stamped");

    let unstamped_s = unstamped.to_string_lossy();
    let stamped_s = stamped.to_string_lossy();

    // 1. Subshell cd leak: `(cd stamped && true); git commit -m bypass` run in unstamped cwd MUST deny.
    let sub_cmd = format!("(cd \"{}\" && true); git commit -m bypass", stamped.display());
    let sub_clauses = agy_gate::cst::parse_shell_clauses(&sub_cmd);
    let sub_plan = resolve_commit_plan_from_clauses(&sub_clauses, &unstamped_s);
    let sub_out = evaluate_commit_plan(&sub_plan, &unstamped_s, &stamps, None, 1800);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&sub_out).unwrap()["decision"],
        "deny",
        "subshell cd leak must not allow unstamped commit: {sub_out}"
    );

    // 2. Command prefixes (`env`, `command`, `exec`) must still be recognized as `git commit`.
    for prefix_cmd in [
        "env FOO=1 git commit -m x",
        "command git commit -m x",
        "exec git commit -m x",
    ] {
        let p_clauses = agy_gate::cst::parse_shell_clauses(prefix_cmd);
        let p_plan = resolve_commit_plan_from_clauses(&p_clauses, &unstamped_s);
        assert!(p_plan.saw_real_commit, "prefix missed: {prefix_cmd}");
        let p_out = evaluate_commit_plan(&p_plan, &unstamped_s, &stamps, None, 1800);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&p_out).unwrap()["decision"],
            "deny",
            "{prefix_cmd}: {p_out}"
        );
    }

    // 3. `pwsh -WorkingDirectory <unstamped> -Command "git commit -m x"` run from stamped cwd MUST deny!
    let wd_cmd = format!(
        "pwsh -WorkingDirectory \"{}\" -Command \"git commit -m x\"",
        unstamped.display()
    );
    let wd_clauses = agy_gate::cst::parse_shell_clauses(&wd_cmd);
    let wd_plan = resolve_commit_plan_from_clauses(&wd_clauses, &stamped_s);
    let wd_out = evaluate_commit_plan(&wd_plan, &stamped_s, &stamps, None, 1800);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&wd_out).unwrap()["decision"],
        "deny",
        "pwsh -WorkingDirectory must check unstamped target: {wd_out}"
    );
}

#[test]
fn canonical_rule_grouping_preserves_checklist_slice_under_200_snippets() {
    let mut findings = Vec::new();
    let mut checklist_slices = BTreeMap::new();
    for g in 1..=8 {
        let gid = format!("CG-{g:02}");
        checklist_slices.insert(
            gid.clone(),
            "Verify invariants and drain resources before release.".into(),
        );
    }
    for i in 0..200 {
        let gid = format!("CG-{:02}", (i % 8) + 1);
        findings.push(GateFinding {
            gate: gid,
            rule: "Panic/unwrap path in non-test code".into(),
            reason: format!("unique snippet #{i} with extra verbose context {}", "x".repeat(40)),
            evidence: format!("src/mod_{i}.rs:{i} (call_{i}.unwrap())"),
            is_appeasement: false,
        });
    }
    let report = TriageReport {
        repo: "R:/mega".into(),
        model_tier: ModelTier::Standard,
        changed_files: vec!["src/lib.rs".into()],
        policy_overrides: vec!["AGENTS.md".into()],
        exempt_gates: BTreeMap::new(),
        push_on_commit: Some(false),
        dirty_submodules: vec![],
        routed_skills: vec![RoutedSkill {
            skill: "rust-c-cpp-engineering".into(),
            score: 0.85,
            evidence: "coarse:rust-c-cpp".into(),
            mcp_hint: Some("serena".into()),
        }],
        wave_split_hint: None,
        local_docs: vec!["docs/local.md".into()],
        compile_dbs: vec!["build/compile_commands.json".into()],
        findings,
        rope: RopeContext {
            appeasements: vec![],
            field_peers: vec![],
            lifecycle_pairs: vec![],
            weighted_routes: vec![],
            distant_layer_notes: vec!["d=2 w=0.250 .agy.toml (skills: s1)".into()],
        },
        cognitive: vec![],
        checklist_slices,
        focal_slices: vec![FocalSlice {
            file: "src/lib.rs".into(),
            symbol: "run".into(),
            start_line: 10,
            end_line: 15,
            related_locations: vec!["src/peer.rs:42".into()],
            content: "10: fn run() {\n11:   Some(1).unwrap();\n12: }".into(),
        }],
        audit_shards: vec![],
    };
    let thresholds = TriageThresholds::default();
    let human = format_human_report(&report, &thresholds);
    assert!(human.len() <= 4096, "exceeded 4096B: {}", human.len());
    assert!(human.contains("Findings (8 groups):"), "{human}");
    assert!(human.contains("Canonical Checklist Slice:"), "{human}");
    for g in 1..=8 {
        assert!(human.contains(&format!("CG-{g:02}")), "missing CG-{g:02}: {human}");
    }
    assert!(human.contains("[mcp: serena]"), "{human}");
    assert!(human.contains("Policy push_on_commit: false"), "{human}");
    assert!(human.contains("Compile DBs: build/compile_commands.json"), "{human}");

    let pack = format_audit_pack(&report, &thresholds);
    assert!(pack.contains("push_on_commit"), "{pack}");
    assert!(pack.contains("## Local Docs"), "{pack}");
    assert!(pack.contains("## Compile DBs"), "{pack}");
    assert!(pack.contains("src/peer.rs:42"), "{pack}");
    assert!(pack.contains("distant_layer:"), "{pack}");
}

#[test]
fn structural_submodule_detection_ignores_patch_text_and_catches_untracked() {
    let tmp = TempDirGuard::new("submod");
    let sub_src = tmp.path().join("sub_origin");
    let super_repo = tmp.path().join("super");
    init_git_repo(&sub_src);
    init_git_repo(&super_repo);

    // 1. Source diff containing "Subproject commit" and "mode 160000" MUST yield 0 dirty submodules.
    fs::write(
        super_repo.join("triage_fake.rs"),
        "let x = \"Subproject commit\";\nlet y = \"mode 160000\";\n",
    )
    .expect("write fake patch text");
    let cfg = TriageConfig::default();
    let opts = parse_triage_args(&[
        "--repo".into(),
        super_repo.to_string_lossy().into_owned(),
        "--no-stamp".into(),
    ])
    .expect("args");
    let rep_clean =
        triage::analyze_repo(&opts, &tmp.path().join("missing_cfg"), &cfg).expect("analyze");
    assert!(
        rep_clean.dirty_submodules.is_empty(),
        "false dirty submodule from text: {:?}",
        rep_clean.dirty_submodules
    );

    // 2. Real child submodule with an untracked file MUST be flagged structurally.
    let add_out = Command::new("git")
        .arg("-C")
        .arg(&super_repo)
        .args([
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            &sub_src.to_string_lossy(),
            "vendor/sub",
        ])
        .output()
        .expect("git submodule add");
    assert!(
        add_out.status.success(),
        "submodule add failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );
    git(&super_repo, &["commit", "-m", "add sub"]);

    fs::write(
        super_repo.join("vendor/sub/untracked.txt"),
        "inside submodule\n",
    )
    .expect("write untracked in sub");
    let rep_dirty =
        triage::analyze_repo(&opts, &tmp.path().join("missing_cfg"), &cfg).expect("analyze dirty");
    assert!(
        rep_dirty.dirty_submodules.iter().any(|s| s == "vendor/sub"),
        "expected vendor/sub dirty, got {:?}",
        rep_dirty.dirty_submodules
    );
}

#[test]
fn hook_persists_model_name_and_triage_renders_lite_focal_slice() {
    let tmp = TempDirGuard::new("model_tier");
    let repo = tmp.path().join("proj");
    let stamps = tmp.path().join("stamps");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::write(
        repo.join("src/lib.rs"),
        "use std::fmt;\n\npub fn boom() {\n    let _ = Some(1).unwrap();\n}\n",
    )
    .expect("write lib.rs");

    let pre = json!({
        "hookEventName": "PreToolUse",
        "cwd": repo.to_string_lossy(),
        "modelName": "gemini-flash",
        "toolCall": {
            "name": "run_command",
            "args": { "CommandLine": "git commit -m \"test\"" }
        }
    });
    let out = evaluate_hook_json_with_options(&pre.to_string(), &stamps, None, 1800);
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["decision"], "deny", "{out}");
    assert!(
        v["reason"].as_str().unwrap_or("").contains("--tier lite"),
        "{out}"
    );
    assert_eq!(
        read_last_model_name(&stamps).as_deref(),
        Some("gemini-flash")
    );

    let cfg = TriageConfig::default();
    let opts = parse_triage_args(&[
        "--repo".into(),
        repo.to_string_lossy().into_owned(),
        "--tier".into(),
        "lite".into(),
        "--no-stamp".into(),
    ])
    .expect("args");
    let rep = triage::analyze_repo(&opts, &tmp.path().join("missing_cfg"), &cfg).expect("triage");
    assert_eq!(rep.model_tier, ModelTier::Lite);
    assert!(!rep.focal_slices.is_empty(), "expected Lite focal slice");
    assert_eq!(
        rep.focal_slices[0].symbol, "boom",
        "focal slice should anchor on callable with finding, not line 1 import"
    );
    let human = format_human_report(&rep, &cfg.thresholds);
    assert!(human.len() <= 4096, "{}", human.len());
    assert!(human.contains("Focal Slice:"), "{human}");
    assert!(human.contains("boom"), "{human}");
}

#[test]
fn hook_wrappers_subshell_stack_markers_and_clean_amend() {
    // Wrapper flags & PowerShell assignments/call operator.
    let inv_env = parse_git_commit_tokens(&tokenize_shell(
        "env -i -u FOO -C sub1 -S \"A=1\" K=V git --attr-source HEAD commit -m hi",
    ))
    .expect("env -i git --attr-source commit");
    assert!(inv_env.c_dirs.contains(&"sub1".to_string()));
    let inv_env_s = parse_git_commit_tokens(&tokenize_shell(
        "env -S \"git commit -m bypass\"",
    ))
    .expect("env -S quoted git commit");
    assert!(inv_env_s.c_dirs.is_empty());
    let inv_env_eq = parse_git_commit_tokens(&tokenize_shell(
        "env --split-string=\"git commit -m bypass\"",
    ))
    .expect("env --split-string quoted git commit");
    assert!(inv_env_eq.c_dirs.is_empty());
    assert_eq!(inv_env.c_dirs, vec!["sub1".to_string()]);

    let inv_sudo = parse_git_commit_tokens(&tokenize_shell(
        "sudo -E -n -H -S -u root -g staff -C 3 git commit -m hi",
    ))
    .expect("sudo flags");
    assert!(!inv_sudo.has_amend);

    let inv_cmd = parse_git_commit_tokens(&tokenize_shell("command -p git commit -m hi"))
        .expect("command -p");
    assert!(!inv_cmd.has_allow_empty);

    let inv_exec =
        parse_git_commit_tokens(&tokenize_shell("exec -c -l -a mygit git commit -m hi"))
            .expect("exec flags");
    assert!(inv_exec.c_dirs.is_empty());

    let inv_wsl = parse_git_commit_tokens(&tokenize_shell(
        "wsl -d Ubuntu -u dev --cd subw -- git commit -m hi",
    ))
    .expect("wsl flags");
    assert_eq!(inv_wsl.c_dirs, vec!["subw".to_string()]);

    let inv_ps = parse_git_commit_tokens(&tokenize_shell("$out = &\"git\" commit --amend"))
        .expect("ps assign + call op");
    assert!(inv_ps.has_amend);

    let inv_empty =
        parse_git_commit_tokens(&tokenize_shell("git commit --allow-empty -m empty"))
            .expect("allow-empty");
    assert!(inv_empty.has_allow_empty);

    // Shell parser fail-closed markers.
    for marker in ["\0AGY_DYNAMIC_COMMIT", "\0AGY_UNPARSED_GIT_COMMIT"] {
        let p = resolve_commit_plan_from_clauses(&[marker.to_string()], "R:/ws");
        assert!(p.saw_real_commit && p.saw_dynamic_var, "marker: {marker:?}");
    }

    // Subshell stack isolated from pushd/popd dir_stack.
    let tmp = TempDirGuard::new("subshell_pushd");
    let stamped = tmp.path().join("stamped");
    let unstamped = tmp.path().join("unstamped");
    let other = tmp.path().join("other");
    let stamps = tmp.path().join("stamps");
    init_git_repo(&stamped);
    init_git_repo(&unstamped);
    fs::create_dir_all(&other).expect("mkdir other");
    fs::write(stamped.join("a.txt"), "s\n").expect("dirty stamped");
    fs::write(unstamped.join("a.txt"), "u\n").expect("dirty unstamped");
    write_triage_stamp_to_dir(&stamped, &[], 1800, &stamps).expect("stamp");

    let clauses = vec![
        "\0AGY_SUBSHELL_BEGIN".to_string(),
        format!("cd \"{}\"", stamped.display()),
        format!("pushd \"{}\"", other.display()),
        "\0AGY_SUBSHELL_END".to_string(),
        "git commit -m x".to_string(),
    ];
    let plan = resolve_commit_plan_from_clauses(&clauses, &unstamped.to_string_lossy());
    assert_eq!(plan.targets, vec![hook::TargetSpec::Path(unstamped.clone())]);
    let out = evaluate_commit_plan(&plan, &unstamped.to_string_lossy(), &stamps, None, 1800);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["decision"],
        "deny",
        "{out}"
    );

    // Clean-tree --amend and --allow-empty allow without a stamp; dirty --amend denies.
    let clean = tmp.path().join("clean");
    init_git_repo(&clean);
    for cmd in ["git commit --amend --no-edit", "git commit --allow-empty -m e"] {
        let p = resolve_commit_plan_from_clauses(&split_clauses_fallback(cmd), &clean.to_string_lossy());
        let res = evaluate_commit_plan(&p, &clean.to_string_lossy(), &stamps, None, 1800);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&res).unwrap()["decision"],
            "allow",
            "{cmd}: {res}"
        );
    }
    let dirty_amend = resolve_commit_plan_from_clauses(
        &split_clauses_fallback("git commit --amend --no-edit"),
        &unstamped.to_string_lossy(),
    );
    let dirty_res =
        evaluate_commit_plan(&dirty_amend, &unstamped.to_string_lossy(), &stamps, None, 1800);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&dirty_res).unwrap()["decision"],
        "deny",
        "{dirty_res}"
    );
}

#[test]
fn copy_digest_invariance_rename_and_deleted_test_appeasement() {
    let tmp = TempDirGuard::new("copy_del_ren");
    let repo = tmp.path().join("proj");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("tests")).expect("mkdir tests");
    fs::write(
        repo.join("tests/sample_test.rs"),
        "#[test]\nfn keeps_value() {\n    assert_eq!(1, 1);\n    assert_eq!(2, 2);\n}\n",
    )
    .expect("write test");
    fs::write(repo.join("orig.txt"), "hello copy\n").expect("write orig");
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-m", "add test and orig"]);

    // 1. Copy staging invariance (modifying orig.txt later isn't conflated by copy orig path).
    fs::write(repo.join("copy.txt"), "hello copy\n").expect("write copy");
    let d_unstaged = compute_staging_invariant_digest(&repo).expect("unstaged");
    git(&repo, &["add", "copy.txt"]);
    let d_staged = compute_staging_invariant_digest(&repo).expect("staged");
    assert_eq!(d_unstaged, d_staged);
    git(&repo, &["commit", "-m", "commit copy"]);

    // 2. Deleted test file triggers AssertionWeakening on CG-18.
    git(&repo, &["rm", "tests/sample_test.rs"]);
    let cfg = TriageConfig::default();
    let opts = parse_triage_args(&[
        "--repo".into(),
        repo.to_string_lossy().into_owned(),
        "--no-stamp".into(),
    ])
    .expect("args");
    let rep_del =
        triage::analyze_repo(&opts, &tmp.path().join("missing_cfg"), &cfg).expect("triage del");
    assert!(
        rep_del
            .findings
            .iter()
            .any(|f| f.gate == "CG-18" && f.is_appeasement),
        "deleted test must emit CG-18 appeasement: {:?}",
        rep_del.findings
    );

    // 3. Restore and rename test file while removing assertions => uses old_path for before_raw!
    git(&repo, &["reset", "--hard", "HEAD"]);
    git(&repo, &["mv", "tests/sample_test.rs", "tests/renamed_test.rs"]);
    fs::write(
        repo.join("tests/renamed_test.rs"),
        "#[test]\nfn keeps_value() {}\n",
    )
    .expect("weaken renamed test");
    git(&repo, &["add", "tests/renamed_test.rs"]);
    let rep_ren =
        triage::analyze_repo(&opts, &tmp.path().join("missing_cfg"), &cfg).expect("triage ren");
    assert!(
        rep_ren
            .findings
            .iter()
            .any(|f| f.gate == "CG-18" && f.is_appeasement),
        "weakened renamed test must emit CG-18 appeasement: {:?}",
        rep_ren.findings
    );
}

#[test]
fn declarative_config_fields_and_query_mode_policy_loading() {
    let tmp = TempDirGuard::new("decl_cfg");
    let umbrella = tmp.path().join("umbrella");
    let repo = umbrella.join("app");
    fs::create_dir_all(repo.join("sub")).expect("mkdir sub");
    init_git_repo(&repo);

    fs::write(
        umbrella.join(".agy.toml"),
        "subrepos = [\"declared_child\"]\n[policy]\npush_on_commit = true\n",
    )
    .expect("write umbrella .agy.toml");
    fs::write(
        repo.join(".agy.toml"),
        "[policy]\npush_on_commit = false\n\n[[routes]]\npaths = [\"sub/**\"]\nskills = [\"rust-c-cpp-engineering\"]\nlocal_docs = [\"sub/README.md\"]\ncompile_db = \"build/compile_commands.json\"\n",
    )
    .expect("write repo .agy.toml");
    fs::write(
        repo.join("sub/.agy.toml"),
        "[policy.exempt_gates]\ncg-09 = \"subdir-legacy\"\n",
    )
    .expect("write sub .agy.toml");
    fs::write(
        repo.join("sub/main.rs"),
        "pub fn f() { let _ = Some(1).unwrap(); }\n",
    )
    .expect("write sub/main.rs");

    // Umbrella lists declared subrepos from .agy.toml.
    let cfg = TriageConfig::default();
    let u_opts = parse_triage_args(&[
        "--repo".into(),
        umbrella.to_string_lossy().into_owned(),
    ])
    .expect("u args");
    let u_err = triage::analyze_repo(&u_opts, &tmp.path().join("missing_cfg"), &cfg)
        .expect_err("umbrella must fail closed");
    assert!(u_err.1.contains("declared_child"), "{}", u_err.1);

    // Subdir exempt_gates, push_on_commit, compile_db, local_docs all flow into report.
    let r_opts = parse_triage_args(&[
        "--repo".into(),
        repo.to_string_lossy().into_owned(),
        "--no-stamp".into(),
    ])
    .expect("r args");
    let rep = triage::analyze_repo(&r_opts, &tmp.path().join("missing_cfg"), &cfg).expect("rep");
    assert_eq!(rep.push_on_commit, Some(false));
    assert_eq!(
        rep.exempt_gates.get("CG-09").map(String::as_str),
        Some("subdir-legacy")
    );
    assert_eq!(rep.compile_dbs, vec!["build/compile_commands.json".to_string()]);
    assert!(rep.findings.iter().all(|f| f.gate != "CG-09"), "{:?}", rep.findings);

    // --query mode still discovers policy overrides from <repo>/.agy.toml.
    let q_opts = parse_triage_args(&[
        "--repo".into(),
        repo.to_string_lossy().into_owned(),
        "--query".into(),
        "usb".into(),
    ])
    .expect("q args");
    let q_rep = triage::analyze_repo(&q_opts, &tmp.path().join("missing_cfg"), &cfg).expect("q rep");
    assert_eq!(q_rep.push_on_commit, Some(false));
    assert!(q_rep.policy_overrides.iter().any(|p| p == ".agy.toml"));

    // Coarse route mcp_hint preserved through route_skills.
    let policy = discover_policy_overrides_full(&repo, &["sub/main.rs".into()], 0.5);
    assert_eq!(policy.push_on_commit, Some(false));
    let coarse_cfg = CoarseRoutesConfig {
        schema_version: 1,
        max_rules: None,
        routes: vec![CoarseRouteRule {
            id: "r_rs".into(),
            extensions: vec!["rs".into()],
            filenames: vec![],
            globs: vec![],
            skill: "rust-c-cpp-engineering".into(),
            mcp_hint: Some("serena".into()),
        }],
        query_routes: BTreeMap::new(),
    };
    let coarse = match_coarse_routes(&coarse_cfg, &["src/lib.rs".into()], None);
    let (routed, _) = route_skills(&[], &coarse, &["src/lib.rs".into()], None, 3);
    assert_eq!(routed[0].mcp_hint.as_deref(), Some("serena"));
}
