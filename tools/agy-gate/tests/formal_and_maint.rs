use agy_gate::dag_z3::{
    check_dag_with_options, evaluate_z3_output, expand_rust_use_targets, find_cycles, run_dag_cli,
};
use agy_gate::formal::{
    find_flag_echo_toggles, find_noop_buggy_cfgs, find_orphan_buggy_cfgs,
    find_umbrella_tla_toggles, find_unmutated_tla_toggles, find_unreferenced_tla_actions,
    normalize_bundle, parse_tlc_raw_trace, redact_string, run_collect_tlc_cli, win_to_wsl_path,
};
use agy_gate::plugin_maint::{
    append_log_row, audit_submodules, clean_tsv_cell, compute_crate_src_hash,
    find_anti_telegraph_lines, find_long_prose_lines, parse_gitmodules,
    plugin_sync_with_options, self_sync_crate,
};
use agy_gate::types::{ArchGatesConfig, ArchLayerSpec};
use std::process::Command;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
mod common;

use std::fs;

#[test]
fn dag_cycle_dfs_detects_unique_cycles_and_accepts_dag() {
    let mut dag = BTreeMap::new();
    dag.insert("a".to_string(), BTreeSet::from(["b".to_string()]));
    dag.insert("b".to_string(), BTreeSet::from(["c".to_string()]));
    assert!(find_cycles(&dag).is_empty());

    let mut cyclic = dag;
    cyclic.insert("c".to_string(), BTreeSet::from(["a".to_string()]));
    let cycles = find_cycles(&cyclic);
    assert_eq!(cycles.len(), 1);
    assert_eq!(cycles[0].first(), cycles[0].last());
    assert!(cycles[0].contains(&"a".to_string()));
    assert!(cycles[0].contains(&"b".to_string()));
    assert!(cycles[0].contains(&"c".to_string()));
}

#[test]
fn win_to_wsl_path_handles_drive_case_and_extended_prefix() {
    assert_eq!(win_to_wsl_path(r"R:\workSpace\A2DP"), "/mnt/r/workSpace/A2DP");
    assert_eq!(win_to_wsl_path("c:/Users/dev/spec.tla"), "/mnt/c/Users/dev/spec.tla");
    assert_eq!(win_to_wsl_path(r"\\?\D:\dir\file.smt2"), "/mnt/d/dir/file.smt2");
    assert_eq!(win_to_wsl_path("/tmp/already/posix"), "/tmp/already/posix");
}

#[test]
fn audit_report_redacts_windows_case_insensitive_and_file_urls() {
    let prefixes = vec![r"R:\SecretRoot\Proj".to_string()];
    let sample = r"See R:\SecretRoot\Proj\src\a.rs, r:/secretroot/proj/src/b.rs, file:///r:/SecretRoot/Proj/src/c.rs, file:///R:/secretroot/proj/src/d.rs";
    let got = redact_string(sample, &prefixes);
    assert_eq!(got, "See src\\a.rs, src/b.rs, src/c.rs, src/d.rs");
}

#[test]
fn audit_report_prefers_node_repo_and_handles_c_multiline_anchors() {
    let tmp = common::make_temp_dir("w1c-test", "multirepo");
    let repo_a = tmp.join("repoA");
    let repo_b = tmp.join("repoB");
    fs::create_dir_all(repo_a.join("src")).unwrap();
    fs::create_dir_all(repo_b.join("src")).unwrap();

    // Same relative path in both repos; repoB has the C multiline macro with comment.
    fs::write(
        repo_a.join("src/cfg.h"),
        "/* repoA */\nint wrong_symbol = 1;\n",
    )
    .unwrap();
    fs::write(
        repo_b.join("src/cfg.h"),
        "#define LIMIT_VAL(x) \\\n    /* guard */ ((x) + 1)\n",
    )
    .unwrap();

    let mut bundle = json!({
        "project": "MultiRepoTest",
        "layers": [{"id": "core", "name": "Core", "order": 1}],
        "nodes": [{
            "id": "n_b",
            "repo": "repoB",
            "layer": "core",
            "status": "verified",
            "smt_ids": ["S1"],
            "anchors": [
                {"file": "src/cfg.h:1..2#LIMIT_VAL(x) ((x) + 1)", "symbol": "LIMIT_VAL(x) ((x) + 1)"},
                {"file": "src/cfg.h:1#", "symbol": ""}
            ]
        }],
        "edges": [],
        "dag_violations": [],
        "assumptions": [{
            "id": "A1",
            "node_id": "n_b",
            "status": "backed",
            "evidence": "src/cfg.h:1,"
        }],
        "smt_proofs": [{
            "id": "S1",
            "name": "Bound",
            "status": "PROVED",
            "vacuity_checked": true,
            "sat_witness": "x=0",
            "nodes": ["n_b"],
            "anchors": ["src/cfg.h:1..2#LIMIT_VAL(x) ((x) + 1)"]
        }],
        "tla_models": []
    });

    let roots = vec![
        format!("repoA={}", repo_a.display()),
        format!("repoB={}", repo_b.display()),
    ];
    normalize_bundle(&mut bundle, &roots, true, &[]);

    let n_anchors = bundle["nodes"][0]["anchors"].as_array().unwrap();
    // First anchor matches repoB C multiline macro despite comment + continuation.
    assert!(n_anchors[0].get("status").is_none());
    // Second anchor has bare `#` empty fragment -> MUST be flagged as drift (fail-closed).
    assert_eq!(n_anchors[1]["status"], "drift");
    // Trailing comma in assumption evidence stripped cleanly and matched repoB.
    assert_eq!(bundle["assumptions"][0]["status"], "backed");
    // Exactly 1 drift issue (the bare `#` empty snippet).
    assert_eq!(bundle["computed"]["drift_count"], 1);
    assert_eq!(bundle["computed"]["abs_path_leaks"], 0);
    let _ = fs::remove_dir_all(tmp);
}

#[test]
fn collect_tlc_fails_closed_when_spec_missing() {
    let tmp = common::make_temp_dir("w1c-test", "collect-missing");
    let pos_log = tmp.join("pos.log");
    fs::write(
        &pos_log,
        "Model checking completed. No error has been found.\n10 states generated, 5 distinct states found\n",
    )
    .unwrap();

    let rc = run_collect_tlc_cli(&[
        "--model-id".to_string(),
        "Ghost".to_string(),
        "--spec".to_string(),
        tmp.join("does_not_exist.tla").to_string_lossy().into_owned(),
        "--positive-log".to_string(),
        pos_log.to_string_lossy().into_owned(),
    ]);
    assert_eq!(rc, 2);
    let _ = fs::remove_dir_all(tmp);
}

#[test]
fn tla_static_linter_catches_all_antipatterns() {
    let tmp = common::make_temp_dir("w1c-test", "tla-lint");
    let spec_path = tmp.join("Lease.tla");
    fs::write(tmp.join("Lease_BuggyOrphan.cfg"), "SPECIFICATION Spec\n").unwrap();
    assert_eq!(
        find_orphan_buggy_cfgs(&spec_path, &["Lease_Buggy1.cfg".to_string()]),
        vec!["Lease_BuggyOrphan.cfg".to_string()]
    );

    let spec = r#"---- MODULE Lease ----
CONSTANTS EnableGuard, BUG_Race
VARIABLES flag, x
Init == flag = FALSE /\ x = 0
ActA == /\ EnableGuard /\ x' = 1 /\ UNCHANGED flag
ActB == /\ EnableGuard /\ x' = 2 /\ UNCHANGED flag
Echo == /\ flag' = IF BUG_Race THEN TRUE ELSE FALSE /\ UNCHANGED x
DeadOp == /\ x' = 9 /\ UNCHANGED flag
Next == ActA \/ ActB \/ Echo
Spec == Init /\ [][Next]_<<flag, x>>
====
"#;
    let pos_cfg = "SPECIFICATION Spec\nCONSTANTS EnableGuard = TRUE BUG_Race = FALSE\n";
    let mut_cfg = "SPECIFICATION Spec\nCONSTANTS EnableGuard = FALSE BUG_Race = FALSE\n";
    let mut_cfg_noop = "SPECIFICATION Spec\nCONSTANTS\n  BUG_Race = FALSE\n  EnableGuard = TRUE\n";

    assert_eq!(find_unmutated_tla_toggles(spec, &[mut_cfg.to_string()]), vec!["BUG_Race"]);
    assert_eq!(find_flag_echo_toggles(spec), vec!["Echo:flag"]);
    let umb = find_umbrella_tla_toggles(spec, &[mut_cfg.to_string()]);
    assert_eq!(umb.len(), 1);
    assert!(umb[0].contains("EnableGuard"));
    assert_eq!(
        find_noop_buggy_cfgs(pos_cfg, &[("Noop.cfg".to_string(), mut_cfg_noop.to_string())]),
        vec!["Noop.cfg"]
    );
    assert_eq!(find_unreferenced_tla_actions(spec, pos_cfg), vec!["DeadOp"]);

    // Trace parser recognizes both invariant violation and temporal violation.
    let (v1, s1) = parse_tlc_raw_trace(
        "Error: Invariant NoLeak is violated.\nState 1: <Initial predicate>\n/\\ x = 0\nState 2: <ActA>\n/\\ x = 1\n",
    );
    assert_eq!(v1.as_deref(), Some("NoLeak"));
    assert_eq!(s1.len(), 2);

    let (v2, _) = parse_tlc_raw_trace("Error: Temporal properties were violated.\n");
    assert_eq!(v2.as_deref(), Some("TemporalProperty"));
    let _ = fs::remove_dir_all(tmp);
}

#[test]
fn log_tsv_escapes_formulas_and_locks_across_threads() {
    assert_eq!(clean_tsv_cell("=SUM(A1)"), "'=SUM(A1)");
    assert_eq!(clean_tsv_cell("  +1"), "'  +1");
    assert_eq!(clean_tsv_cell("-cmd"), "'-cmd");
    assert_eq!(clean_tsv_cell("@foo"), "'@foo");
    assert_eq!(clean_tsv_cell("|pipe"), "'|pipe");
    assert_eq!(clean_tsv_cell("a\tb\nc\rd"), "a b c d");

    let tmp = common::make_temp_dir("w1c-test", "log-lock");
    let log_file = tmp.join("decisions.tsv");
    std::thread::scope(|s| {
        for idx in 0..8 {
            let p = log_file.clone();
            s.spawn(move || {
                append_log_row(&p, "w1c", &format!("d{idx}"), "=why", "ev", "ok").unwrap();
            });
        }
    });
    let bytes = fs::read(&log_file).unwrap();
    assert!(!bytes.contains(&b'\r'), "log must be strict LF");
    let text = String::from_utf8(bytes).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 9, "1 header + 8 rows");
    assert_eq!(lines[0], "ts\tphase\tdecision\twhy\tevidence\tresult");
    for row in &lines[1..] {
        let cols: Vec<&str> = row.split('\t').collect();
        assert_eq!(cols.len(), 6);
        assert_eq!(cols[3], "'=why");
    }
    assert!(!tmp.join("decisions.tsv.lock").exists(), "lock file must be cleaned up");
    let _ = fs::remove_dir_all(tmp);
}

#[test]
fn plugin_audit_scans_coupling_spi_and_anti_telegraph_read_only() {
    let tmp = common::make_temp_dir("w1c-test", "audit");
    let gm = r#"[submodule "alpha"]
	path = alpha
	url = ../alpha.git
	branch = main
[submodule "beta"]
	path = beta
	url = ../beta.git
	branch = main
"#;
    assert_eq!(parse_gitmodules(gm).len(), 2);
    fs::write(tmp.join(".gitmodules"), gm).unwrap();
    fs::create_dir_all(tmp.join("alpha")).unwrap();
    fs::create_dir_all(tmp.join("beta")).unwrap();
    fs::write(
        tmp.join("alpha/README.md"),
        "- rule one; rule two; rule three; rule four; rule five\nSee beta and ../beta/foo\n",
    )
    .unwrap();
    fs::write(
        tmp.join("beta/agy_plugin.toml"),
        "name = \"beta\"\nmcp_domains = [\"a\", \"b\"]\n",
    )
    .unwrap();
    assert_eq!(
        find_anti_telegraph_lines("- a; b; c; d; e\n- `a; b; c; d; e` ok\n", 4).len(),
        1
    );

    let report = audit_submodules(&tmp).unwrap();
    assert_eq!(report.submodules_scanned, 2);
    assert_eq!(report.missing_spi_manifests, vec!["alpha".to_string()]);
    assert_eq!(report.anti_telegraph_hits.len(), 1);
    let alpha_items = &report.findings_by_submodule["alpha"];
    assert!(alpha_items.iter().any(|f| f.kind == "cross_plugin_ref" && f.target == "beta"));
    assert!(alpha_items.iter().any(|f| f.kind == "upward_parent_import"));
    let beta_items = &report.findings_by_submodule["beta"];
    assert!(beta_items.iter().any(|f| f.kind == "multi_domain_mcp"));
    let _ = fs::remove_dir_all(tmp);
}

#[test]
fn self_sync_hash_matches_build_rs_crlf_normalization() {
    let tmp = common::make_temp_dir("w1c-test", "hash");
    fs::create_dir_all(tmp.join("src")).unwrap();
    fs::write(tmp.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
    fs::write(tmp.join("build.rs"), "fn main() {}\n").unwrap();
    fs::write(tmp.join("src/lib.rs"), "pub fn a() {}\n").unwrap();
    let h_lf = compute_crate_src_hash(&tmp).unwrap();
    assert_eq!(h_lf.len(), 16);

    fs::write(tmp.join("src/lib.rs"), "pub fn a() {}\r\n").unwrap();
    let h_crlf = compute_crate_src_hash(&tmp).unwrap();
    assert_eq!(h_lf, h_crlf, "hash must ignore CR so Win/Linux match");
    let _ = fs::remove_dir_all(tmp);
}

#[test]
fn dag_handles_braced_use_cargo_deps_unlayered_and_zero_edges() {
    assert_eq!(
        expand_rust_use_targets("use crate::{domain::a, infra::{b, c as d}};"),
        vec!["crate::domain::a", "crate::infra::b", "crate::infra::c"]
    );
    assert_eq!(
        expand_rust_use_targets("use crate::foo::{self, bar};"),
        vec!["crate::foo", "crate::foo::bar"]
    );

    let tmp = common::make_temp_dir("s11c-test", "dag-ws");
    fs::create_dir_all(tmp.join("crates/core/src")).unwrap();
    fs::create_dir_all(tmp.join("crates/app/src")).unwrap();
    fs::write(
        tmp.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/core\", \"crates/app\"]\n",
    )
    .unwrap();
    fs::write(
        tmp.join("crates/core/Cargo.toml"),
        "[package]\nname = \"core-lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\napp-bin = { path = \"../app\" }\n",
    )
    .unwrap();
    fs::write(
        tmp.join("crates/core/src/lib.rs"),
        "use app_bin::run;\npub fn base() {}\n",
    )
    .unwrap();
    fs::write(
        tmp.join("crates/app/Cargo.toml"),
        "[package]\nname = \"app-bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        tmp.join("crates/app/src/lib.rs"),
        "use crate::{sub_a, sub_b};\npub fn run() {}\n",
    )
    .unwrap();
    fs::write(tmp.join("crates/app/src/sub_a.rs"), "pub fn a() {}\n").unwrap();
    fs::write(tmp.join("crates/app/src/sub_b.rs"), "pub fn b() {}\n").unwrap();
    fs::write(tmp.join("crates/app/src/orphan.rs"), "pub fn o() {}\n").unwrap();

    let cfg = ArchGatesConfig {
        layers: vec![
            ArchLayerSpec {
                name: "core".into(),
                rank: 0,
                globs: vec!["crates/core/**".into()],
                forbid_includes: vec![],
                forbid_idents: vec![],
                peer_isolation: false,
            },
            ArchLayerSpec {
                name: "app".into(),
                rank: 1,
                globs: vec!["crates/app/src/lib.rs".into(), "crates/app/src/sub_*.rs".into()],
                forbid_includes: vec![],
                forbid_idents: vec![],
                peer_isolation: false,
            },
        ],
        forbid_cycles: true,
    };
    let report = check_dag_with_options(&tmp, &tmp.join("arch_gates.toml"), &cfg, false).unwrap();
    assert!(report.edges_checked >= 4, "edges={}", report.edges_checked);
    assert!(report.violations.iter().any(|v| v.rule == "layer_rank" && v.from == "core" && v.to == "app"));
    assert!(report.violations.iter().any(|v| v.rule == "unlayered_file" && v.file.contains("orphan.rs")));

    let empty_tmp = common::make_temp_dir("s11c-test", "dag-empty");
    fs::create_dir_all(empty_tmp.join("formal")).unwrap();
    fs::write(
        empty_tmp.join("formal/arch_gates.toml"),
        "forbid_cycles = true\nallow_unlayered = true\n[[layers]]\nname = \"all\"\nrank = 0\nglobs = [\"**\"]\n",
    )
    .unwrap();
    let rc_fail = run_dag_cli(&["--repo".into(), empty_tmp.to_string_lossy().into_owned()]);
    assert_eq!(rc_fail, 2, "0 edges must fail closed without --allow-empty");
    let rc_ok = run_dag_cli(&[
        "--repo".into(),
        empty_tmp.to_string_lossy().into_owned(),
        "--allow-empty".into(),
    ]);
    assert_eq!(rc_ok, 0);
    let _ = fs::remove_dir_all(tmp);
    let _ = fs::remove_dir_all(empty_tmp);
}

#[test]
fn z3_output_allows_push_pop_non_vacuity_sat_and_rejects_bad_verdicts() {
    let smt = r#"
(declare-const x Int)
(assert (> x 0))
(push)(check-sat)(pop)
(assert (not (>= x 0)))
(check-sat)
"#;
    let (ok, verdict, detail) = evaluate_z3_output(smt, "sat\nunsat\n", "", true);
    assert!(ok, "unexpected failure: {verdict} {detail}");
    assert_eq!(verdict, "unsat");
    assert!(detail.contains("non-vacuity"));

    let (ok2, verdict2, _) = evaluate_z3_output(smt, "sat\nsat\n", "", true);
    assert!(!ok2);
    assert_eq!(verdict2, "sat");

    let (ok3, verdict3, _) = evaluate_z3_output(smt, "sat\nunknown\n", "", true);
    assert!(!ok3);
    assert_eq!(verdict3, "unknown");

    let sat_only = "(push)(check-sat); @expect-sat\n(pop)\n";
    let (ok4, _, _) = evaluate_z3_output(sat_only, "sat\n", "", true);
    assert!(!ok4, "sat-only file with no proof unsat must fail closed");

    let misleading_comment = "(declare-const x Int)\n(assert (> x 0))\n(check-sat) ; verify not satisfiable\n(check-sat)\n";
    let (ok5, verdict5, _) = evaluate_z3_output(misleading_comment, "sat\nunsat\n", "", true);
    assert!(!ok5, "comment mentioning 'satisfiable' must not excuse sat counterexample");
    assert_eq!(verdict5, "sat");

    let misleading_echo = "(declare-const x Int)\n(echo \"safety saturation\")\n(check-sat)\n(check-sat)\n";
    let (ok6, verdict6, _) = evaluate_z3_output(misleading_echo, "sat\nunsat\n", "", true);
    assert!(!ok6, "echo mentioning 'saturation' must not excuse sat counterexample");
    assert_eq!(verdict6, "sat");

    let multi_push = "(push 2)\n(check-sat)\n(pop 2)\n(check-sat)\n";
    let (ok7, verdict7, _) = evaluate_z3_output(multi_push, "sat\nunsat\n", "", true);
    assert!(ok7, "push 2 / pop 2 non-vacuity block should allow sat: {verdict7}");
    assert_eq!(verdict7, "unsat");
}

#[test]
fn self_sync_preserves_src_hash_when_build_fails() {
    let tmp = common::make_temp_dir("s11c-test", "self-sync-fail");
    let crate_dir = tmp.join("tools/agy-gate");
    let cache_dir = tmp.join("cache");
    fs::create_dir_all(crate_dir.join("src")).unwrap();
    fs::write(
        crate_dir.join("Cargo.toml"),
        "[package]\nname = \"broken-crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(crate_dir.join("Cargo.lock"), "version = 3\n").unwrap();
    fs::write(crate_dir.join("build.rs"), "fn main() {}\n").unwrap();
    fs::write(crate_dir.join("src/lib.rs"), "compile_error!(\"boom\");\n").unwrap();
    fs::write(crate_dir.join(".src_hash"), "deadbeefcafebabe\n").unwrap();

    let rc = self_sync_crate(&tmp, &cache_dir, true, false);
    assert_ne!(rc, 0, "broken cargo build must fail");
    let after = fs::read_to_string(crate_dir.join(".src_hash")).unwrap();
    assert_eq!(after.trim(), "deadbeefcafebabe", ".src_hash must stay intact on failed build");

    let rc_gc = self_sync_crate(&tmp, &cache_dir, false, true);
    assert_eq!(rc_gc, 0, "--gc-only must succeed even on empty cache");
    let _ = fs::remove_dir_all(tmp);
}

#[test]
fn plugin_sync_defaults_read_only_and_supports_install_hooks() {
    let tmp = common::make_temp_dir("s11c-test", "plugin-sync");
    let run_git = |dir: &std::path::Path, args: &[&str]| {
        let out = Command::new("git").arg("-C").arg(dir).args(args).output().unwrap();
        assert!(out.status.success(), "git {:?} failed: {}", args, String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    run_git(&tmp, &["init", "-b", "main"]);
    let sub = tmp.join("submod");
    fs::create_dir_all(&sub).unwrap();
    run_git(&sub, &["init", "-b", "dev"]);
    run_git(&sub, &["config", "user.email", "t@example.invalid"]);
    run_git(&sub, &["config", "user.name", "Test"]);
    fs::write(sub.join("README.md"), "# sub\n").unwrap();
    run_git(&sub, &["add", "README.md"]);
    run_git(&sub, &["commit", "-m", "init"]);
    let head = run_git(&sub, &["rev-parse", "HEAD"]);
    run_git(&sub, &["update-ref", "refs/remotes/origin/dev", &head]);

    fs::write(
        tmp.join(".gitmodules"),
        "[submodule \"submod\"]\n\tpath = submod\n\turl = ../submod.git\n\tbranch = dev\n",
    )
    .unwrap();
    assert_eq!(plugin_sync_with_options(&tmp, false, true), 0);
    assert_eq!(run_git(&tmp, &["config", "core.hooksPath"]), ".githooks");
    assert_eq!(run_git(&sub, &["config", "core.hooksPath"]), ".githooks");

    // Default read-only check fails because superproject has no gitlink matching submod HEAD yet.
    assert_eq!(plugin_sync_with_options(&tmp, true, false), 2);
    let _ = fs::remove_dir_all(tmp);
}

#[test]
fn plugin_audit_uses_depth_aware_escapes_sibling_skills_and_tracked_mcp() {
    let tmp = common::make_temp_dir("s11c-test", "audit-depth");
    let gm = "[submodule \"alpha\"]\n\tpath = alpha\n\turl = ../alpha.git\n[submodule \"beta\"]\n\tpath = beta\n\turl = ../beta.git\n";
    fs::write(tmp.join(".gitmodules"), gm).unwrap();
    fs::create_dir_all(tmp.join("alpha/scripts")).unwrap();
    fs::create_dir_all(tmp.join("alpha/skills/my-skill")).unwrap();
    fs::create_dir_all(tmp.join("alpha/.githooks")).unwrap();
    fs::create_dir_all(tmp.join("beta/skills/beta-only-skill")).unwrap();
    fs::write(tmp.join("beta/skills/beta-only-skill/SKILL.md"), "---\nname: beta-only-skill\ndescription: x\n---\n").unwrap();

    // Escaping references must trigger; intra-plugin parent.parent and depth-2 ../ must not.
    fs::write(
        tmp.join("alpha/scripts/bad1.py"),
        "SHARED = REPO_ROOT.parent / \"scripts\"\n",
    )
    .unwrap();
    fs::write(
        tmp.join("alpha/scripts/bad2.py"),
        "REF = \"../scripts/_plugin_verifier.py\"\n",
    )
    .unwrap();
    fs::write(
        tmp.join("alpha/scripts/good.py"),
        "ROOT = Path(__file__).resolve().parent.parent\n",
    )
    .unwrap();
    fs::write(
        tmp.join("alpha/skills/my-skill/SKILL.md"),
        "See ../systems-architecture and beta-only-skill\n",
    )
    .unwrap();
    fs::write(tmp.join("alpha/.githooks/pre-commit"), "#!/bin/sh\necho beta-only-skill\n").unwrap();
    fs::write(
        tmp.join("beta/kb_providers.json"),
        "{\"providers\":[{\"id\":\"p1\",\"sources\":[{\"kind\":\"mcp_tool\",\"plugin\":\"d1\"},{\"kind\":\"mcp_repo\",\"plugin\":\"d2\"}]}]}\n",
    )
    .unwrap();
    // Gitignored mcp_config.json alone must NOT drive multi_domain_mcp.
    fs::write(
        tmp.join("alpha/mcp_config.json"),
        "{\"mcpServers\":{\"s1\":{},\"s2\":{}}}\n",
    )
    .unwrap();

    let report = audit_submodules(&tmp).unwrap();
    let alpha = &report.findings_by_submodule["alpha"];
    let escapes: Vec<_> = alpha.iter().filter(|f| f.kind == "upward_parent_import").collect();
    assert!(escapes.iter().any(|f| f.file == "scripts/bad1.py"), "escapes={escapes:?}");
    assert!(escapes.iter().any(|f| f.file == "scripts/bad2.py"), "escapes={escapes:?}");
    assert!(!escapes.iter().any(|f| f.file == "scripts/good.py"), "false positive: {escapes:?}");
    assert!(!escapes.iter().any(|f| f.file == "skills/my-skill/SKILL.md"), "false positive: {escapes:?}");
    assert!(alpha.iter().any(|f| f.kind == "cross_plugin_ref" && f.target == "beta:beta-only-skill"));
    assert!(alpha.iter().any(|f| f.file == ".githooks/pre-commit" && f.kind == "cross_plugin_ref"));
    assert!(!alpha.iter().any(|f| f.kind == "multi_domain_mcp"), "gitignored mcp_config.json must be ignored");
    assert!(report.findings_by_submodule["beta"].iter().any(|f| f.kind == "multi_domain_mcp" && f.file == "kb_providers.json"));
    let _ = fs::remove_dir_all(tmp);
}

#[test]
fn wrapped_multiline_bullet_anti_telegraph_and_long_prose_check() {
    let md = "- first clause; second clause;\n  third clause / fourth clause;\n  fifth clause\n- ok path/to/file.rs and another/file.rs\n";
    let hits = find_anti_telegraph_lines(md, 4);
    assert_eq!(hits.len(), 1, "hits={hits:?}");
    assert_eq!(hits[0].0, 1);

    let code_enum = "- `git add`/`commit`/`stash`/`checkout` and `u16` / `u32` / `u64` / `i64` ok\n- first; second; third; fourth / fifth\n";
    let code_hits = find_anti_telegraph_lines(code_enum, 4);
    assert_eq!(code_hits.len(), 1, "code_hits={code_hits:?}");
    assert_eq!(code_hits[0].0, 2);

    let long_prose = format!("---\nname: x\ndescription: {}\n---\n{}\n", "d".repeat(400), "w".repeat(380));
    let long_hits = find_long_prose_lines(&long_prose, 360);
    assert_eq!(long_hits.len(), 1);
    assert_eq!(long_hits[0].0, 5);

    let url_md = format!("See https://example.com/{} ok\n", "a".repeat(400));
    assert!(find_long_prose_lines(&url_md, 360).is_empty());
}

#[test]
fn redact_string_handles_url_encoded_drive_colons() {
    let prefixes = vec![r"R:\SecretRoot\Proj".to_string()];
    let sample = "file:///r%3A/SecretRoot/Proj/src/a.rs and R%3a%5CSecretRoot%5CProj%5Csrc%5Cb.rs";
    let got = redact_string(sample, &prefixes);
    assert_eq!(got, "src/a.rs and src%5Cb.rs");
}

#[test]
fn normalize_bundle_flags_noop_buggy_and_unused_actions() {
    let mut bundle = json!({
        "project": "LintFidelityTest",
        "layers": [{"id": "core", "name": "Core", "order": 1}],
        "nodes": [],
        "edges": [],
        "dag_violations": [],
        "assumptions": [],
        "smt_proofs": [],
        "tla_models": [{
            "id": "M1",
            "status": "PASS",
            "distinct_states": 5,
            "coverage_checked": true,
            "invariants": ["TypeOK", "Safety"],
            "noop_buggy_cfgs": ["M1_BuggyNoop.cfg"],
            "unused_actions": ["DeadAct"],
            "mutations": []
        }]
    });
    normalize_bundle(&mut bundle, &[], true, &[]);
    let gaps = bundle["computed"]["fidelity_gap_details"].as_array().unwrap();
    assert!(gaps.iter().any(|g| g.as_str().unwrap_or("").contains("no-op _Buggy")));
    assert!(gaps.iter().any(|g| g.as_str().unwrap_or("").contains("DeadAct")));
    assert_eq!(bundle["computed"]["gate_passed"], false);
}
