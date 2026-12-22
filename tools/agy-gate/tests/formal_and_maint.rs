use agy_gate::dag_z3::find_cycles;
use agy_gate::formal::{
    find_flag_echo_toggles, find_noop_buggy_cfgs, find_orphan_buggy_cfgs,
    find_umbrella_tla_toggles, find_unmutated_tla_toggles, find_unreferenced_tla_actions,
    normalize_bundle, parse_tlc_raw_trace, redact_string, run_collect_tlc_cli, win_to_wsl_path,
};
use agy_gate::plugin_maint::{
    append_log_row, audit_submodules, clean_tsv_cell, compute_crate_src_hash,
    find_anti_telegraph_lines, parse_gitmodules,
};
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
