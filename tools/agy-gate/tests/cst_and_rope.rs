use agy_gate::cst::{
    analyze_cognitive, build_focal_slice, compile_scm_query, detect_cg02_duplicates,
    extract_constant_value, is_duplicate_symbol_pair, is_sibling_backend_peer, parse_shell_clauses,
    parse_source, parse_source_with_config, QueryPack,
};
use agy_gate::graph_rope::{
    build_rope_context, detect_appeasements, detect_formal_contract_weakening,
    detect_shallow_split_appeasement, detect_shallow_split_appeasement_with_arity,
    discover_ancestor_configs, find_coupled_field_peers, find_lifecycle_pairs,
    match_weighted_routes,
};
use agy_gate::types::{AppeasementKind, Lang, ModelTier, SymbolScope, TriageThresholds};
use std::collections::BTreeSet;
use std::fs;
mod common;

use std::path::PathBuf;

#[test]
fn c_function_pointer_arity_and_void_param() {
    let src = r#"
void register_cb(void (*cb)(int a, int b, int c, int d)) {
    cb(1, 2, 3, 4);
}

int zero_arg_fn(void) {
    return 0;
}

int eight_arg_fn(int a, int b, int c, int d, int e, int f, int g, int h) {
    return a + b + c + d + e + f + g + h;
}
"#;
    let parsed = parse_source("src/cb.c", Lang::C, src);
    assert!(!parsed.has_parse_error, "unexpected parse error in C source");

    let reg = parsed
        .callables
        .iter()
        .find(|c| c.name == "register_cb")
        .unwrap();
    assert_eq!(reg.param_count, 1, "function pointer must count as 1 param");

    let zero = parsed
        .callables
        .iter()
        .find(|c| c.name == "zero_arg_fn")
        .unwrap();
    assert_eq!(zero.param_count, 0, "(void) must count as 0 params");

    let eight = parsed
        .callables
        .iter()
        .find(|c| c.name == "eight_arg_fn")
        .unwrap();
    assert_eq!(eight.param_count, 8);
}

#[test]
fn c_multiline_pointer_return_and_attr_macros() {
    let src = r#"
#define IRAM_ATTR __attribute__((section(".iram1")))
#define SECTION(x) __attribute__((section(x)))

IRAM_ATTR wdap_slot_t *
wdap_acquire_slot(int idx, int mode) {
    return (wdap_slot_t *)0;
}

SECTION(".iram1")
static wdap_slot_t *
wdap_find_slot(int id) {
    return (wdap_slot_t *)0;
}

__attribute__((always_inline)) inline int
wdap_fast_ok(int x) {
    return x;
}
"#;
    let parsed = parse_source("src/slots.c", Lang::C, src);
    let acq = parsed
        .callables
        .iter()
        .find(|c| c.name == "wdap_acquire_slot")
        .expect("wdap_acquire_slot must be extracted");
    assert_eq!(acq.param_count, 2);

    let find = parsed
        .callables
        .iter()
        .find(|c| c.name == "wdap_find_slot")
        .expect("wdap_find_slot must be extracted");
    assert_eq!(find.param_count, 1);
    assert!(find.is_static);

    let fast = parsed
        .callables
        .iter()
        .find(|c| c.name == "wdap_fast_ok")
        .expect("wdap_fast_ok must be extracted");
    assert!(fast.is_inline);
}

#[test]
fn c_header_static_inline_fallback_and_struct_tag_no_cg02() {
    let hdr = r#"
#ifndef MY_OSAL_H
#define MY_OSAL_H

#ifdef HAS_PLATFORM_PORT
int osal_sync_wait(int ms);
#else
static inline int osal_sync_wait(int ms) {
    return ms;
}
#endif

struct sensor_state {
    int raw;
};

#endif
"#;
    let impl_c = r#"
int osal_sync_wait(int ms) {
    return ms + 1;
}

int sensor_state(int x) {
    return x;
}
"#;
    let ph = parse_source("include/my_osal.h", Lang::C, hdr);
    let pc = parse_source("src/my_osal.c", Lang::C, impl_c);

    let hdr_fn = ph
        .callables
        .iter()
        .find(|c| c.name == "osal_sync_wait")
        .unwrap();
    assert_eq!(hdr_fn.scope, SymbolScope::HeaderStaticInlineFallback);
    assert!(hdr_fn.in_conditional_else);
    assert!(hdr_fn.is_static && hdr_fn.is_inline);

    let tag = ph.types.iter().find(|t| t.name == "sensor_state").unwrap();
    assert_eq!(tag.scope, SymbolScope::CTag);

    let dups = detect_cg02_duplicates(&[ph, pc], &[]);
    assert!(
        dups.is_empty(),
        "header fallback and struct tag must not collide in CG-02: {dups:?}"
    );
}

#[test]
fn c_static_functions_different_tus_no_cg02() {
    let a = parse_source(
        "src/mod_a.c",
        Lang::C,
        "static int helper_reset_state(int x) { return x; }",
    );
    let b = parse_source(
        "src/mod_b.c",
        Lang::C,
        "static int helper_reset_state(int x) { return x + 1; }",
    );
    let c = parse_source(
        "src/mod_c.c",
        Lang::C,
        "int global_reset_state(int x) { return x; }",
    );
    let d = parse_source(
        "src/mod_d.c",
        Lang::C,
        "int global_reset_state(int x) { return x + 1; }",
    );
    assert!(detect_cg02_duplicates(&[a, b], &[]).is_empty());
    let dups = detect_cg02_duplicates(&[c, d], &[]);
    assert_eq!(dups.len(), 1);
    assert_eq!(dups[0].0, "global_reset_state");
}

#[test]
fn c_cg09_void_cast_and_cg07_dirty_precision() {
    let src = r#"
#include <stdatomic.h>
#include <stdbool.h>

struct ctx {
    atomic_bool frame_dirty;
    bool clear_select1_if_dirty;
    bool dirty;
};

int do_work(int unused_param, bool clear_select1_if_dirty) {
    (void)unused_param;
    (void)clear_select1_if_dirty;
    bool was_dirty = false;
    (void)helper_call();
    struct ctx c;
    c.dirty = false;
    clear_dirty();
    return was_dirty ? 1 : 0;
}
"#;
    let parsed = parse_source("src/flags.c", Lang::C, src);

    assert_eq!(
        parsed.error_swallows.len(),
        1,
        "only (void)helper_call() should flag CG-09: {:?}",
        parsed.error_swallows
    );
    assert!(parsed.error_swallows[0].1.contains("helper_call"));

    let dirty_lines: Vec<&str> = parsed
        .cg07_dirty_hits
        .iter()
        .map(|(_, s)| s.as_str())
        .collect();
    assert!(
        dirty_lines.iter().any(|s| s.contains("frame_dirty")),
        "expected atomic_bool frame_dirty hit: {dirty_lines:?}"
    );
    assert!(
        dirty_lines.iter().any(|s| s.contains("c.dirty = false")),
        "expected c.dirty = false hit: {dirty_lines:?}"
    );
    assert!(
        dirty_lines.iter().any(|s| s.contains("clear_dirty()")),
        "expected clear_dirty() hit: {dirty_lines:?}"
    );
    assert!(
        !dirty_lines
            .iter()
            .any(|s| s.contains("clear_select1_if_dirty") || s.contains("was_dirty")),
        "must not flag option fields or rollback snapshots: {dirty_lines:?}"
    );
}

#[test]
fn c_guards_include_guard_and_compiler_cap() {
    let hdr = r#"
#ifndef FOO_BAR_H
#define FOO_BAR_H

#if defined(__GNUC__) || defined(__clang__)
#define FOO_INLINE static inline
#else
#define FOO_INLINE static
#endif

#if FEATURE_X
int feature_x_fn(void);
#endif

#ifdef __cplusplus
extern "C" {
#endif

#endif
"#;
    let parsed = parse_source("include/foo_bar.h", Lang::C, hdr);

    assert!(
        parsed.guards.iter().any(|g| g.raw_text.contains("FOO_BAR_H")),
        "missing FOO_BAR_H guard; has_error={} guards={:?}",
        parsed.has_parse_error,
        parsed.guards
    );
    let inc = parsed
        .guards
        .iter()
        .find(|g| g.raw_text.contains("FOO_BAR_H"))
        .unwrap();
    assert!(inc.is_header_include_guard);
    assert!(!inc.is_compiler_capability_only);

    let gcc = parsed
        .guards
        .iter()
        .find(|g| g.raw_text.contains("__GNUC__"))
        .unwrap();
    assert!(!gcc.is_header_include_guard);
    assert!(gcc.is_compiler_capability_only);

    let feat = parsed
        .guards
        .iter()
        .find(|g| g.raw_text.contains("FEATURE_X"))
        .unwrap();
    assert!(!feat.is_header_include_guard);
    assert!(!feat.is_compiler_capability_only);

    let cplus = parsed
        .guards
        .iter()
        .find(|g| g.raw_text.contains("__cplusplus"))
        .unwrap();
    assert!(
        cplus.is_compiler_capability_only,
        "standard #ifdef __cplusplus extern \"C\" header wrapper is a benign compiler/language guard"
    );
}

#[test]
fn c_misc_checks_cg06_cg10_cg11_cg13_and_lint_gags() {
    let src = r#"
#pragma GCC diagnostic ignored "-Wunused-parameter"
// NOLINTNEXTLINE
void task_entry(void *arg) {
    void *p = malloc(64);
    time(NULL);
    xQueueReceive(q, p, pdMS_TO_TICKS(50));
    vTaskDelete(other_handle);
    vTaskDelete(NULL);
    xTaskCreate(task_entry, "t", 2048, NULL, 1, NULL);
}
"#;
    let parsed = parse_source("src/rtos.c", Lang::C, src);
    assert_eq!(parsed.lint_gags.len(), 2);
    assert_eq!(parsed.cg10_alloc_hits.len(), 1);
    assert_eq!(parsed.cg10_spawn_hits.len(), 1);
    assert_eq!(parsed.cg11_wall_clock_hits.len(), 1);
    assert_eq!(parsed.cg13_short_timeout_hits.len(), 1);
    assert_eq!(parsed.cg06_abort_hits.len(), 1);
}

#[test]
fn rust_cfg_unmasked_impl_scopes_and_thin_delegation() {
    let src = r#"
#[cfg(feature = "direct-diagnostics")]
pub fn diag_only_hook() {}

struct Alpha {
    inner: Beta,
    pub(super) a: u32,
    pub(super) b: u32,
    pub(super) c: u32,
    pub(super) d: u32,
    pub(super) e: u32,
    pub(in crate::sub) f: u32,
}

struct Beta;

impl Alpha {
    fn reset_all(&mut self, count: u32) {
        self.inner.reset_all(count)
    }
    fn reset_offset(&mut self, count: u32) {
        self.inner.reset_all(count + 1)
    }
}

impl Beta {
    fn reset_all(&mut self, count: u32) {
        let _ = count;
    }
}

extern "C" {
    fn extern_symbol_fn(x: i32);
}

#[allow(clippy::too_many_arguments)]
fn big_arity(a: i32, b: i32, c: i32, d: i32, e: i32, f: i32, g: i32, h: i32) -> i32 {
    a + b + c + d + e + f + g + h
}

#[cfg(test)]
mod tests {
    #[test]
    fn sample_check() {
        assert_eq!(1 + 1, 2);
    }
}
"#;
    let parsed = parse_source("src/lib.rs", Lang::Rust, src);
    assert!(!parsed.has_parse_error);

    let cfg = parsed
        .guards
        .iter()
        .find(|g| g.raw_text.contains("direct-diagnostics"))
        .expect("cfg attribute must keep unmasked feature string");
    assert!(!cfg.is_compiler_capability_only);

    let reset_a = parsed
        .callables
        .iter()
        .find(|c| c.name == "reset_all" && c.owner_type.as_deref() == Some("Alpha"))
        .unwrap();
    assert_eq!(reset_a.scope, SymbolScope::InherentMethod);
    assert!(
        reset_a.is_thin_field_delegation,
        "self.inner.reset_all(count) must be thin field delegation"
    );

    let reset_off = parsed
        .callables
        .iter()
        .find(|c| c.name == "reset_offset")
        .unwrap();
    assert!(
        !reset_off.is_thin_field_delegation,
        "self.inner.reset_all(count + 1) has binary expr, must NOT be thin delegation"
    );

    let ext = parsed
        .callables
        .iter()
        .find(|c| c.name == "extern_symbol_fn")
        .unwrap();
    assert_eq!(ext.scope, SymbolScope::ForeignExtern);

    let dups = detect_cg02_duplicates(std::slice::from_ref(&parsed), &[]);
    assert!(
        dups.is_empty(),
        "inherent impl Alpha/Beta methods must not collide in CG-02: {dups:?}"
    );

    let cog = analyze_cognitive(&parsed, &TriageThresholds::default());
    assert_eq!(
        cog.high_arity_callables.len(),
        1,
        "high-arity callable must be deduplicated ONCE even with both >=8 params and #[allow(too_many_arguments)]"
    );
    assert_eq!(cog.high_arity_callables[0].0, "big_arity");
    assert_eq!(cog.scattered_types.len(), 1);
    assert_eq!(cog.scattered_types[0].0, "Alpha");
    assert_eq!(cog.scattered_types[0].2, 6);
    assert_eq!(parsed.test_fn_count, 1);
    assert_eq!(parsed.assertion_count, 1);
}

#[test]
fn python_dunders_and_cross_language_no_cg02() {
    let py_a = r#"
import time

class WorkerA:
    def __init__(self, x):
        self.val = x

def shared_pipeline(a, b):
    try:
        time.sleep(0.1)
    except Exception:
        pass
"#;
    let py_b = r#"
class WorkerB:
    def __init__(self, y):
        self.val = y

def test_basic():
    assert True
"#;
    let rs = r#"
pub fn shared_pipeline(a: i32, b: i32) -> i32 {
    a + b
}
"#;
    let pa = parse_source("py/a.py", Lang::Python, py_a);
    let pb = parse_source("py/b.py", Lang::Python, py_b);
    let pr = parse_source("src/pipe.rs", Lang::Rust, rs);

    let init_a = pa.callables.iter().find(|c| c.name == "__init__").unwrap();
    assert_eq!(init_a.scope, SymbolScope::ClassMethod);
    assert_eq!(init_a.param_count, 1, "self must be excluded");
    assert_eq!(pa.error_swallows.len(), 1);
    assert_eq!(pa.cg18_sleep_hits.len(), 1);
    assert_eq!(pb.test_fn_count, 1);
    assert_eq!(pb.assertion_count, 1);

    let dups = detect_cg02_duplicates(&[pa, pb, pr], &[]);
    assert!(
        dups.is_empty(),
        "dunders and cross-language .py/.rs must never collide: {dups:?}"
    );
}

#[test]
fn sibling_backend_dirs_and_osal_headers() {
    assert!(is_sibling_backend_peer(
        "src/os/win/mutex.c",
        "src/os/linux/mutex.c"
    ));
    assert!(is_sibling_backend_peer(
        "pal/freertos/timer.c",
        "pal/zephyr/timer.c"
    ));
    assert!(is_sibling_backend_peer(
        "include/wdap_osal_posix.h",
        "include/wdap_osal_win32.h"
    ));
    assert!(is_sibling_backend_peer(
        "bsp/board_x/pinmux.c",
        "bsp/board_y/pinmux.c"
    ));
    assert!(!is_sibling_backend_peer(
        "src/core/parser.c",
        "src/net/parser.c"
    ));
    assert!(!is_sibling_backend_peer(
        "src/os/linux/mutex.c",
        "src/os/linux/mutex.c"
    ));

    let w = parse_source(
        "pal/win/transport.c",
        Lang::C,
        "int transport_open(int fd) { return fd; }",
    );
    let l = parse_source(
        "pal/linux/transport.c",
        Lang::C,
        "int transport_open(int fd) { return fd; }",
    );
    assert!(detect_cg02_duplicates(&[w, l], &[]).is_empty());
}

#[test]
fn cognitive_nesting_state_islands_and_focal_slice() {
    let src = r#"
struct Session {
    token: u64,
    active: bool,
}

impl Session {
    fn acquire_session(&mut self, a: bool, b: bool, c: bool, d: bool, e: bool) {
        if a {
            if b {
                if c {
                    if d {
                        if e {
                            self.active = true;
                        }
                    }
                }
            }
        }
    }

    fn release_session(&mut self) {
        self.active = false;
        self.token = 0;
    }
}
"#;
    let parsed = parse_source("src/session.rs", Lang::Rust, src);
    let cog = analyze_cognitive(&parsed, &TriageThresholds::default());
    assert_eq!(cog.overloaded_callables.len(), 1);
    assert_eq!(cog.overloaded_callables[0].0, "acquire_session");
    assert_eq!(cog.overloaded_callables[0].2, 5);
    assert_eq!(cog.state_islands.len(), 1);
    assert_eq!(cog.state_islands[0].types, vec!["Session"]);
    assert!(cog.state_islands[0]
        .callables
        .contains(&"acquire_session".to_string()));
    assert!(cog.state_islands[0]
        .callables
        .contains(&"release_session".to_string()));

    let slice = build_focal_slice(
        &PathBuf::from("."),
        "src/session.rs",
        "acquire_session",
        ModelTier::Lite,
        &parsed,
        src,
    )
    .unwrap();
    assert!(slice.content.contains("struct Session"));
    assert!(slice.content.contains("fn acquire_session"));
    assert!(
        slice
            .related_locations
            .iter()
            .any(|l| l.contains("release_session")),
        "expected lifecycle counterpart and field peer: {:?}",
        slice.related_locations
    );
}

#[test]
fn constant_extraction_and_scm_query() {
    let rs = "pub const MAX_SLOTS: usize = (1 << 4) + 8;\npub const MASK: u32 = 0x1_00u32;\n";
    assert_eq!(
        extract_constant_value(Lang::Rust, rs, "MAX_SLOTS", None).unwrap(),
        Some((1, 24))
    );
    assert_eq!(
        extract_constant_value(Lang::Rust, rs, "MASK", None).unwrap(),
        Some((2, 256))
    );

    let c = r#"
#ifdef MODE_FAST
#define RING_CAP (1UL << 10) /* 1 KiB */
#else
#define RING_CAP 256U
#endif
"#;
    assert_eq!(
        extract_constant_value(Lang::C, c, "RING_CAP", Some("MODE_FAST")).unwrap(),
        Some((3, 1024))
    );
    assert_eq!(
        extract_constant_value(Lang::C, c, "RING_CAP", Some("#else")).unwrap(),
        Some((5, 256))
    );

    assert!(compile_scm_query(Lang::Rust, "(function_item name: (identifier) @n)").is_ok());
    let err = compile_scm_query(Lang::Rust, "(not_a_real_node @x)").unwrap_err();
    assert!(
        err.contains("tree-sitter query error") && err.contains("NodeType"),
        "unexpected query error: {err}"
    );
}

#[test]
fn appeasement_deltas_all_four_kinds() {
    // 1. LintGag + 2. ErrorSwallow
    let bef_rs = "fn work() -> Result<(), ()> { Ok(()) }\n";
    let aft_rs = "#[allow(dead_code)]\nfn work() -> Result<(), ()> { let _ = work(); Ok(()) }\n";
    let bp = parse_source("src/work.rs", Lang::Rust, bef_rs);
    let ap = parse_source("src/work.rs", Lang::Rust, aft_rs);
    let d1 = detect_appeasements(Some(&bp), &ap, Some(bef_rs), aft_rs);
    assert!(d1.iter().any(|d| d.kind == AppeasementKind::LintGag));
    assert!(
        d1.iter().any(|d| d.kind == AppeasementKind::ErrorSwallow),
        "missing ErrorSwallow; d1={d1:?} ap_swallows={:?} bp_swallows={:?}",
        ap.error_swallows,
        bp.error_swallows
    );

    // 3. AssertionWeakening (Rust + TLA+ + SMT2)
    let bef_t = "#[test]\nfn t1() { assert_eq!(1, 1); }\n";
    let aft_t = "#[test]\nfn t1() { assert!(Ok::<(), ()>(()).is_ok()); }\n";
    let btp = parse_source("tests/t1.rs", Lang::Rust, bef_t);
    let atp = parse_source("tests/t1.rs", Lang::Rust, aft_t);
    let d2 = detect_appeasements(Some(&btp), &atp, Some(bef_t), aft_t);
    assert!(d2.iter().any(|d| d.kind == AppeasementKind::AssertionWeakening));

    let tla_bef = "INVARIANT SafetyA\nINVARIANT SafetyB\n";
    let tla_aft = "INVARIANT SafetyA\n";
    let tla_dummy = parse_source("spec/proto.tla", Lang::Bash, "");
    let d_tla = detect_appeasements(None, &tla_dummy, Some(tla_bef), tla_aft);
    assert!(d_tla.iter().any(|d| d.kind == AppeasementKind::AssertionWeakening));

    let smt_dummy = parse_source("spec/bound.smt2", Lang::Bash, "");
    let d_smt = detect_appeasements(
        None,
        &smt_dummy,
        Some("(assert (> x 0))\n(assert (< x 8))\n"),
        "(assert (> x 0))\n",
    );
    assert!(d_smt.iter().any(|d| d.kind == AppeasementKind::AssertionWeakening));

    // 4. ShallowSplit
    let sib_bef = parse_source("src/a.rs", Lang::Rust, "struct S { x: u32 }\n");
    let sib_aft = parse_source(
        "src/a.rs",
        Lang::Rust,
        "struct S { pub(super) x: u32 }\n",
    );
    let d4 = detect_shallow_split_appeasement(
        &["src/a_part2.rs".to_string()],
        &[sib_bef],
        &[sib_aft],
    );
    assert!(d4.iter().any(|d| d.kind == AppeasementKind::ShallowSplit));
}

#[test]
fn shell_clauses_powershell_and_scriptblock() {
    let c1 = parse_shell_clauses(r#"pwsh -Command "cd host; git commit -m ok""#);
    assert_eq!(
        c1,
        vec![
            "\0AGY_SUBSHELL_BEGIN",
            "cd host",
            "git commit -m ok",
            "\0AGY_SUBSHELL_END"
        ]
    );

    let c2 = parse_shell_clauses("& { cd terminal; git commit }");
    assert_eq!(c2, vec!["cd terminal", "git commit"]);

    let c3 = parse_shell_clauses(r#"bash -c "cd sub && echo 'a; b' | cat""#);
    assert_eq!(c3, vec!["cd sub", "echo 'a; b'", "cat"]);

    let c4 = parse_shell_clauses(r#"cmd /c "cd pkg && git status""#);
    assert_eq!(c4, vec!["cd pkg", "git status"]);
}

#[test]
fn rope_lifecycle_coupled_peers_and_gamma_decay() {
    let root = common::make_temp_dir("w1a", "rope");
    let sub_a = root.join("sub").join("deep");
    fs::create_dir_all(&sub_a).unwrap();

    fs::write(
        root.join(".agy.toml"),
        r#"
[[routes]]
paths = ["**/*.rs"]
skills = ["root-skill"]
local_docs = ["docs/root.md"]
"#,
    )
    .unwrap();
    fs::write(
        root.join("sub").join(".agy.toml"),
        r#"
[[routes]]
paths = ["**/*.rs"]
skills = ["mid-skill"]
local_docs = ["docs/mid.md"]
"#,
    )
    .unwrap();
    fs::write(
        sub_a.join(".agy.toml"),
        r#"
[[routes]]
paths = ["*.rs"]
skills = ["leaf-skill"]
local_docs = ["docs/leaf.md"]
"#,
    )
    .unwrap();

    let cfgs = discover_ancestor_configs(&root, "sub/deep/mod.rs", 0.5);
    assert_eq!(cfgs.len(), 3);
    assert_eq!(cfgs[0].0, 0);
    assert!((cfgs[0].1 - 1.0).abs() < 1e-9);
    assert_eq!(cfgs[1].0, 1);
    assert!((cfgs[1].1 - 0.5).abs() < 1e-9);
    assert_eq!(cfgs[2].0, 2);
    assert!((cfgs[2].1 - 0.25).abs() < 1e-9);

    let routes = match_weighted_routes(&root, &["sub/deep/mod.rs".to_string()], 0.5);
    assert_eq!(routes.len(), 3);
    assert_eq!(routes[0].skills, vec!["leaf-skill"]);
    assert_eq!(routes[1].skills, vec!["mid-skill"]);
    assert_eq!(routes[2].skills, vec!["root-skill"]);
    assert!(routes[0].weight > routes[1].weight && routes[1].weight > routes[2].weight);

    let changed_src = r#"
fn acquire_link(s: &mut Link) {
    s.seq = 1;
}
fn release_link(s: &mut Link) {
    s.seq = 0;
}
"#;
    let peer_src = r#"
fn peer_read(s: &Link) -> u32 {
    s.seq
}
fn unrelated(s: &Link) -> u32 {
    s.clear_select1_if_dirty
}
"#;
    let changed = parse_source("sub/deep/mod.rs", Lang::Rust, changed_src);
    let peer = parse_source("sub/deep/peer.rs", Lang::Rust, peer_src);
    let added: BTreeSet<usize> = [3].into_iter().collect();

    let pairs = find_lifecycle_pairs(&changed, &added);
    assert_eq!(pairs.len(), 1);
    assert_eq!(pairs[0].acquire_name, "acquire_link");
    assert_eq!(pairs[0].release_name, "release_link");

    let peers = find_coupled_field_peers(&changed, &added, std::slice::from_ref(&peer));
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].field, "seq");
    assert_eq!(peers[0].callable, "peer_read");

    let ctx = build_rope_context(
        &root,
        &[(None, changed, None, changed_src.to_string(), added)],
        &[],
        &[peer],
        0.5,
    );
    assert_eq!(ctx.lifecycle_pairs.len(), 1);
    assert_eq!(ctx.field_peers.len(), 1);
    assert_eq!(ctx.weighted_routes.len(), 3);
    assert_eq!(ctx.distant_layer_notes.len(), 1);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn polish_benign_guards_header_islands_and_method_callees() {
    let rs_src = r#"
#[cfg(test)]
mod unit_tests {
    fn helper(v: &[u8]) -> usize {
        v.iter().count()
    }
}
fn prod(self_obj: &Holder, v: &[u8]) -> usize {
    let _ = v.iter();
    self_obj.role_registry
}
"#;
    let rs_parsed = parse_source("src/lib.rs", Lang::Rust, rs_src);
    assert!(rs_parsed
        .guards
        .iter()
        .all(|g| g.raw_text.contains("cfg(test)") && g.is_compiler_capability_only));
    assert!(!rs_parsed.field_accesses.iter().any(|f| f.field == "iter"));
    assert!(rs_parsed
        .field_accesses
        .iter()
        .any(|f| f.field == "role_registry"));

    let hdr_src = r#"
#ifndef API_H
#define API_H
#ifdef __cplusplus
extern "C" {
#endif
struct S1 { int a; };
struct S2 { int b; };
struct S3 { int c; };
struct S4 { int d; };
struct S5 { int e; };
#ifdef __cplusplus
}
#endif
#endif
"#;
    let hdr_parsed = parse_source("include/api.h", Lang::C, hdr_src);
    assert!(hdr_parsed
        .guards
        .iter()
        .all(|g| g.is_header_include_guard || g.is_compiler_capability_only));
    let cog = analyze_cognitive(&hdr_parsed, &TriageThresholds::default());
    assert!(cog.state_islands.len() < 2);
}

#[test]
fn query_pack_loads_all_five_and_detects_hil_and_custom_gate() {
    let qdir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("config")
        .join("queries");
    let pack = QueryPack::load_from_dir(&qdir).expect("all 5 config/queries/*.scm must compile");
    for lang in [Lang::Rust, Lang::C, Lang::Cpp, Lang::Python, Lang::Bash] {
        assert!(pack.get(lang).is_some(), "missing query for {lang:?}");
    }

    // Comments must NOT trigger @cg18.hil_open or @cg18.hil_lock, while code in test/bench files MUST.
    let py_src = r#"
# serial.Serial('/dev/ttyUSB0')
# hil_probe_lock
def test_flash_hw():
    with open(hil_probe_lock):
        ser = serial.Serial('/dev/ttyUSB0')
        usb.core.find(idVendor=0x1234)
        hid.device()
        esptool.main()
        subprocess.run("openocd -f board.cfg", shell=True)
        return ser
"#;
    let py_parsed = parse_source_with_config("tests/test_hil.py", Lang::Python, py_src, &[], Some(&pack));
    assert!(
        !py_parsed.hil_open_hits.iter().any(|(l, _)| *l == 2),
        "comment must not trigger hil_open: {:?}",
        py_parsed.hil_open_hits
    );
    assert!(
        !py_parsed.hil_lock_hits.iter().any(|(l, _)| *l == 3),
        "comment must not trigger hil_lock: {:?}",
        py_parsed.hil_lock_hits
    );
    assert!(
        py_parsed.hil_open_hits.iter().any(|(_, s)| s.contains("serial.Serial")),
        "expected serial.Serial hit: {:?}",
        py_parsed.hil_open_hits
    );
    assert!(
        py_parsed.hil_open_hits.iter().any(|(_, s)| s.contains("usb.core.find")),
        "expected usb.core.find hit: {:?}",
        py_parsed.hil_open_hits
    );
    assert!(
        py_parsed.hil_open_hits.iter().any(|(_, s)| s.contains("hid.device")),
        "expected hid.device hit: {:?}",
        py_parsed.hil_open_hits
    );
    assert!(
        py_parsed.hil_open_hits.iter().any(|(_, s)| s.contains("esptool.main")),
        "expected esptool.main hit: {:?}",
        py_parsed.hil_open_hits
    );
    assert!(
        py_parsed.hil_open_hits.iter().any(|(_, s)| s.contains("openocd -f board.cfg")),
        "expected subprocess string openocd hit: {:?}",
        py_parsed.hil_open_hits
    );
    assert!(
        py_parsed.hil_lock_hits.iter().any(|(_, s)| s.contains("hil_probe_lock")),
        "expected hil_probe_lock hit: {:?}",
        py_parsed.hil_lock_hits
    );

    let sh_src = "# openocd -f board.cfg\n# target_bench_lock\nopenocd -f board.cfg\nLOCK=/tmp/target_bench_lock\nsleep 1\n";
    let sh_parsed = parse_source_with_config("hil/run.sh", Lang::Bash, sh_src, &[], Some(&pack));
    assert!(!sh_parsed.hil_open_hits.iter().any(|(l, _)| *l == 1));
    assert!(!sh_parsed.hil_lock_hits.iter().any(|(l, _)| *l == 2));
    assert!(sh_parsed.hil_open_hits.iter().any(|(l, s)| *l == 3 && s.contains("openocd")));
    assert!(sh_parsed.hil_lock_hits.iter().any(|(l, s)| *l == 4 && s.contains("target_bench_lock")));
    assert_eq!(sh_parsed.cg18_sleep_hits.len(), 1, "sleep should be deduped: {:?}", sh_parsed.cg18_sleep_hits);

    let rs_hil = r#"
#[cfg(test)]
mod tests {
    #[test]
    fn probe_check() {
        let _l = "bench_usb_lock";
        let _ = std::process::Command::new("probe-rs");
    }
}
"#;
    let rs_hil_parsed = parse_source_with_config("src/lib.rs", Lang::Rust, rs_hil, &[], Some(&pack));
    assert!(
        rs_hil_parsed.hil_open_hits.iter().any(|(_, s)| s.contains("probe-rs")),
        "hil_open must remain active in #[cfg(test)]: {:?}",
        rs_hil_parsed.hil_open_hits
    );
    assert!(
        rs_hil_parsed.hil_lock_hits.iter().any(|(_, s)| s.contains("bench_usb_lock")),
        "hil_lock must remain active in #[cfg(test)]: {:?}",
        rs_hil_parsed.hil_lock_hits
    );

    // Hot-reload custom @gate.cg10.blocking_fs rule from a temp dir.
    let tmp = common::make_temp_dir("s11a", "scm_hot_reload");
    fs::write(
        tmp.join("rust.scm"),
        r#"
((call_expression
  function: (_) @_fn) @gate.cg10.blocking_fs
  (#match? @_fn "std::fs::read"))
"#,
    )
    .unwrap();
    let custom = QueryPack::load_from_dir(&tmp).unwrap();
    let rs_src = r#"
// std::fs::read("ignored")
fn prod_hot() {
    let _ = std::fs::read("a.bin");
}
#[test]
fn test_reads_fixture() {
    let _ = std::fs::read("b.bin");
}
"#;
    let p = parse_source_with_config("src/hot.rs", Lang::Rust, rs_src, &[], Some(&custom));
    assert_eq!(
        p.scm_gate_hits.len(),
        1,
        "expected only prod std::fs::read hit: {:?}",
        p.scm_gate_hits
    );
    assert_eq!(p.scm_gate_hits[0].0, "CG-10");
    assert_eq!(p.scm_gate_hits[0].1, "Declarative .scm rule (blocking_fs)");
    assert_eq!(p.scm_gate_hits[0].2, 4);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn compiler_macros_injection_and_c_qualifier_comment_stripping() {
    let hdr = r#"
#if defined(MY_CUSTOM_COMPILER_CAP)
#define FAST_HINT 1
#endif
int /* inline note */ plain_api(int x) {
    return x;
}
"#;
    let without = parse_source_with_config("include/cap.h", Lang::C, hdr, &[], None);
    let g_without = without
        .guards
        .iter()
        .find(|g| g.raw_text.contains("MY_CUSTOM_COMPILER_CAP"))
        .unwrap();
    assert!(!g_without.is_compiler_capability_only);
    let f = without.callables.iter().find(|c| c.name == "plain_api").unwrap();
    assert!(!f.is_inline, "/* inline note */ comment must not set is_inline");

    let with = parse_source_with_config(
        "include/cap.h",
        Lang::C,
        hdr,
        &["MY_CUSTOM_COMPILER_CAP".to_string()],
        None,
    );
    let g_with = with
        .guards
        .iter()
        .find(|g| g.raw_text.contains("MY_CUSTOM_COMPILER_CAP"))
        .unwrap();
    assert!(g_with.is_compiler_capability_only);
}

#[test]
fn rust_braced_use_tree_expansion() {
    let src = "use crate::a::{b, c::{d, e as f, self}};\nuse crate::x::y as z;\n";
    let parsed = parse_source("src/u.rs", Lang::Rust, src);
    let targets: Vec<&str> = parsed.imports.iter().map(|i| i.target.as_str()).collect();
    assert_eq!(
        targets,
        vec![
            "crate::a::b",
            "crate::a::c::d",
            "crate::a::c::e",
            "crate::a::c",
            "crate::x::y",
        ]
    );
}

#[test]
fn formal_contract_weakening_tla_cfg_smt2_and_shallow_split() {
    // .tla with \* and (* ... *) comments (comments must not inflate before count).
    let tla_bef = r#"
\* INVARIANT FakeLineComment
(* INVARIANT FakeBlockComment
   (* nested comment *)
*)
INVARIANT SafetyA
THEOREM ThmOne == TRUE
"#;
    let tla_aft = "INVARIANT SafetyA\n";
    let d_tla = detect_formal_contract_weakening("spec/m.tla", Some(tla_bef), Some(tla_aft));
    assert_eq!(d_tla.len(), 1, "only THEOREM decreased: {d_tla:?}");
    assert!(d_tla[0].detail.contains("THEOREM"));

    // Whole-file deletion / empty file.
    let d_tla_del = detect_formal_contract_weakening("spec/m.tla", Some(tla_bef), None);
    assert_eq!(d_tla_del.len(), 2, "expected INVARIANT + THEOREM drop: {d_tla_del:?}");
    let d_tla_empty = detect_formal_contract_weakening("spec/m.tla", Some(tla_bef), Some("   \n"));
    assert_eq!(d_tla_empty.len(), 2);

    // .cfg single-line and multi-line INVARIANTS/PROPERTIES bounded by TLC keywords.
    let cfg_bef = r#"
SPECIFICATION Spec
INVARIANTS
  InvOne
  \* INVARIANT CommentedOut
  InvTwo
PROPERTIES
  PropLive
CHECK_DEADLOCK FALSE
"#;
    let cfg_aft = r#"
SPECIFICATION Spec
INVARIANT InvOne
CHECK_DEADLOCK FALSE
"#;
    let d_cfg = detect_formal_contract_weakening("spec/m.cfg", Some(cfg_bef), Some(cfg_aft));
    assert_eq!(d_cfg.len(), 2, "expected INVARIANT + PROPERTY drop: {d_cfg:?}");
    assert!(d_cfg.iter().any(|d| d.detail.contains("INVARIANT") && d.detail.contains("2 -> 1")));
    assert!(d_cfg.iter().any(|d| d.detail.contains("PROPERTY") && d.detail.contains("1 -> 0")));

    // .smt2 compact delimiter, multi-assert line, comments, strings, deletion.
    let smt_bef = "; (assert (> z 0))\n(echo \"(assert (> q 0))\")\n(assert(> x 0)) (assert (< x 8))\n(assert_eq x y)\n";
    let smt_aft = "(assert(> x 0))\n";
    let d_smt = detect_formal_contract_weakening("spec/p.smt2", Some(smt_bef), Some(smt_aft));
    assert_eq!(d_smt.len(), 1);
    assert!(d_smt[0].detail.contains("2 -> 1"), "detail={}", d_smt[0].detail);
    let d_smt_del = detect_formal_contract_weakening("spec/p.smt2", Some(smt_bef), None);
    assert_eq!(d_smt_del.len(), 1);
    assert!(d_smt_del[0].detail.contains("2 -> 0"));

    // CST eq_assertion_count catches assert_eq! moved into comment.
    let eq_bef = "#[test]\nfn t() { assert_eq!(1, 1); }\n";
    let eq_aft = "#[test]\nfn t() { // assert_eq!(1, 1);\n assert!(Ok::<(), ()>(()).is_ok()); }\n";
    let bp = parse_source("tests/eq.rs", Lang::Rust, eq_bef);
    let ap = parse_source("tests/eq.rs", Lang::Rust, eq_aft);
    assert_eq!(bp.eq_assertion_count, 1);
    assert_eq!(ap.eq_assertion_count, 0);
    let d_eq = detect_appeasements(Some(&bp), &ap, Some(eq_bef), eq_aft);
    assert!(d_eq.iter().any(|d| d.kind == AppeasementKind::AssertionWeakening));

    // detect_shallow_split_appeasement_with_arity filters non-code, test paths, other dirs, test callables.
    let bef = parse_source("src/core/a.rs", Lang::Rust, "fn ok() {}\n");
    let aft = parse_source(
        "src/core/a.rs",
        Lang::Rust,
        "fn wide(a: i32, b: i32, c: i32, d: i32, e: i32, f: i32) {}\n#[test]\nfn test_wide(a: i32, b: i32, c: i32, d: i32, e: i32, f: i32, g: i32) {}\n",
    );
    assert!(detect_shallow_split_appeasement_with_arity(
        &["src/core/notes.md".to_string(), "tests/new_test.rs".to_string(), "src/other/b.rs".to_string()],
        std::slice::from_ref(&bef),
        std::slice::from_ref(&aft),
        6,
    )
    .is_empty());
    let hit = detect_shallow_split_appeasement_with_arity(
        &["src/core/b.rs".to_string()],
        &[bef],
        &[aft],
        6,
    );
    assert_eq!(hit.len(), 1);
    assert!(hit[0].detail.contains("0 -> 1"), "test fn must be excluded: {hit:?}");
}

#[test]
fn shell_clauses_windows_powershell_wsl_and_fail_closed() {
    assert_eq!(
        parse_shell_clauses(r#"cd "R:\workSpace\A2DP\"; git commit -m "ship""#),
        vec![r#"cd "R:\workSpace\A2DP\""#, r#"git commit -m "ship""#]
    );
    assert_eq!(
        parse_shell_clauses(r#"if ($true) { git commit -m x }"#),
        vec!["git commit -m x"]
    );
    assert_eq!(
        parse_shell_clauses(r#"$null = git commit -m x"#),
        vec!["git commit -m x"]
    );
    assert_eq!(
        parse_shell_clauses(r#"$(git commit -m x)"#),
        vec!["git commit -m x"]
    );
    assert_eq!(
        parse_shell_clauses("# Don't\n[void](git commit -m x)"),
        vec!["git commit -m x"]
    );
    assert_eq!(
        parse_shell_clauses(r#"wsl git commit -m x"#),
        vec!["git commit -m x"]
    );
    assert_eq!(
        parse_shell_clauses(r#"wsl -d Ubuntu -u root --cd /mnt/r/repo -- git commit -m x"#),
        vec![
            "\0AGY_SUBSHELL_BEGIN",
            "Set-Location \"/mnt/r/repo\"",
            "git commit -m x",
            "\0AGY_SUBSHELL_END"
        ]
    );
    assert_eq!(
        parse_shell_clauses(r#"&"git" commit -m x"#),
        vec!["git commit -m x"]
    );
    assert_eq!(
        parse_shell_clauses(r#"& 'git' commit -m x"#),
        vec!["git commit -m x"]
    );
    assert_eq!(
        parse_shell_clauses(r#"try { cd sub; git commit -m x } catch { echo err } finally { echo done }"#),
        vec!["cd sub", "git commit -m x", "echo err", "echo done"]
    );
    assert_eq!(
        parse_shell_clauses(r#"foreach ($d in $dirs) { cd $d; git commit -m x }"#),
        vec!["cd $d", "git commit -m x"]
    );
    assert_eq!(
        parse_shell_clauses(r#"while ($n) { git commit -m x }"#),
        vec!["git commit -m x"]
    );
    assert_eq!(
        parse_shell_clauses(r#"pwsh -Command "cd \"host\"; git commit""#),
        vec![
            "\0AGY_SUBSHELL_BEGIN",
            "cd \"host\"",
            "git commit",
            "\0AGY_SUBSHELL_END"
        ]
    );

    // Dynamic execution fail-closed markers.
    assert_eq!(
        parse_shell_clauses(r#"iex "git commit -m x""#),
        vec!["\0AGY_DYNAMIC_COMMIT"]
    );
    assert_eq!(
        parse_shell_clauses(r#"Invoke-Expression $payload"#),
        vec!["\0AGY_DYNAMIC_COMMIT"]
    );
    assert_eq!(
        parse_shell_clauses(r#"pwsh -enc ZQBjAGgAbwAgAGgAaQA="#),
        vec!["\0AGY_DYNAMIC_COMMIT"]
    );
    assert!(parse_shell_clauses(r#""git commit" | iex"#).contains(&"\0AGY_DYNAMIC_COMMIT".to_string()));

    // Unbalanced quote fail-closed, without false-triggering benign commands.
    assert_eq!(
        parse_shell_clauses(r#"echo "unclosed; git commit -m x"#),
        vec!["\0AGY_UNPARSED_GIT_COMMIT"]
    );
    assert_eq!(
        parse_shell_clauses(r#"echo "git commit""#),
        vec![r#"echo "git commit""#]
    );
    assert_eq!(
        parse_shell_clauses(r#"git commit -m "ok""#),
        vec![r#"git commit -m "ok""#]
    );
}

#[test]
fn cg02_inherent_thin_vs_non_thin_and_precision_fixes() {
    // Thin delegation across impl WrapA / impl WrapB -> false; non-thin -> true.
    let thin_a = parse_source(
        "src/wrap_a.rs",
        Lang::Rust,
        "impl WrapA { pub fn send_frame(&mut self, buf: &[u8]) -> usize { self.inner.send_frame(buf) } }",
    );
    let thin_b = parse_source(
        "src/wrap_b.rs",
        Lang::Rust,
        "impl WrapB { pub fn send_frame(&mut self, buf: &[u8]) -> usize { self.inner.send_frame(buf) } }",
    );
    assert!(!is_duplicate_symbol_pair(&thin_a.callables[0], &thin_b.callables[0]));
    assert!(detect_cg02_duplicates(&[thin_a, thin_b], &[]).is_empty());

    let fat_a = parse_source(
        "src/wrap_a.rs",
        Lang::Rust,
        "impl WrapA { pub fn send_frame(&mut self, buf: &[u8]) -> usize { self.inner.send_frame(buf.len() + 1) } }",
    );
    let fat_b = parse_source(
        "src/wrap_b.rs",
        Lang::Rust,
        "impl WrapB { pub fn send_frame(&mut self, buf: &[u8]) -> usize { self.inner.send_frame(buf.len() + 1) } }",
    );
    assert!(fat_a.callables[0].calls.contains(&"send_frame".to_string()));
    assert!(fat_a.callables[0].touched_fields.contains(&"inner".to_string()));
    assert!(is_duplicate_symbol_pair(&fat_a.callables[0], &fat_b.callables[0]));
    assert_eq!(detect_cg02_duplicates(&[fat_a, fat_b], &[]).len(), 1);

    // Same-TU #if/#else C definitions, test/bench paths, and Python _private helpers skipped.
    let same_tu = parse_source(
        "src/duel.c",
        Lang::C,
        "#ifdef A\nint handle_packet(int x) { return x; }\n#else\nint handle_packet(int x) { return x + 1; }\n#endif\n",
    );
    assert!(detect_cg02_duplicates(&[same_tu], &[]).is_empty());

    let bench_a = parse_source("benches/bench_io.rs", Lang::Rust, "fn encode_frame(x: u32) -> u32 { x }");
    let bench_b = parse_source("hil/check.rs", Lang::Rust, "fn encode_frame(x: u32) -> u32 { x }");
    assert!(detect_cg02_duplicates(&[bench_a, bench_b], &[]).is_empty());

    let py_a = parse_source("scripts/a.py", Lang::Python, "def _helper_parse(x):\n    return x\n");
    let py_b = parse_source("scripts/b.py", Lang::Python, "def _helper_parse(x):\n    return x + 1\n");
    assert!(detect_cg02_duplicates(&[py_a, py_b], &[]).is_empty());

    // Stateless wire codec has 0 state islands; unrelated structs sharing field name stay separate.
    let codec_src = r#"
struct WireHeader {
    version: u8,
    len: u16,
}
impl WireHeader {
    fn payload_len(&self) -> u16 {
        self.len
    }
}
"#;
    let codec = parse_source("src/codec.rs", Lang::Rust, codec_src);
    let codec_cog = analyze_cognitive(&codec, &TriageThresholds::default());
    assert!(
        codec_cog.state_islands.is_empty(),
        "read-only wire codec must have 0 state islands: {:?}",
        codec_cog.state_islands
    );

    let two_structs = r#"
struct StateA { state: u8 }
struct StateB { state: u8 }
impl StateA { fn step_a(&mut self) { self.state = 1; } }
impl StateB { fn step_b(&mut self) { self.state = 2; } }
"#;
    let ts_parsed = parse_source("src/two.rs", Lang::Rust, two_structs);
    let ts_cog = analyze_cognitive(&ts_parsed, &TriageThresholds::default());
    assert_eq!(ts_cog.state_islands.len(), 2, "must not merge unrelated structs: {:?}", ts_cog.state_islands);

    let py_cls = "class Conn:\n    def __init__(self):\n        self.phase = 0\n";
    let py_cls_p = parse_source("src/conn.py", Lang::Python, py_cls);
    assert_eq!(py_cls_p.types[0].fields, vec!["phase"]);

    // Bound Option::unwrap_or_default() and .ok() are NOT error_swallows; discarded ones ARE.
    let rs_swallow = r#"
fn sample(opt: Option<String>, res: Result<u32, u32>) -> u32 {
    let s = opt.unwrap_or_default();
    let v = res.ok();
    res.ok();
    let _ = res.ok();
    let _ = (s, v);
    0
}
"#;
    let sw_parsed = parse_source("src/sw.rs", Lang::Rust, rs_swallow);
    assert!(
        !sw_parsed.error_swallows.iter().any(|(_, s)| s.contains("unwrap_or_default")),
        "bound unwrap_or_default() must not flag: {:?}",
        sw_parsed.error_swallows
    );
    assert!(
        !sw_parsed.error_swallows.iter().any(|(l, _)| *l == 4),
        "bound res.ok() must not flag: {:?}",
        sw_parsed.error_swallows
    );
    assert!(sw_parsed.error_swallows.iter().any(|(l, _)| *l == 5));
    assert!(sw_parsed.error_swallows.iter().any(|(l, _)| *l == 6));

    // Rust CG-10 thread::Builder chained spawn fires once instead of 4x.
    let rs_spawn = r#"
fn launch() {
    let _ = std::thread::Builder::new()
        .name("w".into())
        .stack_size(1024)
        .spawn(|| {});
    let _ = std::thread::spawn(|| {}).join();
}
"#;
    let sp_parsed = parse_source("src/sp.rs", Lang::Rust, rs_spawn);
    assert_eq!(
        sp_parsed.cg10_spawn_hits.len(),
        2,
        "expected exactly 1 builder spawn + 1 direct spawn: {:?}",
        sp_parsed.cg10_spawn_hits
    );

    // C CG-13 does not leak pending short timeout from fn_a into fn_b.
    let c_cg13 = r#"
void fn_a(void) {
    unsigned t = pdMS_TO_TICKS(50);
    (void)t;
}
void fn_b(void) {
    xQueueReceive(q, buf, portMAX_DELAY);
}
"#;
    let c13_parsed = parse_source("src/q.c", Lang::C, c_cg13);
    assert!(
        c13_parsed.cg13_short_timeout_hits.is_empty(),
        "CG-13 must not leak across C functions: {:?}",
        c13_parsed.cg13_short_timeout_hits
    );

    // build_focal_slice off-by-1 "..." budget accounting & enclosing struct start_line.
    // ModelTier::Lite max_lines = 120; construct struct spanning 3 lines + fn spanning 117 lines (t_span + c_span == 120).
    let mut lines = vec![
        "struct Holder {".to_string(),
        "    x: u32,".to_string(),
        "}".to_string(),
        "".to_string(),
        "impl Holder {".to_string(),
        "    fn big(&mut self) {".to_string(),
    ];
    for i in 0..115 {
        lines.push(format!("        let _v{i} = {i};"));
    }
    lines.push("    }".to_string());
    lines.push("}".to_string());
    let src = lines.join("\n");
    let fp = parse_source("src/holder.rs", Lang::Rust, &src);
    let slice = build_focal_slice(&PathBuf::from("."), "src/holder.rs", "big", ModelTier::Lite, &fp, &src).unwrap();
    assert_eq!(slice.start_line, 1, "start_line must point to enclosing struct start");
    assert!(
        slice.content.trim_end().ends_with('}'),
        "closing brace of big() must not be truncated; tail={:?}",
        slice.content.lines().last()
    );
    assert!(slice.content.lines().count() <= ModelTier::Lite.focal_max_lines());
}
