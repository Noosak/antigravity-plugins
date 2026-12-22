use agy_gate::cst::{
    analyze_cognitive, build_focal_slice, compile_scm_query, detect_cg02_duplicates,
    extract_constant_value, is_sibling_backend_peer, parse_shell_clauses, parse_source,
};
use agy_gate::graph_rope::{
    build_rope_context, detect_appeasements, detect_shallow_split_appeasement,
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
