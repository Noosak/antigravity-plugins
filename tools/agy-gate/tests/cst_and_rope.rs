use agy_gate::cst::{
    analyze_cognitive, build_centered_window, build_focal_slice, compile_scm_query,
    detect_cg02_duplicates, detect_cg02_duplicates_with_config, extract_constant_value,
    is_duplicate_symbol_pair, is_registered_or_builtin_gate, is_sibling_backend_peer,
    is_sibling_backend_peer_with_config, is_test_path, parse_source, parse_source_lightweight,
    parse_source_with_config, resolve_file_lang, QueryPack,
};
use agy_gate::graph_rope::{
    build_rope_context, build_rope_context_with_config, detect_appeasements,
    detect_formal_contract_weakening, detect_formal_contract_weakening_with_config,
    detect_shallow_split_appeasement, detect_shallow_split_appeasement_with_arity,
    discover_ancestor_configs, find_coupled_field_peers, find_lifecycle_pairs, is_contract_file,
    is_tlc_cfg_contract, match_weighted_routes,
};
use agy_gate::types::{
    AppeasementKind, DeclarativeRuleSpec, Lang, ModelTier, RuleScope, SymbolScope, TriageConfig,
    TriageThresholds,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

mod common;

fn config_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("config")
}

fn load_live_config() -> (TriageConfig, QueryPack) {
    let dir = config_dir();
    let raw = fs::read_to_string(dir.join("triage_rules.toml")).expect("read triage_rules.toml");
    let cfg: TriageConfig = toml::from_str(&raw).expect("parse triage_rules.toml");
    let pack = QueryPack::load_and_validate(&dir.join("queries"), &cfg.rules)
        .expect("all 5 config/queries/*.scm must compile and validate against triage_rules.toml");
    (cfg, pack)
}

fn rule_snippets<'a>(
    parsed: &'a agy_gate::types::ParsedFile,
    rule_id: &str,
) -> Vec<&'a str> {
    parsed
        .rule_hits
        .iter()
        .filter(|h| h.rule_id == rule_id)
        .map(|h| h.snippet.as_str())
        .collect()
}

fn rule_hits_for<'a>(
    parsed: &'a agy_gate::types::ParsedFile,
    rule_id: &str,
) -> Vec<(usize, &'a str)> {
    parsed
        .rule_hits
        .iter()
        .filter(|h| h.rule_id == rule_id)
        .map(|h| (h.line, h.snippet.as_str()))
        .collect()
}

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
    assert_eq!(parsed.callables.iter().find(|c| c.name == "register_cb").unwrap().param_count, 1);
    assert_eq!(parsed.callables.iter().find(|c| c.name == "zero_arg_fn").unwrap().param_count, 0);
    assert_eq!(parsed.callables.iter().find(|c| c.name == "eight_arg_fn").unwrap().param_count, 8);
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
    let acq = parsed.callables.iter().find(|c| c.name == "wdap_acquire_slot").unwrap();
    assert_eq!(acq.param_count, 2);
    assert!(acq.has_hot_attr, "IRAM_ATTR must set has_hot_attr");
    let find = parsed.callables.iter().find(|c| c.name == "wdap_find_slot").unwrap();
    assert_eq!(find.param_count, 1);
    assert!(find.is_static);
    assert!(find.has_hot_attr);
    let fast = parsed.callables.iter().find(|c| c.name == "wdap_fast_ok").unwrap();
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
    let hdr_fn = ph.callables.iter().find(|c| c.name == "osal_sync_wait").unwrap();
    assert_eq!(hdr_fn.scope, SymbolScope::HeaderStaticInlineFallback);
    assert!(hdr_fn.in_conditional_else);
    assert!(hdr_fn.is_static && hdr_fn.is_inline);
    assert_eq!(ph.types.iter().find(|t| t.name == "sensor_state").unwrap().scope, SymbolScope::CTag);
    assert!(detect_cg02_duplicates(&[ph, pc], &[]).is_empty());
}

#[test]
fn c_static_functions_different_tus_no_cg02() {
    let a = parse_source("src/mod_a.c", Lang::C, "static int helper_reset_state(int x) { return x; }");
    let b = parse_source("src/mod_b.c", Lang::C, "static int helper_reset_state(int x) { return x + 1; }");
    let c = parse_source("src/mod_c.c", Lang::C, "int global_reset_state(int x) { return x; }");
    let d = parse_source("src/mod_d.c", Lang::C, "int global_reset_state(int x) { return x + 1; }");
    assert!(detect_cg02_duplicates(&[a, b], &[]).is_empty());
    let dups = detect_cg02_duplicates(&[c, d], &[]);
    assert_eq!(dups.len(), 1);
    assert_eq!(dups[0].0, "global_reset_state");
}

#[test]
fn c_cg09_void_cast_and_cg07_dirty_precision() {
    let (cfg, pack) = load_live_config();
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
    let parsed = parse_source_with_config("src/flags.c", Lang::C, src, Some(&cfg), Some(&pack));
    let swallows = rule_hits_for(&parsed, "cg09.error_swallow");
    assert_eq!(swallows.len(), 1, "swallows={swallows:?}");
    assert!(swallows[0].1.contains("helper_call"));

    let dirty_lines = rule_snippets(&parsed, "cg07.unversioned_dirty");
    assert!(dirty_lines.iter().any(|s| s.contains("frame_dirty")), "dirty={dirty_lines:?}");
    assert!(dirty_lines.iter().any(|s| s.contains("c.dirty = false")), "dirty={dirty_lines:?}");
    assert!(dirty_lines.iter().any(|s| s.contains("clear_dirty()")), "dirty={dirty_lines:?}");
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
    let inc = parsed.guards.iter().find(|g| g.raw_text.contains("FOO_BAR_H")).unwrap();
    assert!(inc.is_header_include_guard && !inc.is_compiler_capability_only);
    let gcc = parsed.guards.iter().find(|g| g.raw_text.contains("__GNUC__")).unwrap();
    assert!(!gcc.is_header_include_guard && gcc.is_compiler_capability_only);
    let feat = parsed.guards.iter().find(|g| g.raw_text.contains("FEATURE_X")).unwrap();
    assert!(!feat.is_header_include_guard && !feat.is_compiler_capability_only);
    let cplus = parsed.guards.iter().find(|g| g.raw_text.contains("__cplusplus")).unwrap();
    assert!(cplus.is_compiler_capability_only);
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
    let without = parse_source_with_config("include/cap.h", Lang::C, hdr, None, None);
    let g_without = without
        .guards
        .iter()
        .find(|g| g.raw_text.contains("MY_CUSTOM_COMPILER_CAP"))
        .unwrap();
    assert!(!g_without.is_compiler_capability_only);
    let f = without.callables.iter().find(|c| c.name == "plain_api").unwrap();
    assert!(!f.is_inline, "/* inline note */ comment must not set is_inline");

    let mut cfg = TriageConfig::default();
    cfg.compiler_capability_macros.push("MY_CUSTOM_COMPILER_CAP".to_string());
    let with = parse_source_with_config("include/cap.h", Lang::C, hdr, Some(&cfg), None);
    let g_with = with
        .guards
        .iter()
        .find(|g| g.raw_text.contains("MY_CUSTOM_COMPILER_CAP"))
        .unwrap();
    assert!(g_with.is_compiler_capability_only);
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
fn c_misc_checks_cg06_cg10_cg11_cg13_and_lint_gags() {
    let (cfg, pack) = load_live_config();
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
    let parsed = parse_source_with_config("src/rtos.c", Lang::C, src, Some(&cfg), Some(&pack));
    let gags = rule_hits_for(&parsed, "cg09.lint_gag");
    assert_eq!(gags.len(), 2, "gags={gags:?}");
    assert_eq!(rule_snippets(&parsed, "cg10.loop_alloc").len(), 1);
    assert_eq!(rule_snippets(&parsed, "cg10.unbounded_spawn").len(), 1);
    assert_eq!(rule_snippets(&parsed, "cg11.wall_clock").len(), 1);
    assert_eq!(rule_snippets(&parsed, "cg13.short_poll_wait").len(), 1);
    assert_eq!(rule_snippets(&parsed, "cg06.task_abort").len(), 1);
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
    let cfg_g = parsed.guards.iter().find(|g| g.raw_text.contains("direct-diagnostics")).unwrap();
    assert!(!cfg_g.is_compiler_capability_only);

    let reset_a = parsed
        .callables
        .iter()
        .find(|c| c.name == "reset_all" && c.owner_type.as_deref() == Some("Alpha"))
        .unwrap();
    assert_eq!(reset_a.scope, SymbolScope::InherentMethod);
    assert!(reset_a.is_thin_field_delegation);
    assert!(!parsed.callables.iter().find(|c| c.name == "reset_offset").unwrap().is_thin_field_delegation);
    assert_eq!(
        parsed.callables.iter().find(|c| c.name == "extern_symbol_fn").unwrap().scope,
        SymbolScope::ForeignExtern
    );
    assert!(detect_cg02_duplicates(std::slice::from_ref(&parsed), &[]).is_empty());

    let cog = analyze_cognitive(&parsed, &TriageThresholds::default());
    assert_eq!(cog.high_arity_callables.len(), 1);
    assert_eq!(cog.high_arity_callables[0].0, "big_arity");
    assert_eq!(cog.scattered_types.len(), 1);
    assert_eq!(cog.scattered_types[0].2, 6);
    assert_eq!(parsed.test_fn_count, 1);
    assert_eq!(parsed.assertion_count, 1);
}

#[test]
fn python_dunders_and_cross_language_no_cg02() {
    let (cfg, pack) = load_live_config();
    let py_a = r#"
import time

class WorkerA:
    def __init__(self, x):
        self.val = x

def shared_pipeline(a, b):
    try:
        return a + b
    except Exception:
        pass

def test_wait():
    time.sleep(0.1)
"#;
    let py_b = r#"
class WorkerB:
    def __init__(self, y):
        self.val = y

def test_basic():
    assert True
"#;
    let rs = "pub fn shared_pipeline(a: i32, b: i32) -> i32 { a + b }\n";
    let pa = parse_source_with_config("py/a.py", Lang::Python, py_a, Some(&cfg), Some(&pack));
    let pb = parse_source_with_config("py/b.py", Lang::Python, py_b, Some(&cfg), Some(&pack));
    let pr = parse_source_with_config("src/pipe.rs", Lang::Rust, rs, Some(&cfg), Some(&pack));

    let init_a = pa.callables.iter().find(|c| c.name == "__init__").unwrap();
    assert_eq!(init_a.scope, SymbolScope::ClassMethod);
    assert_eq!(init_a.param_count, 1);
    assert_eq!(rule_hits_for(&pa, "cg09.error_swallow").len(), 1);
    assert_eq!(rule_snippets(&pa, "cg18.sleep_sync").len(), 1);
    assert_eq!(pb.test_fn_count, 1);
    assert_eq!(pb.assertion_count, 1);
    assert!(detect_cg02_duplicates(&[pa, pb, pr], &[]).is_empty());
}

#[test]
fn sibling_backend_dirs_and_osal_headers() {
    assert!(is_sibling_backend_peer("src/os/win/mutex.c", "src/os/linux/mutex.c"));
    assert!(is_sibling_backend_peer("pal/freertos/timer.c", "pal/zephyr/timer.c"));
    assert!(is_sibling_backend_peer("include/wdap_osal_posix.h", "include/wdap_osal_win32.h"));
    assert!(is_sibling_backend_peer("bsp/board_x/pinmux.c", "bsp/board_y/pinmux.c"));
    assert!(!is_sibling_backend_peer("src/core/parser.c", "src/net/parser.c"));
    assert!(!is_sibling_backend_peer("src/os/linux/mutex.c", "src/os/linux/mutex.c"));
    let w = parse_source("pal/win/transport.c", Lang::C, "int transport_open(int fd) { return fd; }");
    let l = parse_source("pal/linux/transport.c", Lang::C, "int transport_open(int fd) { return fd; }");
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
    assert_eq!(cog.overloaded_callables[0].2, 5);
    assert_eq!(cog.state_islands.len(), 1);
    assert_eq!(cog.state_islands[0].types, vec!["Session"]);

    let slice = build_focal_slice(&PathBuf::from("."), "src/session.rs", "acquire_session", ModelTier::Lite, &parsed, src).unwrap();
    assert!(slice.content.contains("struct Session"));
    assert!(slice.content.contains("fn acquire_session"));
    assert!(slice.related_locations.iter().any(|l| l.contains("release_session")));
}

#[test]
fn constant_extraction_and_scm_query() {
    let rs = "pub const MAX_SLOTS: usize = (1 << 4) + 8;\npub const MASK: u32 = 0x1_00u32;\n";
    assert_eq!(extract_constant_value(Lang::Rust, rs, "MAX_SLOTS", None).unwrap(), Some((1, 24)));
    assert_eq!(extract_constant_value(Lang::Rust, rs, "MASK", None).unwrap(), Some((2, 256)));

    let c = "#ifdef MODE_FAST\n#define RING_CAP (1UL << 10) /* 1 KiB */\n#else\n#define RING_CAP 256U\n#endif\n";
    assert_eq!(extract_constant_value(Lang::C, c, "RING_CAP", Some("MODE_FAST")).unwrap(), Some((2, 1024)));
    assert_eq!(extract_constant_value(Lang::C, c, "RING_CAP", Some("#else")).unwrap(), Some((4, 256)));

    assert!(compile_scm_query(Lang::Rust, "(function_item name: (identifier) @n)").is_ok());
    let err = compile_scm_query(Lang::Rust, "(not_a_real_node @x)").unwrap_err();
    assert!(err.contains("tree-sitter query error") && err.contains("NodeType"));
}

#[test]
fn appeasement_deltas_all_four_kinds_and_cleanup_exemption() {
    let (cfg, pack) = load_live_config();
    let bef_rs = "fn work() -> Result<(), ()> { Ok(()) }\n";
    let aft_rs = "#[allow(dead_code)]\nfn work() -> Result<(), ()> { let _ = work(); Ok(()) }\n";
    let bp = parse_source_with_config("src/work.rs", Lang::Rust, bef_rs, Some(&cfg), Some(&pack));
    let ap = parse_source_with_config("src/work.rs", Lang::Rust, aft_rs, Some(&cfg), Some(&pack));
    let d1 = detect_appeasements(Some(&bp), &ap, Some(bef_rs), aft_rs);
    assert!(d1.iter().any(|d| d.kind == AppeasementKind::LintGag));
    assert!(d1.iter().any(|d| d.kind == AppeasementKind::ErrorSwallow));

    // Best-effort cleanup idioms produce 0 ErrorSwallow deltas.
    let cleanup_rs = r#"
fn cleanup(mut child: Child, p: &Path, d: &Path) {
    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_file(p);
    let _ = std::fs::remove_dir_all(d);
}
"#;
    let cp = parse_source_with_config("src/clean.rs", Lang::Rust, cleanup_rs, Some(&cfg), Some(&pack));
    let dc = detect_appeasements(None, &cp, None, cleanup_rs);
    assert!(
        dc.iter().all(|d| d.kind != AppeasementKind::ErrorSwallow),
        "best-effort cleanup must be exempt: {dc:?}"
    );

    // Bound .unwrap_or_default() and .ok() are NOT error_swallows; discarded ones ARE.
    let rs_swallow = "fn sample(opt: Option<String>, res: Result<u32, u32>) -> u32 {\n    let s = opt.unwrap_or_default();\n    let v = res.ok();\n    res.ok();\n    let _ = res.ok();\n    let _ = (s, v);\n    0\n}\n";
    let sw = parse_source_with_config("src/sw.rs", Lang::Rust, rs_swallow, Some(&cfg), Some(&pack));
    let sw_hits = rule_hits_for(&sw, "cg09.error_swallow");
    assert!(!sw_hits.iter().any(|(_, s)| s.contains("unwrap_or_default")), "sw={sw_hits:?}");
    assert!(!sw_hits.iter().any(|(l, _)| *l == 3), "bound res.ok() must not flag: {sw_hits:?}");
    assert!(sw_hits.iter().any(|(l, _)| *l == 4), "bare res.ok(); must flag: {sw_hits:?}");
    assert!(sw_hits.iter().any(|(l, _)| *l == 5), "let _ = res.ok(); must flag: {sw_hits:?}");
    assert_eq!(sw_hits.len(), 2, "expected no duplicate hit on line 5: {sw_hits:?}");

    let bef_t = "#[test]\nfn t1() { assert_eq!(1, 1); }\n";
    let aft_t = "#[test]\nfn t1() { assert!(Ok::<(), ()>(()).is_ok()); }\n";
    let btp = parse_source_with_config("tests/t1.rs", Lang::Rust, bef_t, Some(&cfg), Some(&pack));
    let atp = parse_source_with_config("tests/t1.rs", Lang::Rust, aft_t, Some(&cfg), Some(&pack));
    assert!(detect_appeasements(Some(&btp), &atp, Some(bef_t), aft_t)
        .iter()
        .any(|d| d.kind == AppeasementKind::AssertionWeakening));

    let sib_bef = parse_source("src/a.rs", Lang::Rust, "struct S { x: u32 }\n");
    let sib_aft = parse_source("src/a.rs", Lang::Rust, "struct S { pub(super) x: u32 }\n");
    assert!(detect_shallow_split_appeasement(&["src/a_part2.rs".to_string()], &[sib_bef], &[sib_aft])
        .iter()
        .any(|d| d.kind == AppeasementKind::ShallowSplit));
}

#[test]
fn rope_lifecycle_coupled_peers_hop2_and_gamma_decay() {
    let root = common::make_temp_dir("w1a", "rope");
    let sub_a = root.join("sub").join("deep");
    fs::create_dir_all(&sub_a).unwrap();
    fs::write(root.join(".agy.toml"), "[[routes]]\npaths = [\"**/*.rs\"]\nskills = [\"root-skill\"]\nlocal_docs = [\"docs/root.md\"]\n").unwrap();
    fs::write(root.join("sub").join(".agy.toml"), "[[routes]]\npaths = [\"**/*.rs\"]\nskills = [\"mid-skill\"]\nlocal_docs = [\"docs/mid.md\"]\n").unwrap();
    fs::write(sub_a.join(".agy.toml"), "[[routes]]\npaths = [\"*.rs\"]\nskills = [\"leaf-skill\"]\nlocal_docs = [\"docs/leaf.md\"]\n").unwrap();

    let cfgs = discover_ancestor_configs(&root, "sub/deep/mod.rs", 0.5);
    assert_eq!(cfgs.len(), 3);
    assert!((cfgs[0].1 - 1.0).abs() < 1e-9 && (cfgs[1].1 - 0.5).abs() < 1e-9 && (cfgs[2].1 - 0.25).abs() < 1e-9);
    let routes = match_weighted_routes(&root, &["sub/deep/mod.rs".to_string()], 0.5);
    assert_eq!(routes.len(), 3);
    assert_eq!(routes[0].skills, vec!["leaf-skill"]);

    let changed_src = r#"
struct Link {
    seq: u32,
    clear_select1_if_dirty: u32,
}
fn acquire_link(s: &mut Link) {
    s.seq = 1;
}
fn release_link(s: &mut Link) {
    s.seq = 0;
}
"#;
    let peer_src = r#"
fn peer_read(s: &Link) -> u32 {
    acquire_link(s);
    s.seq
}
fn unrelated(s: &Link) -> u32 {
    s.clear_select1_if_dirty
}
"#;
    let changed = parse_source("sub/deep/mod.rs", Lang::Rust, changed_src);
    let peer = parse_source("sub/deep/peer.rs", Lang::Rust, peer_src);
    let added: BTreeSet<usize> = [7].into_iter().collect();

    let pairs = find_lifecycle_pairs(&changed, &added);
    assert_eq!(pairs.len(), 1);
    assert_eq!(pairs[0].acquire_name, "acquire_link");
    assert_eq!(pairs[0].release_name, "release_link");

    let peers = find_coupled_field_peers(&changed, &added, std::slice::from_ref(&peer));
    assert_eq!(peers.len(), 1, "peers={peers:?}");
    assert_eq!(peers[0].owner_type, "Link");
    assert_eq!(peers[0].field, "seq");
    assert_eq!(peers[0].callable, "peer_read");
    assert!((peers[0].weight - 0.5).abs() < 1e-9);

    let ctx = build_rope_context(&root, &[(None, changed, None, changed_src.to_string(), added)], &[], &[peer], 0.5);
    assert_eq!(ctx.lifecycle_pairs.len(), 1);
    assert_eq!(ctx.field_peers.len(), 1);
    assert!(ctx.hop2_callers.iter().any(|h| h.contains("peer_read") && h.contains("acquire_link")), "hop2={:?}", ctx.hop2_callers);
    assert_eq!(ctx.weighted_routes.len(), 3);
    assert_eq!(ctx.distant_layer_notes.len(), 1);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn coupled_field_peers_rejects_generic_untyped_and_cross_language() {
    let rs_a = parse_source(
        "src/a.rs",
        Lang::Rust,
        "struct RecA { name: String, data: u32, unique_epoch: u64 }\nstruct RecB { name: String }\nfn write_a(x: &mut RecA) { x.name = String::new(); x.data = 1; x.unique_epoch = 2; }\n",
    );
    let rs_b = parse_source(
        "src/b.rs",
        Lang::Rust,
        "fn read_other(b: &RecB, raw: Unknown) { let _ = b.name; let _ = raw.data; let _ = raw.unique_epoch; }\n",
    );
    let py_b = parse_source(
        "src/b.py",
        Lang::Python,
        "def read_py(x):\n    return x.unique_epoch\n",
    );
    let added: BTreeSet<usize> = [3].into_iter().collect();
    let peers = find_coupled_field_peers(&rs_a, &added, &[rs_b, py_b]);
    // Only unique_epoch (unique declared owner RecA, len>=4, same Rust family) matches.
    assert_eq!(peers.len(), 1, "peers={peers:?}");
    assert_eq!(peers[0].file, "src/b.rs");
    assert_eq!(peers[0].owner_type, "RecA");
    assert_eq!(peers[0].field, "unique_epoch");
}

#[test]
fn field_access_excludes_tuples_turbofish_and_resolves_receiver_types() {
    let rs_src = r#"
struct Ctx {
    state_flag: u32,
}
impl Ctx {
    fn new() -> Self { Self { state_flag: 0 } }
    fn run(&mut self, other: &Ctx, pair: (u32, u32), items: &[u32]) -> usize {
        let local = Ctx::new();
        let _ = pair.0;
        let _ = pair.1;
        let _ = items.iter().collect::<Vec<_>>();
        let _ = "42".parse::<usize>();
        self.state_flag + other.state_flag + local.state_flag
    }
}
"#;
    let rs = parse_source("src/fa.rs", Lang::Rust, rs_src);
    let fields: Vec<&str> = rs.field_accesses.iter().map(|f| f.field.as_str()).collect();
    assert!(!fields.contains(&"0") && !fields.contains(&"1"), "tuple indices leaked: {fields:?}");
    assert!(!fields.contains(&"collect") && !fields.contains(&"parse"), "turbofish leaked: {fields:?}");
    for recv in ["self", "other", "local"] {
        assert!(
            rs.field_accesses
                .iter()
                .any(|f| f.receiver.as_deref() == Some(recv) && f.receiver_type.as_deref() == Some("Ctx")),
            "missing receiver_type for {recv}: {:?}",
            rs.field_accesses
        );
    }

    let c_src = "typedef struct { int seq_num; } ctx_t;\nint read_seq(ctx_t *p) { return p->seq_num; }\n";
    let c = parse_source("src/fa.c", Lang::C, c_src);
    assert!(c
        .field_accesses
        .iter()
        .any(|f| f.field == "seq_num" && f.receiver_type.as_deref() == Some("ctx_t")));
}

#[test]
fn query_pack_load_and_validate_and_hil_and_custom_gate() {
    let (cfg, pack) = load_live_config();
    for lang in [Lang::Rust, Lang::C, Lang::Cpp, Lang::Python, Lang::Bash] {
        assert!(pack.get(lang).is_some(), "missing query for {lang:?}");
    }
    // Verify check_short <= 90 on all 18 gates.
    assert_eq!(cfg.gates.len(), 18);
    for g in &cfg.gates {
        assert!(!g.check_short.is_empty() && g.check_short.len() <= 90, "bad check_short for {}: {}", g.id, g.check_short);
    }

    // Dead/unknown capture fails closed.
    let bad_dir = common::make_temp_dir("s12a", "bad_scm");
    fs::write(bad_dir.join("rust.scm"), "(function_item name: (identifier) @callable.name)\n").unwrap();
    let err = QueryPack::load_and_validate(&bad_dir, &cfg.rules).err().expect("dead capture must fail closed");
    assert!(err.contains("callable.name"), "err={err}");
    let _ = fs::remove_dir_all(&bad_dir);

    // HIL comments ignored, test/hil code captured.
    let py_src = "# serial.Serial('/dev/ttyUSB0')\n# hil_probe_lock\ndef test_flash_hw():\n    with open(hil_probe_lock):\n        ser = serial.Serial('/dev/ttyUSB0')\n        usb.core.find(idVendor=0x1234)\n        hid.device()\n        esptool.main()\n        subprocess.run(\"openocd -f board.cfg\", shell=True)\n        return ser\n";
    let py_parsed = parse_source_with_config("tests/test_hil.py", Lang::Python, py_src, Some(&cfg), Some(&pack));
    let py_open = rule_hits_for(&py_parsed, "cg18.hil_open");
    let py_lock = rule_hits_for(&py_parsed, "cg18.hil_lock");
    assert!(!py_open.iter().any(|(l, _)| *l == 1));
    assert!(!py_lock.iter().any(|(l, _)| *l == 2));
    assert!(py_open.iter().any(|(_, s)| s.contains("serial.Serial")));
    assert!(py_open.iter().any(|(_, s)| s.contains("openocd -f board.cfg")));
    assert!(py_lock.iter().any(|(_, s)| s.contains("hil_probe_lock")));

    let sh_src = "# openocd -f board.cfg\n# target_bench_lock\nopenocd -f board.cfg\nLOCK=/tmp/target_bench_lock\nsleep 1\n";
    let sh_parsed = parse_source_with_config("hil/run.sh", Lang::Bash, sh_src, Some(&cfg), Some(&pack));
    assert!(rule_hits_for(&sh_parsed, "cg18.hil_open").iter().any(|(l, s)| *l == 3 && s.contains("openocd")));
    assert!(rule_hits_for(&sh_parsed, "cg18.hil_lock").iter().any(|(l, s)| *l == 4 && s.contains("target_bench_lock")));
    assert_eq!(rule_snippets(&sh_parsed, "cg18.sleep_sync").len(), 1);

    // Hot-reload custom @gate.cg10.blocking_fs rule passes load_and_validate.
    let tmp = common::make_temp_dir("s12a", "scm_hot_reload");
    fs::write(tmp.join("rust.scm"), "((call_expression function: (_) @_fn) @gate.cg10.blocking_fs (#match? @_fn \"std::fs::read\"))\n").unwrap();
    let custom = QueryPack::load_and_validate(&tmp, &cfg.rules).unwrap();
    let rs_src = "// std::fs::read(\"ignored\")\nfn prod_hot() {\n    let _ = std::fs::read(\"a.bin\");\n}\n#[test]\nfn test_reads() {\n    let _ = std::fs::read(\"b.bin\");\n}\n";
    let p = parse_source_with_config("src/hot.rs", Lang::Rust, rs_src, Some(&cfg), Some(&custom));
    assert_eq!(p.rule_hits.len(), 1, "hits={:?}", p.rule_hits);
    assert_eq!(p.rule_hits[0].gate, "CG-10");
    assert_eq!(p.rule_hits[0].line, 3);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn cg10_loop_alloc_tracks_loop_and_hot_attr_scope() {
    let (cfg, pack) = load_live_config();
    let rs_src = r#"
fn cold_cli() {
    let _a = Vec::<u8>::new();
    let _b = String::new();
    for _ in 0..3 {
        let _c = Box::new(1);
    }
    while false {
        let _d = vec![1, 2];
    }
    loop {
        let _e = String::new();
        break;
    }
}

#[hot]
fn hot_path_fn() {
    let _f = String::new();
}
"#;
    let rs = parse_source_with_config("src/alloc.rs", Lang::Rust, rs_src, Some(&cfg), Some(&pack));
    let hits: Vec<_> = rs.rule_hits.iter().filter(|h| h.rule_id == "cg10.loop_alloc").collect();
    assert!(hits.iter().any(|h| h.line == 4 && !h.in_loop_or_hot), "cold alloc must be false: {hits:?}");
    for hot_line in [6usize, 9, 12, 19] {
        assert!(hits.iter().any(|h| h.line == hot_line && h.in_loop_or_hot), "line {hot_line} must be hot: {hits:?}");
    }

    let c_src = "IRAM_ATTR void isr_fn(void) {\n    void *p = malloc(8);\n    (void)p;\n}\n";
    let c = parse_source_with_config("src/isr.c", Lang::C, c_src, Some(&cfg), Some(&pack));
    let c_hit = c.rule_hits.iter().find(|h| h.rule_id == "cg10.loop_alloc").unwrap();
    assert!(c_hit.in_loop_or_hot, "IRAM_ATTR alloc must set in_loop_or_hot: {c_hit:?}");
}

#[test]
fn formal_contract_weakening_tla_cfg_smt2_and_shallow_split() {
    let tla_bef = "\\* INVARIANT Fake\n(* INVARIANT Fake2 (* nested *) *)\nINVARIANT SafetyA\nTHEOREM ThmOne == TRUE\n";
    let d_tla = detect_formal_contract_weakening("spec/m.tla", Some(tla_bef), Some("INVARIANT SafetyA\n"));
    assert_eq!(d_tla.len(), 1);
    assert!(d_tla[0].detail.contains("THEOREM"));
    assert_eq!(detect_formal_contract_weakening("spec/m.tla", Some(tla_bef), None).len(), 2);

    // Pure CHECK_DEADLOCK TRUE -> FALSE and added CONSTRAINT/ACTION_CONSTRAINT.
    let cfg_deadlock_bef = "SPECIFICATION Spec\nINVARIANT Safety\nCHECK_DEADLOCK TRUE\n";
    let cfg_deadlock_aft = "SPECIFICATION Spec\nINVARIANT Safety\nCHECK_DEADLOCK FALSE\n";
    let d_dl = detect_formal_contract_weakening("spec/m.cfg", Some(cfg_deadlock_bef), Some(cfg_deadlock_aft));
    assert_eq!(d_dl.len(), 1, "expected CHECK_DEADLOCK FALSE delta: {d_dl:?}");
    assert!(d_dl[0].detail.contains("CHECK_DEADLOCK"));

    let cfg_con_aft = "SPECIFICATION Spec\nINVARIANT Safety\nCHECK_DEADLOCK TRUE\nCONSTRAINT BoundDepth\nACTION_CONSTRAINT LimitStep\n";
    let d_con = detect_formal_contract_weakening("spec/m.cfg", Some(cfg_deadlock_bef), Some(cfg_con_aft));
    assert_eq!(d_con.len(), 1, "expected CONSTRAINT delta: {d_con:?}");
    assert!(d_con[0].detail.contains("CONSTRAINT"));

    let smt_bef = "; (assert (> z 0))\n(echo \"(assert (> q 0))\")\n(assert(> x 0)) (assert (< x 8))\n(assert_eq x y)\n";
    let d_smt = detect_formal_contract_weakening("spec/p.smt2", Some(smt_bef), Some("(assert(> x 0))\n"));
    assert_eq!(d_smt.len(), 1);
    assert!(d_smt[0].detail.contains("2 -> 1"));

    let bef = parse_source("src/core/a.rs", Lang::Rust, "fn ok() {}\n");
    let aft = parse_source("src/core/a.rs", Lang::Rust, "fn wide(a: i32, b: i32, c: i32, d: i32, e: i32, f: i32) {}\n#[test]\nfn test_wide(a: i32, b: i32, c: i32, d: i32, e: i32, f: i32, g: i32) {}\n");
    assert!(detect_shallow_split_appeasement_with_arity(&["src/core/notes.md".to_string(), "tests/new_test.rs".to_string(), "src/other/b.rs".to_string()], std::slice::from_ref(&bef), std::slice::from_ref(&aft), 6).is_empty());
    let hit = detect_shallow_split_appeasement_with_arity(&["src/core/b.rs".to_string()], &[bef], &[aft], 6);
    assert_eq!(hit.len(), 1);
    assert!(hit[0].detail.contains("0 -> 1"));
}

#[test]
fn cg02_inherent_thin_vs_non_thin_and_tightened_filters() {
    let thin_a = parse_source("src/wrap_a.rs", Lang::Rust, "impl WrapA { pub fn send_frame(&mut self, buf: &[u8]) -> usize { self.inner.send_frame(buf) } }");
    let thin_b = parse_source("src/wrap_b.rs", Lang::Rust, "impl WrapB { pub fn send_frame(&mut self, buf: &[u8]) -> usize { self.inner.send_frame(buf) } }");
    assert!(!is_duplicate_symbol_pair(&thin_a.callables[0], &thin_b.callables[0]));

    let fat_a = parse_source("src/wrap_a.rs", Lang::Rust, "impl WrapA { pub fn send_frame(&mut self, buf: &[u8]) -> usize { self.inner.send_frame(buf.len() + 1) } }");
    let fat_b = parse_source("src/wrap_b.rs", Lang::Rust, "impl WrapB { pub fn send_frame(&mut self, buf: &[u8]) -> usize { self.inner.send_frame(buf.len() + 1) } }");
    assert!(is_duplicate_symbol_pair(&fat_a.callables[0], &fat_b.callables[0]));
    assert_eq!(detect_cg02_duplicates(&[fat_a, fat_b], &[]).len(), 1);

    // Non-pub Rust free functions and run_cli across distinct files do not collide.
    let priv_a = parse_source("src/a.rs", Lang::Rust, "fn helper_parse(x: u32) -> u32 { x }\npub fn run_cli() {}\n");
    let priv_b = parse_source("src/b.rs", Lang::Rust, "fn helper_parse(x: u32) -> u32 { x + 1 }\npub fn run_cli() {}\n");
    assert!(detect_cg02_duplicates(&[priv_a, priv_b], &[]).is_empty());

    // verify_*.py inside tools/scripts/bench* recognized as test paths.
    assert!(is_test_path("tools/verify_parity.py"));
    assert!(is_test_path("scripts/verify_e2e.py"));
    assert!(is_test_path("bench_suite/verify_latency.py"));
    assert!(!is_test_path("src/verify_signature.py"));

    // Live triage_rules.toml backend_tokens govern RTOS sibling detection (not hardcoded defaults).
    let (cfg, pack) = load_live_config();
    assert!(!is_sibling_backend_peer("src/timer_freertos.c", "src/timer_zephyr.c"));
    assert!(is_sibling_backend_peer_with_config(
        "src/timer_freertos.c",
        "src/timer_zephyr.c",
        &cfg.backend_tokens,
        &cfg.backend_parent_dirs,
    ));
    let rtos_a = parse_source("src/timer_freertos.c", Lang::C, "int timer_start_tick(int x) { return x; }");
    let rtos_b = parse_source("src/timer_zephyr.c", Lang::C, "int timer_start_tick(int x) { return x + 1; }");
    assert_eq!(detect_cg02_duplicates(&[rtos_a.clone(), rtos_b.clone()], &[]).len(), 1);
    assert!(detect_cg02_duplicates_with_config(&[rtos_a, rtos_b], &cfg).is_empty());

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
    let sw_parsed = parse_source_with_config("src/sw.rs", Lang::Rust, rs_swallow, Some(&cfg), Some(&pack));
    let sw_hits = rule_hits_for(&sw_parsed, "cg09.error_swallow");
    assert!(
        !sw_hits.iter().any(|(_, s)| s.contains("unwrap_or_default")),
        "bound unwrap_or_default() must not flag: {sw_hits:?}"
    );
    assert!(!sw_hits.iter().any(|(l, _)| *l == 4), "bound res.ok() must not flag: {sw_hits:?}");
    assert!(sw_hits.iter().any(|(l, _)| *l == 5));
    assert!(sw_hits.iter().any(|(l, _)| *l == 6));

    // build_centered_window centers cleanly around target line.
    let lines = (1..=20).map(|i| format!("line_{i}")).collect::<Vec<_>>().join("\n");
    let (s, e, body) = build_centered_window(&lines, 10, 2);
    assert_eq!((s, e), (8, 12));
    assert!(body.contains("8: line_8") && body.contains("10: line_10") && body.contains("12: line_12"));

    // build_focal_slice budget accounting.
    let mut flines = vec!["struct Holder {".to_string(), "    x: u32,".to_string(), "}".to_string(), String::new(), "impl Holder {".to_string(), "    fn big(&mut self) {".to_string()];
    for i in 0..115 {
        flines.push(format!("        let _v{i} = {i};"));
    }
    flines.push("    }".to_string());
    flines.push("}".to_string());
    let src = flines.join("\n");
    let fp = parse_source("src/holder.rs", Lang::Rust, &src);
    let slice = build_focal_slice(&PathBuf::from("."), "src/holder.rs", "big", ModelTier::Lite, &fp, &src).unwrap();
    assert_eq!(slice.start_line, 1);
    assert!(slice.content.trim_end().ends_with('}'));
    assert!(slice.content.lines().count() <= ModelTier::Lite.focal_max_lines());
}

#[test]
fn wave1a_registered_gates_merged_queries_and_rule_metadata() {
    let empty = BTreeSet::new();
    assert!(is_registered_or_builtin_gate("CG-01", &empty));
    assert!(is_registered_or_builtin_gate("CG-18", &empty));
    assert!(!is_registered_or_builtin_gate("CG-19", &empty));
    assert!(!is_registered_or_builtin_gate("cg-1", &empty));
    assert!(!is_registered_or_builtin_gate("PCB-00", &empty));
    assert!(!is_registered_or_builtin_gate("PCB-01", &empty));

    let valid: BTreeSet<String> = ["PCB-01", "ZEP-01"].into_iter().map(String::from).collect();
    assert!(is_registered_or_builtin_gate("PCB-01", &valid));
    assert!(is_registered_or_builtin_gate("ZEP-01", &valid));
    assert!(!is_registered_or_builtin_gate("PCB-00", &valid));
    assert!(!is_registered_or_builtin_gate("cg-1", &valid));
    assert!(!is_registered_or_builtin_gate("CG-01", &valid));

    let (cfg, live_pack) = load_live_config();
    let d1 = common::make_temp_dir("w1a", "merge_d1");
    let d2 = common::make_temp_dir("w1a", "merge_d2");
    fs::write(
        d1.join("rust.scm"),
        "((call_expression function: (_) @_f) @gate.PCB-01.pin_drv (#match? @_f \"set_pin\"))\n",
    )
    .unwrap();
    fs::write(
        d2.join("rust.scm"),
        "((call_expression function: (_) @_z) @gate.zep01.irq_api (#match? @_z \"irq_unlock\"))\n",
    )
    .unwrap();
    let merged = QueryPack::load_merged_from_dirs(&[d1.clone(), d2.clone()], &cfg.rules, &valid)
        .expect("merged plugin queries with PCB-01/ZEP-01 must compile");
    let rs_src = "fn run() { set_pin(); irq_unlock(); }\n";
    let p = parse_source_with_config("src/hw.rs", Lang::Rust, rs_src, Some(&cfg), Some(&merged));
    assert!(p.rule_hits.iter().any(|h| h.gate == "PCB-01" && h.snippet.contains("set_pin")));
    assert!(p.rule_hits.iter().any(|h| h.gate == "ZEP-01" && h.snippet.contains("irq_unlock")));

    // Invalid query in second dir reports its exact file path and row.
    fs::write(d2.join("rust.scm"), "\n\n(not_a_node @x)\n").unwrap();
    let err = QueryPack::load_merged_from_dirs(&[d1.clone(), d2.clone()], &cfg.rules, &valid)
        .err()
        .expect("bad merged query must fail closed");
    assert!(err.contains("rust.scm") && err.contains("row 3"), "err={err}");
    let _ = fs::remove_dir_all(&d1);
    let _ = fs::remove_dir_all(&d2);

    // requires_absent_rule, helper_only, and appeasement metadata populated on ScmRuleHit.
    let py_src = "def test_hil():\n    with open(hil_probe_lock):\n        return serial.Serial('/dev/ttyUSB0')\n";
    let py_p = parse_source_with_config("tests/test_hil.py", Lang::Python, py_src, Some(&cfg), Some(&live_pack));
    let open_hit = py_p.rule_hits.iter().find(|h| h.rule_id == "cg18.hil_open").unwrap();
    let lock_hit = py_p.rule_hits.iter().find(|h| h.rule_id == "cg18.hil_lock").unwrap();
    assert_eq!(open_hit.requires_absent_rule.as_deref(), Some("cg18.hil_lock"));
    assert!(!open_hit.helper_only);
    assert!(lock_hit.helper_only);

    let rs_app = "#[allow(dead_code)]\nfn f() { let _ = f(); }\n";
    let rs_p = parse_source_with_config("src/app.rs", Lang::Rust, rs_app, Some(&cfg), Some(&live_pack));
    assert!(rs_p.rule_hits.iter().any(|h| h.rule_id == "cg09.lint_gag" && h.appeasement == Some(AppeasementKind::LintGag)));
    assert!(rs_p.rule_hits.iter().any(|h| h.rule_id == "cg09.error_swallow" && h.appeasement == Some(AppeasementKind::ErrorSwallow)));
}

#[test]
fn wave1a_arg_int_range_and_enclosing_capture_combinators() {
    let (cfg, pack) = load_live_config();
    let c_src = r#"
void waiter(void) {
    xQueueReceive(q, buf, pdMS_TO_TICKS(0x10 + 10));
    xSemaphoreTake(s, pdMS_TO_TICKS(250));
    xSemaphoreTake(s, pdMS_TO_TICKS(251));
}
void non_waiter(void) {
    int ticks = pdMS_TO_TICKS(50);
    (void)ticks;
}
"#;
    let cp = parse_source_with_config("src/wait.c", Lang::C, c_src, Some(&cfg), Some(&pack));
    let c_hits: Vec<_> = cp.rule_hits.iter().filter(|h| h.rule_id == "cg13.short_poll_wait").collect();
    assert_eq!(c_hits.len(), 2, "expected only lines 3 and 4 in waiter(): {c_hits:?}");
    assert!(c_hits.iter().any(|h| h.line == 3));
    assert!(c_hits.iter().any(|h| h.line == 4));

    let rs_src = r#"
use std::time::Duration;
fn wait_rs() {
    let _a = Duration::from_millis(0x32);
    let _b = Duration::from_millis(251);
    let _c = Duration::from_millis(0);
}
"#;
    let rp = parse_source_with_config("src/wait.rs", Lang::Rust, rs_src, Some(&cfg), Some(&pack));
    let r_hits: Vec<_> = rp.rule_hits.iter().filter(|h| h.rule_id == "cg13.short_poll_wait").collect();
    assert_eq!(r_hits.len(), 1, "expected only 0x32=50ms hit: {r_hits:?}");
    assert_eq!(r_hits[0].line, 4);
}

#[test]
fn wave1a_tier2_resolve_comment_stripping_pattern_and_lightweight() {
    let (mut cfg, pack) = load_live_config();
    assert_eq!(resolve_file_lang(std::path::Path::new("drivers/Kconfig"), &cfg.languages), Some((Lang::Text, "kconfig".into())));
    assert_eq!(resolve_file_lang(std::path::Path::new("Kconfig.debug"), &cfg.languages), Some((Lang::Text, "kconfig".into())));
    assert_eq!(resolve_file_lang(std::path::Path::new("app/CMakeLists.txt"), &cfg.languages), Some((Lang::Text, "cmake".into())));
    assert_eq!(resolve_file_lang(std::path::Path::new("boards/app.overlay"), &cfg.languages), Some((Lang::Text, "devicetree".into())));
    assert_eq!(resolve_file_lang(std::path::Path::new("proofs/Safety.lean"), &cfg.languages), Some((Lang::Text, "lean".into())));
    assert_eq!(resolve_file_lang(std::path::Path::new("pcb/main.kicad_dru"), &cfg.languages), Some((Lang::Text, "kicad_dru".into())));
    assert_eq!(resolve_file_lang(std::path::Path::new("sim/filter.cir"), &cfg.languages), Some((Lang::Text, "spice".into())));
    assert_eq!(resolve_file_lang(std::path::Path::new("src/main.rs"), &cfg.languages), Some((Lang::Rust, "rust".into())));

    cfg.rules.push(DeclarativeRuleSpec {
        id: "kconfig.default_n".into(),
        gate: "CG-14".into(),
        title: "Disabled feature default".into(),
        scope: RuleScope::NonTest,
        pattern: Some(r"\bFEATURE_FOO\b".into()),
        langs: vec!["kconfig".into()],
        include_comments: false,
        helper_only: false,
        requires_absent_rule: None,
        arg_int_range: None,
        requires_enclosing_capture: None,
        appeasement: None,
    });
    cfg.rules.push(DeclarativeRuleSpec {
        id: "rust.forbidden_tag".into(),
        gate: "CG-09".into(),
        title: "Forbidden marker in Rust".into(),
        scope: RuleScope::NonTest,
        pattern: Some(r"\bBANNED_MARKER\b".into()),
        langs: vec!["rust".into()],
        include_comments: false,
        helper_only: false,
        requires_absent_rule: None,
        arg_int_range: None,
        requires_enclosing_capture: None,
        appeasement: None,
    });

    let kcfg = "# FEATURE_FOO in comment\nconfig FEATURE_FOO\n    bool \"FEATURE_BAR\"\n";
    let kp = parse_source_with_config("drivers/Kconfig", Lang::Text, kcfg, Some(&cfg), Some(&pack));
    assert_eq!(kp.lang_id, "kconfig");
    assert!(!kp.identifiers.iter().any(|(l, id)| *l == 1 && id == "FEATURE_FOO"));
    assert!(kp.identifiers.iter().any(|(l, id)| *l == 2 && id == "FEATURE_FOO"));
    let khits = rule_snippets(&kp, "kconfig.default_n");
    assert_eq!(khits.len(), 1, "comment hit must be stripped: {:?}", kp.rule_hits);
    assert_eq!(kp.rule_hits.iter().find(|h| h.rule_id == "kconfig.default_n").unwrap().line, 2);

    let dts = "/* DTS_FAKE_BLK */\n// DTS_FAKE_LINE\n/ {\n    real_node = \"ok // keep\";\n};\n";
    let dp = parse_source_with_config("boards/x.dts", Lang::Text, dts, Some(&cfg), Some(&pack));
    assert_eq!(dp.lang_id, "devicetree");
    assert!(!dp.identifiers.iter().any(|(_, id)| id.starts_with("DTS_FAKE")));
    assert!(dp.identifiers.iter().any(|(l, id)| *l == 4 && id == "real_node"));
    assert!(!dp.identifiers.iter().any(|(l, id)| *l == 4 && id == "keep"));

    let rs_src = "// BANNED_MARKER\nfn real() { let BANNED_MARKER = 1; let _ = BANNED_MARKER; }\n";
    let rs_full = parse_source_with_config("src/p.rs", Lang::Rust, rs_src, Some(&cfg), Some(&pack));
    assert!(rs_full.rule_hits.iter().any(|h| h.rule_id == "rust.forbidden_tag" && h.line == 2));
    assert!(!rs_full.rule_hits.iter().any(|h| h.rule_id == "rust.forbidden_tag" && h.line == 1));
    let rs_lite = parse_source_lightweight("src/p.rs", Lang::Rust, rs_src, Some(&cfg));
    assert!(!rs_lite.callables.is_empty());
    assert!(rs_lite.identifiers.is_empty(), "lightweight must skip collect_identifiers");
    assert!(rs_lite.rule_hits.is_empty(), "lightweight must skip rules");
}

#[test]
fn wave1a_cfg_disambiguation_contract_grammars_and_rope_parity() {
    let (cfg, pack) = load_live_config();
    // .cfg disambiguation.
    assert!(!is_tlc_cfg_contract("setup.cfg", Some("[metadata]\nname = demo\n")));
    assert!(!is_tlc_cfg_contract("openocd/board.cfg", Some("source [find target.cfg]\n# INVARIANT fake\n")));
    assert!(!is_tlc_cfg_contract("haproxy.cfg", Some("global\n    maxconn 128\n")));
    assert!(is_tlc_cfg_contract("formal/Model.cfg", None));
    assert!(is_tlc_cfg_contract("specs/Model.cfg", None));
    assert!(is_tlc_cfg_contract("tla/Model.cfg", None));
    assert!(is_tlc_cfg_contract("other/m.cfg", Some("SPECIFICATION Spec\nINVARIANT Safe\n")));
    assert!(!is_contract_file("setup.cfg", Some("[metadata]\nname = demo\n"), &cfg.contract_grammars));
    assert!(is_contract_file("formal/Model.cfg", None, &cfg.contract_grammars));
    assert!(is_contract_file("proof/Safe.lean", None, &cfg.contract_grammars));
    assert!(is_contract_file("pcb/main.kicad_dru", None, &cfg.contract_grammars));
    assert!(is_contract_file("sim/amp.cir", None, &cfg.contract_grammars));
    assert!(detect_formal_contract_weakening_with_config(
        "openocd/board.cfg",
        Some("adapter speed 4000\n"),
        Some("adapter speed 1000\n"),
        &cfg.contract_grammars,
    )
    .is_empty());

    // Lean 4: nested comment sorry ignored, real sorry added & deleted theorem flagged.
    let lean_bef = "/- /- sorry -/ -/\n-- admit\ntheorem safe : True := trivial\n";
    let lean_aft = "theorem safe : True := by\n  sorry\n";
    let d_lean_sorry = detect_formal_contract_weakening_with_config("proof/Safe.lean", Some(lean_bef), Some(lean_aft), &cfg.contract_grammars);
    assert!(d_lean_sorry.iter().any(|d| d.detail.contains("sorry/admit")), "d={d_lean_sorry:?}");
    let d_lean_del = detect_formal_contract_weakening_with_config("proof/Safe.lean", Some(lean_bef), None, &cfg.contract_grammars);
    assert!(d_lean_del.iter().any(|d| d.detail.contains("theorem/lemma")), "d={d_lean_del:?}");

    // Kani & CBMC grammars.
    let kani_bef = "#[kani::proof]\nfn check() { kani::assume(true); }\n";
    let kani_aft = "// #[kani::proof]\nfn check() { kani::assume(true); kani::assume(false); }\n";
    let d_kani = detect_formal_contract_weakening_with_config("src/k.rs", Some(kani_bef), Some(kani_aft), &cfg.contract_grammars);
    assert!(d_kani.iter().any(|d| d.detail.contains("kani::proof")), "d={d_kani:?}");
    assert!(d_kani.iter().any(|d| d.detail.contains("kani::assume")), "d={d_kani:?}");
    let kani_lit_aft = "fn demo() -> &'static str { r#\"fn d() { kani::assume(x > 0); }\"# }\n";
    let d_kani_lit = detect_formal_contract_weakening_with_config(
        "tests/k_lit.rs",
        Some("fn demo() -> &'static str { \"\" }\n"),
        Some(kani_lit_aft),
        &cfg.contract_grammars,
    );
    assert!(d_kani_lit.is_empty(), "raw string literal must not trigger kani_rs: {d_kani_lit:?}");
    let d_cbmc = detect_formal_contract_weakening_with_config(
        "src/k.c",
        Some("void f(void) { __CPROVER_assume(1); }\n"),
        Some("void f(void) { __CPROVER_assume(1); __CPROVER_assume(2); }\n"),
        &cfg.contract_grammars,
    );
    assert!(d_cbmc.iter().any(|d| d.detail.contains("__CPROVER_assume")), "d={d_cbmc:?}");

    // KiCad DRC & SPICE .meas (mid-line '*' multiplication must not break line parsing).
    let dru_bef = "# (rule \"commented\")\n(rule \"clearance\" (constraint clearance (min 0.2mm)))\n";
    let dru_aft = "(version 1)\n";
    let d_dru = detect_formal_contract_weakening_with_config("pcb/a.kicad_dru", Some(dru_bef), Some(dru_aft), &cfg.contract_grammars);
    assert_eq!(d_dru.len(), 1, "d={d_dru:?}");
    assert!(d_dru[0].detail.contains("DRC rule"));

    let spice_bef = "* .meas commented\n.meas tran pwr AVG v(1)*i(1)\n.measure tran vmax MAX v(1)\n";
    let spice_aft = "* header\n.meas tran pwr AVG v(1)*i(1)\n";
    let d_spice = detect_formal_contract_weakening_with_config("sim/a.cir", Some(spice_bef), Some(spice_aft), &cfg.contract_grammars);
    assert_eq!(d_spice.len(), 1, "d={d_spice:?}");
    assert!(d_spice[0].detail.contains("2 -> 1"), "d={d_spice:?}");

    // O(M+P) build_rope_context_with_config parity with find_coupled_field_peers + Rust test weakening coexisting with kani_rs.
    let root = common::make_temp_dir("w1a", "rope_parity");
    let src_a = "struct Engine { epoch_gen: u64, tick_seq: u32 }\nfn bump_a(e: &mut Engine) { e.epoch_gen = 1; }\n";
    let src_b = "fn bump_b(e: &mut Engine) { e.tick_seq = 2; }\n";
    let nb1_src = "fn read_epoch(e: &Engine) -> u64 { e.epoch_gen }\n";
    let nb2_src = "fn read_tick(e: &Engine) -> u32 { e.tick_seq }\n";
    let pa = parse_source_with_config("src/a.rs", Lang::Rust, src_a, Some(&cfg), Some(&pack));
    let pb = parse_source_with_config("src/b.rs", Lang::Rust, src_b, Some(&cfg), Some(&pack));
    let nb1 = parse_source_with_config("src/nb1.rs", Lang::Rust, nb1_src, Some(&cfg), Some(&pack));
    let nb2 = parse_source_with_config("src/nb2.rs", Lang::Rust, nb2_src, Some(&cfg), Some(&pack));
    let add_a: BTreeSet<usize> = [2].into_iter().collect();
    let add_b: BTreeSet<usize> = [1].into_iter().collect();
    let neighbors = vec![nb1, nb2];
    let mut expected_keys: BTreeSet<_> = find_coupled_field_peers(&pa, &add_a, &neighbors)
        .into_iter()
        .chain(find_coupled_field_peers(&pb, &add_b, &neighbors))
        .map(|p| (p.file, p.callable, p.owner_type, p.field))
        .collect();
    // pb alone doesn't declare Engine, so check pa parity directly and verify hoisted index resolves pb too!
    let bef_t = "#[test]\nfn t() { assert_eq!(1, 1); }\n";
    let aft_t = "#[test]\nfn t() { assert!(Ok::<(), ()>(()).is_ok()); }\n";
    let btp = parse_source_with_config("tests/t.rs", Lang::Rust, bef_t, Some(&cfg), Some(&pack));
    let atp = parse_source_with_config("tests/t.rs", Lang::Rust, aft_t, Some(&cfg), Some(&pack));
    let ctx = build_rope_context_with_config(
        &root,
        &[
            (None, pa, None, src_a.into(), add_a),
            (None, pb, None, src_b.into(), add_b),
            (Some(btp), atp, Some(bef_t.into()), aft_t.into(), BTreeSet::new()),
        ],
        &[],
        &neighbors,
        &cfg,
    );
    let actual_keys: BTreeSet<_> = ctx
        .field_peers
        .iter()
        .map(|p| (p.file.clone(), p.callable.clone(), p.owner_type.clone(), p.field.clone()))
        .collect();
    expected_keys.insert(("src/nb2.rs".into(), "read_tick".into(), "Engine".into(), "tick_seq".into()));
    assert_eq!(actual_keys, expected_keys);
    assert!(
        ctx.appeasements.iter().any(|a| a.kind == AppeasementKind::AssertionWeakening && a.file == "tests/t.rs"),
        "Rust test weakening must still run alongside kani_rs contract grammar: {:?}",
        ctx.appeasements
    );
    let _ = fs::remove_dir_all(&root);
}
