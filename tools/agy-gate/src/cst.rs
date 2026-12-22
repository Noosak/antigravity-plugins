use crate::types::{
    CallableNode, CognitiveReport, ConditionalGuard, FieldAccess, FocalSlice, ImportEdge, Lang,
    ModelTier, ParsedFile, StateIsland, StateTypeNode, SymbolScope, TriageThresholds,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use tree_sitter::{Language, Node, Parser, Query, QueryCursor, StreamingIterator};

const COMPILER_INTRINSIC_MACROS: &[&str] = &[
    "__GNUC__",
    "__GNUC_MINOR__",
    "__GNUC_PATCHLEVEL__",
    "__GNUC_STDC_INLINE__",
    "__clang__",
    "__clang_major__",
    "__clang_minor__",
    "__clang_patchlevel__",
    "_MSC_VER",
    "_MSC_FULL_VER",
    "__cplusplus",
    "__STDC__",
    "__STDC_VERSION__",
    "__STRICT_ANSI__",
    "__has_attribute",
    "__has_builtin",
    "__has_feature",
    "__has_extension",
    "__has_include",
    "__has_c_attribute",
    "__has_cpp_attribute",
];

const C_WAIT_APIS: &[&str] = &[
    "xQueueReceive",
    "xSemaphoreTake",
    "ulTaskNotifyTake",
    "xEventGroupWaitBits",
    "k_sem_take",
    "k_msgq_get",
];

const C_SHORT_TIMEOUT_MACROS: &[&str] = &["pdMS_TO_TICKS", "K_MSEC"];

const BACKEND_TOKENS: &[&str] = &[
    "win",
    "win32",
    "windows",
    "linux",
    "unix",
    "posix",
    "macos",
    "darwin",
    "apple",
    "bsd",
    "freebsd",
    "openbsd",
    "netbsd",
    "freertos",
    "zephyr",
    "esp",
    "esp32",
    "stm32",
    "nrf",
    "rp2040",
    "baremetal",
    "sil",
    "sim",
    "mock",
    "stub",
    "host",
    "target",
    "dummy",
    "null",
];

const BACKEND_PARENT_DIRS: &[&str] = &[
    "backend",
    "backends",
    "port",
    "ports",
    "os",
    "arch",
    "board",
    "boards",
    "platform",
    "platforms",
    "pal",
    "hal",
    "osal",
    "target",
    "targets",
    "driver",
    "drivers",
];

const LIFECYCLE_PAIRS: &[(&str, &str)] = &[
    ("acquire", "release"),
    ("connect", "disconnect"),
    ("connect", "isolate"),
    ("open", "close"),
    ("init", "deinit"),
    ("start", "stop"),
    ("enable", "disable"),
    ("lock", "unlock"),
    ("enter", "exit"),
    ("enter", "leave"),
    ("alloc", "free"),
    ("register", "unregister"),
    ("mount", "unmount"),
    ("attach", "detach"),
    ("bind", "unbind"),
    ("subscribe", "unsubscribe"),
    ("create", "destroy"),
    ("setup", "teardown"),
];

pub fn ts_language(lang: Lang) -> Language {
    match lang {
        Lang::Rust => tree_sitter_rust::LANGUAGE.into(),
        Lang::C => tree_sitter_c::LANGUAGE.into(),
        Lang::Cpp => tree_sitter_cpp::LANGUAGE.into(),
        Lang::Python => tree_sitter_python::LANGUAGE.into(),
        Lang::Bash => tree_sitter_bash::LANGUAGE.into(),
    }
}

pub fn compile_scm_query(lang: Lang, scm_src: &str) -> Result<Query, String> {
    Query::new(&ts_language(lang), scm_src).map_err(|e| {
        format!(
            "tree-sitter query error at offset {} (row {}, col {}): {:?}",
            e.offset,
            e.row + 1,
            e.column + 1,
            e.kind
        )
    })
}

pub struct QueryPack {
    queries: BTreeMap<Lang, Query>,
}

impl QueryPack {
    pub fn empty() -> Self {
        Self {
            queries: BTreeMap::new(),
        }
    }

    pub fn load_from_dir(dir: &Path) -> Result<Self, String> {
        let specs = [
            (Lang::Rust, "rust.scm"),
            (Lang::C, "c.scm"),
            (Lang::Cpp, "cpp.scm"),
            (Lang::Python, "python.scm"),
            (Lang::Bash, "bash.scm"),
        ];
        let mut queries = BTreeMap::new();
        for (lang, fname) in specs {
            let path = dir.join(fname);
            let scm_src = match std::fs::read_to_string(&path) {
                Ok(s) => s,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(format!("failed to read {}: {e}", path.display()));
                }
            };
            let q = compile_scm_query(lang, &scm_src)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            queries.insert(lang, q);
        }
        Ok(Self { queries })
    }

    pub fn get(&self, lang: Lang) -> Option<&Query> {
        self.queries.get(&lang)
    }
}

fn push_hit_dedup(vec: &mut Vec<(usize, String)>, line: usize, snip: String) {
    if !snip.is_empty() && !vec.iter().any(|(l, s)| *l == line && *s == snip) {
        vec.push((line, snip));
    }
}

fn compact_node_snippet(node: Node, src: &str, line: usize) -> String {
    let raw = node_text(node, src).trim();
    if !raw.is_empty() && !raw.contains('\n') && raw.len() <= 240 {
        raw.to_string()
    } else {
        line_snippet(src, line)
    }
}

fn is_comment_kind(kind: &str) -> bool {
    matches!(kind, "comment" | "line_comment" | "block_comment")
}

fn is_inside_comment(node: Node) -> bool {
    let mut cur = Some(node);
    while let Some(n) = cur {
        if is_comment_kind(n.kind()) {
            return true;
        }
        cur = n.parent();
    }
    false
}

fn node_preceding_rust_attrs_are_test(node: Node, src: &str) -> bool {
    let mut sib = node.prev_named_sibling();
    while let Some(s) = sib {
        match s.kind() {
            "attribute_item" => {
                let raw = node_text(s, src);
                if rust_attr_is_cfg_test(raw) || rust_attr_is_test(raw) {
                    return true;
                }
            }
            "line_comment" | "block_comment" => {}
            _ => break,
        }
        sib = s.prev_named_sibling();
    }
    false
}

fn node_in_test_scope(node: Node, lang: Lang, src: &str) -> bool {
    let mut cur = Some(node);
    while let Some(n) = cur {
        let kind = n.kind();
        match lang {
            Lang::Rust => match kind {
                "mod_item" => {
                    if node_preceding_rust_attrs_are_test(n, src) {
                        return true;
                    }
                }
                "function_item" => {
                    if node_preceding_rust_attrs_are_test(n, src) {
                        return true;
                    }
                    if let Some(name) = n.child_by_field_name("name") {
                        if node_text(name, src).starts_with("test_") {
                            return true;
                        }
                    }
                }
                _ => {}
            },
            Lang::C | Lang::Cpp => {
                if kind == "function_definition" {
                    if let Some(decl) = n.child_by_field_name("declarator") {
                        if let Some(fn_decl) = c_find_function_declarator(decl) {
                            let (_, maybe_name) = fn_decl
                                .child_by_field_name("declarator")
                                .map(|d| c_extract_declarator_ident(d, src))
                                .unwrap_or((None, None));
                            if let Some(name) = maybe_name {
                                if name.starts_with("test_") || name.starts_with("TEST_") {
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
            Lang::Python | Lang::Bash => {
                if kind == "function_definition" {
                    if let Some(name) = n.child_by_field_name("name") {
                        if node_text(name, src).starts_with("test_") {
                            return true;
                        }
                    }
                }
            }
        }
        cur = n.parent();
    }
    false
}

fn normalize_gate_id(raw: &str) -> String {
    let up = raw.to_ascii_uppercase();
    if let Some(digits) = up.strip_prefix("CG-") {
        if digits.len() == 1 && digits.chars().all(|c| c.is_ascii_digit()) {
            format!("CG-0{digits}")
        } else {
            format!("CG-{digits}")
        }
    } else if let Some(digits) = up.strip_prefix("CG") {
        if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
            if digits.len() == 1 {
                format!("CG-0{digits}")
            } else {
                format!("CG-{digits}")
            }
        } else {
            up
        }
    } else {
        up
    }
}

fn apply_query_pack(
    root: Node,
    src: &str,
    lang: Lang,
    query: &Query,
    parsed: &mut ParsedFile,
) {
    let file_is_cfg_test = lang == Lang::Rust && {
        let mut c = root.walk();
        let found = root.named_children(&mut c).any(|ch| {
            ch.kind() == "inner_attribute_item" && rust_attr_is_cfg_test(node_text(ch, src))
        });
        found
    };
    let path_is_test = is_test_path(&parsed.path);
    let cap_names = query.capture_names();
    let mut cursor = QueryCursor::new();
    let mut matches = cursor.matches(query, root, src.as_bytes());
    while let Some(m) = matches.next() {
        for cap in m.captures {
            let Some(&cap_name) = cap_names.get(cap.index as usize) else {
                continue;
            };
            if cap_name.starts_with('_') {
                continue;
            }
            let node = cap.node;
            let allow_comment = cap_name == "gag.lint" && is_comment_kind(node.kind());
            if !allow_comment && is_inside_comment(node) {
                continue;
            }
            let in_test = file_is_cfg_test || node_in_test_scope(node, lang, src);
            let line = node_line(node);
            let snip = compact_node_snippet(node, src, line);
            if snip.is_empty() {
                continue;
            }

            match cap_name {
                "cg18.hil_open" => push_hit_dedup(&mut parsed.hil_open_hits, line, snip),
                "cg18.hil_lock" => push_hit_dedup(&mut parsed.hil_lock_hits, line, snip),
                "cg18.sleep" => push_hit_dedup(&mut parsed.cg18_sleep_hits, line, snip),
                "cg18.bare_err" => {
                    if in_test || path_is_test {
                        push_hit_dedup(&mut parsed.cg18_bare_err_asserts, line, snip);
                    }
                }
                "cg06.abort" => {
                    if !in_test {
                        push_hit_dedup(&mut parsed.cg06_abort_hits, line, snip);
                    }
                }
                "cg07.dirty" => {
                    if !in_test {
                        push_hit_dedup(&mut parsed.cg07_dirty_hits, line, snip);
                    }
                }
                "cg09.panic" => {
                    if !in_test {
                        push_hit_dedup(&mut parsed.cg09_panic_hits, line, snip);
                    }
                }
                "cg09.swallow" => {
                    if !in_test {
                        push_hit_dedup(&mut parsed.error_swallows, line, snip);
                    }
                }
                "cg10.spawn" => {
                    if !in_test {
                        push_hit_dedup(&mut parsed.cg10_spawn_hits, line, snip);
                    }
                }
                "cg10.alloc" => {
                    if !in_test {
                        push_hit_dedup(&mut parsed.cg10_alloc_hits, line, snip);
                    }
                }
                "cg11.wall_clock" => {
                    if !in_test {
                        push_hit_dedup(&mut parsed.cg11_wall_clock_hits, line, snip);
                    }
                }
                "gag.lint" => {
                    if !in_test {
                        push_hit_dedup(&mut parsed.lint_gags, line, snip);
                    }
                }
                other if other.starts_with("gate.") => {
                    if let Some((cg_raw, slug)) = other["gate.".len()..].split_once('.') {
                        if !cg_raw.is_empty() && !slug.is_empty() {
                            let gate_id = normalize_gate_id(cg_raw);
                            if gate_id == "CG-18" || !in_test {
                                let rule_title = format!("Declarative .scm rule ({slug})");
                                if !parsed.scm_gate_hits.iter().any(|(g, r, l, s)| {
                                    g == &gate_id && r == &rule_title && *l == line && s == &snip
                                }) {
                                    parsed
                                        .scm_gate_hits
                                        .push((gate_id, rule_title, line, snip));
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

pub fn parse_source_with_config(
    path: &str,
    lang: Lang,
    source: &str,
    compiler_macros: &[String],
    queries: Option<&QueryPack>,
) -> ParsedFile {
    let mut parsed = ParsedFile {
        path: normalize_slashes(path),
        lang,
        lines_total: source.lines().count(),
        has_parse_error: false,
        callables: Vec::new(),
        types: Vec::new(),
        field_accesses: Vec::new(),
        imports: Vec::new(),
        guards: Vec::new(),
        lint_gags: Vec::new(),
        error_swallows: Vec::new(),
        assertion_count: 0,
        eq_assertion_count: 0,
        test_fn_count: 0,
        cg07_dirty_hits: Vec::new(),
        cg06_abort_hits: Vec::new(),
        cg10_spawn_hits: Vec::new(),
        cg10_alloc_hits: Vec::new(),
        cg11_wall_clock_hits: Vec::new(),
        cg13_short_timeout_hits: Vec::new(),
        cg09_panic_hits: Vec::new(),
        cg18_sleep_hits: Vec::new(),
        cg18_bare_err_asserts: Vec::new(),
        hil_open_hits: Vec::new(),
        hil_lock_hits: Vec::new(),
        scm_gate_hits: Vec::new(),
    };

    let mut parser = Parser::new();
    if parser.set_language(&ts_language(lang)).is_err() {
        parsed.has_parse_error = true;
        return parsed;
    }
    let Some(tree) = parser.parse(source, None) else {
        parsed.has_parse_error = true;
        return parsed;
    };
    let root = tree.root_node();
    parsed.has_parse_error = root.has_error();

    match lang {
        Lang::C | Lang::Cpp => parse_c_cpp(root, source, compiler_macros, &mut parsed),
        Lang::Rust => parse_rust(root, source, &mut parsed),
        Lang::Python => parse_python(root, source, &mut parsed),
        Lang::Bash => parse_bash(root, source, &mut parsed),
    }

    if let Some(pack) = queries {
        if let Some(query) = pack.get(lang) {
            apply_query_pack(root, source, lang, query, &mut parsed);
        }
    }

    parsed
}

pub fn parse_source(path: &str, lang: Lang, source: &str) -> ParsedFile {
    parse_source_with_config(path, lang, source, &[], None)
}

pub fn parse_file(repo_root: &Path, rel_path: &str) -> Option<ParsedFile> {
    let lang = Lang::from_path(Path::new(rel_path))?;
    let full = repo_root.join(rel_path);
    let source = std::fs::read_to_string(full).ok()?;
    Some(parse_source(rel_path, lang, &source))
}

pub(crate) fn normalize_slashes(p: &str) -> String {
    p.replace('\\', "/")
}

fn node_text<'a>(node: Node, src: &'a str) -> &'a str {
    node.utf8_text(src.as_bytes()).unwrap_or("")
}

fn node_line(node: Node) -> usize {
    node.start_position().row + 1
}

fn node_end_line(node: Node) -> usize {
    node.end_position().row + 1
}

fn line_snippet(src: &str, line_1idx: usize) -> String {
    src.lines()
        .nth(line_1idx.saturating_sub(1))
        .map(|s| {
            let t = s.trim();
            if t.len() > 240 {
                let mut end = 240;
                while !t.is_char_boundary(end) {
                    end -= 1;
                }
                t[..end].to_string()
            } else {
                t.to_string()
            }
        })
        .unwrap_or_default()
}

fn dedup_push(vec: &mut Vec<String>, val: String) {
    if !val.is_empty() && !vec.contains(&val) {
        vec.push(val);
    }
}

pub(crate) fn is_header_path(path: &str) -> bool {
    matches!(
        Path::new(path)
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref(),
        Some("h" | "hpp" | "hh" | "hxx")
    )
}

pub(crate) fn is_test_path(path: &str) -> bool {
    let norm = normalize_slashes(path).to_ascii_lowercase();
    let file_name = norm.rsplit('/').next().unwrap_or(&norm);
    if file_name.starts_with("test_")
        || file_name.starts_with("bench_")
        || file_name.ends_with("_tests.rs")
        || file_name.ends_with("_tests.py")
        || file_name == "tests.rs"
        || file_name == "test.rs"
        || file_name == "tests.py"
        || file_name == "test.py"
    {
        return true;
    }
    if let Some((stem, _)) = file_name.rsplit_once('.') {
        if stem.ends_with("_test") || stem.ends_with("_tests") {
            return true;
        }
    }
    norm.split('/').any(|seg| {
        matches!(
            seg,
            "tests"
                | "test"
                | "benches"
                | "bench"
                | "live-bench"
                | "hil"
                | "examples"
                | "fuzz"
                | "sim"
                | "cosim"
        )
    })
}

pub(crate) fn is_dirty_busy_ident(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with("_if_dirty")
        || lower.ends_with("_on_dirty")
        || lower.ends_with("_if_busy")
        || lower.ends_with("_on_busy")
    {
        return false;
    }
    for prefix in ["was_", "prev_", "had_", "old_", "saved_"] {
        if lower.starts_with(prefix) && (lower.ends_with("dirty") || lower.ends_with("busy")) {
            return false;
        }
    }
    lower == "dirty"
        || lower == "is_dirty"
        || lower == "busy"
        || lower == "is_busy"
        || lower.ends_with("_dirty")
        || lower.ends_with("_busy")
}

fn is_dirty_busy_field_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(lower.as_str(), "dirty" | "is_dirty" | "busy" | "is_busy")
}

fn is_c_assignment_lhs(node: Node) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    match parent.kind() {
        "assignment_expression" => parent
            .child_by_field_name("left")
            .map(|l| l.id() == node.id())
            .unwrap_or(false),
        "update_expression" => true,
        _ => false,
    }
}

fn unwrap_c_parens(mut node: Node) -> Node {
    while node.kind() == "parenthesized_expression" {
        if let Some(inner) = node.named_child(0) {
            node = inner;
        } else {
            break;
        }
    }
    node
}

fn c_extract_declarator_ident(mut node: Node, src: &str) -> (Option<String>, Option<String>) {
    loop {
        match node.kind() {
            "identifier" | "field_identifier" | "type_identifier" => {
                return (None, Some(node_text(node, src).to_string()));
            }
            "qualified_identifier" => {
                let scope = node
                    .child_by_field_name("scope")
                    .map(|s| node_text(s, src).trim_end_matches("::").to_string());
                let name = node
                    .child_by_field_name("name")
                    .map(|n| node_text(n, src).to_string());
                if name.is_some() {
                    return (scope, name);
                }
                return (None, Some(node_text(node, src).to_string()));
            }
            "destructor_name" => return (None, Some(node_text(node, src).to_string())),
            "pointer_declarator"
            | "parenthesized_declarator"
            | "array_declarator"
            | "function_declarator"
            | "attributed_declarator"
            | "reference_declarator"
            | "bitfield_clause"
            | "init_declarator" => {
                if let Some(inner) = node.child_by_field_name("declarator") {
                    node = inner;
                } else if let Some(inner) = node.named_child(0) {
                    node = inner;
                } else {
                    return (None, None);
                }
            }
            _ => {
                if let Some(inner) = node.child_by_field_name("declarator") {
                    node = inner;
                } else {
                    return (None, None);
                }
            }
        }
    }
}

fn c_find_function_declarator(mut node: Node) -> Option<Node> {
    loop {
        match node.kind() {
            "function_declarator" => return Some(node),
            "pointer_declarator"
            | "parenthesized_declarator"
            | "attributed_declarator"
            | "reference_declarator" => {
                if let Some(inner) = node.child_by_field_name("declarator") {
                    node = inner;
                } else {
                    let inner = node.named_child(0)?;
                    node = inner;
                }
            }
            _ => return None,
        }
    }
}

fn c_count_params(param_list: Node, src: &str) -> usize {
    let mut count = 0usize;
    let mut cursor = param_list.walk();
    let mut params = Vec::new();
    for ch in param_list.named_children(&mut cursor) {
        if matches!(
            ch.kind(),
            "parameter_declaration" | "optional_parameter_declaration"
        ) {
            params.push(ch);
        }
    }
    if params.len() == 1 {
        let p = params[0];
        let has_decl = p.child_by_field_name("declarator").is_some();
        let text = node_text(p, src).trim();
        if !has_decl && text == "void" {
            return 0;
        }
    }
    for _ in params {
        count += 1;
    }
    count
}

fn c_extract_func_qualifiers(fn_node: Node, decl_node: Node, src: &str) -> (bool, bool) {
    let mut is_static = false;
    let mut is_inline = false;
    let mut cursor = fn_node.walk();
    for ch in fn_node.children(&mut cursor) {
        if ch.start_byte() >= decl_node.start_byte() {
            break;
        }
        let txt = node_text(ch, src).trim();
        match ch.kind() {
            "storage_class_specifier" => {
                if txt == "static" {
                    is_static = true;
                } else if matches!(
                    txt,
                    "inline" | "__inline" | "__inline__" | "__forceinline"
                ) {
                    is_inline = true;
                }
            }
            "type_qualifier" | "inline" | "primitive_type" | "type_identifier" => {
                if matches!(
                    txt,
                    "inline" | "__inline" | "__inline__" | "__forceinline"
                ) {
                    is_inline = true;
                }
                if txt == "static" {
                    is_static = true;
                }
            }
            _ => {}
        }
    }
    // Also inspect prefix words before declarator for macro-wrapped qualifiers (e.g. static inline inside attributes).
    if fn_node.start_byte() < decl_node.start_byte() {
        let prefix = strip_c_comments(&src[fn_node.start_byte()..decl_node.start_byte()]);
        for tok in prefix.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            match tok {
                "static" => is_static = true,
                "inline" | "__inline" | "__inline__" | "__forceinline" => is_inline = true,
                _ => {}
            }
        }
    }
    (is_static, is_inline)
}

fn c_collect_fields(body: Node, src: &str, out: &mut Vec<String>) {
    let mut cursor = body.walk();
    for ch in body.named_children(&mut cursor) {
        match ch.kind() {
            "field_declaration" => {
                let mut fcursor = ch.walk();
                let mut found = false;
                for fc in ch.children_by_field_name("declarator", &mut fcursor) {
                    if let (_, Some(name)) = c_extract_declarator_ident(fc, src) {
                        dedup_push(out, name);
                        found = true;
                    }
                }
                if !found {
                    if let Some(d) = ch.child_by_field_name("declarator") {
                        if let (_, Some(name)) = c_extract_declarator_ident(d, src) {
                            dedup_push(out, name);
                        }
                    }
                }
            }
            "enumerator" => {
                if let Some(name_node) = ch.child_by_field_name("name") {
                    dedup_push(out, node_text(name_node, src).to_string());
                }
            }
            _ => {}
        }
    }
}

fn c_extract_directive_header(node: Node, src: &str) -> String {
    let raw = node_text(node, src);
    let mut header = String::new();
    for line in raw.lines() {
        let trimmed_end = line.trim_end();
        if !header.is_empty() {
            header.push('\n');
        }
        header.push_str(trimmed_end);
        if !trimmed_end.ends_with('\\') {
            break;
        }
    }
    header.trim().to_string()
}

fn c_is_compiler_cap_condition(cond_text: &str, extra_macros: &[String]) -> bool {
    let is_intrinsic = |ident: &str| {
        COMPILER_INTRINSIC_MACROS.contains(&ident) || extra_macros.iter().any(|m| m == ident)
    };
    let bytes = cond_text.as_bytes();
    let mut i = 0usize;
    let mut saw_intrinsic = false;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        // Skip C comments inside condition
        if ch == '/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == '/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            i += 1;
            while i < bytes.len()
                && ((bytes[i] as char).is_ascii_alphanumeric() || bytes[i] == b'_')
            {
                i += 1;
            }
            let ident = &cond_text[start..i];
            if ident == "defined" {
                continue;
            }
            if ident.starts_with("__has_") && is_intrinsic(ident) {
                saw_intrinsic = true;
                // Skip optional whitespace and balanced (...) argument to __has_*(...)
                while i < bytes.len() && (bytes[i] as char).is_ascii_whitespace() {
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == b'(' {
                    let mut depth = 0usize;
                    while i < bytes.len() {
                        if bytes[i] == b'(' {
                            depth += 1;
                        } else if bytes[i] == b')' {
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                i += 1;
                                break;
                            }
                        }
                        i += 1;
                    }
                }
                continue;
            }
            if is_intrinsic(ident) {
                saw_intrinsic = true;
                continue;
            }
            return false;
        }
        i += 1;
    }
    saw_intrinsic
}

fn c_preproc_body_only_defines(node: Node, src: &str, extra_macros: &[String]) -> bool {
    for i in 0..node.child_count() {
        let Some(ch) = node.child(i) else {
            continue;
        };
        let field = node.field_name_for_child(i as u32);
        // Skip directive header keywords and condition/name handled separately.
        if matches!(field, Some("condition" | "name")) {
            continue;
        }
        if !ch.is_named() {
            continue;
        }
        match ch.kind() {
            "preproc_def" | "preproc_function_def" | "preproc_undef" | "comment" => {}
            "preproc_else" => {
                if !c_preproc_body_only_defines(ch, src, extra_macros) {
                    return false;
                }
            }
            "preproc_elif" => {
                let cond = ch
                    .child_by_field_name("condition")
                    .map(|c| node_text(c, src))
                    .unwrap_or("");
                if !c_is_compiler_cap_condition(cond, extra_macros)
                    || !c_preproc_body_only_defines(ch, src, extra_macros)
                {
                    return false;
                }
            }
            "preproc_if" | "preproc_ifdef" => {
                if !c_is_compiler_cap_guard(ch, src, extra_macros) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

fn c_is_compiler_cap_guard(node: Node, src: &str, extra_macros: &[String]) -> bool {
    let cond_text = match node.kind() {
        "preproc_ifdef" => node
            .child_by_field_name("name")
            .map(|c| node_text(c, src))
            .unwrap_or(""),
        "preproc_if" | "preproc_elif" => node
            .child_by_field_name("condition")
            .map(|c| node_text(c, src))
            .unwrap_or(""),
        _ => return false,
    };
    c_is_compiler_cap_condition(cond_text, extra_macros)
        && c_preproc_body_only_defines(node, src, extra_macros)
}

fn c_is_header_include_guard(root: Node, target: Node, path: &str, src: &str) -> bool {
    if !is_header_path(path) || target.kind() != "preproc_ifdef" {
        return false;
    }
    let header = c_extract_directive_header(target, src);
    if !header.starts_with("#ifndef") {
        return false;
    }
    // Must be the first non-comment child of root.
    let mut rcursor = root.walk();
    for ch in root.named_children(&mut rcursor) {
        if ch.kind() == "comment" {
            continue;
        }
        if ch.id() != target.id() {
            return false;
        }
        break;
    }
    let Some(macro_node) = target.child_by_field_name("name") else {
        return false;
    };
    let guard_name = node_text(macro_node, src).trim();
    if guard_name.is_empty() {
        return false;
    }
    // Immediately followed (ignoring comments and the #ifndef name itself) by #define <guard_name>.
    let mut cursor = target.walk();
    for ch in target.named_children(&mut cursor) {
        if ch.id() == macro_node.id() || ch.kind() == "comment" {
            continue;
        }
        if ch.kind() == "preproc_def" {
            if let Some(def_name) = ch.child_by_field_name("name") {
                return node_text(def_name, src).trim() == guard_name;
            }
        }
        return false;
    }
    false
}

fn parse_short_timeout_arg(node: Node, src: &str) -> Option<(String, i128)> {
    if node.kind() != "call_expression" {
        return None;
    }
    let callee = node
        .child_by_field_name("function")
        .map(|f| node_text(f, src).trim())
        .unwrap_or("");
    if !C_SHORT_TIMEOUT_MACROS.contains(&callee) {
        return None;
    }
    let args = node.child_by_field_name("arguments")?;
    let first = args.named_child(0)?;
    let val = eval_int_expr(node_text(first, src), true).ok()?;
    if (1..=250).contains(&val) {
        Some((callee.to_string(), val))
    } else {
        None
    }
}

fn c_node_contains_short_timeout(node: Node, src: &str) -> Option<String> {
    if parse_short_timeout_arg(node, src).is_some() {
        return Some(node_text(node, src).trim().to_string());
    }
    let mut cursor = node.walk();
    for ch in node.named_children(&mut cursor) {
        if let Some(hit) = c_node_contains_short_timeout(ch, src) {
            return Some(hit);
        }
    }
    None
}

fn c_callee_leaf_name(func_node: Node, src: &str) -> String {
    match func_node.kind() {
        "identifier" => node_text(func_node, src).to_string(),
        "field_expression" => func_node
            .child_by_field_name("field")
            .map(|f| node_text(f, src).to_string())
            .unwrap_or_default(),
        "qualified_identifier" => func_node
            .child_by_field_name("name")
            .map(|n| node_text(n, src).to_string())
            .unwrap_or_default(),
        _ => node_text(func_node, src).trim().to_string(),
    }
}

struct CWalkCtx<'a> {
    in_conditional_else: bool,
    owner_type: Option<String>,
    enclosing_callable: Option<usize>,
    nesting_depth: usize,
    pending_short_timeouts: Vec<(usize, String)>,
    saw_wait_api_in_fn: bool,
    compiler_macros: &'a [String],
}

fn parse_c_cpp(root: Node, src: &str, compiler_macros: &[String], parsed: &mut ParsedFile) {
    let mut ctx = CWalkCtx {
        in_conditional_else: false,
        owner_type: None,
        enclosing_callable: None,
        nesting_depth: 0,
        pending_short_timeouts: Vec::new(),
        saw_wait_api_in_fn: false,
        compiler_macros,
    };
    walk_c_node(root, root, src, parsed, &mut ctx);
    if parsed.has_parse_error {
        recover_c_guards_on_error(src, compiler_macros, parsed);
    }
    // File-level fallback: if a file has both wait API calls and pending short timeouts, flag paired hits.
    if !ctx.pending_short_timeouts.is_empty() && ctx.saw_wait_api_in_fn {
        for (line, snip) in ctx.pending_short_timeouts {
            if !parsed
                .cg13_short_timeout_hits
                .iter()
                .any(|(l, _)| *l == line)
            {
                parsed.cg13_short_timeout_hits.push((line, snip));
            }
        }
    }
}

fn c_line_defines_macro(line: &str, macro_name: &str) -> bool {
    let t = line.trim_start();
    let Some(rest) = t.strip_prefix("#") else {
        return false;
    };
    let rest = rest.trim_start();
    let Some(after_def) = rest.strip_prefix("define") else {
        return false;
    };
    if !after_def.starts_with(|c: char| c.is_whitespace()) {
        return false;
    }
    let name = after_def
        .trim_start()
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .next()
        .unwrap_or("");
    name == macro_name
}

fn c_extract_directive_cond(line: &str) -> Option<(&'static str, &str)> {
    let t = line.trim_start();
    let rest = t.strip_prefix('#')?.trim_start();
    for (kw, tag) in [
        ("ifndef", "ifndef"),
        ("ifdef", "ifdef"),
        ("elif", "elif"),
        ("if", "if"),
    ] {
        if let Some(after) = rest.strip_prefix(kw) {
            if after.starts_with(|c: char| c.is_whitespace() || c == '(') {
                return Some((tag, after.trim()));
            }
        }
    }
    None
}

fn c_is_comment_or_blank(line: &str) -> bool {
    let t = line.trim();
    t.is_empty() || t.starts_with("//") || (t.starts_with("/*") && t.ends_with("*/"))
}

fn c_error_block_only_defines(lines: &[&str], start_idx: usize, extra_macros: &[String]) -> bool {
    let mut depth = 0usize;
    let mut i = start_idx + 1;
    while i < lines.len() {
        let t = lines[i].trim();
        if c_is_comment_or_blank(t) {
            i += 1;
            continue;
        }
        if let Some(rest) = t.strip_prefix('#') {
            let dir = rest.trim_start();
            if dir.starts_with("if") {
                depth += 1;
                if depth == 1 {
                    if let Some((_, cond)) = c_extract_directive_cond(t) {
                        if !c_is_compiler_cap_condition(cond, extra_macros) {
                            return false;
                        }
                    }
                }
            } else if dir.starts_with("endif") {
                if depth == 0 {
                    return true;
                }
                depth -= 1;
            } else if dir.starts_with("else") && depth == 0 {
                // Continue checking the #else branch for define-only content.
            } else if dir.starts_with("elif") && depth == 0 {
                if let Some((_, cond)) = c_extract_directive_cond(t) {
                    if !c_is_compiler_cap_condition(cond, extra_macros) {
                        return false;
                    }
                }
            } else if dir.starts_with("define") || dir.starts_with("undef") {
                // allowed
            } else {
                return false;
            }
        } else {
            return false;
        }
        i += 1;
    }
    true
}

fn is_call_callee(node: Node) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    if matches!(parent.kind(), "call_expression" | "call") {
        return parent
            .child_by_field_name("function")
            .is_some_and(|f| f.id() == node.id());
    }
    false
}

fn is_cfg_test_only(raw_attr: &str) -> bool {
    let compact: String = raw_attr.chars().filter(|c| !c.is_whitespace()).collect();
    matches!(compact.as_str(), "#[cfg(test)]" | "#![cfg(test)]")
}

fn c_is_cplusplus_only(cond: &str, extra_macros: &[String]) -> bool {
    let t = cond.trim();
    t.contains("__cplusplus") && c_is_compiler_cap_condition(t, extra_macros)
}

fn recover_c_guards_on_error(src: &str, extra_macros: &[String], parsed: &mut ParsedFile) {
    let lines: Vec<&str> = src.lines().collect();
    let existing_lines: BTreeSet<usize> = parsed.guards.iter().map(|g| g.line).collect();
    let first_non_comment = lines.iter().position(|l| !c_is_comment_or_blank(l));
    let mut added = false;

    for (idx, &raw_line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        if existing_lines.contains(&line_no) {
            continue;
        }
        let Some((tag, cond)) = c_extract_directive_cond(raw_line) else {
            continue;
        };
        let mut is_guard = false;
        if tag == "ifndef" && is_header_path(&parsed.path) && first_non_comment == Some(idx) {
            let guard_name = cond
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .next()
                .unwrap_or("");
            if !guard_name.is_empty() {
                if let Some(next_line) = lines[idx + 1..]
                    .iter()
                    .find(|l| !c_is_comment_or_blank(l))
                {
                    is_guard = c_line_defines_macro(next_line, guard_name);
                }
            }
        }
        let is_cap = !is_guard
            && (c_is_cplusplus_only(cond, extra_macros)
                || (c_is_compiler_cap_condition(cond, extra_macros)
                    && c_error_block_only_defines(&lines, idx, extra_macros)));
        parsed.guards.push(ConditionalGuard {
            raw_text: raw_line.trim().to_string(),
            line: line_no,
            is_header_include_guard: is_guard,
            is_compiler_capability_only: is_cap,
        });
        added = true;
    }
    if added {
        parsed.guards.sort_by_key(|g| g.line);
    }
}

fn walk_c_node(root: Node, node: Node, src: &str, parsed: &mut ParsedFile, ctx: &mut CWalkCtx) {
    let kind = node.kind();

    match kind {
        "preproc_include" => {
            if let Some(pnode) = node.child_by_field_name("path") {
                let raw = node_text(pnode, src).trim();
                let (is_system, target) = if raw.starts_with('<') && raw.ends_with('>') {
                    (true, raw[1..raw.len() - 1].to_string())
                } else if raw.starts_with('"') && raw.ends_with('"') {
                    (false, raw[1..raw.len() - 1].to_string())
                } else {
                    (false, raw.to_string())
                };
                parsed.imports.push(ImportEdge {
                    source_file: parsed.path.clone(),
                    target,
                    line: node_line(node),
                    is_system,
                });
            }
            return;
        }
        "preproc_if" | "preproc_ifdef" | "preproc_elif" => {
            let is_guard = c_is_header_include_guard(root, node, &parsed.path, src);
            let header = c_extract_directive_header(node, src);
            let is_cpp_wrap = c_extract_directive_cond(&header)
                .is_some_and(|(_, cond)| c_is_cplusplus_only(cond, ctx.compiler_macros));
            let is_cap = !is_guard
                && (is_cpp_wrap || c_is_compiler_cap_guard(node, src, ctx.compiler_macros));
            parsed.guards.push(ConditionalGuard {
                raw_text: header,
                line: node_line(node),
                is_header_include_guard: is_guard,
                is_compiler_capability_only: is_cap,
            });
            let prev_else = ctx.in_conditional_else;
            if kind == "preproc_elif" {
                ctx.in_conditional_else = true;
            }
            let alt_id = node.child_by_field_name("alternative").map(|a| a.id());
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                if Some(ch.id()) == alt_id {
                    continue;
                }
                walk_c_node(root, ch, src, parsed, ctx);
            }
            ctx.in_conditional_else = prev_else;
            if let Some(alt) = node.child_by_field_name("alternative") {
                let prev = ctx.in_conditional_else;
                ctx.in_conditional_else = true;
                walk_c_node(root, alt, src, parsed, ctx);
                ctx.in_conditional_else = prev;
            }
            return;
        }
        "preproc_else" => {
            let prev = ctx.in_conditional_else;
            ctx.in_conditional_else = true;
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                walk_c_node(root, ch, src, parsed, ctx);
            }
            ctx.in_conditional_else = prev;
            return;
        }
        "preproc_call" => {
            let raw = node_text(node, src);
            if raw.contains("pragma") && raw.contains("diagnostic") && raw.contains("ignored") {
                parsed.lint_gags.push((node_line(node), raw.trim().to_string()));
            }
            return;
        }
        "comment" => {
            let raw = node_text(node, src);
            if raw.contains("NOLINT") {
                parsed
                    .lint_gags
                    .push((node_line(node), raw.trim().to_string()));
            }
            return;
        }
        "function_definition" => {
            let Some(decl) = node.child_by_field_name("declarator") else {
                return;
            };
            let Some(fn_decl) = c_find_function_declarator(decl) else {
                return;
            };
            let (qual_owner, maybe_name) = fn_decl
                .child_by_field_name("declarator")
                .map(|d| c_extract_declarator_ident(d, src))
                .unwrap_or((None, None));
            let Some(name) = maybe_name else {
                return;
            };
            let param_count = fn_decl
                .child_by_field_name("parameters")
                .map(|pl| c_count_params(pl, src))
                .unwrap_or(0);
            let (is_static, is_inline) = c_extract_func_qualifiers(node, decl, src);
            let owner = qual_owner.or_else(|| ctx.owner_type.clone());
            let is_test = name.starts_with("test_") || name.starts_with("TEST_");
            let scope = if is_header_path(&parsed.path)
                && is_static
                && is_inline
                && ctx.in_conditional_else
            {
                SymbolScope::HeaderStaticInlineFallback
            } else if is_test {
                SymbolScope::TestFunction
            } else if owner.is_some() {
                SymbolScope::ClassMethod
            } else {
                SymbolScope::FreeFunction
            };

            let idx = parsed.callables.len();
            parsed.callables.push(CallableNode {
                name,
                lang: parsed.lang,
                scope,
                owner_type: owner,
                file: parsed.path.clone(),
                start_line: node_line(node),
                end_line: node_end_line(node),
                param_count,
                max_nesting: 0,
                has_allow_many_args: false,
                is_thin_field_delegation: false,
                in_conditional_else: ctx.in_conditional_else,
                is_static,
                is_inline,
                is_test,
                touched_fields: Vec::new(),
                calls: Vec::new(),
            });

            if let Some(body) = node.child_by_field_name("body") {
                let prev_fn = ctx.enclosing_callable;
                let prev_depth = ctx.nesting_depth;
                let prev_wait = ctx.saw_wait_api_in_fn;
                let prev_pending_len = ctx.pending_short_timeouts.len();
                ctx.enclosing_callable = Some(idx);
                ctx.nesting_depth = 0;
                ctx.saw_wait_api_in_fn = false;
                walk_c_node(root, body, src, parsed, ctx);
                if ctx.saw_wait_api_in_fn {
                    let drained: Vec<_> = ctx.pending_short_timeouts.drain(prev_pending_len..).collect();
                    for (line, snip) in drained {
                        if !parsed
                            .cg13_short_timeout_hits
                            .iter()
                            .any(|(l, _)| *l == line)
                        {
                            parsed.cg13_short_timeout_hits.push((line, snip));
                        }
                    }
                } else {
                    ctx.pending_short_timeouts.truncate(prev_pending_len);
                }
                ctx.saw_wait_api_in_fn = prev_wait;
                ctx.enclosing_callable = prev_fn;
                ctx.nesting_depth = prev_depth;
            }
            return;
        }
        "struct_specifier" | "enum_specifier" | "union_specifier" | "class_specifier" => {
            if let Some(body) = node.child_by_field_name("body") {
                let name = node
                    .child_by_field_name("name")
                    .map(|n| node_text(n, src).to_string())
                    .unwrap_or_default();
                let mut fields = Vec::new();
                c_collect_fields(body, src, &mut fields);
                if !name.is_empty() {
                    parsed.types.push(StateTypeNode {
                        name: name.clone(),
                        lang: parsed.lang,
                        scope: SymbolScope::CTag,
                        file: parsed.path.clone(),
                        start_line: node_line(node),
                        end_line: node_end_line(node),
                        pub_super_fields: 0,
                        fields,
                    });
                }
                let prev_owner = ctx.owner_type.clone();
                if kind == "class_specifier" && !name.is_empty() {
                    ctx.owner_type = Some(name);
                }
                let mut cursor = body.walk();
                for ch in body.named_children(&mut cursor) {
                    walk_c_node(root, ch, src, parsed, ctx);
                }
                ctx.owner_type = prev_owner;
                return;
            }
        }
        "type_definition" => {
            let mut fields = Vec::new();
            if let Some(ty) = node.child_by_field_name("type") {
                if matches!(
                    ty.kind(),
                    "struct_specifier" | "enum_specifier" | "union_specifier"
                ) {
                    if let Some(body) = ty.child_by_field_name("body") {
                        c_collect_fields(body, src, &mut fields);
                    }
                    walk_c_node(root, ty, src, parsed, ctx);
                }
            }
            let mut cursor = node.walk();
            for decl in node.children_by_field_name("declarator", &mut cursor) {
                if let (_, Some(alias)) = c_extract_declarator_ident(decl, src) {
                    parsed.types.push(StateTypeNode {
                        name: alias,
                        lang: parsed.lang,
                        scope: SymbolScope::TypeDef,
                        file: parsed.path.clone(),
                        start_line: node_line(node),
                        end_line: node_end_line(node),
                        pub_super_fields: 0,
                        fields: fields.clone(),
                    });
                }
            }
            return;
        }
        "declaration" | "field_declaration" => {
            // CG-07: atomic_bool / _Atomic bool dirty/busy fields (never parameters!).
            let ty_text = node
                .child_by_field_name("type")
                .map(|t| node_text(t, src))
                .unwrap_or("");
            let is_atomic_bool = ty_text.contains("atomic_bool")
                || (ty_text.contains("_Atomic") && ty_text.contains("bool"));
            let has_atomic_qual = {
                let raw_prefix = node
                    .child_by_field_name("declarator")
                    .map(|d| &src[node.start_byte()..d.start_byte().min(node.end_byte())])
                    .unwrap_or("");
                is_atomic_bool
                    || (raw_prefix.contains("_Atomic") && raw_prefix.contains("bool"))
                    || raw_prefix.contains("atomic_bool")
            };
            if has_atomic_qual {
                let mut cursor = node.walk();
                for decl in node.children_by_field_name("declarator", &mut cursor) {
                    if let (_, Some(name)) = c_extract_declarator_ident(decl, src) {
                        if is_dirty_busy_ident(&name) {
                            let line = node_line(node);
                            parsed
                                .cg07_dirty_hits
                                .push((line, line_snippet(src, line)));
                        }
                    }
                }
            }
        }
        "cast_expression" => {
            let ty_text = node
                .child_by_field_name("type")
                .map(|t| node_text(t, src).split_whitespace().collect::<String>())
                .unwrap_or_default();
            if ty_text == "void" {
                if let Some(val) = node.child_by_field_name("value") {
                    if unwrap_c_parens(val).kind() == "call_expression" {
                        let line = node_line(node);
                        parsed
                            .error_swallows
                            .push((line, node_text(node, src).trim().to_string()));
                    }
                }
            }
        }
        "assignment_expression" => {
            if let (Some(lhs), Some(rhs)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                let lhs_u = unwrap_c_parens(lhs);
                if lhs_u.kind() == "field_expression" {
                    let field_name = lhs_u
                        .child_by_field_name("field")
                        .map(|f| node_text(f, src))
                        .unwrap_or("");
                    let rhs_text = node_text(rhs, src).trim();
                    if is_dirty_busy_field_name(field_name) && matches!(rhs_text, "false" | "0") {
                        let line = node_line(node);
                        parsed
                            .cg07_dirty_hits
                            .push((line, node_text(node, src).trim().to_string()));
                    }
                }
            }
        }
        "call_expression" => {
            if let Some(func) = node.child_by_field_name("function") {
                let callee = c_callee_leaf_name(func, src);
                let line = node_line(node);
                if let Some(idx) = ctx.enclosing_callable {
                    dedup_push(&mut parsed.callables[idx].calls, callee.clone());
                }
                let snip = node_text(node, src).trim().to_string();

                if callee == "clear_dirty" || callee.ends_with("_clear_dirty") {
                    parsed.cg07_dirty_hits.push((line, snip.clone()));
                }
                if callee == "time" {
                    if let Some(args) = node.child_by_field_name("arguments") {
                        let a0 = args
                            .named_child(0)
                            .map(|a| node_text(a, src).trim())
                            .unwrap_or("");
                        if matches!(a0, "NULL" | "0" | "nullptr") {
                            parsed.cg11_wall_clock_hits.push((line, snip.clone()));
                        }
                    }
                } else if callee == "timespec_get" {
                    parsed.cg11_wall_clock_hits.push((line, snip.clone()));
                }
                if C_WAIT_APIS.contains(&callee.as_str()) {
                    ctx.saw_wait_api_in_fn = true;
                    if let Some(args) = node.child_by_field_name("arguments") {
                        if c_node_contains_short_timeout(args, src).is_some() {
                            parsed.cg13_short_timeout_hits.push((line, snip.clone()));
                        }
                    }
                }
                if parse_short_timeout_arg(node, src).is_some() {
                    ctx.pending_short_timeouts.push((line, snip.clone()));
                }
                if callee == "vTaskDelete" {
                    if let Some(args) = node.child_by_field_name("arguments") {
                        let a0 = args
                            .named_child(0)
                            .map(|a| node_text(a, src).trim())
                            .unwrap_or("");
                        if !a0.is_empty() && !matches!(a0, "NULL" | "0" | "nullptr") {
                            parsed.cg06_abort_hits.push((line, snip.clone()));
                        }
                    }
                } else if matches!(callee.as_str(), "pthread_cancel" | "TerminateThread") {
                    parsed.cg06_abort_hits.push((line, snip.clone()));
                }
                if matches!(callee.as_str(), "malloc" | "calloc" | "realloc" | "strdup") {
                    parsed.cg10_alloc_hits.push((line, snip.clone()));
                }
                if matches!(
                    callee.as_str(),
                    "pthread_create" | "xTaskCreate" | "xTaskCreatePinnedToCore"
                ) {
                    parsed.cg10_spawn_hits.push((line, snip.clone()));
                }
                if matches!(
                    callee.as_str(),
                    "TEST" | "UTEST" | "TEST_F" | "TEST_P" | "TEST_CASE"
                ) {
                    parsed.test_fn_count += 1;
                }
                if callee == "assert"
                    || callee.starts_with("TEST_ASSERT")
                    || callee.starts_with("EXPECT_")
                    || callee.starts_with("ASSERT_")
                {
                    parsed.assertion_count += 1;
                    if callee.starts_with("TEST_ASSERT_EQUAL")
                        || matches!(
                            callee.as_str(),
                            "EXPECT_EQ" | "ASSERT_EQ" | "EXPECT_NE" | "ASSERT_NE"
                        )
                    {
                        parsed.eq_assertion_count += 1;
                    }
                }
            }
        }
        "field_expression" if !is_call_callee(node) => {
            if let Some(fnode) = node.child_by_field_name("field") {
                let field = node_text(fnode, src).to_string();
                let receiver = node
                    .child_by_field_name("argument")
                    .map(|a| node_text(a, src).trim().to_string());
                let is_write = is_c_assignment_lhs(node);
                let enclosing_name = ctx
                    .enclosing_callable
                    .map(|i| parsed.callables[i].name.clone());
                if let Some(idx) = ctx.enclosing_callable {
                    dedup_push(&mut parsed.callables[idx].touched_fields, field.clone());
                }
                parsed.field_accesses.push(FieldAccess {
                    field,
                    receiver,
                    is_write,
                    line: node_line(node),
                    enclosing_callable: enclosing_name,
                });
            }
        }
        _ => {}
    }

    let is_control = matches!(
        kind,
        "if_statement"
            | "for_statement"
            | "for_range_loop"
            | "while_statement"
            | "do_statement"
            | "switch_statement"
            | "try_statement"
    );
    let is_else_if = kind == "if_statement"
        && node
            .parent()
            .map(|p| {
                p.kind() == "else_clause"
                    || (p.kind() == "if_statement"
                        && p.child_by_field_name("alternative")
                            .map(|a| a.id() == node.id())
                            .unwrap_or(false))
            })
            .unwrap_or(false);
    let bump = is_control && !is_else_if && ctx.enclosing_callable.is_some();
    if bump {
        ctx.nesting_depth += 1;
        if let Some(idx) = ctx.enclosing_callable {
            if ctx.nesting_depth > parsed.callables[idx].max_nesting {
                parsed.callables[idx].max_nesting = ctx.nesting_depth;
            }
        }
    }

    let mut cursor = node.walk();
    for ch in node.named_children(&mut cursor) {
        walk_c_node(root, ch, src, parsed, ctx);
    }

    if bump {
        ctx.nesting_depth -= 1;
    }
}

struct RustWalkCtx {
    in_test_mod: bool,
    in_test_fn: bool,
    in_foreign_mod: bool,
    impl_owner: Option<(String, bool)>, // (type_name, is_trait_impl)
    enclosing_callable: Option<usize>,
    nesting_depth: usize,
}

fn rust_base_type_name(raw: &str) -> String {
    let trimmed = raw.trim().trim_start_matches('&').trim();
    let after_mut = trimmed.strip_prefix("mut ").unwrap_or(trimmed).trim();
    let base = after_mut
        .split('<')
        .next()
        .unwrap_or(after_mut)
        .rsplit("::")
        .next()
        .unwrap_or(after_mut)
        .trim();
    base.to_string()
}

fn rust_attr_is_test(attr_text: &str) -> bool {
    let inner = attr_text
        .trim()
        .trim_start_matches("#[")
        .trim_start_matches("#![")
        .trim_end_matches(']')
        .trim();
    matches!(
        inner,
        "test" | "tokio::test" | "async_std::test" | "rstest"
    ) || inner.starts_with("tokio::test(")
        || inner.starts_with("rstest(")
}

fn rust_attr_is_cfg_test(attr_text: &str) -> bool {
    let compact: String = attr_text.chars().filter(|c| !c.is_whitespace()).collect();
    compact.contains("cfg(test)") || compact.contains("cfg(all(test")
}

fn rust_attr_is_lint_gag(attr_text: &str) -> bool {
    let t = attr_text.trim();
    let inner = t
        .strip_prefix("#![")
        .or_else(|| t.strip_prefix("#["))
        .unwrap_or("");
    let inner = inner.trim_start();
    inner.starts_with("allow(") || inner.starts_with("expect(")
}

fn rust_attr_allows_many_args(attr_text: &str) -> bool {
    rust_attr_is_lint_gag(attr_text) && attr_text.contains("too_many_arguments")
}

fn rust_is_field_chain_on_self(mut node: Node, src: &str) -> (bool, usize) {
    let mut segs = 0usize;
    loop {
        match node.kind() {
            "field_expression" => {
                segs += 1;
                if let Some(val) = node.child_by_field_name("value") {
                    node = val;
                } else {
                    return (false, segs);
                }
            }
            "self" => return (true, segs),
            "identifier" => return (node_text(node, src) == "self", segs),
            _ => return (false, segs),
        }
    }
}

fn rust_collect_param_names(params_node: Node, src: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut cursor = params_node.walk();
    for ch in params_node.named_children(&mut cursor) {
        if ch.kind() == "parameter" {
            if let Some(pat) = ch.child_by_field_name("pattern") {
                collect_rust_pattern_idents(pat, src, &mut names);
            }
        }
    }
    names
}

fn collect_rust_pattern_idents(node: Node, src: &str, out: &mut BTreeSet<String>) {
    match node.kind() {
        "identifier" => {
            out.insert(node_text(node, src).to_string());
        }
        "mut_pattern" | "ref_pattern" | "reference_pattern" => {
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                collect_rust_pattern_idents(ch, src, out);
            }
        }
        _ => {}
    }
}

fn rust_is_thin_field_delegation(body: Node, param_names: &BTreeSet<String>, src: &str) -> bool {
    let mut cursor = body.walk();
    let stmts: Vec<Node> = body
        .named_children(&mut cursor)
        .filter(|n| !matches!(n.kind(), "line_comment" | "block_comment"))
        .collect();
    if stmts.len() != 1 {
        return false;
    }
    let expr = if stmts[0].kind() == "expression_statement" {
        match stmts[0].named_child(0) {
            Some(inner) => inner,
            None => return false,
        }
    } else {
        stmts[0]
    };
    if expr.kind() != "call_expression" {
        return false;
    }
    let Some(func) = expr.child_by_field_name("function") else {
        return false;
    };
    if func.kind() != "field_expression" {
        return false;
    }
    let (on_self, segs) = rust_is_field_chain_on_self(func, src);
    // Require self.<field>.<method>(...) -> at least 2 field segments!
    if !on_self || segs < 2 {
        return false;
    }
    let Some(args) = expr.child_by_field_name("arguments") else {
        return false;
    };
    let mut acursor = args.walk();
    for arg in args.named_children(&mut acursor) {
        if matches!(arg.kind(), "line_comment" | "block_comment") {
            continue;
        }
        match arg.kind() {
            "identifier" => {
                if !param_names.contains(node_text(arg, src)) {
                    return false;
                }
            }
            "reference_expression" => {
                let Some(inner) = arg.child_by_field_name("value") else {
                    return false;
                };
                if inner.kind() != "identifier" || !param_names.contains(node_text(inner, src)) {
                    return false;
                }
            }
            "field_expression" => {
                let (ok, _) = rust_is_field_chain_on_self(arg, src);
                if !ok {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

fn rust_count_params(params_node: Node) -> usize {
    let mut cursor = params_node.walk();
    params_node
        .named_children(&mut cursor)
        .filter(|ch| ch.kind() == "parameter")
        .count()
}

fn rust_is_assignment_lhs(node: Node) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    matches!(
        parent.kind(),
        "assignment_expression" | "compound_assignment_expr"
    ) && parent
        .child_by_field_name("left")
        .map(|l| l.id() == node.id())
        .unwrap_or(false)
}

fn parse_rust(root: Node, src: &str, parsed: &mut ParsedFile) {
    let mut ctx = RustWalkCtx {
        in_test_mod: false,
        in_test_fn: false,
        in_foreign_mod: false,
        impl_owner: None,
        enclosing_callable: None,
        nesting_depth: 0,
    };
    walk_rust_children(root, src, parsed, &mut ctx);
}

fn walk_rust_children(parent: Node, src: &str, parsed: &mut ParsedFile, ctx: &mut RustWalkCtx) {
    let mut pending_attrs: Vec<String> = Vec::new();
    let mut cursor = parent.walk();
    for ch in parent.named_children(&mut cursor) {
        match ch.kind() {
            "attribute_item" => {
                let raw = node_text(ch, src).trim().to_string();
                let line = node_line(ch);
                if raw.contains("cfg(") {
                    let benign_test = is_cfg_test_only(&raw);
                    parsed.guards.push(ConditionalGuard {
                        raw_text: raw.clone(),
                        line,
                        is_header_include_guard: false,
                        is_compiler_capability_only: benign_test,
                    });
                }
                if rust_attr_is_lint_gag(&raw) {
                    parsed.lint_gags.push((line, raw.clone()));
                }
                pending_attrs.push(raw);
            }
            "inner_attribute_item" => {
                let raw = node_text(ch, src).trim().to_string();
                let line = node_line(ch);
                if raw.contains("cfg(") {
                    let benign_test = is_cfg_test_only(&raw);
                    parsed.guards.push(ConditionalGuard {
                        raw_text: raw.clone(),
                        line,
                        is_header_include_guard: false,
                        is_compiler_capability_only: benign_test,
                    });
                }
                if rust_attr_is_lint_gag(&raw) {
                    parsed.lint_gags.push((line, raw));
                }
            }
            "line_comment" | "block_comment" => {
                // Keep pending_attrs across doc/line comments between attr and item.
            }
            _ => {
                let attrs = std::mem::take(&mut pending_attrs);
                walk_rust_node(ch, &attrs, src, parsed, ctx);
            }
        }
    }
}

fn walk_rust_node(
    node: Node,
    pending_attrs: &[String],
    src: &str,
    parsed: &mut ParsedFile,
    ctx: &mut RustWalkCtx,
) {
    let kind = node.kind();
    let in_test = ctx.in_test_mod || ctx.in_test_fn;

    match kind {
        "mod_item" => {
            let is_cfg_test = pending_attrs.iter().any(|a| rust_attr_is_cfg_test(a));
            if let Some(body) = node.child_by_field_name("body") {
                let prev = ctx.in_test_mod;
                if is_cfg_test {
                    ctx.in_test_mod = true;
                }
                walk_rust_children(body, src, parsed, ctx);
                ctx.in_test_mod = prev;
            } else if let Some(name_node) = node.child_by_field_name("name") {
                parsed.imports.push(ImportEdge {
                    source_file: parsed.path.clone(),
                    target: node_text(name_node, src).to_string(),
                    line: node_line(node),
                    is_system: false,
                });
            }
            return;
        }
        "foreign_mod_item" => {
            let prev = ctx.in_foreign_mod;
            ctx.in_foreign_mod = true;
            if let Some(body) = node.child_by_field_name("body") {
                walk_rust_children(body, src, parsed, ctx);
            }
            ctx.in_foreign_mod = prev;
            return;
        }
        "impl_item" => {
            let ty_name = node
                .child_by_field_name("type")
                .map(|t| rust_base_type_name(node_text(t, src)))
                .unwrap_or_default();
            let is_trait_impl = node.child_by_field_name("trait").is_some();
            let prev = ctx.impl_owner.clone();
            ctx.impl_owner = Some((ty_name, is_trait_impl));
            if let Some(body) = node.child_by_field_name("body") {
                walk_rust_children(body, src, parsed, ctx);
            }
            ctx.impl_owner = prev;
            return;
        }
        "trait_item" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| node_text(n, src).to_string())
                .unwrap_or_default();
            if !name.is_empty() {
                parsed.types.push(StateTypeNode {
                    name: name.clone(),
                    lang: Lang::Rust,
                    scope: SymbolScope::TypeDef,
                    file: parsed.path.clone(),
                    start_line: node_line(node),
                    end_line: node_end_line(node),
                    pub_super_fields: 0,
                    fields: Vec::new(),
                });
            }
            let prev = ctx.impl_owner.clone();
            ctx.impl_owner = Some((name, true));
            if let Some(body) = node.child_by_field_name("body") {
                walk_rust_children(body, src, parsed, ctx);
            }
            ctx.impl_owner = prev;
            return;
        }
        "struct_item" | "enum_item" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| node_text(n, src).to_string())
                .unwrap_or_default();
            let mut fields = Vec::new();
            let mut pub_super_fields = 0usize;
            if let Some(body) = node.child_by_field_name("body") {
                let mut bcursor = body.walk();
                for ch in body.named_children(&mut bcursor) {
                    match ch.kind() {
                        "field_declaration" => {
                            if let Some(fname) = ch.child_by_field_name("name") {
                                let field_str = node_text(fname, src).to_string();
                                if let Some(ty) = ch.child_by_field_name("type") {
                                    if node_text(ty, src).contains("AtomicBool")
                                        && is_dirty_busy_ident(&field_str)
                                    {
                                        let line = node_line(ch);
                                        parsed
                                            .cg07_dirty_hits
                                            .push((line, line_snippet(src, line)));
                                    }
                                }
                                dedup_push(&mut fields, field_str);
                            }
                            let mut fcursor = ch.walk();
                            for sub in ch.named_children(&mut fcursor) {
                                if sub.kind() == "visibility_modifier" {
                                    let vis: String = node_text(sub, src)
                                        .chars()
                                        .filter(|c| !c.is_whitespace())
                                        .collect();
                                    if vis == "pub(super)" || vis.starts_with("pub(in") {
                                        pub_super_fields += 1;
                                    }
                                }
                            }
                        }
                        "enum_variant" => {
                            if let Some(vname) = ch.child_by_field_name("name") {
                                dedup_push(&mut fields, node_text(vname, src).to_string());
                            }
                        }
                        _ => {}
                    }
                }
            }
            if !name.is_empty() {
                parsed.types.push(StateTypeNode {
                    name,
                    lang: Lang::Rust,
                    scope: SymbolScope::TypeDef,
                    file: parsed.path.clone(),
                    start_line: node_line(node),
                    end_line: node_end_line(node),
                    pub_super_fields,
                    fields,
                });
            }
            return;
        }
        "use_declaration" => {
            if let Some(arg) = node.child_by_field_name("argument") {
                let mut edges = Vec::new();
                collect_rust_use_edges(arg, "", src, &mut edges);
                for (target, line) in edges {
                    parsed.imports.push(ImportEdge {
                        source_file: parsed.path.clone(),
                        target,
                        line,
                        is_system: false,
                    });
                }
            }
            return;
        }
        "function_item" | "function_signature_item" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| node_text(n, src).to_string())
                .unwrap_or_default();
            if name.is_empty() {
                return;
            }
            let has_test_attr = pending_attrs.iter().any(|a| rust_attr_is_test(a));
            let is_test = has_test_attr || ctx.in_test_mod;
            if has_test_attr {
                parsed.test_fn_count += 1;
            }
            let has_allow_many_args = pending_attrs.iter().any(|a| rust_attr_allows_many_args(a));
            let (owner_type, is_trait_impl) = match &ctx.impl_owner {
                Some((o, tr)) => (Some(o.clone()), *tr),
                None => (None, false),
            };
            let scope = if ctx.in_foreign_mod {
                SymbolScope::ForeignExtern
            } else if is_test {
                SymbolScope::TestFunction
            } else if owner_type.is_some() && is_trait_impl {
                SymbolScope::TraitMethod
            } else if owner_type.is_some() {
                SymbolScope::InherentMethod
            } else {
                SymbolScope::FreeFunction
            };
            let params_node = node.child_by_field_name("parameters");
            let param_count = params_node.map(rust_count_params).unwrap_or(0);
            let param_names = params_node
                .map(|p| rust_collect_param_names(p, src))
                .unwrap_or_default();
            let body_node = node.child_by_field_name("body");
            let is_thin = body_node
                .map(|b| rust_is_thin_field_delegation(b, &param_names, src))
                .unwrap_or(false);

            let idx = parsed.callables.len();
            parsed.callables.push(CallableNode {
                name,
                lang: Lang::Rust,
                scope,
                owner_type,
                file: parsed.path.clone(),
                start_line: node_line(node),
                end_line: node_end_line(node),
                param_count,
                max_nesting: 0,
                has_allow_many_args,
                is_thin_field_delegation: is_thin,
                in_conditional_else: false,
                is_static: false,
                is_inline: pending_attrs.iter().any(|a| a.contains("inline")),
                is_test,
                touched_fields: Vec::new(),
                calls: Vec::new(),
            });

            if let Some(body) = body_node {
                let prev_fn = ctx.enclosing_callable;
                let prev_depth = ctx.nesting_depth;
                let prev_test_fn = ctx.in_test_fn;
                ctx.enclosing_callable = Some(idx);
                ctx.nesting_depth = 0;
                ctx.in_test_fn = is_test;
                walk_rust_children(body, src, parsed, ctx);
                ctx.enclosing_callable = prev_fn;
                ctx.nesting_depth = prev_depth;
                ctx.in_test_fn = prev_test_fn;
            }
            return;
        }
        "let_declaration" => {
            if !in_test {
                if let (Some(pat), Some(val)) = (
                    node.child_by_field_name("pattern"),
                    node.child_by_field_name("value"),
                ) {
                    if (matches!(pat.kind(), "wildcard_pattern" | "_")
                        || node_text(pat, src).trim() == "_")
                        && rust_expr_is_call(val)
                    {
                        let line = node_line(node);
                        parsed
                            .error_swallows
                            .push((line, node_text(node, src).trim().to_string()));
                    }
                }
            }
        }
        "assignment_expression" => {
            if !in_test {
                if let (Some(lhs), Some(rhs)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) {
                    if lhs.kind() == "field_expression" {
                        let fname = lhs
                            .child_by_field_name("field")
                            .map(|f| node_text(f, src))
                            .unwrap_or("");
                        if is_dirty_busy_field_name(fname) && node_text(rhs, src).trim() == "false"
                        {
                            let line = node_line(node);
                            parsed
                                .cg07_dirty_hits
                                .push((line, node_text(node, src).trim().to_string()));
                        }
                    }
                }
            }
        }
        "call_expression" => {
            if let Some(func) = node.child_by_field_name("function") {
                let func_text = node_text(func, src).trim();
                let line = node_line(node);
                let snip = node_text(node, src).trim().to_string();
                let arg_count = node
                    .child_by_field_name("arguments")
                    .map(|a| {
                        let mut c = a.walk();
                        a.named_children(&mut c)
                            .filter(|n| !matches!(n.kind(), "line_comment" | "block_comment"))
                            .count()
                    })
                    .unwrap_or(0);
                let leaf = match func.kind() {
                    "field_expression" => func
                        .child_by_field_name("field")
                        .map(|f| node_text(f, src))
                        .unwrap_or(""),
                    "scoped_identifier" => func
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src))
                        .unwrap_or(""),
                    _ => func_text,
                };
                if let Some(idx) = ctx.enclosing_callable {
                    dedup_push(&mut parsed.callables[idx].calls, leaf.to_string());
                }
                if !in_test {
                    if func.kind() == "field_expression"
                        && arg_count == 0
                        && matches!(leaf, "ok" | "unwrap_or_default")
                        && rust_call_is_discarded(node, src)
                    {
                        parsed.error_swallows.push((line, snip.clone()));
                    }
                    if func.kind() == "field_expression" && matches!(leaf, "unwrap" | "expect") {
                        parsed.cg09_panic_hits.push((line, snip.clone()));
                    }
                    let is_direct_thread_spawn =
                        func_text == "thread::spawn" || func_text.ends_with("::thread::spawn");
                    let is_builder_spawn = func.kind() == "field_expression"
                        && matches!(leaf, "spawn" | "spawn_scoped")
                        && func
                            .child_by_field_name("value")
                            .is_some_and(|v| node_text(v, src).contains("thread::Builder"));
                    if is_direct_thread_spawn || is_builder_spawn {
                        parsed.cg10_spawn_hits.push((line, snip.clone()));
                    }
                    if matches!(
                        func_text,
                        "Vec::new" | "String::new" | "Box::new"
                    ) || func_text.ends_with("::Vec::new")
                        || func_text.ends_with("::String::new")
                        || func_text.ends_with("::Box::new")
                    {
                        parsed.cg10_alloc_hits.push((line, snip.clone()));
                    }
                    if func_text.ends_with("SystemTime::now") {
                        parsed.cg11_wall_clock_hits.push((line, snip.clone()));
                    }
                    if func_text.ends_with("Duration::from_millis") && arg_count == 1 {
                        if let Some(args) = node.child_by_field_name("arguments") {
                            if let Some(a0) = args.named_child(0) {
                                if let Ok(v) = eval_int_expr(node_text(a0, src), false) {
                                    if (1..=250).contains(&v) {
                                        parsed.cg13_short_timeout_hits.push((line, snip.clone()));
                                    }
                                }
                            }
                        }
                    }
                    if func_text.ends_with("thread::sleep")
                        || func_text.ends_with("tokio::time::sleep")
                    {
                        parsed.cg18_sleep_hits.push((line, snip.clone()));
                    }
                    if leaf == "clear_dirty" || leaf.ends_with("_clear_dirty") {
                        parsed.cg07_dirty_hits.push((line, snip.clone()));
                    }
                } else if leaf == "is_err" {
                    parsed.cg18_bare_err_asserts.push((line, snip.clone()));
                }
            }
        }
        "macro_invocation" => {
            if let Some(mnode) = node.child_by_field_name("macro") {
                let mname = node_text(mnode, src).trim();
                let leaf = mname.rsplit("::").next().unwrap_or(mname);
                let line = node_line(node);
                let snip = node_text(node, src).trim().to_string();
                match leaf {
                    "panic" | "todo" | "unimplemented" => {
                        if !in_test {
                            parsed.cg09_panic_hits.push((line, snip));
                        }
                    }
                    "vec" => {
                        if !in_test {
                            parsed.cg10_alloc_hits.push((line, snip));
                        }
                    }
                    "assert" | "assert_eq" | "assert_ne" | "debug_assert" | "debug_assert_eq"
                    | "debug_assert_ne" => {
                        parsed.assertion_count += 1;
                        if matches!(
                            leaf,
                            "assert_eq" | "assert_ne" | "debug_assert_eq" | "debug_assert_ne"
                        ) {
                            parsed.eq_assertion_count += 1;
                        }
                        if in_test && leaf == "assert" && snip.contains(".is_err()") {
                            parsed.cg18_bare_err_asserts.push((line, snip));
                        }
                    }
                    _ => {}
                }
            }
        }
        "field_expression" if !is_call_callee(node) => {
            if let Some(fnode) = node.child_by_field_name("field") {
                let field = node_text(fnode, src).to_string();
                let receiver = node
                    .child_by_field_name("value")
                    .map(|v| node_text(v, src).trim().to_string());
                let is_write = rust_is_assignment_lhs(node);
                let enclosing_name = ctx
                    .enclosing_callable
                    .map(|i| parsed.callables[i].name.clone());
                if let Some(idx) = ctx.enclosing_callable {
                    dedup_push(&mut parsed.callables[idx].touched_fields, field.clone());
                }
                parsed.field_accesses.push(FieldAccess {
                    field,
                    receiver,
                    is_write,
                    line: node_line(node),
                    enclosing_callable: enclosing_name,
                });
            }
        }
        _ => {}
    }

    let is_control = matches!(
        kind,
        "if_expression"
            | "for_expression"
            | "while_expression"
            | "loop_expression"
            | "match_expression"
    );
    let is_else_if = kind == "if_expression"
        && node
            .parent()
            .map(|p| {
                p.kind() == "else_clause"
                    || (p.kind() == "if_expression"
                        && p.child_by_field_name("alternative")
                            .map(|a| a.id() == node.id())
                            .unwrap_or(false))
            })
            .unwrap_or(false);
    let bump = is_control && !is_else_if && ctx.enclosing_callable.is_some();
    if bump {
        ctx.nesting_depth += 1;
        if let Some(idx) = ctx.enclosing_callable {
            if ctx.nesting_depth > parsed.callables[idx].max_nesting {
                parsed.callables[idx].max_nesting = ctx.nesting_depth;
            }
        }
    }

    if kind == "block" {
        walk_rust_children(node, src, parsed, ctx);
    } else {
        let mut cursor = node.walk();
        for ch in node.named_children(&mut cursor) {
            walk_rust_node(ch, &[], src, parsed, ctx);
        }
    }

    if bump {
        ctx.nesting_depth -= 1;
    }
}

fn rust_call_is_discarded(node: Node, src: &str) -> bool {
    let mut cur = node;
    while let Some(parent) = cur.parent() {
        match parent.kind() {
            "parenthesized_expression" | "await_expression" | "try_expression" => {
                cur = parent;
            }
            "expression_statement" => return true,
            "let_declaration" => {
                if let Some(pat) = parent.child_by_field_name("pattern") {
                    return matches!(pat.kind(), "wildcard_pattern" | "_")
                        || node_text(pat, src).trim() == "_";
                }
                return false;
            }
            _ => return false,
        }
    }
    false
}

fn push_use_leaf(prefix: &str, seg: &str, line: usize, out: &mut Vec<(String, usize)>) {
    let clean = seg.trim();
    if clean.is_empty() {
        return;
    }
    let full = if clean == "self" {
        if prefix.is_empty() {
            "self".to_string()
        } else {
            prefix.to_string()
        }
    } else if prefix.is_empty() {
        clean.to_string()
    } else {
        format!("{prefix}::{clean}")
    };
    out.push((full, line));
}

fn collect_rust_use_edges(node: Node, prefix: &str, src: &str, out: &mut Vec<(String, usize)>) {
    match node.kind() {
        "scoped_use_list" => {
            let sub_prefix = if let Some(path_node) = node.child_by_field_name("path") {
                let ptxt = node_text(path_node, src).trim();
                if prefix.is_empty() {
                    ptxt.to_string()
                } else if ptxt.is_empty() {
                    prefix.to_string()
                } else {
                    format!("{prefix}::{ptxt}")
                }
            } else {
                prefix.to_string()
            };
            if let Some(list) = node.child_by_field_name("list") {
                collect_rust_use_edges(list, &sub_prefix, src, out);
            }
        }
        "use_list" => {
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                if matches!(ch.kind(), "line_comment" | "block_comment") {
                    continue;
                }
                collect_rust_use_edges(ch, prefix, src, out);
            }
        }
        "use_as_clause" => {
            if let Some(path_node) = node.child_by_field_name("path") {
                collect_rust_use_edges(path_node, prefix, src, out);
            }
        }
        "use_wildcard" => {
            push_use_leaf(prefix, "*", node_line(node), out);
        }
        "scoped_identifier" | "identifier" | "self" | "crate" | "super" => {
            push_use_leaf(prefix, node_text(node, src), node_line(node), out);
        }
        _ => {
            let txt = node_text(node, src).trim();
            if !txt.is_empty() {
                push_use_leaf(prefix, txt, node_line(node), out);
            }
        }
    }
}

fn rust_expr_is_call(node: Node) -> bool {
    match node.kind() {
        "call_expression" | "method_call_expression" | "macro_invocation" => true,
        "await_expression" | "try_expression" | "parenthesized_expression" => node
            .named_child(0)
            .map(rust_expr_is_call)
            .unwrap_or(false),
        _ => false,
    }
}

struct PyWalkCtx {
    current_class: Option<String>,
    enclosing_callable: Option<usize>,
    nesting_depth: usize,
}

fn parse_python(root: Node, src: &str, parsed: &mut ParsedFile) {
    let mut ctx = PyWalkCtx {
        current_class: None,
        enclosing_callable: None,
        nesting_depth: 0,
    };
    walk_py_node(root, src, parsed, &mut ctx);
}

fn py_count_params(params: Node, src: &str) -> usize {
    let mut count = 0usize;
    let mut cursor = params.walk();
    for ch in params.named_children(&mut cursor) {
        let name = match ch.kind() {
            "identifier" => node_text(ch, src).trim(),
            "typed_parameter" | "default_parameter" | "typed_default_parameter" => ch
                .child_by_field_name("name")
                .or_else(|| ch.named_child(0))
                .map(|n| node_text(n, src).trim())
                .unwrap_or(""),
            "list_splat_pattern" | "dictionary_splat_pattern" => node_text(ch, src).trim(),
            _ => continue,
        };
        if matches!(name, "self" | "cls") {
            continue;
        }
        count += 1;
    }
    count
}

fn py_is_assignment_lhs(node: Node) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    matches!(parent.kind(), "assignment" | "augmented_assignment")
        && parent
            .child_by_field_name("left")
            .map(|l| l.id() == node.id())
            .unwrap_or(false)
}

fn py_except_is_swallow(except_node: Node) -> bool {
    let mut cursor = except_node.walk();
    let Some(block) = except_node
        .named_children(&mut cursor)
        .find(|n| n.kind() == "block")
    else {
        return false;
    };
    let mut bcursor = block.walk();
    let stmts: Vec<Node> = block
        .named_children(&mut bcursor)
        .filter(|n| n.kind() != "comment")
        .collect();
    if stmts.is_empty() {
        return false;
    }
    stmts.iter().all(|s| match s.kind() {
        "pass_statement" | "continue_statement" => true,
        "expression_statement" => s
            .named_child(0)
            .map(|c| c.kind() == "ellipsis")
            .unwrap_or(false),
        _ => false,
    })
}

fn walk_py_node(node: Node, src: &str, parsed: &mut ParsedFile, ctx: &mut PyWalkCtx) {
    let kind = node.kind();
    match kind {
        "import_statement" | "import_from_statement" => {
            parsed.imports.push(ImportEdge {
                source_file: parsed.path.clone(),
                target: node_text(node, src).trim().to_string(),
                line: node_line(node),
                is_system: false,
            });
            return;
        }
        "comment" => {
            let raw = node_text(node, src);
            if raw.contains("# noqa")
                || raw.contains("#noqa")
                || raw.contains("# type: ignore")
                || raw.contains("# type:ignore")
            {
                parsed
                    .lint_gags
                    .push((node_line(node), raw.trim().to_string()));
            }
            return;
        }
        "class_definition" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| node_text(n, src).to_string())
                .unwrap_or_default();
            if !name.is_empty() {
                parsed.types.push(StateTypeNode {
                    name: name.clone(),
                    lang: Lang::Python,
                    scope: SymbolScope::TypeDef,
                    file: parsed.path.clone(),
                    start_line: node_line(node),
                    end_line: node_end_line(node),
                    pub_super_fields: 0,
                    fields: Vec::new(),
                });
            }
            let prev = ctx.current_class.clone();
            ctx.current_class = Some(name);
            if let Some(body) = node.child_by_field_name("body") {
                walk_py_node(body, src, parsed, ctx);
            }
            ctx.current_class = prev;
            return;
        }
        "function_definition" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| node_text(n, src).to_string())
                .unwrap_or_default();
            if name.is_empty() {
                return;
            }
            let is_test = name.starts_with("test_");
            if is_test {
                parsed.test_fn_count += 1;
            }
            let scope = if ctx.current_class.is_some() {
                SymbolScope::ClassMethod
            } else if is_test {
                SymbolScope::TestFunction
            } else {
                SymbolScope::FreeFunction
            };
            let param_count = node
                .child_by_field_name("parameters")
                .map(|p| py_count_params(p, src))
                .unwrap_or(0);
            let idx = parsed.callables.len();
            parsed.callables.push(CallableNode {
                name,
                lang: Lang::Python,
                scope,
                owner_type: ctx.current_class.clone(),
                file: parsed.path.clone(),
                start_line: node_line(node),
                end_line: node_end_line(node),
                param_count,
                max_nesting: 0,
                has_allow_many_args: false,
                is_thin_field_delegation: false,
                in_conditional_else: false,
                is_static: false,
                is_inline: false,
                is_test,
                touched_fields: Vec::new(),
                calls: Vec::new(),
            });
            if let Some(body) = node.child_by_field_name("body") {
                let prev_fn = ctx.enclosing_callable;
                let prev_depth = ctx.nesting_depth;
                ctx.enclosing_callable = Some(idx);
                ctx.nesting_depth = 0;
                walk_py_node(body, src, parsed, ctx);
                ctx.enclosing_callable = prev_fn;
                ctx.nesting_depth = prev_depth;
            }
            return;
        }
        "except_clause" => {
            if py_except_is_swallow(node) {
                let line = node_line(node);
                parsed
                    .error_swallows
                    .push((line, line_snippet(src, line)));
            }
        }
        "assert_statement" => {
            parsed.assertion_count += 1;
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                if ch.kind() == "comparison_operator" {
                    let mut op_c = ch.walk();
                    let has_eq_op = ch
                        .children(&mut op_c)
                        .any(|tok| matches!(node_text(tok, src).trim(), "==" | "!="));
                    if has_eq_op {
                        parsed.eq_assertion_count += 1;
                    }
                    break;
                }
            }
        }
        "call" => {
            if let Some(func) = node.child_by_field_name("function") {
                let ftxt = node_text(func, src).trim();
                let line = node_line(node);
                let leaf = ftxt.rsplit('.').next().unwrap_or(ftxt);
                if let Some(idx) = ctx.enclosing_callable {
                    dedup_push(&mut parsed.callables[idx].calls, leaf.to_string());
                }
                if matches!(leaf, "assertEqual" | "assertNotEqual") {
                    parsed.assertion_count += 1;
                    parsed.eq_assertion_count += 1;
                }
                if ftxt == "time.sleep" || ftxt.ends_with(".sleep") {
                    parsed
                        .cg18_sleep_hits
                        .push((line, node_text(node, src).trim().to_string()));
                } else if ftxt == "threading.Thread" || ftxt.ends_with(".Thread") {
                    parsed
                        .cg10_spawn_hits
                        .push((line, node_text(node, src).trim().to_string()));
                } else if ftxt == "bytearray" {
                    parsed
                        .cg10_alloc_hits
                        .push((line, node_text(node, src).trim().to_string()));
                }
            }
        }
        "attribute" if !is_call_callee(node) => {
            if let Some(attr) = node.child_by_field_name("attribute") {
                let field = node_text(attr, src).to_string();
                let receiver = node
                    .child_by_field_name("object")
                    .map(|o| node_text(o, src).trim().to_string());
                let is_write = py_is_assignment_lhs(node);
                let enclosing_name = ctx
                    .enclosing_callable
                    .map(|i| parsed.callables[i].name.clone());
                if let Some(idx) = ctx.enclosing_callable {
                    dedup_push(&mut parsed.callables[idx].touched_fields, field.clone());
                }
                if is_write && receiver.as_deref() == Some("self") {
                    if let Some(ref cls) = ctx.current_class {
                        if let Some(ty) = parsed.types.iter_mut().rev().find(|t| t.name == *cls) {
                            dedup_push(&mut ty.fields, field.clone());
                        }
                    }
                }
                parsed.field_accesses.push(FieldAccess {
                    field,
                    receiver,
                    is_write,
                    line: node_line(node),
                    enclosing_callable: enclosing_name,
                });
            }
        }
        _ => {}
    }

    let is_control = matches!(
        kind,
        "if_statement"
            | "for_statement"
            | "while_statement"
            | "try_statement"
            | "with_statement"
            | "match_statement"
    );
    let bump = is_control && ctx.enclosing_callable.is_some();
    if bump {
        ctx.nesting_depth += 1;
        if let Some(idx) = ctx.enclosing_callable {
            if ctx.nesting_depth > parsed.callables[idx].max_nesting {
                parsed.callables[idx].max_nesting = ctx.nesting_depth;
            }
        }
    }

    let mut cursor = node.walk();
    for ch in node.named_children(&mut cursor) {
        walk_py_node(ch, src, parsed, ctx);
    }

    if bump {
        ctx.nesting_depth -= 1;
    }
}

fn parse_bash(root: Node, src: &str, parsed: &mut ParsedFile) {
    walk_bash_node(root, src, parsed, None, 0);
}

fn walk_bash_node(
    node: Node,
    src: &str,
    parsed: &mut ParsedFile,
    enclosing: Option<usize>,
    depth: usize,
) {
    let kind = node.kind();
    if kind == "function_definition" {
        let name = node
            .child_by_field_name("name")
            .map(|n| node_text(n, src).to_string())
            .unwrap_or_default();
        if !name.is_empty() {
            let idx = parsed.callables.len();
            parsed.callables.push(CallableNode {
                name,
                lang: Lang::Bash,
                scope: SymbolScope::FreeFunction,
                owner_type: None,
                file: parsed.path.clone(),
                start_line: node_line(node),
                end_line: node_end_line(node),
                param_count: 0,
                max_nesting: 0,
                has_allow_many_args: false,
                is_thin_field_delegation: false,
                in_conditional_else: false,
                is_static: false,
                is_inline: false,
                is_test: false,
                touched_fields: Vec::new(),
                calls: Vec::new(),
            });
            if let Some(body) = node.child_by_field_name("body") {
                walk_bash_node(body, src, parsed, Some(idx), 0);
            }
            return;
        }
    }
    if kind == "command" {
        if let Some(name_node) = node.child_by_field_name("name") {
            let cmd_name = node_text(name_node, src).trim();
            if cmd_name == "sleep" {
                let line = node_line(node);
                parsed
                    .cg18_sleep_hits
                    .push((line, node_text(node, src).trim().to_string()));
            }
        }
    }
    let is_control = matches!(
        kind,
        "if_statement" | "for_statement" | "while_statement" | "case_statement"
    );
    let next_depth = if is_control && enclosing.is_some() {
        let d = depth + 1;
        if let Some(idx) = enclosing {
            if d > parsed.callables[idx].max_nesting {
                parsed.callables[idx].max_nesting = d;
            }
        }
        d
    } else {
        depth
    };
    let mut cursor = node.walk();
    for ch in node.named_children(&mut cursor) {
        walk_bash_node(ch, src, parsed, enclosing, next_depth);
    }
}

// --- Constant extraction & integer evaluator ---

pub fn extract_constant_value(
    lang: Lang,
    source: &str,
    symbol: &str,
    ifdef_branch: Option<&str>,
) -> Result<Option<(usize, i128)>, String> {
    let mut parser = Parser::new();
    parser
        .set_language(&ts_language(lang))
        .map_err(|e| format!("set_language failed: {e}"))?;
    let tree = parser
        .parse(source, None)
        .ok_or_else(|| "tree-sitter failed to parse source".to_string())?;
    let root = tree.root_node();

    match lang {
        Lang::Rust => find_rust_const(root, source, symbol),
        Lang::C | Lang::Cpp => {
            let mut branches = Vec::new();
            find_c_define(root, source, symbol, ifdef_branch, &mut branches)
        }
        _ => Ok(None),
    }
}

fn find_rust_const(node: Node, src: &str, symbol: &str) -> Result<Option<(usize, i128)>, String> {
    if node.kind() == "const_item" {
        if let (Some(name_node), Some(val_node)) = (
            node.child_by_field_name("name"),
            node.child_by_field_name("value"),
        ) {
            if node_text(name_node, src).trim() == symbol {
                let line = node_line(node);
                let val_text = node_text(val_node, src);
                let val = eval_int_expr(val_text, false).map_err(|e| {
                    format!(
                        "cannot evaluate Rust const '{symbol}' at line {line} ('{val_text}'): {e}"
                    )
                })?;
                return Ok(Some((line, val)));
            }
        }
    }
    let mut cursor = node.walk();
    for ch in node.named_children(&mut cursor) {
        if let Some(hit) = find_rust_const(ch, src, symbol)? {
            return Ok(Some(hit));
        }
    }
    Ok(None)
}

fn find_c_define(
    node: Node,
    src: &str,
    symbol: &str,
    ifdef_branch: Option<&str>,
    branches: &mut Vec<String>,
) -> Result<Option<(usize, i128)>, String> {
    match node.kind() {
        "preproc_if" | "preproc_ifdef" | "preproc_elif" => {
            let header = c_extract_directive_header(node, src);
            branches.push(header);
            let alt_id = node.child_by_field_name("alternative").map(|a| a.id());
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                if Some(ch.id()) == alt_id {
                    continue;
                }
                if let Some(hit) = find_c_define(ch, src, symbol, ifdef_branch, branches)? {
                    branches.pop();
                    return Ok(Some(hit));
                }
            }
            branches.pop();
            if let Some(alt) = node.child_by_field_name("alternative") {
                return find_c_define(alt, src, symbol, ifdef_branch, branches);
            }
            Ok(None)
        }
        "preproc_else" => {
            branches.push("#else".to_string());
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                if let Some(hit) = find_c_define(ch, src, symbol, ifdef_branch, branches)? {
                    branches.pop();
                    return Ok(Some(hit));
                }
            }
            branches.pop();
            Ok(None)
        }
        "preproc_def" => {
            if let Some(name_node) = node.child_by_field_name("name") {
                if node_text(name_node, src).trim() == symbol {
                    let branch_ok = match ifdef_branch {
                        Some(filter) => branches.iter().any(|b| b.contains(filter)),
                        None => true,
                    };
                    if branch_ok {
                        let line = node_line(node);
                        let raw_val = node
                            .child_by_field_name("value")
                            .map(|v| node_text(v, src))
                            .unwrap_or("");
                        let val = eval_int_expr(raw_val, true).map_err(|e| {
                            format!(
                                "cannot evaluate C #define '{symbol}' at line {line} ('{}'): {e}",
                                raw_val.trim()
                            )
                        })?;
                        return Ok(Some((line, val)));
                    }
                }
            }
            Ok(None)
        }
        _ => {
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                if let Some(hit) = find_c_define(ch, src, symbol, ifdef_branch, branches)? {
                    return Ok(Some(hit));
                }
            }
            Ok(None)
        }
    }
}

fn strip_c_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
        } else if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            i += 2;
            out.push(' ');
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

fn eval_int_expr(raw: &str, is_c: bool) -> Result<i128, String> {
    let cleaned = if is_c {
        strip_c_comments(raw)
    } else {
        raw.to_string()
    };
    let mut p = IntParser {
        bytes: cleaned.as_bytes(),
        pos: 0,
        is_c,
    };
    let v = p.parse_bitor()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(format!("trailing tokens at byte {}", p.pos));
    }
    Ok(v)
}

struct IntParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    is_c: bool,
}

impl<'a> IntParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && (self.bytes[self.pos] as char).is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn starts_with(&mut self, s: &[u8]) -> bool {
        self.skip_ws();
        self.bytes[self.pos..].starts_with(s)
    }

    fn parse_bitor(&mut self) -> Result<i128, String> {
        let mut lhs = self.parse_bitxor()?;
        while self.starts_with(b"|") && !self.starts_with(b"||") {
            self.pos += 1;
            lhs |= self.parse_bitxor()?;
        }
        Ok(lhs)
    }

    fn parse_bitxor(&mut self) -> Result<i128, String> {
        let mut lhs = self.parse_bitand()?;
        while self.starts_with(b"^") {
            self.pos += 1;
            lhs ^= self.parse_bitand()?;
        }
        Ok(lhs)
    }

    fn parse_bitand(&mut self) -> Result<i128, String> {
        let mut lhs = self.parse_shift()?;
        while self.starts_with(b"&") && !self.starts_with(b"&&") {
            self.pos += 1;
            lhs &= self.parse_shift()?;
        }
        Ok(lhs)
    }

    fn parse_shift(&mut self) -> Result<i128, String> {
        let mut lhs = self.parse_add()?;
        loop {
            if self.starts_with(b"<<") {
                self.pos += 2;
                let rhs = self.parse_add()?;
                if !(0..128).contains(&rhs) {
                    return Err(format!("shift amount {rhs} out of range"));
                }
                lhs = lhs.wrapping_shl(rhs as u32);
            } else if self.starts_with(b">>") {
                self.pos += 2;
                let rhs = self.parse_add()?;
                if !(0..128).contains(&rhs) {
                    return Err(format!("shift amount {rhs} out of range"));
                }
                lhs = lhs.wrapping_shr(rhs as u32);
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<i128, String> {
        let mut lhs = self.parse_mul()?;
        loop {
            match self.peek() {
                Some(b'+') => {
                    self.pos += 1;
                    lhs = lhs
                        .checked_add(self.parse_mul()?)
                        .ok_or_else(|| "integer overflow".to_string())?;
                }
                Some(b'-') => {
                    self.pos += 1;
                    lhs = lhs
                        .checked_sub(self.parse_mul()?)
                        .ok_or_else(|| "integer overflow".to_string())?;
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<i128, String> {
        let mut lhs = self.parse_unary()?;
        loop {
            match self.peek() {
                Some(b'*') => {
                    self.pos += 1;
                    lhs = lhs
                        .checked_mul(self.parse_unary()?)
                        .ok_or_else(|| "integer overflow".to_string())?;
                }
                Some(b'/') => {
                    self.pos += 1;
                    let rhs = self.parse_unary()?;
                    if rhs == 0 {
                        return Err("division by zero".to_string());
                    }
                    lhs = lhs
                        .checked_div(rhs)
                        .ok_or_else(|| "integer overflow".to_string())?;
                }
                Some(b'%') => {
                    self.pos += 1;
                    let rhs = self.parse_unary()?;
                    if rhs == 0 {
                        return Err("modulo by zero".to_string());
                    }
                    lhs %= rhs;
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<i128, String> {
        match self.peek() {
            Some(b'+') => {
                self.pos += 1;
                self.parse_unary()
            }
            Some(b'-') => {
                self.pos += 1;
                let v = self.parse_unary()?;
                v.checked_neg().ok_or_else(|| "integer overflow".to_string())
            }
            Some(b'~') => {
                self.pos += 1;
                Ok(!self.parse_unary()?)
            }
            Some(b'!') if !self.is_c => {
                self.pos += 1;
                Ok(!self.parse_unary()?)
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_primary(&mut self) -> Result<i128, String> {
        match self.peek() {
            Some(b'(') => {
                self.pos += 1;
                let v = self.parse_bitor()?;
                if self.peek() != Some(b')') {
                    return Err("expected ')'".to_string());
                }
                self.pos += 1;
                Ok(v)
            }
            Some(b) if b.is_ascii_digit() => self.parse_int_literal(),
            _ => Err(format!("unexpected token at byte {}", self.pos)),
        }
    }

    fn parse_int_literal(&mut self) -> Result<i128, String> {
        let start = self.pos;
        let (radix, digit_start) = if self.bytes[start..].starts_with(b"0x")
            || self.bytes[start..].starts_with(b"0X")
        {
            (16, start + 2)
        } else if self.bytes[start..].starts_with(b"0b")
            || self.bytes[start..].starts_with(b"0B")
        {
            (2, start + 2)
        } else if self.bytes[start..].starts_with(b"0o")
            || self.bytes[start..].starts_with(b"0O")
        {
            (8, start + 2)
        } else if self.is_c
            && self.bytes[start] == b'0'
            && start + 1 < self.bytes.len()
            && (self.bytes[start + 1] as char).is_ascii_digit()
        {
            (8, start + 1)
        } else {
            (10, start)
        };
        let mut end = digit_start;
        while end < self.bytes.len() {
            let c = self.bytes[end] as char;
            if c == '_' || c.is_digit(radix) {
                end += 1;
            } else {
                break;
            }
        }
        let digits: String = self.bytes[digit_start..end]
            .iter()
            .filter(|&&b| b != b'_')
            .map(|&b| b as char)
            .collect();
        if digits.is_empty() {
            return Err("empty integer literal".to_string());
        }
        self.pos = end;
        // Consume optional integer suffix.
        let suf_start = self.pos;
        while self.pos < self.bytes.len()
            && ((self.bytes[self.pos] as char).is_ascii_alphanumeric()
                || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.pos > suf_start {
            let suf = std::str::from_utf8(&self.bytes[suf_start..self.pos])
                .unwrap_or("")
                .to_ascii_lowercase();
            let valid = if self.is_c {
                matches!(suf.as_str(), "u" | "l" | "ul" | "lu" | "ll" | "ull" | "llu" | "z" | "uz")
            } else {
                matches!(
                    suf.as_str(),
                    "u8" | "u16"
                        | "u32"
                        | "u64"
                        | "u128"
                        | "usize"
                        | "i8"
                        | "i16"
                        | "i32"
                        | "i64"
                        | "i128"
                        | "isize"
                )
            };
            if !valid {
                return Err(format!("invalid integer suffix '{suf}'"));
            }
        }
        i128::from_str_radix(&digits, radix).map_err(|e| format!("bad integer '{digits}': {e}"))
    }
}

// --- Cognitive locality analysis ---

struct UnionFind {
    parent: Vec<usize>,
}

impl UnionFind {
    fn new(n: usize) -> Self {
        Self {
            parent: (0..n).collect(),
        }
    }

    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x {
            self.parent[x] = self.parent[self.parent[x]];
            x = self.parent[x];
        }
        x
    }

    fn union(&mut self, a: usize, b: usize) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra != rb {
            self.parent[rb] = ra;
        }
    }
}

pub fn analyze_cognitive(parsed: &ParsedFile, thresholds: &TriageThresholds) -> CognitiveReport {
    let mut overloaded_callables = Vec::new();
    let mut high_arity_callables = Vec::new();
    let mut seen_high_arity = BTreeSet::new();

    for c in &parsed.callables {
        if !c.is_test && c.max_nesting >= thresholds.max_callable_nesting {
            overloaded_callables.push((c.name.clone(), c.start_line, c.max_nesting));
        }
        if (c.param_count >= thresholds.max_callable_arity || c.has_allow_many_args)
            && seen_high_arity.insert((c.name.clone(), c.start_line))
        {
            high_arity_callables.push((c.name.clone(), c.start_line, c.param_count));
        }
    }

    let scattered_types: Vec<(String, usize, usize)> = parsed
        .types
        .iter()
        .filter(|t| t.pub_super_fields >= thresholds.max_pub_super_fields)
        .map(|t| (t.name.clone(), t.start_line, t.pub_super_fields))
        .collect();

    // Bipartite union-find between types and non-test callables.
    let non_test_callables: Vec<&CallableNode> =
        parsed.callables.iter().filter(|c| !c.is_test).collect();
    let t_len = parsed.types.len();
    let c_len = non_test_callables.len();
    let mut uf = UnionFind::new(t_len + c_len);

    let mut type_idx_by_name: BTreeMap<&str, usize> = BTreeMap::new();
    let mut field_to_types: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (ti, t) in parsed.types.iter().enumerate() {
        type_idx_by_name.entry(t.name.as_str()).or_insert(ti);
        for f in &t.fields {
            field_to_types.entry(f.as_str()).or_default().push(ti);
        }
    }
    let mut callable_idx_by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (ci, c) in non_test_callables.iter().enumerate() {
        callable_idx_by_name.entry(c.name.as_str()).or_default().push(ci);
    }

    for (ci, c) in non_test_callables.iter().enumerate() {
        let node_c = t_len + ci;
        if let Some(ref owner) = c.owner_type {
            if let Some(&ti) = type_idx_by_name.get(owner.as_str()) {
                uf.union(ti, node_c);
            }
        } else {
            for f in &c.touched_fields {
                if let Some(tis) = field_to_types.get(f.as_str()) {
                    for &ti in tis {
                        uf.union(ti, node_c);
                    }
                }
            }
        }
        for callee in &c.calls {
            if let Some(cis) = callable_idx_by_name.get(callee.as_str()) {
                for &other_ci in cis {
                    let other = non_test_callables[other_ci];
                    if other.owner_type.is_none() || c.owner_type == other.owner_type {
                        uf.union(node_c, t_len + other_ci);
                    }
                }
            }
        }
    }

    let mut write_roots: BTreeSet<usize> = BTreeSet::new();
    for acc in &parsed.field_accesses {
        if !acc.is_write {
            continue;
        }
        if let Some(ref enc) = acc.enclosing_callable {
            if let Some(cis) = callable_idx_by_name.get(enc.as_str()) {
                let mut matched = false;
                for &ci in cis {
                    let c = non_test_callables[ci];
                    if c.start_line <= acc.line && acc.line <= c.end_line {
                        write_roots.insert(uf.find(t_len + ci));
                        matched = true;
                    }
                }
                if !matched {
                    for &ci in cis {
                        write_roots.insert(uf.find(t_len + ci));
                    }
                }
            }
        } else if let Some(tis) = field_to_types.get(acc.field.as_str()) {
            for &ti in tis {
                write_roots.insert(uf.find(ti));
            }
        }
    }

    let mut comps: BTreeMap<usize, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
    for (ti, t) in parsed.types.iter().enumerate() {
        let root = uf.find(ti);
        comps.entry(root).or_default().0.insert(t.name.clone());
    }
    for (ci, c) in non_test_callables.iter().enumerate() {
        let root = uf.find(t_len + ci);
        comps.entry(root).or_default().1.insert(c.name.clone());
    }

    let state_islands: Vec<StateIsland> = comps
        .into_iter()
        .filter(|(root, (types, callables))| {
            !types.is_empty() && !callables.is_empty() && write_roots.contains(root)
        })
        .map(|(_, (types, callables))| StateIsland {
            types: types.into_iter().collect(),
            callables: callables.into_iter().collect(),
        })
        .collect();

    CognitiveReport {
        file: parsed.path.clone(),
        overloaded_callables,
        state_islands,
        scattered_types,
        high_arity_callables,
    }
}

// --- Lifecycle & AST focal slicing ---

pub(crate) fn find_lifecycle_counterpart_name(name: &str) -> Vec<(bool, String)> {
    let mut results = Vec::new();
    let lower = name.to_ascii_lowercase();
    for &(acq, rel) in LIFECYCLE_PAIRS {
        if let Some(alt) = replace_token_boundary(name, &lower, acq, rel) {
            results.push((true, alt));
        }
        if let Some(alt) = replace_token_boundary(name, &lower, rel, acq) {
            results.push((false, alt));
        }
    }
    results
}

fn replace_token_boundary(orig: &str, lower: &str, from: &str, to: &str) -> Option<String> {
    let mut start = 0usize;
    while let Some(rel_pos) = lower[start..].find(from) {
        let pos = start + rel_pos;
        let end = pos + from.len();
        let left_ok = pos == 0 || !lower.as_bytes()[pos - 1].is_ascii_alphanumeric();
        let right_ok = end == lower.len() || !lower.as_bytes()[end].is_ascii_alphanumeric();
        if left_ok && right_ok {
            let mut replaced = String::with_capacity(orig.len() + to.len());
            replaced.push_str(&orig[..pos]);
            replaced.push_str(to);
            replaced.push_str(&orig[end..]);
            return Some(replaced);
        }
        start = pos + 1;
    }
    None
}

pub fn build_focal_slice(
    _repo_root: &Path,
    rel_path: &str,
    symbol_or_line: &str,
    tier: ModelTier,
    parsed: &ParsedFile,
    source: &str,
) -> Option<FocalSlice> {
    let lines: Vec<&str> = source.lines().collect();
    if lines.is_empty() {
        return None;
    }
    let max_lines = tier.focal_max_lines().max(1);
    let target_key = symbol_or_line.trim();
    let target_line = target_key.parse::<usize>().ok();

    let target_callable = if let Some(ln) = target_line {
        parsed
            .callables
            .iter()
            .filter(|c| c.start_line <= ln && ln <= c.end_line)
            .min_by_key(|c| c.end_line.saturating_sub(c.start_line))
    } else {
        let short = target_key.rsplit("::").next().unwrap_or(target_key);
        let owner_filter = target_key.rsplit_once("::").map(|(o, _)| o);
        parsed.callables.iter().find(|c| {
            c.name == short
                && owner_filter
                    .map(|o| c.owner_type.as_deref() == Some(o))
                    .unwrap_or(true)
        })
    };

    let target_type = if let Some(c) = target_callable {
        c.owner_type
            .as_deref()
            .and_then(|ow| parsed.types.iter().find(|t| t.name == ow))
    } else if let Some(ln) = target_line {
        parsed
            .types
            .iter()
            .filter(|t| t.start_line <= ln && ln <= t.end_line)
            .min_by_key(|t| t.end_line.saturating_sub(t.start_line))
    } else {
        parsed.types.iter().find(|t| t.name == target_key)
    };

    let (symbol, mut start_line, mut end_line) = if let Some(c) = target_callable {
        (c.name.clone(), c.start_line, c.end_line)
    } else if let Some(t) = target_type {
        (t.name.clone(), t.start_line, t.end_line)
    } else {
        let ln = target_line?;
        if ln == 0 || ln > lines.len() {
            return None;
        }
        let half = max_lines / 2;
        (
            format!("L{ln}"),
            ln.saturating_sub(half).max(1),
            (ln + half).min(lines.len()),
        )
    };

    start_line = start_line.max(1).min(lines.len());
    end_line = end_line.max(start_line).min(lines.len());

    let mut content_lines: Vec<String> = Vec::new();
    let mut budget = max_lines;
    let mut slice_start_line = start_line;

    if let (Some(_c), Some(t)) = (target_callable, target_type) {
        let t_span = t.end_line.saturating_sub(t.start_line) + 1;
        let c_span = end_line.saturating_sub(start_line) + 1;
        if t.end_line < start_line && t_span + 1 + c_span <= budget {
            for ln in t.start_line..=t.end_line.min(lines.len()) {
                content_lines.push(format!("{ln}: {}", lines[ln - 1]));
                budget = budget.saturating_sub(1);
            }
            content_lines.push("...".to_string());
            budget = budget.saturating_sub(1);
            slice_start_line = t.start_line.max(1).min(lines.len());
        } else if t.start_line < start_line && budget >= 2 {
            // Compact type header line when full type doesn't fit in budget.
            content_lines.push(format!("{}: {}", t.start_line, lines[t.start_line - 1]));
            content_lines.push("...".to_string());
            budget = budget.saturating_sub(2);
            slice_start_line = t.start_line.max(1).min(lines.len());
        }
    }

    let final_end = end_line.min(start_line.saturating_add(budget.saturating_sub(1)));
    for ln in start_line..=final_end.min(lines.len()) {
        content_lines.push(format!("{ln}: {}", lines[ln - 1]));
    }

    let mut related_locations = Vec::new();
    if let Some(c) = target_callable {
        let norm_file = normalize_slashes(rel_path);
        // Delta=1 same-struct field accessors in the same file.
        if !c.touched_fields.is_empty() {
            let touched: BTreeSet<&str> = c.touched_fields.iter().map(|s| s.as_str()).collect();
            for acc in &parsed.field_accesses {
                if touched.contains(acc.field.as_str())
                    && acc.enclosing_callable.as_deref() != Some(c.name.as_str())
                {
                    let peer = acc.enclosing_callable.as_deref().unwrap_or("<module>");
                    dedup_push(
                        &mut related_locations,
                        format!("{norm_file}:{} {peer} (field {})", acc.line, acc.field),
                    );
                }
            }
        }
        // Symmetric lifecycle counterpart.
        let counterparts = find_lifecycle_counterpart_name(&c.name);
        for (_, alt_name) in counterparts {
            if let Some(peer) = parsed
                .callables
                .iter()
                .find(|p| p.name == alt_name && p.owner_type == c.owner_type)
            {
                dedup_push(
                    &mut related_locations,
                    format!(
                        "{norm_file}:{} {} (lifecycle counterpart)",
                        peer.start_line, peer.name
                    ),
                );
            }
        }
    }

    Some(FocalSlice {
        file: normalize_slashes(rel_path),
        symbol,
        start_line: slice_start_line,
        end_line: final_end,
        related_locations,
        content: content_lines.join("\n"),
    })
}

// --- Sibling backends & CG-02 deduplication ---

fn is_backend_segment(seg: &str) -> bool {
    let lower = seg.to_ascii_lowercase();
    BACKEND_TOKENS.contains(&lower.as_str())
        || lower.starts_with("board_")
        || lower.starts_with("board-")
        || lower.starts_with("arch_")
        || lower.starts_with("plat_")
        || lower.starts_with("port_")
        || lower.starts_with("target_")
        || lower.starts_with("soc_")
        || lower.starts_with("mcu_")
        || lower.starts_with("os_")
}

fn strip_backend_stem(file_name: &str) -> Option<(String, String)> {
    let lower = file_name.to_ascii_lowercase();
    let (stem, ext) = match lower.rsplit_once('.') {
        Some((s, e)) => (s, e),
        None => (lower.as_str(), ""),
    };
    // Handle *_osal_<backend>.h / *_pal_<backend>.c / *_<backend>.c
    if let Some((prefix, last)) = stem.rsplit_once('_') {
        if BACKEND_TOKENS.contains(&last) {
            return Some((format!("{prefix}.{ext}"), last.to_string()));
        }
    }
    // Handle <backend>_foo.c
    if let Some((first, rest)) = stem.split_once('_') {
        if BACKEND_TOKENS.contains(&first) {
            return Some((format!("{rest}.{ext}"), first.to_string()));
        }
    }
    None
}

pub fn is_sibling_backend_peer(path_a: &str, path_b: &str) -> bool {
    let norm_a = normalize_slashes(path_a).to_ascii_lowercase();
    let norm_b = normalize_slashes(path_b).to_ascii_lowercase();
    if norm_a == norm_b {
        return false;
    }
    let segs_a: Vec<&str> = norm_a.split('/').filter(|s| !s.is_empty()).collect();
    let segs_b: Vec<&str> = norm_b.split('/').filter(|s| !s.is_empty()).collect();
    if segs_a.is_empty() || segs_b.is_empty() {
        return false;
    }
    let file_a = segs_a[segs_a.len() - 1];
    let file_b = segs_b[segs_b.len() - 1];
    let dir_a = &segs_a[..segs_a.len() - 1];
    let dir_b = &segs_b[..segs_b.len() - 1];

    // Case 1: Same directory, matching stem with distinct backend suffix/prefix (e.g. foo_osal_win.h vs foo_osal_linux.h).
    if dir_a == dir_b && file_a != file_b {
        if let (Some((base_a, back_a)), Some((base_b, back_b))) =
            (strip_backend_stem(file_a), strip_backend_stem(file_b))
        {
            if base_a == base_b && back_a != back_b {
                return true;
            }
        }
    }

    // Case 2: Same directory depth, differ at exactly one directory segment representing sibling OS/board backend.
    if dir_a.len() == dir_b.len() {
        let same_file = file_a == file_b
            || matches!(
                (strip_backend_stem(file_a), strip_backend_stem(file_b)),
                (Some((ba, _)), Some((bb, _))) if ba == bb
            );
        if same_file {
            let diffs: Vec<usize> = (0..dir_a.len())
                .filter(|&i| dir_a[i] != dir_b[i])
                .collect();
            if diffs.len() == 1 {
                let d = diffs[0];
                let sa = dir_a[d];
                let sb = dir_b[d];
                if is_backend_segment(sa) && is_backend_segment(sb) {
                    return true;
                }
                if d > 0 && BACKEND_PARENT_DIRS.contains(&dir_a[d - 1]) {
                    return true;
                }
            }
        }
    }

    false
}

fn is_cg02_eligible_scope(scope: SymbolScope) -> bool {
    matches!(scope, SymbolScope::FreeFunction | SymbolScope::InherentMethod)
}

pub fn is_duplicate_symbol_pair(a: &CallableNode, b: &CallableNode) -> bool {
    if a.name != b.name {
        return false;
    }
    if a.file == b.file {
        return false;
    }
    if a.lang.namespace_family() != b.lang.namespace_family() {
        return false;
    }
    if !is_cg02_eligible_scope(a.scope) || !is_cg02_eligible_scope(b.scope) {
        return false;
    }
    if a.name.len() < 6 {
        return false;
    }
    if a.name.starts_with("__") && a.name.ends_with("__") {
        return false;
    }
    if a.name.starts_with("test_") || a.is_test || b.is_test {
        return false;
    }
    if is_test_path(&a.file) || is_test_path(&b.file) {
        return false;
    }
    if a.lang == Lang::Python && a.name.starts_with('_') {
        return false;
    }
    if a.is_thin_field_delegation || b.is_thin_field_delegation {
        return false;
    }
    if a.scope == SymbolScope::InherentMethod || b.scope == SymbolScope::InherentMethod {
        if a.scope != SymbolScope::InherentMethod || b.scope != SymbolScope::InherentMethod {
            return false;
        }
        if a.owner_type.is_none() || b.owner_type.is_none() || a.owner_type == b.owner_type {
            return false;
        }
        if a.param_count != b.param_count {
            return false;
        }
        if !a.calls.contains(&a.name) || !b.calls.contains(&b.name) {
            return false;
        }
        if a.touched_fields.is_empty() || b.touched_fields.is_empty() {
            return false;
        }
    }
    if matches!(a.lang, Lang::C | Lang::Cpp) && a.file != b.file && (a.is_static || b.is_static) {
        return false;
    }
    if is_sibling_backend_peer(&a.file, &b.file) {
        return false;
    }
    true
}

pub fn detect_cg02_duplicates(
    files: &[ParsedFile],
    boilerplate: &[String],
) -> Vec<(String, String, String)> {
    let bp_set: BTreeSet<&str> = boilerplate.iter().map(|s| s.as_str()).collect();
    let mut by_name: BTreeMap<&str, Vec<&CallableNode>> = BTreeMap::new();
    for f in files {
        for c in &f.callables {
            if !is_cg02_eligible_scope(c.scope) || bp_set.contains(c.name.as_str()) {
                continue;
            }
            by_name.entry(c.name.as_str()).or_default().push(c);
        }
    }

    let mut seen = BTreeSet::new();
    let mut dups = Vec::new();
    for (name, list) in by_name {
        if list.len() < 2 {
            continue;
        }
        for i in 0..list.len() {
            for j in (i + 1)..list.len() {
                if is_duplicate_symbol_pair(list[i], list[j]) {
                    let loc_a = format!("{}:{}", list[i].file, list[i].start_line);
                    let loc_b = format!("{}:{}", list[j].file, list[j].start_line);
                    let (first, second) = if loc_a <= loc_b {
                        (loc_a, loc_b)
                    } else {
                        (loc_b, loc_a)
                    };
                    if seen.insert((name.to_string(), first.clone(), second.clone())) {
                        dups.push((name.to_string(), first, second));
                    }
                }
            }
        }
    }
    dups
}

// --- Shell clause parser (tree-sitter-bash + PowerShell/cmd/WSL recursion) ---

pub fn parse_shell_clauses(command: &str) -> Vec<String> {
    let mut out = Vec::new();
    split_shell_recursive(command, &mut out, 0);
    out
}

fn has_word_token_ci(raw: &str, needle: &str) -> bool {
    raw.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .any(|tok| tok.eq_ignore_ascii_case(needle))
}

fn has_git_and_commit_tokens(raw: &str) -> bool {
    has_word_token_ci(raw, "git") && has_word_token_ci(raw, "commit")
}

fn is_standalone_git_commit_clause(clause: &str) -> bool {
    let tokens = tokenize_shell_spans(clause);
    if tokens.is_empty() {
        return false;
    }
    let exe = tokens[0]
        .2
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(&tokens[0].2)
        .to_ascii_lowercase();
    if !matches!(exe.as_str(), "git" | "git.exe") {
        return false;
    }
    let mut ti = 1usize;
    while ti < tokens.len() {
        let t = tokens[ti].2.as_str();
        if matches!(
            t,
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--exec-path"
        ) {
            ti += 2;
            continue;
        }
        if t.starts_with('-') {
            ti += 1;
            continue;
        }
        return t.eq_ignore_ascii_case("commit");
    }
    false
}

fn after_quote_is_sep(chars: &[char], idx: usize, brace_depth: usize, paren_depth: usize) -> bool {
    let mut j = idx;
    while j < chars.len() && matches!(chars[j], ' ' | '\t') {
        j += 1;
    }
    if j >= chars.len() {
        return true;
    }
    match chars[j] {
        ';' | '|' | '\n' | '\r' => true,
        '&' => chars.get(j + 1) == Some(&'&'),
        ')' => paren_depth > 0,
        '}' => brace_depth > 0,
        _ => false,
    }
}

fn split_top_level_clauses(input: &str) -> (Vec<(String, bool)>, bool) {
    let chars: Vec<char> = input.chars().collect();
    let mut clauses = Vec::new();
    let mut cur = String::new();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut saw_escaped_quote_in_double = false;
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut preceded_by_pipe = false;

    while i < chars.len() {
        let ch = chars[i];
        if in_single {
            cur.push(ch);
            if ch == '\'' {
                if i + 1 < chars.len() && chars[i + 1] == '\'' {
                    cur.push('\'');
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            cur.push(ch);
            if ch == '\\' && i + 1 < chars.len() {
                if chars[i + 1] == '"' {
                    cur.push('"');
                    if !saw_escaped_quote_in_double
                        && after_quote_is_sep(&chars, i + 2, brace_depth, paren_depth)
                    {
                        in_double = false;
                    } else {
                        saw_escaped_quote_in_double = true;
                    }
                    i += 2;
                    continue;
                }
                cur.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if ch == '`' && i + 1 < chars.len() {
                cur.push(chars[i + 1]);
                if chars[i + 1] == '"' {
                    saw_escaped_quote_in_double = true;
                }
                i += 2;
                continue;
            }
            if ch == '"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        match ch {
            '#' if brace_depth == 0
                && paren_depth == 0
                && (cur.is_empty()
                    || cur.ends_with(|c: char| {
                        c.is_whitespace() || matches!(c, ';' | '|' | '&' | '(' | '{')
                    })) =>
            {
                while i < chars.len() && !matches!(chars[i], '\n' | '\r') {
                    i += 1;
                }
            }
            '\'' => {
                in_single = true;
                cur.push(ch);
                i += 1;
            }
            '"' => {
                in_double = true;
                saw_escaped_quote_in_double = false;
                cur.push(ch);
                i += 1;
            }
            '{' => {
                brace_depth += 1;
                cur.push(ch);
                i += 1;
            }
            '}' => {
                brace_depth = brace_depth.saturating_sub(1);
                cur.push(ch);
                i += 1;
            }
            '(' => {
                paren_depth += 1;
                cur.push(ch);
                i += 1;
            }
            ')' => {
                paren_depth = paren_depth.saturating_sub(1);
                cur.push(ch);
                i += 1;
            }
            ';' | '\n' | '\r' if brace_depth == 0 && paren_depth == 0 => {
                let t = cur.trim();
                if !t.is_empty() {
                    clauses.push((t.to_string(), preceded_by_pipe));
                }
                cur.clear();
                preceded_by_pipe = false;
                i += 1;
            }
            '&' if brace_depth == 0 && paren_depth == 0 => {
                if i + 1 < chars.len() && chars[i + 1] == '&' {
                    let t = cur.trim();
                    if !t.is_empty() {
                        clauses.push((t.to_string(), preceded_by_pipe));
                    }
                    cur.clear();
                    preceded_by_pipe = false;
                    i += 2;
                } else {
                    cur.push(ch);
                    i += 1;
                }
            }
            '|' if brace_depth == 0 && paren_depth == 0 => {
                let t = cur.trim();
                if !t.is_empty() {
                    clauses.push((t.to_string(), preceded_by_pipe));
                }
                cur.clear();
                if i + 1 < chars.len() && chars[i + 1] == '|' {
                    preceded_by_pipe = false;
                    i += 2;
                } else {
                    preceded_by_pipe = true;
                    i += 1;
                }
            }
            _ => {
                cur.push(ch);
                i += 1;
            }
        }
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        clauses.push((tail.to_string(), preceded_by_pipe));
    }
    (clauses, in_single || in_double)
}

fn strip_matching_quotes(s: &str) -> &str {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

fn tokenize_shell_spans(clause: &str) -> Vec<(usize, usize, String)> {
    let chars: Vec<char> = clause.chars().collect();
    let mut i = 0usize;
    let mut tokens: Vec<(usize, usize, String)> = Vec::new();
    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let start = i;
        let mut buf = String::new();
        if chars[i] == '\'' {
            i += 1;
            while i < chars.len() {
                if chars[i] == '\'' {
                    if i + 1 < chars.len() && chars[i + 1] == '\'' {
                        buf.push('\'');
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                buf.push(chars[i]);
                i += 1;
            }
        } else if chars[i] == '"' {
            let mut saw_escaped_quote = false;
            i += 1;
            while i < chars.len() {
                if chars[i] == '\\' && i + 1 < chars.len() && matches!(chars[i + 1], '"' | '\\') {
                    if chars[i + 1] == '"'
                        && !saw_escaped_quote
                        && (i + 2 >= chars.len() || chars[i + 2].is_whitespace())
                    {
                        buf.push('\\');
                        i += 2;
                        break;
                    }
                    if chars[i + 1] == '"' {
                        saw_escaped_quote = true;
                    }
                    buf.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if chars[i] == '`' && i + 1 < chars.len() {
                    if chars[i + 1] == '"' {
                        saw_escaped_quote = true;
                    }
                    buf.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if chars[i] == '"' {
                    i += 1;
                    break;
                }
                buf.push(chars[i]);
                i += 1;
            }
        } else {
            while i < chars.len() && !chars[i].is_whitespace() {
                buf.push(chars[i]);
                i += 1;
            }
        }
        tokens.push((start, i, buf));
    }
    tokens
}

fn tokenize_shell_flag_value(
    clause: &str,
    exes: &[&str],
    flags: &[&str],
) -> Option<(Option<String>, String)> {
    let chars: Vec<char> = clause.chars().collect();
    let tokens = tokenize_shell_spans(clause);
    if tokens.len() < 3 {
        return None;
    }
    let exe_leaf = tokens[0]
        .2
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(&tokens[0].2)
        .to_ascii_lowercase();
    if !exes.contains(&exe_leaf.as_str()) {
        return None;
    }
    let mut workdir: Option<String> = None;
    for ti in 1..tokens.len().saturating_sub(1) {
        let fl = tokens[ti].2.to_ascii_lowercase();
        if matches!(fl.as_str(), "-workingdirectory" | "-wd") {
            workdir = Some(tokens[ti + 1].2.clone());
            continue;
        }
        if flags.contains(&fl.as_str()) {
            let arg_tok = &tokens[ti + 1];
            let raw_first_char = chars.get(arg_tok.0).copied();
            let inner = if matches!(raw_first_char, Some('"' | '\'')) {
                arg_tok.2.clone()
            } else {
                let rest: String = chars[arg_tok.0..].iter().collect();
                strip_matching_quotes(&rest).to_string()
            };
            return Some((workdir, inner));
        }
    }
    None
}

fn tokenize_first_arg_after_flag(cmd: &str, exes: &[&str], flags: &[&str]) -> Option<String> {
    tokenize_shell_flag_value(cmd, exes, flags).map(|(_, inner)| inner)
}

fn is_dynamic_powershell_invocation(clause: &str, preceded_by_pipe: bool) -> bool {
    let tokens = tokenize_shell_spans(clause);
    if tokens.is_empty() {
        return false;
    }
    let first = tokens[0].2.to_ascii_lowercase();
    if matches!(first.as_str(), "invoke-expression" | "iex")
        && (tokens.len() >= 2 || preceded_by_pipe)
    {
        return true;
    }
    let exe_leaf = first.rsplit(['/', '\\']).next().unwrap_or(&first);
    if matches!(
        exe_leaf,
        "pwsh" | "pwsh.exe" | "powershell" | "powershell.exe"
    ) {
        for ti in 1..tokens.len().saturating_sub(1) {
            let fl = tokens[ti].2.to_ascii_lowercase();
            if matches!(fl.as_str(), "-encodedcommand" | "-enc" | "-ec")
                && !tokens[ti + 1].2.is_empty()
            {
                return true;
            }
        }
    }
    false
}

fn tokenize_wsl_wrapper(clause: &str) -> Option<(Option<String>, String)> {
    let chars: Vec<char> = clause.chars().collect();
    let tokens = tokenize_shell_spans(clause);
    if tokens.len() < 2 {
        return None;
    }
    let exe_leaf = tokens[0]
        .2
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(&tokens[0].2)
        .to_ascii_lowercase();
    if !matches!(exe_leaf.as_str(), "wsl" | "wsl.exe") {
        return None;
    }
    let mut workdir: Option<String> = None;
    let mut ti = 1usize;
    while ti < tokens.len() {
        let fl = tokens[ti].2.to_ascii_lowercase();
        match fl.as_str() {
            "--distribution" | "-d" | "--user" | "-u" | "--shell-type" => {
                if ti + 1 >= tokens.len() {
                    return None;
                }
                ti += 2;
            }
            "--cd" => {
                if ti + 1 >= tokens.len() {
                    return None;
                }
                workdir = Some(tokens[ti + 1].2.clone());
                ti += 2;
            }
            "--" | "-e" | "--exec" => {
                ti += 1;
                break;
            }
            s if s.starts_with('-') => return None,
            _ => break,
        }
    }
    if ti >= tokens.len() {
        return None;
    }
    let inner: String = chars[tokens[ti].0..].iter().collect();
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some((workdir, trimmed.to_string()))
    }
}

fn find_matching_delim(chars: &[char], start: usize, open: char, close: char) -> Option<usize> {
    if chars.get(start).copied() != Some(open) {
        return None;
    }
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut i = start;
    while i < chars.len() {
        let ch = chars[i];
        if in_single {
            if ch == '\'' {
                if i + 1 < chars.len() && chars[i + 1] == '\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if (ch == '\\' || ch == '`') && i + 1 < chars.len() {
                i += 2;
                continue;
            }
            if ch == '"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        match ch {
            '\'' => in_single = true,
            '"' => in_double = true,
            c if c == open => depth += 1,
            c if c == close => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn extract_subexprs(s: &str, out: &mut Vec<String>) {
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    while i + 1 < chars.len() {
        if chars[i] == '$' && chars[i + 1] == '(' {
            if let Some(end) = find_matching_delim(&chars, i + 1, '(', ')') {
                let inner: String = chars[i + 2..end].iter().collect();
                if !inner.trim().is_empty() {
                    out.push(inner.trim().to_string());
                }
                i = end + 1;
                continue;
            }
        }
        i += 1;
    }
}

fn unwrap_powershell_control_flow(s: &str) -> Option<Vec<String>> {
    let chars: Vec<char> = s.chars().collect();
    let mut pos = 0usize;
    let mut extracted = Vec::new();
    loop {
        while pos < chars.len() && chars[pos].is_whitespace() {
            pos += 1;
        }
        if pos >= chars.len() {
            break;
        }
        let kw_start = pos;
        while pos < chars.len() && chars[pos].is_ascii_alphabetic() {
            pos += 1;
        }
        if pos == kw_start {
            return None;
        }
        let kw: String = chars[kw_start..pos]
            .iter()
            .collect::<String>()
            .to_ascii_lowercase();
        while pos < chars.len() && chars[pos].is_whitespace() {
            pos += 1;
        }
        match kw.as_str() {
            "if" | "elseif" | "foreach" | "while" => {
                let paren_end = find_matching_delim(&chars, pos, '(', ')')?;
                let cond: String = chars[pos + 1..paren_end].iter().collect();
                extract_subexprs(&cond, &mut extracted);
                pos = paren_end + 1;
                while pos < chars.len() && chars[pos].is_whitespace() {
                    pos += 1;
                }
                let brace_end = find_matching_delim(&chars, pos, '{', '}')?;
                let body: String = chars[pos + 1..brace_end].iter().collect();
                if !body.trim().is_empty() {
                    extracted.push(body.trim().to_string());
                }
                pos = brace_end + 1;
            }
            "catch" => {
                if chars.get(pos) == Some(&'[') {
                    let br_end = find_matching_delim(&chars, pos, '[', ']')?;
                    pos = br_end + 1;
                    while pos < chars.len() && chars[pos].is_whitespace() {
                        pos += 1;
                    }
                }
                let brace_end = find_matching_delim(&chars, pos, '{', '}')?;
                let body: String = chars[pos + 1..brace_end].iter().collect();
                if !body.trim().is_empty() {
                    extracted.push(body.trim().to_string());
                }
                pos = brace_end + 1;
            }
            "else" | "finally" | "try" => {
                let brace_end = find_matching_delim(&chars, pos, '{', '}')?;
                let body: String = chars[pos + 1..brace_end].iter().collect();
                if !body.trim().is_empty() {
                    extracted.push(body.trim().to_string());
                }
                pos = brace_end + 1;
            }
            _ => return None,
        }
    }
    if extracted.is_empty() {
        None
    } else {
        Some(extracted)
    }
}

fn unwrap_powershell_void_or_subexpr(s: &str) -> Option<String> {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() >= 3 && chars[0] == '$' && chars[1] == '(' {
        let end = find_matching_delim(&chars, 1, '(', ')')?;
        if end + 1 == chars.len() {
            let inner: String = chars[2..end].iter().collect();
            return Some(inner.trim().to_string());
        }
    }
    if chars.first() == Some(&'[') {
        let br_end = find_matching_delim(&chars, 0, '[', ']')?;
        let ty: String = chars[1..br_end].iter().collect();
        if ty.eq_ignore_ascii_case("void") {
            let mut p = br_end + 1;
            while p < chars.len() && chars[p].is_whitespace() {
                p += 1;
            }
            let paren_end = find_matching_delim(&chars, p, '(', ')')?;
            if paren_end + 1 == chars.len() {
                let inner: String = chars[p + 1..paren_end].iter().collect();
                return Some(inner.trim().to_string());
            }
        }
    }
    None
}

fn unwrap_powershell_var_assign(s: &str) -> Option<String> {
    let rest = s.strip_prefix('$')?;
    let name_len = rest
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b':')
        .count();
    if name_len == 0 {
        return None;
    }
    let after_name = rest[name_len..].trim_start();
    let after_eq = after_name.strip_prefix('=')?;
    if after_eq.starts_with('=') {
        return None;
    }
    let rhs = after_eq.trim();
    if rhs.is_empty() {
        None
    } else {
        Some(rhs.to_string())
    }
}

fn unwrap_powershell_call_quoted_exe(s: &str) -> Option<String> {
    let after_amp = s.strip_prefix('&')?.trim_start();
    let quote = after_amp.chars().next()?;
    if !matches!(quote, '"' | '\'') {
        return None;
    }
    let chars: Vec<char> = after_amp.chars().collect();
    let mut i = 1usize;
    let mut exe = String::new();
    while i < chars.len() {
        if chars[i] == quote {
            i += 1;
            break;
        }
        exe.push(chars[i]);
        i += 1;
    }
    if i > chars.len() || exe.is_empty() {
        return None;
    }
    let rest: String = chars[i..].iter().collect();
    let exe_out = if exe.chars().any(char::is_whitespace) {
        format!("\"{exe}\"")
    } else {
        exe
    };
    let tail = rest.trim();
    if tail.is_empty() {
        Some(exe_out)
    } else {
        Some(format!("{exe_out} {tail}"))
    }
}

fn collect_bash_clauses(node: Node, src: &str, out: &mut Vec<String>) {
    match node.kind() {
        "subshell" => {
            out.push("\0AGY_SUBSHELL_BEGIN".to_string());
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                collect_bash_clauses(ch, src, out);
            }
            out.push("\0AGY_SUBSHELL_END".to_string());
        }
        "program" | "list" | "pipeline" | "compound_statement" => {
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                collect_bash_clauses(ch, src, out);
            }
        }
        _ => {
            let txt = node_text(node, src).trim();
            if !txt.is_empty() {
                out.push(txt.to_string());
            }
        }
    }
}

fn split_shell_recursive(cmd: &str, out: &mut Vec<String>, depth: usize) {
    if depth > 8 {
        out.push("\0AGY_DEPTH_OVERFLOW".to_string());
        return;
    }

    let (clauses, unbalanced_quote) = split_top_level_clauses(cmd);
    if unbalanced_quote && has_git_and_commit_tokens(cmd) {
        out.push("\0AGY_UNPARSED_GIT_COMMIT".to_string());
        return;
    }

    for (clause, preceded_by_pipe) in clauses {
        let trimmed = clause.trim();
        if trimmed.is_empty() {
            continue;
        }
        // PowerShell scriptblock: & { ... } or { ... }
        let sb_candidate = trimmed
            .strip_prefix('&')
            .map(|r| r.trim())
            .unwrap_or(trimmed);
        if sb_candidate.starts_with('{') && sb_candidate.ends_with('}') && sb_candidate.len() >= 2 {
            let inner = &sb_candidate[1..sb_candidate.len() - 1];
            split_shell_recursive(inner, out, depth + 1);
            continue;
        }
        // Dynamic execution fail-closed markers (Invoke-Expression/iex or -EncodedCommand/-enc/-ec)
        if is_dynamic_powershell_invocation(trimmed, preceded_by_pipe) {
            out.push("\0AGY_DYNAMIC_COMMIT".to_string());
            continue;
        }
        // PowerShell -Command / -c (preserve -WorkingDirectory inside isolated scope)
        if let Some((wd, inner)) = tokenize_shell_flag_value(
            trimmed,
            &["pwsh", "pwsh.exe", "powershell", "powershell.exe"],
            &["-c", "-command", "-cmd"],
        ) {
            out.push("\0AGY_SUBSHELL_BEGIN".to_string());
            if let Some(dir) = wd {
                let norm = dir.replace('\\', "/");
                out.push(format!("Set-Location \"{norm}\""));
            }
            split_shell_recursive(&inner, out, depth + 1);
            out.push("\0AGY_SUBSHELL_END".to_string());
            continue;
        }
        // cmd /c
        if let Some(inner) =
            tokenize_first_arg_after_flag(trimmed, &["cmd", "cmd.exe"], &["/c", "/k"])
        {
            split_shell_recursive(&inner, out, depth + 1);
            continue;
        }
        // wsl [--distribution|-d] [--user|-u] [--cd] [--|-e|--exec] <inner...>
        if let Some((wd, inner)) = tokenize_wsl_wrapper(trimmed) {
            if let Some(dir) = wd {
                let norm = dir.replace('\\', "/");
                out.push("\0AGY_SUBSHELL_BEGIN".to_string());
                out.push(format!("Set-Location \"{norm}\""));
                split_shell_recursive(&inner, out, depth + 1);
                out.push("\0AGY_SUBSHELL_END".to_string());
            } else {
                split_shell_recursive(&inner, out, depth + 1);
            }
            continue;
        }
        // bash / sh -c (parsed via tree-sitter-bash)
        if let Some(inner) = tokenize_first_arg_after_flag(
            trimmed,
            &["bash", "sh", "bash.exe", "sh.exe", "zsh"],
            &["-c", "-lc"],
        ) {
            let mut parser = Parser::new();
            if parser.set_language(&ts_language(Lang::Bash)).is_ok() {
                if let Some(tree) = parser.parse(&inner, None) {
                    if !tree.root_node().has_error() {
                        let mut leaves = Vec::new();
                        collect_bash_clauses(tree.root_node(), &inner, &mut leaves);
                        if !leaves.is_empty() {
                            for leaf in leaves {
                                split_shell_recursive(&leaf, out, depth + 1);
                            }
                            continue;
                        }
                    }
                }
            }
            split_shell_recursive(&inner, out, depth + 1);
            continue;
        }
        // PowerShell control-flow blocks: if/elseif/else/try/catch/finally/foreach/while
        if let Some(bodies) = unwrap_powershell_control_flow(trimmed) {
            for body in bodies {
                split_shell_recursive(&body, out, depth + 1);
            }
            continue;
        }
        // PowerShell [void](...) and $(...)
        if let Some(inner) = unwrap_powershell_void_or_subexpr(trimmed) {
            split_shell_recursive(&inner, out, depth + 1);
            continue;
        }
        // PowerShell $var = <rhs>
        if let Some(rhs) = unwrap_powershell_var_assign(trimmed) {
            split_shell_recursive(&rhs, out, depth + 1);
            continue;
        }
        // PowerShell &"git" ... / & 'git' ...
        if let Some(stripped) = unwrap_powershell_call_quoted_exe(trimmed) {
            split_shell_recursive(&stripped, out, depth + 1);
            continue;
        }
        // Standalone bash clause refinement via tree-sitter-bash when it has compound sub-nodes.
        let mut bash_has_error = false;
        let mut parser = Parser::new();
        if parser.set_language(&ts_language(Lang::Bash)).is_ok() {
            if let Some(tree) = parser.parse(trimmed, None) {
                let root = tree.root_node();
                bash_has_error = root.has_error();
                if !bash_has_error {
                    let mut leaves = Vec::new();
                    collect_bash_clauses(root, trimmed, &mut leaves);
                    if leaves.len() > 1 {
                        for leaf in leaves {
                            split_shell_recursive(&leaf, out, depth + 1);
                        }
                        continue;
                    }
                }
            }
        }
        if bash_has_error
            && has_git_and_commit_tokens(trimmed)
            && !is_standalone_git_commit_clause(trimmed)
        {
            out.push("\0AGY_UNPARSED_GIT_COMMIT".to_string());
            continue;
        }
        out.push(trimmed.to_string());
    }
}
