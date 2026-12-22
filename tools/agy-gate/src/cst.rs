use crate::types::{
    AppeasementKind, CallableNode, CognitiveReport, ConditionalGuard, DeclarativeLangSpec,
    DeclarativeRuleSpec, FieldAccess, FocalSlice, ImportEdge, Lang, ModelTier, ParsedFile,
    RuleScope, ScmRuleHit, StateIsland, StateTypeNode, SymbolScope, TriageConfig, TriageThresholds,
};
use globset::Glob;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use tree_sitter::{Language, Node, Parser, Query, QueryCursor, StreamingIterator};

const COMPILER_INTRINSIC_MACROS: &[&str] = &[
    "__GNUC__", "__GNUC_MINOR__", "__GNUC_PATCHLEVEL__", "__GNUC_STDC_INLINE__",
    "__clang__", "__clang_major__", "__clang_minor__", "__clang_patchlevel__",
    "_MSC_VER", "_MSC_FULL_VER", "__cplusplus", "__STDC__", "__STDC_VERSION__",
    "__STRICT_ANSI__", "__has_attribute", "__has_builtin", "__has_feature",
    "__has_extension", "__has_include", "__has_c_attribute", "__has_cpp_attribute",
];
const DEFAULT_BACKEND_TOKENS: &[&str] = &[
    "win", "win32", "windows", "linux", "unix", "posix", "macos", "darwin",
    "sil", "sim", "mock", "stub", "host", "target",
];
const DEFAULT_BACKEND_PARENT_DIRS: &[&str] = &[
    "backend", "backends", "port", "ports", "os", "arch", "board", "boards",
    "platform", "pal", "hal", "osal",
];
const DEFAULT_LIFECYCLE_PAIRS: &[(&str, &str)] = &[
    ("acquire", "release"), ("connect", "disconnect"), ("connect", "isolate"),
    ("open", "close"), ("init", "deinit"), ("start", "stop"), ("enable", "disable"),
    ("lock", "unlock"), ("enter", "exit"), ("enter", "leave"), ("alloc", "free"),
    ("register", "unregister"), ("mount", "unmount"), ("attach", "detach"),
    ("bind", "unbind"), ("subscribe", "unsubscribe"), ("create", "destroy"), ("setup", "teardown"),
];
const C_PRIMITIVE_TYPES: &[&str] = &[
    "void", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "bool",
    "_Bool", "size_t", "ssize_t", "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t",
    "uint16_t", "uint32_t", "uint64_t",
];

pub fn ts_language_opt(lang: Lang) -> Option<Language> {
    match lang {
        Lang::Rust => Some(tree_sitter_rust::LANGUAGE.into()),
        Lang::C => Some(tree_sitter_c::LANGUAGE.into()),
        Lang::Cpp => Some(tree_sitter_cpp::LANGUAGE.into()),
        Lang::Python => Some(tree_sitter_python::LANGUAGE.into()),
        Lang::Bash => Some(tree_sitter_bash::LANGUAGE.into()),
        Lang::Text => None,
    }
}

pub fn ts_language(lang: Lang) -> Language {
    ts_language_opt(lang).unwrap_or_else(|| tree_sitter_bash::LANGUAGE.into())
}

pub fn compile_scm_query(lang: Lang, scm_src: &str) -> Result<Query, String> {
    Query::new(&ts_language(lang), scm_src).map_err(|e| {
        format!(
            "tree-sitter query error at offset {} (row {}, col {}): {:?}",
            e.offset, e.row + 1, e.column + 1, e.kind
        )
    })
}

pub struct QueryPack {
    queries: BTreeMap<Lang, Query>,
}

fn is_builtin_cg_gate(gate: &str) -> bool {
    let Some(rest) = gate.strip_prefix("CG-") else {
        return false;
    };
    rest.len() == 2
        && rest.bytes().all(|b| b.is_ascii_digit())
        && rest.parse::<u8>().is_ok_and(|n| (1..=18).contains(&n))
}

pub fn is_registered_or_builtin_gate(gate: &str, valid_gates: &BTreeSet<String>) -> bool {
    if !crate::types::is_well_formed_gate_id(gate) {
        return false;
    }
    if valid_gates.is_empty() {
        is_builtin_cg_gate(gate)
    } else {
        valid_gates.contains(gate)
    }
}

fn validate_query_captures(
    label: &str,
    q: &Query,
    known: &BTreeSet<&str>,
    valid_gates: &BTreeSet<String>,
) -> Result<(), String> {
    for cap in q.capture_names() {
        if cap.starts_with('_') {
            continue;
        }
        let ok_rule = cap.strip_prefix("rule.").is_some_and(|id| known.contains(id));
        let ok_gate = cap.strip_prefix("gate.").is_some_and(|r| {
            r.split_once('.').is_some_and(|(cg, slug)| {
                is_registered_or_builtin_gate(&normalize_gate_id(cg), valid_gates) && !slug.is_empty()
            })
        });
        if !ok_rule && !ok_gate {
            return Err(format!("{label} query declares unknown or dead capture '@{cap}'"));
        }
    }
    Ok(())
}

impl QueryPack {
    pub fn empty() -> Self {
        Self { queries: BTreeMap::new() }
    }
    pub fn load_from_dir(dir: &Path) -> Result<Self, String> {
        let mut queries = BTreeMap::new();
        for &(lang, fname) in Lang::tree_sitter_specs() {
            let path = dir.join(fname);
            let scm_src = match std::fs::read_to_string(&path) {
                Ok(s) => s,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("failed to read {}: {e}", path.display())),
            };
            let q = compile_scm_query(lang, &scm_src).map_err(|e| format!("{}: {e}", path.display()))?;
            queries.insert(lang, q);
        }
        Ok(Self { queries })
    }
    pub fn load_merged_from_dirs(
        dirs: &[PathBuf],
        rules: &[DeclarativeRuleSpec],
        valid_gates: &BTreeSet<String>,
    ) -> Result<Self, String> {
        let known: BTreeSet<&str> = rules.iter().map(|r| r.id.as_str()).collect();
        let mut queries = BTreeMap::new();
        for &(lang, fname) in Lang::tree_sitter_specs() {
            let mut parts: Vec<String> = Vec::new();
            let mut single_query: Option<Query> = None;
            for dir in dirs {
                let path = dir.join(fname);
                let scm_src = match std::fs::read_to_string(&path) {
                    Ok(s) => s,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(format!("failed to read {}: {e}", path.display())),
                };
                let label = path.display().to_string();
                let q = compile_scm_query(lang, &scm_src).map_err(|e| format!("{label}: {e}"))?;
                validate_query_captures(&label, &q, &known, valid_gates)?;
                single_query = if parts.is_empty() { Some(q) } else { None };
                parts.push(scm_src);
            }
            if let Some(q) = single_query {
                queries.insert(lang, q);
            } else if !parts.is_empty() {
                let merged = parts.join("\n\n");
                let q = compile_scm_query(lang, &merged)
                    .map_err(|e| format!("{lang:?} merged query: {e}"))?;
                queries.insert(lang, q);
            }
        }
        Ok(Self { queries })
    }
    pub fn load_and_validate(dir: &Path, rules: &[DeclarativeRuleSpec]) -> Result<Self, String> {
        Self::load_merged_from_dirs(&[dir.to_path_buf()], rules, &BTreeSet::new())
    }
    pub fn get(&self, lang: Lang) -> Option<&Query> {
        self.queries.get(&lang)
    }
}

pub(crate) fn matches_any_glob(norm_path: &str, globs: &[String]) -> bool {
    let file_name = norm_path.rsplit('/').next().unwrap_or(norm_path);
    globs.iter().any(|g| {
        Glob::new(&normalize_slashes(g))
            .map(|glob| {
                let m = glob.compile_matcher();
                m.is_match(norm_path) || m.is_match(file_name)
            })
            .unwrap_or(false)
    })
}

fn matches_declarative_lang(path: &Path, spec: &DeclarativeLangSpec) -> bool {
    let norm = normalize_slashes(&path.to_string_lossy());
    let file_name = norm.rsplit('/').next().unwrap_or(&norm);
    if spec.filenames.iter().any(|f| f.eq_ignore_ascii_case(file_name)) {
        return true;
    }
    let ext = Path::new(file_name).extension().and_then(|e| e.to_str()).unwrap_or("");
    if !ext.is_empty() && spec.extensions.iter().any(|e| e.trim_start_matches('.').eq_ignore_ascii_case(ext)) {
        return true;
    }
    matches_any_glob(&norm, &spec.globs)
}

fn find_declarative_lang<'a>(path: &str, extra: &'a [DeclarativeLangSpec]) -> Option<&'a DeclarativeLangSpec> {
    let p = Path::new(path);
    extra.iter().find(|spec| matches_declarative_lang(p, spec))
}

pub fn resolve_file_lang(path: &Path, extra: &[DeclarativeLangSpec]) -> Option<(Lang, String)> {
    if let Some(lang) = Lang::from_path(path) {
        return Some((lang, lang.as_id().to_string()));
    }
    extra
        .iter()
        .find(|spec| matches_declarative_lang(path, spec))
        .map(|spec| (Lang::Text, spec.id.clone()))
}

pub fn parse_source(path: &str, lang: Lang, source: &str) -> ParsedFile {
    parse_source_inner(path, lang, source, None, None, false)
}

pub fn parse_source_lightweight(
    path: &str,
    lang: Lang,
    source: &str,
    cfg: Option<&TriageConfig>,
) -> ParsedFile {
    parse_source_inner(path, lang, source, cfg, None, true)
}

pub fn parse_source_with_config(
    path: &str,
    lang: Lang,
    source: &str,
    cfg: Option<&TriageConfig>,
    queries: Option<&QueryPack>,
) -> ParsedFile {
    parse_source_inner(path, lang, source, cfg, queries, false)
}

fn parse_source_inner(
    path: &str,
    lang: Lang,
    source: &str,
    cfg: Option<&TriageConfig>,
    queries: Option<&QueryPack>,
    lightweight: bool,
) -> ParsedFile {
    let norm = normalize_slashes(path);
    let mut parsed = ParsedFile {
        path: norm,
        lang,
        lang_id: lang.as_id().to_string(),
        lines_total: source.lines().count(),
        has_parse_error: false,
        callables: Vec::new(),
        types: Vec::new(),
        field_accesses: Vec::new(),
        imports: Vec::new(),
        guards: Vec::new(),
        assertion_count: 0,
        eq_assertion_count: 0,
        test_fn_count: 0,
        loop_ranges: Vec::new(),
        identifiers: Vec::new(),
        rule_hits: Vec::new(),
    };
    if lang == Lang::Text {
        let spec = cfg.and_then(|c| find_declarative_lang(&parsed.path, &c.languages));
        parsed.lang_id = spec.map(|s| s.id.clone()).unwrap_or_else(|| "text".to_string());
        if !lightweight {
            parse_text_source(source, spec, cfg, &mut parsed);
        }
        return parsed;
    }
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
    let macros = cfg.map(|c| c.compiler_capability_macros.as_slice()).unwrap_or(&[]);
    match lang {
        Lang::C | Lang::Cpp => parse_c_cpp(root, source, macros, &mut parsed),
        Lang::Rust => parse_rust(root, source, &mut parsed),
        Lang::Python => parse_python(root, source, &mut parsed),
        Lang::Bash => walk_bash_node(root, source, &mut parsed, None, 0),
        Lang::Text => {}
    }
    if lightweight {
        return parsed;
    }
    collect_identifiers(root, source, &mut parsed.identifiers);
    let rules = cfg.map(|c| c.rules.as_slice()).unwrap_or(&[]);
    if let Some(query) = queries.and_then(|p| p.get(lang)) {
        apply_query_pack(root, source, lang, query, rules, &mut parsed);
    }
    if !rules.is_empty() {
        apply_tier1_pattern_rules(root, source, lang, rules, &mut parsed);
    }
    parsed
}

pub fn parse_file(repo_root: &Path, rel_path: &str) -> Option<ParsedFile> {
    let lang = Lang::from_path(Path::new(rel_path))?;
    let source = std::fs::read_to_string(repo_root.join(rel_path)).ok()?;
    Some(parse_source(rel_path, lang, &source))
}

pub fn build_centered_window(source: &str, target_line: usize, radius: usize) -> (usize, usize, String) {
    let lines: Vec<&str> = source.lines().collect();
    if lines.is_empty() {
        return (0, 0, String::new());
    }
    let target = target_line.max(1).min(lines.len());
    let (start, end) = (target.saturating_sub(radius).max(1), target.saturating_add(radius).min(lines.len()));
    let body = (start..=end).map(|ln| format!("{ln}: {}", lines[ln - 1])).collect::<Vec<_>>().join("\n");
    (start, end, body)
}

// --- Shared CST helpers ---

pub(crate) fn normalize_slashes(p: &str) -> String { p.replace('\\', "/") }
fn node_text<'a>(node: Node, src: &'a str) -> &'a str { node.utf8_text(src.as_bytes()).unwrap_or("") }
fn node_line(node: Node) -> usize { node.start_position().row + 1 }
fn node_end_line(node: Node) -> usize { node.end_position().row + 1 }

fn line_snippet(src: &str, line_1idx: usize) -> String {
    let Some(t) = src.lines().nth(line_1idx.saturating_sub(1)).map(str::trim) else {
        return String::new();
    };
    let mut end = t.len().min(240);
    while !t.is_char_boundary(end) {
        end -= 1;
    }
    t[..end].to_string()
}

fn dedup_push(vec: &mut Vec<String>, val: String) {
    if !val.is_empty() && !vec.contains(&val) {
        vec.push(val);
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

fn is_skipped_ident_subtree(kind: &str) -> bool {
    is_comment_kind(kind)
        || matches!(
            kind,
            "string_literal" | "raw_string_literal" | "string" | "raw_string"
                | "char_literal" | "system_lib_string" | "preproc_include"
        )
}

fn collect_identifiers(root: Node, src: &str, out: &mut Vec<(usize, String)>) {
    let mut seen: BTreeSet<(usize, String)> = BTreeSet::new();
    let (mut cursor, mut descending) = (root.walk(), true);
    loop {
        let kind = cursor.node().kind();
        if descending && is_skipped_ident_subtree(kind) {
            descending = false;
            continue;
        }
        if descending
            && matches!(
                kind,
                "identifier" | "type_identifier" | "field_identifier" | "command_name" | "variable_name"
            )
        {
            let text = node_text(cursor.node(), src).trim();
            if !text.is_empty() && seen.insert((node_line(cursor.node()), text.to_string())) {
                out.push((node_line(cursor.node()), text.to_string()));
            }
        }
        if descending && cursor.goto_first_child() {
            continue;
        }
        if cursor.goto_next_sibling() {
            descending = true;
            continue;
        }
        if !cursor.goto_parent() {
            break;
        }
        descending = false;
    }
}

fn is_inside_comment(mut cur: Option<Node>) -> bool {
    while let Some(n) = cur {
        if is_comment_kind(n.kind()) {
            return true;
        }
        cur = n.parent();
    }
    false
}

fn is_hot_attr_text(text: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).any(|tok| {
        let low = tok.to_ascii_lowercase();
        matches!(low.as_str(), "iram_attr" | "iram" | "isr" | "interrupt" | "hot_path" | "hot")
            || low.contains("iram") || low.starts_with("isr_") || low.ends_with("_isr")
    })
}

fn is_call_callee(mut cur: Node) -> bool {
    while let Some(parent) = cur.parent() {
        if matches!(parent.kind(), "generic_function" | "scoped_identifier" | "parenthesized_expression") {
            cur = parent;
            continue;
        }
        return matches!(parent.kind(), "call_expression" | "call")
            && parent.child_by_field_name("function").is_some_and(|f| f.id() == cur.id());
    }
    false
}

fn is_else_if(node: Node, if_kind: &str) -> bool {
    node.kind() == if_kind
        && node.parent().is_some_and(|p| {
            p.kind() == "else_clause"
                || (p.kind() == if_kind && p.child_by_field_name("alternative").is_some_and(|a| a.id() == node.id()))
        })
}

fn unwrap_receiver_ident(mut node: Node, src: &str) -> Option<String> {
    loop {
        match node.kind() {
            "identifier" | "self" => return Some(node_text(node, src).trim().to_string()),
            "parenthesized_expression" | "reference_expression" => node = node.named_child(0)?,
            "unary_expression" | "pointer_expression" => {
                node = node.child_by_field_name("argument").or_else(|| node.named_child(0))?;
            }
            _ => return None,
        }
    }
}

fn new_callable(
    parsed: &ParsedFile,
    node: Node,
    name: String,
    scope: SymbolScope,
    owner_type: Option<String>,
    param_count: usize,
) -> CallableNode {
    CallableNode {
        name,
        lang: parsed.lang,
        scope,
        owner_type,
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
        is_test: false,
        is_pub: false,
        has_hot_attr: false,
        touched_fields: Vec::new(),
        calls: Vec::new(),
    }
}

fn record_field_access(
    parsed: &mut ParsedFile,
    node: Node,
    spec: (&str, &str, &str),
    is_write: bool,
    enclosing: Option<usize>,
    locals: &BTreeMap<String, String>,
    src: &str,
) -> Option<(String, Option<String>)> {
    let (field_key, recv_key, want_kind) = spec;
    if is_call_callee(node) {
        return None;
    }
    let fnode = node.child_by_field_name(field_key)?;
    if fnode.kind() != want_kind {
        return None;
    }
    let field = node_text(fnode, src).to_string();
    let recv_node = node.child_by_field_name(recv_key);
    let receiver = recv_node.map(|r| node_text(r, src).trim().to_string());
    let receiver_type = recv_node
        .and_then(|r| unwrap_receiver_ident(r, src))
        .and_then(|id| locals.get(&id).cloned());
    let enclosing_callable = enclosing.map(|i| parsed.callables[i].name.clone());
    if let Some(idx) = enclosing {
        dedup_push(&mut parsed.callables[idx].touched_fields, field.clone());
    }
    parsed.field_accesses.push(FieldAccess {
        field: field.clone(),
        receiver: receiver.clone(),
        receiver_type,
        is_write,
        line: node_line(node),
        enclosing_callable,
    });
    Some((field, receiver))
}

fn bump_nesting(parsed: &mut ParsedFile, enclosing: Option<usize>, depth: &mut usize) {
    *depth += 1;
    if let Some(idx) = enclosing {
        parsed.callables[idx].max_nesting = parsed.callables[idx].max_nesting.max(*depth);
    }
}

fn is_header_path(path: &str) -> bool {
    let ext = Path::new(path).extension().and_then(|e| e.to_str()).map(|e| e.to_ascii_lowercase());
    matches!(ext.as_deref(), Some("h" | "hpp" | "hh" | "hxx"))
}

pub fn is_test_path(path: &str) -> bool {
    let norm = normalize_slashes(path).to_ascii_lowercase();
    let file_name = norm.rsplit('/').next().unwrap_or(&norm);
    if file_name.starts_with("test_") || file_name.starts_with("bench_")
        || file_name.ends_with("_tests.rs") || file_name.ends_with("_tests.py")
        || matches!(file_name, "tests.rs" | "test.rs" | "tests.py" | "test.py")
        || file_name.rsplit_once('.').is_some_and(|(s, _)| s.ends_with("_test") || s.ends_with("_tests"))
    {
        return true;
    }
    let segs: Vec<&str> = norm.split('/').collect();
    let is_verify_py = file_name.starts_with("verify_")
        && file_name.ends_with(".py")
        && segs.iter().any(|s| matches!(*s, "tools" | "scripts") || s.starts_with("bench"));
    is_verify_py
        || segs.iter().any(|s| {
            matches!(*s, "tests" | "test" | "benches" | "bench" | "live-bench" | "hil" | "examples" | "fuzz" | "sim" | "cosim")
        })
}

fn is_dirty_busy_ident(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if ["_if_dirty", "_on_dirty", "_if_busy", "_on_busy"].iter().any(|s| lower.ends_with(s)) {
        return false;
    }
    if ["was_", "prev_", "had_", "old_", "saved_"]
        .iter()
        .any(|p| lower.starts_with(p) && (lower.ends_with("dirty") || lower.ends_with("busy")))
    {
        return false;
    }
    matches!(lower.as_str(), "dirty" | "is_dirty" | "busy" | "is_busy")
        || lower.ends_with("_dirty") || lower.ends_with("_busy")
}

// --- Declarative comment stripping & Tier-2 text scanning ---

struct CommentStripper<'a> {
    lc: &'a str,
    bc_open: &'a str,
    bc_close: &'a str,
    block_depth: usize,
    in_line: bool,
    in_string: bool,
    raw_hashes: Option<usize>,
    prev_word: bool,
    at_bol: bool,
}

fn match_rust_raw_string_open(rem: &str) -> Option<(usize, usize)> {
    let body = rem.strip_prefix('r')?;
    let bytes = body.as_bytes();
    let hashes = bytes.iter().take_while(|&&b| b == b'#').count();
    (bytes.get(hashes) == Some(&b'"')).then_some((hashes, 2 + hashes))
}

impl<'a> CommentStripper<'a> {
    fn push_spaces(out: &mut String, len: usize) {
        for _ in 0..len {
            out.push(' ');
        }
    }

    fn step(&mut self, raw: &str, i: usize, out: &mut String) -> usize {
        let rem = &raw[i..];
        if self.block_depth > 0 {
            return self.consume_block_comment(rem, i, out);
        }
        if let Some(hashes) = self.raw_hashes {
            return self.consume_raw_string(rem, i, hashes, out);
        }
        if self.in_line {
            let ch = rem.chars().next().unwrap_or(' ');
            if ch == '\n' {
                out.push('\n');
                self.in_line = false;
                self.at_bol = true;
            } else {
                Self::push_spaces(out, ch.len_utf8());
            }
            self.prev_word = false;
            return i + ch.len_utf8();
        }
        if self.in_string {
            return self.consume_quoted_literal(rem, i, out);
        }
        if !self.lc.is_empty() && rem.starts_with(self.lc) && (self.lc != "*" || self.at_bol) {
            self.in_line = true;
            self.at_bol = false;
            self.prev_word = false;
            Self::push_spaces(out, self.lc.len());
            return i + self.lc.len();
        }
        if !self.bc_open.is_empty() && !self.bc_close.is_empty() && rem.starts_with(self.bc_open) {
            self.block_depth = 1;
            self.at_bol = false;
            self.prev_word = false;
            Self::push_spaces(out, self.bc_open.len());
            return i + self.bc_open.len();
        }
        if self.lc == "//" && !self.prev_word {
            if let Some((hashes, adv)) = match_rust_raw_string_open(rem) {
                self.raw_hashes = Some(hashes);
                self.at_bol = false;
                self.prev_word = false;
                Self::push_spaces(out, adv);
                return i + adv;
            }
        }
        let ch = rem.chars().next().unwrap_or(' ');
        if ch == '"' {
            self.in_string = true;
        }
        self.at_bol = ch == '\n' || (self.at_bol && matches!(ch, ' ' | '\t' | '\r'));
        self.prev_word = ch.is_ascii_alphanumeric() || ch == '_';
        out.push(ch);
        i + ch.len_utf8()
    }

    fn consume_raw_string(&mut self, rem: &str, i: usize, hashes: usize, out: &mut String) -> usize {
        if let Some(after_q) = rem.strip_prefix('"') {
            let found = after_q.bytes().take_while(|&b| b == b'#').count();
            if found >= hashes {
                let adv = 1 + hashes;
                Self::push_spaces(out, adv);
                self.raw_hashes = None;
                self.at_bol = false;
                self.prev_word = false;
                return i + adv;
            }
        }
        let ch = rem.chars().next().unwrap_or(' ');
        if ch == '\n' {
            out.push('\n');
            self.at_bol = true;
        } else {
            Self::push_spaces(out, ch.len_utf8());
            self.at_bol = false;
        }
        self.prev_word = false;
        i + ch.len_utf8()
    }

    fn consume_block_comment(&mut self, rem: &str, i: usize, out: &mut String) -> usize {
        if self.bc_open != self.bc_close && rem.starts_with(self.bc_open) {
            self.block_depth += 1;
            Self::push_spaces(out, self.bc_open.len());
            return i + self.bc_open.len();
        }
        if rem.starts_with(self.bc_close) {
            self.block_depth -= 1;
            Self::push_spaces(out, self.bc_close.len());
            return i + self.bc_close.len();
        }
        let ch = rem.chars().next().unwrap_or(' ');
        if ch == '\n' {
            out.push('\n');
            self.at_bol = true;
        } else {
            Self::push_spaces(out, ch.len_utf8());
        }
        i + ch.len_utf8()
    }

    fn consume_quoted_literal(&mut self, rem: &str, i: usize, out: &mut String) -> usize {
        let mut chars = rem.chars();
        let ch = chars.next().unwrap_or(' ');
        if ch == '\\' {
            if let Some(esc) = chars.next() {
                if esc == '\n' {
                    out.push(' ');
                    out.push('\n');
                    self.at_bol = true;
                } else {
                    Self::push_spaces(out, ch.len_utf8() + esc.len_utf8());
                    self.at_bol = false;
                }
                self.prev_word = false;
                return i + ch.len_utf8() + esc.len_utf8();
            }
        }
        if ch == '"' {
            out.push('"');
            self.in_string = false;
            self.at_bol = false;
            self.prev_word = false;
            return i + 1;
        }
        if ch == '\n' {
            out.push('\n');
            self.at_bol = true;
        } else {
            Self::push_spaces(out, ch.len_utf8());
            self.at_bol = false;
        }
        self.prev_word = false;
        i + ch.len_utf8()
    }
}

pub(crate) fn strip_declarative_comments(
    raw: &str,
    line_comment: Option<&str>,
    block_comment: Option<&[String; 2]>,
) -> String {
    let lc = line_comment.unwrap_or("");
    let (bc_open, bc_close) = block_comment
        .map(|b| (b[0].as_str(), b[1].as_str()))
        .unwrap_or(("", ""));
    if lc.is_empty() && (bc_open.is_empty() || bc_close.is_empty()) {
        return raw.to_string();
    }
    let mut state = CommentStripper {
        lc,
        bc_open,
        bc_close,
        block_depth: 0,
        in_line: false,
        in_string: false,
        raw_hashes: None,
        prev_word: false,
        at_bol: true,
    };
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        i = state.step(raw, i, &mut out);
    }
    out
}

fn collect_text_identifiers(stripped: &str, out: &mut Vec<(usize, String)>) {
    let mut seen: BTreeSet<(usize, String)> = BTreeSet::new();
    for (idx, line) in stripped.lines().enumerate() {
        let ln = idx + 1;
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if !(b.is_ascii_alphabetic() || b == b'_') {
                i += 1;
                continue;
            }
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let tok = &line[start..i];
            if seen.insert((ln, tok.to_string())) {
                out.push((ln, tok.to_string()));
            }
        }
    }
}

fn build_line_starts(src: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (i, b) in src.bytes().enumerate() {
        if b == b'\n' {
            starts.push(i + 1);
        }
    }
    starts
}

fn byte_offset_to_line(line_starts: &[usize], offset: usize) -> usize {
    match line_starts.binary_search(&offset) {
        Ok(idx) => idx + 1,
        Err(idx) => idx.max(1),
    }
}

fn match_snippet(src: &str, start: usize, end: usize, line: usize) -> String {
    if let Some(raw) = src.get(start..end).map(str::trim) {
        if !raw.is_empty() && !raw.contains('\n') && raw.len() <= 240 {
            return raw.to_string();
        }
    }
    line_snippet(src, line)
}

fn rule_meta_from_spec(s: &DeclarativeRuleSpec) -> RuleMeta {
    RuleMeta {
        id: s.id.clone(),
        gate: s.gate.clone(),
        title: s.title.clone(),
        scope: s.scope,
        include_comments: s.include_comments,
        helper_only: s.helper_only,
        requires_absent_rule: s.requires_absent_rule.clone(),
        arg_int_range: s.arg_int_range,
        requires_enclosing_capture: s.requires_enclosing_capture.clone(),
        appeasement: s.appeasement,
    }
}

fn rule_scope_allows(scope: RuleScope, in_test: bool, path_is_test: bool) -> bool {
    match scope {
        RuleScope::NonTest | RuleScope::LoopOrHot => !in_test,
        RuleScope::TestOnly => in_test || path_is_test,
        RuleScope::Any => true,
    }
}

fn rule_matches_lang(rule: &DeclarativeRuleSpec, lang_id: &str) -> bool {
    rule.langs.is_empty() || rule.langs.iter().any(|l| l.eq_ignore_ascii_case(lang_id))
}

fn parse_text_source(
    source: &str,
    spec: Option<&DeclarativeLangSpec>,
    cfg: Option<&TriageConfig>,
    parsed: &mut ParsedFile,
) {
    let lc = spec.and_then(|s| s.line_comment.as_deref());
    let bc = spec.and_then(|s| s.block_comment.as_ref());
    let stripped = strip_declarative_comments(source, lc, bc);
    collect_text_identifiers(&stripped, &mut parsed.identifiers);
    let Some(rules) = cfg.map(|c| c.rules.as_slice()).filter(|r| !r.is_empty()) else {
        return;
    };
    let path_is_test = is_test_path(&parsed.path)
        || spec.is_some_and(|s| matches_any_glob(&parsed.path, &s.test_globs));
    let line_starts = build_line_starts(source);
    for rule in rules {
        let Some(pat) = rule.pattern.as_deref() else { continue };
        if !rule_matches_lang(rule, &parsed.lang_id)
            || !rule_scope_allows(rule.scope, path_is_test, path_is_test)
        {
            continue;
        }
        let Ok(re) = Regex::new(pat) else { continue };
        let haystack = if rule.include_comments { source } else { stripped.as_str() };
        let meta = rule_meta_from_spec(rule);
        for m in re.find_iter(haystack) {
            let line = byte_offset_to_line(&line_starts, m.start());
            let snip = match_snippet(source, m.start(), m.end(), line);
            if !snip.is_empty() {
                record_rule_hit(parsed, &meta, line, snip, false);
            }
        }
    }
}

fn apply_tier1_pattern_rules(
    root: Node,
    src: &str,
    lang: Lang,
    rules: &[DeclarativeRuleSpec],
    parsed: &mut ParsedFile,
) {
    let has_pat = rules.iter().any(|r| r.pattern.is_some() && rule_matches_lang(r, &parsed.lang_id));
    if !has_pat {
        return;
    }
    let file_is_cfg_test = lang == Lang::Rust && rust_file_is_cfg_test(root, src);
    let path_is_test = is_test_path(&parsed.path);
    let line_starts = build_line_starts(src);
    for rule in rules {
        let Some(pat) = rule.pattern.as_deref() else { continue };
        if !rule_matches_lang(rule, &parsed.lang_id) {
            continue;
        }
        let Ok(re) = Regex::new(pat) else { continue };
        let meta = rule_meta_from_spec(rule);
        for m in re.find_iter(src) {
            let end_probe = m.end().saturating_sub(1).max(m.start());
            let node = root.descendant_for_byte_range(m.start(), end_probe);
            if !meta.include_comments && node.is_some_and(|n| is_inside_comment(Some(n))) {
                continue;
            }
            let in_test = file_is_cfg_test || node.is_some_and(|n| node_in_test_scope(n, lang, src));
            if !rule_scope_allows(meta.scope, in_test, path_is_test) {
                continue;
            }
            let line = byte_offset_to_line(&line_starts, m.start());
            let snip = match_snippet(src, m.start(), m.end(), line);
            if snip.is_empty() {
                continue;
            }
            let in_loop_or_hot = is_line_loop_or_hot(parsed, line);
            record_rule_hit(parsed, &meta, line, snip, in_loop_or_hot);
        }
    }
}

fn is_line_loop_or_hot(parsed: &ParsedFile, line: usize) -> bool {
    parsed.loop_ranges.iter().any(|&(s, e)| s <= line && line <= e)
        || parsed.callables.iter().any(|c| c.has_hot_attr && c.start_line <= line && line <= c.end_line)
}

// --- Declarative .scm query application ---

struct RuleMeta {
    id: String,
    gate: String,
    title: String,
    scope: RuleScope,
    include_comments: bool,
    helper_only: bool,
    requires_absent_rule: Option<String>,
    arg_int_range: Option<[i64; 3]>,
    requires_enclosing_capture: Option<String>,
    appeasement: Option<AppeasementKind>,
}

fn normalize_gate_id(raw: &str) -> String {
    let up = raw.to_ascii_uppercase();
    if up.contains('-') {
        return up;
    }
    let split = up.bytes().rposition(|b| !b.is_ascii_digit()).map(|i| i + 1).unwrap_or(0);
    let (prefix, digits) = up.split_at(split);
    if prefix.len() >= 2 && !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        if digits.len() == 1 {
            return format!("{prefix}-0{digits}");
        }
        return format!("{prefix}-{digits}");
    }
    up
}

fn resolve_rule_meta(cap_name: &str, rules: &[DeclarativeRuleSpec]) -> Option<RuleMeta> {
    if let Some(rule_id) = cap_name.strip_prefix("rule.") {
        if let Some(s) = rules.iter().find(|r| r.id == rule_id) {
            return Some(rule_meta_from_spec(s));
        }
        let gate = rule_id.split_once('.').map(|(p, _)| normalize_gate_id(p)).unwrap_or_else(|| "CG-09".into());
        let scope = if matches!(rule_id, "cg18.hil_open" | "cg18.hil_lock") {
            RuleScope::Any
        } else if matches!(rule_id, "cg18.sleep_sync" | "cg18.bare_is_err") {
            RuleScope::TestOnly
        } else if rule_id.starts_with("cg10.") {
            RuleScope::LoopOrHot
        } else {
            RuleScope::NonTest
        };
        let (include_comments, helper_only, requires_absent_rule, arg_int_range, requires_enclosing_capture, appeasement) =
            match rule_id {
                "cg09.lint_gag" => (true, false, None, None, None, Some(AppeasementKind::LintGag)),
                "cg09.error_swallow" => (false, false, None, None, None, Some(AppeasementKind::ErrorSwallow)),
                "cg13.short_poll_wait" => (false, false, None, Some([0, 1, 250]), Some("_wait_fn".into()), None),
                "cg18.hil_open" => (false, false, Some("cg18.hil_lock".into()), None, None, None),
                "cg18.hil_lock" => (false, true, None, None, None, None),
                _ => (false, false, None, None, None, None),
            };
        return Some(RuleMeta {
            id: rule_id.to_string(),
            gate,
            title: rule_id.to_string(),
            scope,
            include_comments,
            helper_only,
            requires_absent_rule,
            arg_int_range,
            requires_enclosing_capture,
            appeasement,
        });
    }
    let (cg_raw, slug) = cap_name.strip_prefix("gate.")?.split_once('.')?;
    if cg_raw.is_empty() || slug.is_empty() {
        return None;
    }
    let gate = normalize_gate_id(cg_raw);
    let scope = if gate == "CG-18" { RuleScope::Any } else { RuleScope::NonTest };
    Some(RuleMeta {
        id: cap_name.to_string(),
        gate,
        title: format!("Declarative .scm rule ({slug})"),
        scope,
        include_comments: false,
        helper_only: false,
        requires_absent_rule: None,
        arg_int_range: None,
        requires_enclosing_capture: None,
        appeasement: None,
    })
}

fn collect_enclosing_capture_callables(
    root: Node,
    src: &str,
    query: &Query,
    callables: &[CallableNode],
    rules: &[DeclarativeRuleSpec],
) -> BTreeMap<String, BTreeSet<usize>> {
    let cap_names = query.capture_names();
    let mut wanted: BTreeSet<&str> = rules
        .iter()
        .filter_map(|r| r.requires_enclosing_capture.as_deref())
        .filter(|name| cap_names.contains(name))
        .collect();
    if !rules.iter().any(|r| r.id == "cg13.short_poll_wait") && cap_names.contains(&"_wait_fn") {
        wanted.insert("_wait_fn");
    }
    let mut out: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    if wanted.is_empty() {
        return out;
    }
    let mut cursor = QueryCursor::new();
    let mut matches = cursor.matches(query, root, src.as_bytes());
    while let Some(m) = matches.next() {
        for cap in m.captures {
            let Some(&cap_name) = cap_names.get(cap.index as usize) else { continue };
            if !wanted.contains(cap_name) {
                continue;
            }
            let ln = node_line(cap.node);
            if let Some((idx, _)) = callables.iter().enumerate().find(|(_, c)| c.start_line <= ln && ln <= c.end_line) {
                out.entry(cap_name.to_string()).or_default().insert(idx);
            }
        }
    }
    out
}

fn apply_query_pack(
    root: Node,
    src: &str,
    lang: Lang,
    query: &Query,
    rules: &[DeclarativeRuleSpec],
    parsed: &mut ParsedFile,
) {
    let file_is_cfg_test = lang == Lang::Rust && rust_file_is_cfg_test(root, src);
    let path_is_test = is_test_path(&parsed.path);
    let enclosing_caps = collect_enclosing_capture_callables(root, src, query, &parsed.callables, rules);
    let cap_names = query.capture_names();
    let mut cursor = QueryCursor::new();
    let mut matches = cursor.matches(query, root, src.as_bytes());
    while let Some(m) = matches.next() {
        for cap in m.captures {
            let Some(&cap_name) = cap_names.get(cap.index as usize) else { continue };
            if cap_name.starts_with('_') {
                continue;
            }
            let Some(meta) = resolve_rule_meta(cap_name, rules) else { continue };
            let node = cap.node;
            if !meta.include_comments && is_inside_comment(Some(node)) {
                continue;
            }
            let in_test = file_is_cfg_test || node_in_test_scope(node, lang, src);
            let allowed = rule_scope_allows(meta.scope, in_test, path_is_test);
            if !allowed || !passes_precision_filter(&meta, node, lang, src, query, parsed, &enclosing_caps) {
                continue;
            }
            let line = node_line(node);
            let snip = compact_node_snippet(node, src, line);
            if snip.is_empty() {
                continue;
            }
            let in_loop_or_hot = is_line_loop_or_hot(parsed, line);
            record_rule_hit(parsed, &meta, line, snip, in_loop_or_hot);
        }
    }
}

fn record_rule_hit(
    parsed: &mut ParsedFile,
    meta: &RuleMeta,
    line: usize,
    snip: String,
    in_loop_or_hot: bool,
) {
    if !parsed.rule_hits.iter().any(|h| h.rule_id == meta.id && h.line == line && h.snippet == snip) {
        parsed.rule_hits.push(ScmRuleHit {
            rule_id: meta.id.clone(),
            gate: meta.gate.clone(),
            title: meta.title.clone(),
            line,
            snippet: snip.clone(),
            in_loop_or_hot,
            helper_only: meta.helper_only,
            requires_absent_rule: meta.requires_absent_rule.clone(),
            appeasement: meta.appeasement,
        });
    }
}

fn passes_precision_filter(
    meta: &RuleMeta,
    node: Node,
    lang: Lang,
    src: &str,
    query: &Query,
    parsed: &ParsedFile,
    enclosing_caps: &BTreeMap<String, BTreeSet<usize>>,
) -> bool {
    let is_c = matches!(lang, Lang::C | Lang::Cpp);
    let ast_ok = match meta.id.as_str() {
        "cg09.error_swallow" if is_c && node.kind() == "cast_expression" => {
            node.child_by_field_name("value").is_some_and(|v| unwrap_c_parens(v).kind() == "call_expression")
        }
        "cg09.error_swallow" if lang == Lang::Rust && node.kind() == "call_expression" => {
            rust_call_arg_count(node) == 0 && rust_call_is_discarded(node, src) && !rust_is_direct_wildcard_let(node, src)
        }
        "cg09.error_swallow" if lang == Lang::Python && node.kind() == "except_clause" => py_except_is_swallow(node),
        "cg07.unversioned_dirty" if is_c && matches!(node.kind(), "declaration" | "field_declaration") => {
            c_decl_has_dirty_ident(node, src)
        }
        "cg07.unversioned_dirty" if lang == Lang::Rust && node.kind() == "field_declaration" => {
            node.child_by_field_name("name").is_some_and(|n| is_dirty_busy_ident(node_text(n, src)))
        }
        _ => true,
    };
    if !ast_ok {
        return false;
    }
    if let Some(range) = meta.arg_int_range {
        if !check_arg_int_range(node, is_c, src, range) {
            return false;
        }
    }
    if let Some(req_cap) = meta.requires_enclosing_capture.as_deref() {
        if query.capture_names().contains(&req_cap) {
            let ln = node_line(node);
            let inside = enclosing_caps.get(req_cap).is_some_and(|set| {
                parsed.callables.iter().enumerate().any(|(i, c)| set.contains(&i) && c.start_line <= ln && ln <= c.end_line)
            });
            if !inside {
                return false;
            }
        }
    }
    true
}

fn check_arg_int_range(node: Node, is_c: bool, src: &str, range: [i64; 3]) -> bool {
    let [arg_idx, min_val, max_val] = range;
    if arg_idx < 0 {
        return false;
    }
    let Some(args) = node.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let Some(arg) = args
        .named_children(&mut cursor)
        .filter(|x| !is_comment_kind(x.kind()))
        .nth(arg_idx as usize)
    else {
        return false;
    };
    let Ok(val) = eval_int_expr(node_text(arg, src), is_c) else {
        return false;
    };
    (i128::from(min_val)..=i128::from(max_val)).contains(&val)
}

fn rust_file_is_cfg_test(root: Node, src: &str) -> bool {
    let mut cursor = root.walk();
    let hit = root.named_children(&mut cursor).any(|ch| {
        ch.kind() == "inner_attribute_item" && rust_attr_is_cfg_test(node_text(ch, src))
    });
    hit
}

fn node_preceding_rust_attrs_are_test(node: Node, src: &str) -> bool {
    let mut sib = node.prev_named_sibling();
    while let Some(s) = sib {
        if s.kind() == "attribute_item" && (rust_attr_is_cfg_test(node_text(s, src)) || rust_attr_is_test(node_text(s, src))) {
            return true;
        }
        if !matches!(s.kind(), "attribute_item" | "line_comment" | "block_comment") {
            break;
        }
        sib = s.prev_named_sibling();
    }
    false
}

fn node_in_test_scope(mut cur: Node, lang: Lang, src: &str) -> bool {
    loop {
        let is_test = match (lang, cur.kind()) {
            (Lang::Rust, "mod_item") => node_preceding_rust_attrs_are_test(cur, src),
            (Lang::Rust, "function_item") => {
                node_preceding_rust_attrs_are_test(cur, src)
                    || cur.child_by_field_name("name").is_some_and(|n| node_text(n, src).starts_with("test_"))
            }
            (Lang::C | Lang::Cpp, "function_definition") => {
                c_fn_name(cur, src).is_some_and(|n| n.starts_with("test_") || n.starts_with("TEST_"))
            }
            (Lang::Python | Lang::Bash, "function_definition") => {
                cur.child_by_field_name("name").is_some_and(|n| node_text(n, src).starts_with("test_"))
            }
            _ => false,
        };
        if is_test {
            return true;
        }
        let Some(p) = cur.parent() else { return false };
        cur = p;
    }
}

// --- C / C++ structural walker ---

fn unwrap_c_parens(mut node: Node) -> Node {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = node.named_child(0) else { break };
        node = inner;
    }
    node
}

fn c_extract_declarator_ident(mut node: Node, src: &str) -> (Option<String>, Option<String>) {
    loop {
        match node.kind() {
            "identifier" | "field_identifier" | "type_identifier" | "destructor_name" => {
                return (None, Some(node_text(node, src).to_string()));
            }
            "qualified_identifier" => {
                let scope = node.child_by_field_name("scope").map(|s| node_text(s, src).trim_end_matches("::").to_string());
                let name = node.child_by_field_name("name").map(|n| node_text(n, src).to_string());
                return (scope, name.or_else(|| Some(node_text(node, src).to_string())));
            }
            _ => {
                let Some(next) = node.child_by_field_name("declarator").or_else(|| node.named_child(0)) else {
                    return (None, None);
                };
                node = next;
            }
        }
    }
}

fn c_find_function_declarator(mut node: Node) -> Option<Node> {
    loop {
        match node.kind() {
            "function_declarator" => return Some(node),
            "pointer_declarator" | "parenthesized_declarator" | "attributed_declarator" | "reference_declarator" => {
                node = node.child_by_field_name("declarator").or_else(|| node.named_child(0))?;
            }
            _ => return None,
        }
    }
}

fn c_fn_name(fn_node: Node, src: &str) -> Option<String> {
    let fn_decl = c_find_function_declarator(fn_node.child_by_field_name("declarator")?)?;
    fn_decl.child_by_field_name("declarator").and_then(|d| c_extract_declarator_ident(d, src).1)
}

fn c_decl_has_dirty_ident(node: Node, src: &str) -> bool {
    let mut cursor = node.walk();
    let hit = node.children_by_field_name("declarator", &mut cursor).any(|d| {
        c_extract_declarator_ident(d, src).1.is_some_and(|nm| is_dirty_busy_ident(&nm))
    });
    hit
}

fn c_count_params(param_list: Node, src: &str) -> usize {
    let mut cursor = param_list.walk();
    let params: Vec<Node> = param_list
        .named_children(&mut cursor)
        .filter(|ch| matches!(ch.kind(), "parameter_declaration" | "optional_parameter_declaration"))
        .collect();
    if params.len() == 1 && params[0].child_by_field_name("declarator").is_none() && node_text(params[0], src).trim() == "void" {
        return 0;
    }
    params.len()
}

fn c_extract_base_type(type_node: Node, src: &str) -> Option<String> {
    if matches!(type_node.kind(), "struct_specifier" | "union_specifier" | "enum_specifier" | "class_specifier") {
        return type_node.child_by_field_name("name").map(|n| node_text(n, src).to_string());
    }
    let last = node_text(type_node, src)
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .rfind(|t| {
            !t.is_empty()
                && !matches!(
                    *t,
                    "const" | "volatile" | "restrict" | "struct" | "union" | "enum" | "static"
                )
        })?;
    (!C_PRIMITIVE_TYPES.contains(&last)).then(|| last.to_string())
}

fn c_record_decl_types(node: Node, src: &str, locals: &mut BTreeMap<String, String>) {
    let Some(ty) = node.child_by_field_name("type").and_then(|t| c_extract_base_type(t, src)) else {
        return;
    };
    let mut cursor = node.walk();
    for decl in node.children_by_field_name("declarator", &mut cursor) {
        if let (_, Some(var)) = c_extract_declarator_ident(decl, src) {
            locals.insert(var, ty.clone());
        }
    }
}

fn c_extract_func_qualifiers(fn_node: Node, decl_node: Node, src: &str) -> (bool, bool, bool) {
    let (mut is_static, mut is_inline, mut is_hot) = (false, false, false);
    if fn_node.start_byte() < decl_node.start_byte() {
        let prefix = strip_c_comments(&src[fn_node.start_byte()..decl_node.start_byte()]);
        is_hot = is_hot_attr_text(&prefix);
        for tok in prefix.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            is_static |= tok == "static";
            is_inline |= matches!(tok, "inline" | "__inline" | "__inline__" | "__forceinline");
        }
    }
    if !is_hot {
        if let Some(prev) = fn_node.prev_named_sibling().filter(|p| {
            node_end_line(*p) + 1 >= node_line(fn_node)
                && matches!(p.kind(), "ERROR" | "attribute_specifier" | "ms_declspec_modifier" | "attributed_statement" | "expression_statement")
        }) {
            is_hot = is_hot_attr_text(node_text(prev, src));
        }
    }
    (is_static, is_inline, is_hot)
}

fn c_collect_fields(body: Node, src: &str, out: &mut Vec<String>) {
    let mut cursor = body.walk();
    for ch in body.named_children(&mut cursor) {
        if ch.kind() == "enumerator" {
            if let Some(nm) = ch.child_by_field_name("name") {
                dedup_push(out, node_text(nm, src).to_string());
            }
        } else if ch.kind() == "field_declaration" {
            let mut fc = ch.walk();
            for d in ch.children_by_field_name("declarator", &mut fc) {
                if let (_, Some(nm)) = c_extract_declarator_ident(d, src) {
                    dedup_push(out, nm);
                }
            }
        }
    }
}

fn c_directive_header(node: Node, src: &str) -> String {
    let mut header = String::new();
    for line in node_text(node, src).lines() {
        let t = line.trim_end();
        if !header.is_empty() {
            header.push('\n');
        }
        header.push_str(t);
        if !t.ends_with('\\') {
            break;
        }
    }
    header.trim().to_string()
}

fn c_is_intrinsic_macro(ident: &str, extra: &[String]) -> bool {
    COMPILER_INTRINSIC_MACROS.contains(&ident) || extra.iter().any(|m| m == ident)
}

fn skip_balanced_parens(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if bytes.get(i) != Some(&b'(') {
        return i;
    }
    let mut depth = 0usize;
    while i < bytes.len() {
        depth = if bytes[i] == b'(' { depth + 1 } else if bytes[i] == b')' { depth.saturating_sub(1) } else { depth };
        i += 1;
        if depth == 0 {
            break;
        }
    }
    i
}

fn c_is_compiler_cap_condition(cond_text: &str, extra: &[String]) -> bool {
    let cleaned = strip_c_comments(cond_text);
    let (bytes, mut i, mut saw) = (cleaned.as_bytes(), 0usize, false);
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if !(ch.is_ascii_alphabetic() || ch == '_') {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && ((bytes[i] as char).is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        let ident = &cleaned[start..i];
        if ident == "defined" {
            continue;
        }
        if !c_is_intrinsic_macro(ident, extra) {
            return false;
        }
        saw = true;
        if ident.starts_with("__has_") {
            i = skip_balanced_parens(bytes, i);
        }
    }
    saw
}

fn c_preproc_body_only_defines(node: Node, src: &str, extra: &[String]) -> bool {
    for i in 0..node.child_count() {
        let Some(ch) = node.child(i) else { continue };
        if !ch.is_named() || matches!(node.field_name_for_child(i as u32), Some("condition" | "name")) {
            continue;
        }
        let ok = match ch.kind() {
            "preproc_def" | "preproc_function_def" | "preproc_undef" | "comment" => true,
            "preproc_else" => c_preproc_body_only_defines(ch, src, extra),
            "preproc_elif" => c_is_compiler_cap_guard(ch, src, extra),
            "preproc_if" | "preproc_ifdef" => c_is_compiler_cap_guard(ch, src, extra),
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    true
}

fn c_is_compiler_cap_guard(node: Node, src: &str, extra: &[String]) -> bool {
    let field = if node.kind() == "preproc_ifdef" { "name" } else { "condition" };
    let cond = node.child_by_field_name(field).map(|c| node_text(c, src)).unwrap_or("");
    c_is_compiler_cap_condition(cond, extra) && c_preproc_body_only_defines(node, src, extra)
}

fn c_is_header_include_guard(root: Node, target: Node, path: &str, src: &str) -> bool {
    if !is_header_path(path) || target.kind() != "preproc_ifdef" || !c_directive_header(target, src).starts_with("#ifndef") {
        return false;
    }
    let mut rc = root.walk();
    let first_id = root.named_children(&mut rc).find(|c| c.kind() != "comment").map(|c| c.id());
    let Some(macro_node) = target.child_by_field_name("name").filter(|_| first_id == Some(target.id())) else {
        return false;
    };
    let guard_name = node_text(macro_node, src).trim();
    let mut tc = target.walk();
    let next = target.named_children(&mut tc).find(|c| c.id() != macro_node.id() && c.kind() != "comment");
    !guard_name.is_empty()
        && next.filter(|c| c.kind() == "preproc_def")
            .and_then(|c| c.child_by_field_name("name"))
            .is_some_and(|dn| node_text(dn, src).trim() == guard_name)
}

fn c_extract_directive_cond(line: &str) -> Option<(&'static str, &str)> {
    let rest = line.trim_start().strip_prefix('#')?.trim_start();
    for (kw, tag) in [("ifndef", "ifndef"), ("ifdef", "ifdef"), ("elif", "elif"), ("if", "if")] {
        if let Some(after) = rest.strip_prefix(kw).filter(|a| a.starts_with(|c: char| c.is_whitespace() || c == '(')) {
            return Some((tag, after.trim()));
        }
    }
    None
}

fn c_is_comment_or_blank(line: &str) -> bool {
    let t = line.trim();
    t.is_empty() || t.starts_with("//") || (t.starts_with("/*") && t.ends_with("*/"))
}

fn c_is_cplusplus_only(cond: &str, extra: &[String]) -> bool {
    cond.contains("__cplusplus") && c_is_compiler_cap_condition(cond, extra)
}

fn c_error_block_only_defines(lines: &[&str], start_idx: usize, extra: &[String]) -> bool {
    let mut depth = 0usize;
    for line in lines[start_idx + 1..].iter().filter(|l| !c_is_comment_or_blank(l)) {
        let Some(dir) = line.trim().strip_prefix('#').map(str::trim_start) else { return false };
        if dir.starts_with("if") {
            depth += 1;
            let cond = c_extract_directive_cond(line).map(|(_, c)| c).unwrap_or("");
            if depth == 1 && !c_is_compiler_cap_condition(cond, extra) {
                return false;
            }
        } else if dir.starts_with("endif") {
            if depth == 0 {
                return true;
            }
            depth -= 1;
        } else if dir.starts_with("elif") && depth == 0 {
            if !c_is_compiler_cap_condition(c_extract_directive_cond(line).map(|(_, c)| c).unwrap_or(""), extra) {
                return false;
            }
        } else if !(dir.starts_with("define") || dir.starts_with("undef") || (dir.starts_with("else") && depth == 0)) {
            return false;
        }
    }
    true
}

fn recover_c_guards_on_error(src: &str, extra: &[String], parsed: &mut ParsedFile) {
    let lines: Vec<&str> = src.lines().collect();
    let existing: BTreeSet<usize> = parsed.guards.iter().map(|g| g.line).collect();
    let first_nc = lines.iter().position(|l| !c_is_comment_or_blank(l));
    let mut added = false;
    for (idx, &raw) in lines.iter().enumerate() {
        let Some((tag, cond)) = (!existing.contains(&(idx + 1))).then(|| c_extract_directive_cond(raw)).flatten() else {
            continue;
        };
        let gname = cond.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().unwrap_or("");
        let is_guard = tag == "ifndef" && is_header_path(&parsed.path) && first_nc == Some(idx) && !gname.is_empty()
            && lines[idx + 1..].iter().find(|l| !c_is_comment_or_blank(l)).is_some_and(|nx| {
                nx.trim_start().strip_prefix('#').map(str::trim_start).and_then(|r| r.strip_prefix("define"))
                    .is_some_and(|a| a.starts_with(char::is_whitespace) && a.trim_start().split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next() == Some(gname))
            });
        let is_cap = !is_guard && (c_is_cplusplus_only(cond, extra) || (c_is_compiler_cap_condition(cond, extra) && c_error_block_only_defines(&lines, idx, extra)));
        parsed.guards.push(ConditionalGuard { raw_text: raw.trim().to_string(), line: idx + 1, is_header_include_guard: is_guard, is_compiler_capability_only: is_cap });
        added = true;
    }
    if added {
        parsed.guards.sort_by_key(|g| g.line);
    }
}

struct CWalkCtx<'a> {
    in_conditional_else: bool,
    owner_type: Option<String>,
    enclosing_callable: Option<usize>,
    nesting_depth: usize,
    local_types: BTreeMap<String, String>,
    compiler_macros: &'a [String],
}

fn parse_c_cpp(root: Node, src: &str, compiler_macros: &[String], parsed: &mut ParsedFile) {
    let mut ctx = CWalkCtx {
        in_conditional_else: false, owner_type: None, enclosing_callable: None,
        nesting_depth: 0, local_types: BTreeMap::new(), compiler_macros,
    };
    walk_c_node(root, root, src, parsed, &mut ctx);
    if parsed.has_parse_error {
        recover_c_guards_on_error(src, compiler_macros, parsed);
    }
}

fn c_handle_preproc_branch(root: Node, node: Node, src: &str, parsed: &mut ParsedFile, ctx: &mut CWalkCtx) {
    let is_guard = c_is_header_include_guard(root, node, &parsed.path, src);
    let header = c_directive_header(node, src);
    let is_cpp = c_extract_directive_cond(&header).is_some_and(|(_, c)| c_is_cplusplus_only(c, ctx.compiler_macros));
    let is_cap = !is_guard && (is_cpp || c_is_compiler_cap_guard(node, src, ctx.compiler_macros));
    parsed.guards.push(ConditionalGuard { raw_text: header, line: node_line(node), is_header_include_guard: is_guard, is_compiler_capability_only: is_cap });
    let prev_else = ctx.in_conditional_else;
    ctx.in_conditional_else |= node.kind() == "preproc_elif";
    let alt = node.child_by_field_name("alternative");
    let mut cursor = node.walk();
    for ch in node.named_children(&mut cursor) {
        if Some(ch.id()) != alt.map(|a| a.id()) {
            walk_c_node(root, ch, src, parsed, ctx);
        }
    }
    ctx.in_conditional_else = prev_else;
    if let Some(alt_node) = alt {
        let prev = std::mem::replace(&mut ctx.in_conditional_else, true);
        walk_c_node(root, alt_node, src, parsed, ctx);
        ctx.in_conditional_else = prev;
    }
}

fn c_handle_function_def(root: Node, node: Node, src: &str, parsed: &mut ParsedFile, ctx: &mut CWalkCtx) {
    let Some(decl) = node.child_by_field_name("declarator") else { return };
    let Some(fn_decl) = c_find_function_declarator(decl) else { return };
    let (qual_owner, Some(name)) = fn_decl.child_by_field_name("declarator").map(|d| c_extract_declarator_ident(d, src)).unwrap_or((None, None)) else {
        return;
    };
    let params = fn_decl.child_by_field_name("parameters");
    let (is_static, is_inline, has_hot_attr) = c_extract_func_qualifiers(node, decl, src);
    let owner = qual_owner.or_else(|| ctx.owner_type.clone());
    let is_test = name.starts_with("test_") || name.starts_with("TEST_");
    let scope = if is_header_path(&parsed.path) && is_static && is_inline && ctx.in_conditional_else {
        SymbolScope::HeaderStaticInlineFallback
    } else if is_test {
        SymbolScope::TestFunction
    } else if owner.is_some() {
        SymbolScope::ClassMethod
    } else {
        SymbolScope::FreeFunction
    };
    let idx = parsed.callables.len();
    let mut c = new_callable(parsed, node, name, scope, owner, params.map(|p| c_count_params(p, src)).unwrap_or(0));
    c.in_conditional_else = ctx.in_conditional_else;
    c.is_static = is_static;
    c.is_inline = is_inline;
    c.is_test = is_test;
    c.is_pub = !is_static;
    c.has_hot_attr = has_hot_attr;
    parsed.callables.push(c);
    let Some(body) = node.child_by_field_name("body") else { return };
    let (prev_fn, prev_depth, prev_locals) = (ctx.enclosing_callable.replace(idx), std::mem::take(&mut ctx.nesting_depth), std::mem::take(&mut ctx.local_types));
    if let Some(pl) = params {
        let mut pc = pl.walk();
        for ch in pl.named_children(&mut pc).filter(|x| matches!(x.kind(), "parameter_declaration" | "optional_parameter_declaration")) {
            c_record_decl_types(ch, src, &mut ctx.local_types);
        }
    }
    walk_c_node(root, body, src, parsed, ctx);
    (ctx.enclosing_callable, ctx.nesting_depth, ctx.local_types) = (prev_fn, prev_depth, prev_locals);
}

fn c_handle_type_spec(root: Node, node: Node, src: &str, parsed: &mut ParsedFile, ctx: &mut CWalkCtx) -> bool {
    let Some(body) = node.child_by_field_name("body") else { return false };
    let name = node.child_by_field_name("name").map(|n| node_text(n, src).to_string()).unwrap_or_default();
    let mut fields = Vec::new();
    c_collect_fields(body, src, &mut fields);
    if !name.is_empty() {
        parsed.types.push(StateTypeNode {
            name: name.clone(), lang: parsed.lang, scope: SymbolScope::CTag, file: parsed.path.clone(),
            start_line: node_line(node), end_line: node_end_line(node), pub_super_fields: 0, fields,
        });
    }
    let prev_owner = ctx.owner_type.clone();
    if node.kind() == "class_specifier" && !name.is_empty() {
        ctx.owner_type = Some(name);
    }
    let mut cursor = body.walk();
    for ch in body.named_children(&mut cursor) {
        walk_c_node(root, ch, src, parsed, ctx);
    }
    ctx.owner_type = prev_owner;
    true
}

fn walk_c_node(root: Node, node: Node, src: &str, parsed: &mut ParsedFile, ctx: &mut CWalkCtx) {
    let kind = node.kind();
    match kind {
        "preproc_include" => {
            if let Some(p) = node.child_by_field_name("path") {
                let raw = node_text(p, src).trim();
                let is_system = raw.starts_with('<') && raw.ends_with('>');
                let target = if is_system || (raw.starts_with('"') && raw.ends_with('"')) { &raw[1..raw.len() - 1] } else { raw };
                parsed.imports.push(ImportEdge { source_file: parsed.path.clone(), target: target.to_string(), line: node_line(node), is_system });
            }
            return;
        }
        "preproc_if" | "preproc_ifdef" | "preproc_elif" => return c_handle_preproc_branch(root, node, src, parsed, ctx),
        "preproc_else" => {
            let prev = std::mem::replace(&mut ctx.in_conditional_else, true);
            let mut c = node.walk();
            for ch in node.named_children(&mut c) { walk_c_node(root, ch, src, parsed, ctx); }
            ctx.in_conditional_else = prev;
            return;
        }
        "function_definition" => return c_handle_function_def(root, node, src, parsed, ctx),
        "struct_specifier" | "enum_specifier" | "union_specifier" | "class_specifier"
            if c_handle_type_spec(root, node, src, parsed, ctx) => return,
        "type_definition" => {
            let mut fields = Vec::new();
            if let Some(ty) = node.child_by_field_name("type").filter(|t| matches!(t.kind(), "struct_specifier" | "enum_specifier" | "union_specifier")) {
                if let Some(body) = ty.child_by_field_name("body") { c_collect_fields(body, src, &mut fields); }
                walk_c_node(root, ty, src, parsed, ctx);
            }
            let mut c = node.walk();
            for decl in node.children_by_field_name("declarator", &mut c) {
                if let (_, Some(alias)) = c_extract_declarator_ident(decl, src) {
                    parsed.types.push(StateTypeNode { name: alias, lang: parsed.lang, scope: SymbolScope::TypeDef, file: parsed.path.clone(), start_line: node_line(node), end_line: node_end_line(node), pub_super_fields: 0, fields: fields.clone() });
                }
            }
            return;
        }
        "declaration" if ctx.enclosing_callable.is_some() => c_record_decl_types(node, src, &mut ctx.local_types),
        "call_expression" => c_handle_call(node, src, parsed, ctx),
        "field_expression" => {
            let is_write = node.parent().is_some_and(|p| p.kind() == "update_expression" || (p.kind() == "assignment_expression" && p.child_by_field_name("left").is_some_and(|l| l.id() == node.id())));
            record_field_access(parsed, node, ("field", "argument", "field_identifier"), is_write, ctx.enclosing_callable, &ctx.local_types, src);
        }
        _ => {}
    }
    if matches!(kind, "for_statement" | "for_range_loop" | "while_statement" | "do_statement") {
        parsed.loop_ranges.push((node_line(node), node_end_line(node)));
    }
    let is_ctl = matches!(kind, "if_statement" | "for_statement" | "for_range_loop" | "while_statement" | "do_statement" | "switch_statement" | "try_statement");
    let bump = is_ctl && !is_else_if(node, "if_statement") && ctx.enclosing_callable.is_some();
    if bump { bump_nesting(parsed, ctx.enclosing_callable, &mut ctx.nesting_depth); }
    let mut cursor = node.walk();
    for ch in node.named_children(&mut cursor) { walk_c_node(root, ch, src, parsed, ctx); }
    if bump { ctx.nesting_depth -= 1; }
}

fn c_handle_call(node: Node, src: &str, parsed: &mut ParsedFile, ctx: &CWalkCtx) {
    let Some(func) = node.child_by_field_name("function") else { return };
    let callee = match func.kind() {
        "identifier" => node_text(func, src),
        "field_expression" => func.child_by_field_name("field").map(|f| node_text(f, src)).unwrap_or(""),
        "qualified_identifier" => func.child_by_field_name("name").map(|n| node_text(n, src)).unwrap_or(""),
        _ => node_text(func, src).trim(),
    };
    if let Some(idx) = ctx.enclosing_callable { dedup_push(&mut parsed.callables[idx].calls, callee.to_string()); }
    if matches!(callee, "TEST" | "UTEST" | "TEST_F" | "TEST_P" | "TEST_CASE") {
        parsed.test_fn_count += 1;
    }
    if callee == "assert" || callee.starts_with("TEST_ASSERT") || callee.starts_with("EXPECT_") || callee.starts_with("ASSERT_") {
        parsed.assertion_count += 1;
        if callee.starts_with("TEST_ASSERT_EQUAL") || matches!(callee, "EXPECT_EQ" | "ASSERT_EQ" | "EXPECT_NE" | "ASSERT_NE") {
            parsed.eq_assertion_count += 1;
        }
    }
}

// --- Rust structural walker ---

struct RustWalkCtx {
    in_test_mod: bool,
    in_test_fn: bool,
    in_foreign_mod: bool,
    impl_owner: Option<(String, bool)>,
    enclosing_callable: Option<usize>,
    nesting_depth: usize,
    local_types: BTreeMap<String, String>,
}

fn base_type_name(raw: &str) -> String {
    let trimmed = raw.trim().trim_start_matches('&').trim();
    let after_mut = trimmed.strip_prefix("mut ").unwrap_or(trimmed).trim();
    after_mut.split('<').next().unwrap_or(after_mut).rsplit("::").next().unwrap_or(after_mut).trim().to_string()
}

fn rust_attr_is_test(attr: &str) -> bool {
    let inner = attr.trim().trim_start_matches("#[").trim_start_matches("#![").trim_end_matches(']').trim();
    matches!(inner, "test" | "tokio::test" | "async_std::test" | "rstest") || inner.starts_with("tokio::test(") || inner.starts_with("rstest(")
}

fn rust_attr_is_cfg_test(attr: &str) -> bool {
    let compact: String = attr.chars().filter(|c| !c.is_whitespace()).collect();
    compact.contains("cfg(test)") || compact.contains("cfg(all(test")
}

fn rust_attr_allows_many_args(attr: &str) -> bool {
    let inner = attr.trim().strip_prefix("#![").or_else(|| attr.trim().strip_prefix("#[")).unwrap_or("").trim_start();
    (inner.starts_with("allow(") || inner.starts_with("expect(")) && attr.contains("too_many_arguments")
}

fn rust_fn_is_pub(node: Node, src: &str) -> bool {
    let mut c = node.walk();
    let ok = node.named_children(&mut c).any(|ch| ch.kind() == "visibility_modifier" && node_text(ch, src).trim_start().starts_with("pub"));
    ok
}

fn rust_call_arg_count(node: Node) -> usize {
    let Some(args) = node.child_by_field_name("arguments") else { return 0 };
    let mut c = args.walk();
    let n = args.named_children(&mut c).filter(|x| !is_comment_kind(x.kind())).count();
    n
}

fn rust_is_field_chain_on_self(mut node: Node, src: &str) -> (bool, usize) {
    let mut segs = 0usize;
    loop {
        match node.kind() {
            "field_expression" => {
                segs += 1;
                let Some(v) = node.child_by_field_name("value") else { return (false, segs) };
                node = v;
            }
            "self" => return (true, segs),
            "identifier" => return (node_text(node, src) == "self", segs),
            _ => return (false, segs),
        }
    }
}

fn collect_rust_pattern_idents(node: Node, src: &str, out: &mut BTreeSet<String>) {
    if node.kind() == "identifier" {
        out.insert(node_text(node, src).to_string());
    } else if matches!(node.kind(), "mut_pattern" | "ref_pattern" | "reference_pattern") {
        let mut c = node.walk();
        for ch in node.named_children(&mut c) { collect_rust_pattern_idents(ch, src, out); }
    }
}

fn rust_record_param_types(params: Node, owner: Option<&str>, src: &str, locals: &mut BTreeMap<String, String>) -> (usize, BTreeSet<String>) {
    let (mut count, mut names, mut c) = (0usize, BTreeSet::new(), params.walk());
    for ch in params.named_children(&mut c) {
        if ch.kind() == "self_parameter" {
            if let Some(ow) = owner { locals.insert("self".to_string(), ow.to_string()); }
            continue;
        }
        if ch.kind() != "parameter" { continue; }
        count += 1;
        let Some(pat) = ch.child_by_field_name("pattern") else { continue };
        let mut idents = BTreeSet::new();
        collect_rust_pattern_idents(pat, src, &mut idents);
        let ty = ch.child_by_field_name("type").map(|t| base_type_name(node_text(t, src))).unwrap_or_default();
        for id in idents {
            if !ty.is_empty() { locals.insert(id.clone(), ty.clone()); }
            names.insert(id);
        }
    }
    (count, names)
}

fn rust_infer_expr_type(mut expr: Node, src: &str) -> Option<String> {
    while matches!(expr.kind(), "reference_expression" | "parenthesized_expression" | "await_expression" | "try_expression") {
        expr = expr.named_child(0)?;
    }
    if expr.kind() == "struct_expression" {
        return expr.child_by_field_name("name").map(|n| base_type_name(node_text(n, src))).filter(|s| !s.is_empty());
    }
    let func = (expr.kind() == "call_expression").then(|| expr.child_by_field_name("function")).flatten()?;
    let ty = (func.kind() == "scoped_identifier").then(|| func.child_by_field_name("path")).flatten().map(|p| base_type_name(node_text(p, src)))?;
    ty.chars().next().filter(|c| c.is_ascii_uppercase()).map(|_| ty)
}

fn rust_record_let_type(node: Node, src: &str, locals: &mut BTreeMap<String, String>) {
    let Some(pat) = node.child_by_field_name("pattern") else { return };
    let ty = node.child_by_field_name("type").map(|t| base_type_name(node_text(t, src))).filter(|s| !s.is_empty())
        .or_else(|| node.child_by_field_name("value").and_then(|v| rust_infer_expr_type(v, src)));
    let Some(ty_name) = ty else { return };
    let mut idents = BTreeSet::new();
    collect_rust_pattern_idents(pat, src, &mut idents);
    for id in idents { locals.insert(id, ty_name.clone()); }
}

fn rust_is_thin_field_delegation(body: Node, params: &BTreeSet<String>, src: &str) -> bool {
    let mut bc = body.walk();
    let stmts: Vec<Node> = body.named_children(&mut bc).filter(|n| !is_comment_kind(n.kind())).collect();
    if stmts.len() != 1 { return false; }
    let expr = if stmts[0].kind() == "expression_statement" {
        let Some(inner) = stmts[0].named_child(0) else { return false };
        inner
    } else { stmts[0] };
    let Some(func) = (expr.kind() == "call_expression").then(|| expr.child_by_field_name("function")).flatten() else { return false };
    let (on_self, segs) = rust_is_field_chain_on_self(func, src);
    let Some(args) = (func.kind() == "field_expression" && on_self && segs >= 2).then(|| expr.child_by_field_name("arguments")).flatten() else { return false };
    let mut ac = args.walk();
    let ok = args.named_children(&mut ac).filter(|a| !is_comment_kind(a.kind())).all(|arg| match arg.kind() {
        "identifier" => params.contains(node_text(arg, src)),
        "reference_expression" => arg.child_by_field_name("value").is_some_and(|v| v.kind() == "identifier" && params.contains(node_text(v, src))),
        "field_expression" => rust_is_field_chain_on_self(arg, src).0,
        _ => false,
    });
    ok
}

fn rust_call_is_discarded(mut cur: Node, src: &str) -> bool {
    while let Some(parent) = cur.parent() {
        match parent.kind() {
            "parenthesized_expression" | "await_expression" | "try_expression" => cur = parent,
            "expression_statement" => return true,
            "let_declaration" => return parent.child_by_field_name("pattern").is_some_and(|p| matches!(p.kind(), "wildcard_pattern" | "_") || node_text(p, src).trim() == "_"),
            _ => return false,
        }
    }
    false
}

fn rust_is_direct_wildcard_let(mut cur: Node, src: &str) -> bool {
    while let Some(parent) = cur.parent() {
        if matches!(parent.kind(), "await_expression" | "try_expression") {
            cur = parent;
            continue;
        }
        return parent.kind() == "let_declaration" && parent.child_by_field_name("pattern").is_some_and(|p| matches!(p.kind(), "wildcard_pattern" | "_") || node_text(p, src).trim() == "_");
    }
    false
}

fn parse_rust(root: Node, src: &str, parsed: &mut ParsedFile) {
    let mut ctx = RustWalkCtx {
        in_test_mod: false, in_test_fn: false, in_foreign_mod: false, impl_owner: None,
        enclosing_callable: None, nesting_depth: 0, local_types: BTreeMap::new(),
    };
    walk_rust_children(root, src, parsed, &mut ctx);
}

fn walk_rust_children(parent: Node, src: &str, parsed: &mut ParsedFile, ctx: &mut RustWalkCtx) {
    let (mut pending_attrs, mut cursor) = (Vec::new(), parent.walk());
    for ch in parent.named_children(&mut cursor) {
        if is_comment_kind(ch.kind()) { continue; }
        if matches!(ch.kind(), "attribute_item" | "inner_attribute_item") {
            let raw = node_text(ch, src).trim().to_string();
            if raw.contains("cfg(") {
                let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
                parsed.guards.push(ConditionalGuard { raw_text: raw.clone(), line: node_line(ch), is_header_include_guard: false, is_compiler_capability_only: matches!(compact.as_str(), "#[cfg(test)]" | "#![cfg(test)]") });
            }
            if ch.kind() == "attribute_item" { pending_attrs.push(raw); }
            continue;
        }
        let attrs = std::mem::take(&mut pending_attrs);
        walk_rust_node(ch, &attrs, src, parsed, ctx);
    }
}

fn rust_field_is_pub_super(field_decl: Node, src: &str) -> bool {
    let mut c = field_decl.walk();
    let ok = field_decl.named_children(&mut c).any(|sub| {
        if sub.kind() != "visibility_modifier" { return false; }
        let vis: String = node_text(sub, src).chars().filter(|c| !c.is_whitespace()).collect();
        vis == "pub(super)" || vis.starts_with("pub(in")
    });
    ok
}

fn rust_handle_function(node: Node, pending_attrs: &[String], src: &str, parsed: &mut ParsedFile, ctx: &mut RustWalkCtx) {
    let name = node.child_by_field_name("name").map(|n| node_text(n, src).to_string()).unwrap_or_default();
    if name.is_empty() { return; }
    let has_test = pending_attrs.iter().any(|a| rust_attr_is_test(a));
    let is_test = has_test || ctx.in_test_mod;
    if has_test { parsed.test_fn_count += 1; }
    let (owner_type, is_trait) = ctx.impl_owner.as_ref().map(|(o, t)| (Some(o.clone()), *t)).unwrap_or((None, false));
    let scope = if ctx.in_foreign_mod { SymbolScope::ForeignExtern } else if is_test { SymbolScope::TestFunction } else if owner_type.is_some() && is_trait { SymbolScope::TraitMethod } else if owner_type.is_some() { SymbolScope::InherentMethod } else { SymbolScope::FreeFunction };
    let mut fn_locals = BTreeMap::new();
    let (param_count, param_names) = node.child_by_field_name("parameters")
        .map(|p| rust_record_param_types(p, owner_type.as_deref(), src, &mut fn_locals))
        .unwrap_or_default();
    let body_node = node.child_by_field_name("body");
    let idx = parsed.callables.len();
    let mut c = new_callable(parsed, node, name, scope, owner_type, param_count);
    c.has_allow_many_args = pending_attrs.iter().any(|a| rust_attr_allows_many_args(a));
    c.is_thin_field_delegation = body_node.is_some_and(|b| rust_is_thin_field_delegation(b, &param_names, src));
    c.is_inline = pending_attrs.iter().any(|a| a.contains("inline"));
    c.is_test = is_test;
    c.is_pub = rust_fn_is_pub(node, src);
    c.has_hot_attr = pending_attrs.iter().any(|a| is_hot_attr_text(a));
    parsed.callables.push(c);
    let Some(body) = body_node else { return };
    let (prev_fn, prev_depth, prev_test, prev_locals) = (ctx.enclosing_callable.replace(idx), std::mem::take(&mut ctx.nesting_depth), std::mem::replace(&mut ctx.in_test_fn, is_test), std::mem::replace(&mut ctx.local_types, fn_locals));
    walk_rust_children(body, src, parsed, ctx);
    (ctx.enclosing_callable, ctx.nesting_depth, ctx.in_test_fn, ctx.local_types) = (prev_fn, prev_depth, prev_test, prev_locals);
}

fn rust_handle_item_scope(node: Node, attrs: &[String], src: &str, parsed: &mut ParsedFile, ctx: &mut RustWalkCtx) -> bool {
    match node.kind() {
        "mod_item" => {
            if let Some(body) = node.child_by_field_name("body") {
                let prev = ctx.in_test_mod;
                ctx.in_test_mod |= attrs.iter().any(|a| rust_attr_is_cfg_test(a));
                walk_rust_children(body, src, parsed, ctx);
                ctx.in_test_mod = prev;
            } else if let Some(nm) = node.child_by_field_name("name") {
                parsed.imports.push(ImportEdge { source_file: parsed.path.clone(), target: node_text(nm, src).to_string(), line: node_line(node), is_system: false });
            }
            true
        }
        "foreign_mod_item" => {
            let prev = std::mem::replace(&mut ctx.in_foreign_mod, true);
            if let Some(body) = node.child_by_field_name("body") { walk_rust_children(body, src, parsed, ctx); }
            ctx.in_foreign_mod = prev;
            true
        }
        "impl_item" | "trait_item" => {
            let is_trait = node.kind() == "trait_item" || node.child_by_field_name("trait").is_some();
            let key = if node.kind() == "trait_item" { "name" } else { "type" };
            let name = node.child_by_field_name(key).map(|t| base_type_name(node_text(t, src))).unwrap_or_default();
            if node.kind() == "trait_item" && !name.is_empty() {
                parsed.types.push(StateTypeNode { name: name.clone(), lang: Lang::Rust, scope: SymbolScope::TypeDef, file: parsed.path.clone(), start_line: node_line(node), end_line: node_end_line(node), pub_super_fields: 0, fields: Vec::new() });
            }
            let prev = ctx.impl_owner.replace((name, is_trait));
            if let Some(body) = node.child_by_field_name("body") { walk_rust_children(body, src, parsed, ctx); }
            ctx.impl_owner = prev;
            true
        }
        _ => false,
    }
}

fn rust_handle_struct_or_enum(node: Node, src: &str, parsed: &mut ParsedFile) {
    let name = node.child_by_field_name("name").map(|n| node_text(n, src).to_string()).unwrap_or_default();
    if name.is_empty() { return; }
    let (mut fields, mut pub_super_fields) = (Vec::new(), 0usize);
    if let Some(body) = node.child_by_field_name("body") {
        let mut bc = body.walk();
        for ch in body.named_children(&mut bc) {
            if let Some(f) = ch.child_by_field_name("name").filter(|_| matches!(ch.kind(), "field_declaration" | "enum_variant")) {
                dedup_push(&mut fields, node_text(f, src).to_string());
            }
            if ch.kind() == "field_declaration" && rust_field_is_pub_super(ch, src) { pub_super_fields += 1; }
        }
    }
    parsed.types.push(StateTypeNode { name, lang: Lang::Rust, scope: SymbolScope::TypeDef, file: parsed.path.clone(), start_line: node_line(node), end_line: node_end_line(node), pub_super_fields, fields });
}

fn walk_rust_node(node: Node, pending_attrs: &[String], src: &str, parsed: &mut ParsedFile, ctx: &mut RustWalkCtx) {
    if rust_handle_item_scope(node, pending_attrs, src, parsed, ctx) { return; }
    let kind = node.kind();
    match kind {
        "struct_item" | "enum_item" => return rust_handle_struct_or_enum(node, src, parsed),
        "use_declaration" => {
            if let Some(arg) = node.child_by_field_name("argument") {
                let mut edges = Vec::new();
                collect_rust_use_edges(arg, "", src, &mut edges);
                for (target, line) in edges {
                    parsed.imports.push(ImportEdge { source_file: parsed.path.clone(), target, line, is_system: false });
                }
            }
            return;
        }
        "function_item" | "function_signature_item" => return rust_handle_function(node, pending_attrs, src, parsed, ctx),
        "let_declaration" if ctx.enclosing_callable.is_some() => rust_record_let_type(node, src, &mut ctx.local_types),
        "call_expression" | "macro_invocation" => rust_handle_call_or_macro(node, src, parsed, ctx),
        "field_expression" => {
            let is_write = node.parent().is_some_and(|p| matches!(p.kind(), "assignment_expression" | "compound_assignment_expr") && p.child_by_field_name("left").is_some_and(|l| l.id() == node.id()));
            record_field_access(parsed, node, ("field", "value", "field_identifier"), is_write, ctx.enclosing_callable, &ctx.local_types, src);
        }
        _ => {}
    }
    if matches!(kind, "for_expression" | "while_expression" | "loop_expression") {
        parsed.loop_ranges.push((node_line(node), node_end_line(node)));
    }
    let is_ctl = matches!(kind, "if_expression" | "for_expression" | "while_expression" | "loop_expression" | "match_expression");
    let bump = is_ctl && !is_else_if(node, "if_expression") && ctx.enclosing_callable.is_some();
    if bump { bump_nesting(parsed, ctx.enclosing_callable, &mut ctx.nesting_depth); }
    if kind == "block" {
        walk_rust_children(node, src, parsed, ctx);
    } else {
        let mut c = node.walk();
        for ch in node.named_children(&mut c) { walk_rust_node(ch, &[], src, parsed, ctx); }
    }
    if bump { ctx.nesting_depth -= 1; }
}

fn rust_handle_call_or_macro(node: Node, src: &str, parsed: &mut ParsedFile, ctx: &RustWalkCtx) {
    if node.kind() == "call_expression" {
        let Some(func) = node.child_by_field_name("function") else { return };
        let leaf = match func.kind() {
            "field_expression" => func.child_by_field_name("field").map(|f| node_text(f, src)).unwrap_or(""),
            "scoped_identifier" => func.child_by_field_name("name").map(|n| node_text(n, src)).unwrap_or(""),
            _ => node_text(func, src).trim(),
        };
        if let Some(idx) = ctx.enclosing_callable { dedup_push(&mut parsed.callables[idx].calls, leaf.to_string()); }
        return;
    }
    let Some(m) = node.child_by_field_name("macro") else { return };
    let leaf = node_text(m, src).trim().rsplit("::").next().unwrap_or("");
    if matches!(leaf, "assert" | "assert_eq" | "assert_ne" | "debug_assert" | "debug_assert_eq" | "debug_assert_ne") {
        parsed.assertion_count += 1;
        if matches!(leaf, "assert_eq" | "assert_ne" | "debug_assert_eq" | "debug_assert_ne") {
            parsed.eq_assertion_count += 1;
        }
    }
}

fn collect_rust_use_edges(node: Node, prefix: &str, src: &str, out: &mut Vec<(String, usize)>) {
    match node.kind() {
        "scoped_use_list" => {
            let sub = node.child_by_field_name("path").map(|p| node_text(p, src).trim()).unwrap_or("");
            let next = if prefix.is_empty() { sub.to_string() } else if sub.is_empty() { prefix.to_string() } else { format!("{prefix}::{sub}") };
            if let Some(list) = node.child_by_field_name("list") { collect_rust_use_edges(list, &next, src, out); }
        }
        "use_list" => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c).filter(|x| !is_comment_kind(x.kind())) { collect_rust_use_edges(ch, prefix, src, out); }
        }
        "use_as_clause" => {
            if let Some(p) = node.child_by_field_name("path") { collect_rust_use_edges(p, prefix, src, out); }
        }
        _ => {
            let seg = if node.kind() == "use_wildcard" { "*" } else { node_text(node, src).trim() };
            if seg.is_empty() { return; }
            let full = if seg == "self" {
                if prefix.is_empty() { "self".to_string() } else { prefix.to_string() }
            } else if prefix.is_empty() { seg.to_string() } else { format!("{prefix}::{seg}") };
            out.push((full, node_line(node)));
        }
    }
}

// --- Python & Bash structural walkers ---

struct PyWalkCtx {
    current_class: Option<String>,
    enclosing_callable: Option<usize>,
    nesting_depth: usize,
    local_types: BTreeMap<String, String>,
}

fn parse_python(root: Node, src: &str, parsed: &mut ParsedFile) {
    let mut ctx = PyWalkCtx { current_class: None, enclosing_callable: None, nesting_depth: 0, local_types: BTreeMap::new() };
    walk_py_node(root, src, parsed, &mut ctx);
}

fn py_param_name<'a>(param: Node<'a>, src: &'a str) -> &'a str {
    match param.kind() {
        "identifier" | "list_splat_pattern" | "dictionary_splat_pattern" => node_text(param, src).trim(),
        "typed_parameter" | "default_parameter" | "typed_default_parameter" => {
            param.child_by_field_name("name").or_else(|| param.named_child(0)).map(|n| node_text(n, src).trim()).unwrap_or("")
        }
        _ => "",
    }
}

fn py_except_is_swallow(except_node: Node) -> bool {
    let mut c = except_node.walk();
    let Some(block) = except_node.named_children(&mut c).find(|n| n.kind() == "block") else { return false };
    let mut bc = block.walk();
    let stmts: Vec<Node> = block.named_children(&mut bc).filter(|n| n.kind() != "comment").collect();
    !stmts.is_empty()
        && stmts.iter().all(|s| matches!(s.kind(), "pass_statement" | "continue_statement") || (s.kind() == "expression_statement" && s.named_child(0).is_some_and(|x| x.kind() == "ellipsis")))
}

fn py_has_hot_decorator(fn_node: Node, src: &str) -> bool {
    let Some(parent) = fn_node.parent().filter(|p| p.kind() == "decorated_definition") else { return false };
    let mut c = parent.walk();
    let ok = parent.named_children(&mut c).filter(|x| x.kind() == "decorator").any(|x| is_hot_attr_text(node_text(x, src)));
    ok
}

fn py_handle_function(node: Node, src: &str, parsed: &mut ParsedFile, ctx: &mut PyWalkCtx) {
    let name = node.child_by_field_name("name").map(|n| node_text(n, src).to_string()).unwrap_or_default();
    if name.is_empty() { return; }
    let is_test = name.starts_with("test_");
    if is_test { parsed.test_fn_count += 1; }
    let scope = if ctx.current_class.is_some() { SymbolScope::ClassMethod } else if is_test { SymbolScope::TestFunction } else { SymbolScope::FreeFunction };
    let (mut param_count, mut fn_locals) = (0usize, BTreeMap::new());
    if let Some(cls) = ctx.current_class.as_deref() { fn_locals.insert("self".to_string(), cls.to_string()); }
    if let Some(params) = node.child_by_field_name("parameters") {
        let mut pc = params.walk();
        for ch in params.named_children(&mut pc) {
            let nm = py_param_name(ch, src);
            if !nm.is_empty() && !matches!(nm, "self" | "cls") { param_count += 1; }
            if let Some(ty) = ch.child_by_field_name("type").filter(|_| matches!(ch.kind(), "typed_parameter" | "typed_default_parameter")) {
                let tn = base_type_name(node_text(ty, src));
                if !nm.is_empty() && !tn.is_empty() { fn_locals.insert(nm.to_string(), tn); }
            }
        }
    }
    let idx = parsed.callables.len();
    let mut c = new_callable(parsed, node, name.clone(), scope, ctx.current_class.clone(), param_count);
    c.is_test = is_test;
    c.is_pub = !name.starts_with('_');
    c.has_hot_attr = py_has_hot_decorator(node, src);
    parsed.callables.push(c);
    let Some(body) = node.child_by_field_name("body") else { return };
    let (prev_fn, prev_depth, prev_locals) = (ctx.enclosing_callable.replace(idx), std::mem::take(&mut ctx.nesting_depth), std::mem::replace(&mut ctx.local_types, fn_locals));
    walk_py_node(body, src, parsed, ctx);
    (ctx.enclosing_callable, ctx.nesting_depth, ctx.local_types) = (prev_fn, prev_depth, prev_locals);
}

fn walk_py_node(node: Node, src: &str, parsed: &mut ParsedFile, ctx: &mut PyWalkCtx) {
    let kind = node.kind();
    match kind {
        "import_statement" | "import_from_statement" => {
            return parsed.imports.push(ImportEdge { source_file: parsed.path.clone(), target: node_text(node, src).trim().to_string(), line: node_line(node), is_system: false });
        }
        "class_definition" => {
            let name = node.child_by_field_name("name").map(|n| node_text(n, src).to_string()).unwrap_or_default();
            if !name.is_empty() {
                parsed.types.push(StateTypeNode { name: name.clone(), lang: Lang::Python, scope: SymbolScope::TypeDef, file: parsed.path.clone(), start_line: node_line(node), end_line: node_end_line(node), pub_super_fields: 0, fields: Vec::new() });
            }
            let prev = ctx.current_class.replace(name);
            if let Some(body) = node.child_by_field_name("body") { walk_py_node(body, src, parsed, ctx); }
            ctx.current_class = prev;
            return;
        }
        "function_definition" => return py_handle_function(node, src, parsed, ctx),
        "assert_statement" => {
            parsed.assertion_count += 1;
            let mut c = node.walk();
            let cmp = node.named_children(&mut c).find(|x| x.kind() == "comparison_operator");
            if let Some(cmp) = cmp {
                let mut oc = cmp.walk();
                if cmp.children(&mut oc).any(|t| matches!(node_text(t, src).trim(), "==" | "!=")) { parsed.eq_assertion_count += 1; }
            }
        }
        "assignment" if ctx.enclosing_callable.is_some() => py_record_assign_type(node, src, &mut ctx.local_types),
        "call" => {
            if let Some(func) = node.child_by_field_name("function") {
                let leaf = node_text(func, src).trim().rsplit('.').next().unwrap_or("");
                if let Some(idx) = ctx.enclosing_callable { dedup_push(&mut parsed.callables[idx].calls, leaf.to_string()); }
                if matches!(leaf, "assertEqual" | "assertNotEqual") { parsed.assertion_count += 1; parsed.eq_assertion_count += 1; }
            }
        }
        "attribute" => {
            let is_write = node.parent().is_some_and(|p| matches!(p.kind(), "assignment" | "augmented_assignment") && p.child_by_field_name("left").is_some_and(|l| l.id() == node.id()));
            if let Some((field, Some(recv))) = record_field_access(parsed, node, ("attribute", "object", "identifier"), is_write, ctx.enclosing_callable, &ctx.local_types, src) {
                if is_write && recv == "self" {
                    if let Some(ty) = ctx.current_class.as_deref().and_then(|cls| parsed.types.iter_mut().rev().find(|t| t.name == cls)) {
                        dedup_push(&mut ty.fields, field);
                    }
                }
            }
        }
        _ => {}
    }
    if matches!(kind, "for_statement" | "while_statement") { parsed.loop_ranges.push((node_line(node), node_end_line(node))); }
    let bump = ctx.enclosing_callable.is_some() && matches!(kind, "if_statement" | "for_statement" | "while_statement" | "try_statement" | "with_statement" | "match_statement");
    if bump { bump_nesting(parsed, ctx.enclosing_callable, &mut ctx.nesting_depth); }
    let mut cursor = node.walk();
    for ch in node.named_children(&mut cursor) { walk_py_node(ch, src, parsed, ctx); }
    if bump { ctx.nesting_depth -= 1; }
}

fn py_record_assign_type(node: Node, src: &str, locals: &mut BTreeMap<String, String>) {
    let Some(lhs) = node.child_by_field_name("left").filter(|l| l.kind() == "identifier") else { return };
    let var = node_text(lhs, src).trim().to_string();
    if let Some(ty) = node.child_by_field_name("type").map(|t| base_type_name(node_text(t, src))).filter(|s| !s.is_empty()) {
        locals.insert(var, ty);
        return;
    }
    let Some(leaf) = node.child_by_field_name("right").filter(|r| r.kind() == "call")
        .and_then(|r| r.child_by_field_name("function"))
        .map(|f| node_text(f, src).trim().rsplit('.').next().unwrap_or("")) else { return };
    if leaf.chars().next().is_some_and(|c| c.is_ascii_uppercase()) { locals.insert(var, leaf.to_string()); }
}

fn walk_bash_node(node: Node, src: &str, parsed: &mut ParsedFile, enclosing: Option<usize>, mut depth: usize) {
    let kind = node.kind();
    if kind == "function_definition" {
        let name = node.child_by_field_name("name").map(|n| node_text(n, src).to_string()).unwrap_or_default();
        if !name.is_empty() {
            let idx = parsed.callables.len();
            let mut c = new_callable(parsed, node, name.clone(), SymbolScope::FreeFunction, None, 0);
            c.is_test = name.starts_with("test_");
            c.is_pub = !name.starts_with('_');
            parsed.callables.push(c);
            if let Some(body) = node.child_by_field_name("body") { walk_bash_node(body, src, parsed, Some(idx), 0); }
            return;
        }
    }
    if matches!(kind, "for_statement" | "while_statement" | "c_style_for_statement") {
        parsed.loop_ranges.push((node_line(node), node_end_line(node)));
    }
    if enclosing.is_some() && matches!(kind, "if_statement" | "for_statement" | "while_statement" | "c_style_for_statement" | "case_statement") {
        bump_nesting(parsed, enclosing, &mut depth);
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) { walk_bash_node(ch, src, parsed, enclosing, depth); }
}

// --- Constant extraction & integer evaluator ---

pub fn extract_constant_value(lang: Lang, source: &str, symbol: &str, ifdef_branch: Option<&str>) -> Result<Option<(usize, i128)>, String> {
    let mut parser = Parser::new();
    parser.set_language(&ts_language(lang)).map_err(|e| format!("set_language failed: {e}"))?;
    let tree = parser.parse(source, None).ok_or_else(|| "tree-sitter failed to parse source".to_string())?;
    match lang {
        Lang::Rust => find_rust_const(tree.root_node(), source, symbol),
        Lang::C | Lang::Cpp => find_c_define(tree.root_node(), source, symbol, ifdef_branch, &mut Vec::new()),
        _ => Ok(None),
    }
}

fn find_rust_const(node: Node, src: &str, symbol: &str) -> Result<Option<(usize, i128)>, String> {
    if node.kind() == "const_item" {
        if let (Some(nm), Some(val_n)) = (node.child_by_field_name("name"), node.child_by_field_name("value")) {
            if node_text(nm, src).trim() == symbol {
                let (line, vt) = (node_line(node), node_text(val_n, src));
                return Ok(Some((line, eval_int_expr(vt, false).map_err(|e| format!("cannot evaluate Rust const '{symbol}' at line {line} ('{vt}'): {e}"))?)));
            }
        }
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        if let Some(hit) = find_rust_const(ch, src, symbol)? { return Ok(Some(hit)); }
    }
    Ok(None)
}

fn find_c_define(node: Node, src: &str, sym: &str, filter: Option<&str>, branches: &mut Vec<String>) -> Result<Option<(usize, i128)>, String> {
    if node.kind() == "preproc_def" {
        let hit_sym = node.child_by_field_name("name").is_some_and(|n| node_text(n, src).trim() == sym);
        if !hit_sym || !filter.map(|f| branches.iter().any(|b| b.contains(f))).unwrap_or(true) {
            return Ok(None);
        }
        let (line, raw) = (node_line(node), node.child_by_field_name("value").map(|v| node_text(v, src)).unwrap_or(""));
        return Ok(Some((line, eval_int_expr(raw, true).map_err(|e| format!("cannot evaluate C #define '{sym}' at line {line} ('{}'): {e}", raw.trim()))?)));
    }
    let is_branch = matches!(node.kind(), "preproc_if" | "preproc_ifdef" | "preproc_elif" | "preproc_else");
    let alt = is_branch.then(|| node.child_by_field_name("alternative")).flatten();
    if is_branch {
        branches.push(if node.kind() == "preproc_else" { "#else".to_string() } else { c_directive_header(node, src) });
    }
    let mut c = node.walk();
    let mut found = None;
    for ch in node.named_children(&mut c) {
        if Some(ch.id()) != alt.map(|a| a.id()) {
            if let Some(hit) = find_c_define(ch, src, sym, filter, branches)? { found = Some(hit); break; }
        }
    }
    if is_branch { branches.pop(); }
    if found.is_some() { return Ok(found); }
    match alt {
        Some(a) => find_c_define(a, src, sym, filter, branches),
        None => Ok(None),
    }
}

fn strip_c_comments(input: &str) -> String {
    let (bytes, mut out, mut i) = (input.as_bytes(), String::with_capacity(input.len()), 0usize);
    while i < bytes.len() {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' { i += 1; }
        } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') { i += 1; }
            i = (i + 2).min(bytes.len());
            out.push(' ');
        } else if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'\n') {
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
    let cleaned = if is_c { strip_c_comments(raw) } else { raw.to_string() };
    let mut p = IntParser { bytes: cleaned.as_bytes(), pos: 0, is_c };
    let v = p.parse_prec(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() { return Err(format!("trailing tokens at byte {}", p.pos)); }
    Ok(v)
}

struct IntParser<'a> { bytes: &'a [u8], pos: usize, is_c: bool }

impl<'a> IntParser<'a> {
    fn skip_ws(&mut self) { while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() { self.pos += 1; } }
    fn peek(&mut self) -> Option<u8> { self.skip_ws(); self.bytes.get(self.pos).copied() }
    fn parse_prec(&mut self, min_p: u8) -> Result<i128, String> {
        let mut lhs = self.parse_unary()?;
        while let Some((op, prec, len)) = self.peek_op(min_p) {
            self.pos += len;
            let rhs = self.parse_prec(prec + 1)?;
            lhs = apply_binop(op, lhs, rhs)?;
        }
        Ok(lhs)
    }
    fn peek_op(&mut self, min_p: u8) -> Option<(&'static str, u8, usize)> {
        self.skip_ws();
        let r = &self.bytes[self.pos..];
        let spec = if r.starts_with(b"<<") { ("<<", 3, 2) }
            else if r.starts_with(b">>") { (">>", 3, 2) }
            else if r.starts_with(b"|") && !r.starts_with(b"||") { ("|", 0, 1) }
            else if r.starts_with(b"^") { ("^", 1, 1) }
            else if r.starts_with(b"&") && !r.starts_with(b"&&") { ("&", 2, 1) }
            else if r.starts_with(b"+") { ("+", 4, 1) }
            else if r.starts_with(b"-") { ("-", 4, 1) }
            else if r.starts_with(b"*") { ("*", 5, 1) }
            else if r.starts_with(b"/") { ("/", 5, 1) }
            else if r.starts_with(b"%") { ("%", 5, 1) }
            else { return None };
        (spec.1 >= min_p).then_some(spec)
    }
    fn parse_unary(&mut self) -> Result<i128, String> {
        match self.peek() {
            Some(b'+') => { self.pos += 1; self.parse_unary() }
            Some(b'-') => { self.pos += 1; self.parse_unary()?.checked_neg().ok_or_else(|| "integer overflow".into()) }
            Some(b'~') => { self.pos += 1; Ok(!self.parse_unary()?) }
            Some(b'!') if !self.is_c => { self.pos += 1; Ok(!self.parse_unary()?) }
            Some(b'(') => {
                self.pos += 1;
                let v = self.parse_prec(0)?;
                if self.peek() != Some(b')') { return Err("expected ')'".into()); }
                self.pos += 1;
                Ok(v)
            }
            Some(b) if b.is_ascii_digit() => self.parse_int_literal(),
            _ => Err(format!("unexpected token at byte {}", self.pos)),
        }
    }
    fn parse_int_literal(&mut self) -> Result<i128, String> {
        let r = &self.bytes[self.pos..];
        let (radix, start) = if r.starts_with(b"0x") || r.starts_with(b"0X") { (16, self.pos + 2) }
            else if r.starts_with(b"0b") || r.starts_with(b"0B") { (2, self.pos + 2) }
            else if r.starts_with(b"0o") || r.starts_with(b"0O") { (8, self.pos + 2) }
            else if self.is_c && r.first() == Some(&b'0') && r.get(1).is_some_and(|b| b.is_ascii_digit()) { (8, self.pos + 1) }
            else { (10, self.pos) };
        let mut end = start;
        while end < self.bytes.len() && (self.bytes[end] == b'_' || (self.bytes[end] as char).is_digit(radix)) { end += 1; }
        let digits: String = self.bytes[start..end].iter().filter(|&&b| b != b'_').map(|&b| b as char).collect();
        if digits.is_empty() { return Err("empty integer literal".into()); }
        let suf_start = end;
        self.pos = end;
        while self.pos < self.bytes.len() && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_') { self.pos += 1; }
        if self.pos > suf_start {
            let suf = std::str::from_utf8(&self.bytes[suf_start..self.pos]).unwrap_or("").to_ascii_lowercase();
            let valid = if self.is_c {
                matches!(suf.as_str(), "u" | "l" | "ul" | "lu" | "ll" | "ull" | "llu" | "z" | "uz")
            } else {
                matches!(suf.as_str(), "u8" | "u16" | "u32" | "u64" | "u128" | "usize" | "i8" | "i16" | "i32" | "i64" | "i128" | "isize")
            };
            if !valid { return Err(format!("invalid integer suffix '{suf}'")); }
        }
        i128::from_str_radix(&digits, radix).map_err(|e| format!("bad integer '{digits}': {e}"))
    }
}

fn apply_binop(op: &str, l: i128, r: i128) -> Result<i128, String> {
    match op {
        "|" => Ok(l | r), "^" => Ok(l ^ r), "&" => Ok(l & r),
        "<<" if (0..128).contains(&r) => Ok(l.wrapping_shl(r as u32)),
        ">>" if (0..128).contains(&r) => Ok(l.wrapping_shr(r as u32)),
        "<<" | ">>" => Err(format!("shift amount {r} out of range")),
        "+" => l.checked_add(r).ok_or_else(|| "integer overflow".into()),
        "-" => l.checked_sub(r).ok_or_else(|| "integer overflow".into()),
        "*" => l.checked_mul(r).ok_or_else(|| "integer overflow".into()),
        "/" if r != 0 => l.checked_div(r).ok_or_else(|| "integer overflow".into()),
        "%" if r != 0 => Ok(l % r),
        _ => Err("division/modulo by zero".into()),
    }
}

// --- Cognitive locality analysis ---

struct UnionFind { parent: Vec<usize> }
impl UnionFind {
    fn new(n: usize) -> Self { Self { parent: (0..n).collect() } }
    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x { self.parent[x] = self.parent[self.parent[x]]; x = self.parent[x]; }
        x
    }
    fn union(&mut self, a: usize, b: usize) {
        let (ra, rb) = (self.find(a), self.find(b));
        if ra != rb { self.parent[rb] = ra; }
    }
}

pub fn analyze_cognitive(parsed: &ParsedFile, thresholds: &TriageThresholds) -> CognitiveReport {
    let mut overloaded_callables = Vec::new();
    let (mut high_arity_callables, mut seen_ha) = (Vec::new(), BTreeSet::new());
    for c in &parsed.callables {
        if !c.is_test && c.max_nesting >= thresholds.max_callable_nesting {
            overloaded_callables.push((c.name.clone(), c.start_line, c.max_nesting));
        }
        if (c.param_count >= thresholds.max_callable_arity || c.has_allow_many_args) && seen_ha.insert((c.name.clone(), c.start_line)) {
            high_arity_callables.push((c.name.clone(), c.start_line, c.param_count));
        }
    }
    let scattered_types = parsed.types.iter().filter(|t| t.pub_super_fields >= thresholds.max_pub_super_fields)
        .map(|t| (t.name.clone(), t.start_line, t.pub_super_fields)).collect();
    let non_test: Vec<&CallableNode> = parsed.callables.iter().filter(|c| !c.is_test).collect();
    let (t_len, mut uf) = (parsed.types.len(), UnionFind::new(parsed.types.len() + non_test.len()));
    let (mut ty_idx, mut f_to_t): (BTreeMap<&str, usize>, BTreeMap<&str, Vec<usize>>) = (BTreeMap::new(), BTreeMap::new());
    for (ti, t) in parsed.types.iter().enumerate() {
        ty_idx.entry(t.name.as_str()).or_insert(ti);
        for f in &t.fields { f_to_t.entry(f.as_str()).or_default().push(ti); }
    }
    let mut c_idx: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (ci, c) in non_test.iter().enumerate() { c_idx.entry(c.name.as_str()).or_default().push(ci); }
    for (ci, c) in non_test.iter().enumerate() {
        let targets: Vec<usize> = match c.owner_type.as_deref() {
            Some(ow) => ty_idx.get(ow).copied().into_iter().collect(),
            None => c.touched_fields.iter().flat_map(|f| f_to_t.get(f.as_str()).into_iter().flatten().copied()).collect(),
        };
        for ti in targets { uf.union(ti, t_len + ci); }
        for o in c.calls.iter().flat_map(|cl| c_idx.get(cl.as_str()).into_iter().flatten().copied()) {
            if non_test[o].owner_type.is_none() || c.owner_type == non_test[o].owner_type { uf.union(t_len + ci, t_len + o); }
        }
    }
    let write_roots = collect_write_roots(parsed, &mut uf, t_len, &non_test, &f_to_t, &c_idx);
    let mut comps: BTreeMap<usize, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
    for (ti, t) in parsed.types.iter().enumerate() { comps.entry(uf.find(ti)).or_default().0.insert(t.name.clone()); }
    for (ci, c) in non_test.iter().enumerate() { comps.entry(uf.find(t_len + ci)).or_default().1.insert(c.name.clone()); }
    let state_islands = comps.into_iter().filter(|(r, (ts, cs))| !ts.is_empty() && !cs.is_empty() && write_roots.contains(r))
        .map(|(_, (ts, cs))| StateIsland { types: ts.into_iter().collect(), callables: cs.into_iter().collect() }).collect();
    CognitiveReport { file: parsed.path.clone(), overloaded_callables, state_islands, scattered_types, high_arity_callables }
}

fn collect_write_roots(parsed: &ParsedFile, uf: &mut UnionFind, t_len: usize, non_test: &[&CallableNode], f_to_t: &BTreeMap<&str, Vec<usize>>, c_idx: &BTreeMap<&str, Vec<usize>>) -> BTreeSet<usize> {
    let mut roots = BTreeSet::new();
    for acc in parsed.field_accesses.iter().filter(|a| a.is_write) {
        let Some(cis) = acc.enclosing_callable.as_deref().and_then(|e| c_idx.get(e)) else {
            for &ti in f_to_t.get(acc.field.as_str()).map(Vec::as_slice).unwrap_or(&[]) { roots.insert(uf.find(ti)); }
            continue;
        };
        let exact: Vec<usize> = cis.iter().copied().filter(|&i| non_test[i].start_line <= acc.line && acc.line <= non_test[i].end_line).collect();
        for &i in if exact.is_empty() { cis.as_slice() } else { exact.as_slice() } { roots.insert(uf.find(t_len + i)); }
    }
    roots
}

// --- Lifecycle & AST focal slicing ---

pub(crate) fn find_lifecycle_counterparts_dir(name: &str, pairs: &[[String; 2]]) -> Vec<(bool, String)> {
    let (mut out, lower) = (Vec::new(), name.to_ascii_lowercase());
    let push_pair = |out: &mut Vec<(bool, String)>, acq: &str, rel: &str| {
        if let Some(a) = replace_token_boundary(name, &lower, acq, rel) { out.push((true, a)); }
        if let Some(a) = replace_token_boundary(name, &lower, rel, acq) { out.push((false, a)); }
    };
    if pairs.is_empty() {
        for &(acq, rel) in DEFAULT_LIFECYCLE_PAIRS { push_pair(&mut out, acq, rel); }
    } else {
        for [acq, rel] in pairs { push_pair(&mut out, acq, rel); }
    }
    out
}

pub fn find_lifecycle_counterpart_with_pairs(name: &str, pairs: &[[String; 2]]) -> Option<String> {
    find_lifecycle_counterparts_dir(name, pairs).into_iter().map(|(_, alt)| alt).next()
}

pub fn find_lifecycle_counterpart_name(name: &str) -> Option<String> {
    find_lifecycle_counterpart_with_pairs(name, &[])
}

fn replace_token_boundary(orig: &str, lower: &str, from: &str, to: &str) -> Option<String> {
    let mut start = 0usize;
    while let Some(rel_pos) = lower[start..].find(from) {
        let (pos, end) = (start + rel_pos, start + rel_pos + from.len());
        let ok_l = pos == 0 || !lower.as_bytes()[pos - 1].is_ascii_alphanumeric();
        let ok_r = end == lower.len() || !lower.as_bytes()[end].is_ascii_alphanumeric();
        if ok_l && ok_r { return Some(format!("{}{to}{}", &orig[..pos], &orig[end..])); }
        start = pos + 1;
    }
    None
}

pub fn build_focal_slice(_repo_root: &Path, rel_path: &str, symbol_or_line: &str, tier: ModelTier, parsed: &ParsedFile, source: &str) -> Option<FocalSlice> {
    build_focal_slice_with_config(_repo_root, rel_path, symbol_or_line, tier, parsed, source, None)
}

pub fn build_focal_slice_with_config(
    _repo_root: &Path,
    rel_path: &str,
    symbol_or_line: &str,
    tier: ModelTier,
    parsed: &ParsedFile,
    source: &str,
    cfg: Option<&TriageConfig>,
) -> Option<FocalSlice> {
    let lines: Vec<&str> = source.lines().collect();
    if lines.is_empty() { return None; }
    let (max_lines, key) = (tier.focal_max_lines().max(1), symbol_or_line.trim());
    let target_line = key.parse::<usize>().ok();
    let tc = match target_line {
        Some(ln) => parsed.callables.iter().filter(|c| c.start_line <= ln && ln <= c.end_line).min_by_key(|c| c.end_line.saturating_sub(c.start_line)),
        None => {
            let (short, ow) = (key.rsplit("::").next().unwrap_or(key), key.rsplit_once("::").map(|(o, _)| o));
            parsed.callables.iter().find(|c| c.name == short && ow.map(|o| c.owner_type.as_deref() == Some(o)).unwrap_or(true))
        }
    };
    let tt = tc.and_then(|c| c.owner_type.as_deref().and_then(|ow| parsed.types.iter().find(|t| t.name == ow)))
        .or_else(|| target_line.and_then(|ln| parsed.types.iter().filter(|t| t.start_line <= ln && ln <= t.end_line).min_by_key(|t| t.end_line.saturating_sub(t.start_line))))
        .or_else(|| (tc.is_none() && target_line.is_none()).then(|| parsed.types.iter().find(|t| t.name == key)).flatten());
    let (symbol, rs, re) = if let Some(c) = tc {
        (c.name.clone(), c.start_line, c.end_line)
    } else if let Some(t) = tt {
        (t.name.clone(), t.start_line, t.end_line)
    } else {
        let ln = target_line.filter(|&l| l > 0 && l <= lines.len())?;
        (format!("L{ln}"), ln.saturating_sub(max_lines / 2).max(1), (ln + max_lines / 2).min(lines.len()))
    };
    let (start_line, end_line) = (rs.max(1).min(lines.len()), re.max(rs.max(1).min(lines.len())).min(lines.len()));
    let (mut content, mut budget, mut slice_start) = (Vec::new(), max_lines, start_line);
    if let (Some(_), Some(t)) = (tc, tt) {
        let (ts, cs) = (t.end_line.saturating_sub(t.start_line) + 1, end_line.saturating_sub(start_line) + 1);
        if t.end_line < start_line && ts + 1 + cs <= budget {
            for ln in t.start_line..=t.end_line.min(lines.len()) { content.push(format!("{ln}: {}", lines[ln - 1])); budget = budget.saturating_sub(1); }
            content.push("...".into()); budget = budget.saturating_sub(1); slice_start = t.start_line.max(1).min(lines.len());
        } else if t.start_line < start_line && budget >= 2 {
            content.push(format!("{}: {}", t.start_line, lines[t.start_line - 1]));
            content.push("...".into()); budget = budget.saturating_sub(2); slice_start = t.start_line.max(1).min(lines.len());
        }
    }
    let final_end = end_line.min(start_line.saturating_add(budget.saturating_sub(1)));
    for ln in start_line..=final_end.min(lines.len()) { content.push(format!("{ln}: {}", lines[ln - 1])); }
    let norm = normalize_slashes(rel_path);
    let mut related_locations = Vec::new();
    if let Some(c) = tc {
        let touched: BTreeSet<&str> = c.touched_fields.iter().map(String::as_str).collect();
        for acc in parsed.field_accesses.iter().filter(|a| touched.contains(a.field.as_str()) && a.enclosing_callable.as_deref() != Some(c.name.as_str())) {
            dedup_push(&mut related_locations, format!("{norm}:{} {} (field {})", acc.line, acc.enclosing_callable.as_deref().unwrap_or("<module>"), acc.field));
        }
        let lc_pairs = cfg.map(|c| c.lifecycle_pairs.as_slice()).unwrap_or(&[]);
        for (_, alt) in find_lifecycle_counterparts_dir(&c.name, lc_pairs) {
            if let Some(p) = parsed.callables.iter().find(|p| p.name == alt && p.owner_type == c.owner_type) {
                dedup_push(&mut related_locations, format!("{norm}:{} {} (lifecycle counterpart)", p.start_line, p.name));
            }
        }
    }
    Some(FocalSlice { file: norm, symbol, start_line: slice_start, end_line: final_end, related_locations, content: content.join("\n") })
}

// --- Sibling backends & CG-02 deduplication ---

fn has_token(list: &[String], defaults: &[&str], needle: &str) -> bool {
    if list.is_empty() { defaults.contains(&needle) } else { list.iter().any(|t| t.eq_ignore_ascii_case(needle)) }
}

fn strip_backend_stem(file_name: &str, tokens: &[String]) -> Option<(String, String)> {
    let lower = file_name.to_ascii_lowercase();
    let (stem, ext) = lower.rsplit_once('.').unwrap_or((lower.as_str(), ""));
    if let Some((p, last)) = stem.rsplit_once('_').filter(|(_, l)| has_token(tokens, DEFAULT_BACKEND_TOKENS, l)) {
        return Some((format!("{p}.{ext}"), last.to_string()));
    }
    stem.split_once('_').filter(|(f, _)| has_token(tokens, DEFAULT_BACKEND_TOKENS, f)).map(|(f, r)| (format!("{r}.{ext}"), f.to_string()))
}

pub fn is_sibling_backend_peer(path_a: &str, path_b: &str) -> bool {
    is_sibling_backend_peer_with_config(path_a, path_b, &[], &[])
}

pub fn is_sibling_backend_peer_with_config(path_a: &str, path_b: &str, tokens: &[String], parents: &[String]) -> bool {
    let (na, nb) = (normalize_slashes(path_a).to_ascii_lowercase(), normalize_slashes(path_b).to_ascii_lowercase());
    let sa: Vec<&str> = na.split('/').filter(|s| !s.is_empty()).collect();
    let sb: Vec<&str> = nb.split('/').filter(|s| !s.is_empty()).collect();
    if na == nb || sa.is_empty() || sb.is_empty() { return false; }
    let ((da, fa), (db, fb)) = ((&sa[..sa.len() - 1], sa[sa.len() - 1]), (&sb[..sb.len() - 1], sb[sb.len() - 1]));
    if da == db && fa != fb {
        return matches!((strip_backend_stem(fa, tokens), strip_backend_stem(fb, tokens)), (Some((ba, ka)), Some((bb, kb))) if ba == bb && ka != kb);
    }
    let same_file = fa == fb || matches!((strip_backend_stem(fa, tokens), strip_backend_stem(fb, tokens)), (Some((ba, _)), Some((bb, _))) if ba == bb);
    if da.len() != db.len() || !same_file { return false; }
    let diffs: Vec<usize> = (0..da.len()).filter(|&i| da[i] != db[i]).collect();
    if diffs.len() != 1 { return false; }
    let d = diffs[0];
    let is_seg = |s: &str| {
        let l = s.to_ascii_lowercase();
        has_token(tokens, DEFAULT_BACKEND_TOKENS, &l) || ["board_", "board-", "arch_", "plat_", "port_", "target_", "soc_", "mcu_", "os_"].iter().any(|p| l.starts_with(p))
    };
    (is_seg(da[d]) && is_seg(db[d])) || (d > 0 && has_token(parents, DEFAULT_BACKEND_PARENT_DIRS, da[d - 1]))
}

pub fn is_duplicate_symbol_pair(a: &CallableNode, b: &CallableNode) -> bool {
    is_duplicate_symbol_pair_with_config(a, b, None)
}

pub fn is_duplicate_symbol_pair_with_config(a: &CallableNode, b: &CallableNode, cfg: Option<&TriageConfig>) -> bool {
    let ok_scope = |s| matches!(s, SymbolScope::FreeFunction | SymbolScope::InherentMethod);
    if a.name != b.name || a.file == b.file || a.lang.namespace_family() != b.lang.namespace_family()
        || !ok_scope(a.scope) || !ok_scope(b.scope) || a.name.len() < 6 || a.name == "run_cli"
        || (a.name.starts_with("__") && a.name.ends_with("__")) || a.name.starts_with("test_")
        || a.is_test || b.is_test || is_test_path(&a.file) || is_test_path(&b.file)
        || (a.lang == Lang::Python && a.name.starts_with('_'))
        || a.is_thin_field_delegation || b.is_thin_field_delegation
        || (a.lang == Lang::Rust && a.scope == SymbolScope::FreeFunction && (!a.is_pub || !b.is_pub))
        || (matches!(a.lang, Lang::C | Lang::Cpp) && (a.is_static || b.is_static))
    {
        return false;
    }
    if a.scope == SymbolScope::InherentMethod || b.scope == SymbolScope::InherentMethod {
        let valid = a.scope == SymbolScope::InherentMethod && b.scope == SymbolScope::InherentMethod
            && a.owner_type.is_some() && b.owner_type.is_some() && a.owner_type != b.owner_type
            && a.param_count == b.param_count && a.calls.contains(&a.name) && b.calls.contains(&b.name)
            && !a.touched_fields.is_empty() && !b.touched_fields.is_empty();
        if !valid { return false; }
    }
    let (tokens, parents) = cfg.map(|c| (c.backend_tokens.as_slice(), c.backend_parent_dirs.as_slice())).unwrap_or((&[], &[]));
    !is_sibling_backend_peer_with_config(&a.file, &b.file, tokens, parents)
}

pub fn detect_cg02_duplicates(files: &[ParsedFile], boilerplate: &[String]) -> Vec<(String, String, String)> {
    detect_cg02_duplicates_inner(files, boilerplate, None)
}

pub fn detect_cg02_duplicates_with_config(files: &[ParsedFile], cfg: &TriageConfig) -> Vec<(String, String, String)> {
    detect_cg02_duplicates_inner(files, &cfg.boilerplate_symbols, Some(cfg))
}

fn detect_cg02_duplicates_inner(files: &[ParsedFile], boilerplate: &[String], cfg: Option<&TriageConfig>) -> Vec<(String, String, String)> {
    let bp: BTreeSet<&str> = boilerplate.iter().map(String::as_str).collect();
    let mut by_name: BTreeMap<&str, Vec<&CallableNode>> = BTreeMap::new();
    for c in files.iter().flat_map(|f| f.callables.iter()) {
        if matches!(c.scope, SymbolScope::FreeFunction | SymbolScope::InherentMethod) && !bp.contains(c.name.as_str()) {
            by_name.entry(c.name.as_str()).or_default().push(c);
        }
    }
    let (mut seen, mut dups) = (BTreeSet::new(), Vec::new());
    for (name, list) in by_name {
        for i in 0..list.len() {
            for j in (i + 1)..list.len() {
                if !is_duplicate_symbol_pair_with_config(list[i], list[j], cfg) { continue; }
                let (la, lb) = (format!("{}:{}", list[i].file, list[i].start_line), format!("{}:{}", list[j].file, list[j].start_line));
                let key = if la <= lb { (name.to_string(), la, lb) } else { (name.to_string(), lb, la) };
                if seen.insert(key.clone()) { dups.push(key); }
            }
        }
    }
    dups
}
