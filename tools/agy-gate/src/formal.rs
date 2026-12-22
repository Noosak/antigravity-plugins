use crate::plugin_maint::parse_flag_val;
use regex::Regex;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

macro_rules! static_re {
    ($pat:expr) => {{
        static RE: OnceLock<Regex> = OnceLock::new();
        RE.get_or_init(|| Regex::new($pat).expect("static regex"))
    }};
}

const CFG_ROOT_DIRECTIVES: &[&str] = &[
    "SPECIFICATION", "NEXT", "INIT", "INVARIANT", "INVARIANTS", "PROPERTY", "PROPERTIES",
    "SYMMETRY", "VIEW", "CONSTRAINT", "CONSTRAINTS", "ACTION_CONSTRAINT", "ACTION_CONSTRAINTS",
    "POSTCONDITION", "ALIAS",
];
const CFG_OTHER_DIRECTIVES: &[&str] = &["CONSTANT", "CONSTANTS", "CHECK_DEADLOCK"];
const TLA_RESERVED_WORDS: &[&str] = &[
    "THEOREM", "LEMMA", "PROPOSITION", "COROLLARY", "ASSUME", "ASSUMPTION", "AXIOM",
    "LET", "IN", "IF", "THEN", "ELSE", "CASE", "OTHER", "CHOOSE", "EXCEPT",
    "ENABLED", "UNCHANGED", "SUBSET", "UNION", "DOMAIN", "WITH", "RECURSIVE",
    "INSTANCE", "LOCAL", "EXTENDS", "CONSTANT", "CONSTANTS", "VARIABLE", "VARIABLES",
];

#[derive(Debug, Clone, Default, Serialize)]
pub struct TlaLintReport {
    pub orphan_buggy_cfgs: Vec<String>,
    pub noop_buggy_cfgs: Vec<String>,
    pub unmutated_toggles: Vec<String>,
    pub flag_echo_findings: Vec<String>,
    pub umbrella_toggles: Vec<String>,
    pub unused_actions: Vec<String>,
}

enum TlcEngine {
    JavaJar { java_exe: PathBuf, jar_path: PathBuf },
    Cli { tlc_exe: PathBuf, sany_exe: PathBuf },
    WslCli { tlc_exe: String, sany_exe: String },
    WslJavaJar { jar_path: String },
}

impl TlcEngine {
    fn describe(&self) -> String {
        match self {
            Self::JavaJar { java_exe, jar_path } => format!("java ({}) -cp {}", java_exe.display(), jar_path.display()),
            Self::Cli { tlc_exe, .. } => format!("cli ({})", tlc_exe.display()),
            Self::WslCli { tlc_exe, .. } => format!("wsl ({tlc_exe})"),
            Self::WslJavaJar { jar_path } => format!("wsl java -cp {jar_path}"),
        }
    }
    fn is_wsl(&self) -> bool {
        matches!(self, Self::WslCli { .. } | Self::WslJavaJar { .. })
    }
}

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn create(prefix: &str, parent: Option<&Path>) -> Result<Self, String> {
        let base = parent.map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        static CTR: AtomicUsize = AtomicUsize::new(0);
        let n = CTR.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let dir = base.join(format!("{prefix}-{}-{n}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).map_err(|e| format!("failed creating temp dir '{}': {e}", dir.display()))?;
        Ok(Self(dir))
    }
    fn path(&self) -> &Path { &self.0 }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

/// Convert Windows paths (`<drive>:\dir\file`, `\\?\<drive>:\dir\file`) to WSL `/mnt/<drive>/...`.
pub fn win_to_wsl_path(raw: &str) -> String {
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(raw).replace('\\', "/");
    let b = stripped.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        let drive = (b[0] as char).to_ascii_lowercase();
        let rest = stripped[2..].trim_start_matches('/');
        return if rest.is_empty() { format!("/mnt/{drive}") } else { format!("/mnt/{drive}/{rest}") };
    }
    stripped
}

fn probe_dir_for_exe(dir: &Path, name: &str) -> Option<PathBuf> {
    let cand = dir.join(name);
    if cand.is_file() { return Some(cand); }
    #[cfg(windows)]
    if Path::new(name).extension().is_none() {
        for ext in ["exe", "cmd", "bat"] {
            let c2 = dir.join(format!("{name}.{ext}"));
            if c2.is_file() { return Some(c2); }
        }
    }
    None
}

/// Search `PATH` for the first matching executable name.
pub fn find_in_path(names: &[&str]) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if let Some(found) = names.iter().find_map(|n| probe_dir_for_exe(&dir, n)) {
            return Some(found);
        }
    }
    None
}

fn sh_quote(s: &str) -> String { format!("'{}'", s.replace('\'', "'\\''")) }
fn collapse_ws(text: &str) -> String { text.split_whitespace().collect::<Vec<_>>().join(" ") }
fn is_ident_start_byte(b: Option<&u8>) -> bool { b.is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_') }
fn ident_re() -> &'static Regex { static_re!(r"\b([A-Za-z_][A-Za-z0-9_]*)\b") }
fn tla_top_decl_re() -> &'static Regex {
    static_re!(r"^(?:EXTENDS|CONSTANTS?|VARIABLES?|ASSUME|ASSUMPTION|AXIOM|THEOREM|LEMMA|PROPOSITION|COROLLARY|RECURSIVE|INSTANCE|LOCAL\s+INSTANCE)\b|^-{4,}|^={4,}")
}

// ---------- TLA+ Static Linter ----------

struct StripCursor<'a> {
    text: &'a str, bytes: &'a [u8], out: String, i: usize,
    block_depth: usize, in_string: bool, strip_strings: bool,
}

impl<'a> StripCursor<'a> {
    fn push_next(&mut self, blank: bool) {
        let Some(c) = self.text[self.i..].chars().next() else { self.i = self.bytes.len(); return; };
        self.out.push(if blank { ' ' } else { c });
        self.i += c.len_utf8();
    }
    fn step_string(&mut self) {
        let (ch, nxt) = (self.bytes[self.i], self.bytes.get(self.i + 1).copied().unwrap_or(0));
        if ch == b'\\' && self.i + 1 < self.bytes.len() {
            self.out.push(if self.strip_strings { ' ' } else { '\\' });
            self.out.push(if nxt == b'\n' { '\n' } else if self.strip_strings { ' ' } else { nxt as char });
            self.i += 2;
        } else if ch == b'"' {
            self.in_string = false;
            self.out.push(if self.strip_strings { ' ' } else { '"' });
            self.i += 1;
        } else if ch == b'\n' {
            self.out.push('\n');
            self.i += 1;
        } else {
            self.push_next(self.strip_strings);
        }
    }
    fn step_block(&mut self) {
        let (ch, nxt) = (self.bytes[self.i], self.bytes.get(self.i + 1).copied().unwrap_or(0));
        if ch == b'(' && nxt == b'*' { self.block_depth += 1; self.out.push_str("  "); self.i += 2; }
        else if ch == b'*' && nxt == b')' { self.block_depth -= 1; self.out.push_str("  "); self.i += 2; }
        else if ch == b'\n' { self.out.push('\n'); self.i += 1; }
        else { self.push_next(true); }
    }
    fn step_normal(&mut self) {
        let (ch, nxt) = (self.bytes[self.i], self.bytes.get(self.i + 1).copied().unwrap_or(0));
        if ch == b'(' && nxt == b'*' { self.block_depth = 1; self.out.push_str("  "); self.i += 2; }
        else if ch == b'\\' && nxt == b'*' {
            while self.i < self.bytes.len() && self.bytes[self.i] != b'\n' { self.out.push(' '); self.i += 1; }
        } else if ch == b'"' { self.in_string = true; self.out.push(if self.strip_strings { ' ' } else { '"' }); self.i += 1; }
        else { self.push_next(false); }
    }
}

/// Strip TLA+ nested `(* ... *)` block comments, `\*` line comments, and optionally strings.
pub fn strip_tla_comments_and_strings(text: &str, strip_strings: bool) -> String {
    let mut c = StripCursor { text, bytes: text.as_bytes(), out: String::with_capacity(text.len()), i: 0, block_depth: 0, in_string: false, strip_strings };
    while c.i < c.bytes.len() {
        if c.in_string { c.step_string(); } else if c.block_depth > 0 { c.step_block(); } else { c.step_normal(); }
    }
    c.out
}

fn toggle_expected_value(toggle: &str) -> Option<&'static str> {
    let is_word = toggle.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if is_word && (toggle.starts_with("Enable") || toggle.starts_with("Fix") || toggle.starts_with("Enforce")) {
        return Some("FALSE");
    }
    toggle.strip_prefix("BUG_").filter(|r| !r.is_empty() && is_word).map(|_| "TRUE")
}

fn extract_tla_module_body(cleaned: &str) -> String {
    let mod_re = static_re!(r"^-{4,}\s*MODULE\s+[A-Za-z_][A-Za-z0-9_]*\s*-{4,}");
    let end_re = static_re!(r"^={4,}\s*$");
    let lines: Vec<&str> = cleaned.lines().collect();
    let start = lines.iter().position(|ln| mod_re.is_match(ln)).map(|i| i + 1).unwrap_or(0);
    let end = lines[start..].iter().position(|ln| end_re.is_match(ln)).map(|o| start + o).unwrap_or(lines.len());
    lines[start..end].join("\n")
}

fn skip_balanced_header(rest: &str) -> Option<&str> {
    if !rest.starts_with(['(', '[']) { return Some(rest); }
    let open = rest.as_bytes()[0];
    let close = if open == b'(' { b')' } else { b']' };
    let mut depth = 0i32;
    for (pos, &b) in rest.as_bytes().iter().enumerate() {
        if b == open { depth += 1; }
        else if b == close {
            depth -= 1;
            if depth == 0 { return Some(rest[pos + 1..].trim_start()); }
        }
    }
    None
}

fn match_top_level_op(line: &str) -> Option<(String, String)> {
    if line.is_empty() || line.starts_with(char::is_whitespace) || tla_top_decl_re().is_match(line) {
        return None;
    }
    let caps = static_re!(r"^(?:LOCAL\s+)?([A-Za-z_][A-Za-z0-9_]*)(.*)$").captures(line)?;
    let name = caps.get(1)?.as_str();
    if TLA_RESERVED_WORDS.contains(&name) { return None; }
    let rest = skip_balanced_header(caps.get(2)?.as_str().trim_start())?;
    (rest.starts_with("==") && !rest.starts_with("===")).then(|| (name.to_string(), rest[2..].to_string()))
}

fn parse_tla_top_level_ops(spec_text: &str) -> Vec<(String, String)> {
    let body = extract_tla_module_body(&strip_tla_comments_and_strings(spec_text, true));
    let mut order = Vec::new();
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut current: Option<String> = None;
    for line in body.lines() {
        let col0 = !line.is_empty() && !line.starts_with(char::is_whitespace);
        if col0 && tla_top_decl_re().is_match(line) { current = None; continue; }
        if col0 {
            if let Some((op, tail)) = match_top_level_op(line) {
                if !map.contains_key(&op) { order.push(op.clone()); }
                map.insert(op.clone(), vec![tail]);
                current = Some(op);
                continue;
            }
        }
        if let Some(parts) = current.as_ref().and_then(|cur| map.get_mut(cur)) {
            parts.push(line.to_string());
        }
    }
    order.into_iter().map(|k| (k.clone(), map.remove(&k).unwrap_or_default().join("\n"))).collect()
}

fn classify_action_ops(ops: &[(String, String)]) -> (BTreeSet<String>, BTreeSet<String>) {
    let t_re = static_re!(r"\[\]\s*\[|\[\]\s*<<|<>|~>");
    let a_re = static_re!(r"\b[A-Za-z_][A-Za-z0-9_]*\s*'|\bUNCHANGED\b");
    let (mut temporal, mut direct) = (BTreeSet::new(), BTreeSet::new());
    for (name, body) in ops {
        if t_re.is_match(body) { temporal.insert(name.clone()); }
        else if a_re.is_match(body) { direct.insert(name.clone()); }
    }
    (temporal, direct)
}

fn process_cfg_tokens(tokens: &[&str], mode: &mut u8, roots: &mut BTreeSet<String>) {
    let mut idx = 0;
    while idx < tokens.len() {
        let tok = tokens[idx];
        let upper = tok.to_ascii_uppercase();
        if CFG_ROOT_DIRECTIVES.contains(&upper.as_str()) { *mode = 1; idx += 1; continue; }
        if CFG_OTHER_DIRECTIVES.contains(&upper.as_str()) {
            *mode = if upper.starts_with("CONSTANT") { 2 } else { 0 };
            idx += 1;
            continue;
        }
        if *mode == 1 && is_ident_start_byte(tok.as_bytes().first()) {
            roots.insert(tok.to_string());
        } else if *mode == 2 && tok == "<-" && idx + 1 < tokens.len() {
            let rhs = tokens[idx + 1];
            if is_ident_start_byte(rhs.as_bytes().first()) { roots.insert(rhs.to_string()); }
            idx += 2;
            continue;
        }
        idx += 1;
    }
}

fn parse_cfg_roots(cfg_text: &str) -> BTreeSet<String> {
    let tok_re = static_re!(r"<-|=|[A-Za-z_][A-Za-z0-9_]*");
    let cleaned = strip_tla_comments_and_strings(cfg_text, true);
    let mut roots = BTreeSet::new();
    let mut mode = 0u8;
    for line in cleaned.lines() {
        let tokens: Vec<&str> = tok_re.find_iter(line).map(|m| m.as_str()).collect();
        process_cfg_tokens(&tokens, &mut mode, &mut roots);
    }
    roots
}

fn resolve_reachable_ref<'a>(tok: &'a str, op_map: &BTreeMap<&str, &str>) -> Option<&'a str> {
    if op_map.contains_key(tok) { return Some(tok); }
    let sub = tok.strip_prefix("WF_").or_else(|| tok.strip_prefix("SF_"))?;
    op_map.contains_key(sub).then_some(sub)
}

fn expand_reachable_ops(op_map: &BTreeMap<&str, &str>, roots: BTreeSet<String>) -> BTreeSet<String> {
    let mut reachable = BTreeSet::new();
    let mut queue = VecDeque::new();
    for r in roots {
        if op_map.contains_key(r.as_str()) && reachable.insert(r.clone()) { queue.push_back(r); }
    }
    while let Some(cur) = queue.pop_front() {
        let Some(body) = op_map.get(cur.as_str()) else { continue; };
        for caps in ident_re().captures_iter(body) {
            if let Some(t) = resolve_reachable_ref(&caps[1], op_map) {
                if reachable.insert(t.to_string()) { queue.push_back(t.to_string()); }
            }
        }
    }
    reachable
}

fn collect_reverse_callers(ops: &[(String, String)], op_map: &BTreeMap<&str, &str>) -> BTreeMap<String, BTreeSet<String>> {
    let mut callers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (caller, body) in ops {
        for caps in ident_re().captures_iter(body) {
            let tok = &caps[1];
            if op_map.contains_key(tok) && tok != caller { callers.entry(tok.to_string()).or_default().insert(caller.clone()); }
        }
    }
    callers
}

fn expand_action_callers(callers: &BTreeMap<String, BTreeSet<String>>, temporal: &BTreeSet<String>, actions: &mut BTreeSet<String>) {
    let mut q: VecDeque<String> = actions.iter().cloned().collect();
    while let Some(callee) = q.pop_front() {
        let Some(cs) = callers.get(&callee) else { continue; };
        for caller in cs {
            if !actions.contains(caller) && !temporal.contains(caller) {
                actions.insert(caller.clone());
                q.push_back(caller.clone());
            }
        }
    }
}

pub fn find_unreferenced_tla_actions(spec_text: &str, cfg_text: &str) -> Vec<String> {
    let ops = parse_tla_top_level_ops(spec_text);
    if ops.is_empty() { return Vec::new(); }
    let op_map: BTreeMap<&str, &str> = ops.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let reachable = expand_reachable_ops(&op_map, parse_cfg_roots(cfg_text));
    let callers = collect_reverse_callers(&ops, &op_map);
    let (temporal, mut actions) = classify_action_ops(&ops);
    expand_action_callers(&callers, &temporal, &mut actions);
    ops.into_iter().filter_map(|(n, _)| (!reachable.contains(&n) && actions.contains(&n)).then_some(n)).collect()
}

fn extract_const_line_chunk<'a>(line: &'a str, const_re: &Regex, in_const: &mut bool) -> Option<&'a str> {
    if !line.is_empty() && !line.starts_with(char::is_whitespace) {
        return match const_re.captures(line) {
            Some(c) => { *in_const = true; Some(c.get(1).map(|m| m.as_str()).unwrap_or("")) }
            None => { *in_const = false; None }
        };
    }
    if !*in_const || line.contains("==") { *in_const = false; return None; }
    Some(line)
}

pub fn find_tla_defense_toggles(spec_text: &str) -> Vec<String> {
    let const_re = static_re!(r"^CONSTANTS?\b(.*)$");
    let body = extract_tla_module_body(&strip_tla_comments_and_strings(spec_text, true));
    let (mut toggles, mut seen, mut in_const) = (Vec::new(), BTreeSet::new(), false);
    for line in body.lines() {
        let Some(chunk) = extract_const_line_chunk(line, const_re, &mut in_const) else { continue; };
        for caps in ident_re().captures_iter(chunk) {
            let tok = &caps[1];
            if toggle_expected_value(tok).is_some() && seen.insert(tok.to_string()) { toggles.push(tok.to_string()); }
        }
    }
    toggles
}

pub fn find_unmutated_tla_toggles(spec_text: &str, mut_cfg_texts: &[String]) -> Vec<String> {
    let toggles = find_tla_defense_toggles(spec_text);
    let cleaned: Vec<String> = mut_cfg_texts.iter().map(|t| strip_tla_comments_and_strings(t, true)).collect();
    let mut missing = Vec::new();
    for t in toggles {
        let Some(exp) = toggle_expected_value(&t) else { continue; };
        let Ok(pat) = Regex::new(&format!(r"\b{}\s*=\s*{}\b", regex::escape(&t), exp)) else { continue; };
        if !cleaned.iter().any(|c| pat.is_match(c)) { missing.push(t); }
    }
    missing
}

fn body_reads_var_unguarded(body: &str, self_latch_re: &Regex, unchanged_re: &Regex, ident_var_re: &Regex) -> bool {
    let s1 = self_latch_re.replace_all(body, "");
    let scrubbed = unchanged_re.replace_all(&s1, "");
    let bytes = scrubbed.as_bytes();
    ident_var_re.find_iter(&scrubbed).any(|m| {
        bytes[m.end()..].iter().copied().find(|b| !b.is_ascii_whitespace()) != Some(b'\'')
    })
}

fn var_read_in_action_guard(var: &str, ops: &BTreeMap<String, String>, actions: &BTreeSet<String>) -> bool {
    let esc = regex::escape(var);
    let (Ok(sl), Ok(un), Ok(id)) = (
        Regex::new(&format!(r"\b{esc}\s*'\s*=\s*\(?\s*{esc}\s*\\/")),
        Regex::new(&format!(r"\bUNCHANGED\b[^\n/\\]*\b{esc}\b")),
        Regex::new(&format!(r"\b{esc}\b")),
    ) else { return false; };
    actions.iter().filter_map(|a| ops.get(a)).any(|b| body_reads_var_unguarded(b, &sl, &un, &id))
}

fn check_action_flag_echo(
    name: &str, body: &str, regexes: &[&Regex; 2], ops: &BTreeMap<String, String>,
    actions: &BTreeSet<String>, seen: &mut BTreeSet<(String, String)>, findings: &mut Vec<String>,
) {
    for re in regexes {
        for caps in re.captures_iter(body) {
            let var = caps[1].to_string();
            let key = (name.to_string(), var.clone());
            if !seen.contains(&key) && !var_read_in_action_guard(&var, ops, actions) {
                seen.insert(key);
                findings.push(format!("{name}:{var}"));
            }
        }
    }
}

pub fn find_flag_echo_toggles(spec_text: &str) -> Vec<String> {
    let fe_re = static_re!(r"\b([A-Za-z_][A-Za-z0-9_]*)'\s*=\s*(?:IF\s+(?:BUG_[A-Za-z0-9_]+|~\s*(?:Enable|Fix|Enforce)[A-Za-z0-9_]*)\s+THEN\s+TRUE\s+ELSE\s+FALSE|~\s*(?:Enable|Fix|Enforce)[A-Za-z0-9_]*)");
    let if_re = static_re!(r"(?s)\bIF\s+(?:~\s*)?(?:Enable|Fix|Enforce|BUG_)[A-Za-z0-9_]*\b.*?\bELSE\b[^/\\\n]*(?:\n\s*(?:/\\|\s)*)?\b([A-Za-z_][A-Za-z0-9_]*)'\s*=\s*TRUE\b");
    let ops_vec = parse_tla_top_level_ops(spec_text);
    if ops_vec.is_empty() { return Vec::new(); }
    let (_temp, actions) = classify_action_ops(&ops_vec);
    let ops: BTreeMap<String, String> = ops_vec.into_iter().collect();
    let (mut findings, mut seen, regexes) = (Vec::new(), BTreeSet::new(), [fe_re, if_re]);
    for name in &actions {
        if let Some(body) = ops.get(name) {
            check_action_flag_echo(name, body, &regexes, &ops, &actions, &mut seen, &mut findings);
        }
    }
    findings
}

fn check_umbrella_toggle(toggle: &str, ops: &BTreeMap<String, String>, actions: &BTreeSet<String>, norm_cfgs: &[String]) -> Option<String> {
    let t_pat = Regex::new(&format!(r"\b{}\b", regex::escape(toggle))).ok()?;
    let gated: Vec<String> = actions.iter().filter(|a| ops.get(*a).is_some_and(|b| t_pat.is_match(b))).cloned().collect();
    if gated.len() < 2 { return None; }
    let expected = toggle_expected_value(toggle)?;
    let m_pat = Regex::new(&format!(r"\b{}\s*=\s*{}\b", regex::escape(toggle), expected)).ok()?;
    let distinct: BTreeSet<&str> = norm_cfgs.iter().filter(|c| m_pat.is_match(c)).map(|s| s.as_str()).collect();
    (distinct.len() < gated.len()).then(|| format!(
        "{toggle} (gates {} actions: {}, {} distinct {expected} mutation cfg(s))",
        gated.len(), gated.join(", "), distinct.len()
    ))
}

pub fn find_umbrella_tla_toggles(spec_text: &str, mut_cfg_texts: &[String]) -> Vec<String> {
    let toggles = find_tla_defense_toggles(spec_text);
    if toggles.is_empty() { return Vec::new(); }
    let ops_vec = parse_tla_top_level_ops(spec_text);
    let (_temp, actions) = classify_action_ops(&ops_vec);
    let ops: BTreeMap<String, String> = ops_vec.into_iter().collect();
    let norm_cfgs: Vec<String> = mut_cfg_texts.iter().map(|c| collapse_ws(&strip_tla_comments_and_strings(c, true))).collect();
    toggles.iter().filter_map(|t| check_umbrella_toggle(t, &ops, &actions, &norm_cfgs)).collect()
}

pub fn find_orphan_buggy_cfgs(spec_path: &Path, registered_cfgs: &[String]) -> Vec<String> {
    let Some(parent) = spec_path.parent().filter(|p| p.is_dir()) else { return Vec::new(); };
    let stem = spec_path.file_stem().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
    let prefix = format!("{stem}_buggy");
    let registered: BTreeSet<String> = registered_cfgs
        .iter()
        .filter(|c| !c.trim().is_empty())
        .map(|c| c.replace('\\', "/").rsplit('/').next().unwrap_or("").to_string())
        .collect();
    let Ok(entries) = fs::read_dir(parent) else { return Vec::new(); };
    let mut orphans: Vec<String> = entries
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            let name = p.file_name().and_then(|s| s.to_str())?;
            let lo = name.to_ascii_lowercase();
            (p.is_file() && lo.starts_with(&prefix) && lo.ends_with(".cfg") && !registered.contains(name))
                .then(|| name.to_string())
        })
        .collect();
    orphans.sort();
    orphans
}

fn extract_cfg_constants(cleaned_cfg: &str) -> Vec<(String, String, String)> {
    let mut chunks = Vec::new();
    let mut in_const = false;
    for line in cleaned_cfg.lines().map(str::trim).filter(|s| !s.is_empty()) {
        let mut parts = line.splitn(2, char::is_whitespace);
        let (head, rest) = (parts.next().unwrap_or("").to_ascii_uppercase(), parts.next().unwrap_or(""));
        if CFG_ROOT_DIRECTIVES.contains(&head.as_str()) || CFG_OTHER_DIRECTIVES.contains(&head.as_str()) {
            in_const = head == "CONSTANT" || head == "CONSTANTS";
            if in_const && !rest.is_empty() { chunks.push(rest); }
        } else if in_const {
            chunks.push(line);
        }
    }
    let blob = collapse_ws(&chunks.join(" "));
    if blob.is_empty() { return Vec::new(); }
    let matches: Vec<_> = static_re!(r"([A-Za-z_][A-Za-z0-9_]*)\s*(<-|=)\s*").captures_iter(&blob).collect();
    let mut items = Vec::with_capacity(matches.len());
    for (idx, caps) in matches.iter().enumerate() {
        let Some(full) = caps.get(0) else { continue; };
        let rhs_end = matches.get(idx + 1).and_then(|c| c.get(0)).map(|m| m.start()).unwrap_or(blob.len());
        items.push((caps[1].to_string(), caps[2].to_string(), collapse_ws(blob[full.end()..rhs_end].trim().trim_end_matches(','))));
    }
    items.sort();
    items
}

pub fn find_noop_buggy_cfgs(pos_cfg_text: &str, named_mut_cfg_texts: &[(String, String)]) -> Vec<String> {
    let pos_clean = strip_tla_comments_and_strings(pos_cfg_text, true);
    let (pos_norm, pos_consts) = (collapse_ws(&pos_clean), extract_cfg_constants(&pos_clean));
    named_mut_cfg_texts
        .iter()
        .filter_map(|(name, txt)| {
            let mc = strip_tla_comments_and_strings(txt, true);
            (collapse_ws(&mc) == pos_norm || (!pos_consts.is_empty() && extract_cfg_constants(&mc) == pos_consts))
                .then(|| name.clone())
        })
        .collect()
}

pub fn lint_tla_spec(spec_path: &Path, spec_text: &str, pos_cfg_text: Option<&str>, mut_cfgs: &[(String, String)]) -> TlaLintReport {
    let mut_names: Vec<String> = mut_cfgs.iter().map(|(n, _)| n.clone()).collect();
    let mut_texts: Vec<String> = mut_cfgs.iter().map(|(_, t)| t.clone()).collect();
    TlaLintReport {
        orphan_buggy_cfgs: find_orphan_buggy_cfgs(spec_path, &mut_names),
        noop_buggy_cfgs: pos_cfg_text.map(|p| find_noop_buggy_cfgs(p, mut_cfgs)).unwrap_or_default(),
        unmutated_toggles: find_unmutated_tla_toggles(spec_text, &mut_texts),
        flag_echo_findings: find_flag_echo_toggles(spec_text),
        umbrella_toggles: find_umbrella_tla_toggles(spec_text, &mut_texts),
        unused_actions: pos_cfg_text.map(|p| find_unreferenced_tla_actions(spec_text, p)).unwrap_or_default(),
    }
}

// ---------- TLC Trace & Log Parsing ----------

type TraceStepBuf = (u64, String, String, Map<String, Value>);

fn detect_tlc_violation(raw_text: &str) -> Option<String> {
    if let Some(c) = static_re!(r"Invariant\s+([A-Za-z_][A-Za-z0-9_]*)\s+is\s+violated").captures(raw_text) {
        return Some(c[1].to_string());
    }
    if let Some(c) = static_re!(r"(?:Action\s+)?[Pp]roperty\s+([A-Za-z_][A-Za-z0-9_]*)\s+is\s+violated").captures(raw_text) {
        return Some(c[1].to_string());
    }
    if static_re!(r"(?i)Temporal\s+properties\s+were\s+violated").is_match(raw_text) {
        return Some("TemporalProperty".to_string());
    }
    static_re!(r"(?i)Deadlock\s+reached").is_match(raw_text).then(|| "Deadlock".to_string())
}

fn flush_trace_step(cur: &mut Option<TraceStepBuf>, out: &mut Vec<Value>) {
    if let Some((step, action, actor, state)) = cur.take() {
        out.push(json!({ "step": step, "action": action, "actor": actor, "state": state }));
    }
}

fn append_lasso_step(caps: &regex::Captures<'_>, cur: &mut Option<TraceStepBuf>, cur_var: &mut Option<String>, steps: &mut Vec<Value>) {
    flush_trace_step(cur, steps);
    *cur_var = None;
    let target: u64 = caps[1].parse().unwrap_or(0);
    let desc = caps[2].trim();
    let snap = steps.iter().find(|s| s.get("step").and_then(|v| v.as_u64()) == Some(target))
        .and_then(|s| s.get("state").cloned()).unwrap_or_else(|| json!({}));
    let action = if desc.is_empty() { format!("Back to state {target}") } else { format!("Back to state {target}: {desc}") };
    steps.push(json!({ "step": steps.len() + 1, "action": action, "actor": "Lasso", "lasso_to": target, "state": snap }));
}

fn apply_trace_var_line(stripped: &str, var_re: &Regex, cur: &mut Option<TraceStepBuf>, cur_var: &mut Option<String>) {
    let Some((_, _, _, ref mut st)) = cur.as_mut() else { return; };
    if let Some(c) = var_re.captures(stripped) {
        let k = c[1].to_string();
        st.insert(k.clone(), Value::String(c[2].trim().to_string()));
        *cur_var = Some(k);
    } else if let Some(k) = cur_var.as_ref() {
        let prev = st.get(k).and_then(|x| x.as_str()).unwrap_or("");
        st.insert(k.clone(), Value::String(format!("{prev} {stripped}").trim().to_string()));
    }
}

pub fn parse_tlc_raw_trace(raw_text: &str) -> (Option<String>, Vec<Value>) {
    if raw_text.is_empty() { return (None, Vec::new()); }
    let state_re = static_re!(r"^State\s+(\d+):\s*<(.+?)>\s*$");
    let back_re = static_re!(r"^Back\s+to\s+state\s+(\d+):\s*(.*)$");
    let var_re = static_re!(r"^(?:/\\\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$");
    let act_re = static_re!(r"^([A-Za-z_][A-Za-z0-9_]*)");
    let end_re = static_re!(r"^(?:\d[\d,]*\s+states\s+generated\b|The\s+depth\s+of\b|The\s+average\s+outdegree\b|Finished\s+|Progress\(|Model\s+checking\b|Estimates\s+of\b|The\s+coverage\s+statistics\b|End\s+of\s+statistics\b|@!@!@|Error:|Warning:)");
    let violated = detect_tlc_violation(raw_text);
    let (mut steps, mut cur_step, mut cur_var): (Vec<Value>, Option<TraceStepBuf>, Option<String>) = (Vec::new(), None, None);
    for stripped in raw_text.lines().map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(c) = state_re.captures(stripped) {
            flush_trace_step(&mut cur_step, &mut steps);
            let step_num: u64 = c[1].parse().unwrap_or(0);
            let desc = c[2].trim().to_string();
            let actor = if step_num > 1 { act_re.captures(&desc).map(|a| a[1].to_string()).unwrap_or_else(|| "System".into()) } else { "System".into() };
            cur_step = Some((step_num, desc, actor, Map::new()));
            cur_var = None;
        } else if let Some(c) = back_re.captures(stripped) {
            append_lasso_step(&c, &mut cur_step, &mut cur_var, &mut steps);
        } else if cur_step.is_none() || stripped.starts_with("The behavior up to") {
            continue;
        } else if stripped.starts_with("State ") && stripped.contains("Stuttering") {
            flush_trace_step(&mut cur_step, &mut steps);
            cur_var = None;
            let snap = steps.last().and_then(|s| s.get("state").cloned()).unwrap_or_else(|| json!({}));
            steps.push(json!({ "step": steps.len() + 1, "action": "Stuttering", "actor": "Stuttering", "state": snap }));
        } else if end_re.is_match(stripped) {
            flush_trace_step(&mut cur_step, &mut steps);
            break;
        } else {
            apply_trace_var_line(stripped, var_re, &mut cur_step, &mut cur_var);
        }
    }
    flush_trace_step(&mut cur_step, &mut steps);
    (violated, steps)
}

fn collect_coverage_stats(raw_text: &str) -> (u64, Vec<String>) {
    let cov_re = static_re!(r"^<([A-Za-z_][A-Za-z0-9_]*)\s+line\s+\d+,\s+col\s+\d+\s+to\s+line\s+\d+,\s+col\s+\d+\s+of\s+module\s+[^>]+>:\s+(\d+):(\d+)\s*$");
    let (mut seen, mut dead) = (0u64, Vec::new());
    for c in raw_text.lines().filter_map(|l| cov_re.captures(l.trim())) {
        seen += 1;
        if c[3].parse::<u64>().unwrap_or(0) == 0 && !dead.contains(&c[1].to_string()) {
            dead.push(c[1].to_string());
        }
    }
    (seen, dead)
}

pub fn parse_positive_tlc_log(raw_text: &str) -> Value {
    let states_re = static_re!(r"([\d,]+)\s+states\s+generated,\s+([\d,]+)\s+distinct\s+states\s+found");
    let diam_re = static_re!(r"The\s+depth\s+of\s+the\s+complete\s+state\s+graph\s+search\s+is\s+(\d+)");
    let ok_re = static_re!(r"Model\s+checking\s+completed\.\s+No\s+error\s+has\s+been\s+found\.");
    let (mut generated, mut distinct) = (0u64, 0u64);
    for c in states_re.captures_iter(raw_text) {
        generated = c[1].replace(',', "").parse().unwrap_or(0);
        distinct = c[2].replace(',', "").parse().unwrap_or(0);
    }
    let diameter = diam_re.captures(raw_text).and_then(|c| c[1].parse::<u64>().ok()).unwrap_or(0);
    let (actions_seen, dead_actions) = collect_coverage_stats(raw_text);
    let (violated, trace_steps) = parse_tlc_raw_trace(raw_text);
    let passed = ok_re.is_match(raw_text) && violated.is_none();
    let mut obj = Map::new();
    obj.insert("status".into(), Value::String(if passed { "PASS" } else { "FAIL" }.into()));
    obj.insert("generated_states".into(), json!(generated));
    obj.insert("distinct_states".into(), json!(distinct));
    obj.insert("diameter".into(), json!(diameter));
    obj.insert("coverage_checked".into(), json!(actions_seen > 0));
    obj.insert("actions_covered".into(), json!(actions_seen));
    obj.insert("dead_actions".into(), json!(dead_actions));
    if !passed {
        if let Some(v) = violated { obj.insert("violated_invariant".into(), Value::String(v)); }
        if !trace_steps.is_empty() { obj.insert("trace_steps".into(), Value::Array(trace_steps)); }
    }
    Value::Object(obj)
}

pub fn parse_mutation_tlc_log(config: &str, toggle: &str, expected_invariant: &str, raw_text: &str, liveness_props: &[String]) -> Value {
    let (violated, trace_steps) = parse_tlc_raw_trace(raw_text);
    let mut actual = violated.unwrap_or_default();
    if actual == "TemporalProperty" && liveness_props.iter().any(|p| p == expected_invariant) {
        actual = expected_invariant.to_string();
    }
    let killed = !actual.is_empty() && actual == expected_invariant && !trace_steps.is_empty();
    json!({ "config": config, "toggle": toggle, "expected_invariant": expected_invariant, "actual_invariant": actual, "killed": killed, "trace_steps": trace_steps })
}

// ---------- TLC Engine Discovery & Execution ----------

fn discover_java_jar(explicit_jar: Option<&str>) -> Option<TlcEngine> {
    let java_exe = find_in_path(&["java", "java.exe"])?;
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
    let cands = [
        explicit_jar.map(PathBuf::from),
        std::env::var("TLA2TOOLS_JAR").ok().map(PathBuf::from),
        home.as_ref().map(|h| PathBuf::from(h).join(".tla/tla2tools.jar")),
        home.map(|h| PathBuf::from(h).join(".gemini/config/plugins/formal-verification/tools/tla2tools.jar")),
    ];
    let jar = cands.into_iter().flatten().find(|c| c.is_file())?;
    Some(TlcEngine::JavaJar { java_exe, jar_path: fs::canonicalize(&jar).unwrap_or(jar) })
}

fn discover_dir_cli(explicit_tlc_dir: Option<&str>) -> Option<TlcEngine> {
    let dirs = [explicit_tlc_dir.map(str::to_string), std::env::var("TLC_DIR").ok()];
    for d in dirs.into_iter().flatten().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).map(PathBuf::from) {
        let (tlc_cmd, sany_cmd) = (d.join("tlc.cmd"), d.join("sany.cmd"));
        let tlc_exe = if cfg!(windows) && tlc_cmd.is_file() { tlc_cmd } else { d.join("tlc") };
        let sany_exe = if cfg!(windows) && sany_cmd.is_file() { sany_cmd } else { d.join("sany") };
        if tlc_exe.is_file() && sany_exe.is_file() { return Some(TlcEngine::Cli { tlc_exe, sany_exe }); }
    }
    None
}

fn discover_wsl_engine() -> Option<TlcEngine> {
    if !cfg!(windows) { return None; }
    let probe = r#"if command -v tlc >/dev/null 2>&1 && command -v sany >/dev/null 2>&1; then
  printf 'CLI:%s:%s\n' "$(command -v tlc)" "$(command -v sany)"
elif [ -x "$HOME/.local/bin/tlc" ] && [ -x "$HOME/.local/bin/sany" ]; then
  printf 'CLI:%s:%s\n' "$HOME/.local/bin/tlc" "$HOME/.local/bin/sany"
elif command -v java >/dev/null 2>&1 && [ -f "$HOME/.tla/tla2tools.jar" ]; then
  printf 'JAR:%s\n' "$HOME/.tla/tla2tools.jar"
fi"#;
    let out = Command::new("wsl.exe").args(["sh", "-lc", probe]).output().ok().filter(|o| o.status.success())?;
    for line in String::from_utf8_lossy(&out.stdout).lines().map(str::trim) {
        if let Some((tlc, sany)) = line.strip_prefix("CLI:").and_then(|r| r.split_once(':')) {
            return Some(TlcEngine::WslCli { tlc_exe: tlc.into(), sany_exe: sany.into() });
        }
        if let Some(jar) = line.strip_prefix("JAR:") {
            return Some(TlcEngine::WslJavaJar { jar_path: jar.into() });
        }
    }
    None
}

fn discover_tlc_engine(explicit_jar: Option<&str>, explicit_tlc_dir: Option<&str>) -> Option<TlcEngine> {
    if let Some(e) = discover_java_jar(explicit_jar).or_else(|| discover_dir_cli(explicit_tlc_dir)) {
        return Some(e);
    }
    if let (Some(tlc_exe), Some(sany_exe)) = (find_in_path(&["tlc", "tlc.cmd"]), find_in_path(&["sany", "sany.cmd"])) {
        return Some(TlcEngine::Cli { tlc_exe, sany_exe });
    }
    discover_wsl_engine()
}

fn spawn_pipe_reader<R: Read + Send + 'static>(pipe: Option<R>) -> JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = pipe { let _ = r.read_to_end(&mut buf); }
        buf
    })
}

fn wait_child_with_timeout(child: &mut Child, tool: &str, timeout_sec: u64) -> Result<(bool, Option<i32>), String> {
    let (start, budget) = (Instant::now(), Duration::from_secs(timeout_sec.max(1)));
    loop {
        match child.try_wait() {
            Ok(Some(st)) => return Ok((false, st.code())),
            Ok(None) if start.elapsed() >= budget => { let _ = child.kill(); let _ = child.wait(); return Ok((true, Some(124))); }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(e) => { let _ = child.kill(); let _ = child.wait(); return Err(format!("ERROR: failed polling {tool}: {e}")); }
        }
    }
}

fn run_cmd_with_timeout(cmd: &mut Command, tool: &str, timeout_sec: u64) -> (i32, String) {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return (127, format!("ERROR: failed executing {tool}: {e}")),
    };
    let (out_h, err_h) = (spawn_pipe_reader(child.stdout.take()), spawn_pipe_reader(child.stderr.take()));
    let (timed_out, code) = match wait_child_with_timeout(&mut child, tool, timeout_sec) {
        Ok(pair) => pair,
        Err(msg) => return (127, msg),
    };
    let mut combined = String::from_utf8_lossy(&out_h.join().unwrap_or_default()).into_owned();
    let err_b = err_h.join().unwrap_or_default();
    let err = String::from_utf8_lossy(&err_b);
    if !err.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') { combined.push('\n'); }
        combined.push_str(&err);
    }
    if timed_out { (124, format!("ERROR: {tool} timed out after {timeout_sec}s\n{combined}")) } else { (code.unwrap_or(1), combined) }
}

fn run_tlc_tool(engine: &TlcEngine, tool: &str, args: &[String], cwd: &Path, heap_mb: usize, timeout_sec: u64) -> (i32, String) {
    let main_cls = if tool == "sany" { "tla2sany.SANY" } else { "tlc2.TLC" };
    let wsl_cwd = win_to_wsl_path(&cwd.to_string_lossy());
    match engine {
        TlcEngine::JavaJar { java_exe, jar_path } => {
            let mut cmd = Command::new(java_exe);
            cmd.arg("-XX:+UseParallelGC");
            if heap_mb > 0 { cmd.arg(format!("-Xmx{heap_mb}m")); }
            cmd.arg("-cp").arg(jar_path).arg(main_cls).args(args).current_dir(cwd);
            run_cmd_with_timeout(&mut cmd, tool, timeout_sec)
        }
        TlcEngine::Cli { tlc_exe, sany_exe } => {
            let mut cmd = Command::new(if tool == "sany" { sany_exe } else { tlc_exe });
            cmd.args(args).current_dir(cwd);
            run_cmd_with_timeout(&mut cmd, tool, timeout_sec)
        }
        TlcEngine::WslCli { tlc_exe, sany_exe } => {
            let mut parts = vec![sh_quote(if tool == "sany" { sany_exe } else { tlc_exe })];
            parts.extend(args.iter().map(|a| sh_quote(a)));
            let script = format!("cd {} && {}", sh_quote(&wsl_cwd), parts.join(" "));
            run_cmd_with_timeout(Command::new("wsl.exe").args(["sh", "-lc", &script]), tool, timeout_sec)
        }
        TlcEngine::WslJavaJar { jar_path } => {
            let mut parts = vec!["java".to_string(), "-XX:+UseParallelGC".to_string()];
            if heap_mb > 0 { parts.push(format!("-Xmx{heap_mb}m")); }
            parts.extend(["-cp".to_string(), sh_quote(jar_path), main_cls.to_string()]);
            parts.extend(args.iter().map(|a| sh_quote(a)));
            let script = format!("cd {} && {}", sh_quote(&wsl_cwd), parts.join(" "));
            run_cmd_with_timeout(Command::new("wsl.exe").args(["sh", "-lc", &script]), tool, timeout_sec)
        }
    }
}

fn parse_mutation_arg_3(raw: &str) -> Result<(PathBuf, String, String), String> {
    let err = || format!("invalid --mutation '{raw}', expected 'Config.cfg:ToggleDesc:ExpectedInvariant'");
    let c = static_re!(r"^(?P<cfg>(?:[A-Za-z]:[\\/])?[^:]+):(?P<rest>.+)$").captures(raw.trim()).ok_or_else(err)?;
    let (toggle, inv) = c["rest"].rsplit_once(':').ok_or_else(err)?;
    let (t, i) = (toggle.trim(), inv.trim());
    if t.is_empty() || i.is_empty() || !i.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') { return Err(err()); }
    Ok((PathBuf::from(c["cfg"].trim()), t.to_string(), i.to_string()))
}

fn relative_cfg_arg(cfg: &Path, cwd: &Path, is_wsl: bool) -> String {
    let (cc, cw) = (fs::canonicalize(cfg).unwrap_or_else(|_| cfg.to_path_buf()), fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf()));
    if let Ok(rel) = cc.strip_prefix(&cw) { return rel.to_string_lossy().replace('\\', "/"); }
    let raw = cc.to_string_lossy().into_owned();
    if is_wsl { win_to_wsl_path(&raw) } else { raw.strip_prefix(r"\\?\").unwrap_or(&raw).replace('\\', "/") }
}

struct TlcOptions {
    show_help: bool, spec: Option<PathBuf>, cfg: Option<PathBuf>, buggy_dir: Option<PathBuf>,
    model_id: Option<String>, spec_label: Option<String>, invariants: Vec<String>,
    liveness: Vec<String>, nodes: Vec<String>, mutations_raw: Vec<String>,
    jar: Option<String>, tlc_dir: Option<String>, workers: String, jobs: usize,
    heap_mb: usize, timeout_sec: u64, skip_deadlock: bool, skip_coverage: bool,
    allow_unused_ops: bool, allow_unmutated: bool, allow_flag_echo: bool,
    allow_umbrella: bool, allow_orphan: bool,
}

impl Default for TlcOptions {
    fn default() -> Self {
        Self {
            show_help: false, spec: None, cfg: None, buggy_dir: None, model_id: None, spec_label: None,
            invariants: Vec::new(), liveness: Vec::new(), nodes: Vec::new(), mutations_raw: Vec::new(),
            jar: None, tlc_dir: None, workers: "auto".into(), jobs: 4, heap_mb: 0, timeout_sec: 300,
            skip_deadlock: false, skip_coverage: false, allow_unused_ops: false, allow_unmutated: false,
            allow_flag_echo: false, allow_umbrella: false, allow_orphan: false,
        }
    }
}

fn apply_tlc_flag(opts: &mut TlcOptions, args: &[String], i: &mut usize) -> Result<(), String> {
    let raw = args[*i].as_str();
    let key = raw.split_once('=').map(|(k, _)| k).unwrap_or(raw);
    match key {
        "--help" | "-h" => opts.show_help = true,
        "--spec" => opts.spec = Some(PathBuf::from(parse_flag_val(args, i, key)?)),
        "--config" => opts.cfg = Some(PathBuf::from(parse_flag_val(args, i, key)?)),
        "--buggy-dir" => opts.buggy_dir = Some(PathBuf::from(parse_flag_val(args, i, key)?)),
        "--model-id" => opts.model_id = Some(parse_flag_val(args, i, key)?),
        "--spec-label" => opts.spec_label = Some(parse_flag_val(args, i, key)?),
        "--invariant" => opts.invariants.push(parse_flag_val(args, i, key)?),
        "--liveness" => opts.liveness.push(parse_flag_val(args, i, key)?),
        "--node" => opts.nodes.push(parse_flag_val(args, i, key)?),
        "--mutation" => opts.mutations_raw.push(parse_flag_val(args, i, key)?),
        "--jar" => opts.jar = Some(parse_flag_val(args, i, key)?),
        "--tlc-dir" => opts.tlc_dir = Some(parse_flag_val(args, i, key)?),
        "--workers" => opts.workers = parse_flag_val(args, i, key)?,
        "--jobs" | "--max-parallel" => opts.jobs = parse_flag_val(args, i, key)?.parse::<usize>().map_err(|_| format!("invalid {key}"))?.max(1),
        "--heap-mb" => opts.heap_mb = parse_flag_val(args, i, key)?.parse().map_err(|_| "invalid --heap-mb".to_string())?,
        "--timeout-sec" => opts.timeout_sec = parse_flag_val(args, i, key)?.parse::<u64>().map_err(|_| "invalid --timeout-sec".to_string())?.max(1),
        "--skip-deadlock" => opts.skip_deadlock = true,
        "--skip-coverage" => opts.skip_coverage = true,
        "--allow-unused-ops" => opts.allow_unused_ops = true,
        "--allow-unmutated-toggles" => opts.allow_unmutated = true,
        "--allow-flag-echo" => opts.allow_flag_echo = true,
        "--allow-umbrella-toggles" => opts.allow_umbrella = true,
        "--allow-orphan-mutations" => opts.allow_orphan = true,
        "--json" => {}
        other => return Err(format!("unknown flag for tlc: {other}")),
    }
    Ok(())
}

type MutationList = (Vec<(PathBuf, String, String)>, Vec<(String, String)>);

fn load_mutations(cwd: &Path, spec_path: &Path, opts: &TlcOptions) -> Result<MutationList, String> {
    let (mut resolved, mut named) = (Vec::new(), Vec::new());
    if !opts.mutations_raw.is_empty() {
        for raw in &opts.mutations_raw {
            let (m_raw, toggle, exp_inv) = parse_mutation_arg_3(raw)?;
            let c1 = cwd.join(&m_raw);
            let m_cfg = if m_raw.is_absolute() || !c1.is_file() { m_raw } else { c1 };
            if !m_cfg.is_file() { return Err(format!("mutation config not found: {}", m_cfg.display())); }
            let m_cfg = fs::canonicalize(&m_cfg).unwrap_or(m_cfg);
            let name = m_cfg.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
            let txt = fs::read_to_string(&m_cfg).map_err(|e| format!("failed reading mutation config '{}': {e}", m_cfg.display()))?;
            named.push((name, txt));
            resolved.push((m_cfg, toggle, exp_inv));
        }
        return Ok((resolved, named));
    }
    let Some(bdir) = opts.buggy_dir.as_ref() else { return Ok((resolved, named)); };
    let prefix = format!("{}_buggy", spec_path.file_stem().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase());
    let Ok(entries) = fs::read_dir(bdir) else { return Ok((resolved, named)); };
    let mut found: Vec<PathBuf> = entries.flatten().map(|e| e.path()).filter(|p| {
        let nl = p.file_name().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
        p.is_file() && nl.starts_with(&prefix) && nl.ends_with(".cfg")
    }).collect();
    found.sort();
    for p in found {
        let p = fs::canonicalize(&p).unwrap_or(p);
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
        let txt = fs::read_to_string(&p).map_err(|e| format!("failed reading mutation config '{}': {e}", p.display()))?;
        named.push((name.clone(), txt));
        resolved.push((p, format!("auto:{name}"), String::new()));
    }
    Ok((resolved, named))
}

fn enforce_tla_lints(lint: &TlaLintReport, opts: &TlcOptions) -> Result<(), String> {
    let checks: [(&str, &[String], bool); 6] = [
        ("Unexecuted orphan _Buggy config(s)", &lint.orphan_buggy_cfgs, opts.allow_orphan),
        ("No-op _Buggy config(s) matching positive config", &lint.noop_buggy_cfgs, false),
        ("TLA+ defense/fault toggle(s) missing paired _Buggy.cfg", &lint.unmutated_toggles, opts.allow_unmutated),
        ("Flag-Echo toggle shortcut(s)", &lint.flag_echo_findings, opts.allow_flag_echo),
        ("1:N umbrella defense toggle(s)", &lint.umbrella_toggles, opts.allow_umbrella),
        ("Unreferenced TLA+ action operator(s)", &lint.unused_actions, opts.allow_unused_ops),
    ];
    for (label, items, allowed) in checks {
        if items.is_empty() { continue; }
        if !allowed { return Err(format!("{label}: {}", items.join(", "))); }
        eprintln!("WARNING: {label} allowed via override: {}", items.join(", "));
    }
    Ok(())
}

fn temp_meta_arg(guard: &TempDirGuard, is_wsl: bool, fallback: &str) -> String {
    if is_wsl { guard.path().file_name().and_then(|s| s.to_str()).unwrap_or(fallback).to_string() }
    else { guard.path().to_string_lossy().into_owned() }
}

fn run_single_mutation(engine: &TlcEngine, cwd: &Path, spec_name: &str, m_cfg: &Path, toggle: &str, exp_inv: &str, opts: &TlcOptions) -> Value {
    let stem = m_cfg.file_stem().and_then(|x| x.to_str()).unwrap_or("mut");
    let cfg_name = m_cfg.file_name().and_then(|x| x.to_str()).unwrap_or("Buggy.cfg");
    let out_m = match TempDirGuard::create(&format!(".tlc-mut-{stem}"), engine.is_wsl().then_some(cwd)) {
        Ok(guard) => {
            let mut m_args = vec![
                "-cleanup".into(), "-metadir".into(), temp_meta_arg(&guard, engine.is_wsl(), ".tlc-mut"),
                "-workers".into(), "1".into(), "-config".into(), relative_cfg_arg(m_cfg, cwd, engine.is_wsl()), spec_name.into(),
            ];
            if opts.skip_deadlock && exp_inv != "Deadlock" { m_args.push("-deadlock".into()); }
            run_tlc_tool(engine, "tlc", &m_args, cwd, opts.heap_mb, opts.timeout_sec).1
        }
        Err(e) => e,
    };
    parse_mutation_tlc_log(cfg_name, toggle, exp_inv, &out_m, &opts.liveness)
}

fn execute_tlc(opts: &TlcOptions) -> Result<(bool, Value), String> {
    let spec_raw = opts.spec.as_ref().ok_or("--spec is required")?;
    let spec_path = fs::canonicalize(spec_raw).ok().filter(|p| p.is_file()).ok_or_else(|| format!("spec not found: {}", spec_raw.display()))?;
    let cwd = spec_path.parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
    let cfg_raw = opts.cfg.clone().unwrap_or_else(|| spec_path.with_extension("cfg"));
    let cfg_path = fs::canonicalize(&cfg_raw).ok().filter(|p| p.is_file()).ok_or_else(|| format!("config not found: {}", cfg_raw.display()))?;
    let engine = discover_tlc_engine(opts.jar.as_deref(), opts.tlc_dir.as_deref())
        .ok_or("[BLOCKED_MISSING_PREREQ]: TLA+ toolchain not found (java+tla2tools.jar, tlc/sany, or WSL)")?;
    let spec_name = spec_path.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
    let model_id = opts.model_id.clone().unwrap_or_else(|| spec_path.file_stem().and_then(|s| s.to_str()).unwrap_or("Model").to_string());

    let (rc_sany, out_sany) = run_tlc_tool(&engine, "sany", std::slice::from_ref(&spec_name), &cwd, 0, opts.timeout_sec);
    if rc_sany != 0 { eprintln!("{out_sany}"); return Err(format!("SANY syntax check failed for {spec_name} (exit {rc_sany})")); }
    let spec_text = fs::read_to_string(&spec_path).map_err(|e| format!("failed reading spec '{}': {e}", spec_path.display()))?;
    let cfg_text = fs::read_to_string(&cfg_path).map_err(|e| format!("failed reading config '{}': {e}", cfg_path.display()))?;
    let (resolved_muts, mut_named_texts) = load_mutations(&cwd, &spec_path, opts)?;
    let lint = lint_tla_spec(&spec_path, &spec_text, Some(&cfg_text), &mut_named_texts);
    enforce_tla_lints(&lint, opts)?;

    let tmp_pos = TempDirGuard::create(&format!(".tlc-pos-{model_id}"), engine.is_wsl().then_some(cwd.as_path()))?;
    let mut pos_args = vec![
        "-cleanup".into(), "-metadir".into(), temp_meta_arg(&tmp_pos, engine.is_wsl(), ".tlc-pos"),
        "-workers".into(), opts.workers.clone(),
    ];
    if opts.skip_deadlock { pos_args.push("-deadlock".into()); }
    if !opts.skip_coverage { pos_args.extend(["-coverage".into(), "1".into()]); }
    pos_args.extend(["-config".into(), relative_cfg_arg(&cfg_path, &cwd, engine.is_wsl()), spec_name.clone()]);
    let (rc_pos, out_pos) = run_tlc_tool(&engine, "tlc", &pos_args, &cwd, opts.heap_mb, opts.timeout_sec);
    drop(tmp_pos);

    let mut entry = parse_positive_tlc_log(&out_pos);
    let mut mut_results = Vec::with_capacity(resolved_muts.len());
    for chunk in resolved_muts.chunks(opts.jobs.max(1)) {
        let out: Vec<Value> = std::thread::scope(|s| {
            let hs: Vec<_> = chunk.iter().map(|(c, t, e)| s.spawn(|| run_single_mutation(&engine, &cwd, &spec_name, c, t, e, opts))).collect();
            hs.into_iter().filter_map(|h| h.join().ok()).collect()
        });
        mut_results.extend(out);
    }
    let gate_ok = rc_pos == 0
        && entry.get("status").and_then(|v| v.as_str()) == Some("PASS")
        && entry.get("dead_actions").and_then(|v| v.as_array()).is_some_and(|a| a.is_empty())
        && (opts.skip_coverage || entry.get("coverage_checked") == Some(&Value::Bool(true)))
        && mut_results.iter().all(|m| m.get("killed") == Some(&Value::Bool(true)));
    if let Some(obj) = entry.as_object_mut() {
        obj.insert("id".into(), Value::String(model_id));
        obj.insert("engine".into(), Value::String(engine.describe()));
        obj.insert("spec".into(), Value::String(opts.spec_label.clone().unwrap_or(spec_name).replace('\\', "/")));
        obj.insert("invariants".into(), json!(opts.invariants));
        obj.insert("liveness".into(), json!(opts.liveness));
        obj.insert("nodes".into(), json!(opts.nodes));
        obj.insert("lint".into(), json!(lint));
        obj.insert("mutations".into(), Value::Array(mut_results));
        obj.insert("gate_passed".into(), Value::Bool(gate_ok));
    }
    Ok((gate_ok, entry))
}

pub fn run_tlc_cli(args: &[String]) -> i32 {
    let mut opts = TlcOptions::default();
    let mut i = 0;
    while i < args.len() {
        if let Err(e) = apply_tlc_flag(&mut opts, args, &mut i) { eprintln!("ERROR: {e}"); return 2; }
        i += 1;
    }
    if opts.show_help {
        println!(
            "usage: agy-gate tlc --spec <file.tla> [--config <file.cfg>] [--buggy-dir <dir>] [--mutation <cfg:toggle:inv>]\n\
             \t[--model-id <id>] [--spec-label <label>] [--invariant <name>] [--liveness <name>] [--node <id>]\n\
             \t[--jar <tla2tools.jar>] [--tlc-dir <dir>] [--workers <n|auto>] [--jobs <n>] [--heap-mb <n>] [--timeout-sec <n>]\n\
             \t[--skip-deadlock] [--skip-coverage] [--allow-unused-ops] [--allow-unmutated-toggles] [--allow-flag-echo]\n\
             \t[--allow-umbrella-toggles] [--allow-orphan-mutations] [--json]  (exits: 0=pass, 1=violation, 2=error/missing)"
        );
        return 0;
    }
    match execute_tlc(&opts) {
        Ok((gate_ok, entry)) => {
            println!("{}", serde_json::to_string(&entry).unwrap_or_else(|_| "{}".into()));
            if gate_ok { 0 } else { 1 }
        }
        Err(e) => { eprintln!("ERROR: {e}"); 2 }
    }
}
