use regex::Regex;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const HANDOFF_REQUIRED_CATEGORIES: &[&str] = &["atomicity", "abstraction"];
const CFG_ROOT_DIRECTIVES: &[&str] = &[
    "SPECIFICATION",
    "NEXT",
    "INIT",
    "INVARIANT",
    "INVARIANTS",
    "PROPERTY",
    "PROPERTIES",
    "SYMMETRY",
    "VIEW",
    "CONSTRAINT",
    "CONSTRAINTS",
    "ACTION_CONSTRAINT",
    "ACTION_CONSTRAINTS",
    "POSTCONDITION",
    "ALIAS",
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
            Self::JavaJar { java_exe, jar_path } => {
                format!("java ({}) -cp {}", java_exe.display(), jar_path.display())
            }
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
        let base = parent
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        static CTR: AtomicUsize = AtomicUsize::new(0);
        let n = CTR.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = base.join(format!("{prefix}-{}-{n}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir)
            .map_err(|e| format!("failed creating temp dir '{}': {e}", dir.display()))?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Convert Windows paths (`<drive>:\dir\file`, `\\?\<drive>:\dir\file`) to WSL `/mnt/<drive>/...`.
pub fn win_to_wsl_path(raw: &str) -> String {
    let stripped = raw
        .strip_prefix(r"\\?\")
        .unwrap_or(raw)
        .replace('\\', "/");
    let bytes = stripped.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let rest = stripped[2..].trim_start_matches('/');
        if rest.is_empty() {
            return format!("/mnt/{drive}");
        }
        return format!("/mnt/{drive}/{rest}");
    }
    stripped
}

/// Search `PATH` for the first matching executable name.
pub fn find_in_path(names: &[&str]) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        for name in names {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
            #[cfg(windows)]
            if Path::new(name).extension().is_none() {
                for ext in ["exe", "cmd", "bat"] {
                    let c2 = dir.join(format!("{name}.{ext}"));
                    if c2.is_file() {
                        return Some(c2);
                    }
                }
            }
        }
    }
    None
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

use crate::plugin_maint::parse_flag_val;

// ---------- TLA+ Static Linter ----------

/// Strip TLA+ nested `(* ... *)` block comments, `\*` line comments, and optionally strings.
pub fn strip_tla_comments_and_strings(text: &str, strip_strings: bool) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut block_depth = 0usize;
    let mut in_string = false;

    while i < bytes.len() {
        let ch = bytes[i];
        let nxt = bytes.get(i + 1).copied().unwrap_or(0);
        if in_string {
            if ch == b'\\' && i + 1 < bytes.len() {
                out.push(if strip_strings { ' ' } else { '\\' });
                if nxt == b'\n' {
                    out.push('\n');
                } else {
                    out.push(if strip_strings { ' ' } else { nxt as char });
                }
                i += 2;
                continue;
            }
            if ch == b'"' {
                in_string = false;
                out.push(if strip_strings { ' ' } else { '"' });
                i += 1;
                continue;
            }
            if ch == b'\n' {
                out.push('\n');
            } else if strip_strings {
                out.push(' ');
            } else if let Some(c) = text[i..].chars().next() {
                out.push(c);
                i += c.len_utf8();
                continue;
            }
            i += 1;
            continue;
        }
        if block_depth > 0 {
            if ch == b'(' && nxt == b'*' {
                block_depth += 1;
                out.push_str("  ");
                i += 2;
                continue;
            }
            if ch == b'*' && nxt == b')' {
                block_depth -= 1;
                out.push_str("  ");
                i += 2;
                continue;
            }
            if ch == b'\n' {
                out.push('\n');
            } else if let Some(c) = text[i..].chars().next() {
                out.push(' ');
                i += c.len_utf8();
                continue;
            }
            i += 1;
            continue;
        }
        if ch == b'(' && nxt == b'*' {
            block_depth = 1;
            out.push_str("  ");
            i += 2;
            continue;
        }
        if ch == b'\\' && nxt == b'*' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        if ch == b'"' {
            in_string = true;
            out.push(if strip_strings { ' ' } else { '"' });
            i += 1;
            continue;
        }
        if let Some(c) = text[i..].chars().next() {
            out.push(c);
            i += c.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn tla_top_decl_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(?:EXTENDS|CONSTANTS?|VARIABLES?|ASSUME|ASSUMPTION|AXIOM|THEOREM|LEMMA|PROPOSITION|COROLLARY|RECURSIVE|INSTANCE|LOCAL\s+INSTANCE)\b|^-{4,}|^={4,}",
        )
        .expect("static regex")
    })
}

fn ident_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b([A-Za-z_][A-Za-z0-9_]*)\b").expect("static regex"))
}

fn toggle_expected_value(toggle: &str) -> Option<&'static str> {
    if (toggle.starts_with("Enable") || toggle.starts_with("Fix") || toggle.starts_with("Enforce"))
        && toggle.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Some("FALSE");
    }
    if let Some(rest) = toggle.strip_prefix("BUG_") {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Some("TRUE");
        }
    }
    None
}

fn extract_tla_module_body(cleaned: &str) -> String {
    static MOD_RE: OnceLock<Regex> = OnceLock::new();
    static END_RE: OnceLock<Regex> = OnceLock::new();
    let mod_re = MOD_RE
        .get_or_init(|| Regex::new(r"^-{4,}\s*MODULE\s+[A-Za-z_][A-Za-z0-9_]*\s*-{4,}").expect("re"));
    let end_re = END_RE.get_or_init(|| Regex::new(r"^={4,}\s*$").expect("re"));

    let lines: Vec<&str> = cleaned.lines().collect();
    let mut start = 0usize;
    let mut end = lines.len();
    for (i, ln) in lines.iter().enumerate() {
        if mod_re.is_match(ln) {
            start = i + 1;
            break;
        }
    }
    for (i, ln) in lines.iter().enumerate().skip(start) {
        if end_re.is_match(ln) {
            end = i;
            break;
        }
    }
    lines[start..end].join("\n")
}

fn match_top_level_op(line: &str) -> Option<(String, String)> {
    if line.is_empty()
        || line.chars().next().map(|c| c.is_whitespace()).unwrap_or(true)
        || tla_top_decl_re().is_match(line)
    {
        return None;
    }
    static OP_RE: OnceLock<Regex> = OnceLock::new();
    let re = OP_RE.get_or_init(|| {
        Regex::new(r"^(?:LOCAL\s+)?([A-Za-z_][A-Za-z0-9_]*)(.*)$").expect("static regex")
    });
    let caps = re.captures(line)?;
    let name = caps.get(1)?.as_str();
    if TLA_RESERVED_WORDS.contains(&name) {
        return None;
    }
    let mut rest = caps.get(2)?.as_str().trim_start();
    if rest.starts_with('(') || rest.starts_with('[') {
        let open = rest.as_bytes()[0];
        let close = if open == b'(' { b')' } else { b']' };
        let mut depth = 0i32;
        let mut pos = 0usize;
        let bytes = rest.as_bytes();
        while pos < bytes.len() {
            if bytes[pos] == open {
                depth += 1;
            } else if bytes[pos] == close {
                depth -= 1;
                if depth == 0 {
                    pos += 1;
                    break;
                }
            }
            pos += 1;
        }
        if depth != 0 {
            return None;
        }
        rest = rest[pos..].trim_start();
    }
    if !rest.starts_with("==") || rest.starts_with("===") {
        return None;
    }
    Some((name.to_string(), rest[2..].to_string()))
}

fn parse_tla_top_level_ops(spec_text: &str) -> Vec<(String, String)> {
    let cleaned = strip_tla_comments_and_strings(spec_text, true);
    let body = extract_tla_module_body(&cleaned);
    let mut order: Vec<String> = Vec::new();
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut current: Option<String> = None;

    for line in body.lines() {
        if !line.is_empty() && !line.chars().next().unwrap_or(' ').is_whitespace() {
            if tla_top_decl_re().is_match(line) {
                current = None;
                continue;
            }
            if let Some((op_name, tail)) = match_top_level_op(line) {
                if !map.contains_key(&op_name) {
                    order.push(op_name.clone());
                }
                map.insert(op_name.clone(), vec![tail]);
                current = Some(op_name);
                continue;
            }
        }
        if let Some(ref cur) = current {
            if let Some(parts) = map.get_mut(cur) {
                parts.push(line.to_string());
            }
        }
    }
    order
        .into_iter()
        .map(|k| {
            let v = map.remove(&k).unwrap_or_default().join("\n");
            (k, v)
        })
        .collect()
}

fn classify_action_ops(ops: &[(String, String)]) -> (BTreeSet<String>, BTreeSet<String>) {
    static TEMPORAL_RE: OnceLock<Regex> = OnceLock::new();
    static ACTION_RE: OnceLock<Regex> = OnceLock::new();
    let t_re = TEMPORAL_RE.get_or_init(|| Regex::new(r"\[\]\s*\[|\[\]\s*<<|<>|~>").expect("re"));
    let a_re = ACTION_RE
        .get_or_init(|| Regex::new(r"\b[A-Za-z_][A-Za-z0-9_]*\s*'|\bUNCHANGED\b").expect("re"));

    let mut temporal = BTreeSet::new();
    let mut direct = BTreeSet::new();
    for (name, body) in ops {
        if t_re.is_match(body) {
            temporal.insert(name.clone());
        } else if a_re.is_match(body) {
            direct.insert(name.clone());
        }
    }
    (temporal, direct)
}

fn parse_cfg_roots(cfg_text: &str) -> BTreeSet<String> {
    static TOK_RE: OnceLock<Regex> = OnceLock::new();
    let tok_re = TOK_RE.get_or_init(|| Regex::new(r"<-|=|[A-Za-z_][A-Za-z0-9_]*").expect("re"));
    let cleaned = strip_tla_comments_and_strings(cfg_text, true);
    let mut roots = BTreeSet::new();
    let mut mode = 0u8; // 0=none, 1=root, 2=const
    for line in cleaned.lines() {
        let tokens: Vec<&str> = tok_re.find_iter(line).map(|m| m.as_str()).collect();
        let mut idx = 0;
        while idx < tokens.len() {
            let tok = tokens[idx];
            let upper = tok.to_ascii_uppercase();
            if CFG_ROOT_DIRECTIVES.contains(&upper.as_str()) {
                mode = 1;
                idx += 1;
                continue;
            }
            if CFG_OTHER_DIRECTIVES.contains(&upper.as_str()) {
                mode = if upper.starts_with("CONSTANT") { 2 } else { 0 };
                idx += 1;
                continue;
            }
            let is_ident = tok
                .as_bytes()
                .first()
                .map(|b| b.is_ascii_alphabetic() || *b == b'_')
                .unwrap_or(false);
            if mode == 1 && is_ident {
                roots.insert(tok.to_string());
            } else if mode == 2 && tok == "<-" && idx + 1 < tokens.len() {
                let rhs = tokens[idx + 1];
                if rhs
                    .as_bytes()
                    .first()
                    .map(|b| b.is_ascii_alphabetic() || *b == b'_')
                    .unwrap_or(false)
                {
                    roots.insert(rhs.to_string());
                }
                idx += 2;
                continue;
            }
            idx += 1;
        }
    }
    roots
}

pub fn find_unreferenced_tla_actions(spec_text: &str, cfg_text: &str) -> Vec<String> {
    let ops = parse_tla_top_level_ops(spec_text);
    if ops.is_empty() {
        return Vec::new();
    }
    let op_map: BTreeMap<&str, &str> = ops.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let roots = parse_cfg_roots(cfg_text);
    let mut reachable: BTreeSet<String> = BTreeSet::new();
    let mut queue = VecDeque::new();
    for r in roots {
        if op_map.contains_key(r.as_str()) && reachable.insert(r.clone()) {
            queue.push_back(r);
        }
    }

    let mut callers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (caller, body) in &ops {
        for caps in ident_re().captures_iter(body) {
            let tok = &caps[1];
            if op_map.contains_key(tok) && tok != caller {
                callers.entry(tok.to_string()).or_default().insert(caller.clone());
            }
        }
    }

    while let Some(cur) = queue.pop_front() {
        if let Some(body) = op_map.get(cur.as_str()) {
            for caps in ident_re().captures_iter(body) {
                let tok = &caps[1];
                if op_map.contains_key(tok) {
                    if reachable.insert(tok.to_string()) {
                        queue.push_back(tok.to_string());
                    }
                } else if let Some(sub) = tok.strip_prefix("WF_").or_else(|| tok.strip_prefix("SF_")) {
                    if op_map.contains_key(sub) && reachable.insert(sub.to_string()) {
                        queue.push_back(sub.to_string());
                    }
                }
            }
        }
    }

    let (temporal, mut actions) = classify_action_ops(&ops);
    let mut act_q: VecDeque<String> = actions.iter().cloned().collect();
    while let Some(callee) = act_q.pop_front() {
        if let Some(c_set) = callers.get(&callee) {
            for caller in c_set {
                if !actions.contains(caller) && !temporal.contains(caller) {
                    actions.insert(caller.clone());
                    act_q.push_back(caller.clone());
                }
            }
        }
    }

    ops.into_iter()
        .filter_map(|(name, _)| {
            if !reachable.contains(&name) && actions.contains(&name) {
                Some(name)
            } else {
                None
            }
        })
        .collect()
}

pub fn find_tla_defense_toggles(spec_text: &str) -> Vec<String> {
    static CONST_RE: OnceLock<Regex> = OnceLock::new();
    let const_re = CONST_RE.get_or_init(|| Regex::new(r"^CONSTANTS?\b(.*)$").expect("re"));
    let cleaned = strip_tla_comments_and_strings(spec_text, true);
    let body = extract_tla_module_body(&cleaned);
    let mut toggles = Vec::new();
    let mut seen = BTreeSet::new();
    let mut in_const = false;

    for line in body.lines() {
        let chunk;
        if !line.is_empty() && !line.chars().next().unwrap_or(' ').is_whitespace() {
            if let Some(caps) = const_re.captures(line) {
                in_const = true;
                chunk = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            } else {
                in_const = false;
                continue;
            }
        } else if in_const {
            if line.contains("==") {
                in_const = false;
                continue;
            }
            chunk = line;
        } else {
            continue;
        }
        for caps in ident_re().captures_iter(chunk) {
            let tok = &caps[1];
            if toggle_expected_value(tok).is_some() && seen.insert(tok.to_string()) {
                toggles.push(tok.to_string());
            }
        }
    }
    toggles
}

pub fn find_unmutated_tla_toggles(spec_text: &str, mut_cfg_texts: &[String]) -> Vec<String> {
    let toggles = find_tla_defense_toggles(spec_text);
    if toggles.is_empty() {
        return Vec::new();
    }
    let cleaned: Vec<String> = mut_cfg_texts
        .iter()
        .map(|t| strip_tla_comments_and_strings(t, true))
        .collect();
    let mut missing = Vec::new();
    for t in toggles {
        let Some(exp) = toggle_expected_value(&t) else {
            continue;
        };
        let Ok(pat) = Regex::new(&format!(r"\b{}\s*=\s*{}\b", regex::escape(&t), exp)) else {
            continue;
        };
        if !cleaned.iter().any(|c| pat.is_match(c)) {
            missing.push(t);
        }
    }
    missing
}

fn var_read_in_action_guard(var: &str, ops: &BTreeMap<String, String>, actions: &BTreeSet<String>) -> bool {
    let Ok(self_latch_re) = Regex::new(&format!(
        r"\b{}\s*'\s*=\s*\(?\s*{}\s*\\/",
        regex::escape(var),
        regex::escape(var)
    )) else {
        return false;
    };
    let Ok(unchanged_re) = Regex::new(&format!(r"\bUNCHANGED\b[^\n/\\]*\b{}\b", regex::escape(var))) else {
        return false;
    };
    let Ok(ident_var_re) = Regex::new(&format!(r"\b{}\b", regex::escape(var))) else {
        return false;
    };

    for act in actions {
        let Some(body) = ops.get(act) else {
            continue;
        };
        let scrubbed = self_latch_re.replace_all(body, "");
        let scrubbed = unchanged_re.replace_all(&scrubbed, "");
        let bytes = scrubbed.as_bytes();
        for m in ident_var_re.find_iter(&scrubbed) {
            let after = bytes[m.end()..]
                .iter()
                .copied()
                .find(|b| !b.is_ascii_whitespace());
            if after != Some(b'\'') {
                return true;
            }
        }
    }
    false
}

pub fn find_flag_echo_toggles(spec_text: &str) -> Vec<String> {
    static FE_RE: OnceLock<Regex> = OnceLock::new();
    static IF_RE: OnceLock<Regex> = OnceLock::new();
    let fe_re = FE_RE.get_or_init(|| {
        Regex::new(
            r"\b([A-Za-z_][A-Za-z0-9_]*)'\s*=\s*(?:IF\s+(?:BUG_[A-Za-z0-9_]+|~\s*(?:Enable|Fix|Enforce)[A-Za-z0-9_]*)\s+THEN\s+TRUE\s+ELSE\s+FALSE|~\s*(?:Enable|Fix|Enforce)[A-Za-z0-9_]*)",
        )
        .expect("re")
    });
    let if_re = IF_RE.get_or_init(|| {
        Regex::new(
            r"(?s)\bIF\s+(?:~\s*)?(?:Enable|Fix|Enforce|BUG_)[A-Za-z0-9_]*\b.*?\bELSE\b[^/\\\n]*(?:\n\s*(?:/\\|\s)*)?\b([A-Za-z_][A-Za-z0-9_]*)'\s*=\s*TRUE\b",
        )
        .expect("re")
    });

    let ops_vec = parse_tla_top_level_ops(spec_text);
    if ops_vec.is_empty() {
        return Vec::new();
    }
    let (_temp, actions) = classify_action_ops(&ops_vec);
    let ops: BTreeMap<String, String> = ops_vec.into_iter().collect();
    let mut findings = Vec::new();
    let mut seen = BTreeSet::new();

    for name in &actions {
        let Some(body) = ops.get(name) else {
            continue;
        };
        for re in [fe_re, if_re] {
            for caps in re.captures_iter(body) {
                let var = caps[1].to_string();
                if seen.contains(&(name.clone(), var.clone())) {
                    continue;
                }
                if !var_read_in_action_guard(&var, &ops, &actions) {
                    seen.insert((name.clone(), var.clone()));
                    findings.push(format!("{name}:{var}"));
                }
            }
        }
    }
    findings
}

fn collapse_ws(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn find_umbrella_tla_toggles(spec_text: &str, mut_cfg_texts: &[String]) -> Vec<String> {
    let toggles = find_tla_defense_toggles(spec_text);
    if toggles.is_empty() {
        return Vec::new();
    }
    let ops_vec = parse_tla_top_level_ops(spec_text);
    let (_temp, actions) = classify_action_ops(&ops_vec);
    let ops: BTreeMap<String, String> = ops_vec.into_iter().collect();
    let norm_cfgs: Vec<String> = mut_cfg_texts
        .iter()
        .map(|c| collapse_ws(&strip_tla_comments_and_strings(c, true)))
        .collect();

    let mut findings = Vec::new();
    for toggle in toggles {
        let Ok(t_pat) = Regex::new(&format!(r"\b{}\b", regex::escape(&toggle))) else {
            continue;
        };
        let gated: Vec<String> = actions
            .iter()
            .filter(|a| ops.get(*a).map(|b| t_pat.is_match(b)).unwrap_or(false))
            .cloned()
            .collect();
        if gated.len() < 2 {
            continue;
        }
        let Some(expected) = toggle_expected_value(&toggle) else {
            continue;
        };
        let Ok(m_pat) = Regex::new(&format!(r"\b{}\s*=\s*{}\b", regex::escape(&toggle), expected)) else {
            continue;
        };
        let distinct_cfgs: BTreeSet<&str> = norm_cfgs
            .iter()
            .filter(|cfg| m_pat.is_match(cfg))
            .map(|s| s.as_str())
            .collect();
        if distinct_cfgs.len() < gated.len() {
            findings.push(format!(
                "{toggle} (gates {} actions: {}, {} distinct {expected} mutation cfg(s))",
                gated.len(),
                gated.join(", "),
                distinct_cfgs.len()
            ));
        }
    }
    findings
}

pub fn find_orphan_buggy_cfgs(spec_path: &Path, registered_cfgs: &[String]) -> Vec<String> {
    let Some(parent) = spec_path.parent() else {
        return Vec::new();
    };
    if !parent.is_dir() {
        return Vec::new();
    }
    let stem = spec_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let prefix = format!("{stem}_buggy");
    let registered_names: BTreeSet<String> = registered_cfgs
        .iter()
        .filter(|c| !c.trim().is_empty())
        .map(|c| {
            c.replace('\\', "/")
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_string()
        })
        .collect();

    let Ok(entries) = fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut orphans = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if lower.starts_with(&prefix) && lower.ends_with(".cfg") && !registered_names.contains(name) {
            orphans.push(name.to_string());
        }
    }
    orphans.sort();
    orphans
}

fn extract_cfg_constants(cleaned_cfg: &str) -> Vec<(String, String, String)> {
    let mut chunks = Vec::new();
    let mut in_const = false;
    for line in cleaned_cfg.lines() {
        let stripped = line.trim();
        if stripped.is_empty() {
            continue;
        }
        let mut parts = stripped.splitn(2, |c: char| c.is_whitespace());
        let head = parts.next().unwrap_or("").to_ascii_uppercase();
        let rest = parts.next().unwrap_or("");
        if CFG_ROOT_DIRECTIVES.contains(&head.as_str()) || CFG_OTHER_DIRECTIVES.contains(&head.as_str()) {
            if head == "CONSTANT" || head == "CONSTANTS" {
                in_const = true;
                if !rest.is_empty() {
                    chunks.push(rest);
                }
            } else {
                in_const = false;
            }
            continue;
        }
        if in_const {
            chunks.push(stripped);
        }
    }
    let blob = collapse_ws(&chunks.join(" "));
    if blob.is_empty() {
        return Vec::new();
    }
    static ASSIGN_HDR: OnceLock<Regex> = OnceLock::new();
    let hdr = ASSIGN_HDR.get_or_init(|| Regex::new(r"([A-Za-z_][A-Za-z0-9_]*)\s*(<-|=)\s*").expect("re"));
    let matches: Vec<_> = hdr.captures_iter(&blob).collect();
    let mut items = Vec::with_capacity(matches.len());
    for (idx, caps) in matches.iter().enumerate() {
        let Some(full) = caps.get(0) else {
            continue;
        };
        let rhs_end = matches
            .get(idx + 1)
            .and_then(|c| c.get(0))
            .map(|m| m.start())
            .unwrap_or(blob.len());
        let rhs = collapse_ws(blob[full.end()..rhs_end].trim().trim_end_matches(','));
        items.push((caps[1].to_string(), caps[2].to_string(), rhs));
    }
    items.sort();
    items
}

pub fn find_noop_buggy_cfgs(
    pos_cfg_text: &str,
    named_mut_cfg_texts: &[(String, String)],
) -> Vec<String> {
    let pos_clean = strip_tla_comments_and_strings(pos_cfg_text, true);
    let pos_norm = collapse_ws(&pos_clean);
    let pos_consts = extract_cfg_constants(&pos_clean);
    let mut noops = Vec::new();
    for (name, mut_text) in named_mut_cfg_texts {
        let mut_clean = strip_tla_comments_and_strings(mut_text, true);
        let mut_norm = collapse_ws(&mut_clean);
        let mut_consts = extract_cfg_constants(&mut_clean);
        if mut_norm == pos_norm || (!pos_consts.is_empty() && mut_consts == pos_consts) {
            noops.push(name.clone());
        }
    }
    noops
}

pub fn lint_tla_spec(
    spec_path: &Path,
    spec_text: &str,
    pos_cfg_text: Option<&str>,
    mut_cfgs: &[(String, String)],
) -> TlaLintReport {
    let mut_names: Vec<String> = mut_cfgs.iter().map(|(n, _)| n.clone()).collect();
    let mut_texts: Vec<String> = mut_cfgs.iter().map(|(_, t)| t.clone()).collect();
    TlaLintReport {
        orphan_buggy_cfgs: find_orphan_buggy_cfgs(spec_path, &mut_names),
        noop_buggy_cfgs: pos_cfg_text
            .map(|p| find_noop_buggy_cfgs(p, mut_cfgs))
            .unwrap_or_default(),
        unmutated_toggles: find_unmutated_tla_toggles(spec_text, &mut_texts),
        flag_echo_findings: find_flag_echo_toggles(spec_text),
        umbrella_toggles: find_umbrella_tla_toggles(spec_text, &mut_texts),
        unused_actions: pos_cfg_text
            .map(|p| find_unreferenced_tla_actions(spec_text, p))
            .unwrap_or_default(),
    }
}

// ---------- TLC Trace & Log Parsing ----------

pub fn parse_tlc_raw_trace(raw_text: &str) -> (Option<String>, Vec<Value>) {
    if raw_text.is_empty() {
        return (None, Vec::new());
    }
    static INV_RE: OnceLock<Regex> = OnceLock::new();
    static PROP_RE: OnceLock<Regex> = OnceLock::new();
    static TEMP_RE: OnceLock<Regex> = OnceLock::new();
    static DEAD_RE: OnceLock<Regex> = OnceLock::new();
    static STATE_RE: OnceLock<Regex> = OnceLock::new();
    static BACK_RE: OnceLock<Regex> = OnceLock::new();
    static VAR_RE: OnceLock<Regex> = OnceLock::new();
    static ACT_RE: OnceLock<Regex> = OnceLock::new();
    static END_RE: OnceLock<Regex> = OnceLock::new();

    let inv_re = INV_RE.get_or_init(|| Regex::new(r"Invariant\s+([A-Za-z_][A-Za-z0-9_]*)\s+is\s+violated").expect("re"));
    let prop_re = PROP_RE.get_or_init(|| Regex::new(r"(?:Action\s+)?[Pp]roperty\s+([A-Za-z_][A-Za-z0-9_]*)\s+is\s+violated").expect("re"));
    let temp_re = TEMP_RE.get_or_init(|| Regex::new(r"(?i)Temporal\s+properties\s+were\s+violated").expect("re"));
    let dead_re = DEAD_RE.get_or_init(|| Regex::new(r"(?i)Deadlock\s+reached").expect("re"));
    let state_re = STATE_RE.get_or_init(|| Regex::new(r"^State\s+(\d+):\s*<(.+?)>\s*$").expect("re"));
    let back_re = BACK_RE.get_or_init(|| Regex::new(r"^Back\s+to\s+state\s+(\d+):\s*(.*)$").expect("re"));
    let var_re = VAR_RE.get_or_init(|| Regex::new(r"^(?:/\\\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$").expect("re"));
    let act_re = ACT_RE.get_or_init(|| Regex::new(r"^([A-Za-z_][A-Za-z0-9_]*)").expect("re"));
    let end_re = END_RE.get_or_init(|| {
        Regex::new(r"^(?:\d[\d,]*\s+states\s+generated\b|The\s+depth\s+of\b|The\s+average\s+outdegree\b|Finished\s+|Progress\(|Model\s+checking\b|Estimates\s+of\b|The\s+coverage\s+statistics\b|End\s+of\s+statistics\b|@!@!@|Error:|Warning:)").expect("re")
    });

    let violated = if let Some(c) = inv_re.captures(raw_text) {
        Some(c[1].to_string())
    } else if let Some(c) = prop_re.captures(raw_text) {
        Some(c[1].to_string())
    } else if temp_re.is_match(raw_text) {
        Some("TemporalProperty".to_string())
    } else if dead_re.is_match(raw_text) {
        Some("Deadlock".to_string())
    } else {
        None
    };

    let mut steps: Vec<Value> = Vec::new();
    let mut cur_step: Option<(u64, String, String, Map<String, Value>)> = None;
    let mut cur_var: Option<String> = None;

    let flush = |cur: &mut Option<(u64, String, String, Map<String, Value>)>, out: &mut Vec<Value>| {
        if let Some((step_num, action, actor, state)) = cur.take() {
            out.push(json!({
                "step": step_num,
                "action": action,
                "actor": actor,
                "state": state,
            }));
        }
    };

    for raw_line in raw_text.lines() {
        let stripped = raw_line.trim();
        if stripped.is_empty() {
            continue;
        }
        if let Some(c) = state_re.captures(stripped) {
            flush(&mut cur_step, &mut steps);
            let step_num: u64 = c[1].parse().unwrap_or(0);
            let action_desc = c[2].trim().to_string();
            let mut actor = "System".to_string();
            if step_num > 1 {
                if let Some(ac) = act_re.captures(&action_desc) {
                    actor = ac[1].to_string();
                }
            }
            cur_step = Some((step_num, action_desc, actor, Map::new()));
            cur_var = None;
            continue;
        }
        if let Some(c) = back_re.captures(stripped) {
            flush(&mut cur_step, &mut steps);
            cur_var = None;
            let target_state: u64 = c[1].parse().unwrap_or(0);
            let desc = c[2].trim();
            let snapshot = steps
                .iter()
                .find(|s| s.get("step").and_then(|v| v.as_u64()) == Some(target_state))
                .and_then(|s| s.get("state").cloned())
                .unwrap_or_else(|| json!({}));
            let action = if desc.is_empty() {
                format!("Back to state {target_state}")
            } else {
                format!("Back to state {target_state}: {desc}")
            };
            steps.push(json!({
                "step": steps.len() + 1,
                "action": action,
                "actor": "Lasso",
                "lasso_to": target_state,
                "state": snapshot,
            }));
            continue;
        }
        if cur_step.is_none() {
            continue;
        }
        if stripped.starts_with("The behavior up to")
            || (stripped.starts_with("State ") && stripped.contains("Stuttering"))
        {
            if stripped.contains("Stuttering") {
                flush(&mut cur_step, &mut steps);
                cur_var = None;
                let snap = steps
                    .last()
                    .and_then(|s| s.get("state").cloned())
                    .unwrap_or_else(|| json!({}));
                steps.push(json!({
                    "step": steps.len() + 1,
                    "action": "Stuttering",
                    "actor": "Stuttering",
                    "state": snap,
                }));
            }
            continue;
        }
        if end_re.is_match(stripped) {
            flush(&mut cur_step, &mut steps);
            break;
        }
        if let Some(c) = var_re.captures(stripped) {
            let k = c[1].to_string();
            let v = c[2].trim().to_string();
            if let Some((_, _, _, ref mut st)) = cur_step {
                st.insert(k.clone(), Value::String(v));
            }
            cur_var = Some(k);
        } else if let Some(ref k) = cur_var {
            if let Some((_, _, _, ref mut st)) = cur_step {
                let prev = st.get(k).and_then(|x| x.as_str()).unwrap_or("");
                st.insert(k.clone(), Value::String(format!("{prev} {stripped}").trim().to_string()));
            }
        }
    }
    flush(&mut cur_step, &mut steps);
    (violated, steps)
}

pub fn parse_positive_tlc_log(raw_text: &str) -> Value {
    static STATES_RE: OnceLock<Regex> = OnceLock::new();
    static DIAM_RE: OnceLock<Regex> = OnceLock::new();
    static COV_RE: OnceLock<Regex> = OnceLock::new();
    static OK_RE: OnceLock<Regex> = OnceLock::new();

    let states_re = STATES_RE.get_or_init(|| {
        Regex::new(r"([\d,]+)\s+states\s+generated,\s+([\d,]+)\s+distinct\s+states\s+found").expect("re")
    });
    let diam_re = DIAM_RE.get_or_init(|| {
        Regex::new(r"The\s+depth\s+of\s+the\s+complete\s+state\s+graph\s+search\s+is\s+(\d+)").expect("re")
    });
    let cov_re = COV_RE.get_or_init(|| {
        Regex::new(r"^<([A-Za-z_][A-Za-z0-9_]*)\s+line\s+\d+,\s+col\s+\d+\s+to\s+line\s+\d+,\s+col\s+\d+\s+of\s+module\s+[^>]+>:\s+(\d+):(\d+)\s*$").expect("re")
    });
    let ok_re = OK_RE.get_or_init(|| {
        Regex::new(r"Model\s+checking\s+completed\.\s+No\s+error\s+has\s+been\s+found\.").expect("re")
    });

    let mut generated_states = 0u64;
    let mut distinct_states = 0u64;
    for c in states_re.captures_iter(raw_text) {
        generated_states = c[1].replace(',', "").parse().unwrap_or(0);
        distinct_states = c[2].replace(',', "").parse().unwrap_or(0);
    }
    let diameter: u64 = diam_re
        .captures(raw_text)
        .and_then(|c| c[1].parse().ok())
        .unwrap_or(0);

    let mut actions_seen = 0u64;
    let mut dead_actions: Vec<String> = Vec::new();
    for line in raw_text.lines() {
        if let Some(c) = cov_re.captures(line.trim()) {
            actions_seen += 1;
            let total_hits: u64 = c[3].parse().unwrap_or(0);
            if total_hits == 0 {
                let name = c[1].to_string();
                if !dead_actions.contains(&name) {
                    dead_actions.push(name);
                }
            }
        }
    }

    let (violated, trace_steps) = parse_tlc_raw_trace(raw_text);
    let passed = ok_re.is_match(raw_text) && violated.is_none();

    let mut obj = Map::new();
    obj.insert("status".into(), Value::String(if passed { "PASS" } else { "FAIL" }.into()));
    obj.insert("generated_states".into(), json!(generated_states));
    obj.insert("distinct_states".into(), json!(distinct_states));
    obj.insert("diameter".into(), json!(diameter));
    obj.insert("coverage_checked".into(), json!(actions_seen > 0));
    obj.insert("actions_covered".into(), json!(actions_seen));
    obj.insert("dead_actions".into(), json!(dead_actions));
    if !passed {
        if let Some(v) = violated {
            obj.insert("violated_invariant".into(), Value::String(v));
        }
        if !trace_steps.is_empty() {
            obj.insert("trace_steps".into(), Value::Array(trace_steps));
        }
    }
    Value::Object(obj)
}

pub fn parse_mutation_tlc_log(
    config: &str,
    toggle: &str,
    expected_invariant: &str,
    raw_text: &str,
    liveness_props: &[String],
) -> Value {
    let (violated, trace_steps) = parse_tlc_raw_trace(raw_text);
    let mut actual = violated.unwrap_or_default();
    if actual == "TemporalProperty" && liveness_props.iter().any(|p| p == expected_invariant) {
        actual = expected_invariant.to_string();
    }
    let killed = !actual.is_empty() && actual == expected_invariant && !trace_steps.is_empty();
    json!({
        "config": config,
        "toggle": toggle,
        "expected_invariant": expected_invariant,
        "actual_invariant": actual,
        "killed": killed,
        "plausibility_checked": false,
        "trace_steps": trace_steps,
    })
}

fn merge_preserved_plausibility(existing_model: &Value, new_model: &mut Value) {
    let mut prior: BTreeMap<(String, String, String), Value> = BTreeMap::new();
    if let Some(arr) = existing_model.get("mutations").and_then(|v| v.as_array()) {
        for m in arr {
            let key = (
                m.get("config").and_then(|v| v.as_str()).unwrap_or("").trim().to_string(),
                m.get("toggle").and_then(|v| v.as_str()).unwrap_or("").trim().to_string(),
                m.get("expected_invariant").and_then(|v| v.as_str()).unwrap_or("").trim().to_string(),
            );
            prior.insert(key, m.clone());
        }
    }
    if let Some(arr) = new_model.get_mut("mutations").and_then(|v| v.as_array_mut()) {
        for m in arr {
            let key = (
                m.get("config").and_then(|v| v.as_str()).unwrap_or("").trim().to_string(),
                m.get("toggle").and_then(|v| v.as_str()).unwrap_or("").trim().to_string(),
                m.get("expected_invariant").and_then(|v| v.as_str()).unwrap_or("").trim().to_string(),
            );
            if let Some(prev) = prior.get(&key) {
                if prev.get("plausibility_checked") == Some(&Value::Bool(true))
                    && m.get("killed") == Some(&Value::Bool(true))
                    && prev.get("actual_invariant") == m.get("actual_invariant")
                {
                    if let Some(obj) = m.as_object_mut() {
                        obj.insert("plausibility_checked".into(), Value::Bool(true));
                    }
                }
            }
        }
    }
}

// ---------- TLC Engine & Runners ----------

fn discover_tlc_engine(explicit_jar: Option<&str>, explicit_tlc_dir: Option<&str>) -> Option<TlcEngine> {
    if let Some(java_exe) = find_in_path(&["java", "java.exe"]) {
        let env_jar = std::env::var("TLA2TOOLS_JAR").ok();
        let home_jar = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(|h| PathBuf::from(h).join(".tla").join("tla2tools.jar"));
        let plugin_jar = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(|h| {
                PathBuf::from(h)
                    .join(".gemini/config/plugins/formal-verification/tools/tla2tools.jar")
            });
        let cands = [
            explicit_jar.map(PathBuf::from),
            env_jar.map(PathBuf::from),
            home_jar,
            plugin_jar,
        ];
        for cand in cands.into_iter().flatten() {
            if cand.is_file() {
                return Some(TlcEngine::JavaJar {
                    java_exe,
                    jar_path: fs::canonicalize(&cand).unwrap_or(cand),
                });
            }
        }
    }

    let mut dirs = Vec::new();
    if let Some(d) = explicit_tlc_dir {
        dirs.push(PathBuf::from(d));
    }
    if let Ok(env_d) = std::env::var("TLC_DIR") {
        if !env_d.trim().is_empty() {
            dirs.push(PathBuf::from(env_d.trim()));
        }
    }
    for d in dirs {
        let tlc_cmd = d.join("tlc.cmd");
        let sany_cmd = d.join("sany.cmd");
        let tlc_bin = if cfg!(windows) && tlc_cmd.is_file() { tlc_cmd } else { d.join("tlc") };
        let sany_bin = if cfg!(windows) && sany_cmd.is_file() { sany_cmd } else { d.join("sany") };
        if tlc_bin.is_file() && sany_bin.is_file() {
            return Some(TlcEngine::Cli { tlc_exe: tlc_bin, sany_exe: sany_bin });
        }
    }

    if let (Some(tlc_exe), Some(sany_exe)) = (
        find_in_path(&["tlc", "tlc.cmd"]),
        find_in_path(&["sany", "sany.cmd"]),
    ) {
        return Some(TlcEngine::Cli { tlc_exe, sany_exe });
    }

    // Windows -> auto-bridge to WSL2
    if cfg!(windows) {
        let probe = Command::new("wsl.exe")
            .args([
                "sh",
                "-lc",
                r#"if command -v tlc >/dev/null 2>&1 && command -v sany >/dev/null 2>&1; then
  printf 'CLI:%s:%s\n' "$(command -v tlc)" "$(command -v sany)"
elif [ -x "$HOME/.local/bin/tlc" ] && [ -x "$HOME/.local/bin/sany" ]; then
  printf 'CLI:%s:%s\n' "$HOME/.local/bin/tlc" "$HOME/.local/bin/sany"
elif command -v java >/dev/null 2>&1 && [ -f "$HOME/.tla/tla2tools.jar" ]; then
  printf 'JAR:%s\n' "$HOME/.tla/tla2tools.jar"
fi"#,
            ])
            .output();
        if let Ok(out) = probe {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    let t = line.trim();
                    if let Some(rest) = t.strip_prefix("CLI:") {
                        if let Some((tlc, sany)) = rest.split_once(':') {
                            return Some(TlcEngine::WslCli {
                                tlc_exe: tlc.to_string(),
                                sany_exe: sany.to_string(),
                            });
                        }
                    } else if let Some(jar) = t.strip_prefix("JAR:") {
                        return Some(TlcEngine::WslJavaJar {
                            jar_path: jar.to_string(),
                        });
                    }
                }
            }
        }
    }
    None
}

fn run_cmd_with_timeout(cmd: &mut Command, tool: &str, timeout_sec: u64) -> (i32, String) {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return (127, format!("ERROR: failed executing {tool}: {e}")),
    };
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let start = Instant::now();
    let budget = Duration::from_secs(timeout_sec.max(1));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if start.elapsed() >= budget {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return (127, format!("ERROR: failed polling {tool}: {e}"));
            }
        }
    };

    let out_bytes = out_handle.join().unwrap_or_default();
    let err_bytes = err_handle.join().unwrap_or_default();
    let mut combined = String::from_utf8_lossy(&out_bytes).into_owned();
    let err = String::from_utf8_lossy(&err_bytes);
    if !err.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&err);
    }
    if timed_out {
        return (
            124,
            format!("ERROR: {tool} timed out after {timeout_sec}s\n{combined}"),
        );
    }
    (status.and_then(|s| s.code()).unwrap_or(1), combined)
}

fn run_tlc_tool(
    engine: &TlcEngine,
    tool: &str,
    args: &[String],
    cwd: &Path,
    heap_mb: usize,
    timeout_sec: u64,
) -> (i32, String) {
    match engine {
        TlcEngine::JavaJar { java_exe, jar_path } => {
            let main_cls = if tool == "sany" { "tla2sany.SANY" } else { "tlc2.TLC" };
            let mut cmd = Command::new(java_exe);
            cmd.arg("-XX:+UseParallelGC");
            if heap_mb > 0 {
                cmd.arg(format!("-Xmx{heap_mb}m"));
            }
            cmd.arg("-cp").arg(jar_path).arg(main_cls).args(args).current_dir(cwd);
            run_cmd_with_timeout(&mut cmd, tool, timeout_sec)
        }
        TlcEngine::Cli { tlc_exe, sany_exe } => {
            let exe = if tool == "sany" { sany_exe } else { tlc_exe };
            let mut cmd = Command::new(exe);
            cmd.args(args).current_dir(cwd);
            run_cmd_with_timeout(&mut cmd, tool, timeout_sec)
        }
        TlcEngine::WslCli { tlc_exe, sany_exe } => {
            let exe = if tool == "sany" { sany_exe } else { tlc_exe };
            let wsl_cwd = win_to_wsl_path(&cwd.to_string_lossy());
            let mut parts = vec![sh_quote(exe)];
            for a in args {
                parts.push(sh_quote(a));
            }
            let script = format!("cd {} && {}", sh_quote(&wsl_cwd), parts.join(" "));
            let mut cmd = Command::new("wsl.exe");
            cmd.args(["sh", "-lc", &script]);
            run_cmd_with_timeout(&mut cmd, tool, timeout_sec)
        }
        TlcEngine::WslJavaJar { jar_path } => {
            let main_cls = if tool == "sany" { "tla2sany.SANY" } else { "tlc2.TLC" };
            let wsl_cwd = win_to_wsl_path(&cwd.to_string_lossy());
            let mut parts = vec!["java".to_string(), "-XX:+UseParallelGC".to_string()];
            if heap_mb > 0 {
                parts.push(format!("-Xmx{heap_mb}m"));
            }
            parts.push("-cp".to_string());
            parts.push(sh_quote(jar_path));
            parts.push(main_cls.to_string());
            for a in args {
                parts.push(sh_quote(a));
            }
            let script = format!("cd {} && {}", sh_quote(&wsl_cwd), parts.join(" "));
            let mut cmd = Command::new("wsl.exe");
            cmd.args(["sh", "-lc", &script]);
            run_cmd_with_timeout(&mut cmd, tool, timeout_sec)
        }
    }
}

fn parse_mutation_arg_3(raw: &str) -> Result<(PathBuf, String, String), String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^(?P<cfg>(?:[A-Za-z]:[\\/])?[^:]+):(?P<rest>.+)$").expect("re"));
    if let Some(c) = re.captures(raw.trim()) {
        let rest = &c["rest"];
        if let Some((toggle, inv)) = rest.rsplit_once(':') {
            let t = toggle.trim();
            let i = inv.trim();
            if !t.is_empty()
                && !i.is_empty()
                && i.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                return Ok((PathBuf::from(c["cfg"].trim()), t.to_string(), i.to_string()));
            }
        }
    }
    Err(format!(
        "invalid --mutation '{raw}', expected 'Config.cfg:ToggleDesc:ExpectedInvariant'"
    ))
}

fn parse_mutation_arg_4(raw: &str) -> Result<(String, String, String, PathBuf), String> {
    static CFG_RE: OnceLock<Regex> = OnceLock::new();
    static WIN_LOG_RE: OnceLock<Regex> = OnceLock::new();
    let cfg_re = CFG_RE.get_or_init(|| Regex::new(r"^(?P<cfg>(?:[A-Za-z]:[\\/])?[^:]+):(?P<rest>.+)$").expect("re"));
    let win_log_re = WIN_LOG_RE.get_or_init(|| Regex::new(r"^(?P<head>.+):(?P<log>[A-Za-z]:[\\/][^:]+)$").expect("re"));

    if let Some(c) = cfg_re.captures(raw.trim()) {
        let cfg_s = c["cfg"].trim().to_string();
        let rest = &c["rest"];
        let (head, log_s) = if let Some(wl) = win_log_re.captures(rest) {
            (wl["head"].to_string(), wl["log"].trim().to_string())
        } else if let Some((h, l)) = rest.rsplit_once(':') {
            (h.to_string(), l.trim().to_string())
        } else {
            (String::new(), String::new())
        };
        if let Some((toggle, inv)) = head.rsplit_once(':') {
            let t = toggle.trim();
            let i = inv.trim();
            if !t.is_empty()
                && !log_s.is_empty()
                && !i.is_empty()
                && i.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                return Ok((cfg_s, t.to_string(), i.to_string(), PathBuf::from(log_s)));
            }
        }
    }
    Err(format!(
        "invalid --mutation '{raw}', expected 'Config.cfg:ToggleDesc:ExpectedInvariant:LogPath'"
    ))
}

fn relative_cfg_arg(cfg: &Path, cwd: &Path, is_wsl: bool) -> String {
    let canon_cfg = fs::canonicalize(cfg).unwrap_or_else(|_| cfg.to_path_buf());
    let canon_cwd = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    if let Ok(rel) = canon_cfg.strip_prefix(&canon_cwd) {
        return rel.to_string_lossy().replace('\\', "/");
    }
    let raw = canon_cfg.to_string_lossy().into_owned();
    if is_wsl {
        win_to_wsl_path(&raw)
    } else {
        raw.strip_prefix(r"\\?\")
            .unwrap_or(&raw)
            .replace('\\', "/")
    }
}

fn write_json_lf(path: &Path, val: &Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create dir '{}': {e}", parent.display()))?;
        }
    }
    let mut s = serde_json::to_string_pretty(val).map_err(|e| e.to_string())?;
    s.push('\n');
    fs::write(path, s).map_err(|e| format!("failed writing '{}': {e}", path.display()))
}

fn upsert_model_into_bundle(
    merge_path: &Path,
    out_path: &Path,
    model_id: &str,
    entry: &mut Value,
    reset_plausibility: bool,
) -> Result<(), String> {
    let raw = fs::read_to_string(merge_path)
        .map_err(|e| format!("cannot read bundle '{}': {e}", merge_path.display()))?;
    let mut bundle: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON in '{}': {e}", merge_path.display()))?;
    let models = bundle
        .as_object_mut()
        .ok_or("bundle root must be a JSON object")?
        .entry("tla_models")
        .or_insert_with(|| json!([]));
    let arr = models
        .as_array_mut()
        .ok_or("tla_models must be a JSON array")?;
    let mut replaced = false;
    for existing in arr.iter_mut() {
        if existing.get("id").and_then(|v| v.as_str()) == Some(model_id) {
            for keep in ["action_anchors", "reachability_witnesses"] {
                if let Some(kval) = existing.get(keep).cloned() {
                    if entry.get(keep).is_none() {
                        if let Some(obj) = entry.as_object_mut() {
                            obj.insert(keep.to_string(), kval);
                        }
                    }
                }
            }
            if !reset_plausibility {
                merge_preserved_plausibility(existing, entry);
            }
            *existing = entry.clone();
            replaced = true;
            break;
        }
    }
    if !replaced {
        arr.push(entry.clone());
    }
    write_json_lf(out_path, &bundle)
}

pub fn run_tlc_cli(args: &[String]) -> i32 {
    let mut spec_opt: Option<PathBuf> = None;
    let mut cfg_opt: Option<PathBuf> = None;
    let mut buggy_dir_opt: Option<PathBuf> = None;
    let mut model_id_opt: Option<String> = None;
    let mut spec_label_opt: Option<String> = None;
    let mut invariants: Vec<String> = Vec::new();
    let mut liveness: Vec<String> = Vec::new();
    let mut nodes: Vec<String> = Vec::new();
    let mut mutations_raw: Vec<String> = Vec::new();
    let mut jar_opt: Option<String> = None;
    let mut tlc_dir_opt: Option<String> = None;
    let mut workers = "auto".to_string();
    let mut jobs = 4usize;
    let mut heap_mb = 0usize;
    let mut timeout_sec = 300u64;
    let mut skip_deadlock = false;
    let mut skip_coverage = false;
    let mut allow_unused_ops = false;
    let mut allow_unmutated = false;
    let mut allow_flag_echo = false;
    let mut allow_umbrella = false;
    let mut allow_orphan = false;
    let mut reset_plausibility = false;
    let mut redact_prefixes: Vec<String> = Vec::new();
    let mut output_opt: Option<PathBuf> = None;
    let mut merge_opt: Option<PathBuf> = None;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let res: Result<(), String> = match a {
            "--spec" => parse_flag_val(args, &mut i, a).map(|v| spec_opt = Some(PathBuf::from(v))),
            "--config" => parse_flag_val(args, &mut i, a).map(|v| cfg_opt = Some(PathBuf::from(v))),
            "--buggy-dir" => parse_flag_val(args, &mut i, a).map(|v| buggy_dir_opt = Some(PathBuf::from(v))),
            "--model-id" => parse_flag_val(args, &mut i, a).map(|v| model_id_opt = Some(v)),
            "--spec-label" => parse_flag_val(args, &mut i, a).map(|v| spec_label_opt = Some(v)),
            "--invariant" => parse_flag_val(args, &mut i, a).map(|v| invariants.push(v)),
            "--liveness" => parse_flag_val(args, &mut i, a).map(|v| liveness.push(v)),
            "--node" => parse_flag_val(args, &mut i, a).map(|v| nodes.push(v)),
            "--mutation" => parse_flag_val(args, &mut i, a).map(|v| mutations_raw.push(v)),
            "--jar" => parse_flag_val(args, &mut i, a).map(|v| jar_opt = Some(v)),
            "--tlc-dir" => parse_flag_val(args, &mut i, a).map(|v| tlc_dir_opt = Some(v)),
            "--workers" => parse_flag_val(args, &mut i, a).map(|v| workers = v),
            "--jobs" | "--max-parallel" => parse_flag_val(args, &mut i, a).and_then(|v| {
                jobs = v.parse::<usize>().map_err(|_| format!("invalid {a}: {v}"))?.max(1);
                Ok(())
            }),
            "--heap-mb" => parse_flag_val(args, &mut i, a).and_then(|v| {
                heap_mb = v.parse::<usize>().map_err(|_| format!("invalid --heap-mb: {v}"))?;
                Ok(())
            }),
            "--timeout-sec" => parse_flag_val(args, &mut i, a).and_then(|v| {
                timeout_sec = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --timeout-sec: {v}"))?
                    .max(1);
                Ok(())
            }),
            "--redact-prefix" => parse_flag_val(args, &mut i, a).map(|v| redact_prefixes.push(v)),
            "--output" => parse_flag_val(args, &mut i, a).map(|v| output_opt = Some(PathBuf::from(v))),
            "--merge-into" => parse_flag_val(args, &mut i, a).map(|v| merge_opt = Some(PathBuf::from(v))),
            "--skip-deadlock" => { skip_deadlock = true; Ok(()) }
            "--skip-coverage" => { skip_coverage = true; Ok(()) }
            "--allow-unused-ops" => { allow_unused_ops = true; Ok(()) }
            "--allow-unmutated-toggles" => { allow_unmutated = true; Ok(()) }
            "--allow-flag-echo" => { allow_flag_echo = true; Ok(()) }
            "--allow-umbrella-toggles" => { allow_umbrella = true; Ok(()) }
            "--allow-orphan-mutations" => { allow_orphan = true; Ok(()) }
            "--reset-plausibility" => { reset_plausibility = true; Ok(()) }
            "--json" => { json_out = true; Ok(()) }
            other => Err(format!("unknown flag for tlc: {other}")),
        };
        if let Err(e) = res {
            eprintln!("ERROR: {e}");
            return 2;
        }
        i += 1;
    }

    let Some(spec_raw) = spec_opt else {
        eprintln!("ERROR: --spec is required");
        return 2;
    };
    let spec_path = match fs::canonicalize(&spec_raw) {
        Ok(p) if p.is_file() => p,
        _ => {
            eprintln!("ERROR: spec not found: {}", spec_raw.display());
            return 2;
        }
    };
    let cwd = spec_path.parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
    let cfg_path = cfg_opt.unwrap_or_else(|| spec_path.with_extension("cfg"));
    let cfg_path = match fs::canonicalize(&cfg_path) {
        Ok(p) if p.is_file() => p,
        _ => {
            eprintln!("ERROR: config not found: {}", cfg_path.display());
            return 2;
        }
    };

    let Some(engine) = discover_tlc_engine(jar_opt.as_deref(), tlc_dir_opt.as_deref()) else {
        eprintln!(
            "[BLOCKED_MISSING_PREREQ]: TLA+ toolchain not found (java+tla2tools.jar, tlc/sany, or WSL)"
        );
        return 2;
    };

    let spec_name = spec_path.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
    let model_id = model_id_opt
        .unwrap_or_else(|| spec_path.file_stem().and_then(|s| s.to_str()).unwrap_or("Model").to_string());
    if !json_out {
        println!("Using TLA+ engine: {}", engine.describe());
    }

    let (rc_sany, out_sany) = run_tlc_tool(&engine, "sany", std::slice::from_ref(&spec_name), &cwd, 0, timeout_sec);
    if rc_sany != 0 {
        eprintln!("{out_sany}");
        eprintln!("ERROR: SANY syntax check failed for {spec_name} (exit {rc_sany})");
        return 2;
    }

    let spec_text = match fs::read_to_string(&spec_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ERROR: failed reading spec '{}': {e}", spec_path.display());
            return 2;
        }
    };
    let cfg_text = match fs::read_to_string(&cfg_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ERROR: failed reading config '{}': {e}", cfg_path.display());
            return 2;
        }
    };

    let mut resolved_muts: Vec<(PathBuf, String, String)> = Vec::new();
    let mut mut_named_texts: Vec<(String, String)> = Vec::new();
    if !mutations_raw.is_empty() {
        for raw in &mutations_raw {
            let (m_raw, toggle, exp_inv) = match parse_mutation_arg_3(raw) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return 2;
                }
            };
            let m_cfg = if m_raw.is_absolute() {
                m_raw
            } else {
                let c1 = cwd.join(&m_raw);
                if c1.is_file() { c1 } else { m_raw }
            };
            if !m_cfg.is_file() {
                eprintln!("ERROR: mutation config not found: {}", m_cfg.display());
                return 2;
            }
            let m_cfg = fs::canonicalize(&m_cfg).unwrap_or(m_cfg);
            let name = m_cfg.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
            let txt = match fs::read_to_string(&m_cfg) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("ERROR: failed reading mutation config '{}': {e}", m_cfg.display());
                    return 2;
                }
            };
            mut_named_texts.push((name, txt));
            resolved_muts.push((m_cfg, toggle, exp_inv));
        }
    } else if let Some(bdir) = buggy_dir_opt.as_ref() {
        let stem_lower = spec_path.file_stem().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
        let prefix = format!("{stem_lower}_buggy");
        if let Ok(entries) = fs::read_dir(bdir) {
            let mut found = Vec::new();
            for ent in entries.flatten() {
                let p = ent.path();
                if let Some(n) = p.file_name().and_then(|s| s.to_str()) {
                    let nl = n.to_ascii_lowercase();
                    if p.is_file() && nl.starts_with(&prefix) && nl.ends_with(".cfg") {
                        found.push(p);
                    }
                }
            }
            found.sort();
            for p in found {
                let p = fs::canonicalize(&p).unwrap_or(p);
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
                let txt = match fs::read_to_string(&p) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("ERROR: failed reading mutation config '{}': {e}", p.display());
                        return 2;
                    }
                };
                mut_named_texts.push((name.clone(), txt));
                resolved_muts.push((p, format!("auto:{name}"), String::new()));
            }
        }
    }

    let lint = lint_tla_spec(&spec_path, &spec_text, Some(&cfg_text), &mut_named_texts);
    let checks: [(&str, &[String], bool); 6] = [
        ("Unexecuted orphan _Buggy config(s)", &lint.orphan_buggy_cfgs, allow_orphan),
        ("No-op _Buggy config(s) matching positive config", &lint.noop_buggy_cfgs, false),
        ("TLA+ defense/fault toggle(s) missing paired _Buggy.cfg", &lint.unmutated_toggles, allow_unmutated),
        ("Flag-Echo toggle shortcut(s)", &lint.flag_echo_findings, allow_flag_echo),
        ("1:N umbrella defense toggle(s)", &lint.umbrella_toggles, allow_umbrella),
        ("Unreferenced TLA+ action operator(s)", &lint.unused_actions, allow_unused_ops),
    ];
    for (label, items, allowed) in checks {
        if !items.is_empty() {
            if !allowed {
                eprintln!("ERROR: {label}: {}", items.join(", "));
                return 2;
            }
            eprintln!("WARNING: {label} allowed via override: {}", items.join(", "));
        }
    }

    let meta_parent = if engine.is_wsl() { Some(cwd.as_path()) } else { None };
    let tmp_pos = match TempDirGuard::create(&format!(".tlc-pos-{model_id}"), meta_parent) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 2;
        }
    };
    let pos_meta_arg = if engine.is_wsl() {
        tmp_pos.path().file_name().and_then(|s| s.to_str()).unwrap_or(".tlc-pos").to_string()
    } else {
        tmp_pos.path().to_string_lossy().into_owned()
    };
    let mut pos_args = vec![
        "-cleanup".to_string(),
        "-metadir".to_string(),
        pos_meta_arg,
        "-workers".to_string(),
        workers,
    ];
    if skip_deadlock {
        pos_args.push("-deadlock".to_string());
    }
    if !skip_coverage {
        pos_args.push("-coverage".to_string());
        pos_args.push("1".to_string());
    }
    pos_args.push("-config".to_string());
    pos_args.push(relative_cfg_arg(&cfg_path, &cwd, engine.is_wsl()));
    pos_args.push(spec_name.clone());

    let (rc_pos, out_pos) = run_tlc_tool(&engine, "tlc", &pos_args, &cwd, heap_mb, timeout_sec);
    drop(tmp_pos);

    let mut entry = parse_positive_tlc_log(&out_pos);
    if let Some(obj) = entry.as_object_mut() {
        obj.insert("id".into(), Value::String(model_id.clone()));
        obj.insert(
            "spec".into(),
            Value::String(spec_label_opt.unwrap_or_else(|| spec_name.clone()).replace('\\', "/")),
        );
        obj.insert("invariants".into(), json!(invariants));
        obj.insert("liveness".into(), json!(liveness));
        obj.insert("nodes".into(), json!(nodes));
        obj.insert("unused_actions".into(), json!(lint.unused_actions));
        obj.insert("unmutated_toggles".into(), json!(lint.unmutated_toggles));
        obj.insert("flag_echo_findings".into(), json!(lint.flag_echo_findings));
        obj.insert("umbrella_toggles".into(), json!(lint.umbrella_toggles));
        obj.insert("orphan_buggy_cfgs".into(), json!(lint.orphan_buggy_cfgs));
        obj.insert("noop_buggy_cfgs".into(), json!(lint.noop_buggy_cfgs));
        obj.insert("mutations".into(), json!([]));
    }

    let mut gate_ok = rc_pos == 0
        && entry.get("status").and_then(|v| v.as_str()) == Some("PASS")
        && entry
            .get("dead_actions")
            .and_then(|v| v.as_array())
            .map(|a| a.is_empty())
            .unwrap_or(false);
    if !skip_coverage && entry.get("coverage_checked") != Some(&Value::Bool(true)) {
        gate_ok = false;
    }
    if rc_pos != 0 && !json_out {
        eprintln!("{out_pos}");
    }

    // Parallel _Buggy mutations capped at `jobs`
    let mut mut_results: Vec<Value> = Vec::with_capacity(resolved_muts.len());
    if !resolved_muts.is_empty() {
        let batch_size = jobs.max(1).min(resolved_muts.len());
        let engine_ref = &engine;
        let cwd_ref = &cwd;
        let spec_name_ref = &spec_name;
        let live_ref = &liveness;
        for chunk in resolved_muts.chunks(batch_size) {
            let batch_out: Vec<Value> = std::thread::scope(|s| {
                let handles: Vec<_> = chunk
                    .iter()
                    .map(|(m_cfg, toggle, exp_inv)| {
                        s.spawn(move || {
                            let stem = m_cfg
                                .file_stem()
                                .and_then(|x| x.to_str())
                                .unwrap_or("mut");
                            let cfg_name = m_cfg
                                .file_name()
                                .and_then(|x| x.to_str())
                                .unwrap_or("Buggy.cfg");
                            let mut_meta = TempDirGuard::create(
                                &format!(".tlc-mut-{stem}"),
                                meta_parent,
                            );
                            let out_m = match mut_meta {
                                Ok(guard) => {
                                    let meta_arg = if engine_ref.is_wsl() {
                                        guard
                                            .path()
                                            .file_name()
                                            .and_then(|x| x.to_str())
                                            .unwrap_or(".tlc-mut")
                                            .to_string()
                                    } else {
                                        guard.path().to_string_lossy().into_owned()
                                    };
                                    let mut m_args = vec![
                                        "-cleanup".to_string(),
                                        "-metadir".to_string(),
                                        meta_arg,
                                        "-workers".to_string(),
                                        "1".to_string(),
                                        "-config".to_string(),
                                        relative_cfg_arg(m_cfg, cwd_ref, engine_ref.is_wsl()),
                                        spec_name_ref.clone(),
                                    ];
                                    // Never let --skip-deadlock mask expected_invariant == "Deadlock".
                                    if skip_deadlock && exp_inv != "Deadlock" {
                                        m_args.push("-deadlock".to_string());
                                    }
                                    run_tlc_tool(engine_ref, "tlc", &m_args, cwd_ref, heap_mb, timeout_sec).1
                                }
                                Err(e) => e,
                            };
                            parse_mutation_tlc_log(cfg_name, toggle, exp_inv, &out_m, live_ref)
                        })
                    })
                    .collect();
                handles.into_iter().filter_map(|h| h.join().ok()).collect()
            });
            mut_results.extend(batch_out);
        }
        if mut_results.iter().any(|m| m.get("killed") != Some(&Value::Bool(true))) {
            gate_ok = false;
        }
        if let Some(obj) = entry.as_object_mut() {
            obj.insert("mutations".into(), Value::Array(mut_results));
        }
    }

    if !redact_prefixes.is_empty() {
        redact_bundle_paths(&mut entry, &redact_prefixes);
    }

    if let Some(target_out) = output_opt.as_ref().or(merge_opt.as_ref()) {
        let res = if let Some(merge_p) = merge_opt.as_ref() {
            upsert_model_into_bundle(merge_p, target_out, &model_id, &mut entry, reset_plausibility)
        } else {
            write_json_lf(target_out, &entry)
        };
        if let Err(e) = res {
            eprintln!("ERROR: {e}");
            return 2;
        }
    }

    if json_out {
        println!("{}", serde_json::to_string_pretty(&entry).unwrap_or_default());
    } else {
        let muts = entry.get("mutations").and_then(|v| v.as_array()).map(|a| a.as_slice()).unwrap_or(&[]);
        let killed = muts.iter().filter(|m| m.get("killed") == Some(&Value::Bool(true))).count();
        println!(
            "TLC {} | status={} | states={} ({} distinct, depth={}) | coverage={} (actions={}, dead={}) | mutations={}/{}",
            model_id,
            entry.get("status").and_then(|v| v.as_str()).unwrap_or("FAIL"),
            entry.get("generated_states").and_then(|v| v.as_u64()).unwrap_or(0),
            entry.get("distinct_states").and_then(|v| v.as_u64()).unwrap_or(0),
            entry.get("diameter").and_then(|v| v.as_u64()).unwrap_or(0),
            entry.get("coverage_checked").and_then(|v| v.as_bool()).unwrap_or(false),
            entry.get("actions_covered").and_then(|v| v.as_u64()).unwrap_or(0),
            entry.get("dead_actions").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0),
            killed,
            muts.len(),
        );
    }
    if gate_ok { 0 } else { 2 }
}

pub fn run_collect_tlc_cli(args: &[String]) -> i32 {
    let mut model_id_opt: Option<String> = None;
    let mut spec_opt: Option<String> = None;
    let mut pos_log_opt: Option<PathBuf> = None;
    let mut buggy_logs: Vec<PathBuf> = Vec::new();
    let mut mutations_raw: Vec<String> = Vec::new();
    let mut invariants: Vec<String> = Vec::new();
    let mut liveness: Vec<String> = Vec::new();
    let mut nodes: Vec<String> = Vec::new();
    let mut redact_prefixes: Vec<String> = Vec::new();
    let mut reset_plausibility = false;
    let mut allow_fail = false;
    let mut allow_missing_spec = false;
    let mut output_opt: Option<PathBuf> = None;
    let mut merge_opt: Option<PathBuf> = None;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let res: Result<(), String> = match a {
            "--model-id" => parse_flag_val(args, &mut i, a).map(|v| model_id_opt = Some(v)),
            "--spec" => parse_flag_val(args, &mut i, a).map(|v| spec_opt = Some(v)),
            "--positive-log" => parse_flag_val(args, &mut i, a).map(|v| pos_log_opt = Some(PathBuf::from(v))),
            "--buggy-log" => parse_flag_val(args, &mut i, a).map(|v| buggy_logs.push(PathBuf::from(v))),
            "--mutation" => parse_flag_val(args, &mut i, a).map(|v| mutations_raw.push(v)),
            "--invariant" => parse_flag_val(args, &mut i, a).map(|v| invariants.push(v)),
            "--liveness" => parse_flag_val(args, &mut i, a).map(|v| liveness.push(v)),
            "--node" => parse_flag_val(args, &mut i, a).map(|v| nodes.push(v)),
            "--redact-prefix" => parse_flag_val(args, &mut i, a).map(|v| redact_prefixes.push(v)),
            "--output" => parse_flag_val(args, &mut i, a).map(|v| output_opt = Some(PathBuf::from(v))),
            "--merge-into" => parse_flag_val(args, &mut i, a).map(|v| merge_opt = Some(PathBuf::from(v))),
            "--reset-plausibility" => { reset_plausibility = true; Ok(()) }
            "--allow-fail" => { allow_fail = true; Ok(()) }
            "--allow-missing-spec" => { allow_missing_spec = true; Ok(()) }
            "--json" => { json_out = true; Ok(()) }
            other => Err(format!("unknown flag for collect-tlc: {other}")),
        };
        if let Err(e) = res {
            eprintln!("ERROR: {e}");
            return 2;
        }
        i += 1;
    }

    let Some(spec_str) = spec_opt else {
        eprintln!("ERROR: --spec is required (fail-closed)");
        return 2;
    };
    let Some(pos_log) = pos_log_opt else {
        eprintln!("ERROR: --positive-log is required");
        return 2;
    };
    let pos_text = match fs::read_to_string(&pos_log) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ERROR: cannot read --positive-log '{}': {e}", pos_log.display());
            return 2;
        }
    };

    let spec_name_only = Path::new(&spec_str.replace('\\', "/"))
        .file_name()
        .map(PathBuf::from)
        .unwrap_or_default();
    let cand1 = PathBuf::from(&spec_str);
    let cand2 = pos_log
        .parent()
        .map(|d| d.join(&spec_name_only))
        .unwrap_or_else(|| spec_name_only.clone());
    let spec_file = if cand1.is_file() {
        Some(cand1)
    } else if cand2.is_file() {
        Some(cand2)
    } else {
        None
    };

    // Fail-closed: missing --spec MUST exit 2 unless --allow-missing-spec is explicitly set.
    if spec_file.is_none() && !allow_missing_spec {
        eprintln!(
            "ERROR: spec file '{spec_str}' not found on disk (fail-closed; pass --allow-missing-spec to skip static TLA+ lints)"
        );
        return 2;
    }

    let model_id = model_id_opt.unwrap_or_else(|| {
        Path::new(&spec_str.replace('\\', "/"))
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("Model")
            .to_string()
    });

    let mut entry = parse_positive_tlc_log(&pos_text);
    let mut mut_entries: Vec<Value> = Vec::new();
    let mut mut_cfgs: Vec<String> = Vec::new();

    for m_raw in &mutations_raw {
        let (cfg, toggle, exp_inv, log_path) = match parse_mutation_arg_4(m_raw) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("ERROR: {e}");
                return 2;
            }
        };
        let mut_text = match fs::read_to_string(&log_path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("ERROR: cannot read mutation log '{}': {e}", log_path.display());
                return 2;
            }
        };
        mut_cfgs.push(cfg.clone());
        mut_entries.push(parse_mutation_tlc_log(&cfg, &toggle, &exp_inv, &mut_text, &liveness));
    }

    for bl in &buggy_logs {
        if bl.is_dir() {
            if let Ok(entries) = fs::read_dir(bl) {
                let mut logs: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("log"))
                    .collect();
                logs.sort();
                for lp in logs {
                    let stem = lp.file_stem().and_then(|s| s.to_str()).unwrap_or("buggy");
                    let cfg_name = format!("{stem}.cfg");
                    let txt = match fs::read_to_string(&lp) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("ERROR: failed reading buggy log '{}': {e}", lp.display());
                            return 2;
                        }
                    };
                    let (viol, _) = parse_tlc_raw_trace(&txt);
                    let exp = viol.clone().unwrap_or_default();
                    mut_cfgs.push(cfg_name.clone());
                    mut_entries.push(parse_mutation_tlc_log(
                        &cfg_name,
                        &format!("log:{stem}"),
                        &exp,
                        &txt,
                        &liveness,
                    ));
                }
            }
        } else if bl.is_file() {
            let stem = bl.file_stem().and_then(|s| s.to_str()).unwrap_or("buggy");
            let cfg_name = format!("{stem}.cfg");
            let txt = match fs::read_to_string(bl) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("ERROR: failed reading buggy log '{}': {e}", bl.display());
                    return 2;
                }
            };
            let (viol, _) = parse_tlc_raw_trace(&txt);
            let exp = viol.clone().unwrap_or_default();
            mut_cfgs.push(cfg_name.clone());
            mut_entries.push(parse_mutation_tlc_log(
                &cfg_name,
                &format!("log:{stem}"),
                &exp,
                &txt,
                &liveness,
            ));
        } else {
            eprintln!("ERROR: --buggy-log path not found: {}", bl.display());
            return 2;
        }
    }

    let mut lint_ok = true;
    if let Some(obj) = entry.as_object_mut() {
        obj.insert("id".into(), Value::String(model_id.clone()));
        obj.insert("spec".into(), Value::String(spec_str.replace('\\', "/")));
        obj.insert("invariants".into(), json!(invariants));
        obj.insert("liveness".into(), json!(liveness));
        obj.insert("nodes".into(), json!(nodes));
        obj.insert("mutations".into(), Value::Array(mut_entries));
    }

    if let Some(ref sf) = spec_file {
        let spec_text = match fs::read_to_string(sf) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("ERROR: failed reading spec '{}': {e}", sf.display());
                return 2;
            }
        };
        let mut mut_cfg_pairs: Vec<(String, String)> = Vec::new();
        for cfg in &mut_cfgs {
            let c1 = PathBuf::from(cfg);
            let name = Path::new(&cfg.replace('\\', "/"))
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| cfg.clone());
            let c2 = sf
                .parent()
                .map(|d| d.join(&name))
                .unwrap_or_else(|| PathBuf::from(&name));
            if c1.is_file() {
                let txt = match fs::read_to_string(&c1) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("ERROR: failed reading mutation config '{}': {e}", c1.display());
                        return 2;
                    }
                };
                mut_cfg_pairs.push((name, txt));
            } else if c2.is_file() {
                let txt = match fs::read_to_string(&c2) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("ERROR: failed reading mutation config '{}': {e}", c2.display());
                        return 2;
                    }
                };
                mut_cfg_pairs.push((name, txt));
            }
        }
        let pos_cfg_path = sf.with_extension("cfg");
        let pos_cfg_text = fs::read_to_string(&pos_cfg_path).ok();
        let lint = lint_tla_spec(sf, &spec_text, pos_cfg_text.as_deref(), &mut_cfg_pairs);
        if let Some(obj) = entry.as_object_mut() {
            obj.insert("orphan_buggy_cfgs".into(), json!(lint.orphan_buggy_cfgs));
            obj.insert("flag_echo_findings".into(), json!(lint.flag_echo_findings));
            obj.insert("unmutated_toggles".into(), json!(lint.unmutated_toggles));
            obj.insert("umbrella_toggles".into(), json!(lint.umbrella_toggles));
            obj.insert("noop_buggy_cfgs".into(), json!(lint.noop_buggy_cfgs));
            obj.insert("unused_actions".into(), json!(lint.unused_actions));
        }
        for (label, items) in [
            ("Unexecuted orphan _Buggy config(s) on disk", &lint.orphan_buggy_cfgs),
            ("No-op _Buggy config(s) matching positive config", &lint.noop_buggy_cfgs),
            ("Flag-Echo toggle shortcut(s) detected in .tla actions", &lint.flag_echo_findings),
            ("TLA+ defense/fault toggle(s) missing paired _Buggy.cfg mutation", &lint.unmutated_toggles),
            ("1:N umbrella toggle(s) missing distinct per-action _Buggy.cfg mutations", &lint.umbrella_toggles),
            ("Unreferenced TLA+ action operator(s) in .tla spec", &lint.unused_actions),
        ] {
            if !items.is_empty() {
                eprintln!("ERROR: {label}: {}", items.join(", "));
                lint_ok = false;
            }
        }
    }

    if !redact_prefixes.is_empty() {
        redact_bundle_paths(&mut entry, &redact_prefixes);
    }

    if let Some(target_out) = output_opt.as_ref().or(merge_opt.as_ref()) {
        let res = if let Some(merge_p) = merge_opt.as_ref() {
            upsert_model_into_bundle(merge_p, target_out, &model_id, &mut entry, reset_plausibility)
        } else {
            write_json_lf(target_out, &entry)
        };
        if let Err(e) = res {
            eprintln!("ERROR: {e}");
            return 2;
        }
    }

    let muts = entry.get("mutations").and_then(|v| v.as_array()).map(|a| a.as_slice()).unwrap_or(&[]);
    let killed = muts.iter().filter(|m| m.get("killed") == Some(&Value::Bool(true))).count();
    let gate_ok = lint_ok
        && entry.get("status").and_then(|v| v.as_str()) == Some("PASS")
        && entry
            .get("dead_actions")
            .and_then(|v| v.as_array())
            .map(|a| a.is_empty())
            .unwrap_or(false)
        && muts.iter().all(|m| m.get("killed") == Some(&Value::Bool(true)));

    if json_out {
        println!("{}", serde_json::to_string_pretty(&entry).unwrap_or_default());
    } else {
        println!(
            "Collected {} | status={} | states={} ({} distinct, depth={}) | coverage={} (actions={}, dead={}) | mutations={}/{}",
            model_id,
            entry.get("status").and_then(|v| v.as_str()).unwrap_or("FAIL"),
            entry.get("generated_states").and_then(|v| v.as_u64()).unwrap_or(0),
            entry.get("distinct_states").and_then(|v| v.as_u64()).unwrap_or(0),
            entry.get("diameter").and_then(|v| v.as_u64()).unwrap_or(0),
            entry.get("coverage_checked").and_then(|v| v.as_bool()).unwrap_or(false),
            entry.get("actions_covered").and_then(|v| v.as_u64()).unwrap_or(0),
            entry.get("dead_actions").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0),
            killed,
            muts.len(),
        );
    }
    if gate_ok || allow_fail { 0 } else { 2 }
}

// ---------- Audit Report Redaction, Multi-Repo Anchor Verification & HTML ----------

fn replace_ascii_case_insensitive(haystack: &str, needle: &str) -> String {
    if needle.is_empty() || haystack.len() < needle.len() {
        return haystack.to_string();
    }
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    let mut out = String::with_capacity(haystack.len());
    let mut i = 0;
    while i < hb.len() {
        if i + nb.len() <= hb.len() && hb[i..i + nb.len()].eq_ignore_ascii_case(nb) {
            i += nb.len();
            continue;
        }
        if let Some(ch) = haystack[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Strip local path prefixes, matching Windows drive-letter case and `file:///` forms.
pub fn redact_string(text: &str, prefixes: &[String]) -> String {
    let mut out = text.to_string();
    for raw_pref in prefixes {
        if raw_pref.is_empty() {
            continue;
        }
        let fwd = raw_pref.replace('\\', "/");
        let bck = raw_pref.replace('/', "\\");
        let fwd_trim = fwd.trim_end_matches('/');
        let bck_trim = bck.trim_end_matches('\\');

        let mut variants: BTreeSet<String> = BTreeSet::new();
        for v in [
            raw_pref.clone(),
            fwd.clone(),
            bck.clone(),
            format!("{fwd_trim}/"),
            format!("{bck_trim}\\"),
        ] {
            if !v.is_empty() {
                variants.insert(v);
            }
        }
        // Windows drive-letter variants + file:/// + URL-encoded drive colon
        let fbytes = fwd_trim.as_bytes();
        let is_win_drive = fbytes.len() >= 2 && fbytes[0].is_ascii_alphabetic() && fbytes[1] == b':';
        if is_win_drive {
            let drv = (fbytes[0] as char).to_ascii_uppercase();
            let drv_lo = drv.to_ascii_lowercase();
            let rest_fwd = &fwd_trim[2..];
            let rest_bck = &bck_trim[2..];
            for d in [drv, drv_lo] {
                let enc_fwd = rest_fwd.replace('/', "%2F");
                let enc_fwd_lo = rest_fwd.replace('/', "%2f");
                let enc_bck = rest_bck.replace('\\', "%5C");
                let enc_bck_lo = rest_bck.replace('\\', "%5c");
                for colon in [":", "%3A", "%3a"] {
                    for (r, trail) in [
                        (rest_fwd, "/"),
                        (rest_bck, "\\"),
                        (enc_fwd.as_str(), "%2F"),
                        (enc_fwd_lo.as_str(), "%2f"),
                        (enc_bck.as_str(), "%5C"),
                        (enc_bck_lo.as_str(), "%5c"),
                    ] {
                        variants.insert(format!("{d}{colon}{r}"));
                        variants.insert(format!("{d}{colon}{r}{trail}"));
                        variants.insert(format!("file:///{d}{colon}{r}"));
                        variants.insert(format!("file:///{d}{colon}{r}{trail}"));
                    }
                }
            }
        }
        let mut sorted: Vec<String> = variants.into_iter().collect();
        sorted.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        for v in sorted {
            let vb = v.as_bytes();
            let ci = (vb.len() >= 2 && vb[0].is_ascii_alphabetic() && vb[1] == b':')
                || (vb.len() >= 4
                    && vb[0].is_ascii_alphabetic()
                    && vb[1..4].eq_ignore_ascii_case(b"%3a"))
                || v.starts_with("file:///");
            if ci {
                out = replace_ascii_case_insensitive(&out, &v);
            } else if out.contains(&v) {
                out = out.replace(&v, "");
            }
        }
    }
    out
}

pub fn redact_bundle_paths(obj: &mut Value, prefixes: &[String]) {
    if prefixes.is_empty() {
        return;
    }
    match obj {
        Value::String(s) => *s = redact_string(s, prefixes),
        Value::Array(arr) => {
            for v in arr {
                redact_bundle_paths(v, prefixes);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                redact_bundle_paths(v, prefixes);
            }
        }
        _ => {}
    }
}

fn find_abs_path_leaks(obj: &Value, where_str: &str, out: &mut Vec<String>) {
    static PATS: OnceLock<Vec<Regex>> = OnceLock::new();
    let pats = PATS.get_or_init(|| {
        vec![
            Regex::new(r"[A-Za-z]:[\\/][^\s\x22'<>|]+").expect("re"),
            Regex::new(r"/(?:home|Users)/[A-Za-z0-9._-]+/[^\s\x22'<>|]+").expect("re"),
            Regex::new(r"file:///[A-Za-z0-9_.:/%-]+").expect("re"),
            Regex::new(r"[A-Za-z]%3[Aa](?:%5[Cc]|%2[Ff])[^\s\x22'<>|]+").expect("re"),
        ]
    });
    match obj {
        Value::String(s) => {
            let sb = s.as_bytes();
            for pat in pats {
                for m in pat.find_iter(s) {
                    if m.start() > 0 {
                        let prev = sb[m.start() - 1];
                        if (prev.is_ascii_alphanumeric() || prev == b'_')
                            && !m.as_str().starts_with("file:///")
                        {
                            continue;
                        }
                    }
                    out.push(format!("{where_str}: leaked local path '{}'", m.as_str()));
                }
            }
        }
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                find_abs_path_leaks(item, &format!("{where_str}[{i}]"), out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if k == "computed" {
                    continue;
                }
                find_abs_path_leaks(v, &format!("{where_str}.{k}"), out);
            }
        }
        _ => {}
    }
}

fn parse_repo_roots(raw_roots: &[String]) -> (Option<PathBuf>, BTreeMap<String, PathBuf>) {
    let mut default_root: Option<PathBuf> = None;
    let mut named: BTreeMap<String, PathBuf> = BTreeMap::new();
    for entry in raw_roots {
        if let Some((name, path_s)) = entry.split_once('=') {
            if !Path::new(entry).exists() {
                let p = PathBuf::from(path_s.trim());
                let resolved = fs::canonicalize(&p).unwrap_or(p);
                named.insert(name.trim().to_string(), resolved);
                continue;
            }
        }
        let p = PathBuf::from(entry);
        let resolved = fs::canonicalize(&p).unwrap_or(p);
        if default_root.is_none() {
            default_root = Some(resolved.clone());
        }
        if let Some(name) = resolved.file_name().and_then(|s| s.to_str()) {
            named.entry(name.to_string()).or_insert_with(|| resolved.clone());
        }
    }
    (default_root, named)
}

fn extract_anchor(entry: &Value) -> (String, Option<String>) {
    static TAIL_LINE_RE: OnceLock<Regex> = OnceLock::new();
    let tail_re = TAIL_LINE_RE.get_or_init(|| Regex::new(r":\d+(?:(?:\.\.|-)\d+)?(?:#.*)?$").expect("re"));
    if let Some(obj) = entry.as_object() {
        let mut fref = obj
            .get("file")
            .or_else(|| obj.get("path"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if !fref.is_empty() && !tail_re.is_match(&fref) {
            if let Some(line_v) = obj.get("line") {
                let ls = match line_v {
                    Value::String(s) => s.trim().to_string(),
                    Value::Number(n) => n.to_string(),
                    _ => String::new(),
                };
                if !ls.is_empty() {
                    fref = format!("{fref}:{ls}");
                }
            }
        }
        let sym = obj
            .get("symbol")
            .or_else(|| obj.get("match"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        return (fref, sym);
    }
    (entry.as_str().unwrap_or("").trim().to_string(), None)
}

type ParsedAnchorSyntax = (String, Option<usize>, Option<usize>, Option<String>);

fn check_anchor_syntax(
    anchor_text: &str,
    require_line: bool,
) -> Result<ParsedAnchorSyntax, String> {
    static LOC_RE: OnceLock<Regex> = OnceLock::new();
    let loc_re = LOC_RE.get_or_init(|| {
        Regex::new(r"^(?P<path>[^:\s][^:]*?)(?::(?P<start>\d+)(?:(?:\.\.|-)(?P<end>\d+))?)?$").expect("re")
    });
    let cleaned = anchor_text.trim();
    if cleaned.is_empty() {
        return Err("empty anchor".to_string());
    }
    let (loc_part, frag) = match cleaned.split_once('#') {
        Some((l, f)) => {
            let ft = f.trim();
            if ft.is_empty() {
                return Err(format!("empty #symbol/match fragment in '{cleaned}'"));
            }
            (l, Some(ft.to_string()))
        }
        None => (cleaned, None),
    };
    let Some(caps) = loc_re.captures(loc_part.trim()) else {
        return Err(format!(
            "malformed anchor syntax '{cleaned}' (expected path:line[#symbol] or path:start..end)"
        ));
    };
    let rel_path = caps["path"].replace('\\', "/");
    let rel_path = rel_path.trim_start_matches("./").to_string();
    let start = caps.name("start").and_then(|m| m.as_str().parse::<usize>().ok());
    let end = caps
        .name("end")
        .and_then(|m| m.as_str().parse::<usize>().ok())
        .or(start);
    if require_line && start.is_none() {
        return Err(format!("anchor '{cleaned}' missing required :line span"));
    }
    Ok((rel_path, start, end, frag))
}

fn is_c_like_ext(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|s| s.to_str()).map(|s| s.to_ascii_lowercase()).as_deref(),
        Some("c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" | "rs" | "js" | "ts" | "go" | "java")
    )
}

fn strip_c_comments_preserve_lines(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        let nxt = bytes.get(i + 1).copied().unwrap_or(0);
        if ch == b'/' && nxt == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        if ch == b'/' && nxt == b'*' {
            out.push_str("  ");
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    out.push_str("  ");
                    i += 2;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
                i += 1;
            }
            continue;
        }
        if let Some(c) = source[i..].chars().next() {
            out.push(c);
            i += c.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn splice_continuations(window_text: &str) -> String {
    let mut out = String::with_capacity(window_text.len());
    let lines: Vec<&str> = window_text.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed_end = line.trim_end_matches([' ', '\t', '\r']);
        if let Some(without_bs) = trimmed_end.strip_suffix('\\') {
            out.push_str(without_bs);
            out.push(' ');
        } else {
            out.push_str(trimmed_end);
            if idx + 1 < lines.len() {
                out.push('\n');
            }
        }
    }
    out
}

fn verify_single_anchor(
    anchor_text: &str,
    default_root: Option<&Path>,
    named_roots: &BTreeMap<String, PathBuf>,
    preferred_repo: Option<&str>,
    symbol: Option<&str>,
    require_line: bool,
) -> Option<String> {
    let (rel_path, start, end, frag) = match check_anchor_syntax(anchor_text, require_line) {
        Ok(v) => v,
        Err(e) => return Some(e),
    };

    let mut candidates: Vec<PathBuf> = Vec::new();
    let push_unique = |list: &mut Vec<PathBuf>, p: PathBuf| {
        if !list.contains(&p) {
            list.push(p);
        }
    };

    // Priority 1: preferred_repo from node["repo"]
    if let Some(pref) = preferred_repo {
        if let Some(root) = named_roots.get(pref) {
            if let Some(rest) = rel_path.strip_prefix(&format!("{pref}/")) {
                push_unique(&mut candidates, root.join(rest));
            }
            push_unique(&mut candidates, root.join(&rel_path));
        }
    }
    // Priority 2: explicit repo prefix in path
    if let Some((first, rest)) = rel_path.split_once('/') {
        if let Some(root) = named_roots.get(first) {
            push_unique(&mut candidates, root.join(rest));
        }
    }
    // Priority 3: default root
    if let Some(def) = default_root {
        push_unique(&mut candidates, def.join(&rel_path));
    }
    // Priority 4: all other named roots
    for root in named_roots.values() {
        push_unique(&mut candidates, root.join(&rel_path));
    }

    let Some(target) = candidates.into_iter().find(|c| c.is_file()) else {
        return Some(format!("anchored file not found: '{rel_path}'"));
    };

    if let Some(st) = start {
        let content = match fs::read_to_string(&target) {
            Ok(s) => s,
            Err(e) => return Some(format!("failed reading '{rel_path}': {e}")),
        };
        let raw_lines: Vec<&str> = content.lines().collect();
        let en = end.unwrap_or(st);
        if st < 1 || st > raw_lines.len() || en < st || en > raw_lines.len() {
            return Some(format!(
                "anchor line out of range ({st}..{en} vs {} lines) in '{rel_path}'",
                raw_lines.len()
            ));
        }
        let lo = st.saturating_sub(4);
        let hi = (en + 3).min(raw_lines.len());
        let raw_win = raw_lines[lo..hi]
            .iter()
            .map(|l| l.trim())
            .collect::<Vec<_>>()
            .join("\n");

        let c_cleaned = if is_c_like_ext(&target) {
            Some(strip_c_comments_preserve_lines(&content))
        } else {
            None
        };
        let norm_win = {
            let src = c_cleaned.as_deref().unwrap_or(&content);
            let lines: Vec<&str> = src.lines().collect();
            let slice_hi = hi.min(lines.len());
            let slice_lo = lo.min(slice_hi);
            let joined = lines[slice_lo..slice_hi].join("\n");
            collapse_ws(&splice_continuations(&joined))
        };

        for tok in [frag.as_deref(), symbol].into_iter().flatten() {
            let needle = tok.trim();
            if needle.is_empty() {
                continue;
            }
            if !raw_win.contains(needle) {
                let needle_ws = collapse_ws(needle);
                if needle_ws.is_empty() || !norm_win.contains(&needle_ws) {
                    return Some(format!("symbol '{needle}' not found near {rel_path}:{st}..{en}"));
                }
            }
        }
    }
    None
}

fn verify_source_anchors(bundle: &mut Value, raw_roots: &[String]) -> (Vec<String>, usize) {
    let mut issues = Vec::new();
    let mut smt_drift = 0usize;
    let has_roots = !raw_roots.is_empty();
    let (default_root, named_roots) = if has_roots {
        parse_repo_roots(raw_roots)
    } else {
        (None, BTreeMap::new())
    };

    let mut node_repo: BTreeMap<String, String> = BTreeMap::new();
    if let Some(nodes) = bundle.get("nodes").and_then(|v| v.as_array()) {
        for n in nodes {
            if let (Some(id), Some(repo)) = (
                n.get("id").and_then(|v| v.as_str()),
                n.get("repo").and_then(|v| v.as_str()),
            ) {
                if !repo.trim().is_empty() {
                    node_repo.insert(id.to_string(), repo.trim().to_string());
                }
            }
        }
    }

    let mut model_repo: BTreeMap<String, String> = BTreeMap::new();
    if let Some(models) = bundle.get("tla_models").and_then(|v| v.as_array()) {
        for m in models {
            if let Some(mid) = m.get("id").and_then(|v| v.as_str()) {
                let pref = m
                    .get("repo")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| s.trim().to_string())
                    .or_else(|| {
                        m.get("nodes")
                            .and_then(|v| v.as_array())
                            .and_then(|arr| {
                                arr.iter()
                                    .filter_map(|x| x.as_str())
                                    .find_map(|nid| node_repo.get(nid).cloned())
                            })
                    });
                if let Some(r) = pref {
                    model_repo.insert(mid.to_string(), r);
                }
            }
        }
    }

    let validate = |fref: &str, sym: Option<&str>, pref: Option<&str>| -> Option<String> {
        if has_roots {
            verify_single_anchor(
                fref,
                default_root.as_deref(),
                &named_roots,
                pref,
                sym,
                true,
            )
        } else {
            check_anchor_syntax(fref, true).err()
        }
    };

    if let Some(nodes) = bundle.get_mut("nodes").and_then(|v| v.as_array_mut()) {
        for n in nodes {
            let nid = n.get("id").and_then(|v| v.as_str()).unwrap_or("<unnamed-node>").to_string();
            let pref = n
                .get("repo")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            if let Some(anchors) = n.get_mut("anchors").and_then(|v| v.as_array_mut()) {
                for a in anchors {
                    let (fref, sym) = extract_anchor(a);
                    if fref.is_empty() {
                        continue;
                    }
                    if let Some(err) = validate(&fref, sym.as_deref(), pref.as_deref()) {
                        if let Some(obj) = a.as_object_mut() {
                            obj.insert("status".into(), Value::String("drift".into()));
                        }
                        issues.push(format!(
                            "node '{nid}' anchor '{}': {err}",
                            sym.as_deref().unwrap_or(&fref)
                        ));
                    }
                }
            }
        }
    }

    if let Some(proofs) = bundle.get("smt_proofs").and_then(|v| v.as_array()) {
        for p in proofs {
            let pid = p.get("id").and_then(|v| v.as_str()).unwrap_or("<unnamed-smt>");
            let pref = p
                .get("repo")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().to_string())
                .or_else(|| {
                    p.get("nodes")
                        .and_then(|v| v.as_array())
                        .and_then(|arr| {
                            arr.iter()
                                .filter_map(|x| x.as_str())
                                .find_map(|nid| node_repo.get(nid).cloned())
                        })
                });
            if let Some(anchors) = p.get("anchors").and_then(|v| v.as_array()) {
                for raw_ref in anchors {
                    let (fref, sym) = extract_anchor(raw_ref);
                    if fref.is_empty() {
                        continue;
                    }
                    if let Some(err) = validate(&fref, sym.as_deref(), pref.as_deref()) {
                        smt_drift += 1;
                        issues.push(format!("SMT {pid}: {err}"));
                    }
                }
            }
        }
    }

    if let Some(models) = bundle.get_mut("tla_models").and_then(|v| v.as_array_mut()) {
        for m in models {
            let mid = m.get("id").and_then(|v| v.as_str()).unwrap_or("<unnamed>").to_string();
            let pref = model_repo.get(&mid).cloned();
            if let Some(aas) = m.get_mut("action_anchors").and_then(|v| v.as_array_mut()) {
                for aa in aas {
                    let (fref, sym) = extract_anchor(aa);
                    if fref.is_empty() {
                        continue;
                    }
                    if let Some(err) = validate(&fref, sym.as_deref(), pref.as_deref()) {
                        if let Some(obj) = aa.as_object_mut() {
                            obj.insert("status".into(), Value::String("drift".into()));
                        }
                        let act = aa.get("action").and_then(|v| v.as_str()).unwrap_or("?");
                        issues.push(format!("TLA+ {mid} action '{act}': {err}"));
                    }
                }
            }
        }
    }

    static FILE_REF_RE: OnceLock<Regex> = OnceLock::new();
    let file_ref_re = FILE_REF_RE
        .get_or_init(|| Regex::new(r"\.[A-Za-z0-9_]+(?::\d+(?:(?:\.\.|-)\d+)?)?(?:#.*)?$").expect("re"));

    if let Some(assumptions) = bundle.get_mut("assumptions").and_then(|v| v.as_array_mut()) {
        for a in assumptions {
            let st = a
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if st != "backed" {
                continue;
            }
            let pref = a
                .get("repo")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().to_string())
                .or_else(|| {
                    a.get("node_id")
                        .and_then(|v| v.as_str())
                        .and_then(|nid| node_repo.get(nid).cloned())
                })
                .or_else(|| {
                    a.get("model_id")
                        .and_then(|v| v.as_str())
                        .and_then(|mid| model_repo.get(mid).cloned())
                });
            let err = if let Some(ev_val) = a.get("evidence") {
                if ev_val.is_object() {
                    let (fref, sym) = extract_anchor(ev_val);
                    if fref.is_empty() {
                        Some("empty evidence anchor".to_string())
                    } else {
                        validate(&fref, sym.as_deref(), pref.as_deref())
                    }
                } else {
                    let ev = ev_val.as_str().unwrap_or("").trim();
                    let mut first_ref = if !ev.is_empty()
                        && (ev.contains(':') || ev.contains('/') || ev.contains('\\'))
                    {
                        ev.split(',').next().unwrap_or("").trim().to_string()
                    } else {
                        String::new()
                    };
                    if !first_ref.is_empty() && !first_ref.contains('#') {
                        first_ref = first_ref
                            .split_whitespace()
                            .next()
                            .unwrap_or("")
                            .to_string();
                    }
                    // Strip trailing punctuation `:`, `,`, `;` before parsing path:line.
                    while first_ref.ends_with([':', ',', ';']) {
                        first_ref.pop();
                    }
                    if !first_ref.is_empty() && file_ref_re.is_match(&first_ref) {
                        validate(&first_ref, None, pref.as_deref())
                    } else {
                        None
                    }
                }
            } else {
                None
            };
            if let Some(e) = err {
                let aid = a.get("id").and_then(|v| v.as_str()).unwrap_or("?").to_string();
                if let Some(obj) = a.as_object_mut() {
                    obj.insert("status".into(), Value::String("drift".into()));
                }
                issues.push(format!("assumption {aid}: {e}"));
            }
        }
    }

    (issues, smt_drift)
}

pub fn normalize_bundle(
    bundle: &mut Value,
    repo_roots: &[String],
    reject_abs_paths: bool,
    redact_prefixes: &[String],
) {
    if !redact_prefixes.is_empty() {
        redact_bundle_paths(bundle, redact_prefixes);
    }
    let Some(root_obj) = bundle.as_object_mut() else {
        return;
    };
    root_obj.entry("project").or_insert_with(|| json!("Unnamed Project"));
    root_obj.entry("generated_at").or_insert_with(|| json!(""));
    root_obj.entry("git_ref").or_insert_with(|| json!(""));
    root_obj.entry("summary_notes").or_insert_with(|| json!(""));
    for k in [
        "layers",
        "nodes",
        "edges",
        "dag_violations",
        "assumptions",
        "smt_proofs",
        "tla_models",
    ] {
        root_obj.entry(k).or_insert_with(|| json!([]));
    }

    let (anchor_verify_issues, smt_anchors_drift) = verify_source_anchors(bundle, repo_roots);
    let mut abs_path_leaks = Vec::new();
    if reject_abs_paths {
        find_abs_path_leaks(bundle, "$", &mut abs_path_leaks);
    }

    let mut traces: Vec<Value> = Vec::new();
    if let Some(models) = bundle.get_mut("tla_models").and_then(|v| v.as_array_mut()) {
        for model in models {
            let Some(m_obj) = model.as_object_mut() else {
                continue;
            };
            for k in [
                "mutations",
                "dead_actions",
                "invariants",
                "liveness",
                "nodes",
                "action_anchors",
                "reachability_witnesses",
            ] {
                m_obj.entry(k).or_insert_with(|| json!([]));
            }
            let has_steps = m_obj
                .get("trace_steps")
                .and_then(|v| v.as_array())
                .map(|a| !a.is_empty())
                .unwrap_or(false);
            if !has_steps {
                if let Some(raw) = m_obj.get("raw_tlc_output").and_then(|v| v.as_str()).map(str::to_string) {
                    let (viol, parsed) = parse_tlc_raw_trace(&raw);
                    if !parsed.is_empty() {
                        m_obj.insert("trace_steps".into(), Value::Array(parsed));
                        if let Some(v) = viol {
                            if m_obj
                                .get("violated_invariant")
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .is_empty()
                            {
                                m_obj.insert("violated_invariant".into(), Value::String(v));
                            }
                        }
                    }
                }
            }
            let mid = m_obj.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let status = m_obj.get("status").and_then(|v| v.as_str()).unwrap_or("FAIL").to_string();
            if let Some(steps) = m_obj.get("trace_steps").and_then(|v| v.as_array()).filter(|a| !a.is_empty()) {
                traces.push(json!({
                    "id": format!("{mid}::positive"),
                    "title": format!("{mid} ({status})"),
                    "kind": if status != "PASS" { "failure" } else { "trace" },
                    "model_id": mid,
                    "config": m_obj.get("spec").and_then(|v| v.as_str()).unwrap_or(""),
                    "toggle": "Positive run",
                    "violated_invariant": m_obj.get("violated_invariant").and_then(|v| v.as_str()).unwrap_or(""),
                    "steps": steps,
                }));
            }
            let liveness_props: BTreeSet<String> = m_obj
                .get("liveness")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            if let Some(muts) = m_obj.get_mut("mutations").and_then(|v| v.as_array_mut()) {
                for (idx, mut_v) in muts.iter_mut().enumerate() {
                    let Some(mu) = mut_v.as_object_mut() else {
                        continue;
                    };
                    let m_has_steps = mu
                        .get("trace_steps")
                        .and_then(|v| v.as_array())
                        .map(|a| !a.is_empty())
                        .unwrap_or(false);
                    if !m_has_steps {
                        if let Some(raw) = mu.get("raw_tlc_output").and_then(|v| v.as_str()).map(str::to_string) {
                            let (viol, parsed) = parse_tlc_raw_trace(&raw);
                            if !parsed.is_empty() {
                                mu.insert("trace_steps".into(), Value::Array(parsed));
                            }
                            if let Some(v) = viol {
                                if mu
                                    .get("actual_invariant")
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("")
                                    .is_empty()
                                {
                                    mu.insert("actual_invariant".into(), Value::String(v));
                                }
                            }
                        }
                    }
                    let exp_inv = mu.get("expected_invariant").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
                    let mut act_inv = mu.get("actual_invariant").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
                    if act_inv == "TemporalProperty" && liveness_props.contains(&exp_inv) {
                        act_inv = exp_inv.clone();
                        mu.insert("actual_invariant".into(), Value::String(exp_inv.clone()));
                    }
                    let has_trace = mu
                        .get("trace_steps")
                        .and_then(|v| v.as_array())
                        .map(|a| !a.is_empty())
                        .unwrap_or(false);
                    let inv_match = !exp_inv.is_empty() && !act_inv.is_empty() && exp_inv == act_inv;
                    let eff_killed = mu.get("killed") == Some(&Value::Bool(true)) && inv_match && has_trace;
                    mu.insert("_effective_killed".into(), Value::Bool(eff_killed));
                    mu.insert("_inv_match".into(), Value::Bool(inv_match));
                    mu.insert("_has_trace".into(), Value::Bool(has_trace));
                    if has_trace {
                        let cfg = mu.get("config").and_then(|v| v.as_str()).unwrap_or("Buggy.cfg");
                        traces.push(json!({
                            "id": format!("{mid}::mut::{idx}"),
                            "title": format!("{mid} / {cfg}"),
                            "kind": if eff_killed { "mutation_killed" } else { "mutation_survived" },
                            "model_id": mid,
                            "config": cfg,
                            "toggle": mu.get("toggle").and_then(|v| v.as_str()).unwrap_or(""),
                            "violated_invariant": if !act_inv.is_empty() { act_inv } else { exp_inv },
                            "plausibility_checked": mu.get("plausibility_checked").cloned().unwrap_or(Value::Null),
                            "steps": mu.get("trace_steps").cloned().unwrap_or_else(|| json!([])),
                        }));
                    }
                }
            }
        }
    }

    let empty_vec: Vec<Value> = Vec::new();
    let layers = bundle.get("layers").and_then(|v| v.as_array()).unwrap_or(&empty_vec);
    let nodes = bundle.get("nodes").and_then(|v| v.as_array()).unwrap_or(&empty_vec);
    let edges = bundle.get("edges").and_then(|v| v.as_array()).unwrap_or(&empty_vec);
    let dag_viols = bundle.get("dag_violations").and_then(|v| v.as_array()).unwrap_or(&empty_vec);
    let assumptions = bundle.get("assumptions").and_then(|v| v.as_array()).unwrap_or(&empty_vec);
    let smts = bundle.get("smt_proofs").and_then(|v| v.as_array()).unwrap_or(&empty_vec);
    let models = bundle.get("tla_models").and_then(|v| v.as_array()).unwrap_or(&empty_vec);

    let smt_total = smts.len();
    let smt_proved = smts.iter().filter(|p| p.get("status").and_then(|v| v.as_str()) == Some("PROVED")).count();
    let smt_vacuity = smts
        .iter()
        .filter(|p| {
            p.get("vacuity_checked") == Some(&Value::Bool(true))
                && !p.get("sat_witness").and_then(|v| v.as_str()).unwrap_or("").trim().is_empty()
        })
        .count();

    let tla_total = models.len();
    let tla_pass = models.iter().filter(|m| m.get("status").and_then(|v| v.as_str()) == Some("PASS")).count();
    let tla_distinct: u64 = models
        .iter()
        .map(|m| m.get("distinct_states").and_then(|v| v.as_u64()).unwrap_or(0))
        .sum();
    let dead_actions: usize = models
        .iter()
        .map(|m| m.get("dead_actions").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0))
        .sum();
    let mut_total: usize = models
        .iter()
        .map(|m| m.get("mutations").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0))
        .sum();
    let mut_killed: usize = models
        .iter()
        .flat_map(|m| m.get("mutations").and_then(|v| v.as_array()).map(|a| a.as_slice()).unwrap_or(&[]))
        .filter(|mu| mu.get("_effective_killed") == Some(&Value::Bool(true)))
        .count();

    let blind_spots = nodes.iter().filter(|n| n.get("status").and_then(|v| v.as_str()) == Some("partial")).count();
    let broken_nodes = nodes
        .iter()
        .filter(|n| n.get("status").and_then(|v| v.as_str()).unwrap_or("").eq_ignore_ascii_case("broken"))
        .count();

    let viol_pairs: BTreeSet<(String, String)> = dag_viols
        .iter()
        .filter_map(|v| {
            let f = v.get("from").and_then(|x| x.as_str())?;
            let t = v.get("to").and_then(|x| x.as_str())?;
            Some((f.to_string(), t.to_string()))
        })
        .collect();
    let unlisted_forbidden_edges = edges
        .iter()
        .filter(|e| {
            e.get("kind").and_then(|v| v.as_str()).unwrap_or("").eq_ignore_ascii_case("forbidden")
                && !viol_pairs.contains(&(
                    e.get("from").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    e.get("to").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                ))
        })
        .count();

    let is_anchor_bad = |a: &Value| {
        let st = a.get("status").and_then(|v| v.as_str());
        (st.is_some() && st != Some("ok")) || extract_anchor(a).0.is_empty()
    };
    let drift_anchors: usize = nodes
        .iter()
        .flat_map(|n| n.get("anchors").and_then(|v| v.as_array()).map(|a| a.as_slice()).unwrap_or(&[]))
        .filter(|a| is_anchor_bad(a))
        .count();
    let drift_nodes_only = nodes
        .iter()
        .filter(|n| {
            n.get("status").and_then(|v| v.as_str()) == Some("drift")
                && !n
                    .get("anchors")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().any(is_anchor_bad))
                    .unwrap_or(false)
        })
        .count();
    let action_anchors_total: usize = models
        .iter()
        .map(|m| m.get("action_anchors").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0))
        .sum();
    let action_anchors_drift: usize = models
        .iter()
        .flat_map(|m| m.get("action_anchors").and_then(|v| v.as_array()).map(|a| a.as_slice()).unwrap_or(&[]))
        .filter(|aa| {
            is_anchor_bad(aa)
                || aa.get("atomicity_note").and_then(|v| v.as_str()).unwrap_or("").trim().is_empty()
        })
        .count();
    let assumptions_total = assumptions.len();
    let assumptions_drift = assumptions
        .iter()
        .filter(|a| a.get("status").and_then(|v| v.as_str()).unwrap_or("").eq_ignore_ascii_case("drift"))
        .count();
    let assumptions_unbacked = assumptions
        .iter()
        .filter(|a| {
            let st = a.get("status").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
            let ev_empty = match a.get("evidence") {
                Some(Value::String(s)) => s.trim().is_empty(),
                Some(ev @ Value::Object(_)) => extract_anchor(ev).0.is_empty(),
                _ => true,
            };
            !matches!(st.as_str(), "backed" | "contract" | "ok" | "drift")
                || (st != "drift" && ev_empty)
        })
        .count();

    let layer_ids: BTreeSet<&str> = layers.iter().filter_map(|l| l.get("id").and_then(|v| v.as_str())).collect();
    let node_ids: BTreeSet<&str> = nodes.iter().filter_map(|n| n.get("id").and_then(|v| v.as_str())).collect();
    let smt_ids: BTreeSet<&str> = smts.iter().filter_map(|p| p.get("id").and_then(|v| v.as_str())).collect();
    let model_ids: BTreeSet<&str> = models.iter().filter_map(|m| m.get("id").and_then(|v| v.as_str())).collect();

    let mut fidelity_gaps: Vec<String> = Vec::new();
    fidelity_gaps.extend(anchor_verify_issues.iter().cloned());
    fidelity_gaps.extend(abs_path_leaks.iter().cloned());

    if smt_total == 0 && tla_total == 0 {
        fidelity_gaps.push("audit-bundle: empty audit (zero SMT proofs and zero TLA+ models)".into());
    }
    for p in smts {
        let pid = p.get("id").and_then(|v| v.as_str()).unwrap_or("<unnamed-smt>");
        if p.get("vacuity_checked") != Some(&Value::Bool(true))
            || p.get("sat_witness").and_then(|v| v.as_str()).unwrap_or("").trim().is_empty()
        {
            fidelity_gaps.push(format!("SMT {pid}: missing vacuity_checked=true or non-empty sat_witness"));
        }
        let has_anch = p
            .get("anchors")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().any(|x| !extract_anchor(x).0.is_empty()))
            .unwrap_or(false);
        if !has_anch {
            fidelity_gaps.push(format!("SMT {pid}: missing file:line source anchors"));
        }
    }
    for n in nodes {
        let nid = n.get("id").and_then(|v| v.as_str()).unwrap_or("<unnamed-node>");
        let lyr = n.get("layer").and_then(|v| v.as_str()).unwrap_or("");
        if !layer_ids.contains(lyr) {
            fidelity_gaps.push(format!("node '{nid}': references unknown layer '{lyr}'"));
        }
        for sid in n.get("smt_ids").and_then(|v| v.as_array()).map(|a| a.as_slice()).unwrap_or(&[]) {
            if let Some(s) = sid.as_str() {
                if !smt_ids.contains(s) {
                    fidelity_gaps.push(format!("node '{nid}': references unknown SMT '{s}'"));
                }
            }
        }
        for mid in n.get("tla_ids").and_then(|v| v.as_array()).map(|a| a.as_slice()).unwrap_or(&[]) {
            if let Some(s) = mid.as_str() {
                if !model_ids.contains(s) {
                    fidelity_gaps.push(format!("node '{nid}': references unknown TLA+ '{s}'"));
                }
            }
        }
        for a in n.get("anchors").and_then(|v| v.as_array()).map(|a| a.as_slice()).unwrap_or(&[]) {
            if extract_anchor(a).0.is_empty() {
                let sym = a.get("symbol").and_then(|v| v.as_str()).unwrap_or("?");
                fidelity_gaps.push(format!("node '{nid}': anchor '{sym}' missing file:line"));
            }
        }
        if n.get("status").and_then(|v| v.as_str()).unwrap_or("").eq_ignore_ascii_case("verified") {
            let n_smts: Vec<&str> = n
                .get("smt_ids")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                .unwrap_or_default();
            let n_tlas: Vec<&str> = n
                .get("tla_ids")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                .unwrap_or_default();
            let bound_smt = smts.iter().any(|p| {
                p.get("id").and_then(|v| v.as_str()).map(|id| n_smts.contains(&id)).unwrap_or(false)
                    || p.get("nodes")
                        .and_then(|v| v.as_array())
                        .map(|arr| arr.iter().any(|x| x.as_str() == Some(nid)))
                        .unwrap_or(false)
            });
            let bound_tla = models.iter().any(|m| {
                m.get("id").and_then(|v| v.as_str()).map(|id| n_tlas.contains(&id)).unwrap_or(false)
                    || m.get("nodes")
                        .and_then(|v| v.as_array())
                        .map(|arr| arr.iter().any(|x| x.as_str() == Some(nid)))
                        .unwrap_or(false)
            });
            if !bound_smt && !bound_tla {
                fidelity_gaps.push(format!(
                    "node '{nid}': marked verified with zero bound SMT or TLA+ proofs"
                ));
            }
        }
    }
    for e in edges {
        let f = e.get("from").and_then(|v| v.as_str()).unwrap_or("");
        let t = e.get("to").and_then(|v| v.as_str()).unwrap_or("");
        if !node_ids.contains(f) || !node_ids.contains(t) {
            fidelity_gaps.push(format!("edge '{f} -> {t}': references unknown node"));
        }
    }
    for a in assumptions {
        let aid = a.get("id").and_then(|v| v.as_str()).unwrap_or("?");
        if let Some(amid) = a.get("model_id").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            if !model_ids.contains(amid) {
                fidelity_gaps.push(format!("assumption {aid}: references unknown model_id '{amid}'"));
            }
        }
        let cat = a.get("category").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_lowercase();
        if HANDOFF_REQUIRED_CATEGORIES.contains(&cat.as_str())
            && a.get("handoff").and_then(|v| v.as_str()).unwrap_or("").trim().is_empty()
        {
            fidelity_gaps.push(format!(
                "assumption {aid}: missing lower-level verifier handoff for '{cat}' assumption"
            ));
        }
    }

    let (def_root, named_roots) = if !repo_roots.is_empty() {
        parse_repo_roots(repo_roots)
    } else {
        (None, BTreeMap::new())
    };
    for m in models {
        let mid = m.get("id").and_then(|v| v.as_str()).unwrap_or("<unnamed>");
        if m.get("distinct_states").and_then(|v| v.as_u64()).unwrap_or(0) <= 1 {
            fidelity_gaps.push(format!("{mid}: distinct_states <= 1 (trivial or unexplored state space)"));
        }
        if m.get("coverage_checked") != Some(&Value::Bool(true)) {
            fidelity_gaps.push(format!("{mid}: coverage_checked is not true (run TLC with -coverage 1)"));
        }
        let has_non_typeok = m
            .get("invariants")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter().any(|inv| {
                    let s = inv.as_str().unwrap_or("").trim();
                    !s.is_empty() && !s.eq_ignore_ascii_case("typeok")
                })
            })
            .unwrap_or(false);
        if !has_non_typeok {
            fidelity_gaps.push(format!(
                "{mid}: invariants must include at least one non-TypeOK boundary invariant"
            ));
        }
        if !assumptions.iter().any(|a| a.get("model_id").and_then(|v| v.as_str()) == Some(mid)) {
            fidelity_gaps.push(format!("{mid}: missing assumption ledger entries"));
        }
        let aas = m.get("action_anchors").and_then(|v| v.as_array()).map(|a| a.as_slice()).unwrap_or(&[]);
        if aas.is_empty() {
            fidelity_gaps.push(format!("{mid}: missing action_anchors source mapping"));
        } else {
            for aa in aas {
                if extract_anchor(aa).0.is_empty()
                    || aa.get("atomicity_note").and_then(|v| v.as_str()).unwrap_or("").trim().is_empty()
                {
                    let act = aa.get("action").and_then(|v| v.as_str()).unwrap_or("?");
                    fidelity_gaps.push(format!(
                        "{mid}: action_anchor '{act}' missing file:line or atomicity_note"
                    ));
                }
            }
        }
        let wits = m
            .get("reachability_witnesses")
            .and_then(|v| v.as_array())
            .map(|a| a.as_slice())
            .unwrap_or(&[]);
        if wits.is_empty() {
            fidelity_gaps.push(format!("{mid}: missing reachability_witnesses"));
        } else {
            for w in wits {
                if w.get("reachable") != Some(&Value::Bool(true)) {
                    let ms = w.get("milestone").and_then(|v| v.as_str()).unwrap_or("?");
                    fidelity_gaps.push(format!("{mid}: unreachable milestone '{ms}'"));
                }
            }
        }
        let muts = m.get("mutations").and_then(|v| v.as_array()).map(|a| a.as_slice()).unwrap_or(&[]);
        if muts.is_empty() {
            fidelity_gaps.push(format!("{mid}: missing paired _Buggy mutation"));
        } else {
            for mu in muts {
                let cfg = mu.get("config").and_then(|v| v.as_str()).unwrap_or("Buggy.cfg");
                if mu.get("_inv_match") != Some(&Value::Bool(true)) {
                    fidelity_gaps.push(format!(
                        "{mid} / {cfg}: expected_invariant '{}' != actual_invariant '{}'",
                        mu.get("expected_invariant").and_then(|v| v.as_str()).unwrap_or(""),
                        mu.get("actual_invariant").and_then(|v| v.as_str()).unwrap_or(""),
                    ));
                }
                if mu.get("_has_trace") != Some(&Value::Bool(true)) {
                    fidelity_gaps.push(format!(
                        "{mid} / {cfg}: missing counterexample trace (trace_steps or raw_tlc_output)"
                    ));
                }
                if mu.get("plausibility_checked") != Some(&Value::Bool(true)) {
                    fidelity_gaps.push(format!("{mid} / {cfg}: plausibility_checked is not true"));
                }
            }
        }
        if let Some(noop) = m.get("noop_buggy_cfgs").and_then(|v| v.as_array()) {
            for item in noop {
                if let Some(s) = item.as_str() {
                    fidelity_gaps.push(format!("{mid}: no-op _Buggy config '{s}'"));
                }
            }
        }
        if let Some(unused) = m.get("unused_actions").and_then(|v| v.as_array()) {
            for item in unused {
                if let Some(s) = item.as_str() {
                    fidelity_gaps.push(format!("{mid}: unreferenced TLA+ action '{s}'"));
                }
            }
        }
        if !repo_roots.is_empty() {
            if let Some(sp_raw) = m.get("spec").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                let sp = sp_raw.replace('\\', "/");
                let sp = sp.trim_start_matches("./");
                let mut cands = Vec::new();
                if let Some((first, rest)) = sp.split_once('/') {
                    if let Some(r) = named_roots.get(first) {
                        cands.push(r.join(rest));
                    }
                }
                if let Some(ref d) = def_root {
                    cands.push(d.join(sp));
                }
                for r in named_roots.values() {
                    cands.push(r.join(sp));
                }
                if let Some(spec_on_disk) = cands.into_iter().find(|c| c.is_file()) {
                    let reg: Vec<String> = muts
                        .iter()
                        .filter_map(|mu| mu.get("config").and_then(|v| v.as_str()).map(str::to_string))
                        .collect();
                    for ocfg in find_orphan_buggy_cfgs(&spec_on_disk, &reg) {
                        fidelity_gaps.push(format!(
                            "{mid}: unexecuted orphan _Buggy config on disk '{ocfg}'"
                        ));
                    }
                    if let Ok(spec_text) = fs::read_to_string(&spec_on_disk) {
                        let pos_cfg_text = fs::read_to_string(spec_on_disk.with_extension("cfg")).ok();
                        let mut mut_pairs = Vec::new();
                        if let Some(parent) = spec_on_disk.parent() {
                            for cfg_name in &reg {
                                let p1 = PathBuf::from(cfg_name);
                                let leaf = Path::new(&cfg_name.replace('\\', "/"))
                                    .file_name()
                                    .map(|s| s.to_string_lossy().into_owned())
                                    .unwrap_or_else(|| cfg_name.clone());
                                let p2 = parent.join(&leaf);
                                if p1.is_file() {
                                    if let Ok(t) = fs::read_to_string(&p1) {
                                        mut_pairs.push((leaf, t));
                                    }
                                } else if p2.is_file() {
                                    if let Ok(t) = fs::read_to_string(&p2) {
                                        mut_pairs.push((leaf, t));
                                    }
                                }
                            }
                        }
                        let disk_lint = lint_tla_spec(
                            &spec_on_disk,
                            &spec_text,
                            pos_cfg_text.as_deref(),
                            &mut_pairs,
                        );
                        let has_noop_json = m
                            .get("noop_buggy_cfgs")
                            .and_then(|v| v.as_array())
                            .map(|a| !a.is_empty())
                            .unwrap_or(false);
                        if !has_noop_json {
                            for ncfg in disk_lint.noop_buggy_cfgs {
                                fidelity_gaps.push(format!(
                                    "{mid}: no-op _Buggy config '{ncfg}' matches positive config"
                                ));
                            }
                        }
                        let has_unused_json = m
                            .get("unused_actions")
                            .and_then(|v| v.as_array())
                            .map(|a| !a.is_empty())
                            .unwrap_or(false);
                        if !has_unused_json {
                            for act in disk_lint.unused_actions {
                                fidelity_gaps.push(format!(
                                    "{mid}: unreferenced TLA+ action '{act}'"
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    let dag_total_violations = dag_viols.len() + unlisted_forbidden_edges;
    let drift_count = drift_nodes_only
        + drift_anchors
        + action_anchors_drift
        + assumptions_drift
        + smt_anchors_drift;
    let gate_passed = dag_total_violations == 0
        && broken_nodes == 0
        && smt_proved == smt_total
        && smt_vacuity == smt_total
        && tla_pass == tla_total
        && mut_killed == mut_total
        && dead_actions == 0
        && drift_count == 0
        && assumptions_unbacked == 0
        && fidelity_gaps.is_empty();

    let computed = json!({
        "gate_passed": gate_passed,
        "dag_violations": dag_total_violations,
        "broken_nodes": broken_nodes,
        "smt_total": smt_total,
        "smt_proved": smt_proved,
        "smt_vacuity": smt_vacuity,
        "tla_total": tla_total,
        "tla_pass": tla_pass,
        "tla_distinct_states": tla_distinct,
        "dead_actions": dead_actions,
        "mut_total": mut_total,
        "mut_killed": mut_killed,
        "blind_spots": blind_spots,
        "drift_count": drift_count,
        "assumptions_total": assumptions_total,
        "assumptions_unbacked": assumptions_unbacked,
        "action_anchors_total": action_anchors_total,
        "fidelity_gaps": fidelity_gaps.len(),
        "fidelity_gap_details": fidelity_gaps,
        "abs_path_leaks": abs_path_leaks.len(),
        "anchor_verify_issues": anchor_verify_issues.len(),
        "traces": traces,
    });
    if let Some(obj) = bundle.as_object_mut() {
        obj.insert("computed".into(), computed);
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn safe_json_for_script(val: &Value) -> String {
    serde_json::to_string(val)
        .unwrap_or_else(|_| "{}".to_string())
        .replace("</", "<\\/")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

const AUDIT_HTML_TEMPLATE: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Tri-Pillar Architecture Audit — __TITLE__</title>
<style>
:root{--bg:#0d1117;--panel:#161b22;--panel2:#1f2630;--border:#30363d;--text:#e6edf3;--muted:#8b949e;--green:#2ea043;--yellow:#d29922;--orange:#db6d28;--red:#f85149;--blue:#58a6ff;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;--sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font-family:var(--sans);font-size:14px;line-height:1.5}
header{padding:16px 24px;border-bottom:1px solid var(--border);background:var(--panel);display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px}
header h1{margin:0;font-size:18px}.meta{color:var(--muted);font-size:12px;font-family:var(--mono)}.wrap{max-width:1440px;margin:0 auto;padding:18px 24px 48px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin-bottom:16px}
.kpi{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:10px 14px}.kpi .label{color:var(--muted);font-size:12px}.kpi .val{font-size:20px;font-weight:700;font-family:var(--mono)}
.ok .val{color:var(--green)}.warn .val{color:var(--yellow)}.bad .val{color:var(--red)}
.tabs{display:flex;gap:8px;border-bottom:1px solid var(--border);margin-bottom:14px}.tab-btn{background:none;border:none;border-bottom:2px solid transparent;color:var(--muted);padding:10px 14px;cursor:pointer;font-weight:600}.tab-btn.active{color:var(--text);border-bottom-color:var(--blue)}
.panel{display:none}.panel.active{display:block}.layer{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px;margin-bottom:12px}
.nodes{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:8px}.card{background:var(--panel2);border:1px solid var(--border);border-left:4px solid var(--muted);border-radius:6px;padding:10px;cursor:pointer}
.card.verified{border-left-color:var(--green)}.card.partial{border-left-color:var(--yellow)}.card.drift{border-left-color:var(--orange)}.card.broken{border-left-color:var(--red)}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;font-family:var(--mono);border:1px solid var(--border)}
.b-ok{color:var(--green);border-color:var(--green)}.b-bad{color:var(--red);border-color:var(--red)}.b-warn{color:var(--yellow);border-color:var(--yellow)}.b-drift{color:var(--orange);border-color:var(--orange)}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--border);margin-bottom:16px}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);font-size:12.5px;vertical-align:top}th{background:var(--panel2);color:var(--muted);font-size:11px;text-transform:uppercase}
code{font-family:var(--mono);font-size:12px}.banner{padding:10px 14px;border-radius:6px;border:1px solid var(--border);background:var(--panel);margin-bottom:12px}.banner.err{border-color:var(--red);color:#ffb4ae}
</style>
</head>
<body>
<header><div><h1 id="hdr-title"></h1><div class="meta" id="hdr-meta"></div></div><div id="hdr-gate"></div></header>
<div class="wrap">
  <div id="note" class="banner" style="display:none"></div>
  <div class="kpis" id="kpis"></div>
  <div class="tabs">
    <button class="tab-btn active" data-t="arch">1. Architecture</button>
    <button class="tab-btn" data-t="traces">2. Traces</button>
    <button class="tab-btn" data-t="matrix">3. SMT &amp; TLC Matrix</button>
    <button class="tab-btn" data-t="fidelity">4. Fidelity &amp; Drift</button>
  </div>
  <section id="p-arch" class="panel active"><div id="arch"></div></section>
  <section id="p-traces" class="panel"><select id="tr-sel"></select> <button id="tr-prev">Prev</button> <button id="tr-next">Next</button><div id="tr-body"></div></section>
  <section id="p-matrix" class="panel"><div id="mx"></div></section>
  <section id="p-fidelity" class="panel"><div id="fid"></div></section>
</div>
<script>
const BUNDLE=__BUNDLE_JSON__;
const e=v=>String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const b=s=>{const u=String(s||"").toUpperCase();const cls=["VERIFIED","PASS","PROVED","OK","KILLED","BACKED","CONTRACT","REACHABLE"].includes(u)?"b-ok":["PARTIAL","WARN"].includes(u)?"b-warn":u==="DRIFT"?"b-drift":["BROKEN","FAIL","SURVIVED","MISSING","MISMATCH","NO TRACE","UNREACHABLE","UNBACKED"].includes(u)?"b-bad":"";return `<span class="badge ${cls}">${e(u||"EXEMPT")}</span>`;};
const c=BUNDLE.computed;
document.getElementById("hdr-title").textContent=`Tri-Pillar Audit — ${BUNDLE.project}`;
document.getElementById("hdr-meta").textContent=[BUNDLE.git_ref,BUNDLE.generated_at].filter(Boolean).join(" | ");
document.getElementById("hdr-gate").innerHTML=c.gate_passed?'<span class="badge b-ok">GATE PASSED</span>':'<span class="badge b-bad">ATTENTION REQUIRED</span>';
if(BUNDLE.summary_notes){const n=document.getElementById("note");n.style.display="block";n.textContent=BUNDLE.summary_notes;}
document.getElementById("kpis").innerHTML=[
["DAG Violations",c.dag_violations,c.dag_violations===0?"ok":"bad"],
["SMT Proved (Vacuity)",`${c.smt_proved}/${c.smt_total} (${c.smt_vacuity})`,c.smt_proved===c.smt_total&&c.smt_vacuity===c.smt_total?"ok":"bad"],
["TLA+ Models Passed",`${c.tla_pass}/${c.tla_total}`,c.tla_pass===c.tla_total?"ok":"bad"],
["Distinct States",c.tla_distinct_states.toLocaleString(),"ok"],
["Mutations Killed",`${c.mut_killed}/${c.mut_total}`,c.mut_killed===c.mut_total?"ok":"bad"],
["Unbacked Assumptions",`${c.assumptions_unbacked}/${c.assumptions_total}`,c.assumptions_unbacked===0?"ok":"bad"],
["Fidelity Gaps",c.fidelity_gaps,c.fidelity_gaps===0?"ok":"bad"],
["Dead Actions / Drift",`${c.dead_actions} / ${c.drift_count}`,c.dead_actions===0&&c.drift_count===0?"ok":"bad"],
["AbsPathLeaks",c.abs_path_leaks,c.abs_path_leaks===0?"ok":"bad"]
].map(([l,v,k])=>`<div class="kpi ${k}"><div class="label">${e(l)}</div><div class="val">${e(v)}</div></div>`).join("");
const layers=[...BUNDLE.layers].sort((x,y)=>(y.order??0)-(x.order??0));
document.getElementById("arch").innerHTML=layers.map(l=>{const ns=BUNDLE.nodes.filter(n=>n.layer===l.id);return `<div class="layer"><div class="meta">${e(l.name||l.id)} (${ns.length})</div><div class="nodes">${ns.map(n=>`<div class="card ${e(n.status||"")}"><strong>${e(n.label||n.id)}</strong><div class="meta">${e([n.repo,n.sublayer].filter(Boolean).join(" · "))}</div><div>${b(n.status)}</div></div>`).join("")}</div></div>`;}).join("");
document.getElementById("mx").innerHTML=`<h3>DAG Violations</h3>${BUNDLE.dag_violations.length?`<table><thead><tr><th>Rule</th><th>Edge</th><th>File</th><th>Detail</th></tr></thead><tbody>${BUNDLE.dag_violations.map(v=>`<tr><td><code>${e(v.rule)}</code></td><td><code>${e(v.from)} -&gt; ${e(v.to)}</code></td><td><code>${e(v.file)}</code></td><td>${e(v.detail)}</td></tr>`).join("")}</tbody></table>`:'<div class="banner">0 DAG violations.</div>'}<h3>SMT Proofs</h3><table><thead><tr><th>ID</th><th>Name</th><th>Status</th><th>Vacuity</th><th>Anchors</th></tr></thead><tbody>${BUNDLE.smt_proofs.map(p=>`<tr><td><code>${e(p.id)}</code></td><td>${e(p.name)}</td><td>${b(p.status)}</td><td>${b(p.vacuity_checked&&p.sat_witness?"OK":"MISSING")}</td><td>${(p.anchors||[]).map(a=>`<div><code>${e(a)}</code></div>`).join("")}</td></tr>`).join("")}</tbody></table><h3>TLA+ Models</h3><table><thead><tr><th>Model</th><th>Status</th><th>Distinct</th><th>Dead</th><th>Mutations</th></tr></thead><tbody>${BUNDLE.tla_models.map(m=>`<tr><td><strong>${e(m.id)}</strong></td><td>${b(m.status)}</td><td>${e(m.distinct_states)}</td><td>${e((m.dead_actions||[]).join(", ")||"0")}</td><td>${(m.mutations||[]).map(mu=>`<div><code>${e(mu.config)}</code> ${b(mu._effective_killed?"KILLED":"SURVIVED")}</div>`).join("")}</td></tr>`).join("")}</tbody></table>`;
const gaps=c.fidelity_gap_details||[];
document.getElementById("fid").innerHTML=(gaps.length?`<div class="banner err"><strong>${gaps.length} gap(s):</strong><ul>${gaps.map(g=>`<li><code>${e(g)}</code></li>`).join("")}</ul></div>`:'<div class="banner">0 fidelity/drift gaps.</div>')+`<h3>Assumptions</h3><table><thead><tr><th>ID</th><th>Model</th><th>Status</th><th>Evidence</th></tr></thead><tbody>${BUNDLE.assumptions.map(a=>`<tr><td><code>${e(a.id)}</code></td><td><code>${e(a.model_id||"-")}</code></td><td>${b(a.status)}</td><td><code>${e(a.evidence)}</code></td></tr>`).join("")}</tbody></table>`;
const trs=c.traces||[];let ti=0,si=0;const sel=document.getElementById("tr-sel");
const drawT=()=>{const t=trs[ti];if(!t||!t.steps.length){document.getElementById("tr-body").innerHTML='<div class="banner">No traces.</div>';return;}const s=t.steps[si];document.getElementById("tr-body").innerHTML=`<div class="banner"><strong>${e(t.title)}</strong> step #${e(s.step)}: ${e(s.action)}</div><table><thead><tr><th>Var</th><th>Value</th></tr></thead><tbody>${Object.entries(s.state||{}).map(([k,v])=>`<tr><td><code>${e(k)}</code></td><td><code>${e(v)}</code></td></tr>`).join("")}</tbody></table>`;};
if(trs.length){sel.innerHTML=trs.map((t,i)=>`<option value="${i}">${e(t.title)}</option>`).join("");sel.onchange=()=>{ti=+sel.value;si=0;drawT();};document.getElementById("tr-prev").onclick=()=>{if(si>0){si--;drawT();}};document.getElementById("tr-next").onclick=()=>{if(trs[ti]&&si<trs[ti].steps.length-1){si++;drawT();}};}
drawT();
document.querySelectorAll(".tab-btn").forEach(btn=>{btn.onclick=()=>{document.querySelectorAll(".tab-btn").forEach(x=>x.classList.remove("active"));document.querySelectorAll(".panel").forEach(x=>x.classList.remove("active"));btn.classList.add("active");document.getElementById("p-"+btn.dataset.t).classList.add("active");};});
</script>
</body>
</html>
"#;

pub fn render_audit_html(
    bundle: &mut Value,
    repo_roots: &[String],
    reject_abs_paths: bool,
    redact_prefixes: &[String],
) -> String {
    normalize_bundle(bundle, repo_roots, reject_abs_paths, redact_prefixes);
    let title = html_escape(
        bundle
            .get("project")
            .and_then(|v| v.as_str())
            .unwrap_or("Audit Report"),
    );
    let payload = safe_json_for_script(bundle);
    AUDIT_HTML_TEMPLATE
        .replace("__TITLE__", &title)
        .replace("__BUNDLE_JSON__", &payload)
        .replace("\r\n", "\n")
}

pub fn run_audit_report_cli(args: &[String]) -> i32 {
    let mut bundle_opt: Option<PathBuf> = None;
    let mut out_opt: Option<PathBuf> = None;
    let mut summary_opt: Option<PathBuf> = None;
    let mut repo_roots: Vec<String> = Vec::new();
    let mut redact_prefixes: Vec<String> = Vec::new();
    let mut reject_abs_paths = false;
    let mut allow_fail = false;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let res: Result<(), String> = match a {
            "--bundle" | "--input" => parse_flag_val(args, &mut i, a).map(|v| bundle_opt = Some(PathBuf::from(v))),
            "--out" | "--output" => parse_flag_val(args, &mut i, a).map(|v| out_opt = Some(PathBuf::from(v))),
            "--summary-json" => parse_flag_val(args, &mut i, a).map(|v| summary_opt = Some(PathBuf::from(v))),
            "--repo-root" => parse_flag_val(args, &mut i, a).map(|v| repo_roots.push(v)),
            "--redact-prefix" => parse_flag_val(args, &mut i, a).map(|v| redact_prefixes.push(v)),
            "--reject-abs-paths" => { reject_abs_paths = true; Ok(()) }
            "--allow-fail" => { allow_fail = true; Ok(()) }
            other => Err(format!("unknown flag for audit-report: {other}")),
        };
        if let Err(e) = res {
            eprintln!("ERROR: {e}");
            return 2;
        }
        i += 1;
    }

    let Some(bundle_path) = bundle_opt else {
        eprintln!("ERROR: --bundle is required");
        return 2;
    };
    let Some(out_path) = out_opt else {
        eprintln!("ERROR: --out is required");
        return 2;
    };
    let raw = match fs::read_to_string(&bundle_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ERROR: cannot read bundle '{}': {e}", bundle_path.display());
            return 2;
        }
    };
    let mut bundle: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: invalid JSON in '{}': {e}", bundle_path.display());
            return 2;
        }
    };

    let html = render_audit_html(&mut bundle, &repo_roots, reject_abs_paths, &redact_prefixes);
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    if let Err(e) = fs::write(&out_path, html) {
        eprintln!("ERROR: failed writing '{}': {e}", out_path.display());
        return 2;
    }

    let computed = bundle.get("computed").cloned().unwrap_or_else(|| json!({}));
    if let Some(sum_path) = summary_opt {
        if let Err(e) = write_json_lf(&sum_path, &computed) {
            eprintln!("ERROR: {e}");
            return 2;
        }
    }

    let gate_passed = computed.get("gate_passed").and_then(|v| v.as_bool()).unwrap_or(false);
    let gate_str = if gate_passed { "PASSED" } else { "ATTENTION" };
    println!(
        "Rendered {} | Gate={gate_str} | DAG violations={} | Broken nodes={} | SMT={}/{} (vacuity={}) | TLC={}/{} ({} distinct states) | Mutations killed={}/{} | Unbacked assumptions={}/{} | Fidelity gaps={} | AbsPathLeaks={} | Dead actions={} | Drift={} | Blind spots={}",
        out_path.display(),
        computed.get("dag_violations").and_then(|v| v.as_u64()).unwrap_or(0),
        computed.get("broken_nodes").and_then(|v| v.as_u64()).unwrap_or(0),
        computed.get("smt_proved").and_then(|v| v.as_u64()).unwrap_or(0),
        computed.get("smt_total").and_then(|v| v.as_u64()).unwrap_or(0),
        computed.get("smt_vacuity").and_then(|v| v.as_u64()).unwrap_or(0),
        computed.get("tla_pass").and_then(|v| v.as_u64()).unwrap_or(0),
        computed.get("tla_total").and_then(|v| v.as_u64()).unwrap_or(0),
        computed.get("tla_distinct_states").and_then(|v| v.as_u64()).unwrap_or(0),
        computed.get("mut_killed").and_then(|v| v.as_u64()).unwrap_or(0),
        computed.get("mut_total").and_then(|v| v.as_u64()).unwrap_or(0),
        computed.get("assumptions_unbacked").and_then(|v| v.as_u64()).unwrap_or(0),
        computed.get("assumptions_total").and_then(|v| v.as_u64()).unwrap_or(0),
        computed.get("fidelity_gaps").and_then(|v| v.as_u64()).unwrap_or(0),
        computed.get("abs_path_leaks").and_then(|v| v.as_u64()).unwrap_or(0),
        computed.get("dead_actions").and_then(|v| v.as_u64()).unwrap_or(0),
        computed.get("drift_count").and_then(|v| v.as_u64()).unwrap_or(0),
        computed.get("blind_spots").and_then(|v| v.as_u64()).unwrap_or(0),
    );
    if gate_passed || allow_fail { 0 } else { 2 }
}
