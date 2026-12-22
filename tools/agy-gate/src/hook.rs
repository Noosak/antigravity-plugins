use crate::triage::{self, TriageStamp};
use crate::types::ModelTier;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

const DEFAULT_STAMP_TTL_SECONDS: u64 = 1800;
const SESSION_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SCAN_DEPTH: usize = 4;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommitIntent {
    pub is_commit: bool,
    pub is_dynamic_exec: bool,
    pub has_no_verify: bool,
    pub has_amend_or_allow_empty: bool,
    pub has_all_flag: bool,
    pub explicit_dirs: Vec<String>,
    pub pathspecs: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HookPayload {
    #[serde(default)] hook_event_name: Option<String>,
    #[serde(default)] cwd: Option<String>,
    #[serde(default)] conversation_id: Option<String>,
    #[serde(default)] model_name: Option<String>,
    #[serde(default)] artifact_directory_path: Option<String>,
    #[serde(default)] termination_reason: Option<String>,
    #[serde(default)] continuation_active: Option<bool>,
    #[serde(default)] fully_idle: Option<bool>,
    #[serde(default)] error: Option<Value>,
    #[serde(default)] tool_call: Option<ToolCallPayload>,
}

#[derive(Debug, Default, Deserialize)]
struct ToolCallPayload { #[serde(default)] name: Option<String>, #[serde(default)] args: Option<Value> }

#[derive(Debug, Default, Serialize, Deserialize)]
struct SessionEditsState { #[serde(default)] repos: BTreeMap<String, SessionRepoEntry> }

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct SessionRepoEntry { edited_ts: f64, #[serde(default)] nudged_digest: String, #[serde(default)] raw_path: String }

pub fn run_cli(_args: &[String]) -> i32 {
    let mut raw = String::new();
    let _ = std::io::stdin().read_to_string(&mut raw);
    println!("{}", evaluate_hook_json(&raw));
    0
}

pub fn evaluate_hook_json(raw_stdin: &str) -> String {
    let tmp = std::env::temp_dir();
    evaluate_hook_json_with_options(raw_stdin, &triage::stamp_dir(), Some(&tmp), DEFAULT_STAMP_TTL_SECONDS)
}

pub fn evaluate_hook_json_with_options(
    raw_stdin: &str, stamp_dir: &Path, exempt_root: Option<&Path>, ttl_secs: u64,
) -> String {
    let trimmed = raw_stdin.trim();
    if trimmed.is_empty() { return "{}".to_string(); }
    let payload = match serde_json::from_str::<HookPayload>(trimmed) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("WARN: malformed hook payload JSON: {e}");
            let allow = trimmed.contains("hookEventName") && (trimmed.contains("\"PreToolUse\"") || trimmed.contains("\"Stop\""));
            return if allow { json!({ "decision": "allow" }).to_string() } else { "{}".to_string() };
        }
    };
    let tier = resolve_hook_model_tier(&payload, stamp_dir);
    match payload.hook_event_name.as_deref().unwrap_or("") {
        "PreToolUse" => handle_pre_tool_use(&payload, stamp_dir, exempt_root, ttl_secs, tier),
        "PostToolUse" => handle_post_tool_use(&payload, stamp_dir, exempt_root),
        "Stop" => handle_stop(&payload, stamp_dir, exempt_root, ttl_secs, tier),
        _ => "{}".to_string(),
    }
}

pub fn detect_git_commit_intent(cmd: &str) -> CommitIntent {
    let mut intent = CommitIntent::default();
    scan_commit_intent(cmd, 0, &mut intent);
    intent
}

fn scan_commit_intent(cmd: &str, depth: usize, out: &mut CommitIntent) {
    if depth > MAX_SCAN_DEPTH { out.is_dynamic_exec = true; return; }
    for seg in lex_shell(cmd, true) {
        let tokens = lex_shell(&seg, false);
        if let Some(idx) = advance_prefixes(&tokens, depth, out) {
            if tokens.get(idx).is_some_and(|t| cmd_base(t) == "git") { scan_git_commit(&tokens, idx + 1, out); }
        }
    }
}

fn is_win_close_quote(chars: &[char], q_idx: usize, esc: usize, path_sep: bool) -> bool {
    if !esc.is_multiple_of(2) { return false; }
    let is_sep = |c: char| matches!(c, ';' | '|' | '&' | '\n' | '\r' | ')' | '}');
    chars.get(q_idx + 1).copied().is_none_or(is_sep)
        || (path_sep && chars[q_idx + 1..].iter().copied().find(|c| !c.is_whitespace()).is_none_or(is_sep))
}

struct QuoteState {
    quote: Option<char>,
    esc: usize,
    psep: bool,
}

fn lex_shell(input: &str, segs: bool) -> Vec<String> {
    let chars: Vec<char> = input.chars().collect();
    let (mut out, mut buf, mut in_tok) = (Vec::new(), String::new(), false);
    let mut qs = QuoteState { quote: None, esc: 0, psep: false };
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if let Some(q) = qs.quote { i += step_quoted(&chars, i, q, segs, &mut buf, &mut qs); continue; }
        if segs && ch == '#' { while i < chars.len() && chars[i] != '\n' { i += 1; } continue; }
        if ch == '"' || ch == '\'' { qs.quote = Some(ch); in_tok = true; if segs { buf.push(ch); } }
        else if segs && matches!(ch, ';' | '|' | '&' | '\n' | '\r' | '(' | ')' | '{' | '}') {
            flush_lex(&mut buf, &mut out, segs, &mut in_tok);
            if matches!(ch, '&' | '|') && chars.get(i + 1) == Some(&ch) { i += 1; }
        } else if !segs && ch.is_whitespace() { flush_lex(&mut buf, &mut out, segs, &mut in_tok); }
        else { in_tok = true; buf.push(ch); }
        i += 1;
    }
    flush_lex(&mut buf, &mut out, segs, &mut in_tok);
    out
}

fn step_quoted(chars: &[char], i: usize, q: char, keep: bool, buf: &mut String, qs: &mut QuoteState) -> usize {
    let ch = chars[i];
    if q == '"' && ch == '\\' && chars.get(i + 1) == Some(&'"') {
        let close = is_win_close_quote(chars, i + 1, qs.esc, qs.psep);
        if keep { buf.push('\\'); buf.push('"'); } else { buf.push(if close { '\\' } else { '"' }); }
        if close { qs.quote = None; qs.esc = 0; qs.psep = false; } else { qs.esc += 1; }
        return 2;
    }
    if q == '\'' && ch == '\'' && chars.get(i + 1) == Some(&'\'') { if keep { buf.push('\''); } buf.push('\''); return 2; }
    if ch == '\\' { qs.psep = true; }
    if ch == q { if keep { buf.push(ch); } qs.quote = None; qs.esc = 0; qs.psep = false; } else { buf.push(ch); }
    1
}

fn flush_lex(buf: &mut String, out: &mut Vec<String>, segs: bool, in_tok: &mut bool) {
    if segs { let t = buf.trim(); if !t.is_empty() { out.push(t.to_string()); } buf.clear(); }
    else if *in_tok { out.push(std::mem::take(buf)); *in_tok = false; }
}

fn advance_prefixes(tokens: &[String], depth: usize, out: &mut CommitIntent) -> Option<usize> {
    let mut i = 0usize;
    while i < tokens.len() {
        let raw = tokens[i].trim_start_matches('&');
        if raw.is_empty() || is_env_assign(raw) { i += 1; continue; }
        if raw.starts_with('$') && tokens.get(i + 1).map(String::as_str) == Some("=") { i += 2; continue; }
        if let Some((_, rhs)) = raw.split_once('=').filter(|(l, _)| l.starts_with('$')) {
            if !rhs.is_empty() && cmd_base(rhs) == "git" { scan_git_commit(tokens, i + 1, out); return None; }
            i += 1; continue;
        }
        let base = cmd_base(raw);
        if matches!(base.as_str(), "invoke-expression" | "iex" | "eval") { out.is_dynamic_exec = true; return None; }
        match base.as_str() {
            "pwsh" | "powershell" | "cmd" | "bash" | "sh" | "zsh" => {
                skip_shell_wrapper(tokens, i + 1, &base, depth, out);
                return None;
            }
            "env" | "sudo" | "command" | "exec" | "wsl" => i = skip_cmd_wrapper(tokens, i + 1, &base, depth, out),
            "nohup" | "builtin" => i += 1,
            _ => return Some(i),
        }
    }
    None
}

fn skip_shell_wrapper(tokens: &[String], mut i: usize, base: &str, depth: usize, out: &mut CommitIntent) {
    let is_pwsh = matches!(base, "pwsh" | "powershell");
    while i < tokens.len() {
        let lo = tokens[i].to_ascii_lowercase();
        if is_pwsh && matches!(lo.as_str(), "-encodedcommand" | "-enc" | "-ec") {
            if tokens.get(i + 1).is_some_and(|p| !p.is_empty()) { out.is_dynamic_exec = true; }
            return;
        }
        if is_pwsh && lo == "-workingdirectory" {
            if let Some(d) = tokens.get(i + 1).filter(|d| is_lit_dir(d)) { out.explicit_dirs.push(d.clone()); }
            i += 2; continue;
        }
        let is_cmd = matches!(lo.as_str(), "-c" | "-command" | "-cmd" | "/c" | "/k")
            || (matches!(base, "bash" | "sh" | "zsh") && lo.starts_with('-') && !lo.starts_with("--") && lo.contains('c'));
        if is_cmd { if let Some(p) = join_payload(&tokens[i + 1..]) { scan_commit_intent(&p, depth + 1, out); } return; }
        let two = is_pwsh && matches!(lo.as_str(), "-executionpolicy" | "-ep" | "-inputformat" | "-outputformat" | "-windowstyle");
        if two { i += 2; } else if lo.starts_with('-') || (base == "cmd" && lo.starts_with('/')) { i += 1; } else { return; }
    }
}

fn try_take_wrapper_chdir(tokens: &[String], i: usize, base: &str, out: &mut CommitIntent) -> Option<usize> {
    let t = tokens[i].as_str();
    let (flag_eq, short_prefix, two_arg) = match base {
        "env" => (t.strip_prefix("--chdir="), t.strip_prefix("-C").filter(|v| !v.is_empty()), matches!(t, "-C" | "--chdir")),
        "wsl" => (t.strip_prefix("--cd="), None, t == "--cd"),
        "sudo" => (t.strip_prefix("--chdir="), t.strip_prefix("-D").filter(|v| !v.is_empty()), matches!(t, "-D" | "--chdir")),
        _ => return None,
    };
    if two_arg {
        if let Some(d) = tokens.get(i + 1).filter(|d| is_lit_dir(d)) { out.explicit_dirs.push(d.clone()); }
        return Some(i + 2);
    }
    let val = flag_eq.or(short_prefix)?;
    if is_lit_dir(val) { out.explicit_dirs.push(val.to_string()); }
    Some(i + 1)
}

fn skip_cmd_wrapper(tokens: &[String], mut i: usize, base: &str, depth: usize, out: &mut CommitIntent) -> usize {
    while i < tokens.len() {
        let t = tokens[i].as_str();
        if t == "--" || (base == "wsl" && matches!(t, "-e" | "--exec")) { return i + 1; }
        if let Some(next_i) = try_take_wrapper_chdir(tokens, i, base, out) { i = next_i; continue; }
        if base == "env" && matches!(t, "-S" | "--split-string") {
            if let Some(p) = tokens.get(i + 1) { scan_commit_intent(p, depth + 1, out); }
            i += 2; continue;
        }
        if base == "env" {
            if let Some(p) = t.strip_prefix("--split-string=") { scan_commit_intent(p, depth + 1, out); i += 1; continue; }
        }
        let two = match base { "env" => matches!(t, "-u" | "--unset"), "sudo" => matches!(t, "-u" | "-g" | "-C"), "exec" => t == "-a", "wsl" => matches!(t, "-d" | "--distribution" | "-u" | "--user"), _ => false };
        if two { i += 2; } else if t.starts_with('-') || (base == "env" && is_env_assign(t)) { i += 1; } else { break; }
    }
    i
}

fn join_payload(slice: &[String]) -> Option<String> {
    if slice.is_empty() { return None; }
    if slice.len() == 1 { return Some(slice[0].clone()); }
    Some(slice.iter().map(|t| if t.chars().any(char::is_whitespace) { format!("\"{}\"", t.replace('"', "\\\"")) } else { t.clone() }).collect::<Vec<_>>().join(" "))
}

fn scan_git_commit(tokens: &[String], mut i: usize, out: &mut CommitIntent) {
    let mut dirs = Vec::new();
    while i < tokens.len() {
        let t = tokens[i].as_str();
        if matches!(t, "--help" | "-h" | "--version" | "-v") { return; }
        if t == "-C" || t == "--work-tree" {
            if let Some(v) = tokens.get(i + 1).filter(|v| is_lit_dir(v)) { dirs.push(v.clone()); }
            i += 2;
        } else if let Some(v) = t.strip_prefix("-C").filter(|v| !v.is_empty()).or_else(|| t.strip_prefix("--work-tree=")) {
            if is_lit_dir(v) { dirs.push(v.to_string()); }
            i += 1;
        } else if matches!(t, "-c" | "--git-dir" | "--exec-path" | "--namespace" | "--super-prefix" | "--config-env" | "--attr-source") {
            i += 2;
        } else if t.starts_with('-') { i += 1; } else { break; }
    }
    if tokens.get(i).map(String::as_str) != Some("commit") { return; }
    let mut flags = CommitScanFlags::default();
    let mut pathspecs = Vec::new();
    i += 1;
    let mut after_dd = false;
    while i < tokens.len() {
        let t = tokens[i].as_str();
        if after_dd {
            if !t.is_empty() { pathspecs.push(t.to_string()); }
            i += 1;
            continue;
        }
        if t == "--" { after_dd = true; i += 1; continue; }
        if matches!(t, "--help" | "-h" | "--version") { return; }
        i = step_commit_arg(t, i, &mut flags, &mut pathspecs);
    }
    out.is_commit = true;
    out.has_no_verify |= flags.no_verify;
    out.has_amend_or_allow_empty |= flags.amend;
    out.has_all_flag |= flags.all_flag;
    out.explicit_dirs.extend(dirs);
    out.pathspecs.extend(pathspecs);
}

#[derive(Default)]
struct CommitScanFlags {
    no_verify: bool,
    amend: bool,
    all_flag: bool,
}

fn step_commit_arg(t: &str, i: usize, flags: &mut CommitScanFlags, pathspecs: &mut Vec<String>) -> usize {
    if t == "--pathspec-from-file" { flags.all_flag = true; return i + 2; }
    if t.starts_with("--pathspec-from-file=") { flags.all_flag = true; return i + 1; }
    if t == "--no-verify" || short_has_flag(t, 'n') { flags.no_verify = true; }
    if t == "--all" || t == "--include" || short_has_flag(t, 'a') || short_has_flag(t, 'i') { flags.all_flag = true; }
    if matches!(t, "--amend" | "--allow-empty") { flags.amend = true; }
    if is_commit_two_arg_flag(t) || short_ends_with_value_flag(t) { return i + 2; }
    if !t.starts_with('-') && !t.is_empty() { pathspecs.push(t.to_string()); }
    i + 1
}

fn is_commit_two_arg_flag(t: &str) -> bool {
    matches!(
        t,
        "-m" | "--message"
            | "-F" | "--file"
            | "-C" | "--reuse-message"
            | "-c" | "--reedit-message"
            | "--fixup"
            | "--squash"
            | "--author"
            | "--date"
            | "-t" | "--template"
            | "--cleanup"
            | "--trailer"
    )
}

fn short_has_flag(tok: &str, target: char) -> bool {
    let Some(flags) = tok.strip_prefix('-').filter(|s| !s.is_empty() && !s.starts_with('-')) else { return false; };
    for ch in flags.chars() {
        if ch == target {
            return true;
        } else if matches!(ch, 'm' | 'F' | 'C' | 'c' | 't' | 'S' | 'u') {
            return false;
        }
    }
    false
}

fn short_ends_with_value_flag(tok: &str) -> bool {
    let Some(flags) = tok.strip_prefix('-').filter(|s| !s.is_empty() && !s.starts_with('-')) else { return false; };
    let chars: Vec<char> = flags.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if matches!(ch, 'm' | 'F' | 'C' | 'c' | 't') {
            return idx + 1 == chars.len();
        }
    }
    false
}

fn is_lit_dir(t: &str) -> bool { !t.is_empty() && !t.contains(['$', '%', '`']) && !t.starts_with('~') }
fn is_env_assign(t: &str) -> bool {
    t.split_once('=').is_some_and(|(k, _)| k.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
}
fn cmd_base(raw: &str) -> String {
    let lo = raw.rsplit(['/', '\\']).next().unwrap_or(raw).to_ascii_lowercase();
    lo.strip_suffix(".exe").unwrap_or(&lo).to_string()
}
fn tier_flag(t: ModelTier) -> &'static str { match t { ModelTier::Lite => "lite", ModelTier::Standard => "standard", ModelTier::Deep => "deep" } }
fn last_model_path(dir: &Path, conv: Option<&str>) -> PathBuf {
    match conv.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => dir.join(format!("last_model_{}.json", &triage::sha256_hex(id.as_bytes())[..24])),
        None => dir.join("last_model.json"),
    }
}
fn resolve_hook_model_tier(payload: &HookPayload, stamp_dir: &Path) -> ModelTier {
    let path = last_model_path(stamp_dir, payload.conversation_id.as_deref());
    let model = if let Some(m) = payload.model_name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let rec = triage::LastModelRecord { model_name: m.to_string(), ts: triage::now_epoch_secs() };
        if let Err(e) = triage::write_atomic_json(&path, &rec) { eprintln!("WARN: {}: {e}", path.display()); }
        Some(m.to_string())
    } else {
        fs::read_to_string(&path).ok().and_then(|r| serde_json::from_str::<triage::LastModelRecord>(&r).ok())
            .map(|r| r.model_name.trim().to_string()).filter(|s| !s.is_empty()).or_else(|| triage::read_last_model_name(stamp_dir))
    };
    ModelTier::from_model_name(model.as_deref(), None)
}
fn is_under_dir(path: &Path, base: &Path) -> bool {
    let (p, b) = (triage::normalize_repo_key(path), triage::normalize_repo_key(base));
    p == b || p.starts_with(&if b.ends_with('/') { b } else { format!("{b}/") })
}
fn sess_path(conv: &str, dir: &Path) -> PathBuf {
    dir.join(format!("session_edits_{}.json", &triage::sha256_hex((if conv.is_empty() { "default" } else { conv }).as_bytes())[..24]))
}
fn load_sess(path: &Path) -> SessionEditsState {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return SessionEditsState::default(),
        Err(e) => {
            eprintln!("WARN: failed reading session edits '{}': {e}", path.display());
            return SessionEditsState::default();
        }
    };
    serde_json::from_str(&raw).unwrap_or_else(|e| {
        eprintln!("WARN: corrupt session edits file '{}': {e}", path.display());
        SessionEditsState::default()
    })
}
fn load_stamp(path: &Path) -> Option<TriageStamp> { serde_json::from_str(&fs::read_to_string(path).ok()?).ok() }
fn has_err(v: Option<&Value>) -> bool { !matches!(v, None | Some(Value::Null) | Some(Value::Bool(false))) && v != Some(&Value::String(String::new())) }
fn deny(reason: &str) -> String { json!({ "decision": "deny", "reason": reason }).to_string() }
fn deny_repo(repo: &Path, tier: &str, reason: &str) -> String { deny(&format!("Run agy-gate triage --repo \"{}\" --tier {tier} before committing: {reason}", repo.display())) }

fn acquire_session_lock(sp: &Path) -> Option<crate::plugin_maint::LockFileGuard> {
    let lock_path = sp.with_extension("lock");
    if let Some(parent) = lock_path.parent() {
        if let Err(e) = fs::create_dir_all(parent) {
            eprintln!("WARN: failed creating session lock dir '{}': {e}", parent.display());
        }
    }
    match crate::plugin_maint::acquire_file_lock(&lock_path, SESSION_LOCK_TIMEOUT) {
        Ok(g) => Some(g),
        Err(e) => {
            eprintln!("WARN: failed acquiring session lock '{}': {e}", lock_path.display());
            None
        }
    }
}

fn handle_post_tool_use(payload: &HookPayload, stamp_dir: &Path, exempt: Option<&Path>) -> String {
    let Some(ref tc) = payload.tool_call else { return "{}".to_string(); };
    if !matches!(tc.name.as_deref(), Some("edit_file" | "write_file")) || has_err(payload.error.as_ref()) { return "{}".to_string(); }
    let target = tc.args.as_ref().and_then(|a| a.get("Path").or_else(|| a.get("path"))).and_then(Value::as_str).unwrap_or("");
    let tp = Path::new(target);
    if target.is_empty() || payload.artifact_directory_path.as_deref().is_some_and(|a| !a.is_empty() && is_under_dir(tp, Path::new(a))) { return "{}".to_string(); }
    let Some(top) = tp.parent().filter(|p| p.exists()).and_then(triage::git_toplevel) else { return "{}".to_string(); };
    if exempt.is_some_and(|ex| is_under_dir(&top, ex)) { return "{}".to_string(); }
    let sp = sess_path(payload.conversation_id.as_deref().unwrap_or("default"), stamp_dir);
    let _lock = acquire_session_lock(&sp);
    let mut state = load_sess(&sp);
    let key = triage::normalize_repo_key(&top);
    let nudged_digest = state.repos.get(&key).map(|e| e.nudged_digest.clone()).unwrap_or_default();
    state.repos.insert(key, SessionRepoEntry { edited_ts: triage::now_epoch_secs(), nudged_digest, raw_path: top.to_string_lossy().into_owned() });
    if let Err(e) = triage::write_atomic_json(&sp, &state) {
        eprintln!("WARN: failed writing session state '{}': {e}", sp.display());
    }
    "{}".to_string()
}

struct StopCtx<'a> {
    stamp_dir: &'a Path,
    exempt: Option<&'a Path>,
    cfg_dir: &'a Path,
    triage_cfg: &'a crate::types::TriageConfig,
    now: f64,
    ttl: u64,
    tier_arg: &'a str,
}

fn handle_stop(payload: &HookPayload, stamp_dir: &Path, exempt: Option<&Path>, ttl: u64, tier: ModelTier) -> String {
    let skip = payload.continuation_active.unwrap_or(false) || payload.fully_idle == Some(false) || payload.termination_reason.as_deref().is_some_and(|r| r != "NO_TOOL_CALL");
    if skip { return json!({ "decision": "allow" }).to_string(); }
    let sp = sess_path(payload.conversation_id.as_deref().unwrap_or("default"), stamp_dir);
    let snapshot = {
        let _lock = acquire_session_lock(&sp);
        load_sess(&sp)
    };
    if snapshot.repos.is_empty() { return json!({ "decision": "allow" }).to_string(); }
    let (cfg_dir, now, tier_arg) = (triage::resolve_default_config_dir(), triage::now_epoch_secs(), tier_flag(tier));
    let triage_cfg = triage::load_triage_config(&cfg_dir);
    let sctx = StopCtx { stamp_dir, exempt, cfg_dir: &cfg_dir, triage_cfg: &triage_cfg, now, ttl, tier_arg };
    let (mut results, mut nudge) = (BTreeMap::new(), None);
    for (k, mut e) in snapshot.repos {
        let orig_ts = e.edited_ts;
        let keep = eval_stop_entry(&mut e, &sctx, &mut nudge);
        results.insert(k, (orig_ts, keep, e));
    }
    {
        let _lock = acquire_session_lock(&sp);
        let mut latest = load_sess(&sp);
        for (k, (orig_ts, keep, updated)) in results {
            let matches_snapshot = latest.repos.get(&k).is_some_and(|cur| cur.edited_ts == orig_ts);
            if !matches_snapshot { continue; }
            if keep { latest.repos.insert(k, updated); } else { latest.repos.remove(&k); }
        }
        if let Err(e) = triage::write_atomic_json(&sp, &latest) {
            eprintln!("WARN: failed writing session state '{}': {e}", sp.display());
        }
    }
    nudge.map_or_else(|| json!({ "decision": "allow" }).to_string(), |r| json!({ "decision": "continue", "reason": r }).to_string())
}

fn eval_stop_entry(e: &mut SessionRepoEntry, sctx: &StopCtx<'_>, nudge: &mut Option<String>) -> bool {
    let StopCtx { stamp_dir, exempt, cfg_dir, triage_cfg, now, ttl, tier_arg } = *sctx;
    let (age, repo) = (now - e.edited_ts, PathBuf::from(&e.raw_path));
    if age < 0.0 || age > ttl as f64 || !repo.is_dir() || exempt.is_some_and(|x| is_under_dir(&repo, x)) || !triage::git_is_dirty(&repo) { return false; }
    let Ok(digest) = triage::compute_staging_invariant_digest(&repo) else { return true; };
    if digest.is_empty() { return false; }
    let head = triage::git_head_sha(&repo);
    let ok = load_stamp(&triage::stamp_path_for(&repo, stamp_dir)).is_some_and(|st| triage::is_stamp_valid(&st, &head, &digest, now, ttl).is_ok() && st.unresolved_appeasements == 0);
    if ok { e.nudged_digest = digest; return true; }
    let args = triage::TriageArgs { repo: repo.clone(), base: None, all_files: false, query: None, json: false, audit_pack: false, shard: None, tier: Some(tier_arg.to_string()), config_dir: Some(cfg_dir.to_path_buf()), fail_on_triggers: false, no_stamp: true };
    if triage::analyze_repo(&args, cfg_dir, triage_cfg).is_ok_and(|r| r.findings.is_empty()) { e.nudged_digest = digest; return true; }
    if nudge.is_none() && e.nudged_digest != digest {
        e.nudged_digest = digest;
        *nudge = Some(format!("Uncommitted edits in {} have no fresh agy-gate triage stamp. Run: agy-gate triage --repo \"{}\" --tier {tier_arg} before finishing.", repo.display(), repo.display()));
    }
    true
}

fn handle_pre_tool_use(payload: &HookPayload, stamp_dir: &Path, exempt: Option<&Path>, ttl: u64, tier: ModelTier) -> String {
    let Some(ref tc) = payload.tool_call else { return json!({ "decision": "allow" }).to_string(); };
    if tc.name.as_deref() != Some("run_command") { return json!({ "decision": "allow" }).to_string(); }
    let cmd = tc.args.as_ref().and_then(|a| a.get("CommandLine").or_else(|| a.get("commandLine"))).and_then(Value::as_str).unwrap_or("");
    let intent = detect_git_commit_intent(cmd);
    if !intent.is_commit && !intent.is_dynamic_exec { return json!({ "decision": "allow" }).to_string(); }
    if intent.is_dynamic_exec { return deny("dynamic eval/encoded execution blocked by PreToolUse"); }
    if intent.has_no_verify { return deny("git commit --no-verify/-n is forbidden by PreToolUse gate"); }
    let (cwd, conv) = (payload.cwd.as_deref().unwrap_or(""), payload.conversation_id.as_deref().unwrap_or("default"));
    let (candidates, saw_exempt, cwd_is_git) = gather_candidates(cwd, conv, &intent.explicit_dirs, stamp_dir, exempt);
    let single_scoped = !intent.has_all_flag && !intent.pathspecs.is_empty() && candidates.len() == 1;
    let (tier_arg, now, mut dirty) = (tier_flag(tier), triage::now_epoch_secs(), 0usize);
    for repo in candidates {
        let digest = match triage::compute_staging_invariant_digest(&repo) { Ok(d) => d, Err(e) => return deny_repo(&repo, tier_arg, &format!("digest error: {e}")) };
        if digest.is_empty() { continue; }
        dirty += 1;
        let head = triage::git_head_sha(&repo);
        let Some(stamp) = load_stamp(&triage::stamp_path_for(&repo, stamp_dir)) else { return deny_repo(&repo, tier_arg, "missing triage stamp"); };
        let scoped = single_scoped.then(|| resolve_commit_pathspecs(&repo, cwd, &intent.pathspecs)).flatten();
        let valid_res = validate_repo_stamp(&stamp, &head, &repo, &digest, scoped.as_deref(), now, ttl);
        if let Err(r) = valid_res { return deny_repo(&repo, tier_arg, &r); }
        if stamp.unresolved_appeasements > 0 { return deny_repo(&repo, tier_arg, &format!("{} unresolved appeasement(s); fix root cause or add explicit .agy.toml [policy] allow_appeasements waiver", stamp.unresolved_appeasements)); }
    }
    if dirty == 0 && !cwd_is_git && intent.explicit_dirs.is_empty() && !saw_exempt && !intent.has_amend_or_allow_empty {
        return deny(&format!("Run agy-gate triage --repo \"<repo>\" --tier {tier_arg} before committing: unable to resolve Git repository from cwd '{cwd}'"));
    }
    json!({ "decision": "allow" }).to_string()
}

fn validate_repo_stamp(
    stamp: &TriageStamp, head: &str, repo: &Path, digest: &str, scoped: Option<&[String]>, now: f64, ttl: u64,
) -> Result<(), String> {
    if let Some(paths) = scoped {
        triage::is_path_scoped_stamp_valid(stamp, head, repo, paths, now, ttl)
    } else {
        triage::is_stamp_valid(stamp, head, digest, now, ttl)
    }
}

fn resolve_commit_pathspecs(repo: &Path, cwd: &str, raw_specs: &[String]) -> Option<Vec<String>> {
    let cwd_rel = if !cwd.is_empty() && is_under_dir(Path::new(cwd), repo) {
        let cwd_c = triage::clean_canonical_path(Path::new(cwd));
        let repo_c = triage::clean_canonical_path(repo);
        cwd_c.strip_prefix(&repo_c).ok().map(Path::to_path_buf)
    } else {
        None
    };
    let mut out = Vec::with_capacity(raw_specs.len());
    for raw in raw_specs {
        if raw.contains(['$', '%', '`']) || raw.starts_with('~') { return None; }
        let norm_raw = triage::normalize_slash(raw);
        let joined = if Path::new(raw).is_absolute() {
            let p = Path::new(raw);
            if !is_under_dir(p, repo) { return None; }
            let pc = triage::clean_canonical_path(p);
            let rc = triage::clean_canonical_path(repo);
            pc.strip_prefix(&rc).ok()?.to_path_buf()
        } else if let Some(ref base) = cwd_rel {
            base.join(&norm_raw)
        } else {
            PathBuf::from(&norm_raw)
        };
        let cleaned = normalize_repo_rel(&joined)?;
        out.push(cleaned);
    }
    (!out.is_empty()).then_some(out)
}

fn normalize_repo_rel(path: &Path) -> Option<String> {
    let mut segs: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => { segs.pop()?; }
            Component::Normal(s) => segs.push(s.to_string_lossy().into_owned()),
            Component::Prefix(_) | Component::RootDir => return None,
        }
    }
    (!segs.is_empty()).then(|| segs.join("/"))
}

fn gather_candidates(cwd: &str, conv: &str, explicit: &[String], stamp_dir: &Path, exempt: Option<&Path>) -> (Vec<PathBuf>, bool, bool) {
    let base = (!cwd.is_empty()).then(|| Path::new(cwd));
    let mut raw: Vec<PathBuf> = explicit.iter().map(|d| { let p = Path::new(d); if p.is_absolute() { p.to_path_buf() } else { base.map_or_else(|| p.to_path_buf(), |b| b.join(p)) } }).collect();
    raw.extend(load_sess(&sess_path(conv, stamp_dir)).repos.into_values().map(|e| PathBuf::from(e.raw_path)));
    let mut cwd_is_git = false;
    if let Some(b) = base {
        if let Some(top) = triage::git_toplevel(b) { cwd_is_git = true; raw.push(top); }
        raw.extend(triage::find_child_git_repos(b, 2));
    }
    let (mut seen, mut repos, mut saw_exempt) = (BTreeSet::new(), Vec::new(), false);
    for p in raw {
        let Some(top) = triage::git_toplevel(&p) else { continue; };
        if exempt.is_some_and(|ex| is_under_dir(&top, ex)) { saw_exempt = true; continue; }
        if seen.insert(triage::normalize_repo_key(&top)) { repos.push(top); }
    }
    (repos, saw_exempt, cwd_is_git)
}
