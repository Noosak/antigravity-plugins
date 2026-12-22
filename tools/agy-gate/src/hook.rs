use crate::cst;
use crate::triage::{
    self, TriageStamp,
};
use crate::types::ModelTier;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

const DEFAULT_STAMP_TTL_SECONDS: u64 = 1800;
const MAX_WRAPPER_DEPTH: usize = 6;

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HookPayload {
    #[serde(default)]
    hook_event_name: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    conversation_id: Option<String>,
    #[serde(default)]
    model_name: Option<String>,
    #[serde(default)]
    artifact_directory_path: Option<String>,
    #[serde(default)]
    termination_reason: Option<String>,
    #[serde(default)]
    continuation_active: Option<bool>,
    #[serde(default)]
    fully_idle: Option<bool>,
    #[serde(default)]
    error: Option<Value>,
    #[serde(default)]
    tool_call: Option<ToolCallPayload>,
}

#[derive(Debug, Default, Deserialize)]
struct ToolCallPayload {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    args: Option<Value>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct SessionEditsState {
    #[serde(default)]
    repos: BTreeMap<String, SessionRepoEntry>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct SessionRepoEntry {
    edited_ts: f64,
    #[serde(default)]
    nudged_digest: String,
    #[serde(default)]
    raw_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitCommitInvocation {
    pub c_dirs: Vec<String>,
    pub work_tree: Option<String>,
    pub git_dir: Option<String>,
    pub has_dynamic_var: bool,
    pub has_amend: bool,
    pub has_allow_empty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCommitPlan {
    pub saw_real_commit: bool,
    pub saw_dynamic_var: bool,
    pub has_amend: bool,
    pub has_allow_empty: bool,
    pub targets: Vec<TargetSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetSpec {
    Path(PathBuf),
    GitDir {
        git_dir: PathBuf,
        work_tree: Option<PathBuf>,
    },
}

pub fn run_cli(_args: &[String]) -> i32 {
    let mut raw = String::new();
    let _ = std::io::stdin().read_to_string(&mut raw);
    let out = evaluate_hook_json(&raw);
    println!("{out}");
    0
}

fn tier_flag_value(tier: ModelTier) -> &'static str {
    match tier {
        ModelTier::Lite => "lite",
        ModelTier::Standard => "standard",
        ModelTier::Deep => "deep",
    }
}

pub fn evaluate_hook_json(raw_stdin: &str) -> String {
    let tmp = std::env::temp_dir();
    evaluate_hook_json_with_options(
        raw_stdin,
        &triage::stamp_dir(),
        Some(&tmp),
        DEFAULT_STAMP_TTL_SECONDS,
    )
}

pub fn evaluate_hook_json_with_options(
    raw_stdin: &str,
    stamp_dir: &Path,
    exempt_root: Option<&Path>,
    ttl_secs: u64,
) -> String {
    let trimmed = raw_stdin.trim();
    if trimmed.is_empty() {
        return "{}".to_string();
    }
    let payload: HookPayload = match serde_json::from_str(trimmed) {
        Ok(p) => p,
        Err(_) => {
            if trimmed.contains("hookEventName")
                && (trimmed.contains("\"PreToolUse\"") || trimmed.contains("\"Stop\""))
            {
                return json!({ "decision": "allow" }).to_string();
            }
            return "{}".to_string();
        }
    };
    let model_name_for_tier = if let Some(ref m) = payload.model_name {
        let m_trim = m.trim();
        if !m_trim.is_empty() {
            if let Err(e) = triage::write_atomic_json(
                &stamp_dir.join("last_model.json"),
                &triage::LastModelRecord {
                    model_name: m_trim.to_string(),
                    ts: triage::now_epoch_secs(),
                },
            ) {
                eprintln!("WARN: failed to persist last_model.json: {e}");
            }
            Some(m_trim.to_string())
        } else {
            triage::read_last_model_name(stamp_dir)
        }
    } else {
        triage::read_last_model_name(stamp_dir)
    };
    let tier = ModelTier::from_model_name(model_name_for_tier.as_deref(), None);
    let event = payload.hook_event_name.as_deref().unwrap_or("");
    match event {
        "PreToolUse" => handle_pre_tool_use(&payload, stamp_dir, exempt_root, ttl_secs, tier),
        "PostToolUse" => handle_post_tool_use(&payload, stamp_dir, exempt_root),
        "Stop" => handle_stop(&payload, stamp_dir, exempt_root, ttl_secs, tier),
        _ => "{}".to_string(),
    }
}

fn has_error_value(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::String(s)) => !s.is_empty(),
        _ => true,
    }
}

fn is_under_dir(path: &Path, base: &Path) -> bool {
    let p_norm = triage::normalize_repo_key(path);
    let b_norm = triage::normalize_repo_key(base);
    if p_norm == b_norm {
        return true;
    }
    let prefix = if b_norm.ends_with('/') {
        b_norm
    } else {
        format!("{b_norm}/")
    };
    p_norm.starts_with(&prefix)
}

fn session_state_path(conv_id: &str, stamp_dir: &Path) -> PathBuf {
    let id = if conv_id.is_empty() { "default" } else { conv_id };
    let hash = triage::sha256_hex(id.as_bytes());
    stamp_dir.join(format!("session_edits_{}.json", &hash[..24]))
}

fn load_session_state(path: &Path) -> SessionEditsState {
    let Ok(raw) = fs::read_to_string(path) else {
        return SessionEditsState::default();
    };
    match serde_json::from_str(&raw) {
        Ok(state) => state,
        Err(e) => {
            eprintln!("WARN: corrupt session edits file '{}': {e}", path.display());
            SessionEditsState::default()
        }
    }
}

fn load_stamp(path: &Path) -> Option<TriageStamp> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn handle_post_tool_use(
    payload: &HookPayload,
    stamp_dir: &Path,
    exempt_root: Option<&Path>,
) -> String {
    let Some(ref tc) = payload.tool_call else {
        return "{}".to_string();
    };
    let tool_name = tc.name.as_deref().unwrap_or("");
    if !matches!(tool_name, "edit_file" | "write_file") || has_error_value(payload.error.as_ref()) {
        return "{}".to_string();
    }
    let target_str = tc
        .args
        .as_ref()
        .and_then(|a| a.get("Path").or_else(|| a.get("path")))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if target_str.is_empty() {
        return "{}".to_string();
    }
    let target_path = Path::new(target_str);
    if let Some(ref art) = payload.artifact_directory_path {
        if !art.is_empty() && is_under_dir(target_path, Path::new(art)) {
            return "{}".to_string();
        }
    }
    let Some(parent) = target_path.parent() else {
        return "{}".to_string();
    };
    if !parent.exists() {
        return "{}".to_string();
    }
    let Some(repo_top) = triage::git_toplevel(parent) else {
        return "{}".to_string();
    };
    if let Some(ex) = exempt_root {
        if is_under_dir(&repo_top, ex) {
            return "{}".to_string();
        }
    }

    let conv_id = payload.conversation_id.as_deref().unwrap_or("default");
    let sess_path = session_state_path(conv_id, stamp_dir);
    let mut state = load_session_state(&sess_path);
    let key = triage::normalize_repo_key(&repo_top);
    let prev_nudged = state
        .repos
        .get(&key)
        .map(|e| e.nudged_digest.clone())
        .unwrap_or_default();
    state.repos.insert(
        key,
        SessionRepoEntry {
            edited_ts: triage::now_epoch_secs(),
            nudged_digest: prev_nudged,
            raw_path: repo_top.to_string_lossy().to_string(),
        },
    );
    let _ = triage::write_atomic_json(&sess_path, &state);
    "{}".to_string()
}

fn handle_stop(
    payload: &HookPayload,
    stamp_dir: &Path,
    exempt_root: Option<&Path>,
    ttl_secs: u64,
    tier: ModelTier,
) -> String {
    if payload.continuation_active.unwrap_or(false)
        || payload.fully_idle == Some(false)
        || payload
            .termination_reason
            .as_deref()
            .is_some_and(|r| r != "NO_TOOL_CALL")
    {
        return json!({ "decision": "allow" }).to_string();
    }

    let conv_id = payload.conversation_id.as_deref().unwrap_or("default");
    let sess_path = session_state_path(conv_id, stamp_dir);
    let mut state = load_session_state(&sess_path);
    if state.repos.is_empty() {
        return json!({ "decision": "allow" }).to_string();
    }

    let cfg_dir = triage::resolve_default_config_dir();
    let triage_cfg = triage::load_triage_config(&cfg_dir);
    let now = triage::now_epoch_secs();
    let tier_arg = tier_flag_value(tier);
    let mut updated = BTreeMap::new();
    let mut nudge_msg: Option<String> = None;

    for (key, mut entry) in state.repos {
        let age = now - entry.edited_ts;
        let repo_path = PathBuf::from(&entry.raw_path);
        if age < 0.0 || age > ttl_secs as f64 || !repo_path.is_dir() {
            continue;
        }
        if let Some(ex) = exempt_root {
            if is_under_dir(&repo_path, ex) {
                continue;
            }
        }
        if !triage::git_is_dirty(&repo_path) {
            continue;
        }
        let Ok(cur_digest) = triage::compute_staging_invariant_digest(&repo_path) else {
            updated.insert(key, entry);
            continue;
        };
        if cur_digest.is_empty() {
            continue;
        }

        let head_sha = triage::git_head_sha(&repo_path);
        let sp = triage::stamp_path_for(&repo_path, stamp_dir);
        let valid_stamp = load_stamp(&sp)
            .map(|st| triage::is_stamp_valid(&st, &head_sha, &cur_digest, now, ttl_secs).is_ok())
            .unwrap_or(false);
        if valid_stamp {
            entry.nudged_digest = cur_digest;
            updated.insert(key, entry);
            continue;
        }
        // Skip nudging on 0-gate edits (e.g., doc-only changes with zero findings).
        let fast_args = triage::TriageArgs {
            repo: repo_path.clone(),
            base: None,
            all_files: false,
            query: None,
            json: false,
            audit_pack: false,
            tier: Some(tier_arg.to_string()),
            config_dir: Some(cfg_dir.clone()),
            fail_on_triggers: false,
            no_stamp: true,
        };
        if let Ok(report) = triage::analyze_repo(&fast_args, &cfg_dir, &triage_cfg) {
            if report.findings.is_empty() {
                entry.nudged_digest = cur_digest;
                updated.insert(key, entry);
                continue;
            }
        }
        if nudge_msg.is_none() && entry.nudged_digest != cur_digest {
            entry.nudged_digest = cur_digest;
            nudge_msg = Some(format!(
                "Uncommitted edits in {} have no fresh agy-gate triage stamp. Run: agy-gate triage --repo \"{}\" --tier {tier_arg} before finishing.",
                repo_path.display(),
                repo_path.display()
            ));
        }
        updated.insert(key, entry);
    }

    state.repos = updated;
    let _ = triage::write_atomic_json(&sess_path, &state);
    if let Some(reason) = nudge_msg {
        json!({ "decision": "continue", "reason": reason }).to_string()
    } else {
        json!({ "decision": "allow" }).to_string()
    }
}

fn handle_pre_tool_use(
    payload: &HookPayload,
    stamp_dir: &Path,
    exempt_root: Option<&Path>,
    ttl_secs: u64,
    tier: ModelTier,
) -> String {
    let Some(ref tc) = payload.tool_call else {
        return json!({ "decision": "allow" }).to_string();
    };
    if tc.name.as_deref() != Some("run_command") {
        return json!({ "decision": "allow" }).to_string();
    }
    let cmd = tc
        .args
        .as_ref()
        .and_then(|a| a.get("CommandLine").or_else(|| a.get("commandLine")))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if cmd.is_empty() {
        return json!({ "decision": "allow" }).to_string();
    }
    let cwd = payload.cwd.as_deref().unwrap_or("");
    let clauses = cst::parse_shell_clauses(cmd);
    let plan = resolve_commit_plan_from_clauses(&clauses, cwd);
    evaluate_commit_plan_with_tier(&plan, cwd, stamp_dir, exempt_root, ttl_secs, tier)
}

pub fn evaluate_commit_plan(
    plan: &ResolvedCommitPlan,
    cwd: &str,
    stamp_dir: &Path,
    exempt_root: Option<&Path>,
    ttl_secs: u64,
) -> String {
    let inferred = triage::read_last_model_name(stamp_dir);
    let tier = ModelTier::from_model_name(inferred.as_deref(), None);
    evaluate_commit_plan_with_tier(plan, cwd, stamp_dir, exempt_root, ttl_secs, tier)
}

fn evaluate_commit_plan_with_tier(
    plan: &ResolvedCommitPlan,
    cwd: &str,
    stamp_dir: &Path,
    exempt_root: Option<&Path>,
    ttl_secs: u64,
    tier: ModelTier,
) -> String {
    if !plan.saw_real_commit {
        return json!({ "decision": "allow" }).to_string();
    }

    let now = triage::now_epoch_secs();
    let tier_arg = tier_flag_value(tier);
    let mut seen_keys = BTreeSet::new();
    let mut repos_to_verify: Vec<PathBuf> = Vec::new();

    for spec in &plan.targets {
        let top_opt = match spec {
            TargetSpec::Path(p) => triage::git_toplevel(p),
            TargetSpec::GitDir { git_dir, work_tree } => {
                triage::git_toplevel_with_git_dir(git_dir, work_tree.as_deref())
            }
        };
        if let Some(top) = top_opt {
            let key = triage::normalize_repo_key(&top);
            if seen_keys.insert(key) {
                repos_to_verify.push(top);
            }
        }
    }

    // Fail-closed fallback for non-git umbrella roots or dynamic shell variables.
    if (repos_to_verify.is_empty() || plan.saw_dynamic_var) && !cwd.is_empty() {
        let cwd_path = Path::new(cwd);
        if let Some(top) = triage::git_toplevel(cwd_path) {
            if triage::git_is_dirty(&top) {
                let key = triage::normalize_repo_key(&top);
                if seen_keys.insert(key) {
                    repos_to_verify.push(top);
                }
            }
        }
        for child in triage::find_child_git_repos(cwd_path, 2) {
            if triage::git_is_dirty(&child) {
                if let Some(top) = triage::git_toplevel(&child) {
                    let key = triage::normalize_repo_key(&top);
                    if seen_keys.insert(key) {
                        repos_to_verify.push(top);
                    }
                }
            }
        }
    }

    if repos_to_verify.is_empty() {
        return json!({
            "decision": "deny",
            "reason": format!(
                "Run agy-gate triage --repo \"<repo>\" --tier {tier_arg} before committing: unable to resolve target Git repository from cwd '{cwd}' (fail-closed non-git umbrella guard)"
            )
        })
        .to_string();
    }

    for repo_top in repos_to_verify {
        if let Some(ex) = exempt_root {
            if is_under_dir(&repo_top, ex) {
                continue;
            }
        }
        let head_sha = triage::git_head_sha(&repo_top);
        let cur_digest = match triage::compute_staging_invariant_digest(&repo_top) {
            Ok(d) => d,
            Err(e) => {
                return deny_repo(
                    &repo_top,
                    tier_arg,
                    &format!("failed to compute content digest: {e}"),
                );
            }
        };
        if cur_digest.is_empty() && (plan.has_amend || plan.has_allow_empty) {
            continue;
        }
        let sp = triage::stamp_path_for(&repo_top, stamp_dir);
        let Some(stamp) = load_stamp(&sp) else {
            return deny_repo(&repo_top, tier_arg, "missing triage stamp");
        };
        if let Err(reason) = triage::is_stamp_valid(&stamp, &head_sha, &cur_digest, now, ttl_secs) {
            return deny_repo(&repo_top, tier_arg, &reason);
        }
    }

    json!({ "decision": "allow" }).to_string()
}

fn deny_repo(repo_top: &Path, tier_arg: &str, reason: &str) -> String {
    let disp = repo_top.to_string_lossy();
    json!({
        "decision": "deny",
        "reason": format!("Run agy-gate triage --repo \"{disp}\" --tier {tier_arg} before committing: {reason}")
    })
    .to_string()
}

pub fn resolve_commit_plan_from_clauses(clauses: &[String], cwd: &str) -> ResolvedCommitPlan {
    let mut plan = ResolvedCommitPlan {
        saw_real_commit: false,
        saw_dynamic_var: false,
        has_amend: false,
        has_allow_empty: false,
        targets: Vec::new(),
    };
    let mut cur_dir: Option<PathBuf> = if cwd.is_empty() {
        None
    } else {
        Some(PathBuf::from(cwd))
    };
    let mut dir_stack: Vec<Option<PathBuf>> = Vec::new();
    let mut subshell_stack: Vec<(Option<PathBuf>, Vec<Option<PathBuf>>)> = Vec::new();
    let cwd_base = (!cwd.is_empty()).then(|| PathBuf::from(cwd));

    walk_clauses(
        clauses,
        cwd_base.as_deref(),
        &mut cur_dir,
        &mut dir_stack,
        &mut subshell_stack,
        &mut plan,
        0,
    );
    plan
}

fn walk_clauses(
    clauses: &[String],
    cwd_base: Option<&Path>,
    cur_dir: &mut Option<PathBuf>,
    dir_stack: &mut Vec<Option<PathBuf>>,
    subshell_stack: &mut Vec<(Option<PathBuf>, Vec<Option<PathBuf>>)>,
    plan: &mut ResolvedCommitPlan,
    depth: usize,
) {
    if depth > MAX_WRAPPER_DEPTH {
        plan.saw_real_commit = true;
        plan.saw_dynamic_var = true;
        return;
    }
    for raw in clauses {
        if raw == "\0AGY_SUBSHELL_BEGIN" {
            subshell_stack.push((cur_dir.clone(), dir_stack.clone()));
            continue;
        }
        if raw == "\0AGY_SUBSHELL_END" {
            if let Some((prev_dir, prev_stack)) = subshell_stack.pop() {
                *cur_dir = prev_dir;
                *dir_stack = prev_stack;
            }
            continue;
        }
        if raw == "\0AGY_DEPTH_OVERFLOW"
            || raw == "\0AGY_DYNAMIC_COMMIT"
            || raw == "\0AGY_UNPARSED_GIT_COMMIT"
        {
            plan.saw_real_commit = true;
            plan.saw_dynamic_var = true;
            continue;
        }
        let clause = strip_outer_parens(raw.trim());
        if clause.is_empty() {
            continue;
        }
        if let Some(inner) = unwrap_shell_wrapper(clause) {
            let saved = (cur_dir.clone(), dir_stack.clone());
            let inner_clauses = split_clauses_fallback(&inner);
            walk_clauses(
                &inner_clauses,
                cwd_base,
                cur_dir,
                dir_stack,
                subshell_stack,
                plan,
                depth + 1,
            );
            *cur_dir = saved.0;
            *dir_stack = saved.1;
            continue;
        }

        let tokens = tokenize_shell(clause);
        if tokens.is_empty() {
            continue;
        }

        if handle_cd_tokens(&tokens, cur_dir, dir_stack, plan) {
            continue;
        }

        if let Some(inv) = parse_git_commit_tokens(&tokens) {
            plan.saw_real_commit = true;
            if inv.has_dynamic_var {
                plan.saw_dynamic_var = true;
            }
            if inv.has_amend {
                plan.has_amend = true;
            }
            if inv.has_allow_empty {
                plan.has_allow_empty = true;
            }
            let mut eff_dir = cur_dir.clone().or_else(|| cwd_base.map(Path::to_path_buf));
            let mut resolved_any = true;
            for cdir in &inv.c_dirs {
                if is_dynamic_token(cdir) {
                    plan.saw_dynamic_var = true;
                    resolved_any = false;
                    break;
                }
                eff_dir = Some(join_path(eff_dir.as_deref(), cdir));
            }
            if let Some(ref gd) = inv.git_dir {
                if is_dynamic_token(gd) {
                    plan.saw_dynamic_var = true;
                    continue;
                }
                let gd_path = join_path(eff_dir.as_deref(), gd);
                let wt_path = inv.work_tree.as_ref().and_then(|w| {
                    if is_dynamic_token(w) {
                        plan.saw_dynamic_var = true;
                        None
                    } else {
                        Some(join_path(eff_dir.as_deref(), w))
                    }
                });
                plan.targets.push(TargetSpec::GitDir {
                    git_dir: gd_path,
                    work_tree: wt_path,
                });
                continue;
            }
            if let Some(ref wt) = inv.work_tree {
                if is_dynamic_token(wt) {
                    plan.saw_dynamic_var = true;
                    continue;
                }
                plan.targets
                    .push(TargetSpec::Path(join_path(eff_dir.as_deref(), wt)));
                continue;
            }
            if resolved_any {
                if let Some(dir) = eff_dir {
                    plan.targets.push(TargetSpec::Path(dir));
                } else {
                    plan.saw_dynamic_var = true;
                }
            }
        }
    }
}

fn join_path(base: Option<&Path>, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else if let Some(b) = base {
        b.join(p)
    } else {
        p.to_path_buf()
    }
}

fn is_dynamic_token(tok: &str) -> bool {
    tok.contains('$')
        || tok.contains('%')
        || tok.starts_with('~')
        || tok.contains('`')
        || (cfg!(windows) && tok.starts_with('/') && !Path::new(tok).exists())
}

fn strip_outer_parens(s: &str) -> &str {
    let mut cur = s.trim();
    loop {
        if cur.starts_with('(') && cur.ends_with(')') && cur.len() >= 2 {
            // Verify matching outer paren pair.
            let mut depth = 0i32;
            let mut quote: Option<char> = None;
            let mut wraps_all = true;
            for (idx, ch) in cur.char_indices() {
                if let Some(q) = quote {
                    if ch == q {
                        quote = None;
                    }
                    continue;
                }
                match ch {
                    '\'' | '"' => quote = Some(ch),
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 && idx < cur.len() - 1 {
                            wraps_all = false;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if wraps_all && depth == 0 {
                cur = cur[1..cur.len() - 1].trim();
                continue;
            }
        }
        break;
    }
    cur
}

pub fn unwrap_shell_wrapper(clause: &str) -> Option<String> {
    let s = clause.trim();
    if s.is_empty() {
        return None;
    }
    // PowerShell scriptblock `& { ... }` or bare `{ ... }`.
    let maybe_block = s.strip_prefix('&').map(|r| r.trim()).unwrap_or(s);
    if let Some(rest) = maybe_block.strip_prefix('{') {
        if let Some(inner) = rest.strip_suffix('}') {
            return Some(inner.trim().to_string());
        }
    }

    let tokens = tokenize_shell(s);
    if tokens.len() < 3 {
        return None;
    }
    let join_rest = |slice: &[String]| -> String {
        if slice.len() == 1 {
            return slice[0].clone();
        }
        slice
            .iter()
            .map(|t| {
                if t.chars()
                    .any(|c| c.is_whitespace() || matches!(c, ';' | '&' | '|'))
                {
                    format!("\"{}\"", t.replace('"', "\\\""))
                } else {
                    t.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    };
    let cmd_base = command_basename(&tokens[0]);
    match cmd_base.as_str() {
        "pwsh" | "powershell" => {
            let mut i = 1;
            while i < tokens.len() {
                let t = tokens[i].to_ascii_lowercase();
                if matches!(t.as_str(), "-command" | "-c") {
                    let rest = join_rest(&tokens[i + 1..]);
                    if !rest.is_empty() {
                        return Some(rest);
                    }
                    return None;
                }
                if matches!(t.as_str(), "-executionpolicy" | "-ep" | "-inputformat" | "-outputformat" | "-windowstyle") {
                    i += 2;
                    continue;
                }
                if t.starts_with('-') {
                    i += 1;
                    continue;
                }
                break;
            }
            None
        }
        "cmd" => {
            let mut i = 1;
            while i < tokens.len() {
                let t = tokens[i].to_ascii_lowercase();
                if t == "/c" || t == "/k" {
                    let rest = join_rest(&tokens[i + 1..]);
                    if !rest.is_empty() {
                        return Some(rest);
                    }
                    return None;
                }
                if t.starts_with('/') {
                    i += 1;
                    continue;
                }
                break;
            }
            None
        }
        "bash" | "sh" | "zsh" => {
            let mut i = 1;
            while i < tokens.len() {
                let t = &tokens[i];
                if t.starts_with('-') && t.contains('c') && !t.starts_with("--") {
                    if let Some(script) = tokens.get(i + 1) {
                        return Some(script.clone());
                    }
                    return None;
                }
                if t == "--command" {
                    if let Some(script) = tokens.get(i + 1) {
                        return Some(script.clone());
                    }
                    return None;
                }
                if t.starts_with('-') {
                    i += 1;
                    continue;
                }
                break;
            }
            None
        }
        _ => None,
    }
}

pub fn split_clauses_fallback(cmd: &str) -> Vec<String> {
    let mut clauses = Vec::new();
    let mut buf = String::new();
    let mut quote: Option<char> = None;
    let mut brace_depth = 0usize;
    let chars: Vec<char> = cmd.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if let Some(q) = quote {
            buf.push(ch);
            if ch == '\\' && q == '"' && i + 1 < chars.len() {
                i += 1;
                buf.push(chars[i]);
            } else if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            buf.push(ch);
            i += 1;
            continue;
        }
        if ch == '{' {
            brace_depth += 1;
            buf.push(ch);
            i += 1;
            continue;
        }
        if ch == '}' {
            brace_depth = brace_depth.saturating_sub(1);
            buf.push(ch);
            i += 1;
            continue;
        }
        if brace_depth == 0 {
            if ch == ';' || ch == '\n' || ch == '\r' {
                clauses.push(std::mem::take(&mut buf));
                i += 1;
                continue;
            }
            if (ch == '&' || ch == '|') && i + 1 < chars.len() && chars[i + 1] == ch {
                clauses.push(std::mem::take(&mut buf));
                i += 2;
                continue;
            }
            if ch == '|' {
                clauses.push(std::mem::take(&mut buf));
                i += 1;
                continue;
            }
        }
        buf.push(ch);
        i += 1;
    }
    if !buf.trim().is_empty() {
        clauses.push(buf);
    }
    clauses
}

pub fn tokenize_shell(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut buf = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if let Some(q) = quote {
            if q == '"' && ch == '\\' && i + 1 < chars.len() && matches!(chars[i + 1], '"' | '\\') {
                i += 1;
                buf.push(chars[i]);
                i += 1;
                continue;
            }
            if q == '\'' && ch == '\'' && i + 1 < chars.len() && chars[i + 1] == '\'' {
                // PowerShell escaped single quote inside single-quoted string.
                buf.push('\'');
                i += 2;
                continue;
            }
            if ch == q {
                quote = None;
                i += 1;
                continue;
            }
            buf.push(ch);
            i += 1;
            continue;
        }
        if ch == '"' || ch == '\'' {
            in_token = true;
            quote = Some(ch);
            i += 1;
            continue;
        }
        if ch.is_whitespace() {
            if in_token {
                tokens.push(std::mem::take(&mut buf));
                in_token = false;
            }
            i += 1;
            continue;
        }
        in_token = true;
        buf.push(ch);
        i += 1;
    }
    if in_token {
        tokens.push(buf);
    }
    tokens
}

fn command_basename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let lower = base.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

fn handle_cd_tokens(
    tokens: &[String],
    cur_dir: &mut Option<PathBuf>,
    dir_stack: &mut Vec<Option<PathBuf>>,
    plan: &mut ResolvedCommitPlan,
) -> bool {
    let verb = command_basename(&tokens[0]);
    if !matches!(
        verb.as_str(),
        "cd" | "chdir" | "pushd" | "popd" | "set-location" | "push-location" | "pop-location" | "sl"
    ) {
        return false;
    }
    if matches!(verb.as_str(), "popd" | "pop-location") {
        if let Some(prev) = dir_stack.pop() {
            *cur_dir = prev;
        } else {
            *cur_dir = None;
            plan.saw_dynamic_var = true;
        }
        return true;
    }
    if matches!(verb.as_str(), "pushd" | "push-location") {
        dir_stack.push(cur_dir.clone());
    }
    let mut i = 1;
    while i < tokens.len() {
        let lower = tokens[i].to_ascii_lowercase();
        if matches!(lower.as_str(), "/d" | "-path" | "-literalpath") {
            i += 1;
            continue;
        }
        if lower == "-stackname" {
            i += 2;
            continue;
        }
        break;
    }
    let Some(target) = tokens.get(i) else {
        *cur_dir = None;
        plan.saw_dynamic_var = true;
        return true;
    };
    if target == "-" || is_dynamic_token(target) {
        *cur_dir = None;
        plan.saw_dynamic_var = true;
        return true;
    }
    *cur_dir = Some(join_path(cur_dir.as_deref(), target));
    true
}

fn is_env_assignment(tok: &str) -> bool {
    let Some((k, _)) = tok.split_once('=') else {
        return false;
    };
    !k.is_empty()
        && k.chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub fn parse_git_commit_tokens(tokens: &[String]) -> Option<GitCommitInvocation> {
    let mut i = 0;
    let mut cur_override: Option<&str> = None;
    let mut prefix_c_dirs: Vec<String> = Vec::new();
    let mut prefix_dynamic = false;
    while i < tokens.len() {
        let raw = cur_override.take().unwrap_or(tokens[i].as_str());
        if raw == "&" {
            i += 1;
            continue;
        }
        if raw.starts_with('$') && tokens.get(i + 1).map(String::as_str) == Some("=") {
            i += 2;
            continue;
        }
        if let Some((lhs, rhs)) = raw.split_once('=') {
            if lhs.starts_with('$') {
                if rhs.is_empty() {
                    i += 1;
                } else {
                    cur_override = Some(rhs);
                }
                continue;
            }
        }
        let clean = raw
            .strip_prefix('&')
            .filter(|r| !r.is_empty())
            .unwrap_or(raw);
        if is_env_assignment(clean) {
            i += 1;
            continue;
        }
        let base = command_basename(clean);
        match base.as_str() {
            "env" => {
                i += 1;
                while i < tokens.len() {
                    let t = tokens[i].as_str();
                    if t == "--" {
                        i += 1;
                        break;
                    }
                    if matches!(
                        t,
                        "-i" | "-0" | "-v" | "--ignore-environment" | "--null" | "--verbose"
                    ) {
                        i += 1;
                        continue;
                    }
                    if matches!(t, "-u" | "--unset") {
                        i += 2;
                        continue;
                    }
                    if t.starts_with("--unset=") {
                        i += 1;
                        continue;
                    }
                    if matches!(t, "-S" | "--split-string") {
                        let arg = tokens.get(i + 1)?;
                        let mut sub_toks = tokenize_shell(arg);
                        sub_toks.extend_from_slice(&tokens[(i + 2).min(tokens.len())..]);
                        let mut inner = parse_git_commit_tokens(&sub_toks)?;
                        prefix_c_dirs.extend(inner.c_dirs);
                        inner.c_dirs = prefix_c_dirs;
                        inner.has_dynamic_var |= prefix_dynamic || is_dynamic_token(arg);
                        return Some(inner);
                    }
                    if let Some(arg) = t.strip_prefix("--split-string=") {
                        let mut sub_toks = tokenize_shell(arg);
                        sub_toks.extend_from_slice(&tokens[(i + 1).min(tokens.len())..]);
                        let mut inner = parse_git_commit_tokens(&sub_toks)?;
                        prefix_c_dirs.extend(inner.c_dirs);
                        inner.c_dirs = prefix_c_dirs;
                        inner.has_dynamic_var |= prefix_dynamic || is_dynamic_token(arg);
                        return Some(inner);
                    }
                    if matches!(t, "-C" | "--chdir") {
                        if let Some(d) = tokens.get(i + 1) {
                            if is_dynamic_token(d) {
                                prefix_dynamic = true;
                            }
                            prefix_c_dirs.push(d.clone());
                        }
                        i += 2;
                        continue;
                    }
                    if let Some(d) = t.strip_prefix("--chdir=") {
                        if is_dynamic_token(d) {
                            prefix_dynamic = true;
                        }
                        prefix_c_dirs.push(d.to_string());
                        i += 1;
                        continue;
                    }
                    if let Some(d) = t.strip_prefix("-C").filter(|v| !v.is_empty()) {
                        if is_dynamic_token(d) {
                            prefix_dynamic = true;
                        }
                        prefix_c_dirs.push(d.to_string());
                        i += 1;
                        continue;
                    }
                    if is_env_assignment(t) {
                        i += 1;
                        continue;
                    }
                    break;
                }
            }
            "sudo" => {
                i += 1;
                while i < tokens.len() {
                    let t = tokens[i].as_str();
                    if t == "--" {
                        i += 1;
                        break;
                    }
                    if matches!(t, "-E" | "-n" | "-H" | "-S") {
                        i += 1;
                        continue;
                    }
                    if matches!(t, "-u" | "-g" | "-C") {
                        i += 2;
                        continue;
                    }
                    break;
                }
            }
            "command" => {
                i += 1;
                while i < tokens.len() {
                    let t = tokens[i].as_str();
                    if t == "--" {
                        i += 1;
                        break;
                    }
                    if matches!(t, "-p" | "-v" | "-V") {
                        i += 1;
                        continue;
                    }
                    break;
                }
            }
            "exec" => {
                i += 1;
                while i < tokens.len() {
                    let t = tokens[i].as_str();
                    if t == "--" {
                        i += 1;
                        break;
                    }
                    if matches!(t, "-c" | "-l") {
                        i += 1;
                        continue;
                    }
                    if t == "-a" {
                        i += 2;
                        continue;
                    }
                    break;
                }
            }
            "wsl" => {
                i += 1;
                while i < tokens.len() {
                    let t = tokens[i].as_str();
                    if matches!(t, "--" | "-e" | "--exec") {
                        i += 1;
                        break;
                    }
                    if matches!(t, "-d" | "--distribution" | "-u" | "--user") {
                        i += 2;
                        continue;
                    }
                    if t.starts_with("--distribution=") || t.starts_with("--user=") {
                        i += 1;
                        continue;
                    }
                    if t == "--cd" {
                        if let Some(d) = tokens.get(i + 1) {
                            if is_dynamic_token(d) {
                                prefix_dynamic = true;
                            }
                            prefix_c_dirs.push(d.clone());
                        }
                        i += 2;
                        continue;
                    }
                    if let Some(d) = t.strip_prefix("--cd=") {
                        if is_dynamic_token(d) {
                            prefix_dynamic = true;
                        }
                        prefix_c_dirs.push(d.to_string());
                        i += 1;
                        continue;
                    }
                    break;
                }
            }
            "nohup" | "builtin" => {
                i += 1;
            }
            _ => {
                cur_override = Some(clean);
                break;
            }
        }
    }
    let cmd = cur_override.or_else(|| tokens.get(i).map(String::as_str))?;
    if command_basename(cmd) != "git" {
        return None;
    }
    i += 1;

    let mut c_dirs = prefix_c_dirs;
    let mut work_tree = None;
    let mut git_dir = None;
    let mut has_dynamic_var = prefix_dynamic;

    while i < tokens.len() {
        let t = tokens[i].as_str();
        if t == "--help" || t == "-h" || t == "--version" || t == "-v" {
            return None;
        } else if t == "-C" {
            let val = tokens.get(i + 1)?;
            if is_dynamic_token(val) {
                has_dynamic_var = true;
            }
            c_dirs.push(val.clone());
            i += 2;
        } else if let Some(val) = t.strip_prefix("-C").filter(|v| !v.is_empty()) {
            if is_dynamic_token(val) {
                has_dynamic_var = true;
            }
            c_dirs.push(val.to_string());
            i += 1;
        } else if t == "--work-tree" {
            let val = tokens.get(i + 1)?;
            work_tree = Some(val.clone());
            i += 2;
        } else if let Some(val) = t.strip_prefix("--work-tree=") {
            work_tree = Some(val.to_string());
            i += 1;
        } else if t == "--git-dir" {
            let val = tokens.get(i + 1)?;
            git_dir = Some(val.clone());
            i += 2;
        } else if let Some(val) = t.strip_prefix("--git-dir=") {
            git_dir = Some(val.to_string());
            i += 1;
        } else if matches!(
            t,
            "-c" | "--exec-path"
                | "--namespace"
                | "--super-prefix"
                | "--config-env"
                | "--attr-source"
        ) {
            i += 2;
        } else if t.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }

    let sub = tokens.get(i)?;
    if sub != "commit" {
        return None;
    }
    i += 1;

    let mut has_amend = false;
    let mut has_allow_empty = false;
    while i < tokens.len() {
        let t = tokens[i].as_str();
        if t == "--help" || t == "-h" || t == "--version" {
            return None;
        }
        if t == "--amend" {
            has_amend = true;
            i += 1;
            continue;
        }
        if t == "--allow-empty" {
            has_allow_empty = true;
            i += 1;
            continue;
        }
        // Skip option values so `git commit -m "--help"` still counts as a real commit.
        if matches!(
            t,
            "-m" | "--message"
                | "-F"
                | "--file"
                | "-C"
                | "--reuse-message"
                | "-c"
                | "--reedit-message"
                | "--fixup"
                | "--squash"
                | "--author"
                | "--date"
                | "-t"
                | "--template"
                | "--cleanup"
                | "--pathspec-from-file"
        ) {
            i += 2;
            continue;
        }
        i += 1;
    }

    Some(GitCommitInvocation {
        c_dirs,
        work_tree,
        git_dir,
        has_dynamic_var,
        has_amend,
        has_allow_empty,
    })
}
