use crate::cst;
use crate::graph_rope;
use crate::types::{
    AppeasementKind, AuditShard, CoarseRoutesConfig, CognitiveReport, FocalSlice, GateFinding,
    Lang, LocalAgyConfig, ModelTier, ParsedFile, RopeContext, RoutedSkill, TriageConfig,
    TriageReport, TriageThresholds, WeightedRoute,
};
use globset::{Glob, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub const STAMP_DIR_NAME: &str = "agy_triage_stamps";

const SKIP_SCAN_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "venvs",
    ".venv",
    "__pycache__",
    ".cargo",
];

#[derive(Debug, Clone)]
pub struct TriageArgs {
    pub repo: PathBuf,
    pub base: Option<String>,
    pub all_files: bool,
    pub query: Option<String>,
    pub json: bool,
    pub audit_pack: bool,
    pub tier: Option<String>,
    pub config_dir: Option<PathBuf>,
    pub fail_on_triggers: bool,
    pub no_stamp: bool,
}

#[derive(Debug, Clone)]
pub struct FocusArgs {
    pub repo: PathBuf,
    pub file: String,
    pub symbol: String,
    pub tier: Option<String>,
    pub json: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageStamp {
    pub head_sha: String,
    pub ts: f64,
    #[serde(default = "default_stamp_ttl_field")]
    pub ttl_seconds: u64,
    pub content_digest: String,
    #[serde(default)]
    pub routed_skills: Vec<RoutedSkill>,
}

fn default_stamp_ttl_field() -> u64 {
    1800
}

pub fn parse_triage_args(args: &[String]) -> Result<TriageArgs, String> {
    let mut repo = PathBuf::from(".");
    let mut base = None;
    let mut all_files = false;
    let mut query = None;
    let mut json = false;
    let mut audit_pack = false;
    let mut tier = None;
    let mut config_dir = None;
    let mut fail_on_triggers = false;
    let mut no_stamp = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if let Some(val) = arg.strip_prefix("--repo=") {
            repo = PathBuf::from(val);
        } else if let Some(val) = arg.strip_prefix("--base=") {
            base = Some(val.to_string());
        } else if let Some(val) = arg.strip_prefix("--query=") {
            query = Some(val.to_string());
        } else if let Some(val) = arg.strip_prefix("--tier=") {
            tier = Some(val.to_string());
        } else if let Some(val) = arg.strip_prefix("--config-dir=") {
            config_dir = Some(PathBuf::from(val));
        } else {
            match arg {
                "--repo" => {
                    i += 1;
                    let v = args.get(i).ok_or("--repo requires a path argument")?;
                    repo = PathBuf::from(v);
                }
                "--base" => {
                    i += 1;
                    let v = args.get(i).ok_or("--base requires a revision argument")?;
                    base = Some(v.clone());
                }
                "--all-files" => all_files = true,
                "--query" => {
                    i += 1;
                    let v = args.get(i).ok_or("--query requires a text argument")?;
                    query = Some(v.clone());
                }
                "--json" => json = true,
                "--audit-pack" => audit_pack = true,
                "--tier" => {
                    i += 1;
                    let v = args
                        .get(i)
                        .ok_or("--tier requires lite|standard|deep")?;
                    validate_tier_flag(v)?;
                    tier = Some(v.clone());
                }
                "--config-dir" => {
                    i += 1;
                    let v = args.get(i).ok_or("--config-dir requires a path argument")?;
                    config_dir = Some(PathBuf::from(v));
                }
                "--fail-on-triggers" => fail_on_triggers = true,
                "--no-stamp" => no_stamp = true,
                other => return Err(format!("unknown triage argument: {other}")),
            }
        }
        i += 1;
    }

    if let Some(ref t) = tier {
        validate_tier_flag(t)?;
    }

    Ok(TriageArgs {
        repo,
        base,
        all_files,
        query,
        json,
        audit_pack,
        tier,
        config_dir,
        fail_on_triggers,
        no_stamp,
    })
}

fn validate_tier_flag(t: &str) -> Result<(), String> {
    match t.to_ascii_lowercase().as_str() {
        "lite" | "standard" | "deep" => Ok(()),
        _ => Err(format!("invalid --tier '{t}'; expected lite|standard|deep")),
    }
}

pub fn parse_focus_args(args: &[String]) -> Result<FocusArgs, String> {
    let mut repo = PathBuf::from(".");
    let mut file: Option<String> = None;
    let mut symbol: Option<String> = None;
    let mut tier: Option<String> = None;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if let Some(val) = arg.strip_prefix("--repo=") {
            repo = PathBuf::from(val);
        } else if let Some(val) = arg.strip_prefix("--file=") {
            file = Some(val.to_string());
        } else if let Some(val) = arg.strip_prefix("--symbol=") {
            symbol = Some(val.to_string());
        } else if let Some(val) = arg.strip_prefix("--tier=") {
            tier = Some(val.to_string());
        } else {
            match arg {
                "--repo" => {
                    i += 1;
                    let v = args.get(i).ok_or("--repo requires a path argument")?;
                    repo = PathBuf::from(v);
                }
                "--file" => {
                    i += 1;
                    let v = args.get(i).ok_or("--file requires a relative path")?;
                    file = Some(v.clone());
                }
                "--symbol" => {
                    i += 1;
                    let v = args
                        .get(i)
                        .ok_or("--symbol requires a symbol name or line number")?;
                    symbol = Some(v.clone());
                }
                "--tier" => {
                    i += 1;
                    let v = args.get(i).ok_or("--tier requires lite|standard|deep")?;
                    validate_tier_flag(v)?;
                    tier = Some(v.clone());
                }
                "--json" => json = true,
                other => return Err(format!("unknown focus argument: {other}")),
            }
        }
        i += 1;
    }

    if let Some(ref t) = tier {
        validate_tier_flag(t)?;
    }

    Ok(FocusArgs {
        repo,
        file: file.ok_or("focus requires --file <rel>")?,
        symbol: symbol.ok_or("focus requires --symbol <name_or_line>")?,
        tier,
        json,
    })
}

pub fn run_cli(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: agy-gate triage [--repo <path>] [--base <rev>] [--all-files] [--query <text>] [--json] [--audit-pack] [--tier <lite|standard|deep>] [--config-dir <path>] [--fail-on-triggers] [--no-stamp]"
        );
        return 0;
    }
    let parsed = match parse_triage_args(args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 2;
        }
    };
    let cfg_dir = parsed
        .config_dir
        .clone()
        .unwrap_or_else(resolve_default_config_dir);
    let triage_cfg = match load_triage_config_checked(&cfg_dir) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 2;
        }
    };
    let report = match analyze_repo(&parsed, &cfg_dir, &triage_cfg) {
        Ok(r) => r,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return code;
        }
    };

    if parsed.json {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("ERROR: failed to serialize triage report: {e}");
                return 1;
            }
        }
    } else if parsed.audit_pack {
        print!("{}", format_audit_pack(&report, &triage_cfg.thresholds));
    } else {
        print!("{}", format_human_report(&report, &triage_cfg.thresholds));
    }

    if parsed.fail_on_triggers && !report.findings.is_empty() {
        1
    } else {
        0
    }
}

pub fn run_focus_cli(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: agy-gate focus --repo <path> --file <rel> --symbol <name_or_line> [--tier <lite|standard|deep>] [--json]"
        );
        return 0;
    }
    let opts = match parse_focus_args(args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 2;
        }
    };
    let cfg_dir = resolve_default_config_dir();
    let triage_cfg = match load_triage_config_checked(&cfg_dir) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 2;
        }
    };
    let query_pack = match cst::QueryPack::load_from_dir(&cfg_dir.join("queries")) {
        Ok(q) => q,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 2;
        }
    };
    let repo_top = git_toplevel(&opts.repo).unwrap_or_else(|| opts.repo.clone());
    let rel = normalize_slash(&opts.file);
    let sub_cand = opts.repo.join(&rel);
    let (base_dir, full) = if sub_cand.is_file() {
        (opts.repo.as_path(), sub_cand)
    } else {
        (repo_top.as_path(), repo_top.join(&rel))
    };
    let source = match fs::read_to_string(&full) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ERROR: cannot read '{}': {e}", full.display());
            return 1;
        }
    };
    let Some(lang) = Lang::from_path(Path::new(&rel)) else {
        eprintln!("ERROR: unsupported or unparseable file '{rel}'");
        return 1;
    };
    let parsed = cst::parse_source_with_config(
        &rel,
        lang,
        &source,
        &triage_cfg.compiler_capability_macros,
        Some(&query_pack),
    );
    let tier = resolve_model_tier(opts.tier.as_deref());
    let Some(slice) =
        cst::build_focal_slice(base_dir, &rel, &opts.symbol, tier, &parsed, &source)
    else {
        eprintln!("ERROR: symbol/line '{}' not found in '{rel}'", opts.symbol);
        return 1;
    };

    if opts.json {
        match serde_json::to_string_pretty(&slice) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("ERROR: failed to serialize focal slice: {e}");
                return 1;
            }
        }
    } else {
        println!(
            "=== Focus: {}:{} ({}-{}) ===",
            slice.file, slice.symbol, slice.start_line, slice.end_line
        );
        println!("{}", slice.content);
        if !slice.related_locations.is_empty() {
            println!("Related locations:");
            for loc in &slice.related_locations {
                println!("  - {loc}");
            }
        }
    }
    0
}

pub fn clean_git_cmd(repo: &Path) -> Command {
    let mut cmd = Command::new("git");
    for (k, _) in std::env::vars_os() {
        let key = k.to_string_lossy().to_ascii_uppercase();
        if key.starts_with("GIT_") && key != "GIT_EXEC_PATH" && key != "GIT_TERMINAL_PROMPT" {
            cmd.env_remove(&k);
        }
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.arg("-C").arg(repo);
    cmd
}

pub fn git_toplevel(path: &Path) -> Option<PathBuf> {
    if !path.exists() {
        return None;
    }
    let out = clean_git_cmd(path)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() {
        return None;
    }
    Some(clean_canonical_path(Path::new(&text)))
}

pub fn git_toplevel_with_git_dir(git_dir: &Path, work_tree: Option<&Path>) -> Option<PathBuf> {
    let mut cmd = Command::new("git");
    for (k, _) in std::env::vars_os() {
        let key = k.to_string_lossy().to_ascii_uppercase();
        if key.starts_with("GIT_") && key != "GIT_EXEC_PATH" && key != "GIT_TERMINAL_PROMPT" {
            cmd.env_remove(&k);
        }
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.arg("--git-dir").arg(git_dir);
    if let Some(wt) = work_tree {
        cmd.arg("--work-tree").arg(wt);
    }
    let out = cmd.args(["rev-parse", "--show-toplevel"]).output().ok()?;
    if !out.status.success() {
        if let Some(wt) = work_tree {
            return Some(clean_canonical_path(wt));
        }
        return git_dir.parent().map(clean_canonical_path);
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() {
        return None;
    }
    Some(clean_canonical_path(Path::new(&text)))
}

pub fn git_head_sha(repo_top: &Path) -> String {
    let Ok(out) = clean_git_cmd(repo_top)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
    else {
        return "UNBORN".to_string();
    };
    if out.status.success() {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() {
            return s;
        }
    }
    "UNBORN".to_string()
}

pub fn git_is_dirty(repo_top: &Path) -> bool {
    let Ok(out) = clean_git_cmd(repo_top)
        .args(["-c", "core.quotepath=false", "status", "--porcelain"])
        .output()
    else {
        return false;
    };
    out.status.success() && !out.stdout.iter().all(|b| b.is_ascii_whitespace())
}

pub fn clean_canonical_path(path: &Path) -> PathBuf {
    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let s = strip_windows_verbatim(&canon.to_string_lossy());
    PathBuf::from(s)
}

fn strip_windows_verbatim(s: &str) -> String {
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        s.to_string()
    }
}

pub fn normalize_slash(s: &str) -> String {
    s.replace('\\', "/")
}

pub fn normalize_repo_key(path: &Path) -> String {
    let canon = clean_canonical_path(path);
    let mut s = normalize_slash(&canon.to_string_lossy());
    if cfg!(windows) {
        s = s.to_ascii_lowercase();
    }
    while s.len() > 1 && s.ends_with('/') {
        // Keep Windows drive root like "c:/".
        if s.len() == 3 && s.as_bytes()[1] == b':' {
            break;
        }
        s.pop();
    }
    s
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn repo_key_hash(repo_top: &Path) -> String {
    let key = normalize_repo_key(repo_top);
    sha256_hex(key.as_bytes())
}

pub fn stamp_dir() -> PathBuf {
    std::env::temp_dir().join(STAMP_DIR_NAME)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LastModelRecord {
    pub model_name: String,
    #[serde(default)]
    pub ts: f64,
}

pub fn read_last_model_name(dir: &Path) -> Option<String> {
    let raw = fs::read_to_string(dir.join("last_model.json")).ok()?;
    let rec: LastModelRecord = serde_json::from_str(&raw).ok()?;
    let trimmed = rec.model_name.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub fn resolve_model_tier(explicit_tier: Option<&str>) -> ModelTier {
    if explicit_tier.is_some() {
        return ModelTier::from_model_name(None, explicit_tier);
    }
    let inferred = std::env::var("AGY_MODEL_NAME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| read_last_model_name(&stamp_dir()));
    ModelTier::from_model_name(inferred.as_deref(), None)
}

pub fn stamp_path_for(repo_top: &Path, dir: &Path) -> PathBuf {
    dir.join(format!("{}.json", repo_key_hash(repo_top)))
}

pub fn now_epoch_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn compute_staging_invariant_digest(repo_top: &Path) -> Result<String, String> {
    let out = clean_git_cmd(repo_top)
        .args([
            "-c",
            "core.quotepath=false",
            "status",
            "--porcelain=v1",
            "-z",
            "-uall",
        ])
        .output()
        .map_err(|e| format!("failed to run git status in '{}': {e}", repo_top.display()))?;
    if !out.status.success() {
        return Err(format!(
            "git status failed in '{}': {}",
            repo_top.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let raw = &out.stdout;
    if raw.is_empty() {
        return Ok(String::new());
    }

    let mut paths: BTreeSet<String> = BTreeSet::new();
    let mut parts = raw.split(|&b| b == 0).peekable();
    while let Some(entry) = parts.next() {
        if entry.len() < 4 {
            continue;
        }
        let x = entry[0];
        let y = entry[1];
        let path_bytes = &entry[3..];
        let rel = normalize_slash(&String::from_utf8_lossy(path_bytes));
        if !rel.is_empty() {
            paths.insert(rel);
        }
        let is_rename = x == b'R' || y == b'R';
        let is_copy = x == b'C' || y == b'C';
        if is_rename || is_copy {
            if let Some(orig_bytes) = parts.next() {
                if is_rename {
                    let orig = normalize_slash(&String::from_utf8_lossy(orig_bytes));
                    if !orig.is_empty() {
                        paths.insert(orig);
                    }
                }
            }
        }
    }

    if paths.is_empty() {
        return Ok(String::new());
    }

    let mut hasher = Sha256::new();
    for rel in paths {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        let full = repo_top.join(&rel);
        match fs::symlink_metadata(&full) {
            Ok(meta) if meta.file_type().is_symlink() => {
                hasher.update(b"SYMLINK:");
                match fs::read_link(&full) {
                    Ok(t) => hasher.update(t.to_string_lossy().as_bytes()),
                    Err(_) => hasher.update(b"UNREADABLE"),
                }
            }
            Ok(meta) if meta.is_file() => match fs::read(&full) {
                Ok(bytes) => {
                    let file_digest = sha256_hex(&bytes);
                    hasher.update(file_digest.as_bytes());
                }
                Err(_) => hasher.update(b"UNREADABLE"),
            },
            Ok(meta) if meta.is_dir() => {
                if full.join(".git").exists() {
                    hasher.update(b"SUBMODULE:");
                    hasher.update(git_head_sha(&full).as_bytes());
                    hasher.update(b":");
                    match clean_git_cmd(&full)
                        .args(["-c", "core.quotepath=false", "status", "--porcelain", "-uall"])
                        .output()
                    {
                        Ok(sub_st) if sub_st.status.success() => {
                            hasher.update(sha256_hex(&sub_st.stdout).as_bytes());
                        }
                        _ => hasher.update(b"STATUS_ERR"),
                    }
                } else {
                    hasher.update(b"DIR");
                }
            }
            _ => hasher.update(b"DELETED"),
        }
        hasher.update(b"\0");
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

pub fn write_atomic_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("path '{}' has no parent directory", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create dir '{}': {e}", parent.display()))?;
    let json = serde_json::to_string_pretty(value)
        .map_err(|e| format!("failed to serialize JSON: {e}"))?;
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(
        ".{}.{pid}.{nanos}.tmp",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("stamp")
    );
    let tmp_path = parent.join(tmp_name);
    if let Err(e) = fs::write(&tmp_path, format!("{json}\n")) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to write temp file '{}': {e}", tmp_path.display()));
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to rename '{}' -> '{}': {e}",
            tmp_path.display(),
            path.display()
        ));
    }
    Ok(())
}

pub fn write_triage_stamp(
    repo_top: &Path,
    routed_skills: &[RoutedSkill],
    ttl_hint: u64,
) -> Result<(), String> {
    write_triage_stamp_to_dir(repo_top, routed_skills, ttl_hint, &stamp_dir())
}

pub fn write_triage_stamp_to_dir(
    repo_top: &Path,
    routed_skills: &[RoutedSkill],
    ttl_hint: u64,
    dir: &Path,
) -> Result<(), String> {
    let content_digest = compute_staging_invariant_digest(repo_top)?;
    if content_digest.is_empty() {
        return Ok(());
    }
    let stamp = TriageStamp {
        head_sha: git_head_sha(repo_top),
        ts: now_epoch_secs(),
        ttl_seconds: ttl_hint,
        content_digest,
        routed_skills: routed_skills.to_vec(),
    };
    let path = stamp_path_for(repo_top, dir);
    write_atomic_json(&path, &stamp)
}

pub fn is_stamp_valid(
    stamp: &TriageStamp,
    head_sha: &str,
    current_digest: &str,
    now_secs: f64,
    ttl_secs: u64,
) -> Result<(), String> {
    if stamp.head_sha != head_sha {
        return Err(format!(
            "stamp HEAD mismatch (stamped={}, current={})",
            short_sha(&stamp.head_sha),
            short_sha(head_sha)
        ));
    }
    let age = now_secs - stamp.ts;
    if age < 0.0 || age > ttl_secs as f64 {
        return Err(format!("stamp expired (age={age:.0}s, ttl={ttl_secs}s)"));
    }
    if stamp.content_digest.is_empty() || stamp.content_digest != current_digest {
        return Err("content digest mismatch (worktree edited after triage)".to_string());
    }
    Ok(())
}

fn short_sha(s: &str) -> &str {
    if s.len() > 7 {
        &s[..7]
    } else {
        s
    }
}

pub fn find_child_git_repos(root: &Path, max_depth: usize) -> Vec<PathBuf> {
    let mut found = Vec::new();
    walk_child_git_repos(root, 0, max_depth, &mut found);
    found.sort();
    found
}

fn walk_child_git_repos(dir: &Path, depth: usize, max_depth: usize, out: &mut Vec<PathBuf>) {
    if depth >= max_depth {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if SKIP_SCAN_DIRS.contains(&name.as_str()) {
            continue;
        }
        subdirs.push(p);
    }
    subdirs.sort();
    for sub in subdirs {
        if sub.join(".git").exists() {
            out.push(sub);
        } else {
            walk_child_git_repos(&sub, depth + 1, max_depth, out);
        }
    }
}

pub fn resolve_default_config_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent();
        for _ in 0..6 {
            let Some(dir) = cur else {
                break;
            };
            let cand = dir.join("config");
            if cand.join("triage_rules.toml").is_file() || cand.join("coarse_routes.toml").is_file()
            {
                return cand;
            }
            cur = dir.parent();
        }
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut cur = manifest.parent();
    for _ in 0..4 {
        let Some(dir) = cur else {
            break;
        };
        let cand = dir.join("config");
        if cand.join("triage_rules.toml").is_file() || cand.join("coarse_routes.toml").is_file() {
            return cand;
        }
        cur = dir.parent();
    }
    std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|p| p.join("config")))
        .unwrap_or_else(|| PathBuf::from("config"))
}

pub fn load_triage_config_checked(config_dir: &Path) -> Result<TriageConfig, String> {
    let path = config_dir.join("triage_rules.toml");
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(TriageConfig::default()),
        Err(e) => return Err(format!("failed reading '{}': {e}", path.display())),
    };
    toml::from_str(&raw).map_err(|e| format!("invalid TOML in '{}': {e}", path.display()))
}

pub fn load_coarse_routes_checked(config_dir: &Path) -> Result<CoarseRoutesConfig, String> {
    let path = config_dir.join("coarse_routes.toml");
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(CoarseRoutesConfig::default());
        }
        Err(e) => return Err(format!("failed reading '{}': {e}", path.display())),
    };
    toml::from_str(&raw).map_err(|e| format!("invalid TOML in '{}': {e}", path.display()))
}

pub fn load_triage_config(config_dir: &Path) -> TriageConfig {
    load_triage_config_checked(config_dir).unwrap_or_else(|e| {
        eprintln!("WARN: {e}");
        TriageConfig::default()
    })
}

pub fn load_coarse_routes(config_dir: &Path) -> CoarseRoutesConfig {
    load_coarse_routes_checked(config_dir).unwrap_or_else(|e| {
        eprintln!("WARN: {e}");
        CoarseRoutesConfig::default()
    })
}

fn looks_like_workspace_container(parent: &Path) -> bool {
    if parent.parent().is_none() || !parent.is_dir() {
        return false;
    }
    if parent.join("AGENTS.md").is_file()
        || parent.join("GEMINI.md").is_file()
        || parent.join(".agy.toml").is_file()
        || parent.join(".agy").join("project.toml").is_file()
        || parent.join(".gitmodules").is_file()
    {
        return true;
    }
    let Ok(entries) = fs::read_dir(parent) else {
        return false;
    };
    let mut git_children = 0usize;
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() && p.join(".git").exists() {
            git_children += 1;
            if git_children >= 2 {
                return true;
            }
        }
    }
    false
}

#[derive(Debug, Clone, Default)]
pub struct PolicyOverrides {
    pub policy_files: Vec<String>,
    pub exempt_gates: BTreeMap<String, String>,
    pub push_on_commit: Option<bool>,
}

fn config_dir_prefix_from_rel(cfg_rel: &str) -> &str {
    if let Some(p) = cfg_rel.strip_suffix("/.agy/project.toml") {
        p
    } else if cfg_rel == ".agy/project.toml" {
        ""
    } else {
        cfg_rel.strip_suffix("/.agy.toml").unwrap_or_default()
    }
}

pub fn discover_policy_overrides(repo_top: &Path) -> (Vec<String>, BTreeMap<String, String>) {
    let full = discover_policy_overrides_full(repo_top, &[], 0.5);
    (full.policy_files, full.exempt_gates)
}

pub fn discover_policy_overrides_full(
    repo_top: &Path,
    changed_files: &[String],
    gamma: f64,
) -> PolicyOverrides {
    let mut policy_files: Vec<String> = Vec::new();
    let mut seen_policy: BTreeSet<String> = BTreeSet::new();
    let mut exempt_gates: BTreeMap<String, String> = BTreeMap::new();
    let mut exempt_rank: BTreeMap<String, (i32, u8)> = BTreeMap::new();
    let mut push_on_commit: Option<bool> = None;
    let mut push_rank: (i32, u8) = (i32::MIN, 0);

    for name in ["AGENTS.md", "GEMINI.md"] {
        if repo_top.join(name).is_file() && seen_policy.insert(name.to_string()) {
            policy_files.push(name.to_string());
        }
    }

    let parent_container = repo_top.parent().filter(|p| looks_like_workspace_container(p));
    if let Some(parent) = parent_container {
        for name in ["AGENTS.md", "GEMINI.md"] {
            let label = format!("../{name}");
            if parent.join(name).is_file() && seen_policy.insert(label.clone()) {
                policy_files.push(label);
            }
        }
    }

    let mut apply_cfg = |label: String, rank: (i32, u8), cfg: LocalAgyConfig| {
        if seen_policy.insert(label.clone()) {
            policy_files.push(label);
        }
        if let Some(poc) = cfg.policy.push_on_commit {
            if rank >= push_rank {
                push_on_commit = Some(poc);
                push_rank = rank;
            }
        }
        for (gate, reason) in cfg.policy.exempt_gates {
            let key = gate.to_ascii_uppercase();
            let prev = exempt_rank.get(&key).copied().unwrap_or((i32::MIN, 0));
            if rank >= prev {
                exempt_gates.insert(key.clone(), reason);
                exempt_rank.insert(key, rank);
            }
        }
    };

    if let Some(parent) = parent_container {
        for (sub_order, cfg_rel) in [".agy.toml", ".agy/project.toml"].iter().enumerate() {
            if let Ok(raw) = fs::read_to_string(parent.join(cfg_rel)) {
                if let Ok(cfg) = toml::from_str::<LocalAgyConfig>(&raw) {
                    apply_cfg(format!("../{cfg_rel}"), (-1, sub_order as u8), cfg);
                }
            }
        }
    }

    // Repo-local overrides take precedence over parent workspace container.
    for (sub_order, cfg_rel) in [".agy.toml", ".agy/project.toml"].iter().enumerate() {
        if let Ok(raw) = fs::read_to_string(repo_top.join(cfg_rel)) {
            if let Ok(cfg) = toml::from_str::<LocalAgyConfig>(&raw) {
                apply_cfg((*cfg_rel).to_string(), (0, sub_order as u8), cfg);
            }
        }
    }

    // Subdirectory ancestor configs (deeper directory wins over shallower/root).
    for rel in changed_files {
        for (_distance, _weight, cfg_rel, cfg) in
            graph_rope::discover_ancestor_configs(repo_top, rel, gamma)
        {
            let prefix = config_dir_prefix_from_rel(&cfg_rel);
            let dir_depth = if prefix.is_empty() {
                0
            } else {
                prefix.split('/').filter(|s| !s.is_empty()).count() as i32
            };
            let sub_order = if cfg_rel.ends_with(".agy/project.toml") {
                1u8
            } else {
                0u8
            };
            apply_cfg(cfg_rel, (dir_depth, sub_order), cfg);
        }
    }

    PolicyOverrides {
        policy_files,
        exempt_gates,
        push_on_commit,
    }
}

fn load_declared_subrepos(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for cfg_rel in [".agy.toml", ".agy/project.toml"] {
        if let Ok(raw) = fs::read_to_string(root.join(cfg_rel)) {
            if let Ok(cfg) = toml::from_str::<LocalAgyConfig>(&raw) {
                for s in cfg.subrepos {
                    let norm = normalize_slash(s.trim())
                        .trim_start_matches("./")
                        .trim_end_matches('/')
                        .to_string();
                    if !norm.is_empty() {
                        out.push(norm);
                    }
                }
            }
        }
    }
    out
}

pub fn is_test_or_bench_path(rel: &str) -> bool {
    let norm = normalize_slash(rel).to_ascii_lowercase();
    let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return false;
    }
    const DIR_MARKERS: &[&str] = &[
        "tests",
        "test",
        "benches",
        "bench",
        "fuzz",
        "examples",
        "live-bench",
        "hil",
        "hw-test",
        "bench-live",
        "sim",
        "cosim",
    ];
    for seg in &parts[..parts.len().saturating_sub(1)] {
        if DIR_MARKERS.contains(seg) {
            return true;
        }
    }
    let name = parts[parts.len() - 1];
    let stem = Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    matches!(stem, "tests" | "test")
        || name.starts_with("test_")
        || name.starts_with("bench_")
        || name.starts_with("verify_")
        || name.contains("_test.")
        || name.contains("_test_support.")
}

fn is_primary_build_manifest(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "cargo.toml"
            | "cargo.lock"
            | "cmakelists.txt"
            | "package.json"
            | "pyproject.toml"
            | "idf_component.yml"
            | "west.yml"
            | "prj.conf"
    ) || lower_name.starts_with("sdkconfig")
        || lower_name.starts_with("kconfig")
}

fn triggers_cg15_cg16(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "cargo.toml"
            | "cmakelists.txt"
            | "package.json"
            | "pyproject.toml"
            | "idf_component.yml"
            | "west.yml"
            | "prj.conf"
    ) || lower_name.starts_with("sdkconfig")
}

fn is_secondary_cg17_file(norm_lower: &str, lower_name: &str) -> bool {
    lower_name.ends_with(".cmake")
        || lower_name.ends_with(".ld")
        || lower_name.ends_with(".lf")
        || (lower_name.starts_with("partitions") && lower_name.ends_with(".csv"))
        || lower_name.ends_with(".patch")
        || lower_name.ends_with(".diff")
        || lower_name == "makefile"
        || lower_name == "dockerfile"
        || lower_name.ends_with(".ps1")
        || lower_name.ends_with(".sh")
        || norm_lower.contains(".github/workflows/")
        || norm_lower.contains(".gitea/workflows/")
}

pub fn classify_manifest_gates(rel: &str) -> Vec<(&'static str, &'static str)> {
    let norm_lower = normalize_slash(rel).to_ascii_lowercase();
    let lower_name = norm_lower.rsplit('/').next().unwrap_or(&norm_lower);
    let mut hits = Vec::new();
    let test_bench = is_test_or_bench_path(rel);

    if is_primary_build_manifest(lower_name) {
        if test_bench {
            hits.push(("CG-17", "Test/bench build manifest changed"));
            return hits;
        }
        if triggers_cg15_cg16(lower_name) {
            hits.push(("CG-15", "Package/build manifest changed; check minimal dep graph"));
            hits.push(("CG-16", "Package/build manifest changed; verify split deliverable separation"));
        } else {
            hits.push(("CG-17", "Lockfile or Kconfig matrix changed"));
        }
        return hits;
    }

    if is_secondary_cg17_file(&norm_lower, lower_name) {
        hits.push(("CG-17", "Build, linker, patch, CI, or script file changed"));
    }
    hits
}

fn is_formal_file(rel: &str) -> bool {
    let norm_lower = normalize_slash(rel).to_ascii_lowercase();
    norm_lower.starts_with("formal/")
        || norm_lower.contains("/formal/")
        || norm_lower.ends_with(".tla")
        || norm_lower.ends_with(".cfg")
        || norm_lower.ends_with(".smt2")
}

fn is_formal_contract_ext(rel: &str) -> bool {
    let norm_lower = normalize_slash(rel).to_ascii_lowercase();
    norm_lower.ends_with(".tla")
        || norm_lower.ends_with(".cfg")
        || norm_lower.ends_with(".smt2")
}

pub fn match_coarse_routes(
    cfg: &CoarseRoutesConfig,
    changed_files: &[String],
    query: Option<&str>,
) -> Vec<RoutedSkill> {
    let mut best: BTreeMap<String, (f64, String, Option<String>)> = BTreeMap::new();

    for rule in &cfg.routes {
        let mut glob_builder = GlobSetBuilder::new();
        for g in &rule.globs {
            if let Ok(compiled) = Glob::new(g) {
                glob_builder.add(compiled);
            }
        }
        let glob_set = glob_builder.build().ok();
        let exts: BTreeSet<String> = rule
            .extensions
            .iter()
            .map(|e| e.trim_start_matches('.').to_ascii_lowercase())
            .collect();
        let names: BTreeSet<String> = rule
            .filenames
            .iter()
            .map(|n| n.to_ascii_lowercase())
            .collect();

        for rel in changed_files {
            let norm = normalize_slash(rel);
            let norm_lower = norm.to_ascii_lowercase();
            let base_name = norm_lower.rsplit('/').next().unwrap_or(&norm_lower);
            let ext = base_name.rsplit('.').next().filter(|_| base_name.contains('.'));

            let ext_hit = ext.map(|e| exts.contains(e)).unwrap_or(false);
            let name_hit = names.contains(base_name);
            let glob_hit = glob_set
                .as_ref()
                .map(|gs| gs.is_match(&norm) || gs.is_match(&norm_lower))
                .unwrap_or(false);

            if ext_hit || name_hit || glob_hit {
                let score = if glob_hit || name_hit { 1.0 } else { 0.85 };
                let entry = best
                    .entry(rule.skill.clone())
                    .or_insert_with(|| {
                        (
                            score,
                            format!("coarse:{} ({rel})", rule.id),
                            rule.mcp_hint.clone(),
                        )
                    });
                if score > entry.0 {
                    let hint = rule.mcp_hint.clone().or_else(|| entry.2.clone());
                    *entry = (score, format!("coarse:{} ({rel})", rule.id), hint);
                } else if entry.2.is_none() && rule.mcp_hint.is_some() {
                    entry.2 = rule.mcp_hint.clone();
                }
            }
        }
    }

    if let Some(q) = query {
        let q_lower = q.to_ascii_lowercase();
        for (kw, skills) in &cfg.query_routes {
            if q_lower.contains(&kw.to_ascii_lowercase()) {
                for sk in skills {
                    best.entry(sk.clone())
                        .or_insert_with(|| (1.2, format!("query:{kw}"), None));
                }
            }
        }
    }

    let mut out: Vec<RoutedSkill> = best
        .into_iter()
        .map(|(skill, (score, evidence, mcp_hint))| RoutedSkill {
            skill,
            score,
            evidence,
            mcp_hint,
        })
        .collect();
    out.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.skill.cmp(&b.skill))
    });
    out
}

pub fn route_skills(
    weighted: &[WeightedRoute],
    coarse: &[RoutedSkill],
    changed_files: &[String],
    query: Option<&str>,
    max_skills: usize,
) -> (Vec<RoutedSkill>, Option<String>) {
    let mut merged: BTreeMap<String, (f64, String, Option<String>)> = BTreeMap::new();

    for wr in weighted {
        for sk in &wr.skills {
            let entry = merged.entry(sk.clone()).or_insert_with(|| {
                (
                    wr.weight,
                    format!("rope:d={} ({})", wr.distance, wr.source_config),
                    None,
                )
            });
            if wr.weight > entry.0 {
                let prev_hint = entry.2.clone();
                *entry = (
                    wr.weight,
                    format!("rope:d={} ({})", wr.distance, wr.source_config),
                    prev_hint,
                );
            }
        }
    }

    for cr in coarse {
        let entry = merged
            .entry(cr.skill.clone())
            .or_insert_with(|| (cr.score, cr.evidence.clone(), cr.mcp_hint.clone()));
        if cr.score > entry.0 {
            let hint = cr.mcp_hint.clone().or_else(|| entry.2.clone());
            *entry = (cr.score, cr.evidence.clone(), hint);
        } else if entry.2.is_none() && cr.mcp_hint.is_some() {
            entry.2 = cr.mcp_hint.clone();
        }
    }

    // Only route systems-architecture on explicit --query or 0->1 ADR files (docs/adr/).
    let has_adr = changed_files
        .iter()
        .any(|f| normalize_slash(f).to_ascii_lowercase().contains("docs/adr/"));
    if has_adr {
        merged
            .entry("systems-architecture".to_string())
            .or_insert_with(|| (1.1, "adr:docs/adr/".to_string(), None));
    } else if let Some(q) = query {
        let ql = q.to_ascii_lowercase();
        if ql.contains("architecture") || ql.contains("adr") || ql.contains("boundary") {
            merged
                .entry("systems-architecture".to_string())
                .or_insert_with(|| (1.1, "query:architecture".to_string(), None));
        }
    }

    let mut skills: Vec<RoutedSkill> = merged
        .into_iter()
        .map(|(skill, (score, evidence, mcp_hint))| RoutedSkill {
            skill,
            score,
            evidence,
            mcp_hint,
        })
        .collect();
    skills.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.skill.cmp(&b.skill))
    });

    let wave_split_hint = if skills.len() > max_skills && max_skills > 0 {
        let names: Vec<&str> = skills.iter().map(|s| s.skill.as_str()).collect();
        let hint = format!(
            "[Wave Split Hint] diff spans {} domains ({}); split by layer wave",
            skills.len(),
            names.join(", ")
        );
        skills.truncate(max_skills);
        Some(hint)
    } else {
        None
    };

    (skills, wave_split_hint)
}

fn detect_dirty_submodules(repo_top: &Path, base_ref: Option<&str>) -> Vec<String> {
    let mut dirty = BTreeSet::new();
    if let Ok(out) = clean_git_cmd(repo_top)
        .args(["submodule", "status"])
        .output()
    {
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if let Some(first) = line.chars().next() {
                    if matches!(first, '+' | '-' | 'U') {
                        let rest = line[1..].trim();
                        if let Some(path) = rest.split_whitespace().nth(1) {
                            dirty.insert(normalize_slash(path));
                        }
                    }
                }
            }
        }
    }

    if let Some(b) = base_ref {
        if let Ok(out) = clean_git_cmd(repo_top)
            .args([
                "-c",
                "core.quotepath=false",
                "diff",
                "--raw",
                "-z",
                "--abbrev=40",
                "--ignore-submodules=none",
                b,
            ])
            .output()
        {
            if out.status.success() {
                scan_raw_z_for_gitlinks(&out.stdout, &mut dirty);
            }
        }
    } else {
        let head_out = clean_git_cmd(repo_top)
            .args([
                "-c",
                "core.quotepath=false",
                "diff",
                "--raw",
                "-z",
                "--abbrev=40",
                "--ignore-submodules=none",
                "HEAD",
            ])
            .output();
        let ran_head = match head_out {
            Ok(out) if out.status.success() => {
                scan_raw_z_for_gitlinks(&out.stdout, &mut dirty);
                true
            }
            _ => false,
        };
        if !ran_head {
            if let Ok(out) = clean_git_cmd(repo_top)
                .args([
                    "-c",
                    "core.quotepath=false",
                    "diff",
                    "--raw",
                    "-z",
                    "--abbrev=40",
                    "--ignore-submodules=none",
                ])
                .output()
            {
                if out.status.success() {
                    scan_raw_z_for_gitlinks(&out.stdout, &mut dirty);
                }
            }
        }
        if let Ok(out) = clean_git_cmd(repo_top)
            .args([
                "-c",
                "core.quotepath=false",
                "diff",
                "--raw",
                "-z",
                "--abbrev=40",
                "--ignore-submodules=none",
                "--cached",
            ])
            .output()
        {
            if out.status.success() {
                scan_raw_z_for_gitlinks(&out.stdout, &mut dirty);
            }
        }
        if let Ok(out) = clean_git_cmd(repo_top)
            .args(["-c", "core.quotepath=false", "ls-files", "--stage", "-z"])
            .output()
        {
            if out.status.success() {
                for rec in out.stdout.split(|&b| b == 0) {
                    let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
                        continue;
                    };
                    let meta = &rec[..tab_pos];
                    if !meta.starts_with(b"160000 ") {
                        continue;
                    }
                    let sub_rel = normalize_slash(&String::from_utf8_lossy(&rec[tab_pos + 1..]));
                    if sub_rel.is_empty() {
                        continue;
                    }
                    let sub_abs = repo_top.join(&sub_rel);
                    if !sub_abs.is_dir() || !sub_abs.join(".git").exists() {
                        continue;
                    }
                    if let Ok(sub_st) = clean_git_cmd(&sub_abs)
                        .args(["-c", "core.quotepath=false", "status", "--porcelain", "-uall"])
                        .output()
                    {
                        if sub_st.status.success()
                            && !sub_st.stdout.iter().all(|b| b.is_ascii_whitespace())
                        {
                            dirty.insert(sub_rel);
                        }
                    }
                }
            }
        }
    }
    dirty.into_iter().collect()
}

fn scan_raw_z_for_gitlinks(raw: &[u8], out: &mut BTreeSet<String>) {
    let mut parts = raw.split(|&b| b == 0);
    while let Some(header) = parts.next() {
        if header.is_empty() || header[0] != b':' {
            continue;
        }
        let header_s = String::from_utf8_lossy(&header[1..]);
        let mut fields = header_s.split_whitespace();
        let Some(old_mode) = fields.next() else { continue };
        let Some(new_mode) = fields.next() else { continue };
        let _old_sha = fields.next();
        let _new_sha = fields.next();
        let status = fields.next().unwrap_or("");
        let Some(p1) = parts.next() else { break };
        let path_bytes = if status.starts_with('R') || status.starts_with('C') {
            match parts.next() {
                Some(p2) => p2,
                None => break,
            }
        } else {
            p1
        };
        if old_mode == "160000" || new_mode == "160000" {
            let path = normalize_slash(&String::from_utf8_lossy(path_bytes));
            if !path.is_empty() {
                out.insert(path);
            }
        }
    }
}

struct ChangedFilesInfo {
    changed: Vec<String>,
    new_files: BTreeSet<String>,
    renamed_from: BTreeMap<String, String>,
}

fn list_changed_files(
    repo_top: &Path,
    base: Option<&str>,
    all_files: bool,
) -> Result<ChangedFilesInfo, String> {
    if all_files {
        let out = clean_git_cmd(repo_top)
            .args(["-c", "core.quotepath=false", "ls-files", "-z"])
            .output()
            .map_err(|e| format!("git ls-files failed: {e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        let mut set = BTreeSet::new();
        for p in out.stdout.split(|&b| b == 0) {
            if !p.is_empty() {
                set.insert(normalize_slash(&String::from_utf8_lossy(p)));
            }
        }
        return Ok(ChangedFilesInfo {
            changed: set.into_iter().collect(),
            new_files: BTreeSet::new(),
            renamed_from: BTreeMap::new(),
        });
    }

    let mut changed = BTreeSet::new();
    let mut new_files = BTreeSet::new();
    let mut renamed_from = BTreeMap::new();

    if let Some(b) = base {
        let out = clean_git_cmd(repo_top)
            .args([
                "-c",
                "core.quotepath=false",
                "diff",
                "--name-status",
                "-z",
                b,
            ])
            .output()
            .map_err(|e| format!("git diff failed: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "git diff --name-status {b} failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        parse_name_status_z(&out.stdout, &mut changed, &mut new_files, &mut renamed_from);
    } else {
        let out = clean_git_cmd(repo_top)
            .args([
                "-c",
                "core.quotepath=false",
                "status",
                "--porcelain=v1",
                "-z",
                "-uall",
            ])
            .output()
            .map_err(|e| format!("git status failed: {e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        let mut parts = out.stdout.split(|&b| b == 0).peekable();
        while let Some(entry) = parts.next() {
            if entry.len() < 4 {
                continue;
            }
            let x = entry[0];
            let y = entry[1];
            let rel = normalize_slash(&String::from_utf8_lossy(&entry[3..]));
            if rel.is_empty() {
                continue;
            }
            let is_rename = x == b'R' || y == b'R';
            let is_copy = x == b'C' || y == b'C';
            if is_rename || is_copy {
                if let Some(orig_bytes) = parts.next() {
                    if is_rename {
                        let orig = normalize_slash(&String::from_utf8_lossy(orig_bytes));
                        if !orig.is_empty() {
                            renamed_from.insert(rel.clone(), orig);
                        }
                    }
                }
            }
            changed.insert(rel.clone());
            if (x == b'?' && y == b'?') || x == b'A' {
                new_files.insert(rel);
            }
        }
    }

    Ok(ChangedFilesInfo {
        changed: changed.into_iter().collect(),
        new_files,
        renamed_from,
    })
}

fn parse_name_status_z(
    raw: &[u8],
    changed: &mut BTreeSet<String>,
    new_files: &mut BTreeSet<String>,
    renamed_from: &mut BTreeMap<String, String>,
) {
    let mut parts = raw.split(|&b| b == 0).peekable();
    while let Some(status_bytes) = parts.next() {
        if status_bytes.is_empty() {
            continue;
        }
        let code = status_bytes[0];
        let Some(p1) = parts.next() else { break };
        let (old_opt, path) = if matches!(code, b'R' | b'C') {
            let Some(p2) = parts.next() else { break };
            let old_s = normalize_slash(&String::from_utf8_lossy(p1));
            let new_s = normalize_slash(&String::from_utf8_lossy(p2));
            let opt = (code == b'R' && !old_s.is_empty()).then_some(old_s);
            (opt, new_s)
        } else {
            (None, normalize_slash(&String::from_utf8_lossy(p1)))
        };
        if !path.is_empty() {
            if let Some(old_path) = old_opt {
                renamed_from.insert(path.clone(), old_path);
            }
            changed.insert(path.clone());
            if code == b'A' {
                new_files.insert(path);
            }
        }
    }
}

fn compute_added_lines(
    repo_top: &Path,
    rel: &str,
    base: Option<&str>,
    is_new_or_all: bool,
    total_lines: usize,
) -> BTreeSet<usize> {
    if is_new_or_all {
        return (1..=total_lines).collect();
    }
    let rev = base.unwrap_or("HEAD");
    let Ok(out) = clean_git_cmd(repo_top)
        .args([
            "-c",
            "core.quotepath=false",
            "diff",
            "-U0",
            rev,
            "--",
            rel,
        ])
        .output()
    else {
        return (1..=total_lines).collect();
    };
    if !out.status.success() {
        return (1..=total_lines).collect();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut added = BTreeSet::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("@@ ") {
            if let Some(plus_part) = rest.split_whitespace().find(|t| t.starts_with('+')) {
                let spec = &plus_part[1..];
                let (start, count) = match spec.split_once(',') {
                    Some((s, c)) => (s.parse::<usize>().unwrap_or(0), c.parse::<usize>().unwrap_or(0)),
                    None => (spec.parse::<usize>().unwrap_or(0), 1),
                };
                if start > 0 && count > 0 {
                    for ln in start..start.saturating_add(count) {
                        added.insert(ln);
                    }
                }
            }
        }
    }
    added
}

fn git_show_file(repo_top: &Path, rev: &str, rel: &str) -> Option<String> {
    let spec = format!("{rev}:{rel}");
    let out = clean_git_cmd(repo_top).args(["show", &spec]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn collect_neighbor_files(
    repo_top: &Path,
    changed_set: &BTreeSet<String>,
    cap: usize,
    compiler_macros: &[String],
    queries: Option<&cst::QueryPack>,
) -> Vec<ParsedFile> {
    let mut dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for rel in changed_set {
        let p = Path::new(rel);
        if let Some(parent) = p.parent() {
            dirs.insert(parent.to_path_buf());
        }
    }
    let mut neighbors = Vec::new();
    for dir in dirs {
        let abs = repo_top.join(&dir);
        let Ok(entries) = fs::read_dir(&abs) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            if neighbors.len() >= cap {
                return neighbors;
            }
            let Some(lang) = Lang::from_path(&p) else {
                continue;
            };
            if !p.is_file() {
                continue;
            }
            let rel = normalize_slash(
                &p.strip_prefix(repo_top)
                    .unwrap_or(&p)
                    .to_string_lossy(),
            );
            if changed_set.contains(&rel) {
                continue;
            }
            if let Ok(src) = fs::read_to_string(&p) {
                neighbors.push(cst::parse_source_with_config(
                    &rel,
                    lang,
                    &src,
                    compiler_macros,
                    queries,
                ));
            }
        }
    }
    neighbors
}

fn appeasement_gate(kind: AppeasementKind) -> &'static str {
    match kind {
        AppeasementKind::LintGag | AppeasementKind::ErrorSwallow => "CG-09",
        AppeasementKind::AssertionWeakening => "CG-18",
        AppeasementKind::ShallowSplit => "CG-01",
    }
}

fn build_checklist_slices(
    triage_cfg: &TriageConfig,
    findings: &[GateFinding],
) -> BTreeMap<String, String> {
    let triggered: BTreeSet<String> = findings.iter().map(|f| f.gate.clone()).collect();
    let mut slices = BTreeMap::new();
    for spec in &triage_cfg.gates {
        if triggered.contains(&spec.id) {
            slices.insert(spec.id.clone(), spec.checklist.clone());
        }
    }
    slices
}

fn build_audit_shards(
    findings: &[GateFinding],
    focal_slices: &[FocalSlice],
    max_gates_per_shard: usize,
) -> Vec<AuditShard> {
    let chunk_size = max_gates_per_shard.max(1);
    let gates: Vec<String> = findings
        .iter()
        .map(|f| f.gate.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if gates.is_empty() {
        return Vec::new();
    }
    let mut shards = Vec::new();
    for (idx, chunk) in gates.chunks(chunk_size).enumerate() {
        let gate_set: BTreeSet<&str> = chunk.iter().map(|s| s.as_str()).collect();
        let shard_findings: Vec<GateFinding> = findings
            .iter()
            .filter(|f| gate_set.contains(f.gate.as_str()))
            .cloned()
            .collect();
        let touched_files: BTreeSet<&str> = shard_findings
            .iter()
            .map(|f| f.evidence.split(':').next().unwrap_or(f.evidence.as_str()))
            .collect();
        let shard_slices: Vec<FocalSlice> = focal_slices
            .iter()
            .filter(|s| touched_files.contains(s.file.as_str()))
            .cloned()
            .collect();
        shards.push(AuditShard {
            shard_id: idx + 1,
            gates: chunk.to_vec(),
            findings: shard_findings,
            focal_slices: shard_slices,
        });
    }
    shards
}

pub fn analyze_repo(
    opts: &TriageArgs,
    cfg_dir: &Path,
    triage_cfg: &TriageConfig,
) -> Result<TriageReport, (i32, String)> {
    let coarse_cfg = load_coarse_routes_checked(cfg_dir).map_err(|e| (2, format!("ERROR: {e}")))?;
    let query_pack = cst::QueryPack::load_from_dir(&cfg_dir.join("queries"))
        .map_err(|e| (2, format!("ERROR: {e}")))?;
    let tier = resolve_model_tier(opts.tier.as_deref());

    if let Some(ref q) = opts.query {
        let policy = if opts.repo.is_dir() {
            discover_policy_overrides_full(&opts.repo, &[], triage_cfg.thresholds.rope_decay_gamma)
        } else {
            PolicyOverrides::default()
        };
        let coarse = match_coarse_routes(&coarse_cfg, &[], Some(q));
        let (routed_skills, wave_split_hint) =
            route_skills(&[], &coarse, &[], Some(q), triage_cfg.thresholds.max_skills);
        return Ok(TriageReport {
            repo: opts.repo.to_string_lossy().to_string(),
            model_tier: tier,
            changed_files: Vec::new(),
            policy_overrides: policy.policy_files,
            exempt_gates: policy.exempt_gates,
            push_on_commit: policy.push_on_commit,
            dirty_submodules: Vec::new(),
            routed_skills,
            wave_split_hint,
            local_docs: Vec::new(),
            compile_dbs: Vec::new(),
            findings: Vec::new(),
            rope: RopeContext {
                appeasements: Vec::new(),
                field_peers: Vec::new(),
                lifecycle_pairs: Vec::new(),
                weighted_routes: Vec::new(),
                distant_layer_notes: Vec::new(),
            },
            cognitive: Vec::new(),
            checklist_slices: BTreeMap::new(),
            focal_slices: Vec::new(),
            audit_shards: Vec::new(),
        });
    }

    let Some(repo_top) = git_toplevel(&opts.repo) else {
        let mut child_set: BTreeSet<String> = find_child_git_repos(&opts.repo, 2)
            .into_iter()
            .map(|p| {
                normalize_slash(
                    &p.strip_prefix(&opts.repo)
                        .unwrap_or(&p)
                        .to_string_lossy(),
                )
            })
            .collect();
        for declared in load_declared_subrepos(&opts.repo) {
            child_set.insert(declared);
        }
        let list = if child_set.is_empty() {
            "none".to_string()
        } else {
            child_set.into_iter().collect::<Vec<_>>().join(", ")
        };
        return Err((
            1,
            format!(
                "ERROR: '{}' is not a Git repository; found child Git repositories: {} — run per child repo",
                opts.repo.display(),
                list
            ),
        ));
    };

    let dirty_submodules = detect_dirty_submodules(&repo_top, opts.base.as_deref());
    let changed_info = list_changed_files(&repo_top, opts.base.as_deref(), opts.all_files)
        .map_err(|e| (1, format!("ERROR: {e}")))?;
    let changed_files = changed_info.changed;
    let new_files_set = changed_info.new_files;
    let renamed_from = changed_info.renamed_from;
    let policy = discover_policy_overrides_full(
        &repo_top,
        &changed_files,
        triage_cfg.thresholds.rope_decay_gamma,
    );
    let policy_overrides = policy.policy_files;
    let exempt_gates = policy.exempt_gates;
    let push_on_commit = policy.push_on_commit;
    let changed_set: BTreeSet<String> = changed_files.iter().cloned().collect();
    let new_files: Vec<String> = new_files_set.iter().cloned().collect();

    let mut raw_findings: Vec<GateFinding> = Vec::new();
    let mut pending_error_swallows: Vec<(String, usize, String)> = Vec::new();
    let mut formal_appeasements: Vec<crate::types::AppeasementDelta> = Vec::new();
    let mut deleted_test_appeasements: Vec<crate::types::AppeasementDelta> = Vec::new();
    let mut cognitive_reports: Vec<CognitiveReport> = Vec::new();
    let mut changed_pairs: Vec<graph_rope::ChangedFilePair> = Vec::new();
    let mut all_parsed: Vec<ParsedFile> = Vec::new();
    let mut focal_slices: Vec<FocalSlice> = Vec::new();
    let mut focal_seen: BTreeSet<(String, String, usize)> = BTreeSet::new();
    let mut saw_formal = false;
    let mut saw_manifest = false;
    let mut high_arity_seen: BTreeSet<(String, usize, String)> = BTreeSet::new();
    let base_rev = opts.base.as_deref().unwrap_or("HEAD");

    for rel in &changed_files {
        for (gate, reason) in classify_manifest_gates(rel) {
            raw_findings.push(GateFinding {
                gate: gate.to_string(),
                rule: "Build/manifest gate".to_string(),
                reason: reason.to_string(),
                evidence: rel.clone(),
                is_appeasement: false,
            });
            saw_manifest = true;
        }
        if is_formal_file(rel) {
            saw_formal = true;
        }

        let before_rel = renamed_from.get(rel).map(String::as_str).unwrap_or(rel.as_str());
        let full = repo_top.join(rel);
        if !full.is_file() {
            if !opts.all_files {
                let before_raw = git_show_file(&repo_top, base_rev, before_rel);
                if is_formal_contract_ext(rel) || is_formal_contract_ext(before_rel) {
                    formal_appeasements.extend(graph_rope::detect_formal_contract_weakening(
                        rel,
                        before_raw.as_deref(),
                        None,
                    ));
                }
                if is_test_or_bench_path(rel) || is_test_or_bench_path(before_rel) {
                    if let (Some(lang), Some(bsrc)) =
                        (Lang::from_path(Path::new(before_rel)), before_raw.as_deref())
                    {
                        let before_parsed = cst::parse_source_with_config(
                            before_rel,
                            lang,
                            bsrc,
                            &triage_cfg.compiler_capability_macros,
                            Some(&query_pack),
                        );
                        let empty_after = cst::parse_source_with_config(
                            rel,
                            lang,
                            "",
                            &triage_cfg.compiler_capability_macros,
                            Some(&query_pack),
                        );
                        deleted_test_appeasements.extend(graph_rope::detect_appeasements(
                            Some(&before_parsed),
                            &empty_after,
                            Some(bsrc),
                            "",
                        ));
                    }
                }
            }
            continue;
        }

        let Ok(after_raw) = fs::read_to_string(&full) else {
            continue;
        };
        let before_raw = if opts.all_files {
            None
        } else {
            git_show_file(&repo_top, base_rev, before_rel)
        };
        if !opts.all_files && is_formal_contract_ext(rel) {
            formal_appeasements.extend(graph_rope::detect_formal_contract_weakening(
                rel,
                before_raw.as_deref(),
                Some(&after_raw),
            ));
        }

        let test_bench = is_test_or_bench_path(rel);
        let Some(lang) = Lang::from_path(Path::new(rel)) else {
            continue;
        };
        let parsed = cst::parse_source_with_config(
            rel,
            lang,
            &after_raw,
            &triage_cfg.compiler_capability_macros,
            Some(&query_pack),
        );
        let is_new_or_all = opts.all_files || new_files_set.contains(rel);
        let added_lines = compute_added_lines(
            &repo_top,
            rel,
            opts.base.as_deref(),
            is_new_or_all,
            parsed.lines_total,
        );
        let before_parsed = before_raw.as_deref().map(|src| {
            cst::parse_source_with_config(
                before_rel,
                lang,
                src,
                &triage_cfg.compiler_capability_macros,
                Some(&query_pack),
            )
        });
        let mut file_finding_lines: Vec<usize> = Vec::new();

        // CST-driven HIL hardware access check across Python, Rust, and Bash test/bench/HIL files.
        if test_bench
            && matches!(lang, Lang::Python | Lang::Rust | Lang::Bash)
            && !parsed.hil_open_hits.is_empty()
            && parsed.hil_lock_hits.is_empty()
        {
            let (open_line, open_snip) = &parsed.hil_open_hits[0];
            file_finding_lines.push(*open_line);
            let snip = truncate_utf8_chars(open_snip.trim(), 64);
            let evidence = if snip.is_empty() {
                format!("{rel}:{open_line}")
            } else {
                format!("{rel}:{open_line} ({snip})")
            };
            raw_findings.push(GateFinding {
                gate: "CG-18".to_string(),
                rule: "HIL hardware open without lock".to_string(),
                reason: "HIL/bench script opens hardware without a host OS/target lock".to_string(),
                evidence,
                is_appeasement: false,
            });
        }

        // Runtime declarative .scm query hits.
        for (gate, title, line, snippet) in &parsed.scm_gate_hits {
            if !is_new_or_all && !added_lines.contains(line) {
                continue;
            }
            file_finding_lines.push(*line);
            let snip = truncate_utf8_chars(snippet.trim(), 64);
            let evidence = if snip.is_empty() {
                format!("{rel}:{line}")
            } else {
                format!("{rel}:{line} ({snip})")
            };
            raw_findings.push(GateFinding {
                gate: gate.clone(),
                rule: title.clone(),
                reason: title.clone(),
                evidence,
                is_appeasement: false,
            });
        }

        // CG-03 / CG-17 conditional guards (exact unmasked CST text).
        for g in &parsed.guards {
            if g.is_header_include_guard || g.is_compiler_capability_only {
                continue;
            }
            if !added_lines.contains(&g.line) && !is_new_or_all {
                continue;
            }
            file_finding_lines.push(g.line);
            let snippet = truncate_utf8_chars(g.raw_text.trim(), 72);
            for gid in ["CG-03", "CG-17"] {
                raw_findings.push(GateFinding {
                    gate: gid.to_string(),
                    rule: "Conditional compilation guard".to_string(),
                    reason: format!("Conditional compilation guard ({snippet})"),
                    evidence: format!("{rel}:{} ({snippet})", g.line),
                    is_appeasement: false,
                });
            }
        }

        // CG-01 cognitive locality (no mechanical 800L/1200L hard fail; skip test/bench files).
        if !test_bench {
            let cog = cst::analyze_cognitive(&parsed, &triage_cfg.thresholds);
            for (name, line, depth) in &cog.overloaded_callables {
                file_finding_lines.push(*line);
                raw_findings.push(GateFinding {
                    gate: "CG-01".to_string(),
                    rule: "Overloaded callable nesting".to_string(),
                    reason: format!(
                        "Overloaded callable nesting depth={depth} (>= {}); extract intra-module helper",
                        triage_cfg.thresholds.max_callable_nesting
                    ),
                    evidence: format!("{rel}:{line} ({name}, depth={depth})"),
                    is_appeasement: false,
                });
            }
            if cog.state_islands.len() >= 2 {
                raw_findings.push(GateFinding {
                    gate: "CG-01".to_string(),
                    rule: "Disconnected state islands".to_string(),
                    reason: format!(
                        "Disconnected state islands ({} >= 2); consider capability split",
                        cog.state_islands.len()
                    ),
                    evidence: format!("{rel} (islands={})", cog.state_islands.len()),
                    is_appeasement: false,
                });
            }
            for (name, line, pub_super) in &cog.scattered_types {
                file_finding_lines.push(*line);
                raw_findings.push(GateFinding {
                    gate: "CG-01".to_string(),
                    rule: "Scattered pub(super) fields".to_string(),
                    reason: format!(
                        "Scattered state type (pub(super) fields={pub_super} >= {})",
                        triage_cfg.thresholds.max_pub_super_fields
                    ),
                    evidence: format!("{rel}:{line} ({name}, pub_super={pub_super})"),
                    is_appeasement: false,
                });
            }
            for (name, line, arity) in &cog.high_arity_callables {
                if high_arity_seen.insert((rel.clone(), *line, name.clone())) {
                    file_finding_lines.push(*line);
                    raw_findings.push(GateFinding {
                        gate: "CG-01".to_string(),
                        rule: "High-arity callable".to_string(),
                        reason: format!(
                            "High-arity callable (params={arity} >= {} or allow(too_many_arguments))",
                            triage_cfg.thresholds.max_callable_arity
                        ),
                        evidence: format!("{rel}:{line} ({name}, params={arity})"),
                        is_appeasement: false,
                    });
                }
            }
            if !cog.overloaded_callables.is_empty()
                || cog.state_islands.len() >= 2
                || !cog.scattered_types.is_empty()
                || !cog.high_arity_callables.is_empty()
            {
                cognitive_reports.push(cog);
            }
        }

        // Line-based findings from CST ParsedFile.
        {
            let mut hit_ctx = LineHitCtx {
                out: &mut raw_findings,
                finding_lines: &mut file_finding_lines,
                rel,
                added_lines: &added_lines,
                is_new_or_all,
            };
            push_line_hits(
                &mut hit_ctx,
                "CG-06",
                "External abort or unsafe teardown",
                "External abort or unsafe teardown hit",
                &parsed.cg06_abort_hits,
            );
            push_line_hits(
                &mut hit_ctx,
                "CG-07",
                "Dirty/busy flag without compare-clear or epoch fence",
                "Dirty/busy state flag without compare-clear or epoch fence",
                &parsed.cg07_dirty_hits,
            );
            if !test_bench {
                push_line_hits(
                    &mut hit_ctx,
                    "CG-09",
                    "Panic/unwrap path in non-test code",
                    "Panic/unwrap path in non-test code",
                    &parsed.cg09_panic_hits,
                );
                push_line_hits(
                    &mut hit_ctx,
                    "CG-10",
                    "Spawn on production path",
                    "Spawn on production path",
                    &parsed.cg10_spawn_hits,
                );
                push_line_hits(
                    &mut hit_ctx,
                    "CG-10",
                    "Heap allocation on production path",
                    "Heap allocation on production path",
                    &parsed.cg10_alloc_hits,
                );
            }
            push_line_hits(
                &mut hit_ctx,
                "CG-09",
                "Lint suppression attribute/pragma",
                "Lint suppression attribute/pragma",
                &parsed.lint_gags,
            );
            if !test_bench {
                for (line, text) in &parsed.error_swallows {
                    if !is_new_or_all && !added_lines.contains(line) {
                        continue;
                    }
                    hit_ctx.finding_lines.push(*line);
                    pending_error_swallows.push((
                        rel.clone(),
                        *line,
                        truncate_utf8_chars(text.trim(), 64),
                    ));
                }
            }
            push_line_hits(
                &mut hit_ctx,
                "CG-11",
                "Wall-clock API used",
                "Wall-clock API used; verify monotonic clock for timeouts/intervals",
                &parsed.cg11_wall_clock_hits,
            );
            push_line_hits(
                &mut hit_ctx,
                "CG-13",
                "Short timeout-polling wait",
                "Short timeout-polling wait hit",
                &parsed.cg13_short_timeout_hits,
            );
            push_line_hits(
                &mut hit_ctx,
                "CG-18",
                "Sleep synchronization hit",
                "Sleep synchronization hit",
                &parsed.cg18_sleep_hits,
            );
            push_line_hits(
                &mut hit_ctx,
                "CG-18",
                "Bare error assertion",
                "Bare error assertion without exact fault check",
                &parsed.cg18_bare_err_asserts,
            );
        }

        // Focal slices for Lite tier (and audit-pack), anchored on findings/callables rather than line 1 imports.
        if (tier == ModelTier::Lite || opts.audit_pack) && focal_slices.len() < 6 {
            if let Some(anchor_ln) =
                choose_focal_anchor_line(&parsed, &file_finding_lines, &added_lines, &after_raw)
            {
                if let Some(slice) = cst::build_focal_slice(
                    &repo_top,
                    rel,
                    &anchor_ln.to_string(),
                    tier,
                    &parsed,
                    &after_raw,
                ) {
                    let skey = (slice.file.clone(), slice.symbol.clone(), slice.start_line);
                    if focal_seen.insert(skey) {
                        focal_slices.push(slice);
                    }
                }
            }
        }

        all_parsed.push(parsed.clone());
        changed_pairs.push((before_parsed, parsed, before_raw, after_raw, added_lines));
    }

    // CG-18 doc-sync hint when formal files + manifests changed and ARCHITECTURE.md/README.md exists.
    if saw_formal && saw_manifest {
        let doc_target = if repo_top.join("ARCHITECTURE.md").is_file() {
            Some("ARCHITECTURE.md")
        } else if repo_top.join("README.md").is_file() {
            Some("README.md")
        } else {
            None
        };
        if let Some(doc) = doc_target {
            raw_findings.push(GateFinding {
                gate: "CG-18".to_string(),
                rule: "Formal spec doc sync".to_string(),
                reason: format!("Formal spec + manifest changed; verify doc sync with {doc}"),
                evidence: doc.to_string(),
                is_appeasement: false,
            });
        }
    }

    // CG-02 duplicates across changed files.
    for (sym, loc_a, loc_b) in
        cst::detect_cg02_duplicates(&all_parsed, &triage_cfg.boilerplate_symbols)
    {
        raw_findings.push(GateFinding {
            gate: "CG-02".to_string(),
            rule: "Duplicate symbol".to_string(),
            reason: format!("Duplicate symbol '{sym}' across files"),
            evidence: format!("{loc_a} <-> {loc_b} ({sym})"),
            is_appeasement: false,
        });
    }

    let neighbors = collect_neighbor_files(
        &repo_top,
        &changed_set,
        24,
        &triage_cfg.compiler_capability_macros,
        Some(&query_pack),
    );
    // Merge intra-file & co-modified parsed files into peer pool (deduped by path).
    let mut peer_pool: Vec<ParsedFile> = Vec::with_capacity(neighbors.len() + all_parsed.len());
    let mut peer_paths: BTreeSet<String> = BTreeSet::new();
    for pf in all_parsed.iter().chain(neighbors.iter()) {
        if peer_paths.insert(pf.path.clone()) {
            peer_pool.push(pf.clone());
        }
    }
    let mut rope = graph_rope::build_rope_context(
        &repo_top,
        &changed_pairs,
        &new_files,
        &peer_pool,
        triage_cfg.thresholds.rope_decay_gamma,
    );
    rope.field_peers = filter_and_dedup_field_peers(rope.field_peers, &changed_pairs, &peer_pool);
    if opts.all_files {
        rope.appeasements.clear();
    } else {
        rope.appeasements.extend(formal_appeasements);
        rope.appeasements.extend(deleted_test_appeasements);
    }

    let mut swallow_appeasement_locs: BTreeSet<(String, usize)> = BTreeSet::new();
    for a in &rope.appeasements {
        if a.kind == AppeasementKind::ErrorSwallow {
            swallow_appeasement_locs.insert((a.file.clone(), a.line));
        }
        let detail_snip = truncate_utf8_chars(a.detail.trim(), 72);
        raw_findings.push(GateFinding {
            gate: appeasement_gate(a.kind).to_string(),
            rule: "Appeasement delta".to_string(),
            reason: format!("[APPEASEMENT_SMELL] {:?}: {}", a.kind, a.detail),
            evidence: format!("{}:{} ({:?}: {detail_snip})", a.file, a.line, a.kind),
            is_appeasement: true,
        });
    }

    // Deduplicate CG-09 error_swallows on (file, line) pairs already emitted as AppeasementKind::ErrorSwallow.
    for (rel, line, snip) in pending_error_swallows {
        if swallow_appeasement_locs.contains(&(rel.clone(), line)) {
            continue;
        }
        let evidence = if snip.is_empty() {
            format!("{rel}:{line}")
        } else {
            format!("{rel}:{line} ({snip})")
        };
        raw_findings.push(GateFinding {
            gate: "CG-09".to_string(),
            rule: "Discarded/swallowed error".to_string(),
            reason: if snip.is_empty() {
                "Silent error swallow".to_string()
            } else {
                format!("Silent error swallow: {snip}")
            },
            evidence,
            is_appeasement: false,
        });
    }

    // Apply workspace/local/subdir exempt_gates policy overrides.
    let findings: Vec<GateFinding> = raw_findings
        .into_iter()
        .filter(|f| !exempt_gates.contains_key(&f.gate.to_ascii_uppercase()))
        .collect();

    let weighted_routes = graph_rope::match_weighted_routes(
        &repo_top,
        &changed_files,
        triage_cfg.thresholds.rope_decay_gamma,
    );
    let coarse_routes = match_coarse_routes(&coarse_cfg, &changed_files, opts.query.as_deref());
    let (routed_skills, wave_split_hint) = route_skills(
        &weighted_routes,
        &coarse_routes,
        &changed_files,
        opts.query.as_deref(),
        triage_cfg.thresholds.max_skills,
    );

    let mut local_docs_set = BTreeSet::new();
    let mut compile_dbs_set = BTreeSet::new();
    for wr in &weighted_routes {
        for d in &wr.local_docs {
            local_docs_set.insert(d.clone());
        }
        if let Some(ref db) = wr.compile_db {
            if !db.trim().is_empty() {
                compile_dbs_set.insert(db.clone());
            }
        }
    }
    let local_docs: Vec<String> = local_docs_set.into_iter().collect();
    let compile_dbs: Vec<String> = compile_dbs_set.into_iter().collect();

    let checklist_slices = build_checklist_slices(triage_cfg, &findings);
    let audit_shards = build_audit_shards(
        &findings,
        &focal_slices,
        triage_cfg.thresholds.audit_shard_max_gates,
    );

    if opts.base.is_none()
        && !opts.all_files
        && opts.query.is_none()
        && !opts.no_stamp
        && !changed_files.is_empty()
    {
        if let Err(e) = write_triage_stamp(
            &repo_top,
            &routed_skills,
            triage_cfg.thresholds.stamp_ttl_seconds,
        ) {
            eprintln!("WARN: failed to write triage stamp: {e}");
        }
    }

    Ok(TriageReport {
        repo: repo_top.to_string_lossy().to_string(),
        model_tier: tier,
        changed_files,
        policy_overrides,
        exempt_gates,
        push_on_commit,
        dirty_submodules,
        routed_skills,
        wave_split_hint,
        local_docs,
        compile_dbs,
        findings,
        rope,
        cognitive: cognitive_reports,
        checklist_slices,
        focal_slices,
        audit_shards,
    })
}

fn choose_focal_anchor_line(
    parsed: &ParsedFile,
    finding_lines: &[usize],
    added_lines: &BTreeSet<usize>,
    source: &str,
) -> Option<usize> {
    // 1. Smallest callable containing any triggered finding line.
    let mut best_finding_callable: Option<(usize, usize)> = None;
    for &ln in finding_lines {
        if let Some(c) = parsed
            .callables
            .iter()
            .filter(|c| c.start_line <= ln && ln <= c.end_line)
            .min_by_key(|c| c.end_line.saturating_sub(c.start_line))
        {
            let span = c.end_line.saturating_sub(c.start_line);
            if best_finding_callable.map(|(s, _)| span < s).unwrap_or(true) {
                best_finding_callable = Some((span, ln));
            }
        }
    }
    if let Some((_, ln)) = best_finding_callable {
        return Some(ln);
    }

    // 2. Smallest callable overlapping added lines.
    let mut best_added_callable: Option<(usize, usize)> = None;
    for c in &parsed.callables {
        if added_lines.range(c.start_line..=c.end_line).next().is_some() {
            let span = c.end_line.saturating_sub(c.start_line);
            if best_added_callable.map(|(s, _)| span < s).unwrap_or(true) {
                best_added_callable = Some((span, c.start_line));
            }
        }
    }
    if let Some((_, ln)) = best_added_callable {
        return Some(ln);
    }

    // 3. First triggered finding line.
    if let Some(&ln) = finding_lines.first() {
        return Some(ln);
    }

    // 4. First non-import, non-blank, non-comment added line.
    let lines: Vec<&str> = source.lines().collect();
    for &ln in added_lines {
        if let Some(txt) = ln.checked_sub(1).and_then(|idx| lines.get(idx)) {
            let t = txt.trim();
            if !t.is_empty()
                && !t.starts_with("use ")
                && !t.starts_with("#include")
                && !t.starts_with("import ")
                && !t.starts_with("from ")
                && !t.starts_with("//")
                && !t.starts_with('#')
            {
                return Some(ln);
            }
        }
    }
    added_lines.iter().next().copied()
}

fn enclosing_owner_at_line(pf: &ParsedFile, line: usize) -> Option<&str> {
    pf.callables
        .iter()
        .filter(|c| c.start_line <= line && line <= c.end_line)
        .min_by_key(|c| c.end_line.saturating_sub(c.start_line))
        .and_then(|c| c.owner_type.as_deref())
}

fn filter_and_dedup_field_peers(
    peers: Vec<crate::types::CoupledPeer>,
    changed_pairs: &[graph_rope::ChangedFilePair],
    peer_pool: &[ParsedFile],
) -> Vec<crate::types::CoupledPeer> {
    let mut by_path: BTreeMap<&str, &ParsedFile> = BTreeMap::new();
    for pf in peer_pool {
        by_path.insert(pf.path.as_str(), pf);
    }

    let mut touched_owners: BTreeMap<&str, BTreeSet<Option<&str>>> = BTreeMap::new();
    let mut self_added: BTreeSet<(&str, usize)> = BTreeSet::new();
    for (_bef, after, _braw, _araw, added) in changed_pairs {
        for acc in &after.field_accesses {
            if added.contains(&acc.line) {
                self_added.insert((after.path.as_str(), acc.line));
                let owner = enclosing_owner_at_line(after, acc.line);
                touched_owners
                    .entry(acc.field.as_str())
                    .or_default()
                    .insert(owner);
            }
        }
    }

    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for peer in peers {
        if self_added.contains(&(peer.file.as_str(), peer.line)) {
            continue;
        }
        if let Some(pf) = by_path.get(peer.file.as_str()) {
            if let Some(peer_owner) = enclosing_owner_at_line(pf, peer.line) {
                if let Some(owners) = touched_owners.get(peer.field.as_str()) {
                    let known_owners: Vec<&str> = owners.iter().filter_map(|o| *o).collect();
                    let has_unknown = owners.iter().any(|o| o.is_none());
                    if !has_unknown
                        && !known_owners.is_empty()
                        && !known_owners.contains(&peer_owner)
                    {
                        continue;
                    }
                }
            }
        }
        let key = (
            peer.file.clone(),
            peer.callable.clone(),
            peer.field.clone(),
            peer.line,
            peer.is_write,
        );
        if seen.insert(key) {
            out.push(peer);
        }
    }
    out
}

struct LineHitCtx<'a> {
    out: &'a mut Vec<GateFinding>,
    finding_lines: &'a mut Vec<usize>,
    rel: &'a str,
    added_lines: &'a BTreeSet<usize>,
    is_new_or_all: bool,
}

fn push_line_hits(
    ctx: &mut LineHitCtx<'_>,
    gate: &str,
    rule: &str,
    reason: &str,
    hits: &[(usize, String)],
) {
    for (line, text) in hits {
        if !ctx.is_new_or_all && !ctx.added_lines.contains(line) {
            continue;
        }
        ctx.finding_lines.push(*line);
        let snippet = truncate_utf8_chars(text.trim(), 64);
        let full_reason = if snippet.is_empty() {
            reason.to_string()
        } else {
            format!("{reason}: {snippet}")
        };
        let evidence = if snippet.is_empty() {
            format!("{}:{line}", ctx.rel)
        } else {
            format!("{}:{line} ({snippet})", ctx.rel)
        };
        ctx.out.push(GateFinding {
            gate: gate.to_string(),
            rule: rule.to_string(),
            reason: full_reason,
            evidence,
            is_appeasement: false,
        });
    }
}

fn truncate_utf8_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

pub fn cap_utf8_bytes(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let suffix = format!("\n... [truncated to {max_bytes}B budget; use --json for full detail]\n");
    if max_bytes <= suffix.len() {
        let mut end = max_bytes;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        return text[..end].to_string();
    }
    let limit = max_bytes - suffix.len();
    let mut end = limit;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    if let Some(nl) = text[..end].rfind('\n') {
        if nl > 0 {
            end = nl;
        }
    }
    let mut out = String::with_capacity(end + suffix.len());
    out.push_str(&text[..end]);
    out.push_str(&suffix);
    out
}

pub fn format_human_report(report: &TriageReport, thresholds: &TriageThresholds) -> String {
    let budget = thresholds.max_stdout_bytes;
    let mut header = String::new();
    header.push_str(&format!(
        "=== agy-gate triage: {} (tier={:?}, files={}) ===\n",
        report.repo,
        report.model_tier,
        report.changed_files.len()
    ));

    if !report.policy_overrides.is_empty() {
        header.push_str(&format!(
            "Policy overrides: {}\n",
            report.policy_overrides.join(", ")
        ));
    }
    if let Some(poc) = report.push_on_commit {
        header.push_str(&format!("Policy push_on_commit: {poc}\n"));
    }
    if !report.exempt_gates.is_empty() {
        let items: Vec<String> = report
            .exempt_gates
            .iter()
            .map(|(k, v)| format!("{k} ({v})"))
            .collect();
        header.push_str(&format!("Exempt gates: {}\n", items.join(", ")));
    }
    if !report.dirty_submodules.is_empty() {
        header.push_str(&format!(
            "WARNING: dirty submodules: {}\n",
            report.dirty_submodules.join(", ")
        ));
    }

    if !report.routed_skills.is_empty() {
        header.push_str("Required Domain Skills:\n");
        for sk in &report.routed_skills {
            if let Some(ref mcp) = sk.mcp_hint {
                header.push_str(&format!(
                    "  - {} (score={:.2}, {}) [mcp: {mcp}]\n",
                    sk.skill, sk.score, sk.evidence
                ));
            } else {
                header.push_str(&format!(
                    "  - {} (score={:.2}, {})\n",
                    sk.skill, sk.score, sk.evidence
                ));
            }
        }
    }
    if let Some(ref hint) = report.wave_split_hint {
        header.push_str(&format!("{hint}\n"));
    }
    if !report.local_docs.is_empty() {
        header.push_str(&format!("Local docs: {}\n", report.local_docs.join(", ")));
    }
    if !report.compile_dbs.is_empty() {
        header.push_str(&format!("Compile DBs: {}\n", report.compile_dbs.join(", ")));
    }
    if report.model_tier == ModelTier::Lite && !report.audit_shards.is_empty() {
        let summary: Vec<String> = report
            .audit_shards
            .iter()
            .map(|s| format!("#{}:{}", s.shard_id, s.gates.join("+")))
            .collect();
        header.push_str(&format!(
            "Audit shards ({}): {} (use --audit-pack)\n",
            report.audit_shards.len(),
            summary.join(", ")
        ));
    }

    if report.changed_files.is_empty() {
        header.push_str("No uncommitted changes. Use --base <rev> or --all-files to scan committed files.\n");
        return cap_utf8_bytes(&header, budget);
    }

    // Group findings by canonical (gate, group_key()).
    let mut grouped: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
    for f in &report.findings {
        grouped
            .entry((f.gate.as_str(), f.group_key()))
            .or_default()
            .push(f.evidence.as_str());
    }

    // Reserve exact UTF-8 byte budget for header + footer before rendering Findings lines.
    let show_nav = report.model_tier != ModelTier::Deep;
    let footer_candidates = [
        (4usize, usize::MAX, 420usize),
        (4, 140, 320),
        (2, 96, 240),
        (1, 64, 180),
        (0, 48, 120),
        (0, 0, 0),
    ];
    let mut footer = String::new();
    let mut focal_preview = String::new();
    let min_findings_reserve = if grouped.is_empty() { 12 } else { 700.min(budget / 2) };
    for &(max_nav, max_chk_chars, max_focal) in &footer_candidates {
        let cand_footer = build_human_footer(report, show_nav, max_nav, max_chk_chars);
        let cand_focal = if report.model_tier == ModelTier::Lite && max_focal > 0 {
            build_lite_focal_preview(report, max_focal)
        } else {
            String::new()
        };
        if header.len() + cand_footer.len() + cand_focal.len() + min_findings_reserve <= budget {
            footer = cand_footer;
            focal_preview = cand_focal;
            break;
        }
        footer = cand_footer;
        focal_preview = cand_focal;
    }
    if header.len() + footer.len() + focal_preview.len() > budget {
        focal_preview.clear();
    }
    if header.len() + footer.len() > budget {
        let avail = budget.saturating_sub(header.len());
        footer = build_human_footer(report, false, 0, 0);
        if footer.len() > avail {
            footer = cap_utf8_bytes(&footer, avail);
        }
    }

    let findings_budget = budget.saturating_sub(header.len() + footer.len() + focal_preview.len());
    let findings_sec = render_findings_section(
        &grouped,
        thresholds.max_samples_per_group.max(1),
        findings_budget,
    );

    let mut out = String::with_capacity(
        (header.len() + findings_sec.len() + focal_preview.len() + footer.len()).min(budget + 64),
    );
    out.push_str(&header);
    out.push_str(&findings_sec);
    out.push_str(&focal_preview);
    out.push_str(&footer);
    cap_utf8_bytes(&out, budget)
}

fn build_human_footer(
    report: &TriageReport,
    show_nav: bool,
    max_nav: usize,
    max_chk_chars: usize,
) -> String {
    let mut s = String::new();
    if show_nav && max_nav > 0 {
        if !report.rope.lifecycle_pairs.is_empty() {
            s.push_str("Paired Lifecycle Counterparts:\n");
            for pair in report.rope.lifecycle_pairs.iter().take(max_nav) {
                s.push_str(&format!(
                    "  - {}: {} (L{}) <-> {} (L{})\n",
                    pair.file,
                    pair.acquire_name,
                    pair.acquire_line,
                    pair.release_name,
                    pair.release_line
                ));
            }
        }
        if !report.rope.field_peers.is_empty() {
            s.push_str("Delta=1 Coupled Peers:\n");
            for peer in report.rope.field_peers.iter().take(max_nav) {
                s.push_str(&format!(
                    "  - {}:{} {} ({})\n",
                    peer.file, peer.line, peer.callable, peer.field
                ));
            }
        }
    }
    if !report.checklist_slices.is_empty() {
        s.push_str("Canonical Checklist Slice:\n");
        if max_chk_chars == 0 {
            let ids: Vec<&str> = report.checklist_slices.keys().map(String::as_str).collect();
            s.push_str(&format!("  - {}\n", ids.join(", ")));
        } else {
            for (gid, txt) in &report.checklist_slices {
                let compact = if max_chk_chars == usize::MAX {
                    txt.clone()
                } else {
                    truncate_utf8_chars(txt.trim(), max_chk_chars)
                };
                s.push_str(&format!("  - {gid}: {compact}\n"));
            }
        }
    }
    s
}

fn build_lite_focal_preview(report: &TriageReport, max_bytes: usize) -> String {
    if report.focal_slices.is_empty() || max_bytes < 48 {
        return String::new();
    }
    let slice = &report.focal_slices[0];
    let mut s = format!(
        "Focal Slice: {}:{} ({}-{})\n",
        slice.file, slice.symbol, slice.start_line, slice.end_line
    );
    for line in slice.content.lines().take(5) {
        let clipped = truncate_utf8_chars(line, 72);
        let row = format!("  {clipped}\n");
        if s.len() + row.len() > max_bytes {
            break;
        }
        s.push_str(&row);
    }
    if s.len() > max_bytes {
        return String::new();
    }
    s
}

fn render_findings_section(
    grouped: &BTreeMap<(&str, &str), Vec<&str>>,
    max_samples: usize,
    max_bytes: usize,
) -> String {
    if grouped.is_empty() {
        let line = "Findings: 0\n";
        return if line.len() <= max_bytes {
            line.to_string()
        } else {
            String::new()
        };
    }
    let attempts = [(max_samples, 56usize), (1usize, 36usize), (1usize, 0usize)];
    for (samples_cap, snip_cap) in attempts {
        let mut s = format!("Findings ({} groups):\n", grouped.len());
        let mut fits = true;
        for ((gate, rule), samples) in grouped {
            let line = if snip_cap == 0 {
                format!("  [{gate}] {rule} ({})\n", samples.len())
            } else {
                let shown: Vec<String> = samples
                    .iter()
                    .take(samples_cap)
                    .map(|e| truncate_utf8_chars(e, snip_cap))
                    .collect();
                let extra = samples.len().saturating_sub(shown.len());
                if extra > 0 {
                    format!(
                        "  [{gate}] {rule}: {} (+{extra} more)\n",
                        shown.join(", ")
                    )
                } else {
                    format!("  [{gate}] {rule}: {}\n", shown.join(", "))
                }
            };
            if s.len() + line.len() > max_bytes {
                fits = false;
                break;
            }
            s.push_str(&line);
        }
        if fits {
            return s;
        }
    }
    // Last-resort compact packing preserving as many groups as fit + gate summary tail.
    let mut s = format!("Findings ({} groups):\n", grouped.len());
    let mut shown_groups = 0usize;
    let mut rem_gates: BTreeSet<&str> = BTreeSet::new();
    let entries: Vec<_> = grouped.iter().collect();
    for (idx, ((gate, rule), samples)) in entries.iter().enumerate() {
        let line = format!("  [{gate}] {} ({})\n", truncate_utf8_chars(rule, 40), samples.len());
        let reserve_tail = if idx + 1 < entries.len() { 48 } else { 0 };
        if s.len() + line.len() + reserve_tail <= max_bytes {
            s.push_str(&line);
            shown_groups += 1;
        } else {
            rem_gates.insert(gate);
        }
    }
    let rem = entries.len().saturating_sub(shown_groups);
    if rem > 0 {
        let gates_str = rem_gates.into_iter().collect::<Vec<_>>().join(", ");
        let tail = format!("  ... (+{rem} more groups: {gates_str})\n");
        if s.len() + tail.len() <= max_bytes {
            s.push_str(&tail);
        }
    }
    s
}

pub fn format_audit_pack(report: &TriageReport, thresholds: &TriageThresholds) -> String {
    let mut out = String::new();
    out.push_str("# Audit Pack\n\n");
    out.push_str(&format!("- repo: `{}`\n", report.repo));
    out.push_str(&format!("- tier: `{:?}`\n\n", report.model_tier));

    out.push_str("## Policy Overrides\n");
    if report.policy_overrides.is_empty() && report.push_on_commit.is_none() {
        out.push_str("- none\n\n");
    } else {
        for p in &report.policy_overrides {
            out.push_str(&format!("- `{p}`\n"));
        }
        if let Some(poc) = report.push_on_commit {
            out.push_str(&format!("- `push_on_commit`: `{poc}`\n"));
        }
        out.push('\n');
    }

    out.push_str("## Exempt Gates\n");
    if report.exempt_gates.is_empty() {
        out.push_str("- none\n\n");
    } else {
        for (g, r) in &report.exempt_gates {
            out.push_str(&format!("- `{g}`: {r}\n"));
        }
        out.push('\n');
    }

    if !report.local_docs.is_empty() {
        out.push_str("## Local Docs\n");
        for d in &report.local_docs {
            out.push_str(&format!("- `{d}`\n"));
        }
        out.push('\n');
    }

    if !report.compile_dbs.is_empty() {
        out.push_str("## Compile DBs\n");
        for db in &report.compile_dbs {
            out.push_str(&format!("- `{db}`\n"));
        }
        out.push('\n');
    }

    if !report.dirty_submodules.is_empty() {
        out.push_str("## Dirty Submodules\n");
        for s in &report.dirty_submodules {
            out.push_str(&format!("- `{s}`\n"));
        }
        out.push('\n');
    }

    out.push_str("## Diff Stat\n");
    out.push_str(&format!("- files_changed: {}\n", report.changed_files.len()));
    for f in &report.changed_files {
        out.push_str(&format!("- `{f}`\n"));
    }
    out.push('\n');

    out.push_str("## Appeasement Deltas\n");
    if report.rope.appeasements.is_empty() {
        out.push_str("- none\n\n");
    } else {
        for a in &report.rope.appeasements {
            out.push_str(&format!("- `{:?}` `{}:{}` {}\n", a.kind, a.file, a.line, a.detail));
        }
        out.push('\n');
    }

    out.push_str("## Delta=1 Coupled Peers & Lifecycle Pairs\n");
    if report.rope.field_peers.is_empty()
        && report.rope.lifecycle_pairs.is_empty()
        && report.rope.distant_layer_notes.is_empty()
    {
        out.push_str("- none\n\n");
    } else {
        for p in &report.rope.field_peers {
            out.push_str(&format!(
                "- peer `{}:{}` `{}` field=`{}` write={}\n",
                p.file, p.line, p.callable, p.field, p.is_write
            ));
        }
        for l in &report.rope.lifecycle_pairs {
            out.push_str(&format!(
                "- lifecycle `{}` `{}:{}` <-> `{}:{}`\n",
                l.file, l.acquire_name, l.acquire_line, l.release_name, l.release_line
            ));
        }
        for note in &report.rope.distant_layer_notes {
            out.push_str(&format!("- distant_layer: {note}\n"));
        }
        out.push('\n');
    }

    out.push_str("## Cognitive Locality\n");
    if report.cognitive.is_empty() {
        out.push_str("- none\n\n");
    } else {
        for c in &report.cognitive {
            out.push_str(&format!(
                "- `{}` overloaded={} islands={} scattered={} high_arity={}\n",
                c.file,
                c.overloaded_callables.len(),
                c.state_islands.len(),
                c.scattered_types.len(),
                c.high_arity_callables.len()
            ));
        }
        out.push('\n');
    }

    if report.model_tier == ModelTier::Lite || !report.focal_slices.is_empty() {
        out.push_str("## Focal Slices\n");
        if report.focal_slices.is_empty() {
            out.push_str("- none\n\n");
        } else {
            for s in &report.focal_slices {
                out.push_str(&format!(
                    "### `{}:{}` ({}-{})\n```\n{}\n```\n",
                    s.file, s.symbol, s.start_line, s.end_line, s.content
                ));
                if !s.related_locations.is_empty() {
                    out.push_str("Related locations:\n");
                    for loc in &s.related_locations {
                        out.push_str(&format!("- `{loc}`\n"));
                    }
                }
                out.push('\n');
            }
        }
    }

    out.push_str("## Audit Shards\n");
    let shards = if report.audit_shards.is_empty() && !report.findings.is_empty() {
        build_audit_shards(
            &report.findings,
            &report.focal_slices,
            thresholds.audit_shard_max_gates,
        )
    } else {
        report.audit_shards.clone()
    };
    if shards.is_empty() {
        out.push_str("- none\n");
    } else {
        for sh in &shards {
            out.push_str(&format!(
                "### Shard {} (`{}`)\n",
                sh.shard_id,
                sh.gates.join(", ")
            ));
            for f in &sh.findings {
                out.push_str(&format!("- `[{}]` `{}` {}\n", f.gate, f.evidence, f.reason));
            }
            out.push('\n');
        }
    }
    out
}
