use crate::cst;
use crate::graph_rope;
use crate::types::{
    AppeasementKind, AuditShard, CoarseRoutesConfig, CognitiveReport, FocalSlice, GateFinding,
    Lang, LocalAgyConfig, ModelTier, ParsedFile, RopeContext, RoutedSkill, TriageConfig,
    TriageReport, TriageThresholds, WeightedRoute,
};
use globset::{Glob, GlobSetBuilder};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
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
    let repo_top = git_toplevel(&opts.repo).unwrap_or_else(|| opts.repo.clone());
    let rel = normalize_slash(&opts.file);
    let full = repo_top.join(&rel);
    let source = match fs::read_to_string(&full) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ERROR: cannot read '{}': {e}", full.display());
            return 1;
        }
    };
    let Some(parsed) = cst::parse_file(&repo_top, &rel) else {
        eprintln!("ERROR: unsupported or unparseable file '{rel}'");
        return 1;
    };
    let tier = ModelTier::from_model_name(None, opts.tier.as_deref());
    let Some(slice) =
        cst::build_focal_slice(&repo_top, &rel, &opts.symbol, tier, &parsed, &source)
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
        if matches!(x, b'R' | b'C') || matches!(y, b'R' | b'C') {
            if let Some(orig_bytes) = parts.next() {
                let orig = normalize_slash(&String::from_utf8_lossy(orig_bytes));
                if !orig.is_empty() {
                    paths.insert(orig);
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

pub fn discover_policy_overrides(repo_top: &Path) -> (Vec<String>, BTreeMap<String, String>) {
    let mut policy_files = Vec::new();
    let mut exempt_gates: BTreeMap<String, String> = BTreeMap::new();

    for name in ["AGENTS.md", "GEMINI.md"] {
        if repo_top.join(name).is_file() {
            policy_files.push(name.to_string());
        }
    }

    let parent_container = repo_top.parent().filter(|p| looks_like_workspace_container(p));
    if let Some(parent) = parent_container {
        for name in ["AGENTS.md", "GEMINI.md"] {
            if parent.join(name).is_file() {
                policy_files.push(format!("../{name}"));
            }
        }
        for cfg_rel in [".agy.toml", ".agy/project.toml"] {
            if let Ok(raw) = fs::read_to_string(parent.join(cfg_rel)) {
                if let Ok(cfg) = toml::from_str::<LocalAgyConfig>(&raw) {
                    for (gate, reason) in cfg.policy.exempt_gates {
                        exempt_gates.insert(gate.to_ascii_uppercase(), reason);
                    }
                }
            }
        }
    }

    // Repo-local overrides take precedence over parent workspace container.
    for cfg_rel in [".agy.toml", ".agy/project.toml"] {
        if let Ok(raw) = fs::read_to_string(repo_top.join(cfg_rel)) {
            if let Ok(cfg) = toml::from_str::<LocalAgyConfig>(&raw) {
                for (gate, reason) in cfg.policy.exempt_gates {
                    exempt_gates.insert(gate.to_ascii_uppercase(), reason);
                }
            }
        }
    }

    (policy_files, exempt_gates)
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
        || norm_lower.ends_with(".smt2")
}

pub fn check_hil_lock(source: &str) -> bool {
    static LOCK_RE: OnceLock<Regex> = OnceLock::new();
    let re = LOCK_RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:hil|bench|hw|target)_[a-z0-9_]*lock\b|\bflock\b|\bmsvcrt\.locking\b|\bFileLock\b",
        )
        .expect("valid HIL lock regex")
    });
    re.is_match(source)
}

pub fn opens_hil_hardware(source: &str) -> bool {
    static HW_RE: OnceLock<Regex> = OnceLock::new();
    let re = HW_RE.get_or_init(|| {
        Regex::new(
            r"(?i)\bserial\.Serial\b|\busb\.core\.find\b|\bpylink\b|\bpyocd\b|\bopenocd\b|\bhid\.device\b|\besptool\b|\bJLink\b",
        )
        .expect("valid HIL hw regex")
    });
    re.is_match(source)
}

pub fn match_coarse_routes(
    cfg: &CoarseRoutesConfig,
    changed_files: &[String],
    query: Option<&str>,
) -> Vec<RoutedSkill> {
    let mut best: BTreeMap<String, (f64, String)> = BTreeMap::new();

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
                    .or_insert_with(|| (score, format!("coarse:{} ({rel})", rule.id)));
                if score > entry.0 {
                    *entry = (score, format!("coarse:{} ({rel})", rule.id));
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
                        .or_insert_with(|| (1.2, format!("query:{kw}")));
                }
            }
        }
    }

    let mut out: Vec<RoutedSkill> = best
        .into_iter()
        .map(|(skill, (score, evidence))| RoutedSkill {
            skill,
            score,
            evidence,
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
    let mut merged: BTreeMap<String, (f64, String)> = BTreeMap::new();

    for wr in weighted {
        for sk in &wr.skills {
            let entry = merged
                .entry(sk.clone())
                .or_insert_with(|| (wr.weight, format!("rope:d={} ({})", wr.distance, wr.source_config)));
            if wr.weight > entry.0 {
                *entry = (
                    wr.weight,
                    format!("rope:d={} ({})", wr.distance, wr.source_config),
                );
            }
        }
    }

    for cr in coarse {
        let entry = merged
            .entry(cr.skill.clone())
            .or_insert_with(|| (cr.score, cr.evidence.clone()));
        if cr.score > entry.0 {
            *entry = (cr.score, cr.evidence.clone());
        }
    }

    // Only route systems-architecture on explicit --query or 0->1 ADR files (docs/adr/).
    let has_adr = changed_files
        .iter()
        .any(|f| normalize_slash(f).to_ascii_lowercase().contains("docs/adr/"));
    if has_adr {
        merged
            .entry("systems-architecture".to_string())
            .or_insert_with(|| (1.1, "adr:docs/adr/".to_string()));
    } else if let Some(q) = query {
        let ql = q.to_ascii_lowercase();
        if ql.contains("architecture") || ql.contains("adr") || ql.contains("boundary") {
            merged
                .entry("systems-architecture".to_string())
                .or_insert_with(|| (1.1, "query:architecture".to_string()));
        }
    }

    let mut skills: Vec<RoutedSkill> = merged
        .into_iter()
        .map(|(skill, (score, evidence))| RoutedSkill {
            skill,
            score,
            evidence,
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
                    if matches!(first, '+' | '-' | 'U' | 'M') {
                        let rest = line[1..].trim();
                        if let Some(path) = rest.split_whitespace().nth(1) {
                            dirty.insert(format!("{first}{path}"));
                        }
                    }
                }
            }
        }
    }

    let mut diff_args: Vec<&str> = vec!["-c", "core.quotepath=false", "diff"];
    if let Some(b) = base_ref {
        diff_args.push(b);
    }
    if let Ok(out) = clean_git_cmd(repo_top).args(&diff_args).output() {
        if out.status.success() {
            scan_diff_for_gitlinks(&String::from_utf8_lossy(&out.stdout), &mut dirty);
        }
    }
    if base_ref.is_none() {
        if let Ok(out) = clean_git_cmd(repo_top)
            .args(["-c", "core.quotepath=false", "diff", "--cached"])
            .output()
        {
            if out.status.success() {
                scan_diff_for_gitlinks(&String::from_utf8_lossy(&out.stdout), &mut dirty);
            }
        }
    }
    dirty.into_iter().collect()
}

fn scan_diff_for_gitlinks(diff_text: &str, out: &mut BTreeSet<String>) {
    let mut current_file: Option<String> = None;
    for line in diff_text.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            if let Some(b_part) = rest.split(" b/").nth(1) {
                current_file = Some(b_part.trim().to_string());
            }
        } else if line.contains("Subproject commit") || line.contains("mode 160000") {
            if let Some(ref f) = current_file {
                out.insert(f.clone());
            }
        }
    }
}

fn list_changed_files(
    repo_top: &Path,
    base: Option<&str>,
    all_files: bool,
) -> Result<(Vec<String>, BTreeSet<String>), String> {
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
        return Ok((set.into_iter().collect(), BTreeSet::new()));
    }

    let mut changed = BTreeSet::new();
    let mut new_files = BTreeSet::new();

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
        parse_name_status_z(&out.stdout, &mut changed, &mut new_files);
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
            if matches!(x, b'R' | b'C') || matches!(y, b'R' | b'C') {
                let _ = parts.next();
            }
            // Skip pure deletions from content analysis while keeping path visible?
            changed.insert(rel.clone());
            if (x == b'?' && y == b'?') || x == b'A' {
                new_files.insert(rel);
            }
        }
    }

    Ok((changed.into_iter().collect(), new_files))
}

fn parse_name_status_z(raw: &[u8], changed: &mut BTreeSet<String>, new_files: &mut BTreeSet<String>) {
    let mut parts = raw.split(|&b| b == 0).peekable();
    while let Some(status_bytes) = parts.next() {
        if status_bytes.is_empty() {
            continue;
        }
        let code = status_bytes[0];
        let Some(p1) = parts.next() else { break };
        let path = if matches!(code, b'R' | b'C') {
            let Some(p2) = parts.next() else { break };
            normalize_slash(&String::from_utf8_lossy(p2))
        } else {
            normalize_slash(&String::from_utf8_lossy(p1))
        };
        if !path.is_empty() {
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
            if !p.is_file() || Lang::from_path(&p).is_none() {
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
            if let Some(pf) = cst::parse_file(repo_top, &rel) {
                neighbors.push(pf);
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
    let tier = ModelTier::from_model_name(None, opts.tier.as_deref());

    if let Some(ref q) = opts.query {
        let coarse = match_coarse_routes(&coarse_cfg, &[], Some(q));
        let (routed_skills, wave_split_hint) =
            route_skills(&[], &coarse, &[], Some(q), triage_cfg.thresholds.max_skills);
        return Ok(TriageReport {
            repo: opts.repo.to_string_lossy().to_string(),
            model_tier: tier,
            changed_files: Vec::new(),
            policy_overrides: Vec::new(),
            exempt_gates: BTreeMap::new(),
            dirty_submodules: Vec::new(),
            routed_skills,
            wave_split_hint,
            local_docs: Vec::new(),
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
        let children = find_child_git_repos(&opts.repo, 2);
        let list = if children.is_empty() {
            "none".to_string()
        } else {
            children
                .iter()
                .map(|p| {
                    p.strip_prefix(&opts.repo)
                        .unwrap_or(p)
                        .to_string_lossy()
                        .replace('\\', "/")
                })
                .collect::<Vec<_>>()
                .join(", ")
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

    let (policy_overrides, exempt_gates) = discover_policy_overrides(&repo_top);
    let dirty_submodules = detect_dirty_submodules(&repo_top, opts.base.as_deref());
    let (changed_files, new_files_set) =
        list_changed_files(&repo_top, opts.base.as_deref(), opts.all_files)
            .map_err(|e| (1, format!("ERROR: {e}")))?;
    let changed_set: BTreeSet<String> = changed_files.iter().cloned().collect();
    let new_files: Vec<String> = new_files_set.iter().cloned().collect();

    let mut raw_findings: Vec<GateFinding> = Vec::new();
    let mut cognitive_reports: Vec<CognitiveReport> = Vec::new();
    let mut changed_pairs: Vec<graph_rope::ChangedFilePair> =
        Vec::new();
    let mut all_parsed: Vec<ParsedFile> = Vec::new();
    let mut focal_slices: Vec<FocalSlice> = Vec::new();
    let mut saw_formal = false;
    let mut saw_manifest = false;
    let mut high_arity_seen: BTreeSet<(String, String)> = BTreeSet::new();
    let base_rev = opts.base.as_deref().unwrap_or("HEAD");

    for rel in &changed_files {
        for (gate, reason) in classify_manifest_gates(rel) {
            raw_findings.push(GateFinding {
                gate: gate.to_string(),
                reason: reason.to_string(),
                evidence: rel.clone(),
                is_appeasement: false,
            });
            saw_manifest = true;
        }
        if is_formal_file(rel) {
            saw_formal = true;
        }

        let full = repo_top.join(rel);
        if !full.is_file() {
            continue;
        }
        let Ok(after_raw) = fs::read_to_string(&full) else {
            continue;
        };
        let test_bench = is_test_or_bench_path(rel);
        let norm_lower = normalize_slash(rel).to_ascii_lowercase();
        if test_bench
            && norm_lower.ends_with(".py")
            && opens_hil_hardware(&after_raw)
            && !check_hil_lock(&after_raw)
        {
            raw_findings.push(GateFinding {
                gate: "CG-18".to_string(),
                reason: "HIL/bench script opens hardware without a host OS/target lock".to_string(),
                evidence: rel.clone(),
                is_appeasement: false,
            });
        }

        let Some(lang) = Lang::from_path(Path::new(rel)) else {
            continue;
        };
        let parsed = cst::parse_source(rel, lang, &after_raw);
        let is_new_or_all = opts.all_files || new_files_set.contains(rel);
        let added_lines =
            compute_added_lines(&repo_top, rel, opts.base.as_deref(), is_new_or_all, parsed.lines_total);

        let before_raw = if opts.all_files {
            None
        } else {
            git_show_file(&repo_top, base_rev, rel)
        };
        let before_parsed = before_raw
            .as_deref()
            .map(|src| cst::parse_source(rel, lang, src));

        // CG-03 / CG-17 conditional guards (exact unmasked CST text).
        for g in &parsed.guards {
            if g.is_header_include_guard || g.is_compiler_capability_only {
                continue;
            }
            if !added_lines.contains(&g.line) && !is_new_or_all {
                continue;
            }
            let snippet = truncate_utf8_chars(g.raw_text.trim(), 72);
            for gid in ["CG-03", "CG-17"] {
                raw_findings.push(GateFinding {
                    gate: gid.to_string(),
                    reason: format!("Conditional compilation guard ({snippet})"),
                    evidence: format!("{rel}:{}", g.line),
                    is_appeasement: false,
                });
            }
        }

        // CG-01 cognitive locality (no mechanical 800L/1200L hard fail; skip test/bench files).
        if !test_bench {
            let cog = cst::analyze_cognitive(&parsed, &triage_cfg.thresholds);
            for (name, line, depth) in &cog.overloaded_callables {
                raw_findings.push(GateFinding {
                    gate: "CG-01".to_string(),
                    reason: format!(
                        "Overloaded callable nesting depth={depth} (>= {}); extract intra-module helper",
                        triage_cfg.thresholds.max_callable_nesting
                    ),
                    evidence: format!("{rel}:{line} ({name})"),
                    is_appeasement: false,
                });
            }
            if cog.state_islands.len() >= 2 {
                raw_findings.push(GateFinding {
                    gate: "CG-01".to_string(),
                    reason: format!(
                        "Disconnected state islands ({} >= 2); consider capability split",
                        cog.state_islands.len()
                    ),
                    evidence: rel.clone(),
                    is_appeasement: false,
                });
            }
            for (name, line, pub_super) in &cog.scattered_types {
                raw_findings.push(GateFinding {
                    gate: "CG-01".to_string(),
                    reason: format!(
                        "Scattered state type (pub(super) fields={pub_super} >= {})",
                        triage_cfg.thresholds.max_pub_super_fields
                    ),
                    evidence: format!("{rel}:{line} ({name})"),
                    is_appeasement: false,
                });
            }
            for (name, line, arity) in &cog.high_arity_callables {
                if high_arity_seen.insert((rel.clone(), name.clone())) {
                    raw_findings.push(GateFinding {
                        gate: "CG-01".to_string(),
                        reason: format!(
                            "High-arity callable (params={arity} >= {} or allow(too_many_arguments))",
                            triage_cfg.thresholds.max_callable_arity
                        ),
                        evidence: format!("{rel}:{line} ({name})"),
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
        push_line_hits(
            &mut raw_findings,
            rel,
            "CG-06",
            "External abort or unsafe teardown hit",
            &parsed.cg06_abort_hits,
            &added_lines,
            is_new_or_all,
        );
        push_line_hits(
            &mut raw_findings,
            rel,
            "CG-07",
            "Dirty/busy state flag without compare-clear or epoch fence",
            &parsed.cg07_dirty_hits,
            &added_lines,
            is_new_or_all,
        );
        if !test_bench {
            push_line_hits(
                &mut raw_findings,
                rel,
                "CG-09",
                "Panic/unwrap path in non-test code",
                &parsed.cg09_panic_hits,
                &added_lines,
                is_new_or_all,
            );
            push_line_hits(
                &mut raw_findings,
                rel,
                "CG-10",
                "Spawn on production path",
                &parsed.cg10_spawn_hits,
                &added_lines,
                is_new_or_all,
            );
            push_line_hits(
                &mut raw_findings,
                rel,
                "CG-10",
                "Heap allocation on production path",
                &parsed.cg10_alloc_hits,
                &added_lines,
                is_new_or_all,
            );
        }
        push_line_hits(
            &mut raw_findings,
            rel,
            "CG-09",
            "Lint suppression attribute/pragma",
            &parsed.lint_gags,
            &added_lines,
            is_new_or_all,
        );
        if !test_bench {
            push_line_hits(
                &mut raw_findings,
                rel,
                "CG-09",
                "Silent error swallow",
                &parsed.error_swallows,
                &added_lines,
                is_new_or_all,
            );
        }
        push_line_hits(
            &mut raw_findings,
            rel,
            "CG-11",
            "Wall-clock API used; verify monotonic clock for timeouts/intervals",
            &parsed.cg11_wall_clock_hits,
            &added_lines,
            is_new_or_all,
        );
        push_line_hits(
            &mut raw_findings,
            rel,
            "CG-13",
            "Short timeout-polling wait hit",
            &parsed.cg13_short_timeout_hits,
            &added_lines,
            is_new_or_all,
        );
        push_line_hits(
            &mut raw_findings,
            rel,
            "CG-18",
            "Sleep synchronization hit",
            &parsed.cg18_sleep_hits,
            &added_lines,
            is_new_or_all,
        );
        push_line_hits(
            &mut raw_findings,
            rel,
            "CG-18",
            "Bare error assertion without exact fault check",
            &parsed.cg18_bare_err_asserts,
            &added_lines,
            is_new_or_all,
        );

        // Focal slices for Lite tier (and audit-pack).
        if (tier == ModelTier::Lite || opts.audit_pack) && focal_slices.len() < 6 {
            if let Some(&first_ln) = added_lines.iter().next() {
                if let Some(slice) = cst::build_focal_slice(
                    &repo_top,
                    rel,
                    &first_ln.to_string(),
                    tier,
                    &parsed,
                    &after_raw,
                ) {
                    focal_slices.push(slice);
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
            reason: format!("Duplicate symbol '{sym}' across files"),
            evidence: format!("{loc_a} <-> {loc_b}"),
            is_appeasement: false,
        });
    }

    let neighbors = collect_neighbor_files(&repo_top, &changed_set, 24);
    let mut rope = graph_rope::build_rope_context(
        &repo_top,
        &changed_pairs,
        &new_files,
        &neighbors,
        triage_cfg.thresholds.rope_decay_gamma,
    );
    if opts.all_files {
        rope.appeasements.clear();
    }

    for a in &rope.appeasements {
        raw_findings.push(GateFinding {
            gate: appeasement_gate(a.kind).to_string(),
            reason: format!("[APPEASEMENT_SMELL] {:?}: {}", a.kind, a.detail),
            evidence: format!("{}:{}", a.file, a.line),
            is_appeasement: true,
        });
    }

    // Apply workspace/local exempt_gates policy overrides.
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
    for wr in &weighted_routes {
        for d in &wr.local_docs {
            local_docs_set.insert(d.clone());
        }
    }
    let local_docs: Vec<String> = local_docs_set.into_iter().collect();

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
        dirty_submodules,
        routed_skills,
        wave_split_hint,
        local_docs,
        findings,
        rope,
        cognitive: cognitive_reports,
        checklist_slices,
        focal_slices,
        audit_shards,
    })
}

fn push_line_hits(
    out: &mut Vec<GateFinding>,
    rel: &str,
    gate: &str,
    reason: &str,
    hits: &[(usize, String)],
    added_lines: &BTreeSet<usize>,
    is_new_or_all: bool,
) {
    for (line, text) in hits {
        if !is_new_or_all && !added_lines.contains(line) {
            continue;
        }
        let snippet = truncate_utf8_chars(text.trim(), 64);
        let full_reason = if snippet.is_empty() {
            reason.to_string()
        } else {
            format!("{reason}: {snippet}")
        };
        out.push(GateFinding {
            gate: gate.to_string(),
            reason: full_reason,
            evidence: format!("{rel}:{line}"),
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
    let mut out = String::new();
    out.push_str(&format!(
        "=== agy-gate triage: {} (tier={:?}, files={}) ===\n",
        report.repo,
        report.model_tier,
        report.changed_files.len()
    ));

    if !report.policy_overrides.is_empty() {
        out.push_str(&format!(
            "Policy overrides: {}\n",
            report.policy_overrides.join(", ")
        ));
    }
    if !report.exempt_gates.is_empty() {
        let items: Vec<String> = report
            .exempt_gates
            .iter()
            .map(|(k, v)| format!("{k} ({v})"))
            .collect();
        out.push_str(&format!("Exempt gates: {}\n", items.join(", ")));
    }
    if !report.dirty_submodules.is_empty() {
        out.push_str(&format!(
            "WARNING: dirty submodules: {}\n",
            report.dirty_submodules.join(", ")
        ));
    }

    if !report.routed_skills.is_empty() {
        out.push_str("Required Domain Skills:\n");
        for sk in &report.routed_skills {
            out.push_str(&format!(
                "  - {} (score={:.2}, {})\n",
                sk.skill, sk.score, sk.evidence
            ));
        }
    }
    if let Some(ref hint) = report.wave_split_hint {
        out.push_str(&format!("{hint}\n"));
    }
    if !report.local_docs.is_empty() {
        out.push_str(&format!("Local docs: {}\n", report.local_docs.join(", ")));
    }

    if report.changed_files.is_empty() {
        out.push_str("No uncommitted changes. Use --base <rev> or --all-files to scan committed files.\n");
        return cap_utf8_bytes(&out, thresholds.max_stdout_bytes);
    }

    // Group findings by (gate, reason) with max_samples_per_group cap.
    let mut grouped: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
    for f in &report.findings {
        grouped
            .entry((f.gate.as_str(), f.reason.as_str()))
            .or_default()
            .push(f.evidence.as_str());
    }

    if grouped.is_empty() {
        out.push_str("Findings: 0\n");
    } else {
        out.push_str(&format!("Findings ({} groups):\n", grouped.len()));
        let max_samples = thresholds.max_samples_per_group.max(1);
        for ((gate, reason), samples) in grouped {
            let shown: Vec<&str> = samples.iter().copied().take(max_samples).collect();
            let extra = samples.len().saturating_sub(shown.len());
            if extra > 0 {
                out.push_str(&format!(
                    "  [{gate}] {reason}: {} (+{extra} more)\n",
                    shown.join(", ")
                ));
            } else {
                out.push_str(&format!(
                    "  [{gate}] {reason}: {}\n",
                    shown.join(", ")
                ));
            }
        }
    }

    if !report.rope.lifecycle_pairs.is_empty() {
        out.push_str("Paired Lifecycle Counterparts:\n");
        for pair in report.rope.lifecycle_pairs.iter().take(4) {
            out.push_str(&format!(
                "  - {}: {} (L{}) <-> {} (L{})\n",
                pair.file, pair.acquire_name, pair.acquire_line, pair.release_name, pair.release_line
            ));
        }
    }
    if !report.rope.field_peers.is_empty() {
        out.push_str("Delta=1 Coupled Peers:\n");
        for peer in report.rope.field_peers.iter().take(4) {
            out.push_str(&format!(
                "  - {}:{} {} ({})\n",
                peer.file,
                peer.line,
                peer.callable,
                peer.field
            ));
        }
    }
    if !report.checklist_slices.is_empty() {
        out.push_str("Canonical Checklist Slice:\n");
        for (gid, txt) in &report.checklist_slices {
            out.push_str(&format!("  - {gid}: {txt}\n"));
        }
    }

    cap_utf8_bytes(&out, thresholds.max_stdout_bytes)
}

pub fn format_audit_pack(report: &TriageReport, thresholds: &TriageThresholds) -> String {
    let mut out = String::new();
    out.push_str("# Audit Pack\n\n");
    out.push_str(&format!("- repo: `{}`\n", report.repo));
    out.push_str(&format!("- tier: `{:?}`\n\n", report.model_tier));

    out.push_str("## Policy Overrides\n");
    if report.policy_overrides.is_empty() {
        out.push_str("- none\n\n");
    } else {
        for p in &report.policy_overrides {
            out.push_str(&format!("- `{p}`\n"));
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
    if report.rope.field_peers.is_empty() && report.rope.lifecycle_pairs.is_empty() {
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
                    "### `{}:{}` ({}-{})\n```\n{}\n```\n\n",
                    s.file, s.symbol, s.start_line, s.end_line, s.content
                ));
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
