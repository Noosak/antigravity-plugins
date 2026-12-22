use crate::config_spi::{
    self, EffectiveFilePolicy, ScopedPolicyIndex, WorkspaceConfigBundle,
};
use crate::cst;
use crate::dag_z3;
use crate::graph_rope;
use crate::types::{
    AppeasementDelta, AppeasementKind, AuditShard, CoarseRoutesConfig, CognitiveReport,
    ContractGrammarSpec, DeclarativeRuleSpec, FocalSlice, GateFinding, GateRuleSpec, Lang,
    ModelTier, ParsedFile, RopeContext, RoutedSkill, RuleScope, TriageConfig, TriageReport,
    TriageThresholds, WeightedRoute,
};
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

pub use crate::config_spi::{
    load_coarse_routes_checked, load_plugin_spi_routes, load_triage_config_checked,
    resolve_default_config_dir,
};

pub const STAMP_DIR_NAME: &str = "agy_triage_stamps";
const AUDIT_SHARD_MAX_BYTES: usize = 6144;
const AUDIT_INDEX_MAX_BYTES: usize = 16384;
const AST_CACHE_MAX_ENTRIES: usize = 2048;
const KB_HEADER_MAX_BYTES: usize = 320;
const META_HEADER_MAX_BYTES: usize = 240;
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
    pub shard: Option<usize>,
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
    #[serde(default)]
    pub schema_version: u32,
    pub head_sha: String,
    pub ts: f64,
    #[serde(default = "default_stamp_ttl_field")]
    pub ttl_seconds: u64,
    pub content_digest: String,
    #[serde(default)]
    pub file_digests: BTreeMap<String, String>,
    #[serde(default)]
    pub routed_skills: Vec<RoutedSkill>,
    #[serde(default)]
    pub unresolved_appeasements: usize,
    #[serde(default)]
    pub triggered_gates: Vec<String>,
    #[serde(default)]
    pub co_mutated_contracts: Vec<String>,
    #[serde(default)]
    pub findings_total: usize,
}

#[derive(Debug, Clone, Default)]
pub struct StampReceipt {
    pub routed_skills: Vec<RoutedSkill>,
    pub unresolved_appeasements: usize,
    pub triggered_gates: Vec<String>,
    pub co_mutated_contracts: Vec<String>,
    pub findings_total: usize,
    pub ttl_hint: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LastModelRecord {
    pub model_name: String,
    #[serde(default)]
    pub ts: f64,
}

#[derive(Debug, Clone, Default)]
pub struct PolicyOverrides {
    pub policy_files: Vec<String>,
    pub exempt_gates: BTreeMap<String, String>,
    pub push_on_commit: Option<bool>,
    pub allow_appeasements: Vec<String>,
    pub hot_paths: Vec<String>,
    pub disable_rules: BTreeSet<String>,
}

fn default_stamp_ttl_field() -> u64 {
    1800
}

pub fn parse_triage_args(args: &[String]) -> Result<TriageArgs, String> {
    let mut out = TriageArgs {
        repo: PathBuf::from("."),
        base: None,
        all_files: false,
        query: None,
        json: false,
        audit_pack: false,
        shard: None,
        tier: None,
        config_dir: None,
        fail_on_triggers: false,
        no_stamp: false,
    };
    let mut i = 0;
    while i < args.len() {
        i = parse_one_triage_arg(args, i, &mut out)?;
    }
    if let Some(ref t) = out.tier {
        validate_tier_flag(t)?;
    }
    if out.shard.is_some() {
        out.audit_pack = true;
    }
    Ok(out)
}

fn parse_one_triage_arg(args: &[String], i: usize, out: &mut TriageArgs) -> Result<usize, String> {
    let arg = args[i].as_str();
    if let Some(v) = arg.strip_prefix("--repo=") {
        out.repo = PathBuf::from(v);
        return Ok(i + 1);
    }
    if let Some(v) = arg.strip_prefix("--base=") {
        out.base = Some(v.to_string());
        return Ok(i + 1);
    }
    if let Some(v) = arg.strip_prefix("--query=") {
        out.query = Some(v.to_string());
        return Ok(i + 1);
    }
    if let Some(v) = arg.strip_prefix("--tier=") {
        out.tier = Some(v.to_string());
        return Ok(i + 1);
    }
    if let Some(v) = arg.strip_prefix("--config-dir=") {
        out.config_dir = Some(PathBuf::from(v));
        return Ok(i + 1);
    }
    if let Some(v) = arg.strip_prefix("--shard=") {
        out.shard = Some(parse_shard_id(v)?);
        return Ok(i + 1);
    }
    match arg {
        "--repo" => {
            out.repo = PathBuf::from(next_arg(args, i, "--repo requires a path argument")?);
            Ok(i + 2)
        }
        "--base" => {
            out.base = Some(next_arg(args, i, "--base requires a revision argument")?.clone());
            Ok(i + 2)
        }
        "--query" => {
            out.query = Some(next_arg(args, i, "--query requires a text argument")?.clone());
            Ok(i + 2)
        }
        "--tier" => {
            let v = next_arg(args, i, "--tier requires lite|standard|deep")?;
            validate_tier_flag(v)?;
            out.tier = Some(v.clone());
            Ok(i + 2)
        }
        "--config-dir" => {
            out.config_dir = Some(PathBuf::from(next_arg(
                args,
                i,
                "--config-dir requires a path argument",
            )?));
            Ok(i + 2)
        }
        "--shard" => {
            let v = next_arg(args, i, "--shard requires a 1-based shard id")?;
            out.shard = Some(parse_shard_id(v)?);
            Ok(i + 2)
        }
        "--all-files" => {
            out.all_files = true;
            Ok(i + 1)
        }
        "--json" => {
            out.json = true;
            Ok(i + 1)
        }
        "--audit-pack" => {
            out.audit_pack = true;
            Ok(i + 1)
        }
        "--fail-on-triggers" => {
            out.fail_on_triggers = true;
            Ok(i + 1)
        }
        "--no-stamp" => {
            out.no_stamp = true;
            Ok(i + 1)
        }
        other => Err(format!("unknown triage argument: {other}")),
    }
}

fn next_arg<'a>(args: &'a [String], i: usize, err: &str) -> Result<&'a String, String> {
    args.get(i + 1).ok_or_else(|| err.to_string())
}

fn parse_shard_id(raw: &str) -> Result<usize, String> {
    let id = raw
        .parse::<usize>()
        .map_err(|_| format!("invalid --shard '{raw}'; expected positive integer"))?;
    if id == 0 {
        return Err("invalid --shard '0'; shard ids are 1-based".to_string());
    }
    Ok(id)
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
        if let Some(v) = arg.strip_prefix("--repo=") {
            repo = PathBuf::from(v);
            i += 1;
        } else if let Some(v) = arg.strip_prefix("--file=") {
            file = Some(v.to_string());
            i += 1;
        } else if let Some(v) = arg.strip_prefix("--symbol=") {
            symbol = Some(v.to_string());
            i += 1;
        } else if let Some(v) = arg.strip_prefix("--tier=") {
            tier = Some(v.to_string());
            i += 1;
        } else {
            match arg {
                "--repo" => {
                    repo = PathBuf::from(next_arg(args, i, "--repo requires a path argument")?);
                    i += 2;
                }
                "--file" => {
                    file = Some(next_arg(args, i, "--file requires a relative path")?.clone());
                    i += 2;
                }
                "--symbol" => {
                    symbol = Some(
                        next_arg(args, i, "--symbol requires a symbol name or line number")?.clone(),
                    );
                    i += 2;
                }
                "--tier" => {
                    let v = next_arg(args, i, "--tier requires lite|standard|deep")?;
                    validate_tier_flag(v)?;
                    tier = Some(v.clone());
                    i += 2;
                }
                "--json" => {
                    json = true;
                    i += 1;
                }
                other => return Err(format!("unknown focus argument: {other}")),
            }
        }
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
            "usage: agy-gate triage [--repo <path>] [--base <rev>] [--all-files] [--query <text>] [--json] [--audit-pack] [--shard <id>] [--tier <lite|standard|deep>] [--config-dir <path>] [--fail-on-triggers] [--no-stamp]"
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
    let mut bundle = match config_spi::load_workspace_bundle(&cfg_dir) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 2;
        }
    };
    let (report, allow_app) = match analyze_repo_with_bundle_inner(&parsed, &mut bundle) {
        Ok(r) => r,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return code;
        }
    };
    if let Err(code) = print_triage_output(&parsed, &report, &bundle.triage_cfg, &allow_app) {
        return code;
    }
    if parsed.fail_on_triggers && !report.findings.is_empty() {
        1
    } else {
        0
    }
}

fn print_triage_output(
    parsed: &TriageArgs,
    report: &TriageReport,
    triage_cfg: &TriageConfig,
    allow_app: &[String],
) -> Result<(), i32> {
    if parsed.json {
        let s = serde_json::to_string_pretty(report).map_err(|e| {
            eprintln!("ERROR: failed to serialize triage report: {e}");
            1
        })?;
        println!("{s}");
        return Ok(());
    }
    if parsed.audit_pack {
        if let Some(sid) = parsed.shard {
            let text = format_audit_pack_shard(
                report,
                &triage_cfg.thresholds,
                sid,
                parsed.base.as_deref(),
            )
            .map_err(|e| {
                eprintln!("ERROR: {e}");
                2
            })?;
            print!("{text}");
        } else {
            print!("{}", format_audit_pack(report, &triage_cfg.thresholds));
        }
        return Ok(());
    }
    let stamp_ok = !parsed.no_stamp
        && parsed.base.is_none()
        && !parsed.all_files
        && parsed.query.is_none()
        && !report.changed_files.is_empty()
        && stamp_path_for(Path::new(&report.repo), &stamp_dir()).is_file();
    print!(
        "{}",
        format_human_report_full(
            report,
            &triage_cfg.gates,
            allow_app,
            &triage_cfg.thresholds,
            stamp_ok
        )
    );
    Ok(())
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
    let mut bundle = match config_spi::load_workspace_bundle(&cfg_dir) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 2;
        }
    };
    let repo_top = git_toplevel(&opts.repo).unwrap_or_else(|| opts.repo.clone());
    let rel = normalize_slash(&opts.file);
    let policy_idx = match ScopedPolicyIndex::load_checked(&repo_top, std::slice::from_ref(&rel)) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 2;
        }
    };
    if let Err(e) = policy_idx.apply_repo_root_extensions(&mut bundle, &repo_top) {
        eprintln!("ERROR: {e}");
        return 2;
    }
    let query_pack = match cst::QueryPack::load_merged_from_dirs(
        &bundle.query_dirs,
        &bundle.triage_cfg.rules,
        &bundle.valid_gates,
    ) {
        Ok(q) => q,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 2;
        }
    };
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
    let Some((lang, _)) = cst::resolve_file_lang(Path::new(&rel), &bundle.triage_cfg.languages) else {
        eprintln!("ERROR: unsupported or unparseable file '{rel}'");
        return 1;
    };
    let parsed = cst::parse_source_with_config(
        &rel,
        lang,
        &source,
        Some(&bundle.triage_cfg),
        Some(&query_pack),
    );
    let tier = resolve_model_tier(opts.tier.as_deref());
    let Some(slice) = cst::build_focal_slice_with_config(
        base_dir,
        &rel,
        &opts.symbol,
        tier,
        &parsed,
        &source,
        Some(&bundle.triage_cfg),
    ) else {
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
        println!("FOCUS {}:{}@{}..{}", slice.file, slice.symbol, slice.start_line, slice.end_line);
        println!("{}", slice.content);
        if !slice.related_locations.is_empty() {
            println!("RELATED [{}]", slice.related_locations.join(", "));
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
    (!text.is_empty()).then(|| clean_canonical_path(Path::new(&text)))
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
    PathBuf::from(strip_windows_verbatim(&canon.to_string_lossy()))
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
    hasher.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn repo_key_hash(repo_top: &Path) -> String {
    sha256_hex(normalize_repo_key(repo_top).as_bytes())
}

pub fn stamp_dir() -> PathBuf {
    std::env::temp_dir().join(STAMP_DIR_NAME)
}

pub fn read_last_model_name(dir: &Path) -> Option<String> {
    let raw = fs::read_to_string(dir.join("last_model.json")).ok()?;
    let rec: LastModelRecord = serde_json::from_str(&raw).ok()?;
    let trimmed = rec.model_name.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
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

pub fn compute_worktree_digest_and_files(
    repo_top: &Path,
) -> Result<(String, BTreeMap<String, String>), String> {
    let out = clean_git_cmd(repo_top)
        .args(["-c", "core.quotepath=false", "status", "--porcelain=v1", "-z", "-uall"])
        .output()
        .map_err(|e| format!("failed to run git status in '{}': {e}", repo_top.display()))?;
    if !out.status.success() {
        return Err(format!(
            "git status failed in '{}': {}",
            repo_top.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let paths = parse_porcelain_paths(&out.stdout);
    if paths.is_empty() {
        return Ok((String::new(), BTreeMap::new()));
    }
    let mut hasher = Sha256::new();
    let mut file_digests = BTreeMap::new();
    for rel in paths {
        let entry_digest = worktree_entry_digest(repo_top, &rel);
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(entry_digest.as_bytes());
        hasher.update(b"\0");
        file_digests.insert(rel, entry_digest);
    }
    let overall = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
    Ok((overall, file_digests))
}

pub fn compute_staging_invariant_digest(repo_top: &Path) -> Result<String, String> {
    compute_worktree_digest_and_files(repo_top).map(|(d, _)| d)
}

fn parse_porcelain_paths(raw: &[u8]) -> BTreeSet<String> {
    let mut paths = BTreeSet::new();
    let mut parts = raw.split(|&b| b == 0);
    while let Some(entry) = parts.next() {
        if entry.len() < 4 {
            continue;
        }
        let (x, y) = (entry[0], entry[1]);
        let rel = normalize_slash(&String::from_utf8_lossy(&entry[3..]));
        if !rel.is_empty() {
            paths.insert(rel);
        }
        let is_rename = x == b'R' || y == b'R';
        let is_copy = x == b'C' || y == b'C';
        if !(is_rename || is_copy) {
            continue;
        }
        let Some(orig_bytes) = parts.next() else { continue };
        if is_rename {
            let orig = normalize_slash(&String::from_utf8_lossy(orig_bytes));
            if !orig.is_empty() {
                paths.insert(orig);
            }
        }
    }
    paths
}

fn worktree_entry_digest(repo_top: &Path, rel: &str) -> String {
    let full = repo_top.join(rel);
    match fs::symlink_metadata(&full) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let target = fs::read_link(&full).ok();
            let bytes = target.as_ref().map(|t| t.to_string_lossy().into_owned());
            format!("SYMLINK:{}", bytes.as_deref().unwrap_or("UNREADABLE"))
        }
        Ok(meta) if meta.is_file() => match fs::read(&full) {
            Ok(bytes) => sha256_hex(&bytes),
            Err(_) => "UNREADABLE".to_string(),
        },
        Ok(meta) if meta.is_dir() => dir_entry_digest(&full),
        _ => "DELETED".to_string(),
    }
}

fn dir_entry_digest(full: &Path) -> String {
    if !full.join(".git").exists() {
        return "DIR".to_string();
    }
    let head = git_head_sha(full);
    let sub_st = clean_git_cmd(full)
        .args(["-c", "core.quotepath=false", "status", "--porcelain", "-uall"])
        .output();
    let st = match sub_st {
        Ok(out) if out.status.success() => sha256_hex(&out.stdout),
        _ => "STATUS_ERR".to_string(),
    };
    format!("SUBMODULE:{head}:{st}")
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
        path.file_name().and_then(|s| s.to_str()).unwrap_or("stamp")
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
    let receipt = StampReceipt {
        routed_skills: routed_skills.to_vec(),
        ttl_hint,
        ..StampReceipt::default()
    };
    write_triage_stamp_receipt_to_dir(repo_top, &receipt, dir)
}

pub fn write_triage_stamp_receipt_to_dir(
    repo_top: &Path,
    receipt: &StampReceipt,
    dir: &Path,
) -> Result<(), String> {
    let (content_digest, file_digests) = compute_worktree_digest_and_files(repo_top)?;
    if content_digest.is_empty() {
        return Ok(());
    }
    let stamp = TriageStamp {
        schema_version: crate::types::SCHEMA_VERSION,
        head_sha: git_head_sha(repo_top),
        ts: now_epoch_secs(),
        ttl_seconds: receipt.ttl_hint,
        content_digest,
        file_digests,
        routed_skills: receipt.routed_skills.clone(),
        unresolved_appeasements: receipt.unresolved_appeasements,
        triggered_gates: receipt.triggered_gates.clone(),
        co_mutated_contracts: receipt.co_mutated_contracts.clone(),
        findings_total: receipt.findings_total,
    };
    write_atomic_json(&stamp_path_for(repo_top, dir), &stamp)
}

pub fn is_stamp_valid(
    stamp: &TriageStamp,
    head_sha: &str,
    current_digest: &str,
    now_secs: f64,
    ttl_secs: u64,
) -> Result<(), String> {
    validate_stamp_envelope(stamp, head_sha, now_secs, ttl_secs)?;
    if stamp.content_digest.is_empty() || stamp.content_digest != current_digest {
        return Err("content digest mismatch (worktree edited after triage)".to_string());
    }
    Ok(())
}

pub fn is_path_scoped_stamp_valid(
    stamp: &TriageStamp,
    head_sha: &str,
    repo_top: &Path,
    commit_paths: &[String],
    now_secs: f64,
    ttl_secs: u64,
) -> Result<(), String> {
    validate_stamp_envelope(stamp, head_sha, now_secs, ttl_secs)?;
    if commit_paths.is_empty() {
        return Err("path-scoped stamp check requires non-empty commit_paths".to_string());
    }
    if stamp.file_digests.is_empty() {
        return Err("stamp lacks per-file digests for path-scoped commit".to_string());
    }
    let (_, cur_digests) = compute_worktree_digest_and_files(repo_top)?;
    let norm_specs = normalize_commit_specs(commit_paths)?;
    let stamped_sub = filter_digests_by_specs(&stamp.file_digests, &norm_specs);
    let current_sub = filter_digests_by_specs(&cur_digests, &norm_specs);
    if current_sub.is_empty() && stamped_sub.is_empty() {
        return Err("no stamped dirty file matches commit pathspec".to_string());
    }
    if stamped_sub != current_sub {
        return Err("path-scoped digest mismatch (target file edited after triage)".to_string());
    }
    Ok(())
}

fn validate_stamp_envelope(
    stamp: &TriageStamp,
    head_sha: &str,
    now_secs: f64,
    ttl_secs: u64,
) -> Result<(), String> {
    if stamp.schema_version != crate::types::SCHEMA_VERSION {
        return Err(format!(
            "stamp schema_version mismatch (stamped={}, expected={})",
            stamp.schema_version,
            crate::types::SCHEMA_VERSION
        ));
    }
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
    Ok(())
}

fn normalize_commit_specs(commit_paths: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(commit_paths.len());
    for raw in commit_paths {
        let mut s = normalize_slash(raw.trim());
        while let Some(rest) = s.strip_prefix("./") {
            s = rest.to_string();
        }
        let cleaned = s.trim_end_matches('/');
        if cleaned.is_empty() || cleaned.split('/').any(|seg| seg == "..") {
            return Err(format!("invalid commit pathspec '{raw}'"));
        }
        out.push(cleaned.to_string());
    }
    Ok(out)
}

fn filter_digests_by_specs(
    digests: &BTreeMap<String, String>,
    specs: &[String],
) -> BTreeMap<String, String> {
    digests
        .iter()
        .filter(|(rel, _)| specs.iter().any(|sp| pathspec_matches(rel, sp)))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

fn pathspec_matches(rel: &str, spec: &str) -> bool {
    let (r, s) = if cfg!(windows) {
        (rel.to_ascii_lowercase(), spec.to_ascii_lowercase())
    } else {
        (rel.to_string(), spec.to_string())
    };
    if s == "." {
        return true;
    }
    if s.contains(['*', '?', '[']) {
        return Glob::new(&s).is_ok_and(|g| g.compile_matcher().is_match(&r));
    }
    r == s || r.starts_with(&format!("{s}/"))
}

fn short_sha(s: &str) -> &str {
    if s.len() > 7 { &s[..7] } else { s }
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
    let mut subdirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            p.is_dir() && !SKIP_SCAN_DIRS.contains(&name)
        })
        .collect();
    subdirs.sort();
    for sub in subdirs {
        if sub.join(".git").exists() {
            out.push(sub);
        } else {
            walk_child_git_repos(&sub, depth + 1, max_depth, out);
        }
    }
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

pub fn discover_policy_overrides(repo_top: &Path) -> (Vec<String>, BTreeMap<String, String>) {
    let full = discover_policy_overrides_full(repo_top, &[], 0.5);
    (full.policy_files, full.exempt_gates)
}

pub fn discover_policy_overrides_full(
    repo_top: &Path,
    changed_files: &[String],
    _gamma: f64,
) -> PolicyOverrides {
    let summary = ScopedPolicyIndex::load(repo_top, changed_files).repo_summary();
    PolicyOverrides {
        policy_files: summary.policy_files,
        exempt_gates: summary.exempt_gates,
        push_on_commit: summary.push_on_commit,
        allow_appeasements: summary.allow_appeasements,
        hot_paths: summary.hot_paths,
        disable_rules: summary.disable_rules,
    }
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
    if is_primary_build_manifest(lower_name) {
        if cst::is_test_path(rel) {
            hits.push(("CG-17", "Test/bench build manifest changed"));
        } else if triggers_cg15_cg16(lower_name) {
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

fn is_formal_file(rel: &str, raw: Option<&str>, grammars: &[ContractGrammarSpec]) -> bool {
    let lower = normalize_slash(rel).to_ascii_lowercase();
    lower.starts_with("formal/")
        || lower.contains("/formal/")
        || graph_rope::is_contract_file(rel, raw, grammars)
}

fn detect_co_mutated_contracts(
    changed_files: &[String],
    contract_raws: &BTreeMap<String, String>,
    cfg: &TriageConfig,
) -> Vec<String> {
    let mut has_prod = false;
    let mut contracts = BTreeSet::new();
    for rel in changed_files {
        let lower = normalize_slash(rel).to_ascii_lowercase();
        let raw = contract_raws.get(rel).map(String::as_str);
        let is_contract = cst::is_test_path(rel)
            || lower.contains("canaries/")
            || graph_rope::is_contract_file(rel, raw, &cfg.contract_grammars);
        if is_contract {
            contracts.insert(normalize_slash(rel));
        } else if cst::resolve_file_lang(Path::new(rel), &cfg.languages).is_some()
            || !classify_manifest_gates(rel).is_empty()
        {
            has_prod = true;
        }
    }
    if has_prod {
        contracts.into_iter().collect()
    } else {
        Vec::new()
    }
}

fn compile_glob_set(patterns: &[String]) -> GlobSet {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        if let Ok(g) = Glob::new(pat) {
            builder.add(g);
        } else {
            eprintln!("WARN: ignoring invalid glob '{pat}'");
        }
    }
    builder.build().unwrap_or_else(|_| GlobSet::empty())
}

fn appeasement_kind_names(kind: AppeasementKind) -> (&'static str, &'static str) {
    match kind {
        AppeasementKind::LintGag => ("LintGag", "lint_gag"),
        AppeasementKind::ErrorSwallow => ("ErrorSwallow", "error_swallow"),
        AppeasementKind::AssertionWeakening => ("AssertionWeakening", "assertion_weakening"),
        AppeasementKind::ShallowSplit => ("ShallowSplit", "shallow_split"),
    }
}

fn is_appeasement_waived(delta: &AppeasementDelta, waivers: &[String]) -> bool {
    let (pascal, snake) = appeasement_kind_names(delta.kind);
    let file_norm = normalize_slash(&delta.file);
    for raw in waivers {
        let w = raw.trim();
        if w == "*" || w.eq_ignore_ascii_case(pascal) || w.eq_ignore_ascii_case(snake) {
            return true;
        }
        if let Some((prefix, pat)) = w.split_once(':') {
            let matches_kind = prefix.eq_ignore_ascii_case(pascal) || prefix.eq_ignore_ascii_case(snake);
            if matches_kind && Glob::new(pat).is_ok_and(|g| g.compile_matcher().is_match(&file_norm)) {
                return true;
            }
        }
        if Glob::new(w).is_ok_and(|g| g.compile_matcher().is_match(&file_norm)) {
            return true;
        }
    }
    false
}

pub fn match_coarse_routes(
    cfg: &CoarseRoutesConfig,
    changed_files: &[String],
    query: Option<&str>,
) -> Vec<RoutedSkill> {
    let mut best: BTreeMap<String, (f64, String, Option<String>)> = BTreeMap::new();
    for rule in &cfg.routes {
        apply_coarse_rule(rule, changed_files, &mut best);
    }
    if let Some(q) = query {
        let q_lower = q.to_ascii_lowercase();
        for (kw, skills) in &cfg.query_routes {
            if !q_lower.contains(&kw.to_ascii_lowercase()) {
                continue;
            }
            for sk in skills {
                let sk_name = sk.skill_name();
                let hint = sk
                    .mcp_hint()
                    .map(str::to_string)
                    .or_else(|| {
                        cfg.routes
                            .iter()
                            .find(|r| r.skill == sk_name)
                            .and_then(|r| r.mcp_hint.clone())
                    });
                upsert_skill(&mut best, sk_name, 1.2, format!("query:{kw}"), hint);
            }
        }
    }
    sort_routed_skills(best)
}

fn apply_coarse_rule(
    rule: &crate::types::CoarseRouteRule,
    changed_files: &[String],
    best: &mut BTreeMap<String, (f64, String, Option<String>)>,
) {
    let glob_set = compile_glob_set(&rule.globs);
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
        let lower = norm.to_ascii_lowercase();
        let base_name = lower.rsplit('/').next().unwrap_or(&lower);
        let ext = base_name.rsplit('.').next().filter(|_| base_name.contains('.'));
        let ext_hit = ext.is_some_and(|e| exts.contains(e));
        let name_hit = names.contains(base_name);
        let glob_hit = glob_set.is_match(&norm) || glob_set.is_match(&lower);
        if !(ext_hit || name_hit || glob_hit) {
            continue;
        }
        let score = if glob_hit || name_hit { 1.0 } else { 0.85 };
        upsert_skill(best, &rule.skill, score, format!("coarse:{}({rel})", rule.id), rule.mcp_hint.clone());
    }
}

fn upsert_skill(
    map: &mut BTreeMap<String, (f64, String, Option<String>)>,
    skill: &str,
    score: f64,
    evidence: String,
    mcp_hint: Option<String>,
) {
    let entry = map
        .entry(skill.to_string())
        .or_insert_with(|| (score, evidence.clone(), mcp_hint.clone()));
    if score > entry.0 {
        let hint = mcp_hint.or_else(|| entry.2.clone());
        *entry = (score, evidence, hint);
    } else if entry.2.is_none() && mcp_hint.is_some() {
        entry.2 = mcp_hint;
    }
}

fn sort_routed_skills(map: BTreeMap<String, (f64, String, Option<String>)>) -> Vec<RoutedSkill> {
    let mut out: Vec<RoutedSkill> = map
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
            upsert_skill(
                &mut merged,
                sk,
                wr.weight,
                format!("rope:d={}({})", wr.distance, wr.source_config),
                None,
            );
        }
    }
    for cr in coarse {
        upsert_skill(&mut merged, &cr.skill, cr.score, cr.evidence.clone(), cr.mcp_hint.clone());
    }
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
    let mut skills = sort_routed_skills(merged);
    let hint = if max_skills > 0 && skills.len() > max_skills {
        let names: Vec<&str> = skills.iter().map(|s| s.skill.as_str()).collect();
        let h = format!("WAVE_SPLIT domains={} [{}]", skills.len(), names.join(","));
        skills.truncate(max_skills);
        Some(h)
    } else {
        None
    };
    (skills, hint)
}

fn detect_dirty_submodules(repo_top: &Path, base_ref: Option<&str>) -> Vec<String> {
    let mut dirty = BTreeSet::new();
    collect_submodule_status_lines(repo_top, &mut dirty);
    if let Some(b) = base_ref {
        run_diff_raw_gitlinks(repo_top, &["diff", "--raw", "-z", "--abbrev=40", "--ignore-submodules=none", b], &mut dirty);
        return dirty.into_iter().collect();
    }
    let head_ok = run_diff_raw_gitlinks(
        repo_top,
        &["diff", "--raw", "-z", "--abbrev=40", "--ignore-submodules=none", "HEAD"],
        &mut dirty,
    );
    if !head_ok {
        run_diff_raw_gitlinks(
            repo_top,
            &["diff", "--raw", "-z", "--abbrev=40", "--ignore-submodules=none"],
            &mut dirty,
        );
    }
    run_diff_raw_gitlinks(
        repo_top,
        &["diff", "--raw", "-z", "--abbrev=40", "--ignore-submodules=none", "--cached"],
        &mut dirty,
    );
    collect_dirty_staged_gitlinks(repo_top, &mut dirty);
    dirty.into_iter().collect()
}

fn collect_submodule_status_lines(repo_top: &Path, dirty: &mut BTreeSet<String>) {
    let Ok(out) = clean_git_cmd(repo_top).args(["submodule", "status"]).output() else {
        return;
    };
    if !out.status.success() {
        return;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if !matches!(line.chars().next(), Some('+' | '-' | 'U')) {
            continue;
        }
        if let Some(path) = line[1..].split_whitespace().nth(1) {
            dirty.insert(normalize_slash(path));
        }
    }
}

fn run_diff_raw_gitlinks(repo_top: &Path, extra_args: &[&str], dirty: &mut BTreeSet<String>) -> bool {
    let mut cmd = clean_git_cmd(repo_top);
    cmd.args(["-c", "core.quotepath=false"]).args(extra_args);
    let Ok(out) = cmd.output() else { return false };
    if !out.status.success() {
        return false;
    }
    scan_raw_z_for_gitlinks(&out.stdout, dirty);
    true
}

fn collect_dirty_staged_gitlinks(repo_top: &Path, dirty: &mut BTreeSet<String>) {
    let Ok(out) = clean_git_cmd(repo_top)
        .args(["-c", "core.quotepath=false", "ls-files", "--stage", "-z"])
        .output()
    else {
        return;
    };
    if !out.status.success() {
        return;
    }
    for rec in out.stdout.split(|&b| b == 0) {
        let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else { continue };
        if !rec[..tab_pos].starts_with(b"160000 ") {
            continue;
        }
        let sub_rel = normalize_slash(&String::from_utf8_lossy(&rec[tab_pos + 1..]));
        let sub_abs = repo_top.join(&sub_rel);
        if sub_rel.is_empty() || !sub_abs.is_dir() || !sub_abs.join(".git").exists() {
            continue;
        }
        let sub_ok = clean_git_cmd(&sub_abs)
            .args(["-c", "core.quotepath=false", "status", "--porcelain", "-uall"])
            .output()
            .is_ok_and(|o| o.status.success() && !o.stdout.iter().all(|b| b.is_ascii_whitespace()));
        if sub_ok {
            dirty.insert(sub_rel);
        }
    }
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
        let (_old_sha, _new_sha) = (fields.next(), fields.next());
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
        return list_all_tracked_files(repo_top);
    }
    let mut info = ChangedFilesInfo {
        changed: Vec::new(),
        new_files: BTreeSet::new(),
        renamed_from: BTreeMap::new(),
    };
    let mut changed_set = BTreeSet::new();
    if let Some(b) = base {
        let out = clean_git_cmd(repo_top)
            .args(["-c", "core.quotepath=false", "diff", "--name-status", "-z", b])
            .output()
            .map_err(|e| format!("git diff failed: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "git diff --name-status {b} failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        parse_name_status_z(&out.stdout, &mut changed_set, &mut info.new_files, &mut info.renamed_from);
    } else {
        let out = clean_git_cmd(repo_top)
            .args(["-c", "core.quotepath=false", "status", "--porcelain=v1", "-z", "-uall"])
            .output()
            .map_err(|e| format!("git status failed: {e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        parse_porcelain_changes(&out.stdout, &mut changed_set, &mut info.new_files, &mut info.renamed_from);
    }
    info.changed = changed_set.into_iter().collect();
    Ok(info)
}

fn list_all_tracked_files(repo_top: &Path) -> Result<ChangedFilesInfo, String> {
    let out = clean_git_cmd(repo_top)
        .args(["-c", "core.quotepath=false", "ls-files", "-z"])
        .output()
        .map_err(|e| format!("git ls-files failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let set: BTreeSet<String> = out
        .stdout
        .split(|&b| b == 0)
        .filter(|p| !p.is_empty())
        .map(|p| normalize_slash(&String::from_utf8_lossy(p)))
        .collect();
    Ok(ChangedFilesInfo {
        changed: set.into_iter().collect(),
        new_files: BTreeSet::new(),
        renamed_from: BTreeMap::new(),
    })
}

fn parse_porcelain_changes(
    raw: &[u8],
    changed: &mut BTreeSet<String>,
    new_files: &mut BTreeSet<String>,
    renamed_from: &mut BTreeMap<String, String>,
) {
    let mut parts = raw.split(|&b| b == 0);
    while let Some(entry) = parts.next() {
        if entry.len() < 4 {
            continue;
        }
        let (x, y) = (entry[0], entry[1]);
        let rel = normalize_slash(&String::from_utf8_lossy(&entry[3..]));
        if rel.is_empty() {
            continue;
        }
        let is_rename = x == b'R' || y == b'R';
        if is_rename || x == b'C' || y == b'C' {
            if let Some(orig_bytes) = parts.next().filter(|_| is_rename) {
                let orig = normalize_slash(&String::from_utf8_lossy(orig_bytes));
                if !orig.is_empty() {
                    renamed_from.insert(rel.clone(), orig);
                }
            }
        }
        if (x == b'?' && y == b'?') || x == b'A' {
            new_files.insert(rel.clone());
        }
        changed.insert(rel);
    }
}

fn parse_name_status_z(
    raw: &[u8],
    changed: &mut BTreeSet<String>,
    new_files: &mut BTreeSet<String>,
    renamed_from: &mut BTreeMap<String, String>,
) {
    let mut parts = raw.split(|&b| b == 0);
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
            ((code == b'R' && !old_s.is_empty()).then_some(old_s), new_s)
        } else {
            (None, normalize_slash(&String::from_utf8_lossy(p1)))
        };
        if path.is_empty() {
            continue;
        }
        if let Some(old_path) = old_opt {
            renamed_from.insert(path.clone(), old_path);
        }
        if code == b'A' {
            new_files.insert(path.clone());
        }
        changed.insert(path);
    }
}

fn batch_diff_added_lines(
    repo_top: &Path,
    rev: &str,
) -> (bool, BTreeMap<String, BTreeSet<usize>>) {
    let Ok(out) = clean_git_cmd(repo_top)
        .args(["-c", "core.quotepath=false", "diff", "-U0", "--no-color", rev])
        .output()
    else {
        return (false, BTreeMap::new());
    };
    if !out.status.success() {
        return (false, BTreeMap::new());
    }
    (true, parse_batch_diff_added_lines(&String::from_utf8_lossy(&out.stdout)))
}

pub fn parse_batch_diff_added_lines(diff: &str) -> BTreeMap<String, BTreeSet<usize>> {
    let mut map: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    let mut current: Option<String> = None;
    for raw_line in diff.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.starts_with("diff --git ") {
            current = None;
            continue;
        }
        if let Some(rest) = line.strip_prefix("+++ ") {
            current = rest.strip_prefix("b/").map(normalize_slash);
            continue;
        }
        if let Some(ref cur) = current {
            if line.starts_with("@@ ") {
                record_hunk_added_lines(line, map.entry(cur.clone()).or_default());
            }
        }
    }
    map
}

fn record_hunk_added_lines(line: &str, added: &mut BTreeSet<usize>) {
    let Some(rest) = line.strip_prefix("@@ ") else { return };
    let Some(plus_part) = rest.split_whitespace().find(|t| t.starts_with('+')) else { return };
    let spec = &plus_part[1..];
    let (start, count) = match spec.split_once(',') {
        Some((s, c)) => (s.parse::<usize>().unwrap_or(0), c.parse::<usize>().unwrap_or(0)),
        None => (spec.parse::<usize>().unwrap_or(0), 1),
    };
    if start > 0 && count > 0 {
        added.extend(start..start.saturating_add(count));
    }
}

fn batch_git_show_files(
    repo_top: &Path,
    rev: &str,
    rel_paths: &[String],
) -> BTreeMap<String, String> {
    let unique: Vec<String> = rel_paths
        .iter()
        .filter(|s| !s.is_empty())
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if unique.is_empty() {
        return BTreeMap::new();
    }
    let mut child = match clean_git_cmd(repo_top)
        .args(["-c", "core.quotepath=false", "cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return BTreeMap::new(),
    };
    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.wait();
        return BTreeMap::new();
    };
    let Some(stdout) = child.stdout.take() else {
        drop(stdin);
        let _ = child.wait();
        return BTreeMap::new();
    };
    let rev_owned = rev.to_string();
    let specs = unique.clone();
    let out_map = std::thread::scope(|s| {
        let writer = s.spawn(move || {
            for rel in &specs {
                if writeln!(stdin, "{rev_owned}:{rel}").is_err() {
                    break;
                }
            }
            if let Err(e) = stdin.flush() {
                eprintln!("WARN: git cat-file stdin flush failed: {e}");
            }
        });
        let reader = BufReader::new(stdout);
        let parsed = read_cat_file_batch_stream(reader, &unique);
        if writer.join().is_err() {
            eprintln!("WARN: git cat-file writer thread panicked");
        }
        parsed
    });
    let _ = child.wait();
    out_map
}

fn read_cat_file_batch_stream<R: BufRead>(
    mut reader: R,
    rels: &[String],
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut header = String::new();
    for rel in rels {
        header.clear();
        let Ok(n) = reader.read_line(&mut header) else { break };
        if n == 0 {
            break;
        }
        let trimmed = header.trim_end_matches(['\r', '\n']);
        let mut parts = trimmed.split_whitespace();
        let (_oid, Some(obj_type), Some(size_s)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if obj_type == "missing" {
            continue;
        }
        let Ok(size) = size_s.parse::<usize>() else { continue };
        let mut buf = vec![0u8; size];
        if reader.read_exact(&mut buf).is_err() {
            break;
        }
        let mut nl = [0u8; 1];
        if reader.read_exact(&mut nl).is_err() {
            break;
        }
        if obj_type == "blob" {
            out.insert(rel.clone(), String::from_utf8_lossy(&buf).into_owned());
        }
    }
    out
}

fn collect_neighbor_files(
    repo_top: &Path,
    changed_parsed: &[ParsedFile],
    changed_set: &BTreeSet<String>,
    cap: usize,
    triage_cfg: &TriageConfig,
    cfg_hash16: &str,
) -> Vec<ParsedFile> {
    if cap == 0 {
        return Vec::new();
    }
    let mut seen: BTreeSet<String> = changed_set.clone();
    let mut selected: Vec<(String, Lang)> = Vec::new();
    collect_import_neighbors(repo_top, changed_parsed, cap, triage_cfg, &mut seen, &mut selected);
    collect_round_robin_dir_neighbors(repo_top, changed_set, cap, triage_cfg, &mut seen, &mut selected);
    let cache_dir = ast_cache_dir(cfg_hash16);
    let mut neighbors = Vec::with_capacity(selected.len());
    for (rel, lang) in selected {
        if let Some(pf) = parse_neighbor_cached(repo_top, &rel, lang, triage_cfg, cache_dir.as_deref()) {
            neighbors.push(pf);
        }
    }
    neighbors
}

fn collect_import_neighbors(
    repo_top: &Path,
    changed_parsed: &[ParsedFile],
    cap: usize,
    triage_cfg: &TriageConfig,
    seen: &mut BTreeSet<String>,
    selected: &mut Vec<(String, Lang)>,
) {
    for pf in changed_parsed {
        for imp in &pf.imports {
            if selected.len() >= cap {
                return;
            }
            if imp.is_system {
                continue;
            }
            let Some(target_rel) = dag_z3::resolve_local_import_path(repo_top, &pf.path, pf.lang, &imp.target) else {
                continue;
            };
            let norm = normalize_slash(&target_rel);
            let Some((lang, _)) = cst::resolve_file_lang(Path::new(&norm), &triage_cfg.languages) else {
                continue;
            };
            if lang != Lang::Text && repo_top.join(&norm).is_file() && seen.insert(norm.clone()) {
                selected.push((norm, lang));
            }
        }
    }
}

fn collect_round_robin_dir_neighbors(
    repo_top: &Path,
    changed_set: &BTreeSet<String>,
    cap: usize,
    triage_cfg: &TriageConfig,
    seen: &mut BTreeSet<String>,
    selected: &mut Vec<(String, Lang)>,
) {
    if selected.len() >= cap {
        return;
    }
    let dirs: BTreeSet<PathBuf> = changed_set
        .iter()
        .filter_map(|rel| Path::new(rel).parent().map(Path::to_path_buf))
        .collect();
    let mut queues: Vec<VecDeque<(String, Lang)>> = dirs
        .into_iter()
        .map(|d| list_dir_code_candidates(repo_top, &d, triage_cfg, seen))
        .filter(|q| !q.is_empty())
        .collect();
    let mut progressed = true;
    while selected.len() < cap && progressed {
        progressed = false;
        for q in &mut queues {
            if selected.len() >= cap {
                return;
            }
            let Some((rel, lang)) = q.pop_front() else { continue };
            if seen.insert(rel.clone()) {
                selected.push((rel, lang));
                progressed = true;
            }
        }
    }
}

fn list_dir_code_candidates(
    repo_top: &Path,
    dir: &Path,
    triage_cfg: &TriageConfig,
    seen: &BTreeSet<String>,
) -> VecDeque<(String, Lang)> {
    let Ok(entries) = fs::read_dir(repo_top.join(dir)) else {
        return VecDeque::new();
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    let mut q = VecDeque::new();
    for p in paths {
        if !p.is_file() {
            continue;
        }
        let Some((lang, _)) = cst::resolve_file_lang(&p, &triage_cfg.languages) else {
            continue;
        };
        if lang == Lang::Text {
            continue;
        }
        let rel = normalize_slash(&p.strip_prefix(repo_top).unwrap_or(&p).to_string_lossy());
        if !seen.contains(&rel) {
            q.push_back((rel, lang));
        }
    }
    q
}

fn ast_cache_dir(cfg_hash16: &str) -> Option<PathBuf> {
    let home = if cfg!(windows) {
        std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))
    } else {
        std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
    }?;
    Some(
        PathBuf::from(home)
            .join(".gemini")
            .join("cache")
            .join("agy-gate")
            .join("ast-v1")
            .join(format!("{}_{cfg_hash16}", crate::SRC_HASH)),
    )
}

fn compute_triage_cfg_cache_hash(cfg: &TriageConfig) -> String {
    let key = (
        &cfg.languages,
        &cfg.compiler_capability_macros,
        &cfg.backend_tokens,
        &cfg.backend_parent_dirs,
        &cfg.lifecycle_pairs,
        &cfg.thresholds,
    );
    let bytes = serde_json::to_vec(&key).unwrap_or_default();
    sha256_hex(&bytes)[..16].to_string()
}

fn parse_neighbor_cached(
    repo_top: &Path,
    rel: &str,
    lang: Lang,
    triage_cfg: &TriageConfig,
    cache_dir: Option<&Path>,
) -> Option<ParsedFile> {
    let bytes = fs::read(repo_top.join(rel)).ok()?;
    let src = String::from_utf8_lossy(&bytes);
    let cache_path = cache_dir.map(|d| d.join(format!("{}.json", &sha256_hex(&bytes)[..32])));
    if let Some(ref cp) = cache_path {
        if let Ok(raw) = fs::read_to_string(cp) {
            match serde_json::from_str::<ParsedFile>(&raw) {
                Ok(mut cached) => {
                    let norm_rel = normalize_slash(rel);
                    cached.path = norm_rel.clone();
                    for c in &mut cached.callables { c.file = norm_rel.clone(); }
                    for t in &mut cached.types { t.file = norm_rel.clone(); }
                    for imp in &mut cached.imports { imp.source_file = norm_rel.clone(); }
                    return Some(cached);
                }
                Err(e) => eprintln!("WARN: corrupt AST cache '{}': {e}", cp.display()),
            }
        }
    }
    let mut parsed = cst::parse_source_lightweight(rel, lang, &src, Some(triage_cfg));
    parsed.identifiers.clear();
    if let Some(ref cp) = cache_path {
        try_write_ast_cache(cp, &parsed);
    }
    Some(parsed)
}

fn try_write_ast_cache(cache_path: &Path, parsed: &ParsedFile) {
    let Some(dir) = cache_path.parent() else { return };
    if dir.is_dir() {
        let count = fs::read_dir(dir).map(|it| it.take(AST_CACHE_MAX_ENTRIES + 1).count()).unwrap_or(0);
        if count >= AST_CACHE_MAX_ENTRIES {
            return;
        }
    }
    if let Err(e) = write_atomic_json(cache_path, parsed) {
        eprintln!("WARN: failed writing AST cache '{}': {e}", cache_path.display());
    }
}

fn appeasement_gate(kind: AppeasementKind) -> &'static str {
    match kind {
        AppeasementKind::LintGag | AppeasementKind::ErrorSwallow => "CG-09",
        AppeasementKind::AssertionWeakening => "CG-18",
        AppeasementKind::ShallowSplit => "CG-01",
    }
}

fn enclosing_symbol_at_line(parsed: &ParsedFile, line: usize) -> Option<&str> {
    parsed
        .callables
        .iter()
        .filter(|c| c.start_line <= line && line <= c.end_line)
        .min_by_key(|c| c.end_line.saturating_sub(c.start_line))
        .map(|c| c.name.as_str())
}

fn fmt_evidence(parsed: &ParsedFile, rel: &str, line: usize) -> String {
    match enclosing_symbol_at_line(parsed, line) {
        Some(sym) => format!("{rel}:{line}:{sym}"),
        None => format!("{rel}:{line}"),
    }
}

struct AnalysisCtx<'a> {
    opts: &'a TriageArgs,
    triage_cfg: &'a TriageConfig,
    query_pack: &'a cst::QueryPack,
    repo_top: &'a Path,
    policy_index: &'a ScopedPolicyIndex,
    batch_diff_ok: bool,
    batch_added: &'a BTreeMap<String, BTreeSet<usize>>,
    batch_before: &'a BTreeMap<String, String>,
    rule_map: BTreeMap<&'a str, &'a DeclarativeRuleSpec>,
    tier: ModelTier,
}

#[derive(Default)]
struct FileScanAcc {
    raw_findings: Vec<GateFinding>,
    pending_swallows: Vec<(String, usize, String)>,
    pending_swallow_seen: BTreeSet<(String, usize)>,
    formal_appeasements: Vec<AppeasementDelta>,
    deleted_test_appeasements: Vec<AppeasementDelta>,
    cognitive_reports: Vec<CognitiveReport>,
    changed_pairs: Vec<graph_rope::ChangedFilePair>,
    all_parsed: Vec<ParsedFile>,
    contract_raws: BTreeMap<String, String>,
    kb_tokens: BTreeSet<String>,
    focal_slices: Vec<FocalSlice>,
    focal_seen: BTreeSet<(String, String, usize)>,
    high_arity_seen: BTreeSet<(String, usize, String)>,
    saw_formal: bool,
    saw_manifest: bool,
}

pub fn analyze_repo(
    opts: &TriageArgs,
    cfg_dir: &Path,
    triage_cfg: &TriageConfig,
) -> Result<TriageReport, (i32, String)> {
    let mut bundle = config_spi::load_workspace_bundle_lenient(cfg_dir, triage_cfg)
        .map_err(|e| (2, format!("ERROR: {e}")))?;
    analyze_repo_with_bundle_inner(opts, &mut bundle).map(|(r, _)| r)
}

pub fn analyze_repo_with_bundle(
    opts: &TriageArgs,
    bundle: &mut WorkspaceConfigBundle,
) -> Result<TriageReport, (i32, String)> {
    analyze_repo_with_bundle_inner(opts, bundle).map(|(r, _)| r)
}

fn analyze_repo_with_bundle_inner(
    opts: &TriageArgs,
    bundle: &mut WorkspaceConfigBundle,
) -> Result<(TriageReport, Vec<String>), (i32, String)> {
    let tier = resolve_model_tier(opts.tier.as_deref());
    if let Some(ref q) = opts.query {
        return build_query_report(opts, bundle, tier, q);
    }
    let Some(repo_top) = git_toplevel(&opts.repo) else {
        return Err((1, umbrella_repo_error(&opts.repo)));
    };
    let dirty_submodules = detect_dirty_submodules(&repo_top, opts.base.as_deref());
    let changed_info = list_changed_files(&repo_top, opts.base.as_deref(), opts.all_files)
        .map_err(|e| (1, format!("ERROR: {e}")))?;
    let policy_index = ScopedPolicyIndex::load_checked(&repo_top, &changed_info.changed)
        .map_err(|e| (2, format!("ERROR: {e}")))?;
    policy_index
        .apply_repo_root_extensions(bundle, &repo_top)
        .map_err(|e| (2, format!("ERROR: {e}")))?;
    let query_pack = cst::QueryPack::load_merged_from_dirs(
        &bundle.query_dirs,
        &bundle.triage_cfg.rules,
        &bundle.valid_gates,
    )
    .map_err(|e| (2, format!("ERROR: {e}")))?;
    let base_rev = opts.base.as_deref().unwrap_or("HEAD");
    let (batch_diff_ok, batch_added, batch_before) = if opts.all_files {
        (false, BTreeMap::new(), BTreeMap::new())
    } else {
        let (ok, added) = batch_diff_added_lines(&repo_top, base_rev);
        let before_rels: Vec<String> = changed_info
            .changed
            .iter()
            .map(|rel| changed_info.renamed_from.get(rel).cloned().unwrap_or_else(|| rel.clone()))
            .collect();
        let before = batch_git_show_files(&repo_top, base_rev, &before_rels);
        (ok, added, before)
    };
    let rule_map: BTreeMap<&str, &DeclarativeRuleSpec> = bundle
        .triage_cfg
        .rules
        .iter()
        .map(|r| (r.id.as_str(), r))
        .collect();
    let ctx = AnalysisCtx {
        opts,
        triage_cfg: &bundle.triage_cfg,
        query_pack: &query_pack,
        repo_top: &repo_top,
        policy_index: &policy_index,
        batch_diff_ok,
        batch_added: &batch_added,
        batch_before: &batch_before,
        rule_map,
        tier,
    };
    let mut acc = FileScanAcc::default();
    for rel in &changed_info.changed {
        process_changed_file(&ctx, rel, &changed_info.new_files, &changed_info.renamed_from, &mut acc);
    }
    finalize_report(&ctx, bundle, dirty_submodules, changed_info, acc)
}

fn build_query_report(
    opts: &TriageArgs,
    bundle: &mut WorkspaceConfigBundle,
    tier: ModelTier,
    q: &str,
) -> Result<(TriageReport, Vec<String>), (i32, String)> {
    let policy_idx = if opts.repo.is_dir() {
        let idx = ScopedPolicyIndex::load_checked(&opts.repo, &[])
            .map_err(|e| (2, format!("ERROR: {e}")))?;
        idx.apply_repo_root_extensions(bundle, &opts.repo)
            .map_err(|e| (2, format!("ERROR: {e}")))?;
        idx
    } else {
        ScopedPolicyIndex::default()
    };
    let summary = policy_idx.repo_summary();
    let coarse = match_coarse_routes(&bundle.coarse_cfg, &[], Some(q));
    let (routed_skills, wave_split_hint) =
        route_skills(&[], &coarse, &[], Some(q), bundle.triage_cfg.thresholds.max_skills);
    let kb_mounts = config_spi::match_kb_providers(&bundle.kb_providers, &[], &BTreeSet::new(), Some(q));
    let report = TriageReport {
        repo: opts.repo.to_string_lossy().to_string(),
        model_tier: tier,
        changed_files: Vec::new(),
        policy_overrides: summary.policy_files,
        exempt_gates: summary.exempt_gates,
        push_on_commit: summary.push_on_commit,
        dirty_submodules: Vec::new(),
        routed_skills,
        wave_split_hint,
        local_docs: Vec::new(),
        compile_dbs: Vec::new(),
        kb_mounts,
        co_mutated_contracts: Vec::new(),
        unresolved_appeasements: 0,
        findings: Vec::new(),
        rope: RopeContext {
            appeasements: Vec::new(),
            field_peers: Vec::new(),
            hop2_callers: Vec::new(),
            lifecycle_pairs: Vec::new(),
            weighted_routes: Vec::new(),
            distant_layer_notes: Vec::new(),
        },
        cognitive: Vec::new(),
        checklist_slices: BTreeMap::new(),
        focal_slices: Vec::new(),
        audit_shards: Vec::new(),
    };
    Ok((report, summary.allow_appeasements))
}

fn umbrella_repo_error(repo: &Path) -> String {
    let mut child_set: BTreeSet<String> = find_child_git_repos(repo, 2)
        .into_iter()
        .map(|p| normalize_slash(&p.strip_prefix(repo).unwrap_or(&p).to_string_lossy()))
        .collect();
    child_set.extend(config_spi::load_declared_subrepos(repo));
    let list = if child_set.is_empty() {
        "none".to_string()
    } else {
        child_set.into_iter().collect::<Vec<_>>().join(", ")
    };
    format!(
        "ERROR: '{}' is not a Git repository; found child Git repositories: {} — run per child repo",
        repo.display(),
        list
    )
}

fn is_rule_disabled_any(policy: &EffectiveFilePolicy, primary: &str, alias: &str) -> bool {
    policy.is_rule_disabled(primary) || policy.is_rule_disabled(alias)
}

fn process_changed_file(
    ctx: &AnalysisCtx<'_>,
    rel: &str,
    new_files_set: &BTreeSet<String>,
    renamed_from: &BTreeMap<String, String>,
    acc: &mut FileScanAcc,
) {
    let eff_policy = ctx.policy_index.effective_for(rel, &ctx.triage_cfg.thresholds);
    for (gate, reason) in classify_manifest_gates(rel) {
        acc.saw_manifest = true;
        let rule_id = format!("{}.manifest_gate", gate.to_ascii_lowercase().replace('-', ""));
        if is_rule_disabled_any(&eff_policy, &rule_id, "manifest_gate") {
            continue;
        }
        acc.raw_findings.push(GateFinding {
            gate: gate.to_string(),
            rule: rule_id,
            reason: reason.to_string(),
            evidence: rel.to_string(),
            is_appeasement: false,
        });
    }
    let before_rel = renamed_from.get(rel).map(String::as_str).unwrap_or(rel);
    let full = ctx.repo_top.join(rel);
    if !full.is_file() {
        handle_deleted_file(ctx, rel, before_rel, acc);
        return;
    }
    let Ok(after_raw) = fs::read_to_string(&full) else { return };
    if is_formal_file(rel, Some(&after_raw), &ctx.triage_cfg.contract_grammars) {
        acc.saw_formal = true;
    }
    let before_raw = (!ctx.opts.all_files)
        .then(|| ctx.batch_before.get(before_rel).cloned())
        .flatten();
    if !ctx.opts.all_files
        && graph_rope::is_contract_file(rel, Some(&after_raw), &ctx.triage_cfg.contract_grammars)
    {
        acc.formal_appeasements.extend(
            graph_rope::detect_formal_contract_weakening_with_config(
                rel,
                before_raw.as_deref(),
                Some(&after_raw),
                &ctx.triage_cfg.contract_grammars,
            ),
        );
    }
    if rel.to_ascii_lowercase().ends_with(".cfg")
        || graph_rope::is_contract_file(rel, Some(&after_raw), &ctx.triage_cfg.contract_grammars)
    {
        acc.contract_raws.insert(rel.to_string(), after_raw.clone());
    }
    let Some((lang, _)) = cst::resolve_file_lang(Path::new(rel), &ctx.triage_cfg.languages) else {
        return;
    };
    let mut parsed = cst::parse_source_with_config(
        rel,
        lang,
        &after_raw,
        Some(ctx.triage_cfg),
        Some(ctx.query_pack),
    );
    for (_, ident) in &parsed.identifiers {
        acc.kb_tokens.insert(ident.clone());
    }
    parsed.identifiers.clear();
    let is_new_or_all = ctx.opts.all_files || new_files_set.contains(rel);
    let added_lines = lookup_added_lines(ctx, rel, is_new_or_all, parsed.lines_total);
    let before_parsed = before_raw.as_deref().map(|src| {
        let mut bp = cst::parse_source_with_config(
            before_rel,
            lang,
            src,
            Some(ctx.triage_cfg),
            Some(ctx.query_pack),
        );
        bp.identifiers.clear();
        bp
    });
    let test_bench = cst::is_test_path(rel);
    let hot_globset = compile_glob_set(&eff_policy.hot_paths);
    let is_hot_path = hot_globset.is_match(rel);
    let mut finding_lines = Vec::new();
    let flags = FileHitFlags {
        is_new_or_all,
        added_lines: &added_lines,
        test_bench,
        is_hot_path,
        policy: &eff_policy,
    };
    collect_rule_hits(ctx, &parsed, rel, &flags, &mut finding_lines, acc);
    collect_guard_hits(&parsed, rel, &flags, &mut finding_lines, &mut acc.raw_findings);
    if !test_bench && lang != Lang::Text {
        collect_cognitive_findings(&eff_policy, &parsed, rel, &mut finding_lines, acc);
    }
    maybe_capture_focal_slice(ctx, rel, &parsed, &finding_lines, &added_lines, &after_raw, acc);
    acc.all_parsed.push(parsed.clone());
    acc.changed_pairs.push((before_parsed, parsed, before_raw, after_raw, added_lines));
}

fn lookup_added_lines(
    ctx: &AnalysisCtx<'_>,
    rel: &str,
    is_new_or_all: bool,
    total_lines: usize,
) -> BTreeSet<usize> {
    if is_new_or_all || !ctx.batch_diff_ok {
        return (1..=total_lines).collect();
    }
    ctx.batch_added.get(rel).cloned().unwrap_or_default()
}

fn handle_deleted_file(ctx: &AnalysisCtx<'_>, rel: &str, before_rel: &str, acc: &mut FileScanAcc) {
    if ctx.opts.all_files {
        return;
    }
    let before_raw = ctx.batch_before.get(before_rel).map(String::as_str);
    if let Some(raw) = before_raw {
        if is_formal_file(rel, Some(raw), &ctx.triage_cfg.contract_grammars)
            || is_formal_file(before_rel, Some(raw), &ctx.triage_cfg.contract_grammars)
        {
            acc.saw_formal = true;
            acc.contract_raws.insert(rel.to_string(), raw.to_string());
        }
        if graph_rope::is_contract_file(rel, Some(raw), &ctx.triage_cfg.contract_grammars)
            || graph_rope::is_contract_file(before_rel, Some(raw), &ctx.triage_cfg.contract_grammars)
        {
            acc.formal_appeasements.extend(
                graph_rope::detect_formal_contract_weakening_with_config(
                    rel,
                    Some(raw),
                    None,
                    &ctx.triage_cfg.contract_grammars,
                ),
            );
        }
    }
    if !(cst::is_test_path(rel) || cst::is_test_path(before_rel)) {
        return;
    }
    let (Some((lang, _)), Some(bsrc)) = (
        cst::resolve_file_lang(Path::new(before_rel), &ctx.triage_cfg.languages),
        before_raw,
    ) else {
        return;
    };
    let mut before_parsed = cst::parse_source_with_config(
        before_rel,
        lang,
        bsrc,
        Some(ctx.triage_cfg),
        Some(ctx.query_pack),
    );
    before_parsed.identifiers.clear();
    let empty_after = cst::parse_source_with_config(
        rel,
        lang,
        "",
        Some(ctx.triage_cfg),
        Some(ctx.query_pack),
    );
    acc.deleted_test_appeasements
        .extend(graph_rope::detect_appeasements(Some(&before_parsed), &empty_after, Some(bsrc), ""));
}

struct FileHitFlags<'a> {
    is_new_or_all: bool,
    added_lines: &'a BTreeSet<usize>,
    test_bench: bool,
    is_hot_path: bool,
    policy: &'a EffectiveFilePolicy,
}

fn collect_rule_hits(
    ctx: &AnalysisCtx<'_>,
    parsed: &ParsedFile,
    rel: &str,
    flags: &FileHitFlags<'_>,
    finding_lines: &mut Vec<usize>,
    acc: &mut FileScanAcc,
) {
    let present_rules: BTreeSet<&str> = parsed
        .rule_hits
        .iter()
        .map(|h| h.rule_id.as_str())
        .collect();
    for hit in &parsed.rule_hits {
        let spec = ctx.rule_map.get(hit.rule_id.as_str()).copied();
        if hit.helper_only || spec.is_some_and(|r| r.helper_only) {
            continue;
        }
        if !flags.is_new_or_all && !flags.added_lines.contains(&hit.line) {
            continue;
        }
        if flags.policy.is_rule_disabled(&hit.rule_id) {
            continue;
        }
        let scope = spec.map(|r| r.scope).unwrap_or(RuleScope::NonTest);
        let in_scope = match scope {
            RuleScope::LoopOrHot => !flags.test_bench && (hit.in_loop_or_hot || flags.is_hot_path),
            RuleScope::NonTest => !flags.test_bench,
            RuleScope::TestOnly => flags.test_bench,
            RuleScope::Any => true,
        };
        if !in_scope {
            continue;
        }
        let req_absent = hit
            .requires_absent_rule
            .as_deref()
            .or_else(|| spec.and_then(|r| r.requires_absent_rule.as_deref()));
        if req_absent.is_some_and(|req| present_rules.contains(req)) {
            continue;
        }
        let app_kind = hit.appeasement.or_else(|| spec.and_then(|r| r.appeasement));
        if app_kind == Some(AppeasementKind::ErrorSwallow)
            || (hit.gate == "CG-09" && hit.rule_id.eq_ignore_ascii_case("cg09.error_swallow"))
        {
            let key = (rel.to_string(), hit.line);
            if acc.pending_swallow_seen.insert(key.clone()) {
                finding_lines.push(hit.line);
                acc.pending_swallows.push((key.0, key.1, fmt_evidence(parsed, rel, hit.line)));
            }
            continue;
        }
        finding_lines.push(hit.line);
        acc.raw_findings.push(GateFinding {
            gate: hit.gate.clone(),
            rule: hit.rule_id.clone(),
            reason: if hit.title.is_empty() {
                truncate_utf8_chars(hit.snippet.trim(), 64)
            } else {
                hit.title.clone()
            },
            evidence: fmt_evidence(parsed, rel, hit.line),
            is_appeasement: false,
        });
    }
}

fn collect_guard_hits(
    parsed: &ParsedFile,
    rel: &str,
    flags: &FileHitFlags<'_>,
    finding_lines: &mut Vec<usize>,
    out: &mut Vec<GateFinding>,
) {
    if is_rule_disabled_any(flags.policy, "cg03.conditional_guard", "conditional_guard") {
        return;
    }
    for g in &parsed.guards {
        if g.is_header_include_guard || g.is_compiler_capability_only {
            continue;
        }
        if !flags.is_new_or_all && !flags.added_lines.contains(&g.line) {
            continue;
        }
        finding_lines.push(g.line);
        out.push(GateFinding {
            gate: "CG-03".to_string(),
            rule: "cg03.conditional_guard".to_string(),
            reason: truncate_utf8_chars(g.raw_text.trim(), 72),
            evidence: fmt_evidence(parsed, rel, g.line),
            is_appeasement: false,
        });
    }
}

fn collect_cognitive_findings(
    policy: &EffectiveFilePolicy,
    parsed: &ParsedFile,
    rel: &str,
    finding_lines: &mut Vec<usize>,
    acc: &mut FileScanAcc,
) {
    let cog = cst::analyze_cognitive(parsed, &policy.thresholds);
    let mut emitted_any = false;
    if !is_rule_disabled_any(policy, "cg01.overloaded_nesting", "overloaded_nesting") {
        for (name, line, depth) in &cog.overloaded_callables {
            emitted_any = true;
            finding_lines.push(*line);
            acc.raw_findings.push(GateFinding {
                gate: "CG-01".to_string(),
                rule: "cg01.overloaded_nesting".to_string(),
                reason: format!("depth={depth}>={}", policy.thresholds.max_callable_nesting),
                evidence: format!("{rel}:{line}:{name}"),
                is_appeasement: false,
            });
        }
    }
    if cog.state_islands.len() >= 2
        && !is_rule_disabled_any(policy, "cg01.state_islands", "state_islands")
    {
        emitted_any = true;
        acc.raw_findings.push(GateFinding {
            gate: "CG-01".to_string(),
            rule: "cg01.state_islands".to_string(),
            reason: format!("islands={}", cog.state_islands.len()),
            evidence: format!("{rel}:1:islands={}", cog.state_islands.len()),
            is_appeasement: false,
        });
    }
    if !is_rule_disabled_any(policy, "cg01.scattered_pub_super", "scattered_pub_super") {
        for (name, line, pub_super) in &cog.scattered_types {
            emitted_any = true;
            finding_lines.push(*line);
            acc.raw_findings.push(GateFinding {
                gate: "CG-01".to_string(),
                rule: "cg01.scattered_pub_super".to_string(),
                reason: format!("pub_super={pub_super}>={}", policy.thresholds.max_pub_super_fields),
                evidence: format!("{rel}:{line}:{name}"),
                is_appeasement: false,
            });
        }
    }
    if !is_rule_disabled_any(policy, "cg01.high_arity", "high_arity") {
        for (name, line, arity) in &cog.high_arity_callables {
            if acc.high_arity_seen.insert((rel.to_string(), *line, name.clone())) {
                emitted_any = true;
                finding_lines.push(*line);
                acc.raw_findings.push(GateFinding {
                    gate: "CG-01".to_string(),
                    rule: "cg01.high_arity".to_string(),
                    reason: format!("params={arity}>={}", policy.thresholds.max_callable_arity),
                    evidence: format!("{rel}:{line}:{name}"),
                    is_appeasement: false,
                });
            }
        }
    }
    if emitted_any {
        acc.cognitive_reports.push(cog);
    }
}

fn maybe_capture_focal_slice(
    ctx: &AnalysisCtx<'_>,
    rel: &str,
    parsed: &ParsedFile,
    finding_lines: &[usize],
    added_lines: &BTreeSet<usize>,
    after_raw: &str,
    acc: &mut FileScanAcc,
) {
    if !(ctx.tier == ModelTier::Lite || ctx.opts.audit_pack) || acc.focal_slices.len() >= 6 {
        return;
    }
    let Some(anchor_ln) = choose_focal_anchor_line(parsed, finding_lines, added_lines, after_raw) else {
        return;
    };
    let Some(slice) = cst::build_focal_slice_with_config(ctx.repo_top, rel, &anchor_ln.to_string(), ctx.tier, parsed, after_raw, Some(ctx.triage_cfg)) else {
        return;
    };
    let skey = (slice.file.clone(), slice.symbol.clone(), slice.start_line);
    if acc.focal_seen.insert(skey) {
        acc.focal_slices.push(slice);
    }
}

fn finalize_report(
    ctx: &AnalysisCtx<'_>,
    bundle: &WorkspaceConfigBundle,
    dirty_submodules: Vec<String>,
    changed_info: ChangedFilesInfo,
    mut acc: FileScanAcc,
) -> Result<(TriageReport, Vec<String>), (i32, String)> {
    let summary = ctx.policy_index.repo_summary();
    maybe_add_doc_sync(ctx, &mut acc);
    for (sym, loc_a, loc_b) in cst::detect_cg02_duplicates_with_config(&acc.all_parsed, ctx.triage_cfg) {
        let pa = ctx.policy_index.effective_for(evidence_file(&loc_a), &ctx.triage_cfg.thresholds);
        let pb = ctx.policy_index.effective_for(evidence_file(&loc_b), &ctx.triage_cfg.thresholds);
        if is_rule_disabled_any(&pa, "cg02.duplicate_symbol", "duplicate_symbol")
            || is_rule_disabled_any(&pb, "cg02.duplicate_symbol", "duplicate_symbol")
        {
            continue;
        }
        acc.raw_findings.push(GateFinding {
            gate: "CG-02".to_string(),
            rule: "cg02.duplicate_symbol".to_string(),
            reason: sym.clone(),
            evidence: format!("{loc_a}<->{loc_b}:{sym}"),
            is_appeasement: false,
        });
    }
    let changed_files = changed_info.changed;
    let changed_set: BTreeSet<String> = changed_files.iter().cloned().collect();
    let new_files: Vec<String> = changed_info.new_files.into_iter().collect();
    let cfg_hash16 = compute_triage_cfg_cache_hash(ctx.triage_cfg);
    let neighbors = collect_neighbor_files(
        ctx.repo_top,
        &acc.all_parsed,
        &changed_set,
        24,
        ctx.triage_cfg,
        &cfg_hash16,
    );
    let peer_pool = merge_peer_pool(&acc.all_parsed, &neighbors);
    let mut rope = graph_rope::build_rope_context_with_config(
        ctx.repo_top,
        &acc.changed_pairs,
        &new_files,
        &peer_pool,
        ctx.triage_cfg,
    );
    rope.field_peers = filter_and_dedup_field_peers(rope.field_peers, &acc.changed_pairs, &peer_pool);
    if ctx.opts.all_files {
        rope.appeasements.clear();
    } else {
        let mut seen_app: BTreeSet<(u8, String, usize, String)> = rope
            .appeasements
            .iter()
            .map(|a| (a.kind as u8, a.file.clone(), a.line, a.detail.clone()))
            .collect();
        for a in acc.formal_appeasements.drain(..).chain(acc.deleted_test_appeasements.drain(..)) {
            if seen_app.insert((a.kind as u8, a.file.clone(), a.line, a.detail.clone())) {
                rope.appeasements.push(a);
            }
        }
    }
    let unresolved_appeasements = append_appeasement_and_swallow_findings(ctx, &rope, &mut acc);
    let findings: Vec<GateFinding> = acc
        .raw_findings
        .into_iter()
        .filter(|f| !is_finding_exempt(ctx.policy_index, &ctx.triage_cfg.thresholds, f))
        .collect();
    let co_mutated_contracts = if ctx.opts.all_files {
        Vec::new()
    } else {
        detect_co_mutated_contracts(&changed_files, &acc.contract_raws, ctx.triage_cfg)
    };
    let weighted_routes = ctx
        .policy_index
        .match_weighted_routes(&changed_files, ctx.triage_cfg.thresholds.rope_decay_gamma);
    let coarse_routes = match_coarse_routes(&bundle.coarse_cfg, &changed_files, ctx.opts.query.as_deref());
    let (routed_skills, wave_split_hint) = route_skills(
        &weighted_routes,
        &coarse_routes,
        &changed_files,
        ctx.opts.query.as_deref(),
        ctx.triage_cfg.thresholds.max_skills,
    );
    let kb_mounts = config_spi::match_kb_providers(
        &bundle.kb_providers,
        &changed_files,
        &acc.kb_tokens,
        ctx.opts.query.as_deref(),
    );
    let (local_docs, compile_dbs) = collect_route_metadata(&weighted_routes);
    let checklist_slices = build_checklist_slices(ctx.triage_cfg, &findings);
    let audit_shards = build_audit_shards(&findings, &acc.focal_slices, ctx.triage_cfg.thresholds.audit_shard_max_gates);
    let triggered_gates: Vec<String> = findings.iter().map(|f| f.gate.clone()).collect::<BTreeSet<_>>().into_iter().collect();
    if ctx.opts.base.is_none()
        && !ctx.opts.all_files
        && ctx.opts.query.is_none()
        && !ctx.opts.no_stamp
        && !changed_files.is_empty()
    {
        let receipt = StampReceipt {
            routed_skills: routed_skills.clone(),
            unresolved_appeasements,
            triggered_gates,
            co_mutated_contracts: co_mutated_contracts.clone(),
            findings_total: findings.len(),
            ttl_hint: ctx.triage_cfg.thresholds.stamp_ttl_seconds,
        };
        if let Err(e) = write_triage_stamp_receipt_to_dir(ctx.repo_top, &receipt, &stamp_dir()) {
            eprintln!("WARN: failed to write triage stamp: {e}");
        }
    }
    let report = TriageReport {
        repo: ctx.repo_top.to_string_lossy().to_string(),
        model_tier: ctx.tier,
        changed_files,
        policy_overrides: summary.policy_files,
        exempt_gates: summary.exempt_gates,
        push_on_commit: summary.push_on_commit,
        dirty_submodules,
        routed_skills,
        wave_split_hint,
        local_docs,
        compile_dbs,
        kb_mounts,
        co_mutated_contracts,
        unresolved_appeasements,
        findings,
        rope,
        cognitive: acc.cognitive_reports,
        checklist_slices,
        focal_slices: acc.focal_slices,
        audit_shards,
    };
    Ok((report, summary.allow_appeasements))
}

fn is_finding_exempt(
    policy_index: &ScopedPolicyIndex,
    base_thresholds: &TriageThresholds,
    f: &GateFinding,
) -> bool {
    if let Some((left, right)) = f.evidence.split_once("<->") {
        let pa = policy_index.effective_for(evidence_file(left), base_thresholds);
        let pb = policy_index.effective_for(evidence_file(right), base_thresholds);
        return pa.is_gate_exempt(&f.gate) || pb.is_gate_exempt(&f.gate);
    }
    policy_index
        .effective_for(evidence_file(&f.evidence), base_thresholds)
        .is_gate_exempt(&f.gate)
}

fn maybe_add_doc_sync(ctx: &AnalysisCtx<'_>, acc: &mut FileScanAcc) {
    if !(acc.saw_formal && acc.saw_manifest) {
        return;
    }
    let doc = if ctx.repo_top.join("ARCHITECTURE.md").is_file() {
        Some("ARCHITECTURE.md")
    } else if ctx.repo_top.join("README.md").is_file() {
        Some("README.md")
    } else {
        None
    };
    let Some(d) = doc else { return };
    let eff = ctx.policy_index.effective_for(d, &ctx.triage_cfg.thresholds);
    if is_rule_disabled_any(&eff, "cg18.formal_doc_sync", "formal_doc_sync") {
        return;
    }
    acc.raw_findings.push(GateFinding {
        gate: "CG-18".to_string(),
        rule: "cg18.formal_doc_sync".to_string(),
        reason: d.to_string(),
        evidence: format!("{d}:1:sync"),
        is_appeasement: false,
    });
}

fn merge_peer_pool(all_parsed: &[ParsedFile], neighbors: &[ParsedFile]) -> Vec<ParsedFile> {
    let mut pool = Vec::with_capacity(all_parsed.len() + neighbors.len());
    let mut seen = BTreeSet::new();
    for pf in all_parsed.iter().chain(neighbors.iter()) {
        if seen.insert(pf.path.clone()) {
            pool.push(pf.clone());
        }
    }
    pool
}

fn append_appeasement_and_swallow_findings(
    ctx: &AnalysisCtx<'_>,
    rope: &RopeContext,
    acc: &mut FileScanAcc,
) -> usize {
    let mut swallow_locs = BTreeSet::new();
    let mut unresolved = 0usize;
    for a in &rope.appeasements {
        let (pascal, snake) = appeasement_kind_names(a.kind);
        if a.kind == AppeasementKind::ErrorSwallow {
            swallow_locs.insert((a.file.clone(), a.line));
        }
        let eff = ctx.policy_index.effective_for(&a.file, &ctx.triage_cfg.thresholds);
        if is_appeasement_waived(a, &eff.allow_appeasements) {
            continue;
        }
        unresolved += 1;
        acc.raw_findings.push(GateFinding {
            gate: appeasement_gate(a.kind).to_string(),
            rule: snake.to_string(),
            reason: truncate_utf8_chars(a.detail.trim(), 72),
            evidence: format!("{}:{}:{pascal}", a.file, a.line),
            is_appeasement: true,
        });
    }
    for (rel, line, evidence) in acc.pending_swallows.drain(..) {
        if swallow_locs.contains(&(rel, line)) {
            continue;
        }
        acc.raw_findings.push(GateFinding {
            gate: "CG-09".to_string(),
            rule: "cg09.error_swallow".to_string(),
            reason: "error_swallow".to_string(),
            evidence,
            is_appeasement: false,
        });
    }
    unresolved
}

fn collect_route_metadata(weighted_routes: &[WeightedRoute]) -> (Vec<String>, Vec<String>) {
    let mut docs = BTreeSet::new();
    let mut dbs = BTreeSet::new();
    for wr in weighted_routes {
        docs.extend(wr.local_docs.iter().cloned());
        if let Some(ref db) = wr.compile_db {
            if !db.trim().is_empty() {
                dbs.insert(db.clone());
            }
        }
    }
    (docs.into_iter().collect(), dbs.into_iter().collect())
}

fn build_checklist_slices(triage_cfg: &TriageConfig, findings: &[GateFinding]) -> BTreeMap<String, String> {
    let triggered: BTreeSet<&str> = findings.iter().map(|f| f.gate.as_str()).collect();
    let mut slices = BTreeMap::new();
    for spec in &triage_cfg.gates {
        if triggered.contains(spec.id.as_str()) {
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
    gates
        .chunks(chunk_size)
        .enumerate()
        .map(|(idx, chunk)| {
            let gate_set: BTreeSet<&str> = chunk.iter().map(String::as_str).collect();
            let shard_findings: Vec<GateFinding> = findings
                .iter()
                .filter(|f| gate_set.contains(f.gate.as_str()))
                .cloned()
                .collect();
            let touched: BTreeSet<&str> = shard_findings
                .iter()
                .map(|f| evidence_file(&f.evidence))
                .collect();
            let shard_slices: Vec<FocalSlice> = focal_slices
                .iter()
                .filter(|s| touched.contains(s.file.as_str()))
                .cloned()
                .collect();
            AuditShard {
                shard_id: idx + 1,
                gates: chunk.to_vec(),
                findings: shard_findings,
                focal_slices: shard_slices,
            }
        })
        .collect()
}

fn evidence_file(evidence: &str) -> &str {
    evidence.split(':').next().unwrap_or(evidence)
}

fn evidence_line(evidence: &str) -> Option<usize> {
    evidence.split(':').nth(1)?.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
}

fn choose_focal_anchor_line(
    parsed: &ParsedFile,
    finding_lines: &[usize],
    added_lines: &BTreeSet<usize>,
    source: &str,
) -> Option<usize> {
    let mut best_finding: Option<(usize, usize)> = None;
    for &ln in finding_lines {
        let Some(c) = parsed
            .callables
            .iter()
            .filter(|c| c.start_line <= ln && ln <= c.end_line)
            .min_by_key(|c| c.end_line.saturating_sub(c.start_line))
        else {
            continue;
        };
        let span = c.end_line.saturating_sub(c.start_line);
        if best_finding.is_none_or(|(s, _)| span < s) {
            best_finding = Some((span, ln));
        }
    }
    if let Some((_, ln)) = best_finding {
        return Some(ln);
    }
    let best_added = parsed
        .callables
        .iter()
        .filter(|c| added_lines.range(c.start_line..=c.end_line).next().is_some())
        .min_by_key(|c| c.end_line.saturating_sub(c.start_line))
        .map(|c| c.start_line);
    if best_added.is_some() {
        return best_added;
    }
    if let Some(&ln) = finding_lines.first() {
        return Some(ln);
    }
    let lines: Vec<&str> = source.lines().collect();
    for &ln in added_lines {
        let Some(txt) = ln.checked_sub(1).and_then(|idx| lines.get(idx)) else { continue };
        let t = txt.trim();
        let skip = t.is_empty()
            || ["use ", "#include", "import ", "from ", "//", "#"]
                .iter()
                .any(|p| t.starts_with(p));
        if !skip {
            return Some(ln);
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
    let by_path: BTreeMap<&str, &ParsedFile> = peer_pool.iter().map(|pf| (pf.path.as_str(), pf)).collect();
    let mut touched_owners: BTreeMap<&str, BTreeSet<Option<&str>>> = BTreeMap::new();
    let mut self_added: BTreeSet<(&str, usize)> = BTreeSet::new();
    for (_bef, after, _braw, _araw, added) in changed_pairs {
        for acc in &after.field_accesses {
            if !added.contains(&acc.line) {
                continue;
            }
            self_added.insert((after.path.as_str(), acc.line));
            let owner = acc.receiver_type.as_deref().or_else(|| enclosing_owner_at_line(after, acc.line));
            touched_owners.entry(acc.field.as_str()).or_default().insert(owner);
        }
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for peer in peers {
        if self_added.contains(&(peer.file.as_str(), peer.line)) {
            continue;
        }
        if peer_owner_mismatches(&peer, &by_path, &touched_owners) {
            continue;
        }
        let key = (peer.file.clone(), peer.callable.clone(), peer.field.clone(), peer.line, peer.is_write);
        if seen.insert(key) {
            out.push(peer);
        }
    }
    out
}

fn peer_owner_mismatches(
    peer: &crate::types::CoupledPeer,
    by_path: &BTreeMap<&str, &ParsedFile>,
    touched_owners: &BTreeMap<&str, BTreeSet<Option<&str>>>,
) -> bool {
    let peer_owner = if !peer.owner_type.is_empty() {
        Some(peer.owner_type.as_str())
    } else {
        by_path.get(peer.file.as_str()).and_then(|pf| enclosing_owner_at_line(pf, peer.line))
    };
    let (Some(po), Some(owners)) = (peer_owner, touched_owners.get(peer.field.as_str())) else {
        return false;
    };
    let has_unknown = owners.iter().any(Option::is_none);
    let known: Vec<&str> = owners.iter().filter_map(|o| *o).collect();
    !has_unknown && !known.is_empty() && !known.contains(&po)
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
    let mut end = max_bytes - suffix.len();
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    if let Some(nl) = text[..end].rfind('\n') {
        if nl > 0 {
            end = nl;
        }
    }
    format!("{}{suffix}", &text[..end])
}

fn push_line_if_fits(out: &mut String, line: &str, budget: usize) -> bool {
    if out.len() + line.len() <= budget {
        out.push_str(line);
        true
    } else {
        false
    }
}

fn append_line_if_fits(out: &mut String, line: &str, budget: usize) {
    if out.len() + line.len() <= budget {
        out.push_str(line);
    }
}

fn format_list_line(prefix: &str, items: &[String], max_bytes: usize) -> Option<String> {
    if items.is_empty() {
        return None;
    }
    let mut body = String::new();
    let mut shown = 0usize;
    for (idx, item) in items.iter().enumerate() {
        let rem = items.len().saturating_sub(idx + 1);
        let tail = if rem > 0 { format!(" (+{rem})") } else { String::new() };
        let sep = if shown == 0 { "" } else { ", " };
        let cand_len = prefix.len() + 2 + body.len() + sep.len() + item.len() + tail.len() + 2;
        if cand_len > max_bytes {
            break;
        }
        body.push_str(sep);
        body.push_str(item);
        shown += 1;
    }
    let rem = items.len().saturating_sub(shown);
    let line = if shown == 0 {
        format!("{prefix} [+{rem}]\n")
    } else if rem > 0 {
        format!("{prefix} [{body} (+{rem})]\n")
    } else {
        format!("{prefix} [{body}]\n")
    };
    (line.len() <= max_bytes).then_some(line)
}

pub fn format_human_report(report: &TriageReport, thresholds: &TriageThresholds) -> String {
    format_human_report_full(report, &[], &[], thresholds, false)
}

pub fn format_human_report_full(
    report: &TriageReport,
    gate_specs: &[GateRuleSpec],
    allow_appeasements: &[String],
    thresholds: &TriageThresholds,
    stamp_ok: bool,
) -> String {
    let budget = thresholds.max_stdout_bytes;
    let stamp = if stamp_ok { "ok" } else { "skip" };
    let mut out = format!(
        "TRIAGE repo={} tier={:?} files={} findings={} appeasements={} stamp={stamp}\n",
        report.repo,
        report.model_tier,
        report.changed_files.len(),
        report.findings.len(),
        report.rope.appeasements.len()
    );
    append_header_lines(report, allow_appeasements, &mut out, budget);
    let grouped = group_findings(&report.findings);
    let check_lines = build_check_lines(report, gate_specs);
    let check_reserve: usize = check_lines.iter().map(|l| l.len().min(64)).sum();
    let gate_budget = budget.saturating_sub(out.len() + check_reserve);
    append_gate_lines(&grouped, thresholds.max_samples_per_group.max(1), gate_budget, &mut out, budget);
    for line in &check_lines {
        if !push_line_if_fits(&mut out, line, budget) {
            let gid = line.split_whitespace().nth(1).unwrap_or("");
            let short_line = format!("CHECK {gid}\n");
            append_line_if_fits(&mut out, &short_line, budget);
        }
    }
    append_nav_lines(report, &mut out, budget);
    if out.len() <= budget {
        out
    } else {
        trim_to_newline_budget(&out, budget)
    }
}

fn append_header_lines(
    report: &TriageReport,
    allow_appeasements: &[String],
    out: &mut String,
    budget: usize,
) {
    if !report.dirty_submodules.is_empty() {
        let line = format!("WARN dirty_submodules=[{}]\n", report.dirty_submodules.join(", "));
        append_line_if_fits(out, &line, budget);
    }
    let policy_line = build_policy_line(report, allow_appeasements);
    if !policy_line.is_empty() {
        append_line_if_fits(out, &policy_line, budget);
    }
    let skill_items: Vec<String> = report
        .routed_skills
        .iter()
        .map(|s| match s.mcp_hint {
            Some(ref h) => format!("{}:{:.2}:{}:mcp={h}", s.skill, s.score, s.evidence),
            None => format!("{}:{:.2}:{}", s.skill, s.score, s.evidence),
        })
        .collect();
    if let Some(line) = format_list_line("SKILLS", &skill_items, budget.saturating_sub(out.len())) {
        out.push_str(&line);
    }
    if let Some(ref hint) = report.wave_split_hint {
        append_line_if_fits(out, &format!("{hint}\n"), budget);
    }
    let kb_items: Vec<String> = report
        .kb_mounts
        .iter()
        .map(|m| {
            if m.summary.is_empty() {
                m.id.clone()
            } else {
                format!("{}:{}", m.id, m.summary)
            }
        })
        .collect();
    let kb_cap = budget.saturating_sub(out.len()).min(KB_HEADER_MAX_BYTES);
    if let Some(line) = format_list_line("KB", &kb_items, kb_cap) {
        out.push_str(&line);
    }
    let docs_cap = budget.saturating_sub(out.len()).min(META_HEADER_MAX_BYTES);
    if let Some(line) = format_list_line("DOCS", &report.local_docs, docs_cap) {
        out.push_str(&line);
    }
    let cdb_cap = budget.saturating_sub(out.len()).min(META_HEADER_MAX_BYTES);
    if let Some(line) = format_list_line("COMPILE_DB", &report.compile_dbs, cdb_cap) {
        out.push_str(&line);
    }
    let co_cap = budget.saturating_sub(out.len()).min(320);
    if let Some(line) = format_list_line("CO_MUTATED_CONTRACTS", &report.co_mutated_contracts, co_cap) {
        out.push_str(&line);
    }
    let app_items: Vec<String> = report
        .rope
        .appeasements
        .iter()
        .map(|a| format!("{}:{}:{}({})", a.file, a.line, appeasement_kind_names(a.kind).0, a.detail.replace('\n', " ")))
        .collect();
    let avail = budget.saturating_sub(out.len()).min(420);
    if let Some(line) = format_list_line("APPEASEMENTS", &app_items, avail) {
        if !line.contains("[+") || report.rope.appeasements.is_empty() {
            out.push_str(&line);
        } else {
            let short_items: Vec<String> = report
                .rope
                .appeasements
                .iter()
                .map(|a| format!("{}:{}:{}", a.file, a.line, appeasement_kind_names(a.kind).0))
                .collect();
            if let Some(short_line) = format_list_line("APPEASEMENTS", &short_items, avail) {
                out.push_str(&short_line);
            }
        }
    }
}

fn build_policy_line(report: &TriageReport, allow_appeasements: &[String]) -> String {
    let mut parts = Vec::new();
    if !report.policy_overrides.is_empty() {
        parts.push(report.policy_overrides.join(","));
    }
    if !report.exempt_gates.is_empty() {
        let ex: Vec<String> = report.exempt_gates.iter().map(|(k, v)| format!("{k}={v}")).collect();
        parts.push(format!("exempt:{}", ex.join(",")));
    }
    if !allow_appeasements.is_empty() {
        parts.push(format!("allow_appeasements:{}", allow_appeasements.join(",")));
    }
    if let Some(poc) = report.push_on_commit {
        parts.push(format!("push_on_commit={poc}"));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("POLICY {}\n", parts.join(" "))
    }
}

fn group_findings<'a>(findings: &'a [GateFinding]) -> BTreeMap<(&'a str, &'a str), Vec<&'a str>> {
    let mut grouped: BTreeMap<(&'a str, &'a str), Vec<&'a str>> = BTreeMap::new();
    for f in findings {
        grouped
            .entry((f.gate.as_str(), f.group_key()))
            .or_default()
            .push(f.evidence.as_str());
    }
    grouped
}

fn append_gate_lines(
    grouped: &BTreeMap<(&str, &str), Vec<&str>>,
    max_samples: usize,
    gate_budget: usize,
    out: &mut String,
    hard_budget: usize,
) {
    let start_len = out.len();
    let per_line_cap = if grouped.is_empty() {
        0
    } else {
        (gate_budget / grouped.len()).max(48)
    };
    for ((gate, rule), samples) in grouped {
        let prefix = format!("GATE {gate} rule={rule} n={}", samples.len());
        let item_strings: Vec<String> = samples
            .iter()
            .take(max_samples)
            .map(|s| (*s).to_string())
            .collect();
        let line = format_gate_group_line(&prefix, &item_strings, samples.len(), per_line_cap);
        if out.len().saturating_sub(start_len) + line.len() > gate_budget {
            let compact = format!("{prefix}\n");
            append_line_if_fits(out, &compact, hard_budget);
        } else {
            append_line_if_fits(out, &line, hard_budget);
        }
    }
}

fn format_gate_group_line(prefix: &str, shown_cands: &[String], total: usize, cap: usize) -> String {
    let mut body = String::new();
    let mut shown = 0usize;
    for (idx, item) in shown_cands.iter().enumerate() {
        let rem = total.saturating_sub(idx + 1);
        let tail = if rem > 0 { format!(" (+{rem})") } else { String::new() };
        let sep = if shown == 0 { "" } else { ", " };
        if prefix.len() + 3 + body.len() + sep.len() + item.len() + tail.len() + 2 > cap {
            break;
        }
        body.push_str(sep);
        body.push_str(item);
        shown += 1;
    }
    let rem = total.saturating_sub(shown);
    if shown == 0 {
        format!("{prefix} [+{rem}]\n")
    } else if rem > 0 {
        format!("{prefix} [{body} (+{rem})]\n")
    } else {
        format!("{prefix} [{body}]\n")
    }
}

fn build_check_lines(report: &TriageReport, gate_specs: &[GateRuleSpec]) -> Vec<String> {
    let short_map: BTreeMap<&str, &str> = gate_specs
        .iter()
        .filter(|g| !g.check_short.trim().is_empty())
        .map(|g| (g.id.as_str(), g.check_short.trim()))
        .collect();
    let triggered: BTreeSet<&str> = report.findings.iter().map(|f| f.gate.as_str()).collect();
    triggered
        .into_iter()
        .map(|gid| {
            let txt = short_map
                .get(gid)
                .copied()
                .or_else(|| report.checklist_slices.get(gid).map(|s| s.split('.').next().unwrap_or(s.as_str()).trim()))
                .unwrap_or("");
            if txt.is_empty() {
                format!("CHECK {gid}\n")
            } else {
                format!("CHECK {gid} {txt}\n")
            }
        })
        .collect()
}

fn append_nav_lines(report: &TriageReport, out: &mut String, budget: usize) {
    let d1: Vec<String> = report
        .rope
        .field_peers
        .iter()
        .map(|p| {
            let owner = if p.owner_type.is_empty() { "_" } else { p.owner_type.as_str() };
            format!("{}:{}:{}({owner}.{}@{:.2})", p.file, p.line, p.callable, p.field, p.weight)
        })
        .collect();
    if let Some(line) = format_list_line("PEERS_D1", &d1, budget.saturating_sub(out.len())) {
        out.push_str(&line);
    }
    if let Some(line) = format_list_line("PEERS_D2", &report.rope.hop2_callers, budget.saturating_sub(out.len())) {
        out.push_str(&line);
    }
    let lc: Vec<String> = report
        .rope
        .lifecycle_pairs
        .iter()
        .map(|l| format!("{}:{}@L{}<->{}@L{}", l.file, l.acquire_name, l.acquire_line, l.release_name, l.release_line))
        .collect();
    if let Some(line) = format_list_line("LIFECYCLE", &lc, budget.saturating_sub(out.len())) {
        out.push_str(&line);
    }
    if let Some(s) = report.focal_slices.first() {
        append_line_if_fits(out, &format!("FOCUS {}:{}@{}..{}\n", s.file, s.symbol, s.start_line, s.end_line), budget);
    }
}

fn trim_to_newline_budget(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    if let Some(nl) = text[..end].rfind('\n') {
        text[..=nl].to_string()
    } else {
        text[..end].to_string()
    }
}

pub fn format_audit_pack(report: &TriageReport, thresholds: &TriageThresholds) -> String {
    let shards = resolve_shards(report, thresholds);
    let gates: Vec<String> = report
        .findings
        .iter()
        .map(|f| f.gate.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut out = format!(
        "AUDIT_PACK index shards={} gates=[{}] co_mutated=[{}] files={} findings={} appeasements={}\n",
        shards.len(),
        gates.join(","),
        report.co_mutated_contracts.join(","),
        report.changed_files.len(),
        report.findings.len(),
        report.rope.appeasements.len()
    );
    append_header_lines(report, &[], &mut out, AUDIT_INDEX_MAX_BYTES);
    if !report.local_docs.is_empty() {
        append_line_if_fits(&mut out, &format!("LOCAL_DOCS [{}]\n", report.local_docs.join(", ")), AUDIT_INDEX_MAX_BYTES);
    }
    if !report.compile_dbs.is_empty() {
        append_line_if_fits(&mut out, &format!("COMPILE_DBS [{}]\n", report.compile_dbs.join(", ")), AUDIT_INDEX_MAX_BYTES);
    }
    for sh in &shards {
        let header = format!(
            "SHARD {}/{} gates=[{}] findings={} cmd=\"agy-gate triage --audit-pack --shard {}\"\n",
            sh.shard_id,
            shards.len(),
            sh.gates.join(","),
            sh.findings.len(),
            sh.shard_id
        );
        if !push_line_if_fits(&mut out, &header, AUDIT_INDEX_MAX_BYTES) {
            break;
        }
        for f in sh.findings.iter().take(12) {
            let row = format!("  [{}] rule={} {}\n", f.gate, f.rule, f.evidence);
            if !push_line_if_fits(&mut out, &row, AUDIT_INDEX_MAX_BYTES) {
                break;
            }
        }
    }
    append_nav_lines(report, &mut out, AUDIT_INDEX_MAX_BYTES);
    trim_to_newline_budget(&out, AUDIT_INDEX_MAX_BYTES)
}

pub fn format_audit_pack_shard(
    report: &TriageReport,
    thresholds: &TriageThresholds,
    shard_id: usize,
    base: Option<&str>,
) -> Result<String, String> {
    let shards = resolve_shards(report, thresholds);
    if shards.is_empty() {
        if shard_id == 1 {
            let out = format!(
                "AUDIT_PACK shard=1/1 gates=[] co_mutated=[{}] findings=0 appeasements={}\n",
                report.co_mutated_contracts.join(","),
                report.rope.appeasements.len()
            );
            return Ok(trim_to_newline_budget(&out, AUDIT_SHARD_MAX_BYTES));
        }
        return Err(format!("shard {shard_id} out of range (1..=1)"));
    }
    if shard_id == 0 || shard_id > shards.len() {
        return Err(format!("shard {shard_id} out of range (1..={})", shards.len()));
    }
    let sh = &shards[shard_id - 1];
    let mut out = format!(
        "AUDIT_PACK shard={}/{} gates=[{}] co_mutated=[{}] findings={} appeasements={}\n",
        sh.shard_id,
        shards.len(),
        sh.gates.join(","),
        report.co_mutated_contracts.join(","),
        sh.findings.len(),
        report.rope.appeasements.len()
    );
    let touched: BTreeSet<&str> = sh.findings.iter().map(|f| evidence_file(&f.evidence)).collect();
    append_shard_context(report, &touched, &mut out);
    for f in &sh.findings {
        let row = format!("FINDING [{}] rule={} {}\n", f.gate, f.rule, f.evidence);
        if !push_line_if_fits(&mut out, &row, AUDIT_SHARD_MAX_BYTES) {
            break;
        }
    }
    append_shard_windows(Path::new(&report.repo), &sh.findings, &mut out);
    append_shard_diff(Path::new(&report.repo), &touched, base, &mut out);
    Ok(trim_to_newline_budget(&out, AUDIT_SHARD_MAX_BYTES))
}

fn resolve_shards(report: &TriageReport, thresholds: &TriageThresholds) -> Vec<AuditShard> {
    if report.audit_shards.is_empty() && !report.findings.is_empty() {
        build_audit_shards(&report.findings, &report.focal_slices, thresholds.audit_shard_max_gates)
    } else {
        report.audit_shards.clone()
    }
}

fn append_shard_context(report: &TriageReport, touched: &BTreeSet<&str>, out: &mut String) {
    let apps: Vec<String> = report
        .rope
        .appeasements
        .iter()
        .map(|a| format!("{}:{}:{}", a.file, a.line, appeasement_kind_names(a.kind).0))
        .collect();
    if let Some(line) = format_list_line("APPEASEMENTS", &apps, AUDIT_SHARD_MAX_BYTES.saturating_sub(out.len())) {
        out.push_str(&line);
    }
    let peers: Vec<String> = report
        .rope
        .field_peers
        .iter()
        .filter(|p| touched.contains(p.file.as_str()) || touched.is_empty())
        .map(|p| {
            let owner = if p.owner_type.is_empty() { "_" } else { p.owner_type.as_str() };
            format!("{}:{}:{}({owner}.{}@{:.2})", p.file, p.line, p.callable, p.field, p.weight)
        })
        .collect();
    if let Some(line) = format_list_line("PEERS_D1", &peers, AUDIT_SHARD_MAX_BYTES.saturating_sub(out.len())) {
        out.push_str(&line);
    }
}

fn append_shard_windows(repo_top: &Path, findings: &[GateFinding], out: &mut String) {
    let mut seen = BTreeSet::new();
    let window_cap = AUDIT_SHARD_MAX_BYTES.saturating_sub(1536);
    for f in findings {
        let rel = evidence_file(&f.evidence);
        let Some(line) = evidence_line(&f.evidence) else { continue };
        if !seen.insert((rel.to_string(), line / 12)) {
            continue;
        }
        let Ok(src) = fs::read_to_string(repo_top.join(rel)) else { continue };
        let (start, end, content) = cst::build_centered_window(&src, line, 12);
        let block = format!("WINDOW {rel}@{start}..{end}\n{content}\n");
        if out.len() + block.len() > window_cap {
            break;
        }
        out.push_str(&block);
    }
}

fn append_shard_diff(repo_top: &Path, touched: &BTreeSet<&str>, base: Option<&str>, out: &mut String) {
    if touched.is_empty() || out.len() + 64 >= AUDIT_SHARD_MAX_BYTES {
        return;
    }
    let mut cmd = clean_git_cmd(repo_top);
    cmd.args(["-c", "core.quotepath=false", "diff", "-U2", base.unwrap_or("HEAD"), "--"]);
    for rel in touched {
        cmd.arg(rel);
    }
    let Ok(res) = cmd.output() else { return };
    if !res.status.success() || res.stdout.is_empty() {
        return;
    }
    append_line_if_fits(out, "DIFF\n", AUDIT_SHARD_MAX_BYTES);
    let diff = String::from_utf8_lossy(&res.stdout);
    for line in diff.lines() {
        let row = format!("{line}\n");
        if !push_line_if_fits(out, &row, AUDIT_SHARD_MAX_BYTES) {
            break;
        }
    }
}
