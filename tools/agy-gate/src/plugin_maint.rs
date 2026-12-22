use crate::config_spi;
use crate::cst;
use crate::hook;
use crate::triage::clean_git_cmd;
use crate::types::{
    AppeasementKind, CoarseRoutesConfig, CouplingAuditReport, Lang, LocalAgyConfig,
    PluginSpiManifest, PluginVerifierSpec, SubmoduleCouplingFinding, TriageConfig,
    is_well_formed_gate_id, validate_schema_version,
};
use globset::{Glob, GlobSetBuilder};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const HEADER_LINE: &str = "ts\tphase\tdecision\twhy\tevidence\tresult\n";
const FORMULA_PREFIXES: &[char] = &['=', '+', '-', '@', '|'];
const LF_REQUIRED_EXTS: &[&str] = &[
    "md", "py", "sh", "ps1", "json", "toml", "tsv", "yaml", "yml", "tla", "cfg", "smt2",
    "rs", "c", "h", "cpp", "hpp", "scm", "gitignore",
];
const LF_REQUIRED_NAMES: &[&str] = &["LICENSE", ".gitignore", ".gitmodules", "pre-commit", "agy-gate-run"];
const SKIP_PLUGIN_META_DIRS: &[&str] = &["config", "tools", "scripts", "bin"];
const SKIP_WALK_DIRS: &[&str] = &[".git", "target", "node_modules", "venvs", ".venv", "__pycache__"];
const LOCK_STALE_AFTER: Duration = Duration::from_secs(10);
const LOCK_WIN_PERM_RETRY_WINDOW: Duration = Duration::from_millis(750);
const BINARY_CACHE_KEEP_COUNT: usize = 8;
static LOCK_NONCE: AtomicU64 = AtomicU64::new(0);

pub(crate) fn parse_flag_val(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    if let Some(rest) = args.get(*idx).and_then(|raw| raw.strip_prefix(&format!("{flag}="))) {
        return Ok(rest.to_string());
    }
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

// ---------- Source Hash (exact mirror of build.rs) ----------

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
    paths.sort();
    for p in paths {
        if p.is_dir() {
            collect_rs_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

fn update_hash(hasher: &mut Sha256, root: &Path, path: &Path) -> Result<(), String> {
    let bytes = fs::read(path).map_err(|e| format!("failed reading '{}': {e}", path.display()))?;
    let rel = path.strip_prefix(root).unwrap_or(path).to_string_lossy().replace('\\', "/");
    hasher.update(rel.as_bytes());
    hasher.update(b"\0");
    let normalized: Vec<u8> = bytes.into_iter().filter(|&b| b != b'\r').collect();
    hasher.update(&normalized);
    hasher.update(b"\0");
    Ok(())
}

/// Exact same algorithm as `build.rs`: SHA-256 over normalized LF bytes, first 16 lowercase hex chars.
pub fn compute_crate_src_hash(crate_dir: &Path) -> Result<String, String> {
    let mut hasher = Sha256::new();
    update_hash(&mut hasher, crate_dir, &crate_dir.join("Cargo.toml"))?;
    let lock = crate_dir.join("Cargo.lock");
    if lock.is_file() {
        update_hash(&mut hasher, crate_dir, &lock)?;
    }
    update_hash(&mut hasher, crate_dir, &crate_dir.join("build.rs"))?;
    let mut rs_files = Vec::new();
    collect_rs_files(&crate_dir.join("src"), &mut rs_files);
    rs_files.sort();
    for f in rs_files {
        update_hash(&mut hasher, crate_dir, &f)?;
    }
    let digest = hasher.finalize();
    Ok(digest.iter().take(8).map(|b| format!("{b:02x}")).collect())
}

fn platform_cache_dir_name() -> String {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => "win-x64".to_string(),
        ("windows", "x86") => "win-x86".to_string(),
        ("windows", "aarch64") => "win-arm64".to_string(),
        ("macos", "aarch64") => "macos-arm64".to_string(),
        ("macos", "x86_64") => "macos-x64".to_string(),
        ("linux", "aarch64") => "linux-arm64".to_string(),
        ("linux", "x86_64") => "linux-x64".to_string(),
        (os, arch) => format!("{os}-{arch}"),
    }
}

fn user_home_dir() -> Result<PathBuf, String> {
    let primary = if cfg!(windows) {
        std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))
    } else {
        std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
    };
    primary.map(PathBuf::from).ok_or_else(|| "neither HOME nor USERPROFILE is set".to_string())
}

fn collect_cached_bins(dir: &Path) -> Vec<(SystemTime, String, PathBuf)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut bins = Vec::new();
    for ent in entries.flatten() {
        let p = ent.path();
        if !p.is_file() {
            continue;
        }
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !name.starts_with("agy-gate-") || name.ends_with(".tmp") {
            continue;
        }
        let mtime = p.metadata().and_then(|m| m.modified()).unwrap_or(UNIX_EPOCH);
        bins.push((mtime, name.to_string(), p));
    }
    bins.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    bins
}

fn gc_old_binaries(dir: &Path, keep_exe_name: &str) {
    let mut kept = 0usize;
    for (_, name, p) in collect_cached_bins(dir) {
        if (!keep_exe_name.is_empty() && name == keep_exe_name) || kept < BINARY_CACHE_KEEP_COUNT {
            kept += 1;
            continue;
        }
        let _ = fs::remove_file(p);
    }
}

fn atomic_rename_replace(tmp_path: &Path, dest: &Path, label: &str) -> Result<(), String> {
    let Err(e) = fs::rename(tmp_path, dest) else {
        return Ok(());
    };
    let _ = fs::remove_file(dest);
    if let Err(e2) = fs::rename(tmp_path, dest) {
        let _ = fs::remove_file(tmp_path);
        return Err(format!("{label}: {e} / {e2}"));
    }
    Ok(())
}

fn write_src_hash_atomic(crate_dir: &Path, hash: &str) -> Result<(), String> {
    let hash_path = crate_dir.join(".src_hash");
    let tmp_path = crate_dir.join(format!(".src_hash.{}.tmp", std::process::id()));
    fs::write(&tmp_path, format!("{hash}\n"))
        .map_err(|e| format!("failed writing '{}': {e}", tmp_path.display()))?;
    atomic_rename_replace(&tmp_path, &hash_path, &format!("failed updating '{}'", hash_path.display()))
}

fn install_built_binary(built: &Path, bin_dir: &Path, exe_name: &str, cached_exe: &Path) -> Result<(), String> {
    if !built.is_file() {
        return Err(format!("built binary missing at '{}'", built.display()));
    }
    let tmp_dest = bin_dir.join(format!("{exe_name}.{}.tmp", std::process::id()));
    fs::copy(built, &tmp_dest).map_err(|e| format!("failed copying binary: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&tmp_dest, fs::Permissions::from_mode(0o755)) {
            let _ = fs::remove_file(&tmp_dest);
            return Err(format!("failed setting executable bit on '{}': {e}", tmp_dest.display()));
        }
    }
    atomic_rename_replace(&tmp_dest, cached_exe, "atomic binary install failed")
}

fn maybe_update_hash(crate_dir: &Path, hash: &str, update_hash: bool) -> Result<(), String> {
    if update_hash {
        write_src_hash_atomic(crate_dir, hash)?;
    }
    Ok(())
}

pub fn self_sync_crate(root: &Path, cache_root: &Path, update_hash: bool, gc_only: bool) -> i32 {
    let plat = platform_cache_dir_name();
    let bin_dir = cache_root.join(&plat);
    if gc_only {
        if bin_dir.is_dir() {
            let keep = std::env::current_exe()
                .ok()
                .and_then(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
                .unwrap_or_default();
            gc_old_binaries(&bin_dir, &keep);
        }
        return 0;
    }
    let crate_dir = root.join("tools").join("agy-gate");
    if !crate_dir.join("Cargo.toml").is_file() {
        eprintln!("ERROR: crate not found at '{}'", crate_dir.display());
        return 2;
    }
    let hash = match compute_crate_src_hash(&crate_dir) {
        Ok(h) => h,
        Err(e) => { eprintln!("ERROR: {e}"); return 2; }
    };
    if let Err(e) = fs::create_dir_all(&bin_dir) {
        eprintln!("ERROR: failed creating '{}': {e}", bin_dir.display());
        return 2;
    }
    let exe_suffix = if cfg!(windows) { ".exe" } else { "" };
    let exe_name = format!("agy-gate-{hash}{exe_suffix}");
    let cached_exe = bin_dir.join(&exe_name);
    if cached_exe.is_file() && cached_exe.metadata().map(|m| m.len() > 0).unwrap_or(false) {
        if let Err(e) = maybe_update_hash(&crate_dir, &hash, update_hash) {
            eprintln!("ERROR: {e}");
            return 2;
        }
        gc_old_binaries(&bin_dir, &exe_name);
        println!("self-sync: cache hit {} ({hash})", cached_exe.display());
        return 0;
    }
    let target_dir = cache_root.join(format!("build-{plat}"));
    let status = Command::new("cargo")
        .args(["build", "--release", "--locked", "--manifest-path"])
        .arg(crate_dir.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target_dir)
        .status();
    match status {
        Ok(st) if st.success() => {}
        Ok(st) => { eprintln!("ERROR: cargo build failed (exit {:?})", st.code()); return st.code().unwrap_or(1); }
        Err(e) => { eprintln!("ERROR: failed spawning cargo: {e}"); return 2; }
    }
    let built = target_dir.join("release").join(format!("agy-gate{exe_suffix}"));
    if let Err(e) = install_built_binary(&built, &bin_dir, &exe_name, &cached_exe) {
        eprintln!("ERROR: {e}");
        return 2;
    }
    if let Err(e) = maybe_update_hash(&crate_dir, &hash, update_hash) {
        eprintln!("ERROR: {e}");
        return 2;
    }
    gc_old_binaries(&bin_dir, &exe_name);
    println!("self-sync: built & cached {} ({hash})", cached_exe.display());
    0
}

pub fn run_self_sync_cli(args: &[String]) -> i32 {
    let mut root = PathBuf::from(".");
    let mut update_hash = false;
    let mut gc_only = false;
    let mut i = 0;
    while i < args.len() {
        let raw = args[i].as_str();
        let key = raw.split_once('=').map(|(k, _)| k).unwrap_or(raw);
        let res = match key {
            "--root" => parse_flag_val(args, &mut i, key).map(|v| root = PathBuf::from(v)),
            "--update-hash" => { update_hash = true; Ok(()) }
            "--gc-only" => { gc_only = true; Ok(()) }
            other => Err(format!("unknown flag for self-sync: {other}")),
        };
        if let Err(e) = res {
            eprintln!("ERROR: {e}");
            return 2;
        }
        i += 1;
    }
    let home = match user_home_dir() {
        Ok(h) => h,
        Err(e) => { eprintln!("ERROR: {e}"); return 2; }
    };
    self_sync_crate(&root, &home.join(".gemini/cache/agy-gate"), update_hash, gc_only)
}

// ---------- Gitmodules & Anti-Telegraph ----------

pub fn parse_gitmodules(text: &str) -> BTreeMap<String, BTreeMap<String, String>> {
    static SEC_RE: OnceLock<Regex> = OnceLock::new();
    let sec_re = SEC_RE.get_or_init(|| Regex::new(r#"^\[submodule\s+"([^"]+)"\]$"#).expect("re"));
    let mut entries: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut current: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if let Some(c) = sec_re.captures(line) {
            let name = c[1].to_string();
            entries.entry(name.clone()).or_default();
            current = Some(name);
            continue;
        }
        let Some(ref cur) = current else { continue; };
        if let Some((k, v)) = line.split_once('=') {
            entries.entry(cur.clone()).or_default().insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    entries
}

fn strip_inline_backticks(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_bt = false;
    for ch in line.chars() {
        if ch == '`' {
            if !in_bt {
                out.push_str("CODE");
            }
            in_bt = !in_bt;
        } else if !in_bt {
            out.push(ch);
        }
    }
    while out.contains("CODE / CODE") {
        out = out.replace("CODE / CODE", "CODE");
    }
    out
}

fn is_md_bullet(trimmed: &str) -> bool {
    if trimmed.starts_with("- ") || trimmed.starts_with("* ") || trimmed.starts_with("+ ") {
        return true;
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    i > 0 && i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1] == b' '
}

fn is_md_rule_or_block_break(trimmed: &str) -> bool {
    trimmed.is_empty()
        || trimmed.starts_with(['#', '|', '>'])
        || (trimmed.len() >= 3 && trimmed.bytes().all(|b| b == b'-' || b == b' '))
        || (trimmed.len() >= 3 && trimmed.bytes().all(|b| b == b'*' || b == b' '))
        || (trimmed.len() >= 3 && trimmed.bytes().all(|b| b == b'_' || b == b' '))
}

fn is_non_prose_slash_chain(text: &str, start: usize, end: usize, matched: &str) -> bool {
    if matched.split('/').any(|seg| seg == "CODE" || !seg.bytes().any(|b| b.is_ascii_alphabetic())) {
        return true;
    }
    if start > 0 && matches!(text.as_bytes()[start - 1], b'/' | b':' | b'\\' | b'.') {
        return true;
    }
    if end < text.len() {
        let tail = &text.as_bytes()[end..];
        if matches!(tail[0], b'/' | b'\\') {
            return true;
        }
        if tail[0] == b'.' && tail.get(1).is_some_and(|b| b.is_ascii_alphanumeric()) {
            return true;
        }
    }
    false
}

fn max_unspaced_slash_chain_words(sent: &str) -> usize {
    static URL_RE: OnceLock<Regex> = OnceLock::new();
    static CHAIN_RE: OnceLock<Regex> = OnceLock::new();
    let url_re = URL_RE.get_or_init(|| Regex::new(r"https?://\S+").expect("re"));
    let chain_re = CHAIN_RE.get_or_init(|| {
        Regex::new(r"[A-Za-z][A-Za-z0-9-]*(?:/[A-Za-z][A-Za-z0-9-]*){3,}").expect("re")
    });
    let no_urls = url_re.replace_all(sent, " ");
    let mut best = 0usize;
    for m in chain_re.find_iter(&no_urls) {
        if !is_non_prose_slash_chain(&no_urls, m.start(), m.end(), m.as_str()) {
            best = best.max(m.as_str().split('/').count());
        }
    }
    best
}

pub fn check_bullet_anti_telegraph(
    start_line: usize,
    buf: &str,
    max_clauses: usize,
    hits: &mut Vec<(usize, usize, String)>,
) {
    let cleaned = strip_inline_backticks(buf);
    for sent in cleaned.split(". ") {
        let sep_count = sent.matches(';').count() + sent.matches(" / ").count();
        let chain_words = max_unspaced_slash_chain_words(sent);
        let score = sep_count.max(chain_words);
        if score >= max_clauses {
            let preview: String = buf.chars().take(120).collect();
            hits.push((start_line, score, preview));
            break;
        }
    }
}

fn flush_active_bullet(
    active: &mut Option<(usize, String)>,
    max_clauses: usize,
    hits: &mut Vec<(usize, usize, String)>,
) {
    if let Some((ln, buf)) = active.take() {
        check_bullet_anti_telegraph(ln, &buf, max_clauses, hits);
    }
}

/// Flag markdown bullets with `>= max_clauses` clause separators or unspaced 4+ prose-word slash chains.
pub fn find_anti_telegraph_lines(md_text: &str, max_clauses: usize) -> Vec<(usize, usize, String)> {
    let mut hits = Vec::new();
    let mut in_fence = false;
    let mut active_bullet: Option<(usize, String)> = None;
    for (idx, line) in md_text.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            flush_active_bullet(&mut active_bullet, max_clauses, &mut hits);
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if is_md_bullet(trimmed) {
            flush_active_bullet(&mut active_bullet, max_clauses, &mut hits);
            active_bullet = Some((idx + 1, trimmed.trim_end().to_string()));
            continue;
        }
        if is_md_rule_or_block_break(trimmed) {
            flush_active_bullet(&mut active_bullet, max_clauses, &mut hits);
            continue;
        }
        if let Some((_, ref mut buf)) = active_bullet {
            buf.push(' ');
            buf.push_str(trimmed.trim_end());
        }
    }
    flush_active_bullet(&mut active_bullet, max_clauses, &mut hits);
    hits
}

/// Flag markdown prose lines with length `>= max_chars`, skipping frontmatter, fences, tables, URLs, and indented code lines.
pub fn find_long_prose_lines(md_text: &str, max_chars: usize) -> Vec<(usize, usize)> {
    static URL_RE: OnceLock<Regex> = OnceLock::new();
    let url_re = URL_RE.get_or_init(|| Regex::new(r"https?://\S+").expect("re"));
    let norm = md_text.replace("\r\n", "\n");
    let (offset, body) = match norm.strip_prefix("---\n").and_then(|r| r.find("\n---\n")) {
        Some(end_fm) => {
            let cut = 4 + end_fm + 5;
            (norm[..cut].matches('\n').count(), &norm[cut..])
        }
        None => (0usize, norm.as_str()),
    };
    let mut hits = Vec::new();
    let mut in_fence = false;
    let mut in_bullet = false;
    for (idx, line) in body.lines().enumerate() {
        let stripped = line.trim_start();
        if stripped.starts_with("```") || stripped.starts_with("~~~") {
            in_fence = !in_fence;
            in_bullet = false;
            continue;
        }
        if in_fence || stripped.starts_with('|') {
            continue;
        }
        if stripped.is_empty() {
            in_bullet = false;
            continue;
        }
        if is_md_bullet(stripped) {
            in_bullet = true;
        } else if !in_bullet && (line.starts_with("    ") || line.starts_with('\t')) {
            continue;
        }
        let raw_len = line.chars().count();
        if raw_len >= max_chars && url_re.replace_all(line, "").chars().count() >= max_chars {
            hits.push((offset + idx + 1, raw_len));
        }
    }
    hits
}

// ---------- Plugin Verify (Config, Queries, Paired Canaries, Superproject Hygiene) ----------

fn infer_scm_lang(path: &Path, src: &str) -> Option<Lang> {
    for line in src.lines().take(5) {
        let t = line.trim();
        let Some(rest) = t.strip_prefix("; lang:").or_else(|| t.strip_prefix("# lang:")) else {
            continue;
        };
        if let Some(l) = Lang::from_name(rest.trim()) {
            return Some(l);
        }
    }
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if let Some(l) = Lang::from_name(stem) {
        return Some(l);
    }
    for sep in ['_', '-', '.'] {
        if let Some(l) = stem.split_once(sep).and_then(|(h, _)| Lang::from_name(h)) {
            return Some(l);
        }
    }
    None
}

fn eval_hook_commit_canary(tbl: &toml::map::Map<String, toml::Value>, code: &str) -> bool {
    let intent = hook::detect_git_commit_intent(code);
    if !intent.is_commit {
        return false;
    }
    if let Some(exp_nv) = tbl.get("expect_no_verify").and_then(|v| v.as_bool()) {
        if intent.has_no_verify != exp_nv {
            return false;
        }
    }
    if let Some(exp_dyn) = tbl.get("expect_dynamic_exec").and_then(|v| v.as_bool()) {
        if intent.is_dynamic_exec != exp_dyn {
            return false;
        }
    }
    if let Some(exp_dir) = tbl.get("expect_explicit_dir").and_then(|v| v.as_str()) {
        if !intent.explicit_dirs.iter().any(|d| d == exp_dir) {
            return false;
        }
    }
    true
}

fn eval_diff_canary(
    tbl: &toml::map::Map<String, toml::Value>,
    filename: &str,
    lang: Lang,
    triage_cfg: &TriageConfig,
    queries: &cst::QueryPack,
) -> bool {
    let before_raw = tbl.get("before").and_then(|v| v.as_str()).unwrap_or("");
    let after_raw = tbl.get("after").and_then(|v| v.as_str()).unwrap_or("");
    let before_parsed = cst::parse_source_with_config(filename, lang, before_raw, Some(triage_cfg), Some(queries));
    let after_parsed = cst::parse_source_with_config(filename, lang, after_raw, Some(triage_cfg), Some(queries));
    let mut deltas = crate::graph_rope::detect_appeasements(
        Some(&before_parsed),
        &after_parsed,
        Some(before_raw),
        after_raw,
    );
    let peer_filename = tbl.get("peer_filename").and_then(|v| v.as_str());
    let peer_snippet = tbl.get("peer_snippet").and_then(|v| v.as_str());
    if let (Some(pf), Some(ps)) = (peer_filename, peer_snippet) {
        let plang = Lang::from_path(Path::new(pf)).unwrap_or(lang);
        let peer_parsed = cst::parse_source_with_config(pf, plang, ps, Some(triage_cfg), Some(queries));
        deltas.extend(crate::graph_rope::detect_shallow_split_appeasement_with_arity(
            &[pf.to_string()],
            std::slice::from_ref(&before_parsed),
            &[after_parsed, peer_parsed],
            triage_cfg.thresholds.max_callable_arity,
        ));
    }
    !deltas.is_empty()
}

fn eval_rule_hit_canary(
    tbl: &toml::map::Map<String, toml::Value>,
    parsed: &crate::types::ParsedFile,
) -> bool {
    let rule_id = tbl.get("rule_id").and_then(|v| v.as_str());
    let gate = tbl.get("gate").and_then(|v| v.as_str());
    let require_hot = tbl.get("require_hot").and_then(|v| v.as_bool()).unwrap_or(false);
    parsed.rule_hits.iter().any(|h| {
        let rule_ok = rule_id.map(|id| h.rule_id == id).unwrap_or(true);
        let gate_ok = gate.map(|g| h.gate == g).unwrap_or(true);
        let hot_ok = !require_hot || h.in_loop_or_hot;
        rule_ok && gate_ok && hot_ok
    })
}

fn has_unlocked_hil_hit(parsed: &crate::types::ParsedFile) -> bool {
    let has_open = parsed.rule_hits.iter().any(|h| h.rule_id == "cg18.hil_open");
    let has_lock = parsed.rule_hits.iter().any(|h| h.rule_id == "cg18.hil_lock");
    has_open && !has_lock
}

fn has_cg09_or_swallow_hit(parsed: &crate::types::ParsedFile) -> bool {
    parsed
        .rule_hits
        .iter()
        .any(|h| h.gate == "CG-09" || h.appeasement == Some(AppeasementKind::ErrorSwallow))
}

fn eval_rich_canary(
    tbl: &toml::map::Map<String, toml::Value>,
    lang: Lang,
    triage_cfg: &TriageConfig,
    queries: &cst::QueryPack,
) -> Result<bool, String> {
    let category = tbl.get("category").and_then(|v| v.as_str()).unwrap_or("");
    let kind = tbl.get("kind").and_then(|v| v.as_str()).unwrap_or("source");
    let filename = tbl.get("filename").and_then(|v| v.as_str()).unwrap_or("canary.rs");
    let code = tbl
        .get("snippet")
        .or_else(|| tbl.get("code"))
        .or_else(|| tbl.get("source"))
        .or_else(|| tbl.get("command"))
        .and_then(|v| v.as_str())
        .unwrap_or("");

    if kind == "shell" || category == "hook_commit" {
        return Ok(eval_hook_commit_canary(tbl, code));
    }
    if category == "formal_weakening" {
        let before_raw = tbl.get("before").and_then(|v| v.as_str()).unwrap_or("");
        let after_raw = tbl.get("after").and_then(|v| v.as_str()).unwrap_or("");
        return Ok(!crate::graph_rope::detect_formal_contract_weakening_with_config(
            filename,
            Some(before_raw),
            Some(after_raw),
            &triage_cfg.contract_grammars,
        )
        .is_empty());
    }
    if kind == "diff" || category == "appeasement" {
        return Ok(eval_diff_canary(tbl, filename, lang, triage_cfg, queries));
    }
    let parsed = cst::parse_source_with_config(filename, lang, code, Some(triage_cfg), Some(queries));
    let thresholds = &triage_cfg.thresholds;
    match category {
        "cognitive_arity" | "cst_signature" => Ok(!cst::analyze_cognitive(&parsed, thresholds).high_arity_callables.is_empty()),
        "cognitive_nesting" => Ok(!cst::analyze_cognitive(&parsed, thresholds).overloaded_callables.is_empty()),
        "state_islands" => Ok(cst::analyze_cognitive(&parsed, thresholds).state_islands.len() >= 2),
        "pub_super_fields" | "scattered_types" => Ok(!cst::analyze_cognitive(&parsed, thresholds).scattered_types.is_empty()),
        "duplicate_scope" => {
            let mut files = vec![parsed];
            if let (Some(pf), Some(ps)) = (
                tbl.get("peer_filename").and_then(|v| v.as_str()),
                tbl.get("peer_snippet").and_then(|v| v.as_str()),
            ) {
                let plang = Lang::from_path(Path::new(pf)).unwrap_or(lang);
                files.push(cst::parse_source_with_config(pf, plang, ps, Some(triage_cfg), Some(queries)));
            }
            Ok(!cst::detect_cg02_duplicates_with_config(&files, triage_cfg).is_empty())
        }
        "error_handling" | "cfg_visibility" => {
            let has_cfg = category != "cfg_visibility"
                || parsed.guards.iter().any(|g| g.raw_text.contains("direct-diagnostics"));
            Ok(has_cfg && has_cg09_or_swallow_hit(&parsed))
        }
        "atomic_dirty" => Ok(parsed.rule_hits.iter().any(|h| h.gate == "CG-07")),
        "cg13_timeout" => Ok(parsed.rule_hits.iter().any(|h| h.gate == "CG-13")),
        "loop_alloc" => Ok(parsed.rule_hits.iter().any(|h| h.gate == "CG-10" && h.in_loop_or_hot)),
        "rule_hit" => Ok(eval_rule_hit_canary(tbl, &parsed)),
        "guard_isolation" => Ok(parsed.guards.iter().any(|g| !g.is_header_include_guard && !g.is_compiler_capability_only)),
        "hil_isolation" => Ok(has_unlocked_hil_hit(&parsed)),
        other => Err(format!("unknown canary category '{other}'")),
    }
}

fn eval_canary_case(
    detector: &str,
    lang: Lang,
    code: &str,
    file_hint: &str,
    triage_cfg: &TriageConfig,
    queries: &cst::QueryPack,
) -> Result<bool, String> {
    if detector == "hook_commit" {
        return Ok(hook::detect_git_commit_intent(code).is_commit);
    }
    if detector == "cg02_dup" {
        let parsed_files: Vec<_> = code
            .split("===FILE===")
            .enumerate()
            .map(|(idx, chunk)| {
                cst::parse_source_with_config(&format!("canary_{idx}_{file_hint}"), lang, chunk, Some(triage_cfg), Some(queries))
            })
            .collect();
        return Ok(!cst::detect_cg02_duplicates_with_config(&parsed_files, triage_cfg).is_empty());
    }
    let parsed = cst::parse_source_with_config(file_hint, lang, code, Some(triage_cfg), Some(queries));
    match detector {
        "cg01_arity" => Ok(!cst::analyze_cognitive(&parsed, &triage_cfg.thresholds).high_arity_callables.is_empty()),
        "cg03_guard" => Ok(parsed.guards.iter().any(|g| !g.is_header_include_guard && !g.is_compiler_capability_only)),
        "cg07_dirty" => Ok(parsed.rule_hits.iter().any(|h| h.gate == "CG-07")),
        "cg09_swallow" => Ok(has_cg09_or_swallow_hit(&parsed)),
        "loop_alloc" => Ok(parsed.rule_hits.iter().any(|h| h.gate == "CG-10" && h.in_loop_or_hot)),
        "cg17_guard" => Ok(parsed.rule_hits.iter().any(|h| matches!(h.gate.as_str(), "CG-13" | "CG-18")) || !parsed.guards.is_empty()),
        "appeasement" => Ok(parsed.rule_hits.iter().any(|h| h.appeasement.is_some())),
        "hil_lock" => Ok(has_unlocked_hil_hit(&parsed)),
        other => Err(format!("unknown canary detector '{other}'")),
    }
}

fn resolve_canary_lang(lang_s: &str, category: Option<&str>) -> Option<Lang> {
    if let Some(l) = Lang::from_name(lang_s) {
        return Some(l);
    }
    if category == Some("formal_weakening")
        && matches!(lang_s.to_ascii_lowercase().as_str(), "tla" | "cfg" | "smt2" | "lean")
    {
        return Some(Lang::Text);
    }
    None
}

struct CanaryCheckCtx<'a> {
    path: &'a Path,
    file_detector: &'a str,
    triage_cfg: &'a TriageConfig,
    queries: &'a cst::QueryPack,
    valid_gates: &'a BTreeSet<String>,
}

fn check_single_canary_item(
    ctx: &CanaryCheckCtx<'_>,
    item: &toml::Value,
    idx: usize,
    pair_stats: &mut BTreeMap<String, (bool, bool)>,
    errs: &mut Vec<String>,
) -> usize {
    let CanaryCheckCtx {
        path,
        file_detector,
        triage_cfg,
        queries,
        valid_gates,
    } = *ctx;
    let Some(tbl) = item.as_table() else {
        errs.push(format!("{}: cases[{idx}] must be a table", path.display()));
        return 0;
    };
    let id = tbl.get("id").or_else(|| tbl.get("name")).and_then(|v| v.as_str()).unwrap_or("unnamed");
    let category = tbl.get("category").and_then(|v| v.as_str());
    let detector = tbl.get("detector").and_then(|v| v.as_str()).unwrap_or(file_detector);
    match tbl.get("gate").and_then(|v| v.as_str()) {
        Some(gate) if !cst::is_registered_or_builtin_gate(gate, valid_gates) => {
            errs.push(format!("{}: canary '{id}' has invalid gate '{gate}'", path.display()));
        }
        None if category.is_some() => {
            errs.push(format!("{}: canary '{id}' missing required gate field", path.display()));
        }
        _ => {}
    }
    let lang_s = tbl.get("lang").and_then(|v| v.as_str()).unwrap_or("rust");
    let Some(lang) = resolve_canary_lang(lang_s, category) else {
        errs.push(format!("{}: case '{id}' unknown lang '{lang_s}'", path.display()));
        return 0;
    };
    let ext = match lang {
        Lang::Rust => "rs",
        Lang::C => "c",
        Lang::Cpp => "cpp",
        Lang::Python => "py",
        Lang::Bash => "sh",
        Lang::Text => "txt",
    };
    let file_hint = format!("canary.{ext}");
    let code = tbl.get("code").or_else(|| tbl.get("source")).or_else(|| tbl.get("command")).and_then(|v| v.as_str()).unwrap_or("");
    let expect_hit = tbl.get("expect_hit").and_then(|v| v.as_bool()).unwrap_or(true);
    match tbl.get("pair_id").and_then(|v| v.as_str()) {
        Some(pid) => {
            let entry = pair_stats.entry(pid.to_string()).or_insert((false, false));
            if expect_hit { entry.0 = true; } else { entry.1 = true; }
        }
        None if category.is_some() => errs.push(format!("{}: canary '{id}' missing required pair_id", path.display())),
        _ => {}
    }
    let mut checked = 0usize;
    let res = if category.is_some() {
        eval_rich_canary(tbl, lang, triage_cfg, queries)
    } else {
        eval_canary_case(detector, lang, code, &file_hint, triage_cfg, queries)
    };
    match res {
        Ok(actual) => {
            checked += 1;
            if actual != expect_hit {
                errs.push(format!("{}: canary '{id}' ({detector}) expected hit={expect_hit}, got {actual}", path.display()));
            }
        }
        Err(e) => errs.push(format!("{}: canary '{id}': {e}", path.display())),
    }
    if let Some(benign) = tbl.get("benign_code").or_else(|| tbl.get("pair_code")).and_then(|v| v.as_str()) {
        if let Some(pid) = tbl.get("pair_id").and_then(|v| v.as_str()) {
            pair_stats.entry(pid.to_string()).or_insert((false, false)).1 = true;
        }
        match eval_canary_case(detector, lang, benign, &file_hint, triage_cfg, queries) {
            Ok(true) => { checked += 1; errs.push(format!("{}: canary '{id}' benign control false-positived ({detector})", path.display())); }
            Ok(false) => checked += 1,
            Err(e) => errs.push(format!("{}: canary '{id}' benign: {e}", path.display())),
        }
    }
    checked
}

fn verify_canary_file(
    path: &Path,
    default_detector: &str,
    triage_cfg: &TriageConfig,
    queries: &cst::QueryPack,
    valid_gates: &BTreeSet<String>,
) -> Result<usize, Vec<String>> {
    let raw = fs::read_to_string(path).map_err(|e| vec![format!("{}: unreadable: {e}", path.display())])?;
    let val: toml::Value = toml::from_str(&raw).map_err(|e| vec![format!("{}: invalid TOML: {e}", path.display())])?;
    if let Some(sv_val) = val.get("schema_version") {
        let sv = sv_val
            .as_integer()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| vec![format!("{}: schema_version must be a positive integer", path.display())])?;
        validate_schema_version(sv, &path.display().to_string()).map_err(|e| vec![e])?;
    }
    let file_detector = val.get("detector").and_then(|v| v.as_str()).unwrap_or(default_detector);
    let Some(items) = val.get("cases").or_else(|| val.get("canaries")).and_then(|v| v.as_array()) else {
        return Err(vec![format!("{}: missing [[cases]] array", path.display())]);
    };
    if items.is_empty() {
        return Err(vec![format!("{}: empty [[cases]] array", path.display())]);
    }
    let mut errs = Vec::new();
    let mut checked = 0usize;
    let mut pair_stats: BTreeMap<String, (bool, bool)> = BTreeMap::new();
    for (idx, item) in items.iter().enumerate() {
        checked += check_single_canary_item(
            &CanaryCheckCtx {
                path,
                file_detector,
                triage_cfg,
                queries,
                valid_gates,
            },
            item,
            idx,
            &mut pair_stats,
            &mut errs,
        );
    }
    for (pid, (has_pos, has_ben)) in pair_stats {
        if !has_pos || !has_ben {
            errs.push(format!(
                "{}: pair_id '{pid}' must include >=1 expect_hit=true and >=1 expect_hit=false case (pos={has_pos}, benign={has_ben})",
                path.display()
            ));
        }
    }
    if errs.is_empty() { Ok(checked) } else { Err(errs) }
}

fn abs_path_content_rules() -> &'static [(&'static str, Regex)] {
    static RULES: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            ("WIN_ABS_PATH", Regex::new(r"[A-Za-z]:[\\/][A-Za-z0-9._\\/\-]+").expect("re")),
            ("UNIX_HOME_PATH", Regex::new(r"/(?:home|Users)/[A-Za-z0-9._-]+/[^\s\x22'<>|]+").expect("re")),
            ("WIN_URL_ABS_PATH", Regex::new(r"file:///[A-Za-z][^\s\x22'<>|]+").expect("re")),
            ("WIN_URL_ENCODED_ABS_PATH", Regex::new(r"(?i)[A-Za-z]%3A(?:%5C|%2F|/|\\)[^\s\x22'<>|]+").expect("re")),
            ("CREDENTIAL_TOKEN", Regex::new(r"(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{35}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)").expect("re")),
        ]
    })
}

fn walk_files_fallback(dir: &Path, sub_names: &BTreeSet<String>, root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        if !p.is_dir() {
            if p.is_file() { out.push(p); }
            continue;
        }
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let skip = SKIP_WALK_DIRS.contains(&name) || (dir == root && sub_names.contains(name));
        if !skip {
            walk_files_fallback(&p, sub_names, root, out);
        }
    }
}

fn is_allowed_path_example(rel: &str) -> bool {
    rel.starts_with("tests/")
        || rel.contains("/tests/")
        || rel.contains("/examples/")
        || rel.ends_with(".example.json")
}

fn superproject_tracked_files(root: &Path, sub_names: &BTreeSet<String>) -> Vec<PathBuf> {
    if root.join(".git").exists() {
        let out = clean_git_cmd(root)
            .args(["ls-files", "-z", "--cached", "--others", "--exclude-standard"])
            .output();
        if let Some(o) = out.ok().filter(|o| o.status.success()) {
            let mut files: Vec<PathBuf> = o
                .stdout
                .split(|&b| b == 0)
                .filter(|c| !c.is_empty())
                .filter_map(|chunk| {
                    let rel = String::from_utf8_lossy(chunk).replace('\\', "/");
                    let top = rel.split('/').next().unwrap_or("");
                    if sub_names.contains(top) || top == "venvs" || top == ".venv" {
                        return None;
                    }
                    let p = root.join(&rel);
                    p.is_file().then_some(p)
                })
                .collect();
            files.sort();
            return files;
        }
    }
    let mut files = Vec::new();
    walk_files_fallback(root, sub_names, root, &mut files);
    files.sort();
    files
}

fn validate_kb_providers_json(path: &Path, label: &str, errors: &mut Vec<String>) {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => { errors.push(format!("unreadable {label}: {e}")); return; }
    };
    let val: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => { errors.push(format!("invalid {label}: {e}")); return; }
    };
    if let Some(sv_val) = val.get("schema_version") {
        let sv = sv_val.as_u64().and_then(|n| u32::try_from(n).ok());
        match sv {
            Some(v) => {
                if let Err(e) = validate_schema_version(v, label) {
                    errors.push(e);
                }
            }
            None => errors.push(format!("{label}: schema_version must be a positive integer")),
        }
    }
    let providers = match val.as_array().or_else(|| val.get("providers").and_then(|v| v.as_array())) {
        Some(arr) => arr,
        None => { errors.push(format!("{label}: expected top-level array or object with 'providers' array")); return; }
    };
    for (idx, item) in providers.iter().enumerate() {
        let ok = item
            .as_object()
            .and_then(|obj| obj.get("id").or_else(|| obj.get("name")))
            .and_then(|v| v.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if !ok {
            errors.push(format!("{label}: providers[{idx}] must be an object with non-empty 'id' or 'name'"));
        }
    }
}

fn validate_skill_md(skill_name: &str, skill_md: &Path, exempt_boundary: &BTreeSet<String>, errors: &mut Vec<String>) {
    let text = match fs::read_to_string(skill_md) {
        Ok(s) => s,
        Err(e) => { errors.push(format!("unreadable skills/{skill_name}/SKILL.md: {e}")); return; }
    };
    let Some(rest) = text.strip_prefix("---\n") else {
        errors.push(format!("skills/{skill_name}/SKILL.md: missing YAML frontmatter start '---'"));
        return;
    };
    let Some((fm, body)) = rest.split_once("\n---\n").or_else(|| rest.strip_suffix("\n---").map(|s| (s, ""))) else {
        errors.push(format!("skills/{skill_name}/SKILL.md: missing YAML frontmatter closing '---'"));
        return;
    };
    let has_name = fm.lines().any(|l| l.trim().strip_prefix("name:").is_some_and(|v| !v.trim().is_empty()));
    let has_desc = fm.lines().any(|l| l.trim().strip_prefix("description:").is_some_and(|v| !v.trim().is_empty()));
    if !has_name {
        errors.push(format!("skills/{skill_name}/SKILL.md: YAML frontmatter missing non-empty 'name'"));
    }
    if !has_desc {
        errors.push(format!("skills/{skill_name}/SKILL.md: YAML frontmatter missing non-empty 'description'"));
    }
    if !exempt_boundary.contains(skill_name)
        && !body.lines().any(|l| l.trim().starts_with("## Boundary & Stop Conditions"))
    {
        errors.push(format!("skills/{skill_name}/SKILL.md: missing '## Boundary & Stop Conditions' heading"));
    }
}

fn dir_has_python_tests(tests_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(tests_dir) else {
        return false;
    };
    entries.flatten().any(|ent| {
        let p = ent.path();
        p.is_file()
            && p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.starts_with("test_") && n.ends_with(".py"))
    })
}

struct VerifyOpts {
    root: PathBuf,
    superproject: bool,
    allow_rules_agents_md: bool,
    rules_max_bytes: usize,
    exempt_boundary: BTreeSet<String>,
    test_python: Option<PathBuf>,
    skip_cargo_test: bool,
    skip_tests: bool,
    check_prose_stdin: bool,
    max_chars: usize,
}

fn parse_verify_args(args: &[String]) -> Result<VerifyOpts, String> {
    let mut o = VerifyOpts {
        root: PathBuf::from("."),
        superproject: false,
        allow_rules_agents_md: false,
        rules_max_bytes: 4500,
        exempt_boundary: BTreeSet::new(),
        test_python: None,
        skip_cargo_test: false,
        skip_tests: false,
        check_prose_stdin: false,
        max_chars: 360,
    };
    let mut i = 0;
    while i < args.len() {
        let raw = args[i].as_str();
        let key = raw.split_once('=').map(|(k, _)| k).unwrap_or(raw);
        match key {
            "--root" => o.root = PathBuf::from(parse_flag_val(args, &mut i, key)?),
            "--superproject" => o.superproject = true,
            "--allow-rules-agents-md" => o.allow_rules_agents_md = true,
            "--rules-max-bytes" => {
                let v = parse_flag_val(args, &mut i, key)?;
                o.rules_max_bytes = v.parse().map_err(|_| format!("invalid --rules-max-bytes: {v}"))?;
            }
            "--exempt-boundary-skill" => { o.exempt_boundary.insert(parse_flag_val(args, &mut i, key)?); }
            "--test-python" => o.test_python = Some(PathBuf::from(parse_flag_val(args, &mut i, key)?)),
            "--skip-cargo-test" => o.skip_cargo_test = true,
            "--skip-tests" => o.skip_tests = true,
            "--check-prose-stdin" => o.check_prose_stdin = true,
            "--max-chars" => {
                let v = parse_flag_val(args, &mut i, key)?;
                o.max_chars = v.parse().map_err(|_| format!("invalid --max-chars: {v}"))?;
            }
            other => return Err(format!("unknown flag for plugin-verify: {other}")),
        }
        i += 1;
    }
    Ok(o)
}

fn verify_crate_hash(root: &Path, superproject: bool, errors: &mut Vec<String>) {
    let crate_dir = root.join("tools").join("agy-gate");
    if superproject {
        for (rel, msg) in [
            ("tools/agy-gate/Cargo.toml", "superproject mode requires tools/agy-gate/Cargo.toml"),
            ("config/triage_rules.toml", "superproject mode requires config/triage_rules.toml"),
            ("config/coarse_routes.toml", "superproject mode requires config/coarse_routes.toml"),
        ] {
            if !root.join(rel).is_file() { errors.push(msg.to_string()); }
        }
    }
    if !crate_dir.join("Cargo.toml").is_file() {
        return;
    }
    match (fs::read_to_string(crate_dir.join(".src_hash")), compute_crate_src_hash(&crate_dir)) {
        (Ok(rec), Ok(live)) if rec.trim() != live => errors.push(format!(
            "tools/agy-gate/.src_hash mismatch: recorded='{}' vs live='{live}' (run agy-gate self-sync --update-hash)",
            rec.trim()
        )),
        (Err(e), _) => errors.push(format!("missing tools/agy-gate/.src_hash: {e}")),
        (_, Err(e)) => errors.push(format!("failed computing crate src hash: {e}")),
        _ => {}
    }
}

fn is_scannable_plugin_dir_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && !SKIP_PLUGIN_META_DIRS.contains(&name)
        && !SKIP_WALK_DIRS.contains(&name)
}

fn resolve_plugin_subdir(
    plugin_dir: &Path,
    rel: &str,
    field: &str,
    label: &str,
    errors: &mut Vec<String>,
) -> Option<PathBuf> {
    let rel_path = Path::new(rel);
    let escapes = rel.is_empty()
        || rel_path.is_absolute()
        || rel_path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_) | Component::RootDir));
    if escapes {
        errors.push(format!("{label}: invalid {field} path '{rel}' (must stay relative inside plugin dir)"));
        return None;
    }
    let joined = plugin_dir.join(rel_path);
    if !joined.is_dir() {
        errors.push(format!("{label}: {field} directory missing at '{}'", joined.display()));
        return None;
    }
    Some(joined)
}

fn parse_spi_manifest_file(
    path: &Path,
    label: &str,
    errors: &mut Vec<String>,
) -> Option<PluginSpiManifest> {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            errors.push(format!("unreadable {label}: {e}"));
            return None;
        }
    };
    let manifest: PluginSpiManifest = match toml::from_str(&raw) {
        Ok(m) => m,
        Err(e) => {
            errors.push(format!("invalid {label}: {e}"));
            return None;
        }
    };
    if let Err(e) = validate_schema_version(manifest.schema_version, label) {
        errors.push(e);
    }
    Some(manifest)
}

fn discover_plugin_manifests(
    root: &Path,
    superproject: bool,
    errors: &mut Vec<String>,
) -> Vec<(String, PathBuf, PluginSpiManifest)> {
    let mut found = Vec::new();
    if !superproject {
        let p = root.join("agy_plugin.toml");
        if p.is_file() {
            if let Some(m) = parse_spi_manifest_file(&p, "agy_plugin.toml", errors) {
                let name = if m.name.is_empty() {
                    root.file_name().and_then(|s| s.to_str()).unwrap_or("plugin").to_string()
                } else {
                    m.name.clone()
                };
                found.push((name, root.to_path_buf(), m));
            }
        }
        return found;
    }
    let Ok(entries) = fs::read_dir(root) else {
        return found;
    };
    let mut dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
    dirs.sort();
    for dir in dirs {
        let Some(name) = dir.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !is_scannable_plugin_dir_name(name) {
            continue;
        }
        let manifest_path = dir.join("agy_plugin.toml");
        if !manifest_path.is_file() {
            continue;
        }
        let label = format!("{name}/agy_plugin.toml");
        if let Some(m) = parse_spi_manifest_file(&manifest_path, &label, errors) {
            found.push((name.to_string(), dir, m));
        }
    }
    found
}

fn load_verify_configs(
    root: &Path,
    superproject: bool,
    errors: &mut Vec<String>,
) -> (TriageConfig, Option<CoarseRoutesConfig>) {
    let mut triage_cfg = TriageConfig::default();
    let local_triage = root.join("config").join("triage_rules.toml");
    let triage_path = if local_triage.is_file() {
        Some(local_triage)
    } else if !superproject {
        root.parent().map(|p| p.join("config/triage_rules.toml")).filter(|p| p.is_file())
    } else {
        None
    };
    if let Some(tp) = triage_path {
        let label = tp.display().to_string();
        match fs::read_to_string(&tp)
            .map_err(|e| format!("unreadable {label}: {e}"))
            .and_then(|s| toml::from_str::<TriageConfig>(&s).map_err(|e| format!("invalid {label}: {e}")))
        {
            Ok(c) => {
                if let Err(e) = validate_schema_version(c.schema_version, &label) {
                    errors.push(e);
                }
                triage_cfg = c;
            }
            Err(e) => errors.push(e),
        }
    }
    let mut routes_cfg = None;
    let routes_path = root.join("config").join("coarse_routes.toml");
    if routes_path.is_file() {
        match fs::read_to_string(&routes_path) {
            Ok(s) => match toml::from_str::<CoarseRoutesConfig>(&s) {
                Ok(rcfg) => {
                    if let Err(e) = validate_schema_version(rcfg.schema_version, "config/coarse_routes.toml") {
                        errors.push(e);
                    }
                    let max_r = rcfg.max_rules.unwrap_or(12);
                    if rcfg.routes.len() > max_r {
                        errors.push(format!("config/coarse_routes.toml has {} routes (> max {max_r})", rcfg.routes.len()));
                    }
                    routes_cfg = Some(rcfg);
                }
                Err(e) => errors.push(format!("invalid config/coarse_routes.toml: {e}")),
            },
            Err(e) => errors.push(format!("unreadable config/coarse_routes.toml: {e}")),
        }
    }
    (triage_cfg, routes_cfg)
}

struct MergedVerifyCtx {
    triage_cfg: TriageConfig,
    valid_gates: BTreeSet<String>,
    query_dirs: Vec<PathBuf>,
    canary_dirs: Vec<PathBuf>,
    merged_route_count: usize,
    core_max_rules: usize,
}

fn merge_verify_spi_state(
    root: &Path,
    superproject: bool,
    mut triage_cfg: TriageConfig,
    routes_cfg: Option<CoarseRoutesConfig>,
    manifests: &[(String, PathBuf, PluginSpiManifest)],
    errors: &mut Vec<String>,
) -> MergedVerifyCtx {
    let mut valid_gates: BTreeSet<String> = triage_cfg.gates.iter().map(|g| g.id.clone()).collect();
    let mut route_owners: BTreeMap<String, String> = BTreeMap::new();
    let core_max_rules = routes_cfg.as_ref().and_then(|r| r.max_rules).unwrap_or(12);
    if let Some(rcfg) = &routes_cfg {
        for r in &rcfg.routes {
            if let Some(prev) = route_owners.insert(r.id.clone(), "config/coarse_routes.toml".to_string()) {
                errors.push(format!("duplicate coarse_route id '{}' in config/coarse_routes.toml (already in {prev})", r.id));
            }
        }
    }
    let mut query_dirs = Vec::new();
    let core_queries = root.join("config/queries");
    if core_queries.is_dir() {
        query_dirs.push(core_queries);
    } else if !superproject {
        if let Some(parent_q) = root.parent().map(|p| p.join("config/queries")).filter(|p| p.is_dir()) {
            query_dirs.push(parent_q);
        }
    }
    let mut canary_dirs = Vec::new();
    let core_canaries = root.join("config/canaries");
    if core_canaries.is_dir() {
        canary_dirs.push(core_canaries);
    }
    for (name, dir, m) in manifests {
        let label = if superproject { format!("{name}/agy_plugin.toml") } else { "agy_plugin.toml".to_string() };
        for g in &m.gates {
            if !is_well_formed_gate_id(&g.id) {
                errors.push(format!("{label}: malformed gate id '{}' (expected e.g. PCB-01)", g.id));
            } else {
                valid_gates.insert(g.id.clone());
            }
        }
        triage_cfg.rules.extend(m.rules.iter().cloned());
        triage_cfg.languages.extend(m.languages.iter().cloned());
        triage_cfg.contract_grammars.extend(m.contract_grammars.iter().cloned());
        for r in &m.coarse_routes {
            if let Some(prev) = route_owners.insert(r.id.clone(), label.clone()) {
                errors.push(format!("duplicate coarse_route id '{}' in {label} (already in {prev})", r.id));
            }
        }
        if let Some(qd) = m.queries_dir.as_deref() {
            if let Some(p) = resolve_plugin_subdir(dir, qd, "queries_dir", &label, errors) {
                query_dirs.push(p);
            }
        }
        if let Some(cd) = m.canaries_dir.as_deref() {
            if let Some(p) = resolve_plugin_subdir(dir, cd, "canaries_dir", &label, errors) {
                canary_dirs.push(p);
            }
        }
    }
    MergedVerifyCtx {
        triage_cfg,
        valid_gates,
        query_dirs,
        canary_dirs,
        merged_route_count: route_owners.len(),
        core_max_rules,
    }
}

fn compile_and_load_queries_merged(
    query_dirs: &[PathBuf],
    triage_cfg: &TriageConfig,
    valid_gates: &BTreeSet<String>,
    errors: &mut Vec<String>,
) -> (usize, cst::QueryPack) {
    let mut compiled = 0usize;
    for qdir in query_dirs {
        let Ok(entries) = fs::read_dir(qdir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("scm"))
            .collect();
        paths.sort();
        for qp in paths {
            let Ok(src) = fs::read_to_string(&qp) else {
                errors.push(format!("failed reading query '{}'", qp.display()));
                continue;
            };
            let Some(lang) = infer_scm_lang(&qp, &src) else {
                errors.push(format!("cannot infer language for query '{}'", qp.display()));
                continue;
            };
            match cst::compile_scm_query(lang, &src) {
                Ok(_) => compiled += 1,
                Err(e) => errors.push(format!("query '{}' compile error: {e}", qp.display())),
            }
        }
    }
    let pack = match cst::QueryPack::load_merged_from_dirs(query_dirs, &triage_cfg.rules, valid_gates) {
        Ok(p) => p,
        Err(e) => {
            errors.push(format!("failed validating merged QueryPack: {e}"));
            cst::QueryPack::empty()
        }
    };
    (compiled, pack)
}

fn verify_canaries_dir(
    canaries_dir: &Path,
    triage_cfg: &TriageConfig,
    query_pack: &cst::QueryPack,
    valid_gates: &BTreeSet<String>,
    errors: &mut Vec<String>,
) -> usize {
    let Ok(entries) = fs::read_dir(canaries_dir) else {
        return 0;
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("toml"))
        .collect();
    paths.sort();
    let mut checked = 0usize;
    for cp in paths {
        let stem = cp.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        match verify_canary_file(&cp, stem, triage_cfg, query_pack, valid_gates) {
            Ok(n) => checked += n,
            Err(es) => errors.extend(es),
        }
    }
    checked
}

fn check_forbidden_mcp_configs(root: &Path, errors: &mut Vec<String>) {
    if !root.join(".git").exists() {
        return;
    }
    let Ok(o) = clean_git_cmd(root).args(["ls-files", "--", "*mcp_config.json"]).output() else {
        return;
    };
    if !o.status.success() {
        return;
    }
    for line in String::from_utf8_lossy(&o.stdout).lines() {
        let rel = line.trim();
        if !rel.is_empty() && Path::new(rel).file_name() == Some(OsStr::new("mcp_config.json")) {
            errors.push(format!("tracked mcp_config.json is forbidden ({rel}; use mcp_config.example.json)"));
        }
    }
}

fn scan_text_file_hygiene(
    rel: &str,
    ext: &str,
    text: &str,
    banned_pats: &[(String, Regex)],
    max_clauses: usize,
    errors: &mut Vec<String>,
) {
    for (lineno, line) in text.lines().enumerate() {
        let ln = lineno + 1;
        if rel == "config/triage_rules.toml" && line.trim_start().starts_with("banned_project_tokens") {
            continue;
        }
        for (tok, pat) in banned_pats {
            if pat.is_match(line) {
                errors.push(format!("banned project token '{tok}' in {rel}:{ln}"));
            }
        }
        for (rid, pat) in abs_path_content_rules() {
            if *rid == "WIN_ABS_PATH" && rel.starts_with("config/canaries/") {
                continue;
            }
            let Some(m) = pat.find(line) else { continue; };
            let prev_ok = m.start() == 0 || !line.as_bytes()[m.start() - 1].is_ascii_alphanumeric();
            if prev_ok || matches!(*rid, "WIN_URL_ABS_PATH" | "CREDENTIAL_TOKEN") {
                errors.push(format!("{rid} in {rel}:{ln}: '{}'", m.as_str()));
            }
        }
    }
    if ext == "md" {
        for (ln, len) in find_long_prose_lines(text, 360) {
            errors.push(format!("markdown prose line >= 360 chars ({len}) in {rel}:{ln}"));
        }
        for (ln, count, preview) in find_anti_telegraph_lines(text, max_clauses) {
            errors.push(format!("anti-telegraph bullet ({count} >= {max_clauses} clauses) in {rel}:{ln}: {preview}"));
        }
    }
}

fn verify_tracked_hygiene(root: &Path, triage_cfg: &TriageConfig, errors: &mut Vec<String>) {
    let mut sub_names = BTreeSet::new();
    if let Ok(gm_text) = fs::read_to_string(root.join(".gitmodules")) {
        sub_names.extend(parse_gitmodules(&gm_text).into_keys());
    }
    let banned_pats: Vec<(String, Regex)> = triage_cfg
        .banned_project_tokens
        .iter()
        .filter(|t| !t.trim().is_empty())
        .filter_map(|t| Regex::new(&format!(r"(?i)\b{}\b", regex::escape(t.trim()))).ok().map(|r| (t.clone(), r)))
        .collect();
    let max_clauses = triage_cfg.thresholds.anti_telegraph_max_clauses;
    for path in superproject_tracked_files(root, &sub_names) {
        let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy().replace('\\', "/");
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let ext = path.extension().and_then(|s| s.to_str()).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        let is_text = LF_REQUIRED_EXTS.contains(&ext.as_str())
            || LF_REQUIRED_NAMES.contains(&name)
            || rel.contains(".githooks/");
        if (is_text || rel == "bin/agy-gate-run.cmd")
            && fs::read(&path).is_ok_and(|bytes| bytes.contains(&b'\r'))
        {
            errors.push(format!("CR/CRLF line ending found in {rel}"));
        }
        if is_text && !is_allowed_path_example(&rel) {
            if let Ok(text) = fs::read_to_string(&path) {
                scan_text_file_hygiene(&rel, &ext, &text, &banned_pats, max_clauses, errors);
            }
        }
    }
}

fn verify_child_plugin_layout(opts: &VerifyOpts, errors: &mut Vec<String>) {
    if let Ok(entries) = fs::read_dir(opts.root.join("rules")) {
        let mut rule_files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("md"))
            .collect();
        rule_files.sort();
        for rf in rule_files {
            let rname = rf.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if !opts.allow_rules_agents_md {
                errors.push(format!("domain plugin must not contain rules/{rname}"));
            } else if rname != "AGENTS.md" {
                errors.push(format!("only rules/AGENTS.md is allowed, found rules/{rname}"));
            } else {
                let sz = rf.metadata().map(|m| m.len() as usize).unwrap_or(0);
                if sz > opts.rules_max_bytes {
                    errors.push(format!("rules/AGENTS.md size {sz} bytes exceeds limit {}", opts.rules_max_bytes));
                }
            }
        }
    }
    if let Ok(entries) = fs::read_dir(opts.root.join("skills")) {
        let mut sdirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
        sdirs.sort();
        for sd in sdirs {
            let sname = sd.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let skill_md = sd.join("SKILL.md");
            if skill_md.is_file() {
                validate_skill_md(sname, &skill_md, &opts.exempt_boundary, errors);
            }
        }
    }
}

fn run_plugin_python_tests(opts: &VerifyOpts, errors: &mut Vec<String>) {
    let tests_dir = opts.root.join("tests");
    if !dir_has_python_tests(&tests_dir) {
        return;
    }
    let Some(py) = opts.test_python.clone().or_else(|| crate::formal::find_in_path(&["python3", "python", "python.exe"])) else {
        errors.push("python executable not found for tests/ unittest discover".to_string());
        return;
    };
    match Command::new(&py)
        .args(["-B", "-m", "unittest", "discover", "-s"])
        .arg(&tests_dir)
        .arg("-v")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .current_dir(&opts.root)
        .status()
    {
        Ok(st) if st.success() => {}
        Ok(st) => errors.push(format!("python unittest failed (exit {:?})", st.code())),
        Err(e) => errors.push(format!("failed running python unittest: {e}")),
    }
}

fn run_superproject_cargo_test(root: &Path, errors: &mut Vec<String>) {
    if !root.join(".git").exists() {
        return;
    }
    let dirty = clean_git_cmd(root)
        .args(["status", "--porcelain", "--", "tools/agy-gate"])
        .output()
        .map(|o| o.status.success() && !o.stdout.is_empty())
        .unwrap_or(false);
    if !dirty {
        return;
    }
    let home = match user_home_dir() {
        Ok(h) => h,
        Err(e) => { errors.push(format!("cannot resolve cache target dir for cargo test: {e}")); return; }
    };
    let tdir = home.join(".gemini/cache/agy-gate").join(format!("build-{}", platform_cache_dir_name()));
    match Command::new("cargo")
        .args(["test", "--locked", "--manifest-path"])
        .arg(root.join("tools/agy-gate/Cargo.toml"))
        .env("CARGO_TARGET_DIR", &tdir)
        .status()
    {
        Ok(st) if st.success() => {}
        Ok(st) => errors.push(format!("cargo test failed (exit {:?})", st.code())),
        Err(e) => errors.push(format!("failed running cargo test: {e}")),
    }
}

pub fn run_plugin_verify_cli(args: &[String]) -> i32 {
    let opts = match parse_verify_args(args) {
        Ok(o) => o,
        Err(e) => { eprintln!("ERROR: {e}"); return 2; }
    };
    if opts.check_prose_stdin {
        let mut buf = String::new();
        if let Err(e) = std::io::stdin().read_to_string(&mut buf) {
            eprintln!("ERROR: failed reading stdin: {e}");
            return 2;
        }
        for (ln, len) in find_long_prose_lines(&buf, opts.max_chars) {
            println!("{ln}:{len}");
        }
        return 0;
    }
    let mut errors = Vec::new();
    verify_crate_hash(&opts.root, opts.superproject, &mut errors);
    let (base_triage, routes_cfg) = load_verify_configs(&opts.root, opts.superproject, &mut errors);
    let manifests = discover_plugin_manifests(&opts.root, opts.superproject, &mut errors);
    let merged = merge_verify_spi_state(&opts.root, opts.superproject, base_triage, routes_cfg, &manifests, &mut errors);
    let (queries_compiled, query_pack) = compile_and_load_queries_merged(
        &merged.query_dirs,
        &merged.triage_cfg,
        &merged.valid_gates,
        &mut errors,
    );
    let mut canaries_checked = 0usize;
    for cdir in &merged.canary_dirs {
        canaries_checked += verify_canaries_dir(cdir, &merged.triage_cfg, &query_pack, &merged.valid_gates, &mut errors);
    }
    check_forbidden_mcp_configs(&opts.root, &mut errors);
    verify_tracked_hygiene(&opts.root, &merged.triage_cfg, &mut errors);
    if !opts.superproject {
        verify_child_plugin_layout(&opts, &mut errors);
    }
    for rel in ["kb_providers.json", "global-skill-router/kb_providers.json"] {
        let p = opts.root.join(rel);
        if p.is_file() {
            validate_kb_providers_json(&p, rel, &mut errors);
        }
    }
    if opts.superproject {
        for (name, dir, _) in &manifests {
            let p = dir.join("kb_providers.json");
            if p.is_file() && name != "global-skill-router" {
                validate_kb_providers_json(&p, &format!("{name}/kb_providers.json"), &mut errors);
            }
        }
    }
    if !opts.superproject && !opts.skip_tests {
        run_plugin_python_tests(&opts, &mut errors);
    }
    if opts.superproject && !opts.skip_cargo_test {
        run_superproject_cargo_test(&opts.root, &mut errors);
    }
    if errors.is_empty() {
        let route_note = if merged.merged_route_count > merged.core_max_rules {
            format!(" | routes={} (core_max_rules={})", merged.merged_route_count, merged.core_max_rules)
        } else {
            format!(" | routes={}", merged.merged_route_count)
        };
        println!("PLUGIN VERIFY PASSED | queries={queries_compiled} | canaries={canaries_checked} | plugins={}{route_note} | errors=0", manifests.len());
        return 0;
    }
    eprintln!("PLUGIN VERIFY FAILED ({} error(s)):", errors.len());
    for err in &errors {
        eprintln!("  - {err}");
    }
    2
}

// ---------- Plugin Sync (parallel gitlink/dirty/origin check) ----------

struct SubmoduleStatus {
    name: String,
    head: String,
    gitlink: String,
    clean: bool,
    pushed: bool,
    ok: bool,
    note: String,
}

fn gitlink_sha(root: &Path, name: &str) -> String {
    let Ok(o) = clean_git_cmd(root).args(["ls-files", "--stage", "--", name]).output() else {
        return String::new();
    };
    if !o.status.success() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&o.stdout);
    let parts: Vec<&str> = text.split_whitespace().collect();
    if parts.len() >= 2 && parts[0] == "160000" { parts[1].to_string() } else { String::new() }
}

fn install_hooks_all(root: &Path, subs: &[(String, String)]) -> i32 {
    let mut all_ok = true;
    let targets = std::iter::once((".".to_string(), root.to_path_buf()))
        .chain(subs.iter().map(|(name, _)| (name.clone(), root.join(name))));
    for (label, dir) in targets {
        if !dir.is_dir() {
            eprintln!("ERROR: missing repo dir '{label}'");
            all_ok = false;
            continue;
        }
        match clean_git_cmd(&dir).args(["config", "core.hooksPath", ".githooks"]).status() {
            Ok(st) if st.success() => println!("hooksPath=.githooks set in {label}"),
            Ok(st) => { eprintln!("ERROR: git config failed in {label} (exit {:?})", st.code()); all_ok = false; }
            Err(e) => { eprintln!("ERROR: failed invoking git in {label}: {e}"); all_ok = false; }
        }
    }
    if all_ok { 0 } else { 2 }
}

fn inspect_submodule_status(root: &Path, name: &str, branch: &str, check_only: bool) -> SubmoduleStatus {
    let sub_dir = root.join(name);
    if !sub_dir.is_dir() {
        return SubmoduleStatus {
            name: name.to_string(), head: "-".into(), gitlink: "-".into(),
            clean: false, pushed: false, ok: false, note: "missing dir".into(),
        };
    }
    let head = clean_git_cmd(&sub_dir).args(["rev-parse", "HEAD"]).output().ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let link = gitlink_sha(root, name);
    let clean = clean_git_cmd(&sub_dir).args(["status", "--porcelain"]).output()
        .map(|o| o.status.success() && o.stdout.is_empty()).unwrap_or(false);
    let remote_ref = format!("refs/remotes/origin/{branch}");
    let pushed = clean_git_cmd(&sub_dir).args(["merge-base", "--is-ancestor", "HEAD", &remote_ref]).output()
        .map(|o| o.status.success()).unwrap_or(false);
    let link_ok = !head.is_empty() && head == link;
    let mut notes = Vec::new();
    if !clean { notes.push("dirty"); }
    if !pushed { notes.push("unpushed"); }
    if check_only && !link_ok { notes.push("gitlink!=HEAD"); }
    let ok = clean && pushed && (!check_only || link_ok);
    SubmoduleStatus {
        name: name.to_string(),
        head: head.chars().take(7).collect(),
        gitlink: link.chars().take(7).collect(),
        clean,
        pushed,
        ok,
        note: if notes.is_empty() { "ok".into() } else { notes.join(", ") },
    }
}

pub fn plugin_sync_with_options(root: &Path, check_only: bool, install_hooks: bool) -> i32 {
    let gm_path = root.join(".gitmodules");
    let gm_text = match fs::read_to_string(&gm_path) {
        Ok(s) => s,
        Err(e) => { eprintln!("ERROR: cannot read '{}': {e}", gm_path.display()); return 2; }
    };
    let subs: Vec<(String, String)> = parse_gitmodules(&gm_text)
        .into_iter()
        .map(|(k, v)| {
            let branch = v.get("branch").cloned().filter(|b| !b.is_empty()).unwrap_or_else(|| "main".to_string());
            (k, branch)
        })
        .collect();
    if install_hooks {
        return install_hooks_all(root, &subs);
    }
    let statuses: Vec<SubmoduleStatus> = thread::scope(|s| {
        let handles: Vec<_> = subs
            .iter()
            .map(|(name, branch)| s.spawn(move || inspect_submodule_status(root, name, branch, check_only)))
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    println!("{:<24} {:<9} {:<9} {:<7} {:<7} Status", "Submodule", "HEAD", "Gitlink", "Clean", "Pushed");
    println!("{}", "-".repeat(76));
    let mut all_ok = true;
    for st in &statuses {
        if !st.ok { all_ok = false; }
        println!(
            "{:<24} {:<9} {:<9} {:<7} {:<7} {}",
            st.name,
            if st.head.is_empty() { "?" } else { &st.head },
            if st.gitlink.is_empty() { "-" } else { &st.gitlink },
            if st.clean { "yes" } else { "NO" },
            if st.pushed { "yes" } else { "NO" },
            st.note,
        );
    }
    if !all_ok { return 2; }
    if check_only || subs.is_empty() { return 0; }
    let mut cmd = clean_git_cmd(root);
    cmd.arg("add").arg("--");
    for (name, _) in &subs { cmd.arg(name); }
    match cmd.status() {
        Ok(st) if st.success() => { println!("Staged {} submodule gitlink(s).", subs.len()); 0 }
        Ok(st) => { eprintln!("ERROR: git add failed (exit {:?})", st.code()); st.code().unwrap_or(2) }
        Err(e) => { eprintln!("ERROR: failed running git add: {e}"); 2 }
    }
}

pub fn run_plugin_sync_cli(args: &[String]) -> i32 {
    let mut root = PathBuf::from(".");
    let mut check_only = true;
    let mut install_hooks = false;
    let mut i = 0;
    while i < args.len() {
        let raw = args[i].as_str();
        let key = raw.split_once('=').map(|(k, _)| k).unwrap_or(raw);
        let res = match key {
            "--root" => parse_flag_val(args, &mut i, key).map(|v| root = PathBuf::from(v)),
            "--check" => { check_only = true; Ok(()) }
            "sync-pointers" => { check_only = false; Ok(()) }
            "--install-hooks" | "install-hooks" => { install_hooks = true; Ok(()) }
            other => Err(format!("unknown flag for plugin-sync: {other}")),
        };
        if let Err(e) = res { eprintln!("ERROR: {e}"); return 2; }
        i += 1;
    }
    plugin_sync_with_options(&root, check_only, install_hooks)
}

// ---------- Plugin Audit (Read-Only Coupling Scanner) ----------

fn collect_audit_files(sub_dir: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        if p.is_dir() {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if !matches!(name, ".git" | "venvs" | ".venv" | "node_modules" | "__pycache__" | "target") {
                collect_audit_files(sub_dir, &p, out);
            }
            continue;
        }
        if !p.is_file() { continue; }
        let rel = p.strip_prefix(sub_dir).unwrap_or(&p).to_string_lossy().replace('\\', "/");
        let ext = p.extension().and_then(|s| s.to_str()).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        if rel.starts_with(".githooks/")
            || rel.contains("/.githooks/")
            || matches!(ext.as_str(), "md" | "py" | "sh" | "toml" | "json" | "rs" | "c" | "h" | "yaml" | "yml")
        {
            out.push(p);
        }
    }
}

fn find_upward_parent_escape(line: &str, file_depth: usize) -> Option<String> {
    static DOTDOT_RE: OnceLock<Regex> = OnceLock::new();
    static FILE_PARENT_RE: OnceLock<Regex> = OnceLock::new();
    static ROOT_PARENT_RE: OnceLock<Regex> = OnceLock::new();
    static PY_REL_IMPORT_RE: OnceLock<Regex> = OnceLock::new();
    let dotdot_re = DOTDOT_RE.get_or_init(|| Regex::new(r"(?:(?:\.\./)+)([A-Za-z0-9._/\-]*)").expect("re"));
    let file_parent_re = FILE_PARENT_RE.get_or_init(|| Regex::new(r"Path\(__file__\)(?:\.resolve\(\))?((?:\.parent)+)").expect("re"));
    let root_parent_re = ROOT_PARENT_RE.get_or_init(|| Regex::new(r"\b(?:REPO_ROOT|PLUGIN_ROOT|ROOT)((?:\.parent)+)").expect("re"));
    let py_rel_re = PY_REL_IMPORT_RE.get_or_init(|| Regex::new(r"^\s*from\s+(\.{2,})([A-Za-z0-9_.]*)").expect("re"));

    for m in dotdot_re.find_iter(line) {
        let matched = m.as_str();
        if matched.contains("../scripts/_plugin_verifier") || matched.matches("../").count() > file_depth {
            return Some(matched.to_string());
        }
    }
    if let Some(c) = file_parent_re.captures(line) {
        if c[1].matches(".parent").count() > file_depth + 1 {
            return Some(c[0].to_string());
        }
    }
    if let Some(c) = root_parent_re.captures(line) {
        if c[1].matches(".parent").count() >= 1 {
            return Some(c[0].to_string());
        }
    }
    if let Some(c) = py_rel_re.captures(line) {
        if c[1].len().saturating_sub(1) > file_depth {
            return Some(c[0].trim().to_string());
        }
    }
    None
}

fn index_skill_patterns(root: &Path, sub_names: &[String]) -> Vec<(String, BTreeSet<String>, Regex)> {
    let mut skill_owners: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for sub in sub_names {
        let Ok(entries) = fs::read_dir(root.join(sub).join("skills")) else { continue; };
        for ent in entries.flatten() {
            let p = ent.path();
            if p.is_dir() && p.join("SKILL.md").is_file() {
                if let Some(sn) = p.file_name().and_then(|s| s.to_str()) {
                    skill_owners.entry(sn.to_string()).or_default().insert(sub.clone());
                }
            }
        }
    }
    skill_owners
        .into_iter()
        .filter(|(sn, _)| !sub_names.contains(sn))
        .filter_map(|(sn, owners)| Regex::new(&format!(r"\b{}\b", regex::escape(&sn))).ok().map(|r| (sn, owners, r)))
        .collect()
}

fn check_spi_manifest(sub: &str, sub_dir: &Path, missing: &mut Vec<String>, findings: &mut Vec<SubmoduleCouplingFinding>) {
    let spi_path = sub_dir.join("agy_plugin.toml");
    if !spi_path.is_file() {
        missing.push(sub.to_string());
        return;
    }
    let Ok(s) = fs::read_to_string(&spi_path) else { return; };
    let Ok(manifest) = toml::from_str::<PluginSpiManifest>(&s) else { return; };
    if manifest.mcp_domains.len() > 1 {
        findings.push(SubmoduleCouplingFinding {
            submodule: sub.to_string(),
            kind: "multi_domain_mcp".into(),
            target: manifest.mcp_domains.join(","),
            file: "agy_plugin.toml".into(),
            line: 1,
            snippet: format!("mcp_domains={:?}", manifest.mcp_domains),
        });
    }
}

fn check_mcp_example(sub: &str, sub_dir: &Path, findings: &mut Vec<SubmoduleCouplingFinding>) {
    let Ok(s) = fs::read_to_string(sub_dir.join("mcp_config.example.json")) else { return; };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&s) else { return; };
    let Some(servers) = v.get("mcpServers").and_then(|x| x.as_object()) else { return; };
    if servers.len() > 1 {
        let names: Vec<String> = servers.keys().cloned().collect();
        findings.push(SubmoduleCouplingFinding {
            submodule: sub.to_string(),
            kind: "multi_domain_mcp".into(),
            target: names.join(","),
            file: "mcp_config.example.json".into(),
            line: 1,
            snippet: format!("{} servers in mcp_config.example.json", servers.len()),
        });
    }
}

fn extract_server_owner<'a>(server: &str, sub_names: &'a [String]) -> Option<&'a str> {
    sub_names
        .iter()
        .filter(|s| server.strip_prefix(s.as_str()).is_some_and(|rest| rest.starts_with('_')))
        .max_by_key(|s| s.len())
        .map(|s| s.as_str())
}

fn find_literal_line(text: &str, needle: &str) -> usize {
    text.lines().position(|l| l.contains(needle)).map(|i| i + 1).unwrap_or(1)
}

fn collect_kb_source_servers(src: &serde_json::Value) -> Vec<&str> {
    let mut out = Vec::new();
    if let Some(s) = src.get("server").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        out.push(s);
    }
    if let Some(arr) = src.get("servers").and_then(|v| v.as_array()) {
        out.extend(arr.iter().filter_map(|v| v.as_str()).filter(|s| !s.is_empty()));
    }
    out
}

fn check_kb_providers_coupling(
    sub: &str,
    sub_dir: &Path,
    sub_names: &[String],
    findings: &mut Vec<SubmoduleCouplingFinding>,
    attributed: &mut BTreeMap<String, Vec<SubmoduleCouplingFinding>>,
) {
    let Ok(raw) = fs::read_to_string(sub_dir.join("kb_providers.json")) else { return; };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) else { return; };
    let Some(provs) = v.get("providers").and_then(|x| x.as_array()) else { return; };
    let mut plugins: BTreeSet<String> = BTreeSet::new();
    let mut cross_srv_provs: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for prov in provs {
        let prov_id = prov.get("id").and_then(|x| x.as_str()).unwrap_or("unknown");
        let Some(srcs) = prov.get("sources").and_then(|x| x.as_array()) else { continue; };
        for src in srcs {
            let kind = src.get("kind").and_then(|x| x.as_str()).unwrap_or("");
            if matches!(kind, "mcp_tool" | "mcp_repo" | "local_compile_db") {
                if let Some(p) = src.get("plugin").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
                    plugins.insert(p.to_string());
                }
            }
            for srv in collect_kb_source_servers(src) {
                let Some(owner) = extract_server_owner(srv, sub_names) else { continue; };
                plugins.insert(owner.to_string());
                if owner != sub {
                    cross_srv_provs
                        .entry((owner.to_string(), srv.to_string()))
                        .or_default()
                        .insert(prov_id.to_string());
                }
            }
        }
    }
    if plugins.len() > 1 {
        let list: Vec<String> = plugins.into_iter().collect();
        findings.push(SubmoduleCouplingFinding {
            submodule: sub.to_string(),
            kind: "multi_domain_mcp".into(),
            target: list.join(","),
            file: "kb_providers.json".into(),
            line: 1,
            snippet: format!("{} MCP plugin domains in kb_providers.json", list.len()),
        });
    }
    for ((owner, srv), pids) in cross_srv_provs {
        let plist: Vec<String> = pids.into_iter().collect();
        attributed.entry(owner.clone()).or_default().push(SubmoduleCouplingFinding {
            submodule: owner,
            kind: "multi_domain_mcp".into(),
            target: srv.clone(),
            file: format!("{sub}/kb_providers.json"),
            line: find_literal_line(&raw, &srv),
            snippet: format!("cross-domain MCP server '{srv}' referenced in {sub}/kb_providers.json (providers: {})", plist.join(", ")),
        });
    }
}

fn check_rules_agents_coupling(
    sub: &str,
    sub_dir: &Path,
    name_pats: &[(String, Regex)],
    findings: &mut Vec<SubmoduleCouplingFinding>,
) {
    let Ok(s) = fs::read_to_string(sub_dir.join("rules/AGENTS.md")) else { return; };
    let refs: Vec<String> = name_pats
        .iter()
        .filter(|(other, pat)| other != sub && pat.is_match(&s))
        .map(|(other, _)| other.clone())
        .collect();
    if refs.len() > 1 {
        findings.push(SubmoduleCouplingFinding {
            submodule: sub.to_string(),
            kind: "multi_domain_mcp".into(),
            target: refs.join(","),
            file: "rules/AGENTS.md".into(),
            line: 1,
            snippet: format!("{} plugin domains referenced in rules/AGENTS.md", refs.len()),
        });
    }
}

struct SubmoduleLineCtx<'a> {
    sub: &'a str,
    rel: &'a str,
    file_depth: usize,
    name_pats: &'a [(String, Regex)],
    skill_pats: &'a [(String, BTreeSet<String>, Regex)],
}

fn scan_submodule_line(
    ctx: &SubmoduleLineCtx<'_>,
    ln: usize,
    line: &str,
    findings: &mut Vec<SubmoduleCouplingFinding>,
) {
    let SubmoduleLineCtx {
        sub,
        rel,
        file_depth,
        name_pats,
        skill_pats,
    } = *ctx;
    let snip: String = line.trim().chars().take(120).collect();
    for (other, pat) in name_pats {
        if other != sub && pat.is_match(line) {
            findings.push(SubmoduleCouplingFinding {
                submodule: sub.to_string(), kind: "cross_plugin_ref".into(),
                target: other.clone(), file: rel.to_string(), line: ln, snippet: snip.clone(),
            });
        }
    }
    for (skill_name, owners, pat) in skill_pats {
        if owners.contains(sub) || !pat.is_match(line) {
            continue;
        }
        for owner in owners {
            findings.push(SubmoduleCouplingFinding {
                submodule: sub.to_string(), kind: "cross_plugin_ref".into(),
                target: format!("{owner}:{skill_name}"), file: rel.to_string(), line: ln, snippet: snip.clone(),
            });
        }
    }
    if let Some(matched) = find_upward_parent_escape(line, file_depth) {
        findings.push(SubmoduleCouplingFinding {
            submodule: sub.to_string(), kind: "upward_parent_import".into(),
            target: matched, file: rel.to_string(), line: ln, snippet: snip,
        });
    }
}

fn scan_submodule_file(
    sub: &str,
    sub_dir: &Path,
    file: &Path,
    name_pats: &[(String, Regex)],
    skill_pats: &[(String, BTreeSet<String>, Regex)],
    findings: &mut Vec<SubmoduleCouplingFinding>,
    anti_telegraph_hits: &mut Vec<SubmoduleCouplingFinding>,
) {
    let Ok(text) = fs::read_to_string(file) else { return; };
    let rel = file.strip_prefix(sub_dir).unwrap_or(file).to_string_lossy().replace('\\', "/");
    let file_depth = rel.matches('/').count();
    let ext = file.extension().and_then(|s| s.to_str()).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    for (idx, line) in text.lines().enumerate() {
        scan_submodule_line(
            &SubmoduleLineCtx {
                sub,
                rel: &rel,
                file_depth,
                name_pats,
                skill_pats,
            },
            idx + 1,
            line,
            findings,
        );
    }
    if ext != "md" {
        return;
    }
    for (ln, count, preview) in find_anti_telegraph_lines(&text, 4) {
        let hit = SubmoduleCouplingFinding {
            submodule: sub.to_string(), kind: "anti_telegraph".into(),
            target: format!("{count}_clauses"), file: rel.clone(), line: ln, snippet: preview,
        };
        anti_telegraph_hits.push(hit.clone());
        findings.push(hit);
    }
}

fn discover_audit_plugin_names(root: &Path) -> Result<Vec<String>, String> {
    let mut names = BTreeSet::new();
    let gm_path = root.join(".gitmodules");
    let has_gm = gm_path.is_file();
    if has_gm {
        let gm_text = fs::read_to_string(&gm_path)
            .map_err(|e| format!("cannot read '{}': {e}", gm_path.display()))?;
        names.extend(parse_gitmodules(&gm_text).into_keys());
    }
    if let Ok(entries) = fs::read_dir(root) {
        for ent in entries.flatten() {
            let p = ent.path();
            if !p.is_dir() || !p.join("agy_plugin.toml").is_file() {
                continue;
            }
            if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                if is_scannable_plugin_dir_name(name) {
                    names.insert(name.to_string());
                }
            }
        }
    }
    if !has_gm && names.is_empty() {
        return Err(format!("cannot read '{}' and no */agy_plugin.toml found", gm_path.display()));
    }
    Ok(names.into_iter().collect())
}

pub fn audit_submodules(root: &Path) -> Result<CouplingAuditReport, String> {
    let sub_names = discover_audit_plugin_names(root)?;
    let name_pats: Vec<(String, Regex)> = sub_names
        .iter()
        .filter_map(|n| Regex::new(&format!(r"\b{}\b", regex::escape(n))).ok().map(|r| (n.clone(), r)))
        .collect();
    let skill_pats = index_skill_patterns(root, &sub_names);
    let mut findings_by_submodule: BTreeMap<String, Vec<SubmoduleCouplingFinding>> = BTreeMap::new();
    let mut attributed_multi_domain: BTreeMap<String, Vec<SubmoduleCouplingFinding>> = BTreeMap::new();
    let mut missing_spi_manifests = Vec::new();
    let mut anti_telegraph_hits = Vec::new();

    for sub in &sub_names {
        let sub_dir = root.join(sub);
        if !sub_dir.is_dir() { continue; }
        let mut sub_findings = Vec::new();
        check_spi_manifest(sub, &sub_dir, &mut missing_spi_manifests, &mut sub_findings);
        check_mcp_example(sub, &sub_dir, &mut sub_findings);
        check_kb_providers_coupling(sub, &sub_dir, &sub_names, &mut sub_findings, &mut attributed_multi_domain);
        check_rules_agents_coupling(sub, &sub_dir, &name_pats, &mut sub_findings);
        let mut files = Vec::new();
        collect_audit_files(&sub_dir, &sub_dir, &mut files);
        files.sort();
        for f in files {
            scan_submodule_file(sub, &sub_dir, &f, &name_pats, &skill_pats, &mut sub_findings, &mut anti_telegraph_hits);
        }
        findings_by_submodule.insert(sub.clone(), sub_findings);
    }
    for (owner, items) in attributed_multi_domain {
        findings_by_submodule.entry(owner).or_default().extend(items);
    }
    Ok(CouplingAuditReport {
        superproject: root.display().to_string(),
        submodules_scanned: sub_names.len(),
        findings_by_submodule,
        missing_spi_manifests,
        anti_telegraph_hits,
    })
}

pub fn run_plugin_audit_cli(args: &[String]) -> i32 {
    let mut root = PathBuf::from(".");
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        let raw = args[i].as_str();
        let key = raw.split_once('=').map(|(k, _)| k).unwrap_or(raw);
        let res = match key {
            "--root" => parse_flag_val(args, &mut i, key).map(|v| root = PathBuf::from(v)),
            "--json" => { json_out = true; Ok(()) }
            other => Err(format!("unknown flag for plugin-audit: {other}")),
        };
        if let Err(e) = res { eprintln!("ERROR: {e}"); return 2; }
        i += 1;
    }
    let report = match audit_submodules(&root) {
        Ok(r) => r,
        Err(e) => { eprintln!("ERROR: {e}"); return 2; }
    };
    if json_out {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => { println!("{s}"); return 0; }
            Err(e) => { eprintln!("ERROR: json serialization failed: {e}"); return 2; }
        }
    }
    println!("# Plugin Coupling Audit ({} submodules scanned)\n", report.submodules_scanned);
    println!("| Submodule | cross_plugin_ref | upward_parent_import | multi_domain_mcp | anti_telegraph | SPI |");
    println!("|---|---:|---:|---:|---:|---|");
    for (sub, items) in &report.findings_by_submodule {
        let count = |k: &str| items.iter().filter(|f| f.kind == k).count();
        let spi = if report.missing_spi_manifests.contains(sub) { "missing" } else { "ok" };
        println!(
            "| {sub} | {} | {} | {} | {} | {spi} |",
            count("cross_plugin_ref"), count("upward_parent_import"),
            count("multi_domain_mcp"), count("anti_telegraph"),
        );
    }
    0
}

// ---------- Atomic Locked TSV Decision Logger ----------

pub fn clean_tsv_cell(value: &str) -> String {
    let cleaned = value.replace(['\t', '\r', '\n'], " ");
    let is_formula = cleaned
        .trim_start()
        .chars()
        .next()
        .map(|c| FORMULA_PREFIXES.contains(&c))
        .unwrap_or(false);
    if is_formula { format!("'{cleaned}") } else { cleaned }
}

fn utc_iso8601_now() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", sod / 3_600, (sod % 3_600) / 60, sod % 60)
}

fn next_lock_nonce() -> u64 {
    let n = LOCK_NONCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    n.wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(nanos ^ (std::process::id() as u64))
}

#[cfg(target_os = "linux")]
fn holder_pid_is_dead(lock_path: &Path, age: Duration) -> bool {
    if age < Duration::from_millis(50) {
        return false;
    }
    let Ok(text) = fs::read_to_string(lock_path) else {
        return false;
    };
    let Some(pid) = text.lines().next().and_then(|l| l.trim().parse::<u32>().ok()) else {
        return false;
    };
    pid > 0 && !Path::new(&format!("/proc/{pid}")).exists()
}

#[cfg(not(target_os = "linux"))]
fn holder_pid_is_dead(_lock_path: &Path, _age: Duration) -> bool {
    false
}

fn try_remove_stale_lock(lock_path: &Path, stale_after: Duration) -> bool {
    let Ok(mtime) = fs::metadata(lock_path).and_then(|m| m.modified()) else {
        return false;
    };
    let age = SystemTime::now().duration_since(mtime).unwrap_or(Duration::ZERO);
    if age <= stale_after && !holder_pid_is_dead(lock_path, age) {
        return false;
    }
    let claim = lock_path.with_extension(format!("stale.{}.{}", std::process::id(), next_lock_nonce()));
    if fs::rename(lock_path, &claim).is_ok() {
        let _ = fs::remove_file(&claim);
        return true;
    }
    false
}

fn is_retryable_lock_err(err: &std::io::Error, elapsed: Duration, timeout: Duration) -> bool {
    if err.kind() == std::io::ErrorKind::AlreadyExists {
        return true;
    }
    cfg!(windows)
        && err.kind() == std::io::ErrorKind::PermissionDenied
        && elapsed < LOCK_WIN_PERM_RETRY_WINDOW.min(timeout)
}

pub fn acquire_file_lock(lock_path: &Path, timeout: Duration) -> Result<LockFileGuard, String> {
    LockFileGuard::acquire_with_timeout(lock_path, timeout)
}

pub struct LockFileGuard(PathBuf);

impl LockFileGuard {
    fn acquire(lock_path: &Path) -> Result<Self, String> {
        Self::acquire_with_timeout(lock_path, Duration::from_secs(30))
    }

    fn acquire_with_timeout(lock_path: &Path, timeout: Duration) -> Result<Self, String> {
        let start = Instant::now();
        loop {
            match OpenOptions::new().write(true).create_new(true).open(lock_path) {
                Ok(mut f) => {
                    let _ = writeln!(f, "{}", std::process::id());
                    return Ok(Self(lock_path.to_path_buf()));
                }
                Err(e) if is_retryable_lock_err(&e, start.elapsed(), timeout) => {
                    if e.kind() == std::io::ErrorKind::AlreadyExists
                        && try_remove_stale_lock(lock_path, LOCK_STALE_AFTER)
                    {
                        continue;
                    }
                    if start.elapsed() >= timeout {
                        return Err(format!("timed out acquiring log lock '{}'", lock_path.display()));
                    }
                    thread::sleep(Duration::from_millis(5 + (next_lock_nonce() % 16)));
                }
                Err(e) => return Err(format!("failed creating lock file '{}': {e}", lock_path.display())),
            }
        }
    }
}

impl Drop for LockFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

struct VerifyCmdOpts {
    repo: PathBuf,
    config_dir: Option<PathBuf>,
    run_all: bool,
    ids: Vec<String>,
}

fn parse_verify_cmd_args(args: &[String]) -> Result<VerifyCmdOpts, String> {
    let mut opts = VerifyCmdOpts {
        repo: PathBuf::from("."),
        config_dir: None,
        run_all: false,
        ids: Vec::new(),
    };
    let mut i = 0;
    while i < args.len() {
        let raw = args[i].as_str();
        let key = raw.split_once('=').map(|(k, _)| k).unwrap_or(raw);
        match key {
            "--repo" => opts.repo = PathBuf::from(parse_flag_val(args, &mut i, key)?),
            "--config-dir" => opts.config_dir = Some(PathBuf::from(parse_flag_val(args, &mut i, key)?)),
            "--all" => opts.run_all = true,
            flag if flag.starts_with('-') => return Err(format!("unknown flag for verify: {flag}")),
            id => opts.ids.push(id.to_string()),
        }
        i += 1;
    }
    if !opts.run_all && opts.ids.is_empty() {
        return Err("usage: agy-gate verify [<id>|--all] [--repo <dir>] [--config-dir <dir>]".to_string());
    }
    Ok(opts)
}

fn load_local_verifiers(repo: &Path) -> Result<(bool, Vec<PluginVerifierSpec>), String> {
    let mut has_any = false;
    let mut out = Vec::new();
    for rel in [".agy.toml", ".agy/project.toml"] {
        let path = repo.join(rel);
        if !path.is_file() {
            continue;
        }
        has_any = true;
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("unreadable '{}': {e}", path.display()))?;
        let cfg: LocalAgyConfig = toml::from_str(&raw)
            .map_err(|e| format!("invalid '{}': {e}", path.display()))?;
        validate_schema_version(cfg.schema_version, &path.display().to_string())?;
        out.extend(cfg.verifiers);
    }
    Ok((has_any, out))
}

fn collect_merged_verifiers(
    cfg_dir: &Path,
    repo: &Path,
) -> Result<(bool, BTreeMap<String, PluginVerifierSpec>), String> {
    let mut has_cfg = false;
    let mut map = BTreeMap::new();
    if cfg_dir.is_dir() {
        let bundle = config_spi::load_workspace_bundle(cfg_dir)?;
        has_cfg = true;
        for v in bundle.verifiers {
            map.insert(v.id.clone(), v);
        }
    }
    let (has_local, local_vs) = load_local_verifiers(repo)?;
    has_cfg |= has_local;
    for v in local_vs {
        map.insert(v.id.clone(), v);
    }
    Ok((has_cfg, map))
}

fn verifier_matches_repo_files(spec: &PluginVerifierSpec, repo_rels: &[String]) -> Result<bool, String> {
    if spec.contract_globs.is_empty() {
        return Ok(true);
    }
    let mut builder = GlobSetBuilder::new();
    for pat in &spec.contract_globs {
        let glob = Glob::new(pat)
            .map_err(|e| format!("verifier '{}' invalid glob '{pat}': {e}", spec.id))?;
        builder.add(glob);
    }
    let gs = builder
        .build()
        .map_err(|e| format!("verifier '{}' glob build failed: {e}", spec.id))?;
    Ok(repo_rels.iter().any(|rel| gs.is_match(rel)))
}

fn select_verifiers(
    opts: &VerifyCmdOpts,
    all: &BTreeMap<String, PluginVerifierSpec>,
) -> Result<Vec<PluginVerifierSpec>, String> {
    if !opts.ids.is_empty() {
        let mut selected = Vec::with_capacity(opts.ids.len());
        for id in &opts.ids {
            let spec = all
                .get(id)
                .ok_or_else(|| format!("unknown verifier id '{id}'"))?;
            selected.push(spec.clone());
        }
        return Ok(selected);
    }
    let files = superproject_tracked_files(&opts.repo, &BTreeSet::new());
    let repo_rels: Vec<String> = files
        .iter()
        .map(|p| p.strip_prefix(&opts.repo).unwrap_or(p).to_string_lossy().replace('\\', "/"))
        .collect();
    let mut selected = Vec::new();
    for spec in all.values() {
        if verifier_matches_repo_files(spec, &repo_rels)? {
            selected.push(spec.clone());
        }
    }
    Ok(selected)
}

fn run_single_verifier(repo: &Path, spec: &PluginVerifierSpec) -> bool {
    let start = Instant::now();
    let limit = Duration::from_secs(spec.timeout_secs.max(1));
    let mut child = match Command::new(&spec.cmd).args(&spec.args).current_dir(repo).spawn() {
        Ok(c) => c,
        Err(e) => {
            let elapsed = start.elapsed().as_millis();
            eprintln!("ERROR: verifier '{}' failed spawning '{}': {e}", spec.id, spec.cmd);
            println!("VERIFY id={} status=FAIL ms={elapsed} exit=-1", spec.id);
            return false;
        }
    };
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                let elapsed = start.elapsed().as_millis();
                let code = st.code().unwrap_or(-1);
                let label = if st.success() { "PASS" } else { "FAIL" };
                println!("VERIFY id={} status={label} ms={elapsed} exit={code}", spec.id);
                return st.success();
            }
            Ok(None) => {
                if start.elapsed() >= limit {
                    let _ = child.kill();
                    let _ = child.wait();
                    let elapsed = start.elapsed().as_millis();
                    println!("VERIFY id={} status=TIMEOUT ms={elapsed} exit=-1", spec.id);
                    return false;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let elapsed = start.elapsed().as_millis();
                eprintln!("ERROR: verifier '{}' wait failed: {e}", spec.id);
                println!("VERIFY id={} status=FAIL ms={elapsed} exit=-1", spec.id);
                return false;
            }
        }
    }
}

pub fn run_verify_cli(args: &[String]) -> i32 {
    let opts = match parse_verify_cmd_args(args) {
        Ok(o) => o,
        Err(e) => { eprintln!("ERROR: {e}"); return 2; }
    };
    let cfg_dir = opts
        .config_dir
        .clone()
        .unwrap_or_else(config_spi::resolve_default_config_dir);
    let (has_cfg, all) = match collect_merged_verifiers(&cfg_dir, &opts.repo) {
        Ok(v) => v,
        Err(e) => { eprintln!("ERROR: {e}"); return 2; }
    };
    if !has_cfg {
        eprintln!("ERROR: missing config dir '{}' and no local .agy.toml", cfg_dir.display());
        return 2;
    }
    let selected = match select_verifiers(&opts, &all) {
        Ok(s) => s,
        Err(e) => { eprintln!("ERROR: {e}"); return 2; }
    };
    let mut all_ok = true;
    for spec in &selected {
        if !run_single_verifier(&opts.repo, spec) {
            all_ok = false;
        }
    }
    if all_ok { 0 } else { 1 }
}

pub fn append_log_row(
    logfile: &Path,
    phase: &str,
    decision: &str,
    why: &str,
    evidence: &str,
    result: &str,
) -> Result<(), String> {
    if let Some(parent) = logfile.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("failed creating dir '{}': {e}", parent.display()))?;
    }
    let lock_path = PathBuf::from(format!("{}.lock", logfile.display()));
    let _guard = LockFileGuard::acquire(&lock_path)?;
    let row = format!(
        "{}\t{}\t{}\t{}\t{}\t{}\n",
        utc_iso8601_now(),
        clean_tsv_cell(phase),
        clean_tsv_cell(decision),
        clean_tsv_cell(why),
        clean_tsv_cell(evidence),
        clean_tsv_cell(result),
    );
    let mut file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(logfile)
        .map_err(|e| format!("failed opening '{}': {e}", logfile.display()))?;
    let size = file.seek(SeekFrom::End(0)).map_err(|e| format!("failed seeking '{}': {e}", logfile.display()))?;
    let mut payload = Vec::new();
    if size == 0 {
        payload.extend_from_slice(HEADER_LINE.as_bytes());
    } else {
        file.seek(SeekFrom::End(-1)).map_err(|e| format!("failed seeking tail of '{}': {e}", logfile.display()))?;
        let mut last = [0u8; 1];
        file.read_exact(&mut last).map_err(|e| format!("failed reading tail byte of '{}': {e}", logfile.display()))?;
        if last[0] != b'\n' { payload.push(b'\n'); }
        file.seek(SeekFrom::End(0)).map_err(|e| format!("failed seeking end of '{}': {e}", logfile.display()))?;
    }
    payload.extend_from_slice(row.as_bytes());
    file.write_all(&payload).map_err(|e| format!("failed writing '{}': {e}", logfile.display()))?;
    file.sync_data().map_err(|e| format!("failed syncing '{}': {e}", logfile.display()))?;
    Ok(())
}

pub fn run_log_cli(args: &[String]) -> i32 {
    if args.len() != 6 {
        eprintln!("usage: agy-gate log <logfile> <phase> <decision> <why> <evidence> <result>");
        return 1;
    }
    match append_log_row(Path::new(&args[0]), &args[1], &args[2], &args[3], &args[4], &args[5]) {
        Ok(()) => 0,
        Err(e) => { eprintln!("ERROR: {e}"); 2 }
    }
}
