use crate::cst;
use crate::types::{
    CoarseRoutesConfig, CouplingAuditReport, Lang, PluginSpiManifest, SubmoduleCouplingFinding,
    TriageConfig, TriageThresholds,
};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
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
use crate::triage::clean_git_cmd;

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
    let bytes =
        fs::read(path).map_err(|e| format!("failed reading '{}': {e}", path.display()))?;
    let rel = path
        .strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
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

fn platform_cache_dir_name() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => "win-x64",
        ("windows", "aarch64") => "win-arm64",
        ("macos", "aarch64") => "macos-arm64",
        ("macos", "x86_64") => "macos-x64",
        ("linux", "aarch64") => "linux-arm64",
        _ => "linux-x64",
    }
}

fn user_home_dir() -> Result<PathBuf, String> {
    let primary = if cfg!(windows) {
        std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))
    } else {
        std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
    };
    primary
        .map(PathBuf::from)
        .ok_or_else(|| "neither HOME nor USERPROFILE is set".to_string())
}

fn gc_old_binaries(dir: &Path, keep_exe_name: &str) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut bins: Vec<(SystemTime, String, PathBuf)> = Vec::new();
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
        let mtime = p
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(UNIX_EPOCH);
        bins.push((mtime, name.to_string(), p));
    }
    bins.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let mut kept = 0usize;
    for (_, name, p) in bins {
        if !keep_exe_name.is_empty() && name == keep_exe_name {
            kept += 1;
            continue;
        }
        if kept < 2 {
            kept += 1;
            continue;
        }
        // Silently ignore locked files on Windows.
        let _ = fs::remove_file(p);
    }
}

fn write_src_hash_atomic(crate_dir: &Path, hash: &str) -> Result<(), String> {
    let hash_path = crate_dir.join(".src_hash");
    let tmp_path = crate_dir.join(format!(".src_hash.{}.tmp", std::process::id()));
    fs::write(&tmp_path, format!("{hash}\n"))
        .map_err(|e| format!("failed writing '{}': {e}", tmp_path.display()))?;
    if let Err(e) = fs::rename(&tmp_path, &hash_path) {
        let _ = fs::remove_file(&hash_path);
        if let Err(e2) = fs::rename(&tmp_path, &hash_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed updating '{}': {e} / {e2}", hash_path.display()));
        }
    }
    Ok(())
}

pub fn self_sync_crate(root: &Path, cache_root: &Path, update_hash: bool, gc_only: bool) -> i32 {
    let plat = platform_cache_dir_name();
    let bin_dir = cache_root.join(plat);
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
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 2;
        }
    };
    if let Err(e) = fs::create_dir_all(&bin_dir) {
        eprintln!("ERROR: failed creating '{}': {e}", bin_dir.display());
        return 2;
    }
    let exe_suffix = if cfg!(windows) { ".exe" } else { "" };
    let exe_name = format!("agy-gate-{hash}{exe_suffix}");
    let cached_exe = bin_dir.join(&exe_name);

    if cached_exe.is_file() && cached_exe.metadata().map(|m| m.len() > 0).unwrap_or(false) {
        if update_hash {
            if let Err(e) = write_src_hash_atomic(&crate_dir, &hash) {
                eprintln!("ERROR: {e}");
                return 2;
            }
        }
        gc_old_binaries(&bin_dir, &exe_name);
        println!("self-sync: cache hit {} ({hash})", cached_exe.display());
        return 0;
    }

    let target_dir = cache_root.join(format!("build-{plat}"));
    let manifest_path = crate_dir.join("Cargo.toml");
    let status = Command::new("cargo")
        .args(["build", "--release", "--locked", "--manifest-path"])
        .arg(&manifest_path)
        .arg("--target-dir")
        .arg(&target_dir)
        .status();
    match status {
        Ok(st) if st.success() => {}
        Ok(st) => {
            eprintln!("ERROR: cargo build failed (exit {:?})", st.code());
            return st.code().unwrap_or(1);
        }
        Err(e) => {
            eprintln!("ERROR: failed spawning cargo: {e}");
            return 2;
        }
    }

    let built = target_dir
        .join("release")
        .join(format!("agy-gate{exe_suffix}"));
    if !built.is_file() {
        eprintln!("ERROR: built binary missing at '{}'", built.display());
        return 2;
    }
    let tmp_dest = bin_dir.join(format!("{exe_name}.{}.tmp", std::process::id()));
    if let Err(e) = fs::copy(&built, &tmp_dest) {
        eprintln!("ERROR: failed copying binary: {e}");
        return 2;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&tmp_dest, fs::Permissions::from_mode(0o755)) {
            let _ = fs::remove_file(&tmp_dest);
            eprintln!("ERROR: failed setting executable bit on '{}': {e}", tmp_dest.display());
            return 2;
        }
    }
    if let Err(e) = fs::rename(&tmp_dest, &cached_exe) {
        let _ = fs::remove_file(&cached_exe);
        if let Err(e2) = fs::rename(&tmp_dest, &cached_exe) {
            let _ = fs::remove_file(&tmp_dest);
            eprintln!("ERROR: atomic binary install failed: {e} / {e2}");
            return 2;
        }
    }
    // Update .src_hash only after build and atomic install succeed.
    if update_hash {
        if let Err(e) = write_src_hash_atomic(&crate_dir, &hash) {
            eprintln!("ERROR: {e}");
            return 2;
        }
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
        match args[i].as_str() {
            "--root" => match parse_flag_val(args, &mut i, "--root") {
                Ok(v) => root = PathBuf::from(v),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return 2;
                }
            },
            s if s.starts_with("--root=") => {
                root = PathBuf::from(s.trim_start_matches("--root="));
            }
            "--update-hash" => update_hash = true,
            "--gc-only" => gc_only = true,
            other => {
                eprintln!("ERROR: unknown flag for self-sync: {other}");
                return 2;
            }
        }
        i += 1;
    }

    let home = match user_home_dir() {
        Ok(h) => h,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 2;
        }
    };
    let cache_root = home.join(".gemini").join("cache").join("agy-gate");
    self_sync_crate(&root, &cache_root, update_hash, gc_only)
}

// ---------- Gitmodules & Anti-Telegraph ----------

pub fn parse_gitmodules(text: &str) -> BTreeMap<String, BTreeMap<String, String>> {
    static SEC_RE: OnceLock<Regex> = OnceLock::new();
    let sec_re = SEC_RE.get_or_init(|| Regex::new(r#"^\[submodule\s+"([^"]+)"\]$"#).expect("re"));
    let mut entries: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut current: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(c) = sec_re.captures(line) {
            let name = c[1].to_string();
            entries.entry(name.clone()).or_default();
            current = Some(name);
            continue;
        }
        if let Some(ref cur) = current {
            if let Some((k, v)) = line.split_once('=') {
                entries
                    .entry(cur.clone())
                    .or_default()
                    .insert(k.trim().to_string(), v.trim().to_string());
            }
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
        || trimmed.starts_with('#')
        || trimmed.starts_with('|')
        || trimmed.starts_with('>')
        || (trimmed.len() >= 3 && trimmed.bytes().all(|b| b == b'-' || b == b' '))
        || (trimmed.len() >= 3 && trimmed.bytes().all(|b| b == b'*' || b == b' '))
        || (trimmed.len() >= 3 && trimmed.bytes().all(|b| b == b'_' || b == b' '))
}

fn check_bullet_anti_telegraph(
    start_line: usize,
    buf: &str,
    max_clauses: usize,
    hits: &mut Vec<(usize, usize, String)>,
) {
    let cleaned = strip_inline_backticks(buf);
    for sent in cleaned.split(". ") {
        let semis = sent.matches(';').count();
        let slashes = sent.matches(" / ").count();
        let total = semis + slashes;
        if total >= max_clauses {
            let preview: String = buf.chars().take(120).collect();
            hits.push((start_line, total, preview));
            break;
        }
    }
}

/// Flag markdown bullets (including wrapped continuation lines) with `>= max_clauses` `;` or ` / ` separators in one sentence.
pub fn find_anti_telegraph_lines(md_text: &str, max_clauses: usize) -> Vec<(usize, usize, String)> {
    let mut hits = Vec::new();
    let mut in_fence = false;
    let mut active_bullet: Option<(usize, String)> = None;

    for (idx, line) in md_text.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            if let Some((ln, buf)) = active_bullet.take() {
                check_bullet_anti_telegraph(ln, &buf, max_clauses, &mut hits);
            }
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if is_md_bullet(trimmed) {
            if let Some((ln, buf)) = active_bullet.take() {
                check_bullet_anti_telegraph(ln, &buf, max_clauses, &mut hits);
            }
            active_bullet = Some((idx + 1, trimmed.trim_end().to_string()));
            continue;
        }
        if is_md_rule_or_block_break(trimmed) {
            if let Some((ln, buf)) = active_bullet.take() {
                check_bullet_anti_telegraph(ln, &buf, max_clauses, &mut hits);
            }
            continue;
        }
        if let Some((_, ref mut buf)) = active_bullet {
            buf.push(' ');
            buf.push_str(trimmed.trim_end());
        }
    }
    if let Some((ln, buf)) = active_bullet.take() {
        check_bullet_anti_telegraph(ln, &buf, max_clauses, &mut hits);
    }
    hits
}

/// Flag markdown prose lines with length `>= max_chars`, skipping frontmatter, fences, tables, URLs, and indented code lines.
pub fn find_long_prose_lines(md_text: &str, max_chars: usize) -> Vec<(usize, usize)> {
    static URL_RE: OnceLock<Regex> = OnceLock::new();
    let url_re = URL_RE.get_or_init(|| Regex::new(r"https?://\S+").expect("re"));

    let norm = md_text.replace("\r\n", "\n");
    let mut offset = 0usize;
    let mut body = norm.as_str();
    if let Some(rest) = norm.strip_prefix("---\n") {
        if let Some(end_fm) = rest.find("\n---\n") {
            let cut = 4 + end_fm + 5;
            offset = norm[..cut].matches('\n').count();
            body = &norm[cut..];
        }
    }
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
            // Indented code block outside a list item.
            continue;
        }
        let raw_len = line.chars().count();
        if raw_len >= max_chars {
            let sans_urls = url_re.replace_all(line, "");
            if sans_urls.chars().count() >= max_chars {
                hits.push((offset + idx + 1, raw_len));
            }
        }
    }
    hits
}

// ---------- Plugin Verify (Config, Queries, Paired Canaries, Superproject Hygiene) ----------

fn infer_scm_lang(path: &Path, src: &str) -> Option<Lang> {
    for line in src.lines().take(5) {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("; lang:").or_else(|| t.strip_prefix("# lang:")) {
            if let Some(l) = Lang::from_name(rest.trim()) {
                return Some(l);
            }
        }
    }
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if let Some(l) = Lang::from_name(stem) {
        return Some(l);
    }
    for sep in ['_', '-', '.'] {
        if let Some((head, _)) = stem.split_once(sep) {
            if let Some(l) = Lang::from_name(head) {
                return Some(l);
            }
        }
    }
    None
}

fn eval_shell_clause_canary(tbl: &toml::map::Map<String, toml::Value>, code: &str) -> bool {
    let clauses = cst::parse_shell_clauses(code);
    let exec_clauses: Vec<String> = clauses
        .into_iter()
        .filter(|c| !c.starts_with('\0'))
        .map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty())
        .collect();
    if let Some(exp_arr) = tbl.get("expect_clauses").and_then(|v| v.as_array()) {
        let expected: Vec<&str> = exp_arr.iter().filter_map(|v| v.as_str()).collect();
        return !expected.is_empty()
            && expected
                .iter()
                .all(|e| exec_clauses.iter().any(|c| c.eq_ignore_ascii_case(e) || c.contains(e)));
    }
    let has_cd = exec_clauses.iter().any(|c| {
        let l = c.to_ascii_lowercase();
        l.starts_with("cd ") || l.starts_with("set-location ") || l.starts_with("pushd ")
    });
    let has_commit = exec_clauses.iter().any(|c| {
        let l = c.to_ascii_lowercase();
        l.starts_with("git commit") || l.starts_with("git -c ") && l.contains(" commit")
    });
    has_cd && has_commit
}

fn eval_rich_canary(
    tbl: &toml::map::Map<String, toml::Value>,
    lang: Lang,
    thresholds: &TriageThresholds,
    compiler_macros: &[String],
    queries: &cst::QueryPack,
) -> Result<bool, String> {
    let category = tbl.get("category").and_then(|v| v.as_str()).unwrap_or("");
    let kind = tbl.get("kind").and_then(|v| v.as_str()).unwrap_or("source");
    let filename = tbl
        .get("filename")
        .and_then(|v| v.as_str())
        .unwrap_or("canary.rs");
    let code = tbl
        .get("snippet")
        .or_else(|| tbl.get("code"))
        .or_else(|| tbl.get("source"))
        .or_else(|| tbl.get("command"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let peer_filename = tbl.get("peer_filename").and_then(|v| v.as_str());
    let peer_snippet = tbl.get("peer_snippet").and_then(|v| v.as_str());

    if kind == "shell" || category == "shell_clauses" {
        return Ok(eval_shell_clause_canary(tbl, code));
    }
    if category == "formal_weakening" {
        let before_raw = tbl.get("before").and_then(|v| v.as_str()).unwrap_or("");
        let after_raw = tbl.get("after").and_then(|v| v.as_str()).unwrap_or("");
        let deltas = crate::graph_rope::detect_formal_contract_weakening(
            filename,
            Some(before_raw),
            Some(after_raw),
        );
        return Ok(!deltas.is_empty());
    }
    if kind == "diff" || category == "appeasement" {
        let before_raw = tbl.get("before").and_then(|v| v.as_str()).unwrap_or("");
        let after_raw = tbl.get("after").and_then(|v| v.as_str()).unwrap_or("");
        let before_parsed =
            cst::parse_source_with_config(filename, lang, before_raw, compiler_macros, Some(queries));
        let after_parsed =
            cst::parse_source_with_config(filename, lang, after_raw, compiler_macros, Some(queries));
        let mut deltas = crate::graph_rope::detect_appeasements(
            Some(&before_parsed),
            &after_parsed,
            Some(before_raw),
            after_raw,
        );
        if let (Some(pf), Some(ps)) = (peer_filename, peer_snippet) {
            let plang = Lang::from_path(Path::new(pf)).unwrap_or(lang);
            let peer_parsed =
                cst::parse_source_with_config(pf, plang, ps, compiler_macros, Some(queries));
            deltas.extend(crate::graph_rope::detect_shallow_split_appeasement(
                &[pf.to_string()],
                std::slice::from_ref(&before_parsed),
                &[after_parsed, peer_parsed],
            ));
        }
        return Ok(!deltas.is_empty());
    }
    match category {
        "cognitive_arity" | "cst_signature" => {
            let parsed =
                cst::parse_source_with_config(filename, lang, code, compiler_macros, Some(queries));
            let cog = cst::analyze_cognitive(&parsed, thresholds);
            Ok(!cog.high_arity_callables.is_empty())
        }
        "cognitive_nesting" => {
            let parsed =
                cst::parse_source_with_config(filename, lang, code, compiler_macros, Some(queries));
            let cog = cst::analyze_cognitive(&parsed, thresholds);
            Ok(!cog.overloaded_callables.is_empty())
        }
        "state_islands" => {
            let parsed =
                cst::parse_source_with_config(filename, lang, code, compiler_macros, Some(queries));
            let cog = cst::analyze_cognitive(&parsed, thresholds);
            Ok(cog.state_islands.len() >= 2)
        }
        "pub_super_fields" | "scattered_types" => {
            let parsed =
                cst::parse_source_with_config(filename, lang, code, compiler_macros, Some(queries));
            let cog = cst::analyze_cognitive(&parsed, thresholds);
            Ok(!cog.scattered_types.is_empty())
        }
        "duplicate_scope" => {
            let mut files = vec![cst::parse_source_with_config(
                filename,
                lang,
                code,
                compiler_macros,
                Some(queries),
            )];
            if let (Some(pf), Some(ps)) = (peer_filename, peer_snippet) {
                let plang = Lang::from_path(Path::new(pf)).unwrap_or(lang);
                files.push(cst::parse_source_with_config(
                    pf,
                    plang,
                    ps,
                    compiler_macros,
                    Some(queries),
                ));
            }
            let dups = cst::detect_cg02_duplicates(&files, &[]);
            Ok(!dups.is_empty())
        }
        "error_handling" | "cfg_visibility" => {
            let parsed =
                cst::parse_source_with_config(filename, lang, code, compiler_macros, Some(queries));
            let has_cfg = category != "cfg_visibility"
                || parsed
                    .guards
                    .iter()
                    .any(|g| g.raw_text.contains("direct-diagnostics"));
            Ok(has_cfg && (!parsed.error_swallows.is_empty() || !parsed.cg09_panic_hits.is_empty()))
        }
        "atomic_dirty" => {
            let parsed =
                cst::parse_source_with_config(filename, lang, code, compiler_macros, Some(queries));
            Ok(!parsed.cg07_dirty_hits.is_empty())
        }
        "cg13_timeout" => {
            let parsed =
                cst::parse_source_with_config(filename, lang, code, compiler_macros, Some(queries));
            Ok(!parsed.cg13_short_timeout_hits.is_empty())
        }
        "guard_isolation" => {
            let parsed =
                cst::parse_source_with_config(filename, lang, code, compiler_macros, Some(queries));
            Ok(parsed
                .guards
                .iter()
                .any(|g| !g.is_header_include_guard && !g.is_compiler_capability_only))
        }
        "hil_isolation" => {
            let parsed =
                cst::parse_source_with_config(filename, lang, code, compiler_macros, Some(queries));
            Ok(!parsed.hil_open_hits.is_empty() && parsed.hil_lock_hits.is_empty())
        }
        other => Err(format!("unknown canary category '{other}'")),
    }
}

fn eval_canary_case(
    detector: &str,
    lang: Lang,
    code: &str,
    file_hint: &str,
    thresholds: &TriageThresholds,
    compiler_macros: &[String],
    queries: &cst::QueryPack,
) -> Result<bool, String> {
    match detector {
        "shell_clauses" => {
            let empty_tbl = toml::map::Map::new();
            Ok(eval_shell_clause_canary(&empty_tbl, code))
        }
        "cg01_arity" => {
            let parsed = cst::parse_source_with_config(
                file_hint,
                lang,
                code,
                compiler_macros,
                Some(queries),
            );
            let cog = cst::analyze_cognitive(&parsed, thresholds);
            Ok(!cog.high_arity_callables.is_empty())
        }
        "cg02_dup" => {
            let parts: Vec<&str> = code.split("===FILE===").collect();
            let mut parsed_files = Vec::new();
            for (idx, chunk) in parts.iter().enumerate() {
                let name = format!("canary_{idx}_{file_hint}");
                parsed_files.push(cst::parse_source_with_config(
                    &name,
                    lang,
                    chunk,
                    compiler_macros,
                    Some(queries),
                ));
            }
            let dups = cst::detect_cg02_duplicates(&parsed_files, &[]);
            Ok(!dups.is_empty())
        }
        "cg03_guard" => {
            let parsed = cst::parse_source_with_config(
                file_hint,
                lang,
                code,
                compiler_macros,
                Some(queries),
            );
            Ok(parsed
                .guards
                .iter()
                .any(|g| !g.is_header_include_guard && !g.is_compiler_capability_only))
        }
        "cg07_dirty" => {
            let parsed = cst::parse_source_with_config(
                file_hint,
                lang,
                code,
                compiler_macros,
                Some(queries),
            );
            Ok(!parsed.cg07_dirty_hits.is_empty())
        }
        "cg09_swallow" => {
            let parsed = cst::parse_source_with_config(
                file_hint,
                lang,
                code,
                compiler_macros,
                Some(queries),
            );
            Ok(!parsed.error_swallows.is_empty() || !parsed.cg09_panic_hits.is_empty())
        }
        "cg17_guard" => {
            let parsed = cst::parse_source_with_config(
                file_hint,
                lang,
                code,
                compiler_macros,
                Some(queries),
            );
            Ok(!parsed.cg18_sleep_hits.is_empty()
                || !parsed.cg13_short_timeout_hits.is_empty()
                || !parsed.guards.is_empty())
        }
        "appeasement" => {
            let parsed = cst::parse_source_with_config(
                file_hint,
                lang,
                code,
                compiler_macros,
                Some(queries),
            );
            Ok(!parsed.lint_gags.is_empty() || !parsed.error_swallows.is_empty())
        }
        "hil_lock" => {
            let parsed = cst::parse_source_with_config(
                file_hint,
                lang,
                code,
                compiler_macros,
                Some(queries),
            );
            Ok(!parsed.hil_open_hits.is_empty() && parsed.hil_lock_hits.is_empty())
        }
        other => Err(format!("unknown canary detector '{other}'")),
    }
}

fn is_valid_gate_id(gate: &str) -> bool {
    if let Some(rest) = gate.strip_prefix("CG-") {
        if rest.len() == 2 && rest.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(n) = rest.parse::<u8>() {
                return (1..=18).contains(&n);
            }
        }
    }
    false
}

fn verify_canary_file(
    path: &Path,
    default_detector: &str,
    thresholds: &TriageThresholds,
    compiler_macros: &[String],
    queries: &cst::QueryPack,
) -> Result<usize, Vec<String>> {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => return Err(vec![format!("{}: unreadable: {e}", path.display())]),
    };
    let val: toml::Value = match toml::from_str(&raw) {
        Ok(v) => v,
        Err(e) => return Err(vec![format!("{}: invalid TOML: {e}", path.display())]),
    };
    let file_detector = val
        .get("detector")
        .and_then(|v| v.as_str())
        .unwrap_or(default_detector);
    let cases = val
        .get("cases")
        .or_else(|| val.get("canaries"))
        .and_then(|v| v.as_array());
    let Some(items) = cases else {
        return Err(vec![format!("{}: missing [[cases]] array", path.display())]);
    };
    if items.is_empty() {
        return Err(vec![format!("{}: empty [[cases]] array", path.display())]);
    }
    let mut errs = Vec::new();
    let mut checked = 0usize;
    let mut pair_stats: BTreeMap<String, (bool, bool)> = BTreeMap::new();
    for (idx, item) in items.iter().enumerate() {
        let Some(tbl) = item.as_table() else {
            errs.push(format!("{}: cases[{idx}] must be a table", path.display()));
            continue;
        };
        let id = tbl
            .get("id")
            .or_else(|| tbl.get("name"))
            .and_then(|v| v.as_str())
            .unwrap_or("unnamed");
        let category = tbl.get("category").and_then(|v| v.as_str());
        let detector = tbl
            .get("detector")
            .and_then(|v| v.as_str())
            .unwrap_or(file_detector);
        if let Some(gate) = tbl.get("gate").and_then(|v| v.as_str()) {
            if !is_valid_gate_id(gate) {
                errs.push(format!(
                    "{}: canary '{id}' has invalid gate '{gate}' (expected CG-01..CG-18)",
                    path.display()
                ));
            }
        } else if category.is_some() {
            errs.push(format!(
                "{}: canary '{id}' missing required gate field (CG-01..CG-18)",
                path.display()
            ));
        }
        let lang_s = tbl.get("lang").and_then(|v| v.as_str()).unwrap_or("rust");
        let lang = match Lang::from_name(lang_s) {
            Some(l) => l,
            None if category == Some("formal_weakening")
                && matches!(lang_s.to_ascii_lowercase().as_str(), "tla" | "cfg" | "smt2") =>
            {
                Lang::Bash
            }
            None => {
                errs.push(format!("{}: case '{id}' unknown lang '{lang_s}'", path.display()));
                continue;
            }
        };
        let ext = match lang {
            Lang::Rust => "rs",
            Lang::C => "c",
            Lang::Cpp => "cpp",
            Lang::Python => "py",
            Lang::Bash => "sh",
        };
        let file_hint = format!("canary.{ext}");
        let code = tbl
            .get("code")
            .or_else(|| tbl.get("source"))
            .or_else(|| tbl.get("command"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let expect_hit = tbl.get("expect_hit").and_then(|v| v.as_bool()).unwrap_or(true);
        if let Some(pid) = tbl.get("pair_id").and_then(|v| v.as_str()) {
            let entry = pair_stats.entry(pid.to_string()).or_insert((false, false));
            if expect_hit {
                entry.0 = true;
            } else {
                entry.1 = true;
            }
        } else if category.is_some() {
            errs.push(format!(
                "{}: canary '{id}' missing required pair_id",
                path.display()
            ));
        }
        let result = if category.is_some() {
            eval_rich_canary(tbl, lang, thresholds, compiler_macros, queries)
        } else {
            eval_canary_case(
                detector,
                lang,
                code,
                &file_hint,
                thresholds,
                compiler_macros,
                queries,
            )
        };
        match result {
            Ok(actual) => {
                checked += 1;
                if actual != expect_hit {
                    errs.push(format!(
                        "{}: canary '{id}' ({detector}) expected hit={expect_hit}, got {actual}",
                        path.display()
                    ));
                }
            }
            Err(e) => errs.push(format!("{}: canary '{id}': {e}", path.display())),
        }
        if let Some(benign) = tbl
            .get("benign_code")
            .or_else(|| tbl.get("pair_code"))
            .and_then(|v| v.as_str())
        {
            if let Some(pid) = tbl.get("pair_id").and_then(|v| v.as_str()) {
                pair_stats.entry(pid.to_string()).or_insert((false, false)).1 = true;
            }
            match eval_canary_case(
                detector,
                lang,
                benign,
                &file_hint,
                thresholds,
                compiler_macros,
                queries,
            ) {
                Ok(actual) => {
                    checked += 1;
                    if actual {
                        errs.push(format!(
                            "{}: canary '{id}' benign control false-positived ({detector})",
                            path.display()
                        ));
                    }
                }
                Err(e) => errs.push(format!("{}: canary '{id}' benign: {e}", path.display())),
            }
        }
    }
    for (pid, (has_pos, has_ben)) in pair_stats {
        if !has_pos || !has_ben {
            errs.push(format!(
                "{}: pair_id '{pid}' must include >=1 expect_hit=true and >=1 expect_hit=false case (pos={has_pos}, benign={has_ben})",
                path.display()
            ));
        }
    }
    if errs.is_empty() {
        Ok(checked)
    } else {
        Err(errs)
    }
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
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if p.is_dir() {
            if matches!(name, ".git" | "target" | "node_modules" | "venvs" | ".venv" | "__pycache__") {
                continue;
            }
            if dir == root && sub_names.contains(name) {
                continue;
            }
            walk_files_fallback(&p, sub_names, root, out);
        } else if p.is_file() {
            out.push(p);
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
    let out = clean_git_cmd(root)
        .args(["ls-files", "-z", "--cached", "--others", "--exclude-standard"])
        .output();
    if let Ok(o) = out {
        if o.status.success() {
            let mut files = Vec::new();
            for chunk in o.stdout.split(|&b| b == 0) {
                if chunk.is_empty() {
                    continue;
                }
                let rel = String::from_utf8_lossy(chunk).replace('\\', "/");
                let top = rel.split('/').next().unwrap_or("");
                if sub_names.contains(top) || top == "venvs" || top == ".venv" {
                    continue;
                }
                let p = root.join(&rel);
                if p.is_file() {
                    files.push(p);
                }
            }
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
        Err(e) => {
            errors.push(format!("unreadable {label}: {e}"));
            return;
        }
    };
    let val: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            errors.push(format!("invalid {label}: {e}"));
            return;
        }
    };
    let providers = if let Some(arr) = val.as_array() {
        arr
    } else if let Some(arr) = val.get("providers").and_then(|v| v.as_array()) {
        arr
    } else {
        errors.push(format!("{label}: expected top-level array or object with 'providers' array"));
        return;
    };
    for (idx, item) in providers.iter().enumerate() {
        let ok = item
            .as_object()
            .and_then(|obj| obj.get("id").or_else(|| obj.get("name")))
            .and_then(|v| v.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if !ok {
            errors.push(format!(
                "{label}: providers[{idx}] must be an object with non-empty 'id' or 'name'"
            ));
        }
    }
}

fn validate_skill_md(skill_name: &str, skill_md: &Path, exempt_boundary: &BTreeSet<String>, errors: &mut Vec<String>) {
    let text = match fs::read_to_string(skill_md) {
        Ok(s) => s,
        Err(e) => {
            errors.push(format!("unreadable skills/{skill_name}/SKILL.md: {e}"));
            return;
        }
    };
    let Some(rest) = text.strip_prefix("---\n") else {
        errors.push(format!("skills/{skill_name}/SKILL.md: missing YAML frontmatter start '---'"));
        return;
    };
    let Some((fm, body)) = rest.split_once("\n---\n").or_else(|| rest.strip_suffix("\n---").map(|s| (s, ""))) else {
        errors.push(format!("skills/{skill_name}/SKILL.md: missing YAML frontmatter closing '---'"));
        return;
    };
    let mut has_name = false;
    let mut has_desc = false;
    for line in fm.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("name:") {
            if !v.trim().is_empty() {
                has_name = true;
            }
        } else if let Some(v) = t.strip_prefix("description:") {
            if !v.trim().is_empty() {
                has_desc = true;
            }
        }
    }
    if !has_name {
        errors.push(format!("skills/{skill_name}/SKILL.md: YAML frontmatter missing non-empty 'name'"));
    }
    if !has_desc {
        errors.push(format!("skills/{skill_name}/SKILL.md: YAML frontmatter missing non-empty 'description'"));
    }
    if !exempt_boundary.contains(skill_name) {
        let has_boundary = body
            .lines()
            .any(|l| l.trim().starts_with("## Boundary & Stop Conditions"));
        if !has_boundary {
            errors.push(format!(
                "skills/{skill_name}/SKILL.md: missing '## Boundary & Stop Conditions' heading"
            ));
        }
    }
}

fn dir_has_python_tests(tests_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(tests_dir) else {
        return false;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        if p.is_file() {
            if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                if name.starts_with("test_") && name.ends_with(".py") {
                    return true;
                }
            }
        }
    }
    false
}

pub fn run_plugin_verify_cli(args: &[String]) -> i32 {
    let mut root = PathBuf::from(".");
    let mut superproject = false;
    let mut allow_rules_agents_md = false;
    let mut rules_max_bytes = 4500usize;
    let mut exempt_boundary: BTreeSet<String> = BTreeSet::new();
    let mut test_python: Option<PathBuf> = None;
    let mut skip_cargo_test = false;
    let mut skip_tests = false;
    let mut check_prose_stdin = false;
    let mut max_chars = 360usize;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => match parse_flag_val(args, &mut i, "--root") {
                Ok(v) => root = PathBuf::from(v),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return 2;
                }
            },
            s if s.starts_with("--root=") => {
                root = PathBuf::from(s.trim_start_matches("--root="));
            }
            "--superproject" => superproject = true,
            "--allow-rules-agents-md" => allow_rules_agents_md = true,
            "--rules-max-bytes" => match parse_flag_val(args, &mut i, "--rules-max-bytes") {
                Ok(v) => match v.parse::<usize>() {
                    Ok(n) => rules_max_bytes = n,
                    Err(_) => {
                        eprintln!("ERROR: invalid --rules-max-bytes: {v}");
                        return 2;
                    }
                },
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return 2;
                }
            },
            s if s.starts_with("--rules-max-bytes=") => {
                let v = s.trim_start_matches("--rules-max-bytes=");
                match v.parse::<usize>() {
                    Ok(n) => rules_max_bytes = n,
                    Err(_) => {
                        eprintln!("ERROR: invalid --rules-max-bytes: {v}");
                        return 2;
                    }
                }
            }
            "--exempt-boundary-skill" => match parse_flag_val(args, &mut i, "--exempt-boundary-skill") {
                Ok(v) => { exempt_boundary.insert(v); }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return 2;
                }
            },
            s if s.starts_with("--exempt-boundary-skill=") => {
                exempt_boundary.insert(s.trim_start_matches("--exempt-boundary-skill=").to_string());
            }
            "--test-python" => match parse_flag_val(args, &mut i, "--test-python") {
                Ok(v) => test_python = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return 2;
                }
            },
            s if s.starts_with("--test-python=") => {
                test_python = Some(PathBuf::from(s.trim_start_matches("--test-python=")));
            }
            "--skip-cargo-test" => skip_cargo_test = true,
            "--skip-tests" => skip_tests = true,
            "--check-prose-stdin" => check_prose_stdin = true,
            "--max-chars" => match parse_flag_val(args, &mut i, "--max-chars") {
                Ok(v) => match v.parse::<usize>() {
                    Ok(n) => max_chars = n,
                    Err(_) => {
                        eprintln!("ERROR: invalid --max-chars: {v}");
                        return 2;
                    }
                },
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return 2;
                }
            },
            other => {
                eprintln!("ERROR: unknown flag for plugin-verify: {other}");
                return 2;
            }
        }
        i += 1;
    }

    if check_prose_stdin {
        let mut buf = String::new();
        if let Err(e) = std::io::stdin().read_to_string(&mut buf) {
            eprintln!("ERROR: failed reading stdin: {e}");
            return 2;
        }
        for (ln, len) in find_long_prose_lines(&buf, max_chars) {
            println!("{ln}:{len}");
        }
        return 0;
    }

    let mut errors: Vec<String> = Vec::new();
    let crate_dir = root.join("tools").join("agy-gate");
    if superproject {
        if !crate_dir.join("Cargo.toml").is_file() {
            errors.push("superproject mode requires tools/agy-gate/Cargo.toml".to_string());
        }
        if !root.join("config").join("triage_rules.toml").is_file() {
            errors.push("superproject mode requires config/triage_rules.toml".to_string());
        }
        if !root.join("config").join("coarse_routes.toml").is_file() {
            errors.push("superproject mode requires config/coarse_routes.toml".to_string());
        }
    }
    if crate_dir.join("Cargo.toml").is_file() {
        let hash_file = crate_dir.join(".src_hash");
        match (fs::read_to_string(&hash_file), compute_crate_src_hash(&crate_dir)) {
            (Ok(recorded), Ok(live)) => {
                let rec = recorded.trim();
                if rec != live {
                    errors.push(format!(
                        "tools/agy-gate/.src_hash mismatch: recorded='{rec}' vs live='{live}' (run agy-gate self-sync --update-hash)"
                    ));
                }
            }
            (Err(e), _) => errors.push(format!("missing tools/agy-gate/.src_hash: {e}")),
            (_, Err(e)) => errors.push(format!("failed computing crate src hash: {e}")),
        }
    }

    let mut triage_cfg = TriageConfig::default();
    let local_triage = root.join("config").join("triage_rules.toml");
    let parent_triage = root
        .parent()
        .map(|p| p.join("config").join("triage_rules.toml"));
    let triage_path = if local_triage.is_file() {
        Some(local_triage)
    } else if !superproject {
        parent_triage.filter(|p| p.is_file())
    } else {
        None
    };
    if let Some(ref tp) = triage_path {
        match fs::read_to_string(tp).and_then(|s| {
            toml::from_str::<TriageConfig>(&s)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        }) {
            Ok(c) => triage_cfg = c,
            Err(e) => errors.push(format!("invalid {}: {e}", tp.display())),
        }
    }

    let routes_path = root.join("config").join("coarse_routes.toml");
    if routes_path.is_file() {
        match fs::read_to_string(&routes_path) {
            Ok(s) => match toml::from_str::<CoarseRoutesConfig>(&s) {
                Ok(rcfg) => {
                    let cap = rcfg.max_rules.unwrap_or(12);
                    if rcfg.routes.len() > cap {
                        errors.push(format!(
                            "config/coarse_routes.toml has {} routes (> max {cap})",
                            rcfg.routes.len()
                        ));
                    }
                }
                Err(e) => errors.push(format!("invalid config/coarse_routes.toml: {e}")),
            },
            Err(e) => errors.push(format!("unreadable config/coarse_routes.toml: {e}")),
        }
    }

    let queries_dir = root.join("config").join("queries");
    let mut queries_compiled = 0usize;
    let query_pack = if queries_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&queries_dir) {
            let mut paths: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("scm"))
                .collect();
            paths.sort();
            for qp in paths {
                let src = match fs::read_to_string(&qp) {
                    Ok(s) => s,
                    Err(e) => {
                        errors.push(format!("failed reading query '{}': {e}", qp.display()));
                        continue;
                    }
                };
                let Some(lang) = infer_scm_lang(&qp, &src) else {
                    errors.push(format!(
                        "cannot infer language for query '{}'",
                        qp.display()
                    ));
                    continue;
                };
                match cst::compile_scm_query(lang, &src) {
                    Ok(_) => queries_compiled += 1,
                    Err(e) => errors.push(format!("query '{}' compile error: {e}", qp.display())),
                }
            }
        }
        match cst::QueryPack::load_from_dir(&queries_dir) {
            Ok(pack) => pack,
            Err(e) => {
                errors.push(format!("failed loading QueryPack from '{}': {e}", queries_dir.display()));
                cst::QueryPack::empty()
            }
        }
    } else {
        cst::QueryPack::empty()
    };

    let canaries_dir = root.join("config").join("canaries");
    let mut canaries_checked = 0usize;
    if canaries_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&canaries_dir) {
            let mut paths: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("toml"))
                .collect();
            paths.sort();
            for cp in paths {
                let stem = cp
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_string();
                match verify_canary_file(
                    &cp,
                    &stem,
                    &triage_cfg.thresholds,
                    &triage_cfg.compiler_capability_macros,
                    &query_pack,
                ) {
                    Ok(n) => canaries_checked += n,
                    Err(es) => errors.extend(es),
                }
            }
        }
    }

    // Reject tracked mcp_config.json at root or nested paths.
    if let Ok(o) = clean_git_cmd(&root)
        .args(["ls-files", "--error-unmatch", "mcp_config.json"])
        .output()
    {
        if o.status.success() {
            errors.push("tracked mcp_config.json is forbidden (use mcp_config.example.json)".to_string());
        }
    }

    let mut sub_names = BTreeSet::new();
    let gm_path = root.join(".gitmodules");
    if gm_path.is_file() {
        if let Ok(gm_text) = fs::read_to_string(&gm_path) {
            for k in parse_gitmodules(&gm_text).keys() {
                sub_names.insert(k.clone());
            }
        }
    }

    let banned_pats: Vec<(String, Regex)> = triage_cfg
        .banned_project_tokens
        .iter()
        .filter(|t| !t.trim().is_empty())
        .filter_map(|t| {
            Regex::new(&format!(r"(?i)\b{}\b", regex::escape(t.trim())))
                .ok()
                .map(|r| (t.clone(), r))
        })
        .collect();

    let max_clauses = triage_cfg.thresholds.anti_telegraph_max_clauses;
    for path in superproject_tracked_files(&root, &sub_names) {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let check_lf = LF_REQUIRED_EXTS.contains(&ext.as_str())
            || LF_REQUIRED_NAMES.contains(&name)
            || rel.contains(".githooks/")
            || rel == "bin/agy-gate-run.cmd";
        if check_lf {
            if let Ok(bytes) = fs::read(&path) {
                if bytes.contains(&b'\r') {
                    errors.push(format!("CR/CRLF line ending found in {rel}"));
                }
            }
        }
        let is_text = LF_REQUIRED_EXTS.contains(&ext.as_str())
            || LF_REQUIRED_NAMES.contains(&name)
            || rel.contains(".githooks/");
        if is_text && !is_allowed_path_example(&rel) {
            if let Ok(text) = fs::read_to_string(&path) {
                for (lineno, line) in text.lines().enumerate() {
                    let ln = lineno + 1;
                    if rel == "config/triage_rules.toml"
                        && line.trim_start().starts_with("banned_project_tokens")
                    {
                        continue;
                    }
                    for (tok, pat) in &banned_pats {
                        if pat.is_match(line) {
                            errors.push(format!("banned project token '{tok}' in {rel}:{ln}"));
                        }
                    }
                    for (rid, pat) in abs_path_content_rules() {
                        if let Some(m) = pat.find(line) {
                            let prev_ok = m.start() == 0
                                || !line.as_bytes()[m.start() - 1].is_ascii_alphanumeric();
                            if prev_ok
                                || *rid == "WIN_URL_ABS_PATH"
                                || *rid == "CREDENTIAL_TOKEN"
                            {
                                errors.push(format!("{rid} in {rel}:{ln}: '{}'", m.as_str()));
                            }
                        }
                    }
                }
                if ext == "md" {
                    for (ln, len) in find_long_prose_lines(&text, 360) {
                        errors.push(format!(
                            "markdown prose line >= 360 chars ({len}) in {rel}:{ln}"
                        ));
                    }
                    for (ln, count, preview) in find_anti_telegraph_lines(&text, max_clauses) {
                        errors.push(format!(
                            "anti-telegraph bullet ({count} >= {max_clauses} clauses) in {rel}:{ln}: {preview}"
                        ));
                    }
                }
            }
        }
    }

    if !superproject {
        let rules_dir = root.join("rules");
        if rules_dir.is_dir() {
            if let Ok(entries) = fs::read_dir(&rules_dir) {
                let mut rule_files: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("md"))
                    .collect();
                rule_files.sort();
                for rf in rule_files {
                    let rname = rf.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    if !allow_rules_agents_md {
                        errors.push(format!("domain plugin must not contain rules/{rname}"));
                    } else if rname != "AGENTS.md" {
                        errors.push(format!("only rules/AGENTS.md is allowed, found rules/{rname}"));
                    } else {
                        let sz = rf.metadata().map(|m| m.len() as usize).unwrap_or(0);
                        if sz > rules_max_bytes {
                            errors.push(format!(
                                "rules/AGENTS.md size {sz} bytes exceeds limit {rules_max_bytes}"
                            ));
                        }
                    }
                }
            }
        }

        let skills_dir = root.join("skills");
        if skills_dir.is_dir() {
            if let Ok(entries) = fs::read_dir(&skills_dir) {
                let mut sdirs: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_dir())
                    .collect();
                sdirs.sort();
                for sd in sdirs {
                    let sname = sd.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    let skill_md = sd.join("SKILL.md");
                    if skill_md.is_file() {
                        validate_skill_md(sname, &skill_md, &exempt_boundary, &mut errors);
                    }
                }
            }
        }
    }

    let kb_local = root.join("kb_providers.json");
    if kb_local.is_file() {
        validate_kb_providers_json(&kb_local, "kb_providers.json", &mut errors);
    }
    let kb_sub = root.join("global-skill-router").join("kb_providers.json");
    if kb_sub.is_file() {
        validate_kb_providers_json(&kb_sub, "global-skill-router/kb_providers.json", &mut errors);
    }

    if !superproject && !skip_tests {
        let tests_dir = root.join("tests");
        if dir_has_python_tests(&tests_dir) {
            let py_opt = test_python
                .clone()
                .or_else(|| crate::formal::find_in_path(&["python3", "python", "python.exe"]));
            match py_opt {
                Some(py) => {
                    match Command::new(&py)
                        .args(["-B", "-m", "unittest", "discover", "-s"])
                        .arg(&tests_dir)
                        .arg("-v")
                        .env("PYTHONDONTWRITEBYTECODE", "1")
                        .current_dir(&root)
                        .status()
                    {
                        Ok(st) if st.success() => {}
                        Ok(st) => errors.push(format!(
                            "python unittest failed (exit {:?})",
                            st.code()
                        )),
                        Err(e) => errors.push(format!("failed running python unittest: {e}")),
                    }
                }
                None => errors.push("python executable not found for tests/ unittest discover".to_string()),
            }
        }
    }

    if superproject && !skip_cargo_test {
        let dirty = clean_git_cmd(&root)
            .args(["status", "--porcelain", "--", "tools/agy-gate"])
            .output()
            .map(|o| o.status.success() && !o.stdout.is_empty())
            .unwrap_or(false);
        if dirty {
            match user_home_dir() {
                Ok(home) => {
                    let plat = platform_cache_dir_name();
                    let tdir = home
                        .join(".gemini")
                        .join("cache")
                        .join("agy-gate")
                        .join(format!("build-{plat}"));
                    match Command::new("cargo")
                        .args(["test", "--locked", "--manifest-path"])
                        .arg(crate_dir.join("Cargo.toml"))
                        .env("CARGO_TARGET_DIR", &tdir)
                        .status()
                    {
                        Ok(st) if st.success() => {}
                        Ok(st) => errors.push(format!(
                            "cargo test failed (exit {:?})",
                            st.code()
                        )),
                        Err(e) => errors.push(format!("failed running cargo test: {e}")),
                    }
                }
                Err(e) => errors.push(format!("cannot resolve cache target dir for cargo test: {e}")),
            }
        }
    }

    if errors.is_empty() {
        println!(
            "PLUGIN VERIFY PASSED | queries={queries_compiled} | canaries={canaries_checked} | errors=0"
        );
        0
    } else {
        eprintln!("PLUGIN VERIFY FAILED ({} error(s)):", errors.len());
        for err in &errors {
            eprintln!("  - {err}");
        }
        2
    }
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
    let out = clean_git_cmd(root)
        .args(["ls-files", "--stage", "--", name])
        .output();
    if let Ok(o) = out {
        if o.status.success() {
            let text = String::from_utf8_lossy(&o.stdout);
            let parts: Vec<&str> = text.split_whitespace().collect();
            if parts.len() >= 2 && parts[0] == "160000" {
                return parts[1].to_string();
            }
        }
    }
    String::new()
}

pub fn plugin_sync_with_options(root: &Path, check_only: bool, install_hooks: bool) -> i32 {
    let gm_path = root.join(".gitmodules");
    let gm_text = match fs::read_to_string(&gm_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ERROR: cannot read '{}': {e}", gm_path.display());
            return 2;
        }
    };
    let subs: Vec<(String, String)> = parse_gitmodules(&gm_text)
        .into_iter()
        .map(|(k, v)| {
            let branch = v
                .get("branch")
                .cloned()
                .filter(|b| !b.is_empty())
                .unwrap_or_else(|| "main".to_string());
            (k, branch)
        })
        .collect();

    if install_hooks {
        let mut all_ok = true;
        let targets = std::iter::once((".".to_string(), root.to_path_buf())).chain(
            subs.iter()
                .map(|(name, _)| (name.clone(), root.join(name))),
        );
        for (label, dir) in targets {
            if !dir.is_dir() {
                eprintln!("ERROR: missing repo dir '{label}'");
                all_ok = false;
                continue;
            }
            match clean_git_cmd(&dir)
                .args(["config", "core.hooksPath", ".githooks"])
                .status()
            {
                Ok(st) if st.success() => println!("hooksPath=.githooks set in {label}"),
                Ok(st) => {
                    eprintln!("ERROR: git config failed in {label} (exit {:?})", st.code());
                    all_ok = false;
                }
                Err(e) => {
                    eprintln!("ERROR: failed invoking git in {label}: {e}");
                    all_ok = false;
                }
            }
        }
        return if all_ok { 0 } else { 2 };
    }

    let root_ref = root;
    let statuses: Vec<SubmoduleStatus> = thread::scope(|s| {
        let handles: Vec<_> = subs
            .iter()
            .map(|(name, branch)| {
                let name = name.as_str();
                let branch = branch.as_str();
                s.spawn(move || {
                    let sub_dir = root_ref.join(name);
                    if !sub_dir.is_dir() {
                        return SubmoduleStatus {
                            name: name.to_string(),
                            head: "-".into(),
                            gitlink: "-".into(),
                            clean: false,
                            pushed: false,
                            ok: false,
                            note: "missing dir".into(),
                        };
                    }
                    let head = clean_git_cmd(&sub_dir)
                        .args(["rev-parse", "HEAD"])
                        .output()
                        .ok()
                        .filter(|o| o.status.success())
                        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                        .unwrap_or_default();
                    let link = gitlink_sha(root_ref, name);
                    let clean = clean_git_cmd(&sub_dir)
                        .args(["status", "--porcelain"])
                        .output()
                        .map(|o| o.status.success() && o.stdout.is_empty())
                        .unwrap_or(false);
                    let remote_ref = format!("refs/remotes/origin/{branch}");
                    let pushed = clean_git_cmd(&sub_dir)
                        .args(["merge-base", "--is-ancestor", "HEAD", &remote_ref])
                        .output()
                        .map(|o| o.status.success())
                        .unwrap_or(false);
                    let link_ok = !head.is_empty() && head == link;
                    let mut notes = Vec::new();
                    if !clean {
                        notes.push("dirty");
                    }
                    if !pushed {
                        notes.push("unpushed");
                    }
                    if check_only && !link_ok {
                        notes.push("gitlink!=HEAD");
                    }
                    let ok = clean && pushed && (!check_only || link_ok);
                    SubmoduleStatus {
                        name: name.to_string(),
                        head: head.chars().take(7).collect(),
                        gitlink: link.chars().take(7).collect(),
                        clean,
                        pushed,
                        ok,
                        note: if notes.is_empty() {
                            "ok".into()
                        } else {
                            notes.join(", ")
                        },
                    }
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });

    println!("{:<24} {:<9} {:<9} {:<7} {:<7} Status", "Submodule", "HEAD", "Gitlink", "Clean", "Pushed");
    println!("{}", "-".repeat(76));
    let mut all_ok = true;
    for st in &statuses {
        if !st.ok {
            all_ok = false;
        }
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

    if !all_ok {
        return 2;
    }
    if !check_only && !subs.is_empty() {
        let mut cmd = clean_git_cmd(root);
        cmd.arg("add").arg("--");
        for (name, _) in &subs {
            cmd.arg(name);
        }
        match cmd.status() {
            Ok(st) if st.success() => println!("Staged {} submodule gitlink(s).", subs.len()),
            Ok(st) => {
                eprintln!("ERROR: git add failed (exit {:?})", st.code());
                return st.code().unwrap_or(2);
            }
            Err(e) => {
                eprintln!("ERROR: failed running git add: {e}");
                return 2;
            }
        }
    }
    0
}

pub fn run_plugin_sync_cli(args: &[String]) -> i32 {
    let mut root = PathBuf::from(".");
    let mut check_only = true;
    let mut install_hooks = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => match parse_flag_val(args, &mut i, "--root") {
                Ok(v) => root = PathBuf::from(v),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return 2;
                }
            },
            s if s.starts_with("--root=") => {
                root = PathBuf::from(s.trim_start_matches("--root="));
            }
            "--check" => check_only = true,
            "sync-pointers" => check_only = false,
            "--install-hooks" | "install-hooks" => install_hooks = true,
            other => {
                eprintln!("ERROR: unknown flag for plugin-sync: {other}");
                return 2;
            }
        }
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
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if p.is_dir() {
            if matches!(name, ".git" | "venvs" | ".venv" | "node_modules" | "__pycache__" | "target") {
                continue;
            }
            collect_audit_files(sub_dir, &p, out);
        } else if p.is_file() {
            let rel = p
                .strip_prefix(sub_dir)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if rel.starts_with(".githooks/")
                || rel.contains("/.githooks/")
                || matches!(
                    ext.as_str(),
                    "md" | "py" | "sh" | "toml" | "json" | "rs" | "c" | "h" | "yaml" | "yml"
                )
            {
                out.push(p);
            }
        }
    }
}

fn find_upward_parent_escape(line: &str, file_depth: usize) -> Option<String> {
    static DOTDOT_RE: OnceLock<Regex> = OnceLock::new();
    static FILE_PARENT_RE: OnceLock<Regex> = OnceLock::new();
    static ROOT_PARENT_RE: OnceLock<Regex> = OnceLock::new();
    static PY_REL_IMPORT_RE: OnceLock<Regex> = OnceLock::new();
    let dotdot_re = DOTDOT_RE
        .get_or_init(|| Regex::new(r"(?:(?:\.\./)+)([A-Za-z0-9._/\-]*)").expect("re"));
    let file_parent_re = FILE_PARENT_RE
        .get_or_init(|| Regex::new(r"Path\(__file__\)(?:\.resolve\(\))?((?:\.parent)+)").expect("re"));
    let root_parent_re = ROOT_PARENT_RE
        .get_or_init(|| Regex::new(r"\b(?:REPO_ROOT|PLUGIN_ROOT|ROOT)((?:\.parent)+)").expect("re"));
    let py_rel_re = PY_REL_IMPORT_RE
        .get_or_init(|| Regex::new(r"^\s*from\s+(\.{2,})([A-Za-z0-9_.]*)").expect("re"));

    for m in dotdot_re.find_iter(line) {
        let matched = m.as_str();
        let hops = matched.matches("../").count();
        if matched.contains("../scripts/_plugin_verifier") || hops > file_depth {
            return Some(matched.to_string());
        }
    }
    if let Some(c) = file_parent_re.captures(line) {
        let parents = c[1].matches(".parent").count();
        if parents > file_depth + 1 {
            return Some(c[0].to_string());
        }
    }
    if let Some(c) = root_parent_re.captures(line) {
        if c[1].matches(".parent").count() >= 1 {
            return Some(c[0].to_string());
        }
    }
    if let Some(c) = py_rel_re.captures(line) {
        let dots = c[1].len();
        if dots.saturating_sub(1) > file_depth {
            return Some(c[0].trim().to_string());
        }
    }
    None
}

pub fn audit_submodules(root: &Path) -> Result<CouplingAuditReport, String> {
    let gm_path = root.join(".gitmodules");
    let gm_text = fs::read_to_string(&gm_path)
        .map_err(|e| format!("cannot read '{}': {e}", gm_path.display()))?;
    let sub_names: Vec<String> = parse_gitmodules(&gm_text).into_keys().collect();
    let mut findings_by_submodule: BTreeMap<String, Vec<SubmoduleCouplingFinding>> = BTreeMap::new();
    let mut missing_spi_manifests = Vec::new();
    let mut anti_telegraph_hits = Vec::new();

    let name_pats: Vec<(String, Regex)> = sub_names
        .iter()
        .filter_map(|n| {
            Regex::new(&format!(r"\b{}\b", regex::escape(n)))
                .ok()
                .map(|r| (n.clone(), r))
        })
        .collect();

    // Index all submodules' skills/<skill_name> directories for cross-plugin skill-name coupling checks.
    let mut skill_owners: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for sub in &sub_names {
        let sdir = root.join(sub).join("skills");
        if let Ok(entries) = fs::read_dir(&sdir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.is_dir() && p.join("SKILL.md").is_file() {
                    if let Some(sn) = p.file_name().and_then(|s| s.to_str()) {
                        skill_owners
                            .entry(sn.to_string())
                            .or_default()
                            .insert(sub.clone());
                    }
                }
            }
        }
    }
    let skill_pats: Vec<(String, BTreeSet<String>, Regex)> = skill_owners
        .into_iter()
        .filter(|(sn, _)| !sub_names.contains(sn))
        .filter_map(|(sn, owners)| {
            Regex::new(&format!(r"\b{}\b", regex::escape(&sn)))
                .ok()
                .map(|r| (sn, owners, r))
        })
        .collect();

    for sub in &sub_names {
        let sub_dir = root.join(sub);
        if !sub_dir.is_dir() {
            continue;
        }
        let mut sub_findings = Vec::new();

        // (c) SPI manifest check
        let spi_path = sub_dir.join("agy_plugin.toml");
        if !spi_path.is_file() {
            missing_spi_manifests.push(sub.clone());
        } else if let Ok(s) = fs::read_to_string(&spi_path) {
            if let Ok(manifest) = toml::from_str::<PluginSpiManifest>(&s) {
                if manifest.mcp_domains.len() > 1 {
                    sub_findings.push(SubmoduleCouplingFinding {
                        submodule: sub.clone(),
                        kind: "multi_domain_mcp".into(),
                        target: manifest.mcp_domains.join(","),
                        file: "agy_plugin.toml".into(),
                        line: 1,
                        snippet: format!("mcp_domains={:?}", manifest.mcp_domains),
                    });
                }
            }
        }

        // (d) Deterministic multi_domain_mcp from tracked files only (never gitignored mcp_config.json)
        let mcp_ex = sub_dir.join("mcp_config.example.json");
        if mcp_ex.is_file() {
            if let Ok(s) = fs::read_to_string(&mcp_ex) {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&s) {
                    if let Some(servers) = v.get("mcpServers").and_then(|x| x.as_object()) {
                        if servers.len() > 1 {
                            let names: Vec<String> = servers.keys().cloned().collect();
                            sub_findings.push(SubmoduleCouplingFinding {
                                submodule: sub.clone(),
                                kind: "multi_domain_mcp".into(),
                                target: names.join(","),
                                file: "mcp_config.example.json".into(),
                                line: 1,
                                snippet: format!("{} servers in mcp_config.example.json", servers.len()),
                            });
                        }
                    }
                }
            }
        }
        let kb_p = sub_dir.join("kb_providers.json");
        if kb_p.is_file() {
            if let Ok(s) = fs::read_to_string(&kb_p) {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&s) {
                    let mut plugins: BTreeSet<String> = BTreeSet::new();
                    if let Some(provs) = v.get("providers").and_then(|x| x.as_array()) {
                        for prov in provs {
                            if let Some(srcs) = prov.get("sources").and_then(|x| x.as_array()) {
                                for src in srcs {
                                    let kind = src.get("kind").and_then(|x| x.as_str()).unwrap_or("");
                                    if matches!(kind, "mcp_tool" | "mcp_repo") {
                                        if let Some(p) = src.get("plugin").and_then(|x| x.as_str()) {
                                            plugins.insert(p.to_string());
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if plugins.len() > 1 {
                        let list: Vec<String> = plugins.into_iter().collect();
                        sub_findings.push(SubmoduleCouplingFinding {
                            submodule: sub.clone(),
                            kind: "multi_domain_mcp".into(),
                            target: list.join(","),
                            file: "kb_providers.json".into(),
                            line: 1,
                            snippet: format!("{} MCP plugin domains in kb_providers.json", list.len()),
                        });
                    }
                }
            }
        }
        let rules_agents = sub_dir.join("rules").join("AGENTS.md");
        if rules_agents.is_file() {
            if let Ok(s) = fs::read_to_string(&rules_agents) {
                let mut refs: BTreeSet<String> = BTreeSet::new();
                for (other, pat) in &name_pats {
                    if other != sub && pat.is_match(&s) {
                        refs.insert(other.clone());
                    }
                }
                if refs.len() > 1 {
                    let list: Vec<String> = refs.into_iter().collect();
                    sub_findings.push(SubmoduleCouplingFinding {
                        submodule: sub.clone(),
                        kind: "multi_domain_mcp".into(),
                        target: list.join(","),
                        file: "rules/AGENTS.md".into(),
                        line: 1,
                        snippet: format!("{} plugin domains referenced in rules/AGENTS.md", list.len()),
                    });
                }
            }
        }

        let mut files = Vec::new();
        collect_audit_files(&sub_dir, &sub_dir, &mut files);
        files.sort();
        for f in files {
            let rel = f
                .strip_prefix(&sub_dir)
                .unwrap_or(&f)
                .to_string_lossy()
                .replace('\\', "/");
            let file_depth = rel.matches('/').count();
            let ext = f
                .extension()
                .and_then(|s| s.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            let Ok(text) = fs::read_to_string(&f) else {
                continue;
            };
            for (idx, line) in text.lines().enumerate() {
                let ln = idx + 1;
                let snip: String = line.trim().chars().take(120).collect();
                // (a) cross_plugin_ref (submodule names + sibling skill names)
                for (other, pat) in &name_pats {
                    if other == sub {
                        continue;
                    }
                    if pat.is_match(line) {
                        sub_findings.push(SubmoduleCouplingFinding {
                            submodule: sub.clone(),
                            kind: "cross_plugin_ref".into(),
                            target: other.clone(),
                            file: rel.clone(),
                            line: ln,
                            snippet: snip.clone(),
                        });
                    }
                }
                for (skill_name, owners, pat) in &skill_pats {
                    if owners.contains(sub) {
                        continue;
                    }
                    if pat.is_match(line) {
                        for owner in owners {
                            sub_findings.push(SubmoduleCouplingFinding {
                                submodule: sub.clone(),
                                kind: "cross_plugin_ref".into(),
                                target: format!("{owner}:{skill_name}"),
                                file: rel.clone(),
                                line: ln,
                                snippet: snip.clone(),
                            });
                        }
                    }
                }
                // (b) depth-aware upward_parent_import
                if let Some(matched) = find_upward_parent_escape(line, file_depth) {
                    sub_findings.push(SubmoduleCouplingFinding {
                        submodule: sub.clone(),
                        kind: "upward_parent_import".into(),
                        target: matched,
                        file: rel.clone(),
                        line: ln,
                        snippet: snip,
                    });
                }
            }
            // (e) anti_telegraph
            if ext == "md" {
                for (ln, count, preview) in find_anti_telegraph_lines(&text, 4) {
                    let hit = SubmoduleCouplingFinding {
                        submodule: sub.clone(),
                        kind: "anti_telegraph".into(),
                        target: format!("{count}_clauses"),
                        file: rel.clone(),
                        line: ln,
                        snippet: preview,
                    };
                    anti_telegraph_hits.push(hit.clone());
                    sub_findings.push(hit);
                }
            }
        }
        findings_by_submodule.insert(sub.clone(), sub_findings);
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
        match args[i].as_str() {
            "--root" => match parse_flag_val(args, &mut i, "--root") {
                Ok(v) => root = PathBuf::from(v),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return 2;
                }
            },
            "--json" => json_out = true,
            other => {
                eprintln!("ERROR: unknown flag for plugin-audit: {other}");
                return 2;
            }
        }
        i += 1;
    }

    let report = match audit_submodules(&root) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 2;
        }
    };
    if json_out {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("ERROR: json serialization failed: {e}");
                return 2;
            }
        }
        return 0;
    }

    println!("# Plugin Coupling Audit ({} submodules scanned)", report.submodules_scanned);
    println!();
    println!("| Submodule | cross_plugin_ref | upward_parent_import | multi_domain_mcp | anti_telegraph | SPI |");
    println!("|---|---:|---:|---:|---:|---|");
    for (sub, items) in &report.findings_by_submodule {
        let count = |k: &str| items.iter().filter(|f| f.kind == k).count();
        let spi = if report.missing_spi_manifests.contains(sub) {
            "missing"
        } else {
            "ok"
        };
        println!(
            "| {sub} | {} | {} | {} | {} | {spi} |",
            count("cross_plugin_ref"),
            count("upward_parent_import"),
            count("multi_domain_mcp"),
            count("anti_telegraph"),
        );
    }
    0
}

// ---------- Atomic Locked TSV Decision Logger ----------

pub fn clean_tsv_cell(value: &str) -> String {
    let cleaned = value.replace(['\t', '\r', '\n'], " ");
    let trimmed = cleaned.trim_start();
    if trimmed
        .chars()
        .next()
        .map(|c| FORMULA_PREFIXES.contains(&c))
        .unwrap_or(false)
    {
        format!("'{cleaned}")
    } else {
        cleaned
    }
}

fn utc_iso8601_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    // Howard Hinnant civil-from-days algorithm (UTC).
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
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

struct LockFileGuard(PathBuf);

impl LockFileGuard {
    fn acquire(lock_path: &Path) -> Result<Self, String> {
        let start = Instant::now();
        let timeout = Duration::from_secs(30);
        let stale_after = Duration::from_secs(60);
        let mut backoff_ms = 5u64;
        loop {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(lock_path)
            {
                Ok(mut f) => {
                    let _ = writeln!(f, "{}", std::process::id());
                    return Ok(Self(lock_path.to_path_buf()));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if let Ok(meta) = fs::metadata(lock_path) {
                        if let Ok(mtime) = meta.modified() {
                            if SystemTime::now()
                                .duration_since(mtime)
                                .map(|age| age > stale_after)
                                .unwrap_or(false)
                            {
                                let _ = fs::remove_file(lock_path);
                                continue;
                            }
                        }
                    }
                    if start.elapsed() >= timeout {
                        return Err(format!(
                            "timed out acquiring log lock '{}'",
                            lock_path.display()
                        ));
                    }
                    thread::sleep(Duration::from_millis(backoff_ms));
                    backoff_ms = (backoff_ms + 2).min(20);
                }
                Err(e) => {
                    return Err(format!(
                        "failed creating lock file '{}': {e}",
                        lock_path.display()
                    ));
                }
            }
        }
    }
}

impl Drop for LockFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub fn append_log_row(
    logfile: &Path,
    phase: &str,
    decision: &str,
    why: &str,
    evidence: &str,
    result: &str,
) -> Result<(), String> {
    if let Some(parent) = logfile.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating dir '{}': {e}", parent.display()))?;
        }
    }
    let lock_path = PathBuf::from(format!("{}.lock", logfile.display()));
    let _guard = LockFileGuard::acquire(&lock_path)?;

    let ts = utc_iso8601_now();
    let row = format!(
        "{ts}\t{}\t{}\t{}\t{}\t{}\n",
        clean_tsv_cell(phase),
        clean_tsv_cell(decision),
        clean_tsv_cell(why),
        clean_tsv_cell(evidence),
        clean_tsv_cell(result),
    );
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(logfile)
        .map_err(|e| format!("failed opening '{}': {e}", logfile.display()))?;
    let size = file
        .seek(SeekFrom::End(0))
        .map_err(|e| format!("failed seeking '{}': {e}", logfile.display()))?;
    let mut payload = Vec::new();
    if size == 0 {
        payload.extend_from_slice(HEADER_LINE.as_bytes());
    } else {
        // Ensure prior trailing byte is LF only when file is non-empty (no silent corruption).
        file.seek(SeekFrom::End(-1))
            .map_err(|e| format!("failed seeking tail of '{}': {e}", logfile.display()))?;
        let mut last = [0u8; 1];
        file.read_exact(&mut last)
            .map_err(|e| format!("failed reading tail byte of '{}': {e}", logfile.display()))?;
        if last[0] != b'\n' {
            payload.push(b'\n');
        }
        file.seek(SeekFrom::End(0))
            .map_err(|e| format!("failed seeking end of '{}': {e}", logfile.display()))?;
    }
    payload.extend_from_slice(row.as_bytes());
    file.write_all(&payload)
        .map_err(|e| format!("failed writing '{}': {e}", logfile.display()))?;
    file.sync_data()
        .map_err(|e| format!("failed syncing '{}': {e}", logfile.display()))?;
    Ok(())
}

pub fn run_log_cli(args: &[String]) -> i32 {
    if args.len() != 6 {
        eprintln!("usage: agy-gate log <logfile> <phase> <decision> <why> <evidence> <result>");
        return 1;
    }
    match append_log_row(
        Path::new(&args[0]),
        &args[1],
        &args[2],
        &args[3],
        &args[4],
        &args[5],
    ) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("ERROR: {e}");
            2
        }
    }
}
