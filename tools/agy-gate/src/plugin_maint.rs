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
    bins.sort_by_key(|a| std::cmp::Reverse(a.0));
    let mut kept = 0usize;
    for (_, name, p) in bins {
        if name == keep_exe_name {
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

pub fn run_self_sync_cli(args: &[String]) -> i32 {
    let mut root = PathBuf::from(".");
    let mut update_hash = false;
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
            "--update-hash" => update_hash = true,
            other => {
                eprintln!("ERROR: unknown flag for self-sync: {other}");
                return 2;
            }
        }
        i += 1;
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
    if update_hash {
        let hash_path = crate_dir.join(".src_hash");
        if let Err(e) = fs::write(&hash_path, format!("{hash}\n")) {
            eprintln!("ERROR: failed writing '{}': {e}", hash_path.display());
            return 2;
        }
    }

    let home = match user_home_dir() {
        Ok(h) => h,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 2;
        }
    };
    let plat = platform_cache_dir_name();
    let cache_root = home.join(".gemini").join("cache").join("agy-gate");
    let bin_dir = cache_root.join(plat);
    if let Err(e) = fs::create_dir_all(&bin_dir) {
        eprintln!("ERROR: failed creating '{}': {e}", bin_dir.display());
        return 2;
    }
    let exe_suffix = if cfg!(windows) { ".exe" } else { "" };
    let exe_name = format!("agy-gate-{hash}{exe_suffix}");
    let cached_exe = bin_dir.join(&exe_name);

    if cached_exe.is_file() && cached_exe.metadata().map(|m| m.len() > 0).unwrap_or(false) {
        gc_old_binaries(&bin_dir, &exe_name);
        println!("self-sync: cache hit {} ({hash})", cached_exe.display());
        return 0;
    }

    let target_dir = cache_root.join(format!("build-{plat}"));
    let manifest_path = crate_dir.join("Cargo.toml");
    let status = Command::new("cargo")
        .args([
            "build",
            "--release",
            "--locked",
            "--manifest-path",
        ])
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
        // Handle Windows existing-file rename race gracefully.
        let _ = fs::remove_file(&cached_exe);
        if let Err(e2) = fs::rename(&tmp_dest, &cached_exe) {
            let _ = fs::remove_file(&tmp_dest);
            eprintln!("ERROR: atomic binary install failed: {e} / {e2}");
            return 2;
        }
    }
    gc_old_binaries(&bin_dir, &exe_name);
    println!("self-sync: built & cached {} ({hash})", cached_exe.display());
    0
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
            in_bt = !in_bt;
            out.push(' ');
        } else if in_bt {
            out.push(' ');
        } else {
            out.push(ch);
        }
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

/// Flag markdown bullets containing `>= max_clauses` `;` or ` / ` separators in one sentence.
pub fn find_anti_telegraph_lines(md_text: &str, max_clauses: usize) -> Vec<(usize, usize, String)> {
    let mut hits = Vec::new();
    let mut in_fence = false;
    for (idx, line) in md_text.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || !is_md_bullet(trimmed) {
            continue;
        }
        let cleaned = strip_inline_backticks(trimmed);
        for sent in cleaned.split(". ") {
            let semis = sent.matches(';').count();
            let slashes = sent.matches(" / ").count();
            let total = semis + slashes;
            if total >= max_clauses {
                let preview: String = trimmed.chars().take(120).collect();
                hits.push((idx + 1, total, preview));
                break;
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

fn eval_rich_canary(
    tbl: &toml::map::Map<String, toml::Value>,
    lang: Lang,
    thresholds: &TriageThresholds,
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
        let clauses = cst::parse_shell_clauses(code);
        return Ok(clauses.len() > 1);
    }
    if kind == "diff" || category == "appeasement" {
        let before_raw = tbl.get("before").and_then(|v| v.as_str()).unwrap_or("");
        let after_raw = tbl.get("after").and_then(|v| v.as_str()).unwrap_or("");
        let before_parsed = cst::parse_source(filename, lang, before_raw);
        let after_parsed = cst::parse_source(filename, lang, after_raw);
        let mut deltas =
            crate::graph_rope::detect_appeasements(Some(&before_parsed), &after_parsed, Some(before_raw), after_raw);
        if let (Some(pf), Some(ps)) = (peer_filename, peer_snippet) {
            let plang = Lang::from_path(Path::new(pf)).unwrap_or(lang);
            let peer_parsed = cst::parse_source(pf, plang, ps);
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
            let parsed = cst::parse_source(filename, lang, code);
            let cog = cst::analyze_cognitive(&parsed, thresholds);
            Ok(!cog.high_arity_callables.is_empty())
        }
        "duplicate_scope" => {
            let mut files = vec![cst::parse_source(filename, lang, code)];
            if let (Some(pf), Some(ps)) = (peer_filename, peer_snippet) {
                let plang = Lang::from_path(Path::new(pf)).unwrap_or(lang);
                files.push(cst::parse_source(pf, plang, ps));
            }
            let dups = cst::detect_cg02_duplicates(&files, &[]);
            Ok(!dups.is_empty())
        }
        "error_handling" | "cfg_visibility" => {
            let parsed = cst::parse_source(filename, lang, code);
            let has_cfg = category != "cfg_visibility"
                || parsed
                    .guards
                    .iter()
                    .any(|g| g.raw_text.contains("direct-diagnostics"));
            Ok(has_cfg && (!parsed.error_swallows.is_empty() || !parsed.cg09_panic_hits.is_empty()))
        }
        "atomic_dirty" => {
            let parsed = cst::parse_source(filename, lang, code);
            Ok(!parsed.cg07_dirty_hits.is_empty())
        }
        "guard_isolation" => {
            let parsed = cst::parse_source(filename, lang, code);
            Ok(parsed
                .guards
                .iter()
                .any(|g| !g.is_header_include_guard && !g.is_compiler_capability_only))
        }
        "hil_isolation" => {
            static LOCK_RE: OnceLock<Regex> = OnceLock::new();
            static HW_RE: OnceLock<Regex> = OnceLock::new();
            let lock_re = LOCK_RE.get_or_init(|| {
                Regex::new(r"(?i)\b(?:hil|bench|hw|target)_[a-z0-9_]*lock\b|\bflock\b|\bmsvcrt\.locking\b|\bFileLock\b")
                    .expect("re")
            });
            let hw_re = HW_RE.get_or_init(|| {
                Regex::new(r"(?i)serial\.Serial|openocd|probe-rs|esptool|libusb|WinUSB").expect("re")
            });
            Ok(hw_re.is_match(code) && !lock_re.is_match(code))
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
) -> Result<bool, String> {
    match detector {
        "shell_clauses" => {
            let clauses = cst::parse_shell_clauses(code);
            Ok(clauses.len() > 1)
        }
        "cg01_arity" => {
            let parsed = cst::parse_source(file_hint, lang, code);
            let cog = cst::analyze_cognitive(&parsed, thresholds);
            Ok(!cog.high_arity_callables.is_empty())
        }
        "cg02_dup" => {
            let parts: Vec<&str> = code.split("===FILE===").collect();
            let mut parsed_files = Vec::new();
            for (idx, chunk) in parts.iter().enumerate() {
                let name = format!("canary_{idx}_{file_hint}");
                parsed_files.push(cst::parse_source(&name, lang, chunk));
            }
            let dups = cst::detect_cg02_duplicates(&parsed_files, &[]);
            Ok(!dups.is_empty())
        }
        "cg03_guard" => {
            let parsed = cst::parse_source(file_hint, lang, code);
            Ok(parsed
                .guards
                .iter()
                .any(|g| !g.is_header_include_guard && !g.is_compiler_capability_only))
        }
        "cg07_dirty" => {
            let parsed = cst::parse_source(file_hint, lang, code);
            Ok(!parsed.cg07_dirty_hits.is_empty())
        }
        "cg09_swallow" => {
            let parsed = cst::parse_source(file_hint, lang, code);
            Ok(!parsed.error_swallows.is_empty() || !parsed.cg09_panic_hits.is_empty())
        }
        "cg17_guard" => {
            let parsed = cst::parse_source(file_hint, lang, code);
            Ok(!parsed.cg18_sleep_hits.is_empty()
                || !parsed.cg13_short_timeout_hits.is_empty()
                || !parsed.guards.is_empty())
        }
        "appeasement" => {
            let parsed = cst::parse_source(file_hint, lang, code);
            Ok(!parsed.lint_gags.is_empty() || !parsed.error_swallows.is_empty())
        }
        "hil_lock" => {
            let clauses = cst::parse_shell_clauses(code);
            let hit = clauses.iter().any(|c| {
                let l = c.to_ascii_lowercase();
                l.contains("flash") || l.contains("openocd") || l.contains("probe-rs") || l.contains("esptool")
            });
            Ok(hit)
        }
        other => Err(format!("unknown canary detector '{other}'")),
    }
}

fn verify_canary_file(
    path: &Path,
    default_detector: &str,
    thresholds: &TriageThresholds,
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
        let detector = tbl
            .get("detector")
            .and_then(|v| v.as_str())
            .unwrap_or(file_detector);
        let lang_s = tbl.get("lang").and_then(|v| v.as_str()).unwrap_or("rust");
        let Some(lang) = Lang::from_name(lang_s) else {
            errs.push(format!("{}: case '{id}' unknown lang '{lang_s}'", path.display()));
            continue;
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
        let result = if tbl.contains_key("category") {
            eval_rich_canary(tbl, lang, thresholds)
        } else {
            eval_canary_case(detector, lang, code, &file_hint, thresholds)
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
            match eval_canary_case(detector, lang, benign, &file_hint, thresholds) {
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
        ]
    })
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
    Vec::new()
}

pub fn run_plugin_verify_cli(args: &[String]) -> i32 {
    let mut root = PathBuf::from(".");
    let mut superproject = false;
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
            "--superproject" => superproject = true,
            other => {
                eprintln!("ERROR: unknown flag for plugin-verify: {other}");
                return 2;
            }
        }
        i += 1;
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
    let triage_path = root.join("config").join("triage_rules.toml");
    if triage_path.is_file() {
        match fs::read_to_string(&triage_path).and_then(|s| {
            toml::from_str::<TriageConfig>(&s)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        }) {
            Ok(c) => triage_cfg = c,
            Err(e) => errors.push(format!("invalid config/triage_rules.toml: {e}")),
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
    if queries_dir.is_dir() {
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
    }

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
                match verify_canary_file(&cp, &stem, &triage_cfg.thresholds) {
                    Ok(n) => canaries_checked += n,
                    Err(es) => errors.extend(es),
                }
            }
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
            || rel.contains(".githooks/");
        if check_lf {
            if let Ok(bytes) = fs::read(&path) {
                if bytes.contains(&b'\r') {
                    errors.push(format!("CR/CRLF line ending found in {rel}"));
                }
            }
        }
        let is_text = LF_REQUIRED_EXTS.contains(&ext.as_str()) || LF_REQUIRED_NAMES.contains(&name);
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
                            if prev_ok || *rid == "WIN_URL_ABS_PATH" {
                                errors.push(format!("{rid} in {rel}:{ln}: '{}'", m.as_str()));
                            }
                        }
                    }
                }
                if ext == "md" {
                    for (ln, count, preview) in find_anti_telegraph_lines(&text, max_clauses) {
                        errors.push(format!(
                            "anti-telegraph bullet ({count} >= {max_clauses} clauses) in {rel}:{ln}: {preview}"
                        ));
                    }
                }
            }
        }
    }

    let kb_path = root.join("global-skill-router").join("kb_providers.json");
    if kb_path.is_file() {
        match fs::read_to_string(&kb_path) {
            Ok(s) => {
                if let Err(e) = serde_json::from_str::<serde_json::Value>(&s) {
                    errors.push(format!("invalid global-skill-router/kb_providers.json: {e}"));
                }
            }
            Err(e) => errors.push(format!("unreadable global-skill-router/kb_providers.json: {e}")),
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

pub fn run_plugin_sync_cli(args: &[String]) -> i32 {
    let mut root = PathBuf::from(".");
    let mut check_only = false;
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
            "--check" => check_only = true,
            "sync-pointers" => check_only = false,
            other => {
                eprintln!("ERROR: unknown flag for plugin-sync: {other}");
                return 2;
            }
        }
        i += 1;
    }

    let gm_path = root.join(".gitmodules");
    let gm_text = match fs::read_to_string(&gm_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ERROR: cannot read '{}': {e}", gm_path.display());
            return 2;
        }
    };
    let subs: Vec<String> = parse_gitmodules(&gm_text).into_keys().collect();
    let root_ref = &root;

    let statuses: Vec<SubmoduleStatus> = thread::scope(|s| {
        let handles: Vec<_> = subs
            .iter()
            .map(|name| {
                let name = name.as_str();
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
                    let pushed = clean_git_cmd(&sub_dir)
                        .args(["merge-base", "--is-ancestor", "HEAD", "refs/remotes/origin/main"])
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
        let mut cmd = clean_git_cmd(&root);
        cmd.arg("add").arg("--");
        for name in &subs {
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

// ---------- Plugin Audit (Read-Only Coupling Scanner) ----------

fn collect_audit_files(dir: &Path, out: &mut Vec<PathBuf>) {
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
            collect_audit_files(&p, out);
        } else if p.is_file() {
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if matches!(ext.as_str(), "md" | "py" | "sh" | "toml" | "json" | "rs" | "c" | "h") {
                out.push(p);
            }
        }
    }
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
    static UPWARD_RE: OnceLock<Regex> = OnceLock::new();
    let upward_re = UPWARD_RE.get_or_init(|| {
        Regex::new(r#"(?:\.\./[A-Za-z0-9._-]+|from\s+\.\.[A-Za-z0-9_.]*|parent\.parent)"#).expect("re")
    });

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

        // (d) MCP server multi-entry check
        for cfg_name in ["mcp_config.example.json", "mcp_config.json"] {
            let mcp_p = sub_dir.join(cfg_name);
            if !mcp_p.is_file() {
                continue;
            }
            if let Ok(s) = fs::read_to_string(&mcp_p) {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&s) {
                    if let Some(servers) = v.get("mcpServers").and_then(|x| x.as_object()) {
                        if servers.len() > 1 {
                            let names: Vec<String> = servers.keys().cloned().collect();
                            sub_findings.push(SubmoduleCouplingFinding {
                                submodule: sub.clone(),
                                kind: "multi_domain_mcp".into(),
                                target: names.join(","),
                                file: cfg_name.into(),
                                line: 1,
                                snippet: format!("{} servers in {cfg_name}", servers.len()),
                            });
                        }
                    }
                }
            }
        }

        let mut files = Vec::new();
        collect_audit_files(&sub_dir, &mut files);
        files.sort();
        for f in files {
            let rel = f
                .strip_prefix(&sub_dir)
                .unwrap_or(&f)
                .to_string_lossy()
                .replace('\\', "/");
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
                // (a) cross_plugin_ref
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
                // (b) upward_parent_import
                if let Some(m) = upward_re.find(line) {
                    let matched = m.as_str();
                    let is_safe_same_plugin = matched == "../README.md"
                        || matched == "../references"
                        || matched == "../scripts";
                    if !is_safe_same_plugin {
                        sub_findings.push(SubmoduleCouplingFinding {
                            submodule: sub.clone(),
                            kind: "upward_parent_import".into(),
                            target: matched.to_string(),
                            file: rel.clone(),
                            line: ln,
                            snippet: snip,
                        });
                    }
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
