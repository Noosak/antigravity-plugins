use crate::cst;
use crate::formal::{find_in_path, win_to_wsl_path};
use crate::plugin_maint::parse_flag_val as parse_flag_value;
use crate::types::{ArchGatesConfig, ArchLayerSpec, Lang, Z3ContractsConfig};
use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize)]
pub struct DagViolation {
    pub rule: String,
    pub from: String,
    pub to: String,
    pub file: String,
    pub line: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DagReport {
    pub repo: String,
    pub config: String,
    pub files_scanned: usize,
    pub edges_checked: usize,
    pub violations: Vec<DagViolation>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Z3AnchorResult {
    pub symbol: String,
    pub file: String,
    pub expected: i128,
    pub actual: Option<i128>,
    pub line: Option<usize>,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Z3ProofResult {
    pub name: String,
    pub smt2_file: String,
    pub ok: bool,
    pub verdict: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Z3Report {
    pub repo: String,
    pub config: String,
    pub anchors: Vec<Z3AnchorResult>,
    pub proofs: Vec<Z3ProofResult>,
    pub legacy_runners: Vec<(String, bool, String)>,
    pub warnings: Vec<String>,
}

struct CompiledLayer<'a> {
    spec: &'a ArchLayerSpec,
    matchers: Vec<(String, globset::GlobMatcher)>,
    forbid_includes: GlobSet,
}

struct CargoCrateInfo {
    dir: String,
    entry: String,
}

struct EdgeRef<'a> {
    rel: &'a str,
    line: usize,
    raw_target: &'a str,
    resolved: Option<&'a str>,
}

enum Z3Engine {
    Native(PathBuf),
    Wsl(String),
}

type LayerAssign<'a> = (&'a CompiledLayer<'a>, &'a str);
type DiscoveredCrates = (
    Vec<(String, PathBuf)>,
    BTreeMap<String, CargoCrateInfo>,
    BTreeMap<String, CargoCrateInfo>,
    BTreeMap<String, PathBuf>,
);

fn build_globset(patterns: &[String]) -> Result<GlobSet, String> {
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        let norm = p.replace('\\', "/");
        let g = Glob::new(&norm).map_err(|e| format!("invalid glob '{p}': {e}"))?;
        b.add(g);
    }
    b.build().map_err(|e| format!("globset build failed: {e}"))
}

fn compile_layers(specs: &[ArchLayerSpec]) -> Result<Vec<CompiledLayer<'_>>, String> {
    let mut compiled = Vec::with_capacity(specs.len());
    for spec in specs {
        let mut matchers = Vec::with_capacity(spec.globs.len());
        for g in &spec.globs {
            let norm = g.replace('\\', "/");
            let glob = Glob::new(&norm).map_err(|e| format!("layer '{}' glob '{g}': {e}", spec.name))?;
            matchers.push((norm, glob.compile_matcher()));
        }
        let forbid_includes = build_globset(&spec.forbid_includes)
            .map_err(|e| format!("layer '{}' forbid_includes: {e}", spec.name))?;
        compiled.push(CompiledLayer { spec, matchers, forbid_includes });
    }
    Ok(compiled)
}

fn glob_specificity(pattern: &str) -> (usize, usize, isize) {
    let norm = pattern.replace('\\', "/");
    let mut literals = 0usize;
    let mut wildcards = 0isize;
    for ch in norm.chars() {
        match ch {
            '*' | '?' | '[' | ']' | '{' | '}' => wildcards += 1,
            _ => literals += 1,
        }
    }
    let segments = norm.split('/').filter(|s| !s.is_empty()).count();
    (literals, segments, -wildcards)
}

fn literal_dir_prefix(pattern: &str) -> String {
    let norm = pattern.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in norm.split('/') {
        if seg.contains(['*', '?', '[', '{']) {
            break;
        }
        if !seg.is_empty() {
            parts.push(seg);
        }
    }
    parts.join("/")
}

fn peer_id_for_file(rel_path: &str, matched_glob: &str) -> String {
    let prefix = literal_dir_prefix(matched_glob);
    let tail = if prefix.is_empty() {
        rel_path
    } else {
        rel_path.strip_prefix(&format!("{prefix}/")).unwrap_or(rel_path)
    };
    let first = tail.split('/').next().unwrap_or(tail);
    if tail == first {
        if let Some((stem, _ext)) = first.rsplit_once('.') {
            return stem.to_string();
        }
    }
    first.to_string()
}

fn best_layer_in<'a>(
    rel_path: &str,
    layer: &'a CompiledLayer<'a>,
) -> Option<((usize, usize, isize), LayerAssign<'a>)> {
    let mut best: Option<((usize, usize, isize), LayerAssign<'a>)> = None;
    for (pat, matcher) in &layer.matchers {
        if !matcher.is_match(rel_path) {
            continue;
        }
        let score = glob_specificity(pat);
        if best.map(|(b, _)| score > b).unwrap_or(true) {
            best = Some((score, (layer, pat.as_str())));
        }
    }
    best
}

fn assign_layer<'a>(rel_path: &str, layers: &'a [CompiledLayer<'a>]) -> Option<LayerAssign<'a>> {
    let mut best: Option<((usize, usize, isize), LayerAssign<'a>)> = None;
    for layer in layers {
        let Some((score, assign)) = best_layer_in(rel_path, layer) else {
            continue;
        };
        if best.map(|(b, _)| score > b).unwrap_or(true) {
            best = Some((score, assign));
        }
    }
    best.map(|(_, assign)| assign)
}

fn find_forbidden_ident_hits(
    identifiers: &[(usize, String)],
    forbidden: &[String],
) -> Vec<(usize, String)> {
    if forbidden.is_empty() {
        return Vec::new();
    }
    let blocked: BTreeSet<&str> = forbidden
        .iter()
        .map(|s| s.as_str())
        .filter(|s| !s.is_empty())
        .collect();
    if blocked.is_empty() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    let mut seen = BTreeSet::new();
    for (line, ident) in identifiers {
        if blocked.contains(ident.as_str()) && seen.insert((*line, ident.as_str())) {
            hits.push((*line, ident.clone()));
        }
    }
    hits
}

fn normalize_rel(path: &str) -> String {
    let mut segs: Vec<&str> = Vec::new();
    let normalized = path.replace('\\', "/");
    for part in normalized.split('/') {
        match part {
            "" | "." => {}
            ".." => { segs.pop(); }
            other => segs.push(other),
        }
    }
    segs.join("/")
}

fn strip_win_extended_prefix(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    s.strip_prefix("//?/").unwrap_or(&s).to_string()
}

fn detect_crate_entry(rel: &str, dir: &str, abs: &Path) -> String {
    let parent = abs.parent();
    if parent.map(|d| d.join("src/lib.rs").is_file()).unwrap_or(false) {
        return if dir.is_empty() { "src/lib.rs".to_string() } else { format!("{dir}/src/lib.rs") };
    }
    if parent.map(|d| d.join("src/main.rs").is_file()).unwrap_or(false) {
        return if dir.is_empty() { "src/main.rs".to_string() } else { format!("{dir}/src/main.rs") };
    }
    rel.to_string()
}

fn collect_workspace_deps(val: &toml::Value, root_abs: &Path, ws_deps: &mut BTreeMap<String, PathBuf>) {
    let Some(wdeps) = val
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(|d| d.as_table())
    else {
        return;
    };
    for (dk, dv) in wdeps {
        let Some(p_str) = dv.get("path").and_then(|x| x.as_str()) else {
            continue;
        };
        let cand = root_abs.join(p_str);
        ws_deps.insert(dk.clone(), fs::canonicalize(&cand).unwrap_or(cand));
    }
}

fn record_cargo_manifest(
    repo: &Path,
    rel: &str,
    abs: &Path,
    by_name: &mut BTreeMap<String, CargoCrateInfo>,
    by_dir: &mut BTreeMap<String, CargoCrateInfo>,
    ws_deps: &mut BTreeMap<String, PathBuf>,
) {
    let Ok(raw) = fs::read_to_string(abs) else {
        return;
    };
    let Ok(val) = toml::from_str::<toml::Value>(&raw) else {
        return;
    };
    let dir = rel.rsplit_once('/').map(|(d, _)| d.to_string()).unwrap_or_default();
    let entry = detect_crate_entry(rel, &dir, abs);
    by_dir.insert(dir.clone(), CargoCrateInfo { dir: dir.clone(), entry: entry.clone() });
    if let Some(pkg) = val.get("package").and_then(|p| p.get("name")).and_then(|n| n.as_str()) {
        let norm = pkg.replace('-', "_");
        by_name.insert(norm, CargoCrateInfo { dir: dir.clone(), entry: entry.clone() });
        by_name.insert(pkg.to_string(), CargoCrateInfo { dir: dir.clone(), entry });
    }
    if dir.is_empty() {
        collect_workspace_deps(&val, abs.parent().unwrap_or(repo), ws_deps);
    }
}

fn is_skipped_walk_dir(ent: &ignore::DirEntry) -> bool {
    let name = ent.file_name().to_string_lossy();
    !matches!(name.as_ref(), ".git" | "target" | "node_modules" | "venvs" | ".venv")
}

fn discover_cargo_crates(repo: &Path) -> DiscoveredCrates {
    let mut manifests = Vec::new();
    let mut builder = WalkBuilder::new(repo);
    builder.filter_entry(is_skipped_walk_dir);
    for entry in builder.build().flatten() {
        let is_cargo = entry.file_type().map(|ft| ft.is_file()).unwrap_or(false)
            && entry.file_name() == "Cargo.toml";
        if !is_cargo {
            continue;
        }
        let p = entry.path().to_path_buf();
        if let Ok(rel) = p.strip_prefix(repo) {
            manifests.push((normalize_rel(&rel.to_string_lossy()), p));
        }
    }
    manifests.sort_by(|a, b| a.0.cmp(&b.0));

    let mut by_name = BTreeMap::new();
    let mut by_dir = BTreeMap::new();
    let mut ws_deps = BTreeMap::new();
    for (rel, abs) in &manifests {
        record_cargo_manifest(repo, rel, abs, &mut by_name, &mut by_dir, &mut ws_deps);
    }
    (manifests, by_name, by_dir, ws_deps)
}

fn find_caller_crate_dir<'a>(caller_rel: &str, sorted_dirs: &'a [String]) -> Option<&'a str> {
    sorted_dirs
        .iter()
        .find(|d| d.is_empty() || caller_rel.starts_with(&format!("{d}/")))
        .map(|s| s.as_str())
}

fn find_toml_dep_line(raw: &str, section: &str, dep_key: &str) -> usize {
    let mut in_section = false;
    let sec_hdr = format!("[{section}]");
    let sub_hdr = format!("[{section}.{dep_key}]");
    for (idx, line) in raw.lines().enumerate() {
        let t = line.trim();
        if t.starts_with('[') {
            if t == sub_hdr {
                return idx + 1;
            }
            in_section = t == sec_hdr;
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some((k, _)) = t.split_once('=') {
            if k.trim().trim_matches('"') == dep_key {
                return idx + 1;
            }
        }
    }
    1
}

/// Recursively expand Rust `use` paths including braced trees like `crate::{a::{b, c}, d as e}`.
pub fn expand_rust_use_targets(raw_target: &str) -> Vec<String> {
    let cleaned = raw_target.trim().trim_end_matches(';').trim();
    let stripped = cleaned
        .trim_start_matches("pub(crate) ")
        .trim_start_matches("pub(super) ")
        .trim_start_matches("pub ")
        .trim_start_matches("use ")
        .trim_start_matches("mod ")
        .trim();
    if stripped.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    expand_use_tree(stripped, "", &mut out);
    out
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in s.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if start <= s.len() {
        parts.push(&s[start..]);
    }
    parts
}

fn strip_use_alias(item: &str) -> &str {
    let t = item.trim();
    t.split_once(" as ").map(|(lhs, _)| lhs.trim()).unwrap_or(t)
}

fn join_use_prefix(prefix: &str, head: &str) -> String {
    if prefix.is_empty() {
        head.to_string()
    } else if head.is_empty() {
        prefix.to_string()
    } else {
        format!("{prefix}::{head}")
    }
}

fn expand_use_tree(node: &str, prefix: &str, out: &mut Vec<String>) {
    let t = node.trim();
    if t.is_empty() {
        return;
    }
    if let (Some(open), Some(close)) = (t.find('{'), t.rfind('}')) {
        if close > open {
            let head = t[..open].trim().trim_end_matches("::").trim();
            let new_prefix = join_use_prefix(prefix, head);
            for item in split_top_level_commas(&t[open + 1..close]) {
                expand_use_tree(item, &new_prefix, out);
            }
            return;
        }
    }
    let no_alias = strip_use_alias(t).trim_end_matches("::*").trim_end_matches("::").trim();
    let full = if no_alias.is_empty() || no_alias == "*" || no_alias == "self" {
        prefix.to_string()
    } else {
        join_use_prefix(prefix, no_alias)
    };
    if !full.is_empty() {
        out.push(full);
    }
}

struct RustCallerCtx<'a> {
    caller_dir: &'a str,
    caller_is_mod: bool,
    caller_stem: &'a str,
    crate_src_prefix: String,
}

fn push_rs_pair(cands: &mut Vec<String>, base_no_ext: &str) {
    cands.push(normalize_rel(&format!("{base_no_ext}.rs")));
    cands.push(normalize_rel(&format!("{base_no_ext}/mod.rs")));
}

fn rust_self_base(ctx: &RustCallerCtx<'_>) -> String {
    if ctx.caller_is_mod || ctx.caller_stem.is_empty() {
        ctx.caller_dir.to_string()
    } else if ctx.caller_dir.is_empty() {
        ctx.caller_stem.to_string()
    } else {
        format!("{}/{}", ctx.caller_dir, ctx.caller_stem)
    }
}

fn resolve_rust_crate_path(rest: &str, ctx: &RustCallerCtx<'_>, cands: &mut Vec<String>) {
    let path = rest.replace("::", "/");
    push_rs_pair(cands, &format!("{}/{path}", ctx.crate_src_prefix));
    if ctx.crate_src_prefix != "src" {
        push_rs_pair(cands, &format!("src/{path}"));
    }
    push_rs_pair(cands, &path);
    let Some((parent, _)) = path.rsplit_once('/') else {
        return;
    };
    push_rs_pair(cands, &format!("{}/{parent}", ctx.crate_src_prefix));
    if ctx.crate_src_prefix != "src" {
        push_rs_pair(cands, &format!("src/{parent}"));
    }
    push_rs_pair(cands, parent);
}

fn resolve_rust_super_path(rest: &str, ctx: &RustCallerCtx<'_>, cands: &mut Vec<String>) {
    let base_dir = if ctx.caller_is_mod {
        ctx.caller_dir.rsplit_once('/').map(|(d, _)| d).unwrap_or("")
    } else {
        ctx.caller_dir
    };
    let prefix = if base_dir.is_empty() { String::new() } else { format!("{base_dir}/") };
    let path = rest.replace("::", "/");
    push_rs_pair(cands, &format!("{prefix}{path}"));
    if let Some((parent, _)) = path.rsplit_once('/') {
        push_rs_pair(cands, &format!("{prefix}{parent}"));
    }
}

fn resolve_rust_external(
    first_seg: &str,
    rest: &str,
    known_files: &BTreeSet<String>,
    crate_by_name: &BTreeMap<String, CargoCrateInfo>,
) -> Option<String> {
    let info = crate_by_name.get(&first_seg.replace('-', "_"))?;
    let path = rest.replace("::", "/");
    let src_root = if info.dir.is_empty() { "src".to_string() } else { format!("{}/src", info.dir) };
    let mut cands = Vec::new();
    push_rs_pair(&mut cands, &format!("{src_root}/{path}"));
    if let Some((parent, _)) = path.rsplit_once('/') {
        push_rs_pair(&mut cands, &format!("{src_root}/{parent}"));
    }
    cands
        .into_iter()
        .find(|c| known_files.contains(c))
        .or_else(|| Some(info.entry.clone()))
}

fn resolve_rust_bare(trimmed: &str, ctx: &RustCallerCtx<'_>, cands: &mut Vec<String>) {
    let base = rust_self_base(ctx);
    if !base.is_empty() {
        push_rs_pair(cands, &format!("{base}/{trimmed}"));
    }
    if !ctx.caller_dir.is_empty() {
        push_rs_pair(cands, &format!("{}/{trimmed}", ctx.caller_dir));
    }
    push_rs_pair(cands, &format!("{}/{trimmed}", ctx.crate_src_prefix));
    push_rs_pair(cands, &format!("src/{trimmed}"));
}

fn resolve_rust_import(
    caller_rel: &str,
    cleaned: &str,
    known_files: &BTreeSet<String>,
    caller_crate_dir: Option<&str>,
    crate_by_name: &BTreeMap<String, CargoCrateInfo>,
    is_use_like: bool,
) -> Option<String> {
    let caller_dir = caller_rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    let caller_is_mod = ["mod.rs", "lib.rs", "main.rs"]
        .iter()
        .any(|m| caller_rel == *m || caller_rel.ends_with(&format!("/{m}")));
    let caller_stem = caller_rel
        .rsplit_once('/')
        .map(|(_, f)| f)
        .unwrap_or(caller_rel)
        .strip_suffix(".rs")
        .unwrap_or("");
    let crate_src_prefix = match caller_crate_dir {
        Some(d) if !d.is_empty() => format!("{d}/src"),
        _ => "src".to_string(),
    };
    let ctx = RustCallerCtx { caller_dir, caller_is_mod, caller_stem, crate_src_prefix };
    let trimmed = cleaned
        .trim_start_matches("pub ")
        .trim_start_matches("use ")
        .trim_start_matches("mod ")
        .trim_end_matches("::*")
        .trim_end_matches("::");
    let mut cands = Vec::new();
    if let Some(rest) = trimmed.strip_prefix("crate::") {
        resolve_rust_crate_path(rest, &ctx, &mut cands);
    } else if let Some(rest) = trimmed.strip_prefix("super::") {
        resolve_rust_super_path(rest, &ctx, &mut cands);
    } else if let Some(rest) = trimmed.strip_prefix("self::") {
        let base = rust_self_base(&ctx);
        let prefix = if base.is_empty() { String::new() } else { format!("{base}/") };
        push_rs_pair(&mut cands, &format!("{prefix}{}", rest.replace("::", "/")));
    } else if let Some((first_seg, rest)) = trimmed.split_once("::") {
        if let Some(found) = resolve_rust_external(first_seg, rest, known_files, crate_by_name) {
            return Some(found);
        }
    } else if is_use_like {
        if let Some(info) = crate_by_name.get(&trimmed.replace('-', "_")) {
            return Some(info.entry.clone());
        }
    } else if !trimmed.contains("::") {
        resolve_rust_bare(trimmed, &ctx, &mut cands);
    }
    cands.into_iter().find(|c| known_files.contains(c))
}

fn resolve_c_import(caller_dir: &str, cleaned: &str, known_files: &BTreeSet<String>) -> Option<String> {
    let mut cands = Vec::new();
    if !caller_dir.is_empty() {
        cands.push(normalize_rel(&format!("{caller_dir}/{cleaned}")));
    }
    cands.push(normalize_rel(cleaned));
    if let Some(hit) = cands.into_iter().find(|c| known_files.contains(c)) {
        return Some(hit);
    }
    let suffix = format!("/{cleaned}");
    known_files
        .iter()
        .find(|f| f.as_str() == cleaned || f.ends_with(&suffix))
        .cloned()
}

fn resolve_py_import(caller_dir: &str, cleaned: &str, known_files: &BTreeSet<String>) -> Option<String> {
    let path = cleaned.trim_start_matches('.').replace('.', "/");
    let mut cands = Vec::new();
    if !caller_dir.is_empty() && cleaned.starts_with('.') {
        cands.push(normalize_rel(&format!("{caller_dir}/{path}.py")));
        cands.push(normalize_rel(&format!("{caller_dir}/{path}/__init__.py")));
    }
    cands.push(format!("{path}.py"));
    cands.push(format!("{path}/__init__.py"));
    if let Some((parent, _)) = path.rsplit_once('/') {
        cands.push(format!("{parent}.py"));
        cands.push(format!("{parent}/__init__.py"));
    }
    cands.into_iter().find(|c| known_files.contains(c))
}

fn resolve_import_target_in_workspace(
    caller_rel: &str,
    lang: Lang,
    raw_target: &str,
    known_files: &BTreeSet<String>,
    caller_crate_dir: Option<&str>,
    crate_by_name: &BTreeMap<String, CargoCrateInfo>,
    is_use_like: bool,
) -> Option<String> {
    let cleaned = raw_target
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '<' | '>' | ';'))
        .replace('\\', "/");
    if cleaned.is_empty() {
        return None;
    }
    let caller_dir = caller_rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    match lang {
        Lang::C | Lang::Cpp => resolve_c_import(caller_dir, &cleaned, known_files),
        Lang::Rust => resolve_rust_import(caller_rel, &cleaned, known_files, caller_crate_dir, crate_by_name, is_use_like),
        Lang::Python => resolve_py_import(caller_dir, &cleaned, known_files),
        Lang::Bash => {
            let mut cands = Vec::new();
            if !caller_dir.is_empty() {
                cands.push(normalize_rel(&format!("{caller_dir}/{cleaned}")));
            }
            cands.push(normalize_rel(&cleaned));
            cands.into_iter().find(|c| known_files.contains(c))
        }
        Lang::Text => None,
    }
}

pub fn resolve_local_import_path(
    repo_top: &Path,
    source_rel: &str,
    lang: Lang,
    target: &str,
) -> Option<String> {
    let cleaned = target
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '<' | '>' | ';'))
        .replace('\\', "/");
    if cleaned.is_empty() {
        return None;
    }
    let caller_dir = source_rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    let cands: Vec<String> = match lang {
        Lang::C | Lang::Cpp | Lang::Bash => {
            let mut v = Vec::new();
            if !caller_dir.is_empty() {
                v.push(normalize_rel(&format!("{caller_dir}/{cleaned}")));
            }
            v.push(normalize_rel(&cleaned));
            v
        }
        Lang::Python => {
            let rel = cleaned.replace('.', "/");
            vec![
                normalize_rel(&format!("{caller_dir}/{rel}.py")),
                normalize_rel(&format!("{caller_dir}/{rel}/__init__.py")),
                normalize_rel(&format!("{rel}.py")),
            ]
        }
        Lang::Rust => {
            let norm_src = normalize_rel(source_rel);
            let mut v = Vec::new();
            if let Some(rest) = cleaned.strip_prefix("super::") {
                let stem = rest.replace("::", "/");
                if let Some(parent) = Path::new(caller_dir).parent().map(|p| normalize_rel(&p.to_string_lossy())) {
                    v.push(normalize_rel(&format!("{parent}/{stem}.rs")));
                    v.push(normalize_rel(&format!("{parent}/{stem}/mod.rs")));
                }
            } else {
                let stem = cleaned.trim_start_matches("crate::").trim_start_matches("self::").replace("::", "/");
                v.push(normalize_rel(&format!("{caller_dir}/{stem}.rs")));
                v.push(normalize_rel(&format!("{caller_dir}/{stem}/mod.rs")));
                if let Some((root, _)) = norm_src.split_once("/src/") {
                    v.push(normalize_rel(&format!("{root}/src/{stem}.rs")));
                    v.push(normalize_rel(&format!("{root}/src/{stem}/mod.rs")));
                } else if norm_src.starts_with("src/") {
                    v.push(normalize_rel(&format!("src/{stem}.rs")));
                    v.push(normalize_rel(&format!("src/{stem}/mod.rs")));
                }
            }
            v
        }
        Lang::Text => return None,
    };
    cands.into_iter().find(|c| !c.is_empty() && repo_top.join(c).is_file())
}

fn canonicalize_cycle(cycle: &[String]) -> String {
    if cycle.is_empty() {
        return String::new();
    }
    let mut best = cycle.join("->");
    for start in 1..cycle.len() {
        let mut rotated = Vec::with_capacity(cycle.len());
        rotated.extend_from_slice(&cycle[start..]);
        rotated.extend_from_slice(&cycle[..start]);
        let key = rotated.join("->");
        if key < best {
            best = key;
        }
    }
    best
}

fn record_back_edge_cycle(
    path: &[String],
    nxt: &str,
    seen_canon: &mut BTreeSet<String>,
    cycles: &mut Vec<Vec<String>>,
) {
    let Some(pos) = path.iter().position(|p| p == nxt) else {
        return;
    };
    let raw_cycle = path[pos..].to_vec();
    if seen_canon.insert(canonicalize_cycle(&raw_cycle)) {
        let mut closed = raw_cycle;
        closed.push(nxt.to_string());
        cycles.push(closed);
    }
}

fn dfs_from_node(
    start: &str,
    edges: &BTreeMap<String, BTreeSet<String>>,
    color: &mut BTreeMap<String, u8>,
    seen_canon: &mut BTreeSet<String>,
    cycles: &mut Vec<Vec<String>>,
) {
    let neighbors_of = |n: &str| -> Vec<String> {
        edges.get(n).map(|s| s.iter().cloned().collect()).unwrap_or_default()
    };
    let mut path = vec![start.to_string()];
    let mut stack = vec![(start.to_string(), neighbors_of(start), 0usize)];
    color.insert(start.to_string(), 1);
    while let Some((node, neighbors, idx)) = stack.last_mut() {
        if *idx >= neighbors.len() {
            color.insert(node.clone(), 2);
            stack.pop();
            path.pop();
            continue;
        }
        let nxt = neighbors[*idx].clone();
        *idx += 1;
        match color.get(&nxt).copied().unwrap_or(0) {
            0 => {
                color.insert(nxt.clone(), 1);
                path.push(nxt.clone());
                let sub = neighbors_of(&nxt);
                stack.push((nxt, sub, 0));
            }
            1 => record_back_edge_cycle(&path, &nxt, seen_canon, cycles),
            _ => {}
        }
    }
}

/// 3-color iterative DFS cycle detection returning deterministically sorted unique cycles.
pub fn find_cycles(edges: &BTreeMap<String, BTreeSet<String>>) -> Vec<Vec<String>> {
    let mut nodes: BTreeSet<String> = edges.keys().cloned().collect();
    for targets in edges.values() {
        nodes.extend(targets.iter().cloned());
    }
    let mut color: BTreeMap<String, u8> = nodes.iter().map(|n| (n.clone(), 0)).collect();
    let mut cycles = Vec::new();
    let mut seen_canon = BTreeSet::new();
    for start in &nodes {
        if color.get(start).copied().unwrap_or(0) == 0 {
            dfs_from_node(start, edges, &mut color, &mut seen_canon, &mut cycles);
        }
    }
    cycles
}

fn check_layer_edge(
    edge: &EdgeRef<'_>,
    caller: LayerAssign<'_>,
    callee: LayerAssign<'_>,
    violations: &mut Vec<DagViolation>,
) {
    let (caller_layer, caller_pat) = caller;
    let (callee_layer, callee_pat) = callee;
    let target_rel = edge.resolved.unwrap_or("");
    if caller_layer.spec.name != callee_layer.spec.name {
        if caller_layer.spec.rank < callee_layer.spec.rank {
            violations.push(DagViolation {
                rule: "layer_rank".to_string(),
                from: caller_layer.spec.name.clone(),
                to: callee_layer.spec.name.clone(),
                file: format!("{}:{}", edge.rel, edge.line),
                line: edge.line,
                detail: format!(
                    "rank({})={} < rank({})={} importing '{}'",
                    caller_layer.spec.name,
                    caller_layer.spec.rank,
                    callee_layer.spec.name,
                    callee_layer.spec.rank,
                    target_rel
                ),
            });
        }
        return;
    }
    if !caller_layer.spec.peer_isolation {
        return;
    }
    let p_from = peer_id_for_file(edge.rel, caller_pat);
    let p_to = peer_id_for_file(target_rel, callee_pat);
    if p_from != p_to {
        violations.push(DagViolation {
            rule: "peer_isolation".to_string(),
            from: p_from,
            to: p_to,
            file: format!("{}:{}", edge.rel, edge.line),
            line: edge.line,
            detail: format!(
                "peer_isolation violated inside layer '{}': '{}' -> '{}'",
                caller_layer.spec.name, edge.rel, target_rel
            ),
        });
    }
}

fn record_edge(
    edge: EdgeRef<'_>,
    caller_assign: Option<LayerAssign<'_>>,
    assignments: &BTreeMap<String, LayerAssign<'_>>,
    graph: &mut BTreeMap<String, BTreeSet<String>>,
    violations: &mut Vec<DagViolation>,
) {
    if let Some(target_rel) = edge.resolved {
        if target_rel != edge.rel {
            graph.entry(edge.rel.to_string()).or_default().insert(target_rel.to_string());
        }
    }
    let Some(caller) = caller_assign else {
        return;
    };
    let norm_raw = edge.raw_target.replace('\\', "/").replace("::", "/");
    let forbid_raw = caller.0.forbid_includes.is_match(edge.raw_target)
        || caller.0.forbid_includes.is_match(&norm_raw);
    let forbid_res = edge
        .resolved
        .map(|r| caller.0.forbid_includes.is_match(r))
        .unwrap_or(false);
    if forbid_raw || forbid_res {
        violations.push(DagViolation {
            rule: "forbid_include".to_string(),
            from: caller.0.spec.name.clone(),
            to: edge.resolved.unwrap_or(edge.raw_target).to_string(),
            file: format!("{}:{}", edge.rel, edge.line),
            line: edge.line,
            detail: format!("layer '{}' forbids import '{}'", caller.0.spec.name, edge.raw_target),
        });
    }
    let Some(target_rel) = edge.resolved.filter(|&r| r != edge.rel) else {
        return;
    };
    if let Some(callee) = assignments.get(target_rel).copied() {
        check_layer_edge(&edge, caller, callee, violations);
    }
}

fn collect_source_files(repo: &Path, extra_langs: &[crate::types::DeclarativeLangSpec]) -> Vec<(String, PathBuf, Lang)> {
    let mut files = Vec::new();
    let mut builder = WalkBuilder::new(repo);
    builder.filter_entry(is_skipped_walk_dir);
    for entry in builder.build().flatten() {
        if !entry.file_type().map(|ft| ft.is_file()).unwrap_or(false) {
            continue;
        }
        let path = entry.path();
        let Some((lang, _)) = cst::resolve_file_lang(path, extra_langs) else {
            continue;
        };
        if let Ok(rel) = path.strip_prefix(repo) {
            files.push((normalize_rel(&rel.to_string_lossy()), path.to_path_buf(), lang));
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files
}

fn report_unlayered_files(
    files: &[(String, PathBuf, Lang)],
    assignments: &BTreeMap<String, LayerAssign<'_>>,
    violations: &mut Vec<DagViolation>,
) {
    for (rel, _, lang) in files {
        let in_src = rel.starts_with("src/") || rel.contains("/src/");
        if *lang == Lang::Text || !in_src || assignments.contains_key(rel) {
            continue;
        }
        violations.push(DagViolation {
            rule: "unlayered_file".to_string(),
            from: rel.clone(),
            to: "<none>".to_string(),
            file: rel.clone(),
            line: 0,
            detail: format!(
                "source file '{rel}' under src/ matches no declared [[layers]] glob (set allow_unlayered = true to exempt)"
            ),
        });
    }
}

struct DagScanCtx<'a> {
    known_files: &'a BTreeSet<String>,
    sorted_crate_dirs: &'a [String],
    crate_by_name: &'a BTreeMap<String, CargoCrateInfo>,
    assignments: &'a BTreeMap<String, LayerAssign<'a>>,
    triage_cfg: &'a crate::types::TriageConfig,
    graph: BTreeMap<String, BTreeSet<String>>,
    violations: Vec<DagViolation>,
    edges_checked: usize,
}

fn scan_source_file(rel: &str, abs_path: &Path, lang: Lang, ctx: &mut DagScanCtx<'_>) {
    let Ok(source) = fs::read_to_string(abs_path) else {
        return;
    };
    let parsed = cst::parse_source_with_config(rel, lang, &source, Some(ctx.triage_cfg), None);
    let caller_assign = ctx.assignments.get(rel).copied();
    let caller_crate_dir = (lang == Lang::Rust)
        .then(|| find_caller_crate_dir(rel, ctx.sorted_crate_dirs))
        .flatten();
    if let Some((caller_layer, _)) = caller_assign {
        for (line, ident) in find_forbidden_ident_hits(&parsed.identifiers, &caller_layer.spec.forbid_idents) {
            ctx.violations.push(DagViolation {
                rule: "forbid_ident".to_string(),
                from: caller_layer.spec.name.clone(),
                to: ident.clone(),
                file: format!("{rel}:{line}"),
                line,
                detail: format!("layer '{}' forbids identifier '{}'", caller_layer.spec.name, ident),
            });
        }
    }
    for edge in &parsed.imports {
        let raw_trim = edge.target.trim();
        let is_use_like = lang == Lang::Rust
            && (raw_trim.contains("::")
                || raw_trim.contains('{')
                || raw_trim.starts_with("use ")
                || raw_trim.starts_with("pub use "));
        let targets = if lang == Lang::Rust {
            let expanded = expand_rust_use_targets(raw_trim);
            if expanded.is_empty() { vec![edge.target.clone()] } else { expanded }
        } else {
            vec![edge.target.clone()]
        };
        for target in targets {
            ctx.edges_checked += 1;
            let resolved = resolve_import_target_in_workspace(
                rel, lang, &target, ctx.known_files, caller_crate_dir, ctx.crate_by_name, is_use_like,
            );
            record_edge(
                EdgeRef { rel, line: edge.line, raw_target: &target, resolved: resolved.as_deref() },
                caller_assign,
                ctx.assignments,
                &mut ctx.graph,
                &mut ctx.violations,
            );
        }
    }
}

fn resolve_cargo_dep_target(
    mabs_dir: &Path,
    canon_repo_s: &str,
    dep_key: &str,
    dep_val: &toml::Value,
    ws_deps: &BTreeMap<String, PathBuf>,
    crate_by_dir: &BTreeMap<String, CargoCrateInfo>,
) -> Option<String> {
    let tabs = if let Some(p_str) = dep_val.get("path").and_then(|x| x.as_str()) {
        let cand = mabs_dir.join(p_str);
        fs::canonicalize(&cand).unwrap_or(cand)
    } else if dep_val.get("workspace").and_then(|x| x.as_bool()) == Some(true) {
        let lookup = dep_val.get("package").and_then(|x| x.as_str()).unwrap_or(dep_key);
        ws_deps.get(lookup).or_else(|| ws_deps.get(dep_key)).cloned()?
    } else {
        return None;
    };
    let tabs_s = strip_win_extended_prefix(&tabs);
    let repo_root = canon_repo_s.trim_end_matches('/');
    let repo_pref = format!("{repo_root}/");
    let target_dir_rel = if let Some(rest) = tabs_s.strip_prefix(&repo_pref) {
        normalize_rel(rest)
    } else if tabs_s == repo_root {
        String::new()
    } else {
        return None;
    };
    let entry = crate_by_dir
        .get(&target_dir_rel)
        .map(|c| c.entry.clone())
        .unwrap_or_else(|| {
            if target_dir_rel.is_empty() {
                "Cargo.toml".to_string()
            } else {
                format!("{target_dir_rel}/Cargo.toml")
            }
        });
    Some(entry)
}

fn scan_cargo_manifests(
    repo: &Path,
    manifests: &[(String, PathBuf)],
    crate_by_dir: &BTreeMap<String, CargoCrateInfo>,
    ws_deps: &BTreeMap<String, PathBuf>,
    ctx: &mut DagScanCtx<'_>,
) {
    let canon_repo = fs::canonicalize(repo).unwrap_or_else(|_| repo.to_path_buf());
    let canon_repo_s = strip_win_extended_prefix(&canon_repo);
    for (mrel, mabs) in manifests {
        let (Ok(raw), Some(mabs_dir)) = (fs::read_to_string(mabs), mabs.parent()) else {
            continue;
        };
        let Ok(val) = toml::from_str::<toml::Value>(&raw) else {
            continue;
        };
        let mdir = mrel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        let caller_entry = crate_by_dir.get(mdir).map(|c| c.entry.as_str()).unwrap_or(mrel.as_str());
        let caller_assign = ctx.assignments.get(mrel).or_else(|| ctx.assignments.get(caller_entry)).copied();
        for section in ["dependencies", "build-dependencies"] {
            let Some(deps_tbl) = val.get(section).and_then(|d| d.as_table()) else {
                continue;
            };
            for (dep_key, dep_val) in deps_tbl {
                let Some(target_rel) = resolve_cargo_dep_target(
                    mabs_dir, &canon_repo_s, dep_key, dep_val, ws_deps, crate_by_dir,
                ) else {
                    continue;
                };
                ctx.edges_checked += 1;
                record_edge(
                    EdgeRef {
                        rel: caller_entry,
                        line: find_toml_dep_line(&raw, section, dep_key),
                        raw_target: dep_key,
                        resolved: Some(&target_rel),
                    },
                    caller_assign,
                    ctx.assignments,
                    &mut ctx.graph,
                    &mut ctx.violations,
                );
            }
        }
    }
}

pub fn check_dag(repo: &Path, config_path: &Path, cfg: &ArchGatesConfig) -> Result<DagReport, String> {
    check_dag_with_options(repo, config_path, cfg, false)
}

pub fn check_dag_with_options(
    repo: &Path,
    config_path: &Path,
    cfg: &ArchGatesConfig,
    allow_unlayered: bool,
) -> Result<DagReport, String> {
    crate::types::validate_schema_version(cfg.schema_version, &config_path.display().to_string())?;
    let compiled = compile_layers(&cfg.layers)?;
    let (cargo_manifests, crate_by_name, crate_by_dir, ws_deps) = discover_cargo_crates(repo);
    let mut sorted_crate_dirs: Vec<String> = crate_by_dir.keys().cloned().collect();
    sorted_crate_dirs.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

    let cfg_dir = crate::config_spi::resolve_default_config_dir();
    let triage_cfg = crate::config_spi::load_workspace_bundle(&cfg_dir)
        .map(|b| b.triage_cfg)
        .or_else(|_| crate::config_spi::load_triage_config_checked(&cfg_dir))
        .unwrap_or_default();
    let files = collect_source_files(repo, &triage_cfg.languages);
    let known_files: BTreeSet<String> = files.iter().map(|(r, _, _)| r.clone()).collect();
    let mut assignments: BTreeMap<String, LayerAssign<'_>> = BTreeMap::new();
    for (rel, _, _) in &files {
        if let Some(a) = assign_layer(rel, &compiled) {
            assignments.insert(rel.clone(), a);
        }
    }
    for (mrel, _) in &cargo_manifests {
        if let Some(a) = assign_layer(mrel, &compiled) {
            assignments.insert(mrel.clone(), a);
        }
    }

    let mut ctx = DagScanCtx {
        known_files: &known_files,
        sorted_crate_dirs: &sorted_crate_dirs,
        crate_by_name: &crate_by_name,
        assignments: &assignments,
        triage_cfg: &triage_cfg,
        graph: BTreeMap::new(),
        violations: Vec::new(),
        edges_checked: 0,
    };
    if !allow_unlayered {
        report_unlayered_files(&files, &assignments, &mut ctx.violations);
    }
    for (rel, abs_path, lang) in &files {
        scan_source_file(rel, abs_path, *lang, &mut ctx);
    }
    scan_cargo_manifests(repo, &cargo_manifests, &crate_by_dir, &ws_deps, &mut ctx);
    if cfg.forbid_cycles {
        for cyc in find_cycles(&ctx.graph) {
            let first = cyc.first().cloned().unwrap_or_default();
            let last = cyc.get(cyc.len().saturating_sub(2)).cloned().unwrap_or_default();
            ctx.violations.push(DagViolation {
                rule: "cycle".to_string(),
                from: first.clone(),
                to: last,
                file: first,
                line: 0,
                detail: format!("dependency cycle: {}", cyc.join(" -> ")),
            });
        }
    }

    Ok(DagReport {
        repo: repo.display().to_string(),
        config: config_path.display().to_string(),
        files_scanned: files.len(),
        edges_checked: ctx.edges_checked,
        violations: ctx.violations,
    })
}

struct DagCliOpts {
    repo: PathBuf,
    config: Option<PathBuf>,
    json_out: bool,
    allow_empty: bool,
}

fn parse_dag_args(args: &[String]) -> Result<DagCliOpts, String> {
    let mut opts = DagCliOpts {
        repo: PathBuf::from("."),
        config: None,
        json_out: false,
        allow_empty: false,
    };
    let mut i = 0;
    while i < args.len() {
        let raw = args[i].as_str();
        let key = raw.split_once('=').map(|(k, _)| k).unwrap_or(raw);
        match key {
            "--repo" => opts.repo = PathBuf::from(parse_flag_value(args, &mut i, key)?),
            "--config" => opts.config = Some(PathBuf::from(parse_flag_value(args, &mut i, key)?)),
            "--json" => opts.json_out = true,
            "--allow-empty" => opts.allow_empty = true,
            other => return Err(format!("unknown flag for dag: {other}")),
        }
        i += 1;
    }
    Ok(opts)
}

fn print_dag_report(report: &DagReport, json_out: bool) -> Result<(), String> {
    if json_out {
        println!("{}", serde_json::to_string_pretty(report).map_err(|e| format!("json serialization failed: {e}"))?);
        return Ok(());
    }
    println!(
        "DAG {} | files={} edges={} violations={}",
        report.config,
        report.files_scanned,
        report.edges_checked,
        report.violations.len()
    );
    if report.violations.is_empty() {
        return Ok(());
    }
    println!("Rule           | From -> To                     | Location | Detail");
    println!("---------------+--------------------------------+----------+-------");
    for v in &report.violations {
        println!("{:<14} | {} -> {} | {} | {}", v.rule, v.from, v.to, v.file, v.detail);
    }
    Ok(())
}

pub fn run_dag_cli(args: &[String]) -> i32 {
    let opts = match parse_dag_args(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 2;
        }
    };
    let config_path = opts.config.unwrap_or_else(|| opts.repo.join("formal").join("arch_gates.toml"));
    let raw = match fs::read_to_string(&config_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ERROR: missing or unreadable arch_gates config '{}': {e}", config_path.display());
            return 2;
        }
    };
    let raw_val: toml::Value = match toml::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: invalid TOML in '{}': {e}", config_path.display());
            return 2;
        }
    };
    let allow_unlayered = raw_val.get("allow_unlayered").and_then(|v| v.as_bool()).unwrap_or(false);
    let cfg: ArchGatesConfig = match raw_val.try_into() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ERROR: invalid TOML in '{}': {e}", config_path.display());
            return 2;
        }
    };
    if let Err(e) = crate::types::validate_schema_version(cfg.schema_version, &config_path.display().to_string()) {
        eprintln!("ERROR: {e}");
        return 2;
    }
    let report = match check_dag_with_options(&opts.repo, &config_path, &cfg, allow_unlayered) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 2;
        }
    };
    if let Err(e) = print_dag_report(&report, opts.json_out) {
        eprintln!("ERROR: {e}");
        return 2;
    }
    if !opts.allow_empty && report.edges_checked == 0 {
        eprintln!("ERROR: DAG check inspected 0 edges (fail-closed; pass --allow-empty to exempt)");
        return 2;
    }
    if report.violations.is_empty() { 0 } else { 1 }
}

// ---------- Z3 Anchors & Proofs ----------

fn find_plugin_venv_file(subpath: &str, rels: &[&str]) -> Option<PathBuf> {
    let vars = [std::env::var_os("USERPROFILE"), std::env::var_os("HOME")];
    for var in vars.into_iter().flatten() {
        let base = PathBuf::from(var)
            .join(".gemini/config/plugins/formal-verification")
            .join(subpath);
        if let Some(found) = rels.iter().map(|r| base.join(r)).find(|c| c.is_file()) {
            return Some(found);
        }
    }
    None
}

fn discover_z3_engine() -> Option<Z3Engine> {
    if let Some(p) = find_in_path(&["z3", "z3.exe"]) {
        return Some(Z3Engine::Native(p));
    }
    let rels = ["bin/z3.exe", "bin/z3", "Scripts/z3.exe", "Lib/site-packages/z3/bin/z3.exe"];
    if let Some(p) = find_plugin_venv_file("venvs/z3", &rels) {
        return Some(Z3Engine::Native(p));
    }
    if !cfg!(windows) {
        return None;
    }
    let out = Command::new("wsl.exe").args(["which", "z3"]).output().ok()?;
    let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !path.is_empty()).then_some(Z3Engine::Wsl(path))
}

struct SmtScanState<'a> {
    src: &'a str,
    bytes: &'a [u8],
    i: usize,
    push_depth: usize,
    expect_sat: bool,
    expect_unsat: bool,
    checks: Vec<bool>,
}

impl<'a> SmtScanState<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, bytes: src.as_bytes(), i: 0, push_depth: 0, expect_sat: false, expect_unsat: false, checks: Vec::new() }
    }

    fn scan_comment(&mut self) {
        let start = self.i;
        while self.i < self.bytes.len() && self.bytes[self.i] != b'\n' {
            self.i += 1;
        }
        let comment = String::from_utf8_lossy(&self.bytes[start..self.i]).to_ascii_lowercase();
        if comment.contains("@expect-sat") {
            self.expect_sat = true;
            self.expect_unsat = false;
        } else if comment.contains("@expect-unsat") {
            self.expect_unsat = true;
            self.expect_sat = false;
        }
    }

    fn scan_string(&mut self) {
        self.i += 1;
        while self.i < self.bytes.len() {
            if self.bytes[self.i] != b'"' {
                self.i += 1;
                continue;
            }
            if self.bytes.get(self.i + 1) == Some(&b'"') {
                self.i += 2;
                continue;
            }
            self.i += 1;
            break;
        }
    }

    fn read_leading_uint(&self) -> usize {
        let mut j = self.i;
        while j < self.bytes.len() && self.bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        let start = j;
        while j < self.bytes.len() && self.bytes[j].is_ascii_digit() {
            j += 1;
        }
        if j > start { self.src[start..j].parse::<usize>().unwrap_or(1) } else { 1 }
    }

    fn scan_inline_hint(&self) -> (bool, bool) {
        let mut k = self.i;
        while k < self.bytes.len() && self.bytes[k] != b'\n' {
            if self.bytes[k] != b';' {
                k += 1;
                continue;
            }
            let c_end = self.bytes[k..]
                .iter()
                .position(|&b| b == b'\n')
                .map(|d| k + d)
                .unwrap_or(self.bytes.len());
            let txt = String::from_utf8_lossy(&self.bytes[k..c_end]).to_ascii_lowercase();
            return (txt.contains("@expect-sat"), txt.contains("@expect-unsat"));
        }
        (false, false)
    }

    fn scan_form_head(&mut self) {
        self.i += 1;
        while self.i < self.bytes.len() && self.bytes[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
        let start = self.i;
        while self.i < self.bytes.len()
            && !self.bytes[self.i].is_ascii_whitespace()
            && !matches!(self.bytes[self.i], b'(' | b')' | b';')
        {
            self.i += 1;
        }
        match &self.src[start..self.i] {
            "push" => self.push_depth = self.push_depth.saturating_add(self.read_leading_uint()),
            "pop" => self.push_depth = self.push_depth.saturating_sub(self.read_leading_uint()),
            "echo" => {
                let mut j = self.i;
                while j < self.bytes.len() && !matches!(self.bytes[j], b')' | b'\n') {
                    j += 1;
                }
                let rest = self.src[self.i..j].to_ascii_lowercase();
                if rest.contains("@expect-sat") || rest.contains("expect-sat") || rest.contains("vacuity") || rest.contains("witness") {
                    self.expect_sat = true;
                    self.expect_unsat = false;
                } else if rest.contains("@expect-unsat") || rest.contains("expect-unsat") {
                    self.expect_unsat = true;
                    self.expect_sat = false;
                }
            }
            "check-sat" | "check-sat-assuming" => {
                let (inline_sat, inline_unsat) = self.scan_inline_hint();
                let allow_sat = !(self.expect_unsat || inline_unsat)
                    && (self.expect_sat || inline_sat || self.push_depth > 0);
                self.checks.push(allow_sat);
                self.expect_sat = false;
                self.expect_unsat = false;
            }
            _ => {}
        }
    }
}

fn parse_smt2_check_expectations(smt2_src: &str) -> Vec<bool> {
    let mut s = SmtScanState::new(smt2_src);
    while s.i < s.bytes.len() {
        match s.bytes[s.i] {
            b';' => s.scan_comment(),
            b'"' => s.scan_string(),
            b'(' => s.scan_form_head(),
            _ => s.i += 1,
        }
    }
    s.checks
}

/// Evaluate Z3 stdout/stderr against `.smt2` non-vacuity expectations (`(push)...(pop)` / `; @expect-sat`).
pub fn evaluate_z3_output(
    smt2_source: &str,
    stdout: &str,
    stderr: &str,
    exit_ok: bool,
) -> (bool, String, String) {
    let expected_allow_sat = parse_smt2_check_expectations(smt2_source);
    let mut verdicts: Vec<&str> = Vec::new();
    let mut bad_lines = Vec::new();
    for line in stdout.lines().chain(stderr.lines()) {
        let t = line.trim();
        if matches!(t, "unsat" | "sat" | "unknown") {
            verdicts.push(t);
        } else if t.starts_with("(error") || t.contains("ERROR") {
            bad_lines.push(t.to_string());
        }
    }
    if !exit_ok {
        let msg = if bad_lines.is_empty() { stderr.trim().to_string() } else { bad_lines.join("; ") };
        return (false, "error".to_string(), msg);
    }
    if !bad_lines.is_empty() {
        return (false, "error".to_string(), bad_lines.join("; "));
    }
    if verdicts.contains(&"unknown") {
        return (false, "unknown".to_string(), "z3 returned unknown".to_string());
    }
    let unsat_count = verdicts.iter().filter(|&&v| v == "unsat").count();
    let sat_count = verdicts.iter().filter(|&&v| v == "sat").count();
    if unsat_count == 0 {
        let tag = if sat_count > 0 { "sat" } else { "no_verdict" };
        return (false, tag.to_string(), "z3 exited 0 without emitting at least one proof 'unsat'".to_string());
    }
    if sat_count == 0 {
        return (true, "unsat".to_string(), format!("{unsat_count} unsat check(s)"));
    }
    if verdicts.len() != expected_allow_sat.len() {
        return (
            false,
            "sat".to_string(),
            format!("unexpected sat output ({} verdict(s) vs {} parsed check-sat)", verdicts.len(), expected_allow_sat.len()),
        );
    }
    for (idx, (&v, &allow_sat)) in verdicts.iter().zip(expected_allow_sat.iter()).enumerate() {
        if v == "sat" && !allow_sat {
            return (false, "sat".to_string(), format!("proof check #{} returned unexpected 'sat'", idx + 1));
        }
    }
    (true, "unsat".to_string(), format!("{unsat_count} unsat check(s), {sat_count} non-vacuity sat check(s)"))
}

fn discover_legacy_python() -> Option<PathBuf> {
    let rels = [".venv/Scripts/python.exe", ".venv/bin/python", "venvs/z3/Scripts/python.exe", "venvs/z3/bin/python"];
    find_plugin_venv_file("", &rels).or_else(|| find_in_path(&["python3", "python", "python.exe"]))
}

fn run_single_z3_proof(engine: &Z3Engine, smt2_path: &Path) -> (bool, String, String) {
    let smt2_source = fs::read_to_string(smt2_path).unwrap_or_default();
    let abs = fs::canonicalize(smt2_path).unwrap_or_else(|_| smt2_path.to_path_buf());
    let output = match engine {
        Z3Engine::Native(bin) => Command::new(bin).arg(&abs).output(),
        Z3Engine::Wsl(wsl_bin) => {
            let wsl_file = win_to_wsl_path(&abs.to_string_lossy());
            Command::new("wsl.exe").args([wsl_bin.as_str(), wsl_file.as_str()]).output()
        }
    };
    let out = match output {
        Ok(o) => o,
        Err(e) => return (false, "error".to_string(), format!("failed spawning z3: {e}")),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let (ok, verdict, detail) = evaluate_z3_output(&smt2_source, &stdout, &stderr, out.status.success());
    if !out.status.success() {
        return (false, verdict, format!("exit {:?}: {detail}", out.status.code()));
    }
    (ok, verdict, detail)
}

struct Z3CliOpts {
    repo: PathBuf,
    config: Option<PathBuf>,
    anchors_only: bool,
    skip_legacy: bool,
    json_out: bool,
}

fn parse_z3_args(args: &[String]) -> Result<Z3CliOpts, String> {
    let mut opts = Z3CliOpts {
        repo: PathBuf::from("."),
        config: None,
        anchors_only: false,
        skip_legacy: false,
        json_out: false,
    };
    let mut i = 0;
    while i < args.len() {
        let raw = args[i].as_str();
        let key = raw.split_once('=').map(|(k, _)| k).unwrap_or(raw);
        match key {
            "--repo" => opts.repo = PathBuf::from(parse_flag_value(args, &mut i, key)?),
            "--config" => opts.config = Some(PathBuf::from(parse_flag_value(args, &mut i, key)?)),
            "--anchors-only" => opts.anchors_only = true,
            "--include-legacy" => opts.skip_legacy = false,
            "--skip-legacy" => opts.skip_legacy = true,
            "--json" => opts.json_out = true,
            other => return Err(format!("unknown flag for z3: {other}")),
        }
        i += 1;
    }
    Ok(opts)
}

fn check_z3_anchor(repo: &Path, anchor: &crate::types::Z3AnchorSpec) -> Z3AnchorResult {
    let fail = |detail: String| Z3AnchorResult {
        symbol: anchor.symbol.clone(),
        file: anchor.file.clone(),
        expected: anchor.expected,
        actual: None,
        line: None,
        ok: false,
        detail,
    };
    let abs = repo.join(&anchor.file);
    let Some(lang) = Lang::from_path(&abs) else {
        return fail(format!("unsupported source language for '{}'", anchor.file));
    };
    let source = match fs::read_to_string(&abs) {
        Ok(s) => s,
        Err(e) => return fail(format!("cannot read '{}': {e}", abs.display())),
    };
    match cst::extract_constant_value(lang, &source, &anchor.symbol, anchor.ifdef_branch.as_deref()) {
        Ok(Some((line, actual))) => {
            let ok = actual == anchor.expected;
            let detail = if ok { "matched".to_string() } else { format!("expected {}, got {actual}", anchor.expected) };
            Z3AnchorResult { symbol: anchor.symbol.clone(), file: anchor.file.clone(), expected: anchor.expected, actual: Some(actual), line: Some(line), ok, detail }
        }
        Ok(None) => fail(format!("constant '{}' not found", anchor.symbol)),
        Err(e) => fail(e),
    }
}

fn run_z3_proofs(repo: &Path, cfg: &Z3ContractsConfig) -> Result<Vec<Z3ProofResult>, String> {
    let Some(engine) = discover_z3_engine() else {
        return Err("[BLOCKED_MISSING_PREREQ]: native z3 executable not found".to_string());
    };
    let mut results = Vec::new();
    for proof in &cfg.proofs {
        let smt_path = repo.join(&proof.smt2_file);
        if !smt_path.is_file() {
            results.push(Z3ProofResult {
                name: proof.name.clone(),
                smt2_file: proof.smt2_file.clone(),
                ok: false,
                verdict: "missing".to_string(),
                detail: format!("file not found: {}", smt_path.display()),
            });
            continue;
        }
        let (ok, verdict, detail) = run_single_z3_proof(&engine, &smt_path);
        results.push(Z3ProofResult { name: proof.name.clone(), smt2_file: proof.smt2_file.clone(), ok, verdict, detail });
    }
    Ok(results)
}

fn run_legacy_runners(repo: &Path, runners: &[String]) -> Result<Vec<(String, bool, String)>, String> {
    let Some(py_bin) = discover_legacy_python() else {
        return Err("[BLOCKED_MISSING_PREREQ]: python executable not found for legacy_python_runners".to_string());
    };
    let mut out_rows = Vec::new();
    for runner in runners {
        let script = repo.join(runner);
        if !script.is_file() {
            out_rows.push((runner.clone(), false, format!("script not found: {}", script.display())));
            continue;
        }
        match Command::new(&py_bin).arg("-B").arg(&script).current_dir(repo).output() {
            Ok(o) => {
                let ok = o.status.success();
                let tail = if ok { "ok".to_string() } else { String::from_utf8_lossy(&o.stderr).trim().to_string() };
                out_rows.push((runner.clone(), ok, tail));
            }
            Err(e) => out_rows.push((runner.clone(), false, format!("spawn failed: {e}"))),
        }
    }
    Ok(out_rows)
}

fn print_z3_report(report: &Z3Report, json_out: bool) -> Result<(), String> {
    if json_out {
        println!("{}", serde_json::to_string_pretty(report).map_err(|e| format!("json serialization failed: {e}"))?);
        return Ok(());
    }
    for w in &report.warnings {
        eprintln!("{w}");
    }
    let a_pass = report.anchors.iter().filter(|a| a.ok).count();
    let p_pass = report.proofs.iter().filter(|p| p.ok).count();
    let l_pass = report.legacy_runners.iter().filter(|(_, ok, _)| *ok).count();
    println!(
        "Z3 {} | anchors={a_pass}/{} | proofs={p_pass}/{} | legacy={l_pass}/{}",
        report.config, report.anchors.len(), report.proofs.len(), report.legacy_runners.len()
    );
    for a in report.anchors.iter().filter(|a| !a.ok) {
        println!("  [ANCHOR FAIL] {} @ {}: {}", a.symbol, a.file, a.detail);
    }
    for p in report.proofs.iter().filter(|p| !p.ok) {
        println!("  [PROOF FAIL] {} ({}): {} — {}", p.name, p.smt2_file, p.verdict, p.detail);
    }
    for (r, _ok, detail) in report.legacy_runners.iter().filter(|(_, ok, _)| !*ok) {
        println!("  [LEGACY FAIL] {r}: {detail}");
    }
    Ok(())
}

pub fn run_z3_cli(args: &[String]) -> i32 {
    let opts = match parse_z3_args(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 2;
        }
    };
    let config_path = opts.config.unwrap_or_else(|| opts.repo.join("formal").join("z3_contracts.toml"));
    let raw = match fs::read_to_string(&config_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ERROR: missing or unreadable z3_contracts config '{}': {e}", config_path.display());
            return 2;
        }
    };
    let cfg: Z3ContractsConfig = match toml::from_str(&raw) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ERROR: invalid TOML in '{}': {e}", config_path.display());
            return 2;
        }
    };
    if let Err(e) = crate::types::validate_schema_version(cfg.schema_version, &config_path.display().to_string()) {
        eprintln!("ERROR: {e}");
        return 2;
    }
    let mut report = Z3Report {
        repo: opts.repo.display().to_string(),
        config: config_path.display().to_string(),
        anchors: cfg.anchors.iter().map(|a| check_z3_anchor(&opts.repo, a)).collect(),
        proofs: Vec::new(),
        legacy_runners: Vec::new(),
        warnings: Vec::new(),
    };
    if !opts.anchors_only && !cfg.proofs.is_empty() {
        match run_z3_proofs(&opts.repo, &cfg) {
            Ok(p) => report.proofs = p,
            Err(e) => {
                eprintln!("{e}");
                return 2;
            }
        }
    }
    let mut partial_legacy_skip = false;
    if !opts.anchors_only && !cfg.legacy_python_runners.is_empty() {
        if opts.skip_legacy {
            partial_legacy_skip = true;
            report.warnings.push(format!(
                "[PARTIAL / UNVERIFIED]: {} legacy_python_runners skipped via --skip-legacy",
                cfg.legacy_python_runners.len()
            ));
        } else {
            match run_legacy_runners(&opts.repo, &cfg.legacy_python_runners) {
                Ok(r) => report.legacy_runners = r,
                Err(e) => {
                    eprintln!("{e}");
                    return 2;
                }
            }
        }
    }
    let all_ok = report.anchors.iter().all(|a| a.ok)
        && report.proofs.iter().all(|p| p.ok)
        && report.legacy_runners.iter().all(|(_, ok, _)| *ok);
    if let Err(e) = print_z3_report(&report, opts.json_out) {
        eprintln!("ERROR: {e}");
        return 2;
    }
    if partial_legacy_skip { 2 } else if all_ok { 0 } else { 1 }
}
