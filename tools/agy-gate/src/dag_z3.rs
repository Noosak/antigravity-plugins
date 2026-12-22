use crate::cst;
use crate::formal::{find_in_path, win_to_wsl_path};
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

enum Z3Engine {
    Native(PathBuf),
    Wsl(String),
}

use crate::plugin_maint::parse_flag_val as parse_flag_value;

fn build_globset(patterns: &[String]) -> Result<GlobSet, String> {
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        let norm = p.replace('\\', "/");
        let g = Glob::new(&norm).map_err(|e| format!("invalid glob '{p}': {e}"))?;
        b.add(g);
    }
    b.build().map_err(|e| format!("globset build failed: {e}"))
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
        if seg.contains('*') || seg.contains('?') || seg.contains('[') || seg.contains('{') {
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
    let tail = if !prefix.is_empty() {
        rel_path
            .strip_prefix(&format!("{prefix}/"))
            .unwrap_or(rel_path)
    } else {
        rel_path
    };
    let first = tail.split('/').next().unwrap_or(tail);
    if let Some((stem, _ext)) = first.rsplit_once('.') {
        if tail == first {
            return stem.to_string();
        }
    }
    first.to_string()
}

fn assign_layer<'a>(
    rel_path: &str,
    layers: &'a [CompiledLayer<'a>],
) -> Option<(&'a CompiledLayer<'a>, &'a str)> {
    let mut best: Option<((usize, usize, isize), &'a CompiledLayer<'a>, &'a str)> = None;
    for layer in layers {
        for (pat, matcher) in &layer.matchers {
            if matcher.is_match(rel_path) {
                let score = glob_specificity(pat);
                if best.map(|(b, _, _)| score > b).unwrap_or(true) {
                    best = Some((score, layer, pat.as_str()));
                }
            }
        }
    }
    best.map(|(_, l, p)| (l, p))
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn strip_comments_and_strings(lang: Lang, source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let hash_comments = matches!(lang, Lang::Python | Lang::Bash);
    let slash_comments = matches!(lang, Lang::Rust | Lang::C | Lang::Cpp);

    while i < bytes.len() {
        let ch = bytes[i];
        let nxt = bytes.get(i + 1).copied().unwrap_or(0);
        if slash_comments && ch == b'/' && nxt == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        if slash_comments && ch == b'/' && nxt == b'*' {
            out.extend_from_slice(b"  ");
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    out.extend_from_slice(b"  ");
                    i += 2;
                    break;
                }
                out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            continue;
        }
        if hash_comments && ch == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        if ch == b'"' || (ch == b'\'' && !matches!(lang, Lang::Rust)) {
            let quote = ch;
            out.push(b' ');
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'\\' && i + 1 < bytes.len() {
                    out.push(if c == b'\n' { b'\n' } else { b' ' });
                    i += 1;
                    out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                    i += 1;
                    continue;
                }
                out.push(if c == b'\n' { b'\n' } else { b' ' });
                i += 1;
                if c == quote {
                    break;
                }
            }
            continue;
        }
        out.push(ch);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn find_forbidden_ident_hits(lang: Lang, source: &str, idents: &[String]) -> Vec<(usize, String)> {
    if idents.is_empty() {
        return Vec::new();
    }
    let cleaned = strip_comments_and_strings(lang, source);
    let mut hits = Vec::new();
    for (idx, line) in cleaned.lines().enumerate() {
        let lineno = idx + 1;
        let bytes = line.as_bytes();
        for ident in idents {
            let needle = ident.as_bytes();
            if needle.is_empty() || bytes.len() < needle.len() {
                continue;
            }
            let mut pos = 0;
            while pos + needle.len() <= bytes.len() {
                if &bytes[pos..pos + needle.len()] == needle {
                    let prev_ok = pos == 0 || !is_ident_char(bytes[pos - 1]);
                    let end = pos + needle.len();
                    let next_ok = end == bytes.len() || !is_ident_char(bytes[end]);
                    if prev_ok && next_ok {
                        hits.push((lineno, ident.clone()));
                        break;
                    }
                }
                pos += 1;
            }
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
            ".." => {
                segs.pop();
            }
            other => segs.push(other),
        }
    }
    segs.join("/")
}

fn resolve_import_target(
    caller_rel: &str,
    lang: Lang,
    raw_target: &str,
    known_files: &BTreeSet<String>,
) -> Option<String> {
    let cleaned = raw_target
        .trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == '<' || c == '>' || c == ';')
        .replace('\\', "/");
    if cleaned.is_empty() {
        return None;
    }
    let caller_dir = caller_rel
        .rsplit_once('/')
        .map(|(d, _)| d)
        .unwrap_or("");
    let caller_is_mod = caller_rel.ends_with("/mod.rs")
        || caller_rel == "mod.rs"
        || caller_rel.ends_with("/lib.rs")
        || caller_rel == "lib.rs"
        || caller_rel.ends_with("/main.rs")
        || caller_rel == "main.rs";
    let caller_stem = caller_rel
        .rsplit_once('/')
        .map(|(_, f)| f)
        .unwrap_or(caller_rel)
        .strip_suffix(".rs")
        .unwrap_or("");

    let mut cands = Vec::new();
    match lang {
        Lang::C | Lang::Cpp => {
            if !caller_dir.is_empty() {
                cands.push(normalize_rel(&format!("{caller_dir}/{cleaned}")));
            }
            cands.push(normalize_rel(&cleaned));
            let suffix = format!("/{cleaned}");
            if let Some(found) = known_files
                .iter()
                .find(|f| f.as_str() == cleaned || f.ends_with(&suffix))
            {
                return Some(found.clone());
            }
        }
        Lang::Rust => {
            let trimmed = cleaned
                .trim_start_matches("pub ")
                .trim_start_matches("use ")
                .trim_start_matches("mod ")
                .split('{')
                .next()
                .unwrap_or("")
                .trim_end_matches("::*")
                .trim_end_matches("::");
            if let Some(rest) = trimmed.strip_prefix("crate::") {
                let path = rest.replace("::", "/");
                cands.push(format!("src/{path}.rs"));
                cands.push(format!("src/{path}/mod.rs"));
                cands.push(format!("{path}.rs"));
                cands.push(format!("{path}/mod.rs"));
                if let Some((parent, _)) = path.rsplit_once('/') {
                    cands.push(format!("src/{parent}.rs"));
                    cands.push(format!("src/{parent}/mod.rs"));
                    cands.push(format!("{parent}.rs"));
                    cands.push(format!("{parent}/mod.rs"));
                }
            } else if let Some(rest) = trimmed.strip_prefix("super::") {
                let base_dir = if caller_is_mod {
                    caller_dir.rsplit_once('/').map(|(d, _)| d).unwrap_or("")
                } else {
                    caller_dir
                };
                let path = rest.replace("::", "/");
                let prefix = if base_dir.is_empty() {
                    String::new()
                } else {
                    format!("{base_dir}/")
                };
                cands.push(normalize_rel(&format!("{prefix}{path}.rs")));
                cands.push(normalize_rel(&format!("{prefix}{path}/mod.rs")));
                if let Some((parent, _)) = path.rsplit_once('/') {
                    cands.push(normalize_rel(&format!("{prefix}{parent}.rs")));
                    cands.push(normalize_rel(&format!("{prefix}{parent}/mod.rs")));
                }
            } else if let Some(rest) = trimmed.strip_prefix("self::") {
                let path = rest.replace("::", "/");
                let base = if caller_is_mod || caller_stem.is_empty() {
                    caller_dir.to_string()
                } else if caller_dir.is_empty() {
                    caller_stem.to_string()
                } else {
                    format!("{caller_dir}/{caller_stem}")
                };
                let prefix = if base.is_empty() {
                    String::new()
                } else {
                    format!("{base}/")
                };
                cands.push(normalize_rel(&format!("{prefix}{path}.rs")));
                cands.push(normalize_rel(&format!("{prefix}{path}/mod.rs")));
            } else if !trimmed.contains("::") {
                let base = if caller_is_mod || caller_stem.is_empty() {
                    caller_dir.to_string()
                } else if caller_dir.is_empty() {
                    caller_stem.to_string()
                } else {
                    format!("{caller_dir}/{caller_stem}")
                };
                if !base.is_empty() {
                    cands.push(normalize_rel(&format!("{base}/{trimmed}.rs")));
                    cands.push(normalize_rel(&format!("{base}/{trimmed}/mod.rs")));
                }
                if !caller_dir.is_empty() {
                    cands.push(normalize_rel(&format!("{caller_dir}/{trimmed}.rs")));
                    cands.push(normalize_rel(&format!("{caller_dir}/{trimmed}/mod.rs")));
                }
                cands.push(format!("src/{trimmed}.rs"));
                cands.push(format!("src/{trimmed}/mod.rs"));
            }
        }
        Lang::Python => {
            let path = cleaned.trim_start_matches('.').replace('.', "/");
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
        }
        Lang::Bash => {
            if !caller_dir.is_empty() {
                cands.push(normalize_rel(&format!("{caller_dir}/{cleaned}")));
            }
            cands.push(normalize_rel(&cleaned));
        }
    }

    cands.into_iter().find(|c| known_files.contains(c))
}

/// 3-color iterative DFS cycle detection returning deterministically sorted unique cycles.
pub fn find_cycles(edges: &BTreeMap<String, BTreeSet<String>>) -> Vec<Vec<String>> {
    let mut nodes: BTreeSet<String> = edges.keys().cloned().collect();
    for targets in edges.values() {
        for t in targets {
            nodes.insert(t.clone());
        }
    }

    // 0 = white, 1 = gray, 2 = black
    let mut color: BTreeMap<String, u8> = nodes.iter().map(|n| (n.clone(), 0)).collect();
    let mut cycles: Vec<Vec<String>> = Vec::new();
    let mut seen_canon: BTreeSet<String> = BTreeSet::new();

    for start in &nodes {
        if color.get(start).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut stack: Vec<(String, Vec<String>, usize)> = Vec::new();
        let mut path: Vec<String> = vec![start.clone()];
        color.insert(start.clone(), 1);
        let init_neighbors: Vec<String> = edges
            .get(start)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();
        stack.push((start.clone(), init_neighbors, 0));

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
                    let sub_n: Vec<String> = edges
                        .get(&nxt)
                        .map(|s| s.iter().cloned().collect())
                        .unwrap_or_default();
                    stack.push((nxt, sub_n, 0));
                }
                1 => {
                    if let Some(pos) = path.iter().position(|p| p == &nxt) {
                        let raw_cycle = path[pos..].to_vec();
                        let canon = canonicalize_cycle(&raw_cycle);
                        if seen_canon.insert(canon) {
                            let mut closed = raw_cycle;
                            closed.push(nxt);
                            cycles.push(closed);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    cycles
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

pub fn check_dag(repo: &Path, config_path: &Path, cfg: &ArchGatesConfig) -> Result<DagReport, String> {
    let mut compiled = Vec::with_capacity(cfg.layers.len());
    for spec in &cfg.layers {
        let mut matchers = Vec::with_capacity(spec.globs.len());
        for g in &spec.globs {
            let norm = g.replace('\\', "/");
            let glob = Glob::new(&norm).map_err(|e| format!("layer '{}' glob '{g}': {e}", spec.name))?;
            matchers.push((norm, glob.compile_matcher()));
        }
        let forbid_includes = build_globset(&spec.forbid_includes)
            .map_err(|e| format!("layer '{}' forbid_includes: {e}", spec.name))?;
        compiled.push(CompiledLayer {
            spec,
            matchers,
            forbid_includes,
        });
    }

    let mut files: Vec<(String, PathBuf, Lang)> = Vec::new();
    let mut builder = WalkBuilder::new(repo);
    builder.filter_entry(|ent| {
        let name = ent.file_name().to_string_lossy();
        !matches!(name.as_ref(), ".git" | "target" | "node_modules" | "venvs" | ".venv")
    });
    for entry in builder.build().flatten() {
        if !entry.file_type().map(|ft| ft.is_file()).unwrap_or(false) {
            continue;
        }
        let path = entry.path();
        let Some(lang) = Lang::from_path(path) else {
            continue;
        };
        let Ok(rel) = path.strip_prefix(repo) else {
            continue;
        };
        files.push((normalize_rel(&rel.to_string_lossy()), path.to_path_buf(), lang));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let known_files: BTreeSet<String> = files.iter().map(|(r, _, _)| r.clone()).collect();
    let mut assignments: BTreeMap<String, (&CompiledLayer<'_>, &str)> = BTreeMap::new();
    for (rel, _, _) in &files {
        if let Some(a) = assign_layer(rel, &compiled) {
            assignments.insert(rel.clone(), a);
        }
    }

    let mut violations = Vec::new();
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut edges_checked = 0usize;

    for (rel, abs_path, lang) in &files {
        let Ok(source) = fs::read_to_string(abs_path) else {
            continue;
        };
        let parsed = cst::parse_source(rel, *lang, &source);
        let caller_assign = assignments.get(rel).copied();

        if let Some((caller_layer, _)) = caller_assign {
            for (line, ident) in
                find_forbidden_ident_hits(*lang, &source, &caller_layer.spec.forbid_idents)
            {
                violations.push(DagViolation {
                    rule: "forbid_ident".to_string(),
                    from: caller_layer.spec.name.clone(),
                    to: ident.clone(),
                    file: format!("{rel}:{line}"),
                    line,
                    detail: format!(
                        "layer '{}' forbids identifier '{}'",
                        caller_layer.spec.name, ident
                    ),
                });
            }
        }

        for edge in &parsed.imports {
            edges_checked += 1;
            let resolved = resolve_import_target(rel, *lang, &edge.target, &known_files);
            let norm_raw = edge.target.replace('\\', "/").replace("::", "/");
            if let Some((caller_layer, caller_pat)) = caller_assign {
                let forbidden_raw = caller_layer.forbid_includes.is_match(&edge.target)
                    || caller_layer.forbid_includes.is_match(&norm_raw);
                let forbidden_res = resolved
                    .as_ref()
                    .map(|r| caller_layer.forbid_includes.is_match(r))
                    .unwrap_or(false);
                if forbidden_raw || forbidden_res {
                    violations.push(DagViolation {
                        rule: "forbid_include".to_string(),
                        from: caller_layer.spec.name.clone(),
                        to: resolved.clone().unwrap_or_else(|| edge.target.clone()),
                        file: format!("{rel}:{}", edge.line),
                        line: edge.line,
                        detail: format!(
                            "layer '{}' forbids import '{}'",
                            caller_layer.spec.name, edge.target
                        ),
                    });
                }
                if let Some(ref target_rel) = resolved {
                    if target_rel != rel {
                        graph
                            .entry(rel.clone())
                            .or_default()
                            .insert(target_rel.clone());
                        if let Some((callee_layer, callee_pat)) =
                            assignments.get(target_rel).copied()
                        {
                            if caller_layer.spec.name != callee_layer.spec.name {
                                if caller_layer.spec.rank < callee_layer.spec.rank {
                                    violations.push(DagViolation {
                                        rule: "layer_rank".to_string(),
                                        from: caller_layer.spec.name.clone(),
                                        to: callee_layer.spec.name.clone(),
                                        file: format!("{rel}:{}", edge.line),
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
                            } else if caller_layer.spec.peer_isolation {
                                let p_from = peer_id_for_file(rel, caller_pat);
                                let p_to = peer_id_for_file(target_rel, callee_pat);
                                if p_from != p_to {
                                    violations.push(DagViolation {
                                        rule: "peer_isolation".to_string(),
                                        from: p_from.clone(),
                                        to: p_to.clone(),
                                        file: format!("{rel}:{}", edge.line),
                                        line: edge.line,
                                        detail: format!(
                                            "peer_isolation violated inside layer '{}': '{}' -> '{}'",
                                            caller_layer.spec.name, rel, target_rel
                                        ),
                                    });
                                }
                            }
                        }
                    }
                }
            } else if let Some(ref target_rel) = resolved {
                if target_rel != rel {
                    graph
                        .entry(rel.clone())
                        .or_default()
                        .insert(target_rel.clone());
                }
            }
        }
    }

    if cfg.forbid_cycles {
        for cyc in find_cycles(&graph) {
            let first = cyc.first().cloned().unwrap_or_default();
            let last = cyc.get(cyc.len().saturating_sub(2)).cloned().unwrap_or_default();
            violations.push(DagViolation {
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
        edges_checked,
        violations,
    })
}

pub fn run_dag_cli(args: &[String]) -> i32 {
    let mut repo = PathBuf::from(".");
    let mut config_opt: Option<PathBuf> = None;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => match parse_flag_value(args, &mut i, "--repo") {
                Ok(v) => repo = PathBuf::from(v),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return 2;
                }
            },
            s if s.starts_with("--repo=") => {
                repo = PathBuf::from(s.trim_start_matches("--repo="));
            }
            "--config" => match parse_flag_value(args, &mut i, "--config") {
                Ok(v) => config_opt = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return 2;
                }
            },
            s if s.starts_with("--config=") => {
                config_opt = Some(PathBuf::from(s.trim_start_matches("--config=")));
            }
            "--json" => json_out = true,
            other => {
                eprintln!("ERROR: unknown flag for dag: {other}");
                return 2;
            }
        }
        i += 1;
    }

    let config_path = config_opt.unwrap_or_else(|| repo.join("formal").join("arch_gates.toml"));
    let raw = match fs::read_to_string(&config_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "ERROR: missing or unreadable arch_gates config '{}': {e}",
                config_path.display()
            );
            return 2;
        }
    };
    let cfg: ArchGatesConfig = match toml::from_str(&raw) {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "ERROR: invalid TOML in '{}': {e}",
                config_path.display()
            );
            return 2;
        }
    };
    let report = match check_dag(&repo, &config_path, &cfg) {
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
    } else {
        println!(
            "DAG {} | files={} edges={} violations={}",
            report.config,
            report.files_scanned,
            report.edges_checked,
            report.violations.len()
        );
        if !report.violations.is_empty() {
            println!("Rule           | From -> To                     | Location | Detail");
            println!("---------------+--------------------------------+----------+-------");
            for v in &report.violations {
                println!(
                    "{:<14} | {} -> {} | {} | {}",
                    v.rule, v.from, v.to, v.file, v.detail
                );
            }
        }
    }
    if report.violations.is_empty() {
        0
    } else {
        1
    }
}

fn discover_z3_engine() -> Option<Z3Engine> {
    if let Some(p) = find_in_path(&["z3", "z3.exe"]) {
        return Some(Z3Engine::Native(p));
    }
    let home_vars = [
        std::env::var_os("USERPROFILE"),
        std::env::var_os("HOME"),
    ];
    for var in home_vars.into_iter().flatten() {
        let base = PathBuf::from(var)
            .join(".gemini")
            .join("config")
            .join("plugins")
            .join("formal-verification")
            .join("venvs")
            .join("z3");
        for rel in [
            "bin/z3.exe",
            "bin/z3",
            "Scripts/z3.exe",
            "Lib/site-packages/z3/bin/z3.exe",
        ] {
            let cand = base.join(rel);
            if cand.is_file() {
                return Some(Z3Engine::Native(cand));
            }
        }
    }
    if cfg!(windows) {
        if let Ok(out) = Command::new("wsl.exe").args(["which", "z3"]).output() {
            if out.status.success() {
                let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !path.is_empty() {
                    return Some(Z3Engine::Wsl(path));
                }
            }
        }
    }
    None
}

fn run_single_z3_proof(engine: &Z3Engine, smt2_path: &Path) -> (bool, String, String) {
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
    let mut unsat_count = 0usize;
    let mut bad_lines = Vec::new();
    for line in stdout.lines().chain(stderr.lines()) {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if t == "unsat" {
            unsat_count += 1;
        } else if t == "sat" || t == "unknown" || t.starts_with("(error") || t.contains("ERROR") {
            bad_lines.push(t.to_string());
        }
    }
    if !out.status.success() {
        let msg = if bad_lines.is_empty() {
            stderr.trim().to_string()
        } else {
            bad_lines.join("; ")
        };
        return (
            false,
            "error".to_string(),
            format!("exit {:?}: {msg}", out.status.code()),
        );
    }
    if !bad_lines.is_empty() {
        let verdict = if bad_lines.iter().any(|l| l == "sat") {
            "sat"
        } else if bad_lines.iter().any(|l| l == "unknown") {
            "unknown"
        } else {
            "error"
        };
        return (false, verdict.to_string(), bad_lines.join("; "));
    }
    if unsat_count == 0 {
        return (
            false,
            "no_verdict".to_string(),
            "z3 exited 0 without emitting 'unsat'".to_string(),
        );
    }
    (true, "unsat".to_string(), format!("{unsat_count} unsat check(s)"))
}

pub fn run_z3_cli(args: &[String]) -> i32 {
    let mut repo = PathBuf::from(".");
    let mut config_opt: Option<PathBuf> = None;
    let mut anchors_only = false;
    let mut include_legacy = false;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => match parse_flag_value(args, &mut i, "--repo") {
                Ok(v) => repo = PathBuf::from(v),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return 2;
                }
            },
            s if s.starts_with("--repo=") => {
                repo = PathBuf::from(s.trim_start_matches("--repo="));
            }
            "--config" => match parse_flag_value(args, &mut i, "--config") {
                Ok(v) => config_opt = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return 2;
                }
            },
            s if s.starts_with("--config=") => {
                config_opt = Some(PathBuf::from(s.trim_start_matches("--config=")));
            }
            "--anchors-only" => anchors_only = true,
            "--include-legacy" => include_legacy = true,
            "--json" => json_out = true,
            other => {
                eprintln!("ERROR: unknown flag for z3: {other}");
                return 2;
            }
        }
        i += 1;
    }

    let config_path = config_opt.unwrap_or_else(|| repo.join("formal").join("z3_contracts.toml"));
    let raw = match fs::read_to_string(&config_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "ERROR: missing or unreadable z3_contracts config '{}': {e}",
                config_path.display()
            );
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

    let mut report = Z3Report {
        repo: repo.display().to_string(),
        config: config_path.display().to_string(),
        anchors: Vec::new(),
        proofs: Vec::new(),
        legacy_runners: Vec::new(),
        warnings: Vec::new(),
    };

    for anchor in &cfg.anchors {
        let abs = repo.join(&anchor.file);
        let Some(lang) = Lang::from_path(&abs) else {
            report.anchors.push(Z3AnchorResult {
                symbol: anchor.symbol.clone(),
                file: anchor.file.clone(),
                expected: anchor.expected,
                actual: None,
                line: None,
                ok: false,
                detail: format!("unsupported source language for '{}'", anchor.file),
            });
            continue;
        };
        let source = match fs::read_to_string(&abs) {
            Ok(s) => s,
            Err(e) => {
                report.anchors.push(Z3AnchorResult {
                    symbol: anchor.symbol.clone(),
                    file: anchor.file.clone(),
                    expected: anchor.expected,
                    actual: None,
                    line: None,
                    ok: false,
                    detail: format!("cannot read '{}': {e}", abs.display()),
                });
                continue;
            }
        };
        match cst::extract_constant_value(lang, &source, &anchor.symbol, anchor.ifdef_branch.as_deref()) {
            Ok(Some((line, actual))) => {
                let ok = actual == anchor.expected;
                report.anchors.push(Z3AnchorResult {
                    symbol: anchor.symbol.clone(),
                    file: anchor.file.clone(),
                    expected: anchor.expected,
                    actual: Some(actual),
                    line: Some(line),
                    ok,
                    detail: if ok {
                        "matched".to_string()
                    } else {
                        format!("expected {}, got {actual}", anchor.expected)
                    },
                });
            }
            Ok(None) => {
                report.anchors.push(Z3AnchorResult {
                    symbol: anchor.symbol.clone(),
                    file: anchor.file.clone(),
                    expected: anchor.expected,
                    actual: None,
                    line: None,
                    ok: false,
                    detail: format!("constant '{}' not found", anchor.symbol),
                });
            }
            Err(e) => {
                report.anchors.push(Z3AnchorResult {
                    symbol: anchor.symbol.clone(),
                    file: anchor.file.clone(),
                    expected: anchor.expected,
                    actual: None,
                    line: None,
                    ok: false,
                    detail: e,
                });
            }
        }
    }

    if !anchors_only && !cfg.proofs.is_empty() {
        let Some(engine) = discover_z3_engine() else {
            eprintln!("[BLOCKED_MISSING_PREREQ]: native z3 executable not found");
            return 2;
        };
        for proof in &cfg.proofs {
            let smt_path = repo.join(&proof.smt2_file);
            if !smt_path.is_file() {
                report.proofs.push(Z3ProofResult {
                    name: proof.name.clone(),
                    smt2_file: proof.smt2_file.clone(),
                    ok: false,
                    verdict: "missing".to_string(),
                    detail: format!("file not found: {}", smt_path.display()),
                });
                continue;
            }
            let (ok, verdict, detail) = run_single_z3_proof(&engine, &smt_path);
            report.proofs.push(Z3ProofResult {
                name: proof.name.clone(),
                smt2_file: proof.smt2_file.clone(),
                ok,
                verdict,
                detail,
            });
        }
    }

    if !anchors_only && !cfg.legacy_python_runners.is_empty() {
        if include_legacy {
            let py = find_in_path(&["python3", "python", "python.exe"]);
            let Some(py_bin) = py else {
                eprintln!("[BLOCKED_MISSING_PREREQ]: python executable not found for --include-legacy");
                return 2;
            };
            for runner in &cfg.legacy_python_runners {
                let script = repo.join(runner);
                if !script.is_file() {
                    report.legacy_runners.push((
                        runner.clone(),
                        false,
                        format!("script not found: {}", script.display()),
                    ));
                    continue;
                }
                match Command::new(&py_bin)
                    .arg("-B")
                    .arg(&script)
                    .current_dir(&repo)
                    .output()
                {
                    Ok(o) => {
                        let ok = o.status.success();
                        let tail = if ok {
                            "ok".to_string()
                        } else {
                            String::from_utf8_lossy(&o.stderr).trim().to_string()
                        };
                        report.legacy_runners.push((runner.clone(), ok, tail));
                    }
                    Err(e) => report
                        .legacy_runners
                        .push((runner.clone(), false, format!("spawn failed: {e}"))),
                }
            }
        } else {
            report.warnings.push(format!(
                "{} legacy_python_runners present but skipped (pass --include-legacy to execute)",
                cfg.legacy_python_runners.len()
            ));
        }
    }

    let anchors_ok = report.anchors.iter().all(|a| a.ok);
    let proofs_ok = report.proofs.iter().all(|p| p.ok);
    let legacy_ok = report.legacy_runners.iter().all(|(_, ok, _)| *ok);
    let all_ok = anchors_ok && proofs_ok && legacy_ok;

    if json_out {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("ERROR: json serialization failed: {e}");
                return 2;
            }
        }
    } else {
        for w in &report.warnings {
            eprintln!("WARNING: {w}");
        }
        let a_pass = report.anchors.iter().filter(|a| a.ok).count();
        let p_pass = report.proofs.iter().filter(|p| p.ok).count();
        let l_pass = report.legacy_runners.iter().filter(|(_, ok, _)| *ok).count();
        println!(
            "Z3 {} | anchors={a_pass}/{} | proofs={p_pass}/{} | legacy={l_pass}/{}",
            report.config,
            report.anchors.len(),
            report.proofs.len(),
            report.legacy_runners.len()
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
    }

    if all_ok {
        0
    } else {
        1
    }
}
