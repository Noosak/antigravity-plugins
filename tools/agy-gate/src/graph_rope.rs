use crate::cst::{find_lifecycle_counterpart_name, is_test_path, normalize_slashes};
use crate::types::{
    AppeasementDelta, AppeasementKind, CoupledPeer, LifecyclePairHint, LocalAgyConfig, ParsedFile,
    RopeContext, WeightedRoute,
};
use globset::Glob;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn count_tla_invariants(raw: &str) -> usize {
    raw.lines()
        .filter(|line| {
            let t = line.trim_start();
            if let Some(rest) = t.strip_prefix("INVARIANT") {
                rest.is_empty() || rest.starts_with(|c: char| c.is_whitespace())
            } else {
                false
            }
        })
        .count()
}

fn count_smt2_asserts(raw: &str) -> usize {
    raw.lines()
        .filter(|line| {
            let t = line.trim_start();
            if let Some(rest) = t.strip_prefix("(assert") {
                rest.starts_with(|c: char| c.is_whitespace())
            } else {
                false
            }
        })
        .count()
}

fn count_token_occurrences(raw: &str, token: &str) -> usize {
    raw.match_indices(token).count()
}

pub fn detect_appeasements(
    before: Option<&ParsedFile>,
    after: &ParsedFile,
    before_raw: Option<&str>,
    after_raw: &str,
) -> Vec<AppeasementDelta> {
    let mut deltas = Vec::new();

    // 1. LintGag: net new lint_gags entries (normalized text multiset delta).
    let mut before_gags: BTreeMap<String, usize> = BTreeMap::new();
    if let Some(bef) = before {
        for (_, txt) in &bef.lint_gags {
            *before_gags.entry(normalize_ws(txt)).or_insert(0) += 1;
        }
    }
    for (line, txt) in &after.lint_gags {
        let key = normalize_ws(txt);
        if let Some(cnt) = before_gags.get_mut(&key) {
            if *cnt > 0 {
                *cnt -= 1;
                continue;
            }
        }
        deltas.push(AppeasementDelta {
            kind: AppeasementKind::LintGag,
            file: after.path.clone(),
            line: *line,
            detail: format!("new lint suppression: {txt}"),
        });
    }

    // 2. ErrorSwallow: net new error_swallows entries in non-test files.
    if !is_test_path(&after.path) {
        let mut before_swallows: BTreeMap<String, usize> = BTreeMap::new();
        if let Some(bef) = before {
            for (_, txt) in &bef.error_swallows {
                *before_swallows.entry(normalize_ws(txt)).or_insert(0) += 1;
            }
        }
        for (line, txt) in &after.error_swallows {
            let key = normalize_ws(txt);
            if let Some(cnt) = before_swallows.get_mut(&key) {
                if *cnt > 0 {
                    *cnt -= 1;
                    continue;
                }
            }
            deltas.push(AppeasementDelta {
                kind: AppeasementKind::ErrorSwallow,
                file: after.path.clone(),
                line: *line,
                detail: format!("new error swallow: {txt}"),
            });
        }
    }

    // 3. AssertionWeakening: test/assertion drop or assert_eq! -> is_ok()/assert!, plus .tla/.smt2.
    let ext = Path::new(&after.path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();

    if ext == "tla" {
        if let Some(braw) = before_raw {
            let bc = count_tla_invariants(braw);
            let ac = count_tla_invariants(after_raw);
            if ac < bc {
                deltas.push(AppeasementDelta {
                    kind: AppeasementKind::AssertionWeakening,
                    file: after.path.clone(),
                    line: 1,
                    detail: format!("TLA+ INVARIANT count decreased: {bc} -> {ac}"),
                });
            }
        }
    } else if ext == "smt2" {
        if let Some(braw) = before_raw {
            let bc = count_smt2_asserts(braw);
            let ac = count_smt2_asserts(after_raw);
            if ac < bc {
                deltas.push(AppeasementDelta {
                    kind: AppeasementKind::AssertionWeakening,
                    file: after.path.clone(),
                    line: 1,
                    detail: format!("SMT2 (assert ...) count decreased: {bc} -> {ac}"),
                });
            }
        }
    } else if let Some(bef) = before {
        let is_test_relevant = is_test_path(&after.path)
            || bef.test_fn_count > 0
            || after.test_fn_count > 0
            || bef.assertion_count > 0
            || after.assertion_count > 0;
        if is_test_relevant {
            if after.test_fn_count < bef.test_fn_count {
                deltas.push(AppeasementDelta {
                    kind: AppeasementKind::AssertionWeakening,
                    file: after.path.clone(),
                    line: 1,
                    detail: format!(
                        "test function count decreased: {} -> {}",
                        bef.test_fn_count, after.test_fn_count
                    ),
                });
            }
            if after.assertion_count < bef.assertion_count {
                deltas.push(AppeasementDelta {
                    kind: AppeasementKind::AssertionWeakening,
                    file: after.path.clone(),
                    line: 1,
                    detail: format!(
                        "assertion count decreased: {} -> {}",
                        bef.assertion_count, after.assertion_count
                    ),
                });
            }
            if let Some(braw) = before_raw {
                let b_eq = count_token_occurrences(braw, "assert_eq!");
                let a_eq = count_token_occurrences(after_raw, "assert_eq!");
                let b_ok = count_token_occurrences(braw, "is_ok()");
                let a_ok = count_token_occurrences(after_raw, "is_ok()");
                let b_as = count_token_occurrences(braw, "assert!(");
                let a_as = count_token_occurrences(after_raw, "assert!(");
                if a_eq < b_eq && (a_ok > b_ok || a_as > b_as) {
                    deltas.push(AppeasementDelta {
                        kind: AppeasementKind::AssertionWeakening,
                        file: after.path.clone(),
                        line: 1,
                        detail: format!(
                            "assert_eq! weakened ({b_eq} -> {a_eq}) with is_ok()/assert! growth"
                        ),
                    });
                }
            }
        }
    }

    deltas
}

pub fn detect_shallow_split_appeasement(
    new_sibling_files: &[String],
    before_files: &[ParsedFile],
    after_files: &[ParsedFile],
) -> Vec<AppeasementDelta> {
    if new_sibling_files.is_empty() {
        return Vec::new();
    }
    let before_pub_super: usize = before_files
        .iter()
        .flat_map(|f| f.types.iter())
        .map(|t| t.pub_super_fields)
        .sum();
    let after_pub_super: usize = after_files
        .iter()
        .flat_map(|f| f.types.iter())
        .map(|t| t.pub_super_fields)
        .sum();
    let before_high_arity: usize = before_files
        .iter()
        .flat_map(|f| f.callables.iter())
        .filter(|c| c.param_count >= 8)
        .count();
    let after_high_arity: usize = after_files
        .iter()
        .flat_map(|f| f.callables.iter())
        .filter(|c| c.param_count >= 8)
        .count();

    let mut deltas = Vec::new();
    let file = normalize_slashes(&new_sibling_files[0]);
    if after_pub_super > before_pub_super {
        deltas.push(AppeasementDelta {
            kind: AppeasementKind::ShallowSplit,
            file: file.clone(),
            line: 1,
            detail: format!(
                "new sibling file(s) added while pub(super)/pub(in ...) fields increased: {before_pub_super} -> {after_pub_super}"
            ),
        });
    }
    if after_high_arity > before_high_arity {
        deltas.push(AppeasementDelta {
            kind: AppeasementKind::ShallowSplit,
            file,
            line: 1,
            detail: format!(
                "new sibling file(s) added while >=8-param callables increased: {before_high_arity} -> {after_high_arity}"
            ),
        });
    }
    deltas
}

fn range_overlaps_lines(start: usize, end: usize, lines: &BTreeSet<usize>) -> bool {
    lines.range(start..=end).next().is_some()
}

pub fn find_lifecycle_pairs(
    parsed: &ParsedFile,
    added_lines: &BTreeSet<usize>,
) -> Vec<LifecyclePairHint> {
    if added_lines.is_empty() {
        return Vec::new();
    }
    let mut seen = BTreeSet::new();
    let mut pairs = Vec::new();
    for c in &parsed.callables {
        let c_overlaps = range_overlaps_lines(c.start_line, c.end_line, added_lines);
        for (c_is_acq, counterpart_name) in find_lifecycle_counterpart_name(&c.name) {
            for other in &parsed.callables {
                if other.name != counterpart_name
                    || other.owner_type != c.owner_type
                    || (other.start_line == c.start_line && other.name == c.name)
                {
                    continue;
                }
                let o_overlaps =
                    range_overlaps_lines(other.start_line, other.end_line, added_lines);
                if !c_overlaps && !o_overlaps {
                    continue;
                }
                let (acq, rel) = if c_is_acq { (c, other) } else { (other, c) };
                let key = (
                    parsed.path.clone(),
                    acq.name.clone(),
                    acq.start_line,
                    rel.name.clone(),
                    rel.start_line,
                );
                if seen.insert(key) {
                    pairs.push(LifecyclePairHint {
                        file: parsed.path.clone(),
                        acquire_name: acq.name.clone(),
                        acquire_line: acq.start_line,
                        release_name: rel.name.clone(),
                        release_line: rel.start_line,
                    });
                }
            }
        }
    }
    pairs
}

pub fn find_coupled_field_peers(
    changed: &ParsedFile,
    added_lines: &BTreeSet<usize>,
    neighbors: &[ParsedFile],
) -> Vec<CoupledPeer> {
    let touched_fields: BTreeSet<&str> = changed
        .field_accesses
        .iter()
        .filter(|acc| added_lines.contains(&acc.line))
        .map(|acc| acc.field.as_str())
        .collect();
    if touched_fields.is_empty() {
        return Vec::new();
    }
    let changed_callables_on_added: BTreeSet<(&str, usize)> = changed
        .field_accesses
        .iter()
        .filter(|acc| added_lines.contains(&acc.line))
        .map(|acc| (acc.field.as_str(), acc.line))
        .collect();

    let mut seen = BTreeSet::new();
    let mut peers = Vec::new();
    for nb in neighbors {
        for acc in &nb.field_accesses {
            if !touched_fields.contains(acc.field.as_str()) {
                continue;
            }
            if nb.path == changed.path
                && changed_callables_on_added.contains(&(acc.field.as_str(), acc.line))
            {
                continue;
            }
            let callable = acc
                .enclosing_callable
                .clone()
                .unwrap_or_else(|| "<module>".to_string());
            let key = (
                nb.path.clone(),
                callable.clone(),
                acc.field.clone(),
                acc.line,
                acc.is_write,
            );
            if seen.insert(key) {
                peers.push(CoupledPeer {
                    file: nb.path.clone(),
                    callable,
                    field: acc.field.clone(),
                    line: acc.line,
                    is_write: acc.is_write,
                });
            }
        }
    }
    peers
}

pub fn discover_ancestor_configs(
    repo_root: &Path,
    rel_file: &str,
    gamma: f64,
) -> Vec<(usize, f64, String, LocalAgyConfig)> {
    let norm = normalize_slashes(rel_file);
    let mut dirs: Vec<String> = Vec::new();
    let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    // Parent directories from deepest (d=0) up to repo root.
    if parts.len() > 1 {
        for len in (1..parts.len()).rev() {
            dirs.push(parts[..len].join("/"));
        }
    }
    dirs.push(String::new()); // repo_root itself

    let mut found = Vec::new();
    for (distance, dir_rel) in dirs.into_iter().enumerate() {
        let dir_abs = if dir_rel.is_empty() {
            repo_root.to_path_buf()
        } else {
            repo_root.join(&dir_rel)
        };
        let weight = gamma.powi(distance as i32);
        for candidate in [".agy.toml", ".agy/project.toml"] {
            let full = dir_abs.join(candidate);
            if let Ok(text) = std::fs::read_to_string(&full) {
                if let Ok(cfg) = toml::from_str::<LocalAgyConfig>(&text) {
                    let cfg_rel = if dir_rel.is_empty() {
                        candidate.to_string()
                    } else {
                        format!("{dir_rel}/{candidate}")
                    };
                    found.push((distance, weight, cfg_rel, cfg));
                }
            }
        }
    }
    found
}

fn config_dir_prefix(cfg_rel: &str) -> &str {
    if let Some(p) = cfg_rel.strip_suffix("/.agy/project.toml") {
        p
    } else if cfg_rel == ".agy/project.toml" {
        ""
    } else {
        cfg_rel.strip_suffix("/.agy.toml").unwrap_or_default()
    }
}

pub fn match_weighted_routes(
    repo_root: &Path,
    changed_files: &[String],
    gamma: f64,
) -> Vec<WeightedRoute> {
    let mut merged: BTreeMap<(String, Option<String>), WeightedRoute> = BTreeMap::new();

    for rel in changed_files {
        let norm_file = normalize_slashes(rel);
        let configs = discover_ancestor_configs(repo_root, &norm_file, gamma);
        for (distance, weight, cfg_rel, cfg) in configs {
            let dir_prefix = config_dir_prefix(&cfg_rel);
            let rel_to_cfg = if dir_prefix.is_empty() {
                norm_file.as_str()
            } else {
                norm_file
                    .strip_prefix(dir_prefix)
                    .and_then(|s| s.strip_prefix('/'))
                    .unwrap_or(norm_file.as_str())
            };
            for entry in cfg.routes {
                let matched = entry.paths.iter().any(|pat| {
                    let Ok(glob) = Glob::new(pat) else {
                        return false;
                    };
                    let matcher = glob.compile_matcher();
                    matcher.is_match(rel_to_cfg) || matcher.is_match(&norm_file)
                });
                if !matched {
                    continue;
                }
                let key = (cfg_rel.clone(), entry.compile_db.clone());
                let slot = merged.entry(key).or_insert_with(|| WeightedRoute {
                    source_config: cfg_rel.clone(),
                    distance,
                    weight,
                    skills: Vec::new(),
                    local_docs: Vec::new(),
                    compile_db: entry.compile_db.clone(),
                });
                if weight > slot.weight {
                    slot.weight = weight;
                    slot.distance = distance;
                }
                for s in entry.skills {
                    if !slot.skills.contains(&s) {
                        slot.skills.push(s);
                    }
                }
                for d in entry.local_docs {
                    if !slot.local_docs.contains(&d) {
                        slot.local_docs.push(d);
                    }
                }
            }
        }
    }

    let mut routes: Vec<WeightedRoute> = merged.into_values().collect();
    routes.sort_by(|a, b| {
        b.weight
            .partial_cmp(&a.weight)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.distance.cmp(&b.distance))
            .then_with(|| a.source_config.cmp(&b.source_config))
    });
    routes
}

pub type ChangedFilePair = (
    Option<ParsedFile>,
    ParsedFile,
    Option<String>,
    String,
    BTreeSet<usize>,
);

pub fn build_rope_context(
    repo_root: &Path,
    changed_pairs: &[ChangedFilePair],
    new_files: &[String],
    neighbor_files: &[ParsedFile],
    gamma: f64,
) -> RopeContext {
    let mut appeasements = Vec::new();
    let mut field_peers = Vec::new();
    let mut lifecycle_pairs = Vec::new();
    let mut changed_paths = Vec::new();
    let mut before_files = Vec::new();
    let mut after_files = Vec::new();

    for (before, after, before_raw, after_raw, added_lines) in changed_pairs {
        appeasements.extend(detect_appeasements(
            before.as_ref(),
            after,
            before_raw.as_deref(),
            after_raw,
        ));
        lifecycle_pairs.extend(find_lifecycle_pairs(after, added_lines));
        field_peers.extend(find_coupled_field_peers(after, added_lines, neighbor_files));
        changed_paths.push(after.path.clone());
        if let Some(bef) = before {
            before_files.push(bef.clone());
        }
        after_files.push(after.clone());
    }

    appeasements.extend(detect_shallow_split_appeasement(
        new_files,
        &before_files,
        &after_files,
    ));

    let weighted_routes = match_weighted_routes(repo_root, &changed_paths, gamma);
    let distant_layer_notes: Vec<String> = weighted_routes
        .iter()
        .filter(|r| r.distance >= 2)
        .map(|r| {
            format!(
                "d={} w={:.3} {} (skills: {})",
                r.distance,
                r.weight,
                r.source_config,
                r.skills.join(",")
            )
        })
        .collect();

    RopeContext {
        appeasements,
        field_peers,
        lifecycle_pairs,
        weighted_routes,
        distant_layer_notes,
    }
}
