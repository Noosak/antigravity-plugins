use crate::cst::{find_lifecycle_counterpart_name, is_test_path, normalize_slashes};
use crate::types::{
    AppeasementDelta, AppeasementKind, CoupledPeer, Lang, LifecyclePairHint, LocalAgyConfig,
    ParsedFile, RopeContext, WeightedRoute,
};
use globset::Glob;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn strip_tla_comments(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    let mut in_string = false;
    while i < bytes.len() {
        if in_string {
            let b = bytes[i];
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(' ');
                out.push(' ');
                i += 2;
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            out.push(if b == b'\n' { '\n' } else { ' ' });
            i += 1;
            continue;
        }
        if block_depth > 0 {
            if bytes[i] == b'(' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                block_depth += 1;
                out.push(' ');
                out.push(' ');
                i += 2;
                continue;
            }
            if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b')' {
                block_depth -= 1;
                out.push(' ');
                out.push(' ');
                i += 2;
                continue;
            }
            out.push(if bytes[i] == b'\n' { '\n' } else { ' ' });
            i += 1;
            continue;
        }
        if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'(' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            block_depth = 1;
            out.push(' ');
            out.push(' ');
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            in_string = true;
            out.push(' ');
            i += 1;
            continue;
        }
        let ch = raw[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn count_tla_spec_contracts(raw: &str) -> (usize, usize) {
    let stripped = strip_tla_comments(raw);
    let mut invariants = 0usize;
    let mut theorems = 0usize;
    for line in stripped.lines() {
        let t = line.trim_start();
        if let Some(rest) = t.strip_prefix("INVARIANT") {
            if rest.is_empty() || rest.starts_with(|c: char| c.is_whitespace()) {
                invariants += 1;
            }
        } else if let Some(rest) = t.strip_prefix("THEOREM") {
            if rest.is_empty() || rest.starts_with(|c: char| c.is_whitespace()) {
                theorems += 1;
            }
        }
    }
    (invariants, theorems)
}

fn is_tlc_cfg_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "SPECIFICATION"
            | "INIT"
            | "NEXT"
            | "CONSTRAINT"
            | "CONSTRAINTS"
            | "ACTION_CONSTRAINT"
            | "ACTION_CONSTRAINTS"
            | "SYMMETRY"
            | "VIEW"
            | "CHECK_DEADLOCK"
            | "CONSTANTS"
            | "CONSTANT"
            | "ALIAS"
            | "POSTCONDITION"
            | "PROPERTY"
            | "PROPERTIES"
            | "INVARIANT"
            | "INVARIANTS"
    )
}

fn count_tla_cfg_contracts(raw: &str) -> (usize, usize) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        None,
        Invariant,
        Property,
    }
    let stripped = strip_tla_comments(raw);
    let mut section = Section::None;
    let mut invariants = 0usize;
    let mut properties = 0usize;
    for tok in stripped.split_whitespace() {
        match tok {
            "INVARIANT" | "INVARIANTS" => section = Section::Invariant,
            "PROPERTY" | "PROPERTIES" => section = Section::Property,
            _ if is_tlc_cfg_keyword(tok) => section = Section::None,
            _ => match section {
                Section::Invariant => invariants += 1,
                Section::Property => properties += 1,
                Section::None => {}
            },
        }
    }
    (invariants, properties)
}

fn strip_smt2_comments_and_strings(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut in_pipe_sym = false;
    while i < bytes.len() {
        if in_string {
            if bytes[i] == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    out.push(' ');
                    out.push(' ');
                    i += 2;
                    continue;
                }
                in_string = false;
            }
            out.push(if bytes[i] == b'\n' { '\n' } else { ' ' });
            i += 1;
            continue;
        }
        if in_pipe_sym {
            if bytes[i] == b'|' {
                in_pipe_sym = false;
            }
            out.push(if bytes[i] == b'\n' { '\n' } else { ' ' });
            i += 1;
            continue;
        }
        match bytes[i] {
            b';' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' => {
                in_string = true;
                out.push(' ');
                i += 1;
            }
            b'|' => {
                in_pipe_sym = true;
                out.push(' ');
                i += 1;
            }
            _ => {
                let ch = raw[i..].chars().next().unwrap_or(' ');
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    out
}

fn is_smt2_sym_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'_' | b'~'
                | b'!'
                | b'@'
                | b'$'
                | b'%'
                | b'^'
                | b'&'
                | b'*'
                | b'+'
                | b'='
                | b'<'
                | b'>'
                | b'.'
                | b'?'
                | b'/'
                | b'-'
        )
}

fn count_smt2_asserts(raw: &str) -> usize {
    let cleaned = strip_smt2_comments_and_strings(raw);
    let bytes = cleaned.as_bytes();
    let mut count = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'(' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if bytes[j..].starts_with(b"assert") {
                let after = j + 6;
                if after >= bytes.len() || !is_smt2_sym_char(bytes[after]) {
                    count += 1;
                    i = after;
                    continue;
                }
            }
        }
        i += 1;
    }
    count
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

    // 3. AssertionWeakening: test/assertion drop or assert_eq! -> is_ok()/assert!, plus .tla/.cfg/.smt2.
    let ext = Path::new(&after.path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();

    if matches!(ext.as_str(), "tla" | "cfg" | "smt2") {
        deltas.extend(detect_formal_contract_weakening(
            &after.path,
            before_raw,
            Some(after_raw),
        ));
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
                let b_eq = bef.eq_assertion_count;
                let a_eq = after.eq_assertion_count;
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

fn parent_dir_key(path: &str) -> String {
    let norm = normalize_slashes(path);
    match norm.rsplit_once('/') {
        Some((dir, _)) => dir.to_string(),
        None => String::new(),
    }
}

pub fn detect_shallow_split_appeasement(
    new_sibling_files: &[String],
    before_files: &[ParsedFile],
    after_files: &[ParsedFile],
) -> Vec<AppeasementDelta> {
    detect_shallow_split_appeasement_with_arity(new_sibling_files, before_files, after_files, 8)
}

pub fn detect_shallow_split_appeasement_with_arity(
    new_sibling_files: &[String],
    before_files: &[ParsedFile],
    after_files: &[ParsedFile],
    max_arity: usize,
) -> Vec<AppeasementDelta> {
    let before_dirs: BTreeSet<String> = before_files
        .iter()
        .filter(|f| !is_test_path(&f.path))
        .map(|f| parent_dir_key(&f.path))
        .collect();
    let real_siblings: Vec<String> = new_sibling_files
        .iter()
        .filter(|p| {
            Lang::from_path(Path::new(p.as_str())).is_some()
                && !is_test_path(p)
                && before_dirs.contains(&parent_dir_key(p))
        })
        .cloned()
        .collect();
    if real_siblings.is_empty() {
        return Vec::new();
    }
    let before_pub_super: usize = before_files
        .iter()
        .filter(|f| !is_test_path(&f.path))
        .flat_map(|f| f.types.iter())
        .map(|t| t.pub_super_fields)
        .sum();
    let after_pub_super: usize = after_files
        .iter()
        .filter(|f| !is_test_path(&f.path))
        .flat_map(|f| f.types.iter())
        .map(|t| t.pub_super_fields)
        .sum();
    let before_high_arity: usize = before_files
        .iter()
        .filter(|f| !is_test_path(&f.path))
        .flat_map(|f| f.callables.iter())
        .filter(|c| !c.is_test && c.param_count >= max_arity)
        .count();
    let after_high_arity: usize = after_files
        .iter()
        .filter(|f| !is_test_path(&f.path))
        .flat_map(|f| f.callables.iter())
        .filter(|c| !c.is_test && c.param_count >= max_arity)
        .count();

    let mut deltas = Vec::new();
    let file = normalize_slashes(&real_siblings[0]);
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
                "new sibling file(s) added while >={max_arity}-param callables increased: {before_high_arity} -> {after_high_arity}"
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

pub fn detect_formal_contract_weakening(
    rel_path: &str,
    before_raw: Option<&str>,
    after_raw: Option<&str>,
) -> Vec<AppeasementDelta> {
    let Some(braw) = before_raw else {
        return Vec::new();
    };
    let norm = normalize_slashes(rel_path);
    let ext = Path::new(&norm)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    let deleted = after_raw.is_none_or(|s| s.trim().is_empty());
    let araw = if deleted { "" } else { after_raw.unwrap_or("") };
    let mut deltas = Vec::new();

    match ext.as_str() {
        "tla" => {
            let (bi, bt) = count_tla_spec_contracts(braw);
            let (ai, at) = count_tla_spec_contracts(araw);
            if ai < bi {
                deltas.push(AppeasementDelta {
                    kind: AppeasementKind::AssertionWeakening,
                    file: norm.clone(),
                    line: 1,
                    detail: if deleted {
                        format!("TLA+ spec deleted/emptied (INVARIANT {bi} -> 0)")
                    } else {
                        format!("TLA+ INVARIANT count decreased: {bi} -> {ai}")
                    },
                });
            }
            if at < bt {
                deltas.push(AppeasementDelta {
                    kind: AppeasementKind::AssertionWeakening,
                    file: norm,
                    line: 1,
                    detail: if deleted {
                        format!("TLA+ spec deleted/emptied (THEOREM {bt} -> 0)")
                    } else {
                        format!("TLA+ THEOREM count decreased: {bt} -> {at}")
                    },
                });
            }
        }
        "cfg" => {
            let (bi, bp) = count_tla_cfg_contracts(braw);
            let (ai, ap) = count_tla_cfg_contracts(araw);
            if ai < bi {
                deltas.push(AppeasementDelta {
                    kind: AppeasementKind::AssertionWeakening,
                    file: norm.clone(),
                    line: 1,
                    detail: if deleted {
                        format!("TLC cfg deleted/emptied (INVARIANT {bi} -> 0)")
                    } else {
                        format!("TLC cfg INVARIANT count decreased: {bi} -> {ai}")
                    },
                });
            }
            if ap < bp {
                deltas.push(AppeasementDelta {
                    kind: AppeasementKind::AssertionWeakening,
                    file: norm,
                    line: 1,
                    detail: if deleted {
                        format!("TLC cfg deleted/emptied (PROPERTY {bp} -> 0)")
                    } else {
                        format!("TLC cfg PROPERTY count decreased: {bp} -> {ap}")
                    },
                });
            }
        }
        "smt2" => {
            let bc = count_smt2_asserts(braw);
            let ac = count_smt2_asserts(araw);
            if ac < bc {
                deltas.push(AppeasementDelta {
                    kind: AppeasementKind::AssertionWeakening,
                    file: norm,
                    line: 1,
                    detail: if deleted {
                        format!("SMT2 contract deleted/emptied ((assert ...) {bc} -> 0)")
                    } else {
                        format!("SMT2 (assert ...) count decreased: {bc} -> {ac}")
                    },
                });
            }
        }
        _ => {}
    }

    deltas
}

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
