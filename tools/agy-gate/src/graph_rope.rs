use crate::cst::{
    find_lifecycle_counterparts_dir, is_test_path, matches_any_glob, normalize_slashes,
    strip_declarative_comments,
};
use crate::types::{
    AppeasementDelta, AppeasementKind, ContractGrammarSpec, CoupledPeer, FieldAccess, Lang,
    LifecyclePairHint, LocalAgyConfig, ParsedFile, RopeContext, TriageConfig, WeightedRoute,
};
use globset::Glob;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const GENERIC_FIELD_NAMES: &[&str] = &[
    "name", "path", "kind", "line", "file", "data", "size", "code", "text", "args", "mode", "info",
    "body", "root", "head", "tail", "item", "next", "prev", "node", "meta", "opts", "conf",
];

const HOP2_SKIP_CALLABLES: &[&str] = &[
    "new", "fmt", "drop", "clone", "default", "from", "into", "get", "set", "len", "run", "main",
    "path",
];

const HOP2_MAX_ENTRIES: usize = 24;

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn is_best_effort_cleanup(txt: &str) -> bool {
    let norm = normalize_ws(txt);
    let trimmed = norm.trim_end_matches(';').trim();
    let Some(rhs) = trimmed.strip_prefix("let _ = ") else {
        return false;
    };
    if rhs.contains(';') {
        return false;
    }
    rhs.ends_with(".kill()")
        || rhs.ends_with(".wait()")
        || rhs.starts_with("fs::remove_file(")
        || rhs.starts_with("std::fs::remove_file(")
        || rhs.starts_with("fs::remove_dir_all(")
        || rhs.starts_with("std::fs::remove_dir_all(")
}

fn strip_tla_comments(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    let mut in_string = false;
    while i < bytes.len() {
        if in_string {
            i = advance_tla_string(bytes, i, &mut in_string, &mut out);
        } else if block_depth > 0 {
            i = advance_tla_block_comment(bytes, i, &mut block_depth, &mut out);
        } else if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'*') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i] == b'(' && bytes.get(i + 1) == Some(&b'*') {
            block_depth = 1;
            out.push_str("  ");
            i += 2;
        } else if bytes[i] == b'"' {
            in_string = true;
            out.push(' ');
            i += 1;
        } else {
            let ch = raw[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn advance_tla_string(bytes: &[u8], i: usize, in_string: &mut bool, out: &mut String) -> usize {
    let b = bytes[i];
    if b == b'\\' && i + 1 < bytes.len() {
        out.push_str("  ");
        return i + 2;
    }
    if b == b'"' {
        *in_string = false;
    }
    out.push(if b == b'\n' { '\n' } else { ' ' });
    i + 1
}

fn advance_tla_block_comment(
    bytes: &[u8],
    i: usize,
    block_depth: &mut usize,
    out: &mut String,
) -> usize {
    if bytes[i] == b'(' && bytes.get(i + 1) == Some(&b'*') {
        *block_depth += 1;
        out.push_str("  ");
        return i + 2;
    }
    if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b')') {
        *block_depth -= 1;
        out.push_str("  ");
        return i + 2;
    }
    out.push(if bytes[i] == b'\n' { '\n' } else { ' ' });
    i + 1
}

fn count_tla_spec_contracts(raw: &str) -> (usize, usize) {
    let stripped = strip_tla_comments(raw);
    let mut invariants = 0usize;
    let mut theorems = 0usize;
    for line in stripped.lines() {
        let t = line.trim_start();
        if t.strip_prefix("INVARIANT")
            .is_some_and(|r| r.is_empty() || r.starts_with(char::is_whitespace))
        {
            invariants += 1;
        } else if t
            .strip_prefix("THEOREM")
            .is_some_and(|r| r.is_empty() || r.starts_with(char::is_whitespace))
        {
            theorems += 1;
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

struct TlcCfgInfo {
    invariants: usize,
    properties: usize,
    constraints: usize,
    check_deadlock_false: bool,
}

fn parse_tla_cfg_info(raw: &str) -> TlcCfgInfo {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        None,
        Invariant,
        Property,
        Constraint,
        CheckDeadlock,
    }
    let stripped = strip_tla_comments(raw);
    let mut section = Section::None;
    let mut info = TlcCfgInfo {
        invariants: 0,
        properties: 0,
        constraints: 0,
        check_deadlock_false: false,
    };
    for tok in stripped.split_whitespace() {
        match tok {
            "INVARIANT" | "INVARIANTS" => section = Section::Invariant,
            "PROPERTY" | "PROPERTIES" => section = Section::Property,
            "CONSTRAINT" | "CONSTRAINTS" | "ACTION_CONSTRAINT" | "ACTION_CONSTRAINTS" => {
                section = Section::Constraint;
            }
            "CHECK_DEADLOCK" => section = Section::CheckDeadlock,
            _ if is_tlc_cfg_keyword(tok) => section = Section::None,
            _ => match section {
                Section::Invariant => info.invariants += 1,
                Section::Property => info.properties += 1,
                Section::Constraint => info.constraints += 1,
                Section::CheckDeadlock => {
                    if tok.eq_ignore_ascii_case("FALSE") {
                        info.check_deadlock_false = true;
                    }
                    section = Section::None;
                }
                Section::None => {}
            },
        }
    }
    info
}

fn strip_smt2_comments_and_strings(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut in_pipe_sym = false;
    while i < bytes.len() {
        if in_string {
            i = advance_smt2_string(bytes, i, &mut in_string, &mut out);
        } else if in_pipe_sym {
            if bytes[i] == b'|' {
                in_pipe_sym = false;
            }
            out.push(if bytes[i] == b'\n' { '\n' } else { ' ' });
            i += 1;
        } else if bytes[i] == b';' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i] == b'"' {
            in_string = true;
            out.push(' ');
            i += 1;
        } else if bytes[i] == b'|' {
            in_pipe_sym = true;
            out.push(' ');
            i += 1;
        } else {
            let ch = raw[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn advance_smt2_string(bytes: &[u8], i: usize, in_string: &mut bool, out: &mut String) -> usize {
    if bytes[i] == b'"' && bytes.get(i + 1) == Some(&b'"') {
        out.push_str("  ");
        return i + 2;
    }
    if bytes[i] == b'"' {
        *in_string = false;
    }
    out.push(if bytes[i] == b'\n' { '\n' } else { ' ' });
    i + 1
}

fn is_smt2_sym_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'_' | b'~' | b'!' | b'@' | b'$' | b'%' | b'^' | b'&' | b'*' | b'+' | b'=' | b'<'
                | b'>' | b'.' | b'?' | b'/' | b'-'
        )
}

fn count_smt2_asserts(raw: &str) -> usize {
    let cleaned = strip_smt2_comments_and_strings(raw);
    let bytes = cleaned.as_bytes();
    let mut count = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'(' {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if bytes[j..].starts_with(b"assert")
            && bytes.get(j + 6).is_none_or(|&b| !is_smt2_sym_char(b))
        {
            count += 1;
            i = j + 6;
        } else {
            i += 1;
        }
    }
    count
}

fn diff_multiset_hits(
    before: &[(usize, String)],
    after: &[(usize, String)],
    file: &str,
    kind: AppeasementKind,
    label: &str,
    exempt: impl Fn(&str) -> bool,
) -> Vec<AppeasementDelta> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for (_, txt) in before {
        *counts.entry(normalize_ws(txt)).or_insert(0) += 1;
    }
    let mut deltas = Vec::new();
    for (line, txt) in after {
        if exempt(txt) {
            continue;
        }
        let key = normalize_ws(txt);
        if let Some(cnt) = counts.get_mut(&key).filter(|c| **c > 0) {
            *cnt -= 1;
            continue;
        }
        deltas.push(AppeasementDelta {
            kind,
            file: file.to_string(),
            line: *line,
            detail: format!("{label}: {txt}"),
        });
    }
    deltas
}

fn detect_test_weakening(
    before: &ParsedFile,
    after: &ParsedFile,
    before_raw: Option<&str>,
    after_raw: &str,
) -> Vec<AppeasementDelta> {
    let relevant = is_test_path(&after.path)
        || before.test_fn_count > 0
        || after.test_fn_count > 0
        || before.assertion_count > 0
        || after.assertion_count > 0;
    if !relevant {
        return Vec::new();
    }
    let mut deltas = Vec::new();
    if after.test_fn_count < before.test_fn_count {
        deltas.push(AppeasementDelta {
            kind: AppeasementKind::AssertionWeakening,
            file: after.path.clone(),
            line: 1,
            detail: format!(
                "test function count decreased: {} -> {}",
                before.test_fn_count, after.test_fn_count
            ),
        });
    }
    if after.assertion_count < before.assertion_count {
        deltas.push(AppeasementDelta {
            kind: AppeasementKind::AssertionWeakening,
            file: after.path.clone(),
            line: 1,
            detail: format!(
                "assertion count decreased: {} -> {}",
                before.assertion_count, after.assertion_count
            ),
        });
    }
    let Some(braw) = before_raw else {
        return deltas;
    };
    let (b_eq, a_eq) = (before.eq_assertion_count, after.eq_assertion_count);
    let grew_weak = after_raw.matches("is_ok()").count() > braw.matches("is_ok()").count()
        || after_raw.matches("assert!(").count() > braw.matches("assert!(").count();
    if a_eq < b_eq && grew_weak {
        deltas.push(AppeasementDelta {
            kind: AppeasementKind::AssertionWeakening,
            file: after.path.clone(),
            line: 1,
            detail: format!("assert_eq! weakened ({b_eq} -> {a_eq}) with is_ok()/assert! growth"),
        });
    }
    deltas
}

const TLC_CFG_ANCHOR_KEYWORDS: &[&str] = &[
    "SPECIFICATION", "INIT", "NEXT", "INVARIANT", "INVARIANTS",
    "PROPERTY", "PROPERTIES", "CHECK_DEADLOCK",
];

fn path_ext_lower(path: &str) -> String {
    Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default()
}

pub fn is_tlc_cfg_contract(rel_path: &str, raw: Option<&str>) -> bool {
    let norm = normalize_slashes(rel_path).to_ascii_lowercase();
    if path_ext_lower(&norm) != "cfg" {
        return false;
    }
    let seg_count = norm.split('/').count();
    if seg_count > 1
        && norm
            .split('/')
            .take(seg_count - 1)
            .any(|seg| matches!(seg, "formal" | "specs" | "tla"))
    {
        return true;
    }
    let Some(text) = raw else {
        return false;
    };
    strip_tla_comments(text).lines().any(|line| {
        let trimmed = line.trim_start();
        TLC_CFG_ANCHOR_KEYWORDS.iter().any(|kw| {
            trimmed
                .strip_prefix(kw)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
        })
    })
}

fn contract_grammar_matches(g: &ContractGrammarSpec, norm: &str, raw: Option<&str>) -> bool {
    let ext = path_ext_lower(norm);
    let ext_hit = !ext.is_empty()
        && g.extensions.iter().any(|e| e.trim_start_matches('.').eq_ignore_ascii_case(&ext));
    let glob_hit = matches_any_glob(norm, &g.globs);
    if !ext_hit && !glob_hit {
        return false;
    }
    let Some(guard) = g.content_guard_regex.as_deref() else {
        return true;
    };
    let Some(text) = raw else {
        return false;
    };
    let clean = strip_declarative_comments(text, g.line_comment.as_deref(), g.block_comment.as_ref());
    Regex::new(guard).is_ok_and(|re| re.is_match(&clean))
}

pub fn is_contract_file(rel_path: &str, raw: Option<&str>, grammars: &[ContractGrammarSpec]) -> bool {
    let norm = normalize_slashes(rel_path);
    let ext = path_ext_lower(&norm);
    if matches!(ext.as_str(), "tla" | "smt2") || is_tlc_cfg_contract(&norm, raw) {
        return true;
    }
    grammars.iter().any(|g| contract_grammar_matches(g, &norm, raw))
}

fn appeasement_kind_tag(kind: AppeasementKind) -> u8 {
    match kind {
        AppeasementKind::LintGag => 0,
        AppeasementKind::ErrorSwallow => 1,
        AppeasementKind::AssertionWeakening => 2,
        AppeasementKind::ShallowSplit => 3,
    }
}

fn collect_appeasement_hits(parsed: Option<&ParsedFile>, kind: AppeasementKind) -> Vec<(usize, String)> {
    let Some(p) = parsed else {
        return Vec::new();
    };
    p.rule_hits
        .iter()
        .filter(|h| h.appeasement.is_some_and(|k| appeasement_kind_tag(k) == appeasement_kind_tag(kind)))
        .map(|h| (h.line, h.snippet.clone()))
        .collect()
}

pub fn detect_appeasements(
    before: Option<&ParsedFile>,
    after: &ParsedFile,
    before_raw: Option<&str>,
    after_raw: &str,
) -> Vec<AppeasementDelta> {
    detect_appeasements_with_grammars(before, after, before_raw, after_raw, &[])
}

fn detect_appeasements_with_grammars(
    before: Option<&ParsedFile>,
    after: &ParsedFile,
    before_raw: Option<&str>,
    after_raw: &str,
    grammars: &[ContractGrammarSpec],
) -> Vec<AppeasementDelta> {
    let bef_gags = collect_appeasement_hits(before, AppeasementKind::LintGag);
    let aft_gags = collect_appeasement_hits(Some(after), AppeasementKind::LintGag);
    let mut deltas = diff_multiset_hits(
        &bef_gags,
        &aft_gags,
        &after.path,
        AppeasementKind::LintGag,
        "new lint suppression",
        |_| false,
    );
    if !is_test_path(&after.path) {
        let bef_sw = collect_appeasement_hits(before, AppeasementKind::ErrorSwallow);
        let aft_sw = collect_appeasement_hits(Some(after), AppeasementKind::ErrorSwallow);
        deltas.extend(diff_multiset_hits(
            &bef_sw,
            &aft_sw,
            &after.path,
            AppeasementKind::ErrorSwallow,
            "new error swallow",
            is_best_effort_cleanup,
        ));
    }
    for (kind, label) in [
        (AppeasementKind::AssertionWeakening, "new assertion weakening"),
        (AppeasementKind::ShallowSplit, "new shallow split"),
    ] {
        let bef_k = collect_appeasement_hits(before, kind);
        let aft_k = collect_appeasement_hits(Some(after), kind);
        deltas.extend(diff_multiset_hits(&bef_k, &aft_k, &after.path, kind, label, |_| false));
    }
    let ext = path_ext_lower(&after.path);
    let raw_hint = before_raw.or(Some(after_raw));
    let is_builtin_contract = matches!(ext.as_str(), "tla" | "smt2") || is_tlc_cfg_contract(&after.path, raw_hint);
    if is_contract_file(&after.path, raw_hint, grammars) {
        deltas.extend(detect_formal_contract_weakening_with_config(
            &after.path,
            before_raw,
            Some(after_raw),
            grammars,
        ));
    }
    if !is_builtin_contract {
        if let Some(bef) = before {
            deltas.extend(detect_test_weakening(bef, after, before_raw, after_raw));
        }
    }
    deltas
}

fn parent_dir_key(path: &str) -> String {
    let norm = normalize_slashes(path);
    norm.rsplit_once('/').map(|(d, _)| d.to_string()).unwrap_or_default()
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
    let before_pub: usize = before_files
        .iter()
        .filter(|f| !is_test_path(&f.path))
        .flat_map(|f| f.types.iter())
        .map(|t| t.pub_super_fields)
        .sum();
    let after_pub: usize = after_files
        .iter()
        .filter(|f| !is_test_path(&f.path))
        .flat_map(|f| f.types.iter())
        .map(|t| t.pub_super_fields)
        .sum();
    let before_arity = count_high_arity(before_files, max_arity);
    let after_arity = count_high_arity(after_files, max_arity);

    let mut deltas = Vec::new();
    let file = normalize_slashes(&real_siblings[0]);
    if after_pub > before_pub {
        deltas.push(AppeasementDelta {
            kind: AppeasementKind::ShallowSplit,
            file: file.clone(),
            line: 1,
            detail: format!(
                "new sibling file(s) added while pub(super)/pub(in ...) fields increased: {before_pub} -> {after_pub}"
            ),
        });
    }
    if after_arity > before_arity {
        deltas.push(AppeasementDelta {
            kind: AppeasementKind::ShallowSplit,
            file,
            line: 1,
            detail: format!(
                "new sibling file(s) added while >={max_arity}-param callables increased: {before_arity} -> {after_arity}"
            ),
        });
    }
    deltas
}

fn count_high_arity(files: &[ParsedFile], max_arity: usize) -> usize {
    files
        .iter()
        .filter(|f| !is_test_path(&f.path))
        .flat_map(|f| f.callables.iter())
        .filter(|c| !c.is_test && c.param_count >= max_arity)
        .count()
}

fn range_overlaps_lines(start: usize, end: usize, lines: &BTreeSet<usize>) -> bool {
    lines.range(start..=end).next().is_some()
}

struct LifecycleMatchCtx<'a> {
    parsed: &'a ParsedFile,
    added_lines: &'a BTreeSet<usize>,
    seen: BTreeSet<(String, String, usize, String, usize)>,
    pairs: Vec<LifecyclePairHint>,
}

impl<'a> LifecycleMatchCtx<'a> {
    fn collect_for(&mut self, c: &crate::types::CallableNode, c_is_acq: bool, counterpart: &str, c_overlaps: bool) {
        for other in &self.parsed.callables {
            if other.name != counterpart
                || other.owner_type != c.owner_type
                || (other.start_line == c.start_line && other.name == c.name)
            {
                continue;
            }
            let o_overlaps = range_overlaps_lines(other.start_line, other.end_line, self.added_lines);
            if !c_overlaps && !o_overlaps {
                continue;
            }
            let (acq, rel) = if c_is_acq { (c, other) } else { (other, c) };
            let key = (
                self.parsed.path.clone(),
                acq.name.clone(),
                acq.start_line,
                rel.name.clone(),
                rel.start_line,
            );
            if self.seen.insert(key) {
                self.pairs.push(LifecyclePairHint {
                    file: self.parsed.path.clone(),
                    acquire_name: acq.name.clone(),
                    acquire_line: acq.start_line,
                    release_name: rel.name.clone(),
                    release_line: rel.start_line,
                });
            }
        }
    }
}

pub fn find_lifecycle_pairs(
    parsed: &ParsedFile,
    added_lines: &BTreeSet<usize>,
) -> Vec<LifecyclePairHint> {
    find_lifecycle_pairs_with_config(parsed, added_lines, &[])
}

pub fn find_lifecycle_pairs_with_config(
    parsed: &ParsedFile,
    added_lines: &BTreeSet<usize>,
    pairs: &[[String; 2]],
) -> Vec<LifecyclePairHint> {
    if added_lines.is_empty() {
        return Vec::new();
    }
    let mut ctx = LifecycleMatchCtx {
        parsed,
        added_lines,
        seen: BTreeSet::new(),
        pairs: Vec::new(),
    };
    for c in &parsed.callables {
        let c_overlaps = range_overlaps_lines(c.start_line, c.end_line, added_lines);
        for (c_is_acq, counterpart) in find_lifecycle_counterparts_dir(&c.name, pairs) {
            ctx.collect_for(c, c_is_acq, &counterpart, c_overlaps);
        }
    }
    ctx.pairs
}

struct FieldOwnerIndex<'a> {
    type_fields: BTreeMap<(&'static str, &'a str), BTreeSet<&'a str>>,
    unique_owner: BTreeMap<(&'static str, &'a str), &'a str>,
}

impl<'a> FieldOwnerIndex<'a> {
    fn build(files: impl Iterator<Item = &'a ParsedFile>) -> Self {
        let mut type_fields: BTreeMap<(&'static str, &'a str), BTreeSet<&'a str>> = BTreeMap::new();
        let mut field_owners: BTreeMap<(&'static str, &'a str), BTreeSet<&'a str>> = BTreeMap::new();
        for f in files {
            let fam = f.lang.namespace_family();
            for ty in &f.types {
                let fset = type_fields.entry((fam, ty.name.as_str())).or_default();
                for field in &ty.fields {
                    fset.insert(field.as_str());
                    field_owners.entry((fam, field.as_str())).or_default().insert(ty.name.as_str());
                }
            }
        }
        let unique_owner = field_owners
            .into_iter()
            .filter(|&((_, field), ref owners)| {
                owners.len() == 1 && field.len() >= 4 && !GENERIC_FIELD_NAMES.contains(&field)
            })
            .filter_map(|(k, owners)| owners.into_iter().next().map(|owner| (k, owner)))
            .collect();
        Self {
            type_fields,
            unique_owner,
        }
    }

    fn resolve(&self, fam: &'static str, receiver_type: Option<&'a str>, field: &str) -> Option<&'a str> {
        if let Some(rt) = receiver_type {
            if let Some((&(_, declared), _)) = self
                .type_fields
                .get_key_value(&(fam, rt))
                .filter(|(_, fs)| fs.contains(field))
            {
                return Some(declared);
            }
        }
        self.unique_owner.get(&(fam, field)).copied()
    }
}

pub fn find_coupled_field_peers(
    changed: &ParsedFile,
    added_lines: &BTreeSet<usize>,
    neighbors: &[ParsedFile],
) -> Vec<CoupledPeer> {
    find_coupled_field_peers_weighted(changed, added_lines, neighbors, 0.5)
}

type NeighborFieldIndex<'a> =
    BTreeMap<(&'static str, &'a str, &'a str), Vec<(&'a ParsedFile, &'a FieldAccess)>>;

fn query_coupled_field_peers<'a>(
    changed: &'a ParsedFile,
    added_lines: &BTreeSet<usize>,
    index: &FieldOwnerIndex<'a>,
    nb_by_key: &NeighborFieldIndex<'a>,
    gamma: f64,
) -> Vec<CoupledPeer> {
    let fam_changed = changed.lang.namespace_family();
    let touched: BTreeSet<(&'static str, &'a str, &'a str)> = changed
        .field_accesses
        .iter()
        .filter(|acc| added_lines.contains(&acc.line))
        .filter_map(|acc| {
            let owner = index.resolve(fam_changed, acc.receiver_type.as_deref(), &acc.field)?;
            Some((fam_changed, owner, acc.field.as_str()))
        })
        .collect();
    if touched.is_empty() {
        return Vec::new();
    }
    let changed_positions: BTreeSet<(&str, usize)> = changed
        .field_accesses
        .iter()
        .filter(|acc| added_lines.contains(&acc.line))
        .map(|acc| (acc.field.as_str(), acc.line))
        .collect();

    let mut seen = BTreeSet::new();
    let mut peers = Vec::new();
    for key in touched {
        let Some(bucket) = nb_by_key.get(&key) else {
            continue;
        };
        for &(nb, acc) in bucket {
            if nb.path == changed.path && changed_positions.contains(&(acc.field.as_str(), acc.line)) {
                continue;
            }
            let callable = acc
                .enclosing_callable
                .clone()
                .unwrap_or_else(|| "<module>".to_string());
            let dkey = (nb.path.clone(), callable.clone(), key.1.to_string(), acc.field.clone());
            if seen.insert(dkey) {
                peers.push(CoupledPeer {
                    file: nb.path.clone(),
                    callable,
                    owner_type: key.1.to_string(),
                    field: acc.field.clone(),
                    line: acc.line,
                    is_write: acc.is_write,
                    weight: gamma,
                });
            }
        }
    }
    peers
}

fn build_neighbor_field_index<'a>(
    neighbors: &'a [ParsedFile],
    index: &FieldOwnerIndex<'a>,
) -> NeighborFieldIndex<'a> {
    let mut nb_by_key: NeighborFieldIndex<'a> = BTreeMap::new();
    for nb in neighbors {
        let nb_fam = nb.lang.namespace_family();
        for acc in &nb.field_accesses {
            if let Some(owner) = index.resolve(nb_fam, acc.receiver_type.as_deref(), &acc.field) {
                nb_by_key
                    .entry((nb_fam, owner, acc.field.as_str()))
                    .or_default()
                    .push((nb, acc));
            }
        }
    }
    nb_by_key
}

fn find_coupled_field_peers_weighted(
    changed: &ParsedFile,
    added_lines: &BTreeSet<usize>,
    neighbors: &[ParsedFile],
    gamma: f64,
) -> Vec<CoupledPeer> {
    let index = FieldOwnerIndex::build(std::iter::once(changed).chain(neighbors.iter()));
    let nb_by_key = build_neighbor_field_index(neighbors, &index);
    query_coupled_field_peers(changed, added_lines, &index, &nb_by_key, gamma)
}

fn collect_hop2_callers(
    changed_pairs: &[ChangedFilePair],
    neighbors: &[ParsedFile],
    gamma: f64,
) -> Vec<String> {
    let changed_paths: BTreeSet<&str> = changed_pairs.iter().map(|(_, a, _, _, _)| a.path.as_str()).collect();
    let mut mod_callables: BTreeSet<(&'static str, &str)> = BTreeSet::new();
    let mut mod_stems: BTreeSet<(&'static str, String)> = BTreeSet::new();
    for (_, after, _, _, added_lines) in changed_pairs {
        let fam = after.lang.namespace_family();
        if let Some(stem) = Path::new(&after.path).file_stem().and_then(|s| s.to_str()) {
            if stem.len() >= 3 {
                mod_stems.insert((fam, stem.to_string()));
            }
        }
        for c in &after.callables {
            if c.name.len() >= 4
                && !HOP2_SKIP_CALLABLES.contains(&c.name.as_str())
                && !GENERIC_FIELD_NAMES.contains(&c.name.as_str())
                && range_overlaps_lines(c.start_line, c.end_line, added_lines)
            {
                mod_callables.insert((fam, c.name.as_str()));
            }
        }
    }
    let w = gamma * gamma;
    let mut out = BTreeSet::new();
    for nb in neighbors {
        if changed_paths.contains(nb.path.as_str()) {
            continue;
        }
        let fam = nb.lang.namespace_family();
        for c in &nb.callables {
            if let Some(callee) = c.calls.iter().find(|cl| mod_callables.contains(&(fam, cl.as_str()))) {
                out.insert(format!("w={w:.2} {}:{} {} -> {callee}", nb.path, c.start_line, c.name));
            }
        }
        for imp in &nb.imports {
            let matches_stem = mod_stems.iter().any(|(mf, stem)| *mf == fam && import_targets_stem(&imp.target, stem));
            if matches_stem {
                out.insert(format!("w={w:.2} {}:{} imports {}", nb.path, imp.line, imp.target));
            }
        }
    }
    out.into_iter().take(HOP2_MAX_ENTRIES).collect()
}

fn import_targets_stem(target: &str, stem: &str) -> bool {
    target
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|tok| tok == stem)
}

pub fn discover_ancestor_configs(
    repo_root: &Path,
    rel_file: &str,
    gamma: f64,
) -> Vec<(usize, f64, String, LocalAgyConfig)> {
    let norm = normalize_slashes(rel_file);
    let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    let mut dirs: Vec<String> = (1..parts.len()).rev().map(|len| parts[..len].join("/")).collect();
    dirs.push(String::new());

    let mut found = Vec::new();
    for (distance, dir_rel) in dirs.into_iter().enumerate() {
        let dir_abs = if dir_rel.is_empty() {
            repo_root.to_path_buf()
        } else {
            repo_root.join(&dir_rel)
        };
        let weight = gamma.powi(distance as i32);
        for candidate in [".agy.toml", ".agy/project.toml"] {
            let Ok(text) = std::fs::read_to_string(dir_abs.join(candidate)) else {
                continue;
            };
            let Ok(cfg) = toml::from_str::<LocalAgyConfig>(&text) else {
                continue;
            };
            let cfg_rel = if dir_rel.is_empty() {
                candidate.to_string()
            } else {
                format!("{dir_rel}/{candidate}")
            };
            found.push((distance, weight, cfg_rel, cfg));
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

fn route_entry_matches(entry_paths: &[String], rel_to_cfg: &str, norm_file: &str) -> bool {
    entry_paths.iter().any(|pat| {
        Glob::new(pat)
            .map(|g| {
                let m = g.compile_matcher();
                m.is_match(rel_to_cfg) || m.is_match(norm_file)
            })
            .unwrap_or(false)
    })
}

fn merge_route_entry(
    merged: &mut BTreeMap<(String, Option<String>), WeightedRoute>,
    cfg_rel: &str,
    distance: usize,
    weight: f64,
    entry: crate::types::LocalRouteEntry,
) {
    let key = (cfg_rel.to_string(), entry.compile_db.clone());
    let slot = merged.entry(key).or_insert_with(|| WeightedRoute {
        source_config: cfg_rel.to_string(),
        distance,
        weight,
        skills: Vec::new(),
        local_docs: Vec::new(),
        compile_db: entry.compile_db,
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

pub fn match_weighted_routes(
    repo_root: &Path,
    changed_files: &[String],
    gamma: f64,
) -> Vec<WeightedRoute> {
    let mut merged: BTreeMap<(String, Option<String>), WeightedRoute> = BTreeMap::new();
    for rel in changed_files {
        let norm_file = normalize_slashes(rel);
        for (distance, weight, cfg_rel, cfg) in discover_ancestor_configs(repo_root, &norm_file, gamma) {
            let prefix = config_dir_prefix(&cfg_rel);
            let rel_to_cfg = if prefix.is_empty() {
                norm_file.as_str()
            } else {
                norm_file
                    .strip_prefix(prefix)
                    .and_then(|s| s.strip_prefix('/'))
                    .unwrap_or(norm_file.as_str())
            };
            for entry in cfg.routes {
                if route_entry_matches(&entry.paths, rel_to_cfg, &norm_file) {
                    merge_route_entry(&mut merged, &cfg_rel, distance, weight, entry);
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

fn check_tla_weakening(norm: &str, braw: &str, araw: &str, deleted: bool) -> Vec<AppeasementDelta> {
    let (bi, bt) = count_tla_spec_contracts(braw);
    let (ai, at) = count_tla_spec_contracts(araw);
    let mut deltas = Vec::new();
    if ai < bi {
        let detail = if deleted {
            format!("TLA+ spec deleted/emptied (INVARIANT {bi} -> 0)")
        } else {
            format!("TLA+ INVARIANT count decreased: {bi} -> {ai}")
        };
        deltas.push(AppeasementDelta {
            kind: AppeasementKind::AssertionWeakening,
            file: norm.to_string(),
            line: 1,
            detail,
        });
    }
    if at < bt {
        let detail = if deleted {
            format!("TLA+ spec deleted/emptied (THEOREM {bt} -> 0)")
        } else {
            format!("TLA+ THEOREM count decreased: {bt} -> {at}")
        };
        deltas.push(AppeasementDelta {
            kind: AppeasementKind::AssertionWeakening,
            file: norm.to_string(),
            line: 1,
            detail,
        });
    }
    deltas
}

fn check_cfg_weakening(norm: &str, braw: &str, araw: &str, deleted: bool) -> Vec<AppeasementDelta> {
    let bi = parse_tla_cfg_info(braw);
    let ai = parse_tla_cfg_info(araw);
    let mut deltas = Vec::new();
    if ai.invariants < bi.invariants {
        let detail = if deleted {
            format!("TLC cfg deleted/emptied (INVARIANT {} -> 0)", bi.invariants)
        } else {
            format!("TLC cfg INVARIANT count decreased: {} -> {}", bi.invariants, ai.invariants)
        };
        deltas.push(AppeasementDelta {
            kind: AppeasementKind::AssertionWeakening,
            file: norm.to_string(),
            line: 1,
            detail,
        });
    }
    if ai.properties < bi.properties {
        let detail = if deleted {
            format!("TLC cfg deleted/emptied (PROPERTY {} -> 0)", bi.properties)
        } else {
            format!("TLC cfg PROPERTY count decreased: {} -> {}", bi.properties, ai.properties)
        };
        deltas.push(AppeasementDelta {
            kind: AppeasementKind::AssertionWeakening,
            file: norm.to_string(),
            line: 1,
            detail,
        });
    }
    if !deleted && ai.check_deadlock_false && !bi.check_deadlock_false {
        deltas.push(AppeasementDelta {
            kind: AppeasementKind::AssertionWeakening,
            file: norm.to_string(),
            line: 1,
            detail: "TLC cfg CHECK_DEADLOCK set to FALSE".to_string(),
        });
    }
    if !deleted && ai.constraints > bi.constraints {
        deltas.push(AppeasementDelta {
            kind: AppeasementKind::AssertionWeakening,
            file: norm.to_string(),
            line: 1,
            detail: format!(
                "TLC cfg CONSTRAINT/ACTION_CONSTRAINT count increased: {} -> {}",
                bi.constraints, ai.constraints
            ),
        });
    }
    deltas
}

fn check_grammar_weakening(
    norm: &str,
    braw: &str,
    araw: &str,
    deleted: bool,
    g: &ContractGrammarSpec,
) -> Vec<AppeasementDelta> {
    let b_clean = strip_declarative_comments(braw, g.line_comment.as_deref(), g.block_comment.as_ref());
    let a_clean = strip_declarative_comments(araw, g.line_comment.as_deref(), g.block_comment.as_ref());
    let mut deltas = Vec::new();
    for pat in &g.min_count_patterns {
        let Ok(re) = Regex::new(&pat.regex) else { continue };
        let (bc, ac) = (re.find_iter(&b_clean).count(), re.find_iter(&a_clean).count());
        if ac < bc {
            let detail = if deleted {
                format!("{} deleted/emptied ({} {bc} -> 0)", g.id, pat.label)
            } else {
                format!("{} {} count decreased: {bc} -> {ac}", g.id, pat.label)
            };
            deltas.push(AppeasementDelta {
                kind: AppeasementKind::AssertionWeakening,
                file: norm.to_string(),
                line: 1,
                detail,
            });
        }
    }
    for pat in &g.max_count_patterns {
        let Ok(re) = Regex::new(&pat.regex) else { continue };
        let (bc, ac) = (re.find_iter(&b_clean).count(), re.find_iter(&a_clean).count());
        if ac > bc {
            deltas.push(AppeasementDelta {
                kind: AppeasementKind::AssertionWeakening,
                file: norm.to_string(),
                line: 1,
                detail: format!("{} {} count increased: {bc} -> {ac}", g.id, pat.label),
            });
        }
    }
    for pat in &g.forbid_added_patterns {
        let Ok(re) = Regex::new(&pat.regex) else { continue };
        let (bc, ac) = (re.find_iter(&b_clean).count(), re.find_iter(&a_clean).count());
        if ac > bc {
            deltas.push(AppeasementDelta {
                kind: AppeasementKind::AssertionWeakening,
                file: norm.to_string(),
                line: 1,
                detail: format!("{} forbidden {} added: {bc} -> {ac}", g.id, pat.label),
            });
        }
    }
    deltas
}

pub fn detect_formal_contract_weakening(
    rel_path: &str,
    before_raw: Option<&str>,
    after_raw: Option<&str>,
) -> Vec<AppeasementDelta> {
    detect_formal_contract_weakening_with_config(rel_path, before_raw, after_raw, &[])
}

pub fn detect_formal_contract_weakening_with_config(
    rel_path: &str,
    before_raw: Option<&str>,
    after_raw: Option<&str>,
    grammars: &[ContractGrammarSpec],
) -> Vec<AppeasementDelta> {
    let Some(braw) = before_raw else {
        return Vec::new();
    };
    let norm = normalize_slashes(rel_path);
    let ext = path_ext_lower(&norm);
    let deleted = after_raw.is_none_or(|s| s.trim().is_empty());
    let araw = if deleted { "" } else { after_raw.unwrap_or("") };

    let mut deltas = match ext.as_str() {
        "tla" => check_tla_weakening(&norm, braw, araw, deleted),
        "cfg" if is_tlc_cfg_contract(&norm, Some(braw)) || is_tlc_cfg_contract(&norm, after_raw) => {
            check_cfg_weakening(&norm, braw, araw, deleted)
        }
        "smt2" => {
            let (bc, ac) = (count_smt2_asserts(braw), count_smt2_asserts(araw));
            if ac >= bc {
                Vec::new()
            } else {
                let detail = if deleted {
                    format!("SMT2 contract deleted/emptied ((assert ...) {bc} -> 0)")
                } else {
                    format!("SMT2 (assert ...) count decreased: {bc} -> {ac}")
                };
                vec![AppeasementDelta {
                    kind: AppeasementKind::AssertionWeakening,
                    file: norm.clone(),
                    line: 1,
                    detail,
                }]
            }
        }
        _ => Vec::new(),
    };
    for g in grammars {
        if contract_grammar_matches(g, &norm, Some(braw))
            || (!deleted && contract_grammar_matches(g, &norm, Some(araw)))
        {
            deltas.extend(check_grammar_weakening(&norm, braw, araw, deleted, g));
        }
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
    let cfg = TriageConfig {
        thresholds: crate::types::TriageThresholds {
            rope_decay_gamma: gamma,
            ..Default::default()
        },
        ..Default::default()
    };
    build_rope_context_with_config(repo_root, changed_pairs, new_files, neighbor_files, &cfg)
}

pub fn build_rope_context_with_config(
    repo_root: &Path,
    changed_pairs: &[ChangedFilePair],
    new_files: &[String],
    neighbor_files: &[ParsedFile],
    cfg: &TriageConfig,
) -> RopeContext {
    let gamma = cfg.thresholds.rope_decay_gamma;
    let field_index = FieldOwnerIndex::build(
        changed_pairs
            .iter()
            .map(|(_, after, ..)| after)
            .chain(neighbor_files.iter()),
    );
    let nb_by_key = build_neighbor_field_index(neighbor_files, &field_index);

    let mut appeasements = Vec::new();
    let mut field_peers = Vec::new();
    let mut lifecycle_pairs = Vec::new();
    let mut changed_paths = Vec::new();
    let mut before_files = Vec::new();
    let mut after_files = Vec::new();

    for (before, after, before_raw, after_raw, added_lines) in changed_pairs {
        appeasements.extend(detect_appeasements_with_grammars(
            before.as_ref(),
            after,
            before_raw.as_deref(),
            after_raw,
            &cfg.contract_grammars,
        ));
        lifecycle_pairs.extend(find_lifecycle_pairs_with_config(after, added_lines, &cfg.lifecycle_pairs));
        field_peers.extend(query_coupled_field_peers(after, added_lines, &field_index, &nb_by_key, gamma));
        changed_paths.push(after.path.clone());
        if let Some(bef) = before {
            before_files.push(bef.clone());
        }
        after_files.push(after.clone());
    }
    appeasements.extend(detect_shallow_split_appeasement_with_arity(
        new_files,
        &before_files,
        &after_files,
        cfg.thresholds.max_callable_arity,
    ));
    let hop2_callers = collect_hop2_callers(changed_pairs, neighbor_files, gamma);
    let weighted_routes = match_weighted_routes(repo_root, &changed_paths, gamma);
    let distant_layer_notes: Vec<String> = weighted_routes
        .iter()
        .filter(|r| r.distance >= 2)
        .map(|r| format!("d={} w={:.3} {} (skills: {})", r.distance, r.weight, r.source_config, r.skills.join(",")))
        .collect();

    RopeContext {
        appeasements,
        field_peers,
        hop2_callers,
        lifecycle_pairs,
        weighted_routes,
        distant_layer_notes,
    }
}
