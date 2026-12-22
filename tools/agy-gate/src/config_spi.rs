//! Unified configuration, plugin SPI merger, KB provider matcher, and lexical policy scope.

use crate::cst;
use crate::types::{
    CoarseRouteRule, CoarseRoutesConfig, ContractGrammarSpec, DeclarativeLangSpec,
    DeclarativeRuleSpec, GateRuleSpec, KbProviderSpec, KbProvidersFile, LocalAgyConfig,
    MountedKbHint, PluginSpiManifest, PluginVerifierSpec, QueryRouteTarget, TriageConfig,
    TriageThresholds, WeightedRoute, validate_schema_version,
};
use globset::Glob;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

const SKIP_PLUGIN_DIRS: &[&str] = &["config", "tools", "scripts", "bin"];
const MAX_KB_SUMMARY_ITEMS: usize = 4;

#[derive(Debug, Clone)]
pub struct WorkspaceConfigBundle {
    pub triage_cfg: TriageConfig,
    pub coarse_cfg: CoarseRoutesConfig,
    pub valid_gates: BTreeSet<String>,
    pub query_dirs: Vec<PathBuf>,
    pub kb_providers: Vec<KbProviderSpec>,
    pub verifiers: Vec<PluginVerifierSpec>,
}

impl WorkspaceConfigBundle {
    pub fn from_parts(triage_cfg: TriageConfig, coarse_cfg: CoarseRoutesConfig, cfg_dir: &Path) -> Self {
        let valid_gates = triage_cfg
            .gates
            .iter()
            .map(|g| g.id.to_ascii_uppercase())
            .collect();
        let mut query_dirs = Vec::new();
        let base_q = cfg_dir.join("queries");
        if base_q.is_dir() {
            query_dirs.push(base_q);
        }
        Self {
            triage_cfg,
            coarse_cfg,
            valid_gates,
            query_dirs,
            kb_providers: Vec::new(),
            verifiers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct EffectiveFilePolicy {
    pub exempt_gates: BTreeMap<String, String>,
    pub allow_appeasements: Vec<String>,
    pub disable_rules: BTreeSet<String>,
    pub hot_paths: Vec<String>,
    pub push_on_commit: Option<bool>,
    pub thresholds: TriageThresholds,
}

impl EffectiveFilePolicy {
    pub fn is_rule_disabled(&self, rule_id: &str) -> bool {
        self.disable_rules.contains(&rule_id.trim().to_ascii_lowercase())
    }

    pub fn is_gate_exempt(&self, gate: &str) -> bool {
        self.exempt_gates.contains_key(&gate.trim().to_ascii_uppercase())
    }
}

#[derive(Debug, Clone, Default)]
pub struct PolicySummary {
    pub policy_files: Vec<String>,
    pub exempt_gates: BTreeMap<String, String>,
    pub push_on_commit: Option<bool>,
    pub allow_appeasements: Vec<String>,
    pub hot_paths: Vec<String>,
    pub disable_rules: BTreeSet<String>,
}

#[derive(Debug, Clone)]
struct ScopedConfigEntry {
    dir_prefix: String,
    rank: (i32, u8),
    label: String,
    cfg: LocalAgyConfig,
    raw_route_paths: Vec<Vec<String>>,
}

#[derive(Debug, Clone, Default)]
pub struct ScopedPolicyIndex {
    pub policy_files: Vec<String>,
    parent_entries: Vec<ScopedConfigEntry>,
    entries: Vec<ScopedConfigEntry>,
    loaded_dirs: BTreeSet<String>,
}

pub fn resolve_default_config_dir() -> PathBuf {
    if let Some(dir) = non_empty_env_path("AGY_GATE_CONFIG_DIR") {
        return dir;
    }
    if let Some(root) = non_empty_env_path("AGY_GATE_ROOT") {
        return root.join("config");
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(found) = find_config_ancestor(&exe, 6) {
            return found;
        }
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if let Some(found) = find_config_ancestor(&manifest, 4) {
        return found;
    }
    std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|p| p.join("config")))
        .unwrap_or_else(|| PathBuf::from("config"))
}

fn non_empty_env_path(key: &str) -> Option<PathBuf> {
    let val = std::env::var(key).ok()?;
    let trimmed = val.trim();
    (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
}

fn find_config_ancestor(start: &Path, hops: usize) -> Option<PathBuf> {
    let mut cur = start.parent();
    for _ in 0..hops {
        let dir = cur?;
        let cand = dir.join("config");
        if cand.join("triage_rules.toml").is_file() || cand.join("coarse_routes.toml").is_file() {
            return Some(cand);
        }
        cur = dir.parent();
    }
    None
}

pub fn load_triage_config_required(cfg_dir: &Path) -> Result<TriageConfig, String> {
    let path = cfg_dir.join("triage_rules.toml");
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("failed reading required config '{}': {e}", path.display()))?;
    parse_and_validate_triage_cfg(&raw, &path)
}

pub fn load_triage_config_checked(cfg_dir: &Path) -> Result<TriageConfig, String> {
    let path = cfg_dir.join("triage_rules.toml");
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(TriageConfig::default()),
        Err(e) => return Err(format!("failed reading '{}': {e}", path.display())),
    };
    parse_and_validate_triage_cfg(&raw, &path)
}

fn parse_and_validate_triage_cfg(raw: &str, path: &Path) -> Result<TriageConfig, String> {
    let cfg: TriageConfig = toml::from_str(raw)
        .map_err(|e| format!("invalid TOML in '{}': {e}", path.display()))?;
    validate_schema_version(cfg.schema_version, &path.display().to_string())?;
    Ok(cfg)
}

pub fn load_coarse_routes_checked(cfg_dir: &Path) -> Result<CoarseRoutesConfig, String> {
    let path = cfg_dir.join("coarse_routes.toml");
    let mut cfg = match fs::read_to_string(&path) {
        Ok(raw) => {
            let parsed: CoarseRoutesConfig = toml::from_str(&raw)
                .map_err(|e| format!("invalid TOML in '{}': {e}", path.display()))?;
            validate_schema_version(parsed.schema_version, &path.display().to_string())?;
            parsed
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => CoarseRoutesConfig::default(),
        Err(e) => return Err(format!("failed reading '{}': {e}", path.display())),
    };
    load_plugin_spi_routes_checked(cfg_dir, &mut cfg)?;
    Ok(cfg)
}

pub fn load_plugin_spi_routes(cfg_dir: &Path, coarse_cfg: &mut CoarseRoutesConfig) {
    if let Err(e) = load_plugin_spi_routes_checked(cfg_dir, coarse_cfg) {
        eprintln!("WARN: {e}");
    }
}

fn load_plugin_spi_routes_checked(
    cfg_dir: &Path,
    coarse_cfg: &mut CoarseRoutesConfig,
) -> Result<(), String> {
    let mut seen_route_ids: BTreeSet<String> = coarse_cfg.routes.iter().map(|r| r.id.clone()).collect();
    for dir in sorted_plugin_dirs(cfg_dir) {
        let manifest_path = dir.join("agy_plugin.toml");
        let Some(manifest) = read_plugin_manifest_opt(&manifest_path)? else {
            continue;
        };
        merge_coarse_routes(coarse_cfg, manifest.coarse_routes, &mut seen_route_ids, &manifest_path);
        merge_query_routes(&mut coarse_cfg.query_routes, manifest.query_routes);
    }
    Ok(())
}

pub fn load_workspace_bundle(cfg_dir: &Path) -> Result<WorkspaceConfigBundle, String> {
    let triage_cfg = load_triage_config_required(cfg_dir)?;
    let coarse_cfg = load_base_coarse_routes(cfg_dir)?;
    assemble_workspace_bundle(cfg_dir, triage_cfg, coarse_cfg)
}

pub fn load_workspace_bundle_lenient(
    cfg_dir: &Path,
    triage_cfg: &TriageConfig,
) -> Result<WorkspaceConfigBundle, String> {
    let coarse_cfg = load_base_coarse_routes(cfg_dir)?;
    assemble_workspace_bundle(cfg_dir, triage_cfg.clone(), coarse_cfg)
}

fn load_base_coarse_routes(cfg_dir: &Path) -> Result<CoarseRoutesConfig, String> {
    let path = cfg_dir.join("coarse_routes.toml");
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(CoarseRoutesConfig::default()),
        Err(e) => return Err(format!("failed reading '{}': {e}", path.display())),
    };
    let cfg: CoarseRoutesConfig = toml::from_str(&raw)
        .map_err(|e| format!("invalid TOML in '{}': {e}", path.display()))?;
    validate_schema_version(cfg.schema_version, &path.display().to_string())?;
    Ok(cfg)
}

struct BundleMergeState {
    seen_rules: BTreeSet<String>,
    seen_routes: BTreeSet<String>,
    seen_langs: BTreeSet<String>,
    seen_grammars: BTreeSet<String>,
    seen_kbs: BTreeSet<String>,
    seen_verifiers: BTreeSet<String>,
    seen_query_dirs: BTreeSet<PathBuf>,
}

impl BundleMergeState {
    fn from_bundle(bundle: &WorkspaceConfigBundle) -> Result<Self, String> {
        let mut seen_rules = BTreeSet::new();
        for r in &bundle.triage_cfg.rules {
            let key = r.id.to_ascii_lowercase();
            if !seen_rules.insert(key) {
                return Err(format!("duplicate rule id '{}' in base triage config", r.id));
            }
        }
        Ok(Self {
            seen_rules,
            seen_routes: bundle.coarse_cfg.routes.iter().map(|r| r.id.clone()).collect(),
            seen_langs: bundle.triage_cfg.languages.iter().map(|l| l.id.to_ascii_lowercase()).collect(),
            seen_grammars: bundle.triage_cfg.contract_grammars.iter().map(|g| g.id.to_ascii_lowercase()).collect(),
            seen_kbs: bundle.kb_providers.iter().map(|k| k.id.to_ascii_lowercase()).collect(),
            seen_verifiers: bundle.verifiers.iter().map(|v| v.id.to_ascii_lowercase()).collect(),
            seen_query_dirs: bundle.query_dirs.iter().cloned().collect(),
        })
    }
}

fn assemble_workspace_bundle(
    cfg_dir: &Path,
    triage_cfg: TriageConfig,
    coarse_cfg: CoarseRoutesConfig,
) -> Result<WorkspaceConfigBundle, String> {
    let mut bundle = WorkspaceConfigBundle::from_parts(triage_cfg, coarse_cfg, cfg_dir);
    bundle.valid_gates.clear();
    for g in &bundle.triage_cfg.gates {
        let gid = g.id.to_ascii_uppercase();
        if !bundle.valid_gates.insert(gid) {
            return Err(format!("duplicate gate id '{}' in base triage config", g.id));
        }
    }
    let mut state = BundleMergeState::from_bundle(&bundle)?;
    for dir in sorted_plugin_dirs(cfg_dir) {
        merge_plugin_dir(&dir, &mut bundle, &mut state)?;
    }
    validate_rule_gates(&bundle)?;
    Ok(bundle)
}

fn sorted_plugin_dirs(cfg_dir: &Path) -> Vec<PathBuf> {
    let Some(plugins_root) = cfg_dir.parent().filter(|p| p.is_dir()) else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(plugins_root) else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            p.is_dir() && !name.starts_with('.') && !SKIP_PLUGIN_DIRS.contains(&name)
        })
        .collect();
    dirs.sort();
    dirs
}

fn read_plugin_manifest_opt(path: &Path) -> Result<Option<PluginSpiManifest>, String> {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("failed reading SPI manifest '{}': {e}", path.display())),
    };
    let manifest: PluginSpiManifest = toml::from_str(&raw)
        .map_err(|e| format!("invalid SPI manifest '{}': {e}", path.display()))?;
    validate_schema_version(manifest.schema_version, &path.display().to_string())?;
    Ok(Some(manifest))
}

fn merge_plugin_dir(
    dir: &Path,
    bundle: &mut WorkspaceConfigBundle,
    state: &mut BundleMergeState,
) -> Result<(), String> {
    let manifest_path = dir.join("agy_plugin.toml");
    if let Some(manifest) = read_plugin_manifest_opt(&manifest_path)? {
        let label = manifest_path.display().to_string();
        merge_coarse_routes(&mut bundle.coarse_cfg, manifest.coarse_routes, &mut state.seen_routes, &manifest_path);
        merge_query_routes(&mut bundle.coarse_cfg.query_routes, manifest.query_routes);
        merge_gates(bundle, manifest.gates, &label)?;
        merge_rules(bundle, manifest.rules, &mut state.seen_rules, &label)?;
        merge_langs(&mut bundle.triage_cfg.languages, manifest.languages, &mut state.seen_langs, &label);
        merge_grammars(&mut bundle.triage_cfg.contract_grammars, manifest.contract_grammars, &mut state.seen_grammars);
        merge_kb_providers(&mut bundle.kb_providers, manifest.kb_providers, &mut state.seen_kbs);
        merge_verifiers(&mut bundle.verifiers, manifest.verifiers, &mut state.seen_verifiers);
        merge_unique_strings(&mut bundle.triage_cfg.backend_tokens, manifest.backend_tokens);
        merge_unique_strings(&mut bundle.triage_cfg.backend_parent_dirs, manifest.backend_parent_dirs);
        merge_unique_pairs(&mut bundle.triage_cfg.lifecycle_pairs, manifest.lifecycle_pairs);
        merge_unique_strings(&mut bundle.triage_cfg.compiler_capability_macros, manifest.compiler_capability_macros);
        register_queries_dir(dir, manifest.queries_dir.as_deref(), "queries", bundle, &mut state.seen_query_dirs)?;
    }
    merge_plugin_kb_json(&dir.join("kb_providers.json"), bundle, state)
}

fn merge_plugin_kb_json(
    path: &Path,
    bundle: &mut WorkspaceConfigBundle,
    state: &mut BundleMergeState,
) -> Result<(), String> {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("failed reading KB providers '{}': {e}", path.display())),
    };
    let parsed: KbProvidersFile = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON in '{}': {e}", path.display()))?;
    validate_schema_version(parsed.schema_version, &path.display().to_string())?;
    merge_kb_providers(&mut bundle.kb_providers, parsed.providers, &mut state.seen_kbs);
    Ok(())
}

fn merge_coarse_routes(
    coarse_cfg: &mut CoarseRoutesConfig,
    routes: Vec<CoarseRouteRule>,
    seen: &mut BTreeSet<String>,
    source: &Path,
) {
    for rule in routes {
        if seen.insert(rule.id.clone()) {
            coarse_cfg.routes.push(rule);
        } else {
            eprintln!("WARN: duplicate coarse_route id '{}' in '{}'", rule.id, source.display());
        }
    }
}

fn merge_query_routes(
    dest: &mut BTreeMap<String, Vec<QueryRouteTarget>>,
    extra: BTreeMap<String, Vec<QueryRouteTarget>>,
) {
    for (kw, targets) in extra {
        let entry = dest.entry(kw).or_default();
        for t in targets {
            upsert_query_route_target(entry, t);
        }
    }
}

fn upsert_query_route_target(list: &mut Vec<QueryRouteTarget>, incoming: QueryRouteTarget) {
    let name = incoming.skill_name();
    if let Some(existing) = list.iter_mut().find(|x| x.skill_name() == name) {
        if existing.mcp_hint().is_none() && incoming.mcp_hint().is_some() {
            *existing = incoming;
        }
        return;
    }
    list.push(incoming);
}

fn merge_gates(bundle: &mut WorkspaceConfigBundle, gates: Vec<GateRuleSpec>, label: &str) -> Result<(), String> {
    for mut g in gates {
        g.id = g.id.trim().to_ascii_uppercase();
        if !bundle.valid_gates.insert(g.id.clone()) {
            return Err(format!("duplicate gate id '{}' in '{label}'", g.id));
        }
        bundle.triage_cfg.gates.push(g);
    }
    Ok(())
}

fn merge_rules(
    bundle: &mut WorkspaceConfigBundle,
    rules: Vec<DeclarativeRuleSpec>,
    seen: &mut BTreeSet<String>,
    label: &str,
) -> Result<(), String> {
    for mut r in rules {
        r.gate = r.gate.trim().to_ascii_uppercase();
        let key = r.id.trim().to_ascii_lowercase();
        if !seen.insert(key) {
            return Err(format!("duplicate rule id '{}' in '{label}'", r.id));
        }
        bundle.triage_cfg.rules.push(r);
    }
    Ok(())
}

fn merge_langs(
    dest: &mut Vec<DeclarativeLangSpec>,
    extra: Vec<DeclarativeLangSpec>,
    seen: &mut BTreeSet<String>,
    label: &str,
) {
    for lang in extra {
        let key = lang.id.trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        if seen.insert(key) {
            dest.push(lang);
        } else {
            eprintln!("WARN: duplicate language id '{}' in '{label}'", lang.id);
        }
    }
}

fn merge_grammars(
    dest: &mut Vec<ContractGrammarSpec>,
    extra: Vec<ContractGrammarSpec>,
    seen: &mut BTreeSet<String>,
) {
    for g in extra {
        let key = g.id.trim().to_ascii_lowercase();
        if !key.is_empty() && seen.insert(key) {
            dest.push(g);
        }
    }
}

fn merge_kb_providers(
    dest: &mut Vec<KbProviderSpec>,
    extra: Vec<KbProviderSpec>,
    seen: &mut BTreeSet<String>,
) {
    for kb in extra {
        let key = kb.id.trim().to_ascii_lowercase();
        if !key.is_empty() && seen.insert(key) {
            dest.push(kb);
        }
    }
}

fn merge_verifiers(
    dest: &mut Vec<PluginVerifierSpec>,
    extra: Vec<PluginVerifierSpec>,
    seen: &mut BTreeSet<String>,
) {
    for v in extra {
        let key = v.id.trim().to_ascii_lowercase();
        if !key.is_empty() && seen.insert(key) {
            dest.push(v);
        }
    }
}

fn merge_unique_strings(dest: &mut Vec<String>, extra: Vec<String>) {
    let mut existing: BTreeSet<String> = dest.iter().map(|s| s.to_ascii_lowercase()).collect();
    for item in extra {
        let trimmed = item.trim();
        if !trimmed.is_empty() && existing.insert(trimmed.to_ascii_lowercase()) {
            dest.push(trimmed.to_string());
        }
    }
}

fn merge_unique_pairs(dest: &mut Vec<[String; 2]>, extra: Vec<[String; 2]>) {
    let mut existing: BTreeSet<(String, String)> = dest
        .iter()
        .map(|p| (p[0].to_ascii_lowercase(), p[1].to_ascii_lowercase()))
        .collect();
    for pair in extra {
        let key = (pair[0].trim().to_ascii_lowercase(), pair[1].trim().to_ascii_lowercase());
        if !key.0.is_empty() && !key.1.is_empty() && existing.insert(key) {
            dest.push([pair[0].trim().to_string(), pair[1].trim().to_string()]);
        }
    }
}

fn register_queries_dir(
    base_dir: &Path,
    declared: Option<&str>,
    fallback_rel: &str,
    bundle: &mut WorkspaceConfigBundle,
    seen: &mut BTreeSet<PathBuf>,
) -> Result<(), String> {
    let target = match declared.map(str::trim).filter(|s| !s.is_empty()) {
        Some(rel) => {
            let p = Path::new(rel);
            if p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
                return Err(format!("queries_dir '{rel}' escapes '{}'", base_dir.display()));
            }
            let full = base_dir.join(p);
            if !full.is_dir() {
                eprintln!("WARN: declared queries_dir '{}' does not exist", full.display());
                return Ok(());
            }
            full
        }
        None => {
            let full = base_dir.join(fallback_rel);
            if !full.is_dir() {
                return Ok(());
            }
            full
        }
    };
    if seen.insert(target.clone()) {
        bundle.query_dirs.push(target);
    }
    Ok(())
}

fn validate_rule_gates(bundle: &WorkspaceConfigBundle) -> Result<(), String> {
    for r in &bundle.triage_cfg.rules {
        if !cst::is_registered_or_builtin_gate(&r.gate, &bundle.valid_gates) {
            return Err(format!("rule '{}' references unknown gate '{}'", r.id, r.gate));
        }
    }
    Ok(())
}

pub fn match_kb_providers(
    providers: &[KbProviderSpec],
    changed_files: &[String],
    idents: &BTreeSet<String>,
    query: Option<&str>,
) -> Vec<MountedKbHint> {
    let files_lower: Vec<String> = changed_files
        .iter()
        .map(|f| crate::triage::normalize_slash(f).to_ascii_lowercase())
        .collect();
    let idents_lower: BTreeSet<String> = idents
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let q_lower = query.map(|q| q.to_ascii_lowercase());
    let mut hints = Vec::new();
    for prov in providers {
        let Some(matched_by) = match_single_kb(prov, &files_lower, &idents_lower, q_lower.as_deref()) else {
            continue;
        };
        hints.push(MountedKbHint {
            id: prov.id.clone(),
            matched_by,
            summary: summarize_kb_sources(prov),
        });
    }
    hints
}

fn match_single_kb(
    prov: &KbProviderSpec,
    files_lower: &[String],
    idents_lower: &BTreeSet<String>,
    q_lower: Option<&str>,
) -> Option<String> {
    for p in &prov.match_paths {
        let needle = p.trim().to_ascii_lowercase();
        if !needle.is_empty() && files_lower.iter().any(|f| f.contains(&needle)) {
            return Some(format!("path:{needle}"));
        }
    }
    for tok in &prov.match_tokens {
        let needle = tok.trim().to_ascii_lowercase();
        if !needle.is_empty() && idents_lower.contains(&needle) {
            return Some(format!("token:{needle}"));
        }
    }
    if let Some(ql) = q_lower {
        for tag in &prov.query_tags {
            let needle = tag.trim().to_ascii_lowercase();
            if !needle.is_empty() && ql.contains(&needle) {
                return Some(format!("query:{needle}"));
            }
        }
    }
    None
}

fn summarize_kb_sources(prov: &KbProviderSpec) -> String {
    let mut items = Vec::new();
    for src in &prov.sources {
        collect_kb_source_tokens(src, &mut items);
        if items.len() >= MAX_KB_SUMMARY_ITEMS {
            break;
        }
    }
    if items.is_empty() {
        return prov.id.clone();
    }
    items.truncate(MAX_KB_SUMMARY_ITEMS);
    items.join(",")
}

fn collect_kb_source_tokens(src: &crate::types::KbSourceSpec, out: &mut Vec<String>) {
    if let Some(ref srv) = src.server {
        push_unique_short(out, srv);
    }
    for srv in &src.servers {
        push_unique_short(out, srv);
    }
    if out.is_empty() || src.server.is_none() && src.servers.is_empty() {
        for sc in &src.scripts {
            push_unique_short(out, sc);
        }
        if out.is_empty() {
            for g in &src.globs {
                push_unique_short(out, g);
            }
        }
    }
}

fn push_unique_short(out: &mut Vec<String>, raw: &str) {
    let t = raw.trim();
    if !t.is_empty() && !out.iter().any(|x| x == t) {
        out.push(t.to_string());
    }
}

struct DirLoadSpec<'a> {
    dir: &'a Path,
    dir_prefix: &'a str,
    label_prefix: &'a str,
    rank_depth: i32,
    is_parent: bool,
    strict_schema: bool,
}

impl ScopedPolicyIndex {
    pub fn load(repo_top: &Path, changed_files: &[String]) -> Self {
        Self::load_inner(repo_top, changed_files, false).unwrap_or_default()
    }

    pub fn load_checked(repo_top: &Path, changed_files: &[String]) -> Result<Self, String> {
        Self::load_inner(repo_top, changed_files, true)
    }

    fn load_inner(
        repo_top: &Path,
        changed_files: &[String],
        strict_schema: bool,
    ) -> Result<Self, String> {
        let mut idx = Self::default();
        let mut seen_files = BTreeSet::new();
        for name in ["AGENTS.md", "GEMINI.md"] {
            if repo_top.join(name).is_file() {
                idx.record_file(name.to_string(), &mut seen_files);
            }
        }
        if let Some(parent) = repo_top.parent().filter(|p| looks_like_workspace_container(p)) {
            for name in ["AGENTS.md", "GEMINI.md"] {
                if parent.join(name).is_file() {
                    idx.record_file(format!("../{name}"), &mut seen_files);
                }
            }
            let spec = DirLoadSpec { dir: parent, dir_prefix: "", label_prefix: "../", rank_depth: -1, is_parent: true, strict_schema };
            idx.load_dir(&spec, &mut seen_files)?;
        }
        idx.loaded_dirs.insert(String::new());
        let root_spec = DirLoadSpec { dir: repo_top, dir_prefix: "", label_prefix: "", rank_depth: 0, is_parent: false, strict_schema };
        idx.load_dir(&root_spec, &mut seen_files)?;
        for rel in changed_files {
            idx.load_ancestors_for(repo_top, rel, strict_schema, &mut seen_files)?;
        }
        idx.entries.sort_by_key(|e| (e.rank, e.dir_prefix.clone()));
        Ok(idx)
    }

    fn record_file(&mut self, label: String, seen: &mut BTreeSet<String>) {
        if seen.insert(label.clone()) {
            self.policy_files.push(label);
        }
    }

    fn load_ancestors_for(
        &mut self,
        repo_top: &Path,
        rel: &str,
        strict_schema: bool,
        seen_files: &mut BTreeSet<String>,
    ) -> Result<(), String> {
        let norm = normalize_rel_path(rel);
        let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() <= 1 {
            return Ok(());
        }
        for len in 1..parts.len() {
            let dir_rel = parts[..len].join("/");
            if !self.loaded_dirs.insert(dir_rel.clone()) {
                continue;
            }
            let prefix = format!("{dir_rel}/");
            let depth = len as i32;
            let spec = DirLoadSpec {
                dir: &repo_top.join(&dir_rel),
                dir_prefix: &dir_rel,
                label_prefix: &prefix,
                rank_depth: depth,
                is_parent: false,
                strict_schema,
            };
            self.load_dir(&spec, seen_files)?;
        }
        Ok(())
    }

    fn load_dir(&mut self, spec: &DirLoadSpec<'_>, seen_files: &mut BTreeSet<String>) -> Result<(), String> {
        let DirLoadSpec { dir, dir_prefix, label_prefix, rank_depth, is_parent, strict_schema } = *spec;
        for (sub_order, cfg_rel) in [".agy.toml", ".agy/project.toml"].iter().enumerate() {
            let full = dir.join(cfg_rel);
            let raw = match fs::read_to_string(&full) {
                Ok(s) => s,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) if strict_schema => {
                    return Err(format!("failed reading '{}': {e}", full.display()));
                }
                Err(e) => {
                    eprintln!("WARN: failed reading '{}': {e}", full.display());
                    continue;
                }
            };
            let cfg = match toml::from_str::<LocalAgyConfig>(&raw) {
                Ok(c) => c,
                Err(e) if strict_schema => {
                    return Err(format!("invalid TOML in '{}': {e}", full.display()));
                }
                Err(e) => {
                    eprintln!("WARN: invalid .agy.toml '{}': {e}", full.display());
                    continue;
                }
            };
            if let Err(e) = validate_schema_version(cfg.schema_version, &full.display().to_string()) {
                if strict_schema {
                    return Err(e);
                }
                eprintln!("WARN: invalid .agy.toml '{}': {e}", full.display());
                continue;
            }
            let label = format!("{label_prefix}{cfg_rel}");
            self.record_file(label.clone(), seen_files);
            let raw_route_paths: Vec<Vec<String>> = cfg.routes.iter().map(|r| r.paths.clone()).collect();
            let scoped_cfg = prefix_local_config(cfg, dir_prefix);
            let entry = ScopedConfigEntry {
                dir_prefix: dir_prefix.to_string(),
                rank: (rank_depth, sub_order as u8),
                label,
                cfg: scoped_cfg,
                raw_route_paths,
            };
            if is_parent {
                self.parent_entries.push(entry);
            } else {
                self.entries.push(entry);
            }
        }
        Ok(())
    }

    pub fn effective_for(&self, rel_path: &str, base_thresholds: &TriageThresholds) -> EffectiveFilePolicy {
        let norm = normalize_rel_path(rel_path);
        let mut out = EffectiveFilePolicy {
            exempt_gates: BTreeMap::new(),
            allow_appeasements: Vec::new(),
            disable_rules: BTreeSet::new(),
            hot_paths: Vec::new(),
            push_on_commit: None,
            thresholds: base_thresholds.clone(),
        };
        for entry in self.parent_entries.iter().chain(self.entries.iter()) {
            if is_lexical_dir_prefix(&entry.dir_prefix, &norm) {
                fold_entry_into_effective(&entry.cfg, &mut out);
            }
        }
        out
    }

    pub fn repo_summary(&self) -> PolicySummary {
        let mut out = PolicySummary {
            policy_files: self.policy_files.clone(),
            ..PolicySummary::default()
        };
        for entry in self.parent_entries.iter().chain(self.entries.iter()) {
            fold_entry_into_summary(&entry.cfg, &mut out);
        }
        out
    }

    pub fn apply_repo_root_extensions(
        &self,
        bundle: &mut WorkspaceConfigBundle,
        repo_top: &Path,
    ) -> Result<(), String> {
        let mut state = BundleMergeState::from_bundle(bundle)?;
        for entry in &self.entries {
            if entry.rank.0 != 0 {
                continue;
            }
            let label = entry.label.clone();
            let c = &entry.cfg;
            merge_gates(bundle, c.gates.clone(), &label)?;
            merge_rules(bundle, c.rules.clone(), &mut state.seen_rules, &label)?;
            merge_langs(&mut bundle.triage_cfg.languages, c.languages.clone(), &mut state.seen_langs, &label);
            merge_grammars(&mut bundle.triage_cfg.contract_grammars, c.contract_grammars.clone(), &mut state.seen_grammars);
            merge_verifiers(&mut bundle.verifiers, c.verifiers.clone(), &mut state.seen_verifiers);
            merge_unique_strings(&mut bundle.triage_cfg.backend_tokens, c.backend_tokens.clone());
            merge_unique_strings(&mut bundle.triage_cfg.backend_parent_dirs, c.backend_parent_dirs.clone());
            merge_unique_pairs(&mut bundle.triage_cfg.lifecycle_pairs, c.lifecycle_pairs.clone());
            merge_unique_strings(&mut bundle.triage_cfg.compiler_capability_macros, c.compiler_capability_macros.clone());
            register_queries_dir(
                repo_top,
                c.queries_dir.as_deref(),
                ".agy/queries",
                bundle,
                &mut state.seen_query_dirs,
            )?;
        }
        register_queries_dir(repo_top, None, ".agy/queries", bundle, &mut state.seen_query_dirs)?;
        validate_rule_gates(bundle)
    }

    pub fn match_weighted_routes(&self, changed_files: &[String], gamma: f64) -> Vec<WeightedRoute> {
        let mut merged: BTreeMap<(String, Option<String>), WeightedRoute> = BTreeMap::new();
        for rel in changed_files {
            let norm = normalize_rel_path(rel);
            let file_depth = norm.split('/').filter(|s| !s.is_empty()).count().saturating_sub(1) as i32;
            for entry in &self.entries {
                if !is_lexical_dir_prefix(&entry.dir_prefix, &norm) {
                    continue;
                }
                let dist = file_depth.saturating_sub(entry.rank.0).max(0) as usize;
                let weight = gamma.powi(dist as i32);
                let rel_to_cfg = strip_dir_prefix(&norm, &entry.dir_prefix);
                for (r_idx, r) in entry.cfg.routes.iter().enumerate() {
                    let raw_paths = entry.raw_route_paths.get(r_idx).map(Vec::as_slice).unwrap_or(&[]);
                    if route_matches(raw_paths, &r.paths, rel_to_cfg, &norm) {
                        upsert_weighted_route(&mut merged, &entry.label, dist, weight, r);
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
}

fn route_matches(raw_paths: &[String], prefixed_paths: &[String], rel_to_cfg: &str, full_norm: &str) -> bool {
    raw_paths.iter().any(|p| glob_matches(p, rel_to_cfg))
        || prefixed_paths.iter().any(|p| glob_matches(p, full_norm))
}

fn glob_matches(pat: &str, target: &str) -> bool {
    Glob::new(pat).is_ok_and(|g| g.compile_matcher().is_match(target))
}

fn strip_dir_prefix<'a>(norm_file: &'a str, dir_prefix: &str) -> &'a str {
    if dir_prefix.is_empty() {
        return norm_file;
    }
    norm_file
        .strip_prefix(dir_prefix)
        .and_then(|s| s.strip_prefix('/'))
        .unwrap_or(norm_file)
}

fn upsert_weighted_route(
    merged: &mut BTreeMap<(String, Option<String>), WeightedRoute>,
    cfg_rel: &str,
    distance: usize,
    weight: f64,
    entry: &crate::types::LocalRouteEntry,
) {
    let key = (cfg_rel.to_string(), entry.compile_db.clone());
    let slot = merged.entry(key).or_insert_with(|| WeightedRoute {
        source_config: cfg_rel.to_string(),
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
    for s in &entry.skills {
        if !slot.skills.contains(s) {
            slot.skills.push(s.clone());
        }
    }
    for d in &entry.local_docs {
        if !slot.local_docs.contains(d) {
            slot.local_docs.push(d.clone());
        }
    }
}

fn fold_entry_into_effective(cfg: &LocalAgyConfig, out: &mut EffectiveFilePolicy) {
    if let Some(poc) = cfg.policy.push_on_commit {
        out.push_on_commit = Some(poc);
    }
    for (gate, reason) in &cfg.policy.exempt_gates {
        out.exempt_gates.insert(gate.trim().to_ascii_uppercase(), reason.clone());
    }
    for w in &cfg.policy.allow_appeasements {
        let t = w.trim();
        if !t.is_empty() && !out.allow_appeasements.iter().any(|x| x == t) {
            out.allow_appeasements.push(t.to_string());
        }
    }
    for hp in &cfg.hot_paths {
        let t = hp.trim();
        if !t.is_empty() && !out.hot_paths.iter().any(|x| x == t) {
            out.hot_paths.push(t.to_string());
        }
    }
    for dr in &cfg.disable_rules {
        let key = dr.trim().to_ascii_lowercase();
        if !key.is_empty() {
            out.disable_rules.insert(key);
        }
    }
    if let Some(ref th) = cfg.thresholds {
        out.thresholds = th.apply_to(&out.thresholds);
    }
}

fn fold_entry_into_summary(cfg: &LocalAgyConfig, out: &mut PolicySummary) {
    if let Some(poc) = cfg.policy.push_on_commit {
        out.push_on_commit = Some(poc);
    }
    for (gate, reason) in &cfg.policy.exempt_gates {
        out.exempt_gates.insert(gate.trim().to_ascii_uppercase(), reason.clone());
    }
    for w in &cfg.policy.allow_appeasements {
        let t = w.trim();
        if !t.is_empty() && !out.allow_appeasements.iter().any(|x| x == t) {
            out.allow_appeasements.push(t.to_string());
        }
    }
    for hp in &cfg.hot_paths {
        let t = hp.trim();
        if !t.is_empty() && !out.hot_paths.iter().any(|x| x == t) {
            out.hot_paths.push(t.to_string());
        }
    }
    for dr in &cfg.disable_rules {
        let key = dr.trim().to_ascii_lowercase();
        if !key.is_empty() {
            out.disable_rules.insert(key);
        }
    }
}

fn prefix_local_config(mut cfg: LocalAgyConfig, dir_prefix: &str) -> LocalAgyConfig {
    if dir_prefix.is_empty() {
        return cfg;
    }
    cfg.hot_paths = cfg
        .hot_paths
        .into_iter()
        .map(|p| prefix_rel_pattern(&p, dir_prefix))
        .collect();
    for route in &mut cfg.routes {
        route.paths = route
            .paths
            .iter()
            .map(|p| prefix_rel_pattern(p, dir_prefix))
            .collect();
    }
    cfg
}

fn prefix_rel_pattern(raw: &str, dir_prefix: &str) -> String {
    let norm = normalize_rel_path(raw.trim());
    if norm.is_empty() || dir_prefix.is_empty() || Path::new(&norm).is_absolute() {
        return norm;
    }
    if norm == dir_prefix || norm.starts_with(&format!("{dir_prefix}/")) {
        return norm;
    }
    format!("{dir_prefix}/{norm}")
}

fn is_lexical_dir_prefix(dir_prefix: &str, rel_path: &str) -> bool {
    if dir_prefix.is_empty() {
        return true;
    }
    rel_path == dir_prefix || rel_path.starts_with(&format!("{dir_prefix}/"))
}

fn normalize_rel_path(s: &str) -> String {
    let mut norm = crate::triage::normalize_slash(s);
    while let Some(rest) = norm.strip_prefix("./") {
        norm = rest.to_string();
    }
    norm.trim_end_matches('/').to_string()
}

fn looks_like_workspace_container(parent: &Path) -> bool {
    if parent.parent().is_none() || !parent.is_dir() {
        return false;
    }
    let has_marker = ["AGENTS.md", "GEMINI.md", ".agy.toml", ".gitmodules"]
        .iter()
        .any(|m| parent.join(m).is_file())
        || parent.join(".agy").join("project.toml").is_file();
    if has_marker {
        return true;
    }
    let Ok(entries) = fs::read_dir(parent) else {
        return false;
    };
    entries
        .flatten()
        .filter(|e| e.path().is_dir() && e.path().join(".git").exists())
        .count()
        >= 2
}

pub fn load_declared_subrepos(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for cfg_rel in [".agy.toml", ".agy/project.toml"] {
        let full = root.join(cfg_rel);
        let Ok(raw) = fs::read_to_string(&full) else {
            continue;
        };
        let cfg = match toml::from_str::<LocalAgyConfig>(&raw) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("WARN: invalid .agy.toml '{}': {e}", full.display());
                continue;
            }
        };
        if let Err(e) = validate_schema_version(cfg.schema_version, &full.display().to_string()) {
            eprintln!("WARN: invalid .agy.toml '{}': {e}", full.display());
            continue;
        }
        for s in cfg.subrepos {
            let norm = normalize_rel_path(s.trim());
            if !norm.is_empty() {
                out.push(norm);
            }
        }
    }
    out
}
