use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    Rust,
    C,
    Cpp,
    Python,
    Bash,
}

impl Lang {
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "rs" => Some(Self::Rust),
            "c" | "h" => Some(Self::C),
            "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => Some(Self::Cpp),
            "py" => Some(Self::Python),
            "sh" | "bash" => Some(Self::Bash),
            _ => None,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "rust" | "rs" => Some(Self::Rust),
            "c" => Some(Self::C),
            "cpp" | "c++" | "cxx" => Some(Self::Cpp),
            "python" | "py" => Some(Self::Python),
            "bash" | "sh" | "shell" => Some(Self::Bash),
            _ => None,
        }
    }

    pub fn namespace_family(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::C | Self::Cpp => "c_family",
            Self::Python => "python",
            Self::Bash => "bash",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ModelTier {
    Lite,
    Standard,
    Deep,
}

impl ModelTier {
    pub fn from_model_name(name: Option<&str>, explicit: Option<&str>) -> Self {
        if let Some(t) = explicit {
            match t.to_ascii_lowercase().as_str() {
                "lite" | "flash" | "small" => return Self::Lite,
                "deep" | "pro" | "large" => return Self::Deep,
                "standard" | "std" | "medium" => return Self::Standard,
                _ => {}
            }
        }
        let Some(raw) = name else {
            return Self::Standard;
        };
        let lower = raw.to_ascii_lowercase();
        let is_mini_token = lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|tok| tok == "mini");
        if lower.contains("flash") || lower.contains("lite") || is_mini_token {
            Self::Lite
        } else if lower.contains("pro")
            || lower.contains("neon")
            || lower.contains("xhigh")
            || lower.contains("high")
            || lower.contains("orchestrator")
        {
            Self::Deep
        } else {
            Self::Standard
        }
    }

    pub fn focal_max_lines(self) -> usize {
        match self {
            Self::Lite => 120,
            Self::Standard => 240,
            Self::Deep => 400,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolScope {
    FreeFunction,
    InherentMethod,
    TraitMethod,
    ForeignExtern,
    ClassMethod,
    HeaderStaticInlineFallback,
    TestFunction,
    CTag,
    TypeDef,
    ConstOrStatic,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallableNode {
    pub name: String,
    pub lang: Lang,
    pub scope: SymbolScope,
    pub owner_type: Option<String>,
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    pub param_count: usize,
    pub max_nesting: usize,
    pub has_allow_many_args: bool,
    pub is_thin_field_delegation: bool,
    pub in_conditional_else: bool,
    pub is_static: bool,
    pub is_inline: bool,
    pub is_test: bool,
    #[serde(default)]
    pub is_pub: bool,
    #[serde(default)]
    pub has_hot_attr: bool,
    pub touched_fields: Vec<String>,
    pub calls: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateTypeNode {
    pub name: String,
    pub lang: Lang,
    pub scope: SymbolScope,
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    pub pub_super_fields: usize,
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldAccess {
    pub field: String,
    pub receiver: Option<String>,
    #[serde(default)]
    pub receiver_type: Option<String>,
    pub is_write: bool,
    pub line: usize,
    pub enclosing_callable: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportEdge {
    pub source_file: String,
    pub target: String,
    pub line: usize,
    pub is_system: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConditionalGuard {
    pub raw_text: String,
    pub line: usize,
    pub is_header_include_guard: bool,
    pub is_compiler_capability_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RuleScope {
    #[default]
    NonTest,
    LoopOrHot,
    TestOnly,
    Any,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeclarativeRuleSpec {
    pub id: String,
    pub gate: String,
    pub title: String,
    #[serde(default)]
    pub scope: RuleScope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScmRuleHit {
    pub rule_id: String,
    pub gate: String,
    pub title: String,
    pub line: usize,
    pub snippet: String,
    #[serde(default)]
    pub in_loop_or_hot: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedFile {
    pub path: String,
    pub lang: Lang,
    pub lines_total: usize,
    pub has_parse_error: bool,
    pub callables: Vec<CallableNode>,
    pub types: Vec<StateTypeNode>,
    pub field_accesses: Vec<FieldAccess>,
    pub imports: Vec<ImportEdge>,
    pub guards: Vec<ConditionalGuard>,
    pub lint_gags: Vec<(usize, String)>,
    pub error_swallows: Vec<(usize, String)>,
    pub assertion_count: usize,
    #[serde(default)]
    pub eq_assertion_count: usize,
    pub test_fn_count: usize,
    #[serde(default)]
    pub loop_ranges: Vec<(usize, usize)>,
    #[serde(default)]
    pub identifiers: Vec<(usize, String)>,
    #[serde(default)]
    pub rule_hits: Vec<ScmRuleHit>,
    #[serde(default)]
    pub hil_open_hits: Vec<(usize, String)>,
    #[serde(default)]
    pub hil_lock_hits: Vec<(usize, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateIsland {
    pub types: Vec<String>,
    pub callables: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CognitiveReport {
    pub file: String,
    pub overloaded_callables: Vec<(String, usize, usize)>,
    pub state_islands: Vec<StateIsland>,
    pub scattered_types: Vec<(String, usize, usize)>,
    pub high_arity_callables: Vec<(String, usize, usize)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FocalSlice {
    pub file: String,
    pub symbol: String,
    pub start_line: usize,
    pub end_line: usize,
    pub related_locations: Vec<String>,
    pub content: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppeasementKind {
    LintGag,
    ErrorSwallow,
    AssertionWeakening,
    ShallowSplit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppeasementDelta {
    pub kind: AppeasementKind,
    pub file: String,
    pub line: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LifecyclePairHint {
    pub file: String,
    pub acquire_name: String,
    pub acquire_line: usize,
    pub release_name: String,
    pub release_line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoupledPeer {
    pub file: String,
    pub callable: String,
    #[serde(default)]
    pub owner_type: String,
    pub field: String,
    pub line: usize,
    pub is_write: bool,
    #[serde(default = "default_rope_gamma")]
    pub weight: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WeightedRoute {
    pub source_config: String,
    pub distance: usize,
    pub weight: f64,
    pub skills: Vec<String>,
    pub local_docs: Vec<String>,
    pub compile_db: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RopeContext {
    pub appeasements: Vec<AppeasementDelta>,
    pub field_peers: Vec<CoupledPeer>,
    #[serde(default)]
    pub hop2_callers: Vec<String>,
    pub lifecycle_pairs: Vec<LifecyclePairHint>,
    pub weighted_routes: Vec<WeightedRoute>,
    pub distant_layer_notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalRouteEntry {
    pub paths: Vec<String>,
    #[serde(default)]
    pub skills: Vec<String>,
    #[serde(default)]
    pub local_docs: Vec<String>,
    #[serde(default)]
    pub compile_db: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalPolicyOverrides {
    #[serde(default)]
    pub push_on_commit: Option<bool>,
    #[serde(default)]
    pub exempt_gates: BTreeMap<String, String>,
    #[serde(default)]
    pub allow_appeasements: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalAgyConfig {
    #[serde(default)]
    pub subrepos: Vec<String>,
    #[serde(default)]
    pub hot_paths: Vec<String>,
    #[serde(default)]
    pub disable_rules: Vec<String>,
    #[serde(default)]
    pub routes: Vec<LocalRouteEntry>,
    #[serde(default)]
    pub policy: LocalPolicyOverrides,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoarseRouteRule {
    pub id: String,
    #[serde(default)]
    pub extensions: Vec<String>,
    #[serde(default)]
    pub filenames: Vec<String>,
    #[serde(default)]
    pub globs: Vec<String>,
    pub skill: String,
    #[serde(default)]
    pub mcp_hint: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoarseRoutesConfig {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub max_rules: Option<usize>,
    #[serde(default)]
    pub routes: Vec<CoarseRouteRule>,
    #[serde(default)]
    pub query_routes: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageThresholds {
    #[serde(default = "default_max_skills")]
    pub max_skills: usize,
    #[serde(default = "default_max_stdout_bytes")]
    pub max_stdout_bytes: usize,
    #[serde(default = "default_max_samples")]
    pub max_samples_per_group: usize,
    #[serde(default = "default_max_nesting")]
    pub max_callable_nesting: usize,
    #[serde(default = "default_max_arity")]
    pub max_callable_arity: usize,
    #[serde(default = "default_max_pub_super")]
    pub max_pub_super_fields: usize,
    #[serde(default = "default_rope_gamma")]
    pub rope_decay_gamma: f64,
    #[serde(default = "default_anti_telegraph_clauses")]
    pub anti_telegraph_max_clauses: usize,
    #[serde(default = "default_audit_shard_gates")]
    pub audit_shard_max_gates: usize,
    #[serde(default = "default_stamp_ttl")]
    pub stamp_ttl_seconds: u64,
}

impl Default for TriageThresholds {
    fn default() -> Self {
        Self {
            max_skills: default_max_skills(),
            max_stdout_bytes: default_max_stdout_bytes(),
            max_samples_per_group: default_max_samples(),
            max_callable_nesting: default_max_nesting(),
            max_callable_arity: default_max_arity(),
            max_pub_super_fields: default_max_pub_super(),
            rope_decay_gamma: default_rope_gamma(),
            anti_telegraph_max_clauses: default_anti_telegraph_clauses(),
            audit_shard_max_gates: default_audit_shard_gates(),
            stamp_ttl_seconds: default_stamp_ttl(),
        }
    }
}

fn default_max_skills() -> usize {
    3
}
fn default_max_stdout_bytes() -> usize {
    4096
}
fn default_max_samples() -> usize {
    3
}
fn default_max_nesting() -> usize {
    5
}
fn default_max_arity() -> usize {
    8
}
fn default_max_pub_super() -> usize {
    6
}
fn default_rope_gamma() -> f64 {
    0.5
}
fn default_anti_telegraph_clauses() -> usize {
    4
}
fn default_audit_shard_gates() -> usize {
    3
}
fn default_stamp_ttl() -> u64 {
    1800
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateRuleSpec {
    pub id: String,
    pub title: String,
    pub checklist: String,
    #[serde(default)]
    pub check_short: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TriageConfig {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub thresholds: TriageThresholds,
    #[serde(default)]
    pub gates: Vec<GateRuleSpec>,
    #[serde(default)]
    pub rules: Vec<DeclarativeRuleSpec>,
    #[serde(default)]
    pub banned_project_tokens: Vec<String>,
    #[serde(default)]
    pub compiler_capability_macros: Vec<String>,
    #[serde(default)]
    pub boilerplate_symbols: Vec<String>,
    #[serde(default)]
    pub backend_tokens: Vec<String>,
    #[serde(default)]
    pub backend_parent_dirs: Vec<String>,
    #[serde(default)]
    pub lifecycle_pairs: Vec<[String; 2]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateFinding {
    pub gate: String,
    #[serde(default)]
    pub rule: String,
    pub reason: String,
    pub evidence: String,
    #[serde(default)]
    pub is_appeasement: bool,
}

impl GateFinding {
    pub fn group_key(&self) -> &str {
        if self.rule.is_empty() {
            &self.reason
        } else {
            &self.rule
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutedSkill {
    pub skill: String,
    pub score: f64,
    pub evidence: String,
    #[serde(default)]
    pub mcp_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditShard {
    pub shard_id: usize,
    pub gates: Vec<String>,
    pub findings: Vec<GateFinding>,
    pub focal_slices: Vec<FocalSlice>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageReport {
    pub repo: String,
    pub model_tier: ModelTier,
    pub changed_files: Vec<String>,
    pub policy_overrides: Vec<String>,
    pub exempt_gates: BTreeMap<String, String>,
    #[serde(default)]
    pub push_on_commit: Option<bool>,
    pub dirty_submodules: Vec<String>,
    pub routed_skills: Vec<RoutedSkill>,
    pub wave_split_hint: Option<String>,
    pub local_docs: Vec<String>,
    #[serde(default)]
    pub compile_dbs: Vec<String>,
    #[serde(default)]
    pub co_mutated_contracts: Vec<String>,
    #[serde(default)]
    pub unresolved_appeasements: usize,
    pub findings: Vec<GateFinding>,
    pub rope: RopeContext,
    pub cognitive: Vec<CognitiveReport>,
    pub checklist_slices: BTreeMap<String, String>,
    pub focal_slices: Vec<FocalSlice>,
    pub audit_shards: Vec<AuditShard>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchLayerSpec {
    pub name: String,
    pub rank: i32,
    pub globs: Vec<String>,
    #[serde(default)]
    pub forbid_includes: Vec<String>,
    #[serde(default)]
    pub forbid_idents: Vec<String>,
    #[serde(default)]
    pub peer_isolation: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArchGatesConfig {
    #[serde(default)]
    pub layers: Vec<ArchLayerSpec>,
    #[serde(default)]
    pub forbid_cycles: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Z3AnchorSpec {
    pub symbol: String,
    pub file: String,
    pub expected: i128,
    #[serde(default)]
    pub ifdef_branch: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Z3ProofSpec {
    pub name: String,
    pub smt2_file: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Z3ContractsConfig {
    #[serde(default)]
    pub anchors: Vec<Z3AnchorSpec>,
    #[serde(default)]
    pub proofs: Vec<Z3ProofSpec>,
    #[serde(default)]
    pub legacy_python_runners: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PluginSpiManifest {
    pub name: String,
    #[serde(default)]
    pub coarse_routes: Vec<CoarseRouteRule>,
    #[serde(default)]
    pub mcp_domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmoduleCouplingFinding {
    pub submodule: String,
    pub kind: String,
    pub target: String,
    pub file: String,
    pub line: usize,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CouplingAuditReport {
    pub superproject: String,
    pub submodules_scanned: usize,
    pub findings_by_submodule: BTreeMap<String, Vec<SubmoduleCouplingFinding>>,
    pub missing_spi_manifests: Vec<String>,
    pub anti_telegraph_hits: Vec<SubmoduleCouplingFinding>,
}
