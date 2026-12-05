use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info => "info",
        }
    }
    pub fn weight(&self) -> i32 {
        match self {
            Severity::Critical => 15,
            Severity::High => 8,
            Severity::Medium => 3,
            Severity::Low => 1,
            Severity::Info => 0,
        }
    }
    pub fn from_str_loose(s: &str) -> Severity {
        match s.to_ascii_lowercase().as_str() {
            "critical" => Severity::Critical,
            "high" => Severity::High,
            "medium" => Severity::Medium,
            "low" => Severity::Low,
            _ => Severity::Info,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Syntax,
    Type,
    Dependency,
    Runtime,
    Configuration,
    Security,
    Logic,
    Maintainability,
    Test,
    Data,
    Performance,
}

impl Category {
    pub fn as_str(&self) -> &'static str {
        match self {
            Category::Syntax => "syntax",
            Category::Type => "type",
            Category::Dependency => "dependency",
            Category::Runtime => "runtime",
            Category::Configuration => "configuration",
            Category::Security => "security",
            Category::Logic => "logic",
            Category::Maintainability => "maintainability",
            Category::Test => "test",
            Category::Data => "data",
            Category::Performance => "performance",
        }
    }
    pub fn from_str_loose(s: &str) -> Category {
        match s.to_ascii_lowercase().as_str() {
            "syntax" => Category::Syntax,
            "type" => Category::Type,
            "dependency" => Category::Dependency,
            "runtime" => Category::Runtime,
            "configuration" => Category::Configuration,
            "security" => Category::Security,
            "logic" => Category::Logic,
            "test" => Category::Test,
            "data" => Category::Data,
            "performance" => Category::Performance,
            _ => Category::Maintainability,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    Source,
    Manifest,
    Config,
    Test,
    Documentation,
    Asset,
    Secret,
    Unknown,
}

impl FileKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            FileKind::Source => "source",
            FileKind::Manifest => "manifest",
            FileKind::Config => "config",
            FileKind::Test => "test",
            FileKind::Documentation => "documentation",
            FileKind::Asset => "asset",
            FileKind::Secret => "secret",
            FileKind::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LanguageStat {
    pub language: String,
    pub files: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthInfo {
    pub score: i32,
    pub formula: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Project {
    pub id: String,
    pub name: String,
    pub path: String,
    pub created_at: String,
    pub last_scan_at: Option<String>,
    pub status: String,
    pub file_count: u64,
    pub total_bytes: u64,
    pub languages: Vec<LanguageStat>,
    pub frameworks: Vec<String>,
    pub package_managers: Vec<String>,
    pub entry_points: Vec<String>,
    pub health: Option<HealthInfo>,
    pub settings: ProjectSettings,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectSettings {
    pub run_command: String,
    pub test_command: String,
    pub timeout_secs: u64,
    pub allow_host_execution: bool,
    pub use_docker: bool,
    pub docker_image: String,
    pub docker_network: bool,
    pub extra_exclusions: Vec<String>,
    pub max_file_size_kb: u64,
}

impl Default for ProjectSettings {
    fn default() -> Self {
        Self {
            run_command: String::new(),
            test_command: String::new(),
            timeout_secs: 120,
            allow_host_execution: false,
            use_docker: false,
            docker_image: "node:20-alpine".into(),
            docker_network: false,
            extra_exclusions: Vec::new(),
            max_file_size_kb: 2048,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: String,
    pub language: String,
    pub size: u64,
    pub lines: u64,
    pub hash: String,
    pub mtime_ms: i64,
    pub kind: FileKind,
    pub is_test: bool,
    pub is_secret: bool,
    pub is_ignored: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    Function,
    Method,
    Class,
    Interface,
    Type,
    Variable,
    Constant,
    Enum,
    Trait,
    Struct,
    Module,
    Component,
    Route,
    Other,
}

impl SymbolKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            SymbolKind::Function => "function",
            SymbolKind::Method => "method",
            SymbolKind::Class => "class",
            SymbolKind::Interface => "interface",
            SymbolKind::Type => "type",
            SymbolKind::Variable => "variable",
            SymbolKind::Constant => "constant",
            SymbolKind::Enum => "enum",
            SymbolKind::Trait => "trait",
            SymbolKind::Struct => "struct",
            SymbolKind::Module => "module",
            SymbolKind::Component => "component",
            SymbolKind::Route => "route",
            SymbolKind::Other => "other",
        }
    }
    pub fn node_kind(&self) -> NodeKind {
        match self {
            SymbolKind::Class | SymbolKind::Struct | SymbolKind::Trait | SymbolKind::Enum => {
                NodeKind::Class
            }
            SymbolKind::Function | SymbolKind::Method => NodeKind::Function,
            SymbolKind::Module => NodeKind::Module,
            _ => NodeKind::Function,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Symbol {
    pub name: String,
    pub kind: SymbolKind,
    pub line: u32,
    pub column: u32,
    pub exported: bool,
    pub container: Option<String>,
    pub params: Option<u32>,
    pub extends: Vec<String>,
    pub implements: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportRef {
    pub specifier: String,
    pub line: u32,
    pub column: u32,
    pub kind: String,
    pub names: Vec<String>,
    pub is_relative: bool,
    pub statement: String,
    pub resolved: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteRef {
    pub method: String,
    pub path: String,
    pub line: u32,
    pub handler: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigRef {
    pub kind: String,
    pub value: String,
    pub line: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileFacts {
    pub hash: String,
    pub mtime_ms: i64,
    pub size: u64,
    pub language: String,
    pub lines: u64,
    pub symbols: Vec<Symbol>,
    pub imports: Vec<ImportRef>,
    pub referenced_names: Vec<String>,
    pub routes: Vec<RouteRef>,
    pub config_refs: Vec<ConfigRef>,
    pub local_findings: Vec<Finding>,
    pub parse_notes: Vec<String>,
}

impl Default for FileFacts {
    fn default() -> Self {
        Self {
            hash: String::new(),
            mtime_ms: 0,
            size: 0,
            language: "unknown".into(),
            lines: 0,
            symbols: Vec::new(),
            imports: Vec::new(),
            referenced_names: Vec::new(),
            routes: Vec::new(),
            config_refs: Vec::new(),
            local_findings: Vec::new(),
            parse_notes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub project_id: String,
    pub file_path: String,
    pub line: u32,
    pub column: u32,
    pub end_line: Option<u32>,
    pub severity: Severity,
    pub category: Category,
    pub rule_id: String,
    pub title: String,
    pub description: String,
    pub evidence: String,
    pub suggestion: String,
    pub engine: String,
    pub confidence: f64,
    pub related: Vec<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    File,
    Module,
    Function,
    Class,
    Package,
    Service,
    Database,
    ApiEndpoint,
    Config,
    ExternalResource,
}

impl NodeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            NodeKind::File => "file",
            NodeKind::Module => "module",
            NodeKind::Function => "function",
            NodeKind::Class => "class",
            NodeKind::Package => "package",
            NodeKind::Service => "service",
            NodeKind::Database => "database",
            NodeKind::ApiEndpoint => "api_endpoint",
            NodeKind::Config => "config",
            NodeKind::ExternalResource => "external_resource",
        }
    }
    pub fn from_str_loose(s: &str) -> NodeKind {
        match s {
            "file" => NodeKind::File,
            "module" => NodeKind::Module,
            "function" => NodeKind::Function,
            "class" => NodeKind::Class,
            "package" => NodeKind::Package,
            "service" => NodeKind::Service,
            "database" => NodeKind::Database,
            "api_endpoint" => NodeKind::ApiEndpoint,
            "config" => NodeKind::Config,
            _ => NodeKind::ExternalResource,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Imports,
    Calls,
    DependsOn,
    Reads,
    Writes,
    Inherits,
    Implements,
    ConnectsTo,
    ConfiguredBy,
    CommunicatesWith,
    Contains,
}

impl EdgeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EdgeKind::Imports => "imports",
            EdgeKind::Calls => "calls",
            EdgeKind::DependsOn => "depends_on",
            EdgeKind::Reads => "reads",
            EdgeKind::Writes => "writes",
            EdgeKind::Inherits => "inherits",
            EdgeKind::Implements => "implements",
            EdgeKind::ConnectsTo => "connects_to",
            EdgeKind::ConfiguredBy => "configured_by",
            EdgeKind::CommunicatesWith => "communicates_with",
            EdgeKind::Contains => "contains",
        }
    }
    pub fn from_str_loose(s: &str) -> EdgeKind {
        match s {
            "imports" => EdgeKind::Imports,
            "calls" => EdgeKind::Calls,
            "depends_on" => EdgeKind::DependsOn,
            "reads" => EdgeKind::Reads,
            "writes" => EdgeKind::Writes,
            "inherits" => EdgeKind::Inherits,
            "implements" => EdgeKind::Implements,
            "connects_to" => EdgeKind::ConnectsTo,
            "configured_by" => EdgeKind::ConfiguredBy,
            "communicates_with" => EdgeKind::CommunicatesWith,
            _ => EdgeKind::Contains,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    pub kind: NodeKind,
    pub label: String,
    pub path: Option<String>,
    pub meta: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphEdge {
    pub id: String,
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
    pub provenance: String,
    pub meta: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GraphStats {
    pub nodes: usize,
    pub edges: usize,
    pub files: usize,
    pub packages: usize,
    pub symbols: usize,
    pub cycles: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GraphData {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub cycles: Vec<Vec<String>>,
    pub stats: GraphStats,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyPath {
    pub from: String,
    pub to: String,
    pub path: Vec<String>,
    pub edges: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImpactReport {
    pub root: String,
    pub upstream: Vec<String>,
    pub downstream: Vec<String>,
    pub affected_files: Vec<String>,
    pub cycles: Vec<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgress {
    pub stage: String,
    pub done: u64,
    pub total: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanOptions {
    pub max_file_size_kb: u64,
    pub extra_exclusions: Vec<String>,
    pub compute_hashes: bool,
    pub workers: usize,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            max_file_size_kb: 2048,
            extra_exclusions: Vec::new(),
            compute_hashes: true,
            workers: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScanStats {
    pub files_seen: u64,
    pub files_indexed: u64,
    pub files_skipped_large: u64,
    pub files_skipped_binary: u64,
    pub files_skipped_secret: u64,
    pub files_excluded: u64,
    pub files_reused: u64,
    pub parse_ms: u64,
    pub graph_ms: u64,
    pub analysis_ms: u64,
    pub total_ms: u64,
    pub memory_note: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub project: Project,
    pub files: Vec<FileEntry>,
    pub findings: Vec<Finding>,
    pub graph: GraphData,
    pub stats: ScanStats,
    pub rcca: RccaResult,
    pub history: Vec<Commit>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FindingQuery {
    pub severity: Option<String>,
    pub category: Option<String>,
    pub text: Option<String>,
    pub file: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OverviewCounts {
    pub projects: u64,
    pub files: u64,
    pub findings: u64,
    pub critical: u64,
    pub high: u64,
    pub medium: u64,
    pub low: u64,
    pub sessions: u64,
    pub verified_repairs: u64,
    pub scans: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityItem {
    pub at: String,
    pub kind: String,
    pub title: String,
    pub detail: String,
    pub project_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Overview {
    pub counts: OverviewCounts,
    pub projects: Vec<Project>,
    pub recent_activity: Vec<ActivityItem>,
    pub severity_breakdown: HashMap<String, u64>,
    pub language_breakdown: Vec<LanguageStat>,
    pub top_findings: Vec<Finding>,
    pub data_note: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Running,
    Passed,
    Failed,
    TimedOut,
    Cancelled,
    Error,
}

impl SessionStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            SessionStatus::Running => "running",
            SessionStatus::Passed => "passed",
            SessionStatus::Failed => "failed",
            SessionStatus::TimedOut => "timed_out",
            SessionStatus::Cancelled => "cancelled",
            SessionStatus::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunSession {
    pub id: String,
    pub project_id: String,
    pub command: String,
    pub status: SessionStatus,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub isolation: String,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEvent {
    pub id: String,
    pub project_id: String,
    pub timestamp: Option<String>,
    pub level: Severity,
    pub message: String,
    pub source: String,
    pub trace_id: Option<String>,
    pub request_id: Option<String>,
    pub service: Option<String>,
    pub file_ref: Option<String>,
    pub line_ref: Option<u32>,
    pub stack: Option<String>,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogGroup {
    pub fingerprint: String,
    pub level: Severity,
    pub count: u64,
    pub message: String,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub trace_ids: Vec<String>,
    pub sample_stack: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogSummary {
    pub events_ingested: u64,
    pub groups: Vec<LogGroup>,
    pub levels: HashMap<String, u64>,
    pub trace_count: u64,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Span {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub service: String,
    pub name: String,
    pub start_ns: i64,
    pub end_ns: i64,
    pub duration_ms: f64,
    pub status: String,
    pub attrs: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ServiceEdge {
    pub from: String,
    pub to: String,
    pub calls: u64,
    pub errors: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TraceSummary {
    pub spans: u64,
    pub traces: u64,
    pub failed_spans: u64,
    pub slow_spans: Vec<Span>,
    pub service_map: Vec<ServiceEdge>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Commit {
    pub hash: String,
    pub author: String,
    pub date: String,
    pub message: String,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub kind: String,
    pub description: String,
    pub weight: f64,
    pub file: Option<String>,
    pub line: Option<u32>,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreComponent {
    pub name: String,
    pub weight: f64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataSourceStatus {
    pub name: String,
    pub available: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hypothesis {
    pub id: String,
    pub project_id: String,
    pub title: String,
    pub summary: String,
    pub confidence: f64,
    pub confidence_label: String,
    pub candidate_node: Option<String>,
    pub file_path: Option<String>,
    pub evidence: Vec<Evidence>,
    pub contradictions: Vec<String>,
    pub propagation: Vec<String>,
    pub next_action: String,
    pub score_breakdown: Vec<ScoreComponent>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RccaResult {
    pub generated_at: String,
    pub hypotheses: Vec<Hypothesis>,
    pub notes: Vec<String>,
    pub data_sources: Vec<DataSourceStatus>,
    pub method: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairStatus {
    Proposed,
    TestedVerified,
    TestedPartial,
    TestFailed,
    NotTestable,
    Applied,
    RolledBack,
    Rejected,
}

impl RepairStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            RepairStatus::Proposed => "proposed",
            RepairStatus::TestedVerified => "tested_verified",
            RepairStatus::TestedPartial => "tested_partial",
            RepairStatus::TestFailed => "test_failed",
            RepairStatus::NotTestable => "not_testable",
            RepairStatus::Applied => "applied",
            RepairStatus::RolledBack => "rolled_back",
            RepairStatus::Rejected => "rejected",
        }
    }
    pub fn from_str_loose(s: &str) -> RepairStatus {
        match s {
            "tested_verified" => RepairStatus::TestedVerified,
            "tested_partial" => RepairStatus::TestedPartial,
            "test_failed" => RepairStatus::TestFailed,
            "not_testable" => RepairStatus::NotTestable,
            "applied" => RepairStatus::Applied,
            "rolled_back" => RepairStatus::RolledBack,
            "rejected" => RepairStatus::Rejected,
            _ => RepairStatus::Proposed,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Edit {
    pub file: String,
    pub line: u32,
    pub old: String,
    pub new: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairProposal {
    pub id: String,
    pub project_id: String,
    pub finding_id: String,
    pub title: String,
    pub rationale: String,
    pub risk: Severity,
    pub patch: String,
    pub edits: Vec<Edit>,
    pub files: Vec<String>,
    pub side_effects: Vec<String>,
    pub status: RepairStatus,
    pub verification: Option<Verification>,
    pub backup_paths: Vec<String>,
    pub created_at: String,
    pub applied_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    Verified,
    PartiallyVerified,
    Failed,
    NotTestable,
}

impl VerificationStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            VerificationStatus::Verified => "verified",
            VerificationStatus::PartiallyVerified => "partially_verified",
            VerificationStatus::Failed => "failed",
            VerificationStatus::NotTestable => "not_testable",
        }
    }
    pub fn from_str_loose(s: &str) -> VerificationStatus {
        match s {
            "verified" => VerificationStatus::Verified,
            "partially_verified" => VerificationStatus::PartiallyVerified,
            "failed" => VerificationStatus::Failed,
            _ => VerificationStatus::NotTestable,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Check {
    pub name: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Verification {
    pub id: String,
    pub status: VerificationStatus,
    pub checks: Vec<Check>,
    pub notes: Vec<String>,
    pub baseline_exit: Option<i32>,
    pub patched_exit: Option<i32>,
    pub baseline_output: String,
    pub patched_output: String,
    pub duration_ms: u64,
    pub isolation: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportRecord {
    pub id: String,
    pub project_id: String,
    pub format: String,
    pub path: String,
    pub created_at: String,
    pub generated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiSettings {
    pub enabled: bool,
    pub base_url: String,
    pub model: String,
    pub allow_remote: bool,
    pub timeout_secs: u64,
}

impl Default for AiSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            base_url: "http://127.0.0.1:11434".into(),
            model: "llama3.2".into(),
            allow_remote: false,
            timeout_secs: 120,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecuritySettings {
    pub allow_host_execution: bool,
    pub allow_network_during_tests: bool,
    pub default_timeout_secs: u64,
    pub max_file_size_kb: u64,
    pub max_log_bytes: u64,
    pub keep_temp_copies: bool,
    pub retention_days: u32,
}

impl Default for SecuritySettings {
    fn default() -> Self {
        Self {
            allow_host_execution: false,
            allow_network_during_tests: false,
            default_timeout_secs: 120,
            max_file_size_kb: 2048,
            max_log_bytes: 2_000_000,
            keep_temp_copies: false,
            retention_days: 90,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    pub language: String,
    pub theme: String,
    pub exclusions: Vec<String>,
    pub ai: AiSettings,
    pub security: SecuritySettings,
    pub log_level: String,
    pub git_history_limit: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            language: "en".into(),
            theme: "dark".into(),
            exclusions: vec![
                "node_modules".into(),
                ".git".into(),
                "target".into(),
                "dist".into(),
                "build".into(),
                ".venv".into(),
                "venv".into(),
                "__pycache__".into(),
                ".next".into(),
                ".nuxt".into(),
                "coverage".into(),
            ],
            ai: AiSettings::default(),
            security: SecuritySettings::default(),
            log_level: "info".into(),
            git_history_limit: 30,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageInfo {
    pub db_path: String,
    pub db_bytes: u64,
    pub projects: u64,
    pub findings: u64,
    pub sessions: u64,
    pub repairs: u64,
    pub reports: u64,
    pub portable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityReport {
    pub ok: bool,
    pub details: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileDetails {
    pub entry: FileEntry,
    pub facts: Option<FileFacts>,
    pub findings: Vec<Finding>,
    pub incoming: Vec<GraphEdge>,
    pub outgoing: Vec<GraphEdge>,
    pub commits: Vec<Commit>,
    pub snippet: String,
    pub snippet_redacted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryBundle {
    pub commits: Vec<Commit>,
    pub sessions: Vec<RunSession>,
    pub scans: Vec<ScanRecord>,
    pub repairs: Vec<RepairProposal>,
    pub audit: Vec<AuditEntry>,
    pub git_available: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRecord {
    pub id: String,
    pub project_id: String,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
    pub file_count: u64,
    pub finding_count: u64,
    pub status: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: String,
    pub at: String,
    pub action: String,
    pub detail: String,
    pub project_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiTestResult {
    pub ok: bool,
    pub models: Vec<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiSuggestion {
    pub ok: bool,
    pub text: String,
    pub model: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppInfo {
    pub product: String,
    pub version: String,
    pub core_features: Vec<String>,
    pub data_dir: String,
    pub platform: String,
    pub offline: bool,
}
