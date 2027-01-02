pub mod bridges;
pub mod community;
pub mod manifold;
pub mod memory;
pub mod network;
pub mod parser;
mod parser_ext;
pub mod pca;
pub mod qdrant;
pub mod reindex_jobs;
pub mod reindex_settings;
pub mod store;
pub mod vector_v14;
pub mod viz_cache;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use bridges::{
    BlastEdge, BlastNode, BlastRadiusReport, BlastRepoImpact, CrossRepoEdge, OrphanDocEntry,
    RepoBridgeSummary, SemanticDriftReport, SemanticTwin, UndocumentedIsland,
};
pub use memory::{
    CodeSyncReport, ContextEnrichOptions, EmbedOptions, HybridSearchResult, MemoryEngine,
    MemoryError, MemorySearchFilter, SemanticCodeHit, SemanticCodeSearchResult, VaultIndexReport,
    VaultListResult, VaultNoteContent, VaultNoteEntry, VaultSingleIndexSummary, VaultSummary,
};
pub use network::{
    parse_csv_filter, GraphNetworkFilter, GraphNetworkResponse, NetworkEdge, NetworkNode,
    NetworkProvenance, NetworkRepoSummary, DEFAULT_NETWORK_LIMIT_NODES, MAX_NETWORK_LIMIT_NODES,
};
pub use reindex_jobs::{
    JobStatus, JobTrigger, ReindexJobManager, ReindexJobSnapshot, ReindexPhase, RepoTracker,
};
pub use reindex_settings::{ReembedPolicy, ReindexLimits, ReindexSchedule, ReindexSettings};
pub use store::{
    CodeGraphEngine, IndexOptions, ReindexRepoCmd, ReindexRequest, SymbolSearchFilter,
};
pub use vector_v14::{
    BeaconNeighborHit, BeaconQuery, BeaconResponse, CommunityEnrichResponse, VectorMapEdge,
    VectorMapGroup, VectorMapOutcome, VectorMapPoint, VectorMapQuery, VectorMapResponse,
    MAX_VECTOR_MAP_SAMPLE,
};

/// Langages gérés par l'indexeur AST `tree-sitter` (D007, D014).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeLanguage {
    Rust,
    JavaScript,
    TypeScript,
    Python,
    Go,
    C,
    Cpp,
    Java,
    CSharp,
}

impl CodeLanguage {
    /// Langages livrés en priorité au Lot 3a avant extension (D014).
    pub const fn is_priority_v1(self) -> bool {
        matches!(
            self,
            Self::Rust | Self::JavaScript | Self::TypeScript | Self::Python
        )
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::JavaScript => "javascript",
            Self::TypeScript => "typescript",
            Self::Python => "python",
            Self::Go => "go",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Java => "java",
            Self::CSharp => "c_sharp",
        }
    }

    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext.to_ascii_lowercase().as_str() {
            "rs" => Some(Self::Rust),
            "js" | "mjs" | "cjs" | "jsx" => Some(Self::JavaScript),
            "ts" | "mts" | "cts" | "tsx" => Some(Self::TypeScript),
            "py" => Some(Self::Python),
            "go" => Some(Self::Go),
            "c" | "h" => Some(Self::C),
            "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => Some(Self::Cpp),
            "java" => Some(Self::Java),
            "cs" => Some(Self::CSharp),
            _ => None,
        }
    }
}

/// Types de symboles stockés dans `code_symbols` (D007).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    Module,
    Struct,
    Class,
    Trait,
    Interface,
    Enum,
    Function,
    Method,
    Const,
    Type,
}

impl SymbolKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Module => "module",
            Self::Struct => "struct",
            Self::Class => "class",
            Self::Trait => "trait",
            Self::Interface => "interface",
            Self::Enum => "enum",
            Self::Function => "function",
            Self::Method => "method",
            Self::Const => "const",
            Self::Type => "type",
        }
    }

    pub fn from_str_slug(value: &str) -> Option<Self> {
        match value {
            "module" => Some(Self::Module),
            "struct" => Some(Self::Struct),
            "class" => Some(Self::Class),
            "trait" => Some(Self::Trait),
            "interface" => Some(Self::Interface),
            "enum" => Some(Self::Enum),
            "function" => Some(Self::Function),
            "method" => Some(Self::Method),
            "const" => Some(Self::Const),
            "type" => Some(Self::Type),
            _ => None,
        }
    }
}

/// Types d'arêtes orientées stockées dans `code_edges` (D007).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Imports,
    Calls,
    Implements,
    Extends,
    UsesType,
    Defines,
    Tests,
}

impl EdgeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Imports => "imports",
            Self::Calls => "calls",
            Self::Implements => "implements",
            Self::Extends => "extends",
            Self::UsesType => "uses_type",
            Self::Defines => "defines",
            Self::Tests => "tests",
        }
    }

    pub fn from_str_slug(value: &str) -> Option<Self> {
        match value {
            "imports" => Some(Self::Imports),
            "calls" => Some(Self::Calls),
            "implements" => Some(Self::Implements),
            "extends" => Some(Self::Extends),
            "uses_type" => Some(Self::UsesType),
            "defines" => Some(Self::Defines),
            "tests" => Some(Self::Tests),
            _ => None,
        }
    }
}

#[derive(Debug, Error)]
pub enum CodeGraphError {
    #[error("projet introuvable : '{0}'")]
    ProjectNotFound(String),
    #[error("erreur d'entrée/sortie : {0}")]
    Io(#[from] std::io::Error),
    #[error("erreur de parsing AST ({language}) : {reason}")]
    Parse {
        language: &'static str,
        reason: String,
    },
    #[error("erreur lors du clone/fetch Git éphémère : {0}")]
    GitFetch(String),
    #[error("erreur d'espace temporaire : {0}")]
    Workspace(#[from] crate::forge::EphemeralWorkspaceError),
    #[error("erreur de résolution secret : {0}")]
    Secret(#[from] crate::security::SecretError),
    #[error("erreur de stockage SQLite : {0}")]
    Storage(#[from] crate::storage::StorageError),
    #[error("entrée invalide : {0}")]
    InvalidInput(String),
    #[error("réindexation interrompue : {0}")]
    Interrupted(String),
}

/// Symbole extrait par `tree-sitter` avant insertion en base.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedSymbol {
    pub kind: SymbolKind,
    pub name: String,
    pub qualified_name: String,
    pub signature: String,
    pub visibility: String,
    pub start_line: usize,
    pub end_line: usize,
    pub doc_comment: Option<String>,
    pub is_test: bool,
}

/// Arête extraite par `tree-sitter` avant insertion en base.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedEdge {
    pub src_qualified_name: String,
    pub dst_target: String,
    pub kind: EdgeKind,
    pub line: usize,
}

/// Résultat d'analyse AST d'un fichier source.
#[derive(Debug, Clone, Default)]
pub struct ParsedFile {
    pub symbols: Vec<ExtractedSymbol>,
    pub edges: Vec<ExtractedEdge>,
}

/// Symbole persisté retourné par les requêtes API / CLI / MCP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeSymbol {
    pub id: i64,
    pub project_id: String,
    pub repo_id: String,
    pub file_path: String,
    pub language: String,
    pub kind: SymbolKind,
    pub name: String,
    pub qualified_name: String,
    pub signature: String,
    pub visibility: String,
    pub start_line: i64,
    pub end_line: i64,
    pub doc_comment: Option<String>,
}

/// Relation entre deux symboles (appelant, appelé, dépendance ou test).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphRelation {
    pub edge_kind: EdgeKind,
    pub line: i64,
    pub target_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
    pub symbol: Option<CodeSymbol>,
}

/// Synthèse des ponts inter-dépôts persistés (`code_cross_edges`, D029 Lot 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossRepoBridgesReport {
    pub project_id: String,
    pub total_cross_edges: usize,
    pub bridges: Vec<RepoBridgeSummary>,
    pub cross_edges: Vec<CrossRepoEdge>,
}

/// Liaison persistée entre une tâche Trimtab et un symbole du graphe AST (`task_symbol_links`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskSymbolLink {
    pub task_id: String,
    pub symbol_id: Option<i64>,
    pub repo_id: String,
    pub symbol_qname: String,
    pub commit_sha: String,
    pub link_kind: String,
    pub created_at: String,
}

/// Rapport d'indexation incrémentale d'un dépôt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReindexReport {
    pub project_id: String,
    pub repo_id: String,
    pub head_commit: Option<String>,
    pub files_scanned: usize,
    pub files_indexed: usize,
    pub files_skipped: usize,
    pub files_removed: usize,
    pub symbols_indexed: usize,
    pub edges_indexed: usize,
    #[serde(default)]
    pub skipped_unchanged: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vector_sync: Option<CodeSyncReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vector_sync_warning: Option<String>,
}

/// Erreur par dépôt lors d'une ré-indexation batch (`all: true`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoReindexError {
    pub repo_id: String,
    pub error: String,
}

/// Rapport consolidé d'une ré-indexation multi-dépôts (`all: true`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchReindexReport {
    pub project_id: String,
    pub total_repos: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub reports: Vec<ReindexReport>,
    pub errors: Vec<RepoReindexError>,
}

/// Rapport d'analyse d'impact borné (symboles dépendants + tests à relancer).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactReport {
    pub project_id: String,
    pub target: String,
    pub max_depth: usize,
    pub direct_symbols: Vec<CodeSymbol>,
    pub impacted_symbols: Vec<CodeSymbol>,
    pub related_tests: Vec<CodeSymbol>,
}

/// Tranche compacte du graphe de code injectée dans le paquet JSON *Just-In-Time*.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeGraphSlice {
    pub source: &'static str,
    pub symbols: Vec<CodeSymbol>,
    pub related_tests: Vec<CodeSymbol>,
}

#[cfg(test)]
mod tests {
    use super::{CodeLanguage, EdgeKind, SymbolKind};

    #[test]
    fn codegraph_enums_roundtrip() {
        assert!(CodeLanguage::Rust.is_priority_v1());
        assert!(CodeLanguage::TypeScript.is_priority_v1());
        assert!(CodeLanguage::Python.is_priority_v1());
        assert!(!CodeLanguage::Go.is_priority_v1());
        assert_eq!(CodeLanguage::from_extension("rs"), Some(CodeLanguage::Rust));
        assert_eq!(
            CodeLanguage::from_extension("tsx"),
            Some(CodeLanguage::TypeScript)
        );
        assert_eq!(
            serde_json::to_string(&SymbolKind::Function).expect("ser"),
            "\"function\""
        );
        assert_eq!(
            serde_json::to_string(&EdgeKind::UsesType).expect("ser"),
            "\"uses_type\""
        );
    }
}
