use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::pack::PackError;

/// Statut de cycle de vie d'une ressource dans le Catalogue du projet (`resources.yaml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ResourceStatus {
    #[default]
    Radar,
    Evaluation,
    Adopte,
    Archive,
}

impl ResourceStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Radar => "radar",
            Self::Evaluation => "evaluation",
            Self::Adopte => "adopte",
            Self::Archive => "archive",
        }
    }

    pub fn from_str_slug(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "radar" => Some(Self::Radar),
            "evaluation" => Some(Self::Evaluation),
            "adopte" | "adopté" => Some(Self::Adopte),
            "archive" | "archivé" => Some(Self::Archive),
            _ => None,
        }
    }
}

/// Catégorie thématique du catalogue de ressources (ex. `backend`, `securite`, `ia-locale`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResourceCategory {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub watch_queries: Vec<String>,
}

/// Ressource technique suivie ou approuvée dans `resources.yaml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResourceDef {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default = "default_provider")]
    pub provider: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub status: ResourceStatus,
    #[serde(default)]
    pub why: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub watch_queries: Vec<String>,
    /// Variable d'environnement optionnelle (supportant `*_FILE`, D010) pour l'API du provider (ex. GITHUB_TOKEN).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_env: Option<String>,
}

fn default_provider() -> String {
    "github".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawResourcesFile {
    pub version: u32,
    #[serde(default)]
    pub categories: Vec<ResourceCategory>,
    #[serde(default)]
    pub resources: Vec<ResourceDef>,
}

/// Catalogue déclaratif validé des ressources et requêtes de veille d'un projet.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResourcesSpec {
    #[serde(default)]
    pub categories: Vec<ResourceCategory>,
    #[serde(default)]
    pub resources: Vec<ResourceDef>,
}

/// Filtres de recherche sur le catalogue de ressources.
#[derive(Debug, Clone, Default)]
pub struct ResourceFilter<'a> {
    pub query: Option<&'a str>,
    pub category: Option<&'a str>,
    pub status: Option<ResourceStatus>,
    pub tag: Option<&'a str>,
    pub limit: usize,
}

impl ResourcesSpec {
    pub fn load_from_file(path: &Path) -> Result<Self, PackError> {
        let bytes = std::fs::read(path)?;
        let raw: RawResourcesFile =
            serde_saphyr::from_slice(&bytes).map_err(|source| PackError::Yaml {
                path: path.to_path_buf(),
                message: source.to_string(),
            })?;
        Self::from_raw(raw)
    }

    pub fn parse_str(content: &str, source_path: &Path) -> Result<Self, PackError> {
        let raw: RawResourcesFile =
            serde_saphyr::from_str(content).map_err(|source| PackError::Yaml {
                path: source_path.to_path_buf(),
                message: source.to_string(),
            })?;
        Self::from_raw(raw)
    }

    pub fn from_raw(raw: RawResourcesFile) -> Result<Self, PackError> {
        if raw.version != 1 {
            return Err(PackError::InvalidResources(format!(
                "version de resources.yaml non supportée : {} (attendu : 1)",
                raw.version
            )));
        }

        let mut seen_cats = BTreeSet::new();
        for cat in &raw.categories {
            if cat.id.trim().is_empty() {
                return Err(PackError::InvalidResources(
                    "une catégorie possède un 'id' vide".to_string(),
                ));
            }
            if !seen_cats.insert(cat.id.as_str()) {
                return Err(PackError::InvalidResources(format!(
                    "identifiant de catégorie dupliqué : '{}'",
                    cat.id
                )));
            }
        }

        let mut seen_res = BTreeSet::new();
        for res in &raw.resources {
            if res.id.trim().is_empty() {
                return Err(PackError::InvalidResources(
                    "une ressource possède un 'id' vide".to_string(),
                ));
            }
            if !seen_res.insert(res.id.as_str()) {
                return Err(PackError::InvalidResources(format!(
                    "identifiant de ressource dupliqué : '{}'",
                    res.id
                )));
            }
            if res.name.trim().is_empty() {
                return Err(PackError::InvalidResources(format!(
                    "la ressource '{}' doit définir un 'name' non vide",
                    res.id
                )));
            }
            if res.url.trim().is_empty() {
                return Err(PackError::InvalidResources(format!(
                    "la ressource '{}' doit définir une 'url' non vide",
                    res.id
                )));
            }
        }

        Ok(Self {
            categories: raw.categories,
            resources: raw.resources,
        })
    }

    pub fn to_yaml_string(&self) -> Result<String, PackError> {
        let raw = RawResourcesFile {
            version: 1,
            categories: self.categories.clone(),
            resources: self.resources.clone(),
        };
        serde_saphyr::to_string(&raw).map_err(|source| PackError::Yaml {
            path: Path::new("resources.yaml").to_path_buf(),
            message: source.to_string(),
        })
    }

    pub fn find_by_id(&self, id: &str) -> Option<&ResourceDef> {
        self.resources.iter().find(|r| r.id == id)
    }

    /// Filtre et recherche dans le catalogue sans allocations inutiles (D015).
    pub fn search(&self, filter: &ResourceFilter<'_>) -> Vec<&ResourceDef> {
        let cap = if filter.limit == 0 {
            100
        } else {
            filter.limit.clamp(1, 200)
        };
        let q_lower = filter
            .query
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let cat_filter = filter.category.map(str::trim).filter(|s| !s.is_empty());
        let tag_filter = filter.tag.map(str::trim).filter(|s| !s.is_empty());

        self.resources
            .iter()
            .filter(|res| {
                if let Some(st) = filter.status {
                    if res.status != st {
                        return false;
                    }
                }
                if let Some(cat) = cat_filter {
                    if !res.category.eq_ignore_ascii_case(cat) {
                        return false;
                    }
                }
                if let Some(tag) = tag_filter {
                    if !res.tags.iter().any(|t| t.eq_ignore_ascii_case(tag)) {
                        return false;
                    }
                }
                if let Some(ref q) = q_lower {
                    let hay_match = res.id.to_ascii_lowercase().contains(q)
                        || res.name.to_ascii_lowercase().contains(q)
                        || res.url.to_ascii_lowercase().contains(q)
                        || res.category.to_ascii_lowercase().contains(q)
                        || res.why.to_ascii_lowercase().contains(q)
                        || res.notes.to_ascii_lowercase().contains(q)
                        || res.tags.iter().any(|t| t.to_ascii_lowercase().contains(q))
                        || res
                            .watch_queries
                            .iter()
                            .any(|w| w.to_ascii_lowercase().contains(q));
                    if !hay_match {
                        return false;
                    }
                }
                true
            })
            .take(cap)
            .collect()
    }

    /// Rassemble toutes les `watch_queries` uniques (catégories + ressources non archivées).
    pub fn all_watch_queries(&self) -> Vec<(String, String)> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for cat in &self.categories {
            for q in &cat.watch_queries {
                let t = q.trim();
                if !t.is_empty() && seen.insert(t.to_ascii_lowercase()) {
                    out.push((cat.id.clone(), t.to_string()));
                }
            }
        }
        for res in &self.resources {
            if res.status == ResourceStatus::Archive {
                continue;
            }
            for q in &res.watch_queries {
                let t = q.trim();
                if !t.is_empty() && seen.insert(t.to_ascii_lowercase()) {
                    out.push((res.category.clone(), t.to_string()));
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{ResourceFilter, ResourceStatus, ResourcesSpec};

    #[test]
    fn parses_and_searches_resources_yaml() {
        let yaml = r#"
version: 1
categories:
  - id: vector-db
    name: "Bases vectorielles"
    description: "Stockage et recherche d'embeddings"
    watch_queries: ["vector database rust lightweight"]
resources:
  - id: qdrant
    name: "Qdrant"
    url: "https://github.com/qdrant/qdrant"
    provider: github
    category: vector-db
    tags: [rust, embeddings, docker]
    status: adopte
    why: "Moteur vectoriel open source léger et éprouvé."
    notes: "Utilisé via API REST HTTP."
    watch_queries: ["qdrant rust client"]
  - id: tree-sitter
    name: "Tree-sitter"
    url: "https://github.com/tree-sitter/tree-sitter"
    provider: github
    category: parsing
    tags: [ast, rust]
    status: adopte
    why: "Parsing AST incrémental multi-langages."
"#;
        let spec = ResourcesSpec::parse_str(yaml, Path::new("resources.yaml")).expect("parse");
        assert_eq!(spec.categories.len(), 1);
        assert_eq!(spec.resources.len(), 2);

        let hits = spec.search(&ResourceFilter {
            query: Some("embeddings"),
            status: Some(ResourceStatus::Adopte),
            ..ResourceFilter::default()
        });
        assert_eq!(hits.len(), 1);
        assert_eq!(hits.first().map(|r| r.id.as_str()), Some("qdrant"));
        assert_eq!(spec.all_watch_queries().len(), 2);
    }

    #[test]
    fn rejects_duplicate_resource_id() {
        let yaml = r#"
version: 1
resources:
  - id: dup
    name: "A"
    url: "https://example.org/a"
  - id: dup
    name: "B"
    url: "https://example.org/b"
"#;
        assert!(ResourcesSpec::parse_str(yaml, Path::new("resources.yaml")).is_err());
    }
}
