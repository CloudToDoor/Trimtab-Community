use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::domain::{RigourProfile, TaskState};
use crate::pack::PackError;

/// Niveau de contrainte d'une règle atomique.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleLevel {
    Must,
    Should,
    Info,
}

/// Sélecteur d'étape dans `rules.yaml` : étape explicite ou wildcard `"*"` (D021).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StageSelector {
    All,
    Stage(TaskState),
}

impl StageSelector {
    pub fn matches(self, stage: TaskState) -> bool {
        match self {
            Self::All => true,
            Self::Stage(expected) => expected == stage,
        }
    }
}

impl Serialize for StageSelector {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::All => serializer.serialize_str("*"),
            Self::Stage(st) => serializer.serialize_str(st.as_str()),
        }
    }
}

impl<'de> Deserialize<'de> for StageSelector {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        let trimmed = raw.trim();
        if trimmed == "*" {
            return Ok(Self::All);
        }
        TaskState::from_str_slug(trimmed)
            .map(Self::Stage)
            .ok_or_else(|| {
                serde::de::Error::custom(format!(
                    "étape de règle inconnue : '{trimmed}' (attendu : '*' ou un état valide)"
                ))
            })
    }
}

/// Sélecteur de profil dans `rules.yaml` : profil explicite (extensible) ou wildcard `"*"` (D021).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ProfileSelector {
    All,
    Profile(String),
}

impl ProfileSelector {
    pub fn matches(&self, profile: &str) -> bool {
        match self {
            Self::All => true,
            Self::Profile(expected) => expected.eq_ignore_ascii_case(profile),
        }
    }
}

impl Serialize for ProfileSelector {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::All => serializer.serialize_str("*"),
            Self::Profile(p) => serializer.serialize_str(p),
        }
    }
}

impl<'de> Deserialize<'de> for ProfileSelector {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(serde::de::Error::custom(
                "un profil dans scope.profiles ne peut pas être vide",
            ));
        }
        if trimmed == "*" {
            return Ok(Self::All);
        }
        Ok(Self::Profile(trimmed.to_ascii_lowercase()))
    }
}

/// Portée d'application *Just-In-Time* d'une règle atomique.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleScope {
    #[serde(default)]
    pub stages: Vec<StageSelector>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub profiles: Vec<ProfileSelector>,
}

/// Règle atomique déclarative issue de `rules.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleDef {
    pub id: String,
    pub title: String,
    pub level: RuleLevel,
    /// Si `true`, la règle reste active quelle que soit l'étape ou le profil (D021).
    #[serde(default)]
    pub always: bool,
    #[serde(default)]
    pub scope: RuleScope,
    pub instruction: String,
}

impl RuleDef {
    /// Vrai si la règle s'applique à tous les domaines (liste vide ou `"*"`).
    pub fn is_global_domain(&self) -> bool {
        self.scope.domains.is_empty() || self.scope.domains.iter().any(|d| d.trim() == "*")
    }

    /// Vérifie la correspondance sur les domaines sans allouer.
    pub fn matches_domains(&self, domains: &[String]) -> bool {
        if self.is_global_domain() {
            return true;
        }
        domains.iter().any(|active| {
            self.scope
                .domains
                .iter()
                .any(|scoped| scoped.eq_ignore_ascii_case(active))
        })
    }

    /// Vérifie si le profil correspond (ou si la règle est `always` / `profiles: ["*"]`).
    pub fn matches_profile(&self, profile: &str) -> bool {
        if self.always || self.scope.profiles.is_empty() {
            return true;
        }
        self.scope.profiles.iter().any(|p| p.matches(profile))
    }

    /// Vérifie si la règle s'applique au contexte `(stage, profile, domains)` sans allouer.
    pub fn matches(&self, stage: TaskState, profile: &RigourProfile, domains: &[String]) -> bool {
        self.matches_slug(stage, profile.as_str(), domains)
    }

    /// Variante acceptant un profil par slug (compatible profils extensibles D021).
    pub fn matches_slug(&self, stage: TaskState, profile: &str, domains: &[String]) -> bool {
        if !self.matches_domains(domains) {
            return false;
        }
        if self.always {
            return true;
        }
        if !self.scope.stages.iter().any(|s| s.matches(stage)) {
            return false;
        }
        self.scope.profiles.iter().any(|p| p.matches(profile))
    }
}

#[derive(Debug, Clone, Deserialize)]
struct RawRulesFile {
    version: u32,
    #[serde(default)]
    rules: Vec<RuleDef>,
}

/// Catalogue validé de règles atomiques d'un projet.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RulesSpec {
    pub rules: Vec<RuleDef>,
}

impl RulesSpec {
    pub fn load_from_file(path: &Path) -> Result<Self, PackError> {
        let bytes = std::fs::read(path)?;
        let raw: RawRulesFile =
            serde_saphyr::from_slice(&bytes).map_err(|source| PackError::Yaml {
                path: path.to_path_buf(),
                message: source.to_string(),
            })?;
        Self::from_raw(raw)
    }

    pub fn parse_str(content: &str, source_path: &Path) -> Result<Self, PackError> {
        let raw: RawRulesFile =
            serde_saphyr::from_str(content).map_err(|source| PackError::Yaml {
                path: source_path.to_path_buf(),
                message: source.to_string(),
            })?;
        Self::from_raw(raw)
    }

    fn from_raw(raw: RawRulesFile) -> Result<Self, PackError> {
        if raw.version != 1 {
            return Err(PackError::InvalidRules(format!(
                "version de règles non supportée : {} (attendu : 1)",
                raw.version
            )));
        }

        let mut seen_ids = BTreeSet::new();
        for rule in &raw.rules {
            if rule.id.trim().is_empty() {
                return Err(PackError::InvalidRules(
                    "une règle possède un 'id' vide".to_string(),
                ));
            }
            if !seen_ids.insert(rule.id.as_str()) {
                return Err(PackError::InvalidRules(format!(
                    "identifiant de règle dupliqué : '{}'",
                    rule.id
                )));
            }
            if rule.instruction.trim().is_empty() {
                return Err(PackError::InvalidRules(format!(
                    "la règle '{}' doit définir une 'instruction' non vide",
                    rule.id
                )));
            }
            if !rule.always && (rule.scope.stages.is_empty() || rule.scope.profiles.is_empty()) {
                return Err(PackError::InvalidRules(format!(
                    "la règle '{}' doit cibler au moins un stage et un profil (ou déclarer always: true)",
                    rule.id
                )));
            }
        }

        Ok(Self { rules: raw.rules })
    }

    /// Itérateur paresseux sur les règles pertinentes *Just-In-Time* (filtrage strict, zéro allocation).
    pub fn matching<'a>(
        &'a self,
        stage: TaskState,
        profile: &'a RigourProfile,
        domains: &'a [String],
    ) -> impl Iterator<Item = &'a RuleDef> + 'a {
        self.rules
            .iter()
            .filter(move |rule| rule.matches(stage, profile, domains))
    }

    /// Sélection contextualisée pour `get_task_context` (D021, A2=a) :
    /// - inclut toujours les règles `always: true` et wildcards `*` qui matchent ;
    /// - en `en_attente_utilisateur` / `suspendue`, évalue aussi `previous_state` ;
    /// - en `triage` ou état terminal (`clos`, `annulee`), remonte en complément les règles
    ///   `level: must` globales (`domains: ["*"]` / vides) pour que le pack reste actif même sur
    ///   les tâches de gouvernance ou déjà closes.
    pub fn matching_for_task<'a>(
        &'a self,
        state: TaskState,
        previous_state: Option<TaskState>,
        profile: &str,
        domains: &[String],
    ) -> Vec<&'a RuleDef> {
        let check_previous = matches!(
            state,
            TaskState::EnAttenteUtilisateur | TaskState::Suspendue
        )
        .then_some(previous_state)
        .flatten();
        let include_global_must = matches!(
            state,
            TaskState::Triage | TaskState::Clos | TaskState::Annulee
        );

        let mut out = Vec::new();
        for rule in &self.rules {
            let direct = rule.matches_slug(state, profile, domains);
            let via_prev =
                check_previous.is_some_and(|prev| rule.matches_slug(prev, profile, domains));
            let via_global_must = include_global_must
                && rule.level == RuleLevel::Must
                && rule.is_global_domain()
                && (rule.matches_profile(profile)
                    || !matches!(profile, "leger" | "standard" | "critique"));
            // Note : si un pack existant n'a pas encore ajouté un nouveau profil (ex. `doc`) dans
            // `rules.yaml`, une règle `must` globale (ex. R-SEC-01) reste quand même remontée.
            let non_standard_profile_must = rule.level == RuleLevel::Must
                && rule.is_global_domain()
                && !matches!(profile, "leger" | "standard" | "critique")
                && (rule.always
                    || rule.scope.stages.iter().any(|s| s.matches(state))
                    || check_previous
                        .is_some_and(|prev| rule.scope.stages.iter().any(|s| s.matches(prev))));

            if direct || via_prev || via_global_must || non_standard_profile_must {
                out.push(rule);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use crate::domain::{RigourProfile, TaskState};

    use super::RulesSpec;

    #[test]
    fn filters_rules_just_in_time_by_stage_profile_and_domain() {
        let yaml = r#"
version: 1
rules:
  - id: R-GLOBAL
    title: "Globale"
    level: must
    scope:
      stages: [execution]
      domains: ["*"]
      profiles: [leger, standard]
    instruction: "Règle globale."
  - id: R-RUST
    title: "Rust"
    level: must
    scope:
      stages: [execution]
      domains: [rust]
      profiles: [standard]
    instruction: "Règle Rust."
"#;
        let spec = RulesSpec::parse_str(yaml, Path::new("rules.yaml")).expect("parse");

        let rust_domains = vec!["rust".to_string()];
        let matched: Vec<&str> = spec
            .matching(
                TaskState::Execution,
                &RigourProfile::Standard,
                &rust_domains,
            )
            .map(|r| r.id.as_str())
            .collect();
        assert_eq!(matched, vec!["R-GLOBAL", "R-RUST"]);

        let web_domains = vec!["frontend".to_string()];
        let matched_web: Vec<&str> = spec
            .matching(TaskState::Execution, &RigourProfile::Standard, &web_domains)
            .map(|r| r.id.as_str())
            .collect();
        assert_eq!(matched_web, vec!["R-GLOBAL"]);

        assert!(spec
            .matching(TaskState::Triage, &RigourProfile::Standard, &rust_domains)
            .next()
            .is_none());
    }

    #[test]
    fn rejects_duplicate_rule_ids() {
        let yaml = r#"
version: 1
rules:
  - id: R-1
    title: "A"
    level: must
    scope:
      stages: [plan]
      domains: ["*"]
      profiles: [standard]
    instruction: "A"
  - id: R-1
    title: "B"
    level: must
    scope:
      stages: [plan]
      domains: ["*"]
      profiles: [standard]
    instruction: "B"
"#;
        assert!(RulesSpec::parse_str(yaml, Path::new("rules.yaml")).is_err());
    }
}
