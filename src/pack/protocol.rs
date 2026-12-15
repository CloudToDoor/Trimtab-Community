use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::domain::{RigourProfile, TaskState, WaitKind};
use crate::pack::PackError;

/// Nature d'une porte (gate) dans `protocols.yaml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateKind {
    Manual,
    Test,
    Ci,
    Diff,
    Probe,
    UserWait,
}

/// Définition déclarative d'une porte dans `protocols.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateDef {
    pub id: String,
    pub kind: GateKind,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub wait_kind: Option<WaitKind>,
    #[serde(default)]
    pub blocking: bool,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Deserialize)]
struct RawProtocolFile {
    version: u32,
    protocol: RawProtocolBody,
    #[serde(default)]
    gates: Vec<GateDef>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawProtocolBody {
    id: String,
    states: Vec<TaskState>,
    profiles: BTreeMap<String, RawProfileSpec>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawProfileSpec {
    #[serde(default)]
    required_gates: BTreeMap<String, Vec<String>>,
}

/// Spécification de protocole validée et indexée (profils extensibles déclaratifs, D021 A6=a).
#[derive(Debug, Clone, Serialize)]
pub struct ProtocolSpec {
    pub id: String,
    pub states: BTreeSet<TaskState>,
    #[serde(default)]
    pub profiles: BTreeSet<String>,
    pub gates: BTreeMap<String, GateDef>,
    #[serde(skip)]
    transition_gates: BTreeMap<(String, TaskState, TaskState), Vec<String>>,
}

impl ProtocolSpec {
    pub fn load_from_file(path: &Path) -> Result<Self, PackError> {
        let bytes = std::fs::read(path)?;
        let raw: RawProtocolFile =
            serde_saphyr::from_slice(&bytes).map_err(|source| PackError::Yaml {
                path: path.to_path_buf(),
                message: source.to_string(),
            })?;
        Self::from_raw(raw)
    }

    pub fn parse_str(content: &str, source_path: &Path) -> Result<Self, PackError> {
        let raw: RawProtocolFile =
            serde_saphyr::from_str(content).map_err(|source| PackError::Yaml {
                path: source_path.to_path_buf(),
                message: source.to_string(),
            })?;
        Self::from_raw(raw)
    }

    fn from_raw(raw: RawProtocolFile) -> Result<Self, PackError> {
        if raw.version != 1 {
            return Err(PackError::InvalidProtocol(format!(
                "version de protocole non supportée : {} (attendu : 1)",
                raw.version
            )));
        }
        if raw.protocol.id.trim().is_empty() {
            return Err(PackError::InvalidProtocol(
                "l'identifiant 'protocol.id' ne peut pas être vide".to_string(),
            ));
        }

        let states: BTreeSet<TaskState> = raw.protocol.states.into_iter().collect();
        if states.is_empty() {
            return Err(PackError::InvalidProtocol(
                "la liste 'protocol.states' ne peut pas être vide".to_string(),
            ));
        }

        let mut gates = BTreeMap::new();
        for gate in raw.gates {
            if gate.id.trim().is_empty() {
                return Err(PackError::InvalidProtocol(
                    "une porte possède un 'id' vide".to_string(),
                ));
            }
            if gate.kind == GateKind::UserWait && gate.wait_kind.is_none() {
                return Err(PackError::InvalidProtocol(format!(
                    "la porte user_wait '{}' doit déclarer 'wait_kind'",
                    gate.id
                )));
            }
            if gates.contains_key(&gate.id) {
                return Err(PackError::InvalidProtocol(format!(
                    "identifiant de porte dupliqué : '{}'",
                    gate.id
                )));
            }
            gates.insert(gate.id.clone(), gate);
        }

        let mut profiles = BTreeSet::new();
        let mut transition_gates = BTreeMap::new();
        for (raw_profile, profile_spec) in raw.protocol.profiles {
            let parsed_profile = RigourProfile::from_str_slug(&raw_profile).ok_or_else(|| {
                PackError::InvalidProtocol(format!(
                    "identifiant de profil invalide dans protocols.yaml : '{raw_profile}'"
                ))
            })?;
            let slug = parsed_profile.as_str().to_string();
            profiles.insert(slug.clone());
            for (transition_key, gate_ids) in profile_spec.required_gates {
                let (from, to) = parse_transition_key(&transition_key)?;
                if !states.contains(&from) || !states.contains(&to) {
                    return Err(PackError::InvalidProtocol(format!(
                        "transition '{}' référence un état absent de protocol.states",
                        transition_key
                    )));
                }
                for gate_id in &gate_ids {
                    if !gates.contains_key(gate_id) {
                        return Err(PackError::InvalidProtocol(format!(
                            "la transition '{}' référence une porte inconnue : '{}'",
                            transition_key, gate_id
                        )));
                    }
                }
                transition_gates.insert((slug.clone(), from, to), gate_ids);
            }
        }

        Ok(Self {
            id: raw.protocol.id,
            states,
            profiles,
            gates,
            transition_gates,
        })
    }

    /// Vrai si le profil est déclaré dans `protocols.yaml` (ou profil intégré de Trimtab).
    pub fn accepts_profile(&self, profile: &RigourProfile) -> bool {
        profile.is_builtin() || self.profiles.contains(profile.as_str())
    }

    /// Identifiants des profils déclarés dans le pack (pour les messages d'erreur).
    pub fn profile_ids_joined(&self) -> String {
        let mut all: BTreeSet<&str> = self.profiles.iter().map(String::as_str).collect();
        all.extend(["leger", "standard", "critique", "doc", "pilotage"]);
        all.into_iter().collect::<Vec<_>>().join(", ")
    }

    /// Renvoie la tranche de portes requises pour `(profile, from -> to)`.
    pub fn required_gates(
        &self,
        profile: &RigourProfile,
        from: TaskState,
        to: TaskState,
    ) -> &[String] {
        self.transition_gates
            .get(&(profile.as_str().to_string(), from, to))
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn gate(&self, gate_id: &str) -> Option<&GateDef> {
        self.gates.get(gate_id)
    }

    /// Identifiants des portes déclarées, triés et joints (messages d'erreur `porte inconnue`).
    pub fn gate_ids_joined(&self) -> String {
        self.gates
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Matrice sérialisable `profil -> transition -> [gate_ids]` pour l'inspecteur Admin.
    pub fn profiles_matrix(&self) -> BTreeMap<String, BTreeMap<String, Vec<String>>> {
        let mut out: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();
        for slug in &self.profiles {
            out.entry(slug.clone()).or_default();
        }
        for ((profile, from, to), gates) in &self.transition_gates {
            let key = format!("{}->{}", from.as_str(), to.as_str());
            out.entry(profile.clone())
                .or_default()
                .insert(key, gates.clone());
        }
        out
    }
}

fn parse_transition_key(key: &str) -> Result<(TaskState, TaskState), PackError> {
    let Some((raw_from, raw_to)) = key.split_once("->") else {
        return Err(PackError::InvalidProtocol(format!(
            "format de transition invalide '{}' (attendu 'etat_source->etat_cible')",
            key
        )));
    };
    let from = parse_state_token(raw_from.trim())?;
    let to = parse_state_token(raw_to.trim())?;
    Ok((from, to))
}

fn parse_state_token(token: &str) -> Result<TaskState, PackError> {
    TaskState::from_str_slug(token).ok_or_else(|| {
        PackError::InvalidProtocol(format!("état inconnu dans transition : '{token}'"))
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use crate::domain::{RigourProfile, TaskState};

    use super::ProtocolSpec;

    #[test]
    fn rejects_unknown_gate_reference() {
        let yaml = r#"
version: 1
protocol:
  id: bad-v1
  states: [triage, plan, execution, verification, clos]
  profiles:
    standard:
      required_gates:
        verification->clos: [porte_inexistante]
gates: []
"#;
        let err = ProtocolSpec::parse_str(yaml, Path::new("protocols.yaml"));
        assert!(err.is_err());
    }

    #[test]
    fn parses_default_protocol_and_resolves_gates_without_allocation() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("packs/default/protocols.yaml");
        let spec = ProtocolSpec::load_from_file(&path).expect("load default protocols");
        assert_eq!(spec.id, "default-v1");
        assert_eq!(
            spec.required_gates(
                &RigourProfile::Critique,
                TaskState::Verification,
                TaskState::Clos
            ),
            &[
                "ci_locale_verte".to_string(),
                "validation_humaine_cloture".to_string()
            ]
        );
        assert!(spec
            .required_gates(&RigourProfile::Leger, TaskState::Plan, TaskState::Execution)
            .is_empty());
    }
}
