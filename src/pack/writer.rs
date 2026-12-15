//! Validation live et écriture persistante de packs créés/édités depuis l'UI Web (`/data/packs`).
//! Zéro secret en dur (D010) ; validation complète avant toute écriture disque.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::pack::inference::RawModelProfile;
use crate::pack::protocol::GateDef;
use crate::pack::repos::RepoDef;
use crate::pack::resources::{ResourceCategory, ResourceDef, ResourcesSpec};
use crate::pack::rules::RuleDef;
use crate::pack::{
    is_allowed_pack_file, DesignSpec, ExecSpec, InferenceSpec, LoadedPack, PackError, PackManifest,
    PackSource, ProtocolSpec, ReposSpec, RulesSpec, VaultDef, OVERLAY_MARKER_FILE,
};

const PRESET_PROTO_STANDARD: &str = include_str!("../../packs/default/protocols.yaml");
const PRESET_RULES_DEFAULT: &str = include_str!("../../packs/default/rules.yaml");

const PRESET_PROTO_AGILE: &str = r#"version: 1
protocol:
  id: agile-v1
  states: [triage, plan, execution, verification, clos, annulee, suspendue, en_attente_utilisateur]
  profiles:
    doc:
      required_gates:
        verification->clos: [relecture_doc]
    pilotage:
      required_gates:
        verification->clos: [relecture_doc]
    leger:
      required_gates:
        verification->clos: [tests_unitaires]
    standard:
      required_gates:
        execution->verification: [tests_unitaires]
        verification->clos: [lint_zero_warning]
    critique:
      required_gates:
        plan->execution: [plan_valide]
        execution->verification: [tests_unitaires, lint_zero_warning]
        verification->clos: [validation_humaine_cloture]
gates:
  - id: relecture_doc
    kind: manual
    description: "Relecture de cohérence documentaire ou de pilotage."
  - id: plan_valide
    kind: manual
    description: "Plan court enregistré avant exécution."
  - id: tests_unitaires
    kind: test
    description: "Suite de tests exécutée avec succès."
  - id: lint_zero_warning
    kind: test
    description: "Build et linter sans avertissement."
  - id: validation_humaine_cloture
    kind: user_wait
    wait_kind: validation
    blocking: true
    description: "Validation humaine explicite avant clôture."
"#;

const PRESET_PROTO_STRICT: &str = r#"version: 1
protocol:
  id: strict-v1
  states: [triage, plan, execution, verification, clos, annulee, suspendue, en_attente_utilisateur]
  profiles:
    doc:
      required_gates:
        verification->clos: [relecture_doc]
    pilotage:
      required_gates:
        verification->clos: [relecture_doc, validation_humaine_cloture]
    leger:
      required_gates:
        plan->execution: [plan_valide]
        verification->clos: [tests_unitaires, lint_zero_warning]
    standard:
      required_gates:
        plan->execution: [plan_valide, validation_humaine_plan]
        execution->verification: [tests_unitaires, lint_zero_warning]
        verification->clos: [ci_locale_verte, validation_humaine_cloture]
    critique:
      required_gates:
        plan->execution: [plan_valide, validation_humaine_plan]
        execution->verification: [tests_unitaires, lint_zero_warning]
        verification->clos: [ci_locale_verte, validation_humaine_cloture]
gates:
  - id: relecture_doc
    kind: manual
    description: "Relecture de cohérence documentaire ou de pilotage."
  - id: plan_valide
    kind: manual
    description: "Plan court et impacts enregistrés avant modification."
  - id: validation_humaine_plan
    kind: user_wait
    wait_kind: validation
    blocking: true
    description: "Accord humain explicite requis avant exécution."
  - id: tests_unitaires
    kind: test
    description: "Suite de tests unitaires et d'intégration verte."
  - id: lint_zero_warning
    kind: test
    description: "Build strict et linter sans aucun avertissement."
  - id: ci_locale_verte
    kind: ci
    source: forge_webhook
    description: "Pipeline CI vert sur la forge source."
  - id: validation_humaine_cloture
    kind: user_wait
    wait_kind: validation
    blocking: true
    description: "Validation humaine explicite avant clôture."
"#;

#[derive(Debug, Error)]
pub enum PackWriteError {
    #[error("validation du pack échouée : {0}")]
    Validation(String),
    #[error("conflit : {0}")]
    Conflict(String),
    #[error("projet introuvable : '{0}'")]
    NotFound(String),
    #[error("erreur d'écriture disque : {0}")]
    Io(#[from] std::io::Error),
    #[error("erreur de rechargement du pack : {0}")]
    Pack(#[from] PackError),
}

/// Définition personnalisée optionnelle du protocole pour le wizard UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolDraft {
    pub id: String,
    #[serde(default = "default_states")]
    pub states: Vec<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileGatesDraft>,
    #[serde(default)]
    pub gates: Vec<GateDef>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProfileGatesDraft {
    #[serde(default)]
    pub required_gates: BTreeMap<String, Vec<String>>,
}

fn default_states() -> Vec<String> {
    vec![
        "triage".to_string(),
        "plan".to_string(),
        "execution".to_string(),
        "verification".to_string(),
        "clos".to_string(),
        "annulee".to_string(),
        "suspendue".to_string(),
        "en_attente_utilisateur".to_string(),
    ]
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InferenceDraft {
    #[serde(default)]
    pub code_embeddings: RawModelProfile,
    #[serde(default = "default_true")]
    pub docs_embeddings_inherit: bool,
    #[serde(default)]
    pub docs_embeddings: RawModelProfile,
    #[serde(default)]
    pub code_summarizer: RawModelProfile,
    #[serde(default)]
    pub advisor: RawModelProfile,
}

const fn default_true() -> bool {
    true
}

/// Charge utile structurée envoyée par l'UI Web (création, édition ou validation live).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectPackDraft {
    pub project_id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Preset protocole (`standard` | `agile` | `strict` | `custom`).
    #[serde(default = "default_protocol_preset")]
    pub protocol_preset: String,
    #[serde(default)]
    pub protocol: Option<ProtocolDraft>,
    /// Si `None`, applique les règles de sécurité par défaut ; si `Some(vec)`, utilise cette liste.
    #[serde(default)]
    pub rules: Option<Vec<RuleDef>>,
    #[serde(default)]
    pub vaults: Vec<VaultDef>,
    #[serde(default)]
    pub repos: Vec<RepoDef>,
    #[serde(default)]
    pub categories: Vec<ResourceCategory>,
    #[serde(default)]
    pub resources: Vec<ResourceDef>,
    #[serde(default)]
    pub inference: InferenceDraft,
    /// Fichiers YAML bruts importés depuis l'UI (glisser-déposer / sélecteur / collage, `trimtab-I-0008`).
    /// Chaque fichier est validé (liste blanche + zéro-secret D010 + parseur canonique) avant écriture.
    #[serde(default)]
    pub raw_yaml_files: BTreeMap<String, String>,
}

/// Résumé d'un fichier YAML importé (validation + diff par rapport au pack actif).
#[derive(Debug, Clone, Serialize)]
pub struct YamlImportFileDiff {
    pub file_name: String,
    /// `"added"` | `"modified"` | `"unchanged"`
    pub status: &'static str,
    pub lines_before: usize,
    pub lines_after: usize,
    pub lines_added: usize,
    pub lines_removed: usize,
}

/// Résultat d'analyse et de prévisualisation d'un import YAML (`POST /v1/admin/projects/parse-yaml`).
#[derive(Debug, Clone, Serialize)]
pub struct YamlImportPreview {
    pub valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub accepted_files: BTreeMap<String, String>,
    pub diffs: Vec<YamlImportFileDiff>,
    pub parsed: serde_json::Value,
}

/// Détecte un secret en clair dans un fichier YAML de pack tout en autorisant les références
/// légitimes par nom de variable d'environnement (`*_env`, D010).
pub fn detect_inline_yaml_secret(content: &str) -> Option<&'static str> {
    if content.contains("-----BEGIN ") && content.contains("PRIVATE KEY-----") {
        return Some("clé privée PEM détectée (utilisez une référence *_FILE / *_env, D010)");
    }

    const TOKEN_PREFIXES: &[&str] = &[
        "ghp_",
        "github_pat_",
        "glpat-",
        "sk-proj-",
        "sk-ant-",
        "sk-live-",
        "sk-test-",
        "sk-or-",
        "AKIA",
        "hvs.",
        "xoxb-",
        "xoxp-",
        "AIza",
        "Bearer eyJ",
    ];
    const BARE_SECRET_KEYS: &[&str] = &[
        "api_key",
        "token",
        "secret",
        "password",
        "passwd",
        "private_key",
        "webhook_secret",
        "client_secret",
        "access_token",
        "auth_token",
    ];

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if TOKEN_PREFIXES.iter().any(|p| trimmed.contains(p)) {
            return Some(
                "jeton fournisseur en clair détecté (utilisez une variable *_env / *_FILE, D010)",
            );
        }
        if has_embedded_url_credentials(trimmed) {
            return Some(
                "identifiant intégré dans une URL détecté (retirez user:pass@ de l'URL, D010)",
            );
        }
        if let Some((raw_key, raw_val)) = trimmed.split_once(':') {
            let key = raw_key
                .trim()
                .trim_start_matches('-')
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_ascii_lowercase();
            if key.ends_with("_env") || key.ends_with("_file") {
                continue;
            }
            if BARE_SECRET_KEYS.iter().any(|k| *k == key) {
                let val = raw_val
                    .split('#')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'');
                if !val.is_empty() && !matches!(val, "null" | "~" | "false" | "true") {
                    return Some(
                        "clé secrète en clair détectée (utilisez *_env au lieu d'une valeur brute, D010)",
                    );
                }
            }
        }
    }
    None
}

fn has_embedded_url_credentials(line: &str) -> bool {
    let mut rest = line;
    while let Some(scheme_pos) = rest.find("://") {
        let before = rest.get(..scheme_pos).unwrap_or("");
        let scheme = before
            .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '+' && c != '-' && c != '.')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let after = rest.get(scheme_pos.saturating_add(3)..).unwrap_or("");
        let authority = after
            .split(['/', '?', '#', ' ', '"', '\'', '\t'])
            .next()
            .unwrap_or("");
        if let Some((userinfo, host)) = authority.split_once('@') {
            if !host.is_empty() {
                let clean_user = userinfo.trim();
                if matches!(scheme.as_str(), "http" | "https")
                    && !clean_user.is_empty()
                    && !clean_user.starts_with("${")
                {
                    return true;
                }
                if let Some((_, pass)) = userinfo.split_once(':') {
                    let clean_pass = pass.trim();
                    if !clean_pass.is_empty() && !clean_pass.starts_with("${") {
                        return true;
                    }
                }
            }
        }
        rest = after;
    }
    false
}

/// Analyse, valide (liste blanche + zéro-secret D010 + parseurs canoniques) et prépare le diff
/// d'un ou plusieurs fichiers `.yaml` importés depuis l'UI Projets & Setup (`trimtab-I-0008`).
pub fn parse_and_validate_yaml_import(
    files: &BTreeMap<String, String>,
    existing_pack: Option<&LoadedPack>,
    target_pack_dir: &Path,
) -> YamlImportPreview {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut accepted_files = BTreeMap::new();
    let mut diffs = Vec::new();
    let mut parsed_map = serde_json::Map::new();

    if files.is_empty() {
        errors.push("aucun fichier YAML fourni".to_string());
    }

    for (raw_name, content) in files {
        let file_name = Path::new(raw_name)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(raw_name.as_str())
            .trim();
        if !is_allowed_pack_file(file_name) {
            errors.push(format!(
                "fichier '{raw_name}' non autorisé dans un pack Trimtab (autorisés : {})",
                crate::pack::ALLOWED_PACK_FILES.join(", ")
            ));
            continue;
        }
        if content.len() > 1024 * 1024 {
            errors.push(format!("fichier '{file_name}' trop volumineux (> 1 Mo)"));
            continue;
        }
        if let Some(reason) = detect_inline_yaml_secret(content) {
            errors.push(format!("{file_name} : {reason}"));
            continue;
        }

        let parse_res: Result<(), String> = match file_name {
            "pack.yaml" => serde_saphyr::from_str::<PackManifest>(content)
                .map_err(|e| format!("pack.yaml invalide : {e}"))
                .and_then(|manifest| {
                    if manifest.version != 1 {
                        return Err(format!(
                            "pack.yaml : version {} non supportée (attendu : 1)",
                            manifest.version
                        ));
                    }
                    let mut seen_ids = std::collections::BTreeSet::new();
                    for v in &manifest.vaults {
                        let resolved = super::resolve_vault_def(target_pack_dir, v)
                            .map_err(|e| format!("pack.yaml : {e}"))?;
                        if !seen_ids.insert(resolved.id.clone()) {
                            return Err(format!(
                                "pack.yaml : identifiant de vault dupliqué '{}'",
                                resolved.id
                            ));
                        }
                    }
                    if let Ok(v) = serde_json::to_value(&manifest) {
                        parsed_map.insert("manifest".to_string(), v);
                    }
                    Ok(())
                }),
            "protocols.yaml" => ProtocolSpec::parse_str(content, Path::new("protocols.yaml"))
                .map_err(|e| e.to_string())
                .map(|proto| {
                    let profiles: serde_json::Map<String, serde_json::Value> = proto
                        .profiles_matrix()
                        .into_iter()
                        .map(|(k, req)| (k, serde_json::json!({ "required_gates": req })))
                        .collect();
                    let gates: Vec<&GateDef> = proto.gates.values().collect();
                    parsed_map.insert(
                        "protocol".to_string(),
                        serde_json::json!({
                            "id": proto.id,
                            "states": proto.states,
                            "profiles": profiles,
                            "gates": gates
                        }),
                    );
                }),
            "rules.yaml" => RulesSpec::parse_str(content, Path::new("rules.yaml"))
                .map_err(|e| e.to_string())
                .map(|spec| {
                    if let Ok(v) = serde_json::to_value(&spec.rules) {
                        parsed_map.insert("rules".to_string(), v);
                    }
                }),
            "repos.yaml" => ReposSpec::parse_str(content, Path::new("repos.yaml"))
                .map_err(|e| e.to_string())
                .map(|spec| {
                    if let Ok(v) = serde_json::to_value(&spec.repositories) {
                        parsed_map.insert("repos".to_string(), v);
                    }
                }),
            "resources.yaml" => ResourcesSpec::parse_str(content, Path::new("resources.yaml"))
                .map_err(|e| e.to_string())
                .map(|spec| {
                    if let Ok(v) = serde_json::to_value(&spec) {
                        parsed_map.insert("resources".to_string(), v);
                    }
                }),
            "inference.yaml" => InferenceSpec::parse_str(content, Path::new("inference.yaml"))
                .map_err(|e| e.to_string())
                .map(|spec| {
                    if let Ok(v) = serde_json::to_value(&spec) {
                        parsed_map.insert("inference".to_string(), v);
                    }
                }),
            "design.yaml" => {
                DesignSpec::parse_str(target_pack_dir, content, Path::new("design.yaml"))
                    .map_err(|e| e.to_string())
                    .map(|spec| {
                        parsed_map.insert(
                            "design".to_string(),
                            serde_json::json!({
                                "enabled": spec.enabled,
                                "read_only": spec.read_only
                            }),
                        );
                    })
            }
            "exec.yaml" => ExecSpec::parse_str(content, Path::new("exec.yaml"))
                .map_err(|e| e.to_string())
                .map(|spec| {
                    parsed_map.insert(
                        "exec".to_string(),
                        serde_json::json!({
                            "enabled": spec.enabled,
                            "targets_count": spec.targets.len()
                        }),
                    );
                }),
            _ => Err(format!("fichier non supporté : {file_name}")),
        };

        match parse_res {
            Ok(()) => {
                let prev = existing_pack
                    .and_then(|p| std::fs::read_to_string(p.source_dir.join(file_name)).ok());
                diffs.push(compute_yaml_diff(file_name, prev.as_deref(), content));
                accepted_files.insert(file_name.to_string(), content.clone());
            }
            Err(err) => errors.push(err),
        }
    }

    if let Some(pack) = existing_pack {
        if !pack.source.is_editable() {
            warnings.push(format!(
                "le projet '{}' est monté en lecture seule (/config/packs:ro) : activez d'abord l'overlay éditable avant d'enregistrer",
                pack.project_id
            ));
        }
    }

    YamlImportPreview {
        valid: errors.is_empty(),
        errors,
        warnings,
        accepted_files,
        diffs,
        parsed: serde_json::Value::Object(parsed_map),
    }
}

fn compute_yaml_diff(file_name: &str, before: Option<&str>, after: &str) -> YamlImportFileDiff {
    let after_lines: Vec<&str> = after.lines().collect();
    let Some(prev) = before else {
        return YamlImportFileDiff {
            file_name: file_name.to_string(),
            status: "added",
            lines_before: 0,
            lines_after: after_lines.len(),
            lines_added: after_lines.len(),
            lines_removed: 0,
        };
    };
    if prev == after {
        return YamlImportFileDiff {
            file_name: file_name.to_string(),
            status: "unchanged",
            lines_before: prev.lines().count(),
            lines_after: after_lines.len(),
            lines_added: 0,
            lines_removed: 0,
        };
    }
    let before_lines: Vec<&str> = prev.lines().collect();
    let before_set: std::collections::BTreeSet<&str> = before_lines.iter().copied().collect();
    let after_set: std::collections::BTreeSet<&str> = after_lines.iter().copied().collect();
    let lines_added = after_lines
        .iter()
        .filter(|l| !before_set.contains(*l))
        .count();
    let lines_removed = before_lines
        .iter()
        .filter(|l| !after_set.contains(*l))
        .count();
    YamlImportFileDiff {
        file_name: file_name.to_string(),
        status: "modified",
        lines_before: before_lines.len(),
        lines_after: after_lines.len(),
        lines_added,
        lines_removed,
    }
}

fn default_protocol_preset() -> String {
    "standard".to_string()
}

/// Résultat d'une validation live (sans écriture disque).
#[derive(Debug, Clone, Serialize)]
pub struct PackValidationReport {
    pub valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub preview_files: BTreeMap<String, String>,
}

/// Fichiers YAML rendus et validés prêts à écrire sur disque.
#[derive(Debug, Clone)]
pub struct RenderedPackFiles {
    pub project_id: String,
    pub files: BTreeMap<String, String>,
    pub warnings: Vec<String>,
}

/// Valide un `ProjectPackDraft` et produit l'ensemble des fichiers YAML correspondants.
pub fn validate_and_render_draft(
    draft: &ProjectPackDraft,
    target_pack_dir: &Path,
) -> (Option<RenderedPackFiles>, PackValidationReport) {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut files = BTreeMap::new();

    let project_id = draft.project_id.trim();
    if project_id.is_empty()
        || !project_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        errors.push(format!(
            "project_id invalide '{}' : utilisez uniquement lettres, chiffres, '-' et '_'",
            draft.project_id
        ));
    }

    let name = draft.name.trim();
    if name.is_empty() {
        errors.push("le nom du projet ne peut pas être vide".to_string());
    }

    // 1. Validation des vaults (locaux confinés anti-path-traversal OU Git natifs D010/D012)
    let mut seen_vault_ids = std::collections::BTreeSet::new();
    for v in &draft.vaults {
        match super::resolve_vault_def(target_pack_dir, v) {
            Ok(resolved) => {
                if !seen_vault_ids.insert(resolved.id.clone()) {
                    errors.push(format!("identifiant de vault dupliqué : '{}'", resolved.id));
                    continue;
                }
                if !resolved.is_git() && !resolved.path.is_dir() {
                    warnings.push(format!(
                        "vault '{}' : le dossier '{}' n'existe pas encore dans le conteneur (pensez à monter TRIMTAB_VAULT_DIR ou à utiliser un vault Git natif via git_url)",
                        resolved.id,
                        resolved.path.display()
                    ));
                }
            }
            Err(err) => errors.push(format!("vault '{}' : {err}", v.id.trim())),
        }
    }

    // 2. pack.yaml
    let mut pack_files_obj = serde_json::json!({
        "protocols": "protocols.yaml",
        "rules": "rules.yaml",
        "inference": "inference.yaml",
        "repos": "repos.yaml",
        "resources": "resources.yaml"
    });
    if let Some(map) = pack_files_obj.as_object_mut() {
        if draft.raw_yaml_files.contains_key("design.yaml") {
            map.insert("design".to_string(), serde_json::json!("design.yaml"));
        }
        if draft.raw_yaml_files.contains_key("exec.yaml") {
            map.insert("exec".to_string(), serde_json::json!("exec.yaml"));
        }
    }
    let pack_yaml_obj = serde_json::json!({
        "version": 1,
        "id": format!("{project_id}-v1"),
        "project_id": project_id,
        "name": name,
        "description": draft.description.trim(),
        "vaults": draft.vaults,
        "files": pack_files_obj
    });
    match serde_saphyr::to_string(&pack_yaml_obj) {
        Ok(s) => {
            files.insert("pack.yaml".to_string(), s);
        }
        Err(e) => errors.push(format!("erreur sérialisation pack.yaml : {e}")),
    }

    // 3. protocols.yaml
    let protocols_yaml = if let Some(ref custom) = draft.protocol {
        let raw = serde_json::json!({
            "version": 1,
            "protocol": {
                "id": if custom.id.trim().is_empty() { format!("{project_id}-v1") } else { custom.id.trim().to_string() },
                "states": custom.states,
                "profiles": custom.profiles,
            },
            "gates": custom.gates
        });
        match serde_saphyr::to_string(&raw) {
            Ok(s) => s,
            Err(e) => {
                errors.push(format!("erreur sérialisation protocols.yaml : {e}"));
                String::new()
            }
        }
    } else {
        match draft.protocol_preset.trim().to_ascii_lowercase().as_str() {
            "agile" | "leger" => PRESET_PROTO_AGILE.to_string(),
            "strict" | "critique" => PRESET_PROTO_STRICT.to_string(),
            _ => PRESET_PROTO_STANDARD.to_string(),
        }
    };
    if !protocols_yaml.is_empty() {
        if let Err(e) = ProtocolSpec::parse_str(&protocols_yaml, Path::new("protocols.yaml")) {
            errors.push(e.to_string());
        } else {
            files.insert("protocols.yaml".to_string(), protocols_yaml);
        }
    }

    // 4. rules.yaml
    let rules_yaml = match &draft.rules {
        Some(rules_list) => {
            let raw = serde_json::json!({
                "version": 1,
                "rules": rules_list
            });
            match serde_saphyr::to_string(&raw) {
                Ok(s) => s,
                Err(e) => {
                    errors.push(format!("erreur sérialisation rules.yaml : {e}"));
                    String::new()
                }
            }
        }
        None => PRESET_RULES_DEFAULT.to_string(),
    };
    if !rules_yaml.is_empty() {
        if let Err(e) = RulesSpec::parse_str(&rules_yaml, Path::new("rules.yaml")) {
            errors.push(e.to_string());
        } else {
            files.insert("rules.yaml".to_string(), rules_yaml);
        }
    }

    // 5. repos.yaml
    let repos_raw = serde_json::json!({
        "version": 1,
        "repositories": draft.repos
    });
    match serde_saphyr::to_string(&repos_raw) {
        Ok(s) => {
            if let Err(e) = ReposSpec::parse_str(&s, Path::new("repos.yaml")) {
                errors.push(e.to_string());
            } else {
                files.insert("repos.yaml".to_string(), s);
            }
        }
        Err(e) => errors.push(format!("erreur sérialisation repos.yaml : {e}")),
    }

    // 6. resources.yaml
    let res_spec = ResourcesSpec {
        categories: draft.categories.clone(),
        resources: draft.resources.clone(),
    };
    match res_spec.to_yaml_string() {
        Ok(s) => {
            if let Err(e) = ResourcesSpec::parse_str(&s, Path::new("resources.yaml")) {
                errors.push(e.to_string());
            } else {
                files.insert("resources.yaml".to_string(), s);
            }
        }
        Err(e) => errors.push(e.to_string()),
    }

    // 7. inference.yaml
    let mut docs_profile = draft.inference.docs_embeddings.clone();
    if draft.inference.docs_embeddings_inherit {
        docs_profile = RawModelProfile {
            inherit: Some("code_embeddings".to_string()),
            ..RawModelProfile::default()
        };
    }
    let inf_raw = serde_json::json!({
        "version": 1,
        "inference": {
            "code_embeddings": draft.inference.code_embeddings,
            "docs_embeddings": docs_profile,
            "code_summarizer": draft.inference.code_summarizer,
            "advisor": draft.inference.advisor,
        }
    });
    match serde_saphyr::to_string(&inf_raw) {
        Ok(s) => {
            if let Err(e) = InferenceSpec::parse_str(&s, Path::new("inference.yaml")) {
                errors.push(e.to_string());
            } else {
                files.insert("inference.yaml".to_string(), s);
            }
        }
        Err(e) => errors.push(format!("erreur sérialisation inference.yaml : {e}")),
    }

    // 8. Surcharges YAML brutes importées (glisser-déposer / sélecteur / collage, `trimtab-I-0008`).
    if !draft.raw_yaml_files.is_empty() {
        let preview = parse_and_validate_yaml_import(&draft.raw_yaml_files, None, target_pack_dir);
        errors.extend(preview.errors);
        warnings.extend(preview.warnings);
        for (fname, content) in preview.accepted_files {
            // Pour `pack.yaml`, on conserve le `project_id` et `files` générés si l'utilisateur
            // n'a importé que des fichiers secondaires ; si `pack.yaml` brut est fourni, il prime.
            files.insert(fname, content);
        }
    }

    // 9. Contrôle zéro-secret D010 sur l'ensemble des fichiers YAML rendus (y compris saisies wizard).
    for (fname, content) in &files {
        if let Some(reason) = detect_inline_yaml_secret(content) {
            errors.push(format!("{fname} : {reason}"));
        }
    }

    let valid = errors.is_empty();
    let rendered = if valid {
        Some(RenderedPackFiles {
            project_id: project_id.to_string(),
            files: files.clone(),
            warnings: warnings.clone(),
        })
    } else {
        None
    };

    (
        rendered,
        PackValidationReport {
            valid,
            errors,
            warnings,
            preview_files: files,
        },
    )
}

/// Écrit atomiquement un pack validé dans `data_packs_dir/<project_id>/` puis le recharge pour contrôle.
pub fn write_project_pack_to_data_dir(
    data_packs_dir: &Path,
    draft: &ProjectPackDraft,
) -> Result<(LoadedPack, Vec<String>), PackWriteError> {
    let project_id = draft.project_id.trim();
    let target_dir = data_packs_dir.join(project_id);
    let (rendered_opt, report) = validate_and_render_draft(draft, &target_dir);
    let Some(rendered) = rendered_opt else {
        return Err(PackWriteError::Validation(report.errors.join(" ; ")));
    };

    std::fs::create_dir_all(&target_dir)?;
    for (filename, content) in &rendered.files {
        let dest = target_dir.join(filename);
        let tmp = target_dir.join(format!(".{filename}.tmp"));
        std::fs::write(&tmp, content)?;
        std::fs::rename(&tmp, &dest)?;
    }

    let was_overlay = target_dir.join(OVERLAY_MARKER_FILE).is_file();
    let mut loaded = LoadedPack::load_from_dir(&target_dir)?;
    loaded.source = if was_overlay {
        PackSource::DataOverlay
    } else {
        PackSource::DataWritable
    };
    Ok((loaded, rendered.warnings))
}

/// Ajoute ou met à jour une ressource dans le `resources.yaml` d'un pack éditable (`DataWritable`).
pub fn upsert_resource_in_writable_pack(
    pack: &LoadedPack,
    new_resource: ResourceDef,
) -> Result<PathBuf, PackWriteError> {
    if pack.source != PackSource::DataWritable {
        return Err(PackWriteError::Conflict(format!(
            "le projet '{}' provient du répertoire lecture seule (/config/packs:ro) et ne peut pas être modifié directement sur disque",
            pack.project_id
        )));
    }

    let mut updated = pack.resources.clone();
    if let Some(existing) = updated
        .resources
        .iter_mut()
        .find(|r| r.id == new_resource.id)
    {
        *existing = new_resource;
    } else {
        updated.resources.push(new_resource);
    }

    let yaml = updated.to_yaml_string()?;
    let rel = pack
        .manifest
        .files
        .resources
        .as_deref()
        .unwrap_or("resources.yaml");
    let res_path = pack.source_dir.join(rel);
    let tmp_res = pack.source_dir.join(format!(".{rel}.tmp"));
    std::fs::write(&tmp_res, &yaml)?;
    std::fs::rename(&tmp_res, &res_path)?;

    // S'assure que `files.resources` est bien déclaré dans `pack.yaml` si le pack ne l'avait pas encore.
    if pack.manifest.files.resources.is_none() {
        let mut manifest = pack.manifest.clone();
        manifest.files.resources = Some(rel.to_string());
        let manifest_yaml =
            serde_saphyr::to_string(&manifest).map_err(|source| PackError::Yaml {
                path: pack.source_dir.join("pack.yaml"),
                message: source.to_string(),
            })?;
        let pack_path = pack.source_dir.join("pack.yaml");
        let tmp_pack = pack.source_dir.join(".pack.yaml.tmp");
        std::fs::write(&tmp_pack, manifest_yaml)?;
        std::fs::rename(&tmp_pack, &pack_path)?;
    }

    Ok(res_path)
}
