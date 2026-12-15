//! Contrôle de flotte embarqué Trimtab Bridge (RFC-0002, D024, D025 — Lot M1).
//!
//! - Vérification cryptographique Ed25519 des *Policy Bundles* signés (fichier statique MDM ou
//!   enrôlement pull-only auprès d'un serveur Trimtab Bridge).
//! - Application stricte *policy-wins* via `PolicyEnforcer` sur HTTP, MCP, protocole (`create_task`,
//!   `get_task_context`), système de fichiers (`allowed_*_roots`) et licence signée.
//! - Anti-rollback monotone sur `policy_revision` et bascule *fail-closed* à expiration du bail
//!   hors ligne (`read_only` par défaut selon D025, `locked` en option).

pub mod client;

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use axum::http::Method;
use jiff::Timestamp;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use trimtab_fleet_proto::{
    ComplianceState, InstanceFleetStatus, MandatoryRule, OfflineGraceMode, PolicyBundleV1,
    ProtoError, SignedEnvelope, SignedLicenseClaim, TrustedKey, TrustedKeyRing,
    DOMAIN_POLICY_BUNDLE,
};

use crate::api::update_check::parse_semver;
use crate::domain::{JitRule, TaskContextPacket};
use crate::licensing::{license_info_from_signed_claim, LicenseInfo};
use crate::pack::RuleLevel;
use crate::storage::{Database, StorageError};

pub const ENV_POLICY_BUNDLE_FILE: &str = "TRIMTAB_POLICY_BUNDLE_FILE";
pub const ENV_BRIDGE_PUBKEY_FILE: &str = "TRIMTAB_BRIDGE_PUBKEY_FILE";
pub const ENV_BRIDGE_KEY_FILE: &str = "TRIMTAB_BRIDGE_KEY_FILE";
pub const ENV_ALLOW_INSECURE_BRIDGE_HTTP: &str = "TRIMTAB_ALLOW_INSECURE_BRIDGE_HTTP";

#[derive(Debug, Error)]
pub enum FleetError {
    #[error("erreur protocole Trimtab Bridge : {0}")]
    Proto(#[from] ProtoError),
    #[error("erreur de stockage SQLite : {0}")]
    Storage(#[from] StorageError),
    #[error("erreur d'entrée/sortie : {0}")]
    Io(#[from] std::io::Error),
    #[error("erreur réseau Trimtab Bridge : {0}")]
    Network(String),
    #[error("politique Trimtab Bridge invalide : {0}")]
    Invalid(String),
    #[error(
        "rollback de politique refusé (révision reçue {received} < révision active {current})"
    )]
    Rollback { received: u64, current: u64 },
}

/// Motif structuré d'un refus appliqué par `PolicyEnforcer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FleetDenial {
    pub code: &'static str,
    pub message: String,
}

impl FleetDenial {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetSource {
    Unmanaged,
    StaticFile,
    BridgeEnrolled,
}

impl FleetSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unmanaged => "unmanaged",
            Self::StaticFile => "static_file",
            Self::BridgeEnrolled => "bridge_enrolled",
        }
    }

    fn from_str_slug(raw: &str) -> Self {
        match raw.trim() {
            "static_file" => Self::StaticFile,
            "bridge_enrolled" => Self::BridgeEnrolled,
            _ => Self::Unmanaged,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollmentRecord {
    pub instance_id: String,
    pub fleet_id: String,
    pub bridge_url: String,
    pub bridge_keys: Vec<TrustedKey>,
    pub poll_interval_secs: u64,
    pub status: InstanceFleetStatus,
    pub enrolled_at: String,
    pub last_sync_at: Option<String>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VerifiedBundle {
    pub bundle: PolicyBundleV1,
    pub sha256: String,
    pub key_id: String,
    pub envelope: SignedEnvelope<PolicyBundleV1>,
}

#[derive(Debug, Clone)]
pub struct FleetInitSpec {
    pub source: FleetSource,
    pub enrollment: Option<EnrollmentRecord>,
    pub envelope: SignedEnvelope<PolicyBundleV1>,
    pub current_version: String,
    pub key_file: Option<PathBuf>,
}

#[derive(Debug, Clone)]
struct FleetRuntime {
    source: FleetSource,
    enrollment: Option<EnrollmentRecord>,
    active: Option<VerifiedBundle>,
    current_version: String,
    key_file: Option<PathBuf>,
}

/// Vue publique non secrète exposée sur `GET /v1/system/fleet` et `trimtab fleet status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetStatusView {
    pub managed: bool,
    pub source: FleetSource,
    pub compliance_state: ComplianceState,
    pub fleet_id: Option<String>,
    pub instance_id: Option<String>,
    pub bridge_url: Option<String>,
    pub policy_revision: Option<u64>,
    pub policy_sha256: Option<String>,
    pub key_id: Option<String>,
    pub issued_at: Option<String>,
    pub expires_at: Option<String>,
    /// Nombre de secondes restantes avant expiration du bail hors ligne (négatif si expiré).
    #[serde(default)]
    pub lease_remaining_secs: Option<i64>,
    /// Vrai lorsque l'instance est gérée, non révoquée et que son bail expire dans moins de 48 h.
    #[serde(default)]
    pub expiring_soon: bool,
    pub offline_grace_mode: Option<OfflineGraceMode>,
    pub revoked: bool,
    pub last_sync_at: Option<String>,
    pub last_error: Option<String>,
    pub restrictions: FleetRestrictionsSummary,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FleetRestrictionsSummary {
    pub deny_http_prefixes: Vec<String>,
    pub allow_http_prefixes: Vec<String>,
    pub deny_mcp_tools: Vec<String>,
    pub allow_mcp_tools: Vec<String>,
    pub mandatory_rules_count: usize,
    pub min_rigour_profile: Option<String>,
    pub lock_human_gates: bool,
    pub forbid_local_pack_edits: bool,
    pub allowed_workspace_roots: Vec<String>,
    pub allowed_vault_roots: Vec<String>,
    pub allowed_design_roots: Vec<String>,
    pub forbid_local_file_git_urls: bool,
    pub min_trimtab_version: Option<String>,
    pub require_oidc: bool,
    pub signed_license_active: bool,
}

/// Moteur de gouvernance de flotte embarqué dans chaque instance standalone Trimtab.
#[derive(Clone)]
pub struct FleetEngine {
    db: Database,
    runtime: Arc<RwLock<FleetRuntime>>,
}

impl FleetEngine {
    /// Instance non gérée (mode personnel / autonome par défaut, surcoût nul).
    pub fn unmanaged(db: Database) -> Self {
        Self {
            db,
            runtime: Arc::new(RwLock::new(FleetRuntime {
                source: FleetSource::Unmanaged,
                enrollment: None,
                active: None,
                current_version: env!("CARGO_PKG_VERSION").to_string(),
                key_file: None,
            })),
        }
    }

    /// Charge l'état flotte depuis l'environnement (mode fichier MDM signé) ou SQLite (enrôlé).
    /// Fail-closed : un fichier statique configuré mais invalide ou altéré arrête le démarrage.
    pub fn load_from_env_and_db(db: Database, db_path: &Path) -> Result<Self, FleetError> {
        let current_version = env!("CARGO_PKG_VERSION").to_string();
        let default_key_file = default_instance_key_path(db_path);
        let key_file = std::env::var(ENV_BRIDGE_KEY_FILE)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or(default_key_file);

        let bundle_env = std::env::var(ENV_POLICY_BUNDLE_FILE)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let pubkey_env = std::env::var(ENV_BRIDGE_PUBKEY_FILE)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        if let Some(bundle_path) = bundle_env {
            let pubkey_path = pubkey_env.ok_or_else(|| {
                FleetError::Invalid(format!(
                    "{ENV_POLICY_BUNDLE_FILE} exige {ENV_BRIDGE_PUBKEY_FILE}"
                ))
            })?;
            return Self::from_static_files(
                db,
                Path::new(&bundle_path),
                Path::new(&pubkey_path),
                current_version,
            );
        }

        // Sinon, recharge un enrôlement persisté en SQLite en revérifiant la signature Ed25519.
        let enrollment = load_enrollment_from_db(&db)?;
        let stored_policy = load_policy_from_db(&db)?;
        if let Some(enr) = enrollment {
            let ring = TrustedKeyRing::from_trusted_keys(&enr.bridge_keys)?;
            let active = match stored_policy {
                Some(stored) => {
                    let env: SignedEnvelope<PolicyBundleV1> =
                        serde_json::from_str(&stored.envelope_json).map_err(|e| {
                            FleetError::Invalid(format!("envelope_json SQLite invalide : {e}"))
                        })?;
                    let (bundle, sha256) = env.verify_and_decode(DOMAIN_POLICY_BUNDLE, &ring)?;
                    bundle.validate()?;
                    if let Some(ref expected_inst) = bundle.instance_id {
                        if expected_inst != &enr.instance_id {
                            return Err(FleetError::Invalid(format!(
                                "bundle lié à l'instance '{expected_inst}', attendu '{}'",
                                enr.instance_id
                            )));
                        }
                    }
                    Some(VerifiedBundle {
                        bundle,
                        sha256,
                        key_id: env.key_id.clone(),
                        envelope: env,
                    })
                }
                None => None,
            };
            return Ok(Self {
                db,
                runtime: Arc::new(RwLock::new(FleetRuntime {
                    source: FleetSource::BridgeEnrolled,
                    enrollment: Some(enr),
                    active,
                    current_version,
                    key_file: Some(key_file),
                })),
            });
        }

        Ok(Self {
            db,
            runtime: Arc::new(RwLock::new(FleetRuntime {
                source: FleetSource::Unmanaged,
                enrollment: None,
                active: None,
                current_version,
                key_file: Some(key_file),
            })),
        })
    }

    /// Charge et vérifie un bundle statique signé Ed25519 (MDM / Intune / Docker secrets).
    pub fn from_static_files(
        db: Database,
        bundle_path: &Path,
        pubkey_path: &Path,
        current_version: String,
    ) -> Result<Self, FleetError> {
        let keyring = load_trusted_keyring_file(pubkey_path)?;
        let raw_bundle = std::fs::read_to_string(bundle_path)?;
        let envelope: SignedEnvelope<PolicyBundleV1> = serde_json::from_str(&raw_bundle)
            .map_err(|e| FleetError::Invalid(format!("bundle JSON invalide : {e}")))?;
        Self::from_verified_envelope(
            db,
            FleetInitSpec {
                source: FleetSource::StaticFile,
                enrollment: None,
                envelope,
                current_version,
                key_file: None,
            },
            &keyring,
        )
    }

    /// Construit un `FleetEngine` à partir d'une enveloppe signée et d'un trousseau vérifié
    /// (utilisé par le mode MDM, l'enrôlement et les tests).
    pub fn from_verified_envelope(
        db: Database,
        spec: FleetInitSpec,
        keyring: &TrustedKeyRing,
    ) -> Result<Self, FleetError> {
        let FleetInitSpec {
            source,
            enrollment,
            envelope,
            current_version,
            key_file,
        } = spec;
        let (bundle, sha256) = envelope.verify_and_decode(DOMAIN_POLICY_BUNDLE, keyring)?;
        bundle.validate()?;
        if let Some(ref enr) = enrollment {
            if let Some(ref bound_id) = bundle.instance_id {
                if bound_id != &enr.instance_id {
                    return Err(FleetError::Invalid(format!(
                        "policy_bundle destiné à '{bound_id}', instance locale '{}'",
                        enr.instance_id
                    )));
                }
            }
        }
        // Contrôle anti-rollback par rapport à la dernière révision persistée sur cette flotte.
        if let Some(existing) = load_policy_from_db(&db)? {
            if existing.fleet_id == bundle.fleet_id
                && bundle.policy_revision < existing.policy_revision
            {
                return Err(FleetError::Rollback {
                    received: bundle.policy_revision,
                    current: existing.policy_revision,
                });
            }
        }
        let verified = VerifiedBundle {
            bundle,
            sha256,
            key_id: envelope.key_id.clone(),
            envelope,
        };
        if let Some(ref enr) = enrollment {
            save_enrollment_to_db(&db, enr)?;
        }
        save_policy_to_db(&db, source, &verified)?;
        Ok(Self {
            db,
            runtime: Arc::new(RwLock::new(FleetRuntime {
                source,
                enrollment,
                active: Some(verified),
                current_version,
                key_file,
            })),
        })
    }

    /// Remplace à chaud le bundle actif après vérification Ed25519 et contrôle anti-rollback.
    pub fn apply_signed_bundle(
        &self,
        envelope: SignedEnvelope<PolicyBundleV1>,
        keyring: &TrustedKeyRing,
    ) -> Result<FleetStatusView, FleetError> {
        let (bundle, sha256) = envelope.verify_and_decode(DOMAIN_POLICY_BUNDLE, keyring)?;
        bundle.validate()?;
        let mut guard = self.runtime.write().map_err(|_| {
            FleetError::Invalid("verrou interne FleetEngine empoisonné".to_string())
        })?;
        if let Some(ref enr) = guard.enrollment {
            if let Some(ref bound_id) = bundle.instance_id {
                if bound_id != &enr.instance_id {
                    return Err(FleetError::Invalid(format!(
                        "policy_bundle destiné à '{bound_id}', instance locale '{}'",
                        enr.instance_id
                    )));
                }
            }
        }
        if let Some(ref active) = guard.active {
            if active.bundle.fleet_id == bundle.fleet_id
                && bundle.policy_revision < active.bundle.policy_revision
            {
                return Err(FleetError::Rollback {
                    received: bundle.policy_revision,
                    current: active.bundle.policy_revision,
                });
            }
        }
        let verified = VerifiedBundle {
            bundle,
            sha256,
            key_id: envelope.key_id.clone(),
            envelope,
        };
        let source = if guard.source == FleetSource::Unmanaged {
            FleetSource::BridgeEnrolled
        } else {
            guard.source
        };
        save_policy_to_db(&self.db, source, &verified)?;
        guard.source = source;
        guard.active = Some(verified);
        Ok(build_status_view(&guard, Timestamp::now()))
    }

    /// Marque l'instance comme révoquée (persistant en SQLite, effet immédiat).
    pub fn mark_revoked(&self, reason: Option<&str>) -> Result<(), FleetError> {
        let mut guard = self.runtime.write().map_err(|_| {
            FleetError::Invalid("verrou interne FleetEngine empoisonné".to_string())
        })?;
        if let Some(ref mut enr) = guard.enrollment {
            enr.status = InstanceFleetStatus::Revoked;
            enr.last_error = reason.map(ToString::to_string);
            save_enrollment_to_db(&self.db, enr)?;
        }
        let source = guard.source;
        if let Some(ref mut active) = guard.active {
            active.bundle.revoked = true;
            save_policy_to_db(&self.db, source, active)?;
        }
        Ok(())
    }

    pub fn is_managed(&self) -> bool {
        self.runtime
            .read()
            .map(|g| g.source != FleetSource::Unmanaged)
            .unwrap_or(false)
    }

    pub fn status(&self) -> FleetStatusView {
        self.status_at(Timestamp::now())
    }

    pub fn status_at(&self, now: Timestamp) -> FleetStatusView {
        match self.runtime.read() {
            Ok(g) => build_status_view(&g, now),
            Err(_) => FleetStatusView {
                managed: false,
                source: FleetSource::Unmanaged,
                compliance_state: ComplianceState::Unmanaged,
                fleet_id: None,
                instance_id: None,
                bridge_url: None,
                policy_revision: None,
                policy_sha256: None,
                key_id: None,
                issued_at: None,
                expires_at: None,
                lease_remaining_secs: None,
                expiring_soon: false,
                offline_grace_mode: None,
                revoked: false,
                last_sync_at: None,
                last_error: Some("verrou FleetEngine indisponible".to_string()),
                restrictions: FleetRestrictionsSummary::default(),
            },
        }
    }

    /// Retourne la licence signée Ed25519 si le Policy Bundle actif en porte une.
    pub fn signed_license_info(&self) -> Option<LicenseInfo> {
        let guard = self.runtime.read().ok()?;
        let active = guard.active.as_ref()?;
        let claim: &SignedLicenseClaim = active.bundle.license.as_ref()?;
        license_info_from_signed_claim(claim).ok()
    }

    pub fn require_oidc(&self) -> bool {
        self.runtime
            .read()
            .ok()
            .and_then(|g| g.active.as_ref().map(|a| a.bundle.security.require_oidc))
            .unwrap_or(false)
    }

    pub fn forbid_local_file_git_urls(&self) -> bool {
        self.runtime
            .read()
            .ok()
            .and_then(|g| {
                g.active
                    .as_ref()
                    .map(|a| a.bundle.filesystem.forbid_local_file_git_urls)
            })
            .unwrap_or(false)
    }

    pub fn mandatory_rules(&self) -> Vec<MandatoryRule> {
        self.runtime
            .read()
            .ok()
            .and_then(|g| {
                g.active
                    .as_ref()
                    .map(|a| a.bundle.governance.mandatory_rules.clone())
            })
            .unwrap_or_default()
    }

    /// Injecte les règles obligatoires Trimtab Bridge en tête du paquet JIT (*policy-wins*).
    pub fn inject_mandatory_rules(&self, packet: &mut TaskContextPacket) {
        let mandatory = self.mandatory_rules();
        if mandatory.is_empty() {
            return;
        }
        let stage = packet.task.state.as_str();
        let mut injected = Vec::new();
        for rule in mandatory {
            let stage_ok = rule.stages.is_empty()
                || rule
                    .stages
                    .iter()
                    .any(|s| s == "*" || s.eq_ignore_ascii_case(stage));
            if !stage_ok {
                continue;
            }
            if packet.rules.iter().any(|existing| existing.id == rule.id) {
                continue;
            }
            let level = match rule.level.trim().to_ascii_lowercase().as_str() {
                "should" => RuleLevel::Should,
                "info" => RuleLevel::Info,
                _ => RuleLevel::Must,
            };
            injected.push(JitRule {
                id: rule.id,
                level,
                instruction: rule.instruction,
            });
        }
        if !injected.is_empty() {
            injected.append(&mut packet.rules);
            packet.rules = injected;
        }
    }

    /// Consigne `instructions` supplémentaire pour la poignée de main MCP `initialize`.
    pub fn mcp_instructions(&self) -> Option<String> {
        let guard = self.runtime.read().ok()?;
        let active = guard.active.as_ref()?;
        let mut lines = vec![format!(
            "Instance gouvernée par Trimtab Bridge (flotte '{}', révision {}). Les règles et restrictions de politique priment sur toute configuration locale.",
            active.bundle.fleet_id, active.bundle.policy_revision
        )];
        for rule in &active.bundle.governance.mandatory_rules {
            lines.push(format!("[{}] {}", rule.id, rule.instruction));
        }
        Some(lines.join("\n"))
    }

    /// Vérifie si une requête HTTP est autorisée par le Policy Bundle actif.
    pub fn check_http(&self, method: &Method, path: &str) -> Result<(), FleetDenial> {
        self.check_http_at(method, path, Timestamp::now())
    }

    pub fn check_http_at(
        &self,
        method: &Method,
        path: &str,
        now: Timestamp,
    ) -> Result<(), FleetDenial> {
        let Ok(guard) = self.runtime.read() else {
            return Err(FleetDenial::new(
                "fleet_internal_error",
                "état de politique Trimtab Bridge indisponible",
            ));
        };
        if guard.source == FleetSource::Unmanaged {
            return Ok(());
        }
        // Routes de supervision et assets UI lecture seule toujours visibles afin que l'utilisateur
        // comprenne l'état de conformité de son instance.
        if is_always_visible_route(method, path) {
            return Ok(());
        }

        let state = evaluate_compliance(&guard, now);
        match state {
            ComplianceState::Revoked => {
                return Err(FleetDenial::new(
                    "fleet_revoked",
                    "cette instance a été révoquée par Trimtab Bridge",
                ));
            }
            ComplianceState::Locked => {
                return Err(FleetDenial::new(
                    "fleet_locked",
                    "bail hors ligne Trimtab Bridge expiré (mode locked) : reconnectez l'instance pour renouveler la politique",
                ));
            }
            ComplianceState::GraceReadOnly if !is_read_method(method) && path != "/mcp" => {
                return Err(FleetDenial::new(
                    "fleet_grace_read_only",
                    "bail hors ligne Trimtab Bridge expiré : instance basculée en lecture seule jusqu'au renouvellement",
                ));
            }
            ComplianceState::VersionOutdated if !is_read_method(method) && path != "/mcp" => {
                return Err(FleetDenial::new(
                    "fleet_version_outdated",
                    "version Trimtab inférieure au minimum imposé par Trimtab Bridge : mettez à jour Trimtab",
                ));
            }
            _ => {}
        }

        let Some(ref active) = guard.active else {
            return Err(FleetDenial::new(
                "fleet_policy_missing",
                "aucune politique signée active sur cette instance enrôlée",
            ));
        };

        if active.bundle.governance.forbid_local_pack_edits
            && !is_read_method(method)
            && is_local_pack_mutation_path(path)
        {
            return Err(FleetDenial::new(
                "policy_denied",
                "l'édition locale des packs est interdite par la politique Trimtab Bridge",
            ));
        }

        if !active.bundle.is_http_path_allowed(path) {
            return Err(FleetDenial::new(
                "policy_denied",
                format!("endpoint '{path}' interdit par la politique Trimtab Bridge"),
            ));
        }

        Ok(())
    }

    /// Vérifie si un outil MCP est autorisé à l'appel (`tools/call`).
    pub fn check_mcp_tool(&self, tool_name: &str, is_read_only: bool) -> Result<(), FleetDenial> {
        self.check_mcp_tool_at(tool_name, is_read_only, Timestamp::now())
    }

    pub fn check_mcp_tool_at(
        &self,
        tool_name: &str,
        is_read_only: bool,
        now: Timestamp,
    ) -> Result<(), FleetDenial> {
        let Ok(guard) = self.runtime.read() else {
            return Err(FleetDenial::new(
                "fleet_internal_error",
                "état de politique Trimtab Bridge indisponible",
            ));
        };
        if guard.source == FleetSource::Unmanaged {
            return Ok(());
        }
        let state = evaluate_compliance(&guard, now);
        match state {
            ComplianceState::Revoked => {
                return Err(FleetDenial::new(
                    "fleet_revoked",
                    "cette instance a été révoquée par Trimtab Bridge",
                ));
            }
            ComplianceState::Locked => {
                return Err(FleetDenial::new(
                    "fleet_locked",
                    "bail hors ligne Trimtab Bridge expiré (mode locked)",
                ));
            }
            ComplianceState::GraceReadOnly if !is_read_only => {
                return Err(FleetDenial::new(
                    "fleet_grace_read_only",
                    format!(
                        "bail hors ligne expiré (lecture seule) : l'outil d'écriture '{tool_name}' est bloqué"
                    ),
                ));
            }
            ComplianceState::VersionOutdated if !is_read_only => {
                return Err(FleetDenial::new(
                    "fleet_version_outdated",
                    format!(
                        "version Trimtab obsolète selon Trimtab Bridge : l'outil d'écriture '{tool_name}' est bloqué"
                    ),
                ));
            }
            _ => {}
        }

        let Some(ref active) = guard.active else {
            return Err(FleetDenial::new(
                "fleet_policy_missing",
                "aucune politique signée active sur cette instance enrôlée",
            ));
        };
        if !active.bundle.is_mcp_tool_allowed(tool_name) {
            return Err(FleetDenial::new(
                "policy_denied",
                format!("outil MCP '{tool_name}' interdit par la politique Trimtab Bridge"),
            ));
        }
        Ok(())
    }

    /// Filtre le catalogue JSON de `tools/list` pour masquer les outils interdits par Bridge.
    pub fn filter_mcp_catalog(&self, catalog: serde_json::Value) -> serde_json::Value {
        let Ok(guard) = self.runtime.read() else {
            return catalog;
        };
        if guard.source == FleetSource::Unmanaged {
            return catalog;
        }
        let Some(ref active) = guard.active else {
            return serde_json::Value::Array(Vec::new());
        };
        let state = evaluate_compliance(&guard, Timestamp::now());
        if matches!(state, ComplianceState::Revoked | ComplianceState::Locked) {
            return serde_json::Value::Array(Vec::new());
        }
        let Some(arr) = catalog.as_array() else {
            return catalog;
        };
        let filtered: Vec<serde_json::Value> = arr
            .iter()
            .filter(|tool| {
                let name = tool
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if !active.bundle.is_mcp_tool_allowed(name) {
                    return false;
                }
                if matches!(
                    state,
                    ComplianceState::GraceReadOnly | ComplianceState::VersionOutdated
                ) {
                    return tool
                        .get("annotations")
                        .and_then(|a| a.get("readOnlyHint"))
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                }
                true
            })
            .cloned()
            .collect();
        serde_json::Value::Array(filtered)
    }

    /// Vérifie que le profil de rigueur d'une tâche respecte `governance.min_rigour_profile`.
    pub fn check_task_profile(&self, profile_slug: &str) -> Result<(), FleetDenial> {
        let Ok(guard) = self.runtime.read() else {
            return Ok(());
        };
        let Some(ref active) = guard.active else {
            return Ok(());
        };
        if !active.bundle.is_profile_allowed(profile_slug) {
            let min = active
                .bundle
                .governance
                .min_rigour_profile
                .as_deref()
                .unwrap_or("standard");
            return Err(FleetDenial::new(
                "policy_denied",
                format!(
                    "profil '{profile_slug}' refusé par Trimtab Bridge (profil minimal imposé : '{min}')"
                ),
            ));
        }
        Ok(())
    }

    /// Vérifie qu'un chemin de travail / vault / design respecte les racines imposées par Bridge.
    pub fn check_filesystem_path(
        &self,
        kind: PathKind,
        candidate: &Path,
    ) -> Result<(), FleetDenial> {
        let Ok(guard) = self.runtime.read() else {
            return Ok(());
        };
        let Some(ref active) = guard.active else {
            return Ok(());
        };
        let roots = match kind {
            PathKind::Workspace => &active.bundle.filesystem.allowed_workspace_roots,
            PathKind::Vault => &active.bundle.filesystem.allowed_vault_roots,
            PathKind::Design => &active.bundle.filesystem.allowed_design_roots,
        };
        if roots.is_empty() {
            return Ok(());
        }
        // Résout les symlinks si le chemin existe pour empêcher toute évasion hors racine.
        let resolved = std::fs::canonicalize(candidate).unwrap_or_else(|_| candidate.to_path_buf());
        let resolved_roots: Vec<String> = roots
            .iter()
            .map(|r| {
                std::fs::canonicalize(r)
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_else(|_| r.clone())
            })
            .collect();
        if !PolicyBundleV1::is_path_allowed(&resolved, &resolved_roots) {
            return Err(FleetDenial::new(
                "policy_denied",
                format!(
                    "chemin '{}' hors des racines autorisées par Trimtab Bridge",
                    candidate.display()
                ),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    Workspace,
    Vault,
    Design,
}

fn is_read_method(method: &Method) -> bool {
    *method == Method::GET || *method == Method::HEAD || *method == Method::OPTIONS
}

fn is_always_visible_route(method: &Method, path: &str) -> bool {
    if path == "/healthz" || path == "/v1/system/fleet" {
        return true;
    }
    if is_read_method(method)
        && (path == "/"
            || path.starts_with("/assets/")
            || path.starts_with("/auth/")
            || path == "/openapi.json"
            || path == "/v1/system/licence"
            || path == "/v1/system/update-check"
            || path == "/v1/system/preferences")
    {
        return true;
    }
    false
}

fn is_local_pack_mutation_path(path: &str) -> bool {
    path == "/v1/admin/projects"
        || path == "/v1/admin/packs/reload"
        || (path.starts_with("/v1/admin/projects/")
            && (path.contains("/pack")
                || !path.contains("/inference") && !path.contains("/reindex")))
}

fn evaluate_compliance(rt: &FleetRuntime, now: Timestamp) -> ComplianceState {
    if rt.source == FleetSource::Unmanaged {
        return ComplianceState::Unmanaged;
    }
    if rt
        .enrollment
        .as_ref()
        .is_some_and(|e| e.status == InstanceFleetStatus::Revoked)
    {
        return ComplianceState::Revoked;
    }
    let Some(ref active) = rt.active else {
        return ComplianceState::Locked;
    };
    if active.bundle.revoked {
        return ComplianceState::Revoked;
    }
    if active.bundle.is_expired_at(now) {
        return match active.bundle.offline_grace_mode {
            OfflineGraceMode::ReadOnly => ComplianceState::GraceReadOnly,
            OfflineGraceMode::Locked => ComplianceState::Locked,
        };
    }
    if let Some(ref min_ver) = active.bundle.security.min_trimtab_version {
        if let (Some(cur), Some(min)) = (parse_semver(&rt.current_version), parse_semver(min_ver)) {
            if cur < min {
                return ComplianceState::VersionOutdated;
            }
        }
    }
    ComplianceState::Compliant
}

fn build_status_view(rt: &FleetRuntime, now: Timestamp) -> FleetStatusView {
    let compliance_state = evaluate_compliance(rt, now);
    let managed = rt.source != FleetSource::Unmanaged;
    let active = rt.active.as_ref();
    let enr = rt.enrollment.as_ref();

    let restrictions = active
        .map(|a| FleetRestrictionsSummary {
            deny_http_prefixes: a.bundle.endpoints.deny_http_prefixes.clone(),
            allow_http_prefixes: a.bundle.endpoints.allow_http_prefixes.clone(),
            deny_mcp_tools: a.bundle.endpoints.deny_mcp_tools.clone(),
            allow_mcp_tools: a.bundle.endpoints.allow_mcp_tools.clone(),
            mandatory_rules_count: a.bundle.governance.mandatory_rules.len(),
            min_rigour_profile: a.bundle.governance.min_rigour_profile.clone(),
            lock_human_gates: a.bundle.governance.lock_human_gates,
            forbid_local_pack_edits: a.bundle.governance.forbid_local_pack_edits,
            allowed_workspace_roots: a.bundle.filesystem.allowed_workspace_roots.clone(),
            allowed_vault_roots: a.bundle.filesystem.allowed_vault_roots.clone(),
            allowed_design_roots: a.bundle.filesystem.allowed_design_roots.clone(),
            forbid_local_file_git_urls: a.bundle.filesystem.forbid_local_file_git_urls,
            min_trimtab_version: a.bundle.security.min_trimtab_version.clone(),
            require_oidc: a.bundle.security.require_oidc,
            signed_license_active: a.bundle.license.is_some(),
        })
        .unwrap_or_default();

    const EXPIRING_SOON_WINDOW_SECS: i64 = 48 * 3600;
    let lease_remaining_secs = active.and_then(|a| {
        a.bundle
            .expires_at
            .parse::<Timestamp>()
            .ok()
            .map(|exp| exp.as_second() - now.as_second())
    });
    let expiring_soon = managed
        && compliance_state != ComplianceState::Revoked
        && lease_remaining_secs.is_some_and(|rem| rem > 0 && rem <= EXPIRING_SOON_WINDOW_SECS);

    FleetStatusView {
        managed,
        source: rt.source,
        compliance_state,
        fleet_id: active
            .map(|a| a.bundle.fleet_id.clone())
            .or_else(|| enr.map(|e| e.fleet_id.clone())),
        instance_id: enr
            .map(|e| e.instance_id.clone())
            .or_else(|| active.and_then(|a| a.bundle.instance_id.clone())),
        bridge_url: enr.map(|e| e.bridge_url.clone()),
        policy_revision: active.map(|a| a.bundle.policy_revision),
        policy_sha256: active.map(|a| a.sha256.clone()),
        key_id: active.map(|a| a.key_id.clone()),
        issued_at: active.map(|a| a.bundle.issued_at.clone()),
        expires_at: active.map(|a| a.bundle.expires_at.clone()),
        lease_remaining_secs,
        expiring_soon,
        offline_grace_mode: active.map(|a| a.bundle.offline_grace_mode),
        revoked: compliance_state == ComplianceState::Revoked,
        last_sync_at: enr.and_then(|e| e.last_sync_at.clone()),
        last_error: enr.and_then(|e| e.last_error.clone()),
        restrictions,
    }
}

/// Charge un trousseau de clés publiques Ed25519 depuis un fichier JSON (`TrustedKey`,
/// `Vec<TrustedKey>`) ou une clé Base64 brute (auquel cas le `key_id` est dérivé par empreinte).
pub fn load_trusted_keyring_file(path: &Path) -> Result<TrustedKeyRing, FleetError> {
    let raw = std::fs::read_to_string(path)?;
    parse_trusted_keyring_str(&raw)
}

pub fn parse_trusted_keyring_str(raw: &str) -> Result<TrustedKeyRing, FleetError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(FleetError::Invalid(
            "fichier de clé publique Trimtab Bridge vide".to_string(),
        ));
    }
    if let Ok(list) = serde_json::from_str::<Vec<TrustedKey>>(trimmed) {
        if list.is_empty() {
            return Err(FleetError::Invalid(
                "trousseau de clés publiques Trimtab Bridge vide".to_string(),
            ));
        }
        return Ok(TrustedKeyRing::from_trusted_keys(&list)?);
    }
    if let Ok(single) = serde_json::from_str::<TrustedKey>(trimmed) {
        return Ok(TrustedKeyRing::from_trusted_keys(&[single])?);
    }
    let vk = trimtab_fleet_proto::crypto::parse_verifying_key_b64(trimmed)?;
    let kid = trimtab_fleet_proto::crypto::key_id_from_public_bytes(&vk.to_bytes());
    let tk = TrustedKey {
        key_id: kid,
        public_key_b64: trimmed.to_string(),
    };
    Ok(TrustedKeyRing::from_trusted_keys(&[tk])?)
}

pub fn default_instance_key_path(db_path: &Path) -> PathBuf {
    db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join("fleet-instance.key")
}

struct StoredPolicyRow {
    fleet_id: String,
    policy_revision: u64,
    envelope_json: String,
}

fn load_enrollment_from_db(db: &Database) -> Result<Option<EnrollmentRecord>, FleetError> {
    db.with_conn(|conn| {
        let row = conn
            .query_row(
                "SELECT instance_id, fleet_id, bridge_url, bridge_keys_json, poll_interval_secs,
                        status, enrolled_at, last_sync_at, last_error
                 FROM fleet_enrollment
                 WHERE singleton_id = 1",
                [],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, Option<String>>(8)?,
                    ))
                },
            )
            .optional()
            .map_err(StorageError::from)?;
        Ok::<_, FleetError>(row)
    })?
    .map(
        |(
            instance_id,
            fleet_id,
            bridge_url,
            bridge_keys_json,
            poll_interval_secs,
            status_raw,
            enrolled_at,
            last_sync_at,
            last_error,
        )| {
            let bridge_keys: Vec<TrustedKey> =
                serde_json::from_str(&bridge_keys_json).map_err(|e| {
                    FleetError::Invalid(format!("bridge_keys_json invalide en SQLite : {e}"))
                })?;
            let status = if status_raw == "revoked" {
                InstanceFleetStatus::Revoked
            } else {
                InstanceFleetStatus::Active
            };
            Ok(EnrollmentRecord {
                instance_id,
                fleet_id,
                bridge_url,
                bridge_keys,
                poll_interval_secs: u64::try_from(poll_interval_secs.max(30)).unwrap_or(300),
                status,
                enrolled_at,
                last_sync_at,
                last_error,
            })
        },
    )
    .transpose()
}

fn save_enrollment_to_db(db: &Database, enr: &EnrollmentRecord) -> Result<(), FleetError> {
    let keys_json = serde_json::to_string(&enr.bridge_keys)
        .map_err(|e| FleetError::Invalid(format!("sérialisation bridge_keys : {e}")))?;
    let status_str = match enr.status {
        InstanceFleetStatus::Active => "active",
        InstanceFleetStatus::Revoked => "revoked",
    };
    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO fleet_enrollment (
                singleton_id, instance_id, fleet_id, bridge_url, bridge_keys_json,
                poll_interval_secs, status, enrolled_at, last_sync_at, last_error
             ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(singleton_id) DO UPDATE SET
                instance_id = excluded.instance_id,
                fleet_id = excluded.fleet_id,
                bridge_url = excluded.bridge_url,
                bridge_keys_json = excluded.bridge_keys_json,
                poll_interval_secs = excluded.poll_interval_secs,
                status = excluded.status,
                last_sync_at = excluded.last_sync_at,
                last_error = excluded.last_error",
            params![
                enr.instance_id,
                enr.fleet_id,
                enr.bridge_url,
                keys_json,
                i64::try_from(enr.poll_interval_secs).unwrap_or(300),
                status_str,
                enr.enrolled_at,
                enr.last_sync_at,
                enr.last_error,
            ],
        )
        .map_err(StorageError::from)?;
        Ok::<_, FleetError>(())
    })?;
    Ok(())
}

fn load_policy_from_db(db: &Database) -> Result<Option<StoredPolicyRow>, FleetError> {
    let row = db.with_conn(|conn| {
        conn.query_row(
            "SELECT fleet_id, policy_revision, envelope_json
             FROM fleet_policy_state
             WHERE singleton_id = 1",
            [],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                ))
            },
        )
        .optional()
        .map_err(StorageError::from)
    })?;
    Ok(row.map(|(fleet_id, rev, envelope_json)| StoredPolicyRow {
        fleet_id,
        policy_revision: u64::try_from(rev.max(0)).unwrap_or(0),
        envelope_json,
    }))
}

fn save_policy_to_db(
    db: &Database,
    source: FleetSource,
    verified: &VerifiedBundle,
) -> Result<(), FleetError> {
    let envelope_json = serde_json::to_string(&verified.envelope)
        .map_err(|e| FleetError::Invalid(format!("sérialisation enveloppe : {e}")))?;
    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO fleet_policy_state (
                singleton_id, source, fleet_id, policy_revision, policy_sha256,
                key_id, envelope_json, issued_at, expires_at, revoked, updated_at
             ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
             ON CONFLICT(singleton_id) DO UPDATE SET
                source = excluded.source,
                fleet_id = excluded.fleet_id,
                policy_revision = excluded.policy_revision,
                policy_sha256 = excluded.policy_sha256,
                key_id = excluded.key_id,
                envelope_json = excluded.envelope_json,
                issued_at = excluded.issued_at,
                expires_at = excluded.expires_at,
                revoked = excluded.revoked,
                updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')",
            params![
                source.as_str(),
                verified.bundle.fleet_id,
                i64::try_from(verified.bundle.policy_revision).unwrap_or(i64::MAX),
                verified.sha256,
                verified.key_id,
                envelope_json,
                verified.bundle.issued_at,
                verified.bundle.expires_at,
                i64::from(verified.bundle.revoked),
            ],
        )
        .map_err(StorageError::from)?;
        Ok::<_, FleetError>(())
    })?;
    Ok(())
}

/// Persiste une graine privée Ed25519 en mode restrictif (`0600` sous Unix).
pub fn write_private_key_file(path: &Path, seed_b64: &str) -> Result<(), FleetError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let content = format!("{}\n", seed_b64.trim());
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(content.as_bytes())?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, content)?;
    }
    Ok(())
}

/// Charge une clé privée Ed25519 locale depuis son fichier `0600`.
pub fn read_private_key_file(path: &Path) -> Result<trimtab_fleet_proto::KeyPair, FleetError> {
    let raw = std::fs::read_to_string(path)?;
    Ok(trimtab_fleet_proto::KeyPair::from_seed_b64(&raw)?)
}

/// Pour les tests uniquement : expose la source active en lecture.
pub fn parse_source_slug(raw: &str) -> FleetSource {
    FleetSource::from_str_slug(raw)
}
