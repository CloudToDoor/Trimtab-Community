//! Contrats filaires d'échange entre Trimtab standalone (Lot M1) et Trimtab Bridge (Lot M2).
//!
//! Garantie stricte (RFC-0002) : aucun champ ne transporte jamais de code source, de symbole,
//! de note Obsidian ni de secret `*_FILE`.

use serde::{Deserialize, Serialize};

use crate::crypto::{SignedEnvelope, TrustedKey};
use crate::policy::PolicyBundleV1;

/// En-têtes HTTP d'authentification des appels sortants d'une instance enrôlée vers Trimtab Bridge.
pub const HEADER_INSTANCE_ID: &str = "x-trimtab-instance-id";
pub const HEADER_TIMESTAMP: &str = "x-trimtab-timestamp";
pub const HEADER_SIGNATURE: &str = "x-trimtab-signature";

/// État global d'une instance vue par Trimtab Bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstanceFleetStatus {
    Active,
    Revoked,
}

/// État de conformité calculé localement par l'instance standalone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceState {
    Unmanaged,
    Compliant,
    GraceReadOnly,
    Locked,
    Revoked,
    VersionOutdated,
}

/// Requête `POST /v1/fleet/enroll` envoyée par `trimtab enroll` avec un jeton 1-shot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentRequest {
    pub enrollment_token: String,
    pub instance_public_key_b64: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub trimtab_version: String,
}

/// Réponse `POST /v1/fleet/enroll` renvoyée par Trimtab Bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentResponse {
    pub instance_id: String,
    pub fleet_id: String,
    pub bridge_keys: Vec<TrustedKey>,
    pub policy_bundle: SignedEnvelope<PolicyBundleV1>,
    #[serde(default = "default_poll_interval_secs")]
    pub poll_interval_secs: u64,
}

/// Requête `POST /v1/fleet/heartbeat` (métadonnées minimales uniquement — zéro code, zéro secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatRequest {
    pub instance_id: String,
    pub trimtab_version: String,
    pub policy_revision: u64,
    pub policy_sha256: String,
    pub compliance_state: ComplianceState,
    pub uptime_secs: u64,
    pub projects_count: usize,
}

/// Réponse `GET /v1/fleet/policy` et `POST /v1/fleet/heartbeat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPullResponse {
    pub status: InstanceFleetStatus,
    #[serde(default)]
    pub bridge_keys: Vec<TrustedKey>,
    #[serde(default)]
    pub policy_bundle: Option<SignedEnvelope<PolicyBundleV1>>,
    #[serde(default)]
    pub poll_interval_secs: Option<u64>,
}

const fn default_poll_interval_secs() -> u64 {
    300
}
