//! Contrat filaire et cryptographique Ed25519 partagé entre :
//! - le moteur standalone `trimtab` (Lot M1, `PolicyEnforcer`),
//! - le serveur de contrôle de flotte `Trimtab Bridge` (Lot M2, dépôt dédié, D024/D025),
//! - le compagnon poste `trimtab-sync` (Lot M3).

pub mod crypto;
pub mod policy;
pub mod wire;

use thiserror::Error;

pub use crypto::{
    sign_bridge_request, verify_bridge_request, BridgeRequestMeta, KeyPair, SignedEnvelope,
    TrustedKey, TrustedKeyRing, DOMAIN_HTTP_REQUEST, DOMAIN_POLICY_BUNDLE,
};
pub use policy::{
    path_matches_pattern, rigour_rank, tool_matches_pattern, EndpointPolicy, FilesystemPolicy,
    GovernancePolicy, MandatoryRule, OfflineGraceMode, PolicyBundleV1, SecurityPolicy,
    SignedLicenseClaim, POLICY_SCHEMA_VERSION,
};
pub use wire::{
    ComplianceState, EnrollmentRequest, EnrollmentResponse, HeartbeatRequest, InstanceFleetStatus,
    PolicyPullResponse, HEADER_INSTANCE_ID, HEADER_SIGNATURE, HEADER_TIMESTAMP,
};

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("erreur cryptographique : {0}")]
    Crypto(String),
    #[error("clé Ed25519 invalide : {0}")]
    InvalidKey(String),
    #[error("identifiant de clé inconnu dans le trousseau : '{0}'")]
    UnknownKeyId(String),
    #[error("signature Ed25519 invalide : {0}")]
    InvalidSignature(String),
    #[error("enveloppe signée invalide : {0}")]
    InvalidEnvelope(String),
    #[error("politique invalide : {0}")]
    InvalidPolicy(String),
    #[error("erreur de sérialisation : {0}")]
    Serialization(String),
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn sample_bundle() -> PolicyBundleV1 {
        PolicyBundleV1 {
            schema_version: POLICY_SCHEMA_VERSION,
            fleet_id: "cloudtodoor-consultants".to_string(),
            instance_id: Some("inst_01TEST".to_string()),
            policy_revision: 7,
            issued_at: "2026-12-15T00:00:00Z".to_string(),
            expires_at: "2026-12-22T00:00:00Z".to_string(),
            revoked: false,
            offline_grace_mode: OfflineGraceMode::ReadOnly,
            endpoints: EndpointPolicy {
                allow_http_prefixes: vec!["/v1/projects/".to_string(), "/mcp".to_string()],
                deny_http_prefixes: vec![
                    "/v1/projects/*/exec".to_string(),
                    "/v1/admin/backup/export".to_string(),
                ],
                allow_mcp_tools: vec![],
                deny_mcp_tools: vec!["exec_*".to_string(), "design_call_raw".to_string()],
            },
            governance: GovernancePolicy {
                mandatory_rules: vec![MandatoryRule {
                    id: "CORP-SEC-01".to_string(),
                    title: "Zéro secret".to_string(),
                    level: "must".to_string(),
                    instruction: "Aucun secret dans Git.".to_string(),
                    stages: vec!["*".to_string()],
                    domains: vec!["*".to_string()],
                }],
                min_rigour_profile: Some("standard".to_string()),
                lock_human_gates: true,
                forbid_local_pack_edits: true,
            },
            filesystem: FilesystemPolicy {
                allowed_workspace_roots: vec!["/work/clients".to_string()],
                allowed_vault_roots: vec!["/work/vaults".to_string()],
                allowed_design_roots: vec![],
                forbid_local_file_git_urls: true,
            },
            security: SecurityPolicy {
                min_trimtab_version: Some("1.15.0".to_string()),
                require_oidc: false,
                disable_update_check: None,
            },
            license: Some(SignedLicenseClaim {
                edition: "commercial".to_string(),
                licensee: "Acme Consulting".to_string(),
                license_id: "LIC-2026-0042".to_string(),
                expires_at: Some("2027-12-31".to_string()),
                entitlements: vec!["*".to_string()],
            }),
        }
    }

    #[test]
    fn ed25519_signed_bundle_roundtrip_and_tamper_rejection() {
        let kp = KeyPair::generate().expect("keygen");
        let kid = kp.default_key_id();
        let ring = TrustedKeyRing::from_trusted_keys(&[kp.trusted_key(&kid)]).expect("ring");

        let bundle = sample_bundle();
        bundle.validate().expect("bundle valide");

        let env = SignedEnvelope::sign(DOMAIN_POLICY_BUNDLE, &kid, &kp, &bundle).expect("sign");
        let (decoded, hash) = env
            .verify_and_decode(DOMAIN_POLICY_BUNDLE, &ring)
            .expect("verify");
        assert_eq!(decoded, bundle);
        assert_eq!(hash.len(), 64);

        // Séparation de domaine : une enveloppe Policy ne passe pas sous DOMAIN_HTTP_REQUEST.
        assert!(env.verify_and_decode(DOMAIN_HTTP_REQUEST, &ring).is_err());

        // Altération d'un octet du payload -> rejet strict.
        let mut tampered = env.clone();
        tampered.payload_b64.push('A');
        assert!(tampered
            .verify_and_decode(DOMAIN_POLICY_BUNDLE, &ring)
            .is_err());

        // Autre clé inconnue -> rejet strict.
        let other = KeyPair::generate().expect("other");
        let other_ring =
            TrustedKeyRing::from_trusted_keys(&[other.trusted_key(&kid)]).expect("other ring");
        assert!(env
            .verify_and_decode(DOMAIN_POLICY_BUNDLE, &other_ring)
            .is_err());
    }

    #[test]
    fn bridge_http_request_signature_verifies_and_enforces_skew() {
        let kp = KeyPair::generate().expect("keygen");
        let meta = BridgeRequestMeta {
            instance_id: "inst_01",
            timestamp_unix: 1_800_000_000,
            method: "POST",
            path: "/v1/fleet/heartbeat",
            body: br#"{"ok":true}"#,
        };
        let sig = sign_bridge_request(&kp, &meta);
        verify_bridge_request(&kp.verifying_key(), &meta, 1_800_000_030, 120, &sig)
            .expect("requête valide");

        // Fenêtre dépassée -> refus.
        assert!(
            verify_bridge_request(&kp.verifying_key(), &meta, 1_800_000_500, 120, &sig).is_err()
        );

        // Corps modifié -> refus.
        let tampered = BridgeRequestMeta {
            body: br#"{"ok":false}"#,
            ..meta
        };
        assert!(
            verify_bridge_request(&kp.verifying_key(), &tampered, 1_800_000_010, 120, &sig)
                .is_err()
        );
    }

    #[test]
    fn policy_enforces_http_mcp_rigour_and_filesystem_rules() {
        let bundle = sample_bundle();
        assert!(bundle.is_http_path_allowed("/healthz"));
        assert!(bundle.is_http_path_allowed("/v1/system/fleet"));
        assert!(bundle.is_http_path_allowed("/v1/projects/acme/tasks"));
        assert!(!bundle.is_http_path_allowed("/v1/projects/acme/exec"));
        assert!(!bundle.is_http_path_allowed("/v1/projects/acme/exec/run-1/approve"));
        assert!(!bundle.is_http_path_allowed("/v1/admin/overview"));

        assert!(bundle.is_mcp_tool_allowed("list_tasks"));
        assert!(!bundle.is_mcp_tool_allowed("exec_run"));
        assert!(!bundle.is_mcp_tool_allowed("exec_list"));
        assert!(!bundle.is_mcp_tool_allowed("design_call_raw"));

        assert!(!bundle.is_profile_allowed("doc"));
        assert!(!bundle.is_profile_allowed("leger"));
        assert!(bundle.is_profile_allowed("standard"));
        assert!(bundle.is_profile_allowed("critique"));

        assert!(PolicyBundleV1::is_path_allowed(
            Path::new("/work/clients/acme"),
            &bundle.filesystem.allowed_workspace_roots
        ));
        assert!(!PolicyBundleV1::is_path_allowed(
            Path::new("/work/clients-evil/acme"),
            &bundle.filesystem.allowed_workspace_roots
        ));
        assert!(!PolicyBundleV1::is_path_allowed(
            Path::new("/etc/passwd"),
            &bundle.filesystem.allowed_workspace_roots
        ));
    }
}
