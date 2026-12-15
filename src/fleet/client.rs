//! Client HTTP sortant (100 % pull / outbound TLS 1.3) vers Trimtab Bridge (RFC-0002).

use std::path::Path;
use std::time::{Duration, Instant};

use jiff::Timestamp;
use tokio::sync::watch;
use tracing::{info, warn};
use trimtab_fleet_proto::{
    sign_bridge_request, BridgeRequestMeta, EnrollmentRequest, EnrollmentResponse,
    HeartbeatRequest, InstanceFleetStatus, KeyPair, PolicyPullResponse, TrustedKeyRing,
    HEADER_INSTANCE_ID, HEADER_SIGNATURE, HEADER_TIMESTAMP,
};

use crate::fleet::{
    read_private_key_file, save_enrollment_to_db, write_private_key_file, EnrollmentRecord,
    FleetEngine, FleetError, FleetInitSpec, FleetSource, FleetStatusView,
    ENV_ALLOW_INSECURE_BRIDGE_HTTP,
};
use crate::pack::PackStore;
use crate::storage::Database;

const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Valide l'URL de Trimtab Bridge : `https://` obligatoire hors boucle locale (ou opt-in dev).
pub fn validate_bridge_url(raw: &str) -> Result<reqwest::Url, FleetError> {
    let url = reqwest::Url::parse(raw.trim())
        .map_err(|e| FleetError::Invalid(format!("URL Trimtab Bridge invalide : {e}")))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(FleetError::Invalid(
            "l'URL Trimtab Bridge ne doit pas contenir d'identifiants intégrés".to_string(),
        ));
    }
    let host = url.host_str().unwrap_or("");
    let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]");
    let allow_insecure = std::env::var(ENV_ALLOW_INSECURE_BRIDGE_HTTP)
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    match url.scheme() {
        "https" => Ok(url),
        "http" if is_loopback || allow_insecure => Ok(url),
        other => Err(FleetError::Invalid(format!(
            "schéma '{other}' refusé pour Trimtab Bridge : utilisez https:// (ou 127.0.0.1 en test local)"
        ))),
    }
}

fn build_bridge_client() -> Result<reqwest::Client, FleetError> {
    reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| FleetError::Network(format!("client HTTP Bridge indisponible : {e}")))
}

/// Exécute l'enrôlement cryptographique 1-shot auprès de Trimtab Bridge (`trimtab enroll`).
pub async fn enroll_instance(
    db: Database,
    bridge_url: &str,
    enrollment_token: &str,
    key_file: &Path,
) -> Result<(FleetEngine, FleetStatusView), FleetError> {
    let parsed_url = validate_bridge_url(bridge_url)?;
    let token = enrollment_token.trim();
    if token.is_empty() {
        return Err(FleetError::Invalid(
            "le jeton d'enrôlement ne peut pas être vide".to_string(),
        ));
    }

    // Génère la paire Ed25519 localement : la clé privée ne quitte jamais le poste.
    let keypair = KeyPair::generate()?;
    let hostname = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "trimtab-host".to_string());
    let req_body = EnrollmentRequest {
        enrollment_token: token.to_string(),
        instance_public_key_b64: keypair.public_key_b64(),
        hostname,
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        trimtab_version: env!("CARGO_PKG_VERSION").to_string(),
    };

    let endpoint = format!(
        "{}/v1/fleet/enroll",
        parsed_url.as_str().trim_end_matches('/')
    );
    let client = build_bridge_client()?;
    let resp = client
        .post(&endpoint)
        .header(
            reqwest::header::USER_AGENT,
            format!("trimtab/{}", env!("CARGO_PKG_VERSION")),
        )
        .json(&req_body)
        .send()
        .await
        .map_err(|e| FleetError::Network(format!("appel {endpoint} échoué : {e}")))?;

    if !resp.status().is_success() {
        let code = resp.status();
        return Err(FleetError::Network(format!(
            "Trimtab Bridge a refusé l'enrôlement (HTTP {code})"
        )));
    }
    let body = read_capped(resp, MAX_RESPONSE_BYTES).await?;
    let enr_resp: EnrollmentResponse = serde_json::from_slice(&body)
        .map_err(|e| FleetError::Invalid(format!("réponse d'enrôlement invalide : {e}")))?;
    if enr_resp.instance_id.trim().is_empty() || enr_resp.bridge_keys.is_empty() {
        return Err(FleetError::Invalid(
            "réponse d'enrôlement incomplète (instance_id ou bridge_keys manquant)".to_string(),
        ));
    }

    let keyring = TrustedKeyRing::from_trusted_keys(&enr_resp.bridge_keys)?;
    let now_iso = Timestamp::now().to_string();
    let record = EnrollmentRecord {
        instance_id: enr_resp.instance_id,
        fleet_id: enr_resp.fleet_id,
        bridge_url: parsed_url.as_str().trim_end_matches('/').to_string(),
        bridge_keys: enr_resp.bridge_keys,
        poll_interval_secs: enr_resp.poll_interval_secs.clamp(30, 86_400),
        status: InstanceFleetStatus::Active,
        enrolled_at: now_iso.clone(),
        last_sync_at: Some(now_iso),
        last_error: None,
    };

    // Écrit la clé privée uniquement après validation de la réponse et du bundle signé.
    let engine = FleetEngine::from_verified_envelope(
        db,
        FleetInitSpec {
            source: FleetSource::BridgeEnrolled,
            enrollment: Some(record),
            envelope: enr_resp.policy_bundle,
            current_version: env!("CARGO_PKG_VERSION").to_string(),
            key_file: Some(key_file.to_path_buf()),
        },
        &keyring,
    )?;
    write_private_key_file(key_file, &keypair.seed_b64())?;
    let status = engine.status();
    Ok((engine, status))
}

impl FleetEngine {
    /// Exécute un cycle de heartbeat + pull de politique signé vers Trimtab Bridge.
    /// Ne transmet jamais ni code, ni symbole, ni note Obsidian, ni secret.
    pub async fn sync_with_bridge_once(
        &self,
        uptime_secs: u64,
        projects_count: usize,
    ) -> Result<FleetStatusView, FleetError> {
        let (enr, key_path, status_snapshot) = {
            let guard = self.runtime.read().map_err(|_| {
                FleetError::Invalid("verrou interne FleetEngine empoisonné".to_string())
            })?;
            if guard.source != FleetSource::BridgeEnrolled {
                return Ok(self.status());
            }
            let Some(ref enr) = guard.enrollment else {
                return Ok(self.status());
            };
            let Some(ref kp) = guard.key_file else {
                return Err(FleetError::Invalid(
                    "chemin de clé privée Ed25519 d'instance non configuré".to_string(),
                ));
            };
            (enr.clone(), kp.clone(), self.status())
        };

        let keypair = read_private_key_file(&key_path)?;
        let hb = HeartbeatRequest {
            instance_id: enr.instance_id.clone(),
            trimtab_version: env!("CARGO_PKG_VERSION").to_string(),
            policy_revision: status_snapshot.policy_revision.unwrap_or(0),
            policy_sha256: status_snapshot.policy_sha256.unwrap_or_default(),
            compliance_state: status_snapshot.compliance_state,
            uptime_secs,
            projects_count,
        };
        let body_bytes = serde_json::to_vec(&hb)
            .map_err(|e| FleetError::Invalid(format!("sérialisation heartbeat : {e}")))?;
        let ts = Timestamp::now().as_second();
        let path = "/v1/fleet/heartbeat";
        let sig = sign_bridge_request(
            &keypair,
            &BridgeRequestMeta {
                instance_id: &enr.instance_id,
                timestamp_unix: ts,
                method: "POST",
                path,
                body: &body_bytes,
            },
        );

        let url = format!("{}{}", enr.bridge_url.trim_end_matches('/'), path);
        let client = build_bridge_client()?;
        let resp = match client
            .post(&url)
            .header(
                reqwest::header::USER_AGENT,
                format!("trimtab/{}", env!("CARGO_PKG_VERSION")),
            )
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(HEADER_INSTANCE_ID, &enr.instance_id)
            .header(HEADER_TIMESTAMP, ts.to_string())
            .header(HEADER_SIGNATURE, sig)
            .body(body_bytes)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                self.record_sync_error(&format!("connexion Bridge échouée : {e}"));
                return Err(FleetError::Network(e.to_string()));
            }
        };

        if !resp.status().is_success() {
            let msg = format!("Bridge a répondu HTTP {}", resp.status());
            self.record_sync_error(&msg);
            return Err(FleetError::Network(msg));
        }

        let raw = read_capped(resp, MAX_RESPONSE_BYTES).await?;
        let pull: PolicyPullResponse = serde_json::from_slice(&raw)
            .map_err(|e| FleetError::Invalid(format!("réponse heartbeat invalide : {e}")))?;

        if pull.status == InstanceFleetStatus::Revoked {
            self.mark_revoked(Some("instance révoquée par Trimtab Bridge"))?;
            return Ok(self.status());
        }

        // Construit le trousseau courant (épinglé) ; un nouveau bundle signé par une clé épinglée
        // peut ensuite étendre/roter les clés de confiance.
        let pinned_ring = TrustedKeyRing::from_trusted_keys(&enr.bridge_keys)?;
        if let Some(env_bundle) = pull.policy_bundle {
            self.apply_signed_bundle(env_bundle, &pinned_ring)?;
        }

        let now_iso = Timestamp::now().to_string();
        if let Ok(mut guard) = self.runtime.write() {
            if let Some(ref mut e) = guard.enrollment {
                e.last_sync_at = Some(now_iso);
                e.last_error = None;
                if let Some(secs) = pull.poll_interval_secs {
                    e.poll_interval_secs = secs.clamp(30, 86_400);
                }
                let _ = save_enrollment_to_db(&self.db, e);
            }
        }
        Ok(self.status())
    }

    fn record_sync_error(&self, msg: &str) {
        if let Ok(mut guard) = self.runtime.write() {
            if let Some(ref mut e) = guard.enrollment {
                e.last_error = Some(msg.chars().take(240).collect());
                let _ = save_enrollment_to_db(&self.db, e);
            }
        }
    }
}

/// Boucle de synchronisation périodique vers Trimtab Bridge (lancée uniquement si enrôlée).
pub fn spawn_bridge_sync_worker(
    fleet: FleetEngine,
    packs: PackStore,
    started_at: Instant,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>> {
    let poll_secs = {
        let guard = fleet.runtime.read().ok()?;
        if guard.source != FleetSource::BridgeEnrolled {
            return None;
        }
        guard
            .enrollment
            .as_ref()
            .map(|e| e.poll_interval_secs)
            .unwrap_or(300)
    };
    info!(
        poll_interval_secs = poll_secs,
        "worker de synchronisation Trimtab Bridge démarré"
    );
    Some(tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(poll_secs));
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    let projects_count = packs.snapshot().len();
                    if let Err(err) = fleet.sync_with_bridge_once(started_at.elapsed().as_secs(), projects_count).await {
                        warn!(error = %err, "échec synchronisation Trimtab Bridge (mode hors ligne conservé)");
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    }))
}

async fn read_capped(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>, FleetError> {
    if let Some(len) = resp.content_length() {
        if len as usize > max_bytes {
            return Err(FleetError::Invalid(format!(
                "réponse Trimtab Bridge trop volumineuse (> {max_bytes} octets)"
            )));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| FleetError::Network(format!("lecture réponse Bridge : {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(FleetError::Invalid(format!(
                "réponse Trimtab Bridge trop volumineuse (> {max_bytes} octets)"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}
