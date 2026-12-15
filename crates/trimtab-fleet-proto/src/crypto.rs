//! Primitives cryptographiques Ed25519 et enveloppes signées pour Trimtab Bridge (RFC-0002).

use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{
    Signature, Signer, SigningKey, VerifyingKey, PUBLIC_KEY_LENGTH, SECRET_KEY_LENGTH,
    SIGNATURE_LENGTH,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ProtoError;

/// Séparation de domaine cryptographique pour les Policy Bundles.
pub const DOMAIN_POLICY_BUNDLE: &[u8] = b"trimtab-bridge:policy-bundle:v1\0";
/// Séparation de domaine cryptographique pour les requêtes HTTP sortantes vers Trimtab Bridge.
pub const DOMAIN_HTTP_REQUEST: &[u8] = b"trimtab-bridge:http-request:v1\0";

/// Paire de clés Ed25519 locale ou d'autorité Bridge.
#[derive(Clone)]
pub struct KeyPair {
    signing: SigningKey,
}

impl KeyPair {
    /// Génère une nouvelle paire Ed25519 depuis le CSPRNG du système d'exploitation.
    pub fn generate() -> Result<Self, ProtoError> {
        let mut seed = [0u8; SECRET_KEY_LENGTH];
        getrandom::fill(&mut seed)
            .map_err(|e| ProtoError::Crypto(format!("CSPRNG indisponible : {e}")))?;
        let signing = SigningKey::from_bytes(&seed);
        Ok(Self { signing })
    }

    /// Charge une clé privée Ed25519 (graine de 32 octets encodée en Base64 standard).
    pub fn from_seed_b64(seed_b64: &str) -> Result<Self, ProtoError> {
        let raw = B64
            .decode(seed_b64.trim())
            .map_err(|e| ProtoError::InvalidKey(format!("graine Base64 invalide : {e}")))?;
        let seed: [u8; SECRET_KEY_LENGTH] = raw.try_into().map_err(|_| {
            ProtoError::InvalidKey(format!(
                "longueur de clé privée invalide (attendu : {SECRET_KEY_LENGTH} octets)"
            ))
        })?;
        Ok(Self {
            signing: SigningKey::from_bytes(&seed),
        })
    }

    /// Exporte la graine privée en Base64 (à écrire exclusivement dans un fichier `0600`).
    pub fn seed_b64(&self) -> String {
        B64.encode(self.signing.to_bytes())
    }

    /// Exporte la clé publique Ed25519 en Base64 standard.
    pub fn public_key_b64(&self) -> String {
        B64.encode(self.signing.verifying_key().to_bytes())
    }

    /// Identifiant court déterministe dérivé de l'empreinte SHA-256 de la clé publique (`k-<16 hex>`).
    pub fn default_key_id(&self) -> String {
        key_id_from_public_bytes(&self.signing.verifying_key().to_bytes())
    }

    /// Retourne la représentation publique injectable dans un trousseau de confiance.
    pub fn trusted_key(&self, key_id: impl Into<String>) -> TrustedKey {
        TrustedKey {
            key_id: key_id.into(),
            public_key_b64: self.public_key_b64(),
        }
    }

    /// Signe des octets sous un préfixe de séparation de domaine strict.
    pub fn sign_domain(&self, domain: &[u8], payload: &[u8]) -> String {
        let mut msg = Vec::with_capacity(domain.len().saturating_add(payload.len()));
        msg.extend_from_slice(domain);
        msg.extend_from_slice(payload);
        let sig: Signature = self.signing.sign(&msg);
        B64.encode(sig.to_bytes())
    }

    /// Accès lecture seule à la clé de vérification correspondante.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }
}

/// Clé publique Ed25519 nommée par `key_id` (permet la rotation sans coupure).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedKey {
    pub key_id: String,
    pub public_key_b64: String,
}

impl TrustedKey {
    pub fn parse_verifying_key(&self) -> Result<VerifyingKey, ProtoError> {
        parse_verifying_key_b64(&self.public_key_b64)
    }
}

/// Trousseau de clés publiques Ed25519 de confiance (indexé par `key_id`).
#[derive(Debug, Clone, Default)]
pub struct TrustedKeyRing {
    keys: BTreeMap<String, VerifyingKey>,
}

impl TrustedKeyRing {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_trusted_keys(list: &[TrustedKey]) -> Result<Self, ProtoError> {
        let mut ring = Self::new();
        for tk in list {
            ring.insert(tk)?;
        }
        Ok(ring)
    }

    pub fn insert(&mut self, tk: &TrustedKey) -> Result<(), ProtoError> {
        let kid = tk.key_id.trim();
        if kid.is_empty() || kid.len() > 64 {
            return Err(ProtoError::InvalidKey(
                "key_id vide ou trop long (max 64 caractères)".to_string(),
            ));
        }
        let vk = tk.parse_verifying_key()?;
        self.keys.insert(kid.to_string(), vk);
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn key_ids(&self) -> Vec<String> {
        self.keys.keys().cloned().collect()
    }

    /// Vérifie strictement (`verify_strict`, résistant à la malléabilité) une signature Ed25519.
    pub fn verify_domain(
        &self,
        domain: &[u8],
        key_id: &str,
        payload: &[u8],
        signature_b64: &str,
    ) -> Result<(), ProtoError> {
        let vk = self
            .keys
            .get(key_id)
            .ok_or_else(|| ProtoError::UnknownKeyId(key_id.to_string()))?;
        verify_domain_with_key(vk, domain, payload, signature_b64)
    }
}

/// Enveloppe JSON générique signée Ed25519.
///
/// La signature porte sur `domain || payload_bytes` (les octets décodés de `payload_b64`).
/// La vérification cryptographique a toujours lieu **avant** toute désérialisation JSON du contenu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEnvelope<T> {
    pub payload_b64: String,
    pub key_id: String,
    pub signature_ed25519_b64: String,
    #[serde(skip)]
    _marker: std::marker::PhantomData<T>,
}

impl<T: Serialize> SignedEnvelope<T> {
    /// Sérialise `value` en JSON compact puis le signe sous `domain` avec la clé privée fournie.
    pub fn sign(
        domain: &[u8],
        key_id: impl Into<String>,
        keypair: &KeyPair,
        value: &T,
    ) -> Result<Self, ProtoError> {
        let key_id = key_id.into();
        if key_id.trim().is_empty() || key_id.len() > 64 {
            return Err(ProtoError::InvalidKey("key_id invalide".to_string()));
        }
        let payload_bytes = serde_json::to_vec(value)
            .map_err(|e| ProtoError::Serialization(format!("encodage JSON impossible : {e}")))?;
        let signature_ed25519_b64 = keypair.sign_domain(domain, &payload_bytes);
        Ok(Self {
            payload_b64: B64.encode(&payload_bytes),
            key_id,
            signature_ed25519_b64,
            _marker: std::marker::PhantomData,
        })
    }
}

impl<T: DeserializeOwned> SignedEnvelope<T> {
    /// Vérifie la signature Ed25519 puis décode le JSON. Retourne `(valeur, sha256_hex)`.
    pub fn verify_and_decode(
        &self,
        domain: &[u8],
        keyring: &TrustedKeyRing,
    ) -> Result<(T, String), ProtoError> {
        let payload_bytes = B64
            .decode(self.payload_b64.trim())
            .map_err(|e| ProtoError::InvalidEnvelope(format!("payload_b64 invalide : {e}")))?;
        keyring.verify_domain(
            domain,
            &self.key_id,
            &payload_bytes,
            &self.signature_ed25519_b64,
        )?;
        let sha256_hex = sha256_hex(&payload_bytes);
        let decoded: T = serde_json::from_slice(&payload_bytes)
            .map_err(|e| ProtoError::InvalidEnvelope(format!("JSON signé invalide : {e}")))?;
        Ok((decoded, sha256_hex))
    }
}

/// Métadonnées canoniques d'une requête HTTP signée entre une instance et Trimtab Bridge.
#[derive(Debug, Clone, Copy)]
pub struct BridgeRequestMeta<'a> {
    pub instance_id: &'a str,
    pub timestamp_unix: i64,
    pub method: &'a str,
    pub path: &'a str,
    pub body: &'a [u8],
}

/// Calcule la signature Ed25519 d'une requête HTTP sortante vers Trimtab Bridge.
pub fn sign_bridge_request(keypair: &KeyPair, meta: &BridgeRequestMeta<'_>) -> String {
    let canonical = canonical_http_request(meta);
    keypair.sign_domain(DOMAIN_HTTP_REQUEST, canonical.as_bytes())
}

/// Vérifie la signature Ed25519 et la fenêtre temporelle d'une requête HTTP entrante (côté Bridge).
pub fn verify_bridge_request(
    verifying_key: &VerifyingKey,
    meta: &BridgeRequestMeta<'_>,
    now_unix: i64,
    max_skew_secs: i64,
    signature_b64: &str,
) -> Result<(), ProtoError> {
    if (now_unix - meta.timestamp_unix).abs() > max_skew_secs {
        return Err(ProtoError::InvalidSignature(
            "horodatage de requête hors fenêtre autorisée".to_string(),
        ));
    }
    let canonical = canonical_http_request(meta);
    verify_domain_with_key(
        verifying_key,
        DOMAIN_HTTP_REQUEST,
        canonical.as_bytes(),
        signature_b64,
    )
}

fn canonical_http_request(meta: &BridgeRequestMeta<'_>) -> String {
    let body_hash = sha256_hex(meta.body);
    format!(
        "{}\n{}\n{}\n{}\n{}",
        meta.instance_id.trim(),
        meta.timestamp_unix,
        meta.method.trim().to_ascii_uppercase(),
        meta.path.trim(),
        body_hash
    )
}

pub fn parse_verifying_key_b64(public_key_b64: &str) -> Result<VerifyingKey, ProtoError> {
    let raw = B64
        .decode(public_key_b64.trim())
        .map_err(|e| ProtoError::InvalidKey(format!("clé publique Base64 invalide : {e}")))?;
    let bytes: [u8; PUBLIC_KEY_LENGTH] = raw.try_into().map_err(|_| {
        ProtoError::InvalidKey(format!(
            "longueur de clé publique invalide (attendu : {PUBLIC_KEY_LENGTH} octets)"
        ))
    })?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|e| ProtoError::InvalidKey(format!("clé publique Ed25519 invalide : {e}")))
}

fn verify_domain_with_key(
    vk: &VerifyingKey,
    domain: &[u8],
    payload: &[u8],
    signature_b64: &str,
) -> Result<(), ProtoError> {
    let sig_raw = B64
        .decode(signature_b64.trim())
        .map_err(|e| ProtoError::InvalidSignature(format!("signature Base64 invalide : {e}")))?;
    let sig_bytes: [u8; SIGNATURE_LENGTH] = sig_raw.try_into().map_err(|_| {
        ProtoError::InvalidSignature(format!(
            "longueur de signature invalide (attendu : {SIGNATURE_LENGTH} octets)"
        ))
    })?;
    let sig = Signature::from_bytes(&sig_bytes);
    let mut msg = Vec::with_capacity(domain.len().saturating_add(payload.len()));
    msg.extend_from_slice(domain);
    msg.extend_from_slice(payload);
    vk.verify_strict(&msg, &sig)
        .map_err(|e| ProtoError::InvalidSignature(format!("vérification Ed25519 échouée : {e}")))
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn key_id_from_public_bytes(pub_bytes: &[u8; PUBLIC_KEY_LENGTH]) -> String {
    let digest = sha256_hex(pub_bytes);
    let short: String = digest.chars().take(16).collect();
    format!("k-{short}")
}
