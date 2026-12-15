//! Gestionnaire natif du cycle de vie des modèles locaux (LM Studio REST API v1 & Ollama).
//!
//! Protège la VRAM contre les OOM, débordements CPU silencieux ou erreurs 400 lorsqu'un mauvais
//! modèle est chargé sur un serveur local :
//! - **LM Studio v1** : `GET /api/v1/models`, `POST /api/v1/models/unload`, `POST /api/v1/models/load`
//! - **Ollama** : `GET /api/tags`, `GET /api/ps`, déchargement via `keep_alive: 0` et pré-chargement ciblé.
//! - **Concurrence maîtrisée** : verrou async (`tokio::sync::Mutex`) par endpoint pour empêcher
//!   deux chargements/déchargements simultanés sur le même serveur local (D015).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Mutex as AsyncMutex;
use tracing::{debug, info};

use crate::inference::{InferenceError, InferenceProtocol, InferenceRole};
use crate::pack::inference::ResolvedModelProfile;
use crate::security::resolve_secret;

/// Délai généreux par défaut pour charger un modèle disque -> VRAM.
const LOAD_TIMEOUT_MIN_MS: u64 = 90_000;
/// Délai court pour la découverte live (`GET /api/v1/models`, `/api/tags`, `/api/ps`).
const DISCOVERY_TIMEOUT_MS: u64 = 5_000;

/// Type de serveur local géré par le cycle de vie ou la découverte Trimtab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalServerKind {
    LmStudio,
    Ollama,
    OpenaiCompat,
}

impl LocalServerKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LmStudio => "lmstudio",
            Self::Ollama => "ollama",
            Self::OpenaiCompat => "openai_compat",
        }
    }
}

/// Instance de modèle actuellement chargée en VRAM/RAM sur le serveur local.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LoadedModelInstance {
    pub instance_id: String,
    pub model_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_length: Option<u32>,
}

/// Descripteur normalisé d'un modèle découvert sur LM Studio ou Ollama.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredModel {
    pub id: String,
    pub display_name: String,
    /// `llm` | `vlm` | `embeddings` | `unknown`
    pub model_type: String,
    pub loaded: bool,
    #[serde(default)]
    pub loaded_instances: Vec<LoadedModelInstance>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_context_length: Option<u32>,
}

/// Résultat d'une découverte live des modèles disponibles et chargés sur un serveur local.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerModelsDiscovery {
    pub server_kind: String,
    pub base_url: String,
    pub reachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub models: Vec<DiscoveredModel>,
    pub loaded_count: usize,
}

/// Rapport retourné après vérification / chargement / déchargement d'un modèle.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnsureModelReport {
    pub server_kind: String,
    pub base_url: String,
    pub model: String,
    pub already_loaded: bool,
    pub unloaded_instances: Vec<String>,
    pub loaded_now: bool,
}

static ENDPOINT_LOCKS: OnceLock<Mutex<HashMap<String, Arc<AsyncMutex<()>>>>> = OnceLock::new();

fn lock_for_endpoint(endpoint_key: &str) -> Arc<AsyncMutex<()>> {
    let map_lock = ENDPOINT_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = match map_lock.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some(existing) = guard.get(endpoint_key) {
        return Arc::clone(existing);
    }
    let created = Arc::new(AsyncMutex::new(()));
    guard.insert(endpoint_key.to_string(), Arc::clone(&created));
    created
}

/// Détermine si un profil d'inférence cible un serveur local géré (LM Studio ou Ollama).
pub fn detect_local_server(profile: &ResolvedModelProfile) -> Option<LocalServerKind> {
    if !profile.is_enabled() {
        return None;
    }
    if profile.protocol == InferenceProtocol::Ollama
        || profile.preset.eq_ignore_ascii_case("ollama")
    {
        return Some(LocalServerKind::Ollama);
    }
    if profile.preset.eq_ignore_ascii_case("lmstudio") {
        return Some(LocalServerKind::LmStudio);
    }
    if matches!(
        profile.protocol,
        InferenceProtocol::OpenaiCompat | InferenceProtocol::OpenaiResponses
    ) && profile.auto_manage_models
    {
        return Some(LocalServerKind::LmStudio);
    }
    None
}

/// Dérive la base REST API v1 de LM Studio depuis `base_url` (remplace `/v1` par `/api/v1`).
pub fn lmstudio_api_v1_base(base_url: &str) -> String {
    let trimmed = base_url.trim().trim_end_matches('/');
    if trimmed.ends_with("/api/v1") {
        trimmed.to_string()
    } else if let Some(prefix) = trimmed.strip_suffix("/v1") {
        format!("{prefix}/api/v1")
    } else {
        format!("{trimmed}/api/v1")
    }
}

/// Normalise la base HTTP d'Ollama (`http://host:11434` sans suffixe `/v1`).
pub fn ollama_api_base(base_url: &str) -> String {
    let trimmed = base_url.trim().trim_end_matches('/');
    if let Some(prefix) = trimmed.strip_suffix("/v1") {
        prefix.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Normalise la base OpenAI-compatible (`/v1`, utilisée par `llama.cpp`, vLLM, LocalAI, OpenRouter…).
pub fn openai_compat_v1_base(base_url: &str) -> String {
    let trimmed = base_url.trim().trim_end_matches('/');
    if let Some(prefix) = trimmed.strip_suffix("/api/v1") {
        format!("{prefix}/v1")
    } else if trimmed.ends_with("/v1") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/v1")
    }
}

/// Vérifie et charge automatiquement le modèle configuré si `profile.auto_manage_models == true`.
/// No-op immédiat (`Ok(None)`) lorsque `auto_manage_models == false` (respect des serveurs partagés).
pub async fn ensure_model_loaded(
    profile: &ResolvedModelProfile,
) -> Result<Option<EnsureModelReport>, InferenceError> {
    if !profile.auto_manage_models {
        return Ok(None);
    }
    let report = ensure_model_loaded_with_options(profile, profile.exclusive_vram).await?;
    Ok(Some(report))
}

/// Synchronise explicitement le modèle d'un profil (utilisé par `ensure_model_loaded` et l'endpoint Admin `/inference/sync`).
pub async fn ensure_model_loaded_with_options(
    profile: &ResolvedModelProfile,
    exclusive_vram: bool,
) -> Result<EnsureModelReport, InferenceError> {
    if !profile.is_enabled() {
        return Err(InferenceError::Disabled);
    }
    let kind = detect_local_server(profile).or(
        if matches!(
            profile.protocol,
            InferenceProtocol::OpenaiCompat | InferenceProtocol::OpenaiResponses
        ) {
            Some(LocalServerKind::LmStudio)
        } else {
            None
        },
    );
    let Some(server_kind) = kind else {
        return Err(InferenceError::LifecycleUnsupported(format!(
            "protocole '{}' (preset '{}') — support natif : LM Studio v1 et Ollama",
            profile.protocol.as_str(),
            profile.preset
        )));
    };

    let base_url = profile
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| InferenceError::InvalidConfig("base_url manquant".to_string()))?;
    let target_model = profile
        .model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| InferenceError::InvalidConfig("model manquant".to_string()))?;
    let api_key = resolve_optional_key(profile.api_key_env.as_deref())?;

    let lock_key = match server_kind {
        LocalServerKind::LmStudio => format!("lmstudio:{}", lmstudio_api_v1_base(base_url)),
        LocalServerKind::Ollama => format!("ollama:{}", ollama_api_base(base_url)),
        LocalServerKind::OpenaiCompat => {
            return Err(InferenceError::LifecycleUnsupported(format!(
                "protocole '{}' (preset '{}') — la découverte /v1/models est supportée, mais le chargement VRAM dynamique nécessite LM Studio v1 ou Ollama",
                profile.protocol.as_str(),
                profile.preset
            )));
        }
    };
    let mutex = lock_for_endpoint(&lock_key);
    let _guard = mutex.lock().await;

    let load_timeout = Duration::from_millis(profile.timeout_ms.max(LOAD_TIMEOUT_MIN_MS));
    let http = Client::builder().timeout(load_timeout).build()?;

    match server_kind {
        LocalServerKind::LmStudio => {
            ensure_lmstudio_model(
                &http,
                &LmStudioLoadParams {
                    base_url,
                    target_model,
                    api_key: api_key.as_deref(),
                    exclusive_vram,
                    context_length: profile.context_length,
                    flash_attention: profile.flash_attention,
                },
            )
            .await
        }
        LocalServerKind::Ollama => {
            ensure_ollama_model(
                &http,
                base_url,
                target_model,
                profile.role,
                exclusive_vram,
                profile.context_length,
            )
            .await
        }
        LocalServerKind::OpenaiCompat => Err(InferenceError::LifecycleUnsupported(
            "chargement dynamique VRAM non supporté par un endpoint OpenAI-compatible seul"
                .to_string(),
        )),
    }
}

/// Découvre les modèles installés et chargés pour un `ResolvedModelProfile`.
pub async fn discover_models_for_profile(
    profile: &ResolvedModelProfile,
) -> Option<ServerModelsDiscovery> {
    let kind = detect_local_server(profile).or_else(|| {
        if profile.preset.eq_ignore_ascii_case("lmstudio") {
            Some(LocalServerKind::LmStudio)
        } else if profile.protocol == InferenceProtocol::Ollama {
            Some(LocalServerKind::Ollama)
        } else if matches!(
            profile.protocol,
            InferenceProtocol::OpenaiCompat | InferenceProtocol::OpenaiResponses
        ) {
            Some(LocalServerKind::OpenaiCompat)
        } else {
            None
        }
    })?;
    let base_url = profile.base_url.as_deref()?.trim();
    if base_url.is_empty() {
        return None;
    }
    let api_key = resolve_optional_key(profile.api_key_env.as_deref())
        .ok()
        .flatten();
    Some(discover_server_models(kind, base_url, api_key.as_deref()).await)
}

/// Découvre en direct les modèles installés et chargés sur un serveur LM Studio ou Ollama.
pub async fn discover_server_models(
    kind: LocalServerKind,
    base_url: &str,
    api_key: Option<&str>,
) -> ServerModelsDiscovery {
    let trimmed_url = base_url.trim();
    let lower_url = trimmed_url.to_ascii_lowercase();
    if !(lower_url.starts_with("http://") || lower_url.starts_with("https://"))
        || trimmed_url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return ServerModelsDiscovery {
            server_kind: kind.as_str().to_string(),
            base_url: trimmed_url.to_string(),
            reachable: false,
            error: Some("base_url invalide (schéma http:// ou https:// requis)".to_string()),
            models: Vec::new(),
            loaded_count: 0,
        };
    }

    let Ok(http) = Client::builder()
        .timeout(Duration::from_millis(DISCOVERY_TIMEOUT_MS))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    else {
        return ServerModelsDiscovery {
            server_kind: kind.as_str().to_string(),
            base_url: trimmed_url.to_string(),
            reachable: false,
            error: Some("impossible d'initialiser le client HTTP".to_string()),
            models: Vec::new(),
            loaded_count: 0,
        };
    };

    let res = match kind {
        LocalServerKind::LmStudio => fetch_lmstudio_models(&http, trimmed_url, api_key).await,
        LocalServerKind::Ollama => fetch_ollama_models(&http, trimmed_url).await,
        LocalServerKind::OpenaiCompat => {
            fetch_openai_compat_models(&http, trimmed_url, api_key).await
        }
    };

    match res {
        Ok(models) => {
            let loaded_count = models.iter().filter(|m| m.loaded).count();
            ServerModelsDiscovery {
                server_kind: kind.as_str().to_string(),
                base_url: base_url.to_string(),
                reachable: true,
                error: None,
                models,
                loaded_count,
            }
        }
        Err(err) => ServerModelsDiscovery {
            server_kind: kind.as_str().to_string(),
            base_url: base_url.to_string(),
            reachable: false,
            error: Some(err.to_string()),
            models: Vec::new(),
            loaded_count: 0,
        },
    }
}

/// Indique si `requested` correspond à un modèle découvert (normalise `:latest` pour Ollama).
pub fn model_matches(kind: LocalServerKind, discovered: &DiscoveredModel, requested: &str) -> bool {
    let req = requested.trim();
    if req.is_empty() {
        return false;
    }
    if discovered.id.eq_ignore_ascii_case(req) || discovered.display_name.eq_ignore_ascii_case(req)
    {
        return true;
    }
    if discovered
        .loaded_instances
        .iter()
        .any(|inst| inst.instance_id.eq_ignore_ascii_case(req))
    {
        return true;
    }
    if kind == LocalServerKind::Ollama {
        let norm_req = normalize_ollama_tag(req);
        let norm_id = normalize_ollama_tag(&discovered.id);
        return norm_req.eq_ignore_ascii_case(&norm_id);
    }
    false
}

fn normalize_ollama_tag(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.contains(':') {
        trimmed.to_string()
    } else {
        format!("{trimmed}:latest")
    }
}

struct LmStudioLoadParams<'a> {
    base_url: &'a str,
    target_model: &'a str,
    api_key: Option<&'a str>,
    exclusive_vram: bool,
    context_length: Option<u32>,
    flash_attention: Option<bool>,
}

async fn ensure_lmstudio_model(
    http: &Client,
    p: &LmStudioLoadParams<'_>,
) -> Result<EnsureModelReport, InferenceError> {
    let api_base = lmstudio_api_v1_base(p.base_url);
    let models = fetch_lmstudio_models(http, p.base_url, p.api_key).await?;

    let target = models
        .iter()
        .find(|m| model_matches(LocalServerKind::LmStudio, m, p.target_model))
        .ok_or_else(|| InferenceError::ModelNotInstalled {
            model: p.target_model.to_string(),
            endpoint: api_base.clone(),
            available: summarize_available(&models),
        })?;
    let canonical_key = target.id.clone();
    let already_loaded = target.loaded;

    let mut unloaded_instances = Vec::new();
    if p.exclusive_vram {
        for m in &models {
            if m.id == canonical_key {
                continue;
            }
            for inst in &m.loaded_instances {
                let unload_url = format!("{api_base}/models/unload");
                let mut req = http
                    .post(&unload_url)
                    .json(&json!({ "instance_id": inst.instance_id }));
                if let Some(tok) = p.api_key {
                    req = req.bearer_auth(tok);
                }
                let resp = req.send().await?;
                if !resp.status().is_success() {
                    let status = resp.status().as_u16();
                    let body = resp.text().await.unwrap_or_default();
                    return Err(InferenceError::RemoteStatus {
                        status,
                        body: body.chars().take(240).collect(),
                    });
                }
                info!(
                    endpoint = %api_base,
                    instance_id = %inst.instance_id,
                    "LM Studio : instance déchargée (exclusive_vram)"
                );
                unloaded_instances.push(inst.instance_id.clone());
            }
        }
    }

    let mut loaded_now = false;
    if !already_loaded {
        let load_url = format!("{api_base}/models/load");
        let mut payload = json!({ "model": canonical_key });
        if let Some(obj) = payload.as_object_mut() {
            if let Some(ctx) = p.context_length {
                obj.insert("context_length".to_string(), json!(ctx));
            }
            if let Some(fa) = p.flash_attention {
                obj.insert("flash_attention".to_string(), json!(fa));
            }
        }
        let mut req = http.post(&load_url).json(&payload);
        if let Some(tok) = p.api_key {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(InferenceError::RemoteStatus {
                status,
                body: body.chars().take(240).collect(),
            });
        }
        loaded_now = true;
        info!(
            endpoint = %api_base,
            model = %canonical_key,
            "LM Studio : modèle chargé en VRAM"
        );
    } else {
        debug!(
            endpoint = %api_base,
            model = %canonical_key,
            "LM Studio : modèle déjà chargé"
        );
    }

    Ok(EnsureModelReport {
        server_kind: LocalServerKind::LmStudio.as_str().to_string(),
        base_url: api_base,
        model: canonical_key,
        already_loaded,
        unloaded_instances,
        loaded_now,
    })
}

async fn ensure_ollama_model(
    http: &Client,
    base_url: &str,
    target_model: &str,
    role: InferenceRole,
    exclusive_vram: bool,
    context_length: Option<u32>,
) -> Result<EnsureModelReport, InferenceError> {
    let api_base = ollama_api_base(base_url);
    let models = fetch_ollama_models(http, base_url).await?;

    let target = models
        .iter()
        .find(|m| model_matches(LocalServerKind::Ollama, m, target_model))
        .ok_or_else(|| InferenceError::ModelNotInstalled {
            model: target_model.to_string(),
            endpoint: api_base.clone(),
            available: summarize_available(&models),
        })?;
    let canonical_name = target.id.clone();
    let already_loaded = target.loaded;

    let mut unloaded_instances = Vec::new();
    if exclusive_vram {
        for m in &models {
            if !m.loaded || m.id == canonical_name {
                continue;
            }
            unload_ollama_model(http, &api_base, &m.id).await?;
            info!(
                endpoint = %api_base,
                model = %m.id,
                "Ollama : modèle déchargé (keep_alive: 0, exclusive_vram)"
            );
            unloaded_instances.push(m.id.clone());
        }
    }

    let mut loaded_now = false;
    if !already_loaded {
        let is_embedding_role = matches!(
            role,
            InferenceRole::CodeEmbeddings | InferenceRole::DocsEmbeddings
        );
        let load_resp = if is_embedding_role {
            let mut body = json!({
                "model": canonical_name,
                "input": "warmup"
            });
            if let Some(ctx) = context_length {
                if let Some(obj) = body.as_object_mut() {
                    obj.insert("options".to_string(), json!({ "num_ctx": ctx }));
                }
            }
            http.post(format!("{api_base}/api/embed"))
                .json(&body)
                .send()
                .await?
        } else {
            let mut body = json!({
                "model": canonical_name,
                "prompt": "",
                "stream": false
            });
            if let Some(ctx) = context_length {
                if let Some(obj) = body.as_object_mut() {
                    obj.insert("options".to_string(), json!({ "num_ctx": ctx }));
                }
            }
            http.post(format!("{api_base}/api/generate"))
                .json(&body)
                .send()
                .await?
        };
        if !load_resp.status().is_success() {
            let status = load_resp.status().as_u16();
            let body = load_resp.text().await.unwrap_or_default();
            return Err(InferenceError::RemoteStatus {
                status,
                body: body.chars().take(240).collect(),
            });
        }
        loaded_now = true;
        info!(
            endpoint = %api_base,
            model = %canonical_name,
            "Ollama : modèle pré-chargé en VRAM"
        );
    }

    Ok(EnsureModelReport {
        server_kind: LocalServerKind::Ollama.as_str().to_string(),
        base_url: api_base,
        model: canonical_name,
        already_loaded,
        unloaded_instances,
        loaded_now,
    })
}

async fn unload_ollama_model(
    http: &Client,
    api_base: &str,
    model_name: &str,
) -> Result<(), InferenceError> {
    let gen_resp = http
        .post(format!("{api_base}/api/generate"))
        .json(&json!({
            "model": model_name,
            "keep_alive": 0
        }))
        .send()
        .await?;
    if gen_resp.status().is_success() {
        return Ok(());
    }
    // Certains modèles Ollama strictement embeddings rejettent /api/generate -> repli /api/embed.
    let emb_resp = http
        .post(format!("{api_base}/api/embed"))
        .json(&json!({
            "model": model_name,
            "input": "",
            "keep_alive": 0
        }))
        .send()
        .await?;
    if emb_resp.status().is_success() {
        return Ok(());
    }
    let status = emb_resp.status().as_u16();
    let body = emb_resp.text().await.unwrap_or_default();
    Err(InferenceError::RemoteStatus {
        status,
        body: body.chars().take(240).collect(),
    })
}

async fn fetch_lmstudio_models(
    http: &Client,
    base_url: &str,
    api_key: Option<&str>,
) -> Result<Vec<DiscoveredModel>, InferenceError> {
    let url = format!("{}/models", lmstudio_api_v1_base(base_url));
    let mut req = http.get(&url);
    if let Some(tok) = api_key {
        req = req.bearer_auth(tok);
    }
    let resp = req.send().await?;
    let status = resp.status();
    if status.as_u16() == 404 || status.as_u16() == 405 || status.as_u16() == 501 {
        // Repli automatique sur GET /v1/models pour llama.cpp / vLLM / serveurs OpenAI-compatibles.
        return fetch_openai_compat_models(http, base_url, api_key).await;
    }
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(InferenceError::RemoteStatus {
            status: status.as_u16(),
            body: body.chars().take(240).collect(),
        });
    }
    let raw: Value = resp.json().await?;
    Ok(parse_lmstudio_models_json(&raw))
}

async fn fetch_openai_compat_models(
    http: &Client,
    base_url: &str,
    api_key: Option<&str>,
) -> Result<Vec<DiscoveredModel>, InferenceError> {
    let url = format!("{}/models", openai_compat_v1_base(base_url));
    let mut req = http.get(&url);
    if let Some(tok) = api_key {
        req = req.bearer_auth(tok);
    }
    let resp = req.send().await?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(InferenceError::RemoteStatus {
            status: status.as_u16(),
            body: body.chars().take(240).collect(),
        });
    }
    let raw: Value = resp.json().await?;
    Ok(parse_openai_models_json(&raw))
}

/// Parse la réponse JSON de `GET /v1/models` (OpenAI-compatible, `llama.cpp`, vLLM, LocalAI).
pub fn parse_openai_models_json(raw: &Value) -> Vec<DiscoveredModel> {
    let arr_opt = raw
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| raw.get("models").and_then(Value::as_array))
        .or_else(|| raw.as_array());
    let Some(arr) = arr_opt else {
        return Vec::new();
    };

    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .or_else(|| item.get("model").and_then(Value::as_str))
            .or_else(|| item.get("name").and_then(Value::as_str))
            .unwrap_or("")
            .trim();
        if id.is_empty() {
            continue;
        }
        let lower = id.to_ascii_lowercase();
        let model_type = if lower.contains("embed")
            || lower.contains("bge-")
            || lower.contains("nomic")
            || lower.contains("e5-")
            || lower.contains("gte-")
        {
            "embeddings".to_string()
        } else {
            "llm".to_string()
        };
        let max_context_length = item
            .get("meta")
            .and_then(|m| m.get("n_ctx_train"))
            .and_then(Value::as_u64)
            .or_else(|| item.get("max_context_length").and_then(Value::as_u64))
            .and_then(|v| u32::try_from(v).ok());
        let size_bytes = item
            .get("meta")
            .and_then(|m| m.get("size"))
            .and_then(Value::as_u64);
        out.push(DiscoveredModel {
            id: id.to_string(),
            display_name: id.to_string(),
            model_type,
            loaded: true,
            loaded_instances: vec![LoadedModelInstance {
                instance_id: id.to_string(),
                model_key: id.to_string(),
                context_length: max_context_length,
            }],
            size_bytes,
            max_context_length,
        });
    }
    out
}

/// Parse la réponse JSON de `GET /api/v1/models` (LM Studio REST API v1).
pub fn parse_lmstudio_models_json(raw: &Value) -> Vec<DiscoveredModel> {
    let arr_opt = raw
        .get("models")
        .and_then(Value::as_array)
        .or_else(|| raw.get("data").and_then(Value::as_array))
        .or_else(|| raw.as_array());
    let Some(arr) = arr_opt else {
        return Vec::new();
    };

    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let key = item
            .get("key")
            .and_then(Value::as_str)
            .or_else(|| item.get("id").and_then(Value::as_str))
            .unwrap_or("")
            .trim();
        if key.is_empty() {
            continue;
        }
        let display_name = item
            .get("display_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(key)
            .to_string();
        let raw_type = item
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_ascii_lowercase();
        let model_type = match raw_type.as_str() {
            "embedding" | "embeddings" => "embeddings".to_string(),
            "llm" | "vlm" => raw_type,
            _ => "unknown".to_string(),
        };
        let size_bytes = item.get("size_bytes").and_then(Value::as_u64);
        let max_context_length = item
            .get("max_context_length")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok());

        let mut loaded_instances = Vec::new();
        if let Some(insts) = item.get("loaded_instances").and_then(Value::as_array) {
            for inst in insts {
                let inst_id = inst
                    .get("id")
                    .and_then(Value::as_str)
                    .or_else(|| inst.get("instance_id").and_then(Value::as_str))
                    .unwrap_or(key)
                    .trim();
                if inst_id.is_empty() {
                    continue;
                }
                let ctx = inst
                    .get("config")
                    .and_then(|c| c.get("context_length"))
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok());
                loaded_instances.push(LoadedModelInstance {
                    instance_id: inst_id.to_string(),
                    model_key: key.to_string(),
                    context_length: ctx,
                });
            }
        } else if item
            .get("state")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("loaded"))
        {
            loaded_instances.push(LoadedModelInstance {
                instance_id: key.to_string(),
                model_key: key.to_string(),
                context_length: None,
            });
        }

        let loaded = !loaded_instances.is_empty();
        out.push(DiscoveredModel {
            id: key.to_string(),
            display_name,
            model_type,
            loaded,
            loaded_instances,
            size_bytes,
            max_context_length,
        });
    }
    out
}

async fn fetch_ollama_models(
    http: &Client,
    base_url: &str,
) -> Result<Vec<DiscoveredModel>, InferenceError> {
    let base = ollama_api_base(base_url);
    let tags_resp = http.get(format!("{base}/api/tags")).send().await?;
    let status = tags_resp.status();
    if !status.is_success() {
        let body = tags_resp.text().await.unwrap_or_default();
        return Err(InferenceError::RemoteStatus {
            status: status.as_u16(),
            body: body.chars().take(240).collect(),
        });
    }
    let tags_val: Value = tags_resp.json().await?;

    let ps_val = match http.get(format!("{base}/api/ps")).send().await {
        Ok(r) if r.status().is_success() => r.json::<Value>().await.unwrap_or(Value::Null),
        _ => Value::Null,
    };

    Ok(parse_ollama_models_json(&tags_val, &ps_val))
}

/// Fusionne les réponses JSON Ollama `GET /api/tags` (installés) et `GET /api/ps` (chargés).
pub fn parse_ollama_models_json(tags_val: &Value, ps_val: &Value) -> Vec<DiscoveredModel> {
    let mut loaded_map: BTreeMap<String, Option<u32>> = BTreeMap::new();
    if let Some(ps_arr) = ps_val.get("models").and_then(Value::as_array) {
        for item in ps_arr {
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .or_else(|| item.get("model").and_then(Value::as_str))
                .unwrap_or("")
                .trim();
            if !name.is_empty() {
                let ctx = item
                    .get("context_length")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok());
                loaded_map.insert(normalize_ollama_tag(name).to_ascii_lowercase(), ctx);
            }
        }
    }

    let mut out = Vec::new();
    if let Some(tags_arr) = tags_val.get("models").and_then(Value::as_array) {
        for item in tags_arr {
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .or_else(|| item.get("model").and_then(Value::as_str))
                .unwrap_or("")
                .trim();
            if name.is_empty() {
                continue;
            }
            let norm = normalize_ollama_tag(name).to_ascii_lowercase();
            let loaded_ctx = loaded_map.get(&norm).copied();
            let loaded = loaded_ctx.is_some();
            let size_bytes = item.get("size").and_then(Value::as_u64);
            let lower = name.to_ascii_lowercase();
            let model_type = if lower.contains("embed") || lower.contains("bge") {
                "embeddings".to_string()
            } else if lower.contains("vl") || lower.contains("vision") {
                "vlm".to_string()
            } else {
                "llm".to_string()
            };
            let loaded_instances = if let Some(ctx) = loaded_ctx {
                vec![LoadedModelInstance {
                    instance_id: name.to_string(),
                    model_key: name.to_string(),
                    context_length: ctx,
                }]
            } else {
                Vec::new()
            };
            out.push(DiscoveredModel {
                id: name.to_string(),
                display_name: name.to_string(),
                model_type,
                loaded,
                loaded_instances,
                size_bytes,
                max_context_length: None,
            });
        }
    }
    out
}

fn summarize_available(models: &[DiscoveredModel]) -> String {
    if models.is_empty() {
        return "(aucun modèle installé sur le serveur)".to_string();
    }
    models
        .iter()
        .take(10)
        .map(|m| m.id.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

fn resolve_optional_key(env_name: Option<&str>) -> Result<Option<String>, InferenceError> {
    match env_name.map(str::trim).filter(|s| !s.is_empty()) {
        Some(var) => Ok(resolve_secret(var)?),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        lmstudio_api_v1_base, model_matches, ollama_api_base, parse_lmstudio_models_json,
        parse_ollama_models_json, LocalServerKind,
    };

    #[test]
    fn derives_lmstudio_and_ollama_api_bases() {
        assert_eq!(
            lmstudio_api_v1_base("http://host.docker.internal:1234/v1"),
            "http://host.docker.internal:1234/api/v1"
        );
        assert_eq!(
            lmstudio_api_v1_base("http://127.0.0.1:1234/v1/"),
            "http://127.0.0.1:1234/api/v1"
        );
        assert_eq!(
            lmstudio_api_v1_base("http://127.0.0.1:1234/api/v1"),
            "http://127.0.0.1:1234/api/v1"
        );
        assert_eq!(
            lmstudio_api_v1_base("http://127.0.0.1:1234"),
            "http://127.0.0.1:1234/api/v1"
        );
        assert_eq!(
            ollama_api_base("http://host.docker.internal:11434/v1"),
            "http://host.docker.internal:11434"
        );
    }

    #[test]
    fn parses_lmstudio_v1_and_ollama_payloads() {
        let lms_json = json!({
            "models": [
                {
                    "type": "embedding",
                    "key": "nomic-embed-code",
                    "display_name": "Nomic Embed Code",
                    "size_bytes": 512000000,
                    "max_context_length": 8192,
                    "loaded_instances": [
                        { "id": "nomic-embed-code:1", "config": { "context_length": 4096 } }
                    ]
                },
                {
                    "type": "llm",
                    "key": "qwen2.5-coder-14b",
                    "loaded_instances": []
                }
            ]
        });
        let lms = parse_lmstudio_models_json(&lms_json);
        assert_eq!(lms.len(), 2);
        assert!(lms
            .first()
            .is_some_and(|m| m.loaded && m.model_type == "embeddings"));
        assert!(lms
            .get(1)
            .is_some_and(|m| !m.loaded && m.model_type == "llm"));

        let tags = json!({
            "models": [
                { "name": "qwen2.5-coder:14b", "size": 9000000000u64 },
                { "name": "nomic-embed-text:latest", "size": 274000000u64 }
            ]
        });
        let ps = json!({
            "models": [
                { "name": "nomic-embed-text:latest", "context_length": 2048 }
            ]
        });
        let oll = parse_ollama_models_json(&tags, &ps);
        assert_eq!(oll.len(), 2);
        assert!(oll.get(1).is_some_and(
            |m| m.loaded && model_matches(LocalServerKind::Ollama, m, "nomic-embed-text")
        ));
        assert!(oll.first().is_some_and(|m| !m.loaded));
    }
}
