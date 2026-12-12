//! Trait `EmbeddingProvider` et adaptateurs communautaires complets (`openai_compat`, `ollama`,
//! `gemini`, `azure_openai`, `cohere`, `huggingface`/TEI, `onnx_embedded`, `off` — D006 & D014).

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use reqwest::Client;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::inference::{InferenceError, InferenceProtocol};
use crate::pack::inference::ResolvedModelProfile;
use crate::security::resolve_secret;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Trait générique complet d'embeddings (D006, D014).
pub trait EmbeddingProvider: Send + Sync {
    fn protocol(&self) -> InferenceProtocol;
    fn model_name(&self) -> &str;
    fn model_fingerprint(&self) -> &str;
    fn embed_batch<'a>(
        &'a self,
        texts: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<Vec<f32>>, InferenceError>>;
}

/// Client concret léger dispatchant vers l'adaptateur actif.
#[derive(Debug, Clone)]
pub struct EmbeddingClient {
    http: Client,
    profile: ResolvedModelProfile,
    fingerprint: String,
}

impl EmbeddingClient {
    pub fn from_profile(profile: ResolvedModelProfile) -> Result<Self, InferenceError> {
        let http = Client::builder()
            .timeout(Duration::from_millis(profile.timeout_ms))
            .build()?;
        let fingerprint = profile.model_fingerprint();
        Ok(Self {
            http,
            profile,
            fingerprint,
        })
    }

    pub fn is_enabled(&self) -> bool {
        self.profile.is_enabled()
    }

    fn require_base_url(&self) -> Result<&str, InferenceError> {
        self.profile
            .base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| InferenceError::InvalidConfig("base_url manquant".to_string()))
    }

    fn require_model(&self) -> Result<&str, InferenceError> {
        self.profile
            .model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| InferenceError::InvalidConfig("model manquant".to_string()))
    }

    fn optional_api_key(&self) -> Result<Option<String>, InferenceError> {
        match self.profile.api_key_env.as_deref() {
            Some(env_name) => Ok(resolve_secret(env_name)?),
            None => Ok(None),
        }
    }

    async fn embed_openai_compat(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, InferenceError> {
        let base_url = self.require_base_url()?;
        let model = self.require_model()?;

        let url = format!("{}/embeddings", base_url.trim_end_matches('/'));
        let mut req = self.http.post(&url).json(&json!({
            "model": model,
            "input": texts,
        }));

        if let Some(token) = self.optional_api_key()? {
            req = req.bearer_auth(token);
        }

        let resp = req.send().await?;
        let parsed: OpenAiEmbedResponse = parse_json_response(resp).await?;
        extract_openai_vectors(parsed, texts.len())
    }

    async fn embed_ollama(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, InferenceError> {
        let base_url = self.require_base_url()?;
        let model = self.require_model()?;

        let url = format!("{}/api/embed", base_url.trim_end_matches('/'));
        let resp = self
            .http
            .post(&url)
            .json(&json!({
                "model": model,
                "input": texts,
            }))
            .send()
            .await?;

        let parsed: OllamaEmbedResponse = parse_json_response(resp).await?;
        if parsed.embeddings.len() != texts.len() {
            return Err(InferenceError::InvalidResponse(format!(
                "nombre de vecteurs Ollama inattendu : {} reçu(s) pour {} texte(s)",
                parsed.embeddings.len(),
                texts.len()
            )));
        }
        Ok(parsed.embeddings)
    }

    async fn embed_gemini(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, InferenceError> {
        let base_url = self.require_base_url()?;
        let model = self.require_model()?;
        let model_path = if model.starts_with("models/") {
            model.to_string()
        } else {
            format!("models/{model}")
        };

        let url = format!(
            "{}/{model_path}:batchEmbedContents",
            base_url.trim_end_matches('/')
        );
        let requests: Vec<Value> = texts
            .iter()
            .map(|text| {
                json!({
                    "model": model_path,
                    "content": { "parts": [{ "text": text }] }
                })
            })
            .collect();

        let mut req = self.http.post(&url).json(&json!({ "requests": requests }));
        // Clé API transmise exclusivement par en-tête (jamais dans l'URL ni les logs, D010).
        if let Some(key) = self.optional_api_key()? {
            req = req.header("x-goog-api-key", key);
        }

        let resp = req.send().await?;
        let parsed: GeminiBatchEmbedResponse = parse_json_response(resp).await?;
        if parsed.embeddings.len() != texts.len() {
            return Err(InferenceError::InvalidResponse(format!(
                "nombre de vecteurs Gemini inattendu : {} reçu(s) pour {} texte(s)",
                parsed.embeddings.len(),
                texts.len()
            )));
        }
        Ok(parsed.embeddings.into_iter().map(|e| e.values).collect())
    }

    async fn embed_azure_openai(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, InferenceError> {
        let base_url = self.require_base_url()?;
        let model = self.require_model()?;

        let url = build_azure_embeddings_url(base_url);
        let mut req = self.http.post(&url).json(&json!({
            "model": model,
            "input": texts,
        }));
        if let Some(key) = self.optional_api_key()? {
            req = req.header("api-key", key);
        }

        let resp = req.send().await?;
        let parsed: OpenAiEmbedResponse = parse_json_response(resp).await?;
        extract_openai_vectors(parsed, texts.len())
    }

    async fn embed_cohere(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, InferenceError> {
        let base_url = self.require_base_url()?;
        let model = self.require_model()?;

        let url = format!("{}/embed", base_url.trim_end_matches('/'));
        let mut req = self.http.post(&url).json(&json!({
            "model": model,
            "texts": texts,
            "input_type": "search_document",
            "embedding_types": ["float"],
        }));
        if let Some(key) = self.optional_api_key()? {
            req = req.bearer_auth(key);
        }

        let resp = req.send().await?;
        let raw: Value = parse_json_response(resp).await?;
        let vectors = parse_cohere_embeddings(&raw)?;
        if vectors.len() != texts.len() {
            return Err(InferenceError::InvalidResponse(format!(
                "nombre de vecteurs Cohere inattendu : {} reçu(s) pour {} texte(s)",
                vectors.len(),
                texts.len()
            )));
        }
        Ok(vectors)
    }

    async fn embed_huggingface(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, InferenceError> {
        let base_url = self.require_base_url()?;
        let trimmed = base_url.trim_end_matches('/');
        let url = if trimmed.ends_with("/embed") {
            trimmed.to_string()
        } else {
            format!("{trimmed}/embed")
        };

        let mut req = self.http.post(&url).json(&json!({ "inputs": texts }));
        if let Some(key) = self.optional_api_key()? {
            req = req.bearer_auth(key);
        }

        let resp = req.send().await?;
        let vectors: Vec<Vec<f32>> = parse_json_response(resp).await?;
        if vectors.len() != texts.len() {
            return Err(InferenceError::InvalidResponse(format!(
                "nombre de vecteurs HuggingFace/TEI inattendu : {} reçu(s) pour {} texte(s)",
                vectors.len(),
                texts.len()
            )));
        }
        Ok(vectors)
    }

    #[cfg(feature = "onnx-embed")]
    fn embed_onnx(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, InferenceError> {
        crate::inference::onnx::embed_with_onnx(&self.profile, texts)
    }

    #[cfg(not(feature = "onnx-embed"))]
    fn embed_onnx(&self, _texts: &[String]) -> Result<Vec<Vec<f32>>, InferenceError> {
        Err(InferenceError::OnnxFeatureDisabled)
    }
}

impl EmbeddingProvider for EmbeddingClient {
    fn protocol(&self) -> InferenceProtocol {
        self.profile.protocol
    }

    fn model_name(&self) -> &str {
        self.profile.model.as_deref().unwrap_or("off")
    }

    fn model_fingerprint(&self) -> &str {
        &self.fingerprint
    }

    fn embed_batch<'a>(
        &'a self,
        texts: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<Vec<f32>>, InferenceError>> {
        Box::pin(async move {
            if texts.is_empty() {
                return Ok(Vec::new());
            }
            let started = std::time::Instant::now();
            let outcome = self.embed_batch_inner(texts).await;
            latency::record(started.elapsed(), outcome.is_ok());
            outcome
        })
    }
}

impl EmbeddingClient {
    async fn embed_batch_inner(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, InferenceError> {
        if self.profile.auto_manage_models {
            let _ = crate::inference::ensure_model_loaded(&self.profile).await?;
        }
        match self.profile.protocol {
            InferenceProtocol::Off => Err(InferenceError::Disabled),
            InferenceProtocol::OpenaiCompat | InferenceProtocol::OpenaiResponses => {
                self.embed_openai_compat(texts).await
            }
            InferenceProtocol::Ollama => self.embed_ollama(texts).await,
            InferenceProtocol::Gemini => self.embed_gemini(texts).await,
            InferenceProtocol::AzureOpenai => self.embed_azure_openai(texts).await,
            InferenceProtocol::Cohere => self.embed_cohere(texts).await,
            InferenceProtocol::Huggingface => self.embed_huggingface(texts).await,
            InferenceProtocol::OnnxEmbedded => self.embed_onnx(texts),
            other => Err(InferenceError::UnsupportedProtocol(other)),
        }
    }
}

/// Latence des appels au moteur d'embeddings, tous rôles confondus (V1.9.0, `/metrics`).
/// Histogramme cumulatif à seaux fixes en atomiques : aucune allocation ni verrou par appel.
pub mod latency {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    /// Bornes supérieures des seaux, en secondes.
    pub const BUCKETS_SECONDS: [f64; 10] = [0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0];

    static BUCKET_COUNTS: [AtomicU64; 10] = [
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
    ];
    static COUNT: AtomicU64 = AtomicU64::new(0);
    static SUM_MICROS: AtomicU64 = AtomicU64::new(0);
    static ERRORS: AtomicU64 = AtomicU64::new(0);

    /// Relevé instantané de l'histogramme.
    #[derive(Debug, Clone, Default)]
    pub struct LatencySnapshot {
        /// Effectifs cumulés par seau (même ordre que [`BUCKETS_SECONDS`]).
        pub cumulative: Vec<u64>,
        pub count: u64,
        pub sum_seconds: f64,
        pub errors: u64,
    }

    pub fn record(elapsed: Duration, ok: bool) {
        let secs = elapsed.as_secs_f64();
        for (bound, counter) in BUCKETS_SECONDS.iter().zip(BUCKET_COUNTS.iter()) {
            if secs <= *bound {
                counter.fetch_add(1, Ordering::Relaxed);
            }
        }
        COUNT.fetch_add(1, Ordering::Relaxed);
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        SUM_MICROS.fetch_add(micros, Ordering::Relaxed);
        if !ok {
            ERRORS.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn snapshot() -> LatencySnapshot {
        let sum_micros = SUM_MICROS.load(Ordering::Relaxed);
        // Conversion volontairement approchée : la somme sert à une moyenne affichée.
        #[allow(clippy::cast_precision_loss)]
        let sum_seconds = sum_micros as f64 / 1_000_000.0;
        LatencySnapshot {
            cumulative: BUCKET_COUNTS
                .iter()
                .map(|c| c.load(Ordering::Relaxed))
                .collect(),
            count: COUNT.load(Ordering::Relaxed),
            sum_seconds,
            errors: ERRORS.load(Ordering::Relaxed),
        }
    }
}

async fn parse_json_response<T: for<'de> Deserialize<'de>>(
    resp: reqwest::Response,
) -> Result<T, InferenceError> {
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        let short: String = body.chars().take(240).collect();
        return Err(InferenceError::RemoteStatus {
            status: status.as_u16(),
            body: short,
        });
    }
    Ok(resp.json::<T>().await?)
}

fn extract_openai_vectors(
    parsed: OpenAiEmbedResponse,
    expected_len: usize,
) -> Result<Vec<Vec<f32>>, InferenceError> {
    let mut items = parsed.data;
    items.sort_by_key(|d| d.index);
    if items.len() != expected_len {
        return Err(InferenceError::InvalidResponse(format!(
            "nombre de vecteurs inattendu : {} reçu(s) pour {} texte(s)",
            items.len(),
            expected_len
        )));
    }
    Ok(items.into_iter().map(|d| d.embedding).collect())
}

fn build_azure_embeddings_url(base_url: &str) -> String {
    if let Some((path, query)) = base_url.split_once('?') {
        let trimmed = path.trim_end_matches('/');
        if trimmed.ends_with("/embeddings") {
            base_url.to_string()
        } else {
            format!("{trimmed}/embeddings?{query}")
        }
    } else {
        let trimmed = base_url.trim_end_matches('/');
        if trimmed.ends_with("/embeddings") {
            trimmed.to_string()
        } else {
            format!("{trimmed}/embeddings")
        }
    }
}

fn parse_cohere_embeddings(raw: &Value) -> Result<Vec<Vec<f32>>, InferenceError> {
    let Some(emb) = raw.get("embeddings") else {
        return Err(InferenceError::InvalidResponse(
            "champ 'embeddings' absent dans la réponse Cohere".to_string(),
        ));
    };
    let array_val = if let Some(float_arr) = emb.get("float") {
        float_arr
    } else {
        emb
    };
    serde_json::from_value::<Vec<Vec<f32>>>(array_val.clone()).map_err(|e| {
        InferenceError::InvalidResponse(format!("format embeddings Cohere invalide : {e}"))
    })
}

#[derive(Debug, Deserialize)]
struct OpenAiEmbedResponse {
    data: Vec<OpenAiEmbedItem>,
}

#[derive(Debug, Deserialize)]
struct OpenAiEmbedItem {
    #[serde(default)]
    index: usize,
    embedding: Vec<f32>,
}

#[derive(Debug, Deserialize)]
struct OllamaEmbedResponse {
    embeddings: Vec<Vec<f32>>,
}

#[derive(Debug, Deserialize)]
struct GeminiBatchEmbedResponse {
    embeddings: Vec<GeminiEmbedValues>,
}

#[derive(Debug, Deserialize)]
struct GeminiEmbedValues {
    values: Vec<f32>,
}
