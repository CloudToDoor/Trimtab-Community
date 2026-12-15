use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::inference::{InferenceProtocol, InferenceRole};
use crate::pack::PackError;

const DEFAULT_TIMEOUT_MS: u64 = 15_000;

/// Configuration brute d'un rôle d'inférence dans `inference.yaml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RawModelProfile {
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub protocol: Option<InferenceProtocol>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub dimensions: Option<usize>,
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub temperature: Option<f32>,
    #[serde(default)]
    pub max_tokens: Option<u32>,
    #[serde(default)]
    pub model_dir: Option<String>,
    #[serde(default)]
    pub inherit: Option<String>,
    /// Opt-in (défaut `false`) : charge automatiquement le modèle sur LM Studio / Ollama avant inférence.
    #[serde(default)]
    pub auto_manage_models: bool,
    /// Opt-in (défaut `false`) : si `true` avec `auto_manage_models: true`, décharge les autres modèles en VRAM avant chargement.
    #[serde(default)]
    pub exclusive_vram: bool,
    /// Longueur de contexte optionnelle transmise lors du chargement (LM Studio `context_length` / Ollama `num_ctx`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_length: Option<u32>,
    /// Active ou désactive Flash Attention au chargement (LM Studio `flash_attention`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flash_attention: Option<bool>,
}

/// Profil d'inférence résolu (après application du preset et de `inherit`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ResolvedModelProfile {
    pub role: InferenceRole,
    pub preset: String,
    pub protocol: InferenceProtocol,
    pub base_url: Option<String>,
    pub model: Option<String>,
    pub dimensions: Option<usize>,
    pub api_key_env: Option<String>,
    pub timeout_ms: u64,
    pub temperature: Option<f32>,
    pub max_tokens: Option<u32>,
    pub model_dir: Option<String>,
    #[serde(default)]
    pub auto_manage_models: bool,
    #[serde(default)]
    pub exclusive_vram: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_length: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flash_attention: Option<bool>,
}

impl ResolvedModelProfile {
    pub fn disabled(role: InferenceRole) -> Self {
        Self {
            role,
            preset: "off".to_string(),
            protocol: InferenceProtocol::Off,
            base_url: None,
            model: None,
            dimensions: None,
            api_key_env: None,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            temperature: None,
            max_tokens: None,
            model_dir: None,
            auto_manage_models: false,
            exclusive_vram: false,
            context_length: None,
            flash_attention: None,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.protocol != InferenceProtocol::Off
    }

    /// Empreinte courte déterministe (12 hex) pour versionner les collections Qdrant par modèle (D006).
    pub fn model_fingerprint(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.protocol.as_str().as_bytes());
        hasher.update(b"|");
        hasher.update(self.model.as_deref().unwrap_or("").as_bytes());
        hasher.update(b"|");
        hasher.update(self.dimensions.unwrap_or(0).to_string().as_bytes());
        let full = hex::encode(hasher.finalize());
        full.get(..12).unwrap_or(&full).to_string()
    }
}

#[derive(Debug, Clone, Deserialize)]
struct RawInferenceFile {
    version: u32,
    #[serde(default)]
    inference: RawInferenceBody,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct RawInferenceBody {
    #[serde(default)]
    code_embeddings: RawModelProfile,
    #[serde(default)]
    docs_embeddings: RawModelProfile,
    #[serde(default)]
    code_summarizer: RawModelProfile,
    #[serde(default)]
    advisor: RawModelProfile,
}

/// Configuration résolue des 4 profils d'inférence découplés d'un projet (D006).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct InferenceSpec {
    pub code_embeddings: ResolvedModelProfile,
    pub docs_embeddings: ResolvedModelProfile,
    pub code_summarizer: ResolvedModelProfile,
    pub advisor: ResolvedModelProfile,
}

impl Default for InferenceSpec {
    fn default() -> Self {
        Self {
            code_embeddings: ResolvedModelProfile::disabled(InferenceRole::CodeEmbeddings),
            docs_embeddings: ResolvedModelProfile::disabled(InferenceRole::DocsEmbeddings),
            code_summarizer: ResolvedModelProfile::disabled(InferenceRole::CodeSummarizer),
            advisor: ResolvedModelProfile::disabled(InferenceRole::Advisor),
        }
    }
}

impl InferenceSpec {
    pub fn load_from_file(path: &Path) -> Result<Self, PackError> {
        let bytes = std::fs::read(path)?;
        let raw: RawInferenceFile =
            serde_saphyr::from_slice(&bytes).map_err(|source| PackError::Yaml {
                path: path.to_path_buf(),
                message: source.to_string(),
            })?;
        Self::from_raw(raw)
    }

    pub fn parse_str(content: &str, source_path: &Path) -> Result<Self, PackError> {
        let raw: RawInferenceFile =
            serde_saphyr::from_str(content).map_err(|source| PackError::Yaml {
                path: source_path.to_path_buf(),
                message: source.to_string(),
            })?;
        Self::from_raw(raw)
    }

    fn from_raw(raw: RawInferenceFile) -> Result<Self, PackError> {
        if raw.version != 1 {
            return Err(PackError::InvalidInference(format!(
                "version d'inférence non supportée : {} (attendu : 1)",
                raw.version
            )));
        }

        let code_embeddings = resolve_profile(
            InferenceRole::CodeEmbeddings,
            &raw.inference.code_embeddings,
        )?;

        let docs_embeddings = if raw
            .inference
            .docs_embeddings
            .inherit
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("code_embeddings"))
        {
            let mut inherited = code_embeddings.clone();
            inherited.role = InferenceRole::DocsEmbeddings;
            inherited
        } else {
            resolve_profile(
                InferenceRole::DocsEmbeddings,
                &raw.inference.docs_embeddings,
            )?
        };

        let code_summarizer = resolve_profile(
            InferenceRole::CodeSummarizer,
            &raw.inference.code_summarizer,
        )?;
        let advisor = resolve_profile(InferenceRole::Advisor, &raw.inference.advisor)?;

        Ok(Self {
            code_embeddings,
            docs_embeddings,
            code_summarizer,
            advisor,
        })
    }
    /// Retourne le profil résolu correspondant au rôle demandé.
    pub fn profile_for_role(&self, role: InferenceRole) -> &ResolvedModelProfile {
        match role {
            InferenceRole::CodeEmbeddings => &self.code_embeddings,
            InferenceRole::DocsEmbeddings => &self.docs_embeddings,
            InferenceRole::CodeSummarizer => &self.code_summarizer,
            InferenceRole::Advisor => &self.advisor,
        }
    }
}

fn resolve_profile(
    role: InferenceRole,
    raw: &RawModelProfile,
) -> Result<ResolvedModelProfile, PackError> {
    let preset_raw = raw.preset.as_deref().unwrap_or("off").trim();
    let (default_proto, default_url) = preset_defaults(preset_raw);

    let protocol = raw.protocol.unwrap_or(default_proto);
    let base_url = raw
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| default_url.map(str::to_string));

    if protocol != InferenceProtocol::Off
        && protocol != InferenceProtocol::OnnxEmbedded
        && raw.model.as_deref().map(str::trim).unwrap_or("").is_empty()
    {
        return Err(PackError::InvalidInference(format!(
            "le profil {:?} ({:?}) doit spécifier un nom de 'model'",
            role, protocol
        )));
    }

    Ok(ResolvedModelProfile {
        role,
        preset: preset_raw.to_string(),
        protocol,
        base_url,
        model: raw.model.as_deref().map(str::trim).map(str::to_string),
        dimensions: raw.dimensions,
        api_key_env: raw
            .api_key_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        timeout_ms: raw
            .timeout_ms
            .unwrap_or(DEFAULT_TIMEOUT_MS)
            .clamp(500, 120_000),
        temperature: raw.temperature,
        max_tokens: raw.max_tokens,
        model_dir: raw.model_dir.clone(),
        auto_manage_models: raw.auto_manage_models,
        exclusive_vram: raw.exclusive_vram,
        context_length: raw.context_length,
        flash_attention: raw.flash_attention,
    })
}

fn preset_defaults(preset: &str) -> (InferenceProtocol, Option<&'static str>) {
    match preset.to_ascii_lowercase().as_str() {
        "lmstudio" => (
            InferenceProtocol::OpenaiCompat,
            Some("http://host.docker.internal:1234/v1"),
        ),
        "vllm" | "llamacpp" | "llama.cpp" | "llama-cpp" | "openai_compat" | "localai"
        | "litellm" => (
            InferenceProtocol::OpenaiCompat,
            Some("http://host.docker.internal:8000/v1"),
        ),
        "openai" => (
            InferenceProtocol::OpenaiCompat,
            Some("https://api.openai.com/v1"),
        ),
        "openrouter" => (
            InferenceProtocol::OpenaiCompat,
            Some("https://openrouter.ai/api/v1"),
        ),
        "mistral" => (
            InferenceProtocol::OpenaiCompat,
            Some("https://api.mistral.ai/v1"),
        ),
        "voyage" => (
            InferenceProtocol::OpenaiCompat,
            Some("https://api.voyageai.com/v1"),
        ),
        "groq" => (
            InferenceProtocol::OpenaiCompat,
            Some("https://api.groq.com/openai/v1"),
        ),
        "deepseek" => (
            InferenceProtocol::OpenaiCompat,
            Some("https://api.deepseek.com/v1"),
        ),
        "ollama" => (
            InferenceProtocol::Ollama,
            Some("http://host.docker.internal:11434"),
        ),
        "anthropic" => (
            InferenceProtocol::Anthropic,
            Some("https://api.anthropic.com"),
        ),
        "gemini" => (
            InferenceProtocol::Gemini,
            Some("https://generativelanguage.googleapis.com/v1beta"),
        ),
        "azure_openai" => (InferenceProtocol::AzureOpenai, None),
        "cohere" => (InferenceProtocol::Cohere, Some("https://api.cohere.com/v2")),
        "huggingface" | "huggingface_tei" | "tei" => (InferenceProtocol::Huggingface, None),
        "onnx" | "onnx_embedded" => (InferenceProtocol::OnnxEmbedded, None),
        _ => (InferenceProtocol::Off, None),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use crate::inference::InferenceProtocol;

    use super::InferenceSpec;

    #[test]
    fn resolves_presets_inheritance_and_model_fingerprint() {
        let yaml = r#"
version: 1
inference:
  code_embeddings:
    preset: lmstudio
    model: "nomic-embed-code"
    dimensions: 768
  docs_embeddings:
    inherit: code_embeddings
  advisor:
    preset: ollama
    model: "qwen2.5-coder:14b"
"#;
        let spec = InferenceSpec::parse_str(yaml, Path::new("inference.yaml")).expect("parse");
        assert_eq!(
            spec.code_embeddings.protocol,
            InferenceProtocol::OpenaiCompat
        );
        assert_eq!(
            spec.code_embeddings.base_url.as_deref(),
            Some("http://host.docker.internal:1234/v1")
        );
        assert_eq!(
            spec.docs_embeddings.model.as_deref(),
            Some("nomic-embed-code")
        );
        assert_eq!(
            spec.docs_embeddings.model_fingerprint(),
            spec.code_embeddings.model_fingerprint()
        );
        assert_eq!(spec.advisor.protocol, InferenceProtocol::Ollama);
        assert!(!spec.code_summarizer.is_enabled());

        let mut modified = spec.code_embeddings.clone();
        modified.model = Some("voyage-code-3".to_string());
        assert_ne!(
            modified.model_fingerprint(),
            spec.code_embeddings.model_fingerprint()
        );
    }
}
