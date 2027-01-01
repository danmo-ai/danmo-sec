use std::sync::Arc;

use agent_core::SubmitRun;
use agent_runtime::{ChatProvider, RunError};
use async_trait::async_trait;
use danmo_agent::{AgentError, ProviderPreparation, RunProviderFactory};
use model_client::{
    dialect::MaxTokensField,
    metadata::{ApiMetadata, Capabilities, Modalities, ModelMetadata},
    Credential, LlmClient, Protocol, ProviderMetadata, ProviderModelMetadata, ResolveOptions,
    Resolver, RetryPolicy,
};
use model_types::{ChatRequest, ChatResponse, GenerationOptions, ModelProfile};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::{skill_manifest, AgentRunnerError};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelConfig {
    pub provider_id: String,
    pub model_id: String,
    pub base_url: String,
    pub api_key_env: String,
    pub context_window: u64,
    pub max_output_tokens: u64,
}

impl ModelConfig {
    pub fn from_env() -> Result<Self, AgentRunnerError> {
        let model_id = required_env("SEC_MODEL_ID")?;
        let base_url = required_env("SEC_MODEL_BASE_URL")?;
        let config = Self {
            provider_id: "default".into(),
            model_id,
            base_url,
            api_key_env: "SEC_MODEL_API_KEY".into(),
            context_window: 128_000,
            max_output_tokens: 8_192,
        };
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), AgentRunnerError> {
        if self.provider_id.trim().is_empty() || self.model_id.trim().is_empty() {
            return Err(AgentRunnerError::Configuration(
                "model provider and model ID are required".into(),
            ));
        }
        let url = url::Url::parse(&self.base_url)
            .map_err(|error| AgentRunnerError::Configuration(error.to_string()))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(AgentRunnerError::Configuration(
                "model base URL must use http or https".into(),
            ));
        }
        if self.context_window == 0 || self.max_output_tokens == 0 {
            return Err(AgentRunnerError::Configuration(
                "model token limits must be positive".into(),
            ));
        }
        Ok(())
    }
}

fn required_env(name: &str) -> Result<String, AgentRunnerError> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| AgentRunnerError::Configuration(format!("{name} is required")))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FrozenModel {
    version: u32,
    config: ModelConfig,
    skill_version: String,
    skill_hash: String,
}

pub(crate) struct SecProviderFactory {
    config: ModelConfig,
    http: reqwest::Client,
}

impl SecProviderFactory {
    pub(crate) fn new(config: ModelConfig) -> Self {
        Self {
            config,
            http: reqwest::Client::new(),
        }
    }
}

#[async_trait]
impl RunProviderFactory for SecProviderFactory {
    async fn provider_for(
        &self,
        run: &SubmitRun,
        snapshot: Option<&Value>,
    ) -> Result<ProviderPreparation, AgentError> {
        let frozen = snapshot
            .cloned()
            .map(serde_json::from_value::<FrozenModel>)
            .transpose()
            .map_err(|error| AgentError::Provider(error.to_string()))?
            .filter(|frozen| frozen.version == 1);
        let config = frozen
            .as_ref()
            .map_or(&self.config, |frozen| &frozen.config);
        if config.provider_id != run.model.provider_config_id
            || config.model_id != run.model.model_id
        {
            return Err(AgentError::Provider(
                "run model does not match the frozen model configuration".into(),
            ));
        }
        config
            .validate()
            .map_err(|error| AgentError::Provider(error.to_string()))?;
        let metadata = metadata(config);
        let mut resolved = Resolver::builtin()
            .resolve_metadata(metadata, ResolveOptions::default())
            .map_err(|error| AgentError::Provider(error.to_string()))?;
        if resolved.protocol == Protocol::OpenAiChat {
            resolved.dialect_spec.request.max_tokens_field = Some(MaxTokensField::MaxTokens);
        }
        let mut builder = LlmClient::builder(resolved)
            .http_client(self.http.clone())
            .retry_policy(RetryPolicy::disabled());
        if let Ok(secret) = std::env::var(&config.api_key_env) {
            if !secret.trim().is_empty() {
                builder = builder.credential(Credential::bearer(secret));
            }
        }
        let client = builder
            .build()
            .map_err(|error| AgentError::Provider(error.to_string()))?;
        let snapshot = serde_json::to_value(FrozenModel {
            version: 1,
            config: config.clone(),
            skill_version: skill_manifest().version,
            skill_hash: skill_manifest().hash,
        })
        .map_err(|error| AgentError::Provider(error.to_string()))?;
        Ok(ProviderPreparation {
            provider: Arc::new(LlmRunChatProvider { client }),
            profile: ModelProfile {
                context_window: config.context_window,
                max_output_tokens: config.max_output_tokens,
                supports_tools: Some(true),
                ..Default::default()
            },
            generation: GenerationOptions::default(),
            snapshot: Some(snapshot),
        })
    }
}

fn metadata(config: &ModelConfig) -> ProviderModelMetadata {
    ProviderModelMetadata {
        provider: ProviderMetadata {
            id: config.provider_id.clone(),
            name: "Danmo Sec configured provider".into(),
            api: Some(config.base_url.clone()),
            npm: None,
            env: vec![config.api_key_env.clone()],
            extra: serde_json::Map::default(),
        },
        model: ModelMetadata {
            id: config.model_id.clone(),
            canonical_id: None,
            name: config.model_id.clone(),
            release_date: "2026-01-01".into(),
            status: None,
            modalities: Modalities {
                input: vec!["text".into()],
                output: vec!["text".into()],
            },
            capabilities: Capabilities {
                tool_call: Some(true),
                ..Default::default()
            },
            limit: None,
            cost: None,
            api: vec![ApiMetadata {
                protocol: "chat-completions".into(),
                base_url: Some(config.base_url.clone()),
                ..Default::default()
            }],
            recommended_api: Some("chat-completions".into()),
            provider: None,
            extra: serde_json::Map::default(),
        },
    }
}

struct LlmRunChatProvider {
    client: LlmClient,
}

#[async_trait]
impl ChatProvider for LlmRunChatProvider {
    async fn chat(
        &self,
        request: ChatRequest,
        cancellation: CancellationToken,
    ) -> Result<ChatResponse, RunError> {
        if cancellation.is_cancelled() {
            return Err(RunError::Cancelled);
        }
        self.client
            .chat_cancellable(request, &cancellation)
            .await
            .map_err(|error| {
                if cancellation.is_cancelled() {
                    RunError::Cancelled
                } else {
                    RunError::Llm(error.to_string())
                }
            })
    }
}
