use dashmap::DashMap;
use crn_core::config::Config;
use crn_core::engine::ScanEngine;
use crn_core::models::{ScanEvent, ScanId, ScanRequest, ScanResult, ScanStatus};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::{broadcast, Mutex, RwLock};
use tokio_util::sync::CancellationToken;

/// Configuration for the embedded AI agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    /// AI backend to use: "claude" | "openrouter" | "ollama"
    pub backend: String,
    /// Model name (e.g. "claude-sonnet-4-6", "llama3.1", "google/gemma-3-12b-it:free")
    pub model: String,
    /// API key for Claude or OpenRouter (empty = use env var)
    pub api_key: String,
    /// Base URL for the Ollama server
    pub ollama_url: String,
    /// Tool-calling strategy:
    ///   "native"  – uses the `tools` API parameter (Claude, OpenAI, GPT-4o, etc.)
    ///   "prompt"  – embeds tool list in the system prompt and parses <tool>…</tool> tags
    ///               (works with any text model: Gemma, Llama, Mistral free tiers, etc.)
    pub tool_mode: String,
}

impl Default for AgentConfig {
    fn default() -> Self {
        // Try to pick up env-var API keys so users don't have to configure via UI
        let (backend, api_key) = if let Ok(k) = std::env::var("ANTHROPIC_API_KEY") {
            ("claude".into(), k)
        } else if let Ok(k) = std::env::var("OPENROUTER_API_KEY") {
            ("openrouter".into(), k)
        } else {
            (
                std::env::var("CRN_AGENT_BACKEND").unwrap_or_else(|_| "claude".into()),
                String::new(),
            )
        };

        let model = match backend.as_str() {
            "openrouter" => "anthropic/claude-3.5-sonnet".into(),
            "ollama" => std::env::var("OLLAMA_MODEL").unwrap_or_else(|_| "llama3.1".into()),
            _ => "claude-sonnet-4-6".into(),
        };

        Self {
            backend,
            model,
            api_key,
            ollama_url: std::env::var("OLLAMA_URL")
                .unwrap_or_else(|_| "http://localhost:11434".into()),
            tool_mode: "native".into(),
        }
    }
}

pub struct AppState {
    pub config: Config,
    pub engine: ScanEngine,
    pub scans: DashMap<ScanId, ScanHandle>,
    /// Shared AI agent configuration (readable/writable from the config API).
    pub agent_config: Arc<RwLock<AgentConfig>>,
}

pub struct ScanHandle {
    pub request: ScanRequest,
    pub event_tx: broadcast::Sender<ScanEvent>,
    pub result: Arc<Mutex<Option<ScanResult>>>,
    pub started_at: chrono::DateTime<chrono::Utc>,
    pub status: Arc<Mutex<ScanStatus>>,
    pub cancel_token: CancellationToken,
}

impl AppState {
    pub fn new(config: Config) -> Self {
        let engine = ScanEngine::new(config.clone());
        Self {
            config,
            engine,
            scans: DashMap::new(),
            agent_config: Arc::new(RwLock::new(AgentConfig::default())),
        }
    }

    pub fn start_scan(&self, request: ScanRequest) -> Result<ScanId, String> {
        let session = self.engine.run(request.clone()).map_err(|e| e.to_string())?;

        let scan_id = session.scan_id;
        let cancel_token = session.cancel_token.clone();
        let result_store = Arc::new(Mutex::new(None));
        let result_store_clone = result_store.clone();
        let status = Arc::new(Mutex::new(ScanStatus::Running));
        let status_clone = status.clone();

        let event_tx = session.event_tx;

        let handle = session.join_handle;
        tokio::spawn(async move {
            if let Ok(result) = handle.await {
                *status_clone.lock().await = result.status;
                *result_store_clone.lock().await = Some(result);
            }
        });

        let scan_handle = ScanHandle {
            request,
            event_tx,
            result: result_store,
            started_at: chrono::Utc::now(),
            status,
            cancel_token,
        };

        self.scans.insert(scan_id, scan_handle);
        Ok(scan_id)
    }
}
