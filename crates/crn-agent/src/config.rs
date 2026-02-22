use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub server: ServerConfig,
    pub ai: AiConfig,
    pub ollama: OllamaConfig,
    pub openrouter: OpenRouterConfig,
    pub claude: ClaudeConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiConfig {
    /// Active backend: "ollama" | "openrouter" | "claude"
    pub backend: String,
    /// Override model for the selected backend (optional).
    pub model: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OllamaConfig {
    pub url: String,
    pub model: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenRouterConfig {
    pub api_key: String,
    pub model: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaudeConfig {
    pub api_key: String,
    pub model: String,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            server: ServerConfig {
                url: "http://localhost:8080".into(),
            },
            ai: AiConfig {
                backend: "claude".into(),
                model: None,
            },
            ollama: OllamaConfig {
                url: "http://localhost:11434".into(),
                model: "llama3.1".into(),
            },
            openrouter: OpenRouterConfig {
                api_key: String::new(),
                model: "anthropic/claude-3.5-sonnet".into(),
            },
            claude: ClaudeConfig {
                api_key: String::new(),
                model: "claude-sonnet-4-6".into(),
            },
        }
    }
}

impl AgentConfig {
    /// Load config from a TOML file.  Falls back to defaults if the file
    /// doesn't exist, then overlays environment variables on top.
    pub fn load(path: Option<&str>) -> Result<Self> {
        let mut cfg = AgentConfig::default();

        let file_path: Option<PathBuf> = path
            .map(PathBuf::from)
            .or_else(|| default_config_path());

        if let Some(p) = file_path {
            if p.exists() {
                let text = std::fs::read_to_string(&p)?;
                cfg = toml::from_str(&text)?;
            }
        }

        // Environment variable overrides (highest priority)
        if let Ok(v) = std::env::var("ANTHROPIC_API_KEY") {
            cfg.claude.api_key = v;
        }
        if let Ok(v) = std::env::var("OPENROUTER_API_KEY") {
            cfg.openrouter.api_key = v;
        }
        if let Ok(v) = std::env::var("OLLAMA_URL") {
            cfg.ollama.url = v;
        }
        if let Ok(v) = std::env::var("CRN_AGENT_BACKEND") {
            cfg.ai.backend = v;
        }
        if let Ok(v) = std::env::var("CRN_SERVER_URL") {
            cfg.server.url = v;
        }

        Ok(cfg)
    }

    /// Validate that the selected backend has a usable API key / URL.
    pub fn validate(&self) -> Result<()> {
        match self.ai.backend.as_str() {
            "claude" => {
                if self.claude.api_key.is_empty() {
                    bail!(
                        "Claude backend selected but no API key found.\n\
                         Set ANTHROPIC_API_KEY env var or add claude.api_key to the config file."
                    );
                }
            }
            "openrouter" => {
                if self.openrouter.api_key.is_empty() {
                    bail!(
                        "OpenRouter backend selected but no API key found.\n\
                         Set OPENROUTER_API_KEY env var or add openrouter.api_key to the config file."
                    );
                }
            }
            "ollama" => {
                // No key needed – just verify the URL looks reasonable.
                if self.ollama.url.is_empty() {
                    bail!("Ollama URL is empty. Set OLLAMA_URL or configure ollama.url.");
                }
            }
            other => bail!(
                "Unknown AI backend '{other}'. Choose: ollama, openrouter, claude"
            ),
        }
        Ok(())
    }

    /// Effective model for the selected backend (CLI override wins).
    pub fn effective_model(&self) -> &str {
        if let Some(ref m) = self.ai.model {
            return m.as_str();
        }
        match self.ai.backend.as_str() {
            "claude" => &self.claude.model,
            "openrouter" => &self.openrouter.model,
            _ => &self.ollama.model,
        }
    }
}

/// Config file location: %APPDATA%\crn-agent\config.toml on Windows,
/// ~/.config/crn-agent/config.toml elsewhere.
fn default_config_path() -> Option<PathBuf> {
    let base = dirs::config_dir()?;
    Some(base.join("crn-agent").join("config.toml"))
}

/// Write a starter config file to the default location so the user can edit it.
pub fn write_example_config() -> Result<PathBuf> {
    let path = default_config_path()
        .ok_or_else(|| anyhow::anyhow!("Could not determine config directory"))?;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let example = r#"# crn-agent configuration
# Edit this file to set your API keys and preferences.

[server]
url = "http://localhost:8080"   # crn-server address

[ai]
# Choose your AI backend: "claude" | "openrouter" | "ollama"
backend = "claude"
# Optionally override the model (comment out to use the backend default)
# model = "claude-sonnet-4-6"

[claude]
api_key = ""                    # or set ANTHROPIC_API_KEY env var
model   = "claude-sonnet-4-6"

[openrouter]
api_key = ""                    # or set OPENROUTER_API_KEY env var
model   = "anthropic/claude-3.5-sonnet"

[ollama]
url   = "http://localhost:11434"
model = "llama3.1"              # any tool-capable model (qwen2.5, mistral-nemo, etc.)
"#;

    std::fs::write(&path, example)?;
    Ok(path)
}
