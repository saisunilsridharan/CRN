pub mod claude;
pub mod ollama;
pub mod openrouter;

use anyhow::Result;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

/// A tool definition in JSON Schema format (common to all backends).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDef {
    pub name: &'static str,
    pub description: &'static str,
    pub parameters: serde_json::Value,
}

/// A single tool call requested by the AI.
#[derive(Debug, Clone)]
pub struct ToolCall {
    /// Unique ID for correlating results back (generated if backend omits it).
    pub id: String,
    pub name: String,
    pub arguments: serde_json::Value,
}

/// A message in the conversation history.
#[derive(Debug, Clone)]
pub enum ConvMessage {
    /// Text message from the user.
    User(String),
    /// Response from the assistant (text, tool_calls, or both).
    Assistant {
        text: Option<String>,
        tool_calls: Vec<ToolCall>,
    },
    /// Result of a tool execution, sent back by the user role.
    ToolResult {
        call_id: String,
        #[allow(dead_code)]
        tool_name: String,
        content: String,
    },
}

/// The AI's response for a single turn.
#[derive(Debug)]
pub enum AiResponse {
    /// Pure text answer – conversation can stop here.
    Text(String),
    /// The AI wants to call one or more tools (may include leading text).
    ToolCalls {
        text: Option<String>,
        calls: Vec<ToolCall>,
    },
}

/// Common interface for every AI backend.
#[async_trait]
pub trait AiBackend: Send + Sync {
    /// Send the full conversation history and return the AI's next turn.
    async fn chat(
        &self,
        system: &str,
        history: &[ConvMessage],
        tools: &[ToolDef],
    ) -> Result<AiResponse>;

    /// Human-readable name shown in the UI.
    fn label(&self) -> &str;
}
