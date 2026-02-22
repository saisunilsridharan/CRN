use super::{openrouter::parse_openai_response, AiBackend, AiResponse, ConvMessage, ToolDef};
use anyhow::{bail, Result};
use async_trait::async_trait;
use serde_json::{json, Value};

pub struct OllamaBackend {
    client: reqwest::Client,
    base_url: String,
    model: String,
}

impl OllamaBackend {
    pub fn new(base_url: String, model: String) -> Self {
        Self {
            client: reqwest::Client::new(),
            base_url,
            model,
        }
    }

    /// Build OpenAI-compatible messages (Ollama uses the same format).
    fn build_messages(system: &str, history: &[ConvMessage]) -> Vec<Value> {
        let mut msgs = vec![json!({"role": "system", "content": system})];

        for msg in history {
            match msg {
                ConvMessage::User(text) => {
                    msgs.push(json!({"role": "user", "content": text}));
                }

                ConvMessage::Assistant { text, tool_calls } => {
                    if tool_calls.is_empty() {
                        msgs.push(json!({
                            "role": "assistant",
                            "content": text.as_deref().unwrap_or("")
                        }));
                    } else {
                        let tc_list: Vec<Value> = tool_calls
                            .iter()
                            .map(|tc| {
                                json!({
                                    "id": tc.id,
                                    "type": "function",
                                    "function": {
                                        "name": tc.name,
                                        "arguments": tc.arguments
                                    }
                                })
                            })
                            .collect();

                        msgs.push(json!({
                            "role": "assistant",
                            "content": text.as_deref().unwrap_or(""),
                            "tool_calls": tc_list
                        }));
                    }
                }

                ConvMessage::ToolResult {
                    call_id,
                    content,
                    ..
                } => {
                    msgs.push(json!({
                        "role": "tool",
                        "tool_call_id": call_id,
                        "content": content
                    }));
                }
            }
        }

        msgs
    }

    fn build_tools(tools: &[ToolDef]) -> Vec<Value> {
        tools
            .iter()
            .map(|t| {
                json!({
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters
                    }
                })
            })
            .collect()
    }
}

#[async_trait]
impl AiBackend for OllamaBackend {
    fn label(&self) -> &str {
        "Ollama (local)"
    }

    async fn chat(
        &self,
        system: &str,
        history: &[ConvMessage],
        tools: &[ToolDef],
    ) -> Result<AiResponse> {
        let messages = Self::build_messages(system, history);
        let ollama_tools = Self::build_tools(tools);

        let body = json!({
            "model": self.model,
            "stream": false,
            "messages": messages,
            "tools": ollama_tools
        });

        let url = format!("{}/api/chat", self.base_url.trim_end_matches('/'));
        let resp = self.client.post(&url).json(&body).send().await?;

        let status = resp.status();
        let json: Value = resp.json().await?;

        if !status.is_success() {
            let err = json["error"].as_str().unwrap_or("unknown error");
            bail!("Ollama error {}: {}", status, err);
        }

        // Ollama wraps the message under "message", not "choices[0].message".
        // Normalise to OpenAI shape so we can reuse the same parser.
        let normalised = json!({
            "choices": [{
                "message": json["message"]
            }]
        });

        parse_openai_response(normalised)
    }
}
