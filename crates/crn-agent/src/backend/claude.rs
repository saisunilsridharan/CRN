use super::{AiBackend, AiResponse, ConvMessage, ToolCall, ToolDef};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use serde_json::{json, Value};
use uuid::Uuid;

pub struct ClaudeBackend {
    client: reqwest::Client,
    api_key: String,
    model: String,
}

impl ClaudeBackend {
    pub fn new(api_key: String, model: String) -> Self {
        Self {
            client: reqwest::Client::new(),
            api_key,
            model,
        }
    }

    /// Convert our unified history into Claude's message array.
    fn build_messages(history: &[ConvMessage]) -> Vec<Value> {
        let mut msgs: Vec<Value> = Vec::new();

        for msg in history {
            match msg {
                ConvMessage::User(text) => {
                    msgs.push(json!({
                        "role": "user",
                        "content": text
                    }));
                }

                ConvMessage::Assistant { text, tool_calls } => {
                    let mut content: Vec<Value> = Vec::new();

                    if let Some(t) = text {
                        if !t.is_empty() {
                            content.push(json!({"type": "text", "text": t}));
                        }
                    }

                    for tc in tool_calls {
                        content.push(json!({
                            "type": "tool_use",
                            "id": tc.id,
                            "name": tc.name,
                            "input": tc.arguments
                        }));
                    }

                    if !content.is_empty() {
                        msgs.push(json!({"role": "assistant", "content": content}));
                    }
                }

                ConvMessage::ToolResult {
                    call_id,
                    content,
                    ..
                } => {
                    // Tool results are grouped into a single user message after the assistant turn.
                    // Merge consecutive tool results into one user message.
                    let result_block = json!({
                        "type": "tool_result",
                        "tool_use_id": call_id,
                        "content": content
                    });

                    if let Some(last) = msgs.last_mut() {
                        if last["role"] == "user" {
                            if let Some(arr) = last["content"].as_array_mut() {
                                arr.push(result_block);
                                continue;
                            }
                        }
                    }
                    msgs.push(json!({
                        "role": "user",
                        "content": [result_block]
                    }));
                }
            }
        }

        msgs
    }

    /// Convert our ToolDef list to Claude's tools format.
    fn build_tools(tools: &[ToolDef]) -> Vec<Value> {
        tools
            .iter()
            .map(|t| {
                json!({
                    "name": t.name,
                    "description": t.description,
                    "input_schema": t.parameters
                })
            })
            .collect()
    }
}

#[async_trait]
impl AiBackend for ClaudeBackend {
    fn label(&self) -> &str {
        "Claude API"
    }

    async fn chat(
        &self,
        system: &str,
        history: &[ConvMessage],
        tools: &[ToolDef],
    ) -> Result<AiResponse> {
        let messages = Self::build_messages(history);
        let claude_tools = Self::build_tools(tools);

        let body = json!({
            "model": self.model,
            "max_tokens": 4096,
            "system": system,
            "tools": claude_tools,
            "messages": messages
        });

        let resp = self
            .client
            .post("https://api.anthropic.com/v1/messages")
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", "2023-06-01")
            .header("content-type", "application/json")
            .json(&body)
            .send()
            .await?;

        let status = resp.status();
        let json: Value = resp.json().await?;

        if !status.is_success() {
            let err = json["error"]["message"]
                .as_str()
                .unwrap_or("unknown error");
            bail!("Claude API error {}: {}", status, err);
        }

        parse_claude_response(json)
    }
}

fn parse_claude_response(json: Value) -> Result<AiResponse> {
    let content = json["content"]
        .as_array()
        .ok_or_else(|| anyhow!("Missing content array in Claude response"))?;

    let mut text_parts: Vec<String> = Vec::new();
    let mut tool_calls: Vec<ToolCall> = Vec::new();

    for block in content {
        match block["type"].as_str() {
            Some("text") => {
                if let Some(t) = block["text"].as_str() {
                    text_parts.push(t.to_string());
                }
            }
            Some("tool_use") => {
                let id = block["id"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                let id = if id.is_empty() {
                    Uuid::new_v4().to_string()
                } else {
                    id
                };

                tool_calls.push(ToolCall {
                    id,
                    name: block["name"].as_str().unwrap_or("").to_string(),
                    arguments: block["input"].clone(),
                });
            }
            _ => {}
        }
    }

    let combined_text = text_parts.join("\n").trim().to_string();
    let text = if combined_text.is_empty() {
        None
    } else {
        Some(combined_text)
    };

    if tool_calls.is_empty() {
        Ok(AiResponse::Text(text.unwrap_or_default()))
    } else {
        Ok(AiResponse::ToolCalls {
            text,
            calls: tool_calls,
        })
    }
}
