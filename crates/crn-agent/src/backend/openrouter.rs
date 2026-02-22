use super::{AiBackend, AiResponse, ConvMessage, ToolCall, ToolDef};
use anyhow::{bail, Result};
use async_trait::async_trait;
use serde_json::{json, Value};
use uuid::Uuid;

pub struct OpenRouterBackend {
    client: reqwest::Client,
    api_key: String,
    model: String,
}

impl OpenRouterBackend {
    pub fn new(api_key: String, model: String) -> Self {
        Self {
            client: reqwest::Client::new(),
            api_key,
            model,
        }
    }

    /// Convert history to OpenAI-compatible message format.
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
                        let oai_tool_calls: Vec<Value> = tool_calls
                            .iter()
                            .map(|tc| {
                                json!({
                                    "id": tc.id,
                                    "type": "function",
                                    "function": {
                                        "name": tc.name,
                                        "arguments": tc.arguments.to_string()
                                    }
                                })
                            })
                            .collect();

                        msgs.push(json!({
                            "role": "assistant",
                            "content": text.as_deref().unwrap_or(""),
                            "tool_calls": oai_tool_calls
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

    /// Convert ToolDef list to OpenAI function format.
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
impl AiBackend for OpenRouterBackend {
    fn label(&self) -> &str {
        "OpenRouter"
    }

    async fn chat(
        &self,
        system: &str,
        history: &[ConvMessage],
        tools: &[ToolDef],
    ) -> Result<AiResponse> {
        let messages = Self::build_messages(system, history);
        let oai_tools = Self::build_tools(tools);

        // `require_parameters: true` tells OpenRouter to only route to providers
        // that support function/tool calling — without it you get a 404 from
        // providers that silently drop the `tools` field.
        let body = json!({
            "model": self.model,
            "messages": messages,
            "tools": oai_tools,
            "tool_choice": "auto",
            "provider": {
                "require_parameters": true
            }
        });

        let resp = self
            .client
            .post("https://openrouter.ai/api/v1/chat/completions")
            .bearer_auth(&self.api_key)
            .header("HTTP-Referer", "https://github.com/crn")
            .header("X-Title", "crn AI Agent")
            .json(&body)
            .send()
            .await?;

        let status = resp.status();
        let json: Value = resp.json().await?;

        if !status.is_success() {
            let err = json["error"]["message"]
                .as_str()
                .unwrap_or("unknown error");
            bail!("OpenRouter API error {}: {}", status, err);
        }

        parse_openai_response(json)
    }
}

pub(super) fn parse_openai_response(json: Value) -> Result<AiResponse> {
    let choice = &json["choices"][0]["message"];

    let text = choice["content"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    let raw_tool_calls = choice["tool_calls"].as_array();

    match raw_tool_calls {
        None => Ok(AiResponse::Text(text.unwrap_or_default())),
        Some(calls) if calls.is_empty() => Ok(AiResponse::Text(text.unwrap_or_default())),
        Some(calls) => {
            let tool_calls = calls
                .iter()
                .map(|tc| {
                    let id = tc["id"].as_str().unwrap_or("").to_string();
                    let id = if id.is_empty() {
                        Uuid::new_v4().to_string()
                    } else {
                        id
                    };

                    let args_str = tc["function"]["arguments"].as_str().unwrap_or("{}");
                    let arguments: Value =
                        serde_json::from_str(args_str).unwrap_or(json!({}));

                    ToolCall {
                        id,
                        name: tc["function"]["name"]
                            .as_str()
                            .unwrap_or("")
                            .to_string(),
                        arguments,
                    }
                })
                .collect();

            Ok(AiResponse::ToolCalls { text, calls: tool_calls })
        }
    }
}
