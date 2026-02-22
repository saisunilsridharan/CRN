//! AI agent API: configuration and streaming chat endpoint.
//!
//! POST /api/v1/agent/chat  → SSE stream (thinking / tool_call / tool_result / text / error / done)
//! GET  /api/v1/agent/config → current config (API key masked)
//! POST /api/v1/agent/config → update config

use crate::state::{AgentConfig, AppState};
use async_stream::stream;
use axum::{
    extract::State,
    http::StatusCode,
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse,
    },
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{convert::Infallible, sync::Arc};
use tokio_stream::Stream;

// ─── System prompt ────────────────────────────────────────────────────────────

const SYSTEM: &str = r#"You are the CNR AI Agent — the built-in intelligence of CNR (Computer Network Reconnaissance), a Rust-based network analysis platform.
You help users perform network scanning, diagnostics, and analysis through natural language.

Available capabilities (via tools):
- Port scanning: TCP connect, SYN stealth, UDP – single hosts, IP ranges, CIDR blocks
- Service/version detection (banner grabbing) and OS fingerprinting
- Network diagnostics: ping, DNS lookup, traceroute, speed test
- Network interface info and scan history management
- Network device discovery: find all devices on the local LAN (IP, MAC, hostname, vendor)
- TLS certificate inspection: validity, SANs, chain, fingerprints

Guidelines:
- Use start_scan then wait_for_scan to get complete results.
- Summarise findings clearly: open ports, services, OS guess.
- Warn when SYN/UDP scans may need administrator privileges.
- Keep responses concise. If the server can't be reached, say so."#;

// ─── Tool definitions (JSON Schema) ──────────────────────────────────────────

fn tool_defs() -> Vec<Value> {
    vec![
        json!({
            "name": "start_scan",
            "description": "Start a network port scan. Returns a scan_id; use wait_for_scan to get results.",
            "parameters": {
                "type": "object",
                "properties": {
                    "targets":           { "type": "array", "items": {"type":"string"}, "description": "IPs, hostnames, or CIDR ranges" },
                    "ports":             { "type": "string", "description": "Port spec: '80,443' or '1-1024' (default: '1-1024')" },
                    "scan_type":         { "type": "string", "enum": ["tcp_connect","syn","udp"], "description": "Scan method (default: tcp_connect)" },
                    "service_detection": { "type": "boolean", "description": "Enable banner grabbing (default: false)" },
                    "os_detection":      { "type": "boolean", "description": "Enable OS fingerprinting (default: false)" },
                    "timeout_ms":        { "type": "integer", "description": "Connection timeout ms (default: 800)" },
                    "concurrency":       { "type": "integer", "description": "Max parallel connections (default: 256)" }
                },
                "required": ["targets"]
            }
        }),
        json!({
            "name": "wait_for_scan",
            "description": "Poll until a scan completes and return full results.",
            "parameters": {
                "type": "object",
                "properties": {
                    "scan_id":      { "type": "string", "description": "UUID from start_scan" },
                    "timeout_secs": { "type": "integer", "description": "Max wait seconds (default: 120)" }
                },
                "required": ["scan_id"]
            }
        }),
        json!({
            "name": "list_scans",
            "description": "List all past and current scans.",
            "parameters": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "get_scan",
            "description": "Get status and results of a specific scan.",
            "parameters": {
                "type": "object",
                "properties": {
                    "scan_id": { "type": "string", "description": "Scan UUID" }
                },
                "required": ["scan_id"]
            }
        }),
        json!({
            "name": "cancel_scan",
            "description": "Cancel a running scan.",
            "parameters": {
                "type": "object",
                "properties": {
                    "scan_id": { "type": "string", "description": "Scan UUID to cancel" }
                },
                "required": ["scan_id"]
            }
        }),
        json!({
            "name": "get_network_info",
            "description": "Get local network info: hostname, public IP, gateway, DNS, interfaces.",
            "parameters": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "ping",
            "description": "ICMP ping a host and return RTT statistics.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Hostname or IP" },
                    "count":  { "type": "integer", "description": "Number of pings (default: 4)" }
                },
                "required": ["target"]
            }
        }),
        json!({
            "name": "dns_lookup",
            "description": "Resolve a hostname to its IP addresses.",
            "parameters": {
                "type": "object",
                "properties": {
                    "hostname": { "type": "string", "description": "Hostname to resolve" }
                },
                "required": ["hostname"]
            }
        }),
        json!({
            "name": "traceroute",
            "description": "Trace the network path to a target.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target":    { "type": "string", "description": "Hostname or IP" },
                    "max_hops":  { "type": "integer", "description": "Max hops (default: 30)" }
                },
                "required": ["target"]
            }
        }),
        json!({
            "name": "speedtest",
            "description": "Run a download speed test via Cloudflare.",
            "parameters": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "check_cert",
            "description": "Inspect the X.509 TLS certificate chain for a host. Returns subject, issuer, validity dates, SANs, key usage, fingerprints, and the full chain depth. Use this to check if a certificate is expired, self-signed, or misconfigured.",
            "parameters": {
                "type": "object",
                "properties": {
                    "host": { "type": "string", "description": "Hostname or IP to connect to" },
                    "port": { "type": "integer", "description": "TLS port (default: 443)" }
                },
                "required": ["host"]
            }
        }),
        json!({
            "name": "discover_network",
            "description": "Discover all devices on the local network (NetCut-style). Ping-sweeps the /24 subnet, reads the ARP table, resolves hostnames, and identifies device vendors from MAC OUI. Returns IP, MAC, hostname, vendor, and flags for gateway/local machine.",
            "parameters": { "type": "object", "properties": {} }
        }),
    ]
}

// ─── Internal conversation types ─────────────────────────────────────────────

#[derive(Clone)]
struct ToolCall {
    id: String,
    name: String,
    args: Value,
}

#[derive(Clone)]
enum InternalMsg {
    User(String),
    Assistant {
        text: Option<String>,
        tool_calls: Vec<ToolCall>,
    },
    ToolResult {
        call_id: String,
        #[allow(dead_code)]
        tool_name: String,
        content: String,
    },
}

enum AiResp {
    Text(String),
    ToolCalls {
        text: Option<String>,
        calls: Vec<ToolCall>,
    },
}

// ─── Request / Response types ─────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct ChatReq {
    /// Simple text-only conversation history from the browser.
    history: Vec<SimpleMsg>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct SimpleMsg {
    pub role: String,    // "user" | "assistant"
    pub content: String,
}

#[derive(Deserialize)]
pub struct ConfigUpdateReq {
    pub backend: Option<String>,
    pub model: Option<String>,
    pub api_key: Option<String>,
    pub ollama_url: Option<String>,
    pub tool_mode: Option<String>,
}

// ─── HTTP Handlers ────────────────────────────────────────────────────────────

/// GET /api/v1/agent/config  → current config (API key masked)
pub async fn get_config(State(state): State<Arc<AppState>>) -> Json<Value> {
    let cfg = state.agent_config.read().await;
    Json(json!({
        "backend":     cfg.backend,
        "model":       cfg.model,
        "api_key_set": !cfg.api_key.is_empty(),
        "ollama_url":  cfg.ollama_url,
        "tool_mode":   cfg.tool_mode,
    }))
}

/// POST /api/v1/agent/config  → update config
pub async fn update_config(
    State(state): State<Arc<AppState>>,
    Json(body): Json<ConfigUpdateReq>,
) -> impl IntoResponse {
    let mut cfg = state.agent_config.write().await;

    if let Some(b) = body.backend {
        cfg.backend = b;
    }
    if let Some(m) = body.model {
        cfg.model = m;
    }
    if let Some(k) = body.api_key {
        cfg.api_key = k;
    }
    if let Some(u) = body.ollama_url {
        cfg.ollama_url = u;
    }
    if let Some(t) = body.tool_mode {
        cfg.tool_mode = t;
    }

    StatusCode::OK
}

/// POST /api/v1/agent/chat  → SSE stream
pub async fn chat(
    State(state): State<Arc<AppState>>,
    Json(body): Json<ChatReq>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let cfg = state.agent_config.read().await.clone();
    let server_port = state.config.server.port;
    let history = body.history;

    let s = stream! {
        // Convert simple browser history to internal format
        let mut internal: Vec<InternalMsg> = history
            .into_iter()
            .map(|m| {
                if m.role == "user" {
                    InternalMsg::User(m.content)
                } else {
                    InternalMsg::Assistant { text: Some(m.content), tool_calls: vec![] }
                }
            })
            .collect();

        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(180))
            .build()
            .unwrap();

        let tools = tool_defs();

        // Safety counter to prevent infinite loops
        let mut turns = 0u32;
        loop {
            turns += 1;
            if turns > 20 {
                yield Ok(Event::default().event("error").data(
                    json!({"message": "Agent loop limit reached."}).to_string()
                ));
                break;
            }

            // Signal to UI that AI is thinking
            yield Ok(Event::default().event("thinking").data("{}"));

            // Call the AI backend
            let response = match call_ai(&client, &cfg, &internal, &tools).await {
                Ok(r) => r,
                Err(e) => {
                    yield Ok(Event::default().event("error").data(
                        json!({"message": e}).to_string()
                    ));
                    break;
                }
            };

            match response {
                AiResp::Text(text) => {
                    yield Ok(Event::default().event("text").data(
                        json!({"content": text}).to_string()
                    ));
                    break;
                }

                AiResp::ToolCalls { text, calls } => {
                    // Record assistant turn with tool calls
                    internal.push(InternalMsg::Assistant {
                        text: text.clone(),
                        tool_calls: calls.clone(),
                    });

                    // Execute each tool and stream progress
                    for call in &calls {
                        yield Ok(Event::default().event("tool_call").data(
                            json!({
                                "name": call.name,
                                "args": call.args
                            }).to_string()
                        ));

                        let result = execute_tool(&client, server_port, &call.name, &call.args).await;
                        let result_str = match result {
                            Ok(s) => s,
                            Err(e) => format!("Error executing {}: {e}", call.name),
                        };

                        // Send a truncated preview for display
                        let preview = if result_str.len() > 600 {
                            format!("{}…", &result_str[..600])
                        } else {
                            result_str.clone()
                        };

                        yield Ok(Event::default().event("tool_result").data(
                            json!({
                                "name": call.name,
                                "content": preview
                            }).to_string()
                        ));

                        internal.push(InternalMsg::ToolResult {
                            call_id: call.id.clone(),
                            tool_name: call.name.clone(),
                            content: result_str,
                        });
                    }
                    // Loop → call AI again with updated context
                }
            }
        }

        yield Ok(Event::default().event("done").data("{}"));
    };

    Sse::new(s).keep_alive(KeepAlive::default())
}

// ─── AI API call dispatcher ───────────────────────────────────────────────────

async fn call_ai(
    client: &reqwest::Client,
    cfg: &AgentConfig,
    history: &[InternalMsg],
    tools: &[Value],
) -> Result<AiResp, String> {
    // Route to prompt-based tool calling for models that don't support the tools API
    if cfg.tool_mode == "prompt" {
        let prompt_system = build_prompt_system(tools);
        return call_ai_prompt(client, cfg, history, &prompt_system).await;
    }

    match cfg.backend.as_str() {
        "claude" => call_claude(client, cfg, history, tools).await,
        "openrouter" => call_openai_compat(client, "https://openrouter.ai/api/v1/chat/completions", &cfg.api_key, &cfg.model, history, tools, true).await,
        "ollama" => {
            let url = format!("{}/api/chat", cfg.ollama_url.trim_end_matches('/'));
            call_openai_compat(client, &url, "", &cfg.model, history, tools, false).await
        }
        other => Err(format!("Unknown backend: {other}")),
    }
}

// ─── Claude API ───────────────────────────────────────────────────────────────

async fn call_claude(
    client: &reqwest::Client,
    cfg: &AgentConfig,
    history: &[InternalMsg],
    tools: &[Value],
) -> Result<AiResp, String> {
    let messages = build_claude_messages(history);
    let claude_tools: Vec<Value> = tools
        .iter()
        .map(|t| {
            json!({
                "name": t["name"],
                "description": t["description"],
                "input_schema": t["parameters"]
            })
        })
        .collect();

    let body = json!({
        "model": cfg.model,
        "max_tokens": 4096,
        "system": SYSTEM,
        "tools": claude_tools,
        "messages": messages
    });

    let resp = client
        .post("https://api.anthropic.com/v1/messages")
        .header("x-api-key", &cfg.api_key)
        .header("anthropic-version", "2023-06-01")
        .header("content-type", "application/json")
        .json(&body)
        .send()
        .await
        .map_err(|e| e.to_string())?;

    let status = resp.status();
    let json: Value = resp.json().await.map_err(|e| e.to_string())?;

    if !status.is_success() {
        let msg = json["error"]["message"].as_str().unwrap_or("unknown error");
        return Err(format!("Claude API {status}: {msg}"));
    }

    parse_claude_response(json)
}

fn build_claude_messages(history: &[InternalMsg]) -> Vec<Value> {
    let mut msgs: Vec<Value> = Vec::new();

    for msg in history {
        match msg {
            InternalMsg::User(text) => {
                msgs.push(json!({"role": "user", "content": text}));
            }
            InternalMsg::Assistant { text, tool_calls } => {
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
                        "input": tc.args
                    }));
                }
                if !content.is_empty() {
                    msgs.push(json!({"role": "assistant", "content": content}));
                }
            }
            InternalMsg::ToolResult { call_id, content, .. } => {
                let block = json!({
                    "type": "tool_result",
                    "tool_use_id": call_id,
                    "content": content
                });
                // Merge consecutive tool results into a single user message
                if let Some(last) = msgs.last_mut() {
                    if last["role"] == "user" {
                        if let Some(arr) = last["content"].as_array_mut() {
                            arr.push(block);
                            continue;
                        }
                    }
                }
                msgs.push(json!({"role": "user", "content": [block]}));
            }
        }
    }

    msgs
}

fn parse_claude_response(json: Value) -> Result<AiResp, String> {
    let content = json["content"]
        .as_array()
        .ok_or("Missing content in Claude response")?;

    let mut texts: Vec<String> = Vec::new();
    let mut calls: Vec<ToolCall> = Vec::new();

    for block in content {
        match block["type"].as_str() {
            Some("text") => {
                if let Some(t) = block["text"].as_str() {
                    texts.push(t.to_string());
                }
            }
            Some("tool_use") => {
                let id = block["id"].as_str().unwrap_or("").to_string();
                calls.push(ToolCall {
                    id: if id.is_empty() { uuid_v4() } else { id },
                    name: block["name"].as_str().unwrap_or("").to_string(),
                    args: block["input"].clone(),
                });
            }
            _ => {}
        }
    }

    let text = texts.join("\n").trim().to_string();
    if calls.is_empty() {
        Ok(AiResp::Text(text))
    } else {
        Ok(AiResp::ToolCalls {
            text: if text.is_empty() { None } else { Some(text) },
            calls,
        })
    }
}

// ─── OpenAI-compatible (OpenRouter + Ollama) ─────────────────────────────────

async fn call_openai_compat(
    client: &reqwest::Client,
    url: &str,
    api_key: &str,
    model: &str,
    history: &[InternalMsg],
    tools: &[Value],
    use_bearer: bool,
) -> Result<AiResp, String> {
    let messages = build_openai_messages(history);
    let oai_tools: Vec<Value> = tools
        .iter()
        .map(|t| json!({
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t["description"],
                "parameters": t["parameters"]
            }
        }))
        .collect();

    // For OpenRouter (use_bearer=true) add provider routing hints so it only
    // selects providers that actually implement tool/function calling.
    let body = if use_bearer {
        json!({
            "model": model,
            "messages": messages,
            "tools": oai_tools,
            "tool_choice": "auto",
            "provider": {
                "require_parameters": true   // skip providers that ignore `tools`
            }
        })
    } else {
        json!({
            "model": model,
            "messages": messages,
            "tools": oai_tools,
            "tool_choice": "auto"
        })
    };

    let mut req = client.post(url).json(&body);
    if use_bearer && !api_key.is_empty() {
        req = req.bearer_auth(api_key);
        req = req.header("HTTP-Referer", "https://github.com/crn");
        req = req.header("X-Title", "crn AI Agent");
    }

    let resp = req.send().await.map_err(|e| e.to_string())?;
    let status = resp.status();
    let json: Value = resp.json().await.map_err(|e| e.to_string())?;

    if !status.is_success() {
        let msg = json["error"]["message"]
            .as_str()
            .or_else(|| json["error"].as_str())
            .unwrap_or("unknown error");
        return Err(format!("API {status}: {msg}"));
    }

    // Ollama wraps under "message"; OpenAI wraps under "choices[0].message"
    let choice = if json["message"].is_object() {
        json["message"].clone()
    } else {
        json["choices"][0]["message"].clone()
    };

    parse_openai_response(choice)
}

fn build_openai_messages(history: &[InternalMsg]) -> Vec<Value> {
    let mut msgs = vec![json!({"role": "system", "content": SYSTEM})];

    for msg in history {
        match msg {
            InternalMsg::User(text) => {
                msgs.push(json!({"role": "user", "content": text}));
            }
            InternalMsg::Assistant { text, tool_calls } => {
                if tool_calls.is_empty() {
                    msgs.push(json!({
                        "role": "assistant",
                        "content": text.as_deref().unwrap_or("")
                    }));
                } else {
                    let tc_list: Vec<Value> = tool_calls
                        .iter()
                        .map(|tc| json!({
                            "id": tc.id,
                            "type": "function",
                            "function": {
                                "name": tc.name,
                                "arguments": tc.args.to_string()
                            }
                        }))
                        .collect();
                    msgs.push(json!({
                        "role": "assistant",
                        "content": text.as_deref().unwrap_or(""),
                        "tool_calls": tc_list
                    }));
                }
            }
            InternalMsg::ToolResult { call_id, content, .. } => {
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

fn parse_openai_response(choice: Value) -> Result<AiResp, String> {
    let text = choice["content"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    let raw_calls = choice["tool_calls"].as_array();

    match raw_calls {
        None => Ok(AiResp::Text(text.unwrap_or_default())),
        Some(calls) if calls.is_empty() => Ok(AiResp::Text(text.unwrap_or_default())),
        Some(calls) => {
            let tool_calls = calls
                .iter()
                .map(|tc| {
                    let id = tc["id"].as_str().unwrap_or("").to_string();
                    let id = if id.is_empty() { uuid_v4() } else { id };
                    let args_str = tc["function"]["arguments"].as_str().unwrap_or("{}");
                    let args: Value = serde_json::from_str(args_str).unwrap_or(json!({}));
                    ToolCall {
                        id,
                        name: tc["function"]["name"].as_str().unwrap_or("").to_string(),
                        args,
                    }
                })
                .collect();
            Ok(AiResp::ToolCalls { text, calls: tool_calls })
        }
    }
}

// ─── Prompt-based tool calling (for models without native tool/function API) ──

/// Build a system prompt that embeds all tool definitions as plain text,
/// and instructs the model to emit `<tool>…</tool>` tags.
fn build_prompt_system(tools: &[Value]) -> String {
    let mut s = String::from(SYSTEM);
    s.push_str("\n\n=== HOW TO USE TOOLS ===\n");
    s.push_str("When you need to call a tool, output EXACTLY one line in this format:\n");
    s.push_str("<tool>{\"name\":\"TOOL_NAME\",\"args\":{ARGS_AS_JSON}}</tool>\n");
    s.push_str("Output ONLY the <tool> line when calling a tool — no extra text on that line.\n");
    s.push_str("After the tool result is shown, you may call another tool or give your final answer.\n");
    s.push_str("When you have a final answer (no more tools needed), respond in plain text WITHOUT any <tool> tag.\n");
    s.push_str("\n=== AVAILABLE TOOLS ===\n");

    for t in tools {
        let name = t["name"].as_str().unwrap_or("?");
        let desc = t["description"].as_str().unwrap_or("");
        s.push_str(&format!("\n• {name}: {desc}\n"));

        if let Some(props) = t["parameters"]["properties"].as_object() {
            let required: Vec<&str> = t["parameters"]["required"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                .unwrap_or_default();

            for (key, prop) in props {
                let req = if required.contains(&key.as_str()) { " [required]" } else { "" };
                let typ = prop["type"].as_str().unwrap_or("any");
                let desc = prop["description"].as_str().unwrap_or("");
                s.push_str(&format!("    - {key} ({typ}){req}: {desc}\n"));
            }
        }
    }

    s.push_str("\nExample — start a scan:\n");
    s.push_str("<tool>{\"name\":\"start_scan\",\"args\":{\"targets\":[\"192.168.1.1\"],\"ports\":\"1-1024\"}}</tool>\n");
    s.push_str("Example — ping:\n");
    s.push_str("<tool>{\"name\":\"ping\",\"args\":{\"target\":\"google.com\",\"count\":4}}</tool>\n");
    s
}

/// Build the message list for prompt-mode (tool results become plain user messages).
///
/// Critically, we do NOT emit a `{"role":"system",…}` message because many open
/// models (Gemma 3, older Llama variants, most free-tier OpenRouter providers)
/// reject the `system` role with a 400 error.  Instead we prepend the system
/// prompt to the very first user message so the conversation only ever contains
/// `user` and `assistant` turns.
fn build_prompt_messages(system: &str, history: &[InternalMsg]) -> Vec<Value> {
    let mut msgs: Vec<Value> = Vec::new();
    let mut system_injected = false;

    for msg in history {
        match msg {
            InternalMsg::User(text) => {
                if !system_injected {
                    // Merge system context into the first user turn
                    msgs.push(json!({
                        "role": "user",
                        "content": format!("{system}\n\n{text}")
                    }));
                    system_injected = true;
                } else {
                    msgs.push(json!({"role": "user", "content": text}));
                }
            }
            InternalMsg::Assistant { text, tool_calls } => {
                // Reconstruct what the model originally said, including <tool> tags
                let mut content = text.clone().unwrap_or_default();
                for tc in tool_calls {
                    let tag = format!(
                        "\n<tool>{{\"name\":\"{}\",\"args\":{}}}</tool>",
                        tc.name,
                        tc.args
                    );
                    content.push_str(&tag);
                }
                if !content.is_empty() {
                    msgs.push(json!({"role": "assistant", "content": content.trim()}));
                }
            }
            InternalMsg::ToolResult { tool_name, content, .. } => {
                // Tool results go back as user messages in prompt mode
                msgs.push(json!({
                    "role": "user",
                    "content": format!("Tool result for {tool_name}:\n{content}")
                }));
            }
        }
    }

    // Edge case: empty history (shouldn't normally happen)
    if !system_injected {
        msgs.push(json!({"role": "user", "content": system}));
    }

    msgs
}

/// Parse a single `<tool>…</tool>` block from a model response.
/// Returns `(tool_call, text_before_the_tag)` or `None` if no tag found.
fn parse_prompt_tool_call(text: &str) -> Option<(ToolCall, String)> {
    let start = text.find("<tool>")?;
    let end = text.find("</tool>")?;
    if end <= start {
        return None;
    }

    let json_str = text[start + 6..end].trim();
    let v: Value = serde_json::from_str(json_str).ok()?;

    let name = v["name"].as_str()?.to_string();
    // Support both "args" and "arguments" keys
    let args = if v["args"].is_object() {
        v["args"].clone()
    } else if v["arguments"].is_object() {
        v["arguments"].clone()
    } else {
        json!({})
    };

    let before = text[..start].trim().to_string();
    Some((ToolCall { id: uuid_v4(), name, args }, before))
}

/// Call any OpenAI-compatible endpoint WITHOUT the `tools` parameter,
/// then parse `<tool>` tags from the text response.
async fn call_ai_prompt(
    client: &reqwest::Client,
    cfg: &AgentConfig,
    history: &[InternalMsg],
    system: &str,
) -> Result<AiResp, String> {
    let messages = build_prompt_messages(system, history);

    let (url, use_bearer) = match cfg.backend.as_str() {
        "openrouter" => (
            "https://openrouter.ai/api/v1/chat/completions".to_string(),
            true,
        ),
        "ollama" => (
            format!("{}/api/chat", cfg.ollama_url.trim_end_matches('/')),
            false,
        ),
        // Claude can also do prompt-mode if user explicitly chose it
        "claude" => (
            "https://api.anthropic.com/v1/messages".to_string(),
            false, // handled separately below
        ),
        other => return Err(format!("Unknown backend: {other}")),
    };

    // Claude has a different request format even without tools
    if cfg.backend == "claude" {
        return call_claude_prompt(client, cfg, history, system).await;
    }

    // Build the request body.
    // - Omit `tools` entirely — that's what makes prompt-mode work with Gemma/Llama/etc.
    // - Ollama needs `stream: false` otherwise it returns NDJSON instead of JSON.
    // - Avoid `temperature` / `max_tokens` — they are rejected by some free-tier providers.
    let body = if cfg.backend == "ollama" {
        json!({
            "model": cfg.model,
            "messages": messages,
            "stream": false
        })
    } else {
        json!({
            "model": cfg.model,
            "messages": messages
        })
    };

    let mut req = client.post(&url).json(&body);
    if use_bearer && !cfg.api_key.is_empty() {
        req = req.bearer_auth(&cfg.api_key);
        req = req.header("HTTP-Referer", "https://github.com/crn");
        req = req.header("X-Title", "crn AI Agent");
    }

    let resp = req.send().await.map_err(|e| e.to_string())?;
    let status = resp.status();
    let json: Value = resp.json().await.map_err(|e| e.to_string())?;

    if !status.is_success() {
        let msg = json["error"]["message"]
            .as_str()
            .or_else(|| json["error"].as_str())
            .unwrap_or("unknown error");
        return Err(format!("API {status}: {msg}"));
    }

    // Ollama wraps under "message"; OpenAI/OpenRouter under "choices[0].message"
    let raw_text = if json["message"].is_object() {
        json["message"]["content"].as_str().unwrap_or("").to_string()
    } else {
        json["choices"][0]["message"]["content"]
            .as_str()
            .unwrap_or("")
            .to_string()
    };

    parse_prompt_response(&raw_text)
}

/// Claude prompt-mode: use the messages API without tool definitions.
async fn call_claude_prompt(
    client: &reqwest::Client,
    cfg: &AgentConfig,
    history: &[InternalMsg],
    system: &str,
) -> Result<AiResp, String> {
    // Reuse the existing message builder but strip tool_result/tool_use blocks
    // by converting everything to simple user/assistant text messages.
    let mut messages: Vec<Value> = Vec::new();
    for msg in history {
        match msg {
            InternalMsg::User(text) => {
                messages.push(json!({"role": "user", "content": text}));
            }
            InternalMsg::Assistant { text, tool_calls } => {
                let mut content = text.clone().unwrap_or_default();
                for tc in tool_calls {
                    content.push_str(&format!(
                        "\n<tool>{{\"name\":\"{}\",\"args\":{}}}</tool>",
                        tc.name, tc.args
                    ));
                }
                if !content.is_empty() {
                    messages.push(json!({"role": "assistant", "content": content.trim()}));
                }
            }
            InternalMsg::ToolResult { tool_name, content, .. } => {
                messages.push(json!({
                    "role": "user",
                    "content": format!("Tool result for {tool_name}:\n{content}")
                }));
            }
        }
    }

    let body = json!({
        "model": cfg.model,
        "max_tokens": 2048,
        "system": system,
        "messages": messages
    });

    let resp = client
        .post("https://api.anthropic.com/v1/messages")
        .header("x-api-key", &cfg.api_key)
        .header("anthropic-version", "2023-06-01")
        .json(&body)
        .send()
        .await
        .map_err(|e| e.to_string())?;

    let status = resp.status();
    let json: Value = resp.json().await.map_err(|e| e.to_string())?;

    if !status.is_success() {
        return Err(format!(
            "Claude {status}: {}",
            json["error"]["message"].as_str().unwrap_or("unknown")
        ));
    }

    let raw_text = json["content"]
        .as_array()
        .and_then(|arr| arr.iter().find(|b| b["type"] == "text"))
        .and_then(|b| b["text"].as_str())
        .unwrap_or("")
        .to_string();

    parse_prompt_response(&raw_text)
}

/// Given raw model text, check for a `<tool>` tag; otherwise return as plain text.
fn parse_prompt_response(text: &str) -> Result<AiResp, String> {
    if let Some((call, before_text)) = parse_prompt_tool_call(text) {
        Ok(AiResp::ToolCalls {
            text: if before_text.is_empty() { None } else { Some(before_text) },
            calls: vec![call],
        })
    } else {
        // Strip any accidental leftover tags
        let clean = text.replace("<tool>", "").replace("</tool>", "").trim().to_string();
        Ok(AiResp::Text(clean))
    }
}

// ─── Tool execution via self-HTTP ─────────────────────────────────────────────

async fn execute_tool(
    client: &reqwest::Client,
    port: u16,
    name: &str,
    args: &Value,
) -> Result<String, String> {
    let base = format!("http://127.0.0.1:{port}");

    match name {
        "start_scan" => {
            let targets: Vec<String> = args["targets"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                .unwrap_or_default();
            if targets.is_empty() {
                return Err("start_scan: targets array is empty".into());
            }
            let body = json!({
                "targets":           targets,
                "ports":             args["ports"].as_str().unwrap_or("1-1024"),
                "scan_type":         args["scan_type"].as_str().unwrap_or("tcp_connect"),
                "service_detection": args["service_detection"].as_bool().unwrap_or(false),
                "os_detection":      args["os_detection"].as_bool().unwrap_or(false),
                "timeout_ms":        args["timeout_ms"].as_u64().unwrap_or(800),
                "concurrency":       args["concurrency"].as_u64().unwrap_or(256)
            });
            post_json(client, &format!("{base}/api/v1/scans"), body).await
        }

        "wait_for_scan" => {
            let scan_id = args["scan_id"].as_str().ok_or("wait_for_scan: missing scan_id")?;
            let timeout_secs = args["timeout_secs"].as_u64().unwrap_or(120);
            let url = format!("{base}/api/v1/scans/{scan_id}");
            let deadline = std::time::Instant::now()
                + std::time::Duration::from_secs(timeout_secs);

            loop {
                let resp: Value = client
                    .get(&url)
                    .send()
                    .await
                    .map_err(|e| e.to_string())?
                    .json()
                    .await
                    .map_err(|e| e.to_string())?;

                let status = resp["status"].as_str().unwrap_or("unknown");
                match status {
                    "completed" | "cancelled" | "failed" => {
                        return serde_json::to_string_pretty(&resp).map_err(|e| e.to_string());
                    }
                    _ => {}
                }

                if std::time::Instant::now() >= deadline {
                    return Err(format!(
                        "Timed out waiting for scan {scan_id} after {timeout_secs}s (status: {status})"
                    ));
                }
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
        }

        "list_scans" => get_json(client, &format!("{base}/api/v1/scans")).await,

        "get_scan" => {
            let scan_id = args["scan_id"].as_str().ok_or("get_scan: missing scan_id")?;
            get_json(client, &format!("{base}/api/v1/scans/{scan_id}")).await
        }

        "cancel_scan" => {
            let scan_id = args["scan_id"].as_str().ok_or("cancel_scan: missing scan_id")?;
            let resp = client
                .delete(&format!("{base}/api/v1/scans/{scan_id}"))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            let json: Value = resp.json().await.map_err(|e| e.to_string())?;
            serde_json::to_string_pretty(&json).map_err(|e| e.to_string())
        }

        "get_network_info" => get_json(client, &format!("{base}/api/v1/network/info")).await,

        "ping" => {
            let target = args["target"].as_str().ok_or("ping: missing target")?;
            let body = json!({ "target": target, "count": args["count"].as_u64().unwrap_or(4) });
            post_json(client, &format!("{base}/api/v1/network/ping"), body).await
        }

        "dns_lookup" => {
            let hostname = args["hostname"].as_str().ok_or("dns_lookup: missing hostname")?;
            post_json(client, &format!("{base}/api/v1/network/dns"), json!({"hostname": hostname})).await
        }

        "traceroute" => {
            let target = args["target"].as_str().ok_or("traceroute: missing target")?;
            let body = json!({ "target": target, "max_hops": args["max_hops"].as_u64().unwrap_or(30) });
            post_json(client, &format!("{base}/api/v1/network/traceroute"), body).await
        }

        "speedtest" => {
            post_json(client, &format!("{base}/api/v1/network/speedtest"), json!({})).await
        }

        "check_cert" => {
            let host = args["host"].as_str().ok_or("check_cert: missing host")?;
            let body = json!({ "host": host, "port": args["port"].as_u64().unwrap_or(443) });
            post_json(client, &format!("{base}/api/v1/network/cert"), body).await
        }

        "discover_network" => get_json(client, &format!("{base}/api/v1/network/discover")).await,

        other => Err(format!("Unknown tool: {other}")),
    }
}

// ─── HTTP helpers ─────────────────────────────────────────────────────────────

async fn get_json(client: &reqwest::Client, url: &str) -> Result<String, String> {
    let resp = client.get(url).send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {} from {url}", resp.status()));
    }
    let json: Value = resp.json().await.map_err(|e| e.to_string())?;
    serde_json::to_string_pretty(&json).map_err(|e| e.to_string())
}

async fn post_json(client: &reqwest::Client, url: &str, body: Value) -> Result<String, String> {
    let resp = client
        .post(url)
        .json(&body)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        return Err(format!("HTTP {status} from {url}: {text}"));
    }
    let json: Value = resp.json().await.map_err(|e| e.to_string())?;
    serde_json::to_string_pretty(&json).map_err(|e| e.to_string())
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

fn uuid_v4() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    format!("tc-{t:08x}")
}
