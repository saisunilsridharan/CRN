use crate::{
    backend::{
        claude::ClaudeBackend, ollama::OllamaBackend, openrouter::OpenRouterBackend, AiBackend,
        AiResponse, ConvMessage, ToolCall,
    },
    config::AgentConfig,
    tools,
};
use anyhow::Result;
use colored::Colorize;
use rustyline::{error::ReadlineError, DefaultEditor};
use std::sync::Arc;

const SYSTEM_PROMPT: &str = r#"You are a highly capable AI agent for crn, a Rust-based network scanner.
You help users perform network scanning, diagnostics, and analysis through natural language.

You have access to the following capabilities via tools:
- Port scanning (TCP connect, SYN stealth, UDP) on single hosts, IP ranges, or CIDR blocks
- Service/version detection (banner grabbing)
- OS fingerprinting (TTL-based)
- Network diagnostics: ping, DNS lookup, traceroute, speed test
- Network interface enumeration and system network info
- Scan history management (list, get, cancel)

Guidelines:
- Always use start_scan followed by wait_for_scan to get complete results.
- Summarise scan results clearly: list open ports, services, OS guess if available.
- If a scan has many hosts, highlight interesting findings rather than listing everything.
- Warn the user if SYN or UDP scans may require administrator privileges.
- Keep responses concise but informative.
- If the crn-server is not reachable, explain that the user needs to run `cargo run -p crn-server` first."#;

pub struct Agent {
    backend: Arc<dyn AiBackend>,
    http: reqwest::Client,
    server_url: String,
    tools: Vec<crate::backend::ToolDef>,
}

impl Agent {
    pub async fn new(cfg: AgentConfig) -> Result<Self> {
        let model = cfg.effective_model().to_string();

        let backend: Arc<dyn AiBackend> = match cfg.ai.backend.as_str() {
            "claude" => Arc::new(ClaudeBackend::new(cfg.claude.api_key.clone(), model)),
            "openrouter" => Arc::new(OpenRouterBackend::new(cfg.openrouter.api_key.clone(), model)),
            "ollama" => Arc::new(OllamaBackend::new(cfg.ollama.url.clone(), model)),
            other => anyhow::bail!("Unknown backend: {other}"),
        };

        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(180))
            .build()?;

        Ok(Self {
            backend,
            http,
            server_url: cfg.server.url.clone(),
            tools: tools::all_tools(),
        })
    }

    // ─── Single-shot mode ─────────────────────────────────────────────────────

    pub async fn run_once(&self, input: &str) -> Result<()> {
        let history = vec![ConvMessage::User(input.to_string())];
        self.agentic_loop(history).await
    }

    // ─── Interactive REPL ─────────────────────────────────────────────────────

    pub async fn run_interactive(&self) -> Result<()> {
        println!(
            "{}",
            format!(
                "crn AI Agent  |  backend: {}",
                self.backend.label()
            )
            .bright_cyan()
            .bold()
        );
        println!(
            "{}",
            "Type your request in plain English. 'exit' or Ctrl-D to quit.\n"
                .bright_black()
        );

        let mut rl = DefaultEditor::new()?;
        let mut history: Vec<ConvMessage> = Vec::new();

        loop {
            let prompt = format!("{} ", "you>".bright_green().bold());
            let line = match rl.readline(&prompt) {
                Ok(l) => l,
                Err(ReadlineError::Eof | ReadlineError::Interrupted) => {
                    println!("{}", "Goodbye!".bright_black());
                    break;
                }
                Err(e) => {
                    eprintln!("{}: {e}", "readline error".bright_red());
                    break;
                }
            };

            let input = line.trim().to_string();
            if input.is_empty() {
                continue;
            }
            let _ = rl.add_history_entry(&input);

            // Allow exit commands
            if matches!(input.to_lowercase().as_str(), "exit" | "quit" | "bye" | "q") {
                println!("{}", "Goodbye!".bright_black());
                break;
            }

            history.push(ConvMessage::User(input));

            match self.agentic_loop_with_history(&mut history).await {
                Ok(()) => {}
                Err(e) => eprintln!("{}: {e}", "error".bright_red()),
            }
        }

        Ok(())
    }

    // ─── Core agentic loop (stateless) ───────────────────────────────────────

    async fn agentic_loop(&self, mut history: Vec<ConvMessage>) -> Result<()> {
        self.agentic_loop_with_history(&mut history).await
    }

    /// Runs the agentic loop: call AI → handle tool calls → repeat until text.
    async fn agentic_loop_with_history(&self, history: &mut Vec<ConvMessage>) -> Result<()> {
        loop {
            // Call the AI backend with current history
            let response = self
                .backend
                .chat(SYSTEM_PROMPT, history, &self.tools)
                .await?;

            match response {
                AiResponse::Text(text) => {
                    // Final text answer – print and return
                    self.print_ai(&text);
                    history.push(ConvMessage::Assistant {
                        text: Some(text),
                        tool_calls: vec![],
                    });
                    return Ok(());
                }

                AiResponse::ToolCalls { text, calls } => {
                    // Print any leading text the AI included
                    if let Some(ref t) = text {
                        if !t.is_empty() {
                            self.print_ai(t);
                        }
                    }

                    // Record the assistant turn with tool calls
                    history.push(ConvMessage::Assistant {
                        text: text.clone(),
                        tool_calls: calls.clone(),
                    });

                    // Execute every tool and collect results
                    for tc in &calls {
                        let result = self.execute_tool(tc).await;
                        let result_str = match result {
                            Ok(s) => s,
                            Err(e) => format!("Error executing {}: {e}", tc.name),
                        };

                        // Add tool result to history
                        history.push(ConvMessage::ToolResult {
                            call_id: tc.id.clone(),
                            tool_name: tc.name.clone(),
                            content: result_str,
                        });
                    }
                    // Loop → call AI again with tool results
                }
            }
        }
    }

    // ─── Tool execution ───────────────────────────────────────────────────────

    async fn execute_tool(&self, tc: &ToolCall) -> Result<String> {
        // Print the tool call to the user
        let args_pretty = serde_json::to_string(&tc.arguments).unwrap_or_default();
        println!(
            "  {} {} {}",
            "⚙".bright_yellow(),
            format!("[{}]", tc.name).bright_yellow().bold(),
            args_pretty.bright_black()
        );

        let result = tools::execute(&self.http, &self.server_url, &tc.name, &tc.arguments).await?;

        // Print a short summary (first 200 chars) so the user sees progress
        let preview = if result.len() > 200 {
            format!("{}… (truncated)", &result[..200])
        } else {
            result.clone()
        };
        println!("  {} {}", "↳".bright_blue(), preview.bright_black());

        Ok(result)
    }

    // ─── Output helpers ───────────────────────────────────────────────────────

    fn print_ai(&self, text: &str) {
        println!();
        for line in text.lines() {
            println!("  {}", line);
        }
        println!();
    }
}
