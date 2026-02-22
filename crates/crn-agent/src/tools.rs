use crate::backend::ToolDef;
use anyhow::{bail, Result};
use serde_json::{json, Value};

// ─── Tool Definitions ────────────────────────────────────────────────────────

/// All tools the agent can invoke against the crn-server REST API.
pub fn all_tools() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "start_scan",
            description: "Start a network port scan on one or more targets (IPs, hostnames, or CIDR ranges). Returns a scan_id you can pass to wait_for_scan.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "targets": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Target IPs, hostnames, or CIDR ranges (e.g. ['192.168.1.1', '10.0.0.0/24', 'google.com'])"
                    },
                    "ports": {
                        "type": "string",
                        "description": "Port specification: '80', '80,443', '1-1024', '1-65535' (default: '1-1024')"
                    },
                    "scan_type": {
                        "type": "string",
                        "enum": ["tcp_connect", "syn", "udp"],
                        "description": "Scan method: tcp_connect (default, no admin), syn (stealth, admin needed), udp"
                    },
                    "service_detection": {
                        "type": "boolean",
                        "description": "Banner-grab open ports to identify service name/version (default: false)"
                    },
                    "os_detection": {
                        "type": "boolean",
                        "description": "TTL-based OS fingerprinting (default: false)"
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "description": "Connection timeout in milliseconds (default: 800)"
                    },
                    "concurrency": {
                        "type": "integer",
                        "description": "Max parallel connections (default: 256)"
                    }
                },
                "required": ["targets"]
            }),
        },
        ToolDef {
            name: "wait_for_scan",
            description: "Poll a running scan until it completes (or times out) and return the full results. Use this right after start_scan.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "scan_id": {
                        "type": "string",
                        "description": "UUID returned by start_scan"
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "description": "How long to wait before giving up (default: 120)"
                    }
                },
                "required": ["scan_id"]
            }),
        },
        ToolDef {
            name: "list_scans",
            description: "List all past and current scans with their status, targets, and timing.",
            parameters: json!({"type": "object", "properties": {}}),
        },
        ToolDef {
            name: "get_scan",
            description: "Fetch the current status and results of a specific scan by its ID.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "scan_id": {"type": "string", "description": "UUID of the scan"}
                },
                "required": ["scan_id"]
            }),
        },
        ToolDef {
            name: "cancel_scan",
            description: "Cancel a running scan immediately. Partial results are preserved.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "scan_id": {"type": "string", "description": "UUID of the scan to cancel"}
                },
                "required": ["scan_id"]
            }),
        },
        ToolDef {
            name: "get_network_info",
            description: "Get comprehensive local network information: hostname, public IP, gateway, DNS servers, and all interfaces.",
            parameters: json!({"type": "object", "properties": {}}),
        },
        ToolDef {
            name: "get_network_interfaces",
            description: "List all network interfaces with their name, IP address, and up/loopback status.",
            parameters: json!({"type": "object", "properties": {}}),
        },
        ToolDef {
            name: "ping",
            description: "ICMP ping a host and return round-trip statistics.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Hostname or IP address"},
                    "count": {"type": "integer", "description": "Number of pings (default: 4)"}
                },
                "required": ["target"]
            }),
        },
        ToolDef {
            name: "dns_lookup",
            description: "Resolve a hostname to its IP addresses (A/AAAA records).",
            parameters: json!({
                "type": "object",
                "properties": {
                    "hostname": {"type": "string", "description": "Hostname to resolve"}
                },
                "required": ["hostname"]
            }),
        },
        ToolDef {
            name: "traceroute",
            description: "Trace the network path (hops) to a target and return RTT per hop.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Hostname or IP address"},
                    "max_hops": {"type": "integer", "description": "Maximum hops (default: 30)"}
                },
                "required": ["target"]
            }),
        },
        ToolDef {
            name: "speedtest",
            description: "Run an internet speed test (download via Cloudflare) and return bandwidth.",
            parameters: json!({"type": "object", "properties": {}}),
        },
    ]
}

// ─── Tool Execution ───────────────────────────────────────────────────────────

/// Execute a tool call against the crn-server API and return a JSON string result.
pub async fn execute(
    client: &reqwest::Client,
    server_url: &str,
    name: &str,
    args: &Value,
) -> Result<String> {
    match name {
        "start_scan" => start_scan(client, server_url, args).await,
        "wait_for_scan" => wait_for_scan(client, server_url, args).await,
        "list_scans" => list_scans(client, server_url).await,
        "get_scan" => get_scan(client, server_url, args).await,
        "cancel_scan" => cancel_scan(client, server_url, args).await,
        "get_network_info" => get_json(client, &format!("{server_url}/api/v1/network/info")).await,
        "get_network_interfaces" => {
            get_json(client, &format!("{server_url}/api/v1/network/interfaces")).await
        }
        "ping" => ping(client, server_url, args).await,
        "dns_lookup" => dns_lookup(client, server_url, args).await,
        "traceroute" => traceroute(client, server_url, args).await,
        "speedtest" => {
            post_json(client, &format!("{server_url}/api/v1/network/speedtest"), json!({})).await
        }
        other => bail!("Unknown tool: {other}"),
    }
}

// ─── Individual tool implementations ─────────────────────────────────────────

async fn start_scan(client: &reqwest::Client, server_url: &str, args: &Value) -> Result<String> {
    let targets = args["targets"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect::<Vec<_>>())
        .unwrap_or_default();

    if targets.is_empty() {
        bail!("start_scan: 'targets' must be a non-empty array");
    }

    let mut body = json!({
        "targets": targets,
        "ports": args["ports"].as_str().unwrap_or("1-1024"),
        "scan_type": args["scan_type"].as_str().unwrap_or("tcp_connect"),
        "service_detection": args["service_detection"].as_bool().unwrap_or(false),
        "os_detection": args["os_detection"].as_bool().unwrap_or(false),
        "timeout_ms": args["timeout_ms"].as_u64().unwrap_or(800),
        "concurrency": args["concurrency"].as_u64().unwrap_or(256)
    });

    // Remove null overrides so server uses defaults
    if args["ports"].is_null() {
        body["ports"] = json!("1-1024");
    }

    let result = post_json(client, &format!("{server_url}/api/v1/scans"), body).await?;
    Ok(result)
}

async fn wait_for_scan(client: &reqwest::Client, server_url: &str, args: &Value) -> Result<String> {
    let scan_id = args["scan_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("wait_for_scan: missing scan_id"))?;
    let timeout_secs = args["timeout_secs"].as_u64().unwrap_or(120);

    let url = format!("{server_url}/api/v1/scans/{scan_id}");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    let poll_interval = std::time::Duration::from_secs(2);

    loop {
        let resp: Value = client.get(&url).send().await?.json().await?;

        let status = resp["status"].as_str().unwrap_or("unknown");
        match status {
            "completed" | "cancelled" | "failed" => {
                return Ok(serde_json::to_string_pretty(&resp)?);
            }
            _ => {}
        }

        if std::time::Instant::now() >= deadline {
            bail!("Timed out waiting for scan {scan_id} after {timeout_secs}s. Current status: {status}");
        }

        tokio::time::sleep(poll_interval).await;
    }
}

async fn list_scans(client: &reqwest::Client, server_url: &str) -> Result<String> {
    get_json(client, &format!("{server_url}/api/v1/scans")).await
}

async fn get_scan(client: &reqwest::Client, server_url: &str, args: &Value) -> Result<String> {
    let scan_id = args["scan_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("get_scan: missing scan_id"))?;
    get_json(client, &format!("{server_url}/api/v1/scans/{scan_id}")).await
}

async fn cancel_scan(client: &reqwest::Client, server_url: &str, args: &Value) -> Result<String> {
    let scan_id = args["scan_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("cancel_scan: missing scan_id"))?;

    let resp = client
        .delete(&format!("{server_url}/api/v1/scans/{scan_id}"))
        .send()
        .await?;

    let json: Value = resp.json().await?;
    Ok(serde_json::to_string_pretty(&json)?)
}

async fn ping(client: &reqwest::Client, server_url: &str, args: &Value) -> Result<String> {
    let target = args["target"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("ping: missing target"))?;

    let body = json!({
        "target": target,
        "count": args["count"].as_u64().unwrap_or(4)
    });

    post_json(client, &format!("{server_url}/api/v1/network/ping"), body).await
}

async fn dns_lookup(client: &reqwest::Client, server_url: &str, args: &Value) -> Result<String> {
    let hostname = args["hostname"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("dns_lookup: missing hostname"))?;

    let body = json!({"hostname": hostname});
    post_json(client, &format!("{server_url}/api/v1/network/dns"), body).await
}

async fn traceroute(client: &reqwest::Client, server_url: &str, args: &Value) -> Result<String> {
    let target = args["target"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("traceroute: missing target"))?;

    let body = json!({
        "target": target,
        "max_hops": args["max_hops"].as_u64().unwrap_or(30)
    });

    post_json(client, &format!("{server_url}/api/v1/network/traceroute"), body).await
}

// ─── HTTP helpers ─────────────────────────────────────────────────────────────

async fn get_json(client: &reqwest::Client, url: &str) -> Result<String> {
    let resp = client.get(url).send().await?;
    if !resp.status().is_success() {
        bail!("HTTP {} from {url}", resp.status());
    }
    let json: Value = resp.json().await?;
    Ok(serde_json::to_string_pretty(&json)?)
}

async fn post_json(client: &reqwest::Client, url: &str, body: Value) -> Result<String> {
    let resp = client.post(url).json(&body).send().await?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        bail!("HTTP {status} from {url}: {text}");
    }
    let json: Value = resp.json().await?;
    Ok(serde_json::to_string_pretty(&json)?)
}
