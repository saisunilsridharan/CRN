use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::process::Command;
use std::sync::Arc;
use std::time::Instant;

static PNET_PANIC_HOOK: std::sync::OnceLock<()> = std::sync::OnceLock::new();

/// Install a panic hook that silences WinPcap interface-enumeration panics.
/// All other panics are forwarded to the previous hook unchanged.
fn suppress_winpcap_panic_output() {
    PNET_PANIC_HOOK.get_or_init(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let file = info.location().map(|l| l.file()).unwrap_or("");
            if !file.contains("winpcap.rs") {
                prev(info);
            }
        }));
    });
}

/// Safely call `pnet::datalink::interfaces()`.
/// On Windows, pnet panics if Npcap/WinPcap cannot enumerate the interface
/// list (buffer overflow in winpcap.rs:349).  Catch the panic and return an
/// empty Vec so callers can fall back to ipconfig-based data gracefully.
fn safe_interfaces() -> Vec<pnet::datalink::NetworkInterface> {
    suppress_winpcap_panic_output();
    std::panic::catch_unwind(pnet::datalink::interfaces).unwrap_or_default()
}

#[derive(Serialize)]
pub struct NetworkInfo {
    hostname: String,
    public_ip: String,
    default_gateway: String,
    dns_servers: Vec<String>,
    interfaces: Vec<InterfaceInfo>,
}

#[derive(Serialize)]
pub struct InterfaceInfo {
    name: String,
    mac: String,
    is_up: bool,
    is_loopback: bool,
    ips: Vec<IpInfo>,
    gateway: String,
    speed: String,
    interface_type: String,
}

#[derive(Serialize)]
pub struct IpInfo {
    address: String,
    prefix: u8,
    version: String,
}

pub async fn get_network_info() -> Json<NetworkInfo> {
    let ipconfig = parse_ipconfig();
    let speeds = parse_netsh_speeds();

    let hostname = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown".to_string());

    let public_ip = fetch_public_ip();

    // Collect default gateway and DNS from ipconfig
    let mut default_gateway = String::new();
    let mut dns_servers: Vec<String> = Vec::new();

    for section in &ipconfig {
        if let Some(gw) = section.get("default_gateway") {
            if !gw.is_empty() && default_gateway.is_empty() {
                default_gateway = gw.clone();
            }
        }
        if let Some(dns) = section.get("dns_servers") {
            for s in dns.split(',') {
                let s = s.trim().to_string();
                if !s.is_empty() && !dns_servers.contains(&s) {
                    dns_servers.push(s);
                }
            }
        }
    }

    let pnet_interfaces = safe_interfaces();

    let mut interfaces: Vec<InterfaceInfo> = Vec::new();

    for iface in &pnet_interfaces {
        let ips: Vec<IpInfo> = iface
            .ips
            .iter()
            .map(|ip| {
                let (addr, version) = match ip {
                    pnet::ipnetwork::IpNetwork::V4(v4) => {
                        (v4.ip().to_string(), "IPv4".to_string())
                    }
                    pnet::ipnetwork::IpNetwork::V6(v6) => {
                        (v6.ip().to_string(), "IPv6".to_string())
                    }
                };
                IpInfo {
                    address: addr,
                    prefix: ip.prefix(),
                    version,
                }
            })
            .collect();

        let mac = format!(
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            iface.mac.map_or(0, |m| m.0),
            iface.mac.map_or(0, |m| m.1),
            iface.mac.map_or(0, |m| m.2),
            iface.mac.map_or(0, |m| m.3),
            iface.mac.map_or(0, |m| m.4),
            iface.mac.map_or(0, |m| m.5),
        );

        let is_up = iface.is_up();
        let is_loopback = iface.is_loopback();

        // Try to match this interface to ipconfig data for gateway/type
        let mut gateway = String::new();
        let mut interface_type = if is_loopback {
            "Loopback".to_string()
        } else {
            "Unknown".to_string()
        };

        for section in &ipconfig {
            if let Some(desc) = section.get("description") {
                if iface.description == *desc || iface.name == *desc {
                    if let Some(gw) = section.get("default_gateway") {
                        gateway = gw.clone();
                    }
                    if let Some(t) = section.get("type") {
                        interface_type = t.clone();
                    }
                    break;
                }
            }
            // Also try matching by adapter name from section header
            if let Some(adapter_name) = section.get("adapter_name") {
                if iface.description.contains(adapter_name.as_str())
                    || adapter_name.contains(&iface.description)
                    || iface.name.contains(adapter_name.as_str())
                {
                    if let Some(gw) = section.get("default_gateway") {
                        gateway = gw.clone();
                    }
                    if let Some(t) = section.get("type") {
                        interface_type = t.clone();
                    }
                    break;
                }
            }
        }

        let speed = speeds
            .get(&iface.name)
            .or_else(|| speeds.get(&iface.description))
            .cloned()
            .unwrap_or_default();

        interfaces.push(InterfaceInfo {
            name: iface.name.clone(),
            mac,
            is_up,
            is_loopback,
            ips,
            gateway,
            speed,
            interface_type,
        });
    }

    // If pnet failed to enumerate interfaces, build the list from ipconfig /all
    if pnet_interfaces.is_empty() {
        for section in &ipconfig {
            if let Some(iface) = interface_from_ipconfig(section, &speeds) {
                interfaces.push(iface);
            }
        }
    }

    // Sort: up interfaces first, then by name
    interfaces.sort_by(|a, b| b.is_up.cmp(&a.is_up).then(a.name.cmp(&b.name)));

    Json(NetworkInfo {
        hostname,
        public_ip,
        default_gateway,
        dns_servers,
        interfaces,
    })
}

fn fetch_public_ip() -> String {
    Command::new("curl")
        .args(["-s", "--max-time", "3", "https://api.ipify.org"])
        .output()
        .ok()
        .and_then(|out| {
            if out.status.success() {
                let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !ip.is_empty() && ip.len() < 50 {
                    Some(ip)
                } else {
                    None
                }
            } else {
                None
            }
        })
        .unwrap_or_else(|| "unavailable".to_string())
}

/// Parse `ipconfig /all` output into per-adapter sections
fn parse_ipconfig() -> Vec<HashMap<String, String>> {
    let output = match Command::new("ipconfig").arg("/all").output() {
        Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
        Err(_) => return Vec::new(),
    };

    let mut sections: Vec<HashMap<String, String>> = Vec::new();
    let mut current: Option<HashMap<String, String>> = None;
    let mut last_key = String::new();

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Adapter header line (not indented, ends with ':')
        if !line.starts_with(' ') && !line.starts_with('\t') && trimmed.ends_with(':') {
            if let Some(section) = current.take() {
                sections.push(section);
            }
            let mut section = HashMap::new();

            // Extract adapter name and type from header
            // e.g. "Ethernet adapter Ethernet:" or "Wireless LAN adapter Wi-Fi:"
            let header = trimmed.trim_end_matches(':');
            if let Some(pos) = header.find(" adapter ") {
                let iface_type = &header[..pos];
                let adapter_name = &header[pos + 9..];
                section.insert("type".to_string(), iface_type.to_string());
                section.insert("adapter_name".to_string(), adapter_name.to_string());
            } else {
                section.insert("adapter_name".to_string(), header.to_string());
            }

            current = Some(section);
            continue;
        }

        let section = match current.as_mut() {
            Some(s) => s,
            None => continue,
        };

        // Key-value lines like "   Description . . . : Intel Ethernet"
        if let Some(colon_pos) = trimmed.find(": ") {
            let key_raw = &trimmed[..colon_pos];
            let value = trimmed[colon_pos + 2..].trim().to_string();

            // Normalize key
            let key = key_raw
                .replace(" . ", "")
                .replace(". ", "")
                .replace('.', "")
                .trim()
                .to_lowercase()
                .replace(' ', "_");

            let key_lower = key_raw.to_lowercase();
            if key_lower.contains("description") {
                section.insert("description".to_string(), value);
            } else if key_lower.contains("default gateway") {
                section.insert("default_gateway".to_string(), value);
            } else if key_lower.contains("dns server") {
                section.insert("dns_servers".to_string(), value);
                last_key = "dns_servers".to_string();
                continue;
            } else if key_lower.contains("ipv4") {
                let ip = value
                    .trim_end_matches("(Preferred)")
                    .trim_end_matches("(Tentative)")
                    .trim()
                    .to_string();
                if !ip.is_empty() {
                    section.insert("ipv4_address".to_string(), ip);
                }
            } else if key_lower.contains("subnet mask") {
                section.insert("subnet_mask".to_string(), value);
            } else if key_lower.contains("physical address") {
                section.insert("physical_address".to_string(), value.replace('-', ":").to_uppercase());
            } else if key_lower.contains("media state") {
                section.insert("media_state".to_string(), value);
            }
            last_key = key;
        } else if !last_key.is_empty() && trimmed.chars().next().map_or(false, |c| c.is_ascii_digit()) {
            // Continuation line (e.g. additional DNS servers)
            if last_key == "dns_servers" {
                if let Some(existing) = section.get_mut("dns_servers") {
                    existing.push(',');
                    existing.push_str(trimmed);
                }
            }
        }
    }

    if let Some(section) = current {
        sections.push(section);
    }

    sections
}

/// Parse `netsh interface show interface` for link speeds
fn parse_netsh_speeds() -> HashMap<String, String> {
    let mut speeds = HashMap::new();

    // Try `netsh interface show interface` for connect state and speed
    if let Ok(output) = Command::new("netsh")
        .args(["interface", "show", "interface"])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines().skip(3) {
            // Format: "Admin State    State          Type             Interface Name"
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 4 {
                let iface_name = parts[3..].join(" ");
                // Try to get speed for this specific interface
                if let Ok(detail) = Command::new("netsh")
                    .args(["interface", "ipv4", "show", "subinterfaces"])
                    .output()
                {
                    let detail_text = String::from_utf8_lossy(&detail.stdout);
                    for dline in detail_text.lines().skip(3) {
                        let dtrimmed = dline.trim();
                        if dtrimmed.contains(&iface_name) {
                            // Format: "  MTU  MediaSenseState   Bytes In  Bytes Out  Interface"
                            // Actually: "  1500         1    1234567    7654321  Ethernet"
                            // The first column is MTU which correlates to link speed
                            break;
                        }
                    }
                }
            }
        }
    }

    // Better approach: parse `wmic nic where "NetEnabled=true" get Name,Speed`
    if let Ok(output) = Command::new("wmic")
        .args(["nic", "where", "NetEnabled=true", "get", "Name,Speed", "/format:csv"])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let parts: Vec<&str> = line.split(',').collect();
            if parts.len() >= 3 {
                let name = parts[1].trim().to_string();
                let speed_bps: u64 = parts[2].trim().parse().unwrap_or(0);
                if speed_bps > 0 && !name.is_empty() {
                    let speed_str = format_speed(speed_bps);
                    speeds.insert(name, speed_str);
                }
            }
        }
    }

    speeds
}

fn format_speed(bps: u64) -> String {
    if bps >= 1_000_000_000 {
        format!("{} Gbps", bps / 1_000_000_000)
    } else if bps >= 1_000_000 {
        format!("{} Mbps", bps / 1_000_000)
    } else if bps >= 1_000 {
        format!("{} Kbps", bps / 1_000)
    } else {
        format!("{} bps", bps)
    }
}

/// Convert a dotted-decimal subnet mask (e.g. "255.255.255.0") to a CIDR prefix length.
fn subnet_mask_to_prefix(mask: &str) -> u8 {
    mask.split('.')
        .filter_map(|o| o.parse::<u8>().ok())
        .map(|o| o.count_ones() as u8)
        .sum()
}

/// Build an InterfaceInfo from an ipconfig section (used when pnet is unavailable).
fn interface_from_ipconfig(section: &HashMap<String, String>, speeds: &HashMap<String, String>) -> Option<InterfaceInfo> {
    let adapter_name = section.get("adapter_name")?.clone();
    if adapter_name.is_empty() {
        return None;
    }
    let description = section.get("description").cloned().unwrap_or_default();
    let mac = section.get("physical_address").cloned().unwrap_or_default();
    let gateway = section.get("default_gateway").cloned().unwrap_or_default();
    let interface_type = section.get("type").cloned().unwrap_or_else(|| "Unknown".to_string());
    let media_state = section.get("media_state").cloned().unwrap_or_default();
    let is_up = !media_state.to_lowercase().contains("disconnect");
    let is_loopback = adapter_name.to_lowercase().contains("loopback")
        || description.to_lowercase().contains("loopback");

    let mut ips: Vec<IpInfo> = Vec::new();
    if let Some(ipv4) = section.get("ipv4_address") {
        if !ipv4.is_empty() && ipv4 != "0.0.0.0" {
            let prefix = section
                .get("subnet_mask")
                .map(|m| subnet_mask_to_prefix(m))
                .unwrap_or(24);
            ips.push(IpInfo {
                address: ipv4.clone(),
                prefix,
                version: "IPv4".to_string(),
            });
        }
    }

    let name = if !description.is_empty() {
        description
    } else {
        adapter_name.clone()
    };
    let speed = speeds.get(&adapter_name).cloned().unwrap_or_default();

    Some(InterfaceInfo {
        name,
        mac,
        is_up,
        is_loopback,
        ips,
        gateway,
        speed,
        interface_type,
    })
}

// ==================== INTERFACE LIST (for scan form dropdown) ====================

#[derive(Serialize)]
pub struct InterfaceOption {
    name: String,
    ip: String,
    is_up: bool,
    is_loopback: bool,
}

pub async fn list_interfaces() -> Json<Vec<InterfaceOption>> {
    let ifaces = safe_interfaces();
    let ipconfig = parse_ipconfig();
    let mut options: Vec<InterfaceOption> = Vec::new();

    for iface in &ifaces {
        for ip_net in &iface.ips {
            let addr = match ip_net {
                pnet::ipnetwork::IpNetwork::V4(v4) => v4.ip().to_string(),
                pnet::ipnetwork::IpNetwork::V6(_) => continue,
            };
            // Skip 0.0.0.0 (unassigned)
            if addr == "0.0.0.0" {
                continue;
            }

            // Try to find a friendly name from ipconfig data
            let mut friendly_name = String::new();
            let mut iface_type = String::new();
            for section in &ipconfig {
                if let Some(desc) = section.get("description") {
                    if iface.description == *desc
                        || iface.name == *desc
                        || iface.description.contains(desc.as_str())
                        || desc.contains(&iface.description)
                    {
                        if let Some(name) = section.get("adapter_name") {
                            friendly_name = name.clone();
                        }
                        if let Some(t) = section.get("type") {
                            iface_type = t.clone();
                        }
                        break;
                    }
                }
                if let Some(adapter_name) = section.get("adapter_name") {
                    if iface.description.contains(adapter_name.as_str())
                        || adapter_name.contains(&iface.description)
                        || iface.name.contains(adapter_name.as_str())
                    {
                        friendly_name = adapter_name.clone();
                        if let Some(t) = section.get("type") {
                            iface_type = t.clone();
                        }
                        break;
                    }
                }
            }

            let display_name = if !friendly_name.is_empty() {
                if !iface_type.is_empty() {
                    format!("{} ({})", friendly_name, iface_type)
                } else {
                    friendly_name
                }
            } else {
                iface.name.clone()
            };

            options.push(InterfaceOption {
                name: display_name,
                ip: addr,
                is_up: iface.is_up(),
                is_loopback: iface.is_loopback(),
            });
        }
    }

    // If pnet failed to enumerate interfaces, fall back to ipconfig /all data
    if ifaces.is_empty() {
        for section in &ipconfig {
            let adapter_name = match section.get("adapter_name") {
                Some(n) if !n.is_empty() => n.clone(),
                _ => continue,
            };
            let ipv4 = match section.get("ipv4_address") {
                Some(ip) if !ip.is_empty() && ip != "0.0.0.0" && !ip.starts_with("169.254") => ip.clone(),
                _ => continue,
            };
            let media_state = section.get("media_state").cloned().unwrap_or_default();
            let is_up = !media_state.to_lowercase().contains("disconnect");
            let iface_type = section.get("type").cloned().unwrap_or_default();
            let display_name = if !iface_type.is_empty() {
                format!("{} ({})", adapter_name, iface_type)
            } else {
                adapter_name
            };
            options.push(InterfaceOption {
                name: display_name,
                ip: ipv4,
                is_up,
                is_loopback: false,
            });
        }
    }

    // Sort: non-loopback first, then by name
    options.sort_by(|a, b| a.is_loopback.cmp(&b.is_loopback).then(a.name.cmp(&b.name)));

    Json(options)
}

// ==================== NETWORK DIAGNOSTIC TOOLS ====================

/// Validate target/hostname input to prevent command injection
fn validate_target(input: &str) -> Result<(), String> {
    if input.is_empty() {
        return Err("Target cannot be empty".to_string());
    }
    if input.len() > 253 {
        return Err("Target too long (max 253 characters)".to_string());
    }
    let forbidden = [';', '|', '&', '$', '\\', '>', '<', '`', '\'', '"', '(', ')', '{', '}'];
    for ch in forbidden {
        if input.contains(ch) {
            return Err(format!("Invalid character '{}' in target", ch));
        }
    }
    if input.contains(char::is_whitespace) {
        return Err("Target cannot contain whitespace".to_string());
    }
    Ok(())
}

type ToolResult<T> = Result<Json<T>, (StatusCode, Json<serde_json::Value>)>;

fn bad_request(msg: &str) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": msg })),
    )
}

// ===== PING =====

#[derive(Deserialize)]
pub struct PingRequest {
    target: String,
    count: Option<u32>,
}

#[derive(Serialize)]
pub struct PingResponse {
    target: String,
    resolved_ip: String,
    results: Vec<PingResult>,
    stats: PingStats,
    raw_output: String,
}

#[derive(Serialize)]
pub struct PingResult {
    seq: u32,
    ttl: u32,
    time_ms: f64,
}

#[derive(Serialize)]
pub struct PingStats {
    sent: u32,
    received: u32,
    lost: u32,
    min_ms: f64,
    max_ms: f64,
    avg_ms: f64,
}

pub async fn ping(Json(req): Json<PingRequest>) -> ToolResult<PingResponse> {
    validate_target(&req.target).map_err(|e| bad_request(&e))?;
    let count = req.count.unwrap_or(4).min(10).max(1);

    let output = Command::new("ping")
        .args(["-n", &count.to_string(), &req.target])
        .output()
        .map_err(|e| bad_request(&format!("Failed to run ping: {}", e)))?;

    let raw = String::from_utf8_lossy(&output.stdout).to_string();

    let mut results = Vec::new();
    let mut resolved_ip = String::new();
    let mut seq: u32 = 0;

    for line in raw.lines() {
        let trimmed = line.trim();

        // Extract resolved IP from "Pinging google.com [142.250.x.x]" line
        if trimmed.starts_with("Pinging") {
            if let Some(start) = trimmed.find('[') {
                if let Some(end) = trimmed.find(']') {
                    resolved_ip = trimmed[start + 1..end].to_string();
                }
            }
        }

        // Parse "Reply from X: bytes=32 time=12ms TTL=118"
        if trimmed.starts_with("Reply from") {
            seq += 1;
            let ttl = trimmed
                .split("TTL=")
                .nth(1)
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(0);

            let time_ms = if trimmed.contains("time<1ms") {
                0.5
            } else {
                trimmed
                    .split("time=")
                    .nth(1)
                    .and_then(|s| {
                        s.trim_end_matches("ms")
                            .split_whitespace()
                            .next()
                            .and_then(|v| v.trim_end_matches("ms").parse::<f64>().ok())
                    })
                    .unwrap_or(0.0)
            };

            results.push(PingResult { seq, ttl, time_ms });
        }
    }

    let received = results.len() as u32;
    let lost = count.saturating_sub(received);
    let times: Vec<f64> = results.iter().map(|r| r.time_ms).collect();
    let min_ms = times.iter().cloned().fold(f64::INFINITY, f64::min);
    let max_ms = times.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
    let avg_ms = if !times.is_empty() {
        times.iter().sum::<f64>() / times.len() as f64
    } else {
        0.0
    };

    Ok(Json(PingResponse {
        target: req.target,
        resolved_ip,
        results,
        stats: PingStats {
            sent: count,
            received,
            lost,
            min_ms: if min_ms.is_infinite() { 0.0 } else { min_ms },
            max_ms: if max_ms.is_infinite() { 0.0 } else { max_ms },
            avg_ms,
        },
        raw_output: raw,
    }))
}

// ===== DNS RESOLVE =====

#[derive(Deserialize)]
pub struct DnsRequest {
    hostname: String,
}

#[derive(Serialize)]
pub struct DnsResponse {
    hostname: String,
    addresses: Vec<DnsAddress>,
    raw_output: String,
}

#[derive(Serialize)]
pub struct DnsAddress {
    ip: String,
    version: String,
}

pub async fn dns_resolve(Json(req): Json<DnsRequest>) -> ToolResult<DnsResponse> {
    validate_target(&req.hostname).map_err(|e| bad_request(&e))?;

    let output = Command::new("nslookup")
        .arg(&req.hostname)
        .output()
        .map_err(|e| bad_request(&format!("Failed to run nslookup: {}", e)))?;

    let raw = String::from_utf8_lossy(&output.stdout).to_string();

    let mut addresses = Vec::new();
    let mut in_answer = false;

    for line in raw.lines() {
        let trimmed = line.trim();

        // Skip the DNS server section (first "Name:" block)
        if trimmed.starts_with("Name:") {
            in_answer = true;
            continue;
        }

        if in_answer {
            // "Addresses:" or "Address:" lines and continuation lines
            let addr_str = if let Some(rest) = trimmed.strip_prefix("Addresses:") {
                Some(rest.trim())
            } else if let Some(rest) = trimmed.strip_prefix("Address:") {
                Some(rest.trim())
            } else if in_answer
                && !trimmed.is_empty()
                && !trimmed.contains(':')
                && (trimmed.contains('.') || trimmed.contains("::"))
            {
                // Continuation IP line
                Some(trimmed)
            } else {
                None
            };

            if let Some(ip) = addr_str {
                if !ip.is_empty() {
                    let version = if ip.contains(':') {
                        "IPv6"
                    } else {
                        "IPv4"
                    };
                    addresses.push(DnsAddress {
                        ip: ip.to_string(),
                        version: version.to_string(),
                    });
                }
            }
        }
    }

    Ok(Json(DnsResponse {
        hostname: req.hostname,
        addresses,
        raw_output: raw,
    }))
}

// ===== TRACEROUTE =====

#[derive(Deserialize)]
pub struct TracerouteRequest {
    target: String,
    max_hops: Option<u32>,
}

#[derive(Serialize)]
pub struct TracerouteResponse {
    target: String,
    hops: Vec<TracerouteHop>,
    raw_output: String,
}

#[derive(Serialize)]
pub struct TracerouteHop {
    hop: u32,
    ip: String,
    hostname: String,
    rtt_ms: Vec<f64>,
}

pub async fn traceroute(Json(req): Json<TracerouteRequest>) -> ToolResult<TracerouteResponse> {
    validate_target(&req.target).map_err(|e| bad_request(&e))?;
    let max_hops = req.max_hops.unwrap_or(30).min(30).max(1);

    let output = Command::new("tracert")
        .args(["-d", "-h", &max_hops.to_string(), &req.target])
        .output()
        .map_err(|e| bad_request(&format!("Failed to run tracert: {}", e)))?;

    let raw = String::from_utf8_lossy(&output.stdout).to_string();

    let mut hops = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Tracert lines look like:
        //   1     1 ms     1 ms     1 ms  192.168.1.1
        //   2     *        *        *     Request timed out.
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }

        // First token must be a hop number
        let hop_num = match parts[0].parse::<u32>() {
            Ok(n) => n,
            Err(_) => continue,
        };

        let mut rtt_ms = Vec::new();
        let mut ip = String::new();

        // Parse remaining tokens: expect 3 RTT values then IP
        let mut i = 1;
        while i < parts.len() {
            if parts[i] == "*" {
                rtt_ms.push(-1.0);
                i += 1;
            } else if parts[i] == "ms" {
                i += 1;
            } else if parts[i].ends_with("ms") {
                // e.g. "12ms" without space (unlikely but handle)
                if let Ok(v) = parts[i].trim_end_matches("ms").parse::<f64>() {
                    rtt_ms.push(v);
                }
                i += 1;
            } else if let Ok(v) = parts[i].parse::<f64>() {
                // Could be RTT value (next token would be "ms") or IP
                if i + 1 < parts.len() && parts[i + 1] == "ms" {
                    rtt_ms.push(v);
                    i += 2;
                } else {
                    // Likely the IP or tail
                    ip = parts[i].to_string();
                    i += 1;
                }
            } else if parts[i] == "Request" {
                // "Request timed out."
                break;
            } else {
                // Could be IP address
                ip = parts[i].to_string();
                i += 1;
            }
        }

        // Filter out sentinel -1 values for display, keep as-is for "timed out"
        let display_rtt: Vec<f64> = rtt_ms.iter().copied().collect();

        hops.push(TracerouteHop {
            hop: hop_num,
            ip,
            hostname: String::new(),
            rtt_ms: display_rtt,
        });
    }

    Ok(Json(TracerouteResponse {
        target: req.target,
        hops,
        raw_output: raw,
    }))
}

// ===== SPEED TEST =====

#[derive(Serialize)]
pub struct SpeedTestResponse {
    download_speed: String,
    upload_speed: String,
    test_file_size: String,
    duration_ms: u64,
    server: String,
    raw_output: String,
}

pub async fn speed_test() -> Json<SpeedTestResponse> {
    let start = Instant::now();

    let result = Command::new("curl")
        .args([
            "-o",
            "/dev/null",
            "-w",
            "%{speed_download} %{time_total} %{size_download}",
            "--max-time",
            "15",
            "-s",
            "https://speed.cloudflare.com/__down?bytes=10000000",
        ])
        .output();

    match result {
        Ok(output) if output.status.success() => {
            let raw = String::from_utf8_lossy(&output.stdout).to_string();
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            let combined = format!("{}\n{}", raw, stderr);
            let parts: Vec<&str> = raw.trim().split_whitespace().collect();

            if parts.len() >= 3 {
                let speed_bytes_per_sec: f64 = parts[0].parse().unwrap_or(0.0);
                let time_total: f64 = parts[1].parse().unwrap_or(0.0);
                let size: f64 = parts[2].parse().unwrap_or(0.0);

                let speed_mbps = (speed_bytes_per_sec * 8.0) / 1_000_000.0;
                let duration = (time_total * 1000.0) as u64;
                let size_mb = size / 1_000_000.0;

                Json(SpeedTestResponse {
                    download_speed: format!("{:.1} Mbps", speed_mbps),
                    upload_speed: "unavailable".to_string(),
                    test_file_size: format!("{:.1} MB", size_mb),
                    duration_ms: duration,
                    server: "cloudflare".to_string(),
                    raw_output: combined,
                })
            } else {
                let elapsed = start.elapsed().as_millis() as u64;
                Json(SpeedTestResponse {
                    download_speed: "unable to parse".to_string(),
                    upload_speed: "unavailable".to_string(),
                    test_file_size: "10 MB".to_string(),
                    duration_ms: elapsed,
                    server: "cloudflare".to_string(),
                    raw_output: combined,
                })
            }
        }
        Ok(output) => {
            let raw = String::from_utf8_lossy(&output.stderr).to_string();
            let elapsed = start.elapsed().as_millis() as u64;
            Json(SpeedTestResponse {
                download_speed: "test failed".to_string(),
                upload_speed: "unavailable".to_string(),
                test_file_size: "10 MB".to_string(),
                duration_ms: elapsed,
                server: "cloudflare".to_string(),
                raw_output: raw,
            })
        }
        Err(e) => {
            let elapsed = start.elapsed().as_millis() as u64;
            Json(SpeedTestResponse {
                download_speed: "curl not available".to_string(),
                upload_speed: "unavailable".to_string(),
                test_file_size: "10 MB".to_string(),
                duration_ms: elapsed,
                server: "cloudflare".to_string(),
                raw_output: format!("Error: {}", e),
            })
        }
    }
}

// ===== TLS CERTIFICATE INSPECTOR =====

#[derive(Deserialize)]
pub struct CertRequest {
    pub host: String,
    pub port: Option<u16>,
}

#[derive(Serialize)]
pub struct CertResponse {
    pub host: String,
    pub port: u16,
    pub chain_depth: usize,
    pub chain: Vec<CertInfo>,
}

#[derive(Serialize, Clone)]
pub struct CertInfo {
    /// 0 = leaf/end-entity, 1 = intermediate, last = root
    pub position: usize,
    pub is_leaf: bool,

    // Subject
    pub subject: String,
    pub subject_cn: String,
    pub subject_o: String,
    pub subject_ou: String,
    pub subject_c: String,

    // Issuer
    pub issuer: String,
    pub issuer_cn: String,
    pub issuer_o: String,

    // Validity
    pub not_before: String,
    pub not_after: String,
    pub days_remaining: i64,
    pub is_expired: bool,
    pub is_expiring_soon: bool, // within 30 days

    // Extensions
    pub sans: Vec<String>,
    pub is_ca: bool,
    pub key_usages: Vec<String>,
    pub extended_key_usages: Vec<String>,

    // Technical details
    pub serial: String,
    pub version: u32,
    pub sig_algorithm: String,
    pub public_key_algo: String,
    pub public_key_bits: Option<u32>,

    // Fingerprints
    pub sha256: String,
    pub sha1: String,

    // PEM
    pub pem: String,
}

pub async fn check_cert(Json(req): Json<CertRequest>) -> ToolResult<CertResponse> {
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, RootCertStore};
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;

    let host = req.host.trim().to_string();
    let port = req.port.unwrap_or(443);

    validate_target(&host).map_err(|e| bad_request(&e))?;

    // Build TLS config with public root CAs
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    // Use a custom config that collects the full chain even for unknown/self-signed certs
    let config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(config));

    // Resolve and connect TCP
    let addr = format!("{}:{}", host, port);
    let tcp = TcpStream::connect(&addr)
        .await
        .map_err(|e| bad_request(&format!("TCP connect to {} failed: {}", addr, e)))?;

    // Attempt TLS; on verification failure still try to extract certs via a danger config
    let server_name = ServerName::try_from(host.clone())
        .map_err(|_| bad_request(&format!("'{}' is not a valid DNS hostname or IP", host)))?;

    let tls_result = connector.connect(server_name.clone(), tcp).await;

    let chain = match tls_result {
        Ok(tls) => {
            let (_, session) = tls.get_ref();
            let certs = session
                .peer_certificates()
                .unwrap_or_default()
                .to_vec();
            parse_chain(&certs).map_err(|e| bad_request(&e))?
        }
        Err(tls_err) => {
            // TLS handshake failed (e.g. self-signed, expired) — retry without verification
            // so we can still show the cert details
            let tcp2 = TcpStream::connect(&addr)
                .await
                .map_err(|e| bad_request(&format!("TCP reconnect failed: {}", e)))?;

            let danger_cfg = build_danger_config();
            let danger_connector = TlsConnector::from(Arc::new(danger_cfg));
            match danger_connector.connect(server_name, tcp2).await {
                Ok(tls) => {
                    let (_, session) = tls.get_ref();
                    let mut chain = parse_chain(
                        session.peer_certificates().unwrap_or_default(),
                    )
                    .map_err(|e| bad_request(&e))?;
                    // Mark that verification failed (cert may be self-signed / expired)
                    // We still return the data; the UI shows a warning.
                    for c in &mut chain {
                        // Prefix the SAN list with a warning marker the UI can detect
                        c.key_usages.insert(0, format!("⚠ TLS verify failed: {tls_err}"));
                    }
                    chain
                }
                Err(e2) => {
                    return Err(bad_request(&format!(
                        "TLS handshake failed: {}  (retry without verify: {})",
                        tls_err, e2
                    )));
                }
            }
        }
    };

    Ok(Json(CertResponse {
        chain_depth: chain.len(),
        chain,
        host,
        port,
    }))
}

/// Build a ClientConfig that accepts any certificate (for grabbing self-signed certs).
fn build_danger_config() -> rustls::ClientConfig {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};

    #[derive(Debug)]
    struct NoCertVerifier;

    impl ServerCertVerifier for NoCertVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![
                SignatureScheme::RSA_PKCS1_SHA1,
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PKCS1_SHA512,
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ECDSA_NISTP521_SHA512,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::ED25519,
            ]
        }
    }

    ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
        .with_no_client_auth()
}

/// Parse a DER certificate chain into `Vec<CertInfo>`.
fn parse_chain(
    certs: &[rustls::pki_types::CertificateDer<'_>],
) -> Result<Vec<CertInfo>, String> {
    certs
        .iter()
        .enumerate()
        .map(|(i, der)| parse_one_cert(i, der.as_ref()))
        .collect()
}

fn parse_one_cert(position: usize, der: &[u8]) -> Result<CertInfo, String> {
    use base64::Engine as _;
    use sha1::Digest as Sha1Digest;
    use x509_parser::prelude::*;

    let (_, cert) =
        X509Certificate::from_der(der).map_err(|e| format!("Failed to parse cert: {e}"))?;

    // ── Subject ──────────────────────────────────────────────────────────────
    let subject_cn  = first_attr(cert.subject(), &x509_parser::oid_registry::OID_X509_COMMON_NAME);
    let subject_o   = first_attr(cert.subject(), &x509_parser::oid_registry::OID_X509_ORGANIZATION_NAME);
    let subject_ou  = first_attr(cert.subject(), &x509_parser::oid_registry::OID_X509_ORGANIZATIONAL_UNIT);
    let subject_c   = first_attr(cert.subject(), &x509_parser::oid_registry::OID_X509_COUNTRY_NAME);
    let subject     = cert.subject().to_string();

    // ── Issuer ───────────────────────────────────────────────────────────────
    let issuer_cn   = first_attr(cert.issuer(), &x509_parser::oid_registry::OID_X509_COMMON_NAME);
    let issuer_o    = first_attr(cert.issuer(), &x509_parser::oid_registry::OID_X509_ORGANIZATION_NAME);
    let issuer      = cert.issuer().to_string();

    // ── Validity ─────────────────────────────────────────────────────────────
    let not_before  = cert.validity().not_before.to_rfc2822().unwrap_or_default();
    let not_after   = cert.validity().not_after.to_rfc2822().unwrap_or_default();
    let now_ts      = chrono::Utc::now().timestamp();
    let after_ts    = cert.validity().not_after.timestamp();
    let days_remaining = (after_ts - now_ts) / 86400;
    let is_expired     = now_ts > after_ts;
    let is_expiring_soon = !is_expired && days_remaining <= 30;

    // ── SANs ─────────────────────────────────────────────────────────────────
    let mut sans: Vec<String> = Vec::new();
    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            let s = match name {
                GeneralName::DNSName(s)   => format!("DNS: {s}"),
                GeneralName::IPAddress(b) => {
                    if b.len() == 4 {
                        format!("IP: {}.{}.{}.{}", b[0], b[1], b[2], b[3])
                    } else {
                        format!("IP: {}", hex::encode(b))
                    }
                }
                GeneralName::RFC822Name(s) => format!("Email: {s}"),
                GeneralName::URI(s)        => format!("URI: {s}"),
                _ => continue,
            };
            sans.push(s);
        }
    }

    // ── Basic Constraints (is CA?) ────────────────────────────────────────────
    let is_ca = cert
        .basic_constraints()
        .ok()
        .flatten()
        .map(|bc| bc.value.ca)
        .unwrap_or(false);

    // ── Key Usage ────────────────────────────────────────────────────────────
    let mut key_usages: Vec<String> = Vec::new();
    if let Ok(Some(ku)) = cert.key_usage() {
        let flags = ku.value;
        if flags.digital_signature()  { key_usages.push("Digital Signature".into()); }
        if flags.non_repudiation()    { key_usages.push("Non-Repudiation".into()); }
        if flags.key_encipherment()   { key_usages.push("Key Encipherment".into()); }
        if flags.data_encipherment()  { key_usages.push("Data Encipherment".into()); }
        if flags.key_agreement()      { key_usages.push("Key Agreement".into()); }
        if flags.key_cert_sign()      { key_usages.push("Certificate Sign".into()); }
        if flags.crl_sign()           { key_usages.push("CRL Sign".into()); }
    }

    // ── Extended Key Usage ────────────────────────────────────────────────────
    let mut extended_key_usages: Vec<String> = Vec::new();
    if let Ok(Some(eku)) = cert.extended_key_usage() {
        for usage in &eku.value.other {
            extended_key_usages.push(usage.to_string());
        }
        if eku.value.server_auth      { extended_key_usages.push("TLS Web Server Auth".into()); }
        if eku.value.client_auth      { extended_key_usages.push("TLS Web Client Auth".into()); }
        if eku.value.code_signing     { extended_key_usages.push("Code Signing".into()); }
        if eku.value.email_protection { extended_key_usages.push("Email Protection".into()); }
        if eku.value.time_stamping    { extended_key_usages.push("Time Stamping".into()); }
        if eku.value.ocsp_signing     { extended_key_usages.push("OCSP Signing".into()); }
    }

    // ── Serial ───────────────────────────────────────────────────────────────
    let serial = cert
        .raw_serial()
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(":");

    // ── Version ──────────────────────────────────────────────────────────────
    let version = cert.version().0 + 1; // stored as 0-indexed

    // ── Signature Algorithm ───────────────────────────────────────────────────
    let sig_algorithm = cert.signature_algorithm.algorithm.to_id_string();
    let sig_algorithm = friendly_oid(&sig_algorithm);

    // ── Public Key ───────────────────────────────────────────────────────────
    let pk = cert.public_key();
    let pk_oid = pk.algorithm.algorithm.to_id_string();
    let (public_key_algo, public_key_bits) = parse_pubkey_info(&pk_oid, &pk.subject_public_key.data);

    // ── Fingerprints ─────────────────────────────────────────────────────────
    let sha256 = {
        let h = sha2::Sha256::digest(der);
        h.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
    };
    let sha1 = {
        let h = <sha1::Sha1 as sha1::Digest>::digest(der);
        h.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
    };

    // ── PEM ──────────────────────────────────────────────────────────────────
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let wrapped = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    let pem = format!("-----BEGIN CERTIFICATE-----\n{wrapped}\n-----END CERTIFICATE-----");

    Ok(CertInfo {
        position,
        is_leaf: position == 0,
        subject,
        subject_cn,
        subject_o,
        subject_ou,
        subject_c,
        issuer,
        issuer_cn,
        issuer_o,
        not_before,
        not_after,
        days_remaining,
        is_expired,
        is_expiring_soon,
        sans,
        is_ca,
        key_usages,
        extended_key_usages,
        serial,
        version,
        sig_algorithm,
        public_key_algo,
        public_key_bits,
        sha256,
        sha1,
        pem,
    })
}

/// Extract the first string value for a given OID from an X509Name.
fn first_attr(name: &x509_parser::x509::X509Name, oid: &x509_parser::oid_registry::Oid) -> String {
    name.iter_by_oid(oid)
        .next()
        .and_then(|a| a.as_str().ok())
        .unwrap_or("")
        .to_string()
}

/// Map a signature/key algorithm OID string to a human-readable name.
fn friendly_oid(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.11" => "SHA-256 with RSA",
        "1.2.840.113549.1.1.12" => "SHA-384 with RSA",
        "1.2.840.113549.1.1.13" => "SHA-512 with RSA",
        "1.2.840.113549.1.1.5"  => "SHA-1 with RSA",
        "1.2.840.10045.4.3.2"   => "ECDSA with SHA-256",
        "1.2.840.10045.4.3.3"   => "ECDSA with SHA-384",
        "1.2.840.10045.4.3.4"   => "ECDSA with SHA-512",
        "1.3.101.112"           => "Ed25519",
        "1.3.101.113"           => "Ed448",
        "1.2.840.113549.1.1.1"  => "RSA",
        "1.2.840.10045.2.1"     => "EC",
        other                   => other,
    }
    .to_string()
}

/// Return (algorithm name, bit size) for a public key.
fn parse_pubkey_info(oid: &str, spki_data: &[u8]) -> (String, Option<u32>) {
    match oid {
        "1.2.840.113549.1.1.1" => {
            // RSA — the SPKI data is a BIT STRING wrapping a SEQUENCE(modulus, exponent)
            // Parse the modulus length to get key size
            let bits = parse_rsa_modulus_bits(spki_data);
            ("RSA".to_string(), bits)
        }
        "1.2.840.10045.2.1" => {
            // EC — bit size is derived from the point length
            let bits = match spki_data.len() {
                65 | 64 => Some(256),
                97 | 96 => Some(384),
                133 | 132 => Some(521),
                _ => None,
            };
            ("EC (Elliptic Curve)".to_string(), bits)
        }
        "1.3.101.112" => ("Ed25519".to_string(), Some(256)),
        "1.3.101.113" => ("Ed448".to_string(), Some(448)),
        _ => (friendly_oid(oid), None),
    }
}

/// Parse the RSA modulus from a raw SPKI bit-string to determine key size in bits.
fn parse_rsa_modulus_bits(data: &[u8]) -> Option<u32> {
    // data is the content of the BIT STRING: first byte is unused-bits count (0),
    // then a DER SEQUENCE containing (INTEGER modulus, INTEGER exponent).
    let data = if data.first() == Some(&0) { &data[1..] } else { data };
    // SEQUENCE tag
    if data.first() != Some(&0x30) { return None; }
    let (seq_len, hdr) = der_length(&data[1..])?;
    let seq_body = &data[1 + hdr..1 + hdr + seq_len];
    // First INTEGER is the modulus
    if seq_body.first() != Some(&0x02) { return None; }
    let (mod_len, hdr2) = der_length(&seq_body[1..])?;
    // Skip a possible leading 0x00 sign byte
    let modulus = &seq_body[1 + hdr2..1 + hdr2 + mod_len];
    let effective_bytes = if modulus.first() == Some(&0) { modulus.len() - 1 } else { modulus.len() };
    Some((effective_bytes * 8) as u32)
}

/// Decode a DER length field; returns (length, bytes consumed).
fn der_length(data: &[u8]) -> Option<(usize, usize)> {
    let first = *data.first()?;
    if first & 0x80 == 0 {
        Some((first as usize, 1))
    } else {
        let n = (first & 0x7f) as usize;
        if data.len() < 1 + n { return None; }
        let mut len = 0usize;
        for &b in &data[1..1 + n] {
            len = len << 8 | b as usize;
        }
        Some((len, 1 + n))
    }
}

// ==================== NETWORK DEVICE DISCOVERY ====================

#[derive(Serialize, Clone)]
pub struct NetworkDevice {
    pub ip: String,
    pub mac: String,
    pub hostname: String,
    pub vendor: String,
    pub is_local: bool,
    pub is_gateway: bool,
}

#[derive(Serialize)]
pub struct DiscoverResponse {
    pub devices: Vec<NetworkDevice>,
    pub subnet: String,
    pub local_ip: String,
    pub available_subnets: Vec<String>,
    pub scan_duration_ms: u64,
    pub total_found: usize,
}

/// GET /api/v1/network/discover?subnet=192.168.1
/// Ping-sweep the /24 local subnet, read ARP table, resolve hostnames,
/// and return every device found (NetCut-style).
/// Optional `subnet` query param (e.g. "192.168.1") overrides auto-detection.
pub async fn discover_devices(
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Json<DiscoverResponse> {
    use tokio::time::{timeout, Duration};

    let start = std::time::Instant::now();

    // Collect all available subnets for the UI dropdown
    let all_candidates = collect_subnet_candidates();
    let available_subnets: Vec<String> = all_candidates
        .iter()
        .map(|(_, ip)| {
            let p: Vec<&str> = ip.split('.').collect();
            if p.len() >= 3 { format!("{}.{}.{}", p[0], p[1], p[2]) } else { String::new() }
        })
        .filter(|s| !s.is_empty())
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();

    // 1. Subnet: use query param override OR auto-detect (skipping virtual adapters)
    let (local_ip, subnet_base) = if let Some(s) = q.get("subnet").filter(|s| !s.is_empty()) {
        // User supplied e.g. "192.168.1" — derive a local_ip placeholder
        let local = format!("{}.0", s);
        (local, s.clone())
    } else {
        detect_local_subnet()
    };

    if subnet_base.is_empty() {
        return Json(DiscoverResponse {
            devices: Vec::new(),
            subnet: "unknown — no private adapter found".to_string(),
            local_ip,
            available_subnets,
            scan_duration_ms: 0,
            total_found: 0,
        });
    }

    // 2. Concurrent ping sweep (.1 – .254) — populates the OS ARP cache
    let sem = Arc::new(tokio::sync::Semaphore::new(60));
    let mut join_set: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();

    for i in 1u8..=254u8 {
        let ip = format!("{}.{}", subnet_base, i);
        let sem = sem.clone();
        join_set.spawn(async move {
            let _permit = sem.acquire_owned().await;
            let _ = timeout(
                Duration::from_millis(600),
                tokio::process::Command::new("ping")
                    .args(["-n", "1", "-w", "400", &ip])
                    .output(),
            )
            .await;
        });
    }
    while join_set.join_next().await.is_some() {}

    // 3. Read the ARP cache — gives us IP → MAC for every responding host
    let arp_map = parse_arp_table();

    // 4. Default gateway IP (to mark it specially)
    let gateway = get_default_gateway_ip();

    // 5. For each ARP entry in our subnet, concurrently resolve hostname + vendor
    let resolve_sem = Arc::new(tokio::sync::Semaphore::new(15));
    let mut resolve_set: tokio::task::JoinSet<NetworkDevice> = tokio::task::JoinSet::new();

    let local_ip_c  = local_ip.clone();
    let gateway_c   = gateway.clone();
    // Use trailing dot so "192.168.1" matches "192.168.1.x" but NOT "192.168.10.x"
    let subnet_prefix = format!("{}.", subnet_base);

    for (ip, mac) in arp_map {
        if !ip.starts_with(&subnet_prefix) {
            continue;
        }
        let rsem       = resolve_sem.clone();
        let is_local   = ip == local_ip_c;
        let is_gateway = ip == gateway_c;
        let vendor     = lookup_vendor(&mac);

        resolve_set.spawn(async move {
            let _permit  = rsem.acquire_owned().await;
            let hostname = resolve_hostname_async(&ip).await;
            NetworkDevice { ip, mac, hostname, vendor, is_local, is_gateway }
        });
    }

    let mut devices = Vec::new();
    while let Some(Ok(dev)) = resolve_set.join_next().await {
        devices.push(dev);
    }

    // Sort by IP address numerically
    devices.sort_by_key(|d| ip_to_u32(&d.ip));

    let total    = devices.len();
    let duration = start.elapsed().as_millis() as u64;

    Json(DiscoverResponse {
        subnet: format!("{}.0/24", subnet_base),
        local_ip,
        available_subnets,
        scan_duration_ms: duration,
        total_found: total,
        devices,
    })
}

/// Collect all private IPv4 candidates as (adapter_name, ip_string) pairs.
/// Sources: pnet interfaces + ipconfig /all output.
fn collect_subnet_candidates() -> Vec<(String, String)> {
    let mut candidates: Vec<(String, String)> = Vec::new();

    // ── pnet ────────────────────────────────────────────────────────────────
    let ifaces = safe_interfaces();
    for iface in &ifaces {
        if iface.is_loopback() { continue; }
        for ip_net in &iface.ips {
            if let pnet::ipnetwork::IpNetwork::V4(v4) = ip_net {
                let ip = v4.ip();
                let o  = ip.octets();
                if o[0] == 0 || o[0] == 127 || (o[0] == 169 && o[1] == 254) { continue; }
                if is_rfc1918(o[0], o[1]) {
                    candidates.push((iface.description.clone(), ip.to_string()));
                }
            }
        }
    }

    // ── ipconfig /all (section-by-section) ──────────────────────────────────
    if let Ok(out) = std::process::Command::new("ipconfig").arg("/all").output() {
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let mut adapter_name = String::new();

        for line in text.lines() {
            // Adapter header: not indented, ends with ':'
            if !line.starts_with(' ') && !line.starts_with('\t') && line.trim().ends_with(':') {
                adapter_name = line.trim().trim_end_matches(':').to_string();
                continue;
            }
            let t = line.trim();
            if t.contains("IPv4 Address") {
                if let Some(pos) = t.rfind(": ") {
                    let raw = t[pos + 2..]
                        .trim()
                        .trim_end_matches("(Preferred)")
                        .trim()
                        .to_string();
                    if raw.is_empty() || raw.starts_with("169.254") || raw == "127.0.0.1" {
                        continue;
                    }
                    let p: Vec<&str> = raw.split('.').collect();
                    if p.len() == 4 {
                        if let (Ok(a), Ok(b)) = (p[0].parse::<u8>(), p[1].parse::<u8>()) {
                            if is_rfc1918(a, b) {
                                // Only add if not already present from pnet
                                if !candidates.iter().any(|(_, ip)| ip == &raw) {
                                    candidates.push((adapter_name.clone(), raw));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    candidates
}

/// Keywords that identify virtual / non-physical network adapters to skip.
const VIRTUAL_KW: &[&str] = &[
    "virtualbox", "vmware", "hyper-v", "hyperv", "virtual",
    "bluetooth", "tunnel", "teredo", "isatap", "loopback",
    "vpn", "tap-", "tun0", "wan miniport", "pseudo",
];

fn is_virtual_adapter(name: &str) -> bool {
    let lower = name.to_lowercase();
    VIRTUAL_KW.iter().any(|kw| lower.contains(kw))
}

/// Return (local_ip, subnet_base) e.g. ("192.168.1.5", "192.168.1").
/// Prefers real physical adapters over virtual (VirtualBox / VMware / Hyper-V).
fn detect_local_subnet() -> (String, String) {
    let candidates = collect_subnet_candidates();

    // Pass 1: non-virtual adapters only
    for (adapter, ip) in &candidates {
        if is_virtual_adapter(adapter) { continue; }
        let p: Vec<&str> = ip.split('.').collect();
        if p.len() >= 3 {
            return (ip.clone(), format!("{}.{}.{}", p[0], p[1], p[2]));
        }
    }

    // Pass 2: any private IP (fallback — user can override via query param)
    for (_, ip) in &candidates {
        let p: Vec<&str> = ip.split('.').collect();
        if p.len() >= 3 {
            return (ip.clone(), format!("{}.{}.{}", p[0], p[1], p[2]));
        }
    }

    ("127.0.0.1".to_string(), String::new())
}

/// Returns true for RFC 1918 private address ranges.
fn is_rfc1918(a: u8, b: u8) -> bool {
    a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}

/// Parse `arp -a` output into an IP → MAC map.
/// Accepts both "dynamic" entries (live hosts) and "static" entries
/// that carry real unicast MACs (e.g. the gateway in some Windows builds).
fn parse_arp_table() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let output = match std::process::Command::new("arp").arg("-a").output() {
        Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
        Err(_) => return map,
    };

    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        // Windows format: "  192.168.1.1   aa-bb-cc-dd-ee-ff   dynamic"
        if parts.len() < 3 {
            continue;
        }
        let ip      = parts[0];
        let mac_raw = parts[1];
        let kind    = parts[2]; // "dynamic" | "static"

        // Skip header / interface lines — they don't have a valid MAC field
        if !mac_raw.contains('-') && !mac_raw.contains(':') {
            continue;
        }
        // Skip multicast and broadcast IPs
        if ip.starts_with("224.") || ip.starts_with("239.")
            || ip.starts_with("255.") || ip.ends_with(".255")
        {
            continue;
        }
        // Normalise MAC: aa-bb-cc-dd-ee-ff → AA:BB:CC:DD:EE:FF
        let mac = mac_raw.replace('-', ":").to_uppercase();
        if mac == "00:00:00:00:00:00" || mac == "FF:FF:FF:FF:FF:FF" {
            continue;
        }
        // Accept dynamic (confirmed alive) and static with real unicast MACs
        if kind == "dynamic" || kind == "static" {
            map.insert(ip.to_string(), mac);
        }
    }
    map
}

/// Extract the default gateway IP from `ipconfig` output.
fn get_default_gateway_ip() -> String {
    let output = match std::process::Command::new("ipconfig").output() {
        Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
        Err(_) => return String::new(),
    };
    // ipconfig can produce multi-line gateway entries when both IPv6 link-local
    // and IPv4 addresses are present, e.g.:
    //   Default Gateway . . . : fe80::1%17
    //                           192.168.0.1   <- continuation line (no key)
    // Strategy: collect every candidate from "Default Gateway" lines AND
    // unlabelled continuation lines immediately after one, then return the
    // first pure IPv4 address found.
    let mut in_gateway = false;
    let mut ipv4_candidates: Vec<String> = Vec::new();

    for line in output.lines() {
        let t = line.trim();
        if t.starts_with("Default Gateway") {
            in_gateway = true;
            if let Some(pos) = t.find(": ") {
                let val = t[pos + 2..].trim().to_string();
                if !val.is_empty() && val != "::" {
                    if !val.contains(':') {   // skip IPv6
                        ipv4_candidates.push(val);
                    }
                }
            }
        } else if in_gateway {
            // A continuation line starts with whitespace and contains only the address
            if line.starts_with(' ') || line.starts_with('\t') {
                if !t.is_empty() && !t.contains('.') == false && !t.contains(':') {
                    // Looks like a plain IPv4 address on a continuation line
                    ipv4_candidates.push(t.to_string());
                }
                // keep in_gateway for the next continuation line
            } else {
                in_gateway = false;
            }
        }
    }

    ipv4_candidates.into_iter()
        .find(|ip| ip.split('.').count() == 4)
        .unwrap_or_default()
}

/// Resolve a PTR (reverse DNS) record for an IP via nslookup (1.5 s timeout).
async fn resolve_hostname_async(ip: &str) -> String {
    use tokio::time::{timeout, Duration};
    let ip = ip.to_string();
    match timeout(
        Duration::from_millis(1500),
        tokio::process::Command::new("nslookup").arg(&ip).output(),
    )
    .await
    {
        Ok(Ok(out)) => {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let t = line.trim();
                if t.starts_with("Name:") {
                    let name = t[5..].trim().to_string();
                    if !name.is_empty() {
                        return name;
                    }
                }
            }
            String::new()
        }
        _ => String::new(),
    }
}

/// Look up a vendor name from the first 3 MAC octets (OUI).
fn lookup_vendor(mac: &str) -> String {
    let upper = mac.to_uppercase().replace('-', ":");
    if upper.len() < 8 {
        return String::new();
    }
    let oui = &upper[..8];
    let v = match oui {
        // Raspberry Pi Foundation
        "B8:27:EB" | "DC:A6:32" | "E4:5F:01" | "28:CD:C1" | "D8:3A:DD" | "2C:CF:67" => "Raspberry Pi",
        // Apple
        "00:03:93" | "00:0A:27" | "00:1C:B3" | "00:25:00" | "28:CF:DA" | "3C:22:FB" |
        "54:26:96" | "AC:BC:32" | "F0:B4:79" | "DC:2B:61" | "60:F8:1D" | "04:52:F3" |
        "00:17:F2" | "00:1E:C2" | "04:DB:56" | "7C:C3:A1" | "E0:F5:C6" | "98:01:A7" |
        "A4:C3:F0" | "B0:34:95" | "24:A0:74" | "F8:FF:C2" | "00:26:08" | "84:38:35" => "Apple",
        // Samsung
        "00:12:FB" | "00:16:32" | "00:1A:8A" | "00:24:54" | "04:18:0F" | "38:AA:3C" |
        "50:85:69" | "60:A1:0A" | "78:25:AD" | "98:52:B1" | "B4:3A:28" | "5C:E8:EB" |
        "90:18:7C" | "A0:07:98" | "2C:AE:2B" | "68:27:37" | "CC:07:AB" | "D0:22:BE" => "Samsung",
        // Intel
        "00:02:B3" | "00:07:E9" | "00:0E:35" | "00:1B:21" | "00:1F:3B" | "00:23:14" |
        "14:10:9F" | "24:77:03" | "48:51:B7" | "60:36:DD" | "8C:EC:4B" | "A4:34:D9" |
        "4C:79:6E" | "50:76:AF" | "68:05:CA" | "94:65:9C" | "C8:D9:D2" | "D0:7E:35" => "Intel",
        // Cisco
        "00:00:0C" | "00:01:42" | "00:07:85" | "00:0B:5F" | "00:0D:28" | "00:0E:D6" |
        "00:13:C3" | "00:1A:2F" | "00:1B:0C" | "00:1C:57" | "00:21:1B" | "00:23:AC" |
        "00:07:7D" | "00:08:20" | "00:09:11" | "00:0A:41" | "00:0F:23" | "00:11:21" => "Cisco",
        // TP-Link
        "14:CF:92" | "50:C7:BF" | "54:C8:0F" | "64:70:02" | "74:DA:38" | "84:16:F9" |
        "90:F6:52" | "98:DA:C4" | "B0:4E:26" | "C0:25:E9" | "EC:08:6B" | "F4:F2:6D" |
        "A0:F3:C1" | "AC:84:C6" | "00:1D:0F" | "54:E6:FC" | "E8:94:F6" | "78:8A:20" => "TP-Link",
        // D-Link
        "00:0D:88" | "00:11:95" | "00:15:E9" | "00:19:5B" | "00:22:B0" | "1C:7E:E5" |
        "34:08:04" | "5C:D9:98" | "84:C9:B2" | "BC:F6:85" | "C4:A8:1D" | "F0:7D:68" |
        "00:17:9A" | "00:1C:F0" | "28:10:7B" | "78:32:1B" | "90:94:E4" | "B8:A3:86" => "D-Link",
        // ASUS
        "00:0C:6E" | "00:11:2F" | "00:15:F2" | "00:1B:FC" | "04:92:26" | "14:DA:E9" |
        "18:31:BF" | "2C:FD:A1" | "3C:18:A0" | "60:45:CB" | "74:D0:2B" | "90:E6:BA" |
        "04:D4:C4" | "08:60:6E" | "10:BF:48" | "20:CF:30" | "00:E0:4C" | "48:EE:0C" => "ASUS",
        // NETGEAR
        "00:09:5B" | "00:14:6C" | "00:1B:2F" | "00:22:3F" | "1C:1B:0D" | "2C:B0:5D" |
        "44:94:FC" | "6C:B0:CE" | "84:1B:5E" | "A0:40:A0" | "C0:FF:D4" | "E0:46:9A" |
        "20:4E:7F" | "9C:D3:6D" | "E0:91:F5" | "00:26:F2" | "00:24:B2" | "30:46:9A" => "NETGEAR",
        // Huawei
        "00:25:9E" | "00:E0:FC" | "10:1B:54" | "18:C5:8A" | "2C:9D:1E" | "34:29:12" |
        "40:4D:8E" | "48:46:FB" | "54:89:98" | "5C:7D:5E" | "68:13:24" | "78:1D:BA" |
        "04:02:1F" | "04:BD:70" | "0C:37:DC" | "20:08:ED" | "28:31:52" | "38:37:8B" => "Huawei",
        // Google / Pixel / Chromecast
        "00:1A:11" | "08:9E:08" | "1C:F2:9A" | "3C:5A:B4" | "54:60:09" | "6C:AD:F8" |
        "A4:77:33" | "C4:7A:B5" | "D4:F5:47" | "F4:F5:E8" | "48:D6:D5" | "70:3A:CB" |
        "20:DF:B9" | "28:6C:07" | "54:DF:8A" | "58:6D:8F" | "7C:2E:BD" | "F4:F5:DB" => "Google",
        // Amazon / Echo / Kindle / Ring
        "18:74:2E" | "28:EF:01" | "34:D2:70" | "40:B4:CD" | "50:F5:DA" | "68:37:E9" |
        "74:75:48" | "84:D6:D0" | "A0:02:DC" | "B4:7C:9C" | "FC:A1:83" | "44:65:0D" |
        "38:F7:3D" | "3C:A6:F6" | "74:C2:46" | "78:E1:03" | "F0:27:2D" | "F0:4F:7C" => "Amazon",
        // Microsoft / Xbox / Surface
        "00:03:FF" | "00:0D:3A" | "00:15:5D" | "00:17:FA" | "00:50:F2" | "28:18:78" |
        "48:50:73" | "7C:1E:52" | "BC:83:85" | "C4:9D:ED" | "EC:9B:F3" | "7C:ED:8D" |
        "24:0A:64" | "28:C6:3F" | "60:45:BD" | "84:BD:80" | "90:B6:86" | "D0:59:E4" => "Microsoft",
        // Dell
        "00:08:74" | "00:0B:DB" | "00:11:43" | "00:13:72" | "00:16:F0" | "00:1A:4B" |
        "14:18:77" | "18:66:DA" | "24:B6:FD" | "44:A8:42" | "74:86:E2" | "F0:4D:A2" |
        "00:21:9B" | "00:22:19" | "00:23:AE" | "3C:A9:F4" | "5C:26:0A" | "94:18:82" => "Dell",
        // HP
        "00:01:E6" | "00:09:D9" | "00:0B:CD" | "00:12:79" | "00:16:35" | "00:18:71" |
        "04:01:8C" | "18:A9:05" | "24:BE:05" | "40:B0:34" | "84:B5:17" | "B4:B5:2F" |
        "00:14:38" | "00:1C:C4" | "00:1E:0B" | "00:25:B3" | "08:00:09" | "68:B5:99" => "HP",
        // Lenovo
        "00:1A:6B" | "00:21:CC" | "14:1A:A3" | "34:17:EB" | "48:2A:E3" |
        "60:6C:66" | "84:7B:57" | "9C:AD:97" | "AC:B5:7D" | "C4:65:16" | "F8:16:54" |
        "10:02:B5" | "20:47:DA" | "28:D2:44" | "54:05:DB" | "0C:8B:FD" | "3C:2A:F4" => "Lenovo",
        // VMware
        "00:0C:29" | "00:50:56" | "00:05:69" | "00:1C:14" => "VMware",
        // VirtualBox / Oracle
        "08:00:27" => "VirtualBox",
        // Ubiquiti / UniFi
        "04:18:D6" | "0C:80:63" | "24:A4:3C" | "44:D9:E7" | "68:72:51" |
        "80:2A:A8" | "B4:FB:E4" | "DC:9F:DB" | "F0:9F:C2" | "FC:EC:DA" |
        "00:15:6D" | "00:27:22" | "AC:8B:A9" | "E0:63:DA" | "F4:92:BF" => "Ubiquiti",
        // Xiaomi / Redmi
        "0C:1D:AF" | "10:2A:B3" | "34:CE:00" | "58:44:98" |
        "64:09:80" | "A4:C1:38" | "C4:6A:B7" | "F8:A4:5F" | "FC:64:BA" |
        "14:F6:5A" | "50:64:2B" | "68:DF:DD" | "78:11:DC" | "9C:99:A0" => "Xiaomi",
        // Sony / PlayStation
        "00:04:1F" | "00:13:A9" | "00:1D:0D" | "28:0D:FC" | "70:2A:D5" |
        "A8:E3:EE" | "BC:60:A7" | "F8:D0:AC" | "2C:7B:BA" | "5C:18:4A" => "Sony",
        // Nintendo
        "00:09:BF" | "00:16:56" | "00:17:AB" | "00:19:1D" | "00:1A:E9" |
        "7C:BB:8A" | "8C:56:C5" | "98:B6:E9" | "A4:5C:27" | "CC:9E:00" => "Nintendo",
        // Realtek
        "52:54:00" | "00:01:6C" | "00:02:C1" => "Realtek",
        _ => "",
    };
    v.to_string()
}

/// Convert a dotted-decimal IPv4 string to a u32 for numeric sorting.
fn ip_to_u32(ip: &str) -> u32 {
    ip.split('.')
        .filter_map(|s| s.parse::<u32>().ok())
        .fold(0u32, |acc, oct| (acc << 8) | oct)
}
