use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;

pub type ScanId = Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRequest {
    pub targets: Vec<String>,
    pub ports: String,
    #[serde(default = "default_scan_type")]
    pub scan_type: ScanType,
    #[serde(default = "default_true")]
    pub service_detection: bool,
    #[serde(default)]
    pub os_detection: bool,
    #[serde(default = "default_timeout")]
    pub timeout_ms: u64,
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,
    /// Optional source IP to bind outgoing connections to a specific interface
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<String>,
}

fn default_scan_type() -> ScanType {
    ScanType::TcpConnect
}
fn default_true() -> bool {
    true
}
fn default_timeout() -> u64 {
    3000
}
fn default_concurrency() -> usize {
    256
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanType {
    TcpConnect,
    Syn,
    Udp,
}

impl fmt::Display for ScanType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanType::TcpConnect => write!(f, "tcp_connect"),
            ScanType::Syn => write!(f, "syn"),
            ScanType::Udp => write!(f, "udp"),
        }
    }
}

impl std::str::FromStr for ScanType {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().replace('-', "_").as_str() {
            "tcp_connect" | "tcp" | "connect" => Ok(ScanType::TcpConnect),
            "syn" | "stealth" => Ok(ScanType::Syn),
            "udp" => Ok(ScanType::Udp),
            _ => Err(format!("Unknown scan type: {s}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Protocol::Tcp => write!(f, "tcp"),
            Protocol::Udp => write!(f, "udp"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortState {
    Open,
    Closed,
    Filtered,
}

impl fmt::Display for PortState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PortState::Open => write!(f, "open"),
            PortState::Closed => write!(f, "closed"),
            PortState::Filtered => write!(f, "filtered"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Running,
    Completed,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub info: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsInfo {
    pub name: String,
    pub accuracy: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ScanEvent {
    ScanStarted {
        scan_id: ScanId,
        total_targets: usize,
        total_ports: usize,
    },
    HostDiscovered {
        host: String,
    },
    PortFound {
        host: String,
        port: u16,
        protocol: Protocol,
        state: PortState,
    },
    ServiceDetected {
        host: String,
        port: u16,
        service: ServiceInfo,
    },
    OsDetected {
        host: String,
        os: OsInfo,
    },
    Progress {
        percent: f32,
        hosts_done: usize,
        hosts_total: usize,
    },
    ScanComplete {
        scan_id: ScanId,
        duration_ms: u64,
    },
    ScanCancelled {
        scan_id: ScanId,
        reason: String,
    },
    Error {
        message: String,
    },
}

impl ScanEvent {
    pub fn event_type_str(&self) -> &'static str {
        match self {
            ScanEvent::ScanStarted { .. } => "scan_started",
            ScanEvent::HostDiscovered { .. } => "host_discovered",
            ScanEvent::PortFound { .. } => "port_found",
            ScanEvent::ServiceDetected { .. } => "service_detected",
            ScanEvent::OsDetected { .. } => "os_detected",
            ScanEvent::Progress { .. } => "progress",
            ScanEvent::ScanComplete { .. } => "scan_complete",
            ScanEvent::ScanCancelled { .. } => "scan_cancelled",
            ScanEvent::Error { .. } => "error",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortResult {
    pub port: u16,
    pub protocol: Protocol,
    pub state: PortState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<ServiceInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostResult {
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    pub ports: Vec<PortResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<OsInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub scan_id: ScanId,
    pub request: ScanRequest,
    pub hosts: Vec<HostResult>,
    pub started_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
    pub status: ScanStatus,
    pub duration_ms: Option<u64>,
}
