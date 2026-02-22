pub mod common;
pub mod syn_scan;
pub mod tcp_connect;
pub mod udp_scan;

use crate::models::PortState;
use async_trait::async_trait;
use std::net::IpAddr;
use std::time::Duration;

#[async_trait]
pub trait PortScanner: Send + Sync {
    async fn scan_port(&self, target: IpAddr, port: u16, timeout: Duration) -> PortState;

    /// Set a source IP to bind outgoing connections to a specific interface.
    /// Default implementation is a no-op for scanners that don't support it.
    fn set_source_ip(&mut self, _source_ip: IpAddr) {}
}
