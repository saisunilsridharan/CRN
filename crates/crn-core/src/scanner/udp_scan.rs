use crate::models::PortState;
use async_trait::async_trait;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use super::PortScanner;

pub struct UdpScanner {
    pub scan_timeout: Duration,
    pub source_ip: Option<IpAddr>,
}

impl UdpScanner {
    pub fn new(timeout_ms: u64) -> Self {
        Self {
            scan_timeout: Duration::from_millis(timeout_ms),
            source_ip: None,
        }
    }

    fn get_probe_payload(port: u16) -> &'static [u8] {
        match port {
            53 => b"\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00", // DNS query stub
            161 => b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x04\x00\x00\x00\x00\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00", // SNMP
            123 => b"\xe3\x00\x04\xfa\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xc5\x4f\x23\x4b\x71\xb1\x52\xf8", // NTP
            _ => b"\x00", // generic probe
        }
    }
}

#[async_trait]
impl PortScanner for UdpScanner {
    async fn scan_port(&self, target: IpAddr, port: u16, scan_timeout: Duration) -> PortState {
        let bind_addr: SocketAddr = match self.source_ip {
            Some(ip) => SocketAddr::new(ip, 0),
            None => match target {
                IpAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
                IpAddr::V6(_) => "[::]:0".parse().unwrap(),
            },
        };

        let socket = match UdpSocket::bind(bind_addr).await {
            Ok(s) => s,
            Err(_) => return PortState::Filtered,
        };

        let target_addr = SocketAddr::new(target, port);
        let payload = Self::get_probe_payload(port);

        if socket.send_to(payload, target_addr).await.is_err() {
            return PortState::Filtered;
        }

        let mut buf = vec![0u8; 1024];
        match timeout(scan_timeout, socket.recv_from(&mut buf)).await {
            Ok(Ok((len, _))) if len > 0 => PortState::Open,
            Ok(Err(e)) => {
                let err_str = e.to_string();
                if err_str.contains("refused")
                    || err_str.contains("unreachable")
                    || err_str.contains("10054")
                {
                    PortState::Closed
                } else {
                    PortState::Filtered
                }
            }
            _ => PortState::Filtered, // timeout = open|filtered, report as filtered
        }
    }

    fn set_source_ip(&mut self, source_ip: IpAddr) {
        self.source_ip = Some(source_ip);
    }
}
