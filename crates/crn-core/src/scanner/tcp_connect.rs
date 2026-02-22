use crate::models::PortState;
use async_trait::async_trait;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpSocket;
use tokio::time::timeout;

use super::PortScanner;

pub struct TcpConnectScanner {
    pub connect_timeout: Duration,
    pub source_ip: Option<IpAddr>,
}

impl TcpConnectScanner {
    pub fn new(timeout_ms: u64) -> Self {
        Self {
            connect_timeout: Duration::from_millis(timeout_ms),
            source_ip: None,
        }
    }
}

#[async_trait]
impl PortScanner for TcpConnectScanner {
    async fn scan_port(&self, target: IpAddr, port: u16, _timeout: Duration) -> PortState {
        let addr = SocketAddr::new(target, port);
        let connect_timeout = self.connect_timeout;

        let connect_result = match self.source_ip {
            Some(src_ip) => {
                let socket = match target {
                    IpAddr::V4(_) => TcpSocket::new_v4(),
                    IpAddr::V6(_) => TcpSocket::new_v6(),
                };
                let socket = match socket {
                    Ok(s) => s,
                    Err(_) => return PortState::Filtered,
                };
                let bind_addr = SocketAddr::new(src_ip, 0);
                if socket.bind(bind_addr).is_err() {
                    return PortState::Filtered;
                }
                timeout(connect_timeout, socket.connect(addr)).await
            }
            None => {
                timeout(connect_timeout, async {
                    tokio::net::TcpStream::connect(addr).await
                })
                .await
            }
        };

        match connect_result {
            Ok(Ok(_stream)) => PortState::Open,
            Ok(Err(e)) => {
                let err_str = e.to_string();
                if err_str.contains("refused")
                    || err_str.contains("reset")
                    || err_str.contains("10061") // WSAECONNREFUSED
                {
                    PortState::Closed
                } else {
                    PortState::Filtered
                }
            }
            Err(_) => PortState::Filtered,
        }
    }

    fn set_source_ip(&mut self, source_ip: IpAddr) {
        self.source_ip = Some(source_ip);
    }
}
