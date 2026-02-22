pub mod fingerprint;

use crate::models::OsInfo;
use fingerprint::{identify_os, OsFingerprint};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::timeout;

pub struct OsDetector;

impl OsDetector {
    pub async fn detect(target: IpAddr, open_port: u16) -> Option<OsInfo> {
        let addr = SocketAddr::new(target, open_port);

        // Connect to extract TCP/IP stack characteristics
        let stream = match timeout(Duration::from_secs(5), TcpStream::connect(addr)).await {
            Ok(Ok(s)) => s,
            _ => return None,
        };

        // Extract TTL from socket (platform-specific)
        let ttl = match stream.ttl() {
            Ok(t) => t as u8,
            Err(_) => return None,
        };

        // Infer initial TTL (round up to nearest common value)
        let initial_ttl = match ttl {
            0..=32 => 32,
            33..=64 => 64,
            65..=128 => 128,
            _ => 255,
        };

        let fp = OsFingerprint {
            ttl: initial_ttl,
            window_size: 65535, // Default; real implementation would read from raw packet
            df_bit: true,       // Default; real implementation would check IP header
        };

        identify_os(&fp)
    }
}
