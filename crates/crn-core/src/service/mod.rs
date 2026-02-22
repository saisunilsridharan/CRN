pub mod banner;
pub mod probes;
pub mod signatures;

use crate::models::{Protocol, ServiceInfo};
use probes::ProbeDatabase;
use std::net::IpAddr;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct ServiceDetector {
    db: ProbeDatabase,
}

impl ServiceDetector {
    pub fn load() -> Result<Self, String> {
        let db = ProbeDatabase::load()?;
        Ok(Self { db })
    }

    pub async fn detect(&self, target: IpAddr, port: u16, protocol: Protocol) -> Option<ServiceInfo> {
        if protocol == Protocol::Udp {
            return self.detect_udp_service(port);
        }

        let probes = self.db.get_probes_for_port(port);

        // Try only the first 2 probes to keep detection fast
        for probe in probes.into_iter().take(2) {
            let send_data = if probe.send.is_empty() {
                None
            } else {
                Some(
                    probe
                        .send
                        .replace("\\r", "\r")
                        .replace("\\n", "\n")
                        .into_bytes(),
                )
            };

            let response = banner::grab_banner(
                target,
                port,
                send_data.as_deref(),
                Duration::from_millis(1500),
            )
            .await;

            if let Ok(response) = response {
                if let Some(service) = signatures::match_response(&response, &probe.matches) {
                    return Some(service);
                }
            }
        }

        // Fallback: try well-known port names (instant, no network)
        self.well_known_service(port)
    }

    fn detect_udp_service(&self, port: u16) -> Option<ServiceInfo> {
        let name = match port {
            53 => "dns",
            67 | 68 => "dhcp",
            69 => "tftp",
            123 => "ntp",
            161 | 162 => "snmp",
            500 => "isakmp",
            514 => "syslog",
            1900 => "ssdp",
            5353 => "mdns",
            _ => return None,
        };
        Some(ServiceInfo {
            name: name.to_string(),
            product: None,
            version: None,
            info: None,
        })
    }

    fn well_known_service(&self, port: u16) -> Option<ServiceInfo> {
        let name = match port {
            21 => "ftp",
            22 => "ssh",
            23 => "telnet",
            25 => "smtp",
            53 => "dns",
            80 => "http",
            110 => "pop3",
            111 => "rpcbind",
            135 => "msrpc",
            139 => "netbios-ssn",
            143 => "imap",
            443 => "https",
            445 => "microsoft-ds",
            993 => "imaps",
            995 => "pop3s",
            1433 => "ms-sql",
            1521 => "oracle",
            3306 => "mysql",
            3389 => "ms-wbt-server",
            5432 => "postgresql",
            5900 => "vnc",
            6379 => "redis",
            8080 => "http-proxy",
            8443 => "https-alt",
            27017 => "mongodb",
            _ => return None,
        };
        Some(ServiceInfo {
            name: name.to_string(),
            product: None,
            version: None,
            info: Some("well-known port".to_string()),
        })
    }
}
