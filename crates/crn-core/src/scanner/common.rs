use std::net::IpAddr;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ScanError {
    #[error("Failed to resolve target '{0}': {1}")]
    ResolveError(String, String),
    #[error("Invalid port specification: {0}")]
    InvalidPortSpec(String),
    #[error("Network error: {0}")]
    NetworkError(String),
    #[error("Scan cancelled")]
    Cancelled,
    #[error("Privilege error: {0}")]
    PrivilegeError(String),
}

pub fn resolve_targets(targets: &[String]) -> Result<Vec<(String, IpAddr)>, ScanError> {
    let mut resolved = Vec::new();

    for target in targets {
        if let Ok(ip) = target.parse::<IpAddr>() {
            resolved.push((target.clone(), ip));
            continue;
        }

        if let Ok(network) = target.parse::<ipnetwork::IpNetwork>() {
            for ip in network.iter() {
                resolved.push((ip.to_string(), ip));
            }
            continue;
        }

        match dns_lookup::lookup_host(target) {
            Ok(ips) => {
                if let Some(ip) = ips.into_iter().next() {
                    resolved.push((target.clone(), ip));
                } else {
                    return Err(ScanError::ResolveError(
                        target.clone(),
                        "No addresses found".to_string(),
                    ));
                }
            }
            Err(e) => {
                return Err(ScanError::ResolveError(target.clone(), e.to_string()));
            }
        }
    }

    Ok(resolved)
}

pub fn parse_ports(spec: &str) -> Result<Vec<u16>, ScanError> {
    let mut ports = Vec::new();

    for part in spec.split(',') {
        let part = part.trim();
        if part.contains('-') {
            let bounds: Vec<&str> = part.split('-').collect();
            if bounds.len() != 2 {
                return Err(ScanError::InvalidPortSpec(format!(
                    "Invalid range: {part}"
                )));
            }
            let start: u16 = bounds[0]
                .trim()
                .parse()
                .map_err(|_| ScanError::InvalidPortSpec(format!("Invalid port: {}", bounds[0])))?;
            let end: u16 = bounds[1]
                .trim()
                .parse()
                .map_err(|_| ScanError::InvalidPortSpec(format!("Invalid port: {}", bounds[1])))?;
            if start > end {
                return Err(ScanError::InvalidPortSpec(format!(
                    "Start port {start} > end port {end}"
                )));
            }
            for port in start..=end {
                ports.push(port);
            }
        } else {
            let port: u16 = part
                .parse()
                .map_err(|_| ScanError::InvalidPortSpec(format!("Invalid port: {part}")))?;
            ports.push(port);
        }
    }

    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ports_single() {
        let ports = parse_ports("80").unwrap();
        assert_eq!(ports, vec![80]);
    }

    #[test]
    fn test_parse_ports_range() {
        let ports = parse_ports("1-5").unwrap();
        assert_eq!(ports, vec![1, 2, 3, 4, 5]);
    }

    #[test]
    fn test_parse_ports_mixed() {
        let ports = parse_ports("80,443,8080-8082").unwrap();
        assert_eq!(ports, vec![80, 443, 8080, 8081, 8082]);
    }

    #[test]
    fn test_parse_ports_dedup() {
        let ports = parse_ports("80,80,443").unwrap();
        assert_eq!(ports, vec![80, 443]);
    }
}
