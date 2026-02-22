use comfy_table::{Cell, Color, ContentArrangement, Table};
use crn_core::models::{PortState, ScanResult};

pub fn print_table(result: &ScanResult) {
    println!("Scan Results ({})", result.scan_id);
    println!("Status: {:?}", result.status);
    if let Some(duration) = result.duration_ms {
        println!("Duration: {:.2}s", duration as f64 / 1000.0);
    }
    println!();

    if result.hosts.is_empty() {
        println!("No hosts found.");
        return;
    }

    for host in &result.hosts {
        let host_label = if let Some(ref hostname) = host.hostname {
            format!("{hostname} ({})", host.address)
        } else {
            host.address.clone()
        };
        println!("Host: {host_label}");

        if let Some(ref os) = host.os {
            println!(
                "OS: {} (accuracy: {}%)",
                os.name, os.accuracy
            );
        }

        if host.ports.is_empty() {
            println!("  No open ports found.");
            println!();
            continue;
        }

        let mut table = Table::new();
        table.set_content_arrangement(ContentArrangement::Dynamic);
        table.set_header(vec![
            Cell::new("PORT").fg(Color::Cyan),
            Cell::new("STATE").fg(Color::Cyan),
            Cell::new("SERVICE").fg(Color::Cyan),
            Cell::new("VERSION").fg(Color::Cyan),
        ]);

        for port in &host.ports {
            let state_cell = match port.state {
                PortState::Open => Cell::new("open").fg(Color::Green),
                PortState::Filtered => Cell::new("filtered").fg(Color::Yellow),
                PortState::Closed => Cell::new("closed").fg(Color::Red),
            };

            let service_name = port
                .service
                .as_ref()
                .map(|s| s.name.as_str())
                .unwrap_or("-");

            let version = port
                .service
                .as_ref()
                .map(|s| {
                    let mut v = String::new();
                    if let Some(ref product) = s.product {
                        v.push_str(product);
                    }
                    if let Some(ref ver) = s.version {
                        if !v.is_empty() {
                            v.push(' ');
                        }
                        v.push_str(ver);
                    }
                    if v.is_empty() {
                        "-".to_string()
                    } else {
                        v
                    }
                })
                .unwrap_or_else(|| "-".to_string());

            table.add_row(vec![
                Cell::new(format!("{}/{}", port.port, port.protocol)),
                state_cell,
                Cell::new(service_name),
                Cell::new(version),
            ]);
        }

        println!("{table}");
        println!();
    }
}

pub fn print_json(result: &ScanResult) {
    match serde_json::to_string_pretty(result) {
        Ok(json) => println!("{json}"),
        Err(e) => eprintln!("Error serializing result: {e}"),
    }
}
