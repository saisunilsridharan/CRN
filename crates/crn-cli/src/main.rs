use clap::Parser;
use indicatif::{ProgressBar, ProgressStyle};
use crn_core::config::Config;
use crn_core::engine::ScanEngine;
use crn_core::models::{ScanEvent, ScanRequest, ScanType};
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

mod output;

#[derive(Parser)]
#[command(
    name = "crn",
    version,
    about = "A network scanner built in Rust"
)]
struct Args {
    /// Target hosts (IPs, CIDRs, hostnames)
    targets: Vec<String>,

    /// Port specification (e.g., "80,443", "1-1024", "1-65535")
    #[arg(short, long, default_value = "1-1024")]
    ports: String,

    /// Scan type: tcp-connect, syn, udp
    #[arg(short = 's', long, default_value = "tcp-connect")]
    scan_type: String,

    /// Enable service/version detection
    #[arg(short = 'A', long)]
    service_detection: bool,

    /// Enable OS detection
    #[arg(short = 'O', long)]
    os_detection: bool,

    /// Config file path
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Use a scan profile from config
    #[arg(long)]
    profile: Option<String>,

    /// Output format: table, json
    #[arg(short, long, default_value = "table")]
    output: String,

    /// Max concurrent connections
    #[arg(long, default_value = "256")]
    concurrency: usize,

    /// Timeout in milliseconds
    #[arg(short, long, default_value = "3000")]
    timeout: u64,

    /// Start the web server instead of scanning
    #[arg(long)]
    serve: bool,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    // Initialize logging
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    // Load config
    let config = Config::load(args.config.as_deref()).unwrap_or_else(|e| {
        eprintln!("Warning: Failed to load config: {e}, using defaults");
        Config::default()
    });

    if args.serve {
        eprintln!("Use crn-server binary to start the web server");
        eprintln!("  cargo run -p crn-server");
        std::process::exit(1);
    }

    if args.targets.is_empty() {
        eprintln!("Error: No targets specified");
        eprintln!("Usage: crn <targets> [options]");
        eprintln!("Example: crn 192.168.1.1 -p 80,443 -s tcp-connect");
        std::process::exit(1);
    }

    let scan_type: ScanType = args.scan_type.parse().unwrap_or_else(|e| {
        eprintln!("Error: {e}");
        std::process::exit(1);
    });

    // Build scan request
    let mut request = ScanRequest {
        targets: args.targets,
        ports: args.ports,
        scan_type,
        service_detection: args.service_detection,
        os_detection: args.os_detection,
        timeout_ms: args.timeout,
        concurrency: args.concurrency,
        source_ip: None,
    };

    // Apply profile overrides if specified
    if let Some(ref profile_name) = args.profile {
        if let Some(profile) = config.profiles.get(profile_name) {
            if let Some(ref ports) = profile.ports {
                request.ports = ports.clone();
            }
            if let Some(timeout_ms) = profile.timeout_ms {
                request.timeout_ms = timeout_ms;
            }
            if let Some(concurrency) = profile.concurrency {
                request.concurrency = concurrency;
            }
            if let Some(sd) = profile.service_detection {
                request.service_detection = sd;
            }
            if let Some(od) = profile.os_detection {
                request.os_detection = od;
            }
        } else {
            eprintln!("Warning: Profile '{profile_name}' not found in config");
        }
    }

    println!();
    println!("Starting crn scan");
    println!("Scan type: {}", request.scan_type);
    println!("Targets: {}", request.targets.join(", "));
    println!("Ports: {}", request.ports);
    println!("Concurrency: {}", request.concurrency);
    println!("Press Ctrl+C to stop the scan");
    println!();

    let engine = ScanEngine::new(config);

    let session = match engine.run(request) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error starting scan: {e}");
            std::process::exit(1);
        }
    };

    let scan_id = session.scan_id;
    let cancel_token = session.cancel_token.clone();
    let mut rx = session.event_rx;
    let join_handle = session.join_handle;

    println!("Scan ID: {scan_id}");
    println!();

    // Set up Ctrl+C handler to cancel the scan
    let cancel_for_ctrlc = cancel_token.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            eprintln!("\nStopping scan...");
            cancel_for_ctrlc.cancel();
        }
    });

    // Progress bar
    let pb = ProgressBar::new(100);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("{spinner:.green} [{bar:40.cyan/blue}] {pos}% {msg}")
            .unwrap()
            .progress_chars("=> "),
    );

    // Listen to events for progress
    let pb_clone = pb.clone();
    let event_handle = tokio::spawn(async move {
        while let Ok(event) = rx.recv().await {
            match &event {
                ScanEvent::ScanStarted {
                    total_targets,
                    total_ports,
                    ..
                } => {
                    pb_clone.set_message(format!(
                        "Scanning {total_targets} host(s), {total_ports} port(s)"
                    ));
                }
                ScanEvent::PortFound {
                    host,
                    port,
                    state,
                    protocol,
                    ..
                } => {
                    pb_clone.println(format!("  Found {port}/{protocol} {state} on {host}"));
                }
                ScanEvent::ServiceDetected {
                    host,
                    port,
                    service,
                } => {
                    let svc = if let Some(ref product) = service.product {
                        if let Some(ref ver) = service.version {
                            format!("{} ({product} {ver})", service.name)
                        } else {
                            format!("{} ({product})", service.name)
                        }
                    } else {
                        service.name.clone()
                    };
                    pb_clone.println(format!("  Service on {host}:{port} -> {svc}"));
                }
                ScanEvent::Progress { percent, .. } => {
                    pb_clone.set_position(*percent as u64);
                }
                ScanEvent::Error { message } => {
                    pb_clone.println(format!("  Warning: {message}"));
                }
                ScanEvent::ScanComplete { duration_ms, .. } => {
                    pb_clone.finish_with_message(format!(
                        "Scan complete in {:.2}s",
                        *duration_ms as f64 / 1000.0
                    ));
                }
                ScanEvent::ScanCancelled { reason, .. } => {
                    pb_clone.finish_with_message(format!("Scan stopped: {reason}"));
                }
                _ => {}
            }
        }
    });

    // Wait for scan to complete
    let result = join_handle.await.unwrap();

    // Wait for event display to finish
    let _ = event_handle.await;

    println!();

    // Show partial results even if cancelled
    if result.status == crn_core::models::ScanStatus::Cancelled {
        println!("Scan was stopped. Showing partial results:");
        println!();
    }

    // Output results
    match args.output.as_str() {
        "json" => output::print_json(&result),
        _ => output::print_table(&result),
    }
}
