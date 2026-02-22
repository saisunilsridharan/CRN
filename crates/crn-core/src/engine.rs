use crate::config::Config;
use crate::models::*;
use crate::scanner::common::{parse_ports, resolve_targets, ScanError};
use crate::scanner::tcp_connect::TcpConnectScanner;
use crate::scanner::PortScanner;
use crate::service::ServiceDetector;
use chrono::Utc;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, Mutex, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use uuid::Uuid;

pub struct ScanEngine {
    config: Config,
    service_detector: Option<ServiceDetector>,
}

pub struct ScanSession {
    pub scan_id: ScanId,
    pub event_rx: broadcast::Receiver<ScanEvent>,
    pub event_tx: broadcast::Sender<ScanEvent>,
    pub join_handle: JoinHandle<ScanResult>,
    pub cancel_token: CancellationToken,
}

impl ScanEngine {
    pub fn new(config: Config) -> Self {
        let service_detector = ServiceDetector::load().ok();
        Self {
            config,
            service_detector,
        }
    }

    pub fn run(&self, request: ScanRequest) -> Result<ScanSession, ScanError> {
        let scan_id = Uuid::new_v4();
        let (tx, rx) = broadcast::channel::<ScanEvent>(4096);
        let cancel_token = CancellationToken::new();

        let _config = self.config.clone();
        let service_detector = self.service_detector.clone();
        let req = request.clone();
        let started_at = Utc::now();
        let tx_clone = tx.clone();
        let cancel = cancel_token.clone();

        let handle = tokio::spawn(async move {
            let start = Instant::now();
            let mut result = ScanResult {
                scan_id,
                request: req.clone(),
                hosts: Vec::new(),
                started_at,
                finished_at: None,
                status: ScanStatus::Running,
                duration_ms: None,
            };

            // Resolve targets
            let targets = match resolve_targets(&req.targets) {
                Ok(t) => t,
                Err(e) => {
                    let _ = tx_clone.send(ScanEvent::Error {
                        message: e.to_string(),
                    });
                    result.status = ScanStatus::Failed;
                    return result;
                }
            };

            // Parse ports
            let ports = match parse_ports(&req.ports) {
                Ok(p) => p,
                Err(e) => {
                    let _ = tx_clone.send(ScanEvent::Error {
                        message: e.to_string(),
                    });
                    result.status = ScanStatus::Failed;
                    return result;
                }
            };

            let total_targets = targets.len();
            let total_ports = ports.len();
            let total_tasks = total_targets * total_ports;

            let _ = tx_clone.send(ScanEvent::ScanStarted {
                scan_id,
                total_targets,
                total_ports,
            });

            info!(
                scan_id = %scan_id,
                targets = total_targets,
                ports = total_ports,
                total_tasks = total_tasks,
                scan_type = %req.scan_type,
                "Starting scan"
            );

            if cancel.is_cancelled() {
                return finish_cancelled(&mut result, &tx_clone, scan_id, start);
            }

            // Parse optional source IP for interface binding
            let source_ip: Option<std::net::IpAddr> = req
                .source_ip
                .as_deref()
                .filter(|s| !s.is_empty())
                .and_then(|s| s.parse().ok());

            // Create scanner
            let scanner: Arc<Box<dyn PortScanner>> = Arc::new(match req.scan_type {
                ScanType::Syn => match crate::scanner::syn_scan::SynScanner::new() {
                    Ok(s) => Box::new(s),
                    Err(e) => {
                        warn!("SYN scan failed ({e}), falling back to TCP connect");
                        let _ = tx_clone.send(ScanEvent::Error {
                            message: format!("SYN scan unavailable ({e}), using TCP connect"),
                        });
                        let mut scanner = TcpConnectScanner::new(req.timeout_ms);
                        if let Some(ip) = source_ip {
                            scanner.set_source_ip(ip);
                        }
                        Box::new(scanner)
                    }
                },
                ScanType::Udp => {
                    let mut scanner = crate::scanner::udp_scan::UdpScanner::new(req.timeout_ms);
                    if let Some(ip) = source_ip {
                        scanner.set_source_ip(ip);
                    }
                    Box::new(scanner)
                }
                ScanType::TcpConnect => {
                    let mut scanner = TcpConnectScanner::new(req.timeout_ms);
                    if let Some(ip) = source_ip {
                        scanner.set_source_ip(ip);
                    }
                    Box::new(scanner)
                }
            });

            let timeout_dur = Duration::from_millis(req.timeout_ms);
            let semaphore = Arc::new(Semaphore::new(req.concurrency));
            let protocol = match req.scan_type {
                ScanType::Udp => Protocol::Udp,
                _ => Protocol::Tcp,
            };

            // ============================================================
            // PHASE 1: Port scan ALL hosts x ALL ports in parallel
            // ============================================================
            // Collect results into a shared map: host_index -> Vec<(port, state)>
            let port_results: Arc<Mutex<HashMap<usize, Vec<(u16, PortState)>>>> =
                Arc::new(Mutex::new(HashMap::new()));
            let completed_tasks = Arc::new(AtomicUsize::new(0));
            let last_progress = Arc::new(AtomicUsize::new(0));

            let mut all_handles: Vec<JoinHandle<()>> = Vec::with_capacity(total_tasks);

            for (host_idx, (hostname, ip)) in targets.iter().enumerate() {
                let _ = tx_clone.send(ScanEvent::HostDiscovered {
                    host: hostname.clone(),
                });

                for &port in &ports {
                    let scanner = scanner.clone();
                    let sem = semaphore.clone();
                    let cancel = cancel.clone();
                    let tx = tx_clone.clone();
                    let hostname = hostname.clone();
                    let ip = *ip;
                    let port_results = port_results.clone();
                    let completed = completed_tasks.clone();
                    let last_prog = last_progress.clone();

                    all_handles.push(tokio::spawn(async move {
                        if cancel.is_cancelled() {
                            return;
                        }

                        let _permit = match sem.acquire().await {
                            Ok(p) => p,
                            Err(_) => return,
                        };

                        if cancel.is_cancelled() {
                            return;
                        }

                        let state = scanner.scan_port(ip, port, timeout_dur).await;

                        if state == PortState::Open {
                            let _ = tx.send(ScanEvent::PortFound {
                                host: hostname,
                                port,
                                protocol,
                                state,
                            });
                        }

                        // Store result
                        {
                            let mut map = port_results.lock().await;
                            map.entry(host_idx).or_default().push((port, state));
                        }

                        // Progress — emit every ~2% or at least every 50 tasks
                        let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
                        let pct = (done * 100) / total_tasks;
                        let last = last_prog.load(Ordering::Relaxed);
                        if pct > last || done == total_tasks {
                            last_prog.store(pct, Ordering::Relaxed);
                            let _ = tx.send(ScanEvent::Progress {
                                percent: (done as f32 / total_tasks as f32) * 100.0,
                                hosts_done: done / total_ports.max(1),
                                hosts_total: total_targets,
                            });
                        }
                    }));
                }
            }

            // Wait for all port scans to complete
            for handle in all_handles {
                if cancel.is_cancelled() {
                    handle.abort();
                } else {
                    let _ = handle.await;
                }
            }

            if cancel.is_cancelled() {
                return finish_cancelled(&mut result, &tx_clone, scan_id, start);
            }

            // ============================================================
            // PHASE 2: Build host results from collected port data
            // ============================================================
            let port_results = Arc::try_unwrap(port_results)
                .unwrap_or_else(|arc| {
                    let guard = arc.blocking_lock();
                    Mutex::new(guard.clone())
                })
                .into_inner();

            let mut host_results: Vec<HostResult> = Vec::with_capacity(targets.len());

            for (host_idx, (hostname, ip)) in targets.iter().enumerate() {
                let mut ports_found: Vec<PortResult> = port_results
                    .get(&host_idx)
                    .map(|v| {
                        v.iter()
                            .filter(|(_, state)| *state != PortState::Closed)
                            .map(|(port, state)| PortResult {
                                port: *port,
                                protocol,
                                state: *state,
                                service: None,
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                ports_found.sort_by_key(|p| p.port);

                host_results.push(HostResult {
                    address: ip.to_string(),
                    hostname: if hostname != &ip.to_string() {
                        Some(hostname.clone())
                    } else {
                        None
                    },
                    ports: ports_found,
                    os: None,
                });
            }

            // ============================================================
            // PHASE 3: Service detection — parallel across all open ports
            // ============================================================
            if req.service_detection && !cancel.is_cancelled() {
                if let Some(ref detector) = service_detector {
                    let svc_sem = Arc::new(Semaphore::new(64)); // limit concurrent banner grabs
                    let mut svc_handles: Vec<JoinHandle<(usize, usize, Option<ServiceInfo>)>> =
                        Vec::new();

                    for (host_idx, host) in host_results.iter().enumerate() {
                        let ip: std::net::IpAddr = host.address.parse().unwrap();
                        for (port_idx, port_result) in host.ports.iter().enumerate() {
                            if port_result.state != PortState::Open {
                                continue;
                            }
                            let detector = detector.clone();
                            let sem = svc_sem.clone();
                            let cancel = cancel.clone();
                            let port = port_result.port;
                            let proto = port_result.protocol;

                            svc_handles.push(tokio::spawn(async move {
                                if cancel.is_cancelled() {
                                    return (host_idx, port_idx, None);
                                }
                                let _permit = sem.acquire().await.unwrap();
                                if cancel.is_cancelled() {
                                    return (host_idx, port_idx, None);
                                }
                                let svc = detector.detect(ip, port, proto).await;
                                (host_idx, port_idx, svc)
                            }));
                        }
                    }

                    for handle in svc_handles {
                        if let Ok((host_idx, port_idx, Some(service))) = handle.await {
                            let host = &host_results[host_idx];
                            let hostname = host.hostname.as_deref().unwrap_or(&host.address);
                            let port = host.ports[port_idx].port;

                            let _ = tx_clone.send(ScanEvent::ServiceDetected {
                                host: hostname.to_string(),
                                port,
                                service: service.clone(),
                            });

                            host_results[host_idx].ports[port_idx].service = Some(service);
                        }
                    }
                }
            }

            result.hosts = host_results;

            let duration = start.elapsed();
            result.finished_at = Some(Utc::now());
            result.status = ScanStatus::Completed;
            result.duration_ms = Some(duration.as_millis() as u64);

            let _ = tx_clone.send(ScanEvent::ScanComplete {
                scan_id,
                duration_ms: duration.as_millis() as u64,
            });

            info!(
                scan_id = %scan_id,
                duration_ms = duration.as_millis(),
                "Scan completed"
            );

            result
        });

        Ok(ScanSession {
            scan_id,
            event_rx: rx,
            event_tx: tx,
            join_handle: handle,
            cancel_token,
        })
    }
}

fn finish_cancelled(
    result: &mut ScanResult,
    tx: &broadcast::Sender<ScanEvent>,
    scan_id: ScanId,
    start: Instant,
) -> ScanResult {
    let duration = start.elapsed();
    result.finished_at = Some(Utc::now());
    result.status = ScanStatus::Cancelled;
    result.duration_ms = Some(duration.as_millis() as u64);

    let _ = tx.send(ScanEvent::ScanCancelled {
        scan_id,
        reason: "Scan stopped by user".to_string(),
    });

    info!(scan_id = %scan_id, "Scan cancelled by user");

    result.clone()
}
