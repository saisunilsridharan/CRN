pub mod agent;
pub mod network;
pub mod scans;
pub mod sse;

use crate::state::AppState;
use axum::routing::{delete, get, post};
use axum::Router;
use std::sync::Arc;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        // Scan management
        .route("/api/v1/scans", post(scans::create_scan))
        .route("/api/v1/scans", get(scans::list_scans))
        .route("/api/v1/scans/{id}", get(scans::get_scan))
        .route("/api/v1/scans/{id}", delete(scans::cancel_scan))
        .route("/api/v1/scans/{id}/events", get(sse::scan_events))
        // Network diagnostics
        .route("/api/v1/network/info", get(network::get_network_info))
        .route("/api/v1/network/interfaces", get(network::list_interfaces))
        .route("/api/v1/network/ping", post(network::ping))
        .route("/api/v1/network/dns", post(network::dns_resolve))
        .route("/api/v1/network/traceroute", post(network::traceroute))
        .route("/api/v1/network/speedtest", post(network::speed_test))
        .route("/api/v1/network/cert", post(network::check_cert))
        .route("/api/v1/network/discover", get(network::discover_devices))
        // AI agent
        .route("/api/v1/agent/config", get(agent::get_config))
        .route("/api/v1/agent/config", post(agent::update_config))
        .route("/api/v1/agent/chat", post(agent::chat))
        // Health
        .route("/health", get(health))
}

async fn health() -> &'static str {
    r#"{"status":"ok"}"#
}
