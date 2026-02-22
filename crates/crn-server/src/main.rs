mod api;
mod state;
mod web;

use axum::Router;
use crn_core::config::Config;
use state::AppState;
use std::sync::Arc;
use tower_http::cors::{Any, CorsLayer};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    // Install the ring crypto provider for rustls before anything else.
    // Both `ring` and `aws-lc-rs` are compiled in transitively; rustls panics
    // at runtime if it cannot determine which one to use, so we pin it here.
    rustls::crypto::ring::default_provider()
        .install_default()
        .unwrap_or_else(|_| {}); // ignore if already installed by reqwest init

    // Initialize logging
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    // Load config
    let config = Config::load(None).unwrap_or_else(|e| {
        tracing::warn!("Failed to load config: {e}, using defaults");
        Config::default()
    });

    let bind_addr = format!("{}:{}", config.server.bind, config.server.port);
    let state = Arc::new(AppState::new(config));

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    let app = Router::new()
        .merge(api::router())
        .fallback(web::static_handler)
        .layer(cors)
        .with_state(state);

    println!("crn server starting on http://{bind_addr}");
    println!("Web UI: http://{bind_addr}");
    println!("API:    http://{bind_addr}/api/v1/scans");
    println!();

    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .unwrap_or_else(|e| {
            eprintln!("Failed to bind to {bind_addr}: {e}");
            std::process::exit(1);
        });

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .unwrap();
}

async fn shutdown_signal() {
    tokio::signal::ctrl_c()
        .await
        .expect("Failed to install Ctrl+C handler");
    println!("\nShutting down...");
}
