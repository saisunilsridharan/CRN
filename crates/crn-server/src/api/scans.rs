use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use crn_core::models::{ScanId, ScanRequest, ScanStatus};
use serde::Serialize;
use std::sync::Arc;

#[derive(Serialize)]
pub struct ScanStartResponse {
    pub scan_id: ScanId,
    pub status: String,
}

#[derive(Serialize)]
pub struct ScanSummary {
    pub scan_id: ScanId,
    pub status: ScanStatus,
    pub targets: Vec<String>,
    pub ports: String,
    pub scan_type: String,
    pub started_at: String,
    pub service_detection: bool,
    pub os_detection: bool,
}

pub async fn create_scan(
    State(state): State<Arc<AppState>>,
    Json(request): Json<ScanRequest>,
) -> Result<(StatusCode, Json<ScanStartResponse>), (StatusCode, String)> {
    let scan_id = state
        .start_scan(request)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    Ok((
        StatusCode::CREATED,
        Json(ScanStartResponse {
            scan_id,
            status: "running".to_string(),
        }),
    ))
}

pub async fn list_scans(
    State(state): State<Arc<AppState>>,
) -> Json<Vec<ScanSummary>> {
    let mut scans = Vec::new();
    for entry in state.scans.iter() {
        let status = *entry.value().status.lock().await;
        scans.push(ScanSummary {
            scan_id: *entry.key(),
            status,
            targets: entry.value().request.targets.clone(),
            ports: entry.value().request.ports.clone(),
            scan_type: entry.value().request.scan_type.to_string(),
            started_at: entry.value().started_at.to_rfc3339(),
            service_detection: entry.value().request.service_detection,
            os_detection: entry.value().request.os_detection,
        });
    }
    Json(scans)
}

pub async fn get_scan(
    State(state): State<Arc<AppState>>,
    Path(scan_id): Path<ScanId>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let handle = state.scans.get(&scan_id).ok_or(StatusCode::NOT_FOUND)?;

    let status = *handle.status.lock().await;
    let result = handle.result.lock().await;
    if let Some(ref result) = *result {
        Ok(Json(serde_json::to_value(result).unwrap()))
    } else {
        Ok(Json(serde_json::json!({
            "scan_id": scan_id,
            "status": status,
            "targets": handle.request.targets,
            "ports": handle.request.ports,
            "scan_type": handle.request.scan_type.to_string(),
            "started_at": handle.started_at.to_rfc3339(),
            "message": "Scan is still in progress"
        })))
    }
}

pub async fn cancel_scan(
    State(state): State<Arc<AppState>>,
    Path(scan_id): Path<ScanId>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let handle = state.scans.get(&scan_id).ok_or(StatusCode::NOT_FOUND)?;

    // Trigger the cancellation token — the engine will stop scanning
    handle.cancel_token.cancel();
    *handle.status.lock().await = ScanStatus::Cancelled;

    Ok(Json(serde_json::json!({
        "scan_id": scan_id,
        "status": "cancelled"
    })))
}
