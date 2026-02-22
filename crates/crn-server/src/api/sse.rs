use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use tokio_stream::Stream;
use crn_core::models::ScanId;
use std::convert::Infallible;
use std::sync::Arc;

pub async fn scan_events(
    State(state): State<Arc<AppState>>,
    Path(scan_id): Path<ScanId>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, StatusCode> {
    let handle = state.scans.get(&scan_id).ok_or(StatusCode::NOT_FOUND)?;
    let mut rx = handle.event_tx.subscribe();
    drop(handle);

    let stream = async_stream::stream! {
        while let Ok(event) = rx.recv().await {
            let event_type = event.event_type_str().to_string();
            if let Ok(data) = serde_json::to_string(&event) {
                yield Ok(Event::default().event(event_type).data(data));
            }
        }
        // Send a final "done" event when the channel closes
        yield Ok(Event::default().event("done").data("{}"));
    };

    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}
