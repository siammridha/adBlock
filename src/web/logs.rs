//! API handlers for the persisted request and DNS query logs.
//!
//! The list endpoints page backwards from the newest record (cursor = the
//! smallest `seq` already shown).

use std::sync::Arc;

use hyper::StatusCode;
use serde_json::json;

use crate::stats::api::SharedState;

use super::respond::{json_ok, json_status, parse_query};
use super::AdminResponse;

const DEFAULT_PAGE: usize = 100;
const MAX_PAGE: usize = 500;

fn cursor(query: &str) -> Option<u64> {
    parse_query(query, "before").and_then(|s| s.parse().ok())
}

fn page_size(query: &str) -> usize {
    parse_query(query, "limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_PAGE)
        .clamp(1, MAX_PAGE)
}

pub(super) async fn requests_page(state: &Arc<SharedState>, query: &str) -> AdminResponse {
    let limit = page_size(query);
    let (state, before) = (state.clone(), cursor(query));
    let records = off_thread(move || state.request_page(before, limit)).await;
    // `done` tells the client to stop paging: a short page means we hit the
    // oldest retained record.
    json_ok(json!({ "records": records, "done": records.len() < limit }))
}

pub(super) async fn queries_page(state: &Arc<SharedState>, query: &str) -> AdminResponse {
    let limit = page_size(query);
    let (state, before) = (state.clone(), cursor(query));
    let records = off_thread(move || state.query_page(before, limit)).await;
    json_ok(json!({ "records": records, "done": records.len() < limit }))
}

pub(super) async fn clear_requests(state: &Arc<SharedState>) -> AdminResponse {
    let state = state.clone();
    cleared(off_thread(move || state.clear_requests()).await)
}

pub(super) async fn clear_queries(state: &Arc<SharedState>) -> AdminResponse {
    let state = state.clone();
    cleared(off_thread(move || state.clear_queries()).await)
}

fn cleared(result: Result<(), String>) -> AdminResponse {
    match result {
        Ok(()) => json_ok(json!({ "ok": true })),
        Err(e) => json_status(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
    }
}

/// Use the log files where waiting for the disk holds nothing else up.
async fn off_thread<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(work).await.expect("log files")
}
