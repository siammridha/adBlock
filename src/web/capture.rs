//! Streams a capture to the page that asked for it.

use hyper::{Response, StatusCode};
use http_body_util::BodyExt;
use serde_json::json;
use tokio::sync::mpsc;

use crate::stats::api::{CaptureError, SharedState};

use super::respond::{json_status, ChannelBody};
use super::AdminResponse;

pub(super) fn capture_stream(state: &SharedState, filter: &[u8]) -> AdminResponse {
    let mut capture = match state.start_capture(filter) {
        Ok(capture) => capture,
        Err(e) => {
            let status = match e {
                CaptureError::Busy => StatusCode::CONFLICT,
                CaptureError::Invalid(_) => StatusCode::BAD_REQUEST,
            };
            return json_status(status, json!({ "error": e.to_string() }));
        }
    };
    let (tx, rx) = mpsc::channel(4);
    tokio::spawn(async move {
        loop {
            let frame = tokio::select! {
                _ = tx.closed() => break,
                frame = capture.next() => frame,
            };
            let Some(frame) = frame else { break };
            if tx.send(frame).await.is_err() {
                break;
            }
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/octet-stream")
        .header("cache-control", "no-store")
        .body(ChannelBody(rx).boxed())
        .unwrap()
}
