//! Streams a capture to the page that asked for it.

use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use hyper::{Response, StatusCode};
use serde_json::json;

use crate::stats::api::{CaptureError, SharedState};

use super::respond::json_status;
use super::AdminResponse;

pub(super) fn capture_stream(state: &SharedState, filter: &[u8]) -> AdminResponse {
    let capture = match state.start_capture(filter) {
        Ok(capture) => capture,
        Err(e) => {
            let status = match e {
                CaptureError::Busy => StatusCode::CONFLICT,
                CaptureError::Invalid(_) => StatusCode::BAD_REQUEST,
            };
            return json_status(status, json!({ "error": e.to_string() }));
        }
    };
    // The body owns the capture, so a connection that closes ends it.
    let frames = futures_util::stream::unfold(capture, |mut capture| async move {
        capture.next().await.map(|frame| (Ok(Frame::data(frame)), capture))
    });

    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/octet-stream")
        .header("cache-control", "no-store")
        .body(StreamBody::new(frames).boxed())
        .unwrap()
}
