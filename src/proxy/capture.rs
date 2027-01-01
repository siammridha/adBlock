//! Tees request/response bytes off the wire so the record can show them.
//!
//! The proxy sees the bytes; Stats decides what is kept and how it is stored.
//! This module only collects a prefix (Stats says how much) and hands it over
//! with the `Content-Encoding` it arrived under. A running capture gets a copy
//! of everything instead.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use hyper::body::{Body, Frame};
use hyper::header::{HeaderMap, CONTENT_LENGTH};
use hyper::Method;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::proxy::server::ExchangeHandle;
use crate::stats::api::{Outcome, Recording};

/// The `Content-Encoding` a body arrived under, as a plain header value for
/// Stats to interpret. Empty when the header is absent.
pub(crate) fn content_encoding(headers: &hyper::HeaderMap) -> String {
    headers
        .get(hyper::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

pub(crate) fn headers_text(headers: &hyper::HeaderMap) -> String {
    headers
        .iter()
        .map(|(n, v)| format!("{}: {}", n, String::from_utf8_lossy(v.as_bytes())))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The headers of a request as they go out: the HTTP client adds the length.
pub(crate) fn headers_sent(parts: &hyper::http::request::Parts, body_len: usize) -> HeaderMap {
    let mut headers = parts.headers.clone();
    let has_no_body_by_nature =
        matches!(parts.method, Method::GET | Method::HEAD | Method::DELETE | Method::CONNECT);
    if body_len > 0 || !has_no_body_by_nature {
        headers.insert(CONTENT_LENGTH, body_len.into());
    }
    headers
}

/// Wrap a streamed response so a prefix of it lands on the record without ever
/// buffering the whole thing.
pub(crate) fn stream_response<B>(
    exchange: Box<dyn ExchangeHandle>,
    recording: Recording,
    body: B,
    enc: String,
) -> CaptureBody<B>
where
    B: Body<Data = Bytes> + Unpin,
{
    CaptureBody {
        cap: exchange.response_body_cap(),
        inner: body,
        exchange,
        recording,
        enc,
        buf: Vec::new(),
        total: 0,
        flushed: false,
    }
}

pub(crate) struct CaptureBody<B: Body> {
    inner: B,
    exchange: Box<dyn ExchangeHandle>,
    recording: Recording,
    enc: String,
    cap: usize,
    buf: Vec<u8>,
    total: usize,
    flushed: bool,
}

impl<B: Body> CaptureBody<B> {
    fn flush(&mut self) {
        if self.flushed {
            return;
        }
        self.flushed = true;
        self.exchange.capture_response_body(&self.buf, self.total, &self.enc);
    }
}

impl<B> Body for CaptureBody<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: std::fmt::Display,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Bytes>, B::Error>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.recording.server_body(data);
                    this.total += data.len();
                    if this.buf.len() < this.cap {
                        let take = (this.cap - this.buf.len()).min(data.len());
                        this.buf.extend_from_slice(&data[..take]);
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => {
                this.recording.finish(Outcome::Failed, &e.to_string());
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(None) => {
                this.flush();
                this.recording.finish(Outcome::Forwarded, "");
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<B: Body> Drop for CaptureBody<B> {
    fn drop(&mut self) {
        self.flush();
        // A body of known length is dropped once that much was read, without
        // being asked whether there is more.
        if self.inner.is_end_stream() || self.inner.size_hint().exact() == Some(0) {
            self.recording.finish(Outcome::Forwarded, "");
        }
    }
}

/// Carry bytes both ways until both sides are done.
pub(crate) async fn carry<C, S>(client: C, server: S, recording: Recording) -> std::io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let recording = Arc::new(recording);
    let mut client = Watched { inner: client, from_client: true, recording: recording.clone() };
    let mut server = Watched { inner: server, from_client: false, recording: recording.clone() };
    let done = tokio::io::copy_bidirectional(&mut client, &mut server).await;
    match &done {
        Ok(_) => recording.finish(Outcome::Forwarded, ""),
        Err(e) => recording.finish(Outcome::Aborted, &e.to_string()),
    }
    done.map(|_| ())
}

/// One side of a connection. What is read from it is also reported.
struct Watched<S> {
    inner: S,
    from_client: bool,
    recording: Arc<Recording>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let polled = Pin::new(&mut this.inner).poll_read(cx, buf);
        this.recording.carried(this.from_client, &buf.filled()[before..]);
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stats::api::RequestFacts;

    fn state() -> std::sync::Arc<crate::stats::api::SharedState> {
        std::sync::Arc::new(bare_state())
    }

    fn bare_state() -> crate::stats::api::SharedState {
        use crate::stats::api::LoggingConfig;
        use crate::stats::api::{SharedState, StaticInfo};
        SharedState::new(
            StaticInfo {
                listen: String::new(),
                started: std::time::Instant::now(),
            },
            &LoggingConfig {
                level: "info".into(),
                log_actions: true,
                log_requests: true,
                ..Default::default()
            },
        )
    }

    fn stream<B>(ex: crate::stats::api::Exchange, body: B, enc: &str) -> CaptureBody<B>
    where
        B: Body<Data = Bytes> + Unpin,
    {
        stream_response(Box::new(ex), Recording::default(), body, enc.to_string())
    }

    fn persisting_state(dir: &std::path::Path) -> crate::stats::api::SharedState {
        bare_state().with_data_dir(dir)
    }

    #[test]
    fn buffered_capture_attaches_to_the_record() {
        let state = state();
        let mut obs = state.observe();
        let ex = state.record_forwarded(
            RequestFacts { method: "GET", req_type: "document", url: "https://a.example/", host: "a.example" },
            200,
            false,
        );
        ex.capture_request_body(b"req", 3, "");
        ex.capture_response_body(b"resp", 4, "");
        let recs = obs.records();
        assert_eq!(recs[0].req_body, "req");
        assert_eq!(recs[0].resp_body, "resp");
    }

    #[tokio::test]
    async fn streaming_capture_flushes_a_prefix_onto_the_record() {
        use http_body_util::{BodyExt, Full};
        let state = state();
        let mut obs = state.observe();
        let ex = state.record_forwarded(
            RequestFacts { method: "GET", req_type: "script", url: "https://a.example/app.js", host: "a.example" },
            200,
            false,
        );
        let wrapped =
            stream(ex, Full::new(Bytes::from_static(b"console.log(1)")), "");
        let body = wrapped.collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"console.log(1)");
        assert_eq!(obs.records()[0].resp_body, "console.log(1)");
    }

    #[tokio::test]
    async fn streaming_compressed_capture_keeps_a_decodable_prefix() {
        use flate2::{write::GzEncoder, Compression};
        use http_body_util::{BodyExt, Full};
        use std::io::Write;
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"streamed-and-gzipped-payload").unwrap();
        let gz = enc.finish().unwrap();

        let dir = std::env::temp_dir().join("proxy-capture-stream-compressed-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state = std::sync::Arc::new(persisting_state(&dir));

        let ex = state.record_forwarded(
            RequestFacts { method: "GET", req_type: "script", url: "https://a.example/app.js", host: "a.example" },
            200,
            false,
        );
        let wrapped =
            stream(ex, Full::new(Bytes::copy_from_slice(&gz)), "gzip");
        let _ = wrapped.collect().await.unwrap().to_bytes();
        state.flush_logs();

        let seq = state.request_page(None, 10)[0].seq;
        let detail = state.request_detail(seq);
        assert!(detail.resp_body.starts_with("[compressed body — gzip,"), "body: {}", detail.resp_body);
        let crate::stats::api::BodyDecode::Text(text) = state.decode_captured_body(seq, "resp") else {
            panic!("expected a decodable body");
        };
        assert_eq!(text, "streamed-and-gzipped-payload");
    }

    #[tokio::test]
    async fn inert_exchange_streams_through_without_buffering() {
        use http_body_util::{BodyExt, Full};
        let state = state();
        let ex = state.record_forwarded(
            RequestFacts { method: "GET", req_type: "script", url: "https://a.example/app.js", host: "a.example" },
            200,
            false,
        );
        let wrapped = stream(ex, Full::new(Bytes::from_static(b"data")), "");
        assert_eq!(wrapped.cap, 0, "no prefix budget without a live record");
        let body = wrapped.collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"data");
    }
}
