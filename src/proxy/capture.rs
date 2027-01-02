//! Copies what passes through the proxy to a running capture.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use hyper::body::{Body, Frame};
use hyper::header::{HeaderMap, CONTENT_LENGTH};
use hyper::Method;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::proxy::server::error_chain;
use crate::stats::api::{Outcome, Recording};

/// The headers of a request as they go out: the HTTP client adds the length when
/// it has the whole body.
pub(crate) fn headers_sent(
    parts: &hyper::http::request::Parts,
    body_len: Option<usize>,
) -> HeaderMap {
    let mut headers = parts.headers.clone();
    let Some(body_len) = body_len else { return headers };
    let has_no_body_by_nature =
        matches!(parts.method, Method::GET | Method::HEAD | Method::DELETE | Method::CONNECT);
    if body_len > 0 || !has_no_body_by_nature {
        headers.insert(CONTENT_LENGTH, body_len.into());
    }
    headers
}

/// A streamed response body that reports each piece as it passes.
pub(crate) struct CaptureBody<B: Body> {
    pub(crate) inner: B,
    pub(crate) recording: Recording,
}

impl<B> Body for CaptureBody<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: std::error::Error + 'static,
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
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => {
                this.recording.finish(Outcome::Failed, &error_chain(&e));
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(None) => {
                this.recording.finish(Outcome::Forwarded, "");
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<B: Body> Drop for CaptureBody<B> {
    fn drop(&mut self) {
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
    let mut client = Watched { inner: client, from_client: true, recording: recording.clone() };
    let mut server = Watched { inner: server, from_client: false, recording: recording.clone() };
    let done = tokio::io::copy_bidirectional(&mut client, &mut server).await;
    match &done {
        Ok(_) => recording.finish(Outcome::Forwarded, ""),
        Err(e) => recording.finish(Outcome::Aborted, &error_chain(e)),
    }
    done.map(|_| ())
}

/// One side of a connection. What is read from it is also reported.
struct Watched<S> {
    inner: S,
    from_client: bool,
    recording: Recording,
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
