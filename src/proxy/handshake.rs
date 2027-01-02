//! Starts HTTP/1.1 or HTTP/2 on a connection to a site.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::net::TcpStream;

use super::body::Upload;

pub(super) type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub(super) type Sender = hyper::client::conn::http1::SendRequest<Upload>;
type H2Sender = hyper::client::conn::http2::SendRequest<Upload>;
/// A connection, and whether ECH was used to open it.
pub(super) type H2Conn = (H2Sender, bool);

pub(super) enum Dialed {
    H1(Sender),
    H2(H2Sender),
}

/// Speak whichever protocol ALPN settled on.
pub(super) async fn negotiated(
    stream: tokio_rustls::client::TlsStream<TcpStream>,
) -> std::result::Result<Dialed, BoxError> {
    let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
    let io = TokioIo::new(IgnoreTlsCloseNotify(stream));
    Ok(if h2 { Dialed::H2(handshake_h2(io).await?) } else { Dialed::H1(handshake(io).await?) })
}

pub(super) async fn handshake_h2<S>(io: TokioIo<S>) -> std::result::Result<H2Sender, BoxError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // Chrome's SETTINGS: 64 KiB header table, 6 MiB stream window, 256 KiB
    // header list, no max frame size, and a 15 MiB connection window.
    let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .header_table_size(65_536)
        .max_frame_size(None)
        .initial_stream_window_size(6_291_456)
        .initial_connection_window_size(15_728_640)
        .max_header_list_size(262_144)
        // Every request to a site shares this connection. Without the pings one
        // that died silently would hang them all.
        .timer(TokioTimer::new())
        .keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(10))
        .keep_alive_while_idle(true)
        .handshake(io)
        .await?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!(error = %e, "upstream h2 conn error");
        }
    });
    Ok(sender)
}

pub(super) async fn handshake<S>(io: TokioIo<S>) -> std::result::Result<Sender, BoxError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        if let Err(e) = conn.with_upgrades().await {
            tracing::debug!(error = %e, "upstream conn error");
        }
    });
    Ok(sender)
}

struct IgnoreTlsCloseNotify<S>(S);

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for IgnoreTlsCloseNotify<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.0).poll_read(cx, buf) {
            Poll::Ready(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for IgnoreTlsCloseNotify<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }
}
