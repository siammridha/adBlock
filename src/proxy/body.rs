//! Bodies that are too big to hold: reading only the start of one, and sending on
//! that start and then the rest.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, SizeHint};

use super::server::BoxError;

/// What was read of a body.
pub(crate) enum Held {
    Whole(Bytes),
    /// It is longer than the limit, and the rest has not been read.
    Start(Bytes),
}

/// Read a body until it ends or is longer than `limit`. Every piece is reported.
pub(crate) async fn read_up_to<B>(
    body: &mut B,
    limit: usize,
    report: impl Fn(&Bytes),
) -> Result<Held, B::Error>
where
    B: Body<Data = Bytes> + Unpin,
{
    let mut held = BytesMut::new();
    while let Some(frame) = body.frame().await {
        if let Ok(bytes) = frame?.into_data() {
            report(&bytes);
            held.extend_from_slice(&bytes);
            if held.len() > limit {
                return Ok(Held::Start(held.freeze()));
            }
        }
    }
    Ok(Held::Whole(held.freeze()))
}

/// A body whose start was already read.
pub(crate) struct Resumed<B> {
    start: Option<Bytes>,
    rest: B,
}

impl<B> Resumed<B> {
    pub(crate) fn new(start: Bytes, rest: B) -> Self {
        Self { start: Some(start), rest }
    }
}

impl<B: Body<Data = Bytes> + Unpin> Body for Resumed<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        let this = self.get_mut();
        match this.start.take() {
            Some(start) => Poll::Ready(Some(Ok(Frame::data(start)))),
            None => Pin::new(&mut this.rest).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.start.is_none() && self.rest.is_end_stream()
    }
}

/// The body of a request on its way to the server.
pub(crate) enum Upload {
    Whole(Full<Bytes>),
    /// Passed on as it comes in, so it can be sent once only.
    Streamed(UnsyncBoxBody<Bytes, BoxError>),
}

impl Upload {
    pub(crate) fn whole(bytes: Bytes) -> Self {
        Self::Whole(Full::new(bytes))
    }
}

impl Body for Upload {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        match self.get_mut() {
            Self::Whole(body) => Pin::new(body).poll_frame(cx).map_err(|e| match e {}),
            Self::Streamed(body) => Pin::new(body).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Whole(body) => body.is_end_stream(),
            Self::Streamed(body) => body.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Whole(body) => body.size_hint(),
            Self::Streamed(body) => body.size_hint(),
        }
    }
}
