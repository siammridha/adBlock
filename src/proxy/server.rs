//! The proxy server: accepts connections, MITMs HTTPS via CONNECT, and blocks
//! or forwards each request.
//!
//! It never edits a request or a response. Every request and every response
//! goes past the Adblock API on the way through, and whatever Adblock hands
//! back is what gets forwarded. Last thing before a request goes upstream,
//! Credentials puts the real token in its login header.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper::{Method, Request, Response};
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

use crate::adblock::api::{AdBlocker, Hangup, Waiting};
use crate::credentials::api::{Credentials, EDIT_PATH};
use crate::proxy::error::{Error, Result};
use crate::proxy::exclusions::ExclusionStore;
use crate::stats::api::Metric;
use super::http_client::HttpClient;
use crate::proxy::blackhole::{BlackholeProbe, EgressResolver, Resolver};
use crate::proxy::ca::CertAuthority;
use crate::proxy::{capture, pipeline};
use crate::stats::api::{
    CaptureFacts, CaptureSlot, EventKind, Exchange, Outcome, Recording, RequestFacts, SharedState,
};

/// What the record shows for this request. The resource type is Adblock's
/// name for it, carried on the decision — the proxy only reports it.
fn request_facts<'a>(plan: &'a pipeline::RequestPlan, req_type: &'a str) -> RequestFacts<'a> {
    RequestFacts { method: &plan.method, req_type, url: &plan.url, host: &plan.host }
}

/// The address a request came from. It is on the connection, not in the
/// request, so the proxy is the only one that can see it — Adblock needs it to
/// tell one client's browsing from another's. Carried as an extension so that
/// every path a request takes through here keeps it without a signature for it.
#[derive(Clone, Copy)]
struct ClientIp(std::net::IpAddr);

fn client_of<B>(req: &Request<B>) -> Option<std::net::IpAddr> {
    req.extensions().get::<ClientIp>().map(|c| c.0)
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type BodyError = std::io::Error;
type ResBody = BoxBody<Bytes, BodyError>;
type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

pub(crate) trait Upstream: Send + Sync {
    fn send(
        &self,
        req: Request<Full<Bytes>>,
        host: &str,
        port: u16,
        tls: bool,
    ) -> BoxFuture<'_, std::result::Result<(Response<ResBody>, bool), BoxError>>;

    fn connect_raw(
        &self,
        host: &str,
        port: u16,
    ) -> BoxFuture<'_, std::result::Result<TcpStream, BoxError>> {
        let err = format!("raw connect to {host}:{port} unsupported by this upstream");
        Box::pin(async move { Err(err.into()) })
    }
}

impl Upstream for HttpClient {
    fn send(
        &self,
        req: Request<Full<Bytes>>,
        host: &str,
        port: u16,
        tls: bool,
    ) -> BoxFuture<'_, std::result::Result<(Response<ResBody>, bool), BoxError>> {
        let host = host.to_string();
        Box::pin(async move {
            let (resp, ech) = HttpClient::send(self, req, &host, port, tls).await?;
            Ok((resp.map(|b| b.map_err(std::io::Error::other).boxed()), ech))
        })
    }

    fn connect_raw(
        &self,
        host: &str,
        port: u16,
    ) -> BoxFuture<'_, std::result::Result<TcpStream, BoxError>> {
        let host = host.to_string();
        Box::pin(async move { self.connect_tcp(&host, port, true).await })
    }
}

/// The slice of Stats the proxy needs: counters, event log, and opening a
/// record for a request (which hands back a live handle to attach captured
/// artifacts to as they arrive), and handing a request to a capture. Kept as a
/// trait so Proxy states exactly what it needs from Stats instead of depending on
/// the whole of it.
pub trait ProxyEventLog: Send + Sync {
    fn count(&self, metric: Metric, domain: &str);
    fn count_block(&self, metric: Metric, domain: &str);
    fn log_actions(&self) -> bool;
    fn log_event(&self, kind: EventKind, message: String);
    fn record_forwarded(&self, facts: RequestFacts<'_>, status: u16, ech: bool) -> Box<dyn ExchangeHandle>;
    fn record_blocked(&self, facts: RequestFacts<'_>, blocked_by: &str) -> Box<dyn ExchangeHandle>;
    fn record_failed(&self, facts: RequestFacts<'_>, error: &str) -> Box<dyn ExchangeHandle>;
    fn record_tunnel(&self, facts: RequestFacts<'_>, attribution: &str) -> Box<dyn ExchangeHandle>;
    fn capture(&self, facts: &CaptureFacts<'_>) -> Recording;
}

/// The live handle a `ProxyEventLog::record_*` call hands back: where the proxy
/// attaches captured artifacts (headers, bodies, scriptlet names) as a
/// request's response streams through.
pub trait ExchangeHandle: Send + Sync {
    fn response_body_cap(&self) -> usize;
    fn capture_request_body(&self, prefix: &[u8], total: usize, content_encoding: &str);
    fn capture_response_body(&self, prefix: &[u8], total: usize, content_encoding: &str);
    fn attach(&self, slot: CaptureSlot, text: Box<dyn FnOnce() -> String + Send>);
    fn closed(&self, ms: u64);
}

impl ProxyEventLog for Arc<SharedState> {
    fn count(&self, metric: Metric, domain: &str) {
        SharedState::count(self, metric, domain);
    }

    fn count_block(&self, metric: Metric, domain: &str) {
        SharedState::count_block(self, metric, domain);
    }

    fn log_actions(&self) -> bool {
        SharedState::log_actions(self)
    }

    fn log_event(&self, kind: EventKind, message: String) {
        SharedState::log_event(self, kind, message);
    }

    fn record_forwarded(&self, facts: RequestFacts<'_>, status: u16, ech: bool) -> Box<dyn ExchangeHandle> {
        Box::new(SharedState::record_forwarded(self, facts, status, ech))
    }

    fn record_blocked(&self, facts: RequestFacts<'_>, blocked_by: &str) -> Box<dyn ExchangeHandle> {
        Box::new(SharedState::record_blocked(self, facts, blocked_by))
    }

    fn record_failed(&self, facts: RequestFacts<'_>, error: &str) -> Box<dyn ExchangeHandle> {
        Box::new(SharedState::record_failed(self, facts, error))
    }

    fn record_tunnel(&self, facts: RequestFacts<'_>, attribution: &str) -> Box<dyn ExchangeHandle> {
        Box::new(SharedState::record_tunnel(self, facts, attribution))
    }

    fn capture(&self, facts: &CaptureFacts<'_>) -> Recording {
        SharedState::capture(self, facts)
    }
}

impl ExchangeHandle for Exchange {
    fn response_body_cap(&self) -> usize {
        Exchange::response_body_cap(self)
    }

    fn capture_request_body(&self, prefix: &[u8], total: usize, content_encoding: &str) {
        Exchange::capture_request_body(self, prefix, total, content_encoding);
    }

    fn capture_response_body(&self, prefix: &[u8], total: usize, content_encoding: &str) {
        Exchange::capture_response_body(self, prefix, total, content_encoding);
    }

    fn attach(&self, slot: CaptureSlot, text: Box<dyn FnOnce() -> String + Send>) {
        Exchange::attach(self, slot, text);
    }

    fn closed(&self, ms: u64) {
        Exchange::closed(self, ms);
    }
}

// Concrete error type for the hyper services below. Using `BoxError` directly
// trips rustc's "implementation of `From` is not general enough" higher-ranked
// lifetime bug in `serve_connection`; the newtype sidesteps it.
#[derive(Debug)]
pub struct ProxyError(BoxError);

impl std::fmt::Display for ProxyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for ProxyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&*self.0)
    }
}

impl From<BoxError> for ProxyError {
    fn from(e: BoxError) -> Self {
        ProxyError(e)
    }
}

#[derive(Clone)]
pub struct Proxy {
    inner: Arc<Inner>,
}

struct Inner {
    adblock: Arc<AdBlocker>,
    exclusions: Arc<ExclusionStore>,
    credentials: Arc<Credentials>,
    ca: Arc<CertAuthority>,
    state: Box<dyn ProxyEventLog>,
    client: Arc<dyn Upstream>,
    blackhole: BlackholeProbe,
}

impl Proxy {
    pub fn new(
        adblock: Arc<AdBlocker>,
        exclusions: Arc<ExclusionStore>,
        credentials: Arc<Credentials>,
        ca: Arc<CertAuthority>,
        state: Arc<SharedState>,
        client: Arc<HttpClient>,
        egress: Arc<crate::proxy::egress::EgressPolicy>,
    ) -> Self {
        let resolver = Arc::new(EgressResolver(egress));
        Self::with_seams(adblock, exclusions, credentials, ca, Box::new(state), client, resolver)
    }

    pub(crate) fn with_seams(
        adblock: Arc<AdBlocker>,
        exclusions: Arc<ExclusionStore>,
        credentials: Arc<Credentials>,
        ca: Arc<CertAuthority>,
        state: Box<dyn ProxyEventLog>,
        client: Arc<dyn Upstream>,
        resolver: Arc<dyn Resolver>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                adblock,
                exclusions,
                credentials,
                ca,
                state,
                client,
                blackhole: BlackholeProbe::new(resolver),
            }),
        }
    }

    pub async fn bind(addr: SocketAddr) -> Result<TcpListener> {
        TcpListener::bind(addr)
            .await
            .map_err(|e| Error::Config(format!("binding proxy {addr}: {e}")))
    }

    pub async fn accept_loop(self, listener: TcpListener) {
        let addr = listener.local_addr().ok();
        tracing::info!(?addr, "proxy listening");
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    let proxy = self.clone();
                    tokio::spawn(async move {
                        // serve_conn logs its own meaningful failures and stays
                        // quiet on routine closes; nothing to report here.
                        let _ = proxy.serve_conn(stream, peer).await;
                    });
                }
                Err(e) => tracing::debug!(error = %e, "proxy accept"),
            }
        }
    }

    async fn serve_conn(&self, stream: TcpStream, peer: SocketAddr) -> Result<()> {
        let opened = std::time::Instant::now();
        let io = TokioIo::new(stream);
        let proxy = self.clone();
        let served = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = served.clone();
        let service = service_fn(move |mut req: Request<Incoming>| {
            let proxy = proxy.clone();
            seen.store(true, std::sync::atomic::Ordering::Relaxed);
            req.extensions_mut().insert(ClientIp(peer.ip()));
            async move { proxy.dispatch(req).await }
        });
        let mut blocked_drop = false;
        if let Err(e) = hyper::server::conn::http1::Builder::new()
            .preserve_header_case(true)
            .serve_connection(io, service)
            .with_upgrades()
            .await
        {
            blocked_drop = is_blocked_drop(&e);
            if !is_routine_close(&e) {
                tracing::warn!(%peer, error = %e, "client connection ended with error");
            }
        }
        // A connection we dropped on purpose for a blocked host is already
        // reported as a block; don't log its close too. Nor a connection that
        // never carried a request — a client's spare connection, usually one it
        // gives up on right after we killed a blocked one.
        if !blocked_drop && served.load(std::sync::atomic::Ordering::Relaxed) {
            tracing::debug!(%peer, ms = opened.elapsed().as_millis(), "client connection closed");
        }
        Ok(())
    }

    async fn dispatch(
        &self,
        req: Request<Incoming>,
    ) -> std::result::Result<Response<ResBody>, ProxyError> {
        let result = if req.method() == Method::CONNECT {
            self.handle_connect(req).await
        } else {
            self.handle_forward(req, false).await
        };
        result.map_err(ProxyError::from)
    }

    /// Count, log, and record a blocked request. The request headers (and body,
    /// when present) are captured the same way a forwarded request's are, so a
    /// blocked request's detail view shows exactly what the client sent.
    fn record_block(
        &self,
        facts: RequestFacts<'_>,
        host: &str,
        by: &str,
        req_hdrs: &str,
        req_body: &[u8],
        enc: &str,
    ) {
        let state = &self.inner.state;
        state.count_block(Metric::Blocked, host);
        let label = if facts.method == "CONNECT" { "CONNECT" } else { facts.req_type };
        if state.log_actions() {
            state.log_event(EventKind::Blocked, format!("{label}  {}  [{by}]", facts.url));
        }
        let exchange = state.record_blocked(facts, by);
        if !req_body.is_empty() {
            exchange.capture_request_body(req_body, req_body.len(), enc);
        }
        let req_hdrs = req_hdrs.to_string();
        exchange.attach(CaptureSlot::ReqHeaders, Box::new(move || req_hdrs));
    }

    async fn handle_connect(
        &self,
        req: Request<Incoming>,
    ) -> std::result::Result<Response<ResBody>, BoxError> {
        let authority = req
            .uri()
            .authority()
            .map(|a| a.to_string())
            .ok_or("CONNECT without authority")?;
        let state = &self.inner.state;
        let client = client_of(&req);

        let mut page = String::new();
        let plan = pipeline::plan_connect(
            &authority,
            |host| {
                let decision = self.inner.adblock.check_host("https", host, client);
                page = decision.page;
                decision.blocked.then(|| decision.attribution.display())
            },
            |host| self.inner.exclusions.matching(host),
        );
        let capture = |request| {
            state.capture(&CaptureFacts {
                request,
                page: &page,
                version: req.version(),
                headers: req.headers(),
                body_hidden: false,
            })
        };
        if let pipeline::ConnectVerdict::Deny { blocked_by } = &plan.verdict {
            let facts = RequestFacts {
                method: "CONNECT",
                req_type: "blocked",
                url: &plan.url,
                host: &plan.host,
            };
            // A CONNECT block happens before any request body exists, but the
            // CONNECT request's headers are available — capture what we have.
            let hdrs = capture::headers_text(req.headers());
            self.record_block(facts, &plan.host, blocked_by, &hdrs, &[], "");
            capture(facts).finish(Outcome::Blocked, blocked_by);
            return Err(Box::new(BlockedDropped));
        }

        let facts = RequestFacts {
            method: "CONNECT",
            req_type: plan.record_label(),
            url: &plan.url,
            host: &plan.host,
        };
        // Held for the tunnel's life so its close can be reported to the UI.
        let exchange = state.record_tunnel(facts, &plan.record_tag());
        let blind = matches!(plan.verdict, pipeline::ConnectVerdict::BlindTunnel { .. });
        // The requests inside any other tunnel are captured one by one.
        let recording = if blind { capture(facts) } else { Recording::default() };
        let host = plan.host;
        let proxy = self.clone();

        tokio::spawn(async move {
            match hyper::upgrade::on(req).await {
                Ok(upgraded) => {
                    let opened = std::time::Instant::now();
                    let io = TokioIo::new(upgraded);
                    if blind {
                        let _ = proxy.blind_tunnel(io, &authority, recording).await;
                    } else if let Err(e) = proxy.mitm(io, &host, client).await {
                        tracing::warn!(%host, error = %e, "could not start MITM (certificate setup failed)");
                    }
                    let ms = opened.elapsed().as_millis() as u64;
                    exchange.closed(ms);
                    tracing::debug!(
                        %host,
                        mode = if blind { "blind" } else { "mitm" },
                        ms,
                        "tunnel closed",
                    );
                }
                Err(e) => tracing::debug!(%host, error = %e, "upgrade failed"),
            }
        });

        Ok(Response::new(empty_body()))
    }

    async fn mitm<S>(&self, stream: S, host: &str, client: Option<std::net::IpAddr>) -> Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let server_config = self.inner.ca.server_config_for(host).await?;
        let acceptor = TlsAcceptor::from(server_config);
        let tls = match acceptor.accept(stream).await {
            Ok(tls) => tls,
            Err(e) => {
                // A client that just closed mid-handshake (UnexpectedEof) is
                // routine — a probe or an aborted connection, not a rejection.
                // Only a real certificate rejection (a TLS alert, surfaced as
                // InvalidData) means cert pinning or a distrusted proxy CA.
                if !is_routine_close(&e) {
                    tracing::warn!(
                        %host, error = %e,
                        "client rejected proxy certificate during TLS handshake \
                         (cert pinning or untrusted proxy CA) — cannot intercept",
                    );
                }
                return Ok(());
            }
        };
        let tls_io = TokioIo::new(tls);

        let proxy = self.clone();
        let service = service_fn(move |mut req: Request<Incoming>| {
            let proxy = proxy.clone();
            if let Some(client) = client {
                req.extensions_mut().insert(ClientIp(client));
            }
            async move { proxy.handle_forward(req, true).await.map_err(ProxyError::from) }
        });
        if let Err(e) = hyper::server::conn::http1::Builder::new()
            .preserve_header_case(true)
            .serve_connection(tls_io, service)
            .with_upgrades()
            .await
        {
            if !is_routine_close(&e) {
                tracing::warn!(%host, error = %e, "MITM connection ended with error");
            }
        }
        Ok(())
    }

    async fn blind_tunnel<S>(&self, stream: S, authority: &str, recording: Recording) -> Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (host, port) = crate::proxy::target::split_host_port(authority, 443);
        let upstream = self.inner.client.connect_raw(&host, port).await.map_err(|e| {
            recording.finish(Outcome::Failed, &error_chain(e.as_ref()));
            Error::Other(format!("blind tunnel dial: {e}"))
        })?;
        recording.tunnel_opened();
        capture::carry(stream, upstream, recording).await.map_err(Error::Io)
    }

    async fn handle_forward<B>(
        &self,
        req: Request<B>,
        secure: bool,
    ) -> std::result::Result<Response<ResBody>, BoxError>
    where
        B: hyper::body::Body<Data = Bytes> + Send,
        B::Error: Into<BoxError>,
    {
        let state = &self.inner.state;

        let plan = pipeline::plan_request(&req, secure)?;

        // Adblock reads the request as it arrived and answers what happens to
        // it, including what kind of resource it decided this is.
        let decision = self.inner.adblock.check_request(&plan.url, &req, client_of(&req));

        // A login sent to the dashboard through this proxy is refused, but the
        // refused request is logged too, and its real token must not be.
        let body_hidden = req.uri().path() == EDIT_PATH;
        let recording = state.capture(&CaptureFacts {
            request: request_facts(&plan, &decision.req_type),
            page: &decision.page,
            version: req.version(),
            headers: req.headers(),
            body_hidden,
        });

        // Collect the request up front so blocked and forwarded requests capture
        // their headers and body through the same path. A block happens before
        // the body would otherwise be read, so without this a blocked request
        // would have no stored body.
        let (mut parts, body) = req.into_parts();
        let client_upgrade = parts.extensions.remove::<hyper::upgrade::OnUpgrade>();
        let req_bytes = body.collect().await.map_err(Into::into)?.to_bytes();
        parts.headers.remove(hyper::header::TRANSFER_ENCODING);
        parts.headers.remove(hyper::header::CONTENT_LENGTH);
        let req_enc = capture::content_encoding(&parts.headers);
        let req_hdrs = capture::headers_text(&parts.headers);
        let logged_body = if body_hidden { Bytes::new() } else { req_bytes.clone() };
        recording.request_body(&logged_body);

        // Some requests are Adblock asking itself something — the scripts it put
        // into the page calling home. It answers those; the proxy only sends the
        // answer on, and never upstream.
        if let Some(own) = self.inner.adblock.own_response(&decision, &req_bytes) {
            return Ok(answer(own, &recording, Outcome::Adblock, ""));
        }

        if decision.blocked {
            let by = decision.attribution.display();
            self.record_block(
                request_facts(&plan, &decision.req_type),
                &plan.host,
                &by,
                &req_hdrs,
                &logged_body,
                &req_enc,
            );
            // Dropping the connection or answering on it is the proxy's call,
            // and it only drops when the whole host is blocked and Adblock has
            // no stand-in to serve: a path-level block gets an answer so the
            // other requests sharing this connection keep working.
            let stand_in = decision.redirect.is_some();
            if !stand_in && decision.host_wide {
                recording.finish(Outcome::Blocked, &by);
                return Err(Box::new(BlockedDropped));
            }
            if stand_in {
                tracing::debug!(url = %plan.url, "serving redirect resource");
            }
            // What a block looks like is Adblock's; the proxy only sends it.
            let blocked = self.inner.adblock.blocked_response(decision);
            return Ok(answer(blocked, &recording, Outcome::Blocked, &by));
        }

        if self.inner.blackhole.is_blackholed(&plan.host, plan.port).await {
            // A blackholed host resolves to nowhere, so the whole host is
            // effectively blocked: drop the connection.
            self.record_block(
                request_facts(&plan, &decision.req_type),
                &plan.host,
                "DNS blackhole",
                &req_hdrs,
                &logged_body,
                &req_enc,
            );
            recording.finish(Outcome::Blocked, "DNS blackhole");
            return Err(Box::new(BlockedDropped));
        }

        // Adblock decides what the request going upstream looks like — a
        // `$removeparam` cleaned URL, and asking for a body it can read. The
        // proxy hands over the request and forwards what comes back.
        self.inner.adblock.filter_request(&decision, &mut parts);

        // After the headers were copied for the log and the capture and after
        // Adblock, so none of them sees the real token.
        let shown_headers = capture::headers_sent(&parts, req_bytes.len());
        let https = plan.scheme == "https";
        match self.inner.credentials.swap(&plan.host, https, &mut parts.headers) {
            Ok(swapped) => {
                let url = plan.url_sent(&parts.uri);
                recording.sent(parts.method.as_str(), &url, &shown_headers, swapped);
            }
            Err(why) => {
                self.record_block(
                    request_facts(&plan, &decision.req_type),
                    &plan.host,
                    &why,
                    &req_hdrs,
                    &logged_body,
                    &req_enc,
                );
                let refusal = Response::builder()
                    .status(hyper::StatusCode::FORBIDDEN)
                    .header("content-type", "text/plain")
                    .body(format!("blocked by the proxy: {why}\n").into_bytes())?;
                return Ok(answer(refusal, &recording, Outcome::Blocked, &why));
            }
        }

        state.count(Metric::Requests, &plan.host);

        let fwd = Request::from_parts(parts, Full::new(req_bytes));

        let (upstream, ech) = match self
            .inner
            .client
            .send(fwd, &plan.host, plan.port, https)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                state.count(Metric::Errors, &plan.host);
                let cause = format!("upstream {}: {}", plan.host, error_chain(e.as_ref()));
                tracing::warn!(url = %plan.url, error = %cause, "upstream send failed");
                let exchange =
                    state.record_failed(request_facts(&plan, &decision.req_type), &cause);
                if !logged_body.is_empty() {
                    exchange.capture_request_body(&logged_body, logged_body.len(), &req_enc);
                }
                exchange.attach(CaptureSlot::ReqHeaders, Box::new(|| req_hdrs));
                recording.finish(Outcome::Failed, &cause);
                return Err(e);
            }
        };
        let exchange = state.record_forwarded(
            request_facts(&plan, &decision.req_type),
            upstream.status().as_u16(),
            ech,
        );
        if !logged_body.is_empty() {
            exchange.capture_request_body(&logged_body, logged_body.len(), &req_enc);
        }
        exchange.attach(CaptureSlot::ReqHeaders, Box::new(|| req_hdrs));
        let resp_version = upstream.version();
        let resp_status = upstream.status();
        let resp_headers = upstream.headers().clone();
        exchange.attach(
            CaptureSlot::RespHeaders,
            Box::new(move || format!("{resp_version:?} {resp_status}\n{}", capture::headers_text(&resp_headers))),
        );
        recording.server_response(resp_status, resp_version, upstream.headers());
        if upstream.status() == hyper::StatusCode::SWITCHING_PROTOCOLS {
            if let Some(client_upgrade) = client_upgrade {
                return Ok(self.splice_upgraded(
                    upstream,
                    client_upgrade,
                    &plan.url,
                    &decision,
                    exchange,
                    recording,
                ));
            }
        }
        self.filter_response(upstream, &plan.url, &decision, exchange, recording).await
    }

    /// The server agreed to switch protocols (a WebSocket): send its `101` on,
    /// then carry bytes both ways until either side closes. The response still
    /// goes past Adblock; only its body is skipped, as a `101` has none.
    fn splice_upgraded(
        &self,
        mut upstream: Response<ResBody>,
        client: hyper::upgrade::OnUpgrade,
        url: &str,
        decision: &crate::adblock::api::BlockDecision,
        exchange: Box<dyn ExchangeHandle>,
        recording: Recording,
    ) -> Response<ResBody> {
        let server = hyper::upgrade::on(&mut upstream);
        let (mut parts, _) = upstream.into_parts();
        recording.switched(&parts.headers);
        self.inner.adblock.filter_response(url, decision, &mut parts, None, &Hangup::default());
        recording.client_response(parts.status, &parts.headers, None);
        tokio::spawn(async move {
            let opened = std::time::Instant::now();
            if let (Ok(client), Ok(server)) = (client.await, server.await) {
                let _ = capture::carry(TokioIo::new(client), TokioIo::new(server), recording).await;
            }
            exchange.closed(opened.elapsed().as_millis() as u64);
        });
        Response::from_parts(parts, empty_body())
    }

    /// Run the upstream response past Adblock and forward what it hands back.
    /// The proxy only decides whether to buffer the body or stream it — Adblock
    /// answers that too, because only Adblock knows whether it needs to read it.
    async fn filter_response(
        &self,
        resp: Response<ResBody>,
        url: &str,
        decision: &crate::adblock::api::BlockDecision,
        exchange: Box<dyn ExchangeHandle>,
        recording: Recording,
    ) -> std::result::Result<Response<ResBody>, BoxError> {
        let adblock = &self.inner.adblock;
        let buffer = adblock.reads_body(decision, resp.status().as_u16(), resp.headers());
        let (mut parts, body) = resp.into_parts();
        let resp_enc = capture::content_encoding(&parts.headers);

        if !buffer {
            // Header-only work — a `$csp` rule — still belongs to Adblock.
            adblock.filter_response(url, decision, &mut parts, None, &Hangup::default());
            recording.client_response(parts.status, &parts.headers, None);
            let captured = capture::stream_response(exchange, recording, body, resp_enc);
            return Ok(Response::from_parts(parts, captured.boxed()));
        }

        let collected = body
            .collect()
            .await
            .inspect_err(|e| recording.finish(Outcome::Failed, &error_chain(e)))?
            .to_bytes();
        recording.server_body(&collected);
        exchange.capture_response_body(&collected, collected.len(), &resp_enc);
        // Held until the reply is built. If the client drops this request, the
        // future is dropped with it and the hang-up stops Adblock's work.
        let waiting = Waiting::new();
        let hangup = waiting.hangup();
        let (adblock, work_url, decision) = (adblock.clone(), url.to_string(), decision.clone());
        let (edit, parts, collected) = tokio::task::spawn_blocking(move || {
            let edit = adblock.filter_response(&work_url, &decision, &mut parts, Some(&collected), &hangup);
            (edit, parts, collected)
        })
        .await?;
        if !edit.scriptlets.is_empty() {
            let names = edit.scriptlets.join(", ");
            tracing::info!(%url, scriptlets = %names, "scriptlets injected");
            exchange.attach(CaptureSlot::Scriptlets, Box::new(move || names));
        }
        if !edit.injected.is_empty() {
            let names = edit.injected.join(", ");
            tracing::info!(%url, injected = %names, "blur");
            exchange.attach(CaptureSlot::Injected, Box::new(move || names));
        }
        let edited = edit.body.map(Bytes::from).filter(|b| *b != collected);
        recording.client_response(parts.status, &parts.headers, edited.as_ref());
        recording.finish(Outcome::Forwarded, "");
        let out = edited.unwrap_or(collected);
        Ok(Response::from_parts(parts, chunked_body(out)))
    }
}

fn empty_body() -> ResBody {
    Full::new(Bytes::new()).map_err(|e| match e {}).boxed()
}

/// A body already held in memory, sent on in pieces so the client gets a
/// streamed reply rather than one block.
fn chunked_body(bytes: Bytes) -> ResBody {
    const CHUNK: usize = 16 * 1024;
    let len = bytes.len();
    let frames = (0..len)
        .step_by(CHUNK)
        .map(move |at| Ok::<_, BodyError>(Frame::data(bytes.slice(at..(at + CHUNK).min(len)))));
    StreamBody::new(futures_util::stream::iter(frames)).boxed()
}

fn full_body(bytes: Bytes) -> ResBody {
    Full::new(bytes).map_err(|e| match e {}).boxed()
}

/// Send on an answer that did not come from the server.
fn answer(
    resp: Response<Vec<u8>>,
    recording: &Recording,
    outcome: Outcome,
    why: &str,
) -> Response<ResBody> {
    let resp = resp.map(Bytes::from);
    recording.client_response(resp.status(), resp.headers(), Some(resp.body()));
    recording.finish(outcome, why);
    resp.map(full_body)
}

fn error_chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        s.push_str(": ");
        s.push_str(&c.to_string());
        cur = c.source();
    }
    s
}

#[derive(Debug)]
struct BlockedDropped;

impl std::fmt::Display for BlockedDropped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "request blocked (connection dropped)")
    }
}

impl std::error::Error for BlockedDropped {}

/// Whether a connection ended because we deliberately dropped it for a blocked
/// host. The block itself is already recorded, so the close is not news.
fn is_blocked_drop(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if e.is::<BlockedDropped>() {
            return true;
        }
        cur = e.source();
    }
    false
}

/// Whether a finished connection's error is routine and not worth a log line: a
/// client that simply disconnected, a connection we deliberately dropped for a
/// blocked host, or a handler error already reported at its own site. Real
/// trouble — TLS/cert failures, cert pinning, an upstream forced reset we have
/// not already logged — is not routine and should surface.
fn is_routine_close(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        // Anything our own request handler returned is already logged where it
        // happened (blocked-host drops via BlockedDropped, upstream send
        // failures), so don't repeat it at the connection layer.
        if e.is::<ProxyError>() || e.is::<BlockedDropped>() {
            return true;
        }
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            use std::io::ErrorKind::{
                BrokenPipe, ConnectionAborted, ConnectionReset, NotConnected, UnexpectedEof,
            };
            if matches!(
                io.kind(),
                BrokenPipe | ConnectionReset | ConnectionAborted | NotConnected | UnexpectedEof
            ) {
                return true;
            }
        }
        cur = e.source();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use crate::proxy::blackhole::BLACKHOLE_TTL;
    use crate::adblock::api::MemoryListStore;
    use crate::adblock::api::AdblockConfig;
    use crate::stats::api::CaptureStream;
    use crate::stats::api::LoggingConfig;
    use crate::stats::api::StaticInfo;
    use hyper::StatusCode;

    struct CannedUpstream {
        status: StatusCode,
        headers: Vec<(&'static str, &'static str)>,
        body: &'static [u8],
        calls: AtomicUsize,
        auth: std::sync::Mutex<Option<hyper::header::HeaderValue>>,
    }

    impl CannedUpstream {
        fn new(
            status: StatusCode,
            headers: Vec<(&'static str, &'static str)>,
            body: &'static [u8],
        ) -> Arc<Self> {
            Arc::new(Self {
                status,
                headers,
                body,
                calls: AtomicUsize::new(0),
                auth: std::sync::Mutex::new(None),
            })
        }
    }

    impl Upstream for CannedUpstream {
        fn send(
            &self,
            req: Request<Full<Bytes>>,
            _host: &str,
            _port: u16,
            _tls: bool,
        ) -> BoxFuture<'_, std::result::Result<(Response<ResBody>, bool), BoxError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            *self.auth.lock().unwrap() = req.headers().get(hyper::header::AUTHORIZATION).cloned();
            let mut b = Response::builder().status(self.status);
            for (k, v) in &self.headers {
                b = b.header(*k, *v);
            }
            let resp = b.body(full_body(Bytes::from_static(self.body))).unwrap();
            Box::pin(async move { Ok((resp, false)) })
        }
    }

    struct FailingUpstream;

    impl Upstream for FailingUpstream {
        fn send(
            &self,
            _req: Request<Full<Bytes>>,
            _host: &str,
            _port: u16,
            _tls: bool,
        ) -> BoxFuture<'_, std::result::Result<(Response<ResBody>, bool), BoxError>> {
            Box::pin(async move { Err("connect refused (canned)".into()) })
        }
    }

    struct FixedResolver {
        addrs: Vec<SocketAddr>,
        calls: AtomicUsize,
    }

    impl FixedResolver {
        fn to(addrs: &[&str]) -> Arc<Self> {
            Arc::new(Self {
                addrs: addrs.iter().map(|a| a.parse().unwrap()).collect(),
                calls: AtomicUsize::new(0),
            })
        }
    }

    impl Resolver for FixedResolver {
        fn resolve(
            &self,
            _host: &str,
            _port: u16,
        ) -> BoxFuture<'static, std::io::Result<Vec<SocketAddr>>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let addrs = self.addrs.clone();
            Box::pin(async move { Ok(addrs) })
        }
    }

    /// An Adblock built for these tests.
    fn blocker(rules: &[&str], scriptlet_resources: std::path::PathBuf) -> Arc<AdBlocker> {
        let cfg = AdblockConfig {
            enabled: true,
            custom_rules: rules.iter().map(|s| s.to_string()).collect(),
            data_dir: std::path::PathBuf::from("/nonexistent-for-tests"),
            auto_update_hours: 0,
            inject_scriptlets: !scriptlet_resources.as_os_str().is_empty(),
            scriptlet_resources,
        };
        crate::adblock::api::with_store(&cfg, Arc::new(MemoryListStore::new()))
            .unwrap()
            .0
    }

    fn test_proxy(
        rules: &[&str],
        client: Arc<dyn Upstream>,
        resolver: Arc<dyn Resolver>,
    ) -> (Proxy, Arc<SharedState>) {
        proxy_with_adblock(blocker(rules, std::path::PathBuf::new()), client, resolver)
    }

    /// A proxy with the live-DOM runtime switched off, so cosmetic CSS is the
    /// only thing that goes into a page and no script of ours does.
    fn css_only_proxy(
        rules: &[&str],
        client: Arc<dyn Upstream>,
        resolver: Arc<dyn Resolver>,
    ) -> (Proxy, Arc<SharedState>) {
        let adblock = blocker(rules, std::path::PathBuf::new());
        adblock.set_decisions(br#"{"runtime": false}"#).unwrap();
        proxy_with_adblock(adblock, client, resolver)
    }

    fn proxy_with_adblock(
        adblock: Arc<AdBlocker>,
        client: Arc<dyn Upstream>,
        resolver: Arc<dyn Resolver>,
    ) -> (Proxy, Arc<SharedState>) {
        let none = Credentials::load(std::path::Path::new("/nonexistent-for-tests")).unwrap();
        proxy_with_credentials(adblock, Arc::new(none), client, resolver)
    }

    fn proxy_with_credentials(
        adblock: Arc<AdBlocker>,
        credentials: Arc<Credentials>,
        client: Arc<dyn Upstream>,
        resolver: Arc<dyn Resolver>,
    ) -> (Proxy, Arc<SharedState>) {
        let state = Arc::new(SharedState::new(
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
        ));
        let ca = Arc::new(CertAuthority::generate().unwrap());
        let exclusions = Arc::new(ExclusionStore::load(
            std::path::PathBuf::from("/nonexistent-for-tests/excluded-domains.conf"),
        ));
        let proxy = Proxy::with_seams(adblock, exclusions, credentials, ca, Box::new(state.clone()), client, resolver);
        (proxy, state)
    }

    fn get(url: &str, headers: &[(&str, &str)]) -> Request<Full<Bytes>> {
        let mut b = Request::builder().uri(url);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(Full::new(Bytes::new())).unwrap()
    }

    fn post(url: &str, headers: &[(&str, &str)], body: &'static [u8]) -> Request<Full<Bytes>> {
        let mut b = Request::builder().method(hyper::Method::POST).uri(url);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(Full::new(Bytes::from_static(body))).unwrap()
    }

    #[tokio::test]
    async fn blocked_request_is_denied_and_fully_recorded() {
        let upstream = CannedUpstream::new(StatusCode::OK, vec![], b"");
        let (proxy, state) = test_proxy(
            &["||ads.example.com^"],
            upstream.clone(),
            FixedResolver::to(&["93.184.216.34:80"]),
        );
        let mut obs = state.observe();

        let req = get("http://ads.example.com/banner.js", &[("accept", "*/*")]);
        let err = proxy.handle_forward(req, false).await.unwrap_err();
        assert!(err.is::<BlockedDropped>(), "deny must drop the connection: {err}");

        assert_eq!(upstream.calls.load(Ordering::SeqCst), 0, "blocked requests must not go upstream");
        assert_eq!(state.metrics.blocked_total.load(Ordering::Relaxed), 1);
        assert_eq!(state.metrics.requests_total.load(Ordering::Relaxed), 1);
        let snap = state.history.snapshot();
        assert!(snap.top_queried.is_empty(), "blocked domains must not appear as queried");
        assert_eq!(snap.top_blocked, vec![("ads.example.com".to_string(), 1)]);
        let recs = obs.records();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].status, 0);
        assert_eq!(recs[0].blocked_by, "||ads.example.com^ — custom");
        assert!(recs[0].req_headers.contains("accept: */*"));
        assert!(obs.events().iter().any(|e| e.kind == EventKind::Blocked));
    }

    #[tokio::test]
    async fn a_login_reaches_its_own_site_only_and_never_the_log() {
        let dir = std::env::temp_dir().join(format!("proxy-logins-{}", std::process::id()));
        let credentials = Arc::new(Credentials::load(&dir).unwrap());
        credentials.edit(br#"{"name":"gh","token":"REALTOKEN","sites":"api.github.com"}"#).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let sent = format!("Bearer {}", credentials.list()[0].placeholder);

        let upstream = CannedUpstream::new(StatusCode::OK, vec![], b"ok");
        let (proxy, state) = proxy_with_credentials(
            blocker(&[], std::path::PathBuf::new()),
            credentials,
            upstream.clone(),
            FixedResolver::to(&["93.184.216.34:443"]),
        );
        let mut obs = state.observe();

        let auth = [("authorization", sent.as_str())];
        let resp = proxy.handle_forward(get("https://api.github.com/user", &auth), true).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(upstream.auth.lock().unwrap().as_ref().unwrap(), "Bearer REALTOKEN");

        let resp = proxy.handle_forward(get("https://evil.example/", &auth), true).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 1, "the refused request must not go upstream");

        let body = br#"{"name":"gh","token":"REALTOKEN"}"#;
        let save = || post("http://dashboard.example/api/credentials", &[], body);
        proxy.handle_forward(save(), false).await.unwrap();

        let recs = obs.records();
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[1].blocked_by, "login 'gh' is not for this site");
        for r in &recs {
            assert!(!r.req_headers.contains("REALTOKEN"));
            assert!(r.req_body.is_empty());
        }
        assert!(recs[0].req_headers.contains(&sent));

        let capture = capture_one(&state);
        let _ = proxy.handle_forward(get("https://api.github.com/user", &auth), true).await.unwrap();
        let got = captured(capture).await;
        assert_eq!(got.head("sent")["swapped"], true);
        assert!(got.text().contains(&sent));
        assert!(!got.text().contains("REALTOKEN"));

        let capture = capture_one(&state);
        proxy.handle_forward(get("https://evil.example/", &auth), true).await.unwrap();
        let got = captured(capture).await;
        assert_eq!(got.head("end")["outcome"], "blocked");
        assert_eq!(got.head("end")["why"], "login 'gh' is not for this site");

        let capture = capture_one(&state);
        proxy.handle_forward(save(), false).await.unwrap();
        let got = captured(capture).await;
        assert_eq!(got.head("begin")["body_hidden"], true);
        assert!(!got.text().contains("REALTOKEN"));
    }

    /// Everything a capture sent to the page.
    struct Captured(Vec<(serde_json::Value, Vec<u8>)>);

    impl Captured {
        fn head(&self, kind: &str) -> &serde_json::Value {
            self.find(|h| h["t"] == kind)
        }

        fn find(&self, wanted: impl Fn(&serde_json::Value) -> bool) -> &serde_json::Value {
            &self.0.iter().find(|(h, _)| wanted(h)).unwrap_or_else(|| panic!("{}", self.text())).0
        }

        fn body(&self, part: &str) -> String {
            let bytes = self.0.iter().filter(|(h, _)| h["part"] == part).flat_map(|(_, b)| b.clone());
            String::from_utf8(bytes.collect()).unwrap()
        }

        fn text(&self) -> String {
            self.0.iter().map(|(h, b)| format!("{h} {}\n", String::from_utf8_lossy(b))).collect()
        }
    }

    fn capture_one(state: &SharedState) -> CaptureStream {
        state.start_capture(br#"{"first": true}"#).unwrap()
    }

    async fn captured(mut stream: CaptureStream) -> Captured {
        let mut got = Vec::new();
        let all = async {
            while let Some(frame) = stream.next().await {
                let head = 8 + u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
                got.push((serde_json::from_slice(&frame[8..head]).unwrap(), frame[head..].to_vec()));
            }
        };
        tokio::time::timeout(Duration::from_secs(10), all).await.expect("the capture must end");
        Captured(got)
    }

    #[tokio::test]
    async fn a_capture_shows_both_sides_of_a_changed_page() {
        let upstream = CannedUpstream::new(
            StatusCode::OK,
            vec![("content-type", "text/html")],
            b"<html><head></head><body><div class=\"ad\">x</div></body></html>",
        );
        let (proxy, state) = css_only_proxy(
            &["example.com##.ad", "*$removeparam=utm_source"],
            upstream,
            FixedResolver::to(&["93.184.216.34:80"]),
        );
        let capture = capture_one(&state);
        let req = get(
            "http://example.com/p?utm_source=x&id=1",
            &[("accept", "text/html"), ("sec-fetch-dest", "document")],
        );
        let resp = proxy.handle_forward(req, false).await.unwrap();
        let received = resp.into_body().collect().await.unwrap().to_bytes();

        let got = captured(capture).await;
        assert_eq!(got.head("begin")["url"], "http://example.com/p?utm_source=x&id=1");
        assert_eq!(got.head("sent")["url"], "http://example.com/p?id=1");
        assert_eq!(got.find(|h| h["side"] == "client")["body"], "changed");
        assert!(!got.body("resp").contains("<style"), "what the server sent is not the changed page");
        assert_eq!(got.body("resp_sent").as_bytes(), received);
        assert!(got.body("resp_sent").contains("<style"));
        assert_eq!(got.head("end")["outcome"], "forwarded");
    }

    #[tokio::test]
    async fn a_capture_follows_a_streamed_response_to_its_end() {
        let fetch = || get("http://example.com/a.bin", &[]);
        let upstream = CannedUpstream::new(
            StatusCode::OK,
            vec![("content-type", "application/octet-stream")],
            b"payload",
        );
        let (proxy, state) =
            test_proxy(&[], upstream, FixedResolver::to(&["93.184.216.34:80"]));

        let capture = capture_one(&state);
        let resp = proxy.handle_forward(fetch(), false).await.unwrap();
        resp.into_body().collect().await.unwrap();
        let got = captured(capture).await;
        assert_eq!(got.body("resp"), "payload");
        assert_eq!(got.find(|h| h["side"] == "client")["body"], "same");
        assert_eq!(got.head("end")["outcome"], "forwarded");

        let capture = capture_one(&state);
        drop(proxy.handle_forward(fetch(), false).await.unwrap());
        assert_eq!(captured(capture).await.head("end")["outcome"], "aborted");
    }

    #[tokio::test]
    async fn a_capture_includes_what_never_went_upstream() {
        let (proxy, state) = test_proxy(
            &["||ads.example.com^"],
            Arc::new(FailingUpstream),
            FixedResolver::to(&["93.184.216.34:80"]),
        );

        let capture = capture_one(&state);
        proxy.handle_forward(get("http://ads.example.com/a.js", &[]), false).await.unwrap_err();
        let got = captured(capture).await;
        assert_eq!(got.head("end")["outcome"], "blocked");
        assert!(got.head("end")["why"].as_str().unwrap().contains("||ads.example.com^"));

        let capture = capture_one(&state);
        proxy.handle_forward(get("http://example.com/", &[]), false).await.unwrap_err();
        let got = captured(capture).await;
        assert_eq!(got.head("end")["outcome"], "failed");
        assert!(got.head("end")["why"].as_str().unwrap().contains("connect refused"));

        let capture = capture_one(&state);
        let own = get("http://example.com/__abx/blur-model/nope.txt", &[]);
        proxy.handle_forward(own, false).await.unwrap();
        let got = captured(capture).await;
        assert_eq!(got.head("end")["outcome"], "adblock");
        assert_eq!(got.find(|h| h["side"] == "client")["status"], 404);
    }

    #[tokio::test]
    async fn a_capture_counts_an_excluded_hosts_tunnel_without_its_contents() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = origin.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = origin.accept().await.unwrap();
            let mut buf = [0u8; 6];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(b"answer!").await.unwrap();
        });
        let (mut proxy, state) = test_proxy(
            &[],
            Arc::new(HttpClient::new()),
            FixedResolver::to(&["93.184.216.34:443"]),
        );
        let dir = std::env::temp_dir().join(format!("proxy-capture-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exclusions = ExclusionStore::load(dir.join("excluded.conf"));
        exclusions.add("localhost").unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        Arc::get_mut(&mut proxy.inner).unwrap().exclusions = Arc::new(exclusions);
        let listener = Proxy::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        tokio::spawn(proxy.accept_loop(listener));

        let capture = capture_one(&state);
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let connect = format!("CONNECT localhost:{port} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n");
        client.write_all(connect.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(client.read_u8().await.unwrap());
        }
        client.write_all(b"secret").await.unwrap();
        let mut answer = [0u8; 7];
        client.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"answer!");
        drop(client);

        let got = captured(capture).await;
        assert_eq!(got.head("begin")["method"], "CONNECT");
        let end = got.head("end");
        assert_eq!((&end["outcome"], &end["up"], &end["down"]), (&"forwarded".into(), &6.into(), &7.into()));
        assert!(!got.text().contains("secret"));
    }

    #[tokio::test]
    async fn blocked_request_captures_headers_and_body() {
        // A host-level block still drops the connection, but the record now keeps
        // the full request headers AND the request body that was attempted.
        let upstream = CannedUpstream::new(StatusCode::OK, vec![], b"");
        let (proxy, state) = test_proxy(
            &["||ads.example.com^"],
            upstream.clone(),
            FixedResolver::to(&["93.184.216.34:80"]),
        );
        let mut obs = state.observe();

        let req = post(
            "http://ads.example.com/collect",
            &[("accept", "*/*"), ("content-type", "text/plain")],
            b"tracking-payload=42",
        );
        let err = proxy.handle_forward(req, false).await.unwrap_err();
        assert!(err.is::<BlockedDropped>(), "host block still drops: {err}");

        assert_eq!(upstream.calls.load(Ordering::SeqCst), 0, "blocked requests must not go upstream");
        let recs = obs.records();
        assert_eq!(recs.len(), 1);
        assert!(recs[0].req_headers.contains("accept: */*"), "headers: {}", recs[0].req_headers);
        assert!(
            recs[0].req_headers.contains("content-type: text/plain"),
            "headers: {}",
            recs[0].req_headers
        );
        assert_eq!(recs[0].req_body, "tracking-payload=42", "blocked body must be captured");
    }

    #[tokio::test]
    async fn path_block_returns_a_synthetic_response_and_keeps_the_connection() {
        // Only the sub-resource is blocked; the host root is fine. The request
        // gets a synthetic 403 instead of dropping the connection.
        let upstream = CannedUpstream::new(StatusCode::OK, vec![], b"");
        let (proxy, state) = test_proxy(
            &["||allowed.example/ads/tracker.js"],
            upstream.clone(),
            FixedResolver::to(&["93.184.216.34:80"]),
        );
        let mut obs = state.observe();

        let req = get("http://allowed.example/ads/tracker.js", &[("accept", "*/*")]);
        let resp = proxy
            .handle_forward(req, false)
            .await
            .expect("a path-level block returns Ok, not a dropped connection");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        assert_eq!(upstream.calls.load(Ordering::SeqCst), 0, "blocked requests must not go upstream");
        // Still counted and recorded exactly like any other block.
        assert_eq!(state.metrics.blocked_total.load(Ordering::Relaxed), 1);
        assert_eq!(state.metrics.requests_total.load(Ordering::Relaxed), 1);
        let recs = obs.records();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].status, 0);
        assert!(recs[0].blocked_by.starts_with("||allowed.example/ads/tracker.js"));
        assert!(recs[0].req_headers.contains("accept: */*"));
    }

    /// The address a request came from only exists on the connection, so the
    /// proxy has to carry it to Adblock for Adblock to tell one client's
    /// browsing from another's. Here the exception only applies on
    /// `news.example`, and the only thing that says this client is on it is the
    /// page load that went past first.
    #[tokio::test]
    async fn the_client_address_reaches_adblock_and_names_the_page() {
        let upstream = CannedUpstream::new(StatusCode::OK, vec![], b"");
        let (proxy, _state) = test_proxy(
            &["||ads.example.com^", "@@||ads.example.com^$domain=news.example"],
            upstream,
            FixedResolver::to(&["93.184.216.34:80"]),
        );
        let from = |url: &str, dest: &str| {
            let mut req = get(url, &[("accept", "*/*"), ("sec-fetch-dest", dest)]);
            req.extensions_mut().insert(ClientIp(std::net::IpAddr::from([10, 0, 0, 7])));
            req
        };

        let unknown = get("http://ads.example.com/ad.js", &[("accept", "*/*")]);
        assert!(
            proxy.handle_forward(unknown, false).await.is_err(),
            "a client we know nothing about is on no page the exception names"
        );

        proxy.handle_forward(from("http://news.example/", "document"), false).await.unwrap();
        let resp = proxy
            .handle_forward(from("http://ads.example.com/ad.js", "script"), false)
            .await
            .expect("on news.example the exception applies, so nothing is blocked");
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn host_block_still_drops_the_connection() {
        // The whole host is blocked, so the connection is dropped as before.
        let upstream = CannedUpstream::new(StatusCode::OK, vec![], b"");
        let (proxy, _state) = test_proxy(
            &["||blocked.example^"],
            upstream,
            FixedResolver::to(&["93.184.216.34:80"]),
        );

        let req = get("http://blocked.example/ads/tracker.js", &[("accept", "*/*")]);
        let err = proxy.handle_forward(req, false).await.unwrap_err();
        assert!(err.is::<BlockedDropped>(), "a fully blocked host drops the connection: {err}");
    }

    #[tokio::test]
    async fn a_websocket_upgrade_is_spliced_through_the_proxy() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = origin.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).await.unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            assert!(request.contains("upgrade: websocket"), "the upgrade must reach the origin: {request}");
            s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n")
                .await
                .unwrap();
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(&buf[..n]).await.unwrap();
        });

        let (proxy, state) = test_proxy(
            &[],
            Arc::new(HttpClient::new()),
            FixedResolver::to(&["93.184.216.34:80"]),
        );
        let listener = Proxy::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        tokio::spawn(proxy.accept_loop(listener));

        let capture = capture_one(&state);
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client
            .write_all(
                format!(
                    "GET http://127.0.0.1:{origin_port}/socket HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\
                     Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(client.read_u8().await.unwrap());
        }
        assert!(head.starts_with(b"HTTP/1.1 101"), "{}", String::from_utf8_lossy(&head));

        // A text message. Its zero mask leaves the letters as they are.
        let message = *b"\x81\x84\0\0\0\0ping";
        client.write_all(&message).await.unwrap();
        let mut echoed = [0u8; 10];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, message);
        drop(client);

        let got = captured(capture).await;
        assert_eq!(got.find(|h| h["side"] == "client")["status"], 101);
        let sent = got.0.iter().find(|(h, _)| h["t"] == "ws" && h["from"] == "client").unwrap();
        assert_eq!((&sent.0["kind"], sent.1.as_slice()), (&"text".into(), b"ping".as_slice()));
        assert!(got.0.iter().any(|(h, _)| h["t"] == "ws" && h["from"] == "server"));
        assert_eq!(got.head("end")["outcome"], "forwarded");
    }

    #[tokio::test]
    async fn a_websocket_rule_blocks_the_upgrade_before_it_goes_upstream() {
        let upstream = CannedUpstream::new(StatusCode::SWITCHING_PROTOCOLS, vec![], b"");
        let (proxy, _state) = test_proxy(
            &["||ws.example/socket$websocket"],
            upstream.clone(),
            FixedResolver::to(&["93.184.216.34:80"]),
        );

        let req = get(
            "http://ws.example/socket",
            &[("connection", "Upgrade"), ("upgrade", "websocket")],
        );
        if let Ok(resp) = proxy.handle_forward(req, false).await {
            assert_ne!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        }
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 0);
    }

    /// The close log is suppressed by finding `BlockedDropped` in the error hyper
    /// hands back, so the chain has to survive hyper's own wrapping.
    #[tokio::test]
    async fn hyper_error_for_a_dropped_block_is_recognised() {
        let (mut client, server) = tokio::io::duplex(1024);
        let serving = tokio::spawn(async move {
            hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(server),
                    service_fn(|_req: Request<Incoming>| async {
                        std::result::Result::<Response<ResBody>, ProxyError>::Err(
                            ProxyError::from(Box::new(BlockedDropped) as BoxError),
                        )
                    }),
                )
                .with_upgrades()
                .await
        });

        use tokio::io::AsyncWriteExt;
        client
            .write_all(b"CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example:443\r\n\r\n")
            .await
            .unwrap();

        let err = serving.await.unwrap().expect_err("the drop must surface as an error");
        assert!(is_blocked_drop(&err), "hyper error must still name the block: {err}");
    }

    #[tokio::test(start_paused = true)]
    async fn dns_blackhole_is_denied_and_verdict_cached_until_ttl() {
        let upstream = CannedUpstream::new(StatusCode::OK, vec![], b"");
        let resolver = FixedResolver::to(&["0.0.0.0:80"]);
        let (proxy, state) = test_proxy(&[], upstream.clone(), resolver.clone());
        let mut obs = state.observe();

        for _ in 0..2 {
            let req = get("http://blackholed.example/x", &[("accept", "*/*")]);
            let err = proxy.handle_forward(req, false).await.unwrap_err();
            assert!(err.is::<BlockedDropped>());
        }
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 1, "verdict must be cached within the TTL");
        assert_eq!(obs.records()[0].blocked_by, "DNS blackhole");
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 0);

        tokio::time::advance(BLACKHOLE_TTL + std::time::Duration::from_secs(1)).await;
        let req = get("http://blackholed.example/x", &[("accept", "*/*")]);
        let _ = proxy.handle_forward(req, false).await.unwrap_err();
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn html_document_gets_cosmetic_css_injected() {
        let upstream = CannedUpstream::new(
            StatusCode::OK,
            vec![("content-type", "text/html"), ("content-length", "38")],
            b"<html><head></head><body>x</body></html>",
        );
        let (proxy, state) = test_proxy(
            &["example.com##.ad-banner"],
            upstream,
            FixedResolver::to(&["93.184.216.34:80"]),
        );

        let mut obs = state.observe();
        let req = get("http://example.com/", &[("accept", "text/html")]);
        let resp = proxy.handle_forward(req, false).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            resp.headers().get(hyper::header::CONTENT_LENGTH).is_none(),
            "stale content-length must go once the body was edited"
        );
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let html = std::str::from_utf8(&body).unwrap();
        assert!(html.contains(".ad-banner{display:none !important}"), "html: {html}");

        let recs = obs.records();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].status, 200);
        assert!(recs[0].resp_headers.contains("content-type: text/html"));
        assert!(recs[0].resp_body.contains("<html>"));
    }

    #[tokio::test]
    async fn a_ping_rule_catches_a_beacon_without_swallowing_ordinary_fetches() {
        let upstream = CannedUpstream::new(StatusCode::OK, vec![], b"ok");
        let (proxy, _state) = test_proxy(
            // Both shapes the lists use: a `$ping`-only rule, and a plain one.
            &["||track.example/collect^$ping", "||other.example/api^$xhr"],
            upstream,
            FixedResolver::to(&["93.184.216.34:80"]),
        );
        let beacon = |url: &str| {
            Request::builder()
                .method(hyper::Method::POST)
                .uri(url)
                .header("sec-fetch-mode", "no-cors")
                .header("sec-fetch-dest", "empty")
                .body(Full::new(Bytes::new()))
                .unwrap()
        };

        let resp = proxy.handle_forward(beacon("http://track.example/collect"), false).await;
        assert!(
            resp.is_err() || resp.unwrap().status() == StatusCode::FORBIDDEN,
            "a sendBeacon call must match the $ping rule written for it"
        );

        // The second look only ever adds a block; a request nothing matches
        // still goes through, and an $xhr rule keeps its own verdict.
        let resp = proxy.handle_forward(beacon("http://allowed.example/collect"), false).await;
        assert_eq!(resp.unwrap().status(), StatusCode::OK, "unmatched beacons still pass");

        let xhr = Request::builder()
            .method(hyper::Method::POST)
            .uri("http://other.example/api")
            .header("sec-fetch-mode", "cors")
            .header("sec-fetch-dest", "empty")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = proxy.handle_forward(xhr, false).await;
        assert!(
            resp.is_err() || resp.unwrap().status() == StatusCode::FORBIDDEN,
            "an ordinary fetch is still matched as one"
        );
    }

    #[tokio::test]
    async fn procedural_rules_ride_along_with_the_page() {
        let upstream = CannedUpstream::new(
            StatusCode::OK,
            vec![("content-type", "text/html")],
            b"<html><head></head><body>x</body></html>",
        );
        let (proxy, _state) = test_proxy(
            &["example.com##.promo:has-text(Sponsored)", "example.com##.ad-banner"],
            upstream,
            FixedResolver::to(&["93.184.216.34:80"]),
        );

        let req = get("http://example.com/", &[("accept", "text/html")]);
        let resp = proxy.handle_forward(req, false).await.unwrap();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let html = std::str::from_utf8(&body).unwrap();
        assert!(html.contains(r#"{"type":"has-text","arg":"Sponsored"}"#), "html: {html}");
        assert!(html.contains("MutationObserver"), "the evaluator itself: {html}");
        assert!(
            html.contains(".ad-banner{display:none !important}"),
            "a plain rule still goes out as CSS: {html}"
        );
    }

    #[tokio::test]
    async fn an_edited_page_is_sent_back_in_chunks() {
        let page: &'static [u8] = Box::leak(
            [b"<html><head></head><body>".as_slice(), &[b'x'; 40_000], b"</body></html>"]
                .concat()
                .into_boxed_slice(),
        );
        let upstream = CannedUpstream::new(StatusCode::OK, vec![("content-type", "text/html")], page);
        let (proxy, _state) = test_proxy(
            &["example.com##.ad-banner"],
            upstream,
            FixedResolver::to(&["93.184.216.34:80"]),
        );

        let req = get("http://example.com/", &[("accept", "text/html")]);
        let mut body = proxy.handle_forward(req, false).await.unwrap().into_body();
        let (mut chunks, mut all) = (0, Vec::new());
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame.unwrap().into_data() {
                chunks += 1;
                all.extend_from_slice(&data);
            }
        }
        assert!(chunks > 1, "one block, not a stream: {chunks} chunk");
        let html = String::from_utf8(all).unwrap();
        assert!(html.contains(".ad-banner{display:none !important}"), "still edited");
        assert!(html.ends_with("</body></html>"));
    }

    #[tokio::test]
    async fn a_page_without_procedural_rules_gets_no_evaluator() {
        let upstream = CannedUpstream::new(
            StatusCode::OK,
            vec![("content-type", "text/html")],
            b"<html><head></head><body>x</body></html>",
        );
        let (proxy, _state) = css_only_proxy(
            &["example.com##.ad-banner"],
            upstream,
            FixedResolver::to(&["93.184.216.34:80"]),
        );

        let req = get("http://example.com/", &[("accept", "text/html")]);
        let resp = proxy.handle_forward(req, false).await.unwrap();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let html = std::str::from_utf8(&body).unwrap();
        assert!(!html.contains("<script"), "nothing to evaluate, no script: {html}");
        assert!(html.contains(".ad-banner"), "html: {html}");
    }

    #[tokio::test]
    async fn a_csp_rule_adds_its_directives_to_the_page() {
        let upstream = CannedUpstream::new(
            StatusCode::OK,
            vec![
                ("content-type", "text/html"),
                ("content-security-policy", "img-src 'self'"),
            ],
            b"<html><head></head><body>x</body></html>",
        );
        let (proxy, _state) = css_only_proxy(
            &["$csp=worker-src 'none',domain=example.com"],
            upstream,
            FixedResolver::to(&["93.184.216.34:80"]),
        );

        let req = get("http://example.com/", &[("accept", "text/html")]);
        let resp = proxy.handle_forward(req, false).await.unwrap();
        let csp: Vec<&str> = resp
            .headers()
            .get_all("content-security-policy")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(
            csp,
            vec!["img-src 'self'", "worker-src 'none'"],
            "the site's own policy has to keep applying alongside ours"
        );
    }

    /// The question the injected runtime asks goes to the page's own address,
    /// so it arrives here like any other request. Adblock recognises the path
    /// and answers it; the site never sees it.
    #[tokio::test]
    async fn adblocks_own_endpoint_is_answered_and_never_forwarded() {
        let upstream = CannedUpstream::new(
            StatusCode::OK,
            vec![("content-type", "text/html")],
            b"the site's own 404",
        );
        let (proxy, _state) = test_proxy(
            &["##.adsbox"],
            upstream.clone(),
            FixedResolver::to(&["93.184.216.34:80"]),
        );

        let req = post(
            "http://example.com/__abx/cosmetic",
            &[("content-type", "application/json")],
            br#"{"url": "https://example.com/feed", "classes": ["adsbox"], "ids": []}"#,
        );
        let resp = proxy.handle_forward(req, false).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "application/json",
            "the route names its own content type"
        );
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(v["css"].as_str().unwrap().contains(".adsbox{display:none !important}"), "{v}");
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 0, "the site must never see it");

        // A reserved path Adblock has no answer for is still Adblock's, and is
        // refused here rather than passed on.
        let req = get("http://example.com/__abx/blur-model/nope.txt", &[]);
        let resp = proxy.handle_forward(req, false).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 0);
    }

    /// A filter list must not be able to take one of Adblock's own endpoints
    /// away from it, by blocking it or by standing in for it.
    #[tokio::test]
    async fn no_rule_can_shadow_adblocks_own_endpoint() {
        let upstream = CannedUpstream::new(StatusCode::OK, vec![], b"");
        let (proxy, _state) = test_proxy(
            &["||example.com^", "/__abx/*$redirect=noopjs"],
            upstream.clone(),
            FixedResolver::to(&["93.184.216.34:80"]),
        );

        let req = post(
            "http://example.com/__abx/cosmetic",
            &[("content-type", "application/json")],
            br#"{"url": "https://example.com/feed", "classes": ["adsbox"], "ids": []}"#,
        );
        let resp = proxy.handle_forward(req, false).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "not blocked and not stood in for");
        assert_eq!(resp.headers().get("content-type").unwrap(), "application/json");
    }

    #[tokio::test]
    async fn the_live_dom_runtime_is_injected_and_takes_the_csp_with_it() {
        let upstream = CannedUpstream::new(
            StatusCode::OK,
            vec![
                ("content-type", "text/html"),
                ("content-security-policy", "script-src 'self'"),
            ],
            b"<html><head></head><body>x</body></html>",
        );
        let adblock = blocker(&["example.com##.ad-banner"], std::path::PathBuf::new());
        let (proxy, _state) =
            proxy_with_adblock(adblock, upstream, FixedResolver::to(&["93.184.216.34:80"]));

        let req = get("http://example.com/", &[("accept", "text/html")]);
        let resp = proxy.handle_forward(req, false).await.unwrap();
        assert!(
            resp.headers().get("content-security-policy").is_none(),
            "an inline script of ours needs the CSP out of the way, scriptlet or not"
        );
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let html = std::str::from_utf8(&body).unwrap();
        assert!(html.contains("/__abx/cosmetic"), "html: {html}");
        assert!(html.contains("MutationObserver"), "html: {html}");
        assert!(html.contains(".ad-banner{display:none !important}"), "html: {html}");
    }

    #[tokio::test]
    async fn cosmetic_css_is_not_injected_once_the_setting_is_off() {
        let upstream = CannedUpstream::new(
            StatusCode::OK,
            vec![("content-type", "text/html")],
            b"<html><head></head><body>x</body></html>",
        );
        let adblock = blocker(&["example.com##.ad-banner"], std::path::PathBuf::new());
        adblock.set_decisions(br#"{"cosmetic": false}"#).unwrap();
        let (proxy, _state) =
            proxy_with_adblock(adblock, upstream, FixedResolver::to(&["93.184.216.34:80"]));

        let req = get("http://example.com/", &[("accept", "text/html")]);
        let resp = proxy.handle_forward(req, false).await.unwrap();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let html = std::str::from_utf8(&body).unwrap();
        assert!(!html.contains("display:none"), "html: {html}");
        assert!(
            html.contains("/__abx/cosmetic"),
            "the runtime has its own switch and stays on: {html}"
        );
    }

    #[tokio::test]
    async fn the_runtime_switch_turns_off_the_live_dom_script() {
        let upstream = CannedUpstream::new(
            StatusCode::OK,
            vec![("content-type", "text/html")],
            b"<html><head></head><body><div class=\"ad-banner\">ad</div></body></html>",
        );
        let adblock = blocker(&["example.com##.ad-banner"], std::path::PathBuf::new());
        adblock.set_decisions(br#"{"runtime": false}"#).unwrap();
        let (proxy, _state) =
            proxy_with_adblock(adblock, upstream, FixedResolver::to(&["93.184.216.34:80"]));

        let req = get("http://example.com/", &[("accept", "text/html")]);
        let resp = proxy.handle_forward(req, false).await.unwrap();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let html = std::str::from_utf8(&body).unwrap();
        assert!(!html.contains("/__abx/cosmetic"), "html: {html}");
        assert!(
            html.contains("display:none"),
            "the CSS has its own switch and stays on: {html}"
        );
    }

    #[tokio::test]
    async fn generic_cosmetic_rule_hides_by_page_class() {
        let upstream = CannedUpstream::new(
            StatusCode::OK,
            vec![("content-type", "text/html")],
            b"<html><head></head><body><div class=\"adsbox\">ad</div></body></html>",
        );
        let (proxy, _state) = test_proxy(
            &["##.adsbox"],
            upstream,
            FixedResolver::to(&["93.184.216.34:80"]),
        );

        let req = get("http://anysite.example/", &[("accept", "text/html")]);
        let resp = proxy.handle_forward(req, false).await.unwrap();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let html = std::str::from_utf8(&body).unwrap();
        assert!(html.contains(".adsbox{display:none !important}"), "html: {html}");
    }

    #[tokio::test]
    async fn scriptlet_injection_strips_csp_and_annotates_the_record() {
        let dir = std::env::temp_dir().join(format!(
            "sp-server-scriptlet-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let res_path = dir.join("resources.json");
        std::fs::write(
            &res_path,
            serde_json::json!([{
                "name": "sptest.js",
                "kind": {"mime": "application/javascript"},
                "content": "ZnVuY3Rpb24gc3B0ZXN0Rm4oKXt3aW5kb3cuX19zcF9zY3JpcHRsZXRfcmFuPXRydWU7fQ=="
            }])
            .to_string(),
        )
        .unwrap();
        let adblock = blocker(&["example.com##+js(sptest)"], res_path);
        let upstream = CannedUpstream::new(
            StatusCode::OK,
            vec![
                ("content-type", "text/html"),
                ("content-security-policy", "script-src 'self'"),
                ("content-security-policy-report-only", "script-src 'self'"),
            ],
            b"<html><head></head><body>x</body></html>",
        );
        let (proxy, state) =
            proxy_with_adblock(adblock, upstream, FixedResolver::to(&["93.184.216.34:80"]));

        let mut obs = state.observe();
        let req = get("http://example.com/", &[("accept", "text/html")]);
        let resp = proxy.handle_forward(req, false).await.unwrap();
        assert!(
            resp.headers().get("content-security-policy").is_none()
                && resp.headers().get("content-security-policy-report-only").is_none(),
            "scriptlet injection must strip the CSP or the browser refuses the script"
        );
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let html = std::str::from_utf8(&body).unwrap();
        assert!(html.contains("window.__sp_scriptlet_ran"), "html: {html}");

        assert_eq!(obs.records()[0].scriptlets, "sptest.js");
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn css_only_injection_keeps_the_csp() {
        let upstream = CannedUpstream::new(
            StatusCode::OK,
            vec![
                ("content-type", "text/html"),
                ("content-security-policy", "script-src 'self'"),
            ],
            b"<html><head></head><body>x</body></html>",
        );
        let (proxy, _state) = css_only_proxy(
            &["example.com##.ad-banner"],
            upstream,
            FixedResolver::to(&["93.184.216.34:80"]),
        );

        let req = get("http://example.com/", &[("accept", "text/html")]);
        let resp = proxy.handle_forward(req, false).await.unwrap();
        assert_eq!(
            resp.headers().get("content-security-policy").map(|v| v.to_str().unwrap()),
            Some("script-src 'self'")
        );
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(std::str::from_utf8(&body).unwrap().contains(".ad-banner{display:none !important}"));
    }

    #[tokio::test]
    async fn non_html_streams_through_with_prefix_capture() {
        let upstream = CannedUpstream::new(
            StatusCode::OK,
            vec![("content-type", "application/javascript")],
            b"console.log('untouched')",
        );
        let (proxy, state) = test_proxy(
            &["example.com##.ad-banner"],
            upstream,
            FixedResolver::to(&["93.184.216.34:80"]),
        );

        let mut obs = state.observe();
        let req = get("http://example.com/app.js", &[("sec-fetch-dest", "script")]);
        let resp = proxy.handle_forward(req, false).await.unwrap();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"console.log('untouched')");

        assert_eq!(obs.records()[0].resp_body, "console.log('untouched')");
    }

    #[tokio::test]
    async fn upstream_failure_is_a_tagged_record_not_an_error_event() {
        let (proxy, state) = test_proxy(
            &[],
            Arc::new(FailingUpstream),
            FixedResolver::to(&["93.184.216.34:80"]),
        );

        let mut obs = state.observe();
        let req = get("http://down.example/x", &[("accept", "*/*")]);
        assert!(proxy.handle_forward(req, false).await.is_err());
        assert_eq!(state.metrics.errors_total.load(Ordering::Relaxed), 1);
        let recs = obs.records();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].kind, crate::stats::api::RequestKind::Failed);
        assert!(
            recs[0].blocked_by.starts_with("upstream down.example:"),
            "tag: {}",
            recs[0].blocked_by
        );
        assert!(recs[0].req_headers.contains("accept: */*"));
        let events = obs.events();
        assert!(
            !events.iter().any(|e| e.kind == EventKind::Error),
            "events: {events:?}"
        );
    }
}
