//! The proxy server: accepts connections, MITMs HTTPS via CONNECT, and blocks
//! or forwards each request.
//!
//! It never edits a request or a response. Every request and every response
//! goes past the Adblock API on the way through, and whatever Adblock hands
//! back is what gets forwarded. Last thing before a request goes upstream,
//! Credentials puts the real token in its login header.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full, StreamBody};
use hyper::header::{HeaderMap, HeaderName, CONNECTION, PROXY_AUTHORIZATION};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper::{Method, Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsAcceptor;

use crate::adblock::api::{AdBlocker, BlockDecision, Hangup, Waiting};
use crate::credentials::api::{Credentials, EDIT_PATH};
use crate::proxy::error::{Error, Result};
use crate::proxy::exclusions::ExclusionStore;
use crate::stats::api::Metric;
use super::body::{read_up_to, Held, Resumed, Upload};
use super::http_client::HttpClient;
use crate::proxy::blackhole::{BlackholeProbe, EgressResolver, Resolver};
use crate::proxy::ca::CertAuthority;
use crate::proxy::egress::is_dns_block;
use crate::proxy::target::{bare_host, split_host_port};
use crate::proxy::{capture, pipeline};
use crate::stats::api::{
    CaptureFacts, EventKind, Exchange, Outcome, Recording, RequestFacts, SharedState,
};

/// A request body up to this size is held and sent at once, and sent again when the
/// connection turns out to be closed. A bigger one is passed on as it comes in.
const MAX_HELD_UPLOAD: usize = 1024 * 1024;

/// How many clients' connections are open at once. More of them wait their turn.
const MAX_CONNECTIONS: usize = 4096;
/// How long a client may take to send a request, and how long its connection is kept
/// without one.
const CLIENT_IDLE: Duration = Duration::from_secs(120);
const CLIENT_TLS_TIMEOUT: Duration = Duration::from_secs(30);
/// The first byte of every TLS connection.
const TLS_HANDSHAKE: u8 = 0x16;

/// What the record shows for this request. The resource type is Adblock's
/// name for it, carried on the decision — the proxy only reports it.
fn request_facts<'a>(plan: &'a pipeline::RequestPlan, req_type: &'a str) -> RequestFacts<'a> {
    RequestFacts { method: &plan.method, req_type, url: &plan.url, host: &plan.host }
}

/// Who a request came from. It is on the connection, not in the request, so the
/// proxy is the only one that can see it — Adblock needs the address to tell one
/// client's browsing from another's. Carried as an extension so that every path a
/// request takes through here keeps it without a signature for it.
#[derive(Clone)]
struct Client {
    ip: IpAddr,
    conn: Option<OpenConnection>,
}

/// Held by everything that runs for a client's connection, a tunnel included.
#[derive(Clone)]
struct OpenConnection {
    /// Its place among `MAX_CONNECTIONS`.
    _place: Arc<OwnedSemaphorePermit>,
    /// Nothing is ever sent: it ends when the listener does.
    listener: watch::Receiver<()>,
}

fn client_of<B>(req: &Request<B>) -> Option<Client> {
    req.extensions().get().cloned()
}

fn ip_of(client: &Option<Client>) -> Option<IpAddr> {
    client.as_ref().map(|c| c.ip)
}

/// Do this until the proxy is switched off or moved to another port.
async fn while_listening(client: Option<Client>, work: impl std::future::Future<Output = ()>) {
    let stopped = async {
        match client.and_then(|c| c.conn) {
            Some(mut conn) => {
                let _ = conn.listener.changed().await;
            }
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        () = work => {}
        () = stopped => {}
    }
}

pub(crate) type BoxError = Box<dyn std::error::Error + Send + Sync>;
type BodyError = std::io::Error;
type ResBody = BoxBody<Bytes, BodyError>;
type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

pub(crate) trait Upstream: Send + Sync {
    fn send(
        &self,
        req: Request<Upload>,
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

    /// The proxy now accepts connections on this port.
    fn listening_on(&self, _port: u16) {}
}

impl Upstream for HttpClient {
    fn send(
        &self,
        req: Request<Upload>,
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

    fn listening_on(&self, port: u16) {
        self.set_proxy_port(port);
    }
}

/// The slice of Stats the proxy needs: counters, event log, and opening a
/// record for a request (which hands back a live handle to report what becomes of
/// it), and handing a request to a capture. Kept as a trait so Proxy states
/// exactly what it needs from Stats instead of depending on the whole of it.
pub trait ProxyEventLog: Send + Sync {
    fn count(&self, metric: Metric, domain: &str);
    fn count_block(&self, metric: Metric, domain: &str);
    fn log_event(&self, kind: EventKind, message: String);
    fn record_forwarded(&self, facts: RequestFacts<'_>, status: u16, ech: bool) -> Box<dyn ExchangeHandle>;
    fn record_blocked(&self, facts: RequestFacts<'_>, blocked_by: &str) -> Box<dyn ExchangeHandle>;
    fn record_failed(&self, facts: RequestFacts<'_>, error: &str) -> Box<dyn ExchangeHandle>;
    fn record_tunnel(&self, facts: RequestFacts<'_>, attribution: &str) -> Box<dyn ExchangeHandle>;
    fn capture(&self, facts: &CaptureFacts<'_>) -> Recording;
}

/// The live handle a `ProxyEventLog::record_*` call hands back: what is only
/// known after the request was logged.
pub trait ExchangeHandle: Send + Sync {
    fn injected(&self, scriptlets: String, blur: String);
    fn closed(&self, ms: u64);
}

impl ProxyEventLog for Arc<SharedState> {
    fn count(&self, metric: Metric, domain: &str) {
        SharedState::count(self, metric, domain);
    }

    fn count_block(&self, metric: Metric, domain: &str) {
        SharedState::count_block(self, metric, domain);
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
    fn injected(&self, scriptlets: String, blur: String) {
        Exchange::injected(self, scriptlets, blur);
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
    places: Arc<Semaphore>,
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
                places: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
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
        if let Some(addr) = addr {
            self.inner.client.listening_on(addr.port());
        }
        // Dropped with this loop, which ends every connection it accepted.
        let (_running, running) = watch::channel(());
        loop {
            let places = Arc::clone(&self.inner.places);
            if places.available_permits() == 0 {
                tracing::warn!("{MAX_CONNECTIONS} connections are open; new ones wait");
            }
            let place = places.acquire_owned().await.expect("never closed");
            match listener.accept().await {
                Ok((stream, peer)) => {
                    // Otherwise the end of an answer can wait about 40 ms for the client
                    // to confirm the part before it.
                    if let Err(e) = stream.set_nodelay(true) {
                        tracing::debug!(error = %e, "client connection: no delay");
                    }
                    let conn = OpenConnection { _place: Arc::new(place), listener: running.clone() };
                    let client = Client { ip: peer.ip(), conn: Some(conn) };
                    let proxy = self.clone();
                    tokio::spawn(async move {
                        while_listening(
                            Some(client.clone()),
                            proxy.serve_conn(TokioIo::new(stream), peer, client),
                        )
                        .await;
                    });
                }
                Err(e) => {
                    tracing::warn!(error = %e, "proxy accept");
                    // Out of file handles fails again at once. Give some time to close.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    async fn serve_conn(&self, io: TokioIo<TcpStream>, peer: SocketAddr, client: Client) {
        let opened = std::time::Instant::now();
        let proxy = self.clone();
        let served = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = served.clone();
        let service = service_fn(move |mut req: Request<Incoming>| {
            let proxy = proxy.clone();
            seen.store(true, std::sync::atomic::Ordering::Relaxed);
            req.extensions_mut().insert(client.clone());
            async move { proxy.dispatch(req).await }
        });
        let mut blocked_drop = false;
        if let Err(e) = client_http().serve_connection(io, service).with_upgrades().await {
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

    /// Count, log, and record a blocked request.
    fn record_block(&self, facts: RequestFacts<'_>, by: &str) {
        let state = &self.inner.state;
        state.count_block(Metric::Blocked, facts.host);
        let label = if facts.method == "CONNECT" { "CONNECT" } else { facts.req_type };
        state.log_event(EventKind::Blocked, format!("{label}  {}  [{by}]", facts.url));
        state.record_blocked(facts, by);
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
                let decision = self.inner.adblock.check_host("https", host, ip_of(&client));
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
            self.record_block(facts, blocked_by);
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
                    while_listening(client.clone(), async {
                        if blind {
                            let _ = proxy.blind_tunnel(io, &authority, recording).await;
                        } else if let Err(e) = proxy.mitm(io, &host, client).await {
                            tracing::warn!(%host, error = %e, "could not start MITM (certificate setup failed)");
                        }
                    })
                    .await;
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

    async fn mitm<S>(&self, mut stream: S, host: &str, client: Option<Client>) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Browsers open a tunnel for a plain `ws://` address too.
        let mut first = [0u8];
        match tokio::time::timeout(CLIENT_IDLE, stream.read_exact(&mut first)).await {
            Ok(Ok(_)) => {}
            _ => return Ok(()),
        }
        let (read, write) = tokio::io::split(stream);
        let stream = tokio::io::join(std::io::Cursor::new(first).chain(read), write);
        if first[0] != TLS_HANDSHAKE {
            self.serve_tunnel(stream, host, client, false).await;
            return Ok(());
        }

        let server_config = self.inner.ca.server_config_for(bare_host(host))?;
        let acceptor = TlsAcceptor::from(server_config);
        let accepted = tokio::time::timeout(CLIENT_TLS_TIMEOUT, acceptor.accept(stream)).await;
        let tls = match accepted.unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into())) {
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
        self.serve_tunnel(tls, host, client, true).await;
        Ok(())
    }

    /// Serve the requests a client sends inside a tunnel.
    async fn serve_tunnel<S>(&self, stream: S, host: &str, client: Option<Client>, secure: bool)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let proxy = self.clone();
        let service = service_fn(move |mut req: Request<Incoming>| {
            let proxy = proxy.clone();
            if let Some(client) = client.clone() {
                req.extensions_mut().insert(client);
            }
            async move { proxy.handle_forward(req, secure).await.map_err(ProxyError::from) }
        });
        let served = client_http().serve_connection(TokioIo::new(stream), service).with_upgrades();
        if let Err(e) = served.await {
            if !is_routine_close(&e) {
                tracing::warn!(%host, error = %e, "MITM connection ended with error");
            }
        }
    }

    async fn blind_tunnel<S>(&self, stream: S, authority: &str, recording: Recording) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (host, port) = split_host_port(authority, 443);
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
        B: hyper::body::Body<Data = Bytes> + Send + Unpin + 'static,
        B::Error: Into<BoxError>,
    {
        let state = &self.inner.state;

        let plan = pipeline::plan_request(&req, secure)?;

        // Adblock reads the request as it arrived and answers what happens to
        // it, including what kind of resource it decided this is.
        let client = client_of(&req);
        let decision = self.inner.adblock.check_request(&plan.url, &req, ip_of(&client));

        let facts = request_facts(&plan, &decision.req_type);

        // A login sent to the dashboard through this proxy is refused, but the
        // refused request is captured too, and its real token must not be.
        let recording = state.capture(&CaptureFacts {
            request: facts,
            page: &decision.page,
            version: req.version(),
            headers: req.headers(),
            body_hidden: req.uri().path() == EDIT_PATH,
        });

        // Read before anything is decided: Adblock reads the body of its own
        // requests, and a capture shows the body of a blocked one. A big one is not
        // held; it goes to the server as it comes in.
        let (mut parts, mut body) = req.into_parts();
        let client_upgrade = parts.extensions.remove::<hyper::upgrade::OnUpgrade>();
        let held = read_up_to(&mut body, MAX_HELD_UPLOAD, |bytes| recording.request_body(bytes))
            .await
            .map_err(Into::into)?;
        parts.headers.remove(hyper::header::TRANSFER_ENCODING);
        let whole = match &held {
            Held::Whole(bytes) => {
                parts.headers.remove(hyper::header::CONTENT_LENGTH);
                Some(bytes.clone())
            }
            Held::Start(_) => None,
        };

        // Some requests are Adblock asking itself something — the scripts it put
        // into the page calling home. It answers those; the proxy only sends the
        // answer on, and never upstream.
        if let Some(own) = self.inner.adblock.own_response(&decision, whole.as_deref()) {
            return Ok(answer(own, &recording, Outcome::Adblock, ""));
        }

        if decision.blocked {
            let by = decision.attribution.display();
            self.record_block(facts, &by);
            discard_rest(&held, body, &recording).await?;
            return self.block(decision, &plan.url, &by, &recording);
        }

        if self.inner.blackhole.is_blackholed(&plan.host, plan.port).await {
            // A blackholed host resolves to nowhere, so the whole host is
            // effectively blocked: drop the connection.
            self.record_block(facts, "DNS blackhole");
            discard_rest(&held, body, &recording).await?;
            recording.finish(Outcome::Blocked, "DNS blackhole");
            return Err(Box::new(BlockedDropped));
        }

        // Adblock decides what the request going upstream looks like — a
        // `$removeparam` cleaned URL, and asking for a body it can read. The
        // proxy hands over the request and forwards what comes back.
        self.inner.adblock.filter_request(&decision, &mut parts);
        drop_hop_headers(&mut parts.headers);

        // Copied for the capture before the real token goes in, and the token goes in
        // after Adblock, so neither sees it.
        let shown = recording.when_wanted(|| {
            (plan.url_sent(&parts.uri), capture::headers_sent(&parts, whole.as_ref().map(Bytes::len)))
        });
        let https = plan.scheme == "https";
        match self.inner.credentials.swap(&plan.host, https, &mut parts.headers) {
            Ok(swapped) => {
                if let Some((url, headers)) = shown {
                    recording.sent(parts.method.as_str(), &url, &headers, swapped);
                }
            }
            Err(why) => {
                self.record_block(facts, &why);
                discard_rest(&held, body, &recording).await?;
                let refusal = Response::builder()
                    .status(hyper::StatusCode::FORBIDDEN)
                    .header("content-type", "text/plain")
                    .body(format!("blocked by the proxy: {why}\n").into_bytes())?;
                return Ok(answer(refusal, &recording, Outcome::Blocked, &why));
            }
        }

        state.count(Metric::Requests, &plan.host);

        let fwd = Request::from_parts(parts, to_upload(held, body, &recording));
        let (upstream, ech) =
            match self.inner.client.send(fwd, &plan.host, plan.port, https).await {
                Ok(r) => r,
                Err(e) => return self.unreachable(facts, e, &recording),
            };
        let exchange = state.record_forwarded(
            facts,
            upstream.status().as_u16(),
            ech,
        );
        recording.server_response(upstream.status(), upstream.version(), upstream.headers());
        if upstream.status() == hyper::StatusCode::SWITCHING_PROTOCOLS {
            if let Some(client_upgrade) = client_upgrade {
                return Ok(self.splice_upgraded(
                    upstream,
                    (client_upgrade, client),
                    &plan.url,
                    &decision,
                    exchange,
                    recording,
                ));
            }
        }
        self.filter_response(upstream, &plan.url, &decision, exchange, recording).await
    }

    /// Dropping the connection or answering on it is the proxy's call, and it only
    /// drops when the whole host is blocked and Adblock has no stand-in to serve: a
    /// path-level block gets an answer so the other requests sharing this
    /// connection keep working.
    fn block(
        &self,
        decision: BlockDecision,
        url: &str,
        by: &str,
        recording: &Recording,
    ) -> std::result::Result<Response<ResBody>, BoxError> {
        let stand_in = decision.redirect.is_some();
        if !stand_in && decision.host_wide {
            recording.finish(Outcome::Blocked, by);
            return Err(Box::new(BlockedDropped));
        }
        if stand_in {
            tracing::debug!(%url, "serving redirect resource");
        }
        // What a block looks like is Adblock's; the proxy only sends it.
        let blocked = self.inner.adblock.blocked_response(decision);
        Ok(answer(blocked, recording, Outcome::Blocked, by))
    }

    /// The site could not be reached: say so in the log and in the answer.
    fn unreachable(
        &self,
        facts: RequestFacts<'_>,
        e: BoxError,
        recording: &Recording,
    ) -> std::result::Result<Response<ResBody>, BoxError> {
        let state = &self.inner.state;
        state.count(Metric::Errors, facts.host);
        let cause = format!("upstream {}: {}", facts.host, error_chain(e.as_ref()));
        tracing::warn!(url = %facts.url, error = %cause, "upstream send failed");
        state.record_failed(facts, &cause);
        if is_dns_block(&cause) {
            recording.finish(Outcome::Failed, &cause);
            return Err(e);
        }
        let failure = Response::builder()
            .status(hyper::StatusCode::BAD_GATEWAY)
            .header("content-type", "text/plain; charset=utf-8")
            .body(format!("the proxy could not reach this site: {cause}\n").into_bytes())?;
        Ok(answer(failure, recording, Outcome::Failed, &cause))
    }

    /// The server agreed to switch protocols (a WebSocket): send its `101` on,
    /// then carry bytes both ways until either side closes. The response still
    /// goes past Adblock; only its body is skipped, as a `101` has none.
    fn splice_upgraded(
        &self,
        mut upstream: Response<ResBody>,
        (upgrade, client): (hyper::upgrade::OnUpgrade, Option<Client>),
        url: &str,
        decision: &BlockDecision,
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
            while_listening(client, async {
                if let (Ok(client), Ok(server)) = (upgrade.await, server.await) {
                    let _ =
                        capture::carry(TokioIo::new(client), TokioIo::new(server), recording).await;
                }
            })
            .await;
            exchange.closed(opened.elapsed().as_millis() as u64);
        });
        Response::from_parts(parts, empty_body())
    }

    /// Run the upstream response past Adblock and forward what it hands back.
    /// Adblock also answers whether to hold the body for it and up to what size,
    /// because only Adblock knows whether it needs to read it.
    async fn filter_response(
        &self,
        resp: Response<ResBody>,
        url: &str,
        decision: &BlockDecision,
        exchange: Box<dyn ExchangeHandle>,
        recording: Recording,
    ) -> std::result::Result<Response<ResBody>, BoxError> {
        let adblock = &self.inner.adblock;
        let limit = adblock.reads_body(decision, resp.status().as_u16(), resp.headers());
        let (mut parts, mut body) = resp.into_parts();

        let held = match limit {
            None => None,
            Some(limit) => Some(
                read_up_to(&mut body, limit, |bytes| recording.server_body(bytes))
                    .await
                    .inspect_err(|e| recording.finish(Outcome::Failed, &error_chain(e)))?,
            ),
        };
        let collected = match held {
            Some(Held::Whole(bytes)) => bytes,
            not_whole => {
                // Header-only work — a `$csp` rule — still belongs to Adblock.
                adblock.filter_response(url, decision, &mut parts, None, &Hangup::default());
                recording.client_response(parts.status, &parts.headers, None);
                let rest = capture::CaptureBody { inner: body, recording };
                let body = match not_whole {
                    Some(Held::Start(start)) => Resumed::new(start, rest).boxed(),
                    _ => rest.boxed(),
                };
                return Ok(Response::from_parts(parts, body));
            }
        };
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
        if !edit.scriptlets.is_empty() || !edit.injected.is_empty() {
            let (scriptlets, blur) = (edit.scriptlets.join(", "), edit.injected.join(", "));
            tracing::info!(%url, %scriptlets, %blur, "injected into the page");
            exchange.injected(scriptlets, blur);
        }
        let edited = edit.body.map(Bytes::from);
        recording.client_response(parts.status, &parts.headers, edited.as_ref());
        recording.finish(Outcome::Forwarded, "");
        let out = edited.unwrap_or(collected);
        Ok(Response::from_parts(parts, chunked_body(out)))
    }
}

fn client_http() -> hyper::server::conn::http1::Builder {
    let mut http = hyper::server::conn::http1::Builder::new();
    http.preserve_header_case(true).timer(TokioTimer::new()).header_read_timeout(CLIENT_IDLE);
    http
}

/// Take out what the client said to this proxy and not to the site: its proxy
/// password, and the headers that `Connection` names. A switch to another protocol,
/// like a WebSocket, goes through the proxy to the site, so `Upgrade` stays. The
/// map is built again because removing from one changes the order of the rest, and
/// some sites look at the order.
fn drop_hop_headers(headers: &mut HeaderMap) {
    let for_the_site = |word: &str| {
        ["keep-alive", "close", "upgrade", "host"].iter().any(|w| word.eq_ignore_ascii_case(w))
    };
    let mut gone = vec![
        PROXY_AUTHORIZATION,
        HeaderName::from_static("proxy-connection"),
        HeaderName::from_static("keep-alive"),
    ];
    let sent = headers.get_all(CONNECTION).iter().filter_map(|v| v.to_str().ok());
    let named = sent.flat_map(|v| v.split(',')).map(str::trim).filter(|w| !for_the_site(w));
    gone.extend(named.filter_map(|w| w.parse().ok()));
    if !headers.keys().any(|name| gone.contains(name)) {
        return;
    }
    let mut kept = HeaderMap::with_capacity(headers.len());
    for (name, value) in headers.iter().filter(|(name, _)| !gone.contains(name)) {
        let mut value = value.clone();
        if name == CONNECTION {
            if let Ok(words) = value.to_str() {
                let words: Vec<_> =
                    words.split(',').map(str::trim).filter(|w| for_the_site(w)).collect();
                if words.is_empty() {
                    continue;
                }
                value = words.join(", ").parse().expect("part of a valid value");
            }
        }
        kept.append(name, value);
    }
    *headers = kept;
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

/// Read what is left of a request that goes nowhere, so a capture shows it all.
async fn discard_rest<B>(
    held: &Held,
    mut body: B,
    recording: &Recording,
) -> std::result::Result<(), BoxError>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    if matches!(held, Held::Start(_)) {
        while let Some(frame) = body.frame().await {
            reported(frame.map_err(Into::into)?, |bytes| recording.request_body(bytes));
        }
    }
    Ok(())
}

/// The request body to send: what was held, and whatever is still coming in.
fn to_upload<B>(held: Held, body: B, recording: &Recording) -> Upload
where
    B: hyper::body::Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<BoxError>,
{
    match held {
        Held::Whole(bytes) => Upload::whole(bytes),
        Held::Start(start) => {
            let recording = recording.clone();
            let rest = body
                .map_frame(move |piece| reported(piece, |bytes| recording.request_body(bytes)))
                .map_err(Into::into);
            Upload::Streamed(Resumed::new(start, rest).boxed_unsync())
        }
    }
}

/// Pass a piece of a body on, after telling a capture about it.
fn reported(piece: Frame<Bytes>, report: impl Fn(&Bytes)) -> Frame<Bytes> {
    if let Some(bytes) = piece.data_ref() {
        report(bytes);
    }
    piece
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

pub(super) fn error_chain(e: &(dyn std::error::Error + 'static)) -> String {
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
        // A client that kept its connection open and had nothing more to ask.
        if e.downcast_ref::<hyper::Error>().is_some_and(hyper::Error::is_timeout) {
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
            req: Request<Upload>,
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
            _req: Request<Upload>,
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
        let state = Arc::new(SharedState::new(StaticInfo {
            started: std::time::Instant::now(),
        }));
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
        let resp = proxy.handle_forward(get("http://example.com/", &[]), false).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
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
    async fn a_capture_keeps_what_came_of_an_upload_that_was_cut_off() {
        let upstream = CannedUpstream::new(StatusCode::OK, vec![], b"");
        let (proxy, state) =
            test_proxy(&[], upstream, FixedResolver::to(&["93.184.216.34:80"]));
        let capture = capture_one(&state);
        let pieces = [
            Ok(Frame::data(Bytes::from_static(b"first half"))),
            Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset)),
        ];
        let req = Request::post("http://example.com/upload")
            .body(StreamBody::new(futures_util::stream::iter(pieces)))
            .unwrap();
        assert!(proxy.handle_forward(req, false).await.is_err());

        let got = captured(capture).await;
        assert!(got.text().contains("first half"));
        assert_eq!(got.head("end")["outcome"], "aborted");
    }

    /// 3 MiB in pieces, with its length, as a browser sends a file.
    fn big_upload(url: &str) -> Request<ResBody> {
        let pieces = (0..48).map(|i| Ok(Frame::data(Bytes::from(vec![i; 64 * 1024]))));
        Request::post(url)
            .header("content-length", 3 * 1024 * 1024)
            .body(StreamBody::new(futures_util::stream::iter(pieces)).boxed())
            .unwrap()
    }

    #[tokio::test]
    async fn a_big_upload_is_passed_on_and_captured_whole() {
        // A server that answers with the length it was told and the one it got.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let answer = service_fn(|req: Request<Incoming>| async move {
                    let told = req.headers()["content-length"].to_str().unwrap().to_string();
                    let got = req.into_body().collect().await?.to_bytes();
                    let in_order = (0..48).all(|i| got[i * 64 * 1024] == i as u8);
                    Ok::<_, hyper::Error>(Response::new(format!("{told} {} {in_order}", got.len())))
                });
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), answer),
                );
            }
        });
        let (proxy, state) =
            test_proxy(&[], Arc::new(HttpClient::new()), FixedResolver::to(&["93.184.216.34:80"]));
        let capture = capture_one(&state);
        let url = format!("http://127.0.0.1:{port}/upload");
        let resp = proxy.handle_forward(big_upload(&url), false).await.unwrap();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, "3145728 3145728 true");

        let got = captured(capture).await;
        assert_eq!(got.head("end")["outcome"], "forwarded");
        assert_eq!(got.body("req").len(), 3 * 1024 * 1024, "each piece once");
    }

    #[tokio::test]
    async fn a_capture_shows_all_of_a_big_upload_that_was_blocked() {
        let upstream = CannedUpstream::new(StatusCode::OK, vec![], b"");
        let (proxy, state) = test_proxy(
            &["||ads.example.com^"],
            upstream,
            FixedResolver::to(&["93.184.216.34:80"]),
        );
        let capture = capture_one(&state);
        let sent = proxy.handle_forward(big_upload("http://ads.example.com/up"), false).await;
        assert!(sent.unwrap_err().is::<BlockedDropped>());
        let got = captured(capture).await;
        assert_eq!(got.body("req").len(), 3 * 1024 * 1024);
    }

    #[tokio::test]
    async fn a_page_too_big_to_edit_passes_through_whole() {
        let page = format!("<head></head>{}", "x".repeat(5 * 1024 * 1024));
        let page: &'static [u8] = Box::leak(page.into_boxed_str()).as_bytes();
        let upstream = CannedUpstream::new(StatusCode::OK, vec![("content-type", "text/html")], page);
        let (proxy, state) =
            test_proxy(&["##.ad"], upstream, FixedResolver::to(&["93.184.216.34:80"]));
        let capture = capture_one(&state);
        let req = Request::get("http://example.com/")
            .header("sec-fetch-dest", "document")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = proxy.handle_forward(req, false).await.unwrap();
        assert!(resp.into_body().collect().await.unwrap().to_bytes() == page);
        let got = captured(capture).await;
        assert_eq!(got.head("end")["outcome"], "forwarded");
        assert!(got.body("resp").as_bytes() == page, "each piece once");
    }

    #[tokio::test]
    async fn a_capture_shows_what_a_blocked_request_tried_to_send() {
        let upstream = CannedUpstream::new(StatusCode::OK, vec![], b"");
        let (proxy, state) = test_proxy(
            &["||ads.example.com^"],
            upstream.clone(),
            FixedResolver::to(&["93.184.216.34:80"]),
        );

        let capture = capture_one(&state);
        let req = post(
            "http://ads.example.com/collect",
            &[("content-type", "text/plain")],
            b"tracking-payload=42",
        );
        let err = proxy.handle_forward(req, false).await.unwrap_err();
        assert!(err.is::<BlockedDropped>(), "host block still drops: {err}");
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 0, "blocked requests must not go upstream");

        let got = captured(capture).await;
        assert_eq!(got.head("end")["outcome"], "blocked");
        assert!(got.text().contains("text/plain"));
        assert!(got.text().contains("tracking-payload=42"));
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
            req.extensions_mut().insert(Client { ip: IpAddr::from([10, 0, 0, 7]), conn: None });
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

    /// Send `head` and read the head of the answer.
    async fn ask(client: &mut TcpStream, head: &str) -> String {
        use tokio::io::AsyncWriteExt;
        client.write_all(head.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        while !answer.ends_with(b"\r\n\r\n") {
            answer.push(client.read_u8().await.unwrap());
        }
        String::from_utf8(answer).unwrap()
    }

    #[tokio::test]
    async fn a_tunnel_carries_a_plain_websocket_until_the_proxy_stops() {
        use tokio::io::AsyncWriteExt;

        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = origin.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = origin.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).await.unwrap();
            assert!(buf[..n].starts_with(b"GET /socket "), "{}", String::from_utf8_lossy(&buf[..n]));
            s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n")
                .await
                .unwrap();
            while let Ok(n @ 1..) = s.read(&mut buf).await {
                s.write_all(&buf[..n]).await.unwrap();
            }
        });
        let (proxy, _) = test_proxy(
            &[],
            Arc::new(HttpClient::new()),
            FixedResolver::to(&["93.184.216.34:80"]),
        );
        let listener = Proxy::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let running = tokio::spawn(proxy.accept_loop(listener));

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let site = format!("127.0.0.1:{port}");
        let connect = format!("CONNECT {site} HTTP/1.1\r\nHost: {site}\r\n\r\n");
        assert!(ask(&mut client, &connect).await.starts_with("HTTP/1.1 200"));
        let upgrade = format!(
            "GET /socket HTTP/1.1\r\nHost: {site}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
        );
        assert!(ask(&mut client, &upgrade).await.starts_with("HTTP/1.1 101"));
        let message = *b"\x81\x84\0\0\0\0ping";
        client.write_all(&message).await.unwrap();
        let mut echoed = [0u8; 10];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, message);

        running.abort();
        assert!(matches!(client.read(&mut echoed).await, Ok(0) | Err(_)), "switched off");
    }

    #[tokio::test]
    async fn a_client_waits_while_every_place_is_taken() {
        let upstream = CannedUpstream::new(StatusCode::OK, vec![], b"");
        let (mut proxy, _) = test_proxy(&[], upstream, FixedResolver::to(&["93.184.216.34:80"]));
        Arc::get_mut(&mut proxy.inner).unwrap().places = Arc::new(Semaphore::new(1));
        let listener = Proxy::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        tokio::spawn(proxy.accept_loop(listener));

        let request = "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mut first = TcpStream::connect(proxy_addr).await.unwrap();
        assert!(ask(&mut first, request).await.starts_with("HTTP/1.1 200"));
        let mut second = TcpStream::connect(proxy_addr).await.unwrap();
        let mut answer = Box::pin(ask(&mut second, request));
        assert!(tokio::time::timeout(Duration::from_millis(200), &mut answer).await.is_err());
        drop(first);
        assert!(answer.await.starts_with("HTTP/1.1 200"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_sends_nothing_is_let_go() {
        let (proxy, _) = test_proxy(
            &[],
            Arc::new(FailingUpstream),
            FixedResolver::to(&["93.184.216.34:80"]),
        );
        let (_client, server) = tokio::io::duplex(64);
        let started = tokio::time::Instant::now();
        proxy.mitm(server, "example.com", None).await.unwrap();
        assert_eq!(started.elapsed(), CLIENT_IDLE);

        let (mut client, server) = tokio::io::duplex(64);
        tokio::io::AsyncWriteExt::write_all(&mut client, b"GET / HT").await.unwrap();
        let started = tokio::time::Instant::now();
        proxy.mitm(server, "example.com", None).await.unwrap();
        assert!(started.elapsed() >= CLIENT_IDLE);
    }

    #[test]
    fn only_what_was_said_to_the_proxy_is_taken_out() {
        let after = |sent: &[(&'static str, &'static str)]| {
            let mut headers: HeaderMap =
                sent.iter().map(|(k, v)| (k.parse().unwrap(), v.parse().unwrap())).collect();
            drop_hop_headers(&mut headers);
            let left: Vec<String> =
                headers.iter().map(|(k, v)| format!("{k}: {}", v.to_str().unwrap())).collect();
            left.join("\n")
        };
        assert_eq!(
            after(&[
                ("host", "a.example"),
                ("proxy-connection", "keep-alive"),
                ("proxy-authorization", "Basic eDp5"),
                ("accept", "*/*"),
                ("connection", "keep-alive, x-hop, Host"),
                ("x-hop", "1"),
                ("user-agent", "b"),
                ("cookie", "c=1"),
            ]),
            "host: a.example\naccept: */*\nconnection: keep-alive, Host\nuser-agent: b\ncookie: c=1",
        );
        assert_eq!(
            after(&[("connection", "keep-alive, Upgrade"), ("upgrade", "websocket")]),
            "connection: keep-alive, Upgrade\nupgrade: websocket",
        );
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

        assert_eq!(obs.injected()[0].1, "sptest.js");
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
    async fn non_html_streams_through_untouched() {
        let upstream = CannedUpstream::new(
            StatusCode::OK,
            vec![("content-type", "application/javascript")],
            b"console.log('untouched')",
        );
        let (proxy, _state) = test_proxy(
            &["example.com##.ad-banner"],
            upstream,
            FixedResolver::to(&["93.184.216.34:80"]),
        );

        let req = get("http://example.com/app.js", &[("sec-fetch-dest", "script")]);
        let resp = proxy.handle_forward(req, false).await.unwrap();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"console.log('untouched')");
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
        let resp = proxy.handle_forward(req, false).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        let told = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&told).contains("connect refused (canned)"));
        assert_eq!(state.metrics.errors_total.load(Ordering::Relaxed), 1);
        let recs = obs.records();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].kind, crate::stats::api::RequestKind::Failed);
        assert!(
            recs[0].blocked_by.starts_with("upstream down.example:"),
            "tag: {}",
            recs[0].blocked_by
        );
        let events = obs.events();
        assert!(
            !events.iter().any(|e| e.kind == EventKind::Error),
            "events: {events:?}"
        );
    }
}
