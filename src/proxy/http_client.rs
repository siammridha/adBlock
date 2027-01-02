//! The proxy's upstream HTTP client: per-host connection pooling, HTTP/1.1 or
//! HTTP/2 (whichever ALPN picks), a Chrome-like TLS handshake, optional ECH,
//! and egress-policy-aware dialing.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::body::Incoming;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::net::TcpStream;
use tokio::time::Instant;

use super::body::Upload;
use super::egress::EgressPolicy;
use super::target::bare_host;

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type Sender = hyper::client::conn::http1::SendRequest<Upload>;
type H2Sender = hyper::client::conn::http2::SendRequest<Upload>;
/// A connection, and whether ECH was used to open it.
type H2Conn = (H2Sender, bool);
type PoolKey = (String, u16, bool);

enum Dialed {
    H1(Sender),
    H2(H2Sender),
}

/// A connection that can wait in the pool between requests.
trait Idle {
    fn is_live(&self) -> bool;
}

/// A sender, and whether its handshake used ECH.
impl Idle for (Sender, bool) {
    fn is_live(&self) -> bool {
        !self.0.is_closed()
    }
}

impl Idle for H2Conn {
    fn is_live(&self) -> bool {
        !self.0.is_closed()
    }
}

struct Waiting<C> {
    conn: C,
    since: Instant,
}

impl<C: Idle> Waiting<C> {
    fn new(conn: C) -> Self {
        Self { conn, since: Instant::now() }
    }

    fn usable(&self) -> bool {
        self.conn.is_live() && self.since.elapsed() < IDLE_TIMEOUT
    }
}

struct Pool<C = (Sender, bool)> {
    idle: Mutex<HashMap<PoolKey, Vec<Waiting<C>>>>,
}

const MAX_IDLE_PER_HOST: usize = 8;
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// The longest wait after which a connection is still used for a request that can't
/// be sent twice. Servers close connections left idle for longer than this.
const FRESH: Duration = Duration::from_secs(2);

impl<C: Idle> Pool<C> {
    fn new() -> Self {
        Self { idle: Mutex::new(HashMap::new()) }
    }

    /// The newest connection that still works, unless it waited `max_idle` or longer.
    fn checkout(&self, key: &PoolKey, max_idle: Duration) -> Option<C> {
        let mut idle = self.idle.lock().expect("pool lock");
        let v = idle.get_mut(key)?;
        if v.last()?.since.elapsed() >= max_idle {
            return None;
        }
        std::iter::from_fn(|| v.pop()).find(Waiting::usable).map(|w| w.conn)
    }

    fn park(&self, key: PoolKey, conn: C) {
        let mut idle = self.idle.lock().expect("pool lock");
        idle.retain(|_, v| {
            v.retain(Waiting::usable);
            !v.is_empty()
        });
        let v = idle.entry(key).or_default();
        if v.len() < MAX_IDLE_PER_HOST {
            v.push(Waiting::new(conn));
        }
    }
}

impl Pool {
    fn park_when_ready(self: &Arc<Self>, key: PoolKey, mut sender: Sender, ech: bool) {
        let pool = Arc::clone(self);
        tokio::spawn(async move {
            if sender.ready().await.is_ok() && !sender.is_closed() {
                pool.park(key, (sender, ech));
            }
        });
    }
}

fn replay_or_surface(
    mut e: hyper::client::conn::TrySendError<Request<Upload>>,
    retry: Option<Request<Upload>>,
) -> std::result::Result<Request<Upload>, hyper::Error> {
    if let Some(req) = e.take_message() {
        return Ok(req);
    }
    let err = e.into_error();
    match retry {
        Some(req) if err.is_incomplete_message() => Ok(req),
        _ => Err(err),
    }
}

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone)]
pub struct HttpClient {
    tls: tokio_rustls::TlsConnector,
    // Same config offering only http/1.1, for connections that will be upgraded.
    tls_h1: tokio_rustls::TlsConnector,
    pool: Arc<Pool>,
    // One multiplexed connection per host; every request clones its sender.
    h2: Arc<Mutex<HashMap<PoolKey, Waiting<H2Conn>>>>,
    /// For the connection, and again for the TLS handshake.
    connect_timeout: Option<Duration>,
    egress: Option<Arc<EgressPolicy>>,
    dashboard_port: Option<u16>,
    /// The port the proxy itself listens on, 0 until it does.
    proxy_port: Arc<AtomicU16>,
}

impl Default for HttpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpClient {
    pub fn new() -> Self {
        Self::with_tls_config(default_client_config())
    }

    /// Like [`HttpClient::new`], but also trusts any extra upstream root CAs
    /// stored in `certs_dir` (see [`client_config_with_extra_roots`]).
    pub fn with_extra_roots(certs_dir: &std::path::Path) -> Self {
        Self::with_tls_config(client_config_with_extra_roots(certs_dir))
    }

    pub fn with_tls_config(config: Arc<rustls::ClientConfig>) -> Self {
        let mut h1_only = (*config).clone();
        h1_only.alpn_protocols = alpn(true);
        Self {
            tls: tokio_rustls::TlsConnector::from(config),
            tls_h1: tokio_rustls::TlsConnector::from(Arc::new(h1_only)),
            pool: Arc::new(Pool::new()),
            h2: Arc::default(),
            connect_timeout: Some(DEFAULT_CONNECT_TIMEOUT),
            egress: None,
            dashboard_port: None,
            proxy_port: Arc::default(),
        }
    }

    pub fn with_connect_timeout(mut self, millis: u64) -> Self {
        self.connect_timeout =
            (millis > 0).then(|| Duration::from_millis(millis));
        self
    }

    pub fn with_egress(mut self, egress: Arc<EgressPolicy>) -> Self {
        self.egress = Some(egress);
        self
    }

    /// The port of this program's own dashboard. Requests to it are refused, so
    /// that being able to use the proxy is not being able to control it.
    pub fn with_dashboard_port(mut self, port: Option<u16>) -> Self {
        self.dashboard_port = port;
        self
    }

    /// The proxy now listens on this port. Requests to it are refused: each one
    /// would come back in and be sent out again, without end.
    pub(super) fn set_proxy_port(&self, port: u16) {
        self.proxy_port.store(port, Ordering::Relaxed);
    }

    pub(super) async fn send(
        &self,
        req: Request<Upload>,
        host: &str,
        port: u16,
        tls: bool,
    ) -> std::result::Result<(Response<Incoming>, bool), BoxError> {
        let key: PoolKey = (host.to_string(), port, tls);
        let mut req = to_origin_form(req);

        // The rule-type tester shares the dashboard's port and has to stay
        // reachable, or it could not test this proxy. Anything else there gets a
        // fresh, checked connection: a pooled one may be the tester's.
        let path = req.uri().path();
        let tester = path == "/test" || path.starts_with("/test/");
        let check = self.dashboard_port == Some(port) && !tester;

        // An upgrade uses its connection up, and only HTTP/1.1 can carry one:
        // it gets a fresh connection that is never pooled.
        if check || is_websocket_upgrade(&req) {
            return match self.dial(host, port, tls, true, check).await? {
                (Dialed::H1(mut sender), ech) => Ok((sender.send_request(req).await?, ech)),
                (Dialed::H2(_), _) => Err("server chose h2 though only http/1.1 was offered".into()),
            };
        }

        // A connection used before may have just closed, and a streamed body can't be
        // sent again on another.
        let reuse = matches!(req.body(), Upload::Whole(_));

        if let Some((mut sender, ech)) = reuse.then(|| self.h2_checkout(&key)).flatten() {
            let retry = clone_request(&req);
            match sender.try_send_request(h2_request(req, host, port)).await {
                Ok(resp) => return Ok((resp, ech)),
                Err(e) => req = replay_or_surface(e, retry).map_err(Box::new)?,
            }
        }

        let max_idle = if req.method().is_safe() { IDLE_TIMEOUT } else { FRESH };
        if let Some((mut sender, ech)) = reuse.then(|| self.pool.checkout(&key, max_idle)).flatten() {
            let retry = clone_request(&req);
            match sender.try_send_request(req).await {
                Ok(resp) => {
                    self.pool.park_when_ready(key, sender, ech);
                    return Ok((resp, ech));
                }
                Err(e) => req = replay_or_surface(e, retry).map_err(Box::new)?,
            }
        }

        match self.dial(host, port, tls, false, false).await? {
            (Dialed::H1(mut sender), ech) => {
                let resp = sender.send_request(req).await?;
                self.pool.park_when_ready(key, sender, ech);
                Ok((resp, ech))
            }
            (Dialed::H2(mut sender), ech) => {
                {
                    let mut conns = self.h2.lock().expect("h2 lock");
                    conns.retain(|_, w| w.usable());
                    conns.insert(key, Waiting::new((sender.clone(), ech)));
                }
                let resp = sender.send_request(h2_request(req, host, port)).await?;
                Ok((resp, ech))
            }
        }
    }

    fn h2_checkout(&self, key: &PoolKey) -> Option<H2Conn> {
        let mut conns = self.h2.lock().expect("h2 lock");
        let waiting = conns.get_mut(key).filter(|w| w.usable())?;
        waiting.since = Instant::now();
        Some(waiting.conn.clone())
    }

    async fn dial(
        &self,
        host: &str,
        port: u16,
        tls: bool,
        h1_only: bool,
        check: bool,
    ) -> std::result::Result<(Dialed, bool), BoxError> {
        let host = bare_host(host);
        let tcp = self.connect_tcp(host, port, check).await?;
        if !tls {
            return Ok((Dialed::H1(handshake(TokioIo::new(tcp)).await?), false));
        }

        if let Some(egress) = self.egress.as_ref() {
            if let Some(list) = egress.ech_config_list(host).await {
                match self.in_time("TLS with", host, ech_connect(&list, host, tcp, h1_only)).await {
                    Ok(dialed) => return Ok(dialed),
                    Err(e) => {
                        tracing::debug!(%host, error = %e, "ECH connect failed; retrying without ECH");
                        let tcp = self.connect_tcp(host, port, check).await?;
                        return Ok((self.plain_tls_connect(host, tcp, h1_only).await?, false));
                    }
                }
            }
        }

        Ok((self.plain_tls_connect(host, tcp, h1_only).await?, false))
    }

    pub(crate) async fn connect_tcp(
        &self,
        host: &str,
        port: u16,
        check: bool,
    ) -> std::result::Result<TcpStream, BoxError> {
        let host = bare_host(host);
        let addrs = self.egress_addrs(host, port).await?;
        let tcp = match addrs {
            Some(addrs) => self.connect_first(host, port, &addrs).await?,
            None => self.in_time("connecting to", host, TcpStream::connect((host, port))).await?,
        };
        if is_this_machine(&tcp)? {
            if port == self.proxy_port.load(Ordering::Relaxed) {
                return Err("the proxy can't be used to open itself".into());
            }
            if check && self.dashboard_port == Some(port) {
                return Err("the dashboard can't be opened through the proxy".into());
            }
        }
        tcp.set_nodelay(true)?;
        Ok(tcp)
    }

    async fn egress_addrs(
        &self,
        host: &str,
        port: u16,
    ) -> std::result::Result<Option<Vec<SocketAddr>>, BoxError> {
        let Some(egress) = self.egress.as_ref().filter(|e| e.resolver_only()) else {
            return Ok(None);
        };
        if host.parse::<std::net::IpAddr>().is_ok() {
            return Ok(None);
        }
        let ips = egress.resolve(host).await?;
        Ok(Some(ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect()))
    }

    async fn connect_first(
        &self,
        host: &str,
        port: u16,
        addrs: &[SocketAddr],
    ) -> std::result::Result<TcpStream, BoxError> {
        let mut last: BoxError = format!("no addresses resolved for {host}:{port}").into();
        for addr in addrs {
            match self.in_time("connecting to", host, TcpStream::connect(*addr)).await {
                Ok(tcp) => return Ok(tcp),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    async fn in_time<T, E: Into<BoxError>>(
        &self,
        what: &str,
        host: &str,
        work: impl std::future::Future<Output = std::result::Result<T, E>>,
    ) -> std::result::Result<T, BoxError> {
        let done = match self.connect_timeout {
            Some(d) => tokio::time::timeout(d, work)
                .await
                .map_err(|_| format!("{what} {host} timed out after {d:?}"))?,
            None => work.await,
        };
        done.map_err(Into::into)
    }

    async fn plain_tls_connect(
        &self,
        host: &str,
        tcp: TcpStream,
        h1_only: bool,
    ) -> std::result::Result<Dialed, BoxError> {
        let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|e| format!("bad server name: {e}"))?;
        let connector = if h1_only { &self.tls_h1 } else { &self.tls };
        self.in_time("TLS with", host, async {
            negotiated(connector.connect(server_name, tcp).await?).await
        })
        .await
    }
}

/// Judged by the address reached, not the name asked for: any name can be made
/// to point at this machine.
fn is_this_machine(tcp: &TcpStream) -> std::io::Result<bool> {
    let ip = tcp.peer_addr()?.ip().to_canonical();
    Ok(ip.is_loopback() || ip == tcp.local_addr()?.ip().to_canonical())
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

/// Speak whichever protocol ALPN settled on.
async fn negotiated(
    stream: tokio_rustls::client::TlsStream<TcpStream>,
) -> std::result::Result<Dialed, BoxError> {
    let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
    let io = TokioIo::new(IgnoreTlsCloseNotify(stream));
    Ok(if h2 { Dialed::H2(handshake_h2(io).await?) } else { Dialed::H1(handshake(io).await?) })
}

async fn handshake_h2<S>(io: TokioIo<S>) -> std::result::Result<H2Sender, BoxError>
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

/// HTTP/2 carries the target in `:scheme` and `:authority`, not in a `Host`
/// header, so the origin-form request becomes absolute-form and loses `Host`.
fn h2_request(req: Request<Upload>, host: &str, port: u16) -> Request<Upload> {
    let (mut parts, body) = req.into_parts();
    let authority = parts
        .headers
        .remove(hyper::header::HOST)
        .and_then(|h| h.to_str().ok().map(str::to_owned))
        .unwrap_or_else(|| if port == 443 { host.to_owned() } else { format!("{host}:{port}") });
    let path = parts.uri.path_and_query().map_or("/", |pq| pq.as_str());
    if let Ok(uri) = format!("https://{authority}{path}").parse() {
        parts.uri = uri;
    }
    parts.version = hyper::Version::HTTP_2;
    Request::from_parts(parts, body)
}

async fn handshake<S>(io: TokioIo<S>) -> std::result::Result<Sender, BoxError>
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

/// A copy to send if the connection closes before an answer. `None` when it must
/// not be sent twice: the server may have acted on the first one already, which is
/// only harmless for a method that changes nothing. A streamed body is gone.
fn clone_request(req: &Request<Upload>) -> Option<Request<Upload>> {
    let Upload::Whole(body) = req.body() else { return None };
    if !req.method().is_safe() {
        return None;
    }
    let mut out = Request::new(Upload::Whole(body.clone()));
    *out.method_mut() = req.method().clone();
    *out.uri_mut() = req.uri().clone();
    *out.version_mut() = req.version();
    out.headers_mut().clone_from(req.headers());
    Some(out)
}

fn to_origin_form<B>(req: Request<B>) -> Request<B> {
    let (mut parts, body) = req.into_parts();
    if let Some(pq) = parts.uri.path_and_query().cloned() {
        if let Ok(uri) = hyper::Uri::builder().path_and_query(pq).build() {
            parts.uri = uri;
        }
    }
    Request::from_parts(parts, body)
}

pub fn default_client_config() -> Arc<rustls::ClientConfig> {
    use std::sync::OnceLock;
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| build_client_config(root_store()))
        .clone()
}

/// File under the proxy's certs dir holding extra upstream root CAs to trust,
/// beyond the OS and webpki bundles. It is a PEM bundle (one or more certs); we
/// ship Apple's roots there because Apple runs its own trust program and its
/// private server-auth CAs (which sign hosts like init.ess.apple.com and
/// gdmf.apple.com) are not in the public bundles. Without them those upstreams
/// fail with UnknownIssuer.
const EXTRA_ROOTS_FILE: &str = "upstream-roots.pem";

/// Client config whose upstream trust store is the defaults plus any extra roots
/// found in `certs_dir` (see [`EXTRA_ROOTS_FILE`]). A missing file is not an
/// error — verification just falls back to the default roots.
pub fn client_config_with_extra_roots(certs_dir: &std::path::Path) -> Arc<rustls::ClientConfig> {
    let mut roots = (*root_store()).clone();

    let path = certs_dir.join(EXTRA_ROOTS_FILE);
    match std::fs::read(&path) {
        Ok(pem) => {
            let mut added = 0usize;
            for cert in rustls_pemfile::certs(&mut pem.as_slice()) {
                match cert.map_err(|e| e.to_string()).and_then(|c| {
                    roots.add(c).map_err(|e| e.to_string())
                }) {
                    Ok(()) => added += 1,
                    Err(e) => tracing::warn!(path = %path.display(), error = %e, "adding extra upstream root"),
                }
            }
            tracing::info!(path = %path.display(), extra_added = added, "loaded extra upstream roots");
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            tracing::info!(path = %path.display(), "no extra upstream roots file; using defaults");
        }
        Err(e) => tracing::warn!(path = %path.display(), error = %e, "reading extra upstream roots"),
    }

    build_client_config(Arc::new(roots))
}

fn build_client_config(roots: Arc<rustls::RootCertStore>) -> Arc<rustls::ClientConfig> {
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(roots, chrome_provider())
        .build()
        .expect("root store is non-empty (webpki bundle is compiled in)");
    let mut config = rustls::ClientConfig::builder_with_provider(chrome_provider())
        .with_safe_default_protocol_versions()
        .expect("the provider supports the default protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(IssuerLoggingVerifier { inner: verifier }))
        .with_no_client_auth();
    config.alpn_protocols = alpn(false);
    Arc::new(config)
}

fn alpn(h1_only: bool) -> Vec<Vec<u8>> {
    let all: &[&[u8]] = if h1_only { &[b"http/1.1"] } else { &[b"h2", b"http/1.1"] };
    all.iter().map(|p| p.to_vec()).collect()
}

fn is_websocket_upgrade<B>(req: &Request<B>) -> bool {
    req.headers()
        .get(hyper::header::UPGRADE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"))
}

/// The crypto provider with its suites and key-exchange groups in Chrome's
/// order, so the ClientHello reads like a browser's. rustls has no CBC or
/// RSA-key-exchange suites, GREASE or ALPS, so it is close but not identical.
fn chrome_provider() -> Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::aws_lc_rs::{cipher_suite as cs, kx_group as kx};
    use std::sync::OnceLock;

    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            provider.cipher_suites = vec![
                cs::TLS13_AES_128_GCM_SHA256,
                cs::TLS13_AES_256_GCM_SHA384,
                cs::TLS13_CHACHA20_POLY1305_SHA256,
                cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                cs::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            ];
            provider.kx_groups = vec![kx::X25519MLKEM768, kx::X25519, kx::SECP256R1, kx::SECP384R1];
            Arc::new(provider)
        })
        .clone()
}

fn root_store() -> Arc<rustls::RootCertStore> {
    use std::sync::OnceLock;
    static ROOTS: OnceLock<Arc<rustls::RootCertStore>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            let native = rustls_native_certs::load_native_certs();
            for e in &native.errors {
                tracing::warn!(error = %e, "reading a native root cert");
            }
            let (mut added, mut skipped) = (0usize, 0usize);
            for cert in native.certs {
                match roots.add(cert) {
                    Ok(()) => added += 1,
                    Err(_) => skipped += 1,
                }
            }
            let before = roots.len();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            tracing::info!(
                native_added = added,
                native_skipped = skipped,
                webpki_added = roots.len() - before,
                total = roots.len(),
                "upstream TLS root store built",
            );
            Arc::new(roots)
        })
        .clone()
}

async fn ech_connect(
    list: &[u8],
    host: &str,
    tcp: TcpStream,
    h1_only: bool,
) -> std::result::Result<(Dialed, bool), BoxError> {
    let config = ech_client_config(list, h1_only)?;
    let connector = tokio_rustls::TlsConnector::from(config);
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| format!("bad server name: {e}"))?;
    let stream = connector.connect(server_name, tcp).await?;
    let accepted = matches!(
        stream.get_ref().1.ech_status(),
        rustls::client::EchStatus::Accepted
    );
    Ok((negotiated(stream).await?, accepted))
}

fn ech_client_config(
    list: &[u8],
    h1_only: bool,
) -> std::result::Result<Arc<rustls::ClientConfig>, BoxError> {
    use rustls::client::{EchConfig, EchMode};

    let ech = EchConfig::new(
        rustls::pki_types::EchConfigListBytes::from(list.to_vec()),
        rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
    )
    .map_err(|e| format!("no usable ECH config: {e}"))?;

    let mut config = rustls::ClientConfig::builder_with_provider(chrome_provider())
        .with_ech(EchMode::Enable(ech))
        .map_err(|e| format!("enabling ECH: {e}"))?
        .with_root_certificates((*root_store()).clone())
        .with_no_client_auth();
    config.alpn_protocols = alpn(h1_only);
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct IssuerLoggingVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
}

impl rustls::client::danger::ServerCertVerifier for IssuerLoggingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
            .map_err(|e| {
                let (subject, issuer) = match x509_parser::parse_x509_certificate(end_entity) {
                    Ok((_, cert)) => (cert.subject().to_string(), cert.issuer().to_string()),
                    Err(_) => ("<unparseable>".into(), "<unparseable>".into()),
                };
                tracing::warn!(
                    server = %server_name.to_str(),
                    %subject,
                    %issuer,
                    intermediates = intermediates.len(),
                    error = %e,
                    "upstream certificate rejected",
                );
                if issuer.contains("proxy Root CA") {
                    rustls::Error::General(format!(
                        "proxy loop: connection to {} came back to proxy itself \
                         (cert issued by {issuer}); a system/Docker proxy is routing \
                         our egress back through us",
                        server_name.to_str(),
                    ))
                } else {
                    e
                }
            })
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        use rustls::SignatureScheme as S;
        let supported = self.inner.supported_verify_schemes();
        [
            S::ECDSA_NISTP256_SHA256,
            S::RSA_PSS_SHA256,
            S::RSA_PKCS1_SHA256,
            S::ECDSA_NISTP384_SHA384,
            S::RSA_PSS_SHA384,
            S::RSA_PKCS1_SHA384,
            S::RSA_PSS_SHA512,
            S::RSA_PKCS1_SHA512,
        ]
        .into_iter()
        .filter(|s| supported.contains(s))
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::Method;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct FakeConn {
        id: u32,
        live: bool,
    }

    impl Idle for FakeConn {
        fn is_live(&self) -> bool {
            self.live
        }
    }

    fn key() -> PoolKey {
        ("h.example".into(), 443, true)
    }

    #[test]
    fn checkout_is_newest_first_and_skips_closed_connections() {
        let pool: Pool<FakeConn> = Pool::new();
        for (id, live) in [(1, true), (2, true), (3, false)] {
            pool.park(key(), FakeConn { id, live });
        }
        assert_eq!(pool.checkout(&key(), IDLE_TIMEOUT).unwrap().id, 2);
        assert_eq!(pool.checkout(&key(), IDLE_TIMEOUT).unwrap().id, 1);
        assert!(pool.checkout(&key(), IDLE_TIMEOUT).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn idle_connections_expire_and_take_their_site_with_them() {
        let pool: Pool<FakeConn> = Pool::new();
        pool.park(key(), FakeConn { id: 1, live: true });
        tokio::time::advance(FRESH).await;
        assert!(pool.checkout(&key(), FRESH).is_none(), "too old for a POST");
        assert_eq!(pool.checkout(&key(), IDLE_TIMEOUT).unwrap().id, 1);

        pool.park(key(), FakeConn { id: 2, live: true });
        tokio::time::advance(IDLE_TIMEOUT).await;
        pool.park(("other.example".into(), 443, true), FakeConn { id: 3, live: true });
        assert_eq!(pool.idle.lock().unwrap().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_h2_connection_is_given_up() {
        let (ours, _theirs) = tokio::io::duplex(64 * 1024);
        let sender = handshake_h2(TokioIo::new(ours)).await.unwrap();
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert!(!sender.is_closed());
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert!(sender.is_closed());
    }

    #[tokio::test]
    async fn a_server_that_never_answers_the_tls_handshake_times_out() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let client = HttpClient::new().with_connect_timeout(100);
        let req = Request::new(Upload::whole(Bytes::new()));
        let err = client.send(req, "127.0.0.1", port, true).await.unwrap_err().to_string();
        assert!(err.contains("TLS with 127.0.0.1 timed out"), "err: {err}");
    }

    #[tokio::test]
    async fn ipv6_hosts_connect_without_their_brackets() {
        let Ok(listener) = tokio::net::TcpListener::bind("[::1]:0").await else { return };
        let port = listener.local_addr().unwrap().port();
        HttpClient::new().connect_tcp("[::1]", port, false).await.unwrap();
    }

    #[tokio::test]
    async fn a_post_that_may_have_arrived_is_not_sent_again() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await.unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").await.unwrap();
            assert!(s.read(&mut buf).await.unwrap() > 0, "the POST came in on the same connection");
            drop(s);
            tokio::time::timeout(Duration::from_millis(300), listener.accept()).await.is_ok()
        });
        let client = HttpClient::new();
        let req = |method| {
            let mut req = Request::new(Upload::whole(Bytes::from_static(b"pay")));
            *req.method_mut() = method;
            req
        };
        let (resp, _) = client.send(req(Method::POST), "127.0.0.1", port, false).await.unwrap();
        resp.into_body().collect().await.unwrap();
        while client.pool.idle.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(client.send(req(Method::POST), "127.0.0.1", port, false).await.is_err());
        assert!(!server.await.unwrap(), "no second connection");
    }

    #[test]
    fn park_caps_idle_connections_per_host() {
        let pool: Pool<FakeConn> = Pool::new();
        for i in 0..2 * MAX_IDLE_PER_HOST as u32 {
            pool.park(key(), FakeConn { id: i, live: true });
        }
        let mut count = 0;
        while pool.checkout(&key(), IDLE_TIMEOUT).is_some() {
            count += 1;
        }
        assert_eq!(count, MAX_IDLE_PER_HOST);
    }

    #[tokio::test]
    async fn pooled_send_replays_when_the_server_closed_the_idle_connection() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await.unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nhi").await.unwrap();
            let _ = s.read(&mut buf).await.unwrap();
            drop(s);
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = s.read(&mut buf).await.unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await.unwrap();
        });

        let client = HttpClient::new();
        let req = || {
            Request::builder()
                .method(Method::GET)
                .uri("/x")
                .header(hyper::header::HOST, "127.0.0.1")
                .body(Upload::whole(Bytes::new()))
                .unwrap()
        };
        let (resp, _) = client.send(req(), "127.0.0.1", addr.port(), false).await.unwrap();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"hi");

        for _ in 0..200 {
            if client.pool.idle.lock().unwrap().values().any(|v| !v.is_empty()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            client.pool.idle.lock().unwrap().values().any(|v| !v.is_empty()),
            "first connection was never pooled"
        );

        let (resp, _) = client.send(req(), "127.0.0.1", addr.port(), false).await.unwrap();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"ok", "the request must be replayed on a fresh connection");
    }

    #[test]
    fn the_handshake_offers_chrome_ordered_suites_groups_and_alpn() {
        let provider = chrome_provider();
        assert_eq!(
            provider.cipher_suites[0].suite(),
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
        );
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768,
        );
        assert_eq!(default_client_config().alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    }

    #[tokio::test]
    async fn https_upstream_speaks_h2_on_one_reused_connection() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let key = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut server = rustls::ServerConfig::builder_with_provider(chrome_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![key.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.signing_key.serialize_der().into()),
            )
            .unwrap();
        server.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&accepted);
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                seen.fetch_add(1, Ordering::SeqCst);
                let tls = acceptor.accept(tcp).await.unwrap();
                let svc = hyper::service::service_fn(|req: Request<Incoming>| async move {
                    let authority = req.uri().authority().map(|a| a.to_string()).unwrap_or_default();
                    let host_header = req.headers().contains_key(hyper::header::HOST);
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(
                        format!("{authority} host_header={host_header}"),
                    ))))
                });
                tokio::spawn(
                    hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), svc),
                );
            }
        });

        let mut roots = rustls::RootCertStore::empty();
        roots.add(key.cert.der().clone()).unwrap();
        let mut config = rustls::ClientConfig::builder_with_provider(chrome_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = alpn(false);
        let client = HttpClient::with_tls_config(Arc::new(config));

        for _ in 0..2 {
            let req = Request::builder()
                .method(Method::GET)
                .uri("/x")
                .header(hyper::header::HOST, "localhost")
                .body(Upload::whole(Bytes::new()))
                .unwrap();
            let (resp, _) = client.send(req, "localhost", port, true).await.unwrap();
            assert_eq!(resp.version(), hyper::Version::HTTP_2);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(&body[..], b"localhost host_header=false");
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 1, "the second request must reuse the h2 connection");
    }

    #[tokio::test]
    async fn a_websocket_upgrade_uses_http1_and_hands_back_the_raw_stream() {
        let key = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut server = rustls::ServerConfig::builder_with_provider(chrome_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![key.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.signing_key.serialize_der().into()),
            )
            .unwrap();
        // h2 is preferred: only the client's own ALPN offer keeps it off h2.
        server.alpn_protocols = alpn(false);
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
            let mut buf = [0u8; 4096];
            let _ = tls.read(&mut buf).await.unwrap();
            tls.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();
            let n = tls.read(&mut buf).await.unwrap();
            tls.write_all(&buf[..n]).await.unwrap();
        });

        let mut roots = rustls::RootCertStore::empty();
        roots.add(key.cert.der().clone()).unwrap();
        let mut config = rustls::ClientConfig::builder_with_provider(chrome_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = alpn(false);
        let client = HttpClient::with_tls_config(Arc::new(config));

        let req = Request::builder()
            .method(Method::GET)
            .uri("/socket")
            .header(hyper::header::HOST, "localhost")
            .header(hyper::header::CONNECTION, "Upgrade")
            .header(hyper::header::UPGRADE, "websocket")
            .body(Upload::whole(Bytes::new()))
            .unwrap();
        let (resp, _) = client.send(req, "localhost", port, true).await.unwrap();
        assert_eq!(resp.status(), hyper::StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(resp.version(), hyper::Version::HTTP_11);

        let mut io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
        io.write_all(b"ping").await.unwrap();
        let mut echoed = [0u8; 4];
        io.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping");
    }

    async fn one_shot_server(response: &'static [u8]) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await.unwrap();
            s.write_all(response).await.unwrap();
        });
        addr
    }

    #[tokio::test]
    async fn the_dashboard_is_refused_but_its_tester_is_not() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let answer = hyper::service::service_fn(|_| async {
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::new())))
                });
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), answer),
                );
            }
        });
        let client = HttpClient::new().with_dashboard_port(Some(port));
        for (host, path, allowed) in [
            ("127.0.0.1", "/test/rules.txt", true),
            ("127.0.0.1", "/api/requests", false),
            ("127.0.0.1", "/", false),
            ("127.0.0.1", "/testing", false),
            ("localhost", "/api/requests", false),
            ("0.0.0.0", "/api/requests", false),
            ("127.0.0.1", "/test", true),
        ] {
            let req = Request::builder()
                .uri(path)
                .header(hyper::header::HOST, host)
                .body(Upload::whole(Bytes::new()))
                .unwrap();
            let sent = client.send(req, host, port, false).await;
            assert_eq!(sent.is_ok(), allowed, "{host}{path}");
            if let Ok((resp, _)) = sent {
                // Read to the end, so the connection is free to be reused.
                resp.into_body().collect().await.unwrap();
            }
        }
        assert!(client.connect_tcp("127.0.0.1", port, true).await.is_err(), "a raw tunnel");

        // The proxy's own port is refused whatever is asked for, and only on
        // this machine: the same number elsewhere is another server.
        let client = HttpClient::new();
        client.set_proxy_port(port);
        for host in ["127.0.0.1", "localhost", "0.0.0.0"] {
            for check in [true, false] {
                let why = client.connect_tcp(host, port, check).await.unwrap_err().to_string();
                assert!(why.contains("open itself"), "{host}: {why}");
            }
        }
        client.set_proxy_port(port.wrapping_add(1));
        assert!(client.connect_tcp("127.0.0.1", port, true).await.is_ok());
    }

    #[tokio::test]
    async fn send_roundtrips_over_loopback() {
        let addr = one_shot_server(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nhi").await;
        let client = HttpClient::new();
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("http://{addr}/x"))
            .header(hyper::header::HOST, "127.0.0.1")
            .body(Upload::whole(Bytes::new()))
            .unwrap();
        let (resp, ech) = client.send(req, "127.0.0.1", addr.port(), false).await.unwrap();
        assert_eq!(resp.status(), 200);
        assert!(!ech, "plain HTTP is never ECH");
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"hi");
    }

    #[tokio::test]
    async fn header_names_reach_the_upstream_as_the_client_wrote_them() {
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = upstream.local_addr().unwrap().port();
        let captured = tokio::spawn(async move {
            let (mut s, _) = upstream.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").await.unwrap();
            buf.truncate(n);
            String::from_utf8(buf).unwrap()
        });

        let (mut client_io, server_io) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let service = hyper::service::service_fn(|req: Request<hyper::body::Incoming>| async move {
                let (parts, body) = req.into_parts();
                let body = body.collect().await.map_err(|e| e.to_string())?.to_bytes();
                let req = Request::from_parts(parts, Upload::whole(body));
                let (resp, _) = HttpClient::new()
                    .send(req, "127.0.0.1", port, false)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok::<_, String>(resp)
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .preserve_header_case(true)
                .serve_connection(TokioIo::new(server_io), service)
                .await;
        });
        client_io
            .write_all(
                b"POST /p HTTP/1.1\r\nHost: h\r\nsec-ch-ua: x\r\nUser-Agent: u\r\nContent-Length: 2\r\nX-Mixed-CASE: 1\r\n\r\nhi",
            )
            .await
            .unwrap();

        let raw = captured.await.unwrap();
        let names: Vec<&str> = raw
            .lines()
            .skip(1)
            .take_while(|l| !l.is_empty())
            .map(|l| l.split(':').next().unwrap())
            .collect();
        assert_eq!(names, ["Host", "sec-ch-ua", "User-Agent", "Content-Length", "X-Mixed-CASE"]);
    }
}
