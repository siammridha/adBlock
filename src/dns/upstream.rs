//! Upstream resolvers over UDP, TCP, DoT, or DoH, with per-server health
//! stats and weighted selection.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::stream::{FuturesUnordered, StreamExt};
use http_body_util::{BodyExt, Full};
use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{watch, Mutex, Semaphore};

use super::cache::Key;
pub use super::config::UpstreamMode;

type TlsStream = tokio_rustls::client::TlsStream<TcpStream>;
type Http1Sender = hyper::client::conn::http1::SendRequest<Full<Bytes>>;
type Http2Sender = hyper::client::conn::http2::SendRequest<Full<Bytes>>;

/// How many DoT queries one server is asked at the same time, each on its own
/// connection.
const DOT_CONNECTIONS: usize = 16;
/// How long failover stays on a backup before it tries the first server again.
const RECHECK_FIRST: Duration = Duration::from_secs(60);
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Udp,
    Tcp,
    Tls,
    Https,
}

impl Scheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Tls => "tls",
            Self::Https => "https",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamAddr {
    pub spec: String,
    /// The operator's label for this server, from a trailing `#name` in the
    /// spec. Empty when the spec carries no label.
    pub name: String,
    /// A `!` prefix on the spec parks the server: it stays configured and
    /// listed, but no query is sent to it.
    pub enabled: bool,
    pub scheme: Scheme,
    /// The name this server is reached and verified by — a hostname, or an
    /// address when that is all the operator gave. Used for TLS SNI and the
    /// DoH `Host` header.
    pub host: String,
    /// The address `host` resolved to when it was added, from `?ip=` in the
    /// spec. Queries connect straight to it, so no lookup is needed at query
    /// time. Absent for specs that name a host and were never resolved.
    pub ip: Option<std::net::Ipv4Addr>,
    pub port: u16,
    pub path: String,
}

impl UpstreamAddr {
    pub fn parse(spec: &str) -> Result<Self, String> {
        let spec = spec.trim();
        // A trailing `#name` labels the server; it is not part of the address.
        let (addr, name) = match spec.split_once('#') {
            Some((a, n)) => (a.trim_end(), n.trim().to_string()),
            None => (spec, String::new()),
        };
        // A leading `!` parks the server without removing it.
        let (addr, enabled) = match addr.strip_prefix('!') {
            Some(a) => (a.trim_start(), false),
            None => (addr, true),
        };
        let (scheme, rest) = match addr.split_once("://") {
            Some(("https", r)) => (Scheme::Https, r),
            Some(("tls", r)) => (Scheme::Tls, r),
            Some(("udp", r)) => (Scheme::Udp, r),
            Some(("tcp", r)) => (Scheme::Tcp, r),
            Some((s, _)) => return Err(format!("upstream '{spec}': unknown scheme '{s}'")),
            None => (Scheme::Udp, addr),
        };
        // `?ip=1.2.3.4` pins the address the host resolved to when it was added.
        let (rest, ip) = match rest.split_once('?') {
            Some((r, q)) => (r, parse_pinned_ip(q).map_err(|e| format!("upstream '{spec}': {e}"))?),
            None => (rest, None),
        };
        let (authority, path) = match rest.split_once('/') {
            Some((a, p)) => (a, format!("/{p}")),
            None => (rest, "/dns-query".to_string()),
        };
        let default_port = match scheme {
            Scheme::Https => 443,
            Scheme::Tls => 853,
            Scheme::Udp | Scheme::Tcp => 53,
        };
        let (host, port) = split_host_port(authority, default_port)
            .map_err(|e| format!("upstream '{spec}': {e}"))?;
        if host.is_empty() {
            return Err(format!("upstream '{spec}': empty host"));
        }
        if host.parse::<std::net::Ipv6Addr>().is_ok() {
            return Err(format!(
                "upstream '{spec}': IPv6 upstreams are not supported (IPv4-only resolver)"
            ));
        }
        Ok(Self { spec: spec.to_string(), name, enabled, scheme, host, ip, port, path })
    }

    /// What the query log and status show: the operator's name when set, else
    /// the raw spec.
    pub fn label(&self) -> String {
        if self.name.is_empty() {
            self.spec.clone()
        } else {
            self.name.clone()
        }
    }

    /// The hostname queries are sent to, or empty when the operator gave a bare
    /// address and there is no name involved.
    pub fn hostname(&self) -> &str {
        if self.host.parse::<std::net::Ipv4Addr>().is_ok() {
            ""
        } else {
            &self.host
        }
    }

    /// `ip:port`, the address queries actually connect to. Falls back to the
    /// hostname when no address is pinned (it is looked up at query time).
    pub fn address(&self) -> String {
        match self.ip {
            Some(ip) => format!("{ip}:{}", self.port),
            None => format!("{}:{}", self.host, self.port),
        }
    }

    fn host_header(&self) -> String {
        if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// One query in wire form, with what a reply must match to be its answer.
#[derive(Clone)]
struct Outgoing {
    query: Query,
    id: u16,
    wire: Vec<u8>,
}

impl Outgoing {
    fn new(query: Query) -> Result<Self, String> {
        let mut msg = Message::query();
        msg.metadata.id = random_id();
        msg.metadata.recursion_desired = true;
        msg.add_query(query.clone());
        let mut edns = hickory_proto::op::Edns::new();
        edns.set_max_payload(1232);
        msg.edns = Some(edns);
        let id = msg.metadata.id;
        let wire = msg.to_vec().map_err(|e| format!("encoding query: {e}"))?;
        Ok(Self { query, id, wire })
    }

    fn is_answered_by(&self, reply: &Message) -> bool {
        if reply.metadata.message_type != MessageType::Response || reply.metadata.id != self.id {
            return false;
        }
        match reply.queries.first() {
            Some(q) => {
                q.query_type() == self.query.query_type()
                    && q.query_class() == self.query.query_class()
                    && q.name().eq_ignore_root(self.query.name())
            }
            // Some servers leave the question out of an error reply.
            None => reply.metadata.response_code != ResponseCode::NoError,
        }
    }

    fn check(&self, reply: Message) -> Result<Message, String> {
        if self.is_answered_by(&reply) {
            Ok(reply)
        } else {
            Err("the reply does not match the query".into())
        }
    }
}

/// An HTTPS query for the canary domain.
fn probe_query(domain: &str) -> Option<Outgoing> {
    Name::from_utf8(domain)
        .map_err(|e| e.to_string())
        .and_then(|name| Outgoing::new(Query::query(name, RecordType::HTTPS)))
        .inspect_err(|e| {
            tracing::warn!(%domain, error = %e, "invalid ech_probe_domain; skipping ECH probe");
        })
        .ok()
}

fn parse_pinned_ip(query: &str) -> Result<Option<std::net::Ipv4Addr>, String> {
    match query.split('&').find_map(|kv| kv.trim().strip_prefix("ip=")) {
        None => Ok(None),
        Some(v) => v
            .parse()
            .map(Some)
            .map_err(|_| format!("'{v}' is not an IPv4 address")),
    }
}

fn split_host_port(s: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Some(rest) = s.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| "unclosed '[' in address".to_string())?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| format!("bad port '{p}'"))?,
            None => default_port,
        };
        return Ok((host.to_string(), port));
    }
    if s.parse::<std::net::Ipv6Addr>().is_ok() {
        return Ok((s.to_string(), default_port));
    }
    match s.rsplit_once(':') {
        Some((host, p)) => Ok((
            host.to_string(),
            p.parse().map_err(|_| format!("bad port '{p}'"))?,
        )),
        None => Ok((s.to_string(), default_port)),
    }
}

#[derive(Default)]
struct Stats {
    queries: AtomicU64,
    failures: AtomicU64,
    ewma_rtt_us: AtomicU64,
}

impl Stats {
    fn record(&self, rtt: Duration, failed: bool) {
        self.queries.fetch_add(1, Ordering::Relaxed);
        if failed {
            self.failures.fetch_add(1, Ordering::Relaxed);
        }
        let sample = rtt.as_micros().min(u128::from(u64::MAX)) as u64;
        let old = self.ewma_rtt_us.load(Ordering::Relaxed);
        let new = if old == 0 { sample } else { old - old / 8 + sample / 8 };
        self.ewma_rtt_us.store(new.max(1), Ordering::Relaxed);
    }

    fn reset(&self) {
        self.queries.store(0, Ordering::Relaxed);
        self.failures.store(0, Ordering::Relaxed);
        self.ewma_rtt_us.store(0, Ordering::Relaxed);
    }

    fn weight(&self) -> u64 {
        match self.ewma_rtt_us.load(Ordering::Relaxed) {
            0 => 10_000,
            us => (10_000 / (us / 1000).max(1)).max(1),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EchSupport {
    Unknown,
    Supported,
    Unsupported,
}

impl EchSupport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Supported => "supported",
            Self::Unsupported => "unsupported",
        }
    }

    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Supported,
            2 => Self::Unsupported,
            _ => Self::Unknown,
        }
    }

    fn to_u8(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Supported => 1,
            Self::Unsupported => 2,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct UpstreamStat {
    pub spec: String,
    pub name: String,
    pub host: String,
    pub address: String,
    pub scheme: &'static str,
    pub enabled: bool,
    pub queries: u64,
    pub failures: u64,
    pub avg_rtt_ms: Option<u64>,
    pub ech: EchSupport,
}

/// Connections waiting for their next query. One in use is taken out, so a query
/// that is dropped half way never leaves its reply for the next one to read.
struct Idle<T>(std::sync::Mutex<Vec<T>>);

impl<T> Idle<T> {
    fn new() -> Self {
        Self(std::sync::Mutex::new(Vec::new()))
    }

    fn take(&self) -> Option<T> {
        self.0.lock().expect("idle connections lock").pop()
    }

    fn put(&self, conn: T) {
        self.0.lock().expect("idle connections lock").push(conn);
    }

    fn clear(&self) {
        self.0.lock().expect("idle connections lock").clear();
    }
}

enum HttpSender {
    Http1(Http1Sender),
    Http2(Http2Sender),
}

impl HttpSender {
    async fn send(
        &mut self,
        addr: &UpstreamAddr,
        wire: &[u8],
    ) -> Result<hyper::Response<hyper::body::Incoming>, String> {
        let req = hyper::Request::builder()
            .method(hyper::Method::POST)
            .header(hyper::header::CONTENT_TYPE, "application/dns-message")
            .header(hyper::header::ACCEPT, "application/dns-message");
        let body = Full::new(Bytes::copy_from_slice(wire));
        let sent = match self {
            Self::Http1(sender) => {
                let req = req
                    .uri(&addr.path)
                    .header(hyper::header::HOST, addr.host_header())
                    .body(body)
                    .map_err(|e| e.to_string())?;
                sender.ready().await.map_err(|e| format!("doh request: {e}"))?;
                sender.send_request(req).await
            }
            Self::Http2(sender) => {
                let req = req
                    .uri(format!("https://{}{}", addr.host_header(), addr.path))
                    .body(body)
                    .map_err(|e| e.to_string())?;
                sender.ready().await.map_err(|e| format!("doh request: {e}"))?;
                sender.send_request(req).await
            }
        };
        sent.map_err(|e| format!("doh request: {e}"))
    }
}

struct Upstream {
    addr: UpstreamAddr,
    stats: Stats,
    ech: AtomicU8,
    resolved: std::sync::Mutex<Option<(IpAddr, Instant)>>,
    dot: Idle<TlsStream>,
    dot_slots: Semaphore,
    http1: Idle<Http1Sender>,
    /// One connection carries every query at once. Held while connecting, so a
    /// burst of queries opens one connection and not one each.
    http2: Mutex<Option<Http2Sender>>,
}

impl Upstream {
    fn ech(&self) -> EchSupport {
        EchSupport::from_u8(self.ech.load(Ordering::Relaxed))
    }

    fn set_ech(&self, support: EchSupport) {
        self.ech.store(support.to_u8(), Ordering::Relaxed);
    }

    /// A server that stops answering may have lost its connections without
    /// closing them. Queries still running on them are not disturbed.
    fn forget_connections(&self) {
        self.dot.clear();
        self.http1.clear();
        // Locked means another query is connecting right now: that one is new.
        if let Ok(mut http2) = self.http2.try_lock() {
            *http2 = None;
        }
    }
}

/// The reply and the label of the server that sent it.
pub type Answer = (Arc<Message>, String);
/// The outcome of a lookup in progress, `None` until it is known.
type Pending = watch::Receiver<Option<Result<Answer, String>>>;

struct Failed {
    why: String,
    /// Set when the server did answer, but with an error.
    answer: Option<Answer>,
}

/// What to report when every server failed: a server's own error reply when
/// there is one, since it says more than a timeout.
fn all_failed(failures: Vec<Failed>) -> Result<Answer, String> {
    let mut why = String::new();
    for failed in failures {
        if let Some(answer) = failed.answer {
            return Ok(answer);
        }
        why = failed.why;
    }
    Err(why)
}

struct Preferred {
    index: usize,
    checked: Instant,
}

pub struct Resolver {
    upstreams: Vec<Arc<Upstream>>,
    mode: UpstreamMode,
    bootstrap: Vec<SocketAddr>,
    timeout: Duration,
    tls: tokio_rustls::TlsConnector,
    doh_tls: tokio_rustls::TlsConnector,
    preferred: std::sync::Mutex<Preferred>,
    /// Lookups in progress, so the same question is only asked once at a time.
    running: std::sync::Mutex<HashMap<Key, Pending>>,
}

impl Resolver {
    pub fn new(
        upstreams: &[String],
        mode: UpstreamMode,
        bootstrap: &[String],
        timeout_ms: u64,
    ) -> Result<Self, String> {
        let upstreams = upstreams
            .iter()
            .map(|s| Ok(Arc::new(Upstream {
                addr: UpstreamAddr::parse(s)?,
                stats: Stats::default(),
                ech: AtomicU8::new(0),
                resolved: std::sync::Mutex::new(None),
                dot: Idle::new(),
                dot_slots: Semaphore::new(DOT_CONNECTIONS),
                http1: Idle::new(),
                http2: Mutex::new(None),
            })))
            .collect::<Result<Vec<_>, String>>()?;
        let bootstrap = bootstrap
            .iter()
            .map(|s| {
                let (host, port) = split_host_port(s.trim(), 53)?;
                let ip: std::net::Ipv4Addr = host
                    .parse()
                    .map_err(|_| format!("bootstrap '{s}' must be an IPv4 address"))?;
                Ok(SocketAddr::new(IpAddr::V4(ip), port))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let tls = super::tls::client_config();
        let mut doh_tls = (*tls).clone();
        doh_tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Self {
            upstreams,
            mode,
            bootstrap,
            timeout: Duration::from_millis(timeout_ms.max(100)),
            tls: tls.into(),
            doh_tls: Arc::new(doh_tls).into(),
            preferred: std::sync::Mutex::new(Preferred { index: 0, checked: Instant::now() }),
            running: std::sync::Mutex::new(HashMap::new()),
        })
    }

    pub fn upstream_stats(&self) -> Vec<UpstreamStat> {
        self.upstreams
            .iter()
            .map(|u| UpstreamStat {
                spec: u.addr.spec.clone(),
                name: u.addr.label(),
                host: u.addr.hostname().to_string(),
                address: u.addr.address(),
                scheme: u.addr.scheme.as_str(),
                enabled: u.addr.enabled,
                queries: u.stats.queries.load(Ordering::Relaxed),
                failures: u.stats.failures.load(Ordering::Relaxed),
                avg_rtt_ms: match u.stats.ewma_rtt_us.load(Ordering::Relaxed) {
                    0 => None,
                    us => Some(us / 1000),
                },
                ech: u.ech(),
            })
            .collect()
    }

    pub fn reset_stats(&self) {
        for u in &self.upstreams {
            u.stats.reset();
        }
    }

    /// Indices of the upstreams that may be queried. A parked (`!`-prefixed)
    /// server keeps its slot and its stats but is never selected.
    fn active(&self) -> Vec<usize> {
        (0..self.upstreams.len())
            .filter(|&i| self.upstreams[i].addr.enabled)
            .collect()
    }

    /// Resolve a hostname to an IPv4 address using the bootstrap servers. An
    /// address is returned as-is.
    pub async fn resolve_host(&self, host: &str) -> Result<IpAddr, String> {
        match host.parse::<IpAddr>() {
            Ok(ip) => Ok(ip),
            Err(_) => self.bootstrap_lookup(host).await.map(|(ip, _)| ip),
        }
    }

    /// Copy learned ECH results from the resolver this one replaces. A settings
    /// change rebuilds the resolver; without this, every server would read as
    /// "not probed" until the next probe even though nothing about it changed.
    pub fn inherit_ech(&self, old: &Resolver) {
        for up in &self.upstreams {
            let same = old.upstreams.iter().find(|o| {
                (o.addr.scheme, &o.addr.host, o.addr.port) == (up.addr.scheme, &up.addr.host, up.addr.port)
            });
            if let Some(prev) = same {
                up.ech.store(prev.ech.load(Ordering::Relaxed), Ordering::Relaxed);
            }
        }
    }

    /// Probe every enabled upstream for ECH support. Returns how many answered.
    pub async fn probe_ech(&self, domain: &str) -> usize {
        let Some(out) = probe_query(domain) else { return 0 };
        let probes: FuturesUnordered<_> = self
            .active()
            .into_iter()
            .map(|i| self.probe_one(&self.upstreams[i], &out))
            .collect();
        probes.filter(|answered| std::future::ready(*answered)).count().await
    }

    async fn probe_one(&self, up: &Upstream, out: &Outgoing) -> bool {
        let Ok(resp) = self.query_in_time(up, out).await else { return false };
        let support = if answer_has_ech(&resp) {
            EchSupport::Supported
        } else {
            EchSupport::Unsupported
        };
        up.set_ech(support);
        tracing::debug!(upstream = %up.addr.spec, ech = support.as_str(), "ECH probe");
        true
    }

    /// Look a name up. Callers asking the same question at the same time share one
    /// lookup, which runs on even if the first of them stops waiting.
    pub async fn resolve(self: &Arc<Self>, query: &Query) -> Result<Answer, String> {
        let mut result = {
            let mut running = self.running.lock().expect("running lookups lock");
            let key = Key::of(query);
            match running.get(&key) {
                Some(result) => result.clone(),
                None => {
                    let (done, result) = watch::channel(None);
                    running.insert(key.clone(), result.clone());
                    let (resolver, query) = (self.clone(), query.clone());
                    tokio::spawn(async move {
                        let outcome = resolver.ask_upstreams(query).await;
                        resolver.running.lock().expect("running lookups lock").remove(&key);
                        let _ = done.send(Some(outcome));
                    });
                    result
                }
            }
        };
        let outcome = result.wait_for(Option::is_some).await.map_err(|_| "the lookup stopped")?;
        outcome.clone().expect("waited until it is set")
    }

    async fn ask_upstreams(self: &Arc<Self>, query: Query) -> Result<Answer, String> {
        let active = self.active();
        if active.is_empty() {
            return Err(if self.upstreams.is_empty() {
                "no DNS upstreams configured".into()
            } else {
                "every DNS upstream is disabled".to_string()
            });
        }
        let out = Outgoing::new(query)?;
        match self.mode {
            UpstreamMode::Parallel if active.len() > 1 => self.resolve_parallel(&active, &out).await,
            UpstreamMode::LoadBalance if active.len() > 1 => {
                self.resolve_sequential(self.load_balanced_order(active), &out).await
            }
            _ => self.resolve_sequential(self.failover_order(active, &out), &out).await,
        }
    }

    /// The server that last worked goes first. Once a minute the query is also
    /// sent to the first server in the background, to return to it when it is back.
    fn failover_order(self: &Arc<Self>, active: Vec<usize>, out: &Outgoing) -> Vec<usize> {
        let mut preferred = self.preferred.lock().expect("preferred lock");
        let start = active.iter().position(|&i| i == preferred.index).unwrap_or(0);
        if start != 0 && preferred.checked.elapsed() >= RECHECK_FIRST {
            preferred.checked = Instant::now();
            let (resolver, first, out) = (self.clone(), active[0], out.clone());
            tokio::spawn(async move {
                if resolver.ask(first, &out).await.is_ok() {
                    resolver.preferred.lock().expect("preferred lock").index = first;
                }
            });
        }
        (0..active.len()).map(|k| active[(start + k) % active.len()]).collect()
    }

    fn load_balanced_order(&self, active: Vec<usize>) -> Vec<usize> {
        let weights: Vec<u64> =
            active.iter().map(|&i| self.upstreams[i].stats.weight()).collect();
        let picked = active[pick_weighted(&weights, random_u64())];
        let mut order = active;
        order.sort_by_key(|&i| self.upstreams[i].stats.ewma_rtt_us.load(Ordering::Relaxed));
        order.retain(|&i| i != picked);
        order.insert(0, picked);
        order
    }

    async fn resolve_sequential(
        &self,
        order: Vec<usize>,
        out: &Outgoing,
    ) -> Result<Answer, String> {
        let mut failures = Vec::new();
        for idx in order {
            match self.ask(idx, out).await {
                Ok(answer) => {
                    if !failures.is_empty() {
                        *self.preferred.lock().expect("preferred lock") =
                            Preferred { index: idx, checked: Instant::now() };
                    }
                    return Ok(answer);
                }
                Err(failed) => failures.push(failed),
            }
        }
        all_failed(failures)
    }

    async fn resolve_parallel(&self, active: &[usize], out: &Outgoing) -> Result<Answer, String> {
        let mut in_flight: FuturesUnordered<_> =
            active.iter().map(|&idx| self.ask(idx, out)).collect();
        let mut failures = Vec::new();
        while let Some(outcome) = in_flight.next().await {
            match outcome {
                Ok(answer) => return Ok(answer),
                Err(failed) => failures.push(failed),
            }
        }
        all_failed(failures)
    }

    /// Ask one server and record how it did. A server that refuses, or that fails
    /// to look the name up, has failed: another one may know the answer.
    async fn ask(&self, idx: usize, out: &Outgoing) -> Result<Answer, Failed> {
        let up = &self.upstreams[idx];
        let started = Instant::now();
        let failed = match self.query_in_time(up, out).await {
            Ok(resp) => {
                let code = resp.metadata.response_code;
                let answer = (Arc::new(resp), up.addr.label());
                if !matches!(code, ResponseCode::ServFail | ResponseCode::Refused) {
                    up.stats.record(started.elapsed(), false);
                    return Ok(answer);
                }
                Failed { why: format!("{}: answered {code}", up.addr.spec), answer: Some(answer) }
            }
            Err(e) => Failed { why: format!("{}: {e}", up.addr.spec), answer: None },
        };
        up.stats.record(self.timeout * 2, true);
        tracing::debug!(upstream = %up.addr.spec, error = %failed.why, "dns upstream failed");
        Err(failed)
    }

    async fn query_in_time(&self, up: &Upstream, out: &Outgoing) -> Result<Message, String> {
        match tokio::time::timeout(self.timeout, self.query_one(up, out)).await {
            Ok(outcome) => outcome,
            Err(_) => {
                up.forget_connections();
                Err("timed out".into())
            }
        }
    }

    async fn query_one(&self, up: &Upstream, out: &Outgoing) -> Result<Message, String> {
        match up.addr.scheme {
            Scheme::Udp => {
                let resp = exchange_udp(self.target_addr(up).await?, out).await?;
                if resp.metadata.truncation {
                    return self.query_tcp(up, out).await;
                }
                Ok(resp)
            }
            Scheme::Tcp => self.query_tcp(up, out).await,
            Scheme::Tls => self.query_dot(up, out).await,
            Scheme::Https => self.query_doh(up, out).await,
        }
    }

    async fn query_tcp(&self, up: &Upstream, out: &Outgoing) -> Result<Message, String> {
        let target = self.target_addr(up).await?;
        let mut stream = TcpStream::connect(target).await.map_err(|e| e.to_string())?;
        exchange_framed(&mut stream, out).await
    }

    async fn query_dot(&self, up: &Upstream, out: &Outgoing) -> Result<Message, String> {
        let _slot = up.dot_slots.acquire().await.map_err(|e| e.to_string())?;
        if let Some(mut stream) = up.dot.take() {
            if let Ok(resp) = exchange_framed(&mut stream, out).await {
                up.dot.put(stream);
                return Ok(resp);
            }
            // The server closed it while idle, so the others are likely closed too.
            up.dot.clear();
        }
        let mut stream = self.dial_tls(up, &self.tls).await?;
        let resp = exchange_framed(&mut stream, out).await?;
        up.dot.put(stream);
        Ok(resp)
    }

    async fn query_doh(&self, up: &Upstream, out: &Outgoing) -> Result<Message, String> {
        let (mut sender, reused) = self.doh_sender(up).await?;
        let resp = match sender.send(&up.addr, &out.wire).await {
            Err(_) if reused => {
                up.forget_connections();
                sender = self.doh_sender(up).await?.0;
                sender.send(&up.addr, &out.wire).await?
            }
            sent => sent?,
        };
        if resp.status() != hyper::StatusCode::OK {
            return Err(format!("doh HTTP {}", resp.status()));
        }
        let body = http_body_util::Limited::new(resp.into_body(), 65_536)
            .collect()
            .await
            .map_err(|e| format!("doh body: {e}"))?
            .to_bytes();
        if let HttpSender::Http1(sender) = sender {
            up.http1.put(sender);
        }
        let resp = Message::from_vec(&body).map_err(|e| format!("parsing response: {e}"))?;
        out.check(resp)
    }

    /// A connection to send one query on, and whether it was already open. The
    /// server picks HTTP/2 or HTTP/1.1 when connecting.
    async fn doh_sender(&self, up: &Upstream) -> Result<(HttpSender, bool), String> {
        if let Some(sender) = up.http1.take() {
            return Ok((HttpSender::Http1(sender), true));
        }
        let mut http2 = up.http2.lock().await;
        // One may have come back while this query waited its turn to connect.
        if let Some(sender) = up.http1.take() {
            return Ok((HttpSender::Http1(sender), true));
        }
        if let Some(sender) = http2.as_ref().filter(|s| !s.is_closed()) {
            return Ok((HttpSender::Http2(sender.clone()), true));
        }
        let stream = self.dial_tls(up, &self.doh_tls).await?;
        let is_http2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
        let io = TokioIo::new(stream);
        if is_http2 {
            let (sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                    .await
                    .map_err(|e| format!("doh handshake: {e}"))?;
            tokio::spawn(log_end(conn));
            *http2 = Some(sender.clone());
            Ok((HttpSender::Http2(sender), false))
        } else {
            let (sender, conn) = hyper::client::conn::http1::handshake(io)
                .await
                .map_err(|e| format!("doh handshake: {e}"))?;
            tokio::spawn(log_end(conn));
            Ok((HttpSender::Http1(sender), false))
        }
    }

    async fn dial_tls(
        &self,
        up: &Upstream,
        tls: &tokio_rustls::TlsConnector,
    ) -> Result<TlsStream, String> {
        let target = self.target_addr(up).await?;
        let tcp = TcpStream::connect(target)
            .await
            .map_err(|e| format!("connecting {target}: {e}"))?;
        tcp.set_nodelay(true).ok();
        let sni = rustls::pki_types::ServerName::try_from(up.addr.host.clone())
            .map_err(|e| format!("bad server name '{}': {e}", up.addr.host))?;
        tls.connect(sni, tcp)
            .await
            .map_err(|e| format!("tls to {}: {e}", up.addr.host))
    }

    async fn target_addr(&self, up: &Upstream) -> Result<SocketAddr, String> {
        // A pinned address wins: it was resolved when the server was added, so
        // no lookup (and no bootstrap server) is needed to use it.
        if let Some(ip) = up.addr.ip {
            return Ok(SocketAddr::new(IpAddr::V4(ip), up.addr.port));
        }
        if let Ok(ip) = up.addr.host.parse::<IpAddr>() {
            return Ok(SocketAddr::new(ip, up.addr.port));
        }
        if let Some((ip, expires)) = *up.resolved.lock().expect("resolved lock") {
            if expires > Instant::now() {
                return Ok(SocketAddr::new(ip, up.addr.port));
            }
        }
        let (ip, ttl) = self.bootstrap_lookup(&up.addr.host).await?;
        let expires = Instant::now() + Duration::from_secs(u64::from(ttl.clamp(60, 3600)));
        *up.resolved.lock().expect("resolved lock") = Some((ip, expires));
        Ok(SocketAddr::new(ip, up.addr.port))
    }

    async fn bootstrap_lookup(&self, host: &str) -> Result<(IpAddr, u32), String> {
        if self.bootstrap.is_empty() {
            return Err(format!(
                "upstream host '{host}' needs dns.bootstrap servers to resolve"
            ));
        }
        let name = Name::from_utf8(host).map_err(|e| format!("bad host '{host}': {e}"))?;
        let out = Outgoing::new(Query::query(name, RecordType::A))?;
        for &server in &self.bootstrap {
            let Ok(Ok(resp)) =
                tokio::time::timeout(BOOTSTRAP_TIMEOUT, exchange_udp(server, &out)).await
            else {
                continue;
            };
            for r in &resp.answers {
                if let RData::A(a) = &r.data {
                    if !a.0.is_unspecified() {
                        return Ok((IpAddr::V4(a.0), r.ttl));
                    }
                }
            }
        }
        Err(format!("bootstrap could not resolve '{host}'"))
    }
}

pub(super) fn answer_has_ech(resp: &Message) -> bool {
    resp.answers
        .iter()
        .chain(resp.additionals.iter())
        .any(super::response::record_has_ech)
}

async fn log_end(conn: impl std::future::Future<Output = hyper::Result<()>>) {
    if let Err(e) = conn.await {
        tracing::debug!(error = %e, "doh conn ended");
    }
}

/// Send over UDP and read until the answer comes. Anything else that arrives on
/// the socket, such as a forged or late reply, is ignored.
async fn exchange_udp(server: SocketAddr, out: &Outgoing) -> Result<Message, String> {
    let sock = UdpSocket::bind(("0.0.0.0", 0)).await.map_err(|e| e.to_string())?;
    sock.connect(server).await.map_err(|e| e.to_string())?;
    sock.send(&out.wire).await.map_err(|e| e.to_string())?;
    let mut buf = [0u8; 4096];
    loop {
        let n = sock.recv(&mut buf).await.map_err(|e| e.to_string())?;
        if let Ok(reply) = Message::from_vec(&buf[..n]) {
            if out.is_answered_by(&reply) {
                return Ok(reply);
            }
        }
    }
}

async fn exchange_framed<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    out: &Outgoing,
) -> Result<Message, String> {
    write_framed(stream, &out.wire).await?;
    out.check(read_framed(stream).await?)
}

async fn write_framed<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    wire: &[u8],
) -> Result<(), String> {
    let len = u16::try_from(wire.len()).map_err(|_| "query too large".to_string())?;
    let mut framed = Vec::with_capacity(2 + wire.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(wire);
    stream.write_all(&framed).await.map_err(|e| e.to_string())
}

async fn read_framed<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Result<Message, String> {
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).await.map_err(|e| e.to_string())?;
    let len = usize::from(u16::from_be_bytes(len));
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
    Message::from_vec(&buf).map_err(|e| format!("parsing response: {e}"))
}

fn pick_weighted(weights: &[u64], r: u64) -> usize {
    let total: u64 = weights.iter().sum();
    if total == 0 {
        return 0;
    }
    let mut point = r % total;
    for (i, w) in weights.iter().enumerate() {
        if point < *w {
            return i;
        }
        point -= w;
    }
    weights.len() - 1
}

fn random_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.subsec_nanos() as u64));
    h.finish()
}

fn random_id() -> u16 {
    random_u64() as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_upstream_shapes() {
        let u = UpstreamAddr::parse("https://dns.cloudflare.com/dns-query").unwrap();
        assert_eq!(
            (u.scheme, u.host.as_str(), u.port, u.path.as_str()),
            (Scheme::Https, "dns.cloudflare.com", 443, "/dns-query")
        );
        let u = UpstreamAddr::parse("https://dns.example:8443/my/path").unwrap();
        assert_eq!((u.port, u.path.as_str()), (8443, "/my/path"));
        let u = UpstreamAddr::parse("tls://1.1.1.1").unwrap();
        assert_eq!((u.scheme, u.host.as_str(), u.port), (Scheme::Tls, "1.1.1.1", 853));
        let u = UpstreamAddr::parse("9.9.9.9").unwrap();
        assert_eq!((u.scheme, u.port), (Scheme::Udp, 53));
        let u = UpstreamAddr::parse("udp://9.9.9.9:5300").unwrap();
        assert_eq!((u.scheme, u.port), (Scheme::Udp, 5300));
        // The shape the UI saves: port, pinned ip and label all at once.
        let u = UpstreamAddr::parse("tls://dns.nextdns.io:853?ip=45.90.30.0#NextDNS").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.ip, u.name.as_str()),
            ("dns.nextdns.io", 853, Some("45.90.30.0".parse().unwrap()), "NextDNS")
        );
    }

    #[test]
    fn a_spec_carries_its_name_pinned_address_and_on_off_state() {
        let u = UpstreamAddr::parse(
            "https://dns.example:443/dns-query?ip=1.1.1.1#Cloudflare",
        )
        .unwrap();
        assert_eq!((u.name.as_str(), u.enabled), ("Cloudflare", true));
        // The hostname is what TLS verifies; the pinned address is what we dial.
        assert_eq!((u.host.as_str(), u.hostname()), ("dns.example", "dns.example"));
        assert_eq!(u.path, "/dns-query");
        assert_eq!(u.address(), "1.1.1.1:443");
        assert_eq!(u.label(), "Cloudflare");

        let u = UpstreamAddr::parse("!tls://9.9.9.9#Quad 9").unwrap();
        assert_eq!((u.name.as_str(), u.enabled, u.port), ("Quad 9", false, 853));
        assert_eq!(u.scheme.as_str(), "tls");
        // A bare address is its own target, and reads as "no hostname".
        assert_eq!((u.ip, u.hostname(), u.address().as_str()), (None, "", "9.9.9.9:853"));

        // An unnamed spec falls back to itself as the label.
        let u = UpstreamAddr::parse("udp://8.8.8.8").unwrap();
        assert_eq!((u.name.as_str(), u.label().as_str()), ("", "udp://8.8.8.8"));

        let err = UpstreamAddr::parse("tls://dns.example?ip=nope").unwrap_err();
        assert!(err.contains("not an IPv4 address"), "err: {err}");
    }

    #[tokio::test]
    async fn disabled_upstreams_are_never_queried() {
        let up = udp_upstream(std::net::Ipv4Addr::new(4, 4, 4, 4), Duration::ZERO).await;
        for mode in [UpstreamMode::Failover, UpstreamMode::LoadBalance, UpstreamMode::Parallel] {
            let resolver = Arc::new(Resolver::new(
                &[format!("!udp://{up}#parked"), "udp://127.0.0.1:1#live".into()],
                mode,
                &[],
                300,
            )
            .unwrap());
            // The only reachable server is parked, so the query fails on the live
            // (dead) one instead of quietly using it.
            let err = resolver.resolve(&a_query("example.com.")).await.unwrap_err();
            assert!(err.starts_with("udp://127.0.0.1:1#live"), "{mode:?}: {err}");
            let parked = resolver.upstream_stats().into_iter().find(|s| !s.enabled).unwrap();
            assert_eq!((parked.queries, parked.name.as_str()), (0, "parked"));
        }

        let all_off = Arc::new(Resolver::new(&[format!("!udp://{up}")], UpstreamMode::Failover, &[], 300).unwrap());
        let err = all_off.resolve(&a_query("example.com.")).await.unwrap_err();
        assert!(err.contains("every DNS upstream is disabled"), "err: {err}");
    }

    #[tokio::test]
    async fn resolve_host_passes_addresses_through_and_needs_bootstrap_for_names() {
        let resolver = Arc::new(Resolver::new(&[], UpstreamMode::Failover, &[], 300).unwrap());
        assert_eq!(resolver.resolve_host("1.2.3.4").await.unwrap().to_string(), "1.2.3.4");
        assert!(resolver.resolve_host("dns.example").await.is_err());
    }

    #[test]
    fn doh_host_header_keeps_odd_ports() {
        assert_eq!(
            UpstreamAddr::parse("https://dns.google/dns-query").unwrap().host_header(),
            "dns.google"
        );
        assert_eq!(UpstreamAddr::parse("https://10.0.0.1:8443/p").unwrap().host_header(), "10.0.0.1:8443");
    }

    #[test]
    fn rejects_bad_specs_and_ipv6() {
        assert!(UpstreamAddr::parse("quic://1.1.1.1").is_err());
        assert!(UpstreamAddr::parse("tls://1.1.1.1:notaport").is_err());
        assert!(UpstreamAddr::parse("https://").is_err());
        let err = UpstreamAddr::parse("tls://2620:fe::fe").unwrap_err();
        assert!(err.contains("IPv6"), "err: {err}");
        assert!(UpstreamAddr::parse("tcp://[2620:fe::fe]:53").is_err());
        assert!(UpstreamAddr::parse("https://[2606:4700::1111]/dns-query").is_err());
    }

    #[test]
    fn resolver_allows_empty_upstreams_and_rejects_non_ipv4_bootstrap() {
        // Empty upstreams is allowed at construction; resolve() returns an error
        // (rather than panicking) when there is nothing to forward to.
        assert!(Resolver::new(&[], UpstreamMode::Failover, &[], 5000).is_ok());
        for bad in ["dns.example.com", "::1", "[2620:fe::fe]:53"] {
            let err = Resolver::new(
                &["tls://1.1.1.1".into()],
                UpstreamMode::Failover,
                &[bad.into()],
                5000,
            )
            .err()
            .expect("non-IPv4 bootstrap must be rejected");
            assert!(err.contains("must be an IPv4 address"), "{bad}: {err}");
        }
    }

    #[test]
    fn weighted_pick_respects_weights_and_edges() {
        let w = [10, 1, 100];
        assert_eq!(pick_weighted(&w, 0), 0);
        assert_eq!(pick_weighted(&w, 9), 0);
        assert_eq!(pick_weighted(&w, 10), 1);
        assert_eq!(pick_weighted(&w, 11), 2);
        assert_eq!(pick_weighted(&w, 110), 2);
        assert_eq!(pick_weighted(&w, 111), 0);
        assert_eq!(pick_weighted(&[0, 0], 5), 0);
    }

    #[test]
    fn stats_weight_favors_fast_and_reliable_upstreams() {
        let fast = Stats::default();
        let slow = Stats::default();
        for _ in 0..8 {
            fast.record(Duration::from_millis(10), false);
            slow.record(Duration::from_millis(200), false);
        }
        assert!(fast.weight() > slow.weight());

        let flaky = Stats::default();
        flaky.record(Duration::from_millis(10), false);
        flaky.record(Duration::from_secs(10), true);
        assert!(flaky.weight() < fast.weight());
        assert_eq!(flaky.failures.load(Ordering::Relaxed), 1);

        assert!(Stats::default().weight() >= fast.weight());
    }

    async fn udp_upstream(ip: std::net::Ipv4Addr, delay: Duration) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let Ok(req) = Message::from_vec(&buf[..n]) else { continue };
                let mut resp = Message::response(req.metadata.id, hickory_proto::op::OpCode::Query);
                resp.add_queries(req.queries.iter().cloned());
                if let Some(q) = req.queries.first() {
                    resp.add_answer(hickory_proto::rr::Record::from_rdata(
                        q.name().clone(),
                        60,
                        RData::A(hickory_proto::rr::rdata::A(ip)),
                    ));
                }
                tokio::time::sleep(delay).await;
                let _ = sock.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });
        addr
    }

    fn a_query(domain: &str) -> Query {
        Query::query(Name::from_utf8(domain).unwrap(), RecordType::A)
    }

    #[test]
    fn answer_has_ech_detects_the_ech_param_in_https_records() {
        use hickory_proto::rr::rdata::svcb::{Alpn, EchConfigList, SvcParamKey, SvcParamValue, SVCB};
        use hickory_proto::rr::rdata::HTTPS;
        use hickory_proto::rr::Record;

        let https = |with_ech: bool| {
            let mut params = vec![(SvcParamKey::Alpn, SvcParamValue::Alpn(Alpn(vec!["h2".into()])))];
            if with_ech {
                params.push((
                    SvcParamKey::EchConfigList,
                    SvcParamValue::EchConfigList(EchConfigList(vec![1, 2, 3])),
                ));
            }
            let name = Name::from_utf8("example.com.").unwrap();
            Record::from_rdata(name.clone(), 300, RData::HTTPS(HTTPS(SVCB::new(1, name, params))))
        };

        let mut with = Message::query();
        with.add_answer(https(true));
        assert!(answer_has_ech(&with));

        let mut without = Message::query();
        without.add_answer(https(false));
        assert!(!answer_has_ech(&without));

        assert!(!answer_has_ech(&Message::query()));
    }

    #[tokio::test]
    async fn bootstrap_skips_blackhole_answers() {
        let blackhole = udp_upstream(std::net::Ipv4Addr::UNSPECIFIED, Duration::ZERO).await;
        let resolver = Arc::new(Resolver::new(
            &["tls://dot.example.net".into()],
            UpstreamMode::Failover,
            &[blackhole.to_string()],
            500,
        )
        .unwrap());

        let err = resolver.resolve(&a_query("example.com.")).await.unwrap_err();
        assert!(err.contains("could not resolve"), "err: {err}");
    }

    #[tokio::test]
    async fn parallel_mode_returns_the_fastest_answer_despite_dead_upstreams() {
        let fast = udp_upstream(std::net::Ipv4Addr::new(1, 1, 1, 1), Duration::ZERO).await;
        let slow = udp_upstream(std::net::Ipv4Addr::new(2, 2, 2, 2), Duration::from_millis(300)).await;
        let resolver = Arc::new(Resolver::new(
            &["udp://127.0.0.1:1".into(), format!("udp://{slow}"), format!("udp://{fast}")],
            UpstreamMode::Parallel,
            &[],
            2000,
        )
        .unwrap());

        let (resp, who) = resolver.resolve(&a_query("example.com.")).await.unwrap();
        assert_eq!(who, format!("udp://{fast}"));
        assert_eq!(
            resp.answers[0].data,
            RData::A(hickory_proto::rr::rdata::A(std::net::Ipv4Addr::new(1, 1, 1, 1)))
        );
        let stats = resolver.upstream_stats();
        let fast_stat = stats.iter().find(|s| s.spec == who).unwrap();
        assert_eq!((fast_stat.queries, fast_stat.failures), (1, 0));
    }

    #[tokio::test]
    async fn load_balance_mode_resolves_and_learns_from_failures() {
        let up = udp_upstream(std::net::Ipv4Addr::new(3, 3, 3, 3), Duration::ZERO).await;
        let resolver = Arc::new(Resolver::new(
            &["udp://127.0.0.1:1".into(), format!("udp://{up}")],
            UpstreamMode::LoadBalance,
            &[],
            300,
        )
        .unwrap());

        for _ in 0..4 {
            let (_, who) = resolver.resolve(&a_query("example.com.")).await.unwrap();
            assert_eq!(who, format!("udp://{up}"));
        }
        let stats = resolver.upstream_stats();
        let live = stats.iter().find(|s| s.spec == format!("udp://{up}")).unwrap();
        assert_eq!(live.failures, 0);
        assert!(live.queries >= 4);
    }

    fn answer_to(req: &Message, code: ResponseCode) -> Message {
        let mut resp = Message::response(req.metadata.id, hickory_proto::op::OpCode::Query);
        resp.metadata.response_code = code;
        resp.add_queries(req.queries.iter().cloned());
        resp
    }

    /// A UDP server that sends whatever `reply` makes of each query, and counts
    /// the queries.
    async fn scripted_udp(
        reply: impl Fn(&Message) -> Vec<Message> + Send + 'static,
    ) -> (SocketAddr, Arc<AtomicU64>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let asked = Arc::new(AtomicU64::new(0));
        let count = asked.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                count.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(20)).await;
                for resp in reply(&Message::from_vec(&buf[..n]).unwrap()) {
                    sock.send_to(&resp.to_vec().unwrap(), peer).await.unwrap();
                }
            }
        });
        (addr, asked)
    }

    fn resolver(specs: &[String], mode: UpstreamMode) -> Resolver {
        Resolver::new(specs, mode, &["9.9.9.9".into()], 500).unwrap()
    }

    #[tokio::test]
    async fn a_reply_to_another_query_is_ignored() {
        let (addr, _) = scripted_udp(|req| {
            let good = answer_to(req, ResponseCode::NoError);
            let mut wrong_id = good.clone();
            wrong_id.metadata.id = !wrong_id.metadata.id;
            let mut wrong_name = good.clone();
            wrong_name.queries = vec![a_query("other.example.")];
            let mut marked = good.clone();
            marked.metadata.authoritative = true;
            vec![wrong_id, wrong_name, marked]
        })
        .await;
        let resolver = Arc::new(resolver(&[format!("udp://{addr}")], UpstreamMode::Failover));
        let (resp, _) = resolver.resolve(&a_query("a.example.")).await.unwrap();
        assert!(resp.metadata.authoritative);
        assert_eq!(resp.queries[0], a_query("a.example."));
    }

    #[tokio::test]
    async fn identical_lookups_at_the_same_time_are_sent_once() {
        let (addr, asked) = scripted_udp(|req| vec![answer_to(req, ResponseCode::NoError)]).await;
        let resolver = Arc::new(resolver(&[format!("udp://{addr}")], UpstreamMode::Failover));
        let query = a_query("a.example.");
        let outcomes = futures_util::future::join_all((0..50).map(|_| resolver.resolve(&query))).await;
        assert!(outcomes.iter().all(Result::is_ok));
        assert_eq!(asked.load(Ordering::Relaxed), 1);
        resolver.resolve(&query).await.unwrap();
        assert_eq!(asked.load(Ordering::Relaxed), 2, "a later lookup is a new one");
    }

    #[tokio::test]
    async fn an_error_reply_is_used_only_when_no_server_does_better() {
        for mode in [UpstreamMode::Failover, UpstreamMode::Parallel] {
            let (refuses, _) = scripted_udp(|req| vec![answer_to(req, ResponseCode::Refused)]).await;
            let good = udp_upstream(std::net::Ipv4Addr::new(10, 0, 0, 1), Duration::from_millis(60)).await;
            let specs = [format!("udp://{refuses}"), format!("udp://{good}")];
            let both = Arc::new(resolver(&specs, mode));
            let (resp, _) = both.resolve(&a_query("a.example.")).await.unwrap();
            assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
            assert_eq!(both.upstreams[0].stats.failures.load(Ordering::Relaxed), 1);

            let specs = [format!("udp://{refuses}"), "udp://127.0.0.1:1".to_string()];
            let (resp, _) =
                Arc::new(resolver(&specs, mode)).resolve(&a_query("a.example.")).await.unwrap();
            assert_eq!(resp.metadata.response_code, ResponseCode::Refused);
        }
    }

    #[tokio::test]
    async fn failover_returns_to_the_first_server_once_it_works_again() {
        let first = udp_upstream(std::net::Ipv4Addr::new(10, 0, 0, 1), Duration::ZERO).await;
        let backup = udp_upstream(std::net::Ipv4Addr::new(10, 0, 0, 2), Duration::ZERO).await;
        let specs = [format!("udp://{first}"), format!("udp://{backup}")];
        let resolver = Arc::new(resolver(&specs, UpstreamMode::Failover));
        resolver.preferred.lock().unwrap().index = 1;
        let (_, who) = resolver.resolve(&a_query("a.example.")).await.unwrap();
        assert!(who.contains(&backup.port().to_string()), "not checked again yet: {who}");

        resolver.preferred.lock().unwrap().checked = Instant::now() - RECHECK_FIRST;
        resolver.resolve(&a_query("b.example.")).await.unwrap();
        for _ in 0..100 {
            if resolver.preferred.lock().unwrap().index == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("still on the backup");
    }

    #[tokio::test]
    async fn bootstrap_tries_the_next_server_after_a_bad_one() {
        let (bad, _) = scripted_udp(|req| vec![answer_to(req, ResponseCode::ServFail)]).await;
        let good = udp_upstream(std::net::Ipv4Addr::new(10, 1, 2, 3), Duration::ZERO).await;
        let bootstrap = ["127.0.0.1:1".to_string(), bad.to_string(), good.to_string()];
        let resolver = Resolver::new(&[], UpstreamMode::Failover, &bootstrap, 500).unwrap();
        assert_eq!(resolver.resolve_host("dns.example").await.unwrap().to_string(), "10.1.2.3");
    }

    /// A TLS server for 127.0.0.1, and a resolver that trusts it. Connections are
    /// counted. Names starting with `slow` are answered late.
    async fn tls_upstream(scheme: &str, alpn: &[&[u8]]) -> (Arc<Resolver>, Arc<AtomicU64>) {
        use tokio::io::AsyncWriteExt;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let der = cert.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der.clone()], key)
            .unwrap();
        server.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicU64::new(0));
        let (count, doh) = (connections.clone(), scheme == "https");

        async fn reply(wire: &[u8]) -> Vec<u8> {
            let req = Message::from_vec(wire).unwrap();
            let slow = req.queries[0].name().to_string().starts_with("slow");
            tokio::time::sleep(Duration::from_millis(if slow { 300 } else { 10 })).await;
            answer_to(&req, ResponseCode::NoError).to_vec().unwrap()
        }
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, count) = (acceptor.clone(), count.clone());
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                    count.fetch_add(1, Ordering::Relaxed);
                    if !doh {
                        while let Ok(msg) = read_framed(&mut tls).await {
                            let wire = reply(&msg.to_vec().unwrap()).await;
                            write_framed(&mut tls, &wire).await.unwrap();
                            tls.flush().await.unwrap();
                        }
                        return;
                    }
                    let service = hyper::service::service_fn(
                        |req: hyper::Request<hyper::body::Incoming>| async move {
                            let wire = req.into_body().collect().await?.to_bytes();
                            let body = Full::new(Bytes::from(reply(&wire).await));
                            Ok::<_, hyper::Error>(hyper::Response::new(body))
                        },
                    );
                    let is_http2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
                    let io = TokioIo::new(tls);
                    if is_http2 {
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(io, service)
                            .await;
                    } else {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(io, service)
                            .await;
                    }
                });
            }
        });

        let mut roots = rustls::RootCertStore::empty();
        roots.add(der).unwrap();
        let mut client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut resolver = resolver(&[format!("{scheme}://{addr}")], UpstreamMode::Failover);
        resolver.timeout = Duration::from_secs(5);
        resolver.tls = Arc::new(client.clone()).into();
        client.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        resolver.doh_tls = Arc::new(client).into();
        (Arc::new(resolver), connections)
    }

    #[tokio::test]
    async fn a_query_dropped_half_way_does_not_leave_its_reply_for_the_next() {
        let (resolver, _) = tls_upstream("tls", &[]).await;
        let up = &resolver.upstreams[0];
        let ask = |name: &str| Outgoing::new(a_query(name)).unwrap();
        resolver.query_one(up, &ask("a.example.")).await.unwrap();
        let slow = ask("slow.example.");
        let dropped = tokio::time::timeout(Duration::from_millis(50), resolver.query_one(up, &slow));
        assert!(dropped.await.is_err());
        for name in ["b.example.", "c.example."] {
            let resp = resolver.query_one(up, &ask(name)).await.unwrap();
            assert_eq!(resp.queries[0], a_query(name));
        }
    }

    #[tokio::test]
    async fn a_slow_query_does_not_hold_up_others_and_connections_are_reused() {
        let cases: [(&str, &[&[u8]], u64); 3] =
            [("tls", &[], 2), ("https", &[b"http/1.1"], 2), ("https", &[b"h2"], 1)];
        for (scheme, alpn, most) in cases {
            let (resolver, connections) = tls_upstream(scheme, alpn).await;
            resolver.resolve(&a_query("warm-up.example.")).await.unwrap();
            let slow = tokio::spawn({
                let resolver = resolver.clone();
                async move { resolver.resolve(&a_query("slow.example.")).await }
            });
            tokio::time::sleep(Duration::from_millis(20)).await;
            for i in 0..5 {
                resolver.resolve(&a_query(&format!("n{i}.example."))).await.unwrap();
            }
            assert!(!slow.is_finished(), "{scheme} {alpn:?}: waited for the slow query");
            slow.await.unwrap().unwrap();
            assert_eq!(connections.load(Ordering::Relaxed), most, "{scheme} {alpn:?}");
        }
    }

    #[tokio::test]
    async fn a_connection_the_server_closed_is_replaced() {
        for (scheme, alpn) in [("tls", &[][..]), ("https", &[&b"http/1.1"[..]][..])] {
            let (resolver, _) = tls_upstream(scheme, alpn).await;
            let up = &resolver.upstreams[0];
            resolver.resolve(&a_query("a.example.")).await.unwrap();
            if let Some(mut stream) = up.dot.take() {
                tokio::io::AsyncWriteExt::shutdown(&mut stream).await.unwrap();
                up.dot.put(stream);
            }
            resolver.resolve(&a_query("b.example.")).await.unwrap();
            assert_eq!(up.stats.failures.load(Ordering::Relaxed), 0);
        }
    }
}
