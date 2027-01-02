//! Admin web server: serves the dashboard page and routes the JSON API.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper::service::service_fn;
use hyper::header::HeaderValue;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::adblock::api::ScriptletUpdater;
use crate::adblock::api::{AdBlocker, ListCuration};
use crate::credentials::api::{Credentials, EDIT_PATH as CREDENTIALS_PATH};
use crate::dns::api::DnsRuntime;
use crate::dns::api::DnsService;
use crate::proxy::api::ProxyRuntime;
use crate::proxy::api::EgressPolicy;
use crate::proxy::api::CertStore;
use crate::proxy::api::ExclusionStore;
use crate::adblock::api::BlocklistFetcher;
use crate::stats::api::SharedState;
use crate::tester::api::Tester;

mod blocklists;
mod capture;
mod certs;
mod credentials;
mod dns;
mod exclusions;
mod logs;
mod meta;
mod respond;
mod server;
mod sse;
mod stats;

use self::blocklists::{
    adblock_settings_json, blocklist_text_json, blocklists_json, blur_skips_json, check_rule,
    edit_adblock_config, edit_blur_skips, scriptlet_source_json, scriptlets_json,
};
use self::capture::capture_stream;
use self::credentials::{credentials_json, edit_credentials};
use self::dns::{
    check_domain, dns_json, edit_dns_config, edit_dns_upstreams, edit_rewrites, probe_ech,
    rewrites_json,
};
use self::exclusions::{edit_exclusions, exclusions_json};
use self::respond::{html, json_ok, json_status, text_status};
use self::server::{edit_proxy_config, edit_server_config, proxy_settings_json};
use self::sse::sse_stream;
use self::stats::stats_json;

type AdminResponse = Response<BoxBody<Bytes, Infallible>>;

pub type Result<T> = std::result::Result<T, Error>;

/// The web app's own error: bad admin listen address or a serving I/O error.
#[derive(Debug)]
pub enum Error {
    Config(String),
    Io(std::io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Config(m) => write!(f, "web error: {m}"),
            Error::Io(e) => write!(f, "web io error: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

pub struct Admin {
    state: Arc<SharedState>,
    adblock: Arc<AdBlocker>,
    curation: Arc<ListCuration>,
    exclusions: Arc<ExclusionStore>,
    credentials: Arc<Credentials>,
    updater: Arc<ScriptletUpdater>,
    fetcher: Arc<BlocklistFetcher>,
    proxy_runtime: Arc<ProxyRuntime>,
    dns_runtime: Arc<DnsRuntime>,
    egress: Arc<EgressPolicy>,
    certs: Arc<CertStore>,
    tester: Arc<Tester>,
    web_server_listen: String,
    allowed_hosts: Vec<String>,
}

impl Admin {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        state: Arc<SharedState>,
        adblock: Arc<AdBlocker>,
        curation: Arc<ListCuration>,
        exclusions: Arc<ExclusionStore>,
        credentials: Arc<Credentials>,
        updater: Arc<ScriptletUpdater>,
        fetcher: Arc<BlocklistFetcher>,
        proxy_runtime: Arc<ProxyRuntime>,
        dns_runtime: Arc<DnsRuntime>,
        egress: Arc<EgressPolicy>,
        certs: Arc<CertStore>,
        tester: Arc<Tester>,
        web_server_listen: String,
        allowed_hosts: Vec<String>,
    ) -> Arc<Self> {
        Arc::new(Self {
            state,
            adblock,
            curation,
            exclusions,
            credentials,
            updater,
            fetcher,
            proxy_runtime,
            dns_runtime,
            egress,
            certs,
            tester,
            web_server_listen,
            allowed_hosts,
        })
    }

    /// Serve the dashboard. Returns only when the address cannot be bound.
    pub async fn serve(self: Arc<Self>, addr: SocketAddr) -> Result<Infallible> {
        let listener = TcpListener::bind(addr).await?;
        tracing::info!(%addr, "admin web UI listening — open http://{addr}/");

        self.accept_on(listener).await
    }

    async fn accept_on(self: Arc<Self>, listener: TcpListener) -> ! {
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        loop {
            let slot = slots.clone().acquire_owned().await.expect("semaphore is never closed");
            let stream = match listener.accept().await {
                Ok((stream, _peer)) => stream,
                Err(e) => {
                    // Out of file handles, most likely. The next try would fail
                    // at once too, so give connections time to end.
                    tracing::warn!(error = %e, "accepting a dashboard connection");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            drop_when_silent(&stream);
            let admin = self.clone();
            tokio::spawn(async move {
                let _slot = slot;
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let admin = admin.clone();
                    async move { Ok::<_, Infallible>(admin.route(req).await) }
                });
                if let Err(e) = hyper::server::conn::http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(HEADER_TIMEOUT)
                    .serve_connection(io, svc)
                    .await
                {
                    tracing::debug!(error = %e, "admin conn ended");
                }
            });
        }
    }

    pub async fn route<B>(&self, req: Request<B>) -> AdminResponse
    where
        B: hyper::body::Body<Data = Bytes> + Send,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let host = req
            .headers()
            .get(hyper::header::HOST)
            .map_or("localhost", |h| h.to_str().unwrap_or(""))
            .to_string();

        // The rule-type tester owns everything under /test. It is a module like
        // any other: we hand it the request and render what it returns.
        if let Some(res) = self.tester.route(
            req.method(),
            req.uri().path(),
            req.uri().query().unwrap_or(""),
            &host,
        ) {
            return res;
        }
        let mut res = self.answer(req, &host).await;
        res.headers_mut()
            .insert(hyper::header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        res
    }

    async fn answer<B>(&self, req: Request<B>, host: &str) -> AdminResponse
    where
        B: hyper::body::Body<Data = Bytes> + Send,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let method = req.method().clone();
        let path = req.uri().path().to_string();
        let query = req.uri().query().unwrap_or("").to_string();

        if !self.answers_to(host) {
            return text_status(
                StatusCode::FORBIDDEN,
                "The dashboard does not answer to this name. Open it by IP address, or add the name to WEB_SERVER_HOSTS.",
            );
        }

        // A page of another site can post any other content type here without the
        // browser asking first, and could change settings or save a login.
        let is_json = req
            .headers()
            .get(hyper::header::CONTENT_TYPE)
            .is_some_and(|v| v.as_bytes().starts_with(b"application/json"));

        match (&method, path.as_str()) {
            (&Method::POST, _) if !is_json => json_status(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                json!({"error": "send content-type: application/json"}),
            ),
            (&Method::GET, "/") => html(dashboard()),
            (&Method::GET, "/api/stream") => {
                sse_stream(
                    self.state.clone(),
                    self.proxy_runtime.clone(),
                    self.web_server_listen.clone(),
                )
            }
            (&Method::GET, "/api/requests") => logs::requests_page(&self.state, &query).await,
            (&Method::GET, "/api/queries") => logs::queries_page(&self.state, &query).await,
            (&Method::GET, "/api/stats") => {
                json_ok(
                    stats_json(&self.state, &self.proxy_runtime, &self.web_server_listen).await,
                )
            }
            (&Method::GET, "/api/errors") => meta::error_log(&self.state),
            (&Method::GET, "/api/scriptlets") => json_ok(scriptlets_json(&self.curation)),
            (&Method::GET, "/api/scriptlet") => {
                json_ok(scriptlet_source_json(&self.curation, &query))
            }
            (&Method::GET, "/api/adblock") => json_ok(adblock_settings_json(&self.adblock)),
            (&Method::GET, "/api/adblock/blur-skip") => json_ok(blur_skips_json(&self.adblock)),
            (&Method::GET, "/api/blocklists") => json_ok(blocklists_json(&self.curation)),
            (&Method::GET, "/api/blocklist") => {
                json_ok(blocklist_text_json(&self.curation, &query))
            }
            (&Method::GET, "/api/exclusions") => json_ok(exclusions_json(&self.exclusions)),
            (&Method::GET, CREDENTIALS_PATH) => json_ok(credentials_json(&self.credentials)),
            (&Method::GET, "/api/stats/exclusions") => json_ok(stats::exclusions_json(&self.state)),
            (&Method::GET, "/api/server") => {
                json_ok(server::server_status_json(&self.proxy_runtime, &self.dns_runtime).await)
            }
            (&Method::GET, "/api/proxy") => {
                json_ok(proxy_settings_json(&self.egress))
            }
            (&Method::GET, "/api/dns") => {
                json_ok(dns_json(&self.state, &self.dns_runtime.service()))
            }
            (&Method::GET, "/api/dns/rewrites") => {
                self.with_dns(|dns| json_ok(rewrites_json(&dns)))
            }
            (&Method::GET, "/api/certs") => json_ok(certs::certs_json(&self.certs)),
            (&Method::GET, "/api/tester") => {
                json_ok(json!({ "enabled": self.tester.enabled() }))
            }
            (&Method::GET, "/api/cert") => certs::cert_download(&self.certs, &query),
            // Legacy path: download the active CA, served by the proxy (which
            // owns certificate state) — same bytes and filename as before.
            (&Method::GET, "/ca-cert.pem") => certs::cert_download(&self.certs, ""),
            (&Method::POST, _) => {
                let body = match Limited::new(req.into_body(), MAX_POST).collect().await {
                    Ok(b) => b.to_bytes(),
                    Err(e) if e.is::<LengthLimitError>() => {
                        return json_status(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            json!({"error": "that is too big to send"}),
                        )
                    }
                    Err(_) => {
                        return json_status(StatusCode::BAD_REQUEST, json!({"error": "read body"}))
                    }
                };
                self.execute(&path, &body).await
            }
            _ => text_status(StatusCode::NOT_FOUND, "not found"),
        }
    }

    /// A website can point its own name at this machine. Its pages then count as
    /// the dashboard's own and could read and change everything, so a name that
    /// anyone can register is refused unless it was allowed.
    fn answers_to(&self, host: &str) -> bool {
        let Ok(authority) = host.parse::<hyper::http::uri::Authority>() else {
            return false;
        };
        let name = authority.host().trim_end_matches('.').to_ascii_lowercase();
        let ip = name.trim_start_matches('[').trim_end_matches(']');
        ip.parse::<std::net::IpAddr>().is_ok()
            || !name.contains('.')
            || PRIVATE_ENDINGS.iter().any(|end| name.ends_with(end))
            || self.allowed_hosts.contains(&name)
    }

    async fn execute(&self, path: &str, body: &[u8]) -> AdminResponse {
        match path {
            "/api/scriptlets/update" => {
                blocklists::update_scriptlets(&self.state, &self.updater, &self.curation).await
            }
            "/api/capture" => capture_stream(&self.state, body),
            "/api/stats/reset" => {
                stats::reset(
                    &self.state,
                    &self.dns_runtime.service(),
                    &self.proxy_runtime,
                    &self.web_server_listen,
                )
                .await
            }
            "/api/stats/config" => {
                stats::config(&self.state, body, &self.proxy_runtime, &self.web_server_listen).await
            }
            "/api/stats/exclusions" => stats::edit_exclusions(&self.state, body),
            "/api/requests/clear" => logs::clear_requests(&self.state).await,
            "/api/queries/clear" => logs::clear_queries(&self.state).await,
            "/api/errors/clear" => meta::clear_errors(&self.state),
            "/api/server/config" => {
                edit_server_config(&self.proxy_runtime, &self.dns_runtime, body).await
            }
            "/api/proxy/config" => {
                edit_proxy_config(&self.state, &self.egress, body)
            }
            "/api/certs" => certs::edit_certs(&self.certs, &self.state, body),
            "/api/blocklists" => self.add_blocklist(body).await,
            "/api/exclusions" => edit_exclusions(&self.state, &self.exclusions, body),
            CREDENTIALS_PATH => edit_credentials(&self.state, &self.credentials, body),
            "/api/adblock/config" => edit_adblock_config(&self.state, &self.adblock, body),
            "/api/adblock/blur-skip" => edit_blur_skips(&self.state, &self.adblock, body),
            "/api/tester/config" => self.set_tester_enabled(body),
            "/api/check" => check_rule(&self.adblock, body),
            "/api/dns/flush" => {
                self.with_dns(|dns| json_ok(json!({"ok": true, "cleared": dns.flush_cache()})))
            }
            "/api/dns/test" => check_domain(&self.dns_runtime.service(), body).await,
            "/api/dns/rewrites" => self.with_dns(|dns| edit_rewrites(&self.state, &dns, body)),
            "/api/dns/config" => self.with_dns(|dns| edit_dns_config(&self.state, &dns, body)),
            "/api/dns/upstreams" => {
                edit_dns_upstreams(&self.state, &self.dns_runtime.service(), body).await
            }
            "/api/dns/ech-probe" => probe_ech(&self.state, &self.dns_runtime.service()).await,
            _ => text_status(StatusCode::NOT_FOUND, "not found"),
        }
    }

    /// The tester owns its switch and decides what a valid update is; this
    /// hands over the raw body and renders the answer.
    fn set_tester_enabled(&self, body: &[u8]) -> AdminResponse {
        match self.tester.set_enabled(body) {
            Ok(on) => {
                self.state.log_event(
                    crate::stats::api::EventKind::Info,
                    format!("rule-type tester {}", if on { "enabled" } else { "disabled" }),
                );
                json_ok(json!({ "enabled": on }))
            }
            Err(e) => json_status(StatusCode::BAD_REQUEST, json!({ "error": e })),
        }
    }

    // The DNS resolver is always available, listener up or not, so rewrites,
    // settings, and cache management keep working while DNS is disabled.
    fn with_dns(&self, f: impl FnOnce(Arc<DnsService>) -> AdminResponse) -> AdminResponse {
        f(self.dns_runtime.service())
    }
}

/// End the connection when sent data goes unconfirmed for this long, so a capture
/// does not go on for a page that is gone. A page too busy to read looks the same,
/// so it gets a minute. macOS has no such setting.
fn drop_when_silent(stream: &tokio::net::TcpStream) {
    #[cfg(target_os = "linux")]
    if let Err(e) = socket2::SockRef::from(stream)
        .set_tcp_user_timeout(Some(Duration::from_secs(60)))
    {
        tracing::debug!(error = %e, "admin conn keeps the default timeout");
    }
    #[cfg(not(target_os = "linux"))]
    let _ = stream;
}

pub fn parse_addr(s: &str) -> Result<SocketAddr> {
    s.parse()
        .map_err(|e| Error::Config(format!("invalid web_server_listen '{s}': {e}")))
}

/// How long a connection may take to send a request's headers, or stay open
/// without asking for anything. An answer already being sent has no such limit.
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);

/// Connections served at once. The others wait until one ends.
const MAX_CONNECTIONS: usize = 256;

/// The most the dashboard may send at once. Above the size of the biggest list
/// that can be downloaded.
const MAX_POST: usize = 32 * 1024 * 1024;

/// Endings nobody can register on the internet.
const PRIVATE_ENDINGS: [&str; 7] =
    [".localhost", ".local", ".lan", ".home", ".internal", ".home.arpa", ".test"];

/// The names in `WEB_SERVER_HOSTS`, separated by commas.
pub fn parse_hosts(s: &str) -> Vec<String> {
    s.split(',')
        .map(|name| name.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect()
}

const DASHBOARD: &str = include_str!("dashboard.html");

fn dashboard() -> Bytes {
    #[cfg(debug_assertions)]
    if let Ok(live) =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/web/dashboard.html"))
    {
        return Bytes::from(live);
    }
    Bytes::from_static(DASHBOARD.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stats::api::Metric;
    use http_body_util::Full;
    use serde_json::Value;

    use crate::adblock::api::MemoryListStore;
    use crate::adblock::api::AdblockConfig;
    use crate::dns::api::DnsConfig;
    use crate::adblock::api::{BlocklistFetcher, Downloader};
    use crate::stats::api::StaticInfo;

    struct CannedDownloader(&'static str);

    impl Downloader for CannedDownloader {
        fn fetch_text(
            &self,
            _url: &str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = std::result::Result<String, String>> + Send + '_>,
        > {
            let text = self.0.to_string();
            Box::pin(async move { Ok(text) })
        }
    }

    fn admin_in(
        rules: &[&str],
        downloader: Arc<dyn Downloader>,
        dns_dir: &std::path::Path,
    ) -> Arc<Admin> {
        let cfg = AdblockConfig {
            enabled: true,
            custom_rules: rules.iter().map(|s| s.to_string()).collect(),
            data_dir: std::path::PathBuf::from("/nonexistent-for-tests"),
            auto_update_hours: 0,
            inject_scriptlets: false,
            scriptlet_resources: std::path::PathBuf::new(),
        };
        let (adblock, curation) =
            crate::adblock::api::with_store(&cfg, Arc::new(MemoryListStore::new())).unwrap();
        let state = Arc::new(SharedState::new(StaticInfo {
            started: std::time::Instant::now(),
        }));
        let exclusions = Arc::new(ExclusionStore::load(std::path::PathBuf::from(
            "/nonexistent-for-tests/excluded-domains.conf",
        )));
        let updater = Arc::new(ScriptletUpdater::ubo(Arc::new(
            crate::adblock::api::HttpClient::new(),
        )));
        let fetcher = Arc::new(BlocklistFetcher::new(curation.clone(), downloader));
        let dns_cfg = DnsConfig::default();
        let dns_svc =
            DnsService::new(&dns_cfg, dns_dir, adblock.clone(), state.clone()).unwrap();
        let egress = crate::proxy::api::EgressPolicy::load(
            dns_dir.join("proxy-settings.json"),
            dns_svc.clone(),
        );
        let proxy_runtime = ProxyRuntime::new(
            Box::new(state.clone()),
            dns_dir.join("proxy-server.json"),
            None,
            "127.0.0.1:8080",
            true,
        )
        .unwrap();
        let dns_runtime = DnsRuntime::new(
            state.clone(),
            dns_dir.join("dns-server.json"),
            dns_svc,
            &dns_cfg.listen,
            dns_cfg.enabled,
        )
        .unwrap();
        let certs = Arc::new(CertStore::load(
            std::path::PathBuf::from("/nonexistent-for-tests/certs"),
            dns_dir.join("active-ca.json"),
            std::path::PathBuf::from("/nonexistent-for-tests/ca-cert.pem"),
            std::path::PathBuf::from("/nonexistent-for-tests/ca-key.pem"),
        ));
        Admin::new(
            state,
            adblock,
            curation,
            exclusions,
            Arc::new(Credentials::load(dns_dir).unwrap()),
            updater,
            fetcher,
            proxy_runtime,
            dns_runtime,
            egress,
            certs,
            Arc::new(Tester::memory()),
            "127.0.0.1:8081".to_string(),
            parse_hosts("Dash.Example.com, ,other.example."),
        )
    }

    fn admin(rules: &[&str], downloader: Arc<dyn Downloader>) -> Arc<Admin> {
        admin_in(rules, downloader, std::path::Path::new("/nonexistent-for-tests"))
    }

    fn get(path: &str) -> Request<Full<Bytes>> {
        Request::builder().uri(path).body(Full::new(Bytes::new())).unwrap()
    }

    fn post(path: &str, body: &str) -> Request<Full<Bytes>> {
        Request::builder()
            .method(Method::POST)
            .uri(path)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body.to_string())))
            .unwrap()
    }

    #[tokio::test]
    async fn a_post_that_another_site_could_send_changes_nothing() {
        let admin = admin(&[], Arc::new(CannedDownloader("")));
        let before = admin.tester.enabled();
        let body = format!(r#"{{"enabled":{}}}"#, !before);
        for content_type in [None, Some("text/plain"), Some("text/plain; application/json")] {
            let mut req = post("/api/tester/config", &body);
            req.headers_mut().remove("content-type");
            if let Some(t) = content_type {
                req.headers_mut().insert("content-type", t.parse().unwrap());
            }
            let resp = admin.route(req).await;
            assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE, "{content_type:?}");
        }
        assert_eq!(admin.tester.enabled(), before);
        admin.route(post("/api/tester/config", &body)).await;
        assert_eq!(admin.tester.enabled(), !before, "the dashboard still can");
    }

    #[tokio::test]
    async fn a_browser_does_not_guess_the_type_of_an_answer() {
        let admin = admin(&[], Arc::new(CannedDownloader("")));
        let resp = admin.route(get("/api/stats")).await;
        assert_eq!(resp.headers()["x-content-type-options"], "nosniff");
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_connection_ends_but_a_live_stream_goes_on() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let admin = admin(&[], Arc::new(CannedDownloader("")));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(admin.accept_on(listener));

        let mut live = tokio::net::TcpStream::connect(addr).await.unwrap();
        live.write_all(b"GET /api/stream HTTP/1.1\r\nhost: localhost\r\n\r\n").await.unwrap();
        let mut silent = tokio::net::TcpStream::connect(addr).await.unwrap();
        silent.write_all(b"GET / HTTP/1.1\r\nhost: loc").await.unwrap();
        let mut got = Vec::new();
        silent.read_to_end(&mut got).await.unwrap();

        let started = tokio::time::Instant::now();
        let mut buf = vec![0; 64 * 1024];
        while started.elapsed() < HEADER_TIMEOUT * 3 {
            assert!(live.read(&mut buf).await.unwrap() > 0, "the live stream was cut");
        }
    }

    #[tokio::test]
    async fn a_post_that_is_too_big_is_refused() {
        let admin = admin(&[], Arc::new(CannedDownloader("")));
        let resp = admin.route(post("/api/rules", &" ".repeat(MAX_POST + 1))).await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(body_json(resp).await["error"].as_str().unwrap().contains("too big"));
    }

    #[tokio::test]
    async fn the_dashboard_refuses_a_name_anyone_could_register() {
        let admin = admin(&[], Arc::new(CannedDownloader("")));
        let as_host = |mut req: Request<Full<Bytes>>, host: &str| {
            req.headers_mut().insert("host", host.parse().unwrap());
            req
        };
        for host in [
            "evil.example", "evil.example:8081", "127.0.0.1.evil.example", "evil.example.",
            "evil-localhost.example", "notdash.example.com", "localhost@evil.example", "",
        ] {
            for path in ["/", "/api/stats"] {
                let resp = admin.route(as_host(get(path), host)).await;
                assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{host} {path}");
            }
        }
        let before = admin.tester.enabled();
        let body = format!(r#"{{"enabled":{}}}"#, !before);
        let resp = admin.route(as_host(post("/api/tester/config", &body), "evil.example")).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(admin.tester.enabled(), before);

        for host in [
            "127.0.0.1:8081", "192.168.1.5", "[::1]:8081", "localhost:8081", "nas", "nas.local",
            "host.docker.internal:8081", "tester.test", "dash.example.com", "DASH.example.com.:443",
            "other.example",
        ] {
            let resp = admin.route(as_host(get("/api/stats"), host)).await;
            assert_eq!(resp.status(), StatusCode::OK, "{host}");
        }
        let resp = admin.route(as_host(get("/test"), "tester.example")).await;
        assert_eq!(resp.status(), StatusCode::OK, "the tester works on any name");
    }

    #[tokio::test]
    async fn only_one_page_captures_at_a_time() {
        let admin = admin(&[], Arc::new(CannedDownloader("")));
        let bad = admin.route(post("/api/capture", r#"{"site":"a b"}"#)).await;
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

        let mut first = admin.route(post("/api/capture", "{}")).await;
        assert_eq!(first.status(), StatusCode::OK);
        let second = admin.route(post("/api/capture", "{}")).await;
        assert_eq!(second.status(), StatusCode::CONFLICT);
        assert!(body_json(second).await["error"].as_str().unwrap().contains("already capturing"));
        assert!(first.body_mut().frame().await.is_some(), "the first one keeps going");

        drop(first);
        let again = admin.route(post("/api/capture", "{}")).await;
        assert_eq!(again.status(), StatusCode::OK, "the place is free at once");
    }

    async fn body_json(resp: AdminResponse) -> Value {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn the_tester_is_mounted_and_gets_the_host_header() {
        let admin = admin(&[], Arc::new(CannedDownloader("")));
        let req = Request::builder()
            .uri("/test/rules.txt")
            .header("host", "127.0.0.1:8080")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = admin.route(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&body).contains("127.0.0.1##.t-hide"));
    }

    /// Switching the tester off takes its pages with it: the web app has no
    /// route of its own under `/test`, so they stop existing.
    #[tokio::test]
    async fn the_tester_switch_is_read_and_written_through_the_web_app() {
        let admin = admin(&[], Arc::new(CannedDownloader("")));
        assert_eq!(body_json(admin.route(get("/api/tester")).await).await["enabled"], true);

        let resp = admin.route(post("/api/tester/config", r#"{"enabled":false}"#)).await;
        assert_eq!(body_json(resp).await["enabled"], false);
        assert_eq!(admin.route(get("/test")).await.status(), StatusCode::NOT_FOUND);

        let resp = admin.route(post("/api/tester/config", "{}")).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "the tester rejects it, not the web app");
    }

    #[tokio::test]
    async fn stats_endpoint_answers_in_process() {
        let admin = admin(&[], Arc::new(CannedDownloader("")));
        let resp = admin.route(get("/api/stats")).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["metrics"]["requests_total"], 0);
        assert_eq!(v["info"]["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(v["info"]["web_server_listen"], "127.0.0.1:8081");
    }

    #[tokio::test]
    async fn stats_report_the_address_the_proxy_was_set_to() {
        let dir = std::env::temp_dir().join("proxy-web-stats-listen-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("proxy-server.json"),
            r#"{"enabled": true, "listen": "127.0.0.1:18080"}"#,
        )
        .unwrap();
        let admin = admin_in(&[], Arc::new(CannedDownloader("")), &dir);
        let v = body_json(admin.route(get("/api/stats")).await).await;
        assert_eq!(v["info"]["listen"], "127.0.0.1:18080");
        let v = body_json(admin.route(post("/api/stats/reset", "{}")).await).await;
        assert_eq!(v["info"]["listen"], "127.0.0.1:18080");
    }

    #[tokio::test]
    async fn stats_config_round_trips_and_rejects_bad_values() {
        let admin = admin(&[], Arc::new(CannedDownloader("")));
        let v = body_json(admin.route(get("/api/stats")).await).await;
        assert_eq!(v["settings"]["retention_hours"], 24);
        assert_eq!(v["settings"]["log_rotate_hours"], 24);
        let resp =
            admin.route(post("/api/stats/config", r#"{"retention_hours": 48}"#)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["settings"]["retention_hours"], 48);
        assert_eq!(v["settings"]["log_rotate_hours"], 24, "untouched knob stays");
        let resp =
            admin.route(post("/api/stats/config", r#"{"retention_hours": 0}"#)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let resp = admin.route(post("/api/stats/config", "not json")).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let v = body_json(admin.route(get("/api/stats")).await).await;
        assert_eq!(v["settings"]["retention_hours"], 48);
    }

    #[tokio::test]
    async fn add_url_downloads_through_the_seam_and_installs() {
        let admin = admin(
            &[],
            Arc::new(CannedDownloader("! Title: In Proc List\n||ads.example^\n")),
        );
        let resp = admin
            .route(post("/api/blocklists", r#"{"url": "https://x.example/l.txt"}"#))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        let names: Vec<&str> =
            v["lists"].as_array().unwrap().iter().filter_map(|l| l["name"].as_str()).collect();
        assert!(names.contains(&"In-Proc-List"), "lists: {names:?}");
    }

    #[tokio::test]
    async fn add_url_maps_a_rejected_list_to_400() {
        let admin = admin(&[], Arc::new(CannedDownloader("<html>nope</html>")));
        let resp = admin
            .route(post("/api/blocklists", r#"{"url": "https://x.example/l.txt"}"#))
            .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn rule_tester_answers_through_the_query_interface() {
        let admin = admin(&["||ads.example.com^"], Arc::new(CannedDownloader("")));
        let resp = admin
            .route(post("/api/check", r#"{"url": "https://ads.example.com/x.js", "type": "script"}"#))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["blocked"], true);
        assert_eq!(v["list"], "custom");
    }

    #[tokio::test]
    async fn adblock_settings_round_trip_and_reject_bad_input() {
        let admin = admin(&[], Arc::new(CannedDownloader("")));

        let v = body_json(admin.route(get("/api/adblock")).await).await;
        assert_eq!((&v["redirect"], &v["removeparam"]), (&json!(true), &json!(true)));
        assert_eq!(v["enabled"], true, "the master switch is reported with the rest");

        // The switch the proxy-settings tab posts, on its own.
        let resp = admin.route(post("/api/adblock/config", r#"{"enabled":false}"#)).await;
        let v = body_json(resp).await;
        assert_eq!((&v["enabled"], &v["redirect"]), (&json!(false), &json!(true)));
        let _ = admin.route(post("/api/adblock/config", r#"{"enabled":true}"#)).await;

        let resp = admin.route(post("/api/adblock/config", r#"{"redirect":false}"#)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["redirect"], false);
        assert_eq!(v["removeparam"], true, "an absent key leaves that switch alone");

        // Adblock owns the validating; the web app just renders the refusal.
        let resp = admin.route(post("/api/adblock/config", "[]")).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_json(resp).await["error"], "expected a JSON object");
    }

    #[tokio::test]
    async fn the_blur_skip_list_is_served_and_a_bad_entry_is_refused() {
        let admin = admin(&[], Arc::new(CannedDownloader("")));

        let v = body_json(admin.route(get("/api/adblock/blur-skip")).await).await;
        assert_eq!(v["urls"], json!([]));

        let resp = admin.route(post("/api/adblock/blur-skip", r#"{"url":"/no/site"}"#)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_json(resp).await["error"], "'/no/site' is not a site or picture address");
    }

    #[tokio::test]
    async fn a_saved_login_is_listed_without_its_token() {
        let dir = std::env::temp_dir().join(format!("web-logins-{}", std::process::id()));
        let admin = admin_in(&[], Arc::new(CannedDownloader("")), &dir);

        let add = r#"{"name":"gh","token":"REALTOKEN","sites":"github.com"}"#;
        let saved = body_json(admin.route(post("/api/credentials", add)).await).await;
        let listed = body_json(admin.route(get("/api/credentials")).await).await;
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(saved, listed);
        assert_eq!(listed["logins"][0]["sites"], json!(["github.com"]));
        assert!(!listed.to_string().contains("REALTOKEN"));

        let resp = admin.route(post("/api/credentials", r#"{"name":"x"}"#)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn dns_status_flush_and_tester_answer_in_process() {
        let admin = admin(&["||ads.example.com^"], Arc::new(CannedDownloader("")));

        let resp = admin.route(get("/api/dns")).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["enabled"], true);
        assert_eq!(v["blocking_mode"], "null-ip");
        assert_eq!(v["strip_ech"], false);
        assert_eq!(v["upstreams"].as_array().unwrap().len(), 0, "no upstreams configured by default");
        assert_eq!(v["cache"]["entries"], 0);

        let resp = admin.route(post("/api/dns/flush", "")).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_json(resp).await["cleared"], 0);

        let resp = admin
            .route(post("/api/dns/test", r#"{"domain": "Sub.ADS.example.com."}"#))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["outcome"], "blocked");
        assert_eq!(v["detail"], "||ads.example.com^ — custom");

        let resp = admin.route(post("/api/dns/test", r#"{"domain": "fine.example.org"}"#)).await;
        assert_eq!(body_json(resp).await["outcome"], "failed", "there is no upstream to ask");

        let resp = admin.route(post("/api/dns/test", r#"{}"#)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn dns_rewrites_add_list_and_delete_over_the_api() {
        let dir = std::env::temp_dir().join("proxy-web-rewrites-test");
        let _ = std::fs::remove_dir_all(&dir);
        let admin = admin_in(&[], Arc::new(CannedDownloader("")), &dir);

        let v = body_json(admin.route(get("/api/dns/rewrites")).await).await;
        assert_eq!(v["rewrites"].as_array().unwrap().len(), 0);

        let resp = admin
            .route(post("/api/dns/rewrites", r#"{"domain": "App.Example.com", "answer": "1.2.3.4"}"#))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["rewrites"][0]["domain"], "app.example.com");
        assert_eq!(v["rewrites"][0]["answer"], "1.2.3.4");

        let resp = admin
            .route(post("/api/dns/rewrites", r#"{"domain": "x.example", "answer": "not valid!"}"#))
            .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let resp = admin.route(post("/api/dns/rewrites", r#"{"domain": "x.example"}"#)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let resp = admin
            .route(post(
                "/api/dns/rewrites",
                r#"{"domain": "app.example.com", "answer": "1.2.3.4", "delete": true}"#,
            ))
            .await;
        assert_eq!(body_json(resp).await["rewrites"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn dns_config_updates_live_and_resets() {
        let dir = std::env::temp_dir().join("proxy-web-dnscfg-test");
        let _ = std::fs::remove_dir_all(&dir);
        let admin = admin_in(&[], Arc::new(CannedDownloader("")), &dir);

        let resp = admin
            .route(post(
                "/api/dns/config",
                r#"{"upstreams": ["udp://127.0.0.2:53"], "cache_size": 128, "override_min_ttl_secs": 30}"#,
            ))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["upstreams"], json!(["udp://127.0.0.2:53"]));
        assert_eq!(v["cache"]["capacity"], 128);
        assert_eq!(v["cache"]["override_min_ttl_secs"], 30);

        // Empty upstreams is allowed now: DNS may run with none configured.
        let resp = admin.route(post("/api/dns/config", r#"{"upstreams": []}"#)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let resp = admin
            .route(post("/api/dns/config", r#"{"override_min_ttl_secs": 999, "override_max_ttl_secs": 1}"#))
            .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let resp = admin.route(post("/api/dns/config", r#"{"reset": true}"#)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["cache"]["capacity"], 4096);
        assert_eq!(v["upstreams"].as_array().unwrap().len(), 0, "reset returns the empty default");
    }

    #[tokio::test]
    async fn server_status_reports_services_and_toggles_dns_live() {
        let dir = std::env::temp_dir().join("proxy-web-server-test");
        let _ = std::fs::remove_dir_all(&dir);
        let admin = admin_in(&[], Arc::new(CannedDownloader("")), &dir);

        let v = body_json(admin.route(get("/api/server")).await).await;
        assert_eq!(v["dns_enabled"], true);
        assert_eq!(v["proxy_controllable"], false);

        let resp = admin
            .route(post("/api/server/config", r#"{"dns_listen": "127.0.0.1:0"}"#))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["dns_enabled"], true);
        assert_eq!(v["dns_running"], true);

        let resp = admin
            .route(post("/api/server/config", r#"{"dns_listen": "not-an-addr"}"#))
            .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_json(admin.route(get("/api/dns")).await).await["enabled"], true);

        let resp = admin
            .route(post("/api/server/config", r#"{"dns_enabled": false}"#))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["dns_enabled"], false);
        assert_eq!(v["dns_running"], false);
        // Disabling only stops the listener. The resolver stays up for the
        // proxy, so the DNS status and cache management keep working.
        assert_eq!(body_json(admin.route(get("/api/dns")).await).await["enabled"], true);
        assert_eq!(
            admin.route(post("/api/dns/flush", "")).await.status(),
            StatusCode::OK
        );
    }


    #[tokio::test]
    async fn stats_carry_dns_counters() {
        let admin = admin(&[], Arc::new(CannedDownloader("")));
        let v = body_json(admin.route(get("/api/stats")).await).await;
        assert_eq!(v["metrics"]["dns_queries_total"], 0);
        assert_eq!(v["metrics"]["dns_blocked_total"], 0);
    }

    #[tokio::test]
    async fn stats_carry_the_24h_window_with_series_and_top_domains() {
        let admin = admin(&[], Arc::new(CannedDownloader("")));
        admin.state.count(Metric::Requests, "site.example");
        for _ in 0..2 {
            admin.state.count_block(Metric::Blocked, "ads.example");
        }
        let v = body_json(admin.route(get("/api/stats")).await).await;
        let w = &v["window"];
        assert_eq!(w["totals"]["requests"], 3);
        assert_eq!(w["totals"]["blocked"], 2);
        let series = w["series"]["blocked"].as_array().unwrap();
        assert_eq!(series.last().unwrap(), 2, "activity lands in the newest bucket");
        assert_eq!(w["top_queried"], json!([{"domain": "site.example", "count": 1}]));
        assert_eq!(w["top_blocked"][0], json!({"domain": "ads.example", "count": 2}));
        assert_eq!(v["metrics"]["blocked_total"], 2);
    }

    #[tokio::test]
    async fn stats_reset_zeroes_counters_and_the_window() {
        let admin = admin(&[], Arc::new(CannedDownloader("")));
        admin.state.count(Metric::Requests, "site.example");
        admin.state.count_block(Metric::Blocked, "ads.example");

        let resp = admin.route(post("/api/stats/reset", "")).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["metrics"]["requests_total"], 0);
        assert_eq!(v["metrics"]["blocked_total"], 0);
        assert_eq!(v["window"]["totals"]["requests"], 0);
        assert_eq!(v["window"]["top_queried"].as_array().unwrap().len(), 0);
        assert_eq!(v["window"]["top_blocked"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn error_log_is_served_and_cleared_over_the_api() {
        let admin = admin(&[], Arc::new(CannedDownloader("")));
        admin.state.log_event(crate::stats::api::EventKind::Error, "boom");
        admin.state.log_event(crate::stats::api::EventKind::Info, "not an error");

        let v = body_json(admin.route(get("/api/errors")).await).await;
        let errors = v["errors"].as_array().unwrap();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0]["message"], "boom");
        assert_eq!(errors[0]["kind"], "error", "same keys as the SSE event frame");
        assert!(errors[0]["ts_ms"].as_u64().unwrap() > 0);

        let resp = admin.route(post("/api/errors/clear", "")).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_json(resp).await["cleared"], 1);
        let v = body_json(admin.route(get("/api/errors")).await).await;
        assert_eq!(v["errors"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn the_logs_are_cleared_over_the_api() {
        let admin = admin(&[], Arc::new(CannedDownloader("")));
        for log in ["requests", "queries"] {
            let resp = admin.route(post(&format!("/api/{log}/clear"), "{}")).await;
            assert_eq!(resp.status(), StatusCode::OK, "{log}");
            assert_eq!(body_json(resp).await["ok"], true, "{log}");
        }
    }

    #[tokio::test]
    async fn log_endpoints_answer_with_the_page_shape() {
        let admin = admin(&[], Arc::new(CannedDownloader("")));

        // No data dir on the test state, so the pages are empty but well-formed.
        for path in ["/api/requests", "/api/queries"] {
            let resp = admin.route(get(path)).await;
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
            let v = body_json(resp).await;
            assert_eq!(v["records"].as_array().unwrap().len(), 0, "{path}");
            assert_eq!(v["done"], true, "{path}");
        }
    }

    #[tokio::test]
    async fn unknown_paths_are_404() {
        let admin = admin(&[], Arc::new(CannedDownloader("")));
        let resp = admin.route(get("/api/nope")).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
}
