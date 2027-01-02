//! Built-in DNS server: blocks ad domains, caches, applies local rewrites,
//! and forwards the rest to upstream resolvers.

pub mod api;
mod cache;
mod check;
pub mod commands;
pub mod config;
pub mod control;
pub mod error;
mod lookup;
mod network;
mod persist;
mod plan;
mod response;
mod rewrites;
mod server;
mod settings;
mod tls;
mod upstream;

use std::net::{Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use serde::Serialize;

use crate::adblock::api::AdBlocker;
use error::{Error, Result};
pub use config::{BlockingMode, DnsConfig, UpstreamMode};
use crate::stats::api::Metric;
use crate::stats::api::{DnsOutcome, DnsRecord, EventKind, SharedState};

use server::DnsHandles;
use response::{base_response, error_response, finish_response, rcode_str, strip_ech_params, summarize_answers};

pub use cache::CacheStatus;
pub use check::{CheckOutcome, DomainCheck};
use cache::DnsCache;
pub use rewrites::{Rewrite, RewriteAnswer, RewriteStore};
pub use settings::DnsOverrides;
use settings::EffectiveDnsSettings;
pub use upstream::UpstreamStat;

const REWRITE_TTL: u32 = 30;
/// How many local records one answer may pass through, so a loop ends.
const MAX_REWRITE_HOPS: usize = 8;

/// The slice of Stats that the DNS service and its listener runtime need.
/// Kept as a trait so DNS states exactly what it needs from Stats instead of
/// depending on the whole of it.
pub trait DnsEventLog: Send + Sync {
    fn count(&self, metric: Metric, domain: &str);
    fn count_block(&self, metric: Metric, domain: &str);
    fn record_dns_error(&self, domain: &str, cause: &str);
    fn log_event(&self, kind: EventKind, message: String);
    fn record_dns(&self, record: DnsRecord);
}

impl DnsEventLog for SharedState {
    fn count(&self, metric: Metric, domain: &str) {
        SharedState::count(self, metric, domain);
    }

    fn count_block(&self, metric: Metric, domain: &str) {
        SharedState::count_block(self, metric, domain);
    }

    fn record_dns_error(&self, domain: &str, cause: &str) {
        SharedState::record_dns_error(self, domain, cause);
    }

    fn log_event(&self, kind: EventKind, message: String) {
        SharedState::log_event(self, kind, message);
    }

    fn record_dns(&self, record: DnsRecord) {
        SharedState::record_dns(self, record);
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct DnsStatus {
    pub listen: String,
    pub upstreams: Vec<String>,
    pub upstream_mode: &'static str,
    pub upstream_stats: Vec<UpstreamStat>,
    pub bootstrap: Vec<String>,
    pub blocking_mode: &'static str,
    pub strip_ech: bool,
    pub ech_probe_domain: String,
    pub ech_probe_mins: u32,
    pub log_ipv6: bool,
    pub enable_ipv6: bool,
    pub block_private_answers: bool,
    pub own_network_only: bool,
    pub cache: CacheStatus,
}

pub struct DnsService {
    adblock: Arc<AdBlocker>,
    state: Arc<dyn DnsEventLog>,
    cache: DnsCache,
    live: RwLock<Arc<LiveDns>>,
    rewrites: RewriteStore,
    settings: settings::SettingsStore,
    /// Held while the settings are read, changed and saved, so that two changes
    /// at once do not undo each other.
    editing: Mutex<()>,
    base: DnsConfig,
    listen: RwLock<SocketAddr>,
    // Wakes the ECH probe loop when it is parked (empty probe domain) after a
    // settings change re-enables it.
    probe_wake: tokio::sync::Notify,
    /// Set once an outside client was reported, so a flood of them fills no log.
    outsider_reported: AtomicBool,
}

struct LiveDns {
    resolver: Arc<upstream::Resolver>,
    settings: EffectiveDnsSettings,
}

impl DnsService {
    pub fn new(
        cfg: &DnsConfig,
        data_dir: &Path,
        adblock: Arc<AdBlocker>,
        state: Arc<dyn DnsEventLog>,
    ) -> Result<Arc<Self>> {
        let listen: SocketAddr = cfg
            .listen
            .parse()
            .map_err(|e| Error::Config(format!("invalid dns.listen '{}': {e}", cfg.listen)))?;
        // DNS owns its settings directory; create it so its rewrite and settings
        // files have a home on first write.
        if let Err(e) = std::fs::create_dir_all(data_dir) {
            tracing::warn!(error = %e, dir = %data_dir.display(), "creating dns settings dir");
        }
        let settings = settings::SettingsStore::new(data_dir.join("dns-settings.json"));

        let base_eff = EffectiveDnsSettings::from_config(cfg);
        // On first run, write the full default settings so the file exists and is
        // editable; an existing file is used as-is.
        settings.ensure(&DnsOverrides::from_effective(&base_eff));
        let mut eff = base_eff.clone().with(&settings.load()).within_limits();
        let resolver = match upstream::Resolver::new(
            &eff.upstreams,
            eff.upstream_mode,
            &eff.bootstrap,
            cfg.upstream_timeout_ms,
        ) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "saved dns upstream override is invalid, using base config values");
                eff.upstreams = base_eff.upstreams;
                eff.upstream_mode = base_eff.upstream_mode;
                eff.bootstrap = base_eff.bootstrap;
                upstream::Resolver::new(
                    &eff.upstreams,
                    eff.upstream_mode,
                    &eff.bootstrap,
                    cfg.upstream_timeout_ms,
                )
                .map_err(Error::Config)?
            }
        };
        Ok(Arc::new(Self {
            adblock,
            state,
            cache: DnsCache::new(eff.cache_size, eff.override_min_ttl_secs, eff.override_max_ttl_secs),
            live: RwLock::new(Arc::new(LiveDns { resolver: Arc::new(resolver), settings: eff })),
            rewrites: RewriteStore::load(data_dir.join("dns-rewrites.conf")),
            settings,
            editing: Mutex::new(()),
            base: cfg.clone(),
            listen: RwLock::new(listen),
            probe_wake: tokio::sync::Notify::new(),
            outsider_reported: AtomicBool::new(false),
        }))
    }

    /// Bind the UDP/TCP listeners on `listen` and start serving. The service
    /// itself (resolver, cache, rewrites, settings) is independent of the
    /// listeners: it keeps answering in-process callers when they are down.
    pub async fn start(self: &Arc<Self>, listen: SocketAddr) -> Result<DnsHandles> {
        let (udp, tcp) = server::bind(listen).await?;
        *self.listen.write().expect("dns listen lock") = listen;
        Ok(server::spawn_listeners(self.clone(), udp, tcp))
    }

    /// Spawn the periodic ECH probe. Runs for the life of the resolver, not the
    /// listener: the resolver serves in-process callers (e.g. the proxy) even
    /// while the listener is off, so its upstreams' ECH status is still shown
    /// and still worth probing. Call once.
    pub(crate) fn spawn_ech_probe(self: &Arc<Self>) {
        let svc = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            loop {
                let (domain, mins) = svc.probe_schedule();
                if domain.is_empty() || mins == 0 {
                    // Nothing to probe. Park until a settings change re-enables it
                    // instead of waking on a timer to do nothing.
                    svc.probe_wake.notified().await;
                    continue;
                }
                svc.resolver().probe_ech(&domain).await;
                // Re-probe on the configured interval, but wake early if settings
                // change (e.g. new upstreams or a different probe domain).
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(u64::from(mins) * 60)) => {}
                    _ = svc.probe_wake.notified() => {}
                }
            }
        });
    }

    fn probe_schedule(&self) -> (String, u32) {
        let live = self.live();
        (live.settings.ech_probe_domain.clone(), live.settings.ech_probe_mins)
    }

    /// Probe every enabled upstream for ECH support right now, ignoring the
    /// interval. Returns how many answered.
    pub async fn probe_ech_now(&self) -> std::result::Result<usize, String> {
        let live = self.live();
        if live.settings.ech_probe_domain.is_empty() {
            return Err("set an ECH probe domain first".into());
        }
        Ok(live.resolver.probe_ech(&live.settings.ech_probe_domain).await)
    }

    /// Add, remove, or park an upstream server.
    pub async fn edit_upstreams(
        &self,
        cmd: commands::UpstreamCommand,
    ) -> std::result::Result<String, String> {
        use commands::UpstreamCommand as Cmd;
        let find = |list: &[String], spec: &str| {
            list.iter()
                .position(|s| s == spec)
                .ok_or_else(|| format!("no upstream '{spec}'"))
        };
        match cmd {
            Cmd::Delete { spec } => self.change_upstreams(|list| {
                list.remove(find(list, &spec)?);
                Ok(format!("dns upstream removed: {spec}"))
            }),
            Cmd::SetEnabled { spec, enabled } => self.change_upstreams(|list| {
                let i = find(list, &spec)?;
                let bare = spec.trim_start_matches('!').trim_start().to_string();
                list[i] = if enabled { bare } else { format!("!{bare}") };
                let addr = upstream::UpstreamAddr::parse(&list[i])?;
                Ok(format!(
                    "dns upstream {}: {}",
                    if enabled { "enabled" } else { "disabled" },
                    addr.label()
                ))
            }),
            Cmd::Add { name, host, scheme } => self.add_upstream(&name, &host, scheme).await,
        }
    }

    /// Resolves the hostname so that only the plain address is stored, and adds
    /// the server once it has answered a test query.
    async fn add_upstream(
        &self,
        name: &str,
        host: &str,
        scheme: &str,
    ) -> std::result::Result<String, String> {
        // Parse what was typed first: that validates the transport, the
        // port, and rejects IPv6 before any network access.
        let typed = upstream::UpstreamAddr::parse(&format!("{scheme}://{host}"))?;
        let ip = self.resolver().resolve_host(&typed.host).await?;
        let std::net::IpAddr::V4(ip) = ip else {
            return Err(format!("'{host}' resolves to IPv6 only; the resolver is IPv4-only"));
        };
        // Keep the hostname — it is what TLS verifies against — and pin
        // the address it resolved to so queries skip the lookup.
        let path = if typed.scheme == upstream::Scheme::Https { &typed.path } else { "" };
        let pin = if typed.hostname().is_empty() { String::new() } else { format!("?ip={ip}") };
        let spec = format!("{scheme}://{}:{}{path}{pin}#{name}", typed.host, typed.port);
        let addr = upstream::UpstreamAddr::parse(&spec)?;
        let check_new = |list: &[String]| {
            let known = list
                .iter()
                .filter_map(|s| upstream::UpstreamAddr::parse(s).ok())
                .any(|a| (a.scheme, &a.host, a.port) == (addr.scheme, &addr.host, addr.port));
            if known {
                return Err(format!("{} is already configured", addr.host));
            }
            Ok(())
        };
        let live = self.live();
        check_new(&live.settings.upstreams)?;

        // The ECH probe doubles as the connectivity test.
        let candidate = upstream::Resolver::new(
            std::slice::from_ref(&spec),
            live.settings.upstream_mode,
            &live.settings.bootstrap,
            self.base.upstream_timeout_ms,
        )?;
        let domain = &live.settings.ech_probe_domain;
        if !domain.is_empty() && candidate.probe_ech(domain).await == 0 {
            return Err(format!(
                "{name} ({}) did not answer a test query — check the host, the port, and the \
                 transport (DoH, DoT, or plain DNS)",
                addr.address()
            ));
        }
        self.change_upstreams(|list| {
            check_new(list)?;
            list.push(spec);
            Ok(())
        })?;
        self.resolver().inherit_ech(&candidate);
        Ok(format!("dns upstream added: {name} ({ip})"))
    }

    fn change_upstreams<R>(
        &self,
        change: impl FnOnce(&mut Vec<String>) -> std::result::Result<R, String>,
    ) -> std::result::Result<R, String> {
        let _editing = self.editing.lock().expect("dns settings lock");
        let mut list = self.live().settings.upstreams.clone();
        let out = change(&mut list)?;
        self.save_settings(DnsOverrides { upstreams: Some(list), ..Default::default() })?;
        Ok(out)
    }

    #[cfg(test)]
    fn cache(&self) -> &DnsCache {
        &self.cache
    }

    /// Empty the cache and answer how many entries went. DNS owns the cache, so
    /// it also writes the log line that records the flush.
    pub fn flush_cache(&self) -> usize {
        let cleared = self.cache.clear();
        self.state.log_event(EventKind::Info, format!("dns cache flushed ({cleared} entries)"));
        cleared
    }

    pub fn rewrites(&self) -> &RewriteStore {
        &self.rewrites
    }

    fn live(&self) -> Arc<LiveDns> {
        self.live.read().expect("live dns lock").clone()
    }

    fn resolver(&self) -> Arc<upstream::Resolver> {
        self.live().resolver.clone()
    }

    #[cfg(test)]
    fn upstream_specs(&self) -> Vec<String> {
        self.live().settings.upstreams.clone()
    }

    #[cfg(test)]
    fn upstream_mode(&self) -> crate::dns::config::UpstreamMode {
        self.live().settings.upstream_mode
    }

    pub fn reset_upstream_stats(&self) {
        self.resolver().reset_stats();
    }

    pub fn status(&self) -> DnsStatus {
        let live = self.live();
        DnsStatus {
            listen: self.listen.read().expect("dns listen lock").to_string(),
            upstreams: live.settings.upstreams.clone(),
            upstream_mode: live.settings.upstream_mode.as_str(),
            upstream_stats: live.resolver.upstream_stats(),
            bootstrap: live.settings.bootstrap.clone(),
            blocking_mode: self.blocking_mode(),
            strip_ech: live.settings.strip_ech,
            ech_probe_domain: live.settings.ech_probe_domain.clone(),
            ech_probe_mins: live.settings.ech_probe_mins,
            log_ipv6: live.settings.log_ipv6,
            enable_ipv6: live.settings.enable_ipv6,
            block_private_answers: live.settings.block_private_answers,
            own_network_only: live.settings.own_network_only,
            cache: self.cache.status(),
        }
    }

    pub fn apply_settings(&self, upd: DnsOverrides) -> std::result::Result<(), String> {
        let _editing = self.editing.lock().expect("dns settings lock");
        self.save_settings(upd)
    }

    fn save_settings(&self, upd: DnsOverrides) -> std::result::Result<(), String> {
        let eff = self.live().settings.clone().with(&upd);
        self.realize(eff, || self.settings.save(&self.settings.load().merged_with(&upd)))
    }

    pub fn reset_settings(&self) -> std::result::Result<(), String> {
        let _editing = self.editing.lock().expect("dns settings lock");
        self.realize(EffectiveDnsSettings::from_config(&self.base), || self.settings.reset())
    }

    fn realize(
        &self,
        eff: EffectiveDnsSettings,
        persist: impl FnOnce() -> std::result::Result<(), String>,
    ) -> std::result::Result<(), String> {
        eff.validate()?;
        let current = self.live();
        let resolver = if eff.upstreams != current.settings.upstreams
            || eff.upstream_mode != current.settings.upstream_mode
            || eff.bootstrap != current.settings.bootstrap
        {
            let next = upstream::Resolver::new(
                &eff.upstreams,
                eff.upstream_mode,
                &eff.bootstrap,
                self.base.upstream_timeout_ms,
            )?;
            // Servers that are still configured keep their known ECH support, so
            // one edit does not blank the whole table.
            next.inherit_ech(&current.resolver);
            Arc::new(next)
        } else {
            current.resolver.clone()
        };

        persist()?;

        self.cache.set_config(eff.cache_size, eff.override_min_ttl_secs, eff.override_max_ttl_secs);
        *self.live.write().expect("live dns lock") = Arc::new(LiveDns { resolver, settings: eff });
        self.probe_wake.notify_one();
        Ok(())
    }

    fn blocking_mode(&self) -> &'static str {
        match self.base.blocking_mode {
            BlockingMode::NullIp => "null-ip",
            BlockingMode::Nxdomain => "nxdomain",
            BlockingMode::Refused => "refused",
        }
    }

    pub async fn handle(&self, request: &Message) -> Message {
        self.handle_from(request, false).await.0
    }

    /// The answer for this app's own proxy, and why it was blocked, if it was.
    async fn handle_proxy(&self, request: &Message) -> (Message, Option<String>) {
        self.handle_from(request, true).await
    }

    async fn handle_from(&self, request: &Message, proxy: bool) -> (Message, Option<String>) {
        let started = Instant::now();

        let ipv6_enabled = self.live().settings.enable_ipv6;
        let (query, domain, verdict) =
            match plan::plan_query(request, &self.rewrites, &self.adblock, ipv6_enabled) {
                plan::QueryPlan::Invalid(code) => {
                    self.state.count(Metric::DnsQueries, "");
                    return (error_response(request, code), None);
                }
                plan::QueryPlan::Answer { query, domain, verdict } => (query, domain, verdict),
            };
        let log = QueryLog { query: &query, domain: &domain, started, proxy };

        let resp = match verdict {
            plan::Verdict::Nodata => {
                self.state.count(Metric::DnsQueries, &domain);
                let resp = base_response(request);
                if self.live().settings.log_ipv6 {
                    self.record(&log, &resp, RecordedAs::Nodata);
                }
                resp
            }
            plan::Verdict::Rewrite(answers) => {
                self.state.count(Metric::DnsQueries, &domain);
                let resp = self.rewrite_response(request, &query, answers).await;
                self.record(&log, &resp, RecordedAs::Rewritten);
                resp
            }
            plan::Verdict::Blocked { attribution } => {
                return self.block(request, &log, attribution);
            }
            plan::Verdict::Resolve(key) => {
                // Read once: the setting is live, and the cached and freshly
                // resolved paths must not disagree mid-request.
                let strip_ech = self.live().settings.strip_ech;
                if let Some(mut cached) = self.cache.get(&key) {
                    if let Some(attribution) = self.refusal(&domain, &cached) {
                        return self.block(request, &log, attribution);
                    }
                    self.state.count(Metric::DnsQueries, &domain);
                    self.state.count(Metric::DnsCached, &domain);
                    if strip_ech {
                        strip_ech_params(&mut cached);
                    }
                    let resp = finish_response(cached, request);
                    self.record(&log, &resp, RecordedAs::Cached);
                    return (resp, None);
                }
                match self.resolver().resolve(&query).await {
                    Ok((resp, upstream)) => {
                        self.cache.put(key, resp.clone());
                        if let Some(attribution) = self.refusal(&domain, &resp) {
                            return self.block(request, &log, attribution);
                        }
                        self.state.count(Metric::DnsQueries, &domain);
                        let mut resp = Arc::unwrap_or_clone(resp);
                        if strip_ech {
                            let stripped = strip_ech_params(&mut resp);
                            if stripped > 0 {
                                tracing::debug!(%domain, stripped, "removed ECH configs from answer");
                            }
                        }
                        let resp = finish_response(resp, request);
                        self.record(&log, &resp, RecordedAs::Resolved { upstream });
                        resp
                    }
                    Err(e) => {
                        self.state.count(Metric::DnsQueries, &domain);
                        self.state.record_dns_error(&domain, &e);
                        let resp = error_response(request, ResponseCode::ServFail);
                        self.record(&log, &resp, RecordedAs::Error { cause: e });
                        resp
                    }
                }
            }
        };
        (resp, None)
    }

    /// Why an answer must not reach the client, if it must not. Checked on cached
    /// answers too, because the rules and the setting can change.
    fn refusal(&self, domain: &str, answer: &Message) -> Option<String> {
        if self.live().settings.block_private_answers {
            if let Some(ip) = network::private_answer(domain, answer) {
                return Some(format!("private address {ip} for a name on the internet"));
            }
        }
        answer.answers.iter().find_map(|record| {
            let RData::CNAME(target) = &record.data else { return None };
            let target = plan::plain_name(&target.0);
            let decision = self.adblock.check_dns_alias(domain, &target);
            decision.blocked.then(|| format!("CNAME {target}: {}", decision.attribution.display()))
        })
    }

    fn block(
        &self,
        request: &Message,
        log: &QueryLog<'_>,
        attribution: String,
    ) -> (Message, Option<String>) {
        self.state.count_block(Metric::DnsBlocked, log.domain);
        self.state.log_event(
            EventKind::Blocked,
            format!("DNS {} {} — {attribution}", log.query.query_type(), log.domain),
        );
        let resp = self.blocked_response(request, log.query);
        self.record(log, &resp, RecordedAs::Blocked { attribution: attribution.clone() });
        (resp, Some(attribution))
    }

    /// Whether the listener answers a client at this address.
    fn serves(&self, peer: std::net::IpAddr) -> bool {
        if !self.live().settings.own_network_only || network::is_own_network(peer) {
            return true;
        }
        if !self.outsider_reported.swap(true, Ordering::Relaxed) {
            self.state.log_event(
                EventKind::Info,
                format!(
                    "dns: {peer} is not on this network, so it gets no answer \
                     (\"Answer only my own network\" in the DNS settings)"
                ),
            );
        }
        false
    }

    async fn rewrite_response(
        &self,
        request: &Message,
        query: &Query,
        mut answers: Vec<RewriteAnswer>,
    ) -> Message {
        let mut resp = base_response(request);
        let qtype = query.query_type();
        let mut owner = query.name().clone();
        for _ in 0..MAX_REWRITE_HOPS {
            let mut next = None;
            for answer in &answers {
                match answer {
                    RewriteAnswer::V4(ip) if qtype == RecordType::A => {
                        resp.add_answer(Record::from_rdata(
                            owner.clone(),
                            REWRITE_TTL,
                            RData::A(A(*ip)),
                        ));
                    }
                    RewriteAnswer::V4(_) => {}
                    RewriteAnswer::Cname(target) => next = Some(target.clone()),
                }
            }
            let Some(target) = next else { return resp };
            let Ok(name) = Name::from_ascii(format!("{target}.")) else { return resp };
            resp.add_answer(Record::from_rdata(
                owner,
                REWRITE_TTL,
                RData::CNAME(CNAME(name.clone())),
            ));
            if !matches!(qtype, RecordType::A | RecordType::AAAA) {
                return resp;
            }
            answers = self.rewrites.matching(&target);
            if answers.is_empty() {
                let found = self.answer_for_target(request, Query::query(name, qtype)).await;
                resp.metadata.response_code = found.metadata.response_code;
                resp.add_answers(found.answers);
                return resp;
            }
            owner = name;
        }
        error_response(request, ResponseCode::ServFail)
    }

    /// What a name that a local record points at resolves to. Not checked against
    /// the blocklists: the user's own record wins over them.
    async fn answer_for_target(&self, request: &Message, query: Query) -> Message {
        self.find(&query).await.unwrap_or_else(|_| error_response(request, ResponseCode::ServFail))
    }

    /// The answer from the cache or an upstream server, with no rule applied.
    async fn find(&self, query: &Query) -> std::result::Result<Message, String> {
        let key = cache::Key::of(query);
        if let Some(cached) = self.cache.get(&key) {
            return Ok(cached);
        }
        let (resp, _) = self.resolver().resolve(query).await?;
        self.cache.put(key, resp.clone());
        Ok(Arc::unwrap_or_clone(resp))
    }

    fn blocked_response(&self, request: &Message, query: &Query) -> Message {
        let mut resp = base_response(request);
        match self.base.blocking_mode {
            BlockingMode::Refused => {
                resp.metadata.response_code = ResponseCode::Refused;
            }
            BlockingMode::Nxdomain => {
                resp.metadata.response_code = ResponseCode::NXDomain;
            }
            BlockingMode::NullIp => match query.query_type() {
                RecordType::A => {
                    resp.add_answer(Record::from_rdata(
                        query.name().clone(),
                        self.base.blocked_ttl_secs,
                        RData::A(A(std::net::Ipv4Addr::UNSPECIFIED)),
                    ));
                }
                RecordType::AAAA => {
                    resp.add_answer(Record::from_rdata(
                        query.name().clone(),
                        self.base.blocked_ttl_secs,
                        RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)),
                    ));
                }
                _ => {}
            },
        }
        resp
    }

    fn record(&self, log: &QueryLog<'_>, resp: &Message, outcome: RecordedAs) {
        let (kind, upstream, blocked_by, cause) = match outcome {
            RecordedAs::Nodata => (DnsOutcome::Resolved, String::new(), String::new(), None),
            RecordedAs::Resolved { upstream } => (DnsOutcome::Resolved, upstream, String::new(), None),
            RecordedAs::Rewritten => (DnsOutcome::Rewritten, "rewrite".into(), String::new(), None),
            RecordedAs::Cached => (DnsOutcome::Cached, String::new(), String::new(), None),
            RecordedAs::Blocked { attribution } => (DnsOutcome::Blocked, String::new(), attribution, None),
            RecordedAs::Error { cause } => (DnsOutcome::Error, String::new(), String::new(), Some(cause)),
        };
        self.state.record_dns(DnsRecord {
            seq: 0, // assigned by record_dns
            ts_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as u64),
            domain: log.domain.to_string(),
            qtype: log.query.query_type().to_string(),
            outcome: kind,
            rcode: cause
                .unwrap_or_else(|| rcode_str(resp.metadata.response_code).to_string()),
            answers: summarize_answers(resp),
            upstream,
            ech: upstream::answer_has_ech(resp),
            blocked_by,
            elapsed_ms: log.started.elapsed().as_millis() as u64,
            proxy: log.proxy,
        });
    }
}

struct QueryLog<'a> {
    query: &'a Query,
    domain: &'a str,
    started: Instant,
    proxy: bool,
}

enum RecordedAs {
    Nodata,
    Resolved { upstream: String },
    Rewritten,
    Cached,
    Blocked { attribution: String },
    Error { cause: String },
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    use crate::adblock::api::{with_store, MemoryListStore};
    use crate::adblock::api::AdblockConfig;
    use crate::stats::api::StaticInfo;
    use hickory_proto::op::OpCode;
    use hickory_proto::rr::rdata::svcb::{EchConfigList, SvcParamKey, SvcParamValue, SVCB};
    use hickory_proto::rr::rdata::HTTPS;
    use hickory_proto::rr::Name;
    use std::path::PathBuf;
    use std::str::FromStr;

    fn real_state() -> Arc<SharedState> {
        Arc::new(SharedState::new(StaticInfo {
            listen: String::new(),
            started: Instant::now(),
        }))
    }

    fn build_service(
        rules: &[&str],
        mode: BlockingMode,
        upstreams: Vec<String>,
        data_dir: PathBuf,
    ) -> Arc<DnsService> {
        let cfg = DnsConfig {
            blocking_mode: mode,
            upstreams,
            upstream_timeout_ms: 500,
            ..DnsConfig::default()
        };
        build_service_cfg(rules, cfg, data_dir, real_state())
    }

    fn build_service_cfg(
        rules: &[&str],
        cfg: DnsConfig,
        data_dir: PathBuf,
        state: Arc<SharedState>,
    ) -> Arc<DnsService> {
        let adblock_cfg = AdblockConfig {
            enabled: true,
            custom_rules: rules.iter().map(|s| s.to_string()).collect(),
            data_dir: PathBuf::from("/nonexistent-for-tests"),
            auto_update_hours: 0,
            inject_scriptlets: false,
            scriptlet_resources: PathBuf::new(),
        };
        let (adblock, _) = with_store(&adblock_cfg, Arc::new(MemoryListStore::new())).unwrap();
        DnsService::new(&cfg, &data_dir, adblock, state).unwrap()
    }

    fn service_with(rules: &[&str], mode: BlockingMode, upstreams: Vec<String>) -> Arc<DnsService> {
        build_service(rules, mode, upstreams, PathBuf::from("/nonexistent-for-tests"))
    }

    fn service_in(tag: &str, upstreams: Vec<String>) -> Arc<DnsService> {
        let dir = std::env::temp_dir().join(format!("proxy-dns-svc-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        build_service(&[], BlockingMode::NullIp, upstreams, dir)
    }

    fn service(rules: &[&str], mode: BlockingMode) -> Arc<DnsService> {
        service_with(rules, mode, vec!["udp://127.0.0.1:1".into()])
    }

    fn query_msg(domain: &str, qtype: RecordType) -> Message {
        let mut msg = Message::query();
        msg.metadata.id = 4242;
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::query(Name::from_str(domain).unwrap(), qtype));
        msg
    }

    #[tokio::test]
    async fn blocked_domain_gets_null_ip_for_a_and_nodata_for_https() {
        let svc = service(&["||ads.example.com^"], BlockingMode::NullIp);

        let resp = svc.handle(&query_msg("ads.example.com.", RecordType::A)).await;
        assert_eq!(resp.metadata.id, 4242);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(resp.answers[0].data, RData::A(A(std::net::Ipv4Addr::UNSPECIFIED)));

        let resp = svc.handle(&query_msg("ads.example.com.", RecordType::HTTPS)).await;
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert!(resp.answers.is_empty());
    }

    #[tokio::test]
    async fn aaaa_queries_get_nodata_without_touching_upstream() {
        let svc = service(&["||ads.example.com^"], BlockingMode::NullIp);
        for domain in ["fine.example.com.", "ads.example.com."] {
            let resp = svc.handle(&query_msg(domain, RecordType::AAAA)).await;
            assert_eq!(resp.metadata.id, 4242);
            assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
            assert!(resp.answers.is_empty(), "{domain} must get NODATA");
        }
    }

    #[tokio::test]
    async fn blocked_aaaa_gets_null_ip_once_ipv6_is_enabled() {
        let dir = std::env::temp_dir().join("proxy-dns-svc-enable-ipv6");
        let _ = std::fs::remove_dir_all(&dir);
        let svc = build_service(
            &["||ads.example.com^"],
            BlockingMode::NullIp,
            vec!["udp://127.0.0.1:1".into()],
            dir,
        );
        svc.apply_settings(DnsOverrides { enable_ipv6: Some(true), ..Default::default() })
            .unwrap();

        let resp = svc.handle(&query_msg("ads.example.com.", RecordType::AAAA)).await;
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(resp.answers[0].data, RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)));
    }

    #[tokio::test]
    async fn aaaa_queries_stay_out_of_the_query_log_unless_enabled() {
        let dir = std::env::temp_dir().join("proxy-dns-svc-log-ipv6");
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = DnsConfig {
            blocking_mode: BlockingMode::NullIp,
            upstreams: vec!["udp://127.0.0.1:1".into()],
            upstream_timeout_ms: 500,
            ..DnsConfig::default()
        };
        let state = real_state();
        let svc = build_service_cfg(&[], cfg, dir, state.clone());
        let mut ui = state.observe();

        svc.handle(&query_msg("fine.example.com.", RecordType::AAAA)).await;
        assert!(ui.dns().is_empty(), "AAAA must not be logged by default");

        svc.apply_settings(DnsOverrides { log_ipv6: Some(true), ..Default::default() })
            .unwrap();
        svc.handle(&query_msg("fine.example.com.", RecordType::AAAA)).await;
        let logged = ui.dns();
        assert_eq!(logged.len(), 1);
        assert_eq!(logged[0].qtype, "AAAA");
    }

    #[tokio::test]
    async fn blocking_modes_shape_the_rcode() {
        let svc = service(&["||ads.example.com^"], BlockingMode::Nxdomain);
        let resp = svc.handle(&query_msg("ads.example.com.", RecordType::A)).await;
        assert_eq!(resp.metadata.response_code, ResponseCode::NXDomain);
        assert!(resp.answers.is_empty());

        let svc = service(&["||ads.example.com^"], BlockingMode::Refused);
        let resp = svc.handle(&query_msg("ads.example.com.", RecordType::A)).await;
        assert_eq!(resp.metadata.response_code, ResponseCode::Refused);
    }

    #[tokio::test]
    async fn unblocked_domain_with_dead_upstream_returns_servfail() {
        let svc = service(&["||ads.example.com^"], BlockingMode::NullIp);
        let resp = svc.handle(&query_msg("fine.example.com.", RecordType::A)).await;
        assert_eq!(resp.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(resp.metadata.id, 4242);
    }

    #[tokio::test]
    async fn non_query_opcode_is_notimp_and_no_query_is_formerr() {
        let svc = service(&[], BlockingMode::NullIp);
        let mut msg = query_msg("example.com.", RecordType::A);
        msg.metadata.op_code = OpCode::Update;
        let resp = svc.handle(&msg).await;
        assert_eq!(resp.metadata.response_code, ResponseCode::NotImp);

        let mut msg = Message::query();
        msg.metadata.id = 7;
        let resp = svc.handle(&msg).await;
        assert_eq!(resp.metadata.response_code, ResponseCode::FormErr);
    }

    fn https_record(domain: &str, with_ech: bool) -> Record {
        let mut params = vec![(
            SvcParamKey::Alpn,
            SvcParamValue::Alpn(hickory_proto::rr::rdata::svcb::Alpn(vec!["h2".into()])),
        )];
        if with_ech {
            params.push((
                SvcParamKey::EchConfigList,
                SvcParamValue::EchConfigList(EchConfigList(vec![1, 2, 3])),
            ));
        }
        let name = Name::from_str(domain).unwrap();
        Record::from_rdata(
            name.clone(),
            300,
            RData::HTTPS(HTTPS(SVCB::new(1, name, params))),
        )
    }

    #[test]
    fn strip_ech_removes_only_the_ech_param() {
        let mut msg = Message::response(1, OpCode::Query);
        msg.add_answer(https_record("site.example.", true));
        msg.add_answer(https_record("other.example.", false));

        assert_eq!(strip_ech_params(&mut msg), 1);
        for r in &msg.answers {
            let RData::HTTPS(h) = &r.data else { panic!("https record") };
            assert!(h.0.svc_params.iter().all(|(k, _)| *k != SvcParamKey::EchConfigList));
            assert!(h.0.svc_params.iter().any(|(k, _)| *k == SvcParamKey::Alpn));
        }
        assert_eq!(strip_ech_params(&mut msg), 0);
    }

    #[test]
    fn answer_summary_flags_ech_presence() {
        let mut msg = Message::response(1, OpCode::Query);
        msg.add_answer(https_record("site.example.", true));
        assert_eq!(summarize_answers(&msg), "HTTPS +ech");
    }

    async fn fake_upstream(ip: std::net::Ipv4Addr) -> std::net::SocketAddr {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let Ok(req) = Message::from_vec(&buf[..n]) else { continue };
                let mut resp = Message::response(req.metadata.id, OpCode::Query);
                resp.add_queries(req.queries.iter().cloned());
                if let Some(q) = req.queries.first() {
                    match q.query_type() {
                        RecordType::A => {
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                300,
                                RData::A(A(ip)),
                            ));
                        }
                        RecordType::HTTPS => {
                            resp.add_answer(https_record(&q.name().to_utf8(), true));
                        }
                        _ => {}
                    }
                }
                let _ = sock.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });
        addr
    }

    // `resolve`/`ech_config_list` are the in-process client entry points (the
    // proxy egress is one such client). The proxy's own caching layer over them
    // is tested in the proxy module; here we test the resolver itself.
    #[tokio::test]
    async fn resolver_serves_in_process_clients() {
        let up = fake_upstream(std::net::Ipv4Addr::new(9, 9, 9, 9)).await;
        let cfg = DnsConfig {
            blocking_mode: BlockingMode::NullIp,
            upstreams: vec![format!("udp://{up}")],
            upstream_timeout_ms: 500,
            ..DnsConfig::default()
        };
        let state = real_state();
        let svc = build_service_cfg(
            &["||ads.example.com^"],
            cfg,
            PathBuf::from("/nonexistent-for-tests"),
            state.clone(),
        );
        let m = &state.metrics;

        let addrs = svc.resolve("fine.example.com", true).await.unwrap();
        assert_eq!(addrs, vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(9, 9, 9, 9))]);
        let queries_after_first = m.dns_queries_total.load(Ordering::Relaxed);
        assert!(queries_after_first >= 1, "expected at least one query");

        // A repeat resolve goes back through the pipeline and is served by the
        // DNS answer cache.
        let hits = svc.cache().hits();
        svc.resolve("fine.example.com", true).await.unwrap();
        assert!(m.dns_queries_total.load(Ordering::Relaxed) > queries_after_first);
        assert!(m.dns_cached_total.load(Ordering::Relaxed) >= 1);
        assert!(svc.cache().hits() > hits);

        assert_eq!(svc.ech_config_list("fine.example.com").await, Some(vec![1, 2, 3]));

        let err = svc.resolve("ads.example.com", true).await.unwrap_err();
        assert!(err.to_string().ends_with("by the DNS filter: ||ads.example.com^ — custom"), "{err}");
        assert!(m.dns_blocked_total.load(Ordering::Relaxed) >= 1);

        let counted = || {
            let of = |n: &std::sync::atomic::AtomicU64| n.load(Ordering::Relaxed);
            (of(&m.dns_queries_total), of(&m.dns_blocked_total), of(&m.dns_cached_total))
        };
        let before = counted();
        svc.check("fine.example.com").await.unwrap();
        svc.check("ads.example.com").await.unwrap();
        assert_eq!(counted(), before, "a check is not traffic");
    }

    #[tokio::test]
    async fn resolver_honors_rewrites_for_in_process_clients() {
        let up = fake_upstream(std::net::Ipv4Addr::new(1, 2, 3, 4)).await;
        let dir = std::env::temp_dir().join("proxy-dns-svc-rewrite-client");
        let _ = std::fs::remove_dir_all(&dir);
        let svc = build_service(
            &["||app.lab.example^"],
            BlockingMode::NullIp,
            vec![format!("udp://{up}")],
            dir,
        );
        svc.rewrites().add("*.lab.example", "10.9.8.7").unwrap();

        let addrs = svc.resolve("app.lab.example", true).await.unwrap();
        assert_eq!(addrs, vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 9, 8, 7))]);

        assert_eq!(svc.ech_config_list("app.lab.example").await, None);

        svc.rewrites().add("alias.example", "target.example").unwrap();
        let addrs = svc.resolve("alias.example", true).await.unwrap();
        assert_eq!(addrs, vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4))]);
    }

    #[tokio::test]
    async fn strip_ech_applies_to_in_process_clients() {
        let up = fake_upstream(std::net::Ipv4Addr::new(1, 1, 1, 1)).await;
        let cfg = DnsConfig {
            upstreams: vec![format!("udp://{up}")],
            upstream_timeout_ms: 500,
            strip_ech: true,
            ..DnsConfig::default()
        };
        let svc = build_service_cfg(&[], cfg, PathBuf::from("/nonexistent-for-tests"), real_state());

        let resp = svc.handle(&query_msg("site.example.", RecordType::HTTPS)).await;
        assert_eq!(summarize_answers(&resp), "HTTPS");
        let hits = svc.cache().hits();
        let resp = svc.handle(&query_msg("site.example.", RecordType::HTTPS)).await;
        assert_eq!(summarize_answers(&resp), "HTTPS");
        assert_eq!(svc.cache().hits(), hits + 1);

        assert_eq!(svc.ech_config_list("site.example").await, None);
    }

    #[tokio::test]
    async fn strip_ech_can_be_turned_on_at_runtime() {
        let up = fake_upstream(std::net::Ipv4Addr::new(1, 1, 1, 1)).await;
        let cfg = DnsConfig {
            upstreams: vec![format!("udp://{up}")],
            upstream_timeout_ms: 500,
            ..DnsConfig::default()
        };
        // A writable settings dir: applying the setting persists it.
        let dir = std::env::temp_dir().join("proxy-dns-strip-ech");
        let _ = std::fs::remove_dir_all(&dir);
        let svc = build_service_cfg(&[], cfg, dir, real_state());

        let resp = svc.handle(&query_msg("site.example.", RecordType::HTTPS)).await;
        assert_eq!(summarize_answers(&resp), "HTTPS +ech", "off by default");
        assert!(!svc.status().strip_ech);

        svc.apply_settings(DnsOverrides { strip_ech: Some(true), ..Default::default() }).unwrap();

        // The cached answer still holds the ech param; stripping happens on the
        // way out, so the new setting takes effect without clearing the cache.
        let resp = svc.handle(&query_msg("site.example.", RecordType::HTTPS)).await;
        assert_eq!(summarize_answers(&resp), "HTTPS");
        assert!(svc.status().strip_ech);
        assert_eq!(svc.ech_config_list("site.example").await, None);
    }

    #[tokio::test]
    async fn end_to_end_over_udp_and_tcp_resolves_blocks_and_caches() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let up = fake_upstream(std::net::Ipv4Addr::new(1, 2, 3, 4)).await;
        let svc = service_with(
            &["||ads.example.com^"],
            BlockingMode::NullIp,
            vec![format!("udp://{up}")],
        );
        let (udp, tcp) = (
            tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
        );
        let (udp_addr, tcp_addr) = (udp.local_addr().unwrap(), tcp.local_addr().unwrap());
        let _running = server::spawn_listeners(svc.clone(), udp, tcp);

        let ask = |domain: &str| {
            let mut m = query_msg(domain, RecordType::A);
            m.metadata.id = 99;
            m.to_vec().unwrap()
        };
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(udp_addr).await.unwrap();
        let mut buf = [0u8; 2048];

        client.send(&ask("fine.example.com.")).await.unwrap();
        let n = client.recv(&mut buf).await.unwrap();
        let resp = Message::from_vec(&buf[..n]).unwrap();
        assert_eq!(resp.metadata.id, 99);
        assert_eq!(resp.answers[0].data, RData::A(A(std::net::Ipv4Addr::new(1, 2, 3, 4))));

        let hits_before = svc.cache().hits();
        client.send(&ask("fine.example.com.")).await.unwrap();
        let n = client.recv(&mut buf).await.unwrap();
        let resp = Message::from_vec(&buf[..n]).unwrap();
        assert_eq!(resp.answers[0].data, RData::A(A(std::net::Ipv4Addr::new(1, 2, 3, 4))));
        assert_eq!(svc.cache().hits(), hits_before + 1);

        client.send(&ask("ads.example.com.")).await.unwrap();
        let n = client.recv(&mut buf).await.unwrap();
        let resp = Message::from_vec(&buf[..n]).unwrap();
        assert_eq!(resp.answers[0].data, RData::A(A(std::net::Ipv4Addr::UNSPECIFIED)));

        let mut tcp = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
        let wire = ask("fine.example.com.");
        let mut framed = (wire.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&wire);
        tcp.write_all(&framed).await.unwrap();
        let mut len = [0u8; 2];
        tcp.read_exact(&mut len).await.unwrap();
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
        tcp.read_exact(&mut body).await.unwrap();
        let resp = Message::from_vec(&body).unwrap();
        assert_eq!(resp.metadata.id, 99);
        assert_eq!(resp.answers[0].data, RData::A(A(std::net::Ipv4Addr::new(1, 2, 3, 4))));
    }

    #[tokio::test]
    async fn rewrites_win_over_blocklist_and_respect_the_query_family() {
        let dir = std::env::temp_dir().join("proxy-dns-svc-rw-filter");
        let _ = std::fs::remove_dir_all(&dir);
        let svc = build_service(
            &["||app.example.com^"],
            BlockingMode::NullIp,
            vec!["udp://127.0.0.1:1".into()],
            dir,
        );
        svc.rewrites().add("app.example.com", "10.1.2.3").unwrap();

        let resp = svc.handle(&query_msg("app.example.com.", RecordType::A)).await;
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp.answers[0].data, RData::A(A(std::net::Ipv4Addr::new(10, 1, 2, 3))));
        assert_eq!(resp.answers[0].ttl, REWRITE_TTL);

        let resp = svc.handle(&query_msg("app.example.com.", RecordType::TXT)).await;
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert!(resp.answers.is_empty());

        svc.rewrites().add("*.lab.example", "10.9.8.7").unwrap();
        let resp = svc.handle(&query_msg("deep.sub.lab.example.", RecordType::A)).await;
        assert_eq!(resp.answers[0].data, RData::A(A(std::net::Ipv4Addr::new(10, 9, 8, 7))));

        assert!(svc.rewrites().add("v6.lab.example", "::1").is_err());
    }

    #[tokio::test]
    async fn cname_rewrite_resolves_the_target_upstream() {
        let up = fake_upstream(std::net::Ipv4Addr::new(5, 6, 7, 8)).await;
        let svc = service_in("rw-cname", vec![format!("udp://{up}")]);
        svc.rewrites().add("alias.example", "target.example").unwrap();

        let resp = svc.handle(&query_msg("alias.example.", RecordType::A)).await;
        assert_eq!(
            resp.answers[0].data,
            RData::CNAME(CNAME(Name::from_str("target.example.").unwrap()))
        );
        assert_eq!(resp.answers[1].data, RData::A(A(std::net::Ipv4Addr::new(5, 6, 7, 8))));
    }

    #[tokio::test]
    async fn a_name_a_record_points_at_is_followed_and_never_blocked() {
        let up = fake_upstream(std::net::Ipv4Addr::new(10, 7, 7, 7)).await;
        let dir = std::env::temp_dir().join("proxy-dns-svc-rw-follow");
        let _ = std::fs::remove_dir_all(&dir);
        let svc = build_service(
            &["||ads.example^"],
            BlockingMode::Nxdomain,
            vec![format!("udp://{up}")],
            dir,
        );
        for (domain, answer) in [
            ("to-ads.lab", "ads.example"),
            ("one.lab", "two.lab"),
            ("two.lab", "10.9.9.9"),
            ("*.wild.lab", "host.wild.lab"),
            ("loop-a.lab", "loop-b.lab"),
            ("loop-b.lab", "loop-a.lab"),
        ] {
            svc.rewrites().add(domain, answer).unwrap();
        }
        let ask = async |name: &str| svc.handle(&query_msg(name, RecordType::A)).await;
        let address = |ip: [u8; 4]| RData::A(A(ip.into()));

        assert_eq!(ask("ads.example.").await.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(ask("to-ads.lab.").await.answers.last().unwrap().data, address([10, 7, 7, 7]));
        assert_eq!(ask("one.lab.").await.answers.last().unwrap().data, address([10, 9, 9, 9]));
        assert_eq!(ask("x.wild.lab.").await.answers.last().unwrap().data, address([10, 7, 7, 7]));
        assert_eq!(ask("loop-a.lab.").await.metadata.response_code, ResponseCode::ServFail);
    }

    #[tokio::test]
    async fn a_private_address_from_the_internet_is_blocked_while_the_setting_is_on() {
        let up = fake_upstream(std::net::Ipv4Addr::new(192, 168, 1, 1)).await;
        let svc = service_in("private-answers", vec![format!("udp://{up}")]);
        let ask = async |name: &str| {
            svc.handle(&query_msg(name, RecordType::A)).await.answers[0].data.clone()
        };
        let router = RData::A(A(std::net::Ipv4Addr::new(192, 168, 1, 1)));
        let blocked = RData::A(A(std::net::Ipv4Addr::UNSPECIFIED));

        assert_eq!(ask("evil.example.").await, blocked);
        assert_eq!(ask("evil.example.").await, blocked, "from the cache too");
        assert_eq!(ask("nas.lan.").await, router);

        let reason = "private address 192.168.1.1 for a name on the internet";
        let err = svc.resolve("evil.example", false).await.unwrap_err().to_string();
        assert_eq!(err, format!("'evil.example' is blocked by the DNS filter: {reason}"));
        let check = svc.check("Evil.example.").await.unwrap();
        assert_eq!(check, DomainCheck { outcome: CheckOutcome::Blocked, detail: reason.into() });
        let check = svc.check("nas.lan").await.unwrap();
        assert_eq!(check, DomainCheck { outcome: CheckOutcome::Allowed, detail: "192.168.1.1".into() });

        svc.rewrites().add("mine.example", "192.168.1.1").unwrap();
        assert_eq!(ask("mine.example.").await, router);
        let check = svc.check("mine.example").await.unwrap();
        assert_eq!(check.outcome, CheckOutcome::Rewritten);

        let off = DnsOverrides { block_private_answers: Some(false), ..Default::default() };
        svc.apply_settings(off).unwrap();
        assert_eq!(ask("evil.example.").await, router);
    }

    #[tokio::test]
    async fn a_name_that_leads_to_a_blocked_host_is_blocked() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let req = Message::from_vec(&buf[..n]).unwrap();
                let mut resp = Message::response(req.metadata.id, OpCode::Query);
                resp.add_queries(req.queries.iter().cloned());
                let name = req.queries[0].name().clone();
                let target = Name::from_str("X.Tracker.example.").unwrap();
                let alias = RData::CNAME(CNAME(target.clone()));
                resp.add_answer(Record::from_rdata(name, 300, alias));
                resp.add_answer(Record::from_rdata(target, 300, RData::A(A([1, 2, 3, 4].into()))));
                let _ = sock.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });
        let svc = service_with(
            &["||tracker.example^", "@@||good.site.example^"],
            BlockingMode::Nxdomain,
            vec![format!("udp://{up}")],
        );
        for _ in 0..2 {
            let resp = svc.handle(&query_msg("stats.site.example.", RecordType::A)).await;
            assert_eq!(resp.metadata.response_code, ResponseCode::NXDomain);
        }
        let resp = svc.handle(&query_msg("good.site.example.", RecordType::A)).await;
        assert_eq!(resp.answers.len(), 2);

        let reason = "CNAME x.tracker.example: ||tracker.example^ — custom";
        let check = svc.check("stats.site.example").await.unwrap();
        assert_eq!(check, DomainCheck { outcome: CheckOutcome::Blocked, detail: reason.into() });
        let err = svc.resolve("stats.site.example", true).await.unwrap_err().to_string();
        assert!(err.ends_with(&format!("is blocked by the DNS filter: {reason}")), "{err}");
    }

    #[tokio::test]
    async fn only_the_own_network_is_served_while_the_setting_is_on() {
        let svc = service_in("own-network", vec![]);
        let outside = "8.8.8.8".parse().unwrap();
        assert!(svc.serves("192.168.1.5".parse().unwrap()));
        assert!(!svc.serves(outside));
        let off = DnsOverrides { own_network_only: Some(false), ..Default::default() };
        svc.apply_settings(off).unwrap();
        assert!(svc.serves(outside));
    }

    #[tokio::test]
    async fn stopping_the_listeners_ends_open_connections_and_frees_the_port() {
        let svc = service(&[], BlockingMode::NullIp);
        let addr = {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap()
        };
        let running = svc.start(addr).await.unwrap();
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        tokio::time::timeout(Duration::from_secs(5), running.shutdown()).await.unwrap();
        let mut byte = [0u8; 1];
        let read = tokio::io::AsyncReadExt::read(&mut client, &mut byte);
        let read = tokio::time::timeout(Duration::from_secs(5), read).await;
        assert!(matches!(read.expect("closed at once"), Ok(0) | Err(_)));
        tokio::net::UdpSocket::bind(addr).await.expect("the port is free");
    }

    #[tokio::test]
    async fn upstream_changes_made_at_the_same_time_are_all_kept() {
        let mut specs = Vec::new();
        for _ in 0..6 {
            specs.push(fake_upstream(std::net::Ipv4Addr::new(10, 0, 0, 1)).await);
        }
        let svc = service_in("up-together", vec![]);
        let adds = specs.iter().enumerate().map(|(i, addr)| {
            svc.edit_upstreams(commands::UpstreamCommand::Add {
                name: format!("s{i}"),
                host: addr.to_string(),
                scheme: "udp",
            })
        });
        for added in futures_util::future::join_all(adds).await {
            added.unwrap();
        }
        assert_eq!(svc.upstream_specs().len(), 6);
    }

    #[tokio::test]
    async fn upstreams_are_added_by_name_parked_and_removed() {
        use commands::UpstreamCommand as Cmd;

        let up = fake_upstream(std::net::Ipv4Addr::new(7, 7, 7, 7)).await;
        let svc = service_in("upstream-edit", vec![]);
        let add = |name: &str, host: String| Cmd::Add {
            name: name.into(),
            host,
            scheme: "udp",
        };

        svc.edit_upstreams(add("Lab", up.to_string())).await.unwrap();
        let spec = format!("udp://{up}#Lab");
        assert_eq!(svc.upstream_specs(), vec![spec.clone()]);

        // The name, not the address, is what the query log shows.
        let resp = svc.handle(&query_msg("fine.example.com.", RecordType::A)).await;
        assert_eq!(resp.answers[0].data, RData::A(A(std::net::Ipv4Addr::new(7, 7, 7, 7))));
        let stats = svc.status().upstream_stats;
        assert_eq!((stats[0].name.as_str(), stats[0].enabled), ("Lab", true));

        // Same address twice is refused, whatever it is called.
        let err = svc.edit_upstreams(add("Lab again", up.to_string())).await.unwrap_err();
        assert!(err.contains("already configured"), "err: {err}");

        // A server that fails the test query is rolled back, not kept.
        let err = svc.edit_upstreams(add("Dead", "127.0.0.1:1".into())).await.unwrap_err();
        assert!(err.contains("did not answer"), "err: {err}");
        assert_eq!(svc.upstream_specs(), vec![spec.clone()]);
        assert_eq!(svc.status().upstream_stats[0].ech.as_str(), "supported");

        // Parking keeps the row but takes it out of rotation.
        svc.edit_upstreams(Cmd::SetEnabled { spec: spec.clone(), enabled: false })
            .await
            .unwrap();
        let parked = format!("!{spec}");
        assert_eq!(svc.upstream_specs(), vec![parked.clone()]);
        let stats = &svc.status().upstream_stats[0];
        assert!(!stats.enabled);
        // Editing rebuilds the resolver; a server that did not change keeps its
        // known ECH result instead of reading as "not probed".
        assert_eq!(stats.ech.as_str(), "supported");
        let resp = svc.handle(&query_msg("other.example.com.", RecordType::A)).await;
        assert_eq!(resp.metadata.response_code, ResponseCode::ServFail);

        svc.edit_upstreams(Cmd::SetEnabled { spec: parked.clone(), enabled: true })
            .await
            .unwrap();
        assert_eq!(svc.upstream_specs(), vec![spec.clone()]);

        assert!(svc.edit_upstreams(Cmd::Delete { spec: parked }).await.is_err());
        svc.edit_upstreams(Cmd::Delete { spec }).await.unwrap();
        assert!(svc.upstream_specs().is_empty());
    }

    #[tokio::test]
    async fn adding_by_hostname_keeps_the_name_and_pins_the_resolved_address() {
        use commands::UpstreamCommand as Cmd;

        // One fake answers the bootstrap A query (with 127.0.0.1); the other is
        // the upstream itself, reached at that address on its own port.
        let boot = fake_upstream(std::net::Ipv4Addr::LOCALHOST).await;
        let real = fake_upstream(std::net::Ipv4Addr::new(7, 7, 7, 7)).await;
        let svc = service_in("upstream-hostname", vec![]);
        svc.apply_settings(DnsOverrides {
            bootstrap: Some(vec![boot.to_string()]),
            ..Default::default()
        })
        .unwrap();

        // A host pasted with its own transport is accepted, picker or not.
        let cmd = Cmd::parse(
            format!(r#"{{"name": "Named", "host": "udp://dns.example:{}", "scheme": "https"}}"#, real.port())
                .as_bytes(),
        )
        .unwrap();
        svc.edit_upstreams(cmd).await.unwrap();

        let spec = format!("udp://dns.example:{}?ip=127.0.0.1#Named", real.port());
        assert_eq!(svc.upstream_specs(), vec![spec]);
        let stat = &svc.status().upstream_stats[0];
        assert_eq!(stat.name, "Named");
        assert_eq!(stat.host, "dns.example");
        assert_eq!(stat.address, format!("127.0.0.1:{}", real.port()));
        assert_eq!(stat.ech.as_str(), "supported");

        // Queries go to the pinned address without another lookup.
        let resp = svc.handle(&query_msg("fine.example.com.", RecordType::A)).await;
        assert_eq!(resp.answers[0].data, RData::A(A(std::net::Ipv4Addr::new(7, 7, 7, 7))));
    }

    #[tokio::test]
    async fn ech_probing_reports_support_and_can_be_run_on_demand() {
        let up = fake_upstream(std::net::Ipv4Addr::new(1, 1, 1, 1)).await;
        // The fake upstream answers every HTTPS query with an ECH config.
        let svc = service_in("ech-probe", vec![format!("udp://{up}#Probe me")]);
        assert_eq!(svc.probe_ech_now().await.unwrap(), 1);
        assert_eq!(svc.status().upstream_stats[0].ech.as_str(), "supported");

        // No probe domain means nothing to probe against.
        svc.apply_settings(DnsOverrides {
            ech_probe_domain: Some(String::new()),
            ..Default::default()
        })
        .unwrap();
        assert!(svc.probe_ech_now().await.is_err());
        assert_eq!(svc.status().ech_probe_mins, DnsConfig::default().ech_probe_mins);
    }

    #[tokio::test]
    async fn a_failed_persist_rejects_the_whole_settings_change() {
        let base_upstreams = vec!["udp://127.0.0.1:1".to_string()];
        let svc = service_with(&[], BlockingMode::NullIp, base_upstreams.clone());
        let err = svc
            .apply_settings(DnsOverrides {
                upstreams: Some(vec!["udp://127.0.0.2:53".into()]),
                ..Default::default()
            })
            .unwrap_err();
        assert!(err.contains("/nonexistent-for-tests"), "err: {err}");
        assert_eq!(svc.upstream_specs(), base_upstreams);
    }

    #[tokio::test]
    async fn settings_apply_live_validate_and_persist() {
        let dir = std::env::temp_dir().join("proxy-dns-svc-settings");
        let _ = std::fs::remove_dir_all(&dir);
        let base_upstreams = vec!["udp://127.0.0.1:1".to_string()];
        let svc = build_service(&[], BlockingMode::NullIp, base_upstreams.clone(), dir.clone());

        assert!(svc.apply_settings(DnsOverrides {
            upstreams: Some(vec!["quic://nope".into()]), ..Default::default()
        }).is_err());
        assert!(svc.apply_settings(DnsOverrides {
            override_min_ttl_secs: Some(100), override_max_ttl_secs: Some(50), ..Default::default()
        }).is_err());
        assert_eq!(svc.upstream_specs(), base_upstreams);

        svc.apply_settings(DnsOverrides {
            upstreams: Some(vec!["udp://127.0.0.2:53".into()]),
            upstream_mode: Some(crate::dns::config::UpstreamMode::Parallel),
            cache_size: Some(2),
            override_min_ttl_secs: Some(5),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(svc.upstream_specs(), vec!["udp://127.0.0.2:53".to_string()]);
        assert_eq!(svc.upstream_mode(), crate::dns::config::UpstreamMode::Parallel);
        assert_eq!(svc.cache().capacity(), 2);
        assert_eq!(svc.cache().min_ttl(), 5);

        let cfg = DnsConfig {
            upstreams: base_upstreams.clone(),
            upstream_timeout_ms: 500,
            ..DnsConfig::default()
        };
        let svc2 = DnsService::new(&cfg, &dir, svc.adblock.clone(), svc.state.clone()).unwrap();
        assert_eq!(svc2.upstream_specs(), vec!["udp://127.0.0.2:53".to_string()]);
        assert_eq!(svc2.upstream_mode(), crate::dns::config::UpstreamMode::Parallel);
        assert_eq!(svc2.cache().capacity(), 2);

        svc2.reset_settings().unwrap();
        assert_eq!(svc2.upstream_specs(), base_upstreams);
        assert_eq!(svc2.upstream_mode(), crate::dns::config::UpstreamMode::Failover);
        assert_eq!(svc2.cache().capacity(), cfg.cache_size);
        let svc3 = DnsService::new(&cfg, &dir, svc.adblock.clone(), svc.state.clone()).unwrap();
        assert_eq!(svc3.upstream_specs(), base_upstreams);
    }
}
