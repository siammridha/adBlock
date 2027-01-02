//! Shared runtime state: counters, event log, request/DNS records, and the
//! broadcast channel feeding the live UI.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde_json::json;
use tokio::sync::broadcast;

use crate::stats::persist::OverrideStore;

use history::{History, Metric};

pub mod api;
pub mod config;
mod errors;
pub mod error;
mod exclude;
pub mod history;
mod logs;
mod persist;
mod records;
mod recording;

use errors::ErrorLog;
pub use config::LoggingConfig;
pub use exclude::{StatsExclusionCommand, StatsExclusions};
use logs::RotatingLog;
pub use records::{DnsOutcome, DnsRecord, RequestKind, RequestRecord, UiMsg};
use recording::Recorder;
pub use recording::{CaptureError, CaptureFacts, CaptureStream, Outcome, Recording};

#[derive(Clone, Copy)]
pub struct RequestFacts<'a> {
    pub method: &'a str,
    pub req_type: &'a str,
    pub url: &'a str,
    /// The target host, used to honor the stats-exclusion list.
    pub host: &'a str,
}

#[derive(Default)]
pub struct Metrics {
    pub requests_total: AtomicU64,
    pub blocked_total: AtomicU64,
    pub errors_total: AtomicU64,
    pub dns_queries_total: AtomicU64,
    pub dns_blocked_total: AtomicU64,
    pub dns_cached_total: AtomicU64,
    pub dns_errors_total: AtomicU64,
    pub images_processed_total: AtomicU64,
}

impl Metrics {
    fn counters(&self) -> [(&'static str, Option<&'static str>, &AtomicU64); 8] {
        [
            ("requests_total", None, &self.requests_total),
            ("blocked_total", None, &self.blocked_total),
            ("errors_total", None, &self.errors_total),
            ("dns_queries_total", Some("queries"), &self.dns_queries_total),
            ("dns_blocked_total", Some("blocked"), &self.dns_blocked_total),
            ("dns_cached_total", Some("cached"), &self.dns_cached_total),
            ("dns_errors_total", Some("errors"), &self.dns_errors_total),
            ("images_processed_total", None, &self.images_processed_total),
        ]
    }

    pub fn view(&self) -> serde_json::Value {
        let map: serde_json::Map<String, serde_json::Value> = self
            .counters()
            .iter()
            .map(|(long, _, a)| ((*long).to_string(), json!(a.load(Ordering::Relaxed))))
            .collect();
        serde_json::Value::Object(map)
    }

    pub fn dns_view(&self) -> serde_json::Value {
        let map: serde_json::Map<String, serde_json::Value> = self
            .counters()
            .iter()
            .filter_map(|(_, short, a)| {
                short.map(|s| (s.to_string(), json!(a.load(Ordering::Relaxed))))
            })
            .collect();
        serde_json::Value::Object(map)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventKind {
    Blocked,
    Error,
    Info,
}

impl EventKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EventKind::Blocked => "blocked",
            EventKind::Error => "error",
            EventKind::Info => "info",
        }
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Event {
    pub ts_ms: u64,
    pub kind: EventKind,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<String>,
}

pub const DEFAULT_RETENTION_HOURS: u32 = 24;
pub const DEFAULT_LOG_ROTATE_HOURS: u32 = 24;
pub const MAX_RETENTION_HOURS: u32 = 168;
pub const MAX_LOG_ROTATE_HOURS: u32 = 2160;

#[derive(Clone, Copy, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct StatsOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_hours: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_rotate_hours: Option<u32>,
}

impl StatsOverrides {
    /// Parse a raw settings update. Callers (the web app) hand bytes here and
    /// render the result; stats decides what is valid.
    pub fn parse(body: &[u8]) -> Result<Self, String> {
        serde_json::from_slice(body).map_err(|e| format!("bad stats config: {e}"))
    }

    fn validate(&self) -> Result<(), String> {
        if self.retention_hours.is_some_and(|h| !(1..=MAX_RETENTION_HOURS).contains(&h)) {
            return Err(format!("retention_hours must be 1..={MAX_RETENTION_HOURS}"));
        }
        if self.log_rotate_hours.is_some_and(|h| !(1..=MAX_LOG_ROTATE_HOURS).contains(&h)) {
            return Err(format!("log_rotate_hours must be 1..={MAX_LOG_ROTATE_HOURS}"));
        }
        Ok(())
    }
}

pub struct StaticInfo {
    pub listen: String,
    pub started: Instant,
}

pub struct SharedState {
    pub metrics: Metrics,
    pub history: History,
    log_actions: bool,
    log_requests: bool,
    ui: broadcast::Sender<UiMsg>,
    /// The seq of the next record. Kept locked until the record is on its way to
    /// the log and the dashboard, so both get records in seq order.
    next_seq: Mutex<u64>,
    errors: ErrorLog,
    request_log: Option<RotatingLog>,
    query_log: Option<RotatingLog>,
    settings_store: Option<OverrideStore<StatsOverrides>>,
    log_rotate_hours: std::sync::atomic::AtomicU32,
    stats_exclusions: Option<StatsExclusions>,
    recorder: Arc<Recorder>,
    pub info: StaticInfo,
}

impl SharedState {
    pub fn new(info: StaticInfo, logging: &LoggingConfig) -> Self {
        let (ui, _) = broadcast::channel(1024);
        Self {
            metrics: Metrics::default(),
            history: History::new(),
            log_actions: logging.log_actions,
            log_requests: logging.log_requests,
            ui,
            next_seq: Mutex::new(1),
            errors: ErrorLog::memory(),
            request_log: None,
            query_log: None,
            settings_store: None,
            log_rotate_hours: std::sync::atomic::AtomicU32::new(DEFAULT_LOG_ROTATE_HOURS),
            stats_exclusions: None,
            recorder: Arc::default(),
            info,
        }
    }

    pub fn with_error_log(mut self, path: PathBuf) -> Self {
        self.errors = ErrorLog::load(path);
        self
    }

    /// Wire persistence under a data root: rotating logs go to `<dir>/logs/`,
    /// the stats settings file to `<dir>/settings/`. Both subfolders are created
    /// up front so the log writer threads have somewhere to append.
    pub fn with_data_dir(mut self, dir: &std::path::Path) -> Self {
        let logs = dir.join("logs");
        let settings = dir.join("settings");
        let _ = std::fs::create_dir_all(&logs);
        let _ = std::fs::create_dir_all(&settings);
        tidy_logs(&logs);
        self = self.with_error_log(logs.join("error-log.jsonl"));
        let store = OverrideStore::new(settings.join("stats-settings.json"));
        // On first run, write the full default stats settings; an existing file
        // is used as-is.
        store.ensure(&StatsOverrides {
            retention_hours: Some(DEFAULT_RETENTION_HOURS),
            log_rotate_hours: Some(DEFAULT_LOG_ROTATE_HOURS),
        });
        let saved: StatsOverrides = store.load();
        let saved = saved.validate().map_or_else(
            |e| {
                tracing::warn!(error = %e, "stats settings file not valid, using the defaults");
                StatsOverrides::default()
            },
            |()| saved,
        );
        let retention = saved.retention_hours.unwrap_or(DEFAULT_RETENTION_HOURS);
        let rotate = saved.log_rotate_hours.unwrap_or(DEFAULT_LOG_ROTATE_HOURS);
        self.history.set_retention_hours(retention);
        self.log_rotate_hours = std::sync::atomic::AtomicU32::new(rotate);
        self.request_log = Some(RotatingLog::open(logs.join("request-log.jsonl"), rotate));
        self.query_log = Some(RotatingLog::open(logs.join("query-log.jsonl"), rotate));
        // A seq is a row's identity in the UI, but the counter only lives in this
        // process. Restarting from 1 would hand out seqs the logs already contain.
        // Resume above what is already on disk. Records are appended in seq
        // order, so the newest line carries the highest seq.
        let on_disk = [&self.request_log, &self.query_log]
            .into_iter()
            .flatten()
            .filter_map(|log| line_seq(log.page(None, 1, line_seq).first()?))
            .max()
            .unwrap_or(0);
        self.next_seq = Mutex::new(on_disk + 1);
        self.settings_store = Some(store);
        self.stats_exclusions =
            Some(StatsExclusions::load(settings.join("stats-excluded-domains.conf")));
        self
    }

    /// True if `host` is on the stats-exclusion list — its traffic must not be
    /// counted, recorded, or broadcast.
    pub fn stats_excluded(&self, host: &str) -> bool {
        self.stats_exclusions.as_ref().is_some_and(|s| s.excludes(host))
    }

    /// The stats-exclusion store, if persistence is wired up (it is whenever the
    /// data dir was set). Used by the admin API to list/add/remove domains.
    pub fn stats_exclusions(&self) -> Option<&StatsExclusions> {
        self.stats_exclusions.as_ref()
    }

    pub fn stats_settings(&self) -> StatsOverrides {
        StatsOverrides {
            retention_hours: Some(self.history.retention_hours()),
            log_rotate_hours: Some(self.log_rotate_hours.load(Ordering::Relaxed)),
        }
    }

    pub fn apply_stats_settings(&self, change: StatsOverrides) -> Result<(), String> {
        change.validate()?;
        let current = self.stats_settings();
        let merged = StatsOverrides {
            retention_hours: change.retention_hours.or(current.retention_hours),
            log_rotate_hours: change.log_rotate_hours.or(current.log_rotate_hours),
        };
        if let Some(store) = &self.settings_store {
            store.save(&merged)?;
        }
        if let Some(h) = change.retention_hours {
            self.history.set_retention_hours(h);
        }
        if let Some(h) = change.log_rotate_hours {
            self.log_rotate_hours.store(h, Ordering::Relaxed);
            for log in [&self.request_log, &self.query_log].into_iter().flatten() {
                log.set_rotate_hours(h);
            }
        }
        Ok(())
    }

    pub fn count(&self, metric: Metric, domain: &str) {
        debug_assert!(
            !matches!(metric, Metric::Blocked | Metric::DnsBlocked),
            "denials go through count_block, which pairs the traffic bump"
        );
        if self.stats_excluded(domain) {
            return;
        }
        self.bump(metric, domain);
    }

    pub fn count_block(&self, blocked: Metric, domain: &str) {
        if self.stats_excluded(domain) {
            return;
        }
        let traffic = match blocked {
            Metric::Blocked => Metric::Requests,
            Metric::DnsBlocked => Metric::DnsQueries,
            other => {
                debug_assert!(false, "count_block on non-block metric {other:?}");
                return;
            }
        };
        self.bump(traffic, "");
        self.bump(blocked, domain);
    }

    fn bump(&self, metric: Metric, domain: &str) {
        let counter = match metric {
            Metric::Requests => &self.metrics.requests_total,
            Metric::Blocked => &self.metrics.blocked_total,
            Metric::Errors => &self.metrics.errors_total,
            Metric::DnsQueries => &self.metrics.dns_queries_total,
            Metric::DnsBlocked => &self.metrics.dns_blocked_total,
            Metric::DnsCached => &self.metrics.dns_cached_total,
            Metric::ImagesProcessed => &self.metrics.images_processed_total,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        self.history.record(metric, domain);
    }

    pub fn record_dns_error(&self, domain: &str, cause: &str) {
        if self.stats_excluded(domain) {
            return;
        }
        self.metrics.dns_errors_total.fetch_add(1, Ordering::Relaxed);
        self.log_event(EventKind::Error, format!("dns {domain}: {cause}"));
    }

    pub fn reset_stats(&self) {
        for (_, _, c) in self.metrics.counters() {
            c.store(0, Ordering::Relaxed);
        }
        self.history.reset();
    }

    pub fn log_actions(&self) -> bool {
        self.log_actions
    }

    pub fn subscribe_ui(&self) -> broadcast::Receiver<UiMsg> {
        self.ui.subscribe()
    }

    fn ui_connected(&self) -> bool {
        self.ui.receiver_count() > 0
    }

    pub fn log_event(&self, kind: EventKind, message: impl Into<String>) {
        let trace = (kind == EventKind::Error)
            .then(std::backtrace::Backtrace::capture)
            .filter(|b| b.status() == std::backtrace::BacktraceStatus::Captured)
            .map(|b| b.to_string());
        let event = Event { ts_ms: now_ms(), kind, message: message.into(), trace };
        if kind == EventKind::Error {
            // Every error also goes to the terminal — the dashboard's error count
            // is otherwise the only place it shows up. Blocked/Info stay quiet.
            tracing::error!("{}", event.message);
            self.errors.push(&event);
        }
        if self.ui_connected() {
            let _ = self.ui.send(UiMsg::Event(Arc::new(event)));
        }
    }

    pub fn error_log(&self) -> Vec<Event> {
        self.errors.snapshot()
    }

    pub fn clear_error_log(&self) -> usize {
        self.errors.clear()
    }

    pub fn record_forwarded(self: &Arc<Self>, facts: RequestFacts<'_>, status: u16, ech: bool) -> Exchange {
        self.begin(RequestKind::Forwarded, facts, status, String::new(), ech)
    }

    pub fn record_blocked(self: &Arc<Self>, facts: RequestFacts<'_>, blocked_by: &str) -> Exchange {
        self.begin(RequestKind::Blocked, facts, 0, blocked_by.to_string(), false)
    }

    pub fn record_failed(self: &Arc<Self>, facts: RequestFacts<'_>, error: &str) -> Exchange {
        self.begin(RequestKind::Failed, facts, 0, error.to_string(), false)
    }

    /// Start a capture for a dashboard page, with the filter it sent. The
    /// capture lasts as long as the returned stream does.
    pub fn start_capture(&self, filter: &[u8]) -> std::result::Result<CaptureStream, CaptureError> {
        self.recorder.start(filter)
    }

    /// A request arrived. A capture takes it whatever the log settings and the
    /// stats exclusions say.
    pub fn capture(&self, facts: &CaptureFacts<'_>) -> Recording {
        self.recorder.capture(facts)
    }

    pub fn record_dns(&self, mut record: DnsRecord) {
        self.recorder.dns(&record);
        if !self.log_requests || self.stats_excluded(&record.domain) {
            return;
        }
        let mut next_seq = self.next_seq.lock().expect("seq lock");
        record.seq = *next_seq;
        *next_seq += 1;
        if let Some(log) = &self.query_log {
            if let Ok(line) = serde_json::to_string(&record) {
                log.append(record.ts_ms, line);
            }
        }
        if self.ui_connected() {
            let _ = self.ui.send(UiMsg::Dns(Arc::new(record)));
        }
    }

    /// Open a tunnel record. The caller keeps the exchange to report the close.
    pub fn record_tunnel(
        self: &Arc<Self>,
        facts: RequestFacts<'_>,
        attribution: &str,
    ) -> Exchange {
        self.begin(RequestKind::Tunnel, facts, 0, attribution.to_string(), false)
    }

    // Open a request record. The exchange stays inert (broadcasts nothing) when
    // logging is off, or when nothing would consume the record — no live
    // dashboard and no persistence.
    fn begin(
        self: &Arc<Self>,
        kind: RequestKind,
        facts: RequestFacts<'_>,
        status: u16,
        blocked_by: String,
        ech: bool,
    ) -> Exchange {
        let live = self.ui_connected();
        let persist = self.request_log.is_some();
        if !self.log_requests || (!live && !persist) || self.stats_excluded(facts.host) {
            return Exchange { state: self.clone(), seq: 0, live: false };
        }
        let mut next_seq = self.next_seq.lock().expect("seq lock");
        let seq = *next_seq;
        *next_seq += 1;
        let record = RequestRecord {
            seq,
            ts_ms: now_ms(),
            method: facts.method.to_string(),
            status,
            kind,
            req_type: facts.req_type.to_string(),
            url: facts.url.to_string(),
            blocked_by,
            ech,
        };
        if let Some(log) = &self.request_log {
            if let Ok(line) = serde_json::to_string(&record) {
                log.append(record.ts_ms, line);
            }
        }
        if live {
            let _ = self.ui.send(UiMsg::Request(Arc::new(record)));
        }
        drop(next_seq);
        Exchange { state: self.clone(), seq, live }
    }

    /// A page of persisted request records, newest first. `before` is the
    /// exclusive upper bound on `seq` (pass the smallest seq already shown to
    /// walk backwards); `None` starts at the newest record. Reads the disk, so
    /// not for an async thread.
    pub fn request_page(&self, before: Option<u64>, limit: usize) -> Vec<RequestRecord> {
        let Some(log) = &self.request_log else { return Vec::new() };
        log.page(before, limit, line_seq)
            .iter()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }

    /// A page of persisted DNS query records, newest first. Cursor semantics
    /// match [`request_page`].
    pub fn query_page(&self, before: Option<u64>, limit: usize) -> Vec<DnsRecord> {
        let Some(log) = &self.query_log else { return Vec::new() };
        log.page(before, limit, line_seq)
            .iter()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }

    pub fn uptime_secs(&self) -> u64 {
        self.info.started.elapsed().as_secs()
    }
}

/// A request in the log whose row a later report can still update. Nothing
/// reported here is persisted: the log line was already written, so this only
/// updates a watching dashboard.
pub struct Exchange {
    state: Arc<SharedState>,
    seq: u64,
    live: bool,
}

impl Exchange {
    /// Report the names of what Adblock put into the page.
    pub fn injected(&self, scriptlets: String, blur: String) {
        if self.live {
            let _ = self.state.ui.send(UiMsg::Injected { seq: self.seq, scriptlets, blur });
        }
    }

    /// Report that an open tunnel finished, `ms` after it opened.
    pub fn closed(&self, ms: u64) {
        if self.live {
            let _ = self.state.ui.send(UiMsg::Closed { seq: self.seq, ms });
        }
    }
}

/// Pull the `seq` out of a raw JSONL log line without fully deserializing it —
/// used to page records by cursor.
fn line_seq(line: &str) -> Option<u64> {
    #[derive(serde::Deserialize)]
    struct Line {
        seq: u64,
    }
    serde_json::from_str::<Line>(line).ok().map(|l| l.seq)
}

/// Close the log folder and the logs from before to other users, as they hold
/// every address visited. Delete the body log that older versions kept.
fn tidy_logs(dir: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let report = |path: &std::path::Path, result: std::io::Result<()>| {
        if let Err(e) = result.or_else(|e| match e.kind() {
            std::io::ErrorKind::NotFound => Ok(()),
            _ => Err(e),
        }) {
            tracing::warn!(error = %e, path = %path.display(), "tidying logs");
        }
    };
    for name in ["request-detail.jsonl", "request-detail.old.jsonl"] {
        let path = dir.join(name);
        report(&path, std::fs::remove_file(&path));
    }
    report(dir, std::fs::set_permissions(dir, PermissionsExt::from_mode(0o700)));
    for name in [
        "request-log.jsonl",
        "request-log.old.jsonl",
        "query-log.jsonl",
        "query-log.old.jsonl",
        "error-log.jsonl",
    ] {
        let path = dir.join(name);
        report(&path, std::fs::set_permissions(&path, PermissionsExt::from_mode(0o600)));
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
pub use test_support::UiObserver;

#[cfg(test)]
mod test_support {
    use super::*;

    impl SharedState {
        pub fn observe(&self) -> UiObserver {
            UiObserver {
                rx: self.subscribe_ui(),
                records: Vec::new(),
                injected: Vec::new(),
                dns: Vec::new(),
                events: Vec::new(),
            }
        }

        /// Block until every queued log line has hit disk. Writes now happen on
        /// a background thread, so a test reading the files must wait first.
        pub fn flush_logs(&self) {
            for log in [&self.request_log, &self.query_log].into_iter().flatten() {
                log.flush();
            }
            self.errors.flush();
        }
    }

    pub struct UiObserver {
        rx: broadcast::Receiver<UiMsg>,
        records: Vec<RequestRecord>,
        injected: Vec<(u64, String, String)>,
        dns: Vec<DnsRecord>,
        events: Vec<Event>,
    }

    impl UiObserver {
        fn pump(&mut self) {
            while let Ok(msg) = self.rx.try_recv() {
                match msg {
                    UiMsg::Request(r) => self.records.push((*r).clone()),
                    UiMsg::Injected { seq, scriptlets, blur } => {
                        self.injected.push((seq, scriptlets, blur));
                    }
                    UiMsg::Closed { .. } => {}
                    UiMsg::Dns(d) => self.dns.push((*d).clone()),
                    UiMsg::Event(e) => self.events.push((*e).clone()),
                }
            }
        }

        pub fn records(&mut self) -> Vec<RequestRecord> {
            self.pump();
            self.records.clone()
        }

        /// Each page's `(seq, scriptlets, blur)`.
        pub fn injected(&mut self) -> Vec<(u64, String, String)> {
            self.pump();
            self.injected.clone()
        }

        pub fn dns(&mut self) -> Vec<DnsRecord> {
            self.pump();
            self.dns.clone()
        }

        pub fn events(&mut self) -> Vec<Event> {
            self.pump();
            self.events.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(url: &str) -> RequestFacts<'_> {
        let host = url.split("://").nth(1).and_then(|r| r.split('/').next()).unwrap_or("");
        RequestFacts { method: "GET", req_type: "document", url, host }
    }

    fn state() -> Arc<SharedState> {
        let info = StaticInfo {
            listen: String::new(),
            started: Instant::now(),
        };
        let logging = LoggingConfig {
            level: "info".into(),
            log_actions: true,
            log_requests: true,
            ..Default::default()
        };
        Arc::new(SharedState::new(info, &logging))
    }

    #[test]
    fn no_subscriber_means_no_recording() {
        let s = state();
        let ex = s.record_forwarded(doc("https://a.example/"), 200, false);
        assert!(!ex.live, "inert without a subscriber");
        s.log_event(EventKind::Info, "dropped");
        let mut obs = s.observe();
        assert!(obs.records().is_empty());
        assert!(obs.events().is_empty());
    }

    #[test]
    fn records_stream_in_order_with_their_kinds() {
        let s = state();
        let mut obs = s.observe();
        s.record_forwarded(doc("https://ok.example/"), 200, false);
        s.record_blocked(
            RequestFacts { method: "GET", req_type: "image", url: "https://ads.example/x", host: "ads.example" },
            "||ads.example^",
        );
        s.record_tunnel(
            RequestFacts { method: "CONNECT", req_type: "tunnel-mitm", url: "https://t.example/", host: "t.example" },
            "",
        );
        s.record_failed(doc("https://down.example/"), "upstream down.example: dns");

        let got = obs.records();
        assert_eq!(got.len(), 4, "everything streamed, oldest-first");
        assert_eq!(got[0].url, "https://ok.example/");
        assert_eq!(got[1].kind, RequestKind::Blocked);
        assert_eq!(got[2].kind, RequestKind::Tunnel);
        assert_eq!(got[3].kind, RequestKind::Failed);
        assert_eq!(got[3].blocked_by, "upstream down.example: dns");
    }

    #[test]
    fn ech_flag_rides_the_forwarded_record() {
        let s = state();
        let mut obs = s.observe();
        s.record_forwarded(doc("https://secret.example/"), 200, true);
        let got = obs.records();
        assert_eq!(got.len(), 1);
        assert!(got[0].ech, "the ECH tag must survive onto the streamed record");
        let v = serde_json::to_value(&got[0]).unwrap();
        assert_eq!(v["ech"], true);
    }

    #[test]
    fn injected_names_reach_the_dashboard_under_their_records_seq() {
        let s = state();
        let mut obs = s.observe();
        s.record_forwarded(doc("https://a.example/"), 200, false);
        let b = s.record_forwarded(doc("https://b.example/"), 200, false);
        b.injected("set-constant.js, json-prune.js".into(), String::new());

        assert_eq!(
            obs.injected(),
            [(b.seq, "set-constant.js, json-prune.js".to_string(), String::new())]
        );
    }

    #[test]
    fn records_serialize_under_the_names_the_dashboard_reads() {
        let v = serde_json::to_value(RequestRecord::default()).unwrap();
        assert!(v.get("type").is_some(), "the dashboard keys the type column on 'type'");
        assert_eq!(v["kind"], "forwarded", "kind serializes lowercase");
    }

    #[test]
    fn log_lines_with_fields_this_version_dropped_still_load() {
        let old = r#"{"seq":7,"ts_ms":1,"url":"https://a.example/","req_body":"x","scriptlets":"y"}"#;
        let r: RequestRecord = serde_json::from_str(old).unwrap();
        assert_eq!((r.seq, r.url.as_str()), (7, "https://a.example/"));
    }

    #[test]
    fn count_bumps_the_lifetime_counter_and_resets_clear_it() {
        let s = state();
        s.count(Metric::Requests, "a.example");
        s.count(Metric::Requests, "b.example");
        s.count_block(Metric::DnsBlocked, "ads.example");
        assert_eq!(s.metrics.requests_total.load(Ordering::Relaxed), 2);
        assert_eq!(s.metrics.dns_blocked_total.load(Ordering::Relaxed), 1);
        let snap = s.history.snapshot();
        assert_eq!(snap.totals[Metric::Requests.index()], 2);
        assert_eq!(snap.top_blocked, vec![("ads.example".to_string(), 1)]);

        s.reset_stats();
        assert_eq!(s.metrics.requests_total.load(Ordering::Relaxed), 0);
        assert_eq!(s.history.snapshot().totals[Metric::Requests.index()], 0);
    }

    #[test]
    fn count_block_pairs_the_traffic_bump_and_attributes_only_top_blocked() {
        let s = state();
        s.count_block(Metric::Blocked, "ads.example");
        s.count_block(Metric::DnsBlocked, "tracker.example");
        assert_eq!(s.metrics.requests_total.load(Ordering::Relaxed), 1);
        assert_eq!(s.metrics.blocked_total.load(Ordering::Relaxed), 1);
        assert_eq!(s.metrics.dns_queries_total.load(Ordering::Relaxed), 1);
        assert_eq!(s.metrics.dns_blocked_total.load(Ordering::Relaxed), 1);
        let snap = s.history.snapshot();
        assert!(snap.top_queried.is_empty(), "blocked domains must not pad top-queried");
        assert_eq!(snap.top_blocked.len(), 2);
    }

    #[test]
    fn dns_records_reach_a_live_subscriber_only() {
        let s = state();
        s.record_dns(DnsRecord {
            seq: 0,
            ts_ms: 0,
            domain: "dropped.example".into(),
            qtype: "A".into(),
            outcome: DnsOutcome::Resolved,
            rcode: "NOERROR".into(),
            answers: String::new(),
            upstream: String::new(),
            ech: false,
            blocked_by: String::new(),
            elapsed_ms: 0,
            proxy: false,
        });
        let mut obs = s.observe();
        assert!(obs.dns().is_empty());
        s.record_dns(DnsRecord {
            seq: 0,
            ts_ms: 0,
            domain: "kept.example".into(),
            qtype: "HTTPS".into(),
            outcome: DnsOutcome::Resolved,
            rcode: "NOERROR".into(),
            answers: String::new(),
            upstream: "1.1.1.1".into(),
            ech: true,
            blocked_by: String::new(),
            elapsed_ms: 1,
            proxy: true,
        });
        let got = obs.dns();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].domain, "kept.example");
        assert!(got[0].ech);
    }

    #[test]
    fn events_reach_a_live_subscriber() {
        let s = state();
        let mut obs = s.observe();
        s.log_event(EventKind::Error, "boom");
        let events = obs.events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, EventKind::Error);
        assert_eq!(events[0].message, "boom");
    }

    #[test]
    fn event_wire_format_omits_absent_trace_and_reads_old_lines() {
        let e = Event { ts_ms: 1, kind: EventKind::Error, message: "boom".into(), trace: None };
        let json = serde_json::to_string(&e).unwrap();
        assert!(!json.contains("trace"), "absent trace must not serialize: {json}");
        let old: Event =
            serde_json::from_str(r#"{"ts_ms":1,"kind":"error","message":"boom"}"#).unwrap();
        assert_eq!(old.trace, None);
        let e = Event { trace: Some("at main.rs:1".into()), ..old };
        let back: Event = serde_json::from_str(&serde_json::to_string(&e).unwrap()).unwrap();
        assert_eq!(back.trace.as_deref(), Some("at main.rs:1"));
    }

    fn state_with_log(path: &std::path::Path) -> Arc<SharedState> {
        let info = StaticInfo {
            listen: String::new(),
            started: Instant::now(),
        };
        let logging = LoggingConfig {
            level: "info".into(),
            log_actions: true,
            log_requests: true,
            ..Default::default()
        };
        Arc::new(SharedState::new(info, &logging).with_error_log(path.to_path_buf()))
    }

    #[test]
    fn error_events_persist_across_restarts_unlike_everything_else() {
        let path = std::env::temp_dir().join("proxy-state-errlog-test.jsonl");
        let _ = std::fs::remove_file(&path);

        let s = state_with_log(&path);
        s.log_event(EventKind::Error, "boom");
        s.log_event(EventKind::Info, "chatter");
        s.log_event(EventKind::Error, "boom again");
        let errs = s.error_log();
        assert_eq!(errs.len(), 2);
        assert_eq!(errs[0].message, "boom");
        assert!(errs.iter().all(|e| e.kind == EventKind::Error));
        s.flush_logs();

        let s2 = state_with_log(&path);
        let errs = s2.error_log();
        assert_eq!(errs.len(), 2);
        assert_eq!(errs[1].message, "boom again");

        assert_eq!(s2.clear_error_log(), 2);
        assert!(s2.error_log().is_empty());
        s2.flush_logs();
        assert!(state_with_log(&path).error_log().is_empty());
    }

    #[test]
    fn the_error_log_stays_bounded_in_memory_and_on_disk() {
        let path = std::env::temp_dir().join("proxy-state-errlog-bound-test.jsonl");
        let _ = std::fs::remove_file(&path);
        let s = state_with_log(&path);
        for i in 0..700 {
            s.log_event(EventKind::Error, format!("e{i}"));
        }
        let errs = s.error_log();
        assert_eq!(errs.len(), errors::ERROR_LOG_CAP);
        assert_eq!(errs.last().unwrap().message, "e699");
        s.flush_logs();
        let lines = std::fs::read_to_string(&path).unwrap().lines().count();
        assert!(lines < errors::ERROR_LOG_CAP * 2, "file must compact: {lines} lines");
        let errs = state_with_log(&path).error_log();
        assert_eq!(errs.len(), errors::ERROR_LOG_CAP);
        assert_eq!(errs[0].message, "e400");
    }

    #[test]
    fn request_and_dns_records_persist_without_a_dashboard() {
        let dir = std::env::temp_dir().join("proxy-stats-durable-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let info = StaticInfo {
            listen: String::new(),
            started: Instant::now(),
        };
        let logging =
            LoggingConfig { level: "info".into(), log_actions: true, log_requests: true, ..Default::default() };
        let s = Arc::new(SharedState::new(info, &logging).with_data_dir(&dir));

        s.record_forwarded(doc("https://kept.example/"), 200, false);
        s.record_dns(DnsRecord {
            seq: 0,
            ts_ms: now_ms(),
            domain: "kept-dns.example".into(),
            qtype: "A".into(),
            outcome: DnsOutcome::Resolved,
            rcode: "NOERROR".into(),
            answers: String::new(),
            upstream: "1.1.1.1".into(),
            ech: false,
            blocked_by: String::new(),
            elapsed_ms: 1,
            proxy: false,
        });
        s.flush_logs(); // writes land on a background thread; wait for them
        let logs = dir.join("logs");
        let requests = std::fs::read_to_string(logs.join("request-log.jsonl")).unwrap();
        assert!(requests.contains("https://kept.example/"), "log: {requests}");
        let queries = std::fs::read_to_string(logs.join("query-log.jsonl")).unwrap();
        assert!(queries.contains("kept-dns.example"), "log: {queries}");

        // The read accessors serve the persisted records back.
        let page = s.request_page(None, 100);
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].url, "https://kept.example/");
        assert_eq!(s.query_page(None, 100).len(), 1);

        let mut obs = s.observe();
        s.record_forwarded(doc("https://both.example/"), 200, false);
        assert_eq!(obs.records().len(), 1);
        s.flush_logs();
        assert_eq!(
            std::fs::read_to_string(logs.join("request-log.jsonl")).unwrap().lines().count(),
            2
        );
    }

    // A restart must not reissue seqs the logs already hold — the dashboard
    // would take a new row for one it already shows.
    #[test]
    fn seqs_resume_above_the_records_already_on_disk() {
        let dir = std::env::temp_dir().join("proxy-stats-seq-resume-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let info = || StaticInfo {
            listen: String::new(),
            started: Instant::now(),
        };
        let logging =
            LoggingConfig { level: "info".into(), log_actions: true, log_requests: true, ..Default::default() };

        let s = Arc::new(SharedState::new(info(), &logging).with_data_dir(&dir));
        let first_seq = s.record_forwarded(doc("https://one.example/"), 200, false).seq;
        s.flush_logs();

        // Restart: a fresh state over the same data dir.
        let s2 = Arc::new(SharedState::new(info(), &logging).with_data_dir(&dir));
        let second = s2.record_tunnel(
            RequestFacts {
                method: "CONNECT",
                req_type: "tunnel",
                url: "https://two.example/",
                host: "two.example",
            },
            "",
        );
        assert!(second.seq > first_seq, "restart reissued seq {}", second.seq);
    }

    #[test]
    fn excluded_domains_stay_out_of_counters_history_and_logs() {
        let dir = std::env::temp_dir().join("proxy-stats-exclude-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let info = StaticInfo {
            listen: String::new(),
            started: Instant::now(),
        };
        let logging =
            LoggingConfig { level: "info".into(), log_actions: true, log_requests: true, ..Default::default() };
        let s = Arc::new(SharedState::new(info, &logging).with_data_dir(&dir));
        s.stats_exclusions().unwrap().add("noise.example").unwrap();

        // Counters skip the excluded host (and its subdomains) but keep the rest.
        s.count(Metric::Requests, "api.noise.example"); // excluded → ignored
        s.count(Metric::Requests, "kept.example");
        assert_eq!(s.metrics.requests_total.load(Ordering::Relaxed), 1);

        // A block on the excluded host is dropped whole — no traffic bump either.
        s.count_block(Metric::Blocked, "noise.example");
        assert_eq!(s.metrics.blocked_total.load(Ordering::Relaxed), 0);
        assert_eq!(s.metrics.requests_total.load(Ordering::Relaxed), 1);
        // A block on a kept host still pairs a traffic bump with the block bump.
        s.count_block(Metric::Blocked, "ads.example");
        assert_eq!(s.metrics.blocked_total.load(Ordering::Relaxed), 1);
        assert_eq!(s.metrics.requests_total.load(Ordering::Relaxed), 2);

        // Top-domain tables omit the excluded host.
        let snap = s.history.snapshot();
        assert!(snap.top_queried.iter().any(|(d, _)| d == "kept.example"));
        assert!(snap.top_queried.iter().all(|(d, _)| d != "api.noise.example"));

        // Neither the request log nor the query log records the excluded host.
        drop(s.record_forwarded(
            RequestFacts { method: "GET", req_type: "document", url: "https://noise.example/x", host: "noise.example" },
            200,
            false,
        ));
        s.record_forwarded(doc("https://kept.example/"), 200, false);
        for domain in ["noise.example", "keep.example"] {
            s.record_dns(DnsRecord {
                seq: 0,
                ts_ms: now_ms(),
                domain: domain.into(),
                qtype: "A".into(),
                outcome: DnsOutcome::Resolved,
                rcode: "NOERROR".into(),
                answers: String::new(),
                upstream: "1.1.1.1".into(),
                ech: false,
                blocked_by: String::new(),
                elapsed_ms: 1,
                proxy: false,
            });
        }
        s.record_dns_error("api.noise.example", "timed out");
        s.record_dns_error("down.example", "timed out");
        assert_eq!(s.metrics.dns_errors_total.load(Ordering::Relaxed), 1);
        let errors: Vec<String> = s.error_log().into_iter().map(|e| e.message).collect();
        assert_eq!(errors, ["dns down.example: timed out"]);

        s.flush_logs();
        let logs = dir.join("logs");
        let requests = std::fs::read_to_string(logs.join("request-log.jsonl")).unwrap();
        assert!(requests.contains("kept.example") && !requests.contains("noise.example"), "req log: {requests}");
        let queries = std::fs::read_to_string(logs.join("query-log.jsonl")).unwrap();
        assert!(queries.contains("keep.example") && !queries.contains("noise.example"), "query log: {queries}");
    }

    #[test]
    fn stats_settings_validate_persist_and_apply_live() {
        let dir = std::env::temp_dir().join("proxy-stats-settings-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let info = StaticInfo {
            listen: String::new(),
            started: Instant::now(),
        };
        let logging =
            LoggingConfig { level: "info".into(), log_actions: true, log_requests: true, ..Default::default() };
        let s = SharedState::new(info, &logging).with_data_dir(&dir);

        let got = s.stats_settings();
        assert_eq!(got.retention_hours, Some(DEFAULT_RETENTION_HOURS));
        assert_eq!(got.log_rotate_hours, Some(DEFAULT_LOG_ROTATE_HOURS));

        assert!(s
            .apply_stats_settings(StatsOverrides {
                retention_hours: Some(0),
                log_rotate_hours: None
            })
            .is_err());
        assert!(s
            .apply_stats_settings(StatsOverrides {
                retention_hours: None,
                log_rotate_hours: Some(MAX_LOG_ROTATE_HOURS + 1)
            })
            .is_err());
        assert_eq!(s.stats_settings().retention_hours, Some(DEFAULT_RETENTION_HOURS));

        s.apply_stats_settings(StatsOverrides {
            retention_hours: Some(48),
            log_rotate_hours: None,
        })
        .unwrap();
        s.apply_stats_settings(StatsOverrides {
            retention_hours: None,
            log_rotate_hours: Some(168),
        })
        .unwrap();
        assert_eq!(s.history.retention_hours(), 48);
        assert_eq!(s.stats_settings().log_rotate_hours, Some(168));

        let info = StaticInfo {
            listen: String::new(),
            started: Instant::now(),
        };
        let s2 = SharedState::new(info, &logging).with_data_dir(&dir);
        assert_eq!(s2.stats_settings().retention_hours, Some(48));
        assert_eq!(s2.stats_settings().log_rotate_hours, Some(168));
    }

    #[test]
    fn a_settings_file_that_makes_no_sense_gives_the_defaults() {
        let dir = std::env::temp_dir().join("proxy-stats-bad-settings-test");
        let file = dir.join("settings/stats-settings.json");
        let logging = LoggingConfig::default();
        for bad in [
            r#"{"retention_hours":0}"#,
            r#"{"retention_hours":48,"log_rotate_hours":4000000000}"#,
            r#"{"retention_hours":48"#,
        ] {
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("settings")).unwrap();
            std::fs::write(&file, bad).unwrap();
            let info = StaticInfo { listen: String::new(), started: Instant::now() };
            let got = SharedState::new(info, &logging).with_data_dir(&dir).stats_settings();
            assert_eq!(got.retention_hours, Some(DEFAULT_RETENTION_HOURS), "{bad}");
            assert_eq!(got.log_rotate_hours, Some(DEFAULT_LOG_ROTATE_HOURS), "{bad}");
        }
    }

    #[test]
    fn logs_are_for_their_owner_only_and_the_old_body_log_is_deleted() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join("proxy-stats-private-logs-test");
        let _ = std::fs::remove_dir_all(&dir);
        let logs = dir.join("logs");
        std::fs::create_dir_all(&logs).unwrap();
        let open = |name: &str, mode| {
            std::fs::write(logs.join(name), "{}\n").unwrap();
            std::fs::set_permissions(logs.join(name), PermissionsExt::from_mode(mode)).unwrap();
        };
        open("request-log.old.jsonl", 0o644);
        open("query-log.jsonl", 0o644);
        open("request-detail.jsonl", 0o644);
        open("request-detail.old.jsonl", 0o644);

        let info = StaticInfo { listen: String::new(), started: Instant::now() };
        let s = Arc::new(
            SharedState::new(info, &LoggingConfig::default()).with_data_dir(&dir),
        );
        s.record_forwarded(doc("https://a.example/"), 200, false);
        s.log_event(EventKind::Error, "boom");
        s.flush_logs();

        let mode = |path: &std::path::Path| {
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777
        };
        assert_eq!(mode(&logs), 0o700);
        let mut names: Vec<String> = Vec::new();
        for entry in std::fs::read_dir(&logs).unwrap() {
            let path = entry.unwrap().path();
            assert_eq!(mode(&path), 0o600, "{}", path.display());
            names.push(path.file_name().unwrap().to_string_lossy().into_owned());
        }
        names.sort();
        let want =
            ["error-log.jsonl", "query-log.jsonl", "request-log.jsonl", "request-log.old.jsonl"];
        assert_eq!(names, want);
    }

    #[test]
    fn records_from_many_threads_are_logged_in_seq_order() {
        let dir = std::env::temp_dir().join("proxy-stats-order-test");
        let _ = std::fs::remove_dir_all(&dir);
        let info = StaticInfo { listen: String::new(), started: Instant::now() };
        let s = Arc::new(
            SharedState::new(info, &LoggingConfig::default()).with_data_dir(&dir),
        );
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..500 {
                        s.record_forwarded(doc("https://a.example/"), 200, false);
                    }
                });
            }
        });
        s.flush_logs();
        let seqs: Vec<u64> = s.request_page(None, 5_000).iter().map(|r| r.seq).collect();
        assert_eq!(seqs, (1..=2_000).rev().collect::<Vec<_>>());
    }

    #[test]
    fn an_inert_exchange_reports_nothing() {
        let info = StaticInfo {
            listen: String::new(),
            started: Instant::now(),
        };
        let s = Arc::new(SharedState::new(
            info,
            &LoggingConfig { level: "info".into(), log_actions: true, log_requests: false, ..Default::default() },
        ));
        let mut obs = s.observe();
        let ex = s.record_forwarded(doc("https://a.example/"), 200, false);
        ex.injected("set-constant.js".into(), String::new());
        assert!(obs.records().is_empty());
        assert!(obs.injected().is_empty());
    }

    #[test]
    fn seq_stays_monotonic_across_subscriber_churn() {
        let s = state();
        let first = {
            let _obs = s.observe();
            s.record_forwarded(doc("https://a.example/"), 200, false).seq
        };
        assert!(!s.record_forwarded(doc("https://b.example/"), 200, false).live);
        let _obs = s.observe();
        let second = s.record_forwarded(doc("https://c.example/"), 200, false).seq;
        assert!(second > first, "seq never reuses numbers across reconnects");
    }
}
