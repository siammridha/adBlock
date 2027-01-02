//! A capture: requests and responses sent to one dashboard page in full, while
//! that page asks for them.
//!
//! Nothing is kept here. What the proxy hands over waits in memory only until
//! [`CaptureStream`] has unpacked it and the page has taken it. There is no limit
//! on what may wait, because a limit would mean dropping data or slowing down
//! browsing; the page is told how much it is instead.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use bytes::Bytes;
use hyper::header::{HeaderMap, CONTENT_ENCODING, SEC_WEBSOCKET_EXTENSIONS, UPGRADE};
use hyper::{StatusCode, Version};
use serde_json::{json, Value};
use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};

use super::{now_ms, DnsRecord, RequestFacts};
use filter::Filter;

mod filter;
mod inflate;
mod stream;
mod websocket;

pub use stream::CaptureStream;

#[derive(Debug, PartialEq)]
pub enum CaptureError {
    /// Another page is capturing.
    Busy,
    /// The filter cannot be used, and why.
    Invalid(String),
}

impl std::fmt::Display for CaptureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Busy => write!(f, "another dashboard page is already capturing"),
            Self::Invalid(why) => write!(f, "{why}"),
        }
    }
}

impl std::error::Error for CaptureError {}

/// A request as the client sent it.
pub struct CaptureFacts<'a> {
    pub request: RequestFacts<'a>,
    /// The page the request came from, empty when it is not known.
    pub page: &'a str,
    pub version: Version,
    pub headers: &'a HeaderMap,
    /// The request body holds something that must not be shown. It is dropped.
    pub body_hidden: bool,
}

/// How a request ended.
#[derive(Clone, Copy, Debug, PartialEq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Forwarded,
    Blocked,
    Failed,
    /// Adblock answered it itself.
    Adblock,
    /// The client or the server went away before the end.
    Aborted,
}

/// One of the bodies of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
enum Part {
    #[serde(rename = "req")]
    Request,
    /// What the server sent.
    #[serde(rename = "resp")]
    Response,
    /// What the client got, when that is something else.
    #[serde(rename = "resp_sent")]
    Changed,
}

impl Part {
    const ALL: [Part; 3] = [Part::Request, Part::Response, Part::Changed];
}

enum Msg {
    /// Ready to go to the page as it is.
    Frame(String),
    Opened { id: u64, part: Part, encoding: String },
    Body { id: u64, part: Part, at: u64, bytes: Bytes },
    Switched { id: u64, websocket: bool, extensions: String },
    Carried { id: u64, from_client: bool, at: u64, bytes: Bytes },
    End { id: u64, head: String },
    Done,
}

impl Msg {
    fn size(&self) -> u64 {
        let len = match self {
            Self::Frame(head) | Self::End { head, .. } => head.len(),
            Self::Body { bytes, .. } | Self::Carried { bytes, .. } => bytes.len(),
            Self::Opened { .. } | Self::Switched { .. } | Self::Done => 0,
        };
        len as u64
    }
}

/// Bytes carried so far, from the client and from the server.
type Carried = Arc<[AtomicU64; 2]>;

struct Session {
    filter: Filter,
    tx: UnboundedSender<Msg>,
    /// Bytes handed over that the page has not taken yet.
    waiting: AtomicU64,
    next_id: AtomicU64,
    /// The one request a "stop after first match" capture is for was found.
    claimed: AtomicBool,
    tunnels: Mutex<HashMap<u64, Carried>>,
}

impl Session {
    fn send(&self, msg: Msg) {
        let size = msg.size();
        self.waiting.fetch_add(size, Ordering::Relaxed);
        let _ = self.tx.send(msg);
    }

    fn open_tunnels(&self) -> MutexGuard<'_, HashMap<u64, Carried>> {
        self.tunnels.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Holds the capture that is running, if one is.
#[derive(Default)]
pub(super) struct Recorder {
    session: Mutex<Option<Arc<Session>>>,
}

impl Recorder {
    /// Start a capture with the filter the page sent. It ends when the returned
    /// stream is dropped.
    pub fn start(self: &Arc<Self>, filter: &[u8]) -> Result<CaptureStream, CaptureError> {
        let filter = Filter::parse(filter)?;
        let mut slot = self.slot();
        if slot.is_some() {
            return Err(CaptureError::Busy);
        }
        let (tx, rx) = unbounded_channel();
        let session = Arc::new(Session {
            filter,
            tx,
            waiting: AtomicU64::new(0),
            next_id: AtomicU64::new(1),
            claimed: AtomicBool::new(false),
            tunnels: Mutex::default(),
        });
        *slot = Some(session.clone());
        Ok(CaptureStream::new(self.clone(), session, rx))
    }

    pub fn capture(&self, facts: &CaptureFacts<'_>) -> Recording {
        let Some(session) = self.slot().clone() else { return Recording::default() };
        let RequestFacts { method, req_type, url, host } = facts.request;
        let wanted = session.filter.wants(&facts.request, facts.page);
        if !wanted || (session.filter.first && session.claimed.swap(true, Ordering::Relaxed)) {
            return Recording::default();
        }
        let live = Live {
            id: session.next_id.fetch_add(1, Ordering::Relaxed),
            started: Instant::now(),
            session,
            body_hidden: facts.body_hidden,
            carried: Carried::default(),
            switched: AtomicBool::new(false),
            ended: AtomicBool::new(false),
        };
        live.frame(json!({
            "t": "begin",
            "ts": now_ms(),
            "method": method,
            "url": url,
            "host": host,
            "type": req_type,
            "page": facts.page,
            "version": format!("{:?}", facts.version),
            "headers": listed(facts.headers),
            "body_hidden": facts.body_hidden,
        }));
        live.open(Part::Request, facts.headers);
        Recording { live: Some(Arc::new(live)) }
    }

    pub fn dns(&self, record: &DnsRecord) {
        let Some(session) = self.slot().clone() else { return };
        if session.claimed.load(Ordering::Relaxed) || !session.filter.wants_dns(&record.domain) {
            return;
        }
        let id = session.next_id.fetch_add(1, Ordering::Relaxed);
        session.send(Msg::Frame(json!({ "t": "dns", "id": id, "record": record }).to_string()));
    }

    fn release(&self, session: &Arc<Session>) {
        let mut slot = self.slot();
        if slot.as_ref().is_some_and(|s| Arc::ptr_eq(s, session)) {
            *slot = None;
        }
    }

    fn slot(&self) -> MutexGuard<'_, Option<Arc<Session>>> {
        self.session.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Every header with its value, in order. Credentials marks a real token as
/// sensitive. None should reach this, and one that does is not shown.
fn listed(headers: &HeaderMap) -> Vec<(&str, String)> {
    let shown = |v: &hyper::header::HeaderValue| match v.is_sensitive() {
        true => "(hidden)".to_string(),
        false => String::from_utf8_lossy(v.as_bytes()).into_owned(),
    };
    headers.iter().map(|(n, v)| (n.as_str(), shown(v))).collect()
}

/// All the values of a header that may be split over several lines.
fn joined(headers: &HeaderMap, name: hyper::header::HeaderName) -> String {
    let values: Vec<_> = headers.get_all(name).iter().filter_map(|v| v.to_str().ok()).collect();
    values.join(", ")
}

/// One request being captured. Does nothing when no capture wants it, so a
/// caller reports what happens without asking first.
///
/// A clone reports about the same request. When the last one is dropped before
/// [`finish`](Self::finish), the request was cut off.
#[derive(Clone, Default)]
pub struct Recording {
    live: Option<Arc<Live>>,
}

struct Live {
    session: Arc<Session>,
    id: u64,
    started: Instant,
    body_hidden: bool,
    carried: Carried,
    /// The connection left HTTP, and its bytes are wanted.
    switched: AtomicBool,
    ended: AtomicBool,
}

impl Live {
    fn at(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    /// Add what every message about a request has.
    fn head(&self, mut head: Value) -> String {
        head["id"] = self.id.into();
        head["at"] = self.at().into();
        head.to_string()
    }

    fn frame(&self, head: Value) {
        self.session.send(Msg::Frame(self.head(head)));
    }

    fn open(&self, part: Part, headers: &HeaderMap) {
        let encoding = joined(headers, CONTENT_ENCODING);
        if !encoding.is_empty() {
            self.session.send(Msg::Opened { id: self.id, part, encoding });
        }
    }

    /// Of an upload that goes on after the answer, the rest is left out.
    fn body(&self, part: Part, bytes: Bytes) {
        if !bytes.is_empty() && !self.ended.load(Ordering::Relaxed) {
            self.session.send(Msg::Body { id: self.id, part, at: self.at(), bytes });
        }
    }

    fn finish(&self, outcome: Outcome, why: &str) {
        if self.ended.swap(true, Ordering::Relaxed) {
            return;
        }
        self.session.open_tunnels().remove(&self.id);
        let head = self.head(json!({
            "t": "end",
            "outcome": outcome,
            "why": why,
            "up": self.carried[0].load(Ordering::Relaxed),
            "down": self.carried[1].load(Ordering::Relaxed),
        }));
        self.session.send(Msg::End { id: self.id, head });
        if self.session.filter.first {
            self.session.send(Msg::Done);
        }
    }
}

impl Recording {
    /// `None` also once the page has left. A connection can outlast its capture
    /// by hours, and would go on copying its bytes for nobody.
    fn live(&self) -> Option<&Live> {
        self.live.as_deref().filter(|live| !live.session.tx.is_closed())
    }

    /// What `make` gives, which is only built when a capture wants it.
    pub fn when_wanted<T>(&self, make: impl FnOnce() -> T) -> Option<T> {
        self.live().map(|_| make())
    }

    /// A piece of the client's request body.
    pub fn request_body(&self, bytes: &Bytes) {
        if let Some(live) = self.live().filter(|live| !live.body_hidden) {
            live.body(Part::Request, bytes.clone());
        }
    }

    /// The request as it goes to the server. The caller passes the headers from
    /// before a saved login was put in, and only says that one was.
    pub fn sent(&self, method: &str, url: &str, headers: &HeaderMap, login_swapped: bool) {
        let Some(live) = self.live() else { return };
        live.frame(json!({
            "t": "sent",
            "method": method,
            "url": url,
            "headers": listed(headers),
            "swapped": login_swapped,
        }));
    }

    /// What the server answered.
    pub fn server_response(&self, status: StatusCode, version: Version, headers: &HeaderMap) {
        let Some(live) = self.live() else { return };
        live.frame(json!({
            "t": "response",
            "side": "server",
            "status": status.as_u16(),
            "version": format!("{version:?}"),
            "headers": listed(headers),
        }));
        live.open(Part::Response, headers);
    }

    /// A piece of the server's body.
    pub fn server_body(&self, bytes: &Bytes) {
        if let Some(live) = self.live() {
            live.body(Part::Response, bytes.clone());
        }
    }

    /// What the client gets. `body` is `None` when it is the server's.
    pub fn client_response(&self, status: StatusCode, headers: &HeaderMap, body: Option<&Bytes>) {
        let Some(live) = self.live() else { return };
        live.frame(json!({
            "t": "response",
            "side": "client",
            "status": status.as_u16(),
            "headers": listed(headers),
            "body": if body.is_some() { "changed" } else { "same" },
        }));
        if let Some(body) = body {
            live.open(Part::Changed, headers);
            live.body(Part::Changed, body.clone());
        }
    }

    /// The connection stopped being HTTP. `headers` are the server's.
    pub fn switched(&self, headers: &HeaderMap) {
        let Some(live) = self.live() else { return };
        live.switched.store(true, Ordering::Relaxed);
        live.session.send(Msg::Switched {
            id: live.id,
            websocket: joined(headers, UPGRADE).eq_ignore_ascii_case("websocket"),
            extensions: joined(headers, SEC_WEBSOCKET_EXTENSIONS),
        });
    }

    /// A tunnel opened that nobody can look into. Only its size is reported.
    pub fn tunnel_opened(&self) {
        if let Some(live) = self.live() {
            live.session.open_tunnels().insert(live.id, live.carried.clone());
        }
    }

    /// Bytes went through a tunnel or a connection that left HTTP.
    pub fn carried(&self, from_client: bool, bytes: &[u8]) {
        let Some(live) = self.live().filter(|_| !bytes.is_empty()) else { return };
        live.carried[usize::from(!from_client)].fetch_add(bytes.len() as u64, Ordering::Relaxed);
        if live.switched.load(Ordering::Relaxed) {
            live.session.send(Msg::Carried {
                id: live.id,
                from_client,
                at: live.at(),
                bytes: Bytes::copy_from_slice(bytes),
            });
        }
    }

    pub fn finish(&self, outcome: Outcome, why: &str) {
        if let Some(live) = self.live() {
            live.finish(outcome, why);
        }
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        self.finish(Outcome::Aborted, "");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stats::DnsOutcome;
    use hyper::header::{HeaderValue, CONTENT_TYPE};
    use std::time::Duration;

    struct Frame {
        head: Value,
        payload: Vec<u8>,
    }

    fn unpack(frame: &Bytes) -> Frame {
        let len = |at: usize| u32::from_be_bytes(frame[at..at + 4].try_into().unwrap()) as usize;
        let (head, payload) = (len(0), len(4));
        assert_eq!(frame.len(), 8 + head + payload);
        Frame {
            head: serde_json::from_slice(&frame[8..8 + head]).unwrap(),
            payload: frame[8 + head..].to_vec(),
        }
    }

    /// Everything the page would get until nothing more comes, less the status.
    async fn drain(stream: &mut CaptureStream) -> Vec<Frame> {
        let mut got = Vec::new();
        while let Ok(Some(frame)) =
            tokio::time::timeout(Duration::from_millis(100), stream.next()).await
        {
            let frame = unpack(&frame);
            if frame.head["t"] != "status" {
                got.push(frame);
            }
        }
        got
    }

    fn kinds(frames: &[Frame]) -> Vec<&str> {
        frames.iter().map(|f| f.head["t"].as_str().unwrap()).collect()
    }

    fn body(frames: &[Frame], part: &str) -> Vec<u8> {
        frames
            .iter()
            .filter(|f| f.head["t"] == "data" && f.head["part"] == part)
            .flat_map(|f| f.payload.clone())
            .collect()
    }

    fn begin(recorder: &Recorder, url: &str, headers: &HeaderMap) -> Recording {
        let host = url.split('/').nth(2).unwrap();
        recorder.capture(&CaptureFacts {
            request: RequestFacts { method: "GET", req_type: "document", url, host },
            page: "",
            version: Version::HTTP_11,
            headers,
            body_hidden: false,
        })
    }

    fn dns(domain: &str) -> DnsRecord {
        DnsRecord {
            seq: 0,
            ts_ms: 1,
            domain: domain.into(),
            qtype: "A".into(),
            outcome: DnsOutcome::Resolved,
            rcode: "NOERROR".into(),
            answers: "192.0.2.1".into(),
            upstream: String::new(),
            ech: false,
            blocked_by: String::new(),
            elapsed_ms: 3,
            proxy: false,
        }
    }

    fn encoded(encoding: &'static str) -> HeaderMap {
        HeaderMap::from_iter([(CONTENT_ENCODING, HeaderValue::from_static(encoding))])
    }

    #[tokio::test]
    async fn a_request_comes_through_with_both_versions_unpacked() {
        let recorder = Arc::new(Recorder::default());
        let mut stream = recorder.start(b"{}").unwrap();
        let rec = begin(&recorder, "http://example.com/?utm=1", &encoded("gzip"));
        rec.request_body(&inflate::tests::gzip(b"question").into());
        rec.sent("GET", "http://example.com/", &HeaderMap::new(), true);
        rec.server_response(StatusCode::OK, Version::HTTP_2, &encoded("gzip"));
        let wire = inflate::tests::gzip(b"with an ad");
        let (one, two) = wire.split_at(12);
        rec.server_body(&Bytes::copy_from_slice(one));
        rec.server_body(&Bytes::copy_from_slice(two));
        let plain = HeaderMap::from_iter([(CONTENT_TYPE, HeaderValue::from_static("text/html"))]);
        rec.client_response(StatusCode::OK, &plain, Some(&Bytes::from_static(b"without")));
        rec.finish(Outcome::Forwarded, "");
        drop(rec);

        let got = drain(&mut stream).await;
        assert_eq!(body(&got, "req"), b"question");
        assert_eq!(body(&got, "resp"), b"with an ad");
        assert_eq!(body(&got, "resp_sent"), b"without");
        let heads: Vec<_> = got.iter().filter(|f| f.head["t"] != "data").map(|f| &f.head).collect();
        assert_eq!(heads.len(), 5, "one end, though the recording was dropped after it");
        assert_eq!(heads[0]["headers"], json!([["content-encoding", "gzip"]]));
        assert_eq!(heads[1]["url"], "http://example.com/");
        assert_eq!(heads[1]["swapped"], true);
        assert_eq!(heads[2]["version"], "HTTP/2.0");
        assert_eq!(heads[3]["body"], "changed");
        assert_eq!(heads[4]["outcome"], "forwarded");
        assert_eq!(stream_waiting(&recorder), 0);
    }

    #[tokio::test]
    async fn a_body_that_ends_too_soon_is_marked() {
        let recorder = Arc::new(Recorder::default());
        let mut stream = recorder.start(b"{}").unwrap();
        let rec = begin(&recorder, "http://example.com/", &HeaderMap::new());
        rec.server_response(StatusCode::OK, Version::HTTP_11, &encoded("gzip"));
        rec.server_body(&Bytes::from_static(b"not gzip"));
        drop(rec);
        let got = drain(&mut stream).await;
        assert_eq!(kinds(&got), ["begin", "response", "data", "note", "end"]);
        assert_eq!(got[2].payload, b"not gzip");
        assert_eq!(got[3].head["note"], "raw");
        assert_eq!(got[4].head["outcome"], "aborted");
    }

    #[tokio::test]
    async fn only_one_page_captures_at_a_time() {
        let recorder = Arc::new(Recorder::default());
        let mut first = recorder.start(b"{}").unwrap();
        assert_eq!(recorder.start(b"{}").err(), Some(CaptureError::Busy));
        begin(&recorder, "http://example.com/", &HeaderMap::new());
        assert_eq!(kinds(&drain(&mut first).await), ["begin", "end"], "the first goes on");
        drop(first);
        assert!(recorder.start(b"{}").is_ok(), "closing the page frees the place");
    }

    #[tokio::test]
    async fn nothing_is_collected_without_a_capture_or_a_match() {
        let recorder = Arc::new(Recorder::default());
        assert!(begin(&recorder, "http://example.com/", &HeaderMap::new()).live.is_none());
        let mut stream = recorder.start(br#"{"site":"other.example"}"#).unwrap();
        assert!(begin(&recorder, "http://example.com/", &HeaderMap::new()).live.is_none());
        recorder.dns(&dns("example.com"));
        recorder.dns(&dns("www.other.example"));
        let got = drain(&mut stream).await;
        assert_eq!(kinds(&got), ["dns"]);
        assert_eq!(got[0].head["record"]["domain"], "www.other.example");
    }

    #[tokio::test]
    async fn stop_after_first_match_takes_one_request_and_ends() {
        let recorder = Arc::new(Recorder::default());
        let mut stream = recorder.start(br#"{"first":true}"#).unwrap();
        let rec = begin(&recorder, "http://example.com/1", &HeaderMap::new());
        assert!(begin(&recorder, "http://example.com/2", &HeaderMap::new()).live.is_none());
        assert_eq!(kinds(&drain(&mut stream).await), ["begin"], "still running");
        rec.finish(Outcome::Forwarded, "");
        assert_eq!(kinds(&drain(&mut stream).await), ["end", "done"]);
        assert!(stream.next().await.is_none());
        assert!(recorder.start(b"{}").is_ok(), "the place is free before the page closes");
    }

    #[test]
    fn a_header_marked_sensitive_is_listed_without_its_value() {
        let mut token = HeaderValue::from_static("Bearer real");
        token.set_sensitive(true);
        let headers = HeaderMap::from_iter([(hyper::header::AUTHORIZATION, token)]);
        assert_eq!(listed(&headers), [("authorization", "(hidden)".to_string())]);
    }

    #[tokio::test]
    async fn a_connection_that_outlasts_its_capture_stops_being_copied() {
        let recorder = Arc::new(Recorder::default());
        let stream = recorder.start(b"{}").unwrap();
        let rec = begin(&recorder, "http://example.com/live", &HeaderMap::new());
        rec.switched(&HeaderMap::new());
        assert!(rec.when_wanted(|| ()).is_some());
        drop(stream);
        assert!(rec.when_wanted(|| panic!("built for nobody")).is_none());
        let before = rec.live.as_ref().unwrap().session.waiting.load(Ordering::Relaxed);
        rec.carried(true, b"more");
        assert_eq!(rec.live.as_ref().unwrap().session.waiting.load(Ordering::Relaxed), before);
    }

    #[tokio::test]
    async fn websocket_messages_are_read_and_both_directions_kept_apart() {
        let recorder = Arc::new(Recorder::default());
        let mut stream = recorder.start(b"{}").unwrap();
        let rec = begin(&recorder, "http://example.com/live", &HeaderMap::new());
        rec.switched(&HeaderMap::from_iter([(UPGRADE, HeaderValue::from_static("WebSocket"))]));
        rec.carried(true, &[0x81, 0x82, 0, 0, 0, 0, b'h', b'i']);
        rec.carried(false, &[0x81, 0x05, b'h', b'e']);
        rec.finish(Outcome::Forwarded, "");
        let got = drain(&mut stream).await;
        assert_eq!(kinds(&got), ["begin", "ws", "ws", "end"]);
        assert_eq!((&got[1].head["from"], got[1].payload.as_slice()), (&json!("client"), &b"hi"[..]));
        assert_eq!(got[2].head["last"], false);
        assert_eq!((&got[3].head["up"], &got[3].head["down"]), (&json!(8), &json!(4)));
    }

    #[tokio::test]
    async fn what_a_slow_page_has_not_taken_is_counted_and_kept() {
        let recorder = Arc::new(Recorder::default());
        let mut stream = recorder.start(b"{}").unwrap();
        let rec = begin(&recorder, "http://example.com/", &HeaderMap::new());
        for _ in 0..50 {
            rec.server_body(&Bytes::from(vec![7; 100_000]));
        }
        let waiting = || stream_waiting(&recorder);
        assert!(waiting() >= 5_000_000);
        rec.finish(Outcome::Forwarded, "");
        assert_eq!(body(&drain(&mut stream).await, "resp").len(), 5_000_000);
        assert_eq!(waiting(), 0);
    }

    fn stream_waiting(recorder: &Recorder) -> u64 {
        recorder.slot().as_ref().unwrap().waiting.load(Ordering::Relaxed)
    }

    #[tokio::test]
    async fn a_tunnel_reports_its_size_while_it_is_open() {
        let recorder = Arc::new(Recorder::default());
        let mut stream = recorder.start(b"{}").unwrap();
        let rec = begin(&recorder, "https://bank.example/", &HeaderMap::new());
        rec.tunnel_opened();
        rec.carried(true, b"12345");
        let status = loop {
            let frame = unpack(&stream.next().await.unwrap());
            if frame.head["t"] == "status" {
                break frame;
            }
        };
        assert_eq!(status.head["tunnels"], json!([[1, 5, 0]]));
        rec.finish(Outcome::Forwarded, "");
        let got = drain(&mut stream).await;
        assert!(got.iter().all(|f| f.payload.is_empty()), "no bytes of it are sent");
        assert_eq!(got.last().unwrap().head["up"], 5);
        assert!(recorder.slot().as_ref().unwrap().open_tunnels().is_empty());
    }
}
