//! Record types for proxied requests and DNS queries shown in the UI.

use std::sync::Arc;

use super::Event;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RequestKind {
    #[default]
    Forwarded,
    Blocked,
    Tunnel,
    Failed,
}

// `#[serde(default)]` lets lines written by older versions deserialize.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct RequestRecord {
    pub seq: u64,
    pub ts_ms: u64,
    pub method: String,
    pub status: u16,
    pub kind: RequestKind,
    #[serde(rename = "type")]
    pub req_type: String,
    pub url: String,
    pub blocked_by: String,
    pub ech: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsOutcome {
    Resolved,
    Cached,
    Blocked,
    Rewritten,
    Error,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct DnsRecord {
    // Monotonic id assigned when the query is recorded; the page cursor orders
    // and de-duplicates rows. Defaults to 0 for log lines written before the
    // field existed.
    #[serde(default)]
    pub seq: u64,
    pub ts_ms: u64,
    pub domain: String,
    pub qtype: String,
    pub outcome: DnsOutcome,
    pub rcode: String,
    pub answers: String,
    pub upstream: String,
    pub ech: bool,
    pub blocked_by: String,
    pub elapsed_ms: u64,
    pub proxy: bool,
}

#[derive(Clone, Debug)]
pub enum UiMsg {
    Request(Arc<RequestRecord>),
    /// What Adblock put into a page, known only after its row was sent. Live
    /// only, like [`Closed`](Self::Closed).
    Injected {
        seq: u64,
        scriptlets: String,
        blur: String,
    },
    /// A tunnel that was open has finished — the row flips from OPEN to CLOSED.
    /// Live only: the lean line was written when the tunnel opened, so a
    /// reloaded history still shows it as OPEN.
    Closed {
        seq: u64,
        ms: u64,
    },
    Dns(Arc<DnsRecord>),
    Event(Arc<Event>),
}
