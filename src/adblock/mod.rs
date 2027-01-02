//! Ad blocking: wraps the `adblock` crate engine and owns the filter lists
//! behind it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

use bytes::Bytes;
use engine::{compile, Compiled, EngineCache, EngineCore, ListEdit};
use error::Result;
use hangup::Hangup;
use rules::{count_rules, unusable_rule};

pub mod api;
mod blur_detect;
mod blur_server;
mod blur_skip;
mod classify;
pub mod commands;
pub mod config;
mod csp;
mod curation;
mod disk;
mod encoding;
mod engine;
pub mod error;
pub mod fetch;
mod hangup;
pub mod maintenance;
mod page;
mod picture;
mod request;
mod rewrite;
mod routes;
mod rules;
mod scriptlets;
pub mod settings;
mod store;
pub mod updater;
pub use config::AdblockConfig;
pub use curation::{ListCuration, RulesUpdate};
pub(crate) use curation::normalize_list_url;
pub use request::{BlockAttribution, BlockDecision, Redirect};
pub use rules::ListEntry;
pub use scriptlets::{ScriptletInfo, ScriptletInjection, ScriptletLibrary};
pub use store::{DiskStore, ListId, ListStore, MemoryListStore, StoredList};

pub const CUSTOM_LIST: &str = "custom";
const CUSTOM_SOURCE: &str = "config + ui";

/// Loosen rule-tester input into a full URL: the tester accepts bare hosts,
/// protocol-relative URLs, and bare paths. Owned by adblock because the rule
/// tester is adblock's; callers pass raw input through.
pub fn normalize_test_url(input: &str) -> String {
    let s = input.trim();
    if s.starts_with("http://") || s.starts_with("https://") {
        s.to_string()
    } else if let Some(rest) = s.strip_prefix("//") {
        format!("https://{rest}")
    } else if s.starts_with('/') {
        format!("https://any-host.invalid{s}")
    } else {
        format!("https://{s}")
    }
}

pub struct AdBlocker {
    core: Arc<EngineCore>,
    /// Which rules Adblock may act on: `$redirect`, `$removeparam`, `$csp`,
    /// and what it puts into a page. Adblock's own switches — the caller hands
    /// over a request or a response and never asks for a rule to be applied.
    decisions: settings::DecisionPolicy,
    nonce_key: csp::NonceKey,
    /// Where the picture detector's weights live. Adblock's own directory,
    /// because there is no CDN for this model — it is HaramBlur's, unpacked
    /// from the extension.
    blur_model_dir: std::path::PathBuf,
    /// The files out of it that pages have asked for, so each is read once.
    blur_model_files: Mutex<HashMap<String, Bytes>>,
    /// The server-side blur prototype's model, loaded on first use rather
    /// than at startup — most installs never turn `blur_server` on. `None`
    /// once loading has been tried and failed, so a broken or absent model
    /// is not retried on every image.
    blur_model: std::sync::OnceLock<Option<blur_detect::BlurModel>>,
    blur_skip: blur_skip::BlurSkipList,
    /// Where Adblock reports the server-blur's throughput. Set once by the
    /// root after construction (`set_stats`) — every call site that builds an
    /// `AdBlocker` for a test never needs to supply one, and a count is
    /// simply skipped until it is set.
    stats: std::sync::OnceLock<Arc<dyn maintenance::AdblockEventLog>>,
    /// The page each client is currently on, by the address it asked from.
    /// uBO knows the tab a request belongs to; here the only thing that says so
    /// is the page load that went past moments before, on the same connection.
    /// Kept for a few minutes so a CONNECT — which carries no page of its own —
    /// and a frame whose referer was withheld both have something to be judged
    /// against.
    pages: Mutex<HashMap<std::net::IpAddr, (String, std::time::Instant)>>,
}

/// What Adblock made of a response. The caller forwards this and nothing else.
#[derive(Default)]
pub struct ResponseEdit {
    /// The page as Adblock rewrote it. `None` when it left the body alone.
    pub body: Option<Vec<u8>>,
    /// Scriptlets that went into the page, for the caller's log. Empty unless
    /// the page was rewritten.
    pub scriptlets: Vec<String>,
    /// Tags for the caller's log: on a page, which of the blur's two edits
    /// went in (the runtime script, the blur-on-load stylesheet); on an
    /// image, the server-side blur's own outcome (`processed`/`clear`/
    /// `failed`) and its head count (`men:N`, `women:N`, `person:N`).
    pub injected: Vec<String>,
}

pub fn from_config(cfg: &AdblockConfig) -> Result<(Arc<AdBlocker>, Arc<ListCuration>)> {
    // Adblock owns its own directories: create them up front so first reads and
    // writes (lists, scriptlet bundle) always have a home.
    for dir in [cfg.blocklists_dir(), cfg.scriptlets_dir()] {
        if let Err(e) = std::fs::create_dir_all(&dir) {
            tracing::warn!(error = %e, dir = %dir.display(), "creating adblock data dir");
        }
    }
    with_store(cfg, Arc::new(DiskStore::new(cfg.blocklists_dir())))
}

pub fn with_store(
    cfg: &AdblockConfig,
    store: Arc<dyn ListStore>,
) -> Result<(Arc<AdBlocker>, Arc<ListCuration>)> {
    let scriptlets = ScriptletLibrary::from_config(cfg);

    let mut lists = Vec::new();

    let mut custom_lines: Vec<String> = cfg
        .custom_rules
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    // Startup is dominated by these two steps — reading the lists, then getting an
    // engine out of them — so both say how long they took.
    let started = std::time::Instant::now();
    let stored = store.load();
    let outcome = curation::reconcile(&mut lists, stored);
    tracing::info!(
        lists = lists.len(),
        bytes = lists.iter().map(|l| l.text.len()).sum::<usize>(),
        ms = started.elapsed().as_millis(),
        "blocklists read"
    );
    custom_lines.extend(outcome.custom_lines);
    for id in &outcome.remove {
        store.remove(id);
    }

    let mut seen = std::collections::HashSet::new();
    custom_lines.retain(|l| seen.insert(l.clone()));
    let text = custom_lines.join("\n");
    let enabled = outcome.custom_enabled;
    if let Err(e) = store.persist(&ListId::of(CUSTOM_LIST), &curation::stored_text(CUSTOM_SOURCE, enabled, &text)) {
        tracing::warn!(error = %e, "saving your own rules");
    }
    lists.push(ListEntry {
        name: CUSTOM_LIST.into(),
        source: CUSTOM_SOURCE.into(),
        rules: count_rules(&text),
        enabled,
        text: text.into(),
    });

    let engine_cache = store.engine_cache().map(EngineCache::new);
    let started = std::time::Instant::now();
    let Compiled { rules, unsaved } = compile(&lists, &scriptlets, engine_cache.as_deref());
    tracing::info!(ms = started.elapsed().as_millis(), "engine ready");
    if let Some(cache) = &engine_cache {
        cache.save_in_background(unsaved, rules.engine.clone());
    }
    let core = Arc::new(EngineCore {
        enabled: cfg.enabled,
        rules: RwLock::new(Arc::new(rules)),
        lists: Mutex::new(lists),
        editing: Mutex::new(()),
        scriptlets,
        engine_cache,
    });
    Ok((
        Arc::new(AdBlocker {
            core: core.clone(),
            decisions: settings::DecisionPolicy::load(cfg.settings_path()),
            nonce_key: csp::NonceKey::load(&cfg.nonce_key_path()),
            blur_model_dir: cfg.blur_model_dir(),
            blur_model_files: Mutex::new(HashMap::new()),
            blur_model: std::sync::OnceLock::new(),
            blur_skip: blur_skip::BlurSkipList::load(cfg.blur_skip_path()),
            stats: std::sync::OnceLock::new(),
            pages: Mutex::new(HashMap::new()),
        }),
        Arc::new(ListCuration::new(core, store)),
    ))
}

impl AdBlocker {
    /// Whether Adblock does anything at all: the config switch it was built
    /// with, and the master switch the dashboard turns. Off, nothing matches
    /// and no page is touched.
    pub fn enabled(&self) -> bool {
        self.core.enabled && self.decisions.settings().enabled
    }

    /// Where to report the server-blur's throughput. Called once, by the root,
    /// after construction — every request path that runs before this is called
    /// simply skips the count.
    pub fn set_stats(&self, stats: Arc<dyn maintenance::AdblockEventLog>) {
        let _ = self.stats.set(stats);
    }

    /// Apply the request-side rules to the request the caller is about to send:
    /// the `$removeparam` cleaned URL, and asking upstream for a body Adblock
    /// can read when it means to read one.
    pub fn filter_request(
        &self,
        decision: &BlockDecision,
        parts: &mut hyper::http::request::Parts,
    ) {
        if decision.wants_body {
            encoding::narrow_accepted(&mut parts.headers);
        }
        // The browser is never told, so the parameter stays in its address bar;
        // only the request the site receives is stripped.
        if let Some(clean) = &decision.rewritten_url {
            if let Some(uri) = rewrite::rewrite_uri(&parts.uri, clean) {
                tracing::debug!(from = %parts.uri, to = %clean, "stripped tracking parameters");
                parts.uri = uri;
            }
        }
    }

    /// Whether Adblock needs this response's body, and up to how many bytes of
    /// it. The caller streams a response Adblock does not need, and one that turns
    /// out to be longer.
    pub fn reads_body(
        &self,
        decision: &BlockDecision,
        status: u16,
        headers: &hyper::HeaderMap,
    ) -> Option<usize> {
        if !decision.wants_body {
            None
        } else if decision.may_blur && rewrite::response_is_blurrable_image(status, headers) {
            Some(rewrite::MAX_IMAGE_BYTES)
        } else {
            rewrite::response_is_editable(status, headers).then_some(rewrite::MAX_EDIT_BYTES)
        }
    }

    /// Turn the response the server sent into the response to forward.
    ///
    /// `body` is the collected page when the caller was told to buffer it
    /// (`reads_body`) and could, and `None` otherwise — a streamed response can still
    /// pick up the header a `$csp` rule asks for.
    pub fn filter_response(
        &self,
        url: &str,
        decision: &BlockDecision,
        parts: &mut hyper::http::response::Parts,
        body: Option<&[u8]>,
        hangup: &Hangup,
    ) -> ResponseEdit {
        let edit = body
            .and_then(|b| {
                if rewrite::response_is_image(&parts.headers) {
                    self.edit_image(parts, b, hangup)
                } else if decision.renders_a_page {
                    self.edit_page(url, parts, b)
                } else {
                    None
                }
            })
            .unwrap_or_default();
        let on = self.decisions.settings();
        // The browser shows the copy it has under this answer's headers, and that
        // copy has our scripts in it.
        if parts.status == hyper::StatusCode::NOT_MODIFIED
            && decision.renders_a_page
            && on.enabled
            && on.injects()
        {
            if on.keep_csp {
                csp::open_headers(&mut parts.headers, &self.ours(url, &on));
            } else if on.runtime
                || on.blurring()
                || !self.page_script(&on, self.rules_to_inject(url, &on).as_ref()).parts().is_empty()
            {
                csp::loosen_headers(&mut parts.headers);
            }
        }
        // The blur runtime has to read a picture's pixels to judge it, which a
        // cross-origin response forbids by default. This is the response side
        // of that one feature and rides its switch.
        // With the master switch off nothing is injected, so there is no
        // runtime to read anything and no reason to loosen the response.
        if on.enabled && on.blurring() {
            rewrite::allow_pixel_read(&mut parts.headers);
        }
        // Appended rather than set, because two CSP headers are enforced
        // together and the site's own policy has to keep applying. This happens
        // after the page edit on purpose — injecting strips or edits the site's
        // CSP so our own inline script can run, and would do the same to this
        // one.
        if let Some(csp) = &decision.csp {
            match hyper::header::HeaderValue::from_str(csp) {
                Ok(v) => {
                    tracing::debug!(%url, %csp, "adding content-security-policy");
                    parts.headers.append(hyper::header::CONTENT_SECURITY_POLICY, v);
                }
                Err(e) => tracing::warn!(error = %e, %csp, "unusable $csp directives"),
            }
        }
        edit
    }

    /// Adblock's own switches, for the settings UI.
    pub fn decisions(&self) -> settings::DecisionSettings {
        self.decisions.settings()
    }

    /// Change those switches. The caller hands over the raw request body;
    /// Adblock parses it and answers with the new settings or why it was
    /// rejected.
    pub fn set_decisions(
        &self,
        body: &[u8],
    ) -> std::result::Result<settings::DecisionSettings, String> {
        Ok(self.decisions.apply(&settings::DecisionOverrides::parse(body)?))
    }

    /// The picture addresses the server-side blur skips.
    pub fn blur_skips(&self) -> Vec<blur_skip::BlurSkip> {
        self.blur_skip.list()
    }

    /// Change that list. The caller hands over the raw request body, as with
    /// `set_decisions`.
    pub fn edit_blur_skips(&self, body: &[u8]) -> std::result::Result<(), String> {
        self.blur_skip.edit(body)
    }

    pub fn scriptlets_enabled(&self) -> bool {
        self.core.scriptlets.enabled()
    }
}

#[cfg(test)]
mod tests;
