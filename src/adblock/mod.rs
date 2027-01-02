//! Ad blocking: wraps the `adblock` crate engine and owns the filter lists
//! behind it.

use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};

use adblock::cosmetic_filter_cache::{ProceduralOrActionFilter, UrlSpecificResources};
use adblock::lists::{FilterSet, ParseOptions};
use adblock::request::Request;
use adblock::resources::{PermissionMask, Resource};
use adblock::Engine;

use error::Result;
use hangup::Hangup;

pub mod api;
mod blur_detect;
mod blur_skip;
mod classify;
pub mod commands;
pub mod config;
mod csp;
mod curation;
mod disk;
mod encoding;
pub mod error;
pub mod fetch;
mod hangup;
pub mod maintenance;
mod picture;
mod rewrite;
mod routes;
mod scriptlets;
pub mod settings;
mod store;
pub mod updater;
pub use config::AdblockConfig;
pub use curation::{ListCuration, RulesUpdate};
pub(crate) use curation::normalize_list_url;
pub use scriptlets::{ScriptletInfo, ScriptletInjection, ScriptletLibrary};
pub use store::{DiskStore, ListId, ListStore, MemoryListStore, StoredList};

use scriptlets::ScriptletLibrary as Scriptlets;

pub const CUSTOM_LIST: &str = "custom";
const CUSTOM_SOURCE: &str = "config + ui";

/// Stands in for the page a request came from when we could not work out which
/// one that was. `.invalid` is reserved (RFC 2606) and can never appear in a
/// `$domain=` list, so a rule scoped to named pages correctly does not apply.
const UNKNOWN_SOURCE: &str = "http://unknown.invalid/";

/// `$method=` rules are not supported, so the engine is never told the method
/// and none of them apply.
const UNKNOWN_METHOD: &str = "";

/// The in-page evaluator for procedural cosmetic rules. What `:has-text` or
/// `:remove()` means is a filter-rule question, so the rules and the evaluator
/// that reads them both belong here.
const PROCEDURAL_RUNTIME: &str = include_str!("injected/procedural_runtime.js");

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

struct EngineCore {
    enabled: bool,
    rules: RwLock<Arc<Rules>>,
    lists: Mutex<Vec<ListEntry>>,
    /// Held for a whole edit, so edits happen one after the other. Nothing that
    /// answers a request takes it.
    editing: Mutex<()>,
    scriptlets: Scriptlets,
    engine_cache: Option<Arc<EngineCache>>,
}

/// The rules in use, with what has to be known about them while browsing. Made
/// once per change of the lists and swapped in whole.
struct Rules {
    engine: Arc<Engine>,
    origins: RuleOrigins,
    /// The user's own `##selector` rules that name no site.
    custom_generic: Vec<String>,
}

/// Which list each rule came from. Keyed by a hash of the rule, because a copy of
/// every rule would take as much memory as the lists. Two sorted arrays and not a
/// map, which would take more than twice the memory for over a million rules.
struct RuleOrigins {
    names: Vec<String>,
    /// Sorted, each once.
    rules: Box<[u64]>,
    /// The place in `names` of the first list with the rule at the same place in
    /// `rules`.
    lists: Box<[u16]>,
}

impl RuleOrigins {
    fn new(lists: &[ListEntry]) -> Self {
        let mut names = Vec::new();
        let mut found = Vec::new();
        for l in lists.iter().filter(|l| l.enabled) {
            let at = names.len() as u16;
            names.push(l.name.clone());
            found.extend(rule_lines(&l.text).map(|line| (Self::key(line), at)));
        }
        found.sort_unstable();
        found.dedup_by_key(|(rule, _)| *rule);
        Self {
            names,
            rules: found.iter().map(|(rule, _)| *rule).collect(),
            lists: found.iter().map(|(_, list)| *list).collect(),
        }
    }

    fn key(rule: &str) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        rule.hash(&mut h);
        h.finish()
    }

    fn list_of(&self, rule: &str) -> Option<String> {
        let at = self.rules.binary_search(&Self::key(rule.trim())).ok()?;
        self.names.get(usize::from(self.lists[at])).cloned()
    }

    /// The `||name^` rule for the host or a domain above it, unless a
    /// `$badfilter` rule cancels it.
    fn plain_host_rule(&self, host: &str) -> Option<BlockAttribution> {
        host_and_parents(host).find_map(|name| {
            let rule = format!("||{name}^");
            let list = self.list_of(&rule)?;
            self.list_of(&format!("{rule}$badfilter"))
                .is_none()
                .then_some(BlockAttribution { rule: Some(rule), list: Some(list) })
        })
    }
}

fn host_and_parents(host: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(host), |name| name.split_once('.').map(|(_, parent)| parent))
}

/// Whether the rule is written for this host or a domain above it, as
/// `||tracker.example^` is for `x.tracker.example`.
fn names_host(rule: &str, host: &str) -> bool {
    let Some(pattern) = rule.strip_prefix("||") else { return false };
    let end = pattern.find(['^', '/', '|', '$']).unwrap_or(pattern.len());
    host_and_parents(host).any(|name| name.eq_ignore_ascii_case(&pattern[..end]))
}

/// Rules ready to be put in use, and the key to cache their engine under when it
/// is not in the cache yet.
struct Compiled {
    rules: Rules,
    unsaved: Option<u64>,
}

fn compile(lists: &[ListEntry], scriptlets: &Scriptlets, cache: Option<&EngineCache>) -> Compiled {
    let (engine, unsaved) =
        build_engine(lists, &scriptlets.resources(), cache.map(|c| c.path.as_path()));
    Compiled {
        rules: Rules {
            engine: Arc::new(engine),
            origins: RuleOrigins::new(lists),
            custom_generic: custom_generic_selectors(lists),
        },
        unsaved,
    }
}

/// One change of the lists. Made on a copy, so requests are answered with the old
/// rules until `finish`, and dropping it changes nothing.
struct ListEdit<'a> {
    core: &'a EngineCore,
    _turn: std::sync::MutexGuard<'a, ()>,
    lists: Vec<ListEntry>,
}

impl ListEdit<'_> {
    fn compile(&self) -> Compiled {
        compile(&self.lists, &self.core.scriptlets, self.core.engine_cache.as_deref())
    }

    fn finish(self, compiled: Compiled) {
        let engine = compiled.rules.engine.clone();
        *self.core.rules.write().expect("rules lock") = Arc::new(compiled.rules);
        *self.core.lists.lock().expect("lists lock") = self.lists;
        if let Some(cache) = &self.core.engine_cache {
            cache.save_in_background(compiled.unsaved, engine);
        }
    }
}

impl EngineCore {
    fn rules(&self) -> Arc<Rules> {
        self.rules.read().expect("rules lock").clone()
    }

    fn edit(&self) -> ListEdit<'_> {
        let turn = self.editing.lock().expect("list edit lock");
        let lists = self.read(<[ListEntry]>::to_vec);
        ListEdit { core: self, _turn: turn, lists }
    }

    fn read<R>(&self, f: impl FnOnce(&[ListEntry]) -> R) -> R {
        f(&self.lists.lock().expect("lists lock"))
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
    blur_model_files: Mutex<HashMap<String, Arc<[u8]>>>,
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

/// How long a client's page stands in for the page a later request came from.
const PAGE_TAG_TTL: std::time::Duration = std::time::Duration::from_secs(300);

/// How many clients to remember before dropping the stale ones.
const PAGE_TAG_CAP: usize = 256;

#[derive(Clone, Debug)]
pub struct ListEntry {
    pub name: String,
    pub source: String,
    pub rules: usize,
    /// A disabled list stays stored and listed, but none of its rules reach the
    /// engine.
    pub enabled: bool,
    text: Arc<str>,
}

/// Where uBlock Origin publishes its own lists. Only its main branch: GitHub also
/// serves, under the same name, what anyone proposes in a pull request.
const UBLOCK_ORIGIN: [&str; 5] = [
    "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/",
    "https://raw.githubusercontent.com/uBlockOrigin/uAssets/refs/heads/master/",
    "https://ublockorigin.github.io/uAssets/",
    "https://ublockorigin.github.io/uAssetsCDN/",
    "https://ublockorigin.pages.dev/",
];

impl ListEntry {
    /// Whether its rules may use the `trusted-*` scriptlets: the user's own rules
    /// and uBlock Origin's lists.
    fn trusted(&self) -> bool {
        let source = self.source.as_str();
        let leaves_folder = source.contains("..") || source.to_ascii_lowercase().contains("%2e");
        (self.name == CUSTOM_LIST && source == CUSTOM_SOURCE)
            || (!leaves_folder && UBLOCK_ORIGIN.iter().any(|from| source.starts_with(from)))
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn categories(&self) -> (usize, usize, usize) {
        rule_categories(&self.text)
    }
}

#[derive(Clone)]
pub struct BlockDecision {
    pub blocked: bool,
    /// The rules take the whole host, not just this one resource on it. The
    /// caller uses it to choose between dropping the connection and answering
    /// on it, so that a path-level block leaves the other requests sharing the
    /// connection working. Only meaningful when `blocked`.
    pub host_wide: bool,
    pub attribution: BlockAttribution,
    /// What to serve instead of the blocked resource, from a `$redirect` or
    /// `$redirect-rule` option. Only ever set when `blocked` is true: a
    /// `$redirect-rule` supplies a replacement without blocking on its own, and
    /// serving one for a request that was going to be allowed would break it.
    pub redirect: Option<Redirect>,
    /// The request URL with tracking parameters stripped, from `$removeparam`.
    /// Adblock applies it itself in `filter_request`; it is kept here so that
    /// call does not have to match the rules again.
    rewritten_url: Option<String>,
    /// Content-Security-Policy directives a `$csp` rule wants added to this
    /// page. Adblock adds them itself in `filter_response`; this is kept in the
    /// decision so the second call does not have to match the rules again. Only
    /// ever set for a document or subdocument request that was not blocked — a
    /// blocked page has no response to add a header to.
    csp: Option<String>,
    /// Adblock will want to read this response's body. The caller uses it to
    /// buffer the response instead of streaming it; it never decides for itself what happens to the bytes.
    pub wants_body: bool,
    /// The `$type` this request was matched as. Adblock names it; the caller
    /// only reports it.
    pub req_type: String,
    /// The page this request was judged as coming from: its referer, or the page
    /// the client last opened when the referer was withheld. Empty when neither
    /// is known. The caller only reports it.
    pub page: String,
    /// One of Adblock's own page-facing endpoints, matched off the URL before
    /// any rule was consulted. The caller hands the request body back to
    /// `own_response` and forwards the answer.
    route: Option<(routes::Handler, String)>,
    /// Whether the browser is going to render this as a page — a document or
    /// subdocument request. `wants_body` can be true for other reasons (the
    /// server-side blur buffering a guessed image), so `filter_response` uses
    /// this rather than `wants_body` to decide whether the full page-editing
    /// path (cosmetic CSS, scriptlets, the runtime script) applies.
    renders_a_page: bool,
    /// Whether the server-side blur may look at this, if it is a picture: the
    /// blur is on and the address is not on its skip list.
    may_blur: bool,
}

impl BlockDecision {
    fn pass() -> Self {
        Self {
            blocked: false,
            host_wide: false,
            attribution: BlockAttribution { rule: None, list: None },
            redirect: None,
            rewritten_url: None,
            csp: None,
            wants_body: false,
            req_type: String::new(),
            page: String::new(),
            route: None,
            renders_a_page: false,
            may_blur: false,
        }
    }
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

/// A server-blur outcome tag plus the head counts that go with it, for
/// `edit_image`'s three return paths.
fn tagged(body: Option<Vec<u8>>, outcome: &str, counts: &[String]) -> ResponseEdit {
    let mut injected = vec![outcome.to_string()];
    injected.extend_from_slice(counts);
    ResponseEdit { body, scriptlets: Vec::new(), injected }
}

/// A stand-in body for a blocked request: a neutered copy of the real resource
/// (an analytics script that does nothing, an empty image) so the page's own
/// code keeps running instead of tripping over a missing file.
#[derive(Clone)]
pub struct Redirect {
    pub mime: String,
    pub body: Vec<u8>,
}

#[derive(Clone)]
pub struct BlockAttribution {
    pub rule: Option<String>,
    pub list: Option<String>,
}

impl BlockAttribution {
    fn of(rule: Option<&str>, origins: &RuleOrigins) -> Self {
        Self { rule: rule.map(str::to_string), list: rule.and_then(|r| origins.list_of(r)) }
    }

    pub fn display(&self) -> String {
        let rule = self.rule.as_deref().unwrap_or("?");
        match &self.list {
            Some(list) => format!("{rule} — {list}"),
            None => rule.to_string(),
        }
    }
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
    let scriptlets = Scriptlets::from_config(cfg);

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

    /// What happens to this request, as it arrived. Adblock reads the resource
    /// type and the page it came from off the request itself — both are things
    /// filter rules match on, so neither is the caller's to decide. `client` is
    /// the address the request came from, which is not in the request and only
    /// the caller can know; Adblock uses it to remember which page that client
    /// is on, and works out the source page itself.
    pub fn check_request<B>(
        &self,
        url: &str,
        req: &hyper::Request<B>,
        client: Option<std::net::IpAddr>,
    ) -> BlockDecision {
        // Adblock's own endpoints are recognised before any rule looks at the
        // request, so no filter list can shadow one and none of them ever
        // reaches the site.
        let route = routes::match_url(url);
        let req_type = classify::request_type(req);
        // A frame whose referer was withheld leaves `source_url` empty. The page
        // this client is on is the nearest thing to the parent uBO would use.
        let mut source = classify::source_url(req, url, &req_type);
        if source.is_empty() {
            source = self.page_for(client);
        }
        if let Some((handler, rest)) = route {
            return BlockDecision {
                route: Some((handler, rest.to_string())),
                req_type,
                page: source,
                ..BlockDecision::pass()
            };
        }
        let decision = self.check(url, &source, &req_type);
        // Only a page that is actually going to load becomes the client's page,
        // and only a top-level one — a frame has a parent, so letting one in
        // here would make an ad frame the page every later request is judged
        // against.
        if req_type == "document" && !decision.blocked {
            self.remember_page(client, url);
        }
        // A `navigator.sendBeacon()` call arrives as an ordinary no-cors POST,
        // so it was matched above as a `fetch`. Most `$ping` rules name only
        // that type, and would miss it. Ask a second time as a `ping` — but
        // only for a request already shaped like a beacon, and only when
        // nothing matched it the first way, so an ordinary fetch keeps its own
        // verdict and the extra lookup stays off the common path.
        if !decision.blocked && req_type != "ping" && classify::is_beacon_shaped(req) {
            let as_beacon = self.check(url, &source, "ping");
            if as_beacon.blocked {
                tracing::debug!(%url, "matched as a beacon, not a fetch");
                return as_beacon;
            }
        }
        decision
    }

    /// The page this client is on, if we saw it load recently enough to still
    /// believe it.
    fn page_for(&self, client: Option<std::net::IpAddr>) -> String {
        let Some(client) = client else {
            return String::new();
        };
        let pages = self.pages.lock().expect("pages lock");
        match pages.get(&client) {
            Some((url, seen)) if seen.elapsed() < PAGE_TAG_TTL => url.clone(),
            _ => String::new(),
        }
    }

    fn remember_page(&self, client: Option<std::net::IpAddr>, url: &str) {
        let Some(client) = client else { return };
        let mut pages = self.pages.lock().expect("pages lock");
        if pages.len() >= PAGE_TAG_CAP {
            pages.retain(|_, (_, seen)| seen.elapsed() < PAGE_TAG_TTL);
        }
        pages.insert(client, (url.to_string(), std::time::Instant::now()));
    }

    /// Whether a rule blocks the host outright — one like `||ads.example^`,
    /// which also matches the host's root document. A rule that only blocks a
    /// specific resource does not.
    ///
    /// A CONNECT tunnel is the one place uBO's answer cannot be reproduced: it
    /// names a host and nothing else, so there is no telling whether the browser
    /// is about to navigate to it — first-party to itself — or fetch a
    /// subresource for the page it is already on, which is third-party. A rule
    /// like `||host^$third-party` says opposite things about the two.
    ///
    /// So ask both ways and refuse only when they agree. Anything else opens the
    /// tunnel, where the per-request check reads the real type and the real
    /// referer and answers exactly. Refusing early is a guess, and a wrong guess
    /// here is a site that will not load at all.
    pub fn check_host(
        &self,
        scheme: &str,
        host: &str,
        client: Option<std::net::IpAddr>,
    ) -> BlockDecision {
        let root = format!("{scheme}://{host}/");
        let page = self.page_for(client);
        let as_navigation = self.check(&root, &root, "document");
        if as_navigation.blocked {
            let from_page = self.check(&root, &page, "document");
            if from_page.blocked {
                return from_page;
            }
        }
        BlockDecision { page, ..BlockDecision::pass() }
    }

    pub fn check(&self, url: &str, source_url: &str, request_type: &str) -> BlockDecision {
        let decision = self.match_request(url, source_url, request_type);
        // Whether the whole host is gone, or only this one resource on it. The
        // caller drops the connection for the first and answers on it for the
        // second, and this is the only point where the page the request came
        // from is known for certain.
        let host_wide = decision.blocked
            && match host_root(url) {
                Some(root) => root == url || self.match_request(&root, source_url, "document").blocked,
                None => false,
            };
        BlockDecision {
            req_type: request_type.to_string(),
            page: source_url.to_string(),
            host_wide,
            ..decision
        }
    }

    fn match_request(&self, url: &str, source_url: &str, request_type: &str) -> BlockDecision {
        if !self.enabled() {
            return BlockDecision::pass();
        }
        // Only a page the browser renders can be rewritten; a script or an
        // image has nothing to inject into.
        let renders_a_page = matches!(request_type, "document" | "subdocument");
        let request_type = filter_request_type(request_type);
        // uBO always has a page to name. Where we have none, name one that
        // exists but is nobody: an empty source makes the engine *skip* the
        // `$domain=` check rather than fail it, so a rule written for five sites
        // we have never visited applies here — including an exception, which
        // then cancels a plain `||host^` for everyone. A reserved name no
        // `$domain=` list can contain fails the check instead, leaving the
        // unscoped rules to decide. `domain=~a.example`, which names no page at
        // all, still applies, as it should.
        let source_url = if source_url.is_empty() { UNKNOWN_SOURCE } else { source_url };
        let request = match Request::new(url, source_url, request_type, UNKNOWN_METHOD) {
            Ok(r) => r,
            Err(_) => return BlockDecision::pass(),
        };
        let rules = self.core.rules();
        let engine = &rules.engine;
        let result = engine.check_network_request(&request);
        let blocked = result.should_block();
        let allow = self.decisions.settings();
        let may_blur = allow.blurring_server() && !self.blur_skip.matches(url);
        BlockDecision {
            blocked,
            // Filled in by `check`, which is the only way in here.
            host_wide: false,
            attribution: BlockAttribution::of(
                result.filter.as_ref().and_then(|f| f.raw_line.as_deref()),
                &rules.origins,
            ),
            redirect: (blocked && allow.redirect)
                .then(|| result.redirect.as_deref().and_then(decode_redirect))
                .flatten(),
            rewritten_url: allow.removeparam.then_some(result.rewritten_url).flatten(),
            // `$csp` only ever applies to a page the browser is going to render,
            // and the engine itself ignores every other request type, so this
            // costs nothing on the requests it does not concern.
            csp: (allow.csp && !blocked)
                .then(|| engine.get_csp_directives(&request))
                .flatten(),
            // The server-side blur prototype is the other reason to buffer a
            // body: it wants a picture's bytes, not to inject into them. Which
            // request looked like an image is a guess (a script can fetch one
            // just as well); whether the response actually is one is decided
            // for real once its headers arrive, in `reads_body`.
            wants_body: !blocked
                && ((renders_a_page && allow.injects())
                    || (!renders_a_page && may_blur)),
            // Filled in by `check`, which is the only way in here.
            req_type: String::new(),
            page: String::new(),
            route: None,
            renders_a_page,
            may_blur,
        }
    }

    /// The response a blocked request gets. A `$redirect` rule supplies a
    /// stand-in body — a neutered copy of the real resource — so the page's own
    /// code keeps running; without one, a block is an empty `403`. What a block
    /// looks like is a filtering decision, so it is made here and the caller
    /// only sends it.
    pub fn blocked_response(&self, decision: BlockDecision) -> hyper::Response<Vec<u8>> {
        let forbidden = || {
            hyper::Response::builder()
                .status(hyper::StatusCode::FORBIDDEN)
                .body(Vec::new())
                .expect("static blocked response is always valid")
        };
        let Some(redirect) = decision.redirect else { return forbidden() };
        // The mime comes from the resource file, so a malformed one falls back
        // to the plain block rather than failing the request.
        hyper::Response::builder()
            .status(hyper::StatusCode::OK)
            .header(hyper::header::CONTENT_TYPE, redirect.mime)
            .body(redirect.body)
            .unwrap_or_else(|_| forbidden())
    }

    /// The answer to one of Adblock's own page-facing endpoints, or `None` for
    /// an ordinary request. The caller asks once, with the request body it has
    /// already collected, and forwards whatever comes back without going
    /// upstream — the same shape as a block with a stand-in body, decided off
    /// the path instead of off a rule. `None` for a body the caller found too big
    /// to hold, which none of the endpoints take.
    pub fn own_response(
        &self,
        decision: &BlockDecision,
        body: Option<&[u8]>,
    ) -> Option<hyper::Response<Vec<u8>>> {
        let (handler, rest) = decision.route.as_ref()?;
        let Some(body) = body else {
            return Some(
                hyper::Response::builder()
                    .status(hyper::StatusCode::PAYLOAD_TOO_LARGE)
                    .body(Vec::new())
                    .expect("static too-large response is always valid"),
            );
        };
        // A reserved path Adblock cannot answer is still Adblock's, so it is
        // refused here rather than passed on to the site.
        let Some(served) = handler(self, rest, body) else {
            return Some(
                hyper::Response::builder()
                    .status(hyper::StatusCode::NOT_FOUND)
                    .body(Vec::new())
                    .expect("static not-found response is always valid"),
            );
        };
        Some(
            hyper::Response::builder()
                .status(hyper::StatusCode::OK)
                .header(hyper::header::CONTENT_TYPE, served.mime)
                .header(hyper::header::CACHE_CONTROL, served.cache)
                // A page that asks to be kept apart from other sites can only
                // start a worker that asks for the same.
                .header("cross-origin-embedder-policy", "require-corp")
                .body(served.body)
                .expect("a route's own headers are always valid"),
        )
    }

    /// One file of the picture detector's model, for a filtered page to fetch.
    /// `None` if the name is not one of the model's files or the file is not
    /// there — a fresh checkout has no model until one is put in
    /// `<data>/blur-model/`, and the runtime reports that as a detector that
    /// would not load.
    ///
    /// The name comes off the URL of a request from a page, so it is checked
    /// here: only the manifest and the weight shards beside it are reachable,
    /// and a name carrying a path of its own reads nothing.
    fn blur_model_file(&self, name: &str) -> Option<(Vec<u8>, &'static str)> {
        let mime = match name {
            "model.json" => "application/json",
            n if n.ends_with(".bin") => "application/octet-stream",
            _ => return None,
        };
        if name.contains(['/', '\\']) || name.starts_with('.') {
            return None;
        }
        let known = self.blur_model_files.lock().expect("model files lock").get(name).cloned();
        let file = match known {
            Some(file) => file,
            None => {
                let file: Arc<[u8]> = std::fs::read(self.blur_model_dir.join(name)).ok()?.into();
                let mut files = self.blur_model_files.lock().expect("model files lock");
                files.insert(name.to_string(), file.clone());
                file
            }
        };
        Some((file.to_vec(), mime))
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
                || !self.page_script(&on, self.rules_to_inject(url, &on).as_ref()).js.is_empty()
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

    /// What the policy of the page at `url` has to allow for our part of it.
    fn ours(&self, url: &str, on: &settings::DecisionSettings) -> csp::Ours {
        let path_at = url.find("://").and_then(|i| Some(i + 3 + url[i + 3..].find(['/', '?', '#'])?));
        let origin = &url[..path_at.unwrap_or(url.len())];
        // A policy has no way to write an IPv6 address.
        let at = |name: &str| match origin.contains('[') {
            true => "'self'".to_string(),
            false => format!("{origin}{}{name}", routes::PREFIX),
        };
        csp::Ours {
            nonce: self.nonce_key.nonce(origin),
            cosmetic: on.runtime.then(|| at(routes::COSMETIC)),
            blur_worker: on.blurring().then(|| at(routes::BLUR_WORKER)),
        }
    }

    fn rules_to_inject(&self, url: &str, on: &settings::DecisionSettings) -> Option<PageRules> {
        (on.cosmetic || on.scriptlets).then(|| self.page_rules(url)).flatten()
    }

    /// Everything of ours that runs in a page with these rules.
    fn page_script(&self, on: &settings::DecisionSettings, rules: Option<&PageRules>) -> PageScript {
        let scriptlets = rules
            .filter(|_| on.scriptlets)
            .and_then(|page| page.scriptlets(&self.core.scriptlets));
        // The scan below sees the page only as it was served, so on a page that
        // builds itself in JavaScript the runtime is the only thing that can ask
        // about the class and id names appearing later. Its own switch: it costs
        // a script tag and a request per page, which is worth turning off
        // separately from the CSS.
        let runtime = match on.runtime {
            true => rewrite::COSMETIC_RUNTIME_JS.as_str(),
            false => "",
        };
        // Procedural rules — `:has-text`, `:upward`, `:remove()` — are cosmetic
        // filtering that a stylesheet cannot carry, so they ride the cosmetic
        // switch and go out with the page rather than being asked for later.
        let procedural = rules.filter(|_| on.cosmetic).and_then(PageRules::procedural).unwrap_or_default();
        // Not a filter rule but the same kind of edit: a script Adblock puts
        // into the page, on Adblock's own switch. The caller never asks for it.
        let blur = on.blurring().then(|| rewrite::blur_runtime(on));
        let js = [
            scriptlets.as_ref().map_or("", |i| i.js.as_str()),
            procedural.as_str(),
            runtime,
            blur.as_deref().unwrap_or_default(),
        ]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
        PageScript { js, scriptlets: scriptlets.map(|i| i.names).unwrap_or_default() }
    }

    /// Splice this page's cosmetic CSS, scriptlets and runtime into it.
    /// `None` when there was nothing to put in.
    fn edit_page(
        &self,
        url: &str,
        parts: &mut hyper::http::response::Parts,
        body: &[u8],
    ) -> Option<ResponseEdit> {
        let body = &*encoding::unpacked(&parts.headers, body, rewrite::MAX_EDIT_BYTES)
            .inspect_err(|e| tracing::warn!(%url, error = %e, "page not filtered"))
            .ok()?;
        let on = self.decisions.settings();
        let rules = self.rules_to_inject(url, &on);
        let cosmetic = rules.as_ref().filter(|_| on.cosmetic);
        let script = self.page_script(&on, rules.as_ref());
        // Only the class/id scan needs text, and it can be sloppy about bad
        // bytes: the names it finds are used to look up rules and never written
        // back into the page, so a mangled character just means one rule misses.
        let mut css = match cosmetic {
            Some(page) => {
                let html = String::from_utf8_lossy(body);
                let (classes, ids) = rewrite::html_classes_and_ids(&html);
                page.css(&classes, &ids)
            }
            None => String::new(),
        };
        // Blur media before the runtime has reached it, so nothing flashes
        // unblurred while the model loads. Only when blur-on-load asks for it;
        // held-hidden pages fall to the runtime's own class instead.
        let blur_css = match on.blurring() && on.blur_on_load {
            true => rewrite::blur_preload_css(&on),
            false => String::new(),
        };
        css.push_str(&blur_css);
        let ours = self.ours(url, &on);
        // Any inline script of ours needs the page's CSP out of the way,
        // scriptlet or runtime alike.
        let body = match on.keep_csp {
            true => csp::open_page(body, &ours),
            false if !script.js.is_empty() => csp::loosen_page(body),
            false => body.into(),
        };
        let out = rewrite::inject_into_html(&body, &css, &script.js, &ours.nonce)?;
        if on.keep_csp {
            csp::open_headers(&mut parts.headers, &ours);
        } else if !script.js.is_empty() {
            csp::loosen_headers(&mut parts.headers);
        }
        parts.headers.remove(hyper::header::CONTENT_LENGTH);
        parts.headers.remove(hyper::header::CONTENT_ENCODING);
        Some(ResponseEdit {
            body: Some(out),
            scriptlets: script.scriptlets,
            injected: [("blur script", on.blurring()), ("blur-on-load css", !blur_css.is_empty())]
                .into_iter()
                .filter_map(|(name, went_in)| went_in.then(|| name.to_string()))
                .collect(),
        })
    }

    /// The server-side blur prototype: look at a picture's own bytes and, if
    /// somebody the settings want blurred is in it, hand back a blurred copy —
    /// the whole picture or just the boxes found, per `blur_regions`, grayscale
    /// per `blur_gray`, same as the browser runtime. `None` before detection
    /// ever runs — settings off, no model — because there is nothing
    /// for the caller's log to say yet. Once detection runs, always `Some`,
    /// tagged with what it found, so a picture nobody was in can be told apart
    /// from one detection failed on.
    fn edit_image(
        &self,
        parts: &mut hyper::http::response::Parts,
        body: &[u8],
        hangup: &Hangup,
    ) -> Option<ResponseEdit> {
        let on = self.decisions.settings();
        if !on.blurring_server() {
            return None;
        }
        if hangup.gone() {
            return None;
        }
        let model = self.blur_model()?;
        let _turn = picture::wait_turn();
        if hangup.gone() {
            return None;
        }
        let threshold = blur_detect::score_threshold(on.blur_strictness);
        let seen = encoding::unpacked(&parts.headers, body, rewrite::MAX_IMAGE_BYTES)
            .and_then(|body| picture::open(&body))
            .and_then(|img| Ok((model.detect(&img, threshold, hangup)?, img)));
        // The caller left, so nothing below would be read.
        if hangup.gone() {
            return None;
        }
        if let Some(stats) = self.stats.get() {
            stats.count(crate::stats::api::Metric::ImagesProcessed, "");
        }
        let (found, img) = match seen {
            Ok(seen) => seen,
            Err(e) => {
                tracing::warn!(error = %e, "server blur: detection failed, forwarding original");
                return Some(tagged(None, "failed", &[]));
            }
        };
        let mut counts = blur_detect::count_tags(&found);
        counts.push(format!("gpu:{}", model.provider()));
        let boxes = blur_detect::wanted_boxes(&found, on.blur_men, on.blur_women);
        if boxes.is_empty() {
            return Some(tagged(None, "clear", &counts));
        }
        let result = if on.blur_regions {
            blur_detect::blur_regions(&img, on.blur_amount as u32, on.blur_gray, &boxes, hangup)
        } else {
            blur_detect::blur_whole(&img, on.blur_amount as u32, on.blur_gray, hangup)
        };
        let blurred = match result {
            Ok(b) => b,
            Err(_) if hangup.gone() => return None,
            Err(e) => {
                tracing::warn!(error = %e, "server blur: blurring failed, forwarding original");
                return Some(tagged(None, "failed", &counts));
            }
        };
        parts.headers.remove(hyper::header::CONTENT_LENGTH);
        parts.headers.remove(hyper::header::CONTENT_ENCODING);
        parts.headers.insert(
            hyper::header::CONTENT_TYPE,
            hyper::header::HeaderValue::from_static("image/jpeg"),
        );
        Some(tagged(Some(blurred), "processed", &counts))
    }

    /// The prototype's model, loaded the first time it is needed. `None` if
    /// there is no model to load — a fresh checkout has none until one is put
    /// in `<data>/blur-model/model.onnx` by hand, same as the browser
    /// runtime's own weights.
    fn blur_model(&self) -> Option<&blur_detect::BlurModel> {
        self.blur_model
            .get_or_init(|| {
                let path = self.blur_model_dir.join("model.onnx");
                blur_detect::BlurModel::load(&path)
                    .map_err(|e| tracing::warn!(error = %e, path = %path.display(), "server blur: model did not load"))
                    .ok()
            })
            .as_ref()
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

    pub fn check_dns(&self, domain: &str) -> BlockDecision {
        let url = format!("https://{domain}/");
        self.check(&url, &url, "other")
    }

    /// What the rules say about `domain` once it turned out to be another name for
    /// `target`. A rule that allows `domain` wins, so there is a way to let one
    /// site through without allowing the tracker everywhere.
    ///
    /// Only a rule that names the target's domain counts. A general one such as
    /// `://ads.` lists the sites it must leave alone by their own names, and
    /// `ads.site.example.cdn.example` is not on that list.
    pub fn check_dns_alias(&self, domain: &str, target: &str) -> BlockDecision {
        let decision = self.check_dns(target);
        if !decision.blocked || self.allows_host(domain) {
            return BlockDecision::pass();
        }
        if decision.attribution.rule.as_deref().is_some_and(|rule| names_host(rule, target)) {
            return decision;
        }
        // The engine reports one matching rule, so a general one can hide the
        // named one.
        match self.core.rules().origins.plain_host_rule(target) {
            Some(attribution) => BlockDecision { attribution, ..decision },
            None => BlockDecision::pass(),
        }
    }

    /// Whether an exception rule covers the host. The engine looks for one only
    /// when something blocks the request, unless told to look anyway.
    fn allows_host(&self, domain: &str) -> bool {
        let url = format!("https://{domain}/");
        Request::new(&url, &url, "other", UNKNOWN_METHOD).is_ok_and(|request| {
            let rules = self.core.rules();
            rules.engine.check_network_request_subset(&request, false, true).exception.is_some()
        })
    }

    /// `None` while Adblock is off.
    fn page_rules(&self, url: &str) -> Option<PageRules> {
        self.enabled().then(|| {
            let rules = self.core.rules();
            let found = rules.engine.url_cosmetic_resources(url);
            PageRules { rules, found }
        })
    }

    /// Cosmetic rules for class and id names a page grew after it was served.
    ///
    /// Only the rules those names select: everything that does not depend on
    /// the page's names — the hostname-specific rules, the custom generic ones,
    /// the `:style()` unbreak rules — already went out with the page itself, so
    /// repeating it on every question would just re-send the whole stylesheet.
    fn cosmetic_css_for_names(&self, url: &str, classes: &[String], ids: &[String]) -> String {
        if !self.enabled() || (classes.is_empty() && ids.is_empty()) {
            return String::new();
        }
        let rules = self.core.rules();
        let engine = &rules.engine;
        let resources = engine.url_cosmetic_resources(url);
        if resources.generichide {
            return String::new();
        }
        hide_rules(
            engine
                .hidden_class_id_selectors(classes, ids, &resources.exceptions)
                .into_iter()
                .collect(),
        )
    }

    pub fn scriptlets_enabled(&self) -> bool {
        self.core.scriptlets.enabled()
    }
}

/// The script that goes into one page, and which scriptlets are in it.
struct PageScript {
    js: String,
    scriptlets: Vec<String>,
}

/// Everything the rules say about one page, asked for once.
struct PageRules {
    rules: Arc<Rules>,
    found: UrlSpecificResources,
}

impl PageRules {
    fn css(&self, classes: &[impl AsRef<str>], ids: &[impl AsRef<str>]) -> String {
        let PageRules { rules, found } = self;
        let mut selectors: std::collections::BTreeSet<String> =
            found.hide_selectors.iter().cloned().collect();
        if !found.generichide {
            selectors.extend(rules.engine.hidden_class_id_selectors(
                classes,
                ids,
                &found.exceptions,
            ));
            selectors.extend(
                rules
                    .custom_generic
                    .iter()
                    .filter(|s| !found.exceptions.contains(*s))
                    .cloned(),
            );
        }
        let mut css = hide_rules(selectors);
        // Rules the engine could not reduce to a plain hide come back separately.
        // Keep the ones that are still pure CSS — `:style()`, mostly unbreak
        // rules like `body:style(overflow: auto !important)` — and drop the rest,
        // which need a live DOM. They go last on purpose: both halves are
        // `!important`, so on a shared element the later rule wins, and the
        // unbreak rule is the one that has to win.
        let mut actions: Vec<String> = found
            .procedural_actions
            .iter()
            .filter_map(|json| serde_json::from_str::<ProceduralOrActionFilter>(json).ok())
            .filter_map(|filter| filter.as_css())
            .map(|(selector, style)| format!("{selector}{{{style}}}\n"))
            .collect();
        actions.sort();
        for rule in actions {
            css.push_str(&rule);
        }
        css
    }

    /// The finished evaluator for the cosmetic rules a stylesheet cannot
    /// express: pick by the text inside an element, by an ancestor, by computed
    /// style, by XPath, and delete a node, an attribute or a class rather than
    /// only hiding it.
    ///
    /// Ready-to-inject JavaScript carrying this page's own rules, like
    /// `css` and `scriptlets`. `None` when the page has no
    /// such rules, which is the common case.
    ///
    /// The rules go in as a JSON literal, so `<` is escaped: a rule matching on
    /// `</script>` text would otherwise end the tag it is sitting in. Inside
    /// JSON the character can only appear in a string, where `<` means the
    /// same thing.
    fn procedural(&self) -> Option<String> {
        let rules = self.procedural_actions();
        (!rules.is_empty()).then(|| {
            PROCEDURAL_RUNTIME.replace("__PROCEDURAL_FILTERS__", &rules.replace('<', "\\u003c"))
        })
    }

    /// This page's procedural rules as the engine's own JSON array. The rules
    /// that do reduce to CSS went out with `css` instead, so nothing
    /// is applied twice.
    fn procedural_actions(&self) -> String {
        let mut rules: Vec<String> = self
            .found
            .procedural_actions
            .iter()
            .filter(|json| {
                serde_json::from_str::<ProceduralOrActionFilter>(json)
                    .is_ok_and(|f| f.as_css().is_none())
            })
            .cloned()
            .collect();
        if rules.is_empty() {
            return String::new();
        }
        rules.sort();
        format!("[{}]", rules.join(","))
    }

    fn scriptlets(&self, library: &Scriptlets) -> Option<ScriptletInjection> {
        let js = &self.found.injected_script;
        if !library.enabled() || js.is_empty() {
            return None;
        }
        Some(ScriptletInjection {
            js: format!("const scriptletGlobals = {{}};\n{js}"),
            names: library.names_in(js),
        })
    }
}

fn custom_generic_selectors(lists: &[ListEntry]) -> Vec<String> {
    let Some(custom) = lists.iter().find(|l| l.name == CUSTOM_LIST && l.enabled) else {
        return Vec::new();
    };
    custom
        .text
        .lines()
        .filter(|line| unusable_rule(line).is_none())
        .filter_map(|line| line.trim().strip_prefix("##"))
        .filter(|sel| !sel.is_empty() && !sel.starts_with("+js(") && !sel.starts_with('^'))
        .map(str::to_string)
        .collect()
}

/// `https://host/path?q` → `https://host/`. The URL a rule that blocks the whole
/// host would have to match as well.
fn host_root(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let host = rest.split(['/', '?', '#']).next()?;
    (!host.is_empty()).then(|| format!("{scheme}://{host}/"))
}

fn filter_request_type(req_type: &str) -> &str {
    if req_type == "fetch" {
        "xmlhttprequest"
    } else {
        req_type
    }
}

/// Emit one hide rule per selector, in a stable order.
fn hide_rules(selectors: std::collections::BTreeSet<String>) -> String {
    let mut css = String::new();
    for sel in selectors {
        css.push_str(&sel);
        css.push_str("{display:none !important}\n");
    }
    css
}

/// Decode the engine's `data:<mime>;base64,<payload>` redirect into a body the
/// proxy can serve. Anything not of that shape is dropped, and the request
/// falls back to the plain block response.
fn decode_redirect(data_url: &str) -> Option<Redirect> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let (mime, payload) = data_url.strip_prefix("data:")?.split_once(";base64,")?;
    Some(Redirect { mime: mime.to_string(), body: STANDARD.decode(payload).ok()? })
}

/// Bump when what goes into the engine changes in a way the rules themselves do
/// not show — the parse options, the debug/optimize flags, or an upgrade of the
/// `adblock` dependency. Every cached engine written under an older number is
/// then ignored and rebuilt.
const ENGINE_CACHE_FORMAT: u32 = 3;

/// The enabled lists in a fixed order, so the same rules always give the same
/// engine and the same cache key however the store handed them over. The disk
/// store lists a directory, and that order is not stable — writing the cache
/// file into it is enough to change it — so an order taken as given would miss
/// the cache on every start and rewrite it every time.
fn enabled_in_order(lists: &[ListEntry]) -> Vec<&ListEntry> {
    let mut out: Vec<&ListEntry> = lists.iter().filter(|l| l.enabled).collect();
    // Names are unique once reconciled; the text breaks a tie so the order is
    // total either way.
    out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.text.cmp(&b.text)));
    out
}

/// Compiling the lists costs seconds; reading back the compiled form costs
/// milliseconds. The key covers every rule that went in, so any edit to a list —
/// its text, its name, where it came from, or its enabled flag — misses the cache and the engine is
/// built from the rules again.
fn engine_key(lists: &[ListEntry]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    ENGINE_CACHE_FORMAT.hash(&mut h);
    for l in enabled_in_order(lists) {
        l.name.hash(&mut h);
        l.text.hash(&mut h);
        l.trusted().hash(&mut h);
    }
    h.finish()
}

/// The engine, and the key to cache it under when it had to be built from the
/// rules. `None` means it came out of the cache and is already on disk.
fn build_engine(
    lists: &[ListEntry],
    resources: &[Resource],
    cache: Option<&Path>,
) -> (Engine, Option<u64>) {
    let key = engine_key(lists);
    if let Some(path) = cache {
        if let Some(mut engine) = load_cached_engine(path, key) {
            if !resources.is_empty() {
                engine.use_resources(resources.iter().cloned());
            }
            tracing::info!(path = %path.display(), "engine loaded from cache");
            return (engine, None);
        }
    }

    let mut filter_set = FilterSet::new(true);
    for l in enabled_in_order(lists) {
        let permissions = if l.trusted() { scriptlets::TRUSTED } else { PermissionMask::default() };
        filter_set.add_filter_list(usable_rules(l), ParseOptions { permissions, ..Default::default() });
    }
    // Not optimized: the rules are kept as written rather than combined, so a
    // matched rule can be reported as it was typed.
    let mut engine = Engine::new_with_filter_set_no_optimize(filter_set);
    if !resources.is_empty() {
        engine.use_resources(resources.iter().cloned());
    }
    (engine, cache.map(|_| key))
}

/// `None` whenever the cache cannot be used — missing, truncated, written for a
/// different set of rules, or in a format this build of the `adblock` crate does
/// not read. Every one of those just means building the engine from the rules.
fn load_cached_engine(path: &Path, key: u64) -> Option<Engine> {
    let bytes = std::fs::read(path).ok()?;
    if bytes.len() < 8 || u64::from_le_bytes(bytes[..8].try_into().ok()?) != key {
        return None;
    }
    let mut engine = Engine::default();
    match engine.deserialize(&bytes[8..]) {
        Ok(()) => Some(engine),
        Err(e) => {
            tracing::warn!(path = %path.display(), error = ?e, "ignoring unreadable engine cache");
            None
        }
    }
}

/// Writing the cache takes seconds, and rebuilding the engine also happens when
/// a list is added, removed, or switched over from the admin UI — so the write
/// runs on its own thread and nobody waits for it. The engine is already in use
/// by then; the cache only matters to the next start.
///
/// One write runs at a time and only the newest engine waits its turn: each
/// engine is hundreds of megabytes, and a start that updates several lists
/// rebuilds it several times over.
struct EngineCache {
    /// Where the compiled engine is cached, as the list store reports it.
    path: std::path::PathBuf,
    waiting: Mutex<Option<(u64, Arc<Engine>)>>,
    writing: Mutex<()>,
}

impl EngineCache {
    fn new(path: std::path::PathBuf) -> Arc<Self> {
        remove_unfinished_writes(&path);
        Arc::new(Self { path, waiting: Mutex::new(None), writing: Mutex::new(()) })
    }

    /// `unsaved` is `build_engine`'s answer: `None` when the engine came from
    /// the cache, which also drops an older engine still waiting to replace it.
    fn save_in_background(self: &Arc<Self>, unsaved: Option<u64>, engine: Arc<Engine>) {
        *self.waiting.lock().expect("engine cache lock") = unsaved.map(|key| (key, engine));
        if unsaved.is_none() {
            return;
        }
        let cache = self.clone();
        std::thread::spawn(move || {
            let _turn = cache.writing.lock().expect("engine cache write lock");
            let newest = cache.waiting.lock().expect("engine cache lock").take();
            if let Some((key, engine)) = newest {
                save_cached_engine(&cache.path, key, engine);
            }
        });
    }
}

/// A process killed mid-write leaves its `engine.<key>.tmp` behind, and the next
/// write has another key, so nothing would ever replace it.
fn remove_unfinished_writes(path: &Path) {
    let Some(entries) = path.parent().and_then(|dir| std::fs::read_dir(dir).ok()) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("engine.") && name.ends_with(".tmp") {
            if let Err(e) = std::fs::remove_file(entry.path()) {
                tracing::warn!(path = %entry.path().display(), error = %e, "removing unfinished engine cache");
            }
        }
    }
}

/// Best effort: a cache that cannot be written costs startup time and nothing
/// else, so a failure is logged and the engine is used as built.
fn save_cached_engine(path: &Path, key: u64, engine: Arc<Engine>) {
    // Scriptlet and `$redirect` resources are not part of the serialized form;
    // they are applied to the engine again on the way back in.
    let body = engine.serialize();
    // The write below is the slow part; a replaced engine need not outlive it.
    drop(engine);
    let started = std::time::Instant::now();
    // Write beside the target and rename, so an interrupted write leaves the
    // previous cache in place instead of a half-written one.
    let tmp = path.with_extension(format!("{key:x}.tmp"));
    let written = std::fs::File::create(&tmp)
        .and_then(|mut file| {
            file.write_all(&key.to_le_bytes())?;
            file.write_all(&body)
        })
        .and_then(|()| std::fs::rename(&tmp, path));
    match written {
        Ok(()) => tracing::info!(
            path = %path.display(),
            bytes = size_of_val(&key) + body.len(),
            ms = started.elapsed().as_millis(),
            "engine cached"
        ),
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "writing engine cache");
            let _ = std::fs::remove_file(&tmp);
        }
    }
}

fn rule_categories(text: &str) -> (usize, usize, usize) {
    let (mut network, mut cosmetic, mut exception) = (0usize, 0usize, 0usize);
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('!') || l.starts_with('[') {
            continue;
        }
        if l.starts_with("@@") {
            exception += 1;
        } else if l.contains("##") || l.contains("#@#") || l.contains("#?#") {
            cosmetic += 1;
        } else {
            network += 1;
        }
    }
    (network, cosmetic, exception)
}

fn rule_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('!') && !l.starts_with('['))
}

pub(crate) fn count_rules(text: &str) -> usize {
    rule_lines(text).count()
}

/// The longest rule in the lists people use is under 14,000 bytes, and the most
/// deeply nested has 17 open brackets.
const MAX_RULE_BYTES: usize = 128 * 1024;
const MAX_RULE_DEPTH: usize = 100;

/// Why a rule must not reach the engine, if it must not. The engine reads a
/// selector by calling itself once per bracket, so one nested thousands deep
/// uses up the stack and ends the whole program.
fn unusable_rule(line: &str) -> Option<String> {
    if line.len() > MAX_RULE_BYTES {
        return Some(format!("longer than {MAX_RULE_BYTES} bytes"));
    }
    let mut depth = 0usize;
    for b in line.bytes() {
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        if depth > MAX_RULE_DEPTH {
            return Some(format!("more than {MAX_RULE_DEPTH} brackets inside each other"));
        }
    }
    None
}

/// A list's text without the rules `unusable_rule` names. Adding a list with one is
/// refused; this is for a list that is already on the disk.
fn usable_rules(list: &ListEntry) -> String {
    let usable = |line: &&str| unusable_rule(line).is_none();
    if list.text.lines().all(|line| usable(&line)) {
        return list.text.to_string();
    }
    tracing::warn!(list = %list.name, "leaving out rules that are too long or too deeply nested");
    list.text.lines().filter(usable).collect::<Vec<_>>().join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    impl AdBlocker {
        fn cosmetic_css(&self, url: &str, classes: &[String], ids: &[String]) -> String {
            self.page_rules(url).map(|page| page.css(classes, ids)).unwrap_or_default()
        }

        fn procedural_injection(&self, url: &str) -> Option<String> {
            self.page_rules(url)?.procedural()
        }

        fn procedural_actions(&self, url: &str) -> String {
            self.page_rules(url).map(|page| page.procedural_actions()).unwrap_or_default()
        }

        fn scriptlet_injection(&self, url: &str) -> Option<ScriptletInjection> {
            self.page_rules(url)?.scriptlets(&self.core.scriptlets)
        }
    }

    fn cfg(rules: &[&str]) -> AdblockConfig {
        AdblockConfig {
            enabled: true,
            custom_rules: rules.iter().map(|s| s.to_string()).collect(),
            data_dir: PathBuf::from("/nonexistent-for-tests"),
            auto_update_hours: 0,
            inject_scriptlets: false,
            scriptlet_resources: PathBuf::new(),
        }
    }

    fn blocker_with(rules: &[&str]) -> (Arc<AdBlocker>, Arc<ListCuration>) {
        with_store(&cfg(rules), Arc::new(MemoryListStore::new())).unwrap()
    }

    #[test]
    fn the_engine_cache_round_trips_and_is_keyed_to_the_rules() {
        let dir = std::env::temp_dir().join(format!(
            "sp-engine-cache-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("engine.dat");

        let named = |name: &str, text: &str| ListEntry {
            name: name.into(),
            source: "test".into(),
            rules: 1,
            enabled: true,
            text: text.into(),
        };
        let entry = |text: &str| named("test", text);
        let lists = vec![entry("||ads.example.com^")];
        let hits = |e: &Engine| {
            e.check_network_request(
                &Request::new("https://ads.example.com/x.png", "https://news.org/", "image", "GET")
                    .unwrap(),
            )
            .should_block()
        };

        // The engine read back from the cache blocks the same request, so the
        // rules survived the round trip. Saved here rather than through the
        // background writer so the test does not race it.
        let (built, unsaved) = build_engine(&lists, &[], Some(&path));
        assert!(hits(&built));
        save_cached_engine(&path, unsaved.expect("a fresh build must want saving"), Arc::new(built));
        assert!(path.exists(), "the cache should have been written");
        let cached = load_cached_engine(&path, engine_key(&lists)).expect("cache should load");
        assert!(hits(&cached));

        // The order the store happens to hand the lists over in is not stable and
        // must not reach the key, or every start would miss and rewrite the cache.
        let shuffled = vec![named("b", "||b.example.com^"), named("a", "||a.example.com^")];
        let mut reordered = shuffled.clone();
        reordered.reverse();
        assert_eq!(
            engine_key(&shuffled),
            engine_key(&reordered),
            "the same lists in another order are the same engine"
        );

        // A changed rule, a renamed list, and a disabled list each change the key.
        for changed in [
            vec![entry("||other.example.com^")],
            vec![ListEntry { name: "renamed".into(), ..entry("||ads.example.com^") }],
            vec![ListEntry { enabled: false, ..entry("||ads.example.com^") }],
        ] {
            assert!(
                load_cached_engine(&path, engine_key(&changed)).is_none(),
                "a different set of rules must not load the old engine"
            );
        }

        // A truncated or junk file is ignored rather than trusted.
        std::fs::write(&path, b"junk").unwrap();
        assert!(load_cached_engine(&path, engine_key(&lists)).is_none());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_the_newest_engine_is_saved_and_unfinished_writes_are_removed() {
        let dir = std::env::temp_dir().join(format!("sp-engine-save-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("engine.dat");
        std::fs::write(dir.join("engine.1a2b.tmp"), b"half").unwrap();
        std::fs::write(dir.join("easylist.txt"), b"||ads.example.com^").unwrap();

        let cache = EngineCache::new(path.clone());
        assert!(!dir.join("engine.1a2b.tmp").exists());
        assert!(dir.join("easylist.txt").exists(), "only unfinished writes go");

        let engine = || Arc::new(Engine::default());
        let replaced = engine();
        let newest = engine();
        let turn = cache.writing.lock().unwrap();
        cache.save_in_background(Some(1), replaced.clone());
        cache.save_in_background(Some(2), newest.clone());
        assert_eq!(Arc::strong_count(&replaced), 1, "a replaced engine is let go at once");
        drop(turn);

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !path.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(load_cached_engine(&path, 2).is_some());

        // An engine that came from the cache cancels an older one still waiting.
        let turn = cache.writing.lock().unwrap();
        cache.save_in_background(Some(3), replaced.clone());
        cache.save_in_background(None, newest);
        assert_eq!(Arc::strong_count(&replaced), 1);
        drop(turn);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn blocks_matching_url() {
        let (b, _) = blocker_with(&["||ads.example.com^"]);
        let d = b.check(
            "https://ads.example.com/banner.png",
            "https://news.example.org/",
            "image",
        );
        assert!(d.blocked);
    }

    #[test]
    fn check_host_blocks_a_plain_host_rule_but_not_a_domain_scoped_one() {
        let (b, _) = blocker_with(&["||ads.example.com^", "||cdn.example.com^$domain=news.example.org"]);
        assert!(
            b.check_host("https", "ads.example.com", None).blocked,
            "a rule with no options blocks a CONNECT outright"
        );
        assert!(
            !b.check_host("https", "cdn.example.com", None).blocked,
            "a rule scoped to a source page can't be judged with no source page, so a CONNECT must not block on it"
        );
    }

    /// A page load, as it reaches `check_request`.
    fn visit(b: &AdBlocker, url: &str, client: std::net::IpAddr) -> BlockDecision {
        let req = hyper::Request::builder()
            .uri(url)
            .header("sec-fetch-dest", "document")
            .body(())
            .unwrap();
        b.check_request(url, &req, Some(client))
    }

    fn a_client() -> std::net::IpAddr {
        std::net::IpAddr::from([10, 0, 0, 7])
    }

    /// The reported bug. An exception written for five sites nobody here visits
    /// used to cancel a plain host rule for everyone, because with no page to
    /// check `$domain=` against the engine skipped the check instead of failing
    /// it.
    #[test]
    fn an_exception_for_other_peoples_pages_does_not_cancel_a_plain_host_rule() {
        let (b, _) = blocker_with(&[
            "||ads.example.com^",
            "@@||ads.example.com^$script,domain=a.example|b.example|c.example",
        ]);

        assert!(
            b.check_host("https", "ads.example.com", None).blocked,
            "with no page at all the scoped exception names nobody, so the plain rule decides"
        );

        let client = a_client();
        visit(&b, "https://news.example.org/", client);
        assert!(
            b.check_host("https", "ads.example.com", Some(client)).blocked,
            "and the page this client is actually on is not one the exception names either"
        );

        assert!(
            !b.check("https://ads.example.com/x.js", "https://a.example/", "script").blocked,
            "on a page it does name, the exception still applies"
        );
    }

    #[test]
    fn an_unscoped_exception_applies_even_with_no_page() {
        let (b, _) = blocker_with(&["||ads.example.com^", "@@||ads.example.com^"]);
        assert!(!b.check_host("https", "ads.example.com", None).blocked);
        assert!(!b.check("https://ads.example.com/x.js", "", "script").blocked);
    }

    /// The stand-in source has to be a URL the engine accepts. If it were not,
    /// every source-less request would fall out of `match_request` as a pass and
    /// nothing would be blocked at all.
    #[test]
    fn a_request_with_no_page_is_still_matched() {
        let (b, _) = blocker_with(&["||ads.example.com^"]);
        assert!(b.check("https://ads.example.com/x.js", "", "script").blocked);
    }

    #[test]
    fn a_rule_that_excludes_pages_by_name_still_applies_when_we_know_of_none() {
        let (b, _) = blocker_with(&["||ads.example.com^$domain=~safe.example"]);
        assert!(b.check("https://ads.example.com/x.js", "", "script").blocked);
        assert!(!b.check("https://ads.example.com/x.js", "https://safe.example/", "script").blocked);
    }

    /// A CONNECT names a host and nothing else, so it could be a navigation to
    /// that host or a fetch for the page we are already on. `$third-party` says
    /// opposite things about the two, so the tunnel opens — and the request
    /// inside it is still blocked, and still takes the whole host with it.
    #[test]
    fn a_connect_is_only_refused_when_both_readings_agree() {
        let (b, _) = blocker_with(&["||track.example^$third-party"]);
        let client = a_client();
        visit(&b, "https://news.example.org/", client);

        assert!(
            !b.check_host("https", "track.example", Some(client)).blocked,
            "navigating there would be first-party, and uBO would allow it"
        );

        let inside = b.check("https://track.example/beacon.js", "https://news.example.org/", "script");
        assert!(inside.blocked, "but a request for the page we are on is third-party");
        assert!(inside.host_wide, "and the whole host goes, not just this one script");
    }

    #[test]
    fn a_path_level_block_does_not_take_the_host_with_it() {
        let (b, _) = blocker_with(&["||cdn.example.com/ads/"]);
        let d = b.check("https://cdn.example.com/ads/banner.png", "https://news.example.org/", "image");
        assert!(d.blocked);
        assert!(!d.host_wide, "the rest of the host still works, so the connection must stay open");
    }

    /// A host blocked everywhere except on one page. Whether the tunnel opens
    /// depends on which page the client is on, and that is the only thing the
    /// remembered page is for.
    fn blocked_except_on_news() -> Arc<AdBlocker> {
        blocker_with(&["||ads.example.com^", "@@||ads.example.com^$domain=news.example.org"]).0
    }

    #[test]
    fn the_page_a_client_is_on_is_remembered_but_a_frame_is_not() {
        let b = blocked_except_on_news();
        let client = a_client();

        assert!(b.check_host("https", "ads.example.com", Some(client)).blocked);

        let frame = hyper::Request::builder()
            .uri("https://news.example.org/f")
            .header("sec-fetch-dest", "iframe")
            .body(())
            .unwrap();
        b.check_request("https://news.example.org/f", &frame, Some(client));
        assert!(
            b.check_host("https", "ads.example.com", Some(client)).blocked,
            "a frame has a parent of its own, so it never becomes the client's page"
        );

        visit(&b, "https://news.example.org/", client);
        let tunnel = b.check_host("https", "ads.example.com", Some(client));
        assert!(!tunnel.blocked, "on the page the exception names, the tunnel has to open");
        assert_eq!(tunnel.page, "https://news.example.org/");

        let image = hyper::Request::builder().uri("https://cdn.example.net/a.png").body(()).unwrap();
        let image = b.check_request("https://cdn.example.net/a.png", &image, Some(client));
        assert_eq!(image.page, "https://news.example.org/");
    }

    #[test]
    fn a_blocked_page_never_becomes_the_page_a_client_is_on() {
        let (b, _) = blocker_with(&[
            "||news.example.org^",
            "||ads.example.com^",
            "@@||ads.example.com^$domain=news.example.org",
        ]);
        let client = a_client();
        assert!(visit(&b, "https://news.example.org/", client).blocked);
        assert!(b.check_host("https", "ads.example.com", Some(client)).blocked);
    }

    #[test]
    fn a_page_we_saw_too_long_ago_is_no_longer_the_page_a_client_is_on() {
        let b = blocked_except_on_news();
        let client = a_client();
        visit(&b, "https://news.example.org/", client);
        assert!(!b.check_host("https", "ads.example.com", Some(client)).blocked);

        let stale = std::time::Instant::now() - PAGE_TAG_TTL;
        b.pages.lock().unwrap().insert(client, ("https://news.example.org/".into(), stale));
        assert!(b.check_host("https", "ads.example.com", Some(client)).blocked);
    }

    #[test]
    fn the_master_switch_stops_every_kind_of_filtering() {
        let (b, _) = blocker_with(&["||ads.example.com^", "example.com##.ad-slot"]);
        let url = "https://ads.example.com/banner.png";
        assert!(b.check(url, "", "image").blocked);
        assert!(!b.cosmetic_css("https://example.com/", &["ad-slot".into()], &[]).is_empty());

        b.set_decisions(br#"{"enabled":false}"#).unwrap();
        assert!(!b.enabled());
        assert!(!b.check(url, "", "image").blocked, "nothing matches with blocking off");
        assert!(!b.check_host("https", "ads.example.com", None).blocked);
        assert!(!b.check_dns("ads.example.com").blocked);
        assert!(b.cosmetic_css("https://example.com/", &["ad-slot".into()], &[]).is_empty());

        b.set_decisions(br#"{"enabled":true}"#).unwrap();
        assert!(b.check(url, "", "image").blocked, "and it comes back on");
    }

    #[test]
    fn allows_unmatched_url() {
        let (b, _) = blocker_with(&["||ads.example.com^"]);
        let d = b.check(
            "https://cdn.example.org/logo.png",
            "https://news.example.org/",
            "image",
        );
        assert!(!d.blocked);
    }

    #[test]
    fn xhr_filter_option_matches_fetch_and_xmlhttprequest_types() {
        let (b, _) = blocker_with(&["||track.example.com^$xhr"]);
        assert!(b.check("https://track.example.com/beacon", "", "fetch").blocked);
        assert!(b.check("https://track.example.com/beacon", "", "xmlhttprequest").blocked);
        assert!(!b.check("https://track.example.com/img.png", "", "image").blocked);
        for t in ["document", "subdocument", "image", "script", "other"] {
            assert_eq!(filter_request_type(t), t);
        }
    }

    #[test]
    fn dns_check_applies_hostname_rules_only() {
        let (b, _) = blocker_with(&[
            "||ads.example.com^",
            "@@||good.ads.example.com^",
            "||tracker.example.com^$third-party",
            "||scripts.example.com^$script",
        ]);
        assert!(b.check_dns("ads.example.com").blocked);
        assert!(b.check_dns("sub.ads.example.com").blocked);
        assert!(!b.check_dns("good.ads.example.com").blocked);
        assert!(!b.check_dns("tracker.example.com").blocked);
        assert!(!b.check_dns("scripts.example.com").blocked);
        assert!(!b.check_dns("example.org").blocked);
        let d = b.check_dns("ads.example.com");
        assert_eq!(d.attribution.rule.as_deref(), Some("||ads.example.com^"));
        assert_eq!(d.attribution.list.as_deref(), Some("custom"));
    }

    #[test]
    fn a_name_that_leads_to_a_blocked_host_is_blocked_unless_a_rule_allows_it() {
        let (b, _) = blocker_with(&["||tracker.example^", "@@||good.site.example^"]);
        let d = b.check_dns_alias("stats.site.example", "x.tracker.example");
        assert!(d.blocked);
        assert_eq!(d.attribution.rule.as_deref(), Some("||tracker.example^"));
        assert!(!b.check_dns_alias("good.site.example", "x.tracker.example").blocked);
        assert!(!b.check_dns_alias("stats.site.example", "cdn.example").blocked);
    }

    #[test]
    fn a_general_rule_does_not_block_a_name_through_where_it_leads() {
        let (b, _) = blocker_with(&["://ads.$domain=~ads.site.example", "||ads.tracker.example^"]);
        assert!(!b.check_dns("ads.site.example").blocked);
        assert!(b.check_dns("ads.site.example.cdn.example").blocked);
        assert!(!b.check_dns_alias("ads.site.example", "ads.site.example.cdn.example").blocked);

        let d = b.check_dns_alias("stats.site.example", "ads.tracker.example");
        assert!(d.blocked, "the general rule must not hide the named one");
        assert_eq!(d.attribution.rule.as_deref(), Some("||ads.tracker.example^"));
        assert_eq!(d.attribution.list.as_deref(), Some("custom"));
    }

    #[test]
    fn a_cancelled_rule_does_not_block_a_name_through_where_it_leads() {
        let (b, _) = blocker_with(&["://ads.", "||tracker.example^", "||tracker.example^$badfilter"]);
        assert!(!b.check_dns_alias("stats.site.example", "ads.tracker.example").blocked);
    }

    #[test]
    fn a_rule_names_a_host_or_a_domain_above_it() {
        for rule in ["||tracker.example^", "||x.tracker.example", "||Tracker.example^$all"] {
            assert!(names_host(rule, "x.tracker.example"), "{rule}");
        }
        for rule in ["://x.", "||x.", "||cker.example^", "||y.tracker.example^", "tracker.example"] {
            assert!(!names_host(rule, "x.tracker.example"), "{rule}");
        }
    }

    #[test]
    fn disabled_blocker_allows_everything() {
        let mut c = cfg(&["||ads.example.com^"]);
        c.enabled = false;
        let (b, _) = with_store(&c, Arc::new(MemoryListStore::new())).unwrap();
        assert!(!b.check("https://ads.example.com/x", "", "image").blocked);
    }

    #[test]
    fn reports_matching_rule() {
        let (b, _) = blocker_with(&["||ads.example.com^"]);
        let d = b.check("https://ads.example.com/banner.png", "", "image");
        assert!(d.blocked);
        assert_eq!(d.attribution.rule.as_deref(), Some("||ads.example.com^"));
    }

    #[test]
    fn add_list_rebuilds_engine_and_persists() {
        let store = Arc::new(MemoryListStore::new());
        let (b, c) = with_store(&cfg(&[]), store.clone()).unwrap();
        assert!(!b.check("https://ads.example.com/x", "", "image").blocked);

        c.add_list("test-list", "web ui", "||ads.example.com^".into())
            .unwrap();
        assert!(b.check("https://ads.example.com/x", "", "image").blocked);
        assert_eq!(c.lists().len(), 2);
        assert!(store
            .get("test-list")
            .unwrap()
            .starts_with("! source: web ui\n"));
    }

    #[test]
    fn list_id_canonicalizes_display_names() {
        assert_eq!(ListId::of("EasyList"), ListId::raw("easylist"));
        assert_ne!(ListId::raw("EasyList"), ListId::of("EasyList"), "raw keeps what the store found");
        assert_eq!(ListId::of("custom").as_str(), "custom");
    }

    #[test]
    fn disk_store_round_trips() {
        let dir = std::env::temp_dir().join(format!("sp-store-test-{}", std::process::id()));
        let store = DiskStore::new(dir.clone());
        let id = ListId::of("Some-List");
        store.persist(&id, "! source: web ui\n||x.com^").unwrap();
        let loaded = store.load();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, id, "canonical id survives the disk round-trip");
        assert!(loaded[0].text.contains("||x.com^"));
        assert!(store.age(&id).is_some());
        store.remove(&id);
        assert!(store.load().is_empty());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn reconcile_folds_custom_lists() {
        let mut lists = Vec::new();
        let stored = vec![
            StoredList {
                id: ListId::raw("custom"),
                origin: "custom.txt".into(),
                text: "! source: config + ui\n||a.com^".into(),
            },
            StoredList {
                id: ListId::raw("custom-web"),
                origin: "custom-web.txt".into(),
                text: "||b.com^\n".into(),
            },
        ];
        let out = curation::reconcile(&mut lists, stored);
        assert!(lists.is_empty(), "custom lists must not become entries");
        assert_eq!(out.custom_lines, vec!["||a.com^", "||b.com^"]);
        assert_eq!(out.remove, vec![ListId::raw("custom-web")]);
    }

    #[test]
    fn reconcile_keeps_canonical_copy_after_rename() {
        let mut lists = Vec::new();
        let titled = "! source: https://x/l.txt\n! Title: EasyList\n||ads.com^";
        let stored = vec![
            StoredList {
                id: ListId::raw("l"),
                origin: "l.txt".into(),
                text: titled.into(),
            },
            StoredList {
                id: ListId::of("EasyList"),
                origin: "easylist.txt".into(),
                text: titled.into(),
            },
        ];
        let out = curation::reconcile(&mut lists, stored);
        assert_eq!(lists.len(), 1);
        assert_eq!(lists[0].name, "EasyList");
        assert_eq!(out.remove, vec![ListId::raw("l")]);
    }

    #[test]
    fn reconcile_removes_non_canonical_duplicate() {
        let mut lists = Vec::new();
        let titled = "! Title: EasyList\n||ads.com^";
        let stored = vec![
            StoredList {
                id: ListId::raw("easylist"),
                origin: "easylist.txt".into(),
                text: titled.into(),
            },
            StoredList {
                id: ListId::raw("stray-copy"),
                origin: "stray-copy.txt".into(),
                text: titled.into(),
            },
        ];
        let out = curation::reconcile(&mut lists, stored);
        assert_eq!(lists.len(), 1);
        assert_eq!(out.remove, vec![ListId::raw("stray-copy")]);
    }

    #[test]
    fn startup_folds_persisted_custom_web_into_custom() {
        let store = Arc::new(MemoryListStore::new());
        store.seed("custom-web", "||legacy.com^");
        let (b, c) = with_store(&cfg(&["||config.com^"]), store.clone()).unwrap();

        assert!(b.check("https://legacy.com/x", "", "image").blocked);
        assert!(b.check("https://config.com/x", "", "image").blocked);
        let custom = c.lists().into_iter().find(|l| l.name == "custom").unwrap();
        assert_eq!(custom.rules, 2);
        let on_disk = store.get("custom").unwrap();
        assert!(on_disk.contains("||config.com^") && on_disk.contains("||legacy.com^"));
        assert!(store.get("custom-web").is_none());
    }

    #[test]
    fn apply_rules_defaults_to_custom_and_accumulates() {
        let store = Arc::new(MemoryListStore::new());
        let (b, c) = with_store(&cfg(&[]), store.clone()).unwrap();
        c.apply_rules(None, "||a.com^", RulesUpdate::Append).unwrap();
        c.apply_rules(None, "||b.com^", RulesUpdate::Append).unwrap();
        assert!(b.check("https://a.com/x", "", "image").blocked);
        assert!(b.check("https://b.com/x", "", "image").blocked);
        let custom = c.lists().into_iter().find(|l| l.name == CUSTOM_LIST).unwrap();
        assert_eq!(custom.source, "config + ui");
        let text = store.get("custom").unwrap();
        assert!(text.contains("||a.com^") && text.contains("||b.com^"));
    }

    #[test]
    fn apply_rules_replace_overwrites_and_names_pick_the_source() {
        let (b, c) = blocker_with(&[]);
        c.apply_rules(None, "||a.com^", RulesUpdate::Append).unwrap();
        c.apply_rules(None, "||b.com^", RulesUpdate::Replace).unwrap();
        assert!(!b.check("https://a.com/x", "", "image").blocked, "replace must overwrite");
        assert!(b.check("https://b.com/x", "", "image").blocked);
        let entry = c.apply_rules(Some("mine"), "||c.com^", RulesUpdate::Append).unwrap();
        assert_eq!(entry.source, "web ui");
    }

    #[test]
    fn attribution_names_rule_and_list() {
        let (b, _) = blocker_with(&["||ads.example.com^"]);
        let d = b.check("https://ads.example.com/x", "", "image");
        assert_eq!(d.attribution.rule.as_deref(), Some("||ads.example.com^"));
        assert_eq!(d.attribution.list.as_deref(), Some("custom"));
        assert_eq!(d.attribution.display(), "||ads.example.com^ — custom");
        let miss = b.check("https://cdn.example.org/logo.png", "", "image");
        assert!(!miss.blocked);
        assert_eq!(miss.attribution.display(), "?");
        assert!(b.core.rules().origins.list_of("||nowhere^").is_none());
    }

    #[test]
    fn a_rule_in_two_lists_is_named_after_the_first() {
        let (b, c) = blocker_with(&[]);
        c.apply_rules(Some("zz"), "||both.com^\n||one.com^", RulesUpdate::Append).unwrap();
        c.apply_rules(Some("aa"), "||two.com^\n||both.com^", RulesUpdate::Append).unwrap();
        let rules = b.core.rules();
        let list_of = |rule| rules.origins.list_of(rule);
        assert_eq!(list_of("||both.com^").as_deref(), Some("zz"));
        assert_eq!(list_of("||one.com^").as_deref(), Some("zz"));
        assert_eq!(list_of("||two.com^").as_deref(), Some("aa"));
    }

    #[test]
    fn install_downloaded_names_from_title_and_replaces_stale() {
        let store = Arc::new(MemoryListStore::new());
        let (b, c) = with_store(&cfg(&[]), store.clone()).unwrap();
        let url = "https://x.example/l.txt";
        c.add_list("l", url, "||old.com^".into()).unwrap();

        c.install_downloaded(url, url, "! Title: Nice List\n||new.com^".into())
            .unwrap();
        let names: Vec<String> = c.lists().into_iter().map(|l| l.name).collect();
        assert!(names.contains(&"Nice-List".to_string()));
        assert!(!names.contains(&"l".to_string()), "stale entry must go");
        assert!(store.get("l").is_none());
        assert!(b.check("https://new.com/x", "", "image").blocked);
    }

    #[test]
    fn a_disabled_list_keeps_its_rules_out_of_the_engine() {
        let store = Arc::new(MemoryListStore::new());
        let (b, c) = with_store(&cfg(&[]), store.clone()).unwrap();
        c.add_list("ads", "https://x.example/l.txt", "||ads.example^".into()).unwrap();
        assert!(b.check("https://ads.example/x", "", "image").blocked);

        assert!(c.set_list_enabled("ads", false).unwrap());
        assert!(!b.check("https://ads.example/x", "", "image").blocked);
        assert!(c.lists().iter().any(|l| l.name == "ads"), "still listed");
        assert!(!c.set_list_enabled("nope", false).unwrap(), "unknown list reports missing");

        // Off survives a reload, and a refresh of the same list does not
        // switch it back on.
        let (b2, c2) = with_store(&cfg(&[]), store.clone()).unwrap();
        assert!(!b2.check("https://ads.example/x", "", "image").blocked);
        c2.add_list("ads", "https://x.example/l.txt", "||ads.example^\n||more.example^".into())
            .unwrap();
        assert!(!b2.check("https://more.example/x", "", "image").blocked);

        assert!(c2.set_list_enabled("ads", true).unwrap());
        assert!(b2.check("https://more.example/x", "", "image").blocked);
    }

    /// `##:not(:not(…))`, `levels` deep.
    fn nested(levels: usize) -> String {
        format!("##{}.ad{}", ":not(".repeat(levels), ")".repeat(levels))
    }

    #[test]
    fn a_rule_that_would_crash_the_engine_is_refused_and_nothing_is_saved() {
        let store = Arc::new(MemoryListStore::new());
        let (b, c) = with_store(&cfg(&[]), store.clone()).unwrap();
        for bad in [nested(5_000), format!("||{}^", "a".repeat(MAX_RULE_BYTES))] {
            let err = c.add_list("l", "web ui", format!("||ok.example^\n{bad}")).unwrap_err();
            assert!(err.to_string().contains("line 2"), "{err}");
        }
        assert!(store.get("l").is_none());
        assert!(c.list("l").is_none());
        assert!(!b.check("https://ok.example/x", "", "image").blocked);

        c.add_list("l", "web ui", nested(MAX_RULE_DEPTH)).unwrap();
    }

    #[test]
    fn a_stored_list_with_such_a_rule_still_starts() {
        let store = Arc::new(MemoryListStore::new());
        let text = format!("||ads.example^\n{}", nested(5_000));
        store.seed("bad", &text);
        store.seed("custom", &text);
        let (b, c) = with_store(&cfg(&[]), store.clone()).unwrap();
        assert!(b.check("https://ads.example/x", "", "image").blocked);
        c.set_list_enabled("bad", false).unwrap();
        assert!(b.check("https://ads.example/x", "", "image").blocked);
        assert!(b.cosmetic_css("https://x.example/", &[], &[]).is_empty());
    }

    #[test]
    fn requests_and_list_reads_do_not_wait_for_an_edit() {
        let (b, c) = blocker_with(&["||ads.example^"]);
        let edit = b.core.edit();
        let (tx, rx) = std::sync::mpsc::channel();
        let (b2, c2) = (b.clone(), c.clone());
        std::thread::spawn(move || {
            let hit = b2.check("https://ads.example/x", "", "image");
            tx.send((hit.attribution.display(), c2.lists().len())).unwrap();
        });
        let got = rx.recv_timeout(std::time::Duration::from_secs(10)).expect("waited for the edit");
        assert_eq!(got, ("||ads.example^ — custom".to_string(), 1));
        drop(edit);
    }

    #[test]
    fn edits_made_at_the_same_time_are_all_kept() {
        let (_, c) = blocker_with(&[]);
        std::thread::scope(|s| {
            for i in 0..8 {
                let c = &c;
                s.spawn(move || c.append_rules("custom", "web ui", &format!("||a{i}.example^")).unwrap());
            }
        });
        assert_eq!(c.list("custom").unwrap().rules, 8);
    }

    #[test]
    fn a_blocked_request_names_the_first_enabled_list_with_the_rule() {
        let (b, c) = blocker_with(&[]);
        c.add_list("one", "web ui", "! note\n  ||ads.example^  ".into()).unwrap();
        c.add_list("two", "web ui", "||ads.example^".into()).unwrap();
        let list = || b.check("https://ads.example/x", "", "image").attribution.list;
        assert_eq!(list().as_deref(), Some("one"));
        c.set_list_enabled("one", false).unwrap();
        assert_eq!(list().as_deref(), Some("two"));
    }

    #[test]
    fn a_downloaded_list_cannot_take_the_name_of_another() {
        let (_, c) = blocker_with(&[]);
        let (a, b) = ("https://a.example/l.txt", "https://b.example/l.txt");
        c.install_downloaded(a, a, "! Title: Nice List\n||a.com^".into()).unwrap();
        let err = c.install_downloaded(b, b, "! Title: nice list\n||b.com^".into()).unwrap_err();
        assert!(err.to_string().contains(a), "{err}");
        assert_eq!(c.list("Nice-List").unwrap().text(), "! Title: Nice List\n||a.com^");
        c.install_downloaded(a, a, "! Title: Nice List\n||a2.com^".into()).unwrap();
    }

    fn lists_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sp-lists-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_list_that_cannot_be_saved_leaves_the_old_one() {
        let dir = lists_dir("unsaved");
        let (b, c) = with_store(&cfg(&[]), Arc::new(DiskStore::new(dir.clone()))).unwrap();
        let url = "https://x.example/l.txt";
        c.install_downloaded(url, url, "||old.com^".into()).unwrap();
        let too_long = format!("! Title: {}\n||new.com^", "a".repeat(300));
        assert!(c.install_downloaded(url, url, too_long).is_err());
        assert!(dir.join("l.txt").exists());
        assert!(c.list("l").is_some());
        assert!(b.check("https://old.com/x", "", "image").blocked);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_damaged_custom_list_is_kept_and_its_readable_rules_still_work() {
        let dir = lists_dir("damaged");
        let damaged = b"! source: config + ui\n||ads.example^\n! caf\xe9\n";
        std::fs::write(dir.join("custom.txt"), damaged).unwrap();
        let (b, _) = with_store(&cfg(&[]), Arc::new(DiskStore::new(dir.clone()))).unwrap();
        assert!(b.check("https://ads.example/x", "", "image").blocked);
        let kept = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.to_string_lossy().contains("custom.unreadable-"))
            .expect("the damaged file is kept");
        assert_eq!(std::fs::read(kept).unwrap(), damaged);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn your_own_rules_stay_off_after_a_restart_and_all_of_them_are_off() {
        let store = Arc::new(MemoryListStore::new());
        let (b, c) = with_store(&cfg(&["##.ad", "||ads.example^"]), store.clone()).unwrap();
        let css = |b: &AdBlocker| b.cosmetic_css("https://x.example/", &["ad".into()], &[]);
        assert!(css(&b).contains(".ad"));
        c.set_list_enabled("custom", false).unwrap();
        assert!(css(&b).is_empty());

        let (b, c) = with_store(&cfg(&[]), store).unwrap();
        let custom = c.list("custom").unwrap();
        assert!(!custom.enabled);
        assert_eq!(custom.text(), "##.ad\n||ads.example^");
        assert!(css(&b).is_empty());
        assert!(!b.check("https://ads.example/x", "", "image").blocked);
    }

    #[test]
    fn install_downloaded_rejects_html_and_empty() {
        let (_, c) = blocker_with(&[]);
        let url = "https://x.example/l.txt";
        assert!(c
            .install_downloaded(url, url, "<html>viewer page</html>".into())
            .is_err());
        assert!(c
            .install_downloaded(url, url, "! just a comment\n".into())
            .is_err());
    }

    #[test]
    fn scriptlets_disabled_without_resources() {
        let (b, _) = blocker_with(&["example.com##+js(noop)"]);
        assert!(!b.scriptlets_enabled());
        assert!(b.scriptlet_injection("https://example.com/").is_none());
    }

    fn blocker_with_resources(
        rules: &[&str],
        resources: serde_json::Value,
    ) -> (Arc<AdBlocker>, Arc<ListCuration>) {
        blocker_with_resources_inject(rules, resources, true)
    }

    fn blocker_with_resources_inject(
        rules: &[&str],
        resources: serde_json::Value,
        inject: bool,
    ) -> (Arc<AdBlocker>, Arc<ListCuration>) {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sp-scriptlet-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let res_path = dir.join("resources.json");
        std::fs::write(&res_path, resources.to_string()).unwrap();
        let mut c = cfg(rules);
        c.inject_scriptlets = inject;
        c.scriptlet_resources = res_path;
        with_store(&c, Arc::new(MemoryListStore::new())).unwrap()
    }

    #[test]
    fn only_trusted_lists_can_use_trusted_scriptlets() {
        let uassets = "https://raw.githubusercontent.com/uBlockOrigin/uAssets";
        for (source, allowed) in [
            (format!("{uassets}/master/filters/filters.txt"), true),
            (format!("{uassets}/refs/heads/master/filters/filters.txt"), true),
            ("https://ublockorigin.github.io/uAssets/filters/filters.txt".into(), true),
            (format!("{uassets}/refs/pull/1/head/filters/filters.txt"), false),
            (format!("{uassets}/master/../refs/pull/1/head/f.txt"), false),
            (format!("{uassets}/master/%2E./refs/pull/1/head/f.txt"), false),
            ("http://ublockorigin.github.io/uAssets/filters/filters.txt".into(), false),
            ("https://lists.example/l.txt".into(), false),
            ("web ui".into(), false),
        ] {
            let resources = serde_json::json!([
                { "name": "trusted-sptest.js", "aliases": ["trusted-sp.js"],
                  "kind": { "mime": "application/javascript" },
                  "content": "ZnVuY3Rpb24gdHJ1c3RlZFNwKCkgeyBtYXJrKCk7IH0=" },
                { "name": "sptest.js", "aliases": [],
                  "kind": { "mime": "application/javascript" },
                  "content": "ZnVuY3Rpb24gc3AoKSB7IG1hcmsoKTsgfQ==" },
            ]);
            let (b, c) = blocker_with_resources(&["own.com##+js(trusted-sp)"], resources);
            let rules = "one.com##+js(trusted-sp)\ntwo.com##+js(trusted-sptest)\nthree.com##+js(sptest)";
            c.add_list("l", &source, rules.into()).unwrap();
            let used = |url| b.scriptlet_injection(url).is_some();
            assert!(used("https://own.com/"), "the user's own rules");
            assert_eq!(used("https://one.com/"), allowed, "{source}");
            assert_eq!(used("https://two.com/"), allowed, "{source}");
            assert!(used("https://three.com/"), "an ordinary one is for every list");
        }
    }

    #[test]
    fn a_body_too_big_to_hold_is_refused_on_adblocks_own_paths() {
        let (b, _) = blocker_with(&[]);
        let req = hyper::Request::new(());
        let own = format!("https://news.test{}cosmetic", routes::PREFIX);
        let own = b.check_request(&own, &req, None);
        assert_eq!(b.own_response(&own, None).unwrap().status(), 413);
        let other = b.check_request("https://news.test/", &req, None);
        assert!(b.own_response(&other, None).is_none());
    }

    #[test]
    fn a_downloaded_list_cannot_take_the_place_of_the_users_rules() {
        let (b, c) = blocker_with(&["||mine.com^"]);
        for (url, text) in [
            ("https://x.example/l.txt", "! Title: Custom\n||a.com^"),
            ("https://x.example/m.txt", "! Title: custom-web\n||b.com^"),
            ("https://x.example/custom.txt", "||c.com^"),
        ] {
            let entry = c.install_downloaded(url, url, text.into()).unwrap();
            assert!(!["custom", "custom-web"].contains(&entry.name.to_lowercase().as_str()), "{}", entry.name);
        }
        for host in ["mine.com", "a.com", "b.com", "c.com"] {
            assert!(b.check(&format!("https://{host}/x"), "", "image").blocked, "{host}");
        }
    }

    #[test]
    fn scriptlet_injection_resolves_matching_rule() {
        let (b, _) = blocker_with_resources(
            &["example.com##+js(sptest)"],
            serde_json::json!([{
                "name": "sptest.js",
                "kind": {"mime": "application/javascript"},
                "content": "d2luZG93Ll9fc3Bfc2NyaXB0bGV0X3Jhbj10cnVlOw=="
            }]),
        );
        assert!(b.scriptlets_enabled());
        let inj = b.scriptlet_injection("https://example.com/").unwrap();
        assert!(inj.js.contains("window.__sp_scriptlet_ran"), "js was: {:?}", inj.js);
        assert!(b.scriptlet_injection("https://other.test/").is_none());
    }

    #[test]
    fn scriptlet_injection_names_function_style_scriptlet() {
        let (b, c) = blocker_with_resources(
            &["example.com##+js(nooper, 1)"],
            serde_json::json!([{
                "name": "nooper.js",
                "aliases": ["noop-alias.js"],
                "kind": {"mime": "application/javascript"},
                "content": "ZnVuY3Rpb24gbm9vcGVyRm4oYSl7dm9pZCBhO30="
            }]),
        );
        let inj = b.scriptlet_injection("https://example.com/").unwrap();
        assert!(inj.js.contains("function nooperFn"), "js: {:?}", inj.js);
        assert!(inj.js.contains("nooperFn(\"1\")"), "invocation missing: {:?}", inj.js);
        assert_eq!(inj.names, vec!["nooper.js".to_string()]);
        let lib = c.scriptlets().library();
        assert!(lib.iter().any(|s| s.name == "nooper.js" && s.injectable));
    }

    #[test]
    fn redirect_rules_carry_a_decoded_stand_in_body() {
        // Redirects are not scriptlets: they must work with injection off too,
        // which is why the resource file loads regardless of that switch.
        for inject in [true, false] {
            let (b, _) = blocker_with_resources_inject(
                &["||ads.example.com/analytics.js^$script,redirect=noopjs"],
                serde_json::json!([{
                    "name": "noop.js",
                    "aliases": ["noopjs"],
                    "kind": {"mime": "application/javascript"},
                    "content": "Ly8gbm9vcA=="
                }]),
                inject,
            );
            let d = b.check("https://ads.example.com/analytics.js", "https://news.test/", "script");
            assert!(d.blocked);
            let r = d.redirect.expect("a $redirect rule must supply a body");
            assert_eq!(r.mime, "application/javascript");
            assert_eq!(r.body, b"// noop");
            assert_eq!(b.scriptlets_enabled(), inject, "the inject switch still gates injection");
        }
    }

    /// The model files are served to whichever page asked, so the name in the
    /// URL decides which file is read. Only the manifest and the shards beside
    /// it are reachable, and a name carrying a path of its own reads nothing.
    #[test]
    fn only_the_model_files_are_readable_by_name() {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sp-blur-model-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(dir.join("blur-model")).unwrap();
        std::fs::write(dir.join("blur-model").join("model.json"), b"{}").unwrap();
        std::fs::write(dir.join("blur-model").join("w.bin"), b"weights").unwrap();
        std::fs::write(dir.join("secret.txt"), b"not yours").unwrap();

        let mut c = cfg(&[]);
        c.data_dir = dir.clone();
        let (b, _) = with_store(&c, Arc::new(MemoryListStore::new())).unwrap();

        assert_eq!(b.blur_model_file("model.json").unwrap().1, "application/json");
        assert_eq!(b.blur_model_file("w.bin").unwrap().0, b"weights");
        for bad in [
            "../secret.txt",
            "../../etc/passwd",
            "..\\secret.txt",
            ".hidden.bin",
            "secret.txt",
            "",
            "missing.bin",
        ] {
            assert!(b.blur_model_file(bad).is_none(), "{bad} must not be readable");
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(b.blur_model_file("w.bin").unwrap().0, b"weights", "read only once");
    }

    /// The blur is one feature made of two edits — a script into the page and a
    /// permission onto the picture responses — and both hang off one switch.
    #[test]
    fn the_blur_switch_puts_the_script_in_and_opens_the_pictures_up() {
        fn parts(content_type: &str) -> hyper::http::response::Parts {
            hyper::Response::builder()
                .header(hyper::header::CONTENT_TYPE, content_type)
                .body(())
                .unwrap()
                .into_parts()
                .0
        }
        let page = b"<html><head></head><body><img src=x></body></html>";
        let (b, _) = blocker_with(&[]);
        for (setting, want) in [(r#"{"blur":false}"#, false), (r#"{"blur":true}"#, true)] {
            b.set_decisions(setting.as_bytes()).unwrap();

            let mut html = parts("text/html");
            let d = b.check("https://news.test/", "https://news.test/", "document");
            let edit = b.filter_response("https://news.test/", &d, &mut html, Some(page), &Hangup::default());
            let out = String::from_utf8(edit.body.unwrap_or_else(|| page.to_vec())).unwrap();
            assert_eq!(out.contains("abx-blur"), want, "blur={want}, page: {out}");

            let mut img = parts("image/png");
            let d = b.check("https://news.test/p.png", "https://news.test/", "image");
            b.filter_response("https://news.test/p.png", &d, &mut img, None, &Hangup::default());
            assert_eq!(
                img.headers.contains_key("access-control-allow-origin"),
                want,
                "blur={want}: a picture is only opened up while the detector needs it"
            );
        }
    }

    /// The log tag names the blur edits that actually went into the page, so a
    /// page that came back unblurred can be told apart from one that was never
    /// touched. The stylesheet only goes in when blur-on-load asks for it.
    #[test]
    fn the_log_tag_names_the_blur_edits_that_went_in() {
        let page = b"<html><head></head><body><img src=x></body></html>";
        let (b, _) = blocker_with(&[]);
        for (setting, want) in [
            (r#"{"blur":false}"#, vec![]),
            (r#"{"blur":true,"blur_on_load":false}"#, vec!["blur script"]),
            (r#"{"blur":true,"blur_on_load":true}"#, vec!["blur script", "blur-on-load css"]),
        ] {
            b.set_decisions(setting.as_bytes()).unwrap();
            let mut html = hyper::Response::builder()
                .header(hyper::header::CONTENT_TYPE, "text/html")
                .body(())
                .unwrap()
                .into_parts()
                .0;
            let d = b.check("https://news.test/", "https://news.test/", "document");
            let edit = b.filter_response("https://news.test/", &d, &mut html, Some(page), &Hangup::default());
            assert_eq!(edit.injected.iter().map(String::as_str).collect::<Vec<_>>(), want, "settings: {setting}");
        }
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    /// A page is unpacked to be edited and goes on unpacked. One that can't be
    /// edited goes on as it came, still marked as compressed.
    #[test]
    fn a_compressed_page_is_edited() {
        let (b, _) = blocker_with(&["news.test##.ad"]);
        let d = b.check("https://news.test/", "", "document");
        let answer = |body: &[u8]| {
            let mut parts = hyper::Response::builder()
                .header("content-type", "text/html")
                .header("content-encoding", "gzip")
                .header("content-length", body.len())
                .body(())
                .unwrap()
                .into_parts()
                .0;
            assert!(b.reads_body(&d, 200, &parts.headers).is_some());
            let edit = b.filter_response("https://news.test/", &d, &mut parts, Some(body), &Hangup::default());
            (edit.body, parts.headers)
        };

        let (body, headers) = answer(&gzip(b"<head></head><p>hi</p>"));
        let body = String::from_utf8(body.unwrap()).unwrap();
        assert!(body.contains(".ad{display:none") && body.contains("<p>hi</p>"), "{body}");
        assert!(!headers.contains_key("content-encoding") && !headers.contains_key("content-length"));

        for body in [b"not gzip".to_vec(), gzip(&vec![b' '; rewrite::MAX_EDIT_BYTES + 1])] {
            let (edited, headers) = answer(&body);
            assert!(edited.is_none());
            assert_eq!(headers["content-encoding"], "gzip");
        }
    }

    /// The server-side blur tags every picture it actually runs detection on
    /// with its outcome and head count, so a blurred picture, a clear one and
    /// a failed one all read differently in the log. Skips like the
    /// blur_detect test when there's no local model to detect with.
    #[test]
    fn the_server_blur_tags_its_outcome_and_head_count() {
        let real_data_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("data");
        let model_path = real_data_dir.join("blur-model/model.onnx");
        let dylib = blur_detect::dylib_path(&model_path);
        if !model_path.exists() || !dylib.exists() {
            eprintln!("skipping: needs {} and {}", model_path.display(), dylib.display());
            return;
        }

        // A real data_dir points settings_path() at the real, live
        // data/settings/adblock.json too — this test only needs the model
        // files that live there, so it copies those into an isolated data
        // dir rather than pointing at the real one, or every run of this
        // test would overwrite whatever the dashboard has saved.
        let data_dir = std::env::temp_dir().join(format!(
            "sp-server-blur-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        let model_dir = data_dir.join("blur-model");
        std::fs::create_dir_all(&model_dir).unwrap();
        for entry in std::fs::read_dir(real_data_dir.join("blur-model")).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_file() {
                std::fs::copy(entry.path(), model_dir.join(entry.file_name())).unwrap();
            }
        }

        let (b, _) =
            with_store(&AdblockConfig { data_dir: data_dir.clone(), ..cfg(&[]) }, Arc::new(MemoryListStore::new())).unwrap();
        b.set_decisions(br#"{"blur_server":true,"blur_men":true,"blur_women":true}"#).unwrap();

        let fixture = |name: &str| std::fs::read(real_data_dir.join("blur-model").join(name)).unwrap();
        let parts = || {
            hyper::Response::builder()
                .header(hyper::header::CONTENT_TYPE, "image/jpeg")
                .body(())
                .unwrap()
                .into_parts()
                .0
        };

        let person = fixture("test-person.jpg");
        let d = b.check("https://news.test/p.jpg", "https://news.test/", "image");
        let mut p = parts();
        let edit = b.filter_response("https://news.test/p.jpg", &d, &mut p, Some(&person), &Hangup::default());
        assert_eq!(edit.injected[0], "processed", "person picture: {:?}", edit.injected);
        assert!(edit.body.is_some(), "a processed picture comes back blurred");

        let mut p = parts();
        p.headers.insert(hyper::header::CONTENT_ENCODING, "gzip".parse().unwrap());
        assert!(b.reads_body(&d, 200, &p.headers).is_some(), "a compressed picture is looked at too");
        let edit = b.filter_response("https://news.test/p.jpg", &d, &mut p, Some(&gzip(&person)), &Hangup::default());
        assert_eq!(edit.injected[0], "processed", "compressed person picture: {:?}", edit.injected);
        assert!(!p.headers.contains_key(hyper::header::CONTENT_ENCODING), "the blurred copy is not compressed");

        let empty = fixture("test-empty.jpg");
        let d = b.check("https://news.test/e.jpg", "https://news.test/", "image");
        let mut p = parts();
        let edit = b.filter_response("https://news.test/e.jpg", &d, &mut p, Some(&empty), &Hangup::default());
        assert_eq!(edit.injected[0], "clear", "empty picture: {:?}", edit.injected);
        assert!(edit.body.is_none(), "a clear picture is forwarded untouched");
        assert_eq!(
            edit.injected[1..],
            ["men:0".to_string(), "women:0".to_string(), "person:0".to_string(), format!("gpu:{}", b.blur_model().unwrap().provider())],
            "empty picture: {:?}",
            edit.injected
        );

        let waiting = hangup::Waiting::new();
        let gone = waiting.hangup();
        drop(waiting);
        let d = b.check("https://news.test/p.jpg", "https://news.test/", "image");
        let mut p = parts();
        let edit = b.filter_response("https://news.test/p.jpg", &d, &mut p, Some(&person), &gone);
        assert!(edit.body.is_none() && edit.injected.is_empty(), "a hung-up caller gets no work done: {:?}", edit.injected);

        std::fs::remove_dir_all(&data_dir).ok();
    }

    /// A picture on the skip list is streamed on: neither buffered nor shown to
    /// the model, also when it is opened on its own as a page.
    #[test]
    fn the_server_blur_leaves_a_picture_on_the_skip_list_alone() {
        let data_dir = std::env::temp_dir().join(format!("blur-skip-decision-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data_dir);
        let (b, _) =
            with_store(&AdblockConfig { data_dir: data_dir.clone(), ..cfg(&[]) }, Arc::new(MemoryListStore::new())).unwrap();
        b.set_decisions(br#"{"blur_server":true}"#).unwrap();
        b.edit_blur_skips(br#"{"url":"khms*.maps.test"}"#).unwrap();

        let mut headers = hyper::HeaderMap::new();
        headers.insert(hyper::header::CONTENT_TYPE, "image/jpeg".parse().unwrap());
        for (url, want) in [("https://khms0.maps.test/kh/1", false), ("https://photos.test/1.jpg", true)] {
            for kind in ["image", "fetch", "document"] {
                let d = b.check(url, "https://www.maps.test/", kind);
                assert_eq!(b.reads_body(&d, 200, &headers).is_some(), want, "{url} as {kind}");
            }
        }
        std::fs::remove_dir_all(&data_dir).unwrap();
    }

    /// `blur_server` only means "buffer this in case it's a picture" — it must
    /// not make a background `fetch()`/XHR for an HTML template get the
    /// page-editing treatment (cosmetic CSS, scriptlets, the runtime script)
    /// meant for an actual page load. Regression test: turning `blur_server` on
    /// used to break Azure B2C's `selfAsserted.html` template fetch by splicing
    /// the cosmetic runtime script into it.
    #[test]
    fn blur_server_does_not_edit_a_non_page_fetch_of_html() {
        let (b, _) = blocker_with(&[]);
        b.set_decisions(br#"{"blur_server":true,"blur_women":true}"#).unwrap();

        let url = "https://login.example.com/selfAsserted.html";
        let req = hyper::Request::builder()
            .uri(url)
            .header("sec-fetch-dest", "empty")
            .header("x-requested-with", "XMLHttpRequest")
            .body(())
            .unwrap();
        let d = b.check_request(url, &req, None);
        assert!(d.wants_body, "blur_server's image guess still buffers a fetch");

        let mut html = hyper::Response::builder()
            .header(hyper::header::CONTENT_TYPE, "text/html")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let page = b"<html><body><script>buildForm()</script></body></html>";
        let edit = b.filter_response(url, &d, &mut html, Some(page), &Hangup::default());
        assert!(
            edit.body.is_none(),
            "a non-page fetch's HTML must pass through untouched, not get the page-editing treatment"
        );
    }

    /// The site's policy, in the headers and in the page, is removed, or with the
    /// switch on stays and names what we put in. A "not changed" answer gets the same,
    /// because the browser shows its saved copy under that answer's headers.
    #[test]
    fn a_kept_policy_names_what_goes_into_the_page() {
        let (b, _) = blocker_with(&["news.test##.ad", "||news.test^$csp=font-src 'none'"]);
        let d = b.check("https://news.test/a?b", "", "document");
        let page = br#"<head><meta http-equiv="Content-Security-Policy" content="script-src 'self'"></head>"#;
        let answer = |status: u16, body: Option<&[u8]>| {
            let mut parts = hyper::Response::builder()
                .status(status)
                .header("content-type", "text/html")
                .header("content-security-policy", "default-src 'self'")
                .body(())
                .unwrap()
                .into_parts()
                .0;
            let edit = b.filter_response("https://news.test/a?b", &d, &mut parts, body, &Hangup::default());
            let policies = parts.headers.get_all("content-security-policy").iter();
            let policies: Vec<_> = policies.map(|v| v.to_str().unwrap().to_string()).collect();
            (policies, String::from_utf8(edit.body.unwrap_or_default()).unwrap())
        };
        let nonce_in = |html: &str| {
            let (_, rest) = html.split_once("<script nonce=\"").unwrap();
            rest.split_once('"').unwrap().0.to_string()
        };

        let (policies, html) = answer(200, Some(page));
        assert_eq!(policies, ["font-src 'none'"], "off, the site's own policy is removed");
        let nonce = nonce_in(&html);
        assert!(html.contains("content=\"\""), "{html}");
        assert_eq!(answer(304, None).0, policies);
        b.set_decisions(br#"{"runtime":false}"#).unwrap();
        let (policies, html) = answer(200, Some(page));
        assert_eq!(policies[0], "default-src 'self'", "styles alone never cost a site its policy");
        assert!(html.contains("content=\"script-src 'self'\""), "{html}");
        assert_eq!(answer(304, None).0, policies);
        b.set_decisions(br#"{"runtime":true}"#).unwrap();

        b.set_decisions(br#"{"keep_csp":true}"#).unwrap();
        let (policies, html) = answer(200, Some(page));
        let kept = format!(
            "default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'nonce-{nonce}'; \
             connect-src 'self' https://news.test/__abx/cosmetic"
        );
        assert_eq!(policies, [kept.as_str(), "font-src 'none'"]);
        assert_eq!(nonce_in(&html), nonce, "a page saved before the switch was turned still works");
        assert!(html.contains(&format!("content=\"script-src 'self' 'nonce-{nonce}'\"")), "{html}");
        assert!(html.contains(&format!("data-ab-css nonce=\"{nonce}\"")), "{html}");
        assert_eq!(answer(304, None).0, policies);

        b.set_decisions(br#"{"enabled":false}"#).unwrap();
        assert_eq!(answer(304, None).0[0], "default-src 'self'", "nothing of ours goes in");
    }

    #[test]
    fn a_policy_cannot_name_an_ipv6_address() {
        let (b, _) = blocker_with(&[]);
        b.set_decisions(br#"{"blur":true}"#).unwrap();
        let ours = |url: &str| b.ours(url, &b.decisions.settings()).blur_worker.unwrap();
        assert_eq!(ours("http://[::1]:80/x"), "'self'");
        assert_eq!(ours("http://a.test:81?x"), "http://a.test:81/__abx/blur-worker.js");
    }

    #[test]
    fn a_stand_in_can_be_a_binary_file_and_is_never_injectable() {
        // 1x1.gif, uBO's transparent pixel, as raw bytes rather than text.
        let gif: [u8; 14] = [
            0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 1, 0, 1, 0, 0x80, 0, 0, 0,
        ];
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let (b, c) = blocker_with_resources(
            &["||ads.example.com/px.gif^$image,redirect=1x1-transparent.gif"],
            serde_json::json!([{
                "name": "1x1.gif",
                "aliases": ["1x1-transparent.gif"],
                "kind": {"mime": "image/gif"},
                "content": STANDARD.encode(gif)
            }]),
        );
        let d = b.check("https://ads.example.com/px.gif", "https://news.test/", "image");
        assert!(d.blocked);
        let r = d.redirect.expect("an image rule must serve an image");
        assert_eq!(r.mime, "image/gif");
        assert_eq!(r.body, gif, "the bytes must survive the round trip");

        let lib = c.scriptlets().library();
        let entry = lib.iter().find(|s| s.name == "1x1.gif").unwrap();
        assert!(!entry.injectable, "a stand-in file is served, never injected");
    }

    #[test]
    fn a_plain_block_has_no_stand_in_body() {
        let (b, _) = blocker_with(&["||ads.example.com^"]);
        let d = b.check("https://ads.example.com/x.js", "", "script");
        assert!(d.blocked);
        assert!(d.redirect.is_none(), "nothing to serve for a rule without $redirect");
        assert!(b.check("https://ok.example.com/x.js", "", "script").redirect.is_none());
    }

    #[test]
    fn removeparam_reports_the_cleaned_url_without_blocking() {
        let (b, _) = blocker_with(&["$removeparam=utm_source"]);
        let d = b.check("https://shop.example/item?id=7&utm_source=ad", "", "document");
        assert!(!d.blocked, "$removeparam cleans, it does not block");
        assert_eq!(d.rewritten_url.as_deref(), Some("https://shop.example/item?id=7"));
        let clean = b.check("https://shop.example/item?id=7", "", "document");
        assert!(clean.rewritten_url.is_none(), "nothing to strip, nothing to report");
    }

    #[test]
    fn the_switches_decide_what_a_decision_carries() {
        let (b, _) = blocker_with_resources_inject(
            &[
                "||ads.example.com/analytics.js^$script,redirect=noopjs",
                "$removeparam=utm_source",
                "$csp=worker-src 'none',domain=shop.example",
            ],
            serde_json::json!([{
                "name": "noop.js",
                "aliases": ["noopjs"],
                "kind": {"mime": "application/javascript"},
                "content": "Ly8gbm9vcA=="
            }]),
            false,
        );
        let redirect = |b: &AdBlocker| {
            b.check("https://ads.example.com/analytics.js", "https://news.test/", "script")
        };
        let cleaned = |b: &AdBlocker| {
            b.check(
                "https://shop.example/i?id=7&utm_source=ad",
                "https://shop.example/",
                "document",
            )
        };

        b.set_decisions(br#"{"redirect":false}"#).unwrap();
        assert!(redirect(&b).blocked, "the block itself is not a switch");
        assert!(redirect(&b).redirect.is_none(), "no stand-in body once it is off");
        assert!(cleaned(&b).rewritten_url.is_some(), "the other switches are untouched");
        assert!(cleaned(&b).csp.is_some());

        b.set_decisions(br#"{"redirect":true,"removeparam":false,"csp":false}"#).unwrap();
        assert!(redirect(&b).redirect.is_some(), "back on");
        assert!(cleaned(&b).rewritten_url.is_none(), "no cleaned url once it is off");
        assert!(cleaned(&b).csp.is_none(), "no directives once it is off");

        assert!(b.set_decisions(b"[]").is_err(), "adblock rejects what is not an object");
    }

    #[test]
    fn cosmetic_css_keeps_the_pure_css_rules_and_drops_the_ones_needing_a_dom() {
        let (b, _) = blocker_with(&[
            "example.com##.ad-banner",
            "example.com###sponsored",
            "example.com##body:style(overflow: auto !important)",
            "example.com##.promo:has-text(Ad)",
        ]);
        let css = b.cosmetic_css("https://example.com/", &[], &[]);
        assert!(css.contains(".ad-banner{display:none !important}\n"), "hide rule: {css}");
        assert!(css.contains("#sponsored{display:none !important}\n"), "hide rule: {css}");
        assert!(
            css.contains("body{overflow: auto !important}\n"),
            ":style() is pure CSS and must be emitted: {css}"
        );
        assert!(!css.contains(":has-text"), "an operator rule needs a live DOM: {css}");
        assert!(
            css.find("body{overflow").unwrap() > css.find(".ad-banner").unwrap(),
            "unbreak rules must come after the hide rules so they win: {css}"
        );
    }

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn generic_cosmetic_rules_match_the_pages_classes_and_ids() {
        let (b, c) = blocker_with(&[]);
        c.add_list(
            "some-list",
            "https://x.example/l.txt",
            "##.adsbox\n###ad-container\n##.adbox.banner_ads".into(),
        )
        .unwrap();
        let css = b.cosmetic_css(
            "https://any.example/",
            &strings(&["adsbox", "adbox", "banner_ads"]),
            &strings(&["ad-container"]),
        );
        assert!(css.contains(".adsbox{display:none !important}\n"), "css was: {css}");
        assert!(css.contains("#ad-container{display:none !important}\n"), "css was: {css}");
        assert!(css.contains(".adbox.banner_ads{display:none !important}\n"), "css was: {css}");
        assert!(b.cosmetic_css("https://any.example/", &[], &[]).is_empty());
    }

    #[test]
    fn custom_generic_rules_inject_unconditionally() {
        let (b, _) = blocker_with(&["##.adsbygoogle", "example.com##+js(noop)", "##^script:has-text(x)"]);
        let css = b.cosmetic_css("https://any.example/", &[], &[]);
        assert!(css.contains(".adsbygoogle{display:none !important}\n"), "css was: {css}");
        assert!(!css.contains("+js"), "css was: {css}");
        assert!(!css.contains("^script"), "css was: {css}");
    }

    #[test]
    fn generichide_exception_suppresses_generic_rules_only() {
        let (b, _) = blocker_with(&[
            "##.adsbox",
            "quiet.example##.site-ad",
            "@@||quiet.example^$generichide",
        ]);
        let css = b.cosmetic_css("https://quiet.example/", &strings(&["adsbox"]), &[]);
        assert!(!css.contains(".adsbox"), "generic rule must be off here: {css}");
        assert!(css.contains(".site-ad"), "site-specific rule stays: {css}");
        let css = b.cosmetic_css("https://other.example/", &strings(&["adsbox"]), &[]);
        assert!(css.contains(".adsbox"), "css was: {css}");
    }

    #[test]
    fn procedural_rules_go_out_as_json_for_the_page_to_evaluate() {
        let (b, _) = blocker_with(&[
            "example.com##.promo:has-text(Ad)",
            "example.com##.wrap:upward(2)",
            "example.com##.tile:remove()",
            "example.com##.box:remove-attr(onclick)",
            "example.com##.ad-banner",
            "example.com##body:style(overflow: auto !important)",
        ]);
        let json = b.procedural_actions("https://example.com/");
        let rules: Vec<serde_json::Value> = serde_json::from_str(&json).unwrap();
        assert_eq!(rules.len(), 4, "only the rules plain CSS cannot carry: {json}");
        assert!(json.contains(r#"{"type":"has-text","arg":"Ad"}"#), "{json}");
        assert!(json.contains(r#"{"type":"upward","arg":"2"}"#), "{json}");
        assert!(json.contains(r#""action":{"type":"remove"}"#), "{json}");
        assert!(json.contains(r#""action":{"type":"remove-attr","arg":"onclick"}"#), "{json}");
        assert!(!json.contains("ad-banner"), "a plain hide rule is CSS, not procedural: {json}");
        assert!(!json.contains("overflow"), ":style() alone is CSS too: {json}");

        assert!(b.procedural_actions("https://other.test/").is_empty(), "wrong site, no rules");

        // The `#?#` family is the same thing written the ABP way.
        let (b, _) = blocker_with(&["example.com#?#.promo:-abp-contains(Ad)"]);
        let json = b.procedural_actions("https://example.com/");
        assert!(json.contains(r#"{"type":"has-text","arg":"Ad"}"#), "{json}");

        // Every entry starts with the selector chain, which is what the
        // in-page evaluator walks.
        assert!(rules.iter().all(|r| r["selector"].is_array()), "{json}");
    }

    #[test]
    fn the_evaluator_comes_back_finished_and_carrying_its_rules() {
        let (b, _) = blocker_with(&["example.com##.promo:has-text(Ad)"]);
        let js = b.procedural_injection("https://example.com/").unwrap();
        assert!(js.contains(r#"{"type":"has-text","arg":"Ad"}"#), "{js}");
        assert!(!js.contains("__PROCEDURAL_FILTERS__"), "placeholder must be replaced");
        assert!(b.procedural_injection("https://other.test/").is_none(), "no rules, no script");

        // A rule that matches on markup must not be able to close the tag it is
        // sitting in.
        let (b, _) = blocker_with(&["example.com##.promo:has-text(</script>)"]);
        let js = b.procedural_injection("https://example.com/").unwrap();
        assert!(!js.contains("</script>"), "{js}");
        assert!(js.contains("u003c/script>"), "escaped, still the same string: {js}");
    }

    /// The evaluator ships as text and only ever runs in a browser, so a syntax
    /// error in it would reach every page before anyone noticed. Node parses it
    /// here as a stand-in; skipped where node is not installed.
    #[test]
    fn the_evaluator_parses_as_javascript() {
        if std::process::Command::new("node").arg("-v").output().is_err() {
            eprintln!("node not installed; skipping the evaluator syntax check");
            return;
        }
        let (b, _) = blocker_with(&["example.com##.promo:has-text(</b>)"]);
        let js = b.procedural_injection("https://example.com/").unwrap();
        // Named for this test alone: the tests run in one process, so two of
        // them sharing a scratch file would delete each other's mid-check.
        let path = std::env::temp_dir()
            .join(format!("adblock-evaluator-check-{}.js", std::process::id()));
        std::fs::write(&path, &js).unwrap();
        let out = std::process::Command::new("node").arg("--check").arg(&path).output().unwrap();
        assert!(
            out.status.success(),
            "the evaluator does not parse: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn csp_rules_hand_their_directives_to_the_caller() {
        let (b, _) = blocker_with(&[
            "||ads.example.com^",
            "$csp=worker-src 'none',domain=example.com",
        ]);
        let page = b.check("https://example.com/", "https://example.com/", "document");
        assert!(!page.blocked);
        assert_eq!(page.csp.as_deref(), Some("worker-src 'none'"));

        let frame = b.check("https://example.com/f", "https://example.com/", "subdocument");
        assert_eq!(frame.csp.as_deref(), Some("worker-src 'none'"), "frames carry it too");

        let script = b.check("https://example.com/a.js", "https://example.com/", "script");
        assert!(script.csp.is_none(), "$csp is only for a page the browser renders");
        let other = b.check("https://other.test/", "https://other.test/", "document");
        assert!(other.csp.is_none(), "wrong site");
        let blocked = b.check("https://ads.example.com/", "https://example.com/", "document");
        assert!(blocked.blocked);
        assert!(blocked.csp.is_none(), "a blocked page has no response to add a header to");
    }

    #[test]
    fn github_blob_urls_are_normalized() {
        assert_eq!(
            normalize_list_url("https://github.com/org/repo/blob/main/list.txt"),
            "https://raw.githubusercontent.com/org/repo/main/list.txt"
        );
        let plain = "https://easylist.to/easylist/easylist.txt";
        assert_eq!(normalize_list_url(plain), plain);
    }

    #[test]
    fn tester_input_is_lax() {
        assert_eq!(normalize_test_url("https://a.com/x"), "https://a.com/x");
        assert_eq!(normalize_test_url("http://a.com"), "http://a.com");
        assert_eq!(normalize_test_url("a.com"), "https://a.com");
        assert_eq!(normalize_test_url(" ads.host.com/pixel?id=1 "), "https://ads.host.com/pixel?id=1");
        assert_eq!(normalize_test_url("//cdn.a.com/x.js"), "https://cdn.a.com/x.js");
        assert_eq!(normalize_test_url("/ads.js"), "https://any-host.invalid/ads.js");
    }
}
