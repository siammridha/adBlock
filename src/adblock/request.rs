//! What happens to a request: blocked, let through, or answered by Adblock itself.

use adblock::request::Request;
use bytes::Bytes;

use super::rules::{names_host, RuleOrigins};
use super::{classify, routes, AdBlocker};

/// Stands in for the page a request came from when we could not work out which
/// one that was. `.invalid` is reserved (RFC 2606) and can never appear in a
/// `$domain=` list, so a rule scoped to named pages correctly does not apply.
pub(super) const UNKNOWN_SOURCE: &str = "http://unknown.invalid/";

/// `$method=` rules are not supported, so the engine is never told the method
/// and none of them apply.
pub(super) const UNKNOWN_METHOD: &str = "";

/// How long a client's page stands in for the page a later request came from.
pub(super) const PAGE_TAG_TTL: std::time::Duration = std::time::Duration::from_secs(300);

/// How many clients to remember before dropping the stale ones.
pub(super) const PAGE_TAG_CAP: usize = 256;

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
    pub(super) rewritten_url: Option<String>,
    /// Content-Security-Policy directives a `$csp` rule wants added to this
    /// page. Adblock adds them itself in `filter_response`; this is kept in the
    /// decision so the second call does not have to match the rules again. Only
    /// ever set for a document or subdocument request that was not blocked — a
    /// blocked page has no response to add a header to.
    pub(super) csp: Option<String>,
    /// Adblock will want to read this response's body. The caller uses it to
    /// buffer the response instead of streaming it; it never decides for itself
    /// what happens to the bytes.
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
    pub(super) route: Option<(routes::Handler, String)>,
    /// Whether the browser is going to render this as a page — a document or
    /// subdocument request. `wants_body` can be true for other reasons (the
    /// server-side blur buffering a guessed image), so `filter_response` uses
    /// this rather than `wants_body` to decide whether the full page-editing
    /// path (cosmetic CSS, scriptlets, the runtime script) applies.
    pub(super) renders_a_page: bool,
    /// Whether the server-side blur may look at this, if it is a picture: the
    /// blur is on and the address is not on its skip list.
    pub(super) may_blur: bool,
}

impl BlockDecision {
    pub(super) fn pass() -> Self {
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
    pub(super) fn of(rule: Option<&str>, origins: &RuleOrigins) -> Self {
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

impl AdBlocker {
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
    pub(super) fn page_for(&self, client: Option<std::net::IpAddr>) -> String {
        let Some(client) = client else {
            return String::new();
        };
        let pages = self.pages.lock().expect("pages lock");
        match pages.get(&client) {
            Some((url, seen)) if seen.elapsed() < PAGE_TAG_TTL => url.clone(),
            _ => String::new(),
        }
    }

    pub(super) fn remember_page(&self, client: Option<std::net::IpAddr>, url: &str) {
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

    pub(super) fn match_request(&self, url: &str, source_url: &str, request_type: &str) -> BlockDecision {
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
    pub fn blocked_response(&self, decision: BlockDecision) -> hyper::Response<Bytes> {
        let forbidden = || {
            hyper::Response::builder()
                .status(hyper::StatusCode::FORBIDDEN)
                .body(Bytes::new())
                .expect("static blocked response is always valid")
        };
        let Some(redirect) = decision.redirect else { return forbidden() };
        // The mime comes from the resource file, so a malformed one falls back
        // to the plain block rather than failing the request.
        hyper::Response::builder()
            .status(hyper::StatusCode::OK)
            .header(hyper::header::CONTENT_TYPE, redirect.mime)
            .body(redirect.body.into())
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
    ) -> Option<hyper::Response<Bytes>> {
        let (handler, rest) = decision.route.as_ref()?;
        let Some(body) = body else {
            return Some(
                hyper::Response::builder()
                    .status(hyper::StatusCode::PAYLOAD_TOO_LARGE)
                    .body(Bytes::new())
                    .expect("static too-large response is always valid"),
            );
        };
        // A reserved path Adblock cannot answer is still Adblock's, so it is
        // refused here rather than passed on to the site.
        let Some(served) = handler(self, rest, body) else {
            return Some(
                hyper::Response::builder()
                    .status(hyper::StatusCode::NOT_FOUND)
                    .body(Bytes::new())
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
    pub(super) fn allows_host(&self, domain: &str) -> bool {
        let url = format!("https://{domain}/");
        Request::new(&url, &url, "other", UNKNOWN_METHOD).is_ok_and(|request| {
            let rules = self.core.rules();
            rules.engine.check_network_request_subset(&request, false, true).exception.is_some()
        })
    }
}

/// `https://host/path?q` → `https://host/`. The URL a rule that blocks the whole
/// host would have to match as well.
pub(super) fn host_root(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let host = rest.split(['/', '?', '#']).next()?;
    (!host.is_empty()).then(|| format!("{scheme}://{host}/"))
}

pub(super) fn filter_request_type(req_type: &str) -> &str {
    if req_type == "fetch" {
        "xmlhttprequest"
    } else {
        req_type
    }
}

/// Decode the engine's `data:<mime>;base64,<payload>` redirect into a body the
/// proxy can serve. Anything not of that shape is dropped, and the request
/// falls back to the plain block response.
pub(super) fn decode_redirect(data_url: &str) -> Option<Redirect> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let (mime, payload) = data_url.strip_prefix("data:")?.split_once(";base64,")?;
    Some(Redirect { mime: mime.to_string(), body: STANDARD.decode(payload).ok()? })
}
