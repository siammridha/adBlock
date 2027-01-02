//! What goes into a page: the cosmetic rules as CSS, the scriptlets, and the
//! scripts of ours that run in it.

use std::sync::Arc;

use adblock::cosmetic_filter_cache::{ProceduralOrActionFilter, UrlSpecificResources};

use super::engine::Rules;
use super::scriptlets::{ScriptletInjection, ScriptletLibrary};
use super::{csp, encoding, rewrite, routes, settings, AdBlocker, ResponseEdit};

/// The in-page evaluator for procedural cosmetic rules. What `:has-text` or
/// `:remove()` means is a filter-rule question, so the rules and the evaluator
/// that reads them both belong here.
pub(super) const PROCEDURAL_RUNTIME: &str = include_str!("injected/procedural_runtime.js");

impl AdBlocker {
    /// What the policy of the page at `url` has to allow for our part of it.
    pub(super) fn ours(&self, url: &str, on: &settings::DecisionSettings) -> csp::Ours {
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

    pub(super) fn rules_to_inject(&self, url: &str, on: &settings::DecisionSettings) -> Option<PageRules> {
        (on.cosmetic || on.scriptlets).then(|| self.page_rules(url)).flatten()
    }

    /// Everything of ours that runs in a page with these rules.
    pub(super) fn page_script(&self, on: &settings::DecisionSettings, rules: Option<&PageRules>) -> PageScript {
        let scriptlets = rules
            .filter(|_| on.scriptlets)
            .and_then(|page| page.scriptlets(&self.core.scriptlets));
        // The scan below sees the page only as it was served, so on a page that
        // builds itself in JavaScript the runtime is the only thing that can ask
        // about the class and id names appearing later. Its own switch: it costs
        // a script tag and a request per page, which is worth turning off
        // separately from the CSS.
        let runtime = on.runtime.then(|| rewrite::COSMETIC_RUNTIME_JS.as_str());
        // Procedural rules — `:has-text`, `:upward`, `:remove()` — are cosmetic
        // filtering that a stylesheet cannot carry, so they ride the cosmetic
        // switch and go out with the page rather than being asked for later.
        let procedural = rules.filter(|_| on.cosmetic).and_then(PageRules::procedural);
        // Not a filter rule but the same kind of edit: a script Adblock puts
        // into the page, on Adblock's own switch. The caller never asks for it.
        let blur = on.blurring().then(|| rewrite::blur_runtime(on));
        PageScript { scriptlets, procedural, runtime, blur }
    }

    /// Splice this page's cosmetic CSS, scriptlets and runtime into it.
    /// `None` when there was nothing to put in.
    pub(super) fn edit_page(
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
        let js = script.parts();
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
            false if !js.is_empty() => csp::loosen_page(body),
            false => body.into(),
        };
        let out = rewrite::inject_into_html(&body, &css, &js, &ours.nonce)?;
        if on.keep_csp {
            csp::open_headers(&mut parts.headers, &ours);
        } else if !js.is_empty() {
            csp::loosen_headers(&mut parts.headers);
        }
        parts.headers.remove(hyper::header::CONTENT_LENGTH);
        parts.headers.remove(hyper::header::CONTENT_ENCODING);
        Some(ResponseEdit {
            body: Some(out),
            scriptlets: script.scriptlets.map(|i| i.names).unwrap_or_default(),
            injected: [("blur script", on.blurring()), ("blur-on-load css", !blur_css.is_empty())]
                .into_iter()
                .filter(|(_, went_in)| *went_in)
                .map(|(name, _)| name.to_string())
                .collect(),
        })
    }

    /// `None` while Adblock is off.
    pub(super) fn page_rules(&self, url: &str) -> Option<PageRules> {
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
    pub(super) fn cosmetic_css_for_names(&self, url: &str, classes: &[String], ids: &[String]) -> String {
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
}

/// The scripts that go into one page. The two big ones are the same for every page,
/// so they are kept apart and not copied until the page is put together.
pub(super) struct PageScript {
    scriptlets: Option<ScriptletInjection>,
    procedural: Option<String>,
    runtime: Option<&'static str>,
    blur: Option<Arc<str>>,
}

impl PageScript {
    /// In the order they run.
    pub(super) fn parts(&self) -> Vec<&str> {
        [
            self.scriptlets.as_ref().map(|i| i.js.as_str()),
            self.procedural.as_deref(),
            self.runtime,
            self.blur.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

/// Everything the rules say about one page, asked for once.
pub(super) struct PageRules {
    pub(super) rules: Arc<Rules>,
    pub(super) found: UrlSpecificResources,
}

impl PageRules {
    pub(super) fn css(&self, classes: &[impl AsRef<str>], ids: &[impl AsRef<str>]) -> String {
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
    pub(super) fn procedural(&self) -> Option<String> {
        let rules = self.procedural_actions();
        (!rules.is_empty()).then(|| {
            PROCEDURAL_RUNTIME.replace("__PROCEDURAL_FILTERS__", &rules.replace('<', "\\u003c"))
        })
    }

    /// This page's procedural rules as the engine's own JSON array. The rules
    /// that do reduce to CSS went out with `css` instead, so nothing
    /// is applied twice.
    pub(super) fn procedural_actions(&self) -> String {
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

    pub(super) fn scriptlets(&self, library: &ScriptletLibrary) -> Option<ScriptletInjection> {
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

/// Emit one hide rule per selector, in a stable order.
pub(super) fn hide_rules(selectors: std::collections::BTreeSet<String>) -> String {
    let mut css = String::new();
    for sel in selectors {
        css.push_str(&sel);
        css.push_str("{display:none !important}\n");
    }
    css
}
