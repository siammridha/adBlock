use std::io::Write;
use std::path::PathBuf;

use ::adblock::request::Request;
use ::adblock::Engine;

use super::engine::{build_engine, engine_key, load_cached_engine, save_cached_engine};
use super::request::{filter_request_type, PAGE_TAG_TTL};
use super::rules::{names_host, MAX_RULE_BYTES, MAX_RULE_DEPTH};
use super::*;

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
    assert_eq!(b.blur_model_file("w.bin").unwrap().0, b"weights"[..]);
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
    assert_eq!(b.blur_model_file("w.bin").unwrap().0, b"weights"[..], "read only once");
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

    // What follows an operator keeps its combinator, which the evaluator needs.
    let (b, _) = blocker_with(&["example.com##:matches-path(/shop) .ad"]);
    let json = b.procedural_actions("https://example.com/");
    assert!(
        json.contains(r#"[{"type":"matches-path","arg":"/shop"},{"type":"css-selector","arg":" .ad"}]"#),
        "{json}"
    );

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
