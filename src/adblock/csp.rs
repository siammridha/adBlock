//! A site's own Content-Security-Policy, which would stop the scripts and styles
//! Adblock puts into its pages. Either it is taken away, or it is edited so that
//! ours may run and everything else in it still applies.

use std::borrow::Cow;
use std::path::Path;

use hyper::header::{
    HeaderMap, HeaderName, HeaderValue, CONTENT_SECURITY_POLICY, CONTENT_SECURITY_POLICY_REPORT_ONLY,
};

use super::rewrite::{find_ascii, find_tag, tag_attributes};

/// What a policy has to allow for our part of a page to work.
pub(super) struct Ours {
    pub nonce: String,
    /// Where the live-DOM script asks for more rules, when it is in the page.
    pub cosmetic: Option<String>,
    /// The blur's worker, when the blur is in the page.
    pub blur_worker: Option<String>,
}

/// The secret that every site's nonce is made from. Kept on disk, because a page
/// the browser saved carries its nonce with it, and a later answer that only says
/// "not changed" has to name the same one.
pub(super) struct NonceKey([u8; 32]);

impl NonceKey {
    pub(super) fn load(path: &Path) -> Self {
        if let Some(key) = std::fs::read(path).ok().and_then(|k| k.try_into().ok()) {
            return Self(key);
        }
        let mut key = [0u8; 32];
        rustls::crypto::aws_lc_rs::default_provider()
            .secure_random
            .fill(&mut key)
            .expect("the system has random numbers");
        if let Err(e) = save(path, &key) {
            tracing::warn!(error = %e, "could not save the script nonce key, using a new one until the next start");
        }
        Self(key)
    }

    /// The nonce for one site. Nobody can work it out without the key, so a script
    /// that someone else gets into a page cannot carry it.
    pub(super) fn nonce(&self, origin: &str) -> String {
        use rustls::crypto::{aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256, tls13::OkmBlock};
        let rustls::SupportedCipherSuite::Tls13(suite) = TLS13_AES_128_GCM_SHA256 else {
            unreachable!("a TLS 1.3 suite")
        };
        let tag = suite.hkdf_provider.hmac_sign(&OkmBlock::new(&self.0), origin.as_bytes());
        tag.as_ref()[..16].iter().map(|b| format!("{b:02x}")).collect()
    }
}

fn save(path: &Path, key: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    super::disk::write_whole(path, key)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())
}

/// Take away the site's own policy, which an inline script of ours cannot run
/// under, except for who may put this page in a frame, which never stops one.
pub(super) fn loosen_headers(headers: &mut HeaderMap) {
    replace(headers, &CONTENT_SECURITY_POLICY, framing_rules);
    headers.remove(CONTENT_SECURITY_POLICY_REPORT_ONLY);
}

/// Edit the site's own policy so that our part of the page works under it. One
/// that is not plain text is taken away.
pub(super) fn open_headers(headers: &mut HeaderMap, ours: &Ours) {
    for name in [CONTENT_SECURITY_POLICY, CONTENT_SECURITY_POLICY_REPORT_ONLY] {
        replace(headers, &name, |value| match value.to_str() {
            Ok(text) => text.split(',').map(|policy| open_policy(policy, ours)).collect(),
            Err(_) => framing_rules(value),
        });
    }
}

/// `loosen_headers` for policies written in the page itself. A browser ignores
/// framing rules there, so nothing is kept.
pub(super) fn loosen_page(html: &[u8]) -> Cow<'_, [u8]> {
    replace_in_page(html, |_| String::new())
}

/// `open_headers` for policies written in the page itself.
pub(super) fn open_page<'a>(html: &'a [u8], ours: &Ours) -> Cow<'a, [u8]> {
    replace_in_page(html, |text| {
        let policies = text.split(',').map(|policy| open_policy(policy, ours));
        policies.filter(|policy| !policy.is_empty()).collect::<Vec<_>>().join(", ")
    })
}

fn replace_in_page(html: &[u8], edit: impl Fn(&str) -> String) -> Cow<'_, [u8]> {
    const NAME: &[u8] = b"content-security-policy";
    if find_ascii(html, NAME, 0).is_none() {
        return Cow::Borrowed(html);
    }
    let mut out = Vec::with_capacity(html.len() + 256);
    let (mut copied, mut from) = (0, 0);
    while let Some(tag) = find_tag(html, "meta", from) {
        from = tag.end;
        let attributes = tag_attributes(html, tag.start + "<meta".len()..tag.end);
        let value = |name: &str| {
            let (_, at) = attributes.iter().find(|(n, _)| n.eq_ignore_ascii_case(name.as_bytes()))?;
            Some(at.clone())
        };
        let (Some(kind), Some(content)) = (value("http-equiv"), value("content")) else { continue };
        if !unquoted(&html[kind]).trim_ascii().eq_ignore_ascii_case(NAME) {
            continue;
        }
        let policy = plain_text(unquoted(&html[content.clone()]))
            .map(|text| edit(&text))
            .unwrap_or_default();
        out.extend_from_slice(&html[copied..content.start]);
        out.extend_from_slice(
            format!("\"{}\"", policy.replace('&', "&amp;").replace('"', "&quot;")).as_bytes(),
        );
        copied = content.end;
    }
    out.extend_from_slice(&html[copied..]);
    Cow::Owned(out)
}

fn replace(headers: &mut HeaderMap, name: &HeaderName, edit: impl Fn(&HeaderValue) -> Vec<String>) {
    let edited: Vec<HeaderValue> = headers
        .get_all(name)
        .iter()
        .flat_map(edit)
        .filter(|policy| !policy.is_empty())
        .filter_map(|policy| HeaderValue::from_str(&policy).ok())
        .collect();
    headers.remove(name);
    for policy in edited {
        headers.append(name, policy);
    }
}

fn framing_rules(value: &HeaderValue) -> Vec<String> {
    let keeps = |directive: &&str| {
        let name = directive.split_ascii_whitespace().next().unwrap_or("");
        name.eq_ignore_ascii_case("frame-ancestors")
    };
    String::from_utf8_lossy(value.as_bytes())
        .split(',')
        .map(|policy| policy.split(';').map(str::trim).filter(keeps).collect::<Vec<_>>().join("; "))
        .collect()
}

fn open_policy(policy: &str, ours: &Ours) -> String {
    let mut policy = Policy::parse(policy);
    // These let a site refuse the plain text our scripts hand to the browser.
    policy.0.retain(|(name, _)| !matches!(name.as_str(), "trusted-types" | "require-trusted-types-for"));

    let nonce = format!("'nonce-{}'", ours.nonce);
    for (names, for_scripts) in
        [(["script-src-elem", "script-src"], true), (["style-src-elem", "style-src"], false)]
    {
        // Where every inline script may run, naming one would stop all the others.
        if !policy.allows_all_inline(&names, for_scripts) {
            policy.allow(&names, &nonce);
        }
    }
    if let Some(url) = &ours.cosmetic {
        policy.allow(&["connect-src"], url);
    }
    if let Some(worker) = &ours.blur_worker {
        policy.allow(&["worker-src", "child-src", "script-src"], worker);
        policy.allow(&["img-src"], "data:");
        policy.lift_sandbox(&["allow-scripts", "allow-same-origin"]);
    }
    policy.to_string()
}

/// One policy: each directive's name, in lower case, and its values.
struct Policy(Vec<(String, Vec<String>)>);

impl Policy {
    fn parse(text: &str) -> Self {
        let mut directives: Vec<(String, Vec<String>)> = Vec::new();
        for directive in text.split(';') {
            let mut words = directive.split_ascii_whitespace();
            let Some(name) = words.next().map(str::to_ascii_lowercase) else { continue };
            // A browser only reads the first of two with the same name.
            if directives.iter().all(|(n, _)| *n != name) {
                directives.push((name, words.map(str::to_string).collect()));
            }
        }
        Self(directives)
    }

    /// Which directive decides: the first of `names` that is there, or
    /// `default-src`. Nothing means the policy does not limit this at all.
    fn governing(&self, names: &[&str]) -> Option<usize> {
        names.iter().chain(&["default-src"]).find_map(|n| self.0.iter().position(|(name, _)| name == n))
    }

    fn allows_all_inline(&self, names: &[&str], for_scripts: bool) -> bool {
        let Some(at) = self.governing(names) else { return true };
        let has = |start: &str| {
            self.0[at].1.iter().any(|v| v.get(..start.len()).is_some_and(|v| v.eq_ignore_ascii_case(start)))
        };
        has("'unsafe-inline'")
            && !["'nonce-", "'sha256-", "'sha384-", "'sha512-"].into_iter().any(has)
            && !(for_scripts && has("'strict-dynamic'"))
    }

    /// Add one source to the directive that decides. `default-src` decides for much
    /// else too, so what it says is first copied to the last of `names`.
    fn allow(&mut self, names: &[&str], source: &str) {
        let Some(mut at) = self.governing(names) else { return };
        if self.0[at].0 == "default-src" {
            let sources = self.0[at].1.clone();
            at = self.0.len();
            self.0.push((names[names.len() - 1].to_string(), sources));
        }
        let sources = &mut self.0[at].1;
        sources.retain(|s| !s.eq_ignore_ascii_case("'none'"));
        if !sources.iter().any(|s| s == source) {
            sources.push(source.to_string());
        }
    }

    fn lift_sandbox(&mut self, flags: &[&str]) {
        let Some((_, set)) = self.0.iter_mut().find(|(name, _)| name == "sandbox") else { return };
        for flag in flags {
            if !set.iter().any(|f| f.eq_ignore_ascii_case(flag)) {
                set.push(flag.to_string());
            }
        }
    }
}

impl std::fmt::Display for Policy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, (name, values)) in self.0.iter().enumerate() {
            f.write_str(if i == 0 { "" } else { "; " })?;
            f.write_str(name)?;
            values.iter().try_for_each(|v| write!(f, " {v}"))?;
        }
        Ok(())
    }
}

fn unquoted(value: &[u8]) -> &[u8] {
    match value {
        [q @ (b'"' | b'\''), inner @ .., end] if q == end => inner,
        _ => value,
    }
}

/// An attribute's value with its `&…;` codes read. `None` for one that is not plain
/// ASCII or has a code no policy needs.
fn plain_text(value: &[u8]) -> Option<String> {
    let mut rest = std::str::from_utf8(value).ok().filter(|v| v.is_ascii())?;
    let mut out = String::with_capacity(rest.len());
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        let code = rest.split_once(';').filter(|(code, _)| {
            code.strip_prefix('#').unwrap_or(code).bytes().all(|b| b.is_ascii_alphanumeric())
        });
        let Some((code, after)) = code else {
            out.push('&');
            continue;
        };
        out.push(match code {
            "apos" | "#39" | "#x27" | "#X27" => '\'',
            "quot" | "#34" | "#x22" | "#X22" => '"',
            "amp" | "#38" | "#x26" | "#X26" => '&',
            _ => return None,
        });
        rest = after;
    }
    out.push_str(rest);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORKER: &str = "https://a.test/__abx/blur-worker.js";
    const ASK: &str = "https://a.test/__abx/cosmetic";

    fn ours(cosmetic: bool, blur: bool) -> Ours {
        Ours {
            nonce: "N".into(),
            cosmetic: cosmetic.then(|| ASK.into()),
            blur_worker: blur.then(|| WORKER.into()),
        }
    }

    fn headers(policies: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for policy in policies {
            h.append(CONTENT_SECURITY_POLICY, policy.parse().unwrap());
        }
        h
    }

    #[test]
    fn only_framing_rules_outlive_the_rest_of_the_policy() {
        let mut h = headers(&[
            "default-src 'self'; Frame-Ancestors 'self' https://a.example; script-src 'none'",
            "sandbox; img-src *, frame-ancestors 'none'",
            "script-src 'self'",
        ]);
        h.append(CONTENT_SECURITY_POLICY_REPORT_ONLY, "frame-ancestors 'none'".parse().unwrap());
        loosen_headers(&mut h);
        let left: Vec<_> = h.get_all(CONTENT_SECURITY_POLICY).iter().collect();
        assert_eq!(left, ["Frame-Ancestors 'self' https://a.example", "frame-ancestors 'none'"]);
        assert!(!h.contains_key(CONTENT_SECURITY_POLICY_REPORT_ONLY));
    }

    #[test]
    fn our_scripts_and_styles_are_let_in() {
        let open = |policy: &str| open_policy(policy, &ours(false, false));
        // The directive that decides gets the nonce, and no other.
        assert_eq!(
            open("script-src 'self'; style-src a.test"),
            "script-src 'self' 'nonce-N'; style-src a.test 'nonce-N'"
        );
        assert_eq!(
            open("script-src-elem b.test; script-src 'none'; style-src *"),
            "script-src-elem b.test 'nonce-N'; script-src 'none'; style-src * 'nonce-N'"
        );
        // default-src keeps its meaning for everything else.
        assert_eq!(
            open("default-src 'none'"),
            "default-src 'none'; script-src 'nonce-N'; style-src 'nonce-N'"
        );
        // Nothing to let in where nothing is limited.
        assert_eq!(open("img-src 'self'; frame-ancestors 'none'"), "img-src 'self'; frame-ancestors 'none'");
        // A browser ignores the second of two.
        assert_eq!(open("script-src a.test; SCRIPT-SRC *"), "script-src a.test 'nonce-N'");
    }

    #[test]
    fn a_nonce_never_switches_the_sites_own_inline_code_off() {
        let open = |policy: &str| open_policy(policy, &ours(false, false));
        for policy in [
            "script-src 'self' 'unsafe-inline'",
            "default-src 'self' 'Unsafe-Inline'",
            "style-src 'unsafe-inline' 'strict-dynamic'",
        ] {
            assert_eq!(open(policy), policy);
        }
        // These already switch 'unsafe-inline' off, so ours has to be named.
        for off in ["'nonce-x'", "'sha256-x'", "'strict-dynamic'"] {
            let policy = format!("script-src 'unsafe-inline' {off}");
            assert_eq!(open(&policy), format!("{policy} 'nonce-N'"));
        }
    }

    #[test]
    fn trusted_types_go_and_the_rest_stays() {
        let open = |policy: &str| open_policy(policy, &ours(false, false));
        assert_eq!(
            open("require-trusted-types-for 'script'; trusted-types a; base-uri 'none'"),
            "base-uri 'none'"
        );
        let mut h = headers(&["require-trusted-types-for 'script'"]);
        open_headers(&mut h, &ours(false, false));
        assert!(h.is_empty(), "no empty policy is left behind");
    }

    #[test]
    fn what_our_scripts_load_is_let_in_only_when_they_are_in_the_page() {
        let policy = "default-src 'none'; sandbox allow-forms";
        assert_eq!(
            open_policy(policy, &ours(true, false)),
            format!("{policy}; script-src 'nonce-N'; style-src 'nonce-N'; connect-src {ASK}")
        );
        assert_eq!(
            open_policy(policy, &ours(false, true)),
            format!(
                "default-src 'none'; sandbox allow-forms allow-scripts allow-same-origin; \
                 script-src 'nonce-N' {WORKER}; style-src 'nonce-N'; img-src data:"
            )
        );
        assert_eq!(
            open_policy("worker-src 'self'; script-src *; style-src *; img-src data:", &ours(false, true)),
            format!("worker-src 'self' {WORKER}; script-src * 'nonce-N'; style-src * 'nonce-N'; img-src data:")
        );
    }

    #[test]
    fn every_policy_in_the_headers_is_edited() {
        let mut h = headers(&["script-src a.test, img-src *", "script-src b.test"]);
        h.append(CONTENT_SECURITY_POLICY_REPORT_ONLY, "script-src c.test".parse().unwrap());
        h.append(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_bytes(b"script-src \xff; frame-ancestors 'none'").unwrap(),
        );
        open_headers(&mut h, &ours(false, false));
        let left: Vec<_> = h.get_all(CONTENT_SECURITY_POLICY).iter().collect();
        assert_eq!(
            left,
            ["script-src a.test 'nonce-N'", "img-src *", "script-src b.test 'nonce-N'", "frame-ancestors 'none'"]
        );
        assert_eq!(h[CONTENT_SECURITY_POLICY_REPORT_ONLY], "script-src c.test 'nonce-N'");
    }

    #[test]
    fn a_policy_in_the_page_is_edited_in_place() {
        let open = |page: &str| {
            String::from_utf8(open_page(page.as_bytes(), &ours(false, false)).into_owned()).unwrap()
        };
        let is = |content: &str, want: &str| {
            let page = |content: &str| {
                format!("<head><meta charset=x>é<META content={content} http-equiv=Content-Security-Policy /></head>")
            };
            assert_eq!(open(&page(content)), page(want));
        };
        is(r#""script-src 'self'""#, r#""script-src 'self' 'nonce-N'""#);
        is(r#"'script-src &#39;self&#39; a?b&amp;c'"#, r#""script-src 'self' a?b&amp;c 'nonce-N'""#);
        is(r#""script-src &nbsp;""#, r#""""#);
        is(r#""script-src é""#, r#""""#);

        for same in [
            "<head></head>",
            r#"<!-- <meta http-equiv="content-security-policy" content="script-src x"> -->"#,
            r#"<meta name="content-security-policy" content="script-src x">"#,
        ] {
            assert_eq!(open(same), same);
        }
    }

    #[test]
    fn a_policy_in_the_page_can_be_emptied() {
        let page = br#"<meta http-equiv="content-security-policy" content="script-src 'self'"><p>x"#;
        assert_eq!(*loosen_page(page), *br#"<meta http-equiv="content-security-policy" content=""><p>x"#);
    }

    #[test]
    fn a_site_keeps_its_nonce_and_no_two_share_one() {
        let dir = std::env::temp_dir().join(format!("adblock-nonce-{}", std::process::id()));
        let path = dir.join("nonce.key");
        let key = NonceKey::load(&path);
        let a = key.nonce("https://a.test");
        assert_eq!(a.len(), 32);
        assert_ne!(a, key.nonce("https://b.test"));
        assert_eq!(a, NonceKey::load(&path).nonce("https://a.test"), "after a restart too");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
