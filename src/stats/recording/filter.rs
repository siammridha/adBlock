//! Which requests a capture wants.

use super::CaptureError;

/// A request as the filter sees it.
pub(super) struct Candidate<'a> {
    pub method: &'a str,
    pub req_type: &'a str,
    pub url: &'a str,
    pub host: &'a str,
    /// The page the request came from, empty when it is not known.
    pub page: &'a str,
}

fn on() -> bool {
    true
}

/// Every field that is filled in has to match. An empty field matches anything.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Filter {
    #[serde(default)]
    site: String,
    /// Also take what the site's pages load from other sites.
    #[serde(default = "on")]
    third_party: bool,
    #[serde(default)]
    url: String,
    #[serde(default, rename = "type")]
    req_type: String,
    #[serde(default)]
    method: String,
    /// End the capture once the first matching request is complete.
    #[serde(default)]
    pub first: bool,
}

impl Filter {
    pub fn parse(raw: &[u8]) -> Result<Self, CaptureError> {
        let mut filter: Self = serde_json::from_slice(raw)
            .map_err(|e| CaptureError::Invalid(format!("bad capture filter: {e}")))?;
        let site = filter.site.trim().to_ascii_lowercase();
        let site = site.strip_prefix("*.").unwrap_or(&site);
        let plain = site.chars().all(|c| c.is_ascii_alphanumeric() || "-._".contains(c));
        if !plain || site.starts_with('.') || site.ends_with('.') {
            return Err(CaptureError::Invalid(format!(
                "'{}' is not a plain site name like example.com",
                filter.site.trim()
            )));
        }
        filter.site = site.to_string();
        filter.url = filter.url.trim().to_ascii_lowercase();
        filter.req_type = filter.req_type.trim().to_ascii_lowercase();
        filter.method = filter.method.trim().to_ascii_uppercase();
        Ok(filter)
    }

    pub fn wants(&self, c: &Candidate<'_>) -> bool {
        (self.method.is_empty() || self.method.eq_ignore_ascii_case(c.method))
            && (self.req_type.is_empty() || self.req_type == c.req_type)
            && (self.on_site(c.host) || (self.third_party && self.on_site(&host_of(c.page))))
            && (self.url.is_empty() || c.url.to_ascii_lowercase().contains(&self.url))
    }

    /// A DNS query has a name and nothing else the filter asks about.
    pub fn wants_dns(&self, domain: &str) -> bool {
        self.url.is_empty()
            && self.req_type.is_empty()
            && self.method.is_empty()
            && self.on_site(domain)
    }

    fn on_site(&self, host: &str) -> bool {
        if self.site.is_empty() {
            return true;
        }
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        host.strip_suffix(&self.site).is_some_and(|sub| sub.is_empty() || sub.ends_with('.'))
    }
}

fn host_of(url: &str) -> String {
    url.parse::<hyper::Uri>().ok().and_then(|u| u.host().map(str::to_string)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(raw: &str) -> Filter {
        Filter::parse(raw.as_bytes()).unwrap()
    }

    const IMAGE: Candidate<'static> = Candidate {
        method: "GET",
        req_type: "image",
        url: "https://cdn.other.net/Pic.png?x=1",
        host: "cdn.other.net",
        page: "https://www.example.com/news",
    };

    #[test]
    fn an_empty_filter_takes_everything() {
        let f = filter("{}");
        assert!(f.wants(&IMAGE));
        assert!(f.wants_dns("anything.example"));
    }

    #[test]
    fn a_site_covers_its_subdomains_and_nothing_that_only_looks_like_it() {
        let f = filter(r#"{"site":" *.Example.com ","third_party":false}"#);
        for (host, want) in [
            ("example.com", true),
            ("WWW.example.com", true),
            ("notexample.com", false),
            ("example.com.evil.net", false),
        ] {
            assert_eq!(f.wants(&Candidate { host, ..IMAGE }), want, "{host}");
            assert_eq!(f.wants_dns(host), want, "dns {host}");
        }
    }

    #[test]
    fn what_the_site_loads_from_elsewhere_comes_along_unless_turned_off() {
        assert!(filter(r#"{"site":"example.com"}"#).wants(&IMAGE));
        assert!(!filter(r#"{"site":"example.com","third_party":false}"#).wants(&IMAGE));
        let unknown_page = Candidate { page: "", ..IMAGE };
        assert!(!filter(r#"{"site":"example.com"}"#).wants(&unknown_page));
    }

    #[test]
    fn every_filled_field_has_to_match() {
        let all = r#"{"site":"example.com","url":"PIC.png","type":"image","method":"get"}"#;
        assert!(filter(all).wants(&IMAGE));
        assert!(!filter(all).wants(&Candidate { method: "POST", ..IMAGE }));
        assert!(!filter(all).wants(&Candidate { req_type: "script", ..IMAGE }));
        assert!(!filter(all).wants(&Candidate { url: "https://cdn.other.net/", ..IMAGE }));
    }

    #[test]
    fn dns_is_left_out_when_the_filter_asks_what_dns_cannot_answer() {
        for raw in [r#"{"url":"x"}"#, r#"{"type":"image"}"#, r#"{"method":"GET"}"#] {
            assert!(!filter(raw).wants_dns("example.com"), "{raw}");
        }
    }

    #[test]
    fn bad_filters_are_refused_with_a_reason() {
        for raw in [
            r#"{"site":"https://example.com/"}"#,
            r#"{"site":"two sites"}"#,
            r#"{"site":".com"}"#,
            r#"{"unknown":1}"#,
            "not json",
        ] {
            assert!(
                matches!(Filter::parse(raw.as_bytes()), Err(CaptureError::Invalid(_))),
                "{raw}"
            );
        }
    }
}
