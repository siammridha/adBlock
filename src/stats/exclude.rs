//! Persisted list of domains kept out of the statistics: excluded hosts are not
//! counted, don't appear in the 24-hour history or top-domain tables, aren't
//! written to the request/query logs, and aren't pushed to the live dashboard.

use std::path::PathBuf;

use crate::stats::error::{Error, Result};
use crate::stats::persist::{Entry, PersistedSet};

const FILE_HEADER: &str = "# Domains excluded from statistics and logging. Managed by the admin UI;\n\
                           # one host per line. Matches the exact host or any subdomain (a leading\n\
                           # *. is accepted and means the same thing).";

impl Entry for String {
    fn parse(line: &str) -> Option<Self> {
        let d = normalize(line);
        (!d.is_empty()).then_some(d)
    }

    fn format(&self) -> String {
        self.clone()
    }
}

pub struct StatsExclusions {
    domains: PersistedSet<String>,
}

impl StatsExclusions {
    pub fn load(path: PathBuf) -> Self {
        Self {
            domains: PersistedSet::load(path, FILE_HEADER, |domains| {
                domains.sort();
                domains.dedup();
            }),
        }
    }

    /// True if `host` (or a parent domain of it) is excluded from stats.
    pub fn excludes(&self, host: &str) -> bool {
        if host.is_empty() {
            return false;
        }
        self.domains.read(|domains| {
            domains.iter().any(|d| {
                host.strip_suffix(d.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
            })
        })
    }

    pub fn list(&self) -> Vec<String> {
        self.domains.snapshot()
    }

    pub fn add(&self, domain: &str) -> Result<Vec<String>> {
        let domain = normalize(domain);
        if domain.is_empty() {
            return Err(Error::Config("excluded domain is empty".into()));
        }
        if !is_host(&domain) {
            return Err(Error::Config(format!(
                "'{domain}' is not a domain. Enter only the name, like example.com"
            )));
        }
        self.domains.mutate(|domains| {
            if !domains.iter().any(|d| d == &domain) {
                domains.push(domain);
                domains.sort();
            }
            (domains.clone(), true)
        })
    }

    pub fn remove(&self, domain: &str) -> Result<bool> {
        let domain = normalize(domain);
        self.domains.mutate(|domains| {
            let before = domains.len();
            domains.retain(|d| d != &domain);
            let removed = domains.len() != before;
            (removed, removed)
        })
    }
}

fn normalize(domain: &str) -> String {
    let d = domain.trim().to_lowercase();
    let d = d.strip_prefix("*.").unwrap_or(&d);
    d.trim_matches('.').trim().to_string()
}

fn is_host(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
        || s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// A raw admin command against the stats exclusion list. Callers (the web app)
/// hand bytes here and render the result; stats decides what is valid.
#[derive(Debug, PartialEq)]
pub enum StatsExclusionCommand {
    Add { domain: String },
    Delete { domain: String },
}

impl StatsExclusionCommand {
    pub fn parse(body: &[u8]) -> std::result::Result<Self, String> {
        let v: serde_json::Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
        let Some(domain) = v.get("domain").and_then(serde_json::Value::as_str).map(str::trim)
        else {
            return Err("expected 'domain'".into());
        };
        let domain = domain.to_string();
        Ok(if v.get("delete").and_then(serde_json::Value::as_bool) == Some(true) {
            Self::Delete { domain }
        } else {
            Self::Add { domain }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(tag: &str) -> StatsExclusions {
        let path = std::env::temp_dir().join(format!("proxy-stats-excl-{tag}.conf"));
        let _ = std::fs::remove_file(&path);
        StatsExclusions::load(path)
    }

    #[test]
    fn exclusion_commands_parse_before_any_io() {
        assert_eq!(
            StatsExclusionCommand::parse(br#"{"domain": "  noise.example "}"#).unwrap(),
            StatsExclusionCommand::Add { domain: "noise.example".into() }
        );
        assert_eq!(
            StatsExclusionCommand::parse(br#"{"domain": "noise.example", "delete": true}"#)
                .unwrap(),
            StatsExclusionCommand::Delete { domain: "noise.example".into() }
        );
        assert!(StatsExclusionCommand::parse(br#"{"delete": true}"#).is_err());
        assert!(StatsExclusionCommand::parse(b"not json").is_err());
    }

    #[test]
    fn matches_exact_subdomain_and_normalizes() {
        let s = store("match");
        s.add("*.Noise.example").unwrap();
        assert_eq!(s.list(), vec!["noise.example".to_string()]);
        assert!(s.excludes("noise.example"));
        assert!(s.excludes("api.noise.example"));
        assert!(!s.excludes("noise.example.evil.com"));
        assert!(!s.excludes("othernoise.example"));
        assert!(!s.excludes(""));
        assert!(s.remove("noise.example").unwrap());
        assert!(!s.excludes("api.noise.example"));
    }

    #[test]
    fn only_a_host_name_or_an_address_is_accepted() {
        let s = store("valid");
        for bad in [
            "", " . ", "https://noise.example/", "noise.example/x", "noise.example:443",
            "noise.example # mine", "a.example\nb.example", "two words",
        ] {
            assert!(s.add(bad).is_err(), "{bad:?}");
        }
        assert!(s.list().is_empty());
        for good in ["my_host.example", "localhost", "192.168.1.5", "fd00::1"] {
            s.add(good).unwrap();
        }
        assert_eq!(s.list().len(), 4);
    }

    #[test]
    fn survives_reload() {
        let path = std::env::temp_dir().join("proxy-stats-excl-reload.conf");
        let _ = std::fs::remove_file(&path);
        StatsExclusions::load(path.clone()).add("noise.example").unwrap();
        assert!(StatsExclusions::load(path).excludes("sub.noise.example"));
    }
}
