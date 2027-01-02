//! Host/port parsing helpers for proxy targets.

pub(crate) fn default_port(scheme: &str) -> u16 {
    if scheme == "https" {
        443
    } else {
        80
    }
}

pub(crate) fn split_host_port(hostport: &str, default: u16) -> (String, u16) {
    if let Some(rest) = hostport.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .unwrap_or(default);
            return (format!("[{host}]"), port);
        }
    }
    match hostport.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h.to_string(), p.parse().unwrap_or(default)),
        _ => (hostport.to_string(), default),
    }
}

/// An IPv6 host as an address, without the brackets a URL puts around it.
pub(crate) fn bare_host(host: &str) -> &str {
    host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host)
}

pub(crate) struct HttpTarget {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl HttpTarget {
    pub fn url(&self) -> String {
        if self.port == default_port(&self.scheme) {
            format!("{}://{}{}", self.scheme, self.host, self.path)
        } else {
            format!("{}://{}:{}{}", self.scheme, self.host, self.port, self.path)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_port_splitting_defaults_and_keeps_ipv6_brackets() {
        assert_eq!(split_host_port("example.com", 80), ("example.com".into(), 80));
        assert_eq!(split_host_port("example.com:8443", 443), ("example.com".into(), 8443));
        assert_eq!(split_host_port("example.com:nope", 443), ("example.com".into(), 443));
        assert_eq!(split_host_port("[::1]", 443), ("[::1]".into(), 443));
        assert_eq!(split_host_port("[::1]:8443", 443), ("[::1]".into(), 8443));
        assert_eq!(split_host_port("::1", 443), ("::1".into(), 443));
    }

    #[test]
    fn bare_host_drops_only_ipv6_brackets() {
        assert_eq!(bare_host("[::1]"), "::1");
        assert_eq!(bare_host("example.com"), "example.com");
    }
}
