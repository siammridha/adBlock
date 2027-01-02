//! Adblock's own HTTP fetcher for blocklists, scriptlets, and other remote
//! resources. One connection per download, plain TLS, redirect-following.

use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper::{Method, Request, Response};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;

const DEFAULT_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// The most time one download may take, redirects included.
const TOTAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

#[derive(Clone)]
pub struct HttpClient {
    tls: tokio_rustls::TlsConnector,
    connect_timeout: Option<std::time::Duration>,
    total_timeout: std::time::Duration,
}

impl Default for HttpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpClient {
    pub fn new() -> Self {
        Self {
            tls: tokio_rustls::TlsConnector::from(client_config()),
            connect_timeout: Some(DEFAULT_CONNECT_TIMEOUT),
            total_timeout: TOTAL_TIMEOUT,
        }
    }

    pub fn with_connect_timeout(mut self, millis: u64) -> Self {
        self.connect_timeout =
            (millis > 0).then(|| std::time::Duration::from_millis(millis));
        self
    }

    pub async fn get_text(&self, url: &str) -> std::result::Result<String, String> {
        const MAX_BYTES: usize = 20 * 1024 * 1024;
        let bytes = self.get_bytes(url, MAX_BYTES).await?;
        String::from_utf8(bytes).map_err(|_| "list is not UTF-8".into())
    }

    pub async fn get_bytes(
        &self,
        url: &str,
        max_bytes: usize,
    ) -> std::result::Result<Vec<u8>, String> {
        tokio::time::timeout(self.total_timeout, self.download(url, max_bytes))
            .await
            .map_err(|_| format!("download took longer than {:?}", self.total_timeout))?
    }

    async fn download(&self, url: &str, max_bytes: usize) -> std::result::Result<Vec<u8>, String> {
        const MAX_REDIRECTS: usize = 5;

        let mut url = url.to_string();
        for _ in 0..=MAX_REDIRECTS {
            let t = FetchTarget::parse(&url)?;
            let resp = self
                .get(&t)
                .await
                .map_err(|e| format!("{}:{}: {e}", t.host, t.port))?;

            if resp.status().is_redirection() {
                let loc = resp
                    .headers()
                    .get(hyper::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or("redirect without Location")?;
                url = t.redirect(loc)?;
                continue;
            }
            if !resp.status().is_success() {
                return Err(format!("HTTP {}", resp.status()));
            }
            let bytes = Limited::new(resp.into_body(), max_bytes)
                .collect()
                .await
                .map_err(|e| match e.is::<LengthLimitError>() {
                    true => format!("download larger than {max_bytes} bytes"),
                    false => e.to_string(),
                })?
                .to_bytes();
            return Ok(bytes.to_vec());
        }
        Err("too many redirects".into())
    }

    async fn get(
        &self,
        t: &FetchTarget,
    ) -> std::result::Result<Response<Incoming>, Box<dyn std::error::Error + Send + Sync>> {
        let req = Request::builder()
            .method(Method::GET)
            .uri(&t.path)
            .header(hyper::header::HOST, &t.authority)
            .header(hyper::header::USER_AGENT, "proxy")
            .body(Full::new(Bytes::new()))?;

        let connect = TcpStream::connect((t.host.as_str(), t.port));
        let tcp = match self.connect_timeout {
            Some(d) => tokio::time::timeout(d, connect)
                .await
                .map_err(|_| format!("connecting to {} timed out after {d:?}", t.host))??,
            None => connect.await?,
        };
        tcp.set_nodelay(true)?;

        let mut sender = if t.scheme == "https" {
            let server_name = rustls::pki_types::ServerName::try_from(t.host.clone())
                .map_err(|e| format!("bad server name: {e}"))?;
            let stream = self.tls.connect(server_name, tcp).await?;
            handshake(TokioIo::new(stream)).await?
        } else {
            handshake(TokioIo::new(tcp)).await?
        };
        Ok(sender.send_request(req).await?)
    }
}

async fn handshake<S>(
    io: TokioIo<S>,
) -> std::result::Result<
    hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    Box<dyn std::error::Error + Send + Sync>,
>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!(error = %e, "blocklist download conn error");
        }
    });
    Ok(sender)
}

struct FetchTarget {
    scheme: String,
    /// The host, with the port when the address names one.
    authority: String,
    host: String,
    port: u16,
    path: String,
}

impl FetchTarget {
    fn parse(url: &str) -> Result<Self, String> {
        let uri: hyper::Uri = url.parse().map_err(|e| format!("bad url: {e}"))?;
        let scheme = uri.scheme_str().unwrap_or("").to_string();
        if scheme != "http" && scheme != "https" {
            return Err(format!("unsupported scheme '{scheme}'"));
        }
        let authority = uri.authority().ok_or("url has no host")?;
        let host = authority.host().to_string();
        // Without a name and password, which do not belong in a `Host` header.
        let authority = authority.as_str().rsplit('@').next().unwrap_or_default().to_string();
        let default_port = if scheme == "https" { 443 } else { 80 };
        let port = uri.port_u16().unwrap_or(default_port);
        let path = uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/")
            .to_string();
        Ok(Self { scheme, authority, host, port, path })
    }

    /// The address a `Location` header of this one's answer leads to. Never from
    /// HTTPS to plain HTTP, where anybody on the way could change the download.
    fn redirect(&self, location: &str) -> Result<String, String> {
        let lower = location.to_ascii_lowercase();
        if lower.starts_with("http://") && self.scheme == "https" {
            return Err(format!("refusing to follow a redirect from https to {location}"));
        }
        let (scheme, authority) = (&self.scheme, &self.authority);
        Ok(if lower.starts_with("http://") || lower.starts_with("https://") {
            location.to_string()
        } else if location.starts_with("//") {
            format!("{scheme}:{location}")
        } else if location.starts_with('/') {
            format!("{scheme}://{authority}{location}")
        } else {
            let path = self.path.split('?').next().unwrap_or("/");
            let folder = &path[..path.rfind('/').map_or(0, |at| at + 1)];
            format!("{scheme}://{authority}{folder}{location}")
        })
    }
}

fn client_config() -> Arc<rustls::ClientConfig> {
    use std::sync::OnceLock;
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            let native = rustls_native_certs::load_native_certs();
            for e in &native.errors {
                tracing::warn!(error = %e, "reading a native root cert");
            }
            for cert in native.certs {
                let _ = roots.add(cert);
            }
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .expect("the provider supports the default protocol versions")
                .with_root_certificates(roots)
                .with_no_client_auth();
            Arc::new(config)
        })
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn one_shot_server(response: &'static [u8]) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await.unwrap();
            s.write_all(response).await.unwrap();
        });
        addr
    }

    #[tokio::test]
    async fn get_text_fetches_over_loopback() {
        let addr = one_shot_server(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nrules").await;
        let client = HttpClient::new();
        let text = client.get_text(&format!("http://{addr}/list.txt")).await.unwrap();
        assert_eq!(text, "rules");
    }

    #[tokio::test]
    async fn get_text_follows_redirects() {
        let target =
            one_shot_server(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nrules").await;
        let redirect = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let raddr = redirect.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = redirect.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await.unwrap();
            let resp = format!(
                "HTTP/1.1 302 Found\r\nlocation: http://{target}/list.txt\r\ncontent-length: 0\r\n\r\n"
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        });
        let client = HttpClient::new();
        let text = client.get_text(&format!("http://{raddr}/")).await.unwrap();
        assert_eq!(text, "rules");
    }

    #[test]
    fn a_redirect_keeps_the_port_and_never_leaves_https() {
        let from = FetchTarget::parse("https://x.example:8443/lists/a.txt?v=1").unwrap();
        for (location, to) in [
            ("/b.txt", "https://x.example:8443/b.txt"),
            ("b.txt", "https://x.example:8443/lists/b.txt"),
            ("//y.example/b.txt", "https://y.example/b.txt"),
            ("HTTPS://y.example/b.txt", "HTTPS://y.example/b.txt"),
        ] {
            assert_eq!(from.redirect(location).unwrap(), to);
        }
        assert!(from.redirect("http://x.example/b.txt").is_err());
        let plain = FetchTarget::parse("http://x.example/a.txt").unwrap();
        assert!(plain.redirect("http://y.example/b.txt").is_ok());
    }

    #[tokio::test]
    async fn a_server_that_stops_answering_does_not_hold_the_download_forever() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nru").await.unwrap();
            std::future::pending::<()>().await;
        });
        let mut client = HttpClient::new();
        client.total_timeout = std::time::Duration::from_millis(300);
        let err = client.get_text(&format!("http://{addr}/")).await.unwrap_err();
        assert!(err.contains("longer than"), "err: {err}");
    }

    #[tokio::test]
    async fn errors_are_reported_not_panicked() {
        let client = HttpClient::new();
        assert!(client.get_text("ftp://x/").await.is_err());
        let addr = one_shot_server(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n").await;
        let err = client.get_text(&format!("http://{addr}/")).await.unwrap_err();
        assert!(err.contains("404"), "err: {err}");
    }
}
