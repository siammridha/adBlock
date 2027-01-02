//! TLS towards sites: a handshake like Chrome's, which root certificates are
//! trusted, and ECH.

use std::sync::Arc;

use super::handshake::BoxError;

pub(super) fn default_client_config() -> Arc<rustls::ClientConfig> {
    use std::sync::OnceLock;
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| build_client_config(root_store()))
        .clone()
}

/// File under the proxy's certs dir holding extra upstream root CAs to trust,
/// beyond the OS and webpki bundles. It is a PEM bundle (one or more certs); we
/// ship Apple's roots there because Apple runs its own trust program and its
/// private server-auth CAs (which sign hosts like init.ess.apple.com and
/// gdmf.apple.com) are not in the public bundles. Without them those upstreams
/// fail with UnknownIssuer.
const EXTRA_ROOTS_FILE: &str = "upstream-roots.pem";

/// Client config whose upstream trust store is the defaults plus any extra roots
/// found in `certs_dir` (see [`EXTRA_ROOTS_FILE`]). A missing file is not an
/// error — verification just falls back to the default roots.
pub(super) fn client_config_with_extra_roots(certs_dir: &std::path::Path) -> Arc<rustls::ClientConfig> {
    let mut roots = (*root_store()).clone();

    let path = certs_dir.join(EXTRA_ROOTS_FILE);
    match std::fs::read(&path) {
        Ok(pem) => {
            let mut added = 0usize;
            for cert in rustls_pemfile::certs(&mut pem.as_slice()) {
                match cert.map_err(|e| e.to_string()).and_then(|c| {
                    roots.add(c).map_err(|e| e.to_string())
                }) {
                    Ok(()) => added += 1,
                    Err(e) => tracing::warn!(path = %path.display(), error = %e, "adding extra upstream root"),
                }
            }
            tracing::info!(path = %path.display(), extra_added = added, "loaded extra upstream roots");
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            tracing::info!(path = %path.display(), "no extra upstream roots file; using defaults");
        }
        Err(e) => tracing::warn!(path = %path.display(), error = %e, "reading extra upstream roots"),
    }

    build_client_config(Arc::new(roots))
}

fn build_client_config(roots: Arc<rustls::RootCertStore>) -> Arc<rustls::ClientConfig> {
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(roots, chrome_provider())
        .build()
        .expect("root store is non-empty (webpki bundle is compiled in)");
    let mut config = rustls::ClientConfig::builder_with_provider(chrome_provider())
        .with_safe_default_protocol_versions()
        .expect("the provider supports the default protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(IssuerLoggingVerifier { inner: verifier }))
        .with_no_client_auth();
    config.alpn_protocols = alpn(false);
    Arc::new(config)
}

pub(super) fn alpn(h1_only: bool) -> Vec<Vec<u8>> {
    let all: &[&[u8]] = if h1_only { &[b"http/1.1"] } else { &[b"h2", b"http/1.1"] };
    all.iter().map(|p| p.to_vec()).collect()
}

/// The crypto provider with its suites and key-exchange groups in Chrome's
/// order, so the ClientHello reads like a browser's. rustls has no CBC or
/// RSA-key-exchange suites, GREASE or ALPS, so it is close but not identical.
pub(super) fn chrome_provider() -> Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::aws_lc_rs::{cipher_suite as cs, kx_group as kx};
    use std::sync::OnceLock;

    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            provider.cipher_suites = vec![
                cs::TLS13_AES_128_GCM_SHA256,
                cs::TLS13_AES_256_GCM_SHA384,
                cs::TLS13_CHACHA20_POLY1305_SHA256,
                cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                cs::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            ];
            provider.kx_groups = vec![kx::X25519MLKEM768, kx::X25519, kx::SECP256R1, kx::SECP384R1];
            Arc::new(provider)
        })
        .clone()
}

fn root_store() -> Arc<rustls::RootCertStore> {
    use std::sync::OnceLock;
    static ROOTS: OnceLock<Arc<rustls::RootCertStore>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            let native = rustls_native_certs::load_native_certs();
            for e in &native.errors {
                tracing::warn!(error = %e, "reading a native root cert");
            }
            let (mut added, mut skipped) = (0usize, 0usize);
            for cert in native.certs {
                match roots.add(cert) {
                    Ok(()) => added += 1,
                    Err(_) => skipped += 1,
                }
            }
            let before = roots.len();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            tracing::info!(
                native_added = added,
                native_skipped = skipped,
                webpki_added = roots.len() - before,
                total = roots.len(),
                "upstream TLS root store built",
            );
            Arc::new(roots)
        })
        .clone()
}

pub(super) fn ech_client_config(
    list: &[u8],
    h1_only: bool,
) -> std::result::Result<Arc<rustls::ClientConfig>, BoxError> {
    use rustls::client::{EchConfig, EchMode};

    let ech = EchConfig::new(
        rustls::pki_types::EchConfigListBytes::from(list.to_vec()),
        rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
    )
    .map_err(|e| format!("no usable ECH config: {e}"))?;

    let mut config = rustls::ClientConfig::builder_with_provider(chrome_provider())
        .with_ech(EchMode::Enable(ech))
        .map_err(|e| format!("enabling ECH: {e}"))?
        .with_root_certificates(root_store())
        .with_no_client_auth();
    config.alpn_protocols = alpn(h1_only);
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct IssuerLoggingVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
}

impl rustls::client::danger::ServerCertVerifier for IssuerLoggingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
            .map_err(|e| {
                let (subject, issuer) = match x509_parser::parse_x509_certificate(end_entity) {
                    Ok((_, cert)) => (cert.subject().to_string(), cert.issuer().to_string()),
                    Err(_) => ("<unparseable>".into(), "<unparseable>".into()),
                };
                tracing::warn!(
                    server = %server_name.to_str(),
                    %subject,
                    %issuer,
                    intermediates = intermediates.len(),
                    error = %e,
                    "upstream certificate rejected",
                );
                if issuer.contains("proxy Root CA") {
                    rustls::Error::General(format!(
                        "proxy loop: connection to {} came back to proxy itself \
                         (cert issued by {issuer}); a system/Docker proxy is routing \
                         our egress back through us",
                        server_name.to_str(),
                    ))
                } else {
                    e
                }
            })
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        use rustls::SignatureScheme as S;
        let supported = self.inner.supported_verify_schemes();
        [
            S::ECDSA_NISTP256_SHA256,
            S::RSA_PSS_SHA256,
            S::RSA_PKCS1_SHA256,
            S::ECDSA_NISTP384_SHA384,
            S::RSA_PSS_SHA384,
            S::RSA_PKCS1_SHA384,
            S::RSA_PSS_SHA512,
            S::RSA_PKCS1_SHA512,
        ]
        .into_iter()
        .filter(|s| supported.contains(s))
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_handshake_offers_chrome_ordered_suites_groups_and_alpn() {
        let provider = chrome_provider();
        assert_eq!(
            provider.cipher_suites[0].suite(),
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
        );
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768,
        );
        assert_eq!(default_client_config().alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    }
}
