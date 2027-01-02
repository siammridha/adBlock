//! MITM certificate authority: mints per-host leaf certs signed by the
//! root CA.

use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::{Arc, Mutex};

use lru::LruCache;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    PublicKeyData,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;

use crate::proxy::error::{Error, Result};

/// How many sites' certificates are kept ready. Another site's is made when asked for.
const LEAF_CACHE_CAP: NonZeroUsize = NonZeroUsize::new(1024).unwrap();

pub struct CertAuthority {
    issuer: Issuer<'static, KeyPair>,
    ca_der: CertificateDer<'static>,
    cache: Mutex<LruCache<String, Arc<ServerConfig>>>,
}

impl CertAuthority {
    /// A pair that can't sign sites is only warned about: refusing it here would
    /// stop the whole program, with its DNS server and dashboard.
    pub fn load(cert_path: &Path, key_path: &Path) -> Result<Self> {
        let (ca, checked) = Self::read(cert_path, key_path)?;
        if let Err(e) = checked {
            tracing::error!(cert = %cert_path.display(), error = %e, "HTTPS sites will not open");
        }
        Ok(ca)
    }

    /// Whether these files are a CA certificate and its own key.
    pub(super) fn check_files(cert_path: &Path, key_path: &Path) -> Result<()> {
        Self::read(cert_path, key_path)?.1
    }

    fn read(cert_path: &Path, key_path: &Path) -> Result<(Self, Result<()>)> {
        if !cert_path.exists() || !key_path.exists() {
            return Err(Error::Tls(format!(
                "CA cert/key not found ({} / {}) — provide a signing CA before starting",
                cert_path.display(),
                key_path.display()
            )));
        }
        let cert_pem = std::fs::read_to_string(cert_path)?;
        let key_pem = std::fs::read_to_string(key_path)?;
        let key =
            KeyPair::from_pem(&key_pem).map_err(|e| Error::Tls(format!("ca key parse: {e}")))?;
        let ca_der = pem_cert_to_der(&cert_pem)?;
        let checked = check_signing_pair(&ca_der, &key);
        let issuer = Issuer::from_ca_cert_pem(&cert_pem, key)
            .map_err(|e| Error::Tls(format!("ca cert parse: {e}")))?;
        let cache = Mutex::new(LruCache::new(LEAF_CACHE_CAP));
        Ok((Self { issuer, ca_der, cache }, checked))
    }

    pub fn server_config_for(&self, host: &str) -> Result<Arc<ServerConfig>> {
        if let Some(cfg) = self.cache.lock().expect("leaf cache lock").get(host) {
            return Ok(cfg.clone());
        }
        let cfg = Arc::new(self.mint(host)?);
        self.cache.lock().expect("leaf cache lock").put(host.to_string(), cfg.clone());
        Ok(cfg)
    }

    fn mint(&self, host: &str) -> Result<ServerConfig> {
        let leaf_key =
            KeyPair::generate().map_err(|e| Error::Tls(format!("leaf keygen: {e}")))?;
        let mut params = CertificateParams::new(vec![host.to_string()])
            .map_err(|e| Error::Tls(format!("leaf params: {e}")))?;
        params.distinguished_name.push(DnType::CommonName, host);
        let leaf = params
            .signed_by(&leaf_key, &self.issuer)
            .map_err(|e| Error::Tls(format!("leaf sign: {e}")))?;

        let chain = vec![leaf.der().clone(), self.ca_der.clone()];
        let key_der =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::Tls(format!("server config: {e}")))?
            .with_no_client_auth()
            .with_single_cert(chain, key_der)
            .map_err(|e| Error::Tls(format!("server config: {e}")))
    }
}

#[cfg(test)]
impl CertAuthority {
    pub(crate) fn generate() -> Result<Self> {
        let key = KeyPair::generate().map_err(|e| Error::Tls(format!("ca keygen: {e}")))?;
        let mut params =
            CertificateParams::new(vec![]).map_err(|e| Error::Tls(format!("ca params: {e}")))?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "proxy Test Root CA");
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let ca_cert = params
            .self_signed(&key)
            .map_err(|e| Error::Tls(format!("ca self-sign: {e}")))?;
        let ca_der = ca_cert.der().clone();
        Ok(Self {
            issuer: Issuer::new(params, key),
            ca_der,
            cache: Mutex::new(LruCache::new(LEAF_CACHE_CAP)),
        })
    }
}

/// Generate a fresh self-signed root CA, returning its `(cert_pem, key_pem)`.
/// The cert can be handed to clients to install as trusted; the key is what
/// lets this proxy sign per-host leaves, so it must be stored securely.
pub fn generate_root_ca(common_name: &str) -> Result<(String, String)> {
    let key = KeyPair::generate().map_err(|e| Error::Tls(format!("ca keygen: {e}")))?;
    let mut params =
        CertificateParams::new(vec![]).map_err(|e| Error::Tls(format!("ca params: {e}")))?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, common_name);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let ca_cert = params
        .self_signed(&key)
        .map_err(|e| Error::Tls(format!("ca self-sign: {e}")))?;
    Ok((ca_cert.pem(), key.serialize_pem()))
}

/// Clients refuse every site signed by a pair that fails this.
fn check_signing_pair(cert: &CertificateDer<'_>, key: &KeyPair) -> Result<()> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert)
        .map_err(|e| Error::Tls(format!("ca cert parse: {e}")))?;
    if !cert.is_ca() {
        return Err(Error::Tls("this certificate is not a CA, so it can't sign sites".into()));
    }
    if cert.public_key().subject_public_key.data.as_ref() != key.der_bytes() {
        return Err(Error::Tls("the private key does not belong to this certificate".into()));
    }
    Ok(())
}

fn pem_cert_to_der(pem: &str) -> Result<CertificateDer<'static>> {
    let mut cursor = std::io::Cursor::new(pem.as_bytes());
    let cert = rustls_pemfile::certs(&mut cursor)
        .next()
        .ok_or_else(|| Error::Tls("no certificate in CA PEM".into()))?
        .map_err(|e| Error::Tls(format!("pem parse: {e}")))?;
    Ok(cert)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, RootCertStore};
    use tokio::io::AsyncWriteExt;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    fn make_root() -> (Issuer<'static, KeyPair>, CertificateDer<'static>) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![]).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "Test Step-CA Root");
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = params.self_signed(&key).unwrap();
        let der = cert.der().clone();
        (Issuer::new(params, key), der)
    }

    fn make_intermediate(root: &Issuer<'_, KeyPair>) -> (String, String) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![]).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params
            .distinguished_name
            .push(DnType::CommonName, "proxy Signing CA");
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let cert = params.signed_by(&key, root).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn scratch_dir() -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("proxy-ca-test-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn leaf_from_loaded_intermediate_chains_to_root_only() {
        let (root, root_der) = make_root();
        let (int_pem, int_key_pem) = make_intermediate(&root);

        let dir = scratch_dir();
        let cert_path = dir.join("int-cert.pem");
        let key_path = dir.join("int-key.pem");
        std::fs::write(&cert_path, &int_pem).unwrap();
        std::fs::write(&key_path, &int_key_pem).unwrap();

        let ca = CertAuthority::load(&cert_path, &key_path).unwrap();
        let server_cfg = ca.server_config_for("example.com").unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(root_der).unwrap();
        let client_cfg = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let acceptor = TlsAcceptor::from(server_cfg);
        let connector = TlsConnector::from(std::sync::Arc::new(client_cfg));
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);

        let server = tokio::spawn(async move {
            acceptor.accept(server_io).await.map(|_| ())
        });

        let name = ServerName::try_from("example.com").unwrap();
        let mut client = connector
            .connect(name, client_io)
            .await
            .expect("leaf -> intermediate must validate against a root-only trust store");
        client.write_all(b"ping").await.unwrap();
        client.flush().await.unwrap();

        server.await.unwrap().expect("server handshake");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn refuses_a_key_of_another_certificate_and_a_certificate_that_is_not_a_ca() {
        let dir = scratch_dir();
        let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
        let refused = |cert: &str, key: &str| {
            std::fs::write(&cert_path, cert).unwrap();
            std::fs::write(&key_path, key).unwrap();
            assert!(CertAuthority::load(&cert_path, &key_path).is_ok(), "still starts");
            CertAuthority::check_files(&cert_path, &key_path).err().map(|e| e.to_string())
        };
        let (cert, key) = generate_root_ca("One").unwrap();
        let (_, other_key) = generate_root_ca("Two").unwrap();
        assert_eq!(refused(&cert, &key), None);
        assert!(refused(&cert, &other_key).unwrap().contains("does not belong"));

        let site = rcgen::generate_simple_self_signed(vec!["a.example".into()]).unwrap();
        let err = refused(&site.cert.pem(), &site.signing_key.serialize_pem()).unwrap();
        assert!(err.contains("not a CA"), "err: {err}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn keeps_only_so_many_leaf_certificates() {
        let ca = CertAuthority::generate().unwrap();
        for i in 0..LEAF_CACHE_CAP.get() + 5 {
            ca.server_config_for(&format!("h{i}.example")).unwrap();
        }
        assert_eq!(ca.cache.lock().unwrap().len(), LEAF_CACHE_CAP.get());
    }

    #[test]
    fn absent_files_are_an_error() {
        let dir = scratch_dir();
        let cert_path = dir.join("ca-cert.pem");
        let key_path = dir.join("ca-key.pem");

        assert!(
            CertAuthority::load(&cert_path, &key_path).is_err(),
            "missing CA files must error, not self-generate"
        );
        assert!(!cert_path.exists(), "must not write a CA to disk");

        std::fs::remove_dir_all(&dir).ok();
    }
}
