//! Explicit deployment trust roots shared by native HTTP discovery transports.

#[cfg(feature = "tls-rustls")]
use crate::Error;
use crate::Result;

#[cfg(all(not(target_arch = "wasm32"), feature = "tls-rustls"))]
pub(crate) fn apply_explicit_tls_roots(
    builder: reqwest::ClientBuilder,
) -> Result<reqwest::ClientBuilder> {
    arkret_egress_reqwest::apply_explicit_tls_roots(builder).map_err(Error::Protocol)
}

#[cfg(not(all(not(target_arch = "wasm32"), feature = "tls-rustls")))]
pub(crate) fn apply_explicit_tls_roots(
    builder: reqwest::ClientBuilder,
) -> Result<reqwest::ClientBuilder> {
    Ok(builder)
}

/// An owned DER trust anchor usable by both native TLS configurations.
#[cfg(feature = "tls-rustls")]
pub type TlsCertificate = rustls_pki_types::CertificateDer<'static>;

/// Decode a nonempty PEM certificate bundle without changing process-wide trust.
#[cfg(feature = "tls-rustls")]
pub fn tls_certificates_from_pem(pem: &[u8]) -> Result<Vec<TlsCertificate>> {
    use rustls_pki_types::pem::PemObject;
    let certs = TlsCertificate::pem_slice_iter(pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|error| Error::Protocol(format!("invalid TLS CA PEM: {error}")))?;
    if certs.is_empty() {
        return Err(Error::Protocol("empty TLS CA bundle".into()));
    }
    Ok(certs)
}

#[cfg(feature = "tls-rustls")]
pub(crate) fn reqwest_roots(roots: &[TlsCertificate]) -> Result<Vec<reqwest::Certificate>> {
    roots
        .iter()
        .map(|root| {
            reqwest::Certificate::from_der(root).map_err(crate::client_internals::transport_error)
        })
        .collect()
}

/// Fail-closed rustls crypto provider accepting only `X25519MLKEM768` (no
/// classical-only fallback groups).
#[cfg(all(not(target_arch = "wasm32"), feature = "tls-rustls"))]
pub fn pq_hybrid_crypto_provider() -> rustls::crypto::CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    provider
}

/// Construct a fail-closed `rustls::ClientConfig` enforcing TLS 1.3 and
/// `X25519MLKEM768` using the given trust-root store.
#[cfg(all(not(target_arch = "wasm32"), feature = "tls-rustls"))]
pub fn pq_hybrid_rustls_client_config_with_roots(
    roots: rustls::RootCertStore,
) -> Result<rustls::ClientConfig> {
    let provider = std::sync::Arc::new(pq_hybrid_crypto_provider());
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| Error::Protocol(format!("PQ-hybrid TLS configuration failed: {error}")))?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// Construct a fail-closed `rustls::ClientConfig` enforcing TLS 1.3 and
/// `X25519MLKEM768`. Uses `SSL_CERT_FILE` PEM roots if set, otherwise the
/// platform verifier.
#[cfg(all(not(target_arch = "wasm32"), feature = "tls-rustls"))]
pub fn pq_hybrid_rustls_client_config() -> Result<rustls::ClientConfig> {
    if let Some(path) = std::env::var_os("SSL_CERT_FILE") {
        let path = std::path::PathBuf::from(path);
        let pem = std::fs::read(&path).map_err(|error| {
            Error::Protocol(format!(
                "failed to read SSL_CERT_FILE {}: {error}",
                path.display()
            ))
        })?;
        let certs = tls_certificates_from_pem(&pem).map_err(|error| {
            Error::Protocol(format!("SSL_CERT_FILE {}: {error}", path.display()))
        })?;
        return pq_hybrid_with_certs(certs, false);
    }
    pq_hybrid_with_certs(Vec::new(), true)
}

#[cfg(feature = "tls-rustls")]
pub(crate) fn pq_hybrid_with_certs(
    certs: Vec<TlsCertificate>,
    include_platform: bool,
) -> Result<rustls::ClientConfig> {
    if !include_platform {
        let mut roots = rustls::RootCertStore::empty();
        for cert in certs {
            roots.add(cert).map_err(|error| {
                Error::Protocol(format!("invalid X.509 root certificate: {error}"))
            })?;
        }
        return pq_hybrid_rustls_client_config_with_roots(roots);
    }
    let provider = std::sync::Arc::new(pq_hybrid_crypto_provider());
    let verifier = if certs.is_empty() {
        rustls_platform_verifier::Verifier::new(provider.clone())
    } else {
        rustls_platform_verifier::Verifier::new_with_extra_roots(certs, provider.clone())
    }
    .map_err(|error| Error::Protocol(format!("PQ-hybrid platform verifier failed: {error}")))?;
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| Error::Protocol(format!("PQ-hybrid TLS configuration failed: {error}")))?
        // Preserve platform hostname and chain verification when merging roots.
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(verifier))
        .with_no_client_auth())
}

#[cfg(all(test, not(target_arch = "wasm32"), feature = "tls-rustls"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn explicit_roots_preserve_required_hybrid_negotiation() {
        use std::io::{BufRead, BufReader, Write};
        use std::sync::Arc;
        use std::time::Duration;

        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
        use rustls::pki_types::PrivatePkcs8KeyDer;

        let mut ca = CertificateParams::new(Vec::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.distinguished_name
            .push(rcgen::DnType::OrganizationName, "SDK test CA");
        ca.key_usages.push(rcgen::KeyUsagePurpose::KeyCertSign);
        let key = KeyPair::generate().unwrap();
        let pem = ca.self_signed(&key).unwrap().pem();
        let roots = tls_certificates_from_pem(pem.as_bytes()).unwrap();
        let issuer = Issuer::new(ca, key);
        let server_key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["127.0.0.1".into()])
            .unwrap()
            .signed_by(&server_key, &issuer)
            .unwrap();

        for (merge, hybrid, trusted) in [
            (false, true, true),
            (true, true, true),
            (false, false, true),
            (true, false, true),
            (false, true, false),
        ] {
            let mut provider = pq_hybrid_crypto_provider();
            if !hybrid {
                provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
            }
            let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![leaf.der().clone()],
                    PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
                )
                .unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let base = url::Url::parse(&format!("https://{addr}/")).unwrap();
            let builder = crate::Client::builder(base)
                .loopback_service_discovery("127.0.0.1", addr.port())
                .unwrap()
                .timeout(Duration::from_secs(5));
            let builder = if merge {
                builder
                    .require_pq_hybrid_tls()
                    .tls_certs_merge(roots.clone())
            } else {
                builder
                    .tls_certs_only(if trusted { roots.clone() } else { Vec::new() })
                    .require_pq_hybrid_tls()
            };
            let client = builder.build().unwrap();
            let server = tokio::spawn(async move {
                let (socket, _) = tokio::time::timeout(Duration::from_secs(6), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let socket = socket.into_std().unwrap();
                tokio::task::spawn_blocking(move || {
                    socket.set_nonblocking(false).unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let connection = rustls::ServerConnection::new(Arc::new(config)).unwrap();
                    let mut stream = rustls::StreamOwned::new(connection, socket);
                    let mut line = String::new();
                    if BufReader::new(&mut stream).read_line(&mut line).is_err() {
                        return None;
                    }
                    assert!(line.starts_with("GET "));
                    stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                        .unwrap();
                    stream
                        .conn
                        .negotiated_key_exchange_group()
                        .map(|kx| kx.name())
                })
                .await
                .unwrap()
            });
            let result = client.get::<serde_json::Value>("/_arkret/describe").await;
            let group = server.await.unwrap();
            if hybrid && trusted {
                assert_eq!(result.unwrap(), serde_json::json!({}));
                assert_eq!(group, Some(rustls::NamedGroup::X25519MLKEM768));
            } else {
                assert!(result.is_err());
                assert!(group.is_none());
            }
        }
    }

    #[test]
    fn conflicting_explicit_policies_and_malformed_roots_fail_closed() {
        let builder = crate::Client::builder(url::Url::parse("https://station.example").unwrap())
            .require_pq_hybrid_tls();
        assert!(
            builder
                .clone()
                .tls_certs_only(Vec::new())
                .tls_certs_merge(Vec::new())
                .build()
                .is_err()
        );
        assert!(
            builder
                .tls_certs_only(vec![vec![1, 2, 3].into()])
                .build()
                .is_err()
        );
        assert!(tls_certificates_from_pem(b"").is_err());
    }

    #[test]
    fn pq_hybrid_provider_restricts_kx_groups_to_x25519_mlkem768_only() {
        let provider = pq_hybrid_crypto_provider();
        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );

        let config = pq_hybrid_rustls_client_config_with_roots(rustls::RootCertStore::empty())
            .expect("empty root store config builds");
        assert_eq!(config.crypto_provider().kx_groups.len(), 1);
        assert_eq!(
            config.crypto_provider().kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }
}
