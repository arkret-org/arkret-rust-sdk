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
        let mut roots = rustls::RootCertStore::empty();
        let mut loaded = 0usize;
        for cert in
            <rustls_pki_types::CertificateDer<'static> as rustls_pki_types::pem::PemObject>::pem_slice_iter(&pem)
        {
            let cert = cert.map_err(|error| {
                Error::Protocol(format!(
                    "SSL_CERT_FILE {} contains invalid PEM certificate: {error}",
                    path.display()
                ))
            })?;
            roots.add(cert).map_err(|error| {
                Error::Protocol(format!(
                    "SSL_CERT_FILE {} contains invalid X.509 certificate: {error}",
                    path.display()
                ))
            })?;
            loaded += 1;
        }
        if loaded == 0 {
            return Err(Error::Protocol(format!(
                "SSL_CERT_FILE {} contains no valid PEM certificate",
                path.display()
            )));
        }
        return pq_hybrid_rustls_client_config_with_roots(roots);
    }
    let provider = std::sync::Arc::new(pq_hybrid_crypto_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| Error::Protocol(format!("PQ-hybrid TLS configuration failed: {error}")))?;
    Ok(
        rustls_platform_verifier::BuilderVerifierExt::with_platform_verifier(builder)
            .map_err(|error| {
                Error::Protocol(format!("PQ-hybrid platform verifier failed: {error}"))
            })?
            .with_no_client_auth(),
    )
}

#[cfg(all(test, not(target_arch = "wasm32"), feature = "tls-rustls"))]
mod tests {
    use super::*;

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
