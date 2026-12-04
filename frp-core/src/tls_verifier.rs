//! Shared rustls `CryptoProvider` and server-certificate verifier builder
//! used by both `transport::tls` and `http_client`.

use std::sync::{Arc, OnceLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error, RootCertStore, SignatureScheme};

/// Shared `ring`-backed rustls `CryptoProvider` with hardware-AES cipher-suite
/// preference on `x86_64` and `aarch64` (`TLS13_AES_128_GCM_SHA256` before
/// `TLS13_AES_256_GCM_SHA384`). Matches Go `crypto/tls` and `quic-go` (~28%
/// lower AES-GCM round count while keeping every upstream suite enabled for
/// peer compatibility).
pub(crate) fn preferred_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            #[cfg_attr(
                not(any(target_arch = "x86_64", target_arch = "aarch64")),
                allow(unused_mut)
            )]
            let mut provider = rustls::crypto::ring::default_provider();
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            {
                provider.cipher_suites.sort_by_key(|cs| match cs.suite() {
                    rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 => 0u8,
                    rustls::CipherSuite::TLS13_AES_256_GCM_SHA384 => 1,
                    rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => 2,
                    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => 3,
                    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => 4,
                    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => 5,
                    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => 6,
                    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => 7,
                    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => 8,
                    _ => 9,
                });
            }
            Arc::new(provider)
        })
        .clone()
}

/// Select the server-certificate verifier for TLS transport and HTTP client
/// connections.
///
/// Tries the host platform trust store when `use_system_ca` is enabled and falls
/// back cleanly to `root_store` when configured; in a minimal container with
/// no system CA bundle, a configured custom CA store still works while an
/// unconfigured system-only caller fails closed.
pub(crate) fn build_server_verifier(
    root_store: Option<RootCertStore>,
    use_system_ca: bool,
) -> Result<Arc<dyn ServerCertVerifier>, String> {
    let file_roots = match root_store {
        Some(store) => Some(
            rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(store),
                preferred_crypto_provider(),
            )
            .build()
            .map_err(|e| format!("build webpki verifier: {e}"))?,
        ),
        None => None,
    };
    if !use_system_ca {
        return select_verifier_with_platform_result(
            file_roots,
            false,
            Err(Error::General("platform verifier unused".into())),
        );
    }
    let platform_res = rustls_platform_verifier::Verifier::new(preferred_crypto_provider());
    select_verifier_with_platform_result(file_roots, true, platform_res)
}

fn select_verifier_with_platform_result(
    file_roots: Option<Arc<rustls::client::WebPkiServerVerifier>>,
    use_system_ca: bool,
    platform_res: Result<rustls_platform_verifier::Verifier, Error>,
) -> Result<Arc<dyn ServerCertVerifier>, String> {
    match (file_roots, use_system_ca) {
        (Some(file_roots), true) => match platform_res {
            Ok(platform) => Ok(Arc::new(CompositeVerifier {
                platform: Arc::new(platform),
                file_roots,
            }) as Arc<dyn ServerCertVerifier>),
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "Platform CA store unavailable ({e}); falling back to configured CA certificate"
                );
                Ok(file_roots)
            }
        },
        (Some(file_roots), false) => Ok(file_roots),
        (None, true) => {
            let platform = platform_res.map_err(|e| format!("platform verifier: {e}"))?;
            Ok(Arc::new(platform) as Arc<dyn ServerCertVerifier>)
        }
        (None, false) => Err("internal: no certificate trust source selected".into()),
    }
}

/// Verifier that tries the host trust store first and the configured CA roots
/// second — Go frp v0.72.0's `caPath && useSystemCa` shape.
#[derive(Debug)]
struct CompositeVerifier {
    platform: Arc<rustls_platform_verifier::Verifier>,
    file_roots: Arc<rustls::client::WebPkiServerVerifier>,
}

impl ServerCertVerifier for CompositeVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        match self.platform.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(verified) => Ok(verified),
            // The file's roots are the second chance; surface their error when
            // both fail, because that is the trust source the operator added.
            Err(_platform_error) => self.file_roots.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            ),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.platform.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.platform.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.platform.supported_verify_schemes()
    }
}

#[cfg(all(test, feature = "tls"))]
mod tests {
    use super::*;

    fn test_self_signed_cert(host: &str) -> CertificateDer<'static> {
        rcgen::generate_simple_self_signed(vec![host.to_string()])
            .unwrap()
            .cert
            .der()
            .clone()
    }

    #[test]
    fn custom_ca_falls_back_when_platform_ca_unavailable() {
        let trusted_cert = test_self_signed_cert("trusted.example.com");
        let untrusted_cert = test_self_signed_cert("trusted.example.com");
        let mut store = RootCertStore::empty();
        store.add(trusted_cert.clone()).unwrap();
        let file_roots = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(store),
            preferred_crypto_provider(),
        )
        .build()
        .unwrap();

        let verifier = select_verifier_with_platform_result(
            Some(file_roots),
            true,
            Err(Error::General("missing system root store".into())),
        )
        .expect("custom CA fallback must succeed without platform store");

        let server_name = ServerName::try_from("trusted.example.com").unwrap();
        let now = UnixTime::now();
        assert!(
            verifier
                .verify_server_cert(&trusted_cert, &[], &server_name, &[], now)
                .is_ok(),
            "custom CA leaf must verify on fallback"
        );
        assert!(
            verifier
                .verify_server_cert(&untrusted_cert, &[], &server_name, &[], now)
                .is_err(),
            "untrusted cert must still be rejected on fallback"
        );
    }

    #[test]
    fn system_only_fails_closed_when_platform_ca_unavailable() {
        let err = select_verifier_with_platform_result(
            None,
            true,
            Err(Error::General("missing system root store".into())),
        )
        .unwrap_err();
        assert!(
            err.starts_with("platform verifier:"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn live_build_server_verifier_verifies_custom_ca_via_composite() {
        let trusted_cert = test_self_signed_cert("composite.example.com");
        let mut store = RootCertStore::empty();
        store.add(trusted_cert.clone()).unwrap();
        let verifier =
            build_server_verifier(Some(store), true).expect("composite verifier must build");
        let server_name = ServerName::try_from("composite.example.com").unwrap();
        assert!(verifier
            .verify_server_cert(&trusted_cert, &[], &server_name, &[], UnixTime::now())
            .is_ok());
    }
}
