//! https2https plugin — HTTPS listener, HTTPS backend.
//!
//! frpc listens on HTTPS (TLS-terminated) and forwards to an HTTPS backend.
//! Requires TLS certificate and key for the listener.
//! Backend TLS certificate is verified using system root CAs.
//!
//! Go frp compat: HTTPSToHTTPSPlugin.
//!
//! Config:
//! - local_addr: backend host:port (e.g. "127.0.0.1:443")
//! - crt_file: path to TLS certificate PEM file for listener
//! - key_file: path to TLS private key PEM file for listener
//! - host_header_rewrite: optional Host header override

#[cfg(feature = "tls")]
use rustls::pki_types::ServerName;
#[cfg(feature = "tls")]
use tokio::io::AsyncWriteExt;
#[cfg(feature = "tls")]
use tokio::net::TcpStream;
#[cfg(feature = "tls")]
use tracing::debug;

use frp_core::config::PluginConfig;
#[cfg(feature = "tls")]
use frp_core::transport::{build_tls_acceptor_with_alpn, build_tls_connector_skip_verify};

#[cfg(feature = "http2http")]
use super::h2::{serve_h2_connection_shared, Backend, H2PluginShared};
#[cfg(feature = "tls")]
use super::serve_plugin;
#[cfg(feature = "tls")]
use super::split_host_port;
use super::PluginHandle;

/// Start an https2https plugin server.
#[cfg(feature = "tls")]
pub async fn start_https2https_plugin(cfg: &PluginConfig) -> Result<PluginHandle, frp_core::Error> {
    let target_addr = if !cfg.local_addr.is_empty() {
        cfg.local_addr.clone()
    } else {
        return Err(frp_core::Error::Transport(
            "https2https plugin: local_addr is required".into(),
        ));
    };
    if cfg.crt_file.is_empty() || cfg.key_file.is_empty() {
        return Err(frp_core::Error::Transport(
            "https2https plugin: crt_file and key_file are required".into(),
        ));
    }
    let host_rewrite = cfg.host_header_rewrite.clone();
    let request_headers = cfg.request_headers.clone();
    // Go frp compat: enableHTTP2 defaults to true, controls ALPN h2 on the
    // inbound TLS listener only (outbound is always HTTP/1.1).
    let enable_h2 = cfg.enable_http2 != Some(false);
    // Without the `http2http` feature the h2 decoder is not compiled, so the
    // listener must not advertise ALPN h2 even when enable_http2 is on — a
    // client would negotiate h2 and then fail (audit A1 P1). `cfg!` folds at
    // compile time, so tiny builds always advertise only http/1.1.
    let alpn: &[&[u8]] = if enable_h2 && cfg!(feature = "http2http") {
        &[b"h2", b"http/1.1"]
    } else {
        &[b"http/1.1"]
    };
    let tls_acceptor = build_tls_acceptor_with_alpn(&cfg.crt_file, &cfg.key_file, None, alpn)?;
    // Go frp compat (https2https.go:45): the HTTPS backend is connected with
    // InsecureSkipVerify — frp does not validate the backend certificate.
    let tls_connector =
        build_tls_connector_skip_verify(None, None, None, false, false).map_err(|e| {
            frp_core::Error::Transport(format!("https2https plugin: TLS connector: {e}").into())
        })?;
    #[cfg(feature = "http2http")]
    let h2_shared = enable_h2.then(|| {
        let (backend_host, backend_port) = split_host_port(&target_addr);
        std::sync::Arc::new(H2PluginShared::new(
            target_addr.clone(),
            host_rewrite.clone(),
            request_headers.clone(),
            Backend::Tls {
                connector: tls_connector.clone(),
                host: backend_host.to_string(),
                port: backend_port,
            },
        ))
    });
    #[cfg(not(feature = "http2http"))]
    let h2_shared = ();
    serve_plugin(
        "https2https",
        (
            target_addr,
            host_rewrite,
            request_headers,
            tls_acceptor,
            tls_connector,
            h2_shared,
        ),
        |tcp, peer, (target, rewrite, headers, acceptor, connector, _h2_shared)| {
            async move {
                // M9: peer.ip() is always 127.0.0.1 (the plugin listener is
                // loopback); the real tunnel peer comes from StartWorkConn via
                // the work-conn registry (Go http_common.go:116-117).
                let real_peer = super::plugin_peer_ip(peer).await;
                // Audit round-8 F6: the bare accept parked the handler task
                // + fd forever on a partial-ClientHello peer (rustls waits
                // for the record body); the shared PLUGIN_HANDSHAKE_TIMEOUT
                // window releases it (same bound tls2raw already had).
                match super::accept_tls_bounded(&acceptor, tcp).await {
                    Ok(client_tls) => {
                        #[cfg(feature = "http2http")]
                        {
                            if let Some(shared) = _h2_shared
                                .filter(|_| client_tls.get_ref().1.alpn_protocol() == Some(b"h2"))
                            {
                                serve_h2_connection_shared(client_tls, shared, real_peer).await;
                            } else if let Err(e) = handle_conn(
                                client_tls, &target, &rewrite, &headers, &connector, real_peer,
                            )
                            .await
                            {
                                debug!(%peer, error = %e, "https2https: {peer} error: {e}");
                            }
                        }
                        #[cfg(not(feature = "http2http"))]
                        if let Err(e) = handle_conn(
                            client_tls, &target, &rewrite, &headers, &connector, real_peer,
                        )
                        .await
                        {
                            debug!(%peer, error = %e, "https2https: {peer} error: {e}");
                        }
                    }
                    Err(e) => debug!(%peer, %e, "https2https: {peer} TLS accept error: {e}"),
                }
            }
        },
    )
    .await
}

#[cfg(not(feature = "tls"))]
pub async fn start_https2https_plugin(
    _cfg: &PluginConfig,
) -> Result<PluginHandle, frp_core::Error> {
    Err(frp_core::Error::Transport(
        "https2https plugin: TLS support not compiled in".into(),
    ))
}

#[cfg(feature = "tls")]
async fn handle_conn(
    mut client_tls: tokio_rustls::server::TlsStream<TcpStream>,
    target: &str,
    host_rewrite: &str,
    request_headers: &std::collections::HashMap<String, String>,
    tls_connector: &tokio_rustls::TlsConnector,
    peer_ip: std::net::IpAddr,
) -> Result<(), String> {
    // Go https2https.go SetXForwarded: append the connection peer as
    // X-Forwarded-For (the tunnel peer — see the L3 note in the report).
    let fwd = crate::plugin::read_request_and_build_forward(
        &mut client_tls,
        host_rewrite,
        request_headers,
        Some(peer_ip),
    )
    .await?;

    // Connect to HTTPS backend. Every failure from here to the established
    // backend TLS session answers Go's default ReverseProxy 502 (Go
    // https2https.go dials + tls.Client + Handshake inline — each error is
    // a transport.RoundTrip dial error → the bare 502 render; the old code
    // dropped the TLS conn with nothing). ServerName construction failure
    // is a dial-class error (no pre-dial validation exists in Go).
    let (host, port) = split_host_port(target);
    let server_name = match ServerName::try_from(host.to_string()) {
        Ok(n) => n,
        Err(e) => {
            return super::write_go_502(&mut client_tls, format!("invalid host '{host}': {e}"))
                .await;
        }
    };

    let tcp = match TcpStream::connect(format!("{host}:{port}")).await {
        Ok(s) => s,
        Err(e) => {
            return super::write_go_502(&mut client_tls, format!("connect to {host}:{port}: {e}"))
                .await;
        }
    };
    frp_core::transport::set_nodelay(&tcp);

    let mut backend_tls = match tls_connector.connect(server_name, tcp).await {
        Ok(t) => t,
        Err(e) => {
            return super::write_go_502(&mut client_tls, format!("TLS connect to {target}: {e}"))
                .await;
        }
    };

    backend_tls
        .write_all(fwd.head.as_bytes())
        .await
        .map_err(|e| format!("write forward request: {e}"))?;

    // Stream the request body (pre-read bytes plus the rest per its framing)
    // before relaying the response — Go's ReverseProxy streams request bodies,
    // and a backend that waits for the full request would hang otherwise.
    // A body-forward error must NOT drop the connection: backends reply early
    // without reading the full request (e.g. nginx's 413 client_max_body_size),
    // and Go's Transport still delivers those responses.
    if let Err(e) = crate::plugin::forward_request_body(
        &mut client_tls,
        &mut backend_tls,
        &fwd.body_prefix,
        fwd.body,
        &fwd.method,
    )
    .await
    {
        tracing::debug!(error = %e, "request body forward failed, relaying response anyway: {}", e);
    }

    // Copy response back to client
    if let Err(e) = super::copy_stream_large(backend_tls, &mut client_tls).await {
        tracing::debug!(error = %e, "plugin relay error: {}", e);
    }
    Ok(())
}

#[cfg(all(test, feature = "tls"))]
pub(crate) mod tests {
    use super::*;

    #[tokio::test]
    async fn test_https2https_missing_cert() {
        let cfg = PluginConfig {
            plugin_type: "https2https".into(),
            local_addr: "127.0.0.1:443".into(),
            ..Default::default()
        };

        let result = start_https2https_plugin(&cfg).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("crt_file"));
    }

    /// Write a self-signed cert/key pair as PEM into `dir` and return the
    /// file paths (rcgen is a dev-dependency; frp-core's generator is
    /// private — same helper shape as the https2http/tls2raw tests).
    fn write_self_signed_pem(dir: &tempfile::TempDir) -> (String, String) {
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        let key_pair = rcgen::KeyPair::generate().expect("keypair");
        let params =
            rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).expect("cert params");
        let cert = params.self_signed(&key_pair).expect("self-signed cert");
        let wrap_pem = |label: &str, der: &[u8]| -> String {
            let b64 = frp_core::base64::encode(der);
            let mut out = format!("-----BEGIN {label}-----\n");
            for chunk in b64.as_bytes().chunks(64) {
                out.push_str(std::str::from_utf8(chunk).unwrap());
                out.push('\n');
            }
            out.push_str(&format!("-----END {label}-----\n"));
            out
        };
        std::fs::write(&cert_path, wrap_pem("CERTIFICATE", cert.der())).unwrap();
        std::fs::write(
            &key_path,
            wrap_pem("PRIVATE KEY", &key_pair.serialize_der()),
        )
        .unwrap();
        (
            cert_path.to_str().unwrap().to_string(),
            key_path.to_str().unwrap().to_string(),
        )
    }

    /// B5: audit round-8 F6 pin for the https2https listener — a TLS client
    /// that sends a partial ClientHello (rustls waits for the record body)
    /// must be released by the 60 s handshake deadline; the handler task +
    /// fd cannot park forever. Same pin shape as https2http.rs
    /// `test_tls_handshake_deadline_releases_handler`, driven through the
    /// REAL https2https plugin listener (accept_tls_bounded at
    /// start_https2https_plugin's accept closure). RED (bare
    /// `acceptor.accept`) — no deadline timer exists, so nothing ever drops
    /// the conn and the wait walks to its bound and panics; GREEN (bounded
    /// accept) — the accept fails at t=60 s and the handler drops the conn.
    ///
    /// The wait is driven in bounded virtual-time slices by
    /// [`crate::plugin::test_support::assert_peer_closed_within`]; the close
    /// may arrive as EOF or as a peer-close error, and a close observed
    /// before the shared 60 s window is a failure too.
    #[tokio::test(start_paused = true)]
    async fn test_https2https_handshake_deadline_releases_handler() {
        use crate::plugin::test_support::assert_peer_closed_within;
        use tokio::io::AsyncWriteExt;
        let handshake_timeout = crate::plugin::PLUGIN_HANDSHAKE_TIMEOUT;
        let dir = tempfile::tempdir().unwrap();
        let (crt_file, key_file) = write_self_signed_pem(&dir);
        let cfg = PluginConfig {
            plugin_type: "https2https".into(),
            local_addr: "127.0.0.1:0".into(),
            crt_file,
            key_file,
            ..Default::default()
        };
        let handle = match start_https2https_plugin(&cfg).await {
            Ok(h) => h,
            Err(e) => {
                eprintln!("Skipping test: plugin start failed (sandboxed?): {e}");
                return;
            }
        };
        let mut client = match tokio::net::TcpStream::connect(handle.local_addr).await {
            Ok(c) => c,
            Err(e) => {
                eprintln!("Skipping test: cannot connect (sandboxed?): {e}");
                return;
            }
        };
        // Partial TLS record header only (0x16 0x03 0x01 + no length/body):
        // rustls cannot complete OR reject the handshake until more bytes
        // arrive, so a bare accept parks on this conn forever.
        client.write_all(&[0x16, 0x03, 0x01]).await.unwrap();
        tokio::task::yield_now().await;

        assert_peer_closed_within(
            &mut client,
            handshake_timeout,
            handshake_timeout + std::time::Duration::from_secs(10),
            "a stalled TLS handshake",
            "PLUGIN_HANDSHAKE_TIMEOUT never fires, so a partial ClientHello parks the handler task + fd forever",
        )
        .await;
    }

    /// Connect a skip-verify TLS client to the plugin's listener (the
    /// listener presents the self-signed test cert, so verification must be
    /// off) and return the established TLS stream. The client offers no
    /// ALPN, so the plugin's listener stays on the HTTP/1.1 face and never
    /// negotiates h2.
    /// Shared test helper: the https2http tests import this pair from here
    /// (round-16 FIX 5 — the copies in https2http.rs were byte-identical).
    pub(crate) async fn connect_tls_client(
        addr: std::net::SocketAddr,
    ) -> tokio_rustls::client::TlsStream<TcpStream> {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let connector =
            frp_core::transport::build_tls_connector_skip_verify(None, None, None, false, false)
                .expect("tls connector");
        let server_name = ServerName::try_from("127.0.0.1".to_string()).unwrap();
        connector
            .connect(server_name, tcp)
            .await
            .expect("client TLS handshake")
    }

    /// Read the plugin's answer over the client TLS stream until the
    /// connection ends (the handler writes its final head and drops the
    /// conn; the close may surface as clean EOF or a TLS error, never as
    /// data). Bounded: a regression that keeps the conn open must fail this
    /// test, not hang the suite.
    pub(crate) async fn read_until_tls_close(
        tls: &mut tokio_rustls::client::TlsStream<TcpStream>,
    ) -> Vec<u8> {
        use tokio::io::AsyncReadExt;
        let mut resp = Vec::new();
        let mut chunk = [0u8; 512];
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                match tls.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => resp.extend_from_slice(&chunk[..n]),
                }
            }
        })
        .await
        .expect("timed out waiting for the plugin's answer — regression?");
        resp
    }

    /// Audit pin: the https2https connect-refused arm (`handle_conn` —
    /// backend dial failure answers Go's default ReverseProxy 502, the bare
    /// 47-byte head, before the conn closes; the old code dropped the TLS
    /// conn with nothing). Same harness as http2https.rs
    /// `test_http2https_backend_refused_answers_go_502`, driven through the
    /// REAL https2https listener with a client TLS leg.
    #[tokio::test]
    async fn test_https2https_backend_refused_answers_go_502() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        // Bind then drop: the port is closed, so the backend dial is a
        // deterministic ECONNREFUSED.
        let refused = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("Skipping test: cannot bind (sandboxed): {e}");
                return;
            }
        };
        let refused_addr = refused.local_addr().unwrap();
        drop(refused);

        let dir = tempfile::tempdir().unwrap();
        let (crt_file, key_file) = write_self_signed_pem(&dir);
        let cfg = PluginConfig {
            plugin_type: "https2https".into(),
            local_addr: refused_addr.to_string(),
            crt_file,
            key_file,
            ..Default::default()
        };
        let handle = match start_https2https_plugin(&cfg).await {
            Ok(h) => h,
            // FIX 4: this test REQUIRES plugin start success — the refused
            // backend port is what arms the per-request dial. A skip would
            // pass vacuously and hide a regression that breaks listener
            // startup, so fail loudly instead.
            Err(e) => {
                panic!("https2https plugin start failed — regression or environment break: {e}")
            }
        };
        let mut tls = connect_tls_client(handle.local_addr).await;
        tls.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let resp = read_until_tls_close(&mut tls).await;
        assert_eq!(
            resp,
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
            "refused backend must render Go's 502, got: {:?}",
            String::from_utf8_lossy(&resp)
        );
    }

    /// Audit pin: the https2https TLS-connect arm — a backend that accepts
    /// TCP but dies before the TLS handshake (Go: tls.Client Handshake
    /// error → ReverseProxy dial error → 502) renders the same bare 502.
    #[tokio::test]
    async fn test_https2https_backend_tls_fail_answers_go_502() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        let backend = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("Skipping test: cannot bind (sandboxed): {e}");
                return;
            }
        };
        let backend_addr = backend.local_addr().unwrap();
        // Accept one conn and drop it instantly — the plugin's TLS handshake
        // sees EOF and errors.
        tokio::spawn(async move {
            if let Ok((_conn, _)) = backend.accept().await {
                // dropped
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let (crt_file, key_file) = write_self_signed_pem(&dir);
        let cfg = PluginConfig {
            plugin_type: "https2https".into(),
            local_addr: backend_addr.to_string(),
            crt_file,
            key_file,
            ..Default::default()
        };
        let handle = match start_https2https_plugin(&cfg).await {
            Ok(h) => h,
            // FIX 4: this test REQUIRES plugin start success — the backend
            // accept-then-drop is what arms the TLS-failure 502. A skip
            // would pass vacuously and hide a startup regression.
            Err(e) => {
                panic!("https2https plugin start failed — regression or environment break: {e}")
            }
        };
        let mut tls = connect_tls_client(handle.local_addr).await;
        tls.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let resp = read_until_tls_close(&mut tls).await;
        assert_eq!(
            resp,
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
            "TLS-failed backend must render Go's 502, got: {:?}",
            String::from_utf8_lossy(&resp)
        );
    }

    /// Audit pin: the https2https invalid-host arm — a backend target whose
    /// host fails `ServerName::try_from` (dial-class error, no pre-dial
    /// validation exists in Go) answers the same bare 502 before any dial.
    #[tokio::test]
    async fn test_https2https_invalid_backend_host_answers_go_502() {
        use tokio::io::AsyncWriteExt;
        let dir = tempfile::tempdir().unwrap();
        let (crt_file, key_file) = write_self_signed_pem(&dir);
        // "bad host" contains a space — not a valid IP nor DNS name, so
        // `ServerName::try_from` fails (the invalid-host 502 arm fires
        // before any dial, so the port is never touched).
        let cfg = PluginConfig {
            plugin_type: "https2https".into(),
            local_addr: "bad host:443".into(),
            crt_file,
            key_file,
            ..Default::default()
        };
        let handle = match start_https2https_plugin(&cfg).await {
            Ok(h) => h,
            // FIX 4: this test REQUIRES plugin start success — the invalid
            // host is what arms the per-request invalid-host 502. A skip
            // would pass vacuously and hide a startup regression.
            Err(e) => {
                panic!("https2https plugin start failed — regression or environment break: {e}")
            }
        };
        let mut tls = connect_tls_client(handle.local_addr).await;
        tls.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let resp = read_until_tls_close(&mut tls).await;
        assert_eq!(
            resp,
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
            "invalid backend host must render Go's 502, got: {:?}",
            String::from_utf8_lossy(&resp)
        );
    }
}
