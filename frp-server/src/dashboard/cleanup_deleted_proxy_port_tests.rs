use super::*;
use crate::control::proxy_ops::unregister_generation_tests::{proxy_info, test_state};

/// Finding-1 symmetry (review round 1) + S4: the per-client count is
/// released by the shared removal helper (`remove_proxy_and_release_client_counts`),
/// NOT by `cleanup_deleted_proxy_port` — so this test drives the exact
/// handler sequence (helper gated on remove()'s result, then the
/// port-mark cleanup). Deleting a proxy that never consumed a port
/// (http/https/tcpmux/stcp/xtcp register with remote_port Some(0)) must
/// not decrement client_ports_used — the increment side is gated on
/// `tcp|udp|sudp && port > 0`, so the dashboard delete must mirror it.
/// Before the fix, repeated deletes of non-consuming proxies drove the
/// shared budget counter down while live tcp/udp proxies still consumed
/// ports, letting the max_ports_per_client gate undercount.
#[tokio::test]
async fn delete_non_port_consuming_proxy_keeps_client_count() {
    let state = test_state();
    // A tcp proxy consumes a port, so it is counted once.
    let tcp = proxy_info("p-tcp", "tcp", "run-1", Some(6000), 1);
    state
        .proxy_manager
        .register("run-1".to_string(), tcp.clone())
        .await
        .unwrap();
    state
        .client_ports_used
        .write()
        .await
        .insert("run-1".to_string(), 1);

    // Deleting an http proxy (remote_port Some(0)) must not decrement —
    // full handler sequence: registered first so the removal is real.
    let http = proxy_info("p-http", "http", "run-1", Some(0), 1);
    state
        .proxy_manager
        .register("run-1".to_string(), http.clone())
        .await
        .unwrap();
    assert!(
        crate::control::remove_proxy_and_release_client_counts(&state, &http).await,
        "first delete of a live proxy must perform the removal"
    );
    cleanup_deleted_proxy_port(&state, &http).await;
    assert_eq!(
        state.client_ports_used.read().await.get("run-1"),
        Some(&1),
        "deleting a non-port-consuming proxy must not touch the budget count"
    );

    // Deleting the tcp proxy returns the counter to zero and removes it.
    assert!(
        crate::control::remove_proxy_and_release_client_counts(&state, &tcp).await,
        "tcp delete must perform the removal"
    );
    cleanup_deleted_proxy_port(&state, &tcp).await;
    assert!(
        state.client_ports_used.read().await.get("run-1").is_none(),
        "deleting the last port-consuming proxy must clear the count"
    );
}

/// S4 regression (audit round 2): the delete sequence must decrement
/// client_ports_used exactly once even when it runs twice against the
/// same proxy name. A dashboard delete racing the client CloseProxy
/// handler (or a concurrent duplicate delete request) has both paths
/// fetch the proxy before either removes it; the second path's remove()
/// then returns false. The old code decremented the budget slot inside
/// `cleanup_deleted_proxy_port` unconditionally, so the losing path
/// double-decremented: with two live tcp proxies (count == 2), deleting
/// proxy A twice drove the count to 0 while proxy B still consumed a
/// port — the budget drifted below the live count and
/// max_ports_per_client admitted one extra proxy per double-release.
/// The https SNI-sniff gate count is protected by the same gate (the
/// https decrement already ran behind remove()'s result).
#[tokio::test]
async fn double_delete_decrements_client_count_exactly_once() {
    let state = test_state();
    let a = proxy_info("p-a", "tcp", "run-1", Some(6001), 1);
    let b = proxy_info("p-b", "tcp", "run-1", Some(6002), 1);
    state
        .proxy_manager
        .register("run-1".to_string(), a.clone())
        .await
        .unwrap();
    state
        .proxy_manager
        .register("run-1".to_string(), b.clone())
        .await
        .unwrap();
    state
        .client_ports_used
        .write()
        .await
        .insert("run-1".to_string(), 2);

    // First delete of p-a: the winning path. remove() returns true, the
    // helper releases one slot, the port-mark cleanup runs.
    assert!(
        crate::control::remove_proxy_and_release_client_counts(&state, &a).await,
        "first delete must perform the removal"
    );
    cleanup_deleted_proxy_port(&state, &a).await;
    assert_eq!(
        state.client_ports_used.read().await.get("run-1"),
        Some(&1),
        "first delete must release exactly one budget slot (p-b still live)"
    );

    // Second delete of p-a: the losing path of the race. remove()
    // returns false, so the helper must release NOTHING — the old code
    // decremented again here (1 -> 0) while p-b still consumed its port.
    assert!(
        !crate::control::remove_proxy_and_release_client_counts(&state, &a).await,
        "second delete must NOT perform the removal"
    );
    cleanup_deleted_proxy_port(&state, &a).await;
    assert_eq!(
        state.client_ports_used.read().await.get("run-1"),
        Some(&1),
        "a lost race must not double-decrement the budget (S4)"
    );

    // Deleting the surviving proxy now clears the count.
    assert!(
        crate::control::remove_proxy_and_release_client_counts(&state, &b).await,
        "deleting p-b must perform the removal"
    );
    cleanup_deleted_proxy_port(&state, &b).await;
    assert!(
        state.client_ports_used.read().await.get("run-1").is_none(),
        "deleting the last live proxy must clear the count"
    );
}

/// Finding-2 symmetry (review round 1): deleting one SUDP proxy of a
/// pair sharing a port must keep the port mark (the sibling still holds
/// the bound socket — an early release makes the next SUDP
/// registration's bind probe fail EADDRINUSE); deleting the last owner
/// frees it.
#[tokio::test]
async fn delete_sudp_proxy_keeps_shared_port_mark_until_last_owner() {
    let state = test_state();
    let p1 = proxy_info("p-sudp1", "sudp", "run-1", Some(7000), 1);
    let p2 = proxy_info("p-sudp2", "sudp", "run-1", Some(7000), 1);
    state
        .proxy_manager
        .register("run-1".to_string(), p1.clone())
        .await
        .unwrap();
    state
        .proxy_manager
        .register("run-1".to_string(), p2.clone())
        .await
        .unwrap();
    state.used_udp_ports.write().await.insert(7000);

    cleanup_deleted_proxy_port(&state, &p1).await;
    assert!(
        state.used_udp_ports.read().await.contains(&7000),
        "shared SUDP mark must survive while a sibling holds the socket"
    );

    // Mirror the handler's full sequence: cleanup runs while the deleted
    // proxy is still registered, then the proxy is removed (the owner
    // check must no longer see it).
    assert!(state.proxy_manager.remove("p-sudp1").await);
    cleanup_deleted_proxy_port(&state, &p2).await;
    assert!(
        !state.used_udp_ports.read().await.contains(&7000),
        "last SUDP owner delete must release the mark"
    );
}

/// Non-blocking TLS handshake pin: a slow/stalled TCP client that never
/// sends a ClientHello must not head-of-line block a subsequent legitimate
/// TLS client on `TlsListener::accept()`.
#[cfg(feature = "tls")]
#[tokio::test]
async fn tls_listener_does_not_block_on_stalled_client() {
    use axum::serve::Listener as _;
    use tokio_rustls::rustls;

    let _ = rustls::crypto::ring::default_provider().install_default();

    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert_der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()),
    );

    let srv_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

    let mut root_store = rustls::RootCertStore::empty();
    root_store.add(cert_der).unwrap();
    let cli_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cli_cfg));

    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let mut tls_listener = TlsListener::new(tcp, acceptor);

    // Client 1: slowloris TCP client — completes TCP handshake and sends 0 bytes.
    let _stalled = TcpStream::connect(addr).await.unwrap();

    // Drive accept() in background so Client 1 is accepted into the in-flight
    // handshake pool while Client 2 connects and completes TLS.
    let accept_task = tokio::spawn(async move { tls_listener.accept().await });

    // Give the listener a brief moment to accept the stalled TCP conn first.
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Client 2: good TLS client must succeed immediately despite Client 1 stalling.
    let good_tcp = TcpStream::connect(addr).await.unwrap();
    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let client_tls = tokio::time::timeout(
        Duration::from_secs(2),
        connector.connect(server_name, good_tcp),
    )
    .await
    .expect("good TLS client must not be head-of-line blocked by stalled client")
    .expect("TLS handshake must succeed");

    let (_server_tls, accepted_addr) = tokio::time::timeout(Duration::from_secs(2), accept_task)
        .await
        .expect("TlsListener::accept must yield good TLS client")
        .expect("accept task must not panic");
    assert_eq!(accepted_addr, client_tls.get_ref().0.local_addr().unwrap());
}
