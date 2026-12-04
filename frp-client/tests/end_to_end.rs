mod common;

use common::{allocate_port, init_tracing, start_echo_server, wait_for_port, TestHarness};
#[cfg(feature = "client-plugins")]
use common::{allocate_udp_port, start_frps, start_udp_echo_server};
#[cfg(feature = "client-plugins")]
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use frp_client::service::Service as ClientService;
#[cfg(feature = "client-plugins")]
use frp_core::config::PluginConfig;
use frp_core::config::{ClientConfig, ProxyConfig, ServerConfig};
use frp_server::service::Service as ServerService;

fn tls_cert_dir() -> PathBuf {
    // From frp-client/tests/, CARGO_MANIFEST_DIR is frp-client/
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop(); // workspace root
    p.push("frp-core");
    p.push("tests");
    p.push("certs");
    p
}

/// End-to-end test: plain TCP proxy.
///
/// Starts echo server → frps → frpc with a TCP proxy.
/// Connects to the proxy port, sends data, receives echo.
#[tokio::test]
async fn test_e2e_tcp_proxy_plain() {
    let harness = TestHarness::new(false, "test-token").await;

    let proxy_addr = format!("127.0.0.1:{}", harness.proxy_port);
    let mut stream = tokio::net::TcpStream::connect(&proxy_addr)
        .await
        .expect("connect to proxy port");

    // Write data through the proxy
    let payload = b"hello from e2e test\n";
    stream.write_all(payload).await.expect("write to proxy");
    stream.flush().await.expect("flush");

    // Read echo back
    let mut buf = vec![0u8; payload.len()];
    stream
        .read_exact(&mut buf)
        .await
        .expect("read echo from proxy");

    assert_eq!(&buf, payload, "echo data should match sent data");

    // Second round-trip to verify connection is stable
    let payload2 = b"round two - still working\n";
    stream.write_all(payload2).await.expect("write 2");
    stream.flush().await.expect("flush 2");

    let mut buf2 = vec![0u8; payload2.len()];
    stream.read_exact(&mut buf2).await.expect("read 2");

    assert_eq!(&buf2, payload2, "second echo should match");
}

/// End-to-end test: encrypted TCP proxy (AES-128-CFB).
///
/// Same flow as plain test but with use_encryption=true.
/// Requires a shared auth token (key derivation source).
#[tokio::test]
async fn test_e2e_tcp_proxy_encrypted() {
    let harness = TestHarness::new(true, "e2e-encryption-token").await;

    let proxy_addr = format!("127.0.0.1:{}", harness.proxy_port);
    let mut stream = tokio::net::TcpStream::connect(&proxy_addr)
        .await
        .expect("connect to proxy port");

    let payload = b"encrypted tunnel test payload\n";
    stream.write_all(payload).await.expect("write to proxy");
    stream.flush().await.expect("flush");

    let mut buf = vec![0u8; payload.len()];
    stream
        .read_exact(&mut buf)
        .await
        .expect("read echo from proxy");

    assert_eq!(&buf, payload, "echo through encrypted tunnel should match");

    // Send a larger payload to exercise framing
    let large = vec![0xABu8; 4096];
    stream.write_all(&large).await.expect("write large");
    stream.flush().await.expect("flush large");

    let mut large_buf = vec![0u8; large.len()];
    stream.read_exact(&mut large_buf).await.expect("read large");

    assert_eq!(
        large_buf, large,
        "large echo through encrypted tunnel should match"
    );
}

/// End-to-end test: TCP proxy over WebSocket transport.
///
/// Client connects to the server's main port via WebSocket (server detects
/// WS via the 'G' byte in peek_connection_type). Data flows through
/// a plain TCP proxy tunnel over WebSocket transport.
///
/// `websocket` floor, measured: with this gate removed, `cargo test
/// -p frp-client --no-default-features --test end_to_end
/// test_e2e_tcp_proxy_over_websocket` exits 101, panicking at the
/// `await.expect("proxy port ready")` this gate guards
/// (frp-client/tests/end_to_end.rs:225 in this tree); with
/// `--no-default-features --features websocket` the target is 7 passed /
/// 0 failed. The gate is on frp-client's own `websocket`, not frp-core's:
/// measured with `cargo check -p frp-client --no-default-features --test
/// end_to_end -v`, frp-core is compiled with `--cfg feature="websocket"` on
/// (the `frp-server` dev-dependency's default features forward
/// `frp-core/websocket`), so
/// `TransportProtocol::WebSocket` exists and `"websocket"` parses; frp-client's
/// `websocket` gates the `WebSocket`/`Wss` arms of `propose_mux_for_transport`
/// (frp-client/src/control.rs:39-42) and of the V2 `transport_name` maps
/// (frp-client/src/control.rs:325-327, :417-419, :445-447). This test leaves
/// `tcp_mux` at its default, on (`default_tcp_mux`, frp-core/src/config/client.rs:1090). Gated, the
/// target is 6 passed / 0 failed with no features, and 7 passed / 0 failed with
/// default features.
#[cfg(feature = "websocket")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_e2e_tcp_proxy_over_websocket() {
    init_tracing();
    let echo_port = allocate_port();
    let server_port = allocate_port();
    let proxy_port = allocate_port();

    // 1. Echo server
    let _echo = start_echo_server(echo_port);

    // 2. frps (main port only; WS detected via peek_connection_type)
    let server_cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: server_port,
        allow_port_start: proxy_port.saturating_sub(50),
        allow_port_end: proxy_port + 50,
        auth: frp_core::config::AuthServerConfig {
            token: "test-token".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    let server_svc = ServerService::new(server_cfg, None)
        .await
        .expect("create server service");
    let _server = tokio::spawn(async move {
        let _ = server_svc.run().await;
    });

    let server_addr: std::net::SocketAddr = format!("127.0.0.1:{}", server_port).parse().unwrap();
    wait_for_port(server_addr, Duration::from_secs(5))
        .await
        .expect("server ready");

    // 3. frpc with WebSocket transport pointing to main port
    let client_cfg = ClientConfig {
        server_addr: "127.0.0.1".into(),
        server_port,
        transport_protocol: "websocket".into(),
        token: "test-token".into(),
        login_fail_exit: false,
        pool_count: 1,
        tls_enable: false,
        proxies: vec![ProxyConfig {
            name: "e2e-ws".into(),
            proxy_type: "tcp".into(),
            local_ip: "127.0.0.1".into(),
            local_port: echo_port,
            remote_port: proxy_port,
            use_encryption: false,
            use_compression: false,
            sk: String::new(),
            plugin: None,
            custom_domains: vec![],
            subdomain: String::new(),
            http_user: String::new(),
            http_pwd: String::new(),
            http_password: String::new(),
            locations: vec![],
            host_header_rewrite: String::new(),
            headers: std::collections::HashMap::new(),
            response_headers: std::collections::HashMap::new(),
            route_by_http_user: String::new(),
            allow_users: vec![],
            bandwidth_limit: String::new(),
            bandwidth_limit_mode: String::new(),
            annotations: std::collections::HashMap::new(),
            metas: std::collections::HashMap::new(),
            multiplexer: String::new(),
            group: String::new(),
            group_key: String::new(),
            health_check_type: String::new(),
            health_check_url: String::new(),
            health_check_interval_seconds: 0,
            health_check_timeout_seconds: 0,
            health_check_max_failed: 0,
            virtual_net: String::new(),
            advertise_subnet: String::new(),
            vnet_ip: String::new(),
            vnet_netmask: String::new(),
            vnet_mtu: 1420,
            health_check_http_headers: Vec::new(),
            proxy_protocol_version: String::new(),
            enabled: true,
            disable_assisted_addrs: false,
        }],
        ..Default::default()
    };
    let client_svc = ClientService::new(client_cfg, None)
        .await
        .expect("create client");
    let _client = tokio::spawn(async move {
        let _ = client_svc.run().await;
    });

    // 4. Wait for proxy port
    let proxy_addr: std::net::SocketAddr = format!("127.0.0.1:{}", proxy_port).parse().unwrap();
    wait_for_port(proxy_addr, Duration::from_secs(10))
        .await
        .expect("proxy port ready");

    // 5. Test data round-trip through WS transport
    let mut stream = tokio::net::TcpStream::connect(proxy_addr)
        .await
        .expect("connect to proxy");
    let payload = b"websocket tunnel e2e\n";
    stream.write_all(payload).await.expect("write");
    stream.flush().await.expect("flush");

    let mut buf = vec![0u8; payload.len()];
    stream.read_exact(&mut buf).await.expect("read echo");
    assert_eq!(&buf, payload, "echo through WS tunnel should match");

    // Second round-trip
    let payload2 = b"ws round two\n";
    stream.write_all(payload2).await.expect("write 2");
    stream.flush().await.expect("flush 2");

    let mut buf2 = vec![0u8; payload2.len()];
    stream.read_exact(&mut buf2).await.expect("read 2");
    assert_eq!(&buf2, payload2, "second WS echo should match");
}

/// End-to-end test: TCP proxy over TLS transport.
///
/// Server has TLS enabled. Client connects via TLS for both control
/// and work connections. Data flows through AES-128-CFB encrypted proxy
/// tunnel over TLS-wrapped TCP.
#[tokio::test]
async fn test_e2e_tcp_proxy_over_tls() {
    let echo_port = allocate_port();
    let server_port = allocate_port();
    let proxy_port = allocate_port();
    let token = "e2e-tls-token";
    let cert_dir = tls_cert_dir();

    // 1. Echo server
    let _echo = start_echo_server(echo_port);

    // 2. frps with TLS
    let server_cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: server_port,
        auth: frp_core::config::AuthServerConfig {
            method: "token".into(),
            token: token.to_string(),
            ..Default::default()
        },
        tls_enable: true,
        tls_cert_file: cert_dir.join("server.crt").to_string_lossy().into(),
        tls_key_file: cert_dir.join("server.key").to_string_lossy().into(),
        allow_port_start: proxy_port.saturating_sub(50),
        allow_port_end: proxy_port + 50,
        transport: frp_core::config::ServerTransportConfig {
            tcp_mux: Some(false),
            ..Default::default()
        },
        ..Default::default()
    };
    let server_svc = ServerService::new(server_cfg, None)
        .await
        .expect("create server service");
    let _server = tokio::spawn(async move {
        let _ = server_svc.run().await;
    });

    let server_addr: std::net::SocketAddr = format!("127.0.0.1:{}", server_port).parse().unwrap();
    wait_for_port(server_addr, Duration::from_secs(5))
        .await
        .expect("TLS server ready");

    // 3. frpc with TLS
    let client_cfg = ClientConfig {
        server_addr: "127.0.0.1".into(),
        server_port,
        token: token.to_string(),
        login_fail_exit: false,
        pool_count: 1,
        tcp_mux: false,
        tls_enable: true,
        tls_server_name: "localhost".into(),
        tls_ca_file: cert_dir.join("ca.crt").to_string_lossy().into(), // trust CA
        proxies: vec![ProxyConfig {
            name: "e2e-tls".into(),
            proxy_type: "tcp".into(),
            local_ip: "127.0.0.1".into(),
            local_port: echo_port,
            remote_port: proxy_port,
            use_encryption: true,
            use_compression: false,
            sk: String::new(),
            plugin: None,
            custom_domains: vec![],
            subdomain: String::new(),
            http_user: String::new(),
            http_pwd: String::new(),
            http_password: String::new(),
            locations: vec![],
            host_header_rewrite: String::new(),
            headers: std::collections::HashMap::new(),
            response_headers: std::collections::HashMap::new(),
            route_by_http_user: String::new(),
            allow_users: vec![],
            bandwidth_limit: String::new(),
            bandwidth_limit_mode: String::new(),
            annotations: std::collections::HashMap::new(),
            metas: std::collections::HashMap::new(),
            multiplexer: String::new(),
            group: String::new(),
            group_key: String::new(),
            health_check_type: String::new(),
            health_check_url: String::new(),
            health_check_interval_seconds: 0,
            health_check_timeout_seconds: 0,
            health_check_max_failed: 0,
            virtual_net: String::new(),
            advertise_subnet: String::new(),
            vnet_ip: String::new(),
            vnet_netmask: String::new(),
            vnet_mtu: 1420,
            health_check_http_headers: Vec::new(),
            proxy_protocol_version: String::new(),
            enabled: true,
            disable_assisted_addrs: false,
        }],
        ..Default::default()
    };
    let client_svc = ClientService::new(client_cfg, None)
        .await
        .expect("create client");
    let _client = tokio::spawn(async move {
        let _ = client_svc.run().await;
    });

    // 4. Wait for proxy port
    let proxy_addr: std::net::SocketAddr = format!("127.0.0.1:{}", proxy_port).parse().unwrap();
    wait_for_port(proxy_addr, Duration::from_secs(10))
        .await
        .expect("proxy port ready");

    // 5. Test data round-trip through TLS + encrypted tunnel
    let mut stream = tokio::net::TcpStream::connect(proxy_addr)
        .await
        .expect("connect to proxy");
    let payload = b"tls tunnel end-to-end\n";
    stream.write_all(payload).await.expect("write");
    stream.flush().await.expect("flush");

    let mut buf = vec![0u8; payload.len()];
    stream.read_exact(&mut buf).await.expect("read echo");
    assert_eq!(&buf, payload, "echo through TLS tunnel should match");
}

/// Deterministic pseudo-random bytes (xorshift64, platform-independent) —
/// exercises the bridge with incompressible data without a rand dev-dep.
fn pseudo_random_bytes(len: usize) -> Vec<u8> {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// End-to-end volume test: encrypted + compressed tunnel (AES-128-CFB +
/// Snappy), 2 MiB byte-exact round-trip. The harness hardcodes
/// `use_compression: false` in its other constructors, so this exercises the
/// only path that combines both transforms on the data plane — a regression
/// in either (e.g. the snappy streaming bridge or the CFB framing) shows up
/// as a mismatch or truncation at the far end.
#[tokio::test]
async fn test_e2e_tcp_proxy_encrypted_compressed_volume() {
    let harness = TestHarness::new_compressed(true, true, "e2e-enc-comp-token").await;

    let proxy_addr = format!("127.0.0.1:{}", harness.proxy_port);
    let mut stream = tokio::net::TcpStream::connect(&proxy_addr)
        .await
        .expect("connect to proxy port");

    let payload = pseudo_random_bytes(2 * 1024 * 1024);
    stream.write_all(&payload).await.expect("write volume");
    stream.flush().await.expect("flush");

    // Read the echo back in 64 KiB slices (partial-frame boundaries through
    // the CipherStream are exercised too; a single read_exact would not).
    let mut got = Vec::with_capacity(payload.len());
    let mut buf = [0u8; 65536];
    loop {
        let n = stream.read(&mut buf).await.expect("read echo");
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
        if got.len() >= payload.len() {
            break;
        }
    }
    assert_eq!(
        got.len(),
        payload.len(),
        "full 2 MiB payload must be echoed"
    );
    assert_eq!(
        got, payload,
        "2 MiB echo through encrypted+compressed tunnel must be byte-exact"
    );
}

/// End-to-end half-close test: encrypted + compressed tunnel. The client
/// sends a payload, shuts down its write half, and reads to EOF — the
/// bridge must propagate the half-close through the tunnel to the echo
/// server (round-8 half-close EOF handling), which then echoes everything
/// back and closes. A bridge that never propagates the shutdown leaves the
/// read_to_end hanging (caught by the 20s timeout).
#[tokio::test]
async fn test_e2e_tcp_proxy_encrypted_compressed_half_close() {
    let harness = TestHarness::new_compressed(true, true, "e2e-enc-comp-hc-token").await;

    let proxy_addr = format!("127.0.0.1:{}", harness.proxy_port);
    let mut stream = tokio::net::TcpStream::connect(&proxy_addr)
        .await
        .expect("connect to proxy port");

    let payload = pseudo_random_bytes(512 * 1024);
    stream.write_all(&payload).await.expect("write payload");
    stream.flush().await.expect("flush");
    stream.shutdown().await.expect("shutdown write half");

    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut got))
        .await
        .expect("read_to_end must finish — EOF was not propagated through the bridge")
        .expect("read echo to EOF");

    assert_eq!(got, payload, "half-close echo must be byte-exact");
}

/// End-to-end test: TCP proxy over yamux (tcpMux).
///
/// Server wraps TCP in yamux. Client wraps TCP in yamux. All control
/// and work connection messages flow through yamux streams. Data flows
/// through a plain TCP proxy tunnel.
#[tokio::test]
async fn test_e2e_tcp_proxy_over_yamux() {
    init_tracing();
    let echo_port = allocate_port();
    let server_port = allocate_port();
    let proxy_port = allocate_port();

    // 1. Echo server
    let _echo = start_echo_server(echo_port);

    // 2. frps with tcp_mux enabled
    let server_cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: server_port,
        allow_port_start: proxy_port.saturating_sub(50),
        allow_port_end: proxy_port + 50,
        auth: frp_core::config::AuthServerConfig {
            token: "test-token".into(),
            ..Default::default()
        },
        transport: frp_core::config::ServerTransportConfig {
            tcp_mux: Some(true),
            tcp_mux_keepalive_interval: 30,
            ..Default::default()
        },
        ..Default::default()
    };
    let server_svc = ServerService::new(server_cfg, None)
        .await
        .expect("create server service");
    let _server = tokio::spawn(async move {
        let _ = server_svc.run().await;
    });

    let server_addr: std::net::SocketAddr = format!("127.0.0.1:{}", server_port).parse().unwrap();
    wait_for_port(server_addr, Duration::from_secs(5))
        .await
        .expect("server ready");

    // 3. frpc with tcp_mux enabled
    let client_cfg = ClientConfig {
        server_addr: "127.0.0.1".into(),
        server_port,
        token: "test-token".into(),
        login_fail_exit: false,
        pool_count: 1,
        tcp_mux: true,
        tls_enable: false,
        proxies: vec![ProxyConfig {
            name: "e2e-yamux".into(),
            proxy_type: "tcp".into(),
            local_ip: "127.0.0.1".into(),
            local_port: echo_port,
            remote_port: proxy_port,
            use_encryption: false,
            use_compression: false,
            sk: String::new(),
            plugin: None,
            custom_domains: vec![],
            subdomain: String::new(),
            http_user: String::new(),
            http_pwd: String::new(),
            http_password: String::new(),
            locations: vec![],
            host_header_rewrite: String::new(),
            headers: std::collections::HashMap::new(),
            response_headers: std::collections::HashMap::new(),
            route_by_http_user: String::new(),
            allow_users: vec![],
            bandwidth_limit: String::new(),
            bandwidth_limit_mode: String::new(),
            annotations: std::collections::HashMap::new(),
            metas: std::collections::HashMap::new(),
            multiplexer: String::new(),
            group: String::new(),
            group_key: String::new(),
            health_check_type: String::new(),
            health_check_url: String::new(),
            health_check_interval_seconds: 0,
            health_check_timeout_seconds: 0,
            health_check_max_failed: 0,
            virtual_net: String::new(),
            advertise_subnet: String::new(),
            vnet_ip: String::new(),
            vnet_netmask: String::new(),
            vnet_mtu: 1420,
            health_check_http_headers: Vec::new(),
            proxy_protocol_version: String::new(),
            enabled: true,
            disable_assisted_addrs: false,
        }],
        ..Default::default()
    };
    let client_svc = ClientService::new(client_cfg, None)
        .await
        .expect("create client");
    let _client = tokio::spawn(async move {
        let _ = client_svc.run().await;
    });

    // 4. Wait for proxy port
    let proxy_addr: std::net::SocketAddr = format!("127.0.0.1:{}", proxy_port).parse().unwrap();
    wait_for_port(proxy_addr, Duration::from_secs(10))
        .await
        .expect("proxy port ready");

    // 5. Test data round-trip through yamux tunnel
    let mut stream = tokio::net::TcpStream::connect(proxy_addr)
        .await
        .expect("connect to proxy");
    let payload = b"yamux tunnel e2e\n";
    stream.write_all(payload).await.expect("write");
    stream.flush().await.expect("flush");

    let mut buf = vec![0u8; payload.len()];
    stream.read_exact(&mut buf).await.expect("read echo");
    assert_eq!(&buf, payload, "echo through yamux tunnel should match");

    // Second round-trip to verify connection is stable
    let payload2 = b"yamux round two\n";
    stream.write_all(payload2).await.expect("write 2");
    stream.flush().await.expect("flush 2");

    let mut buf2 = vec![0u8; payload2.len()];
    stream.read_exact(&mut buf2).await.expect("read 2");
    assert_eq!(&buf2, payload2, "second yamux echo should match");
}

#[cfg(feature = "client-plugins")]
async fn socks5_connect_with_retry(proxy_port: u16, target_port: u16) -> tokio::net::TcpStream {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(mut tcp) = tokio::net::TcpStream::connect(format!("127.0.0.1:{proxy_port}")).await
        {
            if tcp.write_all(&[0x05, 0x01, 0x00]).await.is_ok() {
                let mut greeting = [0u8; 2];
                if tcp.read_exact(&mut greeting).await.is_ok() && greeting == [0x05, 0x00] {
                    let mut connect = vec![0x05, 0x01, 0x00, 0x01];
                    connect.extend_from_slice(&[127, 0, 0, 1]);
                    connect.extend_from_slice(&target_port.to_be_bytes());
                    if tcp.write_all(&connect).await.is_ok() {
                        let mut reply = [0u8; 10];
                        if tcp.read_exact(&mut reply).await.is_ok()
                            && reply[0] == 0x05
                            && reply[1] == 0x00
                        {
                            return tcp;
                        }
                    }
                }
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "SOCKS5 CONNECT did not become ready within 5s"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// End-to-end test: SOCKS5 UDP ASSOCIATE with the automatic same-port
/// companion.
///
/// The frpc config contains only the SOCKS5 TCP proxy. `udp_enable` makes
/// `ClientConfig::inject_socks5_udp_companions` register `<name>__udp` on the
/// same `remote_port`, so the client sees one port for TCP CONNECT and UDP
/// ASSOCIATE. No manual `type = "udp"` proxy is configured.
#[cfg(feature = "client-plugins")]
#[tokio::test]
async fn test_e2e_socks5_udp_auto_companion_same_port() {
    init_tracing();
    let server_port = allocate_port();
    // `remote_port` is a TCP *and* UDP port at frps; `allocate_port` only
    // probes TCP, so ask the UDP allocator and then confirm TCP is free too.
    let remote_port = loop {
        let candidate = allocate_udp_port();
        if std::net::TcpListener::bind(("127.0.0.1", candidate)).is_ok() {
            break candidate;
        }
    };
    let tcp_echo_port = allocate_port();
    let udp_echo_port = allocate_udp_port();
    let token = "e2e-socks5-udp-auto-token";

    let _tcp_echo = start_echo_server(tcp_echo_port);
    let _udp_echo = start_udp_echo_server(udp_echo_port);
    let _server = start_frps(server_port, token).await;
    let server_addr: SocketAddr = format!("127.0.0.1:{server_port}").parse().unwrap();
    wait_for_port(server_addr, Duration::from_secs(5))
        .await
        .expect("server port ready");

    let cfg = ClientConfig {
        server_addr: "127.0.0.1".into(),
        server_port,
        token: token.into(),
        login_fail_exit: false,
        tcp_mux: false,
        tls_enable: false,
        proxies: vec![ProxyConfig {
            name: "socks5".into(),
            proxy_type: "tcp".into(),
            local_ip: "127.0.0.1".into(),
            local_port: 0, // plugin proxies have no fixed local port
            remote_port,
            plugin: Some(PluginConfig {
                plugin_type: "socks5".into(),
                udp_enable: true,
                // Leave both addresses empty: auto companion fills them.
                ..Default::default()
            }),
            enabled: true,
            ..Default::default()
        }],
        ..Default::default()
    };
    let client = ClientService::new(cfg, None)
        .await
        .expect("create client service");
    let _client = tokio::spawn(async move {
        let _ = client.run().await;
    });

    // 1. TCP CONNECT through the same remote port. Retry the real handshake
    // instead of sleeping: the listener and the auto companion register after
    // login, and a bare port probe would consume a pooled work connection.
    let mut tcp = socks5_connect_with_retry(remote_port, tcp_echo_port).await;
    let tcp_payload = b"same-port tcp\n";
    tcp.write_all(tcp_payload).await.unwrap();
    let mut tcp_echo = vec![0u8; tcp_payload.len()];
    tcp.read_exact(&mut tcp_echo).await.unwrap();
    assert_eq!(&tcp_echo, tcp_payload);

    // 2. UDP ASSOCIATE through the same remote port, using only the
    // automatically registered companion.
    let mut control = tokio::net::TcpStream::connect(format!("127.0.0.1:{remote_port}"))
        .await
        .expect("connect socks5 udp control");
    control.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greeting = [0u8; 2];
    control.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [0x05, 0x00]);
    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut hdr = [0u8; 4];
    control.read_exact(&mut hdr).await.unwrap();
    assert_eq!(hdr[0], 0x05);
    assert_eq!(hdr[1], 0x00, "UDP ASSOCIATE must succeed");
    let bnd_port = match hdr[3] {
        0x01 => {
            let mut addr = [0u8; 6];
            control.read_exact(&mut addr).await.unwrap();
            assert_eq!(&addr[..4], &[127, 0, 0, 1]);
            u16::from_be_bytes([addr[4], addr[5]])
        }
        0x04 => {
            let mut addr = [0u8; 18];
            control.read_exact(&mut addr).await.unwrap();
            u16::from_be_bytes([addr[16], addr[17]])
        }
        other => panic!("unexpected BND ATYP {other}"),
    };
    assert_eq!(
        bnd_port, remote_port,
        "automatic companion must advertise the same remote port"
    );

    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut datagram = vec![0, 0, 0, 0x01, 127, 0, 0, 1];
    datagram.extend_from_slice(&udp_echo_port.to_be_bytes());
    datagram.extend_from_slice(b"same-port udp\n");
    udp.send_to(&datagram, format!("127.0.0.1:{bnd_port}"))
        .await
        .unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
        .await
        .expect("udp reply timeout")
        .expect("udp reply");
    assert!(n > 10, "short UDP reply");
    assert_eq!(&buf[..3], &[0, 0, 0], "UDP reply RSV/FRAG");
    let header_len = match buf[3] {
        0x01 => 10,                          // ATYP IPv4: 4 + 4 + 2
        0x04 => 22,                          // ATYP IPv6: 4 + 16 + 2
        0x03 => 4 + 1 + buf[4] as usize + 2, // ATYP domain
        other => panic!("unexpected UDP reply ATYP {other}"),
    };
    assert_eq!(&buf[header_len..n], b"same-port udp\n");
}
