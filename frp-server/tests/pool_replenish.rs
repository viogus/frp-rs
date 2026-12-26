//! Round-8 / Go frp #5662 work-conn pool replenishment regression: consuming
//! a pooled work conn triggers a fresh ReqWorkConn on the control channel
//! whenever the remaining pool drops below the client-requested `pool_count`
//! (`pool.rs` `assign_or_queue`), while surplus pooled connections above
//! `pool_count` drain without requesting replacements.
//!
//! Flow under test (tcp_mux ON — work conns are yamux streams):
//!   yamux login (pool_count 2) → 2 NewWorkConn streams pooled
//!   → user conn 1 → StartWorkConn on stream 1 + ReqWorkConn replenish (1 < 2)
//!   → user conn 2 → StartWorkConn on stream 2 + second ReqWorkConn (0 < 2)
//!   → fresh work stream answers the replenish → user conn 3 dispatches on
//!     the replenished conn.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use common::{allocate_port, start_test_server_tcpmux_on, test_auth_cfg, TEST_TOKEN};
use frp_core::auth;
use frp_core::config::ServerConfig;
use frp_core::encryption;
use frp_core::msg::{self, FrpMessage};
use frp_core::mux;
use frp_core::protocol::{read_msg_v1, write_msg_v1};
use frp_core::transport::IoStream;

/// Log in over a yamux control stream (V1, tcp_mux ON) with `pool_count` and
/// drain the `pool_count` post-login pre-warm `ReqWorkConn` frames so the
/// control stream starts silent.
async fn yamux_login_with_pool(
    addr: SocketAddr,
    pool_count: i32,
) -> (IoStream, mux::YamuxSession, String) {
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect to server");
    let (control_yamux, session) = mux::client_mux(tcp, &mux::TcpMuxConfig::default())
        .await
        .expect("yamux client init");
    let mut control = IoStream::Yamux(control_yamux);

    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let key = auth::generate_token(TEST_TOKEN, ts);
    let login = FrpMessage::Login(Box::new(msg::Login {
        version: Some(frp_core::VERSION.into()),
        hostname: Some("pool-replenish-test".into()),
        os: Some(std::env::consts::OS.into()),
        arch: Some(std::env::consts::ARCH.into()),
        user: None,
        run_id: None,
        client_id: None,
        pool_count: Some(pool_count),
        timestamp: Some(ts),
        privilege_key: Some(key),
        metas: None,
        client_spec: None,
        multiplexer: Some("yamux".into()),
    }));
    write_msg_v1(&mut control, &login)
        .await
        .expect("send Login");

    let run_id = match read_msg_v1(&mut control).await.expect("read LoginResp") {
        FrpMessage::LoginResp(resp) => {
            assert!(resp.error.is_none(), "login failed: {:?}", resp.error);
            resp.run_id.expect("run_id")
        }
        other => panic!("expected LoginResp, got {:?}", other.v1_type_byte()),
    };

    // V1 wraps the control stream in AES-128-CFB after LoginResp (matching
    // the server); drain all `pool_count` pre-warm ReqWorkConn frames here.
    let mut control = control
        .into_encrypted(encryption::derive_key(TEST_TOKEN))
        .expect("wrap control in encryption");
    for _ in 0..pool_count.max(0) {
        let warm = tokio::time::timeout(Duration::from_secs(2), read_msg_v1(&mut control))
            .await
            .expect("pre-warm ReqWorkConn must arrive after LoginResp")
            .expect("read pre-warm ReqWorkConn");
        match warm {
            FrpMessage::ReqWorkConn(_) => {}
            other => panic!(
                "expected pre-warm ReqWorkConn after login, got type {}",
                other.v1_type_byte(),
            ),
        }
    }
    (control, session, run_id)
}

/// Open a fresh yamux work stream and send NewWorkConn (valid run_id, no
/// privilege_key — raw work conns are accepted pooled like Go frp).
async fn open_work_stream(session: &mux::YamuxSession, run_id: &str) -> IoStream {
    let stream = session.open_stream().await.expect("open yamux stream");
    let mut io = IoStream::Yamux(stream);
    write_msg_v1(
        &mut io,
        &FrpMessage::NewWorkConn(msg::NewWorkConn {
            run_id: Some(run_id.into()),
            timestamp: None,
            privilege_key: None,
        }),
    )
    .await
    .expect("write NewWorkConn");
    io
}

/// Assert StartWorkConn (no error) arrives on `io` within 5s.
async fn expect_start_work_conn(io: &mut IoStream, what: &str) {
    match tokio::time::timeout(Duration::from_secs(5), read_msg_v1(io))
        .await
        .unwrap_or_else(|_| panic!("timeout waiting for StartWorkConn on {what}"))
        .unwrap_or_else(|e| panic!("read error on {what}: {e}"))
    {
        FrpMessage::StartWorkConn(swc) => assert!(swc.error.is_none(), "{:?}", swc.error),
        other => panic!(
            "expected StartWorkConn on {what}, got {:?}",
            other.v1_type_byte()
        ),
    }
}

/// Assert a replenish ReqWorkConn arrives on the control stream within 5s.
async fn expect_req_work_conn(control: &mut IoStream) {
    match tokio::time::timeout(Duration::from_secs(5), read_msg_v1(control))
        .await
        .expect("replenish ReqWorkConn within 5s")
        .expect("read replenish ReqWorkConn")
    {
        FrpMessage::ReqWorkConn(_) => {}
        other => panic!(
            "expected replenish ReqWorkConn, got {:?}",
            other.v1_type_byte()
        ),
    }
}

#[tokio::test]
async fn test_pool_replenish_on_consumption() {
    let bind_port = allocate_port();
    let proxy_port = allocate_port();
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port,
        auth: test_auth_cfg(),
        ..Default::default()
    };
    let (_handle, _) = start_test_server_tcpmux_on(cfg).await;
    let addr: SocketAddr = format!("127.0.0.1:{bind_port}").parse().unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{proxy_port}").parse().unwrap();

    let (mut control, session, run_id) = yamux_login_with_pool(addr, 2).await;

    // Register a tcp proxy on proxy_port.
    let np = FrpMessage::NewProxy(Box::new(msg::NewProxy {
        proxy_name: "pool-replenish".into(),
        proxy_type: "tcp".into(),
        local_str: Some("127.0.0.1:1".into()),
        remote_port: Some(proxy_port.into()),
        sk: None,
        use_encryption: None,
        use_compression: None,
        group: None,
        group_key: None,
        custom_domains: None,
        subdomain: None,
        locations: None,
        http_user: None,
        http_pwd: None,
        host_header_rewrite: None,
        headers: None,
        response_headers: None,
        route_by_http_user: None,
        allow_users: None,
        bandwidth_limit: None,
        bandwidth_limit_mode: None,
        annotations: None,
        metas: None,
        multiplexer: None,
        virtual_net: None,
        proxy_protocol_version: None,
        advertise_subnet: None,
        vnet_ip: None,
        vnet_netmask: None,
        vnet_mtu: None,
    }));
    write_msg_v1(&mut control, &np)
        .await
        .expect("send NewProxy");
    match read_msg_v1(&mut control).await.expect("NewProxyResp") {
        FrpMessage::NewProxyResp(r) => {
            assert!(r.error.is_none(), "registration failed: {:?}", r.error);
        }
        other => panic!("expected NewProxyResp, got {:?}", other.v1_type_byte()),
    }

    // Pool TWO work conns matching pool_count = 2. FIFO: stream 1 is the first pop.
    let mut work1 = open_work_stream(&session, &run_id).await;
    let mut work2 = open_work_stream(&session, &run_id).await;

    // User conn 1 consumes pool entry 1 (remaining 1 < 2): StartWorkConn on
    // work1, and the replenish ReqWorkConn on the control channel.
    let _user1 = tokio::net::TcpStream::connect(proxy_addr)
        .await
        .expect("user conn 1");
    expect_start_work_conn(&mut work1, "work1").await;
    expect_req_work_conn(&mut control).await;

    // User conn 2 consumes pool entry 2 (remaining 0 < 2): same pair on work2 + control.
    let _user2 = tokio::net::TcpStream::connect(proxy_addr)
        .await
        .expect("user conn 2");
    expect_start_work_conn(&mut work2, "work2").await;
    expect_req_work_conn(&mut control).await;

    // The replenished pool must be USABLE: answer the second ReqWorkConn
    // with a fresh work conn; a third user connection dispatches on it.
    let mut work3 = open_work_stream(&session, &run_id).await;
    let _user3 = tokio::net::TcpStream::connect(proxy_addr)
        .await
        .expect("user conn 3");
    expect_start_work_conn(&mut work3, "work3 (replenished)").await;
}

/// Go frp #5662: when late arrivals push `work_pool.len()` above `pool_count`
/// (up to `pool_count + WORK_POOL_EXTRA`), consuming a surplus entry drains it
/// back toward `pool_count` WITHOUT requesting a replacement; once the pool
/// drops below `pool_count`, consuming replenishes again.
#[tokio::test]
async fn test_pool_surplus_drains_without_replenish() {
    let bind_port = allocate_port();
    let proxy_port = allocate_port();
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port,
        auth: test_auth_cfg(),
        ..Default::default()
    };
    let (_handle, _) = start_test_server_tcpmux_on(cfg).await;
    let addr: SocketAddr = format!("127.0.0.1:{bind_port}").parse().unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{proxy_port}").parse().unwrap();

    let (mut control, session, run_id) = yamux_login_with_pool(addr, 1).await;

    let np = FrpMessage::NewProxy(Box::new(msg::NewProxy {
        proxy_name: "pool-surplus".into(),
        proxy_type: "tcp".into(),
        local_str: Some("127.0.0.1:1".into()),
        remote_port: Some(proxy_port.into()),
        sk: None,
        use_encryption: None,
        use_compression: None,
        group: None,
        group_key: None,
        custom_domains: None,
        subdomain: None,
        locations: None,
        http_user: None,
        http_pwd: None,
        host_header_rewrite: None,
        headers: None,
        response_headers: None,
        route_by_http_user: None,
        allow_users: None,
        bandwidth_limit: None,
        bandwidth_limit_mode: None,
        annotations: None,
        metas: None,
        multiplexer: None,
        virtual_net: None,
        proxy_protocol_version: None,
        advertise_subnet: None,
        vnet_ip: None,
        vnet_netmask: None,
        vnet_mtu: None,
    }));
    write_msg_v1(&mut control, &np)
        .await
        .expect("send NewProxy");
    match read_msg_v1(&mut control).await.expect("NewProxyResp") {
        FrpMessage::NewProxyResp(r) => assert!(r.error.is_none(), "{:?}", r.error),
        other => panic!("expected NewProxyResp, got {:?}", other.v1_type_byte()),
    }

    // Pool TWO work conns for a client with pool_count = 1 (1 surplus conn).
    let mut work1 = open_work_stream(&session, &run_id).await;
    let mut work2 = open_work_stream(&session, &run_id).await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    // First user conn pops work1, leaving 1 >= pool_count(1): NO ReqWorkConn!
    let _user1 = tokio::net::TcpStream::connect(proxy_addr)
        .await
        .expect("user conn 1");
    expect_start_work_conn(&mut work1, "work1").await;
    assert!(
        tokio::time::timeout(Duration::from_millis(300), read_msg_v1(&mut control))
            .await
            .is_err(),
        "draining surplus work conn (2 -> 1 == pool_count) must not send ReqWorkConn"
    );

    // Second user conn pops work2, leaving 0 < pool_count(1): sends ReqWorkConn!
    let _user2 = tokio::net::TcpStream::connect(proxy_addr)
        .await
        .expect("user conn 2");
    expect_start_work_conn(&mut work2, "work2").await;
    expect_req_work_conn(&mut control).await;
}

/// Go frp #5662 (`TestWorkConnRefillAfterLostReply`): when a client's initial
/// pre-warm dials silently fail (no reply), the real `handle_control` loop's
/// `refill_timer` wakes once after `user_conn_timeout` while idle and emits
/// strictly the missing `pool_count - work_pool.len()` requests — and never
/// retries a second time without new request activity.
#[tokio::test]
async fn test_idle_pool_refill_after_silent_client_dial_loss() {
    let bind_port = allocate_port();
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port,
        user_conn_timeout: 2,
        auth: test_auth_cfg(),
        ..Default::default()
    };
    let (_handle, _) = start_test_server_tcpmux_on(cfg).await;
    let addr: SocketAddr = format!("127.0.0.1:{bind_port}").parse().unwrap();

    // Request pool_count = 3; drain all 3 initial pre-warm ReqWorkConn frames,
    // then deliver ONLY 1 work connection (simulating 2 silent dial failures).
    let (mut control, session, run_id) = yamux_login_with_pool(addr, 3).await;
    let _work1 = open_work_stream(&session, &run_id).await;

    // After user_conn_timeout = 2s, refill_timer must emit exactly 2
    // ReqWorkConn frames (missing = 3 - 1 = 2).
    expect_req_work_conn(&mut control).await;
    expect_req_work_conn(&mut control).await;

    // No 3rd ReqWorkConn and no second idle retry wave without new activity.
    assert!(
        tokio::time::timeout(Duration::from_millis(2400), read_msg_v1(&mut control))
            .await
            .is_err(),
        "idle refill must request only missing (3 - 1 = 2) work conns once and stay silent"
    );
}
