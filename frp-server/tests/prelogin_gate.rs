#![cfg(feature = "tcp-mux")]

//! Integration tests for Go frp v0.72.1 `#5653` pre-login yamux session
//! protection against an in-process `frps` with `tcp_mux = true`.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use common::{allocate_port, start_test_server_tcpmux_on, test_auth_cfg, TEST_TOKEN};
use frp_core::auth;
use frp_core::config::ServerConfig;
use frp_core::encryption;
use frp_core::msg::{self, FrpMessage};
use frp_core::mux;
use frp_core::protocol::{read_msg_v1, write_msg_v1, write_v2_magic};
use frp_core::transport::IoStream;

async fn yamux_login(addr: SocketAddr, pool_count: i32) -> (IoStream, mux::YamuxSession, String) {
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
        hostname: Some("prelogin-gate-test".into()),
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

    let mut control = control
        .into_encrypted(encryption::derive_key(TEST_TOKEN))
        .expect("wrap control in encryption");
    for _ in 0..pool_count {
        let warm = tokio::time::timeout(Duration::from_secs(2), read_msg_v1(&mut control))
            .await
            .expect("pre-warm ReqWorkConn after LoginResp")
            .expect("read pre-warm ReqWorkConn");
        assert!(
            matches!(warm, FrpMessage::ReqWorkConn(_)),
            "expected pre-warm ReqWorkConn"
        );
    }
    (control, session, run_id)
}

#[tokio::test]
async fn yamux_pre_login_third_stream_closes_session_and_post_login_unlimited() {
    let port = allocate_port();
    let mut cfg = ServerConfig {
        bind_port: port,
        auth: test_auth_cfg(),
        ..Default::default()
    };
    cfg.transport.tcp_mux = Some(true);
    let (handle, port) = start_test_server_tcpmux_on(cfg).await;
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    // Part A: Unauthenticated session (writes V2 magic on stream #1 without
    // finishing ClientHello). Stream #2 is within the cap and leaves the
    // session open; stream #3 closes the entire yamux session.
    {
        let tcp = tokio::net::TcpStream::connect(addr).await.expect("dial");
        let (control_yamux, session) = mux::client_mux(tcp, &mux::TcpMuxConfig::default())
            .await
            .expect("client_mux");
        let mut control = IoStream::Yamux(control_yamux);
        write_v2_magic(&mut control)
            .await
            .expect("write V2 magic on stream #1");

        // Stream #2 is within the 2-stream pre-login cap: the session must
        // stay open after stream #2.
        let mut s2 = tokio::time::timeout(Duration::from_secs(2), session.open_stream())
            .await
            .expect("open stream #2")
            .expect("stream #2 must succeed");
        s2.write_all(b"s2").await.expect("write stream #2");
        s2.flush().await.expect("flush stream #2");

        let mut probe = [0u8; 8];
        let premature_close =
            tokio::time::timeout(Duration::from_millis(120), control.read(&mut probe)).await;
        assert!(
            premature_close.is_err(),
            "2nd pre-login stream must NOT close the yamux session (got {premature_close:?})"
        );

        // Stream #3 must begin opening (proving stream #2 kept session alive)
        // and writing on it trips the 2-stream cap and closes the session.
        let mut s3 = tokio::time::timeout(Duration::from_secs(2), session.open_stream())
            .await
            .expect("open stream #3 timeout")
            .expect("session must still be open before stream #3 is processed");
        s3.write_all(b"s3").await.expect("write stream #3");
        let _ = s3.flush().await;

        let mut buf = [0u8; 16];
        let eof = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                match control.read(&mut buf).await {
                    Ok(0) | Err(_) => return true,
                    Ok(_) => continue,
                }
            }
        })
        .await
        .expect("server must close unauthenticated yamux session after 3rd stream");
        assert!(eof, "control stream must observe session close");
        drop(s2);
    }

    // Part A2: Deterministic proof (no sleep/race) that opening 2 total streams
    // pre-login succeeds: stream #1 begins Login (still PRE_LOGIN_PENDING),
    // stream #2 is accepted, and stream #1 then completes Login.
    {
        let tcp = tokio::net::TcpStream::connect(addr).await.expect("dial");
        let (control_yamux, session) = mux::client_mux(tcp, &mux::TcpMuxConfig::default())
            .await
            .expect("client_mux");
        let mut control = IoStream::Yamux(control_yamux);

        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let key = auth::generate_token(TEST_TOKEN, ts);
        let login = FrpMessage::Login(Box::new(msg::Login {
            version: Some(frp_core::VERSION.into()),
            hostname: Some("prelogin-gate-test".into()),
            os: Some(std::env::consts::OS.into()),
            arch: Some(std::env::consts::ARCH.into()),
            user: None,
            run_id: None,
            client_id: None,
            pool_count: Some(0),
            timestamp: Some(ts),
            privilege_key: Some(key),
            metas: None,
            client_spec: None,
            multiplexer: Some("yamux".into()),
        }));
        let mut login_frame = Vec::new();
        write_msg_v1(&mut login_frame, &login)
            .await
            .expect("encode Login");
        // Send the first byte on stream #1 so the server accepts it as stream #1
        // and blocks waiting for the remaining header/body while PRE_LOGIN_PENDING.
        control
            .write_all(&login_frame[..1])
            .await
            .expect("write partial Login on stream #1");
        control.flush().await.expect("flush partial Login");

        let mut s2 = tokio::time::timeout(Duration::from_secs(2), session.open_stream())
            .await
            .expect("open stream #2")
            .expect("stream #2 must succeed");
        s2.write_all(b"s2").await.expect("write stream #2");
        s2.flush().await.expect("flush stream #2");

        control
            .write_all(&login_frame[1..])
            .await
            .expect("finish Login after stream #2");
        control.flush().await.expect("flush Login");
        match tokio::time::timeout(Duration::from_secs(2), read_msg_v1(&mut control))
            .await
            .expect("read LoginResp timeout")
            .expect("Login on stream #1 must succeed when stream #2 was opened within 2-stream cap")
        {
            FrpMessage::LoginResp(resp) => {
                assert!(resp.error.is_none(), "login failed: {:?}", resp.error);
            }
            other => panic!("expected LoginResp, got {:?}", other.v1_type_byte()),
        }
        drop(s2);
    }

    // Part B: Authenticated session (`Login` -> `mark_logged_in()`) may open
    // more than 2 streams (`NewWorkConn`) without closing the control session.
    {
        let (mut control, session, run_id) = yamux_login(addr, 1).await;

        let mut work_streams = Vec::new();
        for _ in 0..4 {
            let mut work = tokio::time::timeout(Duration::from_secs(2), session.open_stream())
                .await
                .expect("open post-login stream")
                .expect("post-login session must remain open");
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            let key = auth::generate_token(TEST_TOKEN, ts);
            let nwc = FrpMessage::NewWorkConn(msg::NewWorkConn {
                run_id: Some(run_id.clone()),
                timestamp: Some(ts),
                privilege_key: Some(key),
            });
            write_msg_v1(&mut work, &nwc)
                .await
                .expect("send NewWorkConn");
            work_streams.push(work);
        }

        tokio::time::sleep(Duration::from_millis(100)).await;
        write_msg_v1(
            &mut control,
            &FrpMessage::Ping(msg::Ping {
                privilege_key: None,
                timestamp: None,
            }),
        )
        .await
        .expect("send Ping after opening 4 work streams");
        let pong = tokio::time::timeout(Duration::from_secs(2), read_msg_v1(&mut control))
            .await
            .expect("Pong within 2s")
            .expect("read Pong");
        assert!(
            matches!(pong, FrpMessage::Pong(_)),
            "control session must stay healthy after >2 post-login streams"
        );
        drop(work_streams);
    }

    handle.abort();
}

#[tokio::test]
async fn yamux_rejected_pre_login_closes_immediately_not_at_keepalive() {
    let port = allocate_port();
    let mut cfg = ServerConfig {
        bind_port: port,
        auth: test_auth_cfg(),
        ..Default::default()
    };
    cfg.transport.tcp_mux = Some(true);
    cfg.transport.tcp_mux_keepalive_interval = 60;
    let (handle, port) = start_test_server_tcpmux_on(cfg).await;
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    // Send a bad-token Login on yamux stream #1 and keep the client socket
    // open without closing. Once login rejects and drops `IncomingStreams`
    // while still PRE_LOGIN_PENDING, the yamux session must tear down
    // immediately rather than lingering for the 60s keepalive tick.
    let tcp = tokio::net::TcpStream::connect(addr).await.expect("dial");
    let (control_yamux, _session) = mux::client_mux(tcp, &mux::TcpMuxConfig::default())
        .await
        .expect("client_mux");
    let mut control = IoStream::Yamux(control_yamux);

    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let bad_login = FrpMessage::Login(Box::new(msg::Login {
        version: Some(frp_core::VERSION.into()),
        hostname: Some("bad-login-test".into()),
        os: Some(std::env::consts::OS.into()),
        arch: Some(std::env::consts::ARCH.into()),
        user: None,
        run_id: None,
        client_id: None,
        pool_count: Some(1),
        timestamp: Some(ts),
        privilege_key: Some(auth::generate_token("wrong-secret", ts)),
        metas: None,
        client_spec: None,
        multiplexer: Some("yamux".into()),
    }));
    write_msg_v1(&mut control, &bad_login)
        .await
        .expect("send bad Login");

    match tokio::time::timeout(Duration::from_secs(2), read_msg_v1(&mut control))
        .await
        .expect("read LoginResp timeout")
        .expect("read LoginResp")
    {
        FrpMessage::LoginResp(resp) => {
            assert!(resp.error.is_some(), "wrong token must fail login");
        }
        other => panic!("expected LoginResp, got {:?}", other.v1_type_byte()),
    }

    let mut buf = [0u8; 16];
    let closed = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match control.read(&mut buf).await {
                Ok(0) | Err(_) => return true,
                Ok(_) => continue,
            }
        }
    })
    .await
    .expect("rejected pre-login yamux session must close within 2s, not 60s keepalive");
    assert!(closed);

    handle.abort();
}

async fn setup_stcp_provider_and_visitor(
    keepalive_interval: i64,
    keepalive_timeout: i64,
) -> (
    tokio::task::JoinHandle<()>,
    IoStream,
    mux::YamuxSession,
    mux::YamuxStream,
    mux::YamuxStream,
    mux::YamuxSession,
) {
    let port = allocate_port();
    let mut cfg = ServerConfig {
        bind_port: port,
        auth: test_auth_cfg(),
        ..Default::default()
    };
    cfg.transport.tcp_mux = Some(true);
    cfg.transport.tcp_mux_keepalive_interval = keepalive_interval;
    cfg.transport.tcp_mux_keepalive_timeout = keepalive_timeout;
    let (handle, port) = start_test_server_tcpmux_on(cfg).await;
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    let (mut provider_ctl, provider_session, run_id) = yamux_login(addr, 1).await;
    let stcp_sk = "stcp-keepalive-sk";
    let np = FrpMessage::NewProxy(Box::new(msg::NewProxy {
        proxy_name: "stcp-alive".into(),
        proxy_type: "stcp".into(),
        sk: Some(stcp_sk.into()),
        use_encryption: None,
        use_compression: None,
        group: None,
        group_key: None,
        local_str: Some("127.0.0.1:9999".into()),
        remote_port: Some(0),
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
    write_msg_v1(&mut provider_ctl, &np)
        .await
        .expect("send NewProxy");
    match read_msg_v1(&mut provider_ctl)
        .await
        .expect("read NewProxyResp")
    {
        FrpMessage::NewProxyResp(r) => assert!(r.error.is_none(), "{:?}", r.error),
        other => panic!("expected NewProxyResp, got {:?}", other.v1_type_byte()),
    }

    let mut work = tokio::time::timeout(Duration::from_secs(2), provider_session.open_stream())
        .await
        .expect("open work stream")
        .expect("provider session open");
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let key = auth::generate_token(TEST_TOKEN, ts);
    write_msg_v1(
        &mut work,
        &FrpMessage::NewWorkConn(msg::NewWorkConn {
            run_id: Some(run_id),
            timestamp: Some(ts),
            privilege_key: Some(key),
        }),
    )
    .await
    .expect("send NewWorkConn");

    let v_tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("dial visitor");
    let (mut visitor_stream, visitor_session) =
        mux::client_mux(v_tcp, &mux::TcpMuxConfig::default())
            .await
            .expect("visitor client_mux");
    let v_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    write_msg_v1(
        &mut visitor_stream,
        &FrpMessage::NewVisitorConn(msg::NewVisitorConn {
            proxy_name: "stcp-alive".into(),
            sign_key: Some(auth::generate_token(stcp_sk, v_ts)),
            timestamp: Some(v_ts),
            use_encryption: Some(false),
            use_compression: Some(false),
            run_id: None,
        }),
    )
    .await
    .expect("send NewVisitorConn");

    match tokio::time::timeout(Duration::from_secs(2), read_msg_v1(&mut visitor_stream))
        .await
        .expect("read NewVisitorConnResp timeout")
        .expect("read NewVisitorConnResp")
    {
        FrpMessage::NewVisitorConnResp(resp) => {
            assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);
        }
        other => panic!(
            "expected NewVisitorConnResp, got {:?}",
            other.v1_type_byte()
        ),
    }

    match tokio::time::timeout(Duration::from_secs(2), read_msg_v1(&mut work))
        .await
        .expect("read StartWorkConn timeout")
        .expect("read StartWorkConn")
    {
        FrpMessage::StartWorkConn(swc) => {
            assert!(swc.error.is_none(), "{:?}", swc.error);
            assert_eq!(swc.proxy_name, "stcp-alive");
        }
        other => panic!("expected StartWorkConn, got {:?}", other.v1_type_byte()),
    }

    (
        handle,
        provider_ctl,
        provider_session,
        work,
        visitor_stream,
        visitor_session,
    )
}

#[tokio::test]
async fn yamux_stcp_visitor_survives_keepalive_tick_and_rejects_extra_stream() {
    let (handle, _provider_ctl, _provider_session, mut work, mut visitor_stream, visitor_session) =
        setup_stcp_provider_and_visitor(1, 0).await;

    // Wait past TWO 1s keepalive ticks: dropping `IncomingStreams` after
    // `disarm_pre_login_timeout()` must NOT kill this authenticated visitor
    // tunnel on the keepalive tick.
    tokio::time::sleep(Duration::from_millis(2200)).await;

    visitor_stream
        .write_all(b"ping-after-ticks")
        .await
        .expect("visitor write after keepalive ticks");
    visitor_stream.flush().await.expect("visitor flush");
    let mut got = [0u8; 16];
    tokio::time::timeout(Duration::from_secs(2), work.read_exact(&mut got))
        .await
        .expect("provider read timeout")
        .expect("provider reads visitor bytes after 2 keepalive ticks");
    assert_eq!(&got, b"ping-after-ticks");

    work.write_all(b"pong-after-ticks")
        .await
        .expect("work write back");
    work.flush().await.expect("work flush");
    let mut back = [0u8; 16];
    tokio::time::timeout(Duration::from_secs(2), visitor_stream.read_exact(&mut back))
        .await
        .expect("visitor read timeout")
        .expect("visitor reads provider bytes after 2 keepalive ticks");
    assert_eq!(&back, b"pong-after-ticks");

    // 3) Opening an extra unlogged-in stream on the single-stream visitor's
    // yamux session after handoff closes that session promptly.
    if let Ok(Some(mut extra)) =
        tokio::time::timeout(Duration::from_secs(2), visitor_session.open_stream()).await
    {
        let _ = extra.write_all(b"extra").await;
        let _ = extra.flush().await;
    }
    let mut tmp = [0u8; 8];
    let closed = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match visitor_stream.read(&mut tmp).await {
                Ok(0) | Err(_) => return true,
                Ok(_) => continue,
            }
        }
    })
    .await
    .expect("extra stream on single-stream visitor session must close it");
    assert!(closed);

    handle.abort();
}

#[tokio::test]
async fn yamux_stcp_visitor_closing_stream_closes_outer_session() {
    let (handle, _provider_ctl, _provider_session, mut work, mut visitor_stream, visitor_session) =
        setup_stcp_provider_and_visitor(60, -1).await;

    visitor_stream
        .write_all(b"once")
        .await
        .expect("visitor write");
    visitor_stream.flush().await.expect("visitor flush");
    let mut buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(2), work.read_exact(&mut buf))
        .await
        .expect("provider read timeout")
        .expect("provider read");
    assert_eq!(&buf, b"once");

    // Drop provider's work stream -> bridge tears down server visitor stream #1.
    // Even with tcp_mux_keepalive_timeout = -1 (idle reaper disabled), the
    // visitor's outer yamux session must close promptly once stream #1 ends.
    drop(work);

    let mut tmp = [0u8; 8];
    let eof = tokio::time::timeout(Duration::from_secs(2), visitor_stream.read(&mut tmp))
        .await
        .expect("visitor stream must observe EOF")
        .expect("read visitor EOF");
    assert_eq!(eof, 0);
    // Close the client side of stream #1 so copy_bidirectional finishes and
    // drops the server's stream #1 handle while `visitor_session` stays open.
    drop(visitor_stream);

    tokio::time::timeout(Duration::from_secs(2), visitor_session.closed())
        .await
        .expect("visitor outer yamux session must close passively once single stream closes");
    assert!(visitor_session.is_closed());

    handle.abort();
}
