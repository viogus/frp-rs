use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Drive one SOCKS5 no-auth CONNECT handshake against the mock: read the
/// 3-byte greeting, accept no-auth, read the 10-byte IPv4 CONNECT request
/// (the tests always dial an IP target, so the request shape is fixed).
async fn socks5_noauth_connect_handshake(sock: &mut tokio::net::TcpStream) {
    let mut greeting = [0u8; 3];
    sock.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [0x05, 0x01, 0x00], "no-auth greeting");
    sock.write_all(&[0x05, 0x00]).await.unwrap();
    let mut req = [0u8; 10];
    sock.read_exact(&mut req).await.unwrap();
    assert_eq!(req[0], 0x05, "VER");
    assert_eq!(req[1], 0x01, "CMD=CONNECT");
    assert_eq!(req[3], 0x01, "ATYP=IPv4");
}

/// With `tls` off, a `tls_enable` dial must fail with the arm's own
/// "TLS support not compiled" error — never fall through to the plaintext
/// `IoStream` the `else` arm would return. Runtime pin for the tail
/// expression at the top of the TCP arm, and (under `websocket`) for the
/// WSS arm's.
///
/// The compile-time half is E0308: a `;`-terminated statement there
/// discards the `Err` and the configuration stops building (measured in a
/// scratch copy). This test pins the part a compile error cannot state —
/// that the value the arm produces *is* the refusal.
///
/// Compiled only without `tls`. CI runs it in `Run frp-core's tests and
/// benches with no features (runtime half of frp-core's tier gate)`
/// (`--no-default-features --all-targets`, `.github/workflows/ci.yml`);
/// the `--features kcp` and `--features websocket` runs of it are local
/// measurements.
#[cfg(not(feature = "tls"))]
#[tokio::test]
async fn dial_server_refuses_tls_when_tls_is_not_compiled() {
    // The TCP connect happens *before* the refusal, so a listener is what
    // makes this a test of the arm rather than of the address.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = tokio::spawn(async move {
        loop {
            let _ = listener.accept().await;
        }
    });

    let opts = DialOptions {
        server_addr: "127.0.0.1".into(),
        server_port: port,
        tls_enable: true,
        ..Default::default()
    };
    let err = dial_server(&opts)
        .await
        .expect_err("a tls_enable dial must fail when `tls` is off");
    assert!(
        err.to_string()
            .ends_with("TLS support not compiled (enable the 'tls' feature)"),
        "expected the tls-off refusal, got: {err}"
    );

    // The WSS arm is the other `clippy::needless_return` site in this
    // configuration family, so pin its refusal too.
    #[cfg(feature = "websocket")]
    {
        let opts = DialOptions {
            server_addr: "127.0.0.1".into(),
            server_port: port,
            protocol: TransportProtocol::Wss,
            tls_enable: true,
            ..Default::default()
        };
        let err = dial_server(&opts)
            .await
            .expect_err("a WSS dial must fail when `tls` is off");
        assert!(
            err.to_string()
                .contains("TLS support not compiled (enable the 'tls' feature for WSS)"),
            "expected the tls-off WSS refusal, got: {err}"
        );
    }

    acceptor.abort();
}

/// SOCKS5 reply parser, ATYP 0x03 (domain) with a tail: the bind address
/// continues past the 10-byte head, and the leftover must be drained
/// EXACTLY (len + 2 − 5 bytes) so tunnel bytes are never consumed as bind
/// address. Sentinel bytes after the tail must still be readable from the
/// returned stream. Reply-shape pin (R11).
#[tokio::test]
async fn test_socks5_reply_domain_atyp_drains_bind_tail_exactly() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        socks5_noauth_connect_handshake(&mut sock).await;
        // Reply: VER REP RSV ATYP(0x03) LEN + 11-byte name + 2-byte port.
        // Only the first (4 + 1 + 5) = 10 bytes go in the head; the
        // remaining 6 name bytes + 2 port bytes = 8 tail bytes follow
        // (extra = (11 + 2) - 5 = 8).
        let mut reply = vec![0x05, 0x00, 0x00, 0x03, 11];
        reply.extend_from_slice(b"example.com");
        reply.extend_from_slice(&[0x1f, 0x90]);
        sock.write_all(&reply[..10]).await.unwrap();
        // Tail + sentinel tunnel bytes (must NOT be drained as bind addr).
        sock.write_all(&reply[10..]).await.unwrap();
        sock.write_all(b"TUNNEL-BYTES-AFTER-TAIL").await.unwrap();
        // Hold the tunnel open until the test drops the stream.
        std::future::pending::<()>().await
    });

    let mut stream = connect_via_proxy(&format!("socks5://{addr}"), "127.0.0.1", 12345, 5, 0)
        .await
        .expect("domain ATYP bind reply must succeed");
    let mut buf = vec![0u8; 128];
    let n = stream.read(&mut buf).await.unwrap();
    assert_eq!(
        &buf[..n],
        b"TUNNEL-BYTES-AFTER-TAIL",
        "bind tail drained exactly — sentinel tunnel bytes intact"
    );
    srv.abort();
}

/// SOCKS5 reply parser, ATYP 0x03 with a ZERO length: malformed per RFC
/// 1928 — the dial must fail with the malformed-address error.
#[tokio::test]
async fn test_socks5_reply_zero_len_domain_rejected() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        socks5_noauth_connect_handshake(&mut sock).await;
        // len == 0 → (0, true): malformed.
        sock.write_all(&[0x05, 0x00, 0x00, 0x03, 0x00, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        std::future::pending::<()>().await
    });

    let err = connect_via_proxy(&format!("socks5://{addr}"), "127.0.0.1", 12345, 5, 0)
        .await
        .expect_err("zero-length domain ATYP must be malformed");
    assert!(
        err.to_string().contains("malformed bind address ATYP 0x03"),
        "unexpected error: {err}"
    );
    srv.abort();
}

/// SOCKS5 reply parser, unknown ATYP: rejected as malformed (RFC 1928
/// defines 0x01/0x03/0x04 only).
#[tokio::test]
async fn test_socks5_reply_unknown_atyp_rejected() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        socks5_noauth_connect_handshake(&mut sock).await;
        sock.write_all(&[0x05, 0x00, 0x00, 0x05, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        std::future::pending::<()>().await
    });

    let err = connect_via_proxy(&format!("socks5://{addr}"), "127.0.0.1", 12345, 5, 0)
        .await
        .expect_err("unknown ATYP must be malformed");
    assert!(
        err.to_string().contains("malformed bind address ATYP 0x05"),
        "unexpected error: {err}"
    );
    srv.abort();
}

/// SOCKS5 reply parser, ATYP 0x04 (IPv6): 12 extra bind bytes must be
/// drained and the dial succeeds — the parser's `extra = 12` arm.
#[tokio::test]
async fn test_socks5_reply_ipv6_bind_accepted_with_extra_drain() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        socks5_noauth_connect_handshake(&mut sock).await;
        // 16-byte IPv6 + 2 port: first 6 IP bytes sit in the 10-byte head.
        let mut reply = vec![0x05, 0x00, 0x00, 0x04];
        reply.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        reply.extend_from_slice(&[0x1f, 0x90]);
        sock.write_all(&reply[..10]).await.unwrap();
        sock.write_all(&reply[10..]).await.unwrap();
        sock.write_all(b"V6-TUNNEL").await.unwrap();
        std::future::pending::<()>().await
    });

    let mut stream = connect_via_proxy(&format!("socks5://{addr}"), "127.0.0.1", 12345, 5, 0)
        .await
        .expect("IPv6 bind reply must succeed");
    let mut buf = vec![0u8; 128];
    let n = stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"V6-TUNNEL", "IPv6 tail drained exactly");
    srv.abort();
}

#[cfg(feature = "tls")]
#[test]
fn tls_client_handshake_is_bounded_against_silent_acceptor() {
    // Pin test for production `dial_server` client-side TLS handshake bounds
    // (`#5706` unified TCP/WSS TLS handshakes onto `DialOptions::dial_timeout_secs`).
    //
    // Serialize `CONNECTOR_CACHE` builds against `tls::tests::cache_behavior`
    // around a local current-thread runtime so no `MutexGuard` spans `.await`.
    let _build_serial = crate::transport::tls::CONNECTOR_BUILD_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((mut sock, _)) = listener.accept().await {
                // Drain the 0x17 head byte + ClientHello so the client never sees
                // a reset, then hold the socket open silently forever.
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                held.push(sock);
            }
            std::future::pending::<()>().await
        });

        // 1. Production `dial_server` over `TransportProtocol::Tcp` with TLS.
        let started = std::time::Instant::now();
        let tcp_opts = DialOptions {
            server_addr: "127.0.0.1".into(),
            server_port: addr.port(),
            protocol: TransportProtocol::Tcp,
            tls_enable: true,
            tls_skip_verify: true,
            dial_timeout_secs: 1,
            ..Default::default()
        };
        let tcp_err = match tokio::time::timeout(Duration::from_secs(3), dial_server(&tcp_opts))
            .await
            .expect("TCP+TLS dial_server must honor 1s dial_timeout_secs")
        {
            Ok(_) => panic!("silent TLS peer must time out on TCP+TLS dial_server"),
            Err(e) => e,
        };
        assert!(
            tcp_err.to_string().contains("timeout"),
            "expected dial timeout error for TCP+TLS, got: {tcp_err}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "TCP+TLS dial_server should give up promptly, took {:?}",
            started.elapsed()
        );

        // 2. Production `dial_server` over `TransportProtocol::Wss` with TLS.
        #[cfg(feature = "websocket")]
        {
            let wss_started = std::time::Instant::now();
            let wss_opts = DialOptions {
                server_addr: "127.0.0.1".into(),
                server_port: addr.port(),
                protocol: TransportProtocol::Wss,
                tls_enable: true,
                tls_skip_verify: true,
                dial_timeout_secs: 1,
                ..Default::default()
            };
            let wss_err = match tokio::time::timeout(Duration::from_secs(3), dial_server(&wss_opts))
                .await
                .expect("WSS dial_server must honor 1s dial_timeout_secs")
            {
                Ok(_) => panic!("silent TLS peer must time out on WSS dial_server"),
                Err(e) => e,
            };
            assert!(
                wss_err.to_string().contains("timeout"),
                "expected dial timeout error for WSS, got: {wss_err}"
            );
            assert!(
                wss_started.elapsed() < Duration::from_secs(3),
                "WSS dial_server should give up promptly, took {:?}",
                wss_started.elapsed()
            );
        }

        // Negative control: bare `connector.connect(...)` without `dial_server`'s
        // deadline genuinely stalls against the same silent peer.
        let connector = build_tls_connector_skip_verify(None, None, None, true, false).unwrap();
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let unbounded = connector.connect(
            server_name,
            tokio::net::TcpStream::connect(addr).await.unwrap(),
        );
        tokio::pin!(unbounded);
        let hung = tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(300)) => true,
            res = &mut unbounded => {
                panic!("bare connector.connect completed against a silent peer: {res:?}")
            }
        };
        assert!(
            hung,
            "bare TLS connect must hang on a silent peer (proves the bound is load-bearing)"
        );

        acceptor.abort();
    });
}

#[tokio::test]
async fn test_socks5_auth_required_without_credentials_returns_error() {
    // Regression test: a proxy that demands RFC 1929 user/pass auth
    // (method 0x02) while the proxy URL carries no userinfo must fail the
    // dial with an error — NOT panic on remote input (the pre-fix behavior).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        // No userinfo in the proxy URL, so the client offers the no-auth
        // greeting [0x05, 0x01, 0x00] — exactly 3 bytes (one method), not
        // 4. Reading 4 bytes here would deadlock: the client blocks on the
        // auth response after its 3-byte greeting.
        let mut greeting = [0u8; 3];
        sock.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting[0], 0x05, "SOCKS5 greeting version");
        assert_eq!(greeting[1], 0x01, "client must offer no-auth method");
        // Demand username/password (method 0x02) even though the client
        // never offered it — a broken/malicious proxy.
        sock.write_all(&[0x05, 0x02]).await.unwrap();
        // The client must bail out here without sending a CONNECT request;
        // dropping the socket closes the connection once it returns Err.
    });

    let err = connect_via_proxy(&format!("socks5://{addr}"), "127.0.0.1", 80, 5, 0)
        .await
        .expect_err("auth-demanding proxy with no credentials in URL must fail");
    assert!(
        err.to_string().contains("username/password"),
        "error should explain missing credentials, got: {err}"
    );

    srv.await.unwrap();
}

#[tokio::test]
async fn test_socks5_no_auth_connect_succeeds() {
    // Sanity check that the plain no-auth handshake path is not broken by
    // the auth-required fix: greeting → no-auth method selection →
    // CONNECT request → success response.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        // Greeting: VER + single no-auth method.
        let mut greeting = [0u8; 3];
        sock.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [0x05, 0x01, 0x00], "no-auth greeting");
        // Accept no-auth.
        sock.write_all(&[0x05, 0x00]).await.unwrap();
        // CONNECT request: VER CMD RSV ATYP DST.ADDR DST.PORT.
        // Plain socks5 resolves locally → target "127.0.0.1" is an IP → ATYP=1.
        let mut req = [0u8; 10];
        sock.read_exact(&mut req).await.unwrap();
        assert_eq!(req[0], 0x05, "VER");
        assert_eq!(req[1], 0x01, "CMD=CONNECT");
        assert_eq!(req[2], 0x00, "RSV");
        assert_eq!(req[3], 0x01, "ATYP=IPv4");
        assert_eq!(&req[4..8], &[127, 0, 0, 1], "DST.ADDR=127.0.0.1");
        assert_eq!(u16::from_be_bytes([req[8], req[9]]), 12345, "DST.PORT");
        // Success reply: VER REP RSV ATYP BND.ADDR BND.PORT.
        sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        // Dropping the socket closes the tunnel once the test drops the stream.
    });

    match connect_via_proxy(&format!("socks5://{addr}"), "127.0.0.1", 12345, 5, 0).await {
        Ok(_) => {}
        Err(e) => panic!("no-auth SOCKS5 handshake should succeed, got: {e}"),
    }

    srv.await.unwrap();
}

#[tokio::test]
async fn test_http_connect_requires_exact_200_status() {
    // Regression: `status_line.contains("200")` accepted a non-200
    // response whose reason phrase embeds "200" (or a 4-digit code like
    // "1200"). Go golib httpProxyAfterHook reads the FIRST status line
    // only — no 1xx hopping — and requires StatusCode == 200.
    async fn proxy_reply(status: &'static str) -> Result<(), String> {
        use tokio::io::AsyncBufReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut sock = tokio::io::BufReader::new(sock);
            let mut req = Vec::new();
            sock.read_until(b'\n', &mut req).await.unwrap();
            assert!(
                req.starts_with(b"CONNECT "),
                "expected a CONNECT request, got: {:?}",
                req
            );
            let resp = format!("{status}\r\n\r\n");
            sock.write_all(resp.as_bytes()).await.unwrap();
            // Dropping the socket after the response closes the tunnel.
        });
        let res = connect_via_proxy(&format!("http://{addr}"), "127.0.0.1", 80, 5, 0).await;
        srv.await.unwrap();
        res.map(|_| ()).map_err(|e| e.to_string())
    }

    assert!(
        proxy_reply("HTTP/1.1 407 Proxy Auth 200 OK").await.is_err(),
        "a 407 whose reason phrase embeds 200 must be rejected"
    );
    assert!(
        proxy_reply("HTTP/1.1 1200 OK").await.is_err(),
        "a 4-digit status code must be rejected"
    );
    proxy_reply("HTTP/1.1 200 OK")
        .await
        .expect("a genuine 200 must be accepted");
}

/// Audit round 7 (S1 family): a bare-LF CONNECT 200 head (`\n`-only
/// blank line) is legal under Go textproto.ReadLine — the blank is a
/// line of "\n" with nothing to strip, exactly like "\r\n" — and Go's
/// http.ReadResponse accepts it. The header loop must break there and
/// hand the read-ahead tunnel bytes back through BufferedRead; the old
/// "\r\n"-only blank check consumed the tunnel's first message as
/// "headers" and dropped it at EOF. RED on the old check.
#[tokio::test]
async fn test_http_connect_accepts_lf_only_response_head() {
    use tokio::io::AsyncBufReadExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let mut sock = tokio::io::BufReader::new(sock);
        let mut req = Vec::new();
        sock.read_until(b'\n', &mut req).await.unwrap();
        assert!(
            req.starts_with(b"CONNECT "),
            "expected CONNECT, got: {req:?}"
        );
        // LF-only 200 head + the tunnel's first message in ONE write —
        // the read-ahead capture must replay it after the head parse.
        sock.write_all(b"HTTP/1.1 200 OK\n\nTUNNEL-FIRST-BYTES\r\n")
            .await
            .unwrap();
        // Dropping the socket closes the tunnel (FIN) once the test reads.
    });

    let mut stream = connect_via_proxy(&format!("http://{addr}"), "127.0.0.1", 80, 5, 0)
        .await
        .expect("LF-only 200 head must be accepted");
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut buf))
        .await
        .expect("timed out waiting for tunnel bytes")
        .expect("read tunnel bytes");
    assert_eq!(
        &buf[..n],
        b"TUNNEL-FIRST-BYTES\r\n",
        "the tunnel's first message must survive the LF-head read, got: {}",
        String::from_utf8_lossy(&buf[..n])
    );
    srv.await.unwrap();
}

/// Go parity matrix for [`parse_connect_status_line`] — the exact
/// status-line semantics of golib `httpProxyAfterHook` →
/// `http.ReadResponse` (net/http/response.go:168-184): textproto.ReadLine
/// terminator strip, first-space Cut, TrimLeft on the status, 3-char
/// numeric status code (length checked before Atoi), and
/// ParseHTTPVersion on the proto.
#[test]
fn test_parse_connect_status_line_go_parity_matrix() {
    let accept: &[&str] = &[
        "HTTP/1.1 200 OK\r\n",  // standard
        "HTTP/1.1 200\r\n",     // no reason phrase — ReadLine strips the CRLF
        "HTTP/1.1  200 OK\r\n", // double space — TrimLeft(status, " ")
        "HTTP/9.9 200 OK\r\n", // ParseHTTPVersion lenient 8-char shape (round-18 M1) — every exactly-8-char `HTTP/X.Y` single-digit token parses
    ];
    let reject: &[&str] = &[
        "HTTP/1.1 201 OK\r\n",  // StatusCode != 200 (golib hook check)
        "HTTP/1.1 0200 OK\r\n", // len(statusCode) != 3 → "malformed HTTP status code" (response.go:180) — the length check runs BEFORE Atoi, so 4-char "0200" is rejected even though Atoi would parse it to 200
        "HTTP/1.1 2000 OK\r\n", // len(statusCode) != 3 → malformed
        "FOO 200 OK\r\n",       // ParseHTTPVersion("FOO") fails
        "HTTP/1.1\t200 OK\r\n", // tab in Proto → ParseHTTPVersion fails (Cut splits on ' ' only)
        "HTTP/1.1 20O OK\r\n",  // Atoi("20O") fails
    ];
    for line in accept {
        assert!(
            parse_connect_status_line(line),
            "a genuine 200 status line must be accepted: {line:?}"
        );
    }
    for line in reject {
        assert!(
            !parse_connect_status_line(line),
            "a non-200/malformed status line must be rejected: {line:?}"
        );
    }
}

#[tokio::test]
async fn test_resolve_host_with_dns_aaaa_fallback() {
    // A mock DNS server that answers A queries with NXDOMAIN-style empty
    // answers and AAAA queries with an IPv6 address. resolve_host_with_dns
    // must fall back from A to AAAA.
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_addr = socket.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        // Answer every datagram the resolver sends (one A + one AAAA).
        let mut buf = [0u8; 512];
        for _ in 0..2 {
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            let req = &buf[..n];
            let txid = [req[0], req[1]];
            // QTYPE is the 2 bytes right before the QCLASS at the end.
            let qtype = u16::from_be_bytes([req[n - 4], req[n - 3]]);
            let mut resp = Vec::new();
            resp.extend_from_slice(&txid);
            resp.extend_from_slice(&[0x81, 0x80]); // flags: response, RD, RA
            resp.extend_from_slice(&[0x00, 0x01]); // QDCOUNT
            let has_answer = qtype == DNS_QTYPE_AAAA;
            resp.extend_from_slice(&[0x00, if has_answer { 1 } else { 0 }]); // ANCOUNT
            resp.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
            resp.extend_from_slice(&[0x00, 0x00]); // ARCOUNT
                                                   // Echo the question section verbatim.
            resp.extend_from_slice(&req[12..n - 4]);
            resp.extend_from_slice(&qtype.to_be_bytes());
            resp.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN
            if has_answer {
                resp.extend_from_slice(&[0xC0, 0x0C]); // pointer to QNAME
                resp.extend_from_slice(&qtype.to_be_bytes());
                resp.extend_from_slice(&[0x00, 0x01]); // CLASS = IN
                resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x3C]); // TTL = 60
                resp.extend_from_slice(&[0x00, 0x10]); // RDLENGTH = 16
                resp.extend_from_slice(&[
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                ]);
            }
            socket.send_to(&resp, peer).await.unwrap();
        }
    });

    let ip = resolve_host_with_dns("example.com", &dns_addr.to_string())
        .await
        .unwrap();
    assert_eq!(ip, "2001:db8::1");

    srv.await.unwrap();
}

#[tokio::test]
async fn test_resolve_host_with_dns_ipv4_preferred() {
    // When both A and AAAA succeed, the A result wins.
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_addr = socket.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        for _ in 0..2 {
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            let req = &buf[..n];
            let txid = [req[0], req[1]];
            let qtype = u16::from_be_bytes([req[n - 4], req[n - 3]]);
            let mut resp = Vec::new();
            resp.extend_from_slice(&txid);
            resp.extend_from_slice(&[0x81, 0x80]);
            resp.extend_from_slice(&[0x00, 0x01]); // QDCOUNT
            resp.extend_from_slice(&[0x00, 0x01]); // ANCOUNT
            resp.extend_from_slice(&[0x00, 0x00]);
            resp.extend_from_slice(&[0x00, 0x00]);
            resp.extend_from_slice(&req[12..n - 4]);
            resp.extend_from_slice(&qtype.to_be_bytes());
            resp.extend_from_slice(&[0x00, 0x01]);
            resp.extend_from_slice(&[0xC0, 0x0C]);
            resp.extend_from_slice(&qtype.to_be_bytes());
            resp.extend_from_slice(&[0x00, 0x01]);
            resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x3C]);
            match qtype {
                DNS_QTYPE_A => {
                    resp.extend_from_slice(&[0x00, 0x04]); // RDLENGTH = 4
                    resp.extend_from_slice(&[1, 2, 3, 4]);
                }
                _ => {
                    resp.extend_from_slice(&[0x00, 0x10]); // RDLENGTH = 16
                    resp.extend_from_slice(&[
                        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                    ]);
                }
            }
            socket.send_to(&resp, peer).await.unwrap();
        }
    });

    let ip = resolve_host_with_dns("example.com", &dns_addr.to_string())
        .await
        .unwrap();
    assert_eq!(ip, "1.2.3.4");

    srv.await.unwrap();
}

#[test]
fn test_parse_dns_response_a_record() {
    // A query answered with a single A record.
    let resp = dns_response_bytes(0x1234, &[(DNS_QTYPE_A, &[1, 2, 3, 4])]);
    let ips = parse_dns_response(&resp, 0x1234, DNS_QTYPE_A).unwrap();
    assert_eq!(ips, vec![std::net::IpAddr::from([1, 2, 3, 4])]);
}

#[test]
fn test_parse_dns_response_aaaa_record() {
    let v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let resp = dns_response_bytes(0x1234, &[(DNS_QTYPE_AAAA, &v6)]);
    let ips = parse_dns_response(&resp, 0x1234, DNS_QTYPE_AAAA).unwrap();
    assert_eq!(
        ips,
        vec![std::net::IpAddr::from([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
        ])]
    );
}

#[test]
fn test_parse_dns_response_mixed_answers() {
    // A response carrying both an A and an AAAA record: each qtype query
    // only sees its own records.
    let resp = dns_response_bytes(
        0x1234,
        &[
            (DNS_QTYPE_A, &[10, 0, 0, 1]),
            (
                DNS_QTYPE_AAAA,
                &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            ),
        ],
    );
    let a_ips = parse_dns_response(&resp, 0x1234, DNS_QTYPE_A).unwrap();
    assert_eq!(a_ips, vec![std::net::IpAddr::from([10, 0, 0, 1])]);
    let aaaa_ips = parse_dns_response(&resp, 0x1234, DNS_QTYPE_AAAA).unwrap();
    assert_eq!(aaaa_ips.len(), 1);
    assert!(aaaa_ips[0].is_ipv6());
}

#[test]
fn test_parse_dns_response_no_records() {
    // ANCOUNT = 0.
    let resp = dns_response_bytes(0x1234, &[]);
    let err = parse_dns_response(&resp, 0x1234, DNS_QTYPE_A).unwrap_err();
    assert!(err.contains("no records found"), "got: {err}");
}

#[test]
fn test_parse_dns_response_wrong_type() {
    // A query but the answer is AAAA-only -> "no A record found".
    let resp = dns_response_bytes(
        0x1234,
        &[(
            DNS_QTYPE_AAAA,
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        )],
    );
    let err = parse_dns_response(&resp, 0x1234, DNS_QTYPE_A).unwrap_err();
    assert!(err.contains("no A record found"), "got: {err}");
    // And the reverse for AAAA.
    let resp = dns_response_bytes(0x1234, &[(DNS_QTYPE_A, &[1, 2, 3, 4])]);
    let err = parse_dns_response(&resp, 0x1234, DNS_QTYPE_AAAA).unwrap_err();
    assert!(err.contains("no AAAA record found"), "got: {err}");
}

#[test]
fn test_parse_dns_response_txid_mismatch() {
    let resp = dns_response_bytes(0x1234, &[(DNS_QTYPE_A, &[1, 2, 3, 4])]);
    let err = parse_dns_response(&resp, 0x5678, DNS_QTYPE_A).unwrap_err();
    assert!(err.contains("txid mismatch"), "got: {err}");
}

/// Build a well-formed DNS response header + question ("example.com") +
/// the given answers, using the supplied transaction ID.
fn dns_response_bytes(txid: u16, answers: &[(u16, &[u8])]) -> Vec<u8> {
    let mut resp = Vec::new();
    resp.extend_from_slice(&txid.to_be_bytes());
    resp.extend_from_slice(&[0x81, 0x80]); // flags: response, RD, RA
    resp.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    resp.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ANCOUNT
    resp.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
    resp.extend_from_slice(&[0x00, 0x00]); // ARCOUNT
                                           // Question: "example.com", QTYPE=A, QCLASS=IN
    resp.extend_from_slice(&[0x07]);
    resp.extend_from_slice(b"example");
    resp.extend_from_slice(&[0x03]);
    resp.extend_from_slice(b"com");
    resp.push(0x00);
    resp.extend_from_slice(&DNS_QTYPE_A.to_be_bytes());
    resp.extend_from_slice(&[0x00, 0x01]);
    // Answers
    for (qtype, rdata) in answers {
        resp.extend_from_slice(&[0xC0, 0x0C]); // pointer to QNAME
        resp.extend_from_slice(&qtype.to_be_bytes());
        resp.extend_from_slice(&[0x00, 0x01]); // CLASS = IN
        resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x3C]); // TTL = 60
        resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        resp.extend_from_slice(rdata);
    }
    resp
}

/// accept_websocket_from_peeked must end the upgrade head at the first
/// blank line under Go textproto.ReadLine semantics (line ends at the
/// next '\n', ONE trailing '\r' stripped) — the old strict "\r\n\r\n"
/// window scan read a legal LF-only head to EOF ("connection closed
/// during headers"), where Go gorilla upgrades fine. LF-only case is RED
/// on the old scan; the CRLF control case pins the byte-identical
/// terminator on the common path (head_end end == old pos + 4). S1.
#[cfg(feature = "websocket")]
#[tokio::test]
async fn accept_websocket_from_peeked_accepts_lf_only_head() {
    let key = "dGhlIHNhbXBsZSBub25jZQ=="; // RFC 6455 §1.3 sample key
    let mut hasher = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    hasher.update(key.as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept = base64_encode(hasher.finish().as_ref());
    assert_eq!(
        accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
        "RFC 6455 §1.3 Sec-WebSocket-Accept KAT"
    );
    let expected_resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );

    // The head travels as `peeked` (pre-read bytes), so nothing is
    // written to the socket; closing the client write half makes the
    // OLD strict-CRLF scan fail fast on EOF instead of blocking.
    async fn run_case(head: Vec<u8>, expected_resp: &[u8]) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (server, _) = listener.accept().await.unwrap();
            accept_websocket_from_peeked(head, IoStream::Tcp(server))
                .await
                .expect("upgrade head must terminate and upgrade");
        });
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client.shutdown().await.unwrap(); // write half only; read stays open
        let mut resp = vec![0u8; expected_resp.len()];
        // Timeout so a pre-fix regression (server errors out, no 101 is
        // ever written) fails fast instead of hanging the test.
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut resp))
            .await
            .expect("timed out waiting for the 101 response")
            .unwrap();
        assert_eq!(&resp, expected_resp, "101 response must be byte-exact");
        srv.await.unwrap();
    }

    // LF-only head — legal per textproto.ReadLine, rejected pre-fix.
    run_case(
        b"GET /~!frp HTTP/1.1\nHost: 127.0.0.1\nUpgrade: websocket\n\
          Connection: Upgrade\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\n\
          Sec-WebSocket-Version: 13\n\n"
            .to_vec(),
        expected_resp.as_bytes(),
    )
    .await;

    // Control: CRLF head — the common path, byte-identical terminator.
    run_case(
        b"GET /~!frp HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n\
          Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
          Sec-WebSocket-Version: 13\r\n\r\n"
            .to_vec(),
        expected_resp.as_bytes(),
    )
    .await;
}

#[test]
fn test_parse_dns_response_malformed_never_panics() {
    // A crafted response whose answer NAME label length overruns the
    // buffer must produce an error, never a panic (regression guard for
    // the post-skip bounds re-check).
    // Header (12B): txid 0x1234, flags 0x0100, QDCOUNT=1, ANCOUNT=1.
    let mut resp = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0];
    // Question: "example.com" + QTYPE/QCLASS.
    resp.extend_from_slice(&[7]); // label len 7
    resp.extend_from_slice(b"example");
    resp.extend_from_slice(&[3]);
    resp.extend_from_slice(b"com");
    resp.push(0); // root
    resp.extend_from_slice(&[0, 1, 0, 1]); // QTYPE=A QCLASS=IN

    // Answer: NAME claims a 63-byte label but the buffer ends before the
    // claimed label body — the loop-top check passes but skip_dns_name
    // overruns; the post-skip re-check must return Err, not panic.
    resp.extend_from_slice(&[63]);
    resp.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0, 0, 4]); // 10B fake answer hdr
    let err = parse_dns_response(&resp, 0x1234, DNS_QTYPE_A).unwrap_err();
    assert!(
        err.contains("truncated") || err.contains("too short"),
        "got: {err}"
    );
    // Also: answer NAME is a compression pointer to beyond EOF.
    let mut resp2 = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0];
    resp2.extend_from_slice(&[0]); // empty QNAME
    resp2.extend_from_slice(&[0, 1, 0, 1]); // QTYPE/QCLASS
    resp2.extend_from_slice(&[0xC0, 0xFF]); // pointer to 255 (past EOF)
    resp2.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4]); // hdr
    let ok = parse_dns_response(&resp2, 0x1234, DNS_QTYPE_A);
    // Compression pointers are skipped without following, so the answer
    // below is still parsed; the pointer target is never dereferenced.
    assert!(ok.is_ok(), "pointer is not followed; got: {ok:?}");
}
// `connect_ws_raw` is `#[cfg(feature = "websocket")]` (frp-core/src/transport/mod.rs:2633).
#[cfg(feature = "websocket")]
#[tokio::test]
async fn test_connect_ws_raw_rejects_accept_mismatch() {
    // A server that answers the upgrade with a WRONG Sec-WebSocket-Accept
    // must fail the connect — the peer did not complete the WebSocket
    // handshake, and sending the frp control stream to it would leak the
    // stream to an arbitrary HTTP endpoint. (Positive path: real WS
    // dials are covered end-to-end by the compat suite; this pins the
    // rejection branch.)
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        use tokio::io::AsyncBufReadExt;
        let mut reader = tokio::io::BufReader::new(sock);
        // Consume the request line + headers.
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await.unwrap();
            assert!(n > 0, "request ended early");
            if line == "\r\n" || line.is_empty() {
                break;
            }
        }
        let mut sock = reader.into_inner();
        // Wrong accept value (valid base64, not the SHA1-derived one).
        let resp = "HTTP/1.1 101 Switching Protocols\r\n\
                        Upgrade: websocket\r\n\
                        Connection: Upgrade\r\n\
                        Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\
                        \r\n";
        use tokio::io::AsyncWriteExt;
        sock.write_all(resp.as_bytes()).await.unwrap();
        // Keep the socket open briefly so the client can read the
        // response before we drop it.
        tokio::time::sleep(Duration::from_millis(200)).await;
    });

    let err = connect_ws_raw(
        TcpStream::connect(addr).await.unwrap(),
        "127.0.0.1",
        addr.port(),
        "/",
        "http",
    )
    .await
    .expect_err("WS upgrade with wrong Sec-WebSocket-Accept must fail");
    assert!(
        err.to_string().contains("Sec-WebSocket-Accept mismatch"),
        "expected mismatch error, got: {err}"
    );
    srv.await.unwrap();
}

// See the gate note on `test_connect_ws_raw_rejects_accept_mismatch`.
#[cfg(feature = "websocket")]
#[tokio::test]
async fn test_connect_ws_raw_rejects_missing_accept_header() {
    // A server answering 101 WITHOUT the Sec-WebSocket-Accept header must
    // also fail the connect (missing -> not a completed handshake).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        use tokio::io::AsyncBufReadExt;
        let mut reader = tokio::io::BufReader::new(sock);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await.unwrap();
            assert!(n > 0, "request ended early");
            if line == "\r\n" || line.is_empty() {
                break;
            }
        }
        let mut sock = reader.into_inner();
        // 101 without any Sec-WebSocket-Accept header.
        let resp = "HTTP/1.1 101 Switching Protocols\r\n\
                        Upgrade: websocket\r\n\
                        Connection: Upgrade\r\n\
                        \r\n";
        use tokio::io::AsyncWriteExt;
        sock.write_all(resp.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    });

    let err = connect_ws_raw(
        TcpStream::connect(addr).await.unwrap(),
        "127.0.0.1",
        addr.port(),
        "/",
        "http",
    )
    .await
    .expect_err("WS upgrade missing Sec-WebSocket-Accept must fail");
    assert!(
        err.to_string().contains("missing Sec-WebSocket-Accept"),
        "expected missing-header error, got: {err}"
    );
    srv.await.unwrap();
}

#[cfg(feature = "tls")]
#[test]
fn dial_server_tls_handshake_respects_dial_timeout_budget_and_zero_disables() {
    let _build_serial = crate::transport::tls::CONNECTOR_BUILD_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        // 1) `dial_timeout_secs = 1` bounds the TLS handshake after the `0x17`
        //    head byte (must NOT wait 30s on TLS_HANDSHAKE_TIMEOUT).
        let silent_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_port = silent_listener.local_addr().unwrap().port();
        let silent_srv = tokio::spawn(async move {
            let (mut sock, _) = silent_listener.accept().await.unwrap();
            let mut head = [0u8; 1];
            sock.read_exact(&mut head).await.unwrap();
            assert_eq!(head[0], FRP_TLS_HEAD_BYTE);
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            std::future::pending::<()>().await
        });

        let started = std::time::Instant::now();
        let opts_1s = DialOptions {
            server_addr: "127.0.0.1".into(),
            server_port: silent_port,
            tls_enable: true,
            tls_skip_verify: true,
            dial_timeout_secs: 1,
            ..Default::default()
        };
        let res = tokio::time::timeout(Duration::from_millis(2500), dial_server(&opts_1s))
            .await
            .expect(
                "dial_server TLS handshake must honor 1s dial_timeout_secs (< 2.5s), not wait 30s",
            );
        assert!(res.is_err(), "silent TLS peer must fail dial_server");
        assert!(
            started.elapsed() < Duration::from_millis(2500),
            "elapsed {:?} exceeded 2.5s bound",
            started.elapsed()
        );
        silent_srv.abort();

        // 2) `dial_timeout_secs = 0` disables the dial/TLS deadline (neither
        //    failing at 0ms in connect_direct_any nor clamping to 1s), and
        // 3) `dial_timeout_secs = u64::MAX` uses checked_add without Instant overflow.
        let tls_cfg = std::sync::Arc::new(generate_self_signed_tls_config().unwrap());
        let acceptor = tokio_rustls::TlsAcceptor::from(tls_cfg);
        let delayed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let delayed_port = delayed_listener.local_addr().unwrap().port();
        let delayed_srv = tokio::spawn(async move {
            for delay_ms in [1200u64, 10u64] {
                let (mut sock, _) = delayed_listener.accept().await.unwrap();
                let mut head = [0u8; 1];
                sock.read_exact(&mut head).await.unwrap();
                assert_eq!(head[0], FRP_TLS_HEAD_BYTE);
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                let _tls = acceptor.accept(sock).await.expect("server TLS accept");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });

        let opts_zero = DialOptions {
            server_addr: "127.0.0.1".into(),
            server_port: delayed_port,
            tls_enable: true,
            tls_skip_verify: true,
            dial_timeout_secs: 0,
            ..Default::default()
        };
        let _io_zero = tokio::time::timeout(Duration::from_secs(5), dial_server(&opts_zero))
            .await
            .expect("zero dial_timeout_secs test hung")
            .expect("dial_timeout_secs = 0 must disable dial/TLS timeout and survive 1.2s delay");

        let opts_max = DialOptions {
            server_addr: "127.0.0.1".into(),
            server_port: delayed_port,
            tls_enable: true,
            tls_skip_verify: true,
            dial_timeout_secs: u64::MAX,
            ..Default::default()
        };
        let _io_max = tokio::time::timeout(Duration::from_secs(5), dial_server(&opts_max))
            .await
            .expect("u64::MAX dial_timeout_secs test hung")
            .expect("dial_timeout_secs = u64::MAX must not overflow Instant");

        delayed_srv.await.unwrap();
    });
}

#[cfg(feature = "websocket")]
#[tokio::test]
async fn dial_server_ws_upgrade_respects_dial_timeout_budget() {
    // 1) `dial_timeout_secs = 1` bounds the WebSocket HTTP 101 upgrade response
    //    (must NOT wait 10s on hardcoded connect_ws_raw timeout).
    let silent_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_port = silent_listener.local_addr().unwrap().port();
    let silent_srv = tokio::spawn(async move {
        let (mut sock, _) = silent_listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let _ = sock.read(&mut buf).await;
        std::future::pending::<()>().await
    });

    let started = std::time::Instant::now();
    let opts_1s = DialOptions {
        server_addr: "127.0.0.1".into(),
        server_port: silent_port,
        protocol: TransportProtocol::WebSocket,
        dial_timeout_secs: 1,
        ..Default::default()
    };
    let res = tokio::time::timeout(Duration::from_millis(2500), dial_server(&opts_1s))
        .await
        .expect("dial_server WS upgrade must honor 1s dial_timeout_secs (< 2.5s), not wait 10s");
    assert!(res.is_err(), "stalled WS peer must fail dial_server");
    assert!(
        started.elapsed() < Duration::from_millis(2500),
        "elapsed {:?} exceeded 2.5s bound",
        started.elapsed()
    );
    silent_srv.abort();

    // 2) `dial_timeout_secs = 0` disables the WS upgrade deadline too.
    let delayed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let delayed_port = delayed_listener.local_addr().unwrap().port();
    let delayed_srv = tokio::spawn(async move {
        let (sock, _) = delayed_listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let _ws = accept_websocket(IoStream::Tcp(sock))
            .await
            .expect("accept WS after 1.2s delay");
        tokio::time::sleep(Duration::from_millis(50)).await;
    });
    let opts_zero = DialOptions {
        server_addr: "127.0.0.1".into(),
        server_port: delayed_port,
        protocol: TransportProtocol::WebSocket,
        dial_timeout_secs: 0,
        ..Default::default()
    };
    let _io_zero = tokio::time::timeout(Duration::from_secs(5), dial_server(&opts_zero))
        .await
        .expect("zero WS dial_timeout_secs hung")
        .expect("dial_timeout_secs = 0 must disable WS dial timeout and survive 1.2s delay");
    delayed_srv.await.unwrap();
}

#[cfg(feature = "quic")]
#[tokio::test]
async fn dial_server_quic_shares_single_deadline_across_dns_and_handshake() {
    // Unresponsive UDP peer so QUIC handshake waits until the dial deadline.
    let silent_quic_peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let quic_port = silent_quic_peer.local_addr().unwrap().port();

    // Mock DNS server delays 1.3s before answering 127.0.0.1. Under a unified
    // 2s `dial_timeout_secs` budget, DNS (1.3s) + QUIC handshake (remaining
    // ~0.7s) must time out around ~2.0s total — NOT restart a fresh 2s QUIC
    // dial budget after DNS (~3.3s total).
    let dns_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_addr = dns_sock.local_addr().unwrap();
    let dns_srv = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let mut requests = Vec::new();
        for _ in 0..2 {
            if let Ok(Ok((n, peer))) =
                tokio::time::timeout(Duration::from_millis(500), dns_sock.recv_from(&mut buf)).await
            {
                requests.push((buf[..n].to_vec(), peer));
            }
        }
        tokio::time::sleep(Duration::from_millis(1300)).await;
        for (req, peer) in requests {
            let n = req.len();
            let txid = [req[0], req[1]];
            let qtype = u16::from_be_bytes([req[n - 4], req[n - 3]]);
            let mut resp = Vec::new();
            resp.extend_from_slice(&txid);
            resp.extend_from_slice(&[0x81, 0x80]);
            resp.extend_from_slice(&[0x00, 0x01]);
            if qtype == DNS_QTYPE_A {
                resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
                resp.extend_from_slice(&req[12..n - 4]);
                resp.extend_from_slice(&qtype.to_be_bytes());
                resp.extend_from_slice(&[0x00, 0x01]);
                resp.extend_from_slice(&[0xC0, 0x0C]);
                resp.extend_from_slice(&qtype.to_be_bytes());
                resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04]);
                resp.extend_from_slice(&[127, 0, 0, 1]);
            } else {
                resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
                resp.extend_from_slice(&req[12..n - 4]);
                resp.extend_from_slice(&qtype.to_be_bytes());
                resp.extend_from_slice(&[0x00, 0x01]);
            }
            let _ = dns_sock.send_to(&resp, peer).await;
        }
    });

    let opts = DialOptions {
        server_addr: "quic-deadline.example.invalid".into(),
        server_port: quic_port,
        protocol: TransportProtocol::Quic,
        dns_server: Some(dns_addr.to_string()),
        tls_skip_verify: true,
        dial_timeout_secs: 2,
        ..Default::default()
    };

    let started = std::time::Instant::now();
    let res = tokio::time::timeout(Duration::from_millis(2900), dial_server(&opts))
        .await
        .expect(
            "QUIC dial_server must share single 2s deadline across 1.3s DNS + QUIC handshake (< 2.9s), not reset to 1.3s + 2s = 3.3s",
        );
    assert!(res.is_err(), "unresponsive QUIC peer must fail dial_server");
    assert!(
        started.elapsed() < Duration::from_millis(2900),
        "elapsed {:?} exceeded shared 2s deadline bound",
        started.elapsed()
    );

    let _ = dns_srv.await;
    drop(silent_quic_peer);
}
