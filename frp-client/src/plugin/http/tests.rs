use super::*;

/// The scheme-500 render for scheme-less Serve-classified targets
/// (origin-form, "GET *", plain-face CONNECT, PRI * with a passing
/// conn-gate set): Go's RoundTrip error http.Error 500, body
/// `unsupported protocol scheme ""\n` (probe row: CL 31) in the
/// frp-rs render shape (Connection: close, no Date).
const SCHEME_500_EMPTY_RENDER: &str = "HTTP/1.1 500 Internal Server Error\r\n\
    Content-Type: text/plain; charset=utf-8\r\n\
    X-Content-Type-Options: nosniff\r\n\
    Content-Length: 31\r\n\
    Connection: close\r\n\r\n\
    unsupported protocol scheme \"\"\n";

/// The version-gate matrix moved to plugin/mod.rs with the shared
/// `parse_request_line` helper (test_go_parse_http_version_ok_matrix
/// lives next to it there).

#[test]
fn test_parse_http_url() {
    let (host, port, path) = parse_http_url("http://example.com:8080/foo/bar").unwrap();
    assert_eq!(host, "example.com");
    assert_eq!(port, 8080);
    assert_eq!(path, "/foo/bar");

    let (host, port, path) = parse_http_url("http://example.com/").unwrap();
    assert_eq!(host, "example.com");
    assert_eq!(port, 80);
    assert_eq!(path, "/");
}

/// B1: the outbound forward head speaks HTTP/1.1 — Go's
/// http.DefaultTransport (http_proxy.go HTTPHandler) never writes
/// HTTP/1.0 requests. Chunked bodies are the canary: chunked
/// Transfer-Encoding is HTTP/1.1-only, so under the old HTTP/1.0
/// request line an origin saw neither TE nor CL and silently dropped
/// the upload body. Pins the exact head bytes.
#[test]
fn build_forward_head_chunked_post_is_http11() {
    let lines = [
        "Host: 127.0.0.1:8080",
        "Content-Type: application/octet-stream",
    ];
    let head = build_forward_head(
        "POST",
        "/up",
        &lines,
        Some(crate::plugin::BodyFraming::Chunked),
        None,
    );
    let head = String::from_utf8(head).unwrap();
    assert!(
        head.starts_with("POST /up HTTP/1.1\r\n"),
        "outbound request line must be HTTP/1.1: {head:?}"
    );
    assert!(!head.contains("HTTP/1.0"), "HTTP/1.0 leaks: {head:?}");
    assert!(
        head.contains("Host: 127.0.0.1:8080\r\n"),
        "host line kept: {head:?}"
    );
    assert!(
        head.contains("Content-Type: application/octet-stream\r\n"),
        "header lines kept: {head:?}"
    );
    assert!(
        head.contains("Transfer-Encoding: chunked\r\n"),
        "chunked framing re-added after the hop-by-hop strip: {head:?}"
    );
    assert!(
        head.ends_with("Connection: close\r\n\r\n"),
        "head ends with the close terminator: {head:?}"
    );

    // Content-Length framing: exactly one canonical CL line, no
    // Transfer-Encoding, still HTTP/1.1.
    let cl_head = build_forward_head("POST", "/up", &lines, None, Some(5));
    let cl_head = String::from_utf8(cl_head).unwrap();
    assert!(cl_head.starts_with("POST /up HTTP/1.1\r\n"), "{cl_head:?}");
    assert!(cl_head.contains("Content-Length: 5\r\n"), "{cl_head:?}");
    assert!(!cl_head.contains("Transfer-Encoding:"), "{cl_head:?}");
    assert!(
        cl_head.ends_with("Connection: close\r\n\r\n"),
        "{cl_head:?}"
    );
}

fn auth(user: &str, pass: &str) -> HttpProxyAuth {
    HttpProxyAuth {
        user: Some(user.into()),
        password: Some(pass.into()),
    }
}

fn b64(s: &str) -> String {
    frp_core::base64::encode(s.as_bytes())
}

fn basic(u: &str, p: &str) -> String {
    format!("Basic {}", b64(&format!("{u}:{p}")))
}

/// Go http_proxy.go `Auth()` verdict matrix (source + probe-verified):
/// shape failures reject INSTANTLY; only a decoded pair failing the
/// compare delays 200 ms; the scheme token is never inspected (SplitN
/// decodes `s[1]` unconditionally — "Bearer <b64>" with valid creds is
/// ACCEPTED by Go frp).
#[test]
fn test_classify_proxy_auth_go_verdict_matrix() {
    let a = auth("u1", "p1");
    // Valid creds — accepted with the canonical Basic scheme.
    assert!(matches!(
        a.classify_proxy_auth(&basic("u1", "p1")),
        AuthVerdict::Accept
    ));
    // Go ignores the scheme token entirely: a Bearer-spelled header with
    // valid creds passes (http_proxy.go Auth() never checks s[0]).
    assert!(matches!(
        a.classify_proxy_auth(&format!("Bearer {}", b64("u1:p1"))),
        AuthVerdict::Accept
    ));
    // Wrong creds — the only DELAYED verdict (Go's 200ms sleep sits in
    // Auth() after the shape gates, at the compare).
    assert!(matches!(
        a.classify_proxy_auth(&basic("u1", "zz")),
        AuthVerdict::RejectDelayed
    ));
    // Shape failures — instant (Go returns before the sleep line).
    assert!(matches!(
        a.classify_proxy_auth(""),
        AuthVerdict::RejectInstant
    )); // no header
    assert!(matches!(
        a.classify_proxy_auth("Basic"),
        AuthVerdict::RejectInstant
    )); // no space -> SplitN len 1
    assert!(matches!(
        a.classify_proxy_auth(&format!("Basic {}", b64("no-colon"))),
        AuthVerdict::RejectInstant // decoded pair has no colon
    ));
    assert!(matches!(
        a.classify_proxy_auth("Basic notbase64!!!"),
        AuthVerdict::RejectInstant // undecodable payload
    ));
    assert!(matches!(
        a.classify_proxy_auth("Basic  dTE6cDE="),
        AuthVerdict::RejectInstant // double space -> payload has a leading space, decode fails
    ));
    // Unconfigured accepts everything; partial config is a load-time
    // error -> reject.
    assert!(matches!(
        HttpProxyAuth {
            user: None,
            password: None
        }
        .classify_proxy_auth(""),
        AuthVerdict::Accept
    ));
    assert!(matches!(
        HttpProxyAuth {
            user: Some("u".into()),
            password: None
        }
        .classify_proxy_auth(""),
        AuthVerdict::RejectInstant
    ));
}

/// static_file middleware parity: the `Basic ` prefix gate is
/// case-insensitive (Go net/http parseBasicAuth, Issue 22736:
/// ascii.EqualFold on the prefix) — lowercase "basic " must pass the
/// shape check and reach the credential compare.
#[test]
fn test_check_static_file_basic_prefix_case_insensitive() {
    let a = auth("admin", "s3cret");
    let lower = format!("basic {}", b64("admin:s3cret"));
    assert!(
        a.check(&lower),
        "Go EqualFold prefix: lowercase basic accepted"
    );
    assert!(
        a.check(&basic("admin", "s3cret")),
        "canonical form accepted"
    );
    assert!(!a.check(&basic("admin", "wrong")), "wrong creds rejected");
    // No prefix at all -> reject (std BasicAuth requires the scheme).
    assert!(
        !a.check(&b64("admin:s3cret")),
        "scheme-less header rejected"
    );
}

/// B6: audit round-8 F8 pin through the REAL http_proxy listener — the
/// head-read loop here in http.rs (the other copy of that loop lives in
/// plugin/mod.rs and has its own copy of this pin; the two are siblings,
/// not twins: this one reads 4 KiB chunks clamped to `HEAD_READ_LIMIT`,
/// mod.rs reads 512 B chunks under a 64 KiB cap). A slowloris peer that
/// drips ONE byte per 59 s never trips a per-read re-armed deadline
/// (every byte resets the clock) but MUST be released by the single
/// absolute PLUGIN_HEADER_READ_TIMEOUT window over the whole head read
/// (Go frp sets `http.Server.ReadHeaderTimeout` to 60 s; Go's own field
/// default is 0, so the 60 s is Go frp's setting): the handler errors out
/// and drops the conn, and the client observes the close.
///
/// The wait is driven in bounded virtual-time slices by
/// [`crate::plugin::test_support::assert_peer_closed_within`], which also
/// accepts a peer-close error and refuses a close observed before the
/// shared window. The old single `timeout(300 s, read)` accepted only a
/// clean EOF, but when the handler's window fired just after a trickled
/// byte the drop left that byte unread and the peer's read returned
/// `ECONNRESET` instead — that was this pin's dominant pre-fix failure
/// form (10 of 60 measured runs), and a rarer run saw no close at all
/// within the 300 s bound. RED (per-read re-arm): nothing ever drops the
/// conn, so the wait walks to the 300 s bound and panics.
#[tokio::test(start_paused = true)]
async fn http_proxy_head_read_absolute_window_releases_trickler() {
    use tokio::io::AsyncWriteExt;
    let cfg = PluginConfig::default();
    let handle = match start_http_proxy(&cfg).await {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Skipping test: plugin start failed (sandboxed?): {e}");
            return;
        }
    };
    let client = match TcpStream::connect(handle.local_addr).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping test: cannot connect (sandboxed?): {e}");
            return;
        }
    };
    let (mut reader, mut trickle_io) = tokio::io::split(client);
    // One byte per 59 s forever — the head never completes (no blank
    // line, no EOF), and each byte would re-arm a per-read deadline.
    let trickle = tokio::spawn(async move {
        loop {
            if trickle_io.write_all(b"x").await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_secs(59)).await;
        }
    });
    crate::plugin::test_support::assert_peer_closed_within(
        &mut reader,
        crate::plugin::PLUGIN_HEADER_READ_TIMEOUT,
        Duration::from_secs(300),
        "a trickled head read",
        "the 60 s absolute head window never fired (a per-read re-arm lets 1 B/59 s beat it)",
    )
    .await;
    drop(trickle);
}

/// Audit FIX 4 pin: Go frp dials CONNECT targets verbatim
/// (http_proxy.go handleConnectReq `net.Dial("tcp", r.Host)`) — a
/// port-less authority is a DIAL failure ("missing port in address"),
/// so "CONNECT example.com HTTP/1.1" answers Go's bare-400 render,
/// never a tunnel to :443 (the deleted default-append used to dial
/// example.com:443 and CONNECT-succeed). Wire = probe capture.
#[tokio::test]
async fn http_proxy_connect_without_port_answers_go_400() {
    let cfg = PluginConfig::default();
    let handle = match start_http_proxy(&cfg).await {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Skipping test: plugin start failed (sandboxed?): {e}");
            return;
        }
    };
    let mut client = match TcpStream::connect(handle.local_addr).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping test: cannot connect (sandboxed?): {e}");
            return;
        }
    };
    let _ = client
        .write_all(b"CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await;
    let mut resp = Vec::new();
    let _ = client.read_to_end(&mut resp).await;
    assert_eq!(
        resp,
        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",
        "port-less CONNECT must answer Go's bare 400, got: {:?}",
        String::from_utf8_lossy(&resp)
    );
}

/// Audit FIX 5 pin: a malformed head on the PLAIN arm renders Go's
/// http.Server 400 (in Go the head went through PutConn — the server
/// errors the read and writes errorHeaders + the status-text body
/// before ServeHTTP ever runs; http_proxy.go's plain arm only ever
/// serves parseable heads). Probe-captured from go1.25.12 with the same
/// tab-joined garbage line. EOF/timeout and the CONNECT arm stay silent
/// (ReadRequest error — no writer), pinned by the trickler above and
/// http_proxy_oversized_connect_head_closes_silently below.
#[tokio::test]
async fn http_proxy_malformed_plain_head_answers_go_400() {
    let cfg = PluginConfig::default();
    let handle = match start_http_proxy(&cfg).await {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Skipping test: plugin start failed (sandboxed?): {e}");
            return;
        }
    };
    let mut client = match TcpStream::connect(handle.local_addr).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping test: cannot connect (sandboxed?): {e}");
            return;
        }
    };
    let _ = client.write_all(b"GARBAGE\tLINE\r\n\r\n").await;
    let mut resp = Vec::new();
    let _ = client.read_to_end(&mut resp).await;
    assert_eq!(
        resp,
        super::super::GO_400_RENDER.as_bytes(),
        "malformed plain head must render Go's 400, got: {:?}",
        String::from_utf8_lossy(&resp)
    );
}

/// Audit pin (round-16 FIX 1, arm a; breach boundary updated by
/// round-17 F9): an UNTERMINATED plain-arm head past the read limit
/// renders Go's 431 — the read-limit model: the terminator scan never
/// fires (no blank line is ever sent), so the limit is the only way
/// the read can end, and an unfinished head is errTooLarge in Go.
/// The limit is Go's `initialReadLimitSize` = MaxHeaderBytes (1 MiB)
/// + the 4096-byte bufio slop — 1,049,600 bytes exactly (F9: the
/// reads clamp to the remaining limit, so the breach boundary no
/// longer drifts by a chunk; a head between the old 1 MiB check and
/// the true limit is legal input Go still reads). The head size
/// exceeds the limit while keeping the whole client payload consumed
/// before the breach fires, so the close is clean and the render
/// always arrives.
#[tokio::test]
async fn http_proxy_oversized_plain_head_answers_go_431() {
    let cfg = PluginConfig::default();
    let handle = match start_http_proxy(&cfg).await {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Skipping test: plugin start failed (sandboxed?): {e}");
            return;
        }
    };
    let mut client = match TcpStream::connect(handle.local_addr).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping test: cannot connect (sandboxed?): {e}");
            return;
        }
    };
    let mut head = Vec::with_capacity(1024 * 1024 + 4096 + 128);
    head.extend_from_slice(b"GET / HTTP/1.1\r\nHost: x\r\nX-Big: ");
    head.resize(1024 * 1024 + 4096 + 128, b'A');
    let _ = client.write_all(&head).await;
    let mut resp = Vec::new();
    let _ = client.read_to_end(&mut resp).await;
    assert_eq!(
        resp,
        super::super::GO_431_RENDER.as_bytes(),
        "oversized plain head must render Go's 431, got {} bytes",
        resp.len()
    );
}

/// Audit FIX 5 pin: the CONNECT arm of an oversized head closes
/// SILENTLY. Note the divergence carefully: Go's http_proxy.go sniffs
/// CONNECT and then hands the stream to http.ReadRequest, which has NO
/// size cap (only the ReadHeaderTimeout window) — a giant CONNECT head
/// never fails in Go. The 1 MiB cap here is fail-closed Rust-only
/// hardening on the operator-local 127.0.0.1 surface; the silent close
/// (no 431 exists on this arm — no parsed head, no writer) mirrors the
/// ReadFull-short EOF behavior.
#[tokio::test]
async fn http_proxy_oversized_connect_head_closes_silently() {
    let cfg = PluginConfig::default();
    let handle = match start_http_proxy(&cfg).await {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Skipping test: plugin start failed (sandboxed?): {e}");
            return;
        }
    };
    let mut client = match TcpStream::connect(handle.local_addr).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping test: cannot connect (sandboxed?): {e}");
            return;
        }
    };
    let mut head = Vec::with_capacity(1024 * 1024 + 4096 + 128);
    head.extend_from_slice(b"CONNECT example.com HTTP/1.1\r\nHost: x\r\nX-Big: ");
    // Past the F9 read limit (1 MiB + 4096): an unterminated head of
    // 1,048,608 bytes no longer breaches (it is legal input Go still
    // reads) — it would hang to the 60s header timeout and pass only
    // vacuously. Breach now fires at 1,049,600 consumed.
    head.resize(1024 * 1024 + 4096 + 128, b'A');
    let _ = client.write_all(&head).await;
    let mut resp = Vec::new();
    let _ = client.read_to_end(&mut resp).await;
    assert!(
        resp.is_empty(),
        "oversized CONNECT head must close silently, got {} bytes: {:?}",
        resp.len(),
        String::from_utf8_lossy(&resp[..resp.len().min(200)])
    );
}

/// Audit FIX 1 pin: a mid-head EOF after partial bytes on the PLAIN arm
/// renders Go's 400 errorHeaders. In Go, http_proxy.go's 7-byte probe
/// succeeded (>= 7 bytes, non-CONNECT) so the shared conn went through
/// PutConn into http.Server — a read error with ANY bytes received is
/// a server error and conn.serve writes errorHeaders; only a clean EOF
/// with ZERO bytes is a silent close. The request line here is complete
/// but the HEAD is not (headers unterminated — no empty line): the old
/// code closed silently on every mid-head EOF, this one must answer the
/// same render as the malformed-line pin.
#[tokio::test]
async fn http_proxy_mid_head_eof_answers_go_400() {
    let cfg = PluginConfig::default();
    let handle = match start_http_proxy(&cfg).await {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Skipping test: plugin start failed (sandboxed?): {e}");
            return;
        }
    };
    let mut client = match TcpStream::connect(handle.local_addr).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping test: cannot connect (sandboxed?): {e}");
            return;
        }
    };
    let _ = client
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nX-Truncated: abc")
        .await;
    // Half-close the write side: the server's head read now returns EOF
    // mid-head (no empty line was ever seen).
    let _ = client.shutdown().await;
    let mut resp = Vec::new();
    let _ = client.read_to_end(&mut resp).await;
    assert_eq!(
        resp,
        super::super::GO_400_RENDER.as_bytes(),
        "EOF mid-head after partial bytes must render Go's 400, got: {:?}",
        String::from_utf8_lossy(&resp)
    );
}

/// Audit FIX 1 pin (other edge): a clean EOF with ZERO bytes received
/// stays a silent close. Go: the 7-byte ReadFull probe itself fails on
/// the empty conn and http_proxy.go closes without a byte; http.Server
/// never answers a conn it never read from. Also covers the 1-6 byte
/// short-reads (probe failure — the head_short arm) via the same
/// no-render path.
#[tokio::test]
async fn http_proxy_zero_byte_eof_closes_silently() {
    let cfg = PluginConfig::default();
    let handle = match start_http_proxy(&cfg).await {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Skipping test: plugin start failed (sandboxed?): {e}");
            return;
        }
    };
    let mut client = match TcpStream::connect(handle.local_addr).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping test: cannot connect (sandboxed?): {e}");
            return;
        }
    };
    let _ = client.shutdown().await;
    let mut resp = Vec::new();
    let _ = client.read_to_end(&mut resp).await;
    assert!(
        resp.is_empty(),
        "zero-byte EOF must close silently, got {} bytes: {:?}",
        resp.len(),
        String::from_utf8_lossy(&resp)
    );
}

/// Round-16 FIX 1 pin (the flip): a plain-arm head whose TERMINATOR
/// arrived is SERVED even when its total size exceeds 1 MiB — Go's cap
/// is a READ LIMIT (MaxHeaderBytes + 4096 bufio slop) that errors only
/// when the limit is consumed with the head still incomplete
/// (probe-verified: a terminated ~1 MiB+64 head answers 200 in Go).
/// The head targets a bind-then-drop refused port, so "served" shows
/// up as the plugin's dial-fail 500 render: the head reached the parse
/// + forward path (no 431), the backend dial was attempted, and the
/// conn closed after the render. RED on the old cap-before-scan order
/// (it 431'd this exact head).
#[tokio::test]
async fn http_proxy_terminated_oversized_plain_head_is_served() {
    use tokio::net::TcpListener;
    // Bind then drop: the port is closed, so the backend dial is a
    // deterministic ECONNREFUSED (a live backend would have to drain
    // ~1 MiB of forwarded head before answering — the refused-port
    // 500 proves the forward path ran without that machinery).
    let refused = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Skipping test: cannot bind (sandboxed): {e}");
            return;
        }
    };
    let refused_addr = refused.local_addr().unwrap();
    drop(refused);

    let cfg = PluginConfig::default();
    let handle = start_http_proxy(&cfg)
        .await
        .expect("plugin start failed — test-environment or regression signal, not a skip");
    let mut client = TcpStream::connect(handle.local_addr)
        .await
        .expect("cannot connect to the plugin listener (sandboxed?)");
    let mut head = Vec::with_capacity(1024 * 1024 + 128);
    head.extend_from_slice(
        format!("GET http://{refused_addr}/ HTTP/1.1\r\nHost: x\r\nX-Big: ").as_bytes(),
    );
    // ~1 MiB + 64 of header content plus the prefix: the terminator
    // ends ~1 MiB + 125 bytes in — inside the 1 MiB + 4096 serve
    // boundary (Go serves a terminated head at this size; probe).
    head.resize(1024 * 1024 + 64, b'A');
    head.extend_from_slice(b"\r\n\r\n");
    let _ = client.write_all(&head).await;
    let mut resp = Vec::new();
    let _ = client.read_to_end(&mut resp).await;
    assert!(
        resp.starts_with(b"HTTP/1.1 500 Internal Server Error"),
        "terminated oversized plain head must be SERVED (dial-fail 500 on \
         the refused target proves the head was parsed and forwarded, not \
         431'd), got {} bytes: {:?}",
        resp.len(),
        String::from_utf8_lossy(&resp[..resp.len().min(120)])
    );
}

/// Round-16 FIX 1 pin (arm b): a terminated head whose terminator lies
/// PAST the serve boundary (total ~1 MiB + 8192, terminator far beyond
/// 1 MiB + 4096) still 431s — Go's errTooLarge fires when the limit is
/// consumed mid-head; the terminator never arrives in time to complete
/// it. The breach fires as soon as the buffer passes 1 MiB without an
/// empty line, so the client-side write outruns the read: the payload
/// is written from a spawned task (it may error when the server closes
/// mid-send) while this task reads the render, bounded by a 10 s
/// deadline.
#[tokio::test]
async fn http_proxy_terminated_past_slack_plain_head_answers_go_431() {
    let cfg = PluginConfig::default();
    let handle = start_http_proxy(&cfg)
        .await
        .expect("plugin start failed — test-environment or regression signal, not a skip");
    let client = TcpStream::connect(handle.local_addr)
        .await
        .expect("cannot connect to the plugin listener (sandboxed?)");
    let (mut rd, mut wr) = tokio::io::split(client);
    let mut head = Vec::with_capacity(1024 * 1024 + 16 * 1024);
    head.extend_from_slice(b"GET / HTTP/1.1\r\nHost: x\r\nX-Big: ");
    head.resize(1024 * 1024 + 8192, b'A');
    head.extend_from_slice(b"\r\n\r\n");
    tokio::spawn(async move {
        // The server breaches at the F9 limit (1 MiB + 4096 —
        // 1,049,600 consumed with no terminator in the window) and
        // closes; the rest of the payload is never consumed. The
        // write errors — that is the expected outcome, ignored here.
        let _ = wr.write_all(&head).await;
    });
    let mut resp = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        rd.read_to_end(&mut resp),
    )
    .await
    .expect("timed out waiting for the 431 render — regression?");
    assert_eq!(
        resp,
        super::super::GO_431_RENDER.as_bytes(),
        "terminated head past the serve boundary must render Go's 431, \
         got {} bytes: {:?}",
        resp.len(),
        String::from_utf8_lossy(&resp[..resp.len().min(120)])
    );
}

/// Round-16 FIX 2 pin: on the PLAIN arm a TERMINATED head whose first
/// line carries a parseable non-1.x version token renders Go's 505 —
/// the http.Server conn face frp http_proxy.go PutConns plain heads
/// into answers 505 via http1ServerSupportsRequest only AFTER the
/// whole head parsed (probe-verified wire bytes for HTTP/2.0 / HTTP/0.9
/// / HTTP/9.9). This face is reachable with raw bytes under
/// tcp/tcpmux/xtcp-typed frps entries (the vhost front's 505 gate only
/// covers http/https entries). Lenient version SHAPES (HTTP/1.10) stay
/// Go's no-detail 400 — badStringError renders before the gate.
/// Round-16 post-fix (FIX 3, corrected round-17 F3): the
/// "PRI * HTTP/2.0" h2c-prior-knowledge shape is EXEMPT from the 505
/// class — http1ServerSupportsRequest passes it unconditionally
/// (request.go, no feature gate). The harness appends `Host: x`, so
/// the conn gates pass and the head is SERVED to the forward path
/// (Go probe: PRI + Host answers the handler's 500), where the
/// scheme-less "*" target hits the caller's scheme-500 arm — Go's
/// `unsupported protocol scheme ""` http.Error, not the 505 and not
/// the no-detail 400 the round-16 classifier answered.
#[tokio::test]
async fn http_proxy_plain_head_non_1x_version_answers_go_505() {
    let cfg = PluginConfig::default();
    let handle = start_http_proxy(&cfg)
        .await
        .expect("plugin start failed — test-environment or regression signal, not a skip");
    for (line, expect) in [
        ("GET /x HTTP/2.0", GO_505_RENDER.as_bytes()),
        ("GET /x HTTP/0.9", GO_505_RENDER.as_bytes()),
        ("GET /x HTTP/9.9", GO_505_RENDER.as_bytes()),
        // Lenient version shape: parseable as neither 1.x nor any
        // HTTP/X.Y — Go's malformed-version 400 (no-detail).
        ("GET /x HTTP/1.10", super::super::GO_400_RENDER.as_bytes()),
        ("GET /x HTTP/2", super::super::GO_400_RENDER.as_bytes()),
        // The h2c-prior-knowledge upgrade shape passes the version
        // gate (505-exempt) and, with the harness's Host: x, the conn
        // gates — the head is SERVED and the caller's scheme-500 arm
        // renders Go's `unsupported protocol scheme ""` (CL 31 body;
        // Connection: close per the frp-rs render convention — Go
        // only adds it on the zero-header PRI head's Close=true).
        // RED on the round-16-wave code, which 505'd the shape via
        // the plain major!=1 classify, and on round-16-FIX-3 code,
        // which answered the no-detail 400.
        ("PRI * HTTP/2.0", SCHEME_500_EMPTY_RENDER.as_bytes()),
        // Not the exact PRI shape: a different target or version must
        // keep classifying by version major (Go: only Method PRI +
        // Path "*" + Proto HTTP/2.0 together pass the exemption).
        ("PRI /x HTTP/2.0", GO_505_RENDER.as_bytes()),
        ("PRI * HTTP/3.0", GO_505_RENDER.as_bytes()),
    ] {
        let mut client = TcpStream::connect(handle.local_addr)
            .await
            .expect("cannot connect to the plugin listener (sandboxed?)");
        let head = format!("{line}\r\nHost: x\r\n\r\n");
        client.write_all(head.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        let _ = client.read_to_end(&mut resp).await;
        assert_eq!(
            resp,
            expect,
            "request line {line:?} must render Go's error, got: {:?}",
            String::from_utf8_lossy(&resp)
        );
    }
}

/// Round-16 post-fix FIX 4 pin: a 505-shaped request line whose
/// HEADER BLOCK is malformed answers Go's no-detail 400, never 505 —
/// http.Server readRequest parses the whole head (request line, then
/// ReadMIMEHeader over the header lines) before
/// http1ServerSupportsRequest runs, so header-content errors
/// (missing-colon line, initial obs-fold, CTL/DEL in a value) fire
/// first and render the badStringError 400. Headers that PARSE keep
/// the 505. RED on the round-16-wave code, which rendered 505 from
/// the request line alone.
#[tokio::test]
async fn http_proxy_505_classified_head_validates_header_block_first() {
    let cfg = PluginConfig::default();
    let handle = start_http_proxy(&cfg)
        .await
        .expect("plugin start failed — test-environment or regression signal, not a skip");
    // (request line, expected render) — every fixture carries a
    // 505-classified first line (parseable HTTP/2.0).
    for (head, expect) in [
        // Colonless group-first header line (missing colon).
        (
            "GET /x HTTP/2.0\r\nBadHeader\r\n\r\n",
            super::super::GO_400_RENDER.as_bytes(),
        ),
        // obs-fold continuation with nothing to continue (textproto's
        // "malformed MIME header initial line").
        (
            "GET /x HTTP/2.0\r\n Host: x\r\n\r\n",
            super::super::GO_400_RENDER.as_bytes(),
        ),
        // Empty header name (": x").
        (
            "GET /x HTTP/2.0\r\n: x\r\n\r\n",
            super::super::GO_400_RENDER.as_bytes(),
        ),
        // CTL byte in a header value.
        (
            "GET /x HTTP/2.0\r\nX-A: ok\x01bad\r\n\r\n",
            super::super::GO_400_RENDER.as_bytes(),
        ),
        // DEL in a header value.
        (
            "GET /x HTTP/2.0\r\nX-A: ok\x7f\r\n\r\n",
            super::super::GO_400_RENDER.as_bytes(),
        ),
        // CTL in an obs-fold continuation (merged-line check).
        (
            "GET /x HTTP/2.0\r\nX-A: ok\r\n \x01fold\r\n\r\n",
            super::super::GO_400_RENDER.as_bytes(),
        ),
        // An obs-fold that PARSES (legal continuation) keeps the 505.
        (
            "GET /x HTTP/2.0\r\nX-A: one\r\n two\r\n\r\n",
            GO_505_RENDER.as_bytes(),
        ),
        // A legal zero-header head keeps the 505.
        ("GET /x HTTP/2.0\r\n\r\n", GO_505_RENDER.as_bytes()),
    ] {
        let mut client = TcpStream::connect(handle.local_addr)
            .await
            .expect("cannot connect to the plugin listener (sandboxed?)");
        client.write_all(head.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        let _ = client.read_to_end(&mut resp).await;
        assert_eq!(
            resp,
            expect,
            "head {:?} must render Go's error, got: {:?}",
            head,
            String::from_utf8_lossy(&resp)
        );
    }
}

/// Review-round fix: the 505-arm header gate covers Go's FULL
/// readRequest error set in precedence order — the four
/// ReadMIMEHeader shapes, then the dup-Host 400 (request.go "too
/// many Host headers", read off the canonical-key-merged map), then
/// readTransfer's Transfer-Encoding 501 (transfer.go
/// parseTransferEncoding: exactly ONE header whose stored value
/// EqualFolds "chunked", else `*unsupportedTEError` — Go's fixed 501
/// render), then the Content-Length 400 (fixLength: multiple values
/// legal only when TrimString-identical, Issue 16490 dedupe;
/// parseContentLength: non-empty unsigned decimal < 2^63), and only a
/// head clearing every gate renders the 505 (the
/// http1ServerSupportsRequest version gate). Every fixture carries a
/// 505-classified first line (parseable HTTP/2.0 unless noted).
/// RED on pre-fix code: the FIX-4 walker validated only the four
/// ReadMIMEHeader shapes, so every dup-Host / Transfer-Encoding /
/// Content-Length fixture below rendered GO_505_RENDER where Go
/// answers its 400 or fixed 501 (the FIX-4-shape entries — empty
/// name, name CTL, value CTL — were already 400 pre-fix; they stay
/// as regression guards).
#[tokio::test]
async fn http_proxy_505_classified_head_validates_full_read_request_error_classes() {
    let cfg = PluginConfig::default();
    let handle = start_http_proxy(&cfg)
        .await
        .expect("plugin start failed — test-environment or regression signal, not a skip");
    // (case, head, expected render).
    for (case, head, expect) in [
        // ── dup Host (request.go, after ReadMIMEHeader, before
        // readTransfer, at every protocol version) → 400.
        // RED on pre-fix: rendered GO_505_RENDER (no dup-Host gate).
        (
            "dup-host",
            "GET /x HTTP/2.0\r\nHost: a\r\nHost: b\r\n\r\n",
            super::super::GO_400_RENDER.as_bytes(),
        ),
        // "Host" + "host" merge into one canonical map key
        // (textproto canonicalMIMEHeaderKey) — still two values.
        // RED on pre-fix: rendered GO_505_RENDER.
        (
            "dup-host-lower",
            "GET /x HTTP/2.0\r\nHost: a\r\nhost: b\r\n\r\n",
            super::super::GO_400_RENDER.as_bytes(),
        ),
        // Identical dup Host lines count too (Go counts map values;
        // no Host dedupe). RED on pre-fix: rendered GO_505_RENDER.
        (
            "dup-host-identical",
            "GET /x HTTP/2.0\r\nHost: a\r\nHost: a\r\n\r\n",
            super::super::GO_400_RENDER.as_bytes(),
        ),
        // ── ReadMIMEHeader name/value shapes (FIX-4 era, regression
        // guards — these were already 400 pre-fix).
        // Empty header name (": x").
        (
            "empty-name",
            "GET /x HTTP/2.0\r\n: x\r\n\r\n",
            super::super::GO_400_RENDER.as_bytes(),
        ),
        // CTL byte in a header name (shape 3).
        (
            "name-ctl",
            "GET /x HTTP/2.0\r\nBad\x01Name: x\r\n\r\n",
            super::super::GO_400_RENDER.as_bytes(),
        ),
        // CTL byte in a header value (shape 4).
        (
            "value-ctl",
            "GET /x HTTP/2.0\r\nX-A: ok\x01bad\r\n\r\n",
            super::super::GO_400_RENDER.as_bytes(),
        ),
        // SPACE in a header name is legal (canonicalMIMEHeaderKey
        // noCanon, go.dev/issue/34540) and never canonicalizes into a
        // Host/TE/CL record key — the head keeps the 505.
        (
            "name-space",
            "GET /x HTTP/2.0\r\nBad Name: x\r\n\r\n",
            GO_505_RENDER.as_bytes(),
        ),
        // ── Transfer-Encoding (transfer.go parseTransferEncoding,
        // runs BEFORE the Content-Length checks) → the fixed 501.
        // RED on pre-fix: every TE fixture below rendered 505.
        (
            "te-garbage",
            "GET /x HTTP/2.0\r\nTransfer-Encoding: gzip\r\n\r\n",
            GO_501_TE_RENDER.as_bytes(),
        ),
        // Repeated TE headers — "too many transfer encodings", 501
        // (Go does not merge; len(raw) != 1 errors).
        (
            "te-dup",
            "GET /x HTTP/2.0\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
            GO_501_TE_RENDER.as_bytes(),
        ),
        // A list value is not "chunked" — 501.
        (
            "te-gzip-chunked",
            "GET /x HTTP/2.0\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            GO_501_TE_RENDER.as_bytes(),
        ),
        // A trailing space is NOT part of the stored value — textproto
        // trim() strips trailing OWS from every physical line before
        // the merge (reader.go), so "chunked " reaches EqualFold as
        // "chunked" and stays legal → 505. Guard pin: a TrimLeft-only
        // stored-value model (the draft shape of this fix) answers
        // 501 here — Go parses the head (pre-fix FIX-4 walker had no
        // TE gate at all and also answered 505).
        (
            "te-trailing-space",
            "GET /x HTTP/2.0\r\nTransfer-Encoding: chunked \r\n\r\n",
            GO_505_RENDER.as_bytes(),
        ),
        // Legal single "chunked" keeps the 505.
        (
            "te-chunked",
            "GET /x HTTP/2.0\r\nTransfer-Encoding: chunked\r\n\r\n",
            GO_505_RENDER.as_bytes(),
        ),
        // Case-insensitive "chunked" is legal (ascii.EqualFold).
        (
            "te-chunked-upper",
            "GET /x HTTP/2.0\r\nTransfer-Encoding: Chunked\r\n\r\n",
            GO_505_RENDER.as_bytes(),
        ),
        // HTTP/0.9 skips the TE check entirely (parseTransferEncoding
        // protoAtLeast(1, 1)) — a garbage TE on a 0.9 line still 505s.
        // RED on a naive unconditional TE gate (which would 501 this).
        (
            "te-garbage-http09",
            "GET /x HTTP/0.9\r\nTransfer-Encoding: gzip\r\n\r\n",
            GO_505_RENDER.as_bytes(),
        ),
        // ── Content-Length (fixLength/parseContentLength) → 400.
        // RED on pre-fix: every CL error fixture below rendered 505.
        // Differing multi-CL values — the request-smuggling shape.
        (
            "dup-cl-differing",
            "GET /x HTTP/2.0\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
            super::super::GO_400_RENDER.as_bytes(),
        ),
        // TrimString-IDENTICAL multi-CL values dedupe (Go Issue 16490)
        // and the head parses — 505. RED only on a blanket
        // ">1 CL → 400" implementation (Go accepts the dup).
        (
            "dup-cl-identical",
            "GET /x HTTP/2.0\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n",
            GO_505_RENDER.as_bytes(),
        ),
        // Non-numeric CL value.
        (
            "bad-cl",
            "GET /x HTTP/2.0\r\nContent-Length: abc\r\n\r\n",
            super::super::GO_400_RENDER.as_bytes(),
        ),
        // Empty CL value (TrimString'd → "").
        (
            "cl-empty",
            "GET /x HTTP/2.0\r\nContent-Length: \r\n\r\n",
            super::super::GO_400_RENDER.as_bytes(),
        ),
        // A comma value is one token to parseContentLength (go1.25
        // has no comma split in readRequest — that logic lives in the
        // chunked-forward framing) — ParseUint fails → 400.
        (
            "cl-comma",
            "GET /x HTTP/2.0\r\nContent-Length: 5, 5\r\n\r\n",
            super::super::GO_400_RENDER.as_bytes(),
        ),
        // 2^63 (ParseUint bitSize 63 overflow) → 400.
        (
            "cl-2pow63",
            "GET /x HTTP/2.0\r\nContent-Length: 9223372036854775808\r\n\r\n",
            super::super::GO_400_RENDER.as_bytes(),
        ),
        // Trailing SP/HTAB never reaches parseContentLength — textproto
        // trim() strips it per physical line (parseContentLength's own
        // TrimString is the second line of defense) — legal, 505.
        (
            "cl-trailing-space",
            "GET /x HTTP/2.0\r\nContent-Length: 5 \r\n\r\n",
            GO_505_RENDER.as_bytes(),
        ),
        // 2^63 - 1 parses — keeps the 505.
        (
            "cl-2pow63-minus-1",
            "GET /x HTTP/2.0\r\nContent-Length: 9223372036854775807\r\n\r\n",
            GO_505_RENDER.as_bytes(),
        ),
        // ── TE + CL interaction: fixLength validates Content-Length
        // BEFORE its RFC 9112 chunked-discard arm (transfer.go — both
        // CL checks sit above the `if chunked` delete), so chunked TE
        // exempts only VALID Content-Length values.
        // Legal chunked + valid CL: parsed, then discarded by the
        // chunked arm → the version gate fires, 505.
        (
            "te-chunked-plus-cl",
            "GET /x HTTP/2.0\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
            GO_505_RENDER.as_bytes(),
        ),
        // Legal chunked + garbage CL: parseContentLength errors BEFORE
        // the discard arm → 400. RED on pre-fix code: the classifier
        // short-circuited legal-chunked heads past CL validation and
        // rendered GO_505_RENDER where Go answers 400.
        (
            "te-chunked-plus-cl-garbage",
            "GET /x HTTP/2.0\r\nTransfer-Encoding: chunked\r\nContent-Length: abc\r\n\r\n",
            super::super::GO_400_RENDER.as_bytes(),
        ),
        // Legal chunked + DIFFERING duplicate CL: the fixLength dup
        // check runs before the discard arm too → 400. RED on pre-fix
        // code (same short-circuit as the garbage row).
        (
            "te-chunked-plus-dup-cl-differing",
            "GET /x HTTP/2.0\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
            super::super::GO_400_RENDER.as_bytes(),
        ),
        // ── HTTP/1.1-line gates (R1's primary case): the same
        // parseTransferEncoding/fixLength arms run on 1.1 lines before
        // the Serve branch. Pre-fix code had NO TE gate on the 1.1
        // serve path — a garbage-TE 1.1 head forwarded to the local
        // backend where Go answers its 501 (probe5 rows
        // h11-te-garbage/h11-te-dup).
        (
            "te-garbage-h11",
            "GET /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n",
            GO_501_TE_RENDER.as_bytes(),
        ),
        (
            "te-dup-h11",
            "GET /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
            GO_501_TE_RENDER.as_bytes(),
        ),
        // Differing dup CL on a 1.1 line → the fixLength 400 (the CL
        // checks are not version-gated — same arm the 2.0 rows pin).
        (
            "dup-cl-differing-h11",
            "GET /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
            super::super::GO_400_RENDER.as_bytes(),
        ),
    ] {
        let mut client = TcpStream::connect(handle.local_addr)
            .await
            .expect("cannot connect to the plugin listener (sandboxed?)");
        client.write_all(head.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        let _ = client.read_to_end(&mut resp).await;
        assert_eq!(
            resp,
            expect,
            "case {case}: head {:?} must render Go's error, got: {:?}",
            head,
            String::from_utf8_lossy(&resp)
        );
    }
}

/// Review-round fix: a CONNECT authority carrying a well-formed
/// ASCII-decoding %-escape ("CONNECT h%41st:443" — "invalid URL
/// escape" under Go's HOST-mode unescape, net/url/url.go:226) is a
/// ReadRequest error, and the Go frp http_proxy.go CONNECT arm
/// closes SILENTLY on any ReadRequest error (no render — the handler
/// has no response writer for a head it never parsed). RED on
/// pre-fix code: the shared escape scan was path-mode, so the
/// well-formed ASCII authorities parsed and reached handle_connect's
/// dial-failure 400 render; only malformed %zz silent-closed. The
/// "%25" exemption (decodes to '%') and obs-text decodes ("%C3%A9"
/// → 'é') keep clearing the parse gate: the accepted heads below
/// land on the dial-failure arm (neither verbatim authority can ever
/// resolve) and answer the bare Go 400 — byte-proof they passed the
/// gate instead of silent-closing.
#[tokio::test]
async fn http_proxy_connect_authority_host_mode_escapes() {
    let cfg = PluginConfig::default();
    let handle = start_http_proxy(&cfg)
        .await
        .expect("plugin start failed — test-environment or regression signal, not a skip");
    // Rejected authorities: silent close, 0 bytes.
    for target in [
        "h%41st:443", // '%41' = 'A' — ASCII decode → host-mode reject
        "h%2Fst:443", // '%2F' = '/'
        "h%5Bst:443", // '%5B' = '['
        "h%40st:443", // '%40' = '@'
        "h%zzst:443", // malformed (rejected pre-fix too — kept)
        "h:4%31",     // port region — same ReadRequest-error class
    ] {
        let mut client = TcpStream::connect(handle.local_addr)
            .await
            .expect("cannot connect to the plugin listener (sandboxed?)");
        let head = format!("CONNECT {target} HTTP/1.1\r\nHost: x\r\n\r\n");
        client.write_all(head.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        let _ = client.read_to_end(&mut resp).await;
        assert_eq!(
            resp,
            b"",
            "CONNECT {target:?} must silent-close (host-mode escape → \
             ReadRequest error → http_proxy.go CONNECT arm closes), got: {:?}",
            String::from_utf8_lossy(&resp)
        );
    }
    // Accepted authorities: they clear the parse gate and reach the
    // CONNECT dial, whose verbatim (never-resolvable) target fails →
    // the bare Go 400 render. Port-less on purpose: the dial fails
    // instantly on the missing port, no DNS involved.
    for target in ["h%25st", "h%C3%A9st"] {
        let mut client = TcpStream::connect(handle.local_addr)
            .await
            .expect("cannot connect to the plugin listener (sandboxed?)");
        let head = format!("CONNECT {target} HTTP/1.1\r\nHost: x\r\n\r\n");
        client.write_all(head.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        let _ = client.read_to_end(&mut resp).await;
        assert_eq!(
            resp,
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",
            "CONNECT {target:?} must clear the parse gate and land on \
             the dial-fail 400 render, got: {:?}",
            String::from_utf8_lossy(&resp)
        );
    }
}

/// #5780: full-duplex chunked upload/response streaming through http_proxy.
/// The client waits for `HTTP/1.1 200 OK` + first response chunk *before*
/// sending the second request chunk and terminating `0\r\n\r\n`, while the
/// backend keeps reading remaining request chunks after flushing early
/// response headers + first chunk and then echoes the rest.
#[tokio::test]
async fn http_proxy_chunked_upload_streams_full_duplex_after_early_response_headers() {
    use tokio::net::TcpListener;

    let backend = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend");
    let backend_addr = backend.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut sock, _) = backend.accept().await.expect("accept backend");
        let mut received = Vec::new();
        let mut buf = [0u8; 1024];

        // Wait until the full head and first chunk ("5\r\nhello\r\n") arrive.
        loop {
            let n = sock.read(&mut buf).await.expect("backend read 1");
            assert!(n > 0, "unexpected EOF before first chunk");
            received.extend_from_slice(&buf[..n]);
            if let Some(end) = frp_core::textproto::head_end(&received) {
                if received[end..].starts_with(b"5\r\nhello\r\n") {
                    break;
                }
            }
        }

        // Flush 200 OK headers + first response chunk before reading chunk 2.
        sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n")
            .await
            .expect("backend write early response");

        // Now wait for the second request chunk and chunk terminator.
        loop {
            let end = frp_core::textproto::head_end(&received).unwrap();
            if received[end..].ends_with(b"0\r\n\r\n") {
                break;
            }
            let n = sock.read(&mut buf).await.expect("backend read 2");
            assert!(n > 0, "backend saw premature EOF before chunk terminator");
            received.extend_from_slice(&buf[..n]);
        }

        // Probe the upstream read side after `0\r\n\r\n` before writing the
        // final response chunk: an EOF here would mean the proxy half-closed
        // `remote_w` (`SHUT_WR`) on normal upload completion.
        let mut probe = [0u8; 1];
        let probe_res =
            tokio::time::timeout(Duration::from_millis(30), sock.read(&mut probe)).await;
        assert!(
            probe_res.is_err(),
            "expected no EOF/SHUT_WR after chunk terminator, got: {probe_res:?}"
        );
        sock.write_all(b"6\r\n world\r\n0\r\n\r\n")
            .await
            .expect("backend write final chunk");
        let end = frp_core::textproto::head_end(&received).unwrap();
        assert_eq!(
            &received[end..],
            b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
            "backend received unexpected request body"
        );
    });

    let cfg = PluginConfig::default();
    let handle = start_http_proxy(&cfg).await.expect("start http_proxy");

    tokio::time::timeout(Duration::from_secs(3), async {
        let mut client = TcpStream::connect(handle.local_addr)
            .await
            .expect("connect proxy");
        let head_and_first = format!(
            "POST http://{backend_addr}/stream HTTP/1.1\r\n\
             Host: {backend_addr}\r\n\
             Transfer-Encoding: chunked\r\n\
             \r\n\
             5\r\nhello\r\n"
        );
        client
            .write_all(head_and_first.as_bytes())
            .await
            .expect("client write first chunk");

        // Must observe early 200 OK + first chunk BEFORE sending chunk 2.
        let mut resp = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            let n = client.read(&mut buf).await.expect("client read early");
            assert!(n > 0, "unexpected EOF waiting for early response");
            resp.extend_from_slice(&buf[..n]);
            if resp
                .windows(b"5\r\nfirst\r\n".len())
                .any(|w| w == b"5\r\nfirst\r\n")
            {
                break;
            }
        }
        assert!(
            resp.starts_with(b"HTTP/1.1 200 OK\r\n"),
            "expected 200 OK, got: {:?}",
            String::from_utf8_lossy(&resp)
        );

        client
            .write_all(b"6\r\n world\r\n0\r\n\r\n")
            .await
            .expect("client write second chunk");
        client
            .read_to_end(&mut resp)
            .await
            .expect("client read rest");
        assert!(
            resp.ends_with(b"5\r\nfirst\r\n6\r\n world\r\n0\r\n\r\n"),
            "expected full chunked response, got: {:?}",
            String::from_utf8_lossy(&resp)
        );
    })
    .await
    .expect("full-duplex chunked upload/response timed out (deadlock)");

    server.await.expect("backend task failed");
}

/// #5780: early backend 413 response must be delivered cleanly while the
/// client's chunked upload is still open (neither side hangs).
#[tokio::test]
async fn http_proxy_early_413_response_delivered_while_upload_pending() {
    use tokio::net::TcpListener;

    let backend = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend");
    let backend_addr = backend.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut sock, _) = backend.accept().await.expect("accept backend");
        let mut received = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            let n = sock.read(&mut buf).await.expect("backend read");
            assert!(n > 0, "unexpected EOF before first chunk");
            received.extend_from_slice(&buf[..n]);
            if let Some(end) = frp_core::textproto::head_end(&received) {
                if received[end..].starts_with(b"5\r\nhello\r\n") {
                    break;
                }
            }
        }
        sock.write_all(
            b"HTTP/1.1 413 Payload Too Large\r\n\
              Content-Length: 9\r\n\
              Connection: close\r\n\
              \r\n\
              too large",
        )
        .await
        .expect("backend write 413");
    });

    let cfg = PluginConfig::default();
    let handle = start_http_proxy(&cfg).await.expect("start http_proxy");

    tokio::time::timeout(Duration::from_secs(3), async {
        let mut client = TcpStream::connect(handle.local_addr)
            .await
            .expect("connect proxy");
        let partial = format!(
            "POST http://{backend_addr}/upload HTTP/1.1\r\n\
             Host: {backend_addr}\r\n\
             Transfer-Encoding: chunked\r\n\
             \r\n\
             5\r\nhello\r\n"
        );
        client
            .write_all(partial.as_bytes())
            .await
            .expect("client write partial upload");

        let mut resp = Vec::new();
        client
            .read_to_end(&mut resp)
            .await
            .expect("client read 413");
        assert_eq!(
            resp,
            b"HTTP/1.1 413 Payload Too Large\r\n\
              Content-Length: 9\r\n\
              Connection: close\r\n\
              \r\n\
              too large",
            "expected early 413 response, got: {:?}",
            String::from_utf8_lossy(&resp)
        );
    })
    .await
    .expect("early 413 response timed out while upload pending");

    server.await.expect("backend task failed");
}

/// #5780: when the backend replies 413 and closes while the client is actively
/// streaming a multi-chunk body, the proxy must half-close the client write
/// side and briefly drain unread request bytes so the client reads the full
/// 413 response cleanly without a TCP RST (`ConnectionReset`).
#[tokio::test]
async fn http_proxy_early_413_while_actively_streaming_no_rst() {
    use tokio::net::TcpListener;

    let backend = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend");
    let backend_addr = backend.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut sock, _) = backend.accept().await.expect("accept backend");
        let mut received = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            let n = sock.read(&mut buf).await.expect("backend read");
            assert!(n > 0, "unexpected EOF before first chunk");
            received.extend_from_slice(&buf[..n]);
            if let Some(end) = frp_core::textproto::head_end(&received) {
                if received[end..].starts_with(b"5\r\nhello\r\n") {
                    break;
                }
            }
        }
        sock.write_all(
            b"HTTP/1.1 413 Payload Too Large\r\n\
              Content-Length: 9\r\n\
              Connection: close\r\n\
              \r\n\
              too large",
        )
        .await
        .expect("backend write 413");
    });

    let cfg = PluginConfig::default();
    let handle = start_http_proxy(&cfg).await.expect("start http_proxy");

    tokio::time::timeout(Duration::from_secs(3), async {
        let client = TcpStream::connect(handle.local_addr)
            .await
            .expect("connect proxy");
        let (mut client_r, mut client_w) = client.into_split();
        let head_and_first = format!(
            "POST http://{backend_addr}/upload HTTP/1.1\r\n\
             Host: {backend_addr}\r\n\
             Transfer-Encoding: chunked\r\n\
             \r\n\
             5\r\nhello\r\n"
        );
        client_w
            .write_all(head_and_first.as_bytes())
            .await
            .expect("client write first chunk");

        // Actively stream 16 x 8 KiB chunks (128 KiB total, leaving unread
        // bytes in the proxy's receive buffer while the backend sends 413).
        let writer = tokio::spawn(async move {
            let payload = vec![b'A'; 8 * 1024];
            let mut chunk = Vec::with_capacity(payload.len() + 16);
            chunk.extend_from_slice(format!("{:x}\r\n", payload.len()).as_bytes());
            chunk.extend_from_slice(&payload);
            chunk.extend_from_slice(b"\r\n");
            for _ in 0..16 {
                if client_w.write_all(&chunk).await.is_err() {
                    return;
                }
                tokio::task::yield_now().await;
            }
            let _ = client_w.write_all(b"0\r\n\r\n").await;
        });

        let mut resp = Vec::new();
        client_r
            .read_to_end(&mut resp)
            .await
            .expect("client must read 413 cleanly without ConnectionReset");
        assert_eq!(
            resp,
            b"HTTP/1.1 413 Payload Too Large\r\n\
              Content-Length: 9\r\n\
              Connection: close\r\n\
              \r\n\
              too large",
            "expected full early 413 response, got: {:?}",
            String::from_utf8_lossy(&resp)
        );
        let _ = writer.await;
    })
    .await
    .expect("active-streaming early 413 response timed out");

    server.await.expect("backend task failed");
}

/// #5780: if the client disconnects mid-body before completing Content-Length,
/// the proxy half-closes the upstream write side so the backend observes EOF
/// instead of hanging, while still relaying any response back to the client.
#[tokio::test]
async fn http_proxy_truncated_upload_half_closes_remote_and_relays_response() {
    use tokio::net::TcpListener;

    let backend = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend");
    let backend_addr = backend.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut sock, _) = backend.accept().await.expect("accept backend");
        let mut received = Vec::new();
        sock.read_to_end(&mut received)
            .await
            .expect("backend read until half-close EOF");
        let end = frp_core::textproto::head_end(&received).expect("backend received head");
        assert_eq!(&received[end..], b"hello");
        sock.write_all(
            b"HTTP/1.1 400 Bad Request\r\n\
              Content-Length: 9\r\n\
              Connection: close\r\n\
              \r\n\
              truncated",
        )
        .await
        .expect("backend write 400");
    });

    let cfg = PluginConfig::default();
    let handle = start_http_proxy(&cfg).await.expect("start http_proxy");

    tokio::time::timeout(Duration::from_secs(3), async {
        let mut client = TcpStream::connect(handle.local_addr)
            .await
            .expect("connect proxy");
        let partial = format!(
            "POST http://{backend_addr}/upload HTTP/1.1\r\n\
             Host: {backend_addr}\r\n\
             Content-Length: 100\r\n\
             \r\n\
             hello"
        );
        client
            .write_all(partial.as_bytes())
            .await
            .expect("client write truncated body");
        client.shutdown().await.expect("client half-close");

        let mut resp = Vec::new();
        client
            .read_to_end(&mut resp)
            .await
            .expect("client read 400");
        assert_eq!(
            resp,
            b"HTTP/1.1 400 Bad Request\r\n\
              Content-Length: 9\r\n\
              Connection: close\r\n\
              \r\n\
              truncated",
            "expected truncated-body 400 response, got: {:?}",
            String::from_utf8_lossy(&resp)
        );
    })
    .await
    .expect("truncated upload response timed out");

    server.await.expect("backend task failed");
}
