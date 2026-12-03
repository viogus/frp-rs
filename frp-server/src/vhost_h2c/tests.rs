use super::*;

#[test]
fn test_is_hop_by_hop() {
    // RFC 7540 §8.1.2.2 / RFC 7230 §6.1 list, and Go httputil.hopHeaders
    // in full (round-18 review: the server twin had only the first five
    // while the client twin carried all nine) — all must be dropped when
    // re-encoding to HTTP/1.1.
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        assert!(is_hop_by_hop(name), "{name} must be hop-by-hop");
        assert!(
            is_hop_by_hop(&name.to_uppercase()),
            "hop-by-hop check must be case-insensitive: {name}"
        );
    }
    // End-to-end headers pass through.
    for name in ["content-length", "host", "authorization", "x-custom"] {
        assert!(!is_hop_by_hop(name), "{name} must NOT be hop-by-hop");
    }
}

#[test]
fn test_host_from_authority() {
    assert_eq!(host_from_authority("example.com"), "example.com");
    // Port is stripped (host:port).
    assert_eq!(host_from_authority("example.com:8080"), "example.com");
    // Round-15 correction: an EMPTY port part is LEGAL — Go
    // net.SplitHostPort slices `port = hostport[i+1:]` unconditionally
    // (ipsock.go:216) → CanonicalHost routes the bare hostname
    // (trailing dot still trimmed after the strip).
    assert_eq!(host_from_authority("example.com:"), "example.com");
    assert_eq!(host_from_authority("example.com.:"), "example.com");
    // Bracketed IPv6 with an empty port — likewise legal.
    assert_eq!(host_from_authority("[::1]:"), "::1");
    // Exactly one trailing dot is trimmed (Go CanonicalHost
    // TrimSuffix strips ONE dot — "example.com.." becomes
    // "example.com.", which STAYS unroutable because the trailing
    // dot survives; matching canonicalize_authority in head.rs).
    assert_eq!(host_from_authority("example.com."), "example.com");
    assert_eq!(host_from_authority("example.com.:8080"), "example.com");
    assert_eq!(host_from_authority("example.com.."), "example.com.");
    // Bracketed IPv6: with a port the address is stripped of brackets
    // and port; WITHOUT "]:", the whole bracketed value stays — Go
    // `hasPort` returns false, CanonicalHost leaves it untouched, and it
    // is unroutable (nothing registers brackets).
    assert_eq!(host_from_authority("[::1]:8080"), "::1");
    assert_eq!(host_from_authority("[2001:db8::1]"), "[2001:db8::1]");
    assert_eq!(host_from_authority("[2001:db8::1]."), "[2001:db8::1]");
    // Empty authority.
    assert_eq!(host_from_authority(""), "");
    // Two colons without brackets: Go `hasPort` is false → the value is
    // left untouched (unroutable → 404). A naive first-colon split would
    // wrongly route this to "example.com".
    assert_eq!(
        host_from_authority("example.com:8080:90"),
        "example.com:8080:90"
    );
    // Bracket form with extra colons after the "]:" — Go SplitHostPort
    // tooManyColons (ipsock.go:196-197) → host "" (unroutable), NOT the
    // bare "::1" (a naive ']'-split would route it).
    assert_eq!(host_from_authority("[::1]:80:90"), "");
    // ']' not immediately followed by the LAST colon — Go
    // missingPort (ipsock.go:206-209) → "" (unroutable).
    assert_eq!(host_from_authority("[::1]x]:8080"), "");
    // A non-numeric port still splits (Go never validates the port
    // digits on this path — the numeric gate is CONNECT-only).
    assert_eq!(host_from_authority("example.com:abc"), "example.com");
    // An UNBRACKETED IPv6 literal has two+ colons and is not a bracketed
    // form — it stays untouched (unroutable), no panic.
    assert_eq!(host_from_authority("::1"), "::1");
}

#[test]
fn test_parse_hex() {
    assert_eq!(parse_hex(b"1a").unwrap(), 26);
    assert_eq!(parse_hex(b"0").unwrap(), 0);
    assert_eq!(parse_hex(b"ff").unwrap(), 255);
    assert_eq!(parse_hex(b" 1A ").unwrap(), 26); // whitespace trimmed
    assert!(parse_hex(b"").is_err());
    assert!(parse_hex(b"zz").is_err());
    assert!(parse_hex(b"-1").is_err());
    assert!(parse_hex(b"1g").is_err());
    // Go parseHexUint accepts ONLY 0-9a-fA-F — "+5" is an invalid byte
    // in a chunk length even though Rust's from_str_radix would accept
    // the leading '+' for radix 16.
    assert!(parse_hex(b"+5").is_err());
    // Not valid UTF-8 → InvalidData.
    assert!(parse_hex(&[0xff, 0xfe]).is_err());
}

#[test]
fn test_parse_response_head() {
    let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\nbody";
    let parsed = parse_response_head(head).expect("valid head");
    assert_eq!(parsed.status, 200);
    assert_eq!(
        parsed.body_offset,
        head.len() - 4,
        "body starts after the blank line"
    );
    assert_eq!(
        header_value(&parsed.headers, "content-type")
            .unwrap()
            .to_str()
            .unwrap(),
        "text/plain"
    );
    assert_eq!(
        header_value(&parsed.headers, "content-length")
            .unwrap()
            .to_str()
            .unwrap(),
        "11"
    );

    // Header values are whitespace-trimmed; status 404 parses.
    let head = b"HTTP/1.1 404 Not Found\r\nX-Pad:   value  \r\n\r\n";
    let parsed = parse_response_head(head).unwrap();
    assert_eq!(parsed.status, 404);
    assert_eq!(
        header_value(&parsed.headers, "x-pad")
            .unwrap()
            .to_str()
            .unwrap(),
        "value"
    );

    // Malformed heads → None (the caller answers the ErrorHandler 404).
    assert!(parse_response_head(b"").is_none());
    assert!(parse_response_head(b"HTTP/1.1 200 OK\r\n").is_none()); // no blank line
    assert!(parse_response_head(b"not-http\r\n\r\n").is_none()); // no status token
    assert!(parse_response_head(b"HTTP/1.1 abc\r\n\r\n").is_none()); // non-numeric status
                                                                     // Tab-separated status line → None: Go strings.Cut splits at the
                                                                     // first literal space, so the tab stays inside the version token and
                                                                     // ParseHTTPVersion rejects it (split_whitespace used to accept and
                                                                     // forward such heads — round-7 review NIT).
    assert!(parse_response_head(b"HTTP/1.1\t200 OK\r\n\r\n").is_none());
    // Multi-space between version and code stays legal (Go TrimLeft).
    assert_eq!(
        parse_response_head(b"HTTP/1.1  200 OK\r\n\r\n")
            .unwrap()
            .status,
        200
    );
}

#[test]
fn test_parse_response_head_textproto_eol() {
    // LF-only backend response head (textproto-legal; RED before the
    // audit round-7 S1 fix: strict \r\n\r\n + \r\n scans returned None).
    let head = b"HTTP/1.1 200 OK\nContent-Type: text/plain\nContent-Length: 11\n\nbody";
    let parsed = parse_response_head(head).expect("LF-only head parses");
    assert_eq!(parsed.status, 200);
    assert_eq!(
        parsed.body_offset,
        head.len() - 4,
        "body starts after the LF blank line"
    );
    assert_eq!(
        header_value(&parsed.headers, "content-type")
            .unwrap()
            .to_str()
            .unwrap(),
        "text/plain"
    );
    // Mixed EOLs in one head: LF status line + CRLF headers + LF blank.
    let head = b"HTTP/1.1 200 OK\nX-A: 1\r\nX-B: 2\n\nbody";
    let parsed = parse_response_head(head).expect("mixed-EOL head parses");
    assert_eq!(parsed.status, 200);
    assert_eq!(parsed.body_offset, head.len() - 4);
    assert_eq!(
        header_value(&parsed.headers, "x-a")
            .unwrap()
            .to_str()
            .unwrap(),
        "1"
    );
    assert_eq!(
        header_value(&parsed.headers, "x-b")
            .unwrap()
            .to_str()
            .unwrap(),
        "2"
    );
    // CRLF status line + LF-only blank line (the pre-fix \r\n\r\n scan
    // missed this shape too: `\r\n\n` contains neither window).
    let head = b"HTTP/1.1 200 OK\r\nX-C: 3\n\nbody";
    let parsed = parse_response_head(head).expect("CRLF lines + LF blank parses");
    assert_eq!(parsed.status, 200);
    assert_eq!(parsed.body_offset, head.len() - 4);
    assert_eq!(
        header_value(&parsed.headers, "x-c")
            .unwrap()
            .to_str()
            .unwrap(),
        "3"
    );
}

#[test]
fn test_parse_response_head_version_token_lenient_like_go() {
    // Round-18 M1 mirror of the client plugin pin: Go ParseHTTPVersion
    // is LENIENT (request.go:819-838) — exact rows HTTP/1.0/1.1, else
    // exactly-8-char `HTTP/X.Y` single ASCII digits. HTTP/9.9, HTTP/0.9,
    // HTTP/1.2 all PARSE (and the round-7-era exact-switch rejection of
    // HTTP/9.9 was a Go-source misreading — RED here). The round-7
    // "HTTP/1.10 is rejected" shape still holds (9th char), as do
    // case/prefix failures.
    for ok in [
        "HTTP/1.0", "HTTP/1.1", "HTTP/9.9", "HTTP/0.9", "HTTP/4.0", "HTTP/1.2", "HTTP/0.0",
    ] {
        let head = format!("{ok} 200 OK\r\n\r\n");
        assert_eq!(
            parse_response_head(head.as_bytes()).unwrap().status,
            200,
            "{ok} must parse (Go ParseHTTPVersion lenient shape)"
        );
    }
    for bad in [
        "HTTP/1.10",
        "HTTP/10.0",
        "HTTP/9.10",
        "FOO",
        "http/1.1",
        "XXXXX9.9",
    ] {
        let head = format!("{bad} 200 OK\r\n\r\n");
        assert!(
            parse_response_head(head.as_bytes()).is_none(),
            "{bad} must fail the whole head (Go ParseHTTPVersion)"
        );
    }
}

#[test]
fn test_parse_response_head_textproto_record_semantics() {
    // Round-18 M4 mirror of the client plugin fix: Go textproto
    // ReadMIMEHeader record semantics (net/textproto/reader.go) now
    // drive the header block — obs-folds merge into the open record
    // instead of failing the head.
    //
    // Legal fold: "X-A: one" + SP-continuation " two" → "one two".
    // RED pre-fix: the old parse trimmed the fold's leading space,
    // read it as a colonless NEW record and returned None (404).
    let head = b"HTTP/1.1 200 OK\r\nX-A: one\r\n two\r\nX-B: y\r\n\r\n";
    let parsed = parse_response_head(head).expect("obs-fold head must parse");
    assert_eq!(parsed.status, 200);
    assert_eq!(
        header_value(&parsed.headers, "x-a")
            .unwrap()
            .to_str()
            .unwrap(),
        "one two",
        "folded continuation joins the value with a single space"
    );
    assert_eq!(
        header_value(&parsed.headers, "x-b")
            .unwrap()
            .to_str()
            .unwrap(),
        "y",
        "a non-fold record after a fold still parses"
    );
    // All-whitespace fold: Go joins ' ' + both-trimmed piece — an empty
    // piece still contributes the ' ' (round-17 R1 semantics), and
    // TrimLeft storage keeps the trailing space.
    let head = b"HTTP/1.1 200 OK\r\nX-A: one\r\n \r\n\r\n";
    let parsed = parse_response_head(head).expect("all-space fold head must parse");
    assert_eq!(
        header_value(&parsed.headers, "x-a")
            .unwrap()
            .to_str()
            .unwrap(),
        "one ",
        "fold of an all-space line stores a trailing space"
    );
    // HTAB-leading fold folds too.
    let head = b"HTTP/1.1 200 OK\r\nX-A: one\r\n\ttwo\r\n\r\n";
    let parsed = parse_response_head(head).expect("HTAB fold head must parse");
    assert_eq!(
        header_value(&parsed.headers, "x-a")
            .unwrap()
            .to_str()
            .unwrap(),
        "one two"
    );
    // The record's own continuation lines and the trailing row keep the
    // value CTL-checked per physical line (fold with CTL → whole-head
    // fail).
    let head = b"HTTP/1.1 200 OK\r\nX-A: one\r\n t\x01wo\r\n\r\n";
    assert!(
        parse_response_head(head).is_none(),
        "CTL byte inside a folded line fails the whole head"
    );
}

#[test]
fn test_parse_response_head_malformed_rows_fail_whole_head() {
    // Round-18 M4 mirror: ANY malformed record fails the WHOLE head
    // (Go ReadMIMEHeader read-time errors) — the old parse silently
    // dropped the bad row and forwarded the degraded head (RED on every
    // shape below: pre-fix each returned Some with the row missing).
    for bad in [
        &b"HTTP/1.1 200 OK\r\nX-No-Colon here\r\n\r\n"[..], // colonless record
        &b"HTTP/1.1 200 OK\r\n: empty-name\r\n\r\n"[..],    // empty name
        &b"HTTP/1.1 200 OK\r\nX@Y: bad name byte\r\n\r\n"[..], // non-token name
        &b"HTTP/1.1 200 OK\r\nX-Y: a\x01b\r\n\r\n"[..],     // CTL in value
        &b"HTTP/1.1 200 OK\r\nX-Y: a\x0bb\r\n\r\n"[..],     // vertical tab in value
        &b"HTTP/1.1 200 OK\r\nX-Y: a\x7fb\r\n\r\n"[..],     // DEL in value
    ] {
        assert!(
            parse_response_head(bad).is_none(),
            "malformed record must fail the whole head: {:?}",
            String::from_utf8_lossy(bad)
        );
    }
    // Fold-first-line (SP/HTAB after the status line with no open
    // record) = Go's initial-line error → whole-head fail.
    let head = b"HTTP/1.1 200 OK\r\n X-Y: leading fold\r\n\r\n";
    assert!(
        parse_response_head(head).is_none(),
        "SP-leading block line fails the head"
    );
    // SPACE-in-name: Go tolerates it stored uncanonicalized (issue
    // 34540) but http::HeaderName cannot represent it — frp-rs fails
    // the head, a documented fail-closed divergence (forwarding a
    // wire-invalid name would only make the h2 peer reject it).
    let head = b"HTTP/1.1 200 OK\r\nX Y: v\r\n\r\n";
    assert!(
        parse_response_head(head).is_none(),
        "SPACE-in-name fails the head (fail-closed)"
    );
    // obs-text (0x80-0xFF) value bytes are legal (Go
    // validHeaderValueByte) and now survive as raw bytes — the old
    // from_str UTF-8 gate silently dropped such rows (RED pre-fix: the
    // head parsed with the row gone).
    let head = b"HTTP/1.1 200 OK\r\nX-Y: caf\xe9\r\n\r\n";
    let parsed = parse_response_head(head).expect("obs-text value must parse");
    assert_eq!(parsed.headers.len(), 1, "obs-text row is kept, not dropped");
    assert_eq!(parsed.headers[0].1.as_bytes(), b"caf\xe9");
}

#[test]
fn test_parse_response_head_content_length_gates() {
    // Round-18 M2 mirror + deviation-3 fix (client plugin parity):
    // fixLength + parseContentLength semantics from net/http/transfer.go.
    //
    // Identical duplicate CL rows (case-variant names included) dedupe
    // to ONE row keeping the FIRST value (Go Issue 16490) — the h2
    // emission copy loop appends parsed rows verbatim, so two rows
    // here would both reach the client.
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\ncontent-length: 5\r\n\r\nbody";
    let parsed = parse_response_head(head).expect("identical dup CL dedupes");
    assert_eq!(parsed.headers.len(), 1, "duplicate CL rows collapse to one");
    assert_eq!(parsed.headers[0].1.to_str().unwrap(), "5");
    // Differing values fail the whole head → the caller's 404 arm.
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nbody";
    assert!(
        parse_response_head(head).is_none(),
        "conflicting duplicate Content-Length fails the whole head"
    );
    // TrimString compare: padded values ("5 " ≡ "5") dedupe cleanly.
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 5 \r\nContent-Length: 5\r\n\r\nbody";
    let parsed = parse_response_head(head).expect("padded dup CL stays legal (TrimString)");
    assert_eq!(parsed.headers.len(), 1);
    // parseContentLength gate (deviation-3): non-numeric, empty, and
    // overflowing values fail the whole head like Go ParseUint
    // (bitSize 63; sign prefixes are NOT legal — the digit gate
    // rejects "+5" the way Go's ParseUint does).
    for bad in [
        &b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nContent-Length:\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nContent-Length: 5x\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nContent-Length: 9223372036854775808\r\n\r\n"[..], // 2^63
    ] {
        assert!(
            parse_response_head(bad).is_none(),
            "garbage Content-Length must fail the whole head: {:?}",
            String::from_utf8_lossy(bad)
        );
    }
    // A padded single row stays legal and parses to the numeric value.
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 5 \r\n\r\nbody";
    let parsed = parse_response_head(head).expect("padded CL stays legal");
    assert_eq!(parsed.headers[0].1.to_str().unwrap(), "5");
    // Duplicate NON-CL rows keep both (only fixLength dedupes).
    let head = b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n";
    let parsed = parse_response_head(head).expect("dup non-CL rows keep both");
    assert_eq!(parsed.headers.len(), 2);
}

#[test]
fn test_extract_basic_auth_headers() {
    // base64("user:pass") = "dXNlcjpwYXNz". An absolute-form h2 request
    // carries its credentials in `proxy-authorization` (Go
    // checkRouteAuthByRequest reads only that header there).
    let mut h = http::HeaderMap::new();
    h.insert(
        "proxy-authorization",
        http::HeaderValue::from_static("Basic dXNlcjpwYXNz"),
    );
    assert_eq!(
        extract_basic_auth_headers(&h),
        Some(("user".into(), "pass".into()))
    );

    // Missing header → None.
    assert_eq!(extract_basic_auth_headers(&http::HeaderMap::new()), None);
    // A plain `authorization` header must NOT authenticate an
    // absolute-form request (Go reads only Proxy-Authorization there).
    let mut h = http::HeaderMap::new();
    h.insert(
        "authorization",
        http::HeaderValue::from_static("Basic dXNlcjpwYXNz"),
    );
    assert_eq!(
        extract_basic_auth_headers(&h),
        None,
        "authorization must not authenticate an absolute-form request"
    );
    // Go ParseBasicAuth parity: the "Basic " prefix matches
    // case-insensitively (strings.EqualFold), the payload is NOT
    // trimmed (StdEncoding rejects whitespace), and a len-4-multiple
    // payload needs exact padding.
    let mut h = http::HeaderMap::new();
    h.insert(
        "proxy-authorization",
        http::HeaderValue::from_static("basic dXNlcjpwYXNz"),
    );
    assert_eq!(
        extract_basic_auth_headers(&h),
        Some(("user".into(), "pass".into())),
        "lowercase 'basic ' must match (Go EqualFold)"
    );
    let mut h = http::HeaderMap::new();
    h.insert(
        "proxy-authorization",
        http::HeaderValue::from_static("Basic  dXNlcjpwYXNz"),
    );
    assert_eq!(
        extract_basic_auth_headers(&h),
        None,
        "payload must not be trimmed (double space fails Go too)"
    );
    let mut h = http::HeaderMap::new();
    h.insert(
        "proxy-authorization",
        http::HeaderValue::from_static("Basic dXNlcjpwYXNz "),
    );
    assert_eq!(
        extract_basic_auth_headers(&h),
        None,
        "trailing space in the payload fails Go StdEncoding too"
    );
    // A multibyte char straddling the 6-byte "Basic " cut must be
    // skipped (get(..6) → None), not panic — h2 allows obs-text bytes
    // in field values, so to_str() can succeed with "abcdeé…".
    let mut h = http::HeaderMap::new();
    h.insert(
        "proxy-authorization",
        http::HeaderValue::from_bytes(&b"abcde\xc3\xa9Basic dXNlcjpwYXNz"[..]).unwrap(),
    );
    assert_eq!(
        extract_basic_auth_headers(&h),
        None,
        "straddling multibyte char must be a non-match, not a panic"
    );
    // Wrong scheme → None.
    let mut h = http::HeaderMap::new();
    h.insert(
        "proxy-authorization",
        http::HeaderValue::from_static("Bearer abc"),
    );
    assert_eq!(extract_basic_auth_headers(&h), None);
    // Decodes but has no colon separator (base64("use") = "dXNl") → None.
    let mut h = http::HeaderMap::new();
    h.insert(
        "proxy-authorization",
        http::HeaderValue::from_static("Basic dXNl"),
    );
    assert_eq!(extract_basic_auth_headers(&h), None);
    // Decodes to non-UTF-8 bytes (base64(0xff) = "/w==") → None.
    let mut h = http::HeaderMap::new();
    h.insert(
        "proxy-authorization",
        http::HeaderValue::from_static("Basic /w=="),
    );
    assert_eq!(extract_basic_auth_headers(&h), None);
    // Not valid base64 → None.
    let mut h = http::HeaderMap::new();
    h.insert(
        "proxy-authorization",
        http::HeaderValue::from_static("Basic !!!"),
    );
    assert_eq!(extract_basic_auth_headers(&h), None);
}

/// Drive a real h2 client/server pair over an in-memory duplex and hand
/// the server-side request to `f`. h2::RecvStream has no public
/// constructor, so `build_http1_request_head` can only be exercised
/// through a live handshake (same pattern as tests/vhost_h2c.rs).
///
/// `end_stream` is pinned on the wire, not left to handshake timing:
/// the client ends the stream with an explicit empty DATA frame and the
/// server task exhausts the body before `f` runs, so `is_end_stream()`
/// is deterministic on both sides (whether the HEADERS-frame END_STREAM
/// flag is observable at `accept()` time was a CI race). Both halves
/// are kept alive while `f` runs: dropping `respond` (SendResponse),
/// the connection, or the client's send half resets the stream, which
/// flips `is_end_stream()` on the server side and would mask the
/// branch under test — the connection survives in a driver task that
/// keeps polling it until the client closes.
async fn with_h2_request(
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    end_stream: bool,
    f: impl FnOnce(&http::Request<h2::RecvStream>),
) {
    let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
    let server_task = tokio::spawn(async move {
        let mut conn = h2::server::handshake(server_io)
            .await
            .expect("server handshake");
        let (mut request, respond) = conn.accept().await.expect("accept").expect("request");
        if end_stream {
            // Exhaust the body while polling the connection: the
            // RecvStream only observes stream state — the connection
            // drives the codec.
            tokio::select! {
                _ = async {
                    while matches!(request.body_mut().data().await, Some(Ok(_))) {}
                } => {}
                _ = conn.accept() => {
                    panic!("server conn ended before the request body drained")
                }
            }
        }
        let driver = tokio::spawn(async move { while let Some(Ok(_)) = conn.accept().await {} });
        (request, respond, driver)
    });
    let (mut client, client_conn) = h2::client::handshake(client_io)
        .await
        .expect("client handshake");
    tokio::spawn(async move {
        let _ = client_conn.await;
    });
    client.clone().ready().await.expect("client ready");

    let mut builder = http::Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let (response_fut, mut stream) = client
        .send_request(builder.body(()).unwrap(), false)
        .expect("send_request");
    if end_stream {
        // Empty DATA frame with END_STREAM set: the end marker goes out
        // unconditionally (an end flag riding on HEADERS alone was not
        // reliably visible at the server's accept()).
        stream
            .send_data(Bytes::new(), true)
            .expect("send end-of-stream frame");
    }
    let (request, respond, _driver) = server_task.await.expect("server task");
    let _respond = respond; // keep the server send half open while f runs
    let _stream = stream; // keep the client send half open while f runs
    let _response_fut = response_fut;
    f(&request);
}

#[tokio::test]
async fn test_build_http1_request_head_end_stream() {
    with_h2_request(
        "GET",
        "http://h2c.example.com/",
        &[
            ("x-custom", "v1"),
            ("x-second", "two"),
            // Round-18 review pin (Go httputil.hopHeaders): a client's
            // hop-by-hop fields must never reach the provider backend —
            // pre-fix the server list had only 5 entries, so
            // proxy-authorization (Go's ReverseProxy strips it from
            // `outreq.Header` before the RoundTrip), proxy-authenticate,
            // te and trailer were all forwarded (RED pre-fix). The h2
            // client accepts `te` only with the exactly-"trailers" value
            // (h2 0.4 streams/send.rs check_headers), so all four are
            // sendable.
            ("proxy-authorization", "Basic dXNlcjpwYXNz"),
            ("proxy-authenticate", "Basic realm=\"Restricted\""),
            ("te", "trailers"),
            ("trailer", "X-Checksum"),
        ],
        true,
        |req| {
            let head = build_http1_request_head(req);
            let head_text = String::from_utf8_lossy(&head);
            assert!(
                head_text.starts_with("GET / HTTP/1.1\r\n"),
                "head: {head_text}"
            );
            assert!(
                head_text.contains("Host: h2c.example.com\r\n"),
                "head: {head_text}"
            );
            assert!(head_text.contains("x-custom: v1\r\n"), "head: {head_text}");
            assert!(head_text.contains("x-second: two\r\n"), "head: {head_text}");
            // Round-18: a zero-length GET emits NO Content-Length line
            // (Go shouldSendContentLength, transfer.go:254-276 — GET/HEAD
            // are the two methods that omit it). Pre-fix frp-rs always
            // synthesized `Content-Length: 0` here.
            assert!(
                !head_text.contains("Content-Length"),
                "a zero-length GET must not carry Content-Length: {head_text}"
            );
            // ... and no Trailer line either: the announcement belongs to
            // the chunked arm only (this request declares one, and it
            // must still be dropped with the hop-by-hop `trailer` row).
            assert!(
                !head_text.contains("Trailer:"),
                "the GET end-stream arm must not announce trailers: {head_text}"
            );
            for line in [
                "\r\nproxy-authorization: Basic dXNlcjpwYXNz",
                "\r\nproxy-authenticate: Basic realm=\"Restricted\"",
                "\r\nte: trailers",
                "\r\ntrailer: X-Checksum",
            ] {
                assert!(
                    !head_text.contains(line),
                    "hop-by-hop line {line:?} must not reach the backend: {head_text}"
                );
            }
            assert!(
                head_text.ends_with("\r\n"),
                "head must end with the blank line: {head_text}"
            );
        },
    )
    .await;
}

#[tokio::test]
async fn test_build_http1_request_head_open_stream_chunked() {
    with_h2_request(
        "POST",
        "http://h2c.example.com/submit?q=1",
        &[],
        false,
        |req| {
            let head = build_http1_request_head(req);
            let head_text = String::from_utf8_lossy(&head);
            assert!(
                head_text.starts_with("POST /submit?q=1 HTTP/1.1\r\n"),
                "path_and_query must be preserved: {head_text}"
            );
            assert!(
                head_text.contains("Host: h2c.example.com\r\n"),
                "head: {head_text}"
            );
            assert!(
                head_text.contains("Transfer-Encoding: chunked\r\n"),
                "open stream must be chunked-framed: {head_text}"
            );
            assert!(
                !head_text.contains("Content-Length"),
                "no content length for an open stream: {head_text}"
            );
        },
    )
    .await;
}

/// Round-18 pin (Go `shouldSendContentLength`, transfer.go:254-276): a
/// zero-length body still announces `Content-Length: 0` for every method
/// EXCEPT GET/HEAD — POST/PUT/PATCH hit the explicit branch, and any other
/// method (DELETE, OPTIONS, a custom verb) falls through the
/// identity-coded zero-length arm and gets the line too.
#[tokio::test]
async fn test_build_http1_request_head_end_stream_non_get_keeps_content_length_zero() {
    for method in ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "PROPFIND"] {
        with_h2_request(method, "http://h2c.example.com/", &[], true, |req| {
            let head = build_http1_request_head(req);
            let head_text = String::from_utf8_lossy(&head);
            assert!(
                head_text.contains("Content-Length: 0\r\n"),
                "{method} with a zero-length body keeps Content-Length: 0: {head_text}"
            );
            assert!(
                !head_text.contains("Transfer-Encoding"),
                "{method} must not be chunked-framed: {head_text}"
            );
        })
        .await;
    }
}

/// Round-18 pin: the chunked arm re-announces the request trailer keys as
/// a canonical `Trailer:` line right after `Transfer-Encoding: chunked`
/// (Go transferWriter.writeHeader, transfer.go:310-332) — split on `,`,
/// trimmed, canonicalized, sorted, joined with no space.
#[tokio::test]
async fn test_build_http1_request_head_chunked_announces_trailers() {
    with_h2_request(
        "POST",
        "http://h2c.example.com/upload",
        &[("trailer", "X-T, b-key")],
        false,
        |req| {
            let head = build_http1_request_head(req);
            let head_text = String::from_utf8_lossy(&head);
            assert!(
                head_text.contains("Transfer-Encoding: chunked\r\nTrailer: B-Key,X-T\r\n"),
                "the Trailer line follows Transfer-Encoding, canonical + sorted + no space: {head_text}"
            );
            assert!(
                !head_text.contains("\r\ntrailer:"),
                "the raw lowercase declaration row stays dropped: {head_text}"
            );
        },
    )
    .await;
}

/// Round-18 pin: the framing names are never announced (Go errors the
/// whole request on them; the fail-closed stand-in drops them), and a
/// declaration that leaves nothing behind emits no Trailer line at all.
#[tokio::test]
async fn test_build_http1_request_head_trailer_framing_names_dropped() {
    with_h2_request(
        "POST",
        "http://h2c.example.com/upload",
        &[("trailer", "Content-Length, Trailer, Transfer-Encoding")],
        false,
        |req| {
            let head = build_http1_request_head(req);
            let head_text = String::from_utf8_lossy(&head);
            assert!(
                head_text.contains("Transfer-Encoding: chunked\r\n"),
                "the body framing is untouched: {head_text}"
            );
            assert!(
                !head_text.contains("Trailer:"),
                "no announcement survives the filter: {head_text}"
            );
        },
    )
    .await;
}

/// Round-18 pin: every forwarded header VALUE is trimmed of ASCII SP/HTAB
/// on both ends (Go http.Transport writes `outreq.Header` through
/// textproto.TrimString via Header.WriteSubset), while the header NAME is
/// forwarded verbatim.
#[tokio::test]
async fn test_build_http1_request_head_trims_forwarded_values() {
    with_h2_request(
        "GET",
        "http://h2c.example.com/",
        &[("x-pad", "  abc  "), ("x-tab", "\tabc\t")],
        true,
        |req| {
            let head = build_http1_request_head(req);
            let head_text = String::from_utf8_lossy(&head);
            assert!(
                head_text.contains("x-pad: abc\r\n"),
                "SP-padded value must be trimmed: {head_text:?}"
            );
            assert!(
                head_text.contains("x-tab: abc\r\n"),
                "HTAB-padded value must be trimmed: {head_text:?}"
            );
        },
    )
    .await;
}

#[test]
fn test_is_absolute_form_target() {
    // Path-form targets (the normal h2 case — the :scheme/:authority
    // pseudo-headers are irrelevant) → origin-form.
    assert!(!is_absolute_form_target("/"));
    assert!(!is_absolute_form_target("/secret?q=1"));
    assert!(!is_absolute_form_target("/pa:th"));
    // Absolute-form: ":path" itself starts with "scheme://authority".
    assert!(is_absolute_form_target("http://h2c.example.com/secret"));
    assert!(is_absolute_form_target("https://example.com/"));
    // A network-path reference has no scheme and stays origin-form
    // under ParseRequestURI's viaRequest gate (go1.22 net/url/url.go).
    assert!(!is_absolute_form_target("//example.com/secret"));
    // Scheme rules: must start with a letter; the authority must be
    // non-empty ("http:///x" → URL.Host == "").
    assert!(!is_absolute_form_target("1a://x/y"));
    assert!(!is_absolute_form_target("http:///x"));
    assert!(!is_absolute_form_target("http:opaque"));
    assert!(!is_absolute_form_target(""));
}

#[test]
fn test_h2_select_auth_fallbacks() {
    // Absolute-form: valid Proxy-Authorization authenticates.
    let mut h = http::HeaderMap::new();
    h.insert(
        "proxy-authorization",
        http::HeaderValue::from_static("Basic dXNlcjpwYXNz"),
    );
    assert_eq!(
        h2_select_auth(&h, true),
        (Some(("user".into(), "pass".into())), None)
    );
    // Absolute-form: malformed Proxy-Authorization → empty user bucket,
    // NO Authorization fallback (Go getRequestRouteUser ParseBasicAuth
    // failure branch).
    let mut h = http::HeaderMap::new();
    h.insert(
        "proxy-authorization",
        http::HeaderValue::from_static("Basic !!!"),
    );
    h.insert(
        "authorization",
        http::HeaderValue::from_static("Basic dXNlcjpwYXNz"),
    );
    assert_eq!(h2_select_auth(&h, true), (None, Some(String::new())));
    // Absolute-form: Proxy-Authorization ABSENT → routing falls back to
    // the Authorization username (Go `proxyAuth == ""` branch).
    let mut h = http::HeaderMap::new();
    h.insert(
        "authorization",
        http::HeaderValue::from_static("Basic dXNlcjpwYXNz"),
    );
    assert_eq!(h2_select_auth(&h, true), (None, Some("user".into())));
    // Absolute-form with nothing → (None, None) ≡ Go's "" bucket.
    assert_eq!(h2_select_auth(&http::HeaderMap::new(), true), (None, None));
    // Origin-form: credentials come from Authorization; Proxy-
    // Authorization is entirely ignored (Go checkRouteAuthByRequest
    // req.BasicAuth() branch).
    let mut h = http::HeaderMap::new();
    h.insert(
        "authorization",
        http::HeaderValue::from_static("Basic dXNlcjpwYXNz"),
    );
    h.insert(
        "proxy-authorization",
        http::HeaderValue::from_static("Basic dXNlcjpwYXNz"),
    );
    assert_eq!(
        h2_select_auth(&h, false),
        (Some(("user".into(), "pass".into())), None)
    );
    // Origin-form with no Authorization → (None, None) → "" bucket.
    let mut h = http::HeaderMap::new();
    h.insert(
        "proxy-authorization",
        http::HeaderValue::from_static("Basic dXNlcjpwYXNz"),
    );
    assert_eq!(h2_select_auth(&h, false), (None, None));
    // Origin-form with malformed Authorization → (None, None): the
    // failed parse yields "" for both auth and routing (Go BasicAuth
    // returns "" on failure).
    let mut h = http::HeaderMap::new();
    h.insert("authorization", http::HeaderValue::from_static("Basic !!!"));
    assert_eq!(h2_select_auth(&h, false), (None, None));
}

#[tokio::test]
async fn test_h2_select_auth_origin_form_authorization() {
    // A real h2 GET always carries :scheme/:authority pseudo-headers,
    // but the :path is path-form "/secret" — Go builds the URL from
    // :path alone → req.URL.Host == "" → origin-form → the
    // `authorization` header authenticates (and a failure would answer
    // 401 + WWW-Authenticate, not 407). This pins the round-8 MEDIUM
    // fix: the old code read Proxy-Authorization on EVERY h2 request
    // and 407'd origin-form requests.
    with_h2_request(
        "GET",
        "http://h2c.example.com/secret",
        &[("authorization", "Basic dXNlcjpwYXNz")],
        true,
        |req| {
            assert!(
                !h2_request_is_absolute_form(req),
                "path-form :path must be origin-form"
            );
            let (auth, route_user) =
                h2_select_auth(req.headers(), h2_request_is_absolute_form(req));
            assert_eq!(auth, Some(("user".to_string(), "pass".to_string())));
            assert_eq!(route_user, None);
        },
    )
    .await;
}

#[tokio::test]
async fn test_h2_select_auth_connect_proxy_authorization() {
    // CONNECT builds URL{Host: :authority} in Go's h2 server →
    // absolute-form → Proxy-Authorization authenticates. The h2 client
    // sends no :path/:scheme for CONNECT and the server-side Uri is
    // authority-form (h2 0.4.18 Pseudo::request / convert_poll_message).
    with_h2_request(
        "CONNECT",
        "example.com:443",
        &[("proxy-authorization", "Basic dXNlcjpwYXNz")],
        true,
        |req| {
            assert!(
                h2_request_is_absolute_form(req),
                "CONNECT must be absolute-form"
            );
            let (auth, route_user) = h2_select_auth(req.headers(), true);
            assert_eq!(auth, Some(("user".to_string(), "pass".to_string())));
            assert_eq!(route_user, None);
        },
    )
    .await;
}

#[tokio::test]
async fn test_chunked_body_eof_mid_chunk() {
    // A backend chunk stream that ends mid-chunk (declared size larger
    // than the remaining bytes) must fail with UnexpectedEof — never
    // hang, loop, or panic (round-15 review flagged missing coverage).
    // This pin drives the BodyReader directly; the WALKER-level
    // consequence of this error is the round-18 M3 abort (the walker
    // used to swallow it as a clean end — Go copyResponse aborts mid-
    // body: httputil/reverseproxy.go ErrAbortHandler, h2_bundle.go
    // handlerPanicRST), pinned e2e by
    // `test_h2_backend_truncated_chunked_body_resets_stream` below.
    let data: &[u8] = b"5\r\nabc";
    let mut src = data;
    let mut reader = BodyReader::new(&mut src, &[], None);
    assert_eq!(
        reader
            .read_line()
            .await
            .expect("chunk size line")
            .as_slice(),
        b"5\r\n"
    );
    // Streaming `take_chunk` delivers the 3 available bytes first, then
    // fails with UnexpectedEof when the remaining 2 bytes never arrive.
    let got = reader.take_chunk(5).await.expect("first 3 bytes available");
    assert_eq!(got.as_ref(), b"abc");
    let err = reader
        .take_chunk(5 - got.len())
        .await
        .expect_err("declared 5 bytes, only 3 arrive");
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    // The post-chunk terminator read sees the same clean EOF.
    let mut term = [0u8; 2];
    let err = reader
        .fill_exact(&mut term)
        .await
        .expect_err("no terminator bytes after the truncation");
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
}

/// Mock backend response reader for the FIX-1/FIX-2 unit pins: serves
/// `head` bytes, then PANICS on any further poll. The pre-FIX-1 relay
/// read a never-arriving body after a HEAD/204/304 head (the hang under
/// test) — a reader that just returns EOF would let the old code break
/// out of its body loop and end the stream, passing the pin; a panic
/// makes the regression a deterministic test failure.
struct HeadThenPanicMock {
    data: &'static [u8],
}

impl HeadThenPanicMock {
    fn new(data: &'static [u8]) -> Self {
        Self { data }
    }
}

impl tokio::io::AsyncRead for HeadThenPanicMock {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.data.is_empty() {
            panic!(
                "mock backend polled after its head bytes were consumed — \
                 a response-body leg must not run for HEAD/204/304 (FIX 1)"
            );
        }
        let n = self.data.len().min(buf.remaining());
        buf.put_slice(&self.data[..n]);
        self.data = &self.data[n..];
        std::task::Poll::Ready(Ok(()))
    }
}

/// EOF-from-the-start backend — a `0` read is the clean-EOF signal
/// `read_until_head_from` maps to `HeadReadError::Closed`.
struct EofMock;

impl tokio::io::AsyncRead for EofMock {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// Slice-then-EOF backend: serves `data` then a clean 0 — the staged
/// "backend died after N bytes" shape the round-18 M3 truncation pins
/// need (HeadThenPanicMock panics on any post-head poll and EofMock
/// carries no bytes at all).
struct SliceMock {
    data: &'static [u8],
}

impl SliceMock {
    fn new(data: &'static [u8]) -> Self {
        Self { data }
    }
}

impl tokio::io::AsyncRead for SliceMock {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.data.is_empty() {
            return std::task::Poll::Ready(Ok(())); // clean EOF
        }
        let n = self.data.len().min(buf.remaining());
        buf.put_slice(&self.data[..n]);
        self.data = &self.data[n..];
        std::task::Poll::Ready(Ok(()))
    }
}

/// Drive one h2 request/response exchange: `serve` runs server-side with
/// the accepted request's `respond` handle and returns the
/// client-observed (status, headers, body). The h2 connection lives in a
/// driver task so the send side flushes while `serve` answers — the
/// `with_h2_request` pattern, extended to full responses.
async fn h2c_test_roundtrip<F, Fut>(method: &str, serve: F) -> (u16, http::HeaderMap, Vec<u8>)
where
    F: FnOnce(SendResponse<Bytes>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<(), h2::Error>> + Send + 'static,
{
    let (status, headers, body, err) = h2c_test_roundtrip_body_err(method, serve).await;
    assert!(
        err.is_none(),
        "clean-backend rounds must end with END_STREAM, got a stream error: {err:?}"
    );
    (status, headers, body)
}

/// Round like [`h2c_test_roundtrip`] but also returns the body-stream
/// error: None = the stream ended cleanly (END_STREAM); Some = the
/// stream was reset — the round-18 M3 mirror pins must SEE the reset,
/// where the 3-tuple roundtrip drain (`while let Some(Ok(chunk))`)
/// treats an aborted stream identically to a clean end.
async fn h2c_test_roundtrip_body_err<F, Fut>(
    method: &str,
    serve: F,
) -> (u16, http::HeaderMap, Vec<u8>, Option<h2::Error>)
where
    F: FnOnce(SendResponse<Bytes>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<(), h2::Error>> + Send + 'static,
{
    let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
    let server_task = tokio::spawn(async move {
        let mut conn = h2::server::handshake(server_io)
            .await
            .expect("server h2 handshake");
        let (request, respond) = conn.accept().await.expect("accept").expect("request");
        let _request = request;
        let driver = tokio::spawn(async move { while let Some(Ok(_)) = conn.accept().await {} });
        let result = serve(respond).await;
        // Response frames written via `respond` only reach the wire when
        // the driver task polls the connection. `serve` can run to
        // completion without yielding (mock backend reads are
        // immediately ready, and h2's send_response/send_data are sync
        // enqueues), in which case the driver never gets polled before
        // the abort below drops the conn with the response still queued
        // — the h2 client then reads a clean EOF and every open stream
        // errors with h2's own "stream closed because of a broken pipe"
        // (proto/streams/state.rs recv_eof). Yield once so the driver
        // flushes the queued response frames into the duplex first.
        tokio::task::yield_now().await;
        driver.abort();
        result
    });
    let (mut client, client_conn) = h2::client::handshake(client_io)
        .await
        .expect("client h2 handshake");
    tokio::spawn(async move {
        let _ = client_conn.await;
    });
    client.clone().ready().await.expect("client ready");

    let request = http::Request::builder()
        .method(method)
        .uri("http://h2c.example.com/")
        .body(())
        .unwrap();
    let (response_fut, stream) = client.send_request(request, true).expect("send_request");
    let _stream = stream; // keep the client send half open while the server answers
    let response = response_fut.await.expect("h2 response head");
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let mut body = Vec::new();
    let mut recv = response.into_body();
    // Error-distinguishing drain: Some(Err) = the server reset the
    // stream (the M3 pins); None = clean END_STREAM.
    let mut stream_err: Option<h2::Error> = None;
    loop {
        match recv.data().await {
            Some(Ok(chunk)) => body.extend_from_slice(&chunk),
            Some(Err(e)) => {
                stream_err = Some(e);
                break;
            }
            None => break,
        }
    }
    server_task
        .await
        .expect("server task panicked")
        .expect("serve returned an error");
    (status, headers, body, stream_err)
}

#[tokio::test]
async fn test_h2_head_204_304_end_stream_without_body_legs() {
    // FIX 1 regression: a backend that DECLARES a Content-Length on a
    // HEAD / 204 / 304 answer and holds the connection open never sends
    // the declared body bytes (a HEAD response has no body by
    // definition; 204/304 have none by RFC) — the old relay parked its
    // body leg forever (read_exact_into on the length class, the
    // read-to-EOF leg on the no-length class). The relay must end the
    // stream with the response head; the panicking mock turns the
    // pre-fix read into a test failure instead of a hang.
    //
    // HEAD → 200 keeps its truthful Content-Length (it describes the
    // GET the client would receive).
    let (status, headers, body) = h2c_test_roundtrip("HEAD", |respond| async move {
        let mut respond = respond;
        let mut backend = HeadThenPanicMock::new(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n");
        stream_h2_response(&mut backend, &mut respond, None, true, "").await
    })
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        headers.get("content-length").and_then(|v| v.to_str().ok()),
        Some("100"),
        "a HEAD response keeps the declared Content-Length"
    );
    assert!(body.is_empty(), "a HEAD response must have no DATA body");

    // 204 with a declared (lying) Content-Length — the CL body-leg shape.
    let (status, headers, body) = h2c_test_roundtrip("GET", |respond| async move {
        let mut respond = respond;
        let mut backend =
            HeadThenPanicMock::new(b"HTTP/1.1 204 No Content\r\nContent-Length: 50\r\n\r\n");
        stream_h2_response(&mut backend, &mut respond, None, false, "").await
    })
    .await;
    assert_eq!(status, 204);
    assert!(
        !headers.contains_key("content-length"),
        "204 must not carry Content-Length (RFC 9113 §8.6.1)"
    );
    assert!(body.is_empty());

    // 304 with NO length framing — the read-to-EOF body-leg shape.
    let (status, headers, body) = h2c_test_roundtrip("GET", |respond| async move {
        let mut respond = respond;
        let mut backend = HeadThenPanicMock::new(b"HTTP/1.1 304 Not Modified\r\n\r\n");
        stream_h2_response(&mut backend, &mut respond, None, false, "").await
    })
    .await;
    assert_eq!(status, 304);
    assert!(
        !headers.contains_key("content-length"),
        "304 must not carry Content-Length (Go h1 suppressedHeaders304; the h2 strip is a documented fail-closed divergence — Go's h2 writer passes a declared CL through)"
    );
    assert!(body.is_empty());

    // Round-15: the 204 strip applies to a HEAD request too — RFC 9110
    // §8.6 forbids Content-Length on ANY 204, method notwithstanding
    // (pre-fix: `if !is_head` kept the header on a HEAD + 204 answer).
    // A HEAD 200 keeps its truthful CL (first pin above); a HEAD 204
    // must not.
    let (status, headers, body) = h2c_test_roundtrip("HEAD", |respond| async move {
        let mut respond = respond;
        let mut backend =
            HeadThenPanicMock::new(b"HTTP/1.1 204 No Content\r\nContent-Length: 50\r\n\r\n");
        stream_h2_response(&mut backend, &mut respond, None, true, "").await
    })
    .await;
    assert_eq!(status, 204);
    assert!(
        !headers.contains_key("content-length"),
        "204 must not carry Content-Length even for HEAD (RFC 9110 §8.6)"
    );
    assert!(body.is_empty());
}

#[tokio::test]
async fn test_h2_backend_failures_answer_404_with_page() {
    let custom_page = "<html><body>custom 404</body></html>";
    let (status, headers, body) = h2c_test_roundtrip("GET", move |respond| async move {
        let mut respond = respond;
        stream_h2_response(&mut EofMock, &mut respond, None, false, custom_page).await
    })
    .await;
    assert_eq!(status, 404, "backend close before the head → Go 404 class");
    assert_eq!(
        headers.get("content-type").and_then(|v| v.to_str().ok()),
        Some("text/html")
    );
    assert_eq!(
        body,
        custom_page.as_bytes(),
        "a configured custom_404_page must replace the builtin 404 body \
         (h2c_not_found_body custom branch)"
    );

    let (status, headers, body) = h2c_test_roundtrip("GET", |respond| async move {
        let mut respond = respond;
        let mut backend = HeadThenPanicMock::new(b"not-http\r\n\r\n");
        stream_h2_response(&mut backend, &mut respond, None, false, "").await
    })
    .await;
    assert_eq!(status, 404, "malformed head → Go 404 class");
    assert_eq!(
        headers.get("content-type").and_then(|v| v.to_str().ok()),
        Some("text/html")
    );
    assert_eq!(body, frp_core::bridge::GO_404_NOT_FOUND_BODY.as_bytes());
}

#[tokio::test]
async fn test_h2_error_render_content_type_nosniff_and_default() {
    for (expected, want_body) in [
        (401u16, "Unauthorized\n"),
        (407u16, "Proxy Authentication Required\n"),
    ] {
        let (status, headers, body) = h2c_test_roundtrip("GET", move |respond| {
            let want_body = want_body.to_owned();
            async move {
                let mut respond = respond;
                send_h2_error(
                    &mut respond,
                    expected,
                    &[
                        ("content-type", "text/plain; charset=utf-8"),
                        ("x-content-type-options", "nosniff"),
                    ],
                    Bytes::from(want_body),
                )
                .await
            }
        })
        .await;
        assert_eq!(status, expected);
        assert_eq!(
            headers.get("content-type").and_then(|v| v.to_str().ok()),
            Some("text/plain; charset=utf-8"),
            "the caller's Content-Type must survive (not be text/html)"
        );
        assert_eq!(
            headers
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(body.as_slice(), want_body.as_bytes());
    }
    // The text/html default stays for the 404-page class (no
    // Content-Type passed).
    let (status, headers, body) = h2c_test_roundtrip("GET", |respond| async move {
        let mut respond = respond;
        send_h2_404(&mut respond, "").await
    })
    .await;
    assert_eq!(status, 404);
    assert_eq!(
        headers.get("content-type").and_then(|v| v.to_str().ok()),
        Some("text/html")
    );
    assert_eq!(body, frp_core::bridge::GO_404_NOT_FOUND_BODY.as_bytes());
}

#[tokio::test]
async fn test_h2_backend_obs_fold_head_merges_and_forwards() {
    let (status, headers, body, err) = h2c_test_roundtrip_body_err("GET", |respond| async move {
        let mut respond = respond;
        let mut backend =
            SliceMock::new(b"HTTP/1.1 200 OK\r\nX-A: one\r\n two\r\nContent-Length: 2\r\n\r\nok");
        stream_h2_response(&mut backend, &mut respond, None, false, "").await
    })
    .await;
    assert_eq!(status, 200, "obs-fold head must serve, not 404");
    assert!(err.is_none());
    assert_eq!(
        headers.get("x-a").and_then(|v| v.to_str().ok()),
        Some("one two"),
        "the merged fold value reaches the h2 client"
    );
    assert_eq!(body, b"ok");
}

#[tokio::test]
async fn test_h2_backend_duplicate_rows_all_reach_the_client() {
    let (status, headers, body, err) = h2c_test_roundtrip_body_err("GET", |respond| async move {
        let mut respond = respond;
        let mut backend = SliceMock::new(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\nok",
        );
        stream_h2_response(&mut backend, &mut respond, None, false, "").await
    })
    .await;
    assert_eq!(status, 200);
    assert!(err.is_none());
    let cookies: Vec<&str> = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert_eq!(
        cookies,
        ["a=1", "b=2"],
        "duplicate rows must ALL reach the client"
    );
    assert_eq!(body, b"ok");
}

#[tokio::test]
async fn test_h2_backend_duplicate_content_length_go_fixlength_parity() {
    let (status, headers, body, err) = h2c_test_roundtrip_body_err("GET", |respond| async move {
        let mut respond = respond;
        let mut backend =
            SliceMock::new(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok");
        stream_h2_response(&mut backend, &mut respond, None, false, "").await
    })
    .await;
    assert_eq!(status, 200);
    assert!(err.is_none());
    assert_eq!(body, b"ok");
    assert_eq!(
        headers.get_all("content-length").iter().count(),
        1,
        "identical duplicate CL rows collapse to one on the wire"
    );
    let (status, _headers, _body, _err) =
        h2c_test_roundtrip_body_err("GET", |respond| async move {
            let mut respond = respond;
            let mut backend = SliceMock::new(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello",
            );
            stream_h2_response(&mut backend, &mut respond, None, false, "").await
        })
        .await;
    assert_eq!(
        status, 404,
        "conflicting duplicate Content-Length fails the whole head → Go 404 class"
    );
}

#[tokio::test]
async fn test_h2_backend_garbage_content_length_go_404_class() {
    for staged in [
        &b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\nhi"[..],
        &b"HTTP/1.1 200 OK\r\nContent-Length:\r\n\r\nhi"[..],
    ] {
        let (status, _headers, _body, _err) = h2c_test_roundtrip_body_err("GET", move |respond| {
            let mut backend = SliceMock::new(staged);
            async move {
                let mut respond = respond;
                stream_h2_response(&mut backend, &mut respond, None, false, "").await
            }
        })
        .await;
        assert_eq!(
            status,
            404,
            "garbage Content-Length row fails the whole head: {:?}",
            String::from_utf8_lossy(staged)
        );
    }
    let (status, _headers, body, err) = h2c_test_roundtrip_body_err("GET", |respond| async move {
        let mut respond = respond;
        let mut backend =
            SliceMock::new(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n \r\n\r\nhelloEXTRA");
        stream_h2_response(&mut backend, &mut respond, None, false, "").await
    })
    .await;
    assert_eq!(status, 200, "fold-padded Content-Length stays legal");
    assert!(err.is_none());
    assert_eq!(
        body, b"hello",
        "the declared 5 bytes are the whole body — a re-parsed \"5 \" row would \
         fall back to read-to-EOF and leak the bytes past the declaration"
    );
}

#[tokio::test]
async fn test_h2_backend_truncated_cl_body_resets_stream() {
    let (status, _headers, _body, err) = h2c_test_roundtrip_body_err("GET", |respond| async move {
        let mut respond = respond;
        let mut backend = SliceMock::new(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhi");
        stream_h2_response(&mut backend, &mut respond, None, false, "").await
    })
    .await;
    assert_eq!(status, 200, "the head itself is valid and served");
    assert!(
        err.is_some(),
        "a Content-Length-bounded body cut short must reset the stream, not end clean"
    );
}

#[tokio::test]
async fn test_h2_backend_truncated_chunked_body_resets_stream() {
    let (status, _headers, _body, err) = h2c_test_roundtrip_body_err("GET", |respond| async move {
        let mut respond = respond;
        let mut backend =
            SliceMock::new(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhe");
        stream_h2_response(&mut backend, &mut respond, None, false, "").await
    })
    .await;
    assert_eq!(status, 200, "the head itself is valid and served");
    assert!(
        err.is_some(),
        "a chunked body cut mid-chunk must reset the stream, not end clean"
    );
}

/// Backpressure regression test: when the h2c client stops releasing
/// flow-control capacity, `stream_h2_response` must park in `poll_capacity`
/// and apply end-to-end backpressure to the backend duplex instead of
/// buffering the entire 1 MiB response into `h2`'s send queue.
#[tokio::test]
async fn test_h2c_response_respects_peer_flow_control_backpressure() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    const TOTAL: usize = 1024 * 1024;
    const SLICE: usize = 16 * 1024;

    for chunked in [false, true] {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (mut backend_w, mut backend_r) = tokio::io::duplex(32 * 1024);
        let written = Arc::new(AtomicUsize::new(0));
        let written_bg = written.clone();

        let backend_task = tokio::spawn(async move {
            let head = if chunked {
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_string()
            } else {
                format!("HTTP/1.1 200 OK\r\nContent-Length: {TOTAL}\r\n\r\n")
            };
            backend_w.write_all(head.as_bytes()).await.unwrap();
            let mut sent = 0usize;
            let mut block = vec![0u8; SLICE];
            while sent < TOTAL {
                let n = SLICE.min(TOTAL - sent);
                block[..n].fill((sent / SLICE) as u8);
                if chunked {
                    let hdr = format!("{n:X}\r\n");
                    backend_w.write_all(hdr.as_bytes()).await.unwrap();
                    backend_w.write_all(&block[..n]).await.unwrap();
                    backend_w.write_all(b"\r\n").await.unwrap();
                } else {
                    backend_w.write_all(&block[..n]).await.unwrap();
                }
                sent += n;
                written_bg.store(sent, Ordering::SeqCst);
            }
            if chunked {
                backend_w.write_all(b"0\r\n\r\n").await.unwrap();
            }
            backend_w.shutdown().await.unwrap();
        });

        let srv_task = tokio::spawn(async move {
            let mut conn = h2::server::Builder::new()
                .max_frame_size(H2C_MAX_FRAME_SIZE)
                .handshake(server_io)
                .await
                .unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            let _ = req;
            let driver = tokio::spawn(async move { while conn.accept().await.is_some() {} });
            stream_h2_response(&mut backend_r, &mut respond, None, false, "")
                .await
                .unwrap();
            let _ = driver.await;
        });

        let (mut send_req, conn) = h2::client::Builder::new()
            .initial_window_size(65_535)
            .initial_connection_window_size(65_535)
            .handshake::<_, Bytes>(client_io)
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = http::Request::builder()
            .method("GET")
            .uri("http://example.com/large")
            .body(())
            .unwrap();
        let (resp_fut, _send_body) = send_req.send_request(req, true).unwrap();
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);
        let mut body = resp.into_body();

        // Read first chunk WITHOUT calling release_capacity so the peer's
        // 64 KiB stream window drains and stalls further writes.
        let mut received = Vec::with_capacity(TOTAL);
        let first = body.data().await.unwrap().unwrap();
        received.extend_from_slice(&first);

        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let pushed_while_stalled = written.load(Ordering::SeqCst);
        assert!(
            pushed_while_stalled < TOTAL / 2,
            "chunked={chunked}: backend must be backpressured when peer window is 0 \
             (pushed {pushed_while_stalled} of {TOTAL} bytes)"
        );

        // Release capacity and drain the rest of the 1 MiB response.
        body.flow_control().release_capacity(first.len()).unwrap();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            let len = chunk.len();
            received.extend_from_slice(&chunk);
            body.flow_control().release_capacity(len).unwrap();
        }

        assert_eq!(received.len(), TOTAL);
        for (i, slice) in received.chunks(SLICE).enumerate() {
            assert!(
                slice.iter().all(|&b| b == i as u8),
                "chunked={chunked}: byte corruption in slice {i}"
            );
        }
        drop(body);
        drop(_send_body);
        drop(send_req);
        tokio::time::timeout(std::time::Duration::from_secs(5), backend_task)
            .await
            .expect("backend task timed out")
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), srv_task)
            .await
            .expect("server task timed out")
            .unwrap();
    }
}

/// Regression test (Round 1 review P1): `BodyReader::read_line` must stop
/// at the first `\n` in wire order even when `\r\n` appears later in the
/// same buffer, so mixed LF/CRLF chunk-size lines and trailer fields parse
/// intact instead of swallowing following lines.
#[tokio::test]
async fn test_h2c_chunked_mixed_lf_crlf_lines_and_trailers() {
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let srv_task = tokio::spawn(async move {
        let mut conn = h2::server::Builder::new()
            .handshake(server_io)
            .await
            .unwrap();
        let (_req, mut respond) = conn.accept().await.unwrap().unwrap();
        let driver = tokio::spawn(async move { while conn.accept().await.is_some() {} });
        let mut backend = SliceMock::new(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\nhello\r\n0\r\nX-A: 1\nX-B: 2\r\n\r\n",
        );
        stream_h2_response(&mut backend, &mut respond, None, false, "")
            .await
            .unwrap();
        let _ = driver.await;
    });

    let (mut send_req, conn) = h2::client::handshake(client_io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::builder()
        .method("GET")
        .uri("http://example.com/")
        .body(())
        .unwrap();
    let (resp_fut, _send_body) = send_req.send_request(req, true).unwrap();
    let resp = resp_fut.await.unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
    let mut body = resp.into_body();
    let mut data = Vec::new();
    while let Some(chunk) = body.data().await {
        data.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(data, b"hello");
    let trailers = body.trailers().await.unwrap().expect("expected trailers");
    assert_eq!(trailers.get("x-a").unwrap(), "1");
    assert_eq!(trailers.get("x-b").unwrap(), "2");
    drop(body);
    drop(_send_body);
    drop(send_req);
    tokio::time::timeout(std::time::Duration::from_secs(5), srv_task)
        .await
        .expect("server task timed out")
        .unwrap();
}

/// Regression test (Round 1 review P1): `read_line` must accept a line of
/// exactly `MAX_CHUNK_SIZE` bytes ending in `\n` and reject an unterminated
/// `MAX_CHUNK_SIZE`-byte prefix immediately without over-buffering.
#[tokio::test]
async fn test_h2c_body_reader_line_limit_exact_boundary() {
    let mut exact = vec![b'a'; MAX_CHUNK_SIZE - 1];
    exact.push(b'\n');
    let mut mock_ok = std::io::Cursor::new(exact);
    let mut r_ok = BodyReader::new(&mut mock_ok, &[], None);
    let line = r_ok.read_line().await.unwrap();
    assert_eq!(line.len(), MAX_CHUNK_SIZE);

    let mut too_long = vec![b'a'; MAX_CHUNK_SIZE];
    too_long.push(b'\n');
    let mut mock_err = std::io::Cursor::new(too_long);
    let mut r_err = BodyReader::new(&mut mock_err, &[], None);
    let err = r_err.read_line().await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn test_build_h2c_http1_request_head_matches_legacy_pipeline() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 43210);
    let empty_compiled = crate::vhost::PrecompiledRequestHeaders::compile(&[]);
    let override_pairs = [
        ("x-forwarded-for".to_string(), "10.0.0.1".to_string()),
        ("host".to_string(), "override.internal".to_string()),
        ("transfer-encoding".to_string(), "identity".to_string()),
        ("x-custom".to_string(), "yes".to_string()),
    ];
    let compiled_overrides = crate::vhost::PrecompiledRequestHeaders::compile(&override_pairs);

    type H2Case<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)], bool);
    let cases: [H2Case<'_>; 3] = [
        (
            "GET",
            "http://h2c.example.com/v1/items?a=1",
            &[("x-pad", "  abc "), ("x-forwarded-host", "spoofed")],
            true,
        ),
        (
            "POST",
            "http://h2c.example.com/submit",
            &[("x-forwarded-for", "1.1.1.1"), ("forwarded", "for=9.9.9.9")],
            true,
        ),
        (
            "POST",
            "http://h2c.example.com:8443/upload",
            &[
                ("trailer", "x-checksum, x-sig"),
                ("x-forwarded-for", "1.1.1.1"),
                ("x-forwarded-for", "2.2.2.2"),
                ("x-forwarded-proto", "https"),
                ("x-custom", "inbound"),
            ],
            false,
        ),
    ];

    for (method, uri, headers, end_stream) in cases {
        with_h2_request(method, uri, headers, end_stream, |req| {
            let auth = req.uri().authority().map(|a| a.as_str()).unwrap_or("");
            for rewrite in [None, Some("backend.local")] {
                for compiled in [&empty_compiled, &compiled_overrides] {
                    let single_pass =
                        build_h2c_http1_request_head(req, rewrite, peer, auth, compiled);
                    let legacy = crate::vhost::transform_non_connect_vhost_head(
                        build_http1_request_head(req),
                        rewrite,
                        peer,
                        auth,
                        compiled,
                    )
                    .expect("legacy pipeline");
                    assert_eq!(
                        String::from_utf8_lossy(&single_pass),
                        String::from_utf8_lossy(&legacy),
                        "mismatch for {method} {uri} rewrite={rewrite:?}"
                    );
                }
            }
        })
        .await;
    }
}
