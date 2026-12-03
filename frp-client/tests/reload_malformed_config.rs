//! Audit round-10 coverage gap C: the frpc reload path with a MALFORMED
//! config must hit the Err arm and keep the old config serving.
//!
//! The rejected arm lives at frp-client/src/service/reload_apply.rs:100-118
//! (`reload_from_sources`): `load_client_config_with_presence(...).map_err(|e|
//! format!("failed to load config: {e}"))` — the load failure propagates
//! BEFORE any mutation, so `self.cfg`/`self.proxies` are untouched,
//! `reload::do_reload` never runs, and the previously running proxies keep
//! serving. (frp-client/src/reload.rs:517-524 is a DIFFERENT arm: the no-changes shortcut
//! for a config that *loaded fine*.)
//!
//! Observability note: `Service::request_reload()` (the SIGUSR1 path) drops
//! the reply oneshot (`frp-client/src/service/reload_apply.rs:30-33`), so the Err *string* is only
//! observable on the admin-API path, where the requester waits on the reply
//! (`admin.rs reload_and_wait` → HTTP 400 with the Err text). Both sides of
//! the gap are covered here:
//!
//! 1. `reload_malformed_config_rejected_keeps_old_proxy_serving` (default
//!    features) — drives `request_reload()` with a TOML-syntax-broken file
//!    and with a parseable-but-invalid config (bogus proxy type), then
//!    asserts the pre-reload proxy still answers traffic, the client run
//!    task did not die, and the would-be port change never happened — and
//!    finishes with a VALID reload that DOES apply, proving the reload
//!    machinery itself is alive (the negative results are not vacuous).
//! 2. `reload_malformed_config_admin_api_reports_400_keeps_old_proxy`
//!    (`feature = "admin"`) — drives the same two bad configs through the
//!    real `/api/reload` HTTP endpoint and asserts the 400 body contains
//!    the exact Err-arm text `failed to load config` (plus the validation
//!    reason for the semantic case), with the old proxy still serving and
//!    the client alive afterwards; a well-formed reload through the same
//!    endpoint returns 200 as the positive control.

mod common;

use std::sync::Arc;
use std::time::Duration;

use frp_client::service::Service as ClientService;
use frp_core::config::load_client_config;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use common::{allocate_port, init_tracing, start_echo_server, wait_for_port};

const ECHO_PAYLOAD: &[u8] = b"malformed-reload-echo\n";
const RELOAD_SETTLE: Duration = Duration::from_millis(400);

// ---------------------------------------------------------------------------
// Config writers.
// ---------------------------------------------------------------------------

/// A fully valid config: one tcp proxy `main` (echo backend) on `remote_port`.
/// `web_server_port: Some(p)` adds an `[webServer]` section for the admin API.
fn write_valid_config(
    path: &std::path::Path,
    server_port: u16,
    echo_port: u16,
    remote_port: u16,
    web_server_port: Option<u16>,
) {
    write_valid_config_with_admin_auth(
        path,
        server_port,
        echo_port,
        remote_port,
        web_server_port,
        "",
        "",
    )
}

/// [`write_valid_config`] with `[webServer].user`/`.password`. Both must be
/// non-empty for `apply_admin_auth` to enforce Basic Auth (an empty half keeps
/// auth off), which is what lets the auth-divergence pin observe 401s; when
/// either is empty the emitted config is byte-identical to
/// [`write_valid_config`]'s.
fn write_valid_config_with_admin_auth(
    path: &std::path::Path,
    server_port: u16,
    echo_port: u16,
    remote_port: u16,
    web_server_port: Option<u16>,
    user: &str,
    password: &str,
) {
    let web_server = match web_server_port {
        Some(p) => {
            let mut section = format!("\n[webServer]\naddr = \"127.0.0.1\"\nport = {p}\n");
            if !user.is_empty() && !password.is_empty() {
                section.push_str(&format!("user = \"{user}\"\npassword = \"{password}\"\n"));
            }
            section
        }
        None => String::new(),
    };
    std::fs::write(
        path,
        format!(
            r#"serverAddr = "127.0.0.1"
serverPort = {server_port}
loginFailExit = false
token = "reload-malformed-token"

[transport]
tcpMux = false

[[proxies]]
name = "main"
type = "tcp"
localIp = "127.0.0.1"
localPort = {echo_port}
remotePort = {remote_port}
{web_server}"#
        ),
    )
    .expect("write config");
}

/// Syntax-broken TOML: the bare-key line `this is not valid toml ...` makes
/// the file unparseable, so `load_client_config` fails with a parse error
/// (never reaches deserialization/validation).
fn write_malformed_toml(path: &std::path::Path) {
    std::fs::write(
        path,
        "serverAddr = \"127.0.0.1\"\n\
         serverPort = 12345\n\
         token = \"reload-malformed-token\"\n\
         this is not valid toml [[[proxies]\n",
    )
    .expect("write malformed config");
}

/// Parseable TOML, semantically invalid: `type = "bogus-proxy-type"` is
/// rejected by `validate_proxy_configs` (frp-core/src/config/loader.rs:1344-1350) inside
/// `load_client_config` — this is the failure `validate_client_config`
/// reports, independent of the `strict` flag. Carries `remote_port` so a
/// buggy partial-apply would be observable (the proxy would move ports).
fn write_invalid_proxy_type_config(
    path: &std::path::Path,
    server_port: u16,
    echo_port: u16,
    remote_port: u16,
) {
    std::fs::write(
        path,
        format!(
            r#"serverAddr = "127.0.0.1"
serverPort = {server_port}
loginFailExit = false
token = "reload-malformed-token"

[transport]
tcpMux = false

[[proxies]]
name = "main"
type = "bogus-proxy-type"
localIp = "127.0.0.1"
localPort = {echo_port}
remotePort = {remote_port}
"#
        ),
    )
    .expect("write semantically invalid config");
}

/// A valid config plus a top-level key frp does not know. Non-strict loads
/// ignore it (serde's default); a strict load rejects it in
/// `run_strict_check` (frp-core/src/config/strict.rs) with
/// `unknown field "notAKnownFrpKey"`. That makes strict vs non-strict
/// observable from the HTTP status alone: strict -> 400, non-strict -> 200.
#[cfg(feature = "admin")]
fn write_unknown_key_config(
    path: &std::path::Path,
    server_port: u16,
    echo_port: u16,
    remote_port: u16,
    web_server_port: Option<u16>,
) {
    let web_server = match web_server_port {
        Some(p) => format!("\n[webServer]\naddr = \"127.0.0.1\"\nport = {p}\n"),
        None => String::new(),
    };
    std::fs::write(
        path,
        format!(
            r#"serverAddr = "127.0.0.1"
serverPort = {server_port}
loginFailExit = false
token = "reload-malformed-token"

notAKnownFrpKey = "strict-mode-probe"

[transport]
tcpMux = false

[[proxies]]
name = "main"
type = "tcp"
localIp = "127.0.0.1"
localPort = {echo_port}
remotePort = {remote_port}
{web_server}"#
        ),
    )
    .expect("write unknown-key config");
}

// ---------------------------------------------------------------------------
// Small traffic helpers.
// ---------------------------------------------------------------------------

/// Connect to `addr`, send `payload`, read back exactly `payload.len()`
/// echoed bytes. Err on connect/io failure.
async fn echo_roundtrip(addr: std::net::SocketAddr, payload: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    stream.write_all(payload).await?;
    let mut buf = vec![0u8; payload.len()];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Assert one echo roundtrip through the given socket address returns the
/// payload byte-exact.
async fn assert_echo_serving(addr: std::net::SocketAddr, context: &str) {
    let echoed = tokio::time::timeout(Duration::from_secs(5), echo_roundtrip(addr, ECHO_PAYLOAD))
        .await
        .expect(context)
        .expect(context);
    assert_eq!(&echoed, ECHO_PAYLOAD, "echo payload mismatch ({context})");
}

// ---------------------------------------------------------------------------
// Test 1 — signal-path reload (request_reload): the Err arm keeps the old
// config serving and the client alive; a valid reload still applies.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn reload_malformed_config_rejected_keeps_old_proxy_serving() {
    init_tracing();
    let echo_port = allocate_port();
    let server_port = allocate_port();
    let p1 = allocate_port(); // initial remote port
    let p2 = allocate_port(); // port the (invalid then valid) rewrites would move to

    // 1. Echo backend + in-process frps.
    let _echo = start_echo_server(echo_port);
    let _server = common::start_frps(server_port, "reload-malformed-token").await;
    let server_addr: std::net::SocketAddr = format!("127.0.0.1:{server_port}").parse().unwrap();
    wait_for_port(server_addr, Duration::from_secs(5))
        .await
        .expect("server ready");

    // 2. Client started from a valid config file on p1.
    let dir = std::env::temp_dir().join(format!(
        "frp-reload-malformed-signal-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let cfg_path = dir.join("frpc.toml");
    write_valid_config(&cfg_path, server_port, echo_port, p1, None);

    let cfg = load_client_config(cfg_path.to_str().unwrap(), false).expect("load initial config");
    let client = Arc::new(
        ClientService::new(cfg, Some(cfg_path.to_string_lossy().into()))
            .await
            .expect("create client service"),
    );
    let runner = {
        let client = client.clone();
        tokio::spawn(async move {
            let _ = client.run().await;
        })
    };
    let p1_addr: std::net::SocketAddr = format!("127.0.0.1:{p1}").parse().unwrap();
    wait_for_port(p1_addr, Duration::from_secs(15))
        .await
        .expect("initial proxy port ready");
    assert_echo_serving(p1_addr, "baseline echo before any reload").await;

    // 3. Syntax-broken TOML reload: must be rejected before any mutation.
    write_malformed_toml(&cfg_path);
    client.request_reload();
    tokio::time::sleep(RELOAD_SETTLE).await;
    assert!(
        !runner.is_finished(),
        "client run task ended after a reload with a TOML syntax error"
    );
    // The pre-reload proxy still answers traffic (a buggy partial-apply or
    // accept-with-empty-config would have torn the registration down).
    assert_echo_serving(
        p1_addr,
        "old proxy must keep serving after a syntax-error reload",
    )
    .await;

    // 4. Parseable-but-invalid reload (bogus proxy type). If the load
    //    failure were not caught, this config would move the proxy to p2;
    //    the old p1 proxy must keep serving AND p2 must never open.
    write_invalid_proxy_type_config(&cfg_path, server_port, echo_port, p2);
    client.request_reload();
    tokio::time::sleep(RELOAD_SETTLE).await;
    assert!(
        !runner.is_finished(),
        "client run task ended after a reload with an invalid proxy type"
    );
    assert_echo_serving(
        p1_addr,
        "old proxy must keep serving after a validation-error reload",
    )
    .await;
    let p2_addr: std::net::SocketAddr = format!("127.0.0.1:{p2}").parse().unwrap();
    assert!(
        wait_for_port(p2_addr, Duration::from_secs(2))
            .await
            .is_err(),
        "a config rejected at load must not be applied: proxy 'main' moved to p2"
    );

    // 5. Positive control: the reload machinery is alive — a valid rewrite
    //    (same file, proxy moved to p2) DOES apply after the rejected ones.
    write_valid_config(&cfg_path, server_port, echo_port, p2, None);
    client.request_reload();
    wait_for_port(p2_addr, Duration::from_secs(15))
        .await
        .expect("valid reload after the rejected reloads never applied");
    assert_echo_serving(p2_addr, "echo through the validly reloaded proxy (p2)").await;

    client.request_stop();
    tokio::time::timeout(Duration::from_secs(5), runner)
        .await
        .expect("client did not shut down after request_stop")
        .expect("client run() panicked");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Test 2 — admin-path reload (feature "admin"): the requester-visible Err
// arm. POST /api/reload with a malformed config file must answer HTTP 400
// with the exact Err-arm text, and the old proxy must keep serving.
// ---------------------------------------------------------------------------

/// Raw HTTP request to the frpc admin API. `body`, when `Some`, is sent as a
/// JSON body with the matching `Content-Type`/`Content-Length`. Returns the
/// status line and the response body text. Sends no `Authorization` header —
/// the unauthenticated case the auth-divergence pin probes.
#[cfg(feature = "admin")]
async fn admin_request(
    admin_port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> (String, String) {
    admin_request_with_auth(admin_port, method, path, body, None).await
}

/// [`admin_request`] with an optional `Authorization` header value (e.g.
/// `Basic …`). `None` is byte-identical to `admin_request`'s request.
#[cfg(feature = "admin")]
async fn admin_request_with_auth(
    admin_port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
    authorization: Option<&str>,
) -> (String, String) {
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", admin_port))
        .await
        .expect("connect frpc admin server");
    let mut request =
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    if let Some(auth) = authorization {
        request.push_str(&format!("Authorization: {auth}\r\n"));
    }
    match body {
        Some(body) => request.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )),
        None => request.push_str("\r\n"),
    }
    conn.write_all(request.as_bytes())
        .await
        .expect("write admin request");
    let mut raw = Vec::new();
    conn.read_to_end(&mut raw)
        .await
        .expect("read admin response");
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status_line = head.lines().next().unwrap_or("").to_string();
    (status_line, body.to_string())
}

/// Raw HTTP POST /api/reload with an empty JSON body (`{}`). Returns the
/// status line and the response body text.
#[cfg(feature = "admin")]
async fn post_admin_reload(admin_port: u16) -> (String, String) {
    admin_request(admin_port, "POST", "/api/reload", Some("{}")).await
}

#[cfg(feature = "admin")]
#[tokio::test]
async fn reload_malformed_config_admin_api_reports_400_keeps_old_proxy() {
    init_tracing();
    let echo_port = allocate_port();
    let server_port = allocate_port();
    let admin_port = allocate_port();
    let p1 = allocate_port();

    // 1. Echo backend + in-process frps + client with an admin [webServer].
    let _echo = start_echo_server(echo_port);
    let _server = common::start_frps(server_port, "reload-malformed-token").await;
    let server_addr: std::net::SocketAddr = format!("127.0.0.1:{server_port}").parse().unwrap();
    wait_for_port(server_addr, Duration::from_secs(5))
        .await
        .expect("server ready");

    let dir =
        std::env::temp_dir().join(format!("frp-reload-malformed-admin-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let cfg_path = dir.join("frpc.toml");
    write_valid_config(&cfg_path, server_port, echo_port, p1, Some(admin_port));

    let cfg = load_client_config(cfg_path.to_str().unwrap(), false).expect("load initial config");
    let client = Arc::new(
        ClientService::new(cfg, Some(cfg_path.to_string_lossy().into()))
            .await
            .expect("create client service"),
    );
    let runner = {
        let client = client.clone();
        tokio::spawn(async move {
            let _ = client.run().await;
        })
    };
    let p1_addr: std::net::SocketAddr = format!("127.0.0.1:{p1}").parse().unwrap();
    wait_for_port(p1_addr, Duration::from_secs(15))
        .await
        .expect("initial proxy port ready");
    assert_echo_serving(p1_addr, "baseline echo before any reload").await;

    // 2. Admin HTTP server up (spawned at the start of run()).
    let admin_addr: std::net::SocketAddr = format!("127.0.0.1:{admin_port}").parse().unwrap();
    wait_for_port(admin_addr, Duration::from_secs(10))
        .await
        .expect("frpc admin server never came up");

    // 3. Syntax-broken TOML → HTTP 400 with the Err-arm text. The admin
    //    requester waits on the reply oneshot, so the 400 proves the run
    //    loop actually processed the reload and rejected it at load.
    write_malformed_toml(&cfg_path);
    let (status, body) = post_admin_reload(admin_port).await;
    assert!(
        status.contains("400"),
        "syntax-error reload must answer 400, got: {status} / {body}"
    );
    assert!(
        body.contains("failed to load config"),
        "400 body must carry the service.rs Err arm ('failed to load config'), got: {body}"
    );
    assert!(
        !runner.is_finished(),
        "client run task ended after a rejected admin reload"
    );
    assert_echo_serving(
        p1_addr,
        "old proxy must keep serving after a syntax-error admin reload",
    )
    .await;

    // 4. Parseable-but-invalid (bogus proxy type) → 400 with the validation
    //    reason appended after the Err-arm prefix.
    write_invalid_proxy_type_config(&cfg_path, server_port, echo_port, p1);
    let (status, body) = post_admin_reload(admin_port).await;
    assert!(
        status.contains("400"),
        "invalid-proxy-type reload must answer 400, got: {status} / {body}"
    );
    assert!(
        body.contains("failed to load config"),
        "400 body must carry the service.rs Err arm ('failed to load config'), got: {body}"
    );
    assert!(
        body.contains("invalid proxy_type 'bogus-proxy-type'"),
        "400 body must carry the loader validation reason, got: {body}"
    );
    assert!(
        !runner.is_finished(),
        "client run task ended after a rejected admin reload"
    );
    assert_echo_serving(
        p1_addr,
        "old proxy must keep serving after a validation-error admin reload",
    )
    .await;

    // 5. Positive control: an unchanged valid config through the same
    //    endpoint returns 200 (no-changes shortcut in reload.rs).
    write_valid_config(&cfg_path, server_port, echo_port, p1, Some(admin_port));
    let (status, body) = post_admin_reload(admin_port).await;
    assert!(
        status.contains("200"),
        "well-formed reload must answer 200, got: {status} / {body}"
    );
    assert_echo_serving(
        p1_addr,
        "old proxy still serving after the 200 control reload",
    )
    .await;

    client.request_stop();
    tokio::time::timeout(Duration::from_secs(5), runner)
        .await
        .expect("client did not shut down after request_stop")
        .expect("client run() panicked");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Test 3 — the Go-parity reload channel. Go frp v0.71.0 registers GET only
// (`client/api_router.go` at commit 4a23aa18) and its handler reads NO body:
// strict mode comes from `?strictConfig=`, parsed with strconv.ParseBool and
// with the parse error discarded (`client/http/controller.go`), so a garbage
// value is a 200 non-strict, never a 400. frp-rs keeps its JSON-body
// extension (used by frpc's own CLI) and adds the query channel.
//
// Strictness is made observable by an unknown top-level config key: a strict
// reload rejects it with 400 (`unknown field "notAKnownFrpKey"`), a
// non-strict reload ignores it and answers 200 — proving the flag took
// effect rather than only that the request was answered.
// ---------------------------------------------------------------------------

#[cfg(feature = "admin")]
#[tokio::test]
async fn reload_admin_go_query_parity_and_body_extension() {
    init_tracing();
    let echo_port = allocate_port();
    let server_port = allocate_port();
    let admin_port = allocate_port();
    let p1 = allocate_port();

    // 1. Echo backend + in-process frps + client with an admin [webServer].
    let _echo = start_echo_server(echo_port);
    let _server = common::start_frps(server_port, "reload-malformed-token").await;
    let server_addr: std::net::SocketAddr = format!("127.0.0.1:{server_port}").parse().unwrap();
    wait_for_port(server_addr, Duration::from_secs(5))
        .await
        .expect("server ready");

    let dir = std::env::temp_dir().join(format!("frp-reload-admin-parity-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let cfg_path = dir.join("frpc.toml");
    write_valid_config(&cfg_path, server_port, echo_port, p1, Some(admin_port));

    let cfg = load_client_config(cfg_path.to_str().unwrap(), false).expect("load initial config");
    let client = Arc::new(
        ClientService::new(cfg, Some(cfg_path.to_string_lossy().into()))
            .await
            .expect("create client service"),
    );
    let runner = {
        let client = client.clone();
        tokio::spawn(async move {
            let _ = client.run().await;
        })
    };
    let p1_addr: std::net::SocketAddr = format!("127.0.0.1:{p1}").parse().unwrap();
    wait_for_port(p1_addr, Duration::from_secs(15))
        .await
        .expect("initial proxy port ready");

    let admin_addr: std::net::SocketAddr = format!("127.0.0.1:{admin_port}").parse().unwrap();
    wait_for_port(admin_addr, Duration::from_secs(10))
        .await
        .expect("frpc admin server never came up");

    // Every reload below reads this one file: valid except for the unknown key.
    write_unknown_key_config(&cfg_path, server_port, echo_port, p1, Some(admin_port));

    // 2. Go's exact call shape — GET, no body, no query. Must be a 200
    //    non-strict reload (previously a 415 from axum's Json extractor).
    let (status, body) = admin_request(admin_port, "GET", "/api/reload", None).await;
    assert!(
        status.contains("200"),
        "body-less GET /api/reload must answer 200, got: {status} / {body}"
    );

    // 3. Go's strict channel: ?strictConfig=true must reach the loader as
    //    strict=true, so the unknown key is rejected with 400.
    let (status, body) =
        admin_request(admin_port, "GET", "/api/reload?strictConfig=true", None).await;
    assert!(
        status.contains("400"),
        "?strictConfig=true must be strict (400 on the unknown key), got: {status} / {body}"
    );
    assert!(
        body.contains(r#"unknown field "notAKnownFrpKey""#),
        "strict rejection must name the unknown key, got: {body}"
    );

    // 4. The full strconv.ParseBool true accept set -> strict (400).
    for v in ["1", "t", "T", "TRUE", "true", "True"] {
        let (status, body) = admin_request(
            admin_port,
            "GET",
            &format!("/api/reload?strictConfig={v}"),
            None,
        )
        .await;
        assert!(
            status.contains("400"),
            "?strictConfig={v} must be strict, got: {status} / {body}"
        );
    }

    // 5. The false accept set AND ParseBool errors -> non-strict (200). The
    //    error case is the parity point: Go discards the error, so
    //    `yes`/`garbage`/empty must be a 200 non-strict, NOT a 400.
    for v in [
        "0", "f", "F", "FALSE", "false", "False", "yes", "garbage", "",
    ] {
        let (status, body) = admin_request(
            admin_port,
            "GET",
            &format!("/api/reload?strictConfig={v}"),
            None,
        )
        .await;
        assert!(
            status.contains("200"),
            "?strictConfig={v} must be a non-strict 200, got: {status} / {body}"
        );
    }

    // 5b. A REPEATED parameter is not an error: Go's `url.Values.Get` reads
    //     the first value, so `?strictConfig=true&strictConfig=false` is a
    //     strict reload (400 on the unknown key), and the reverse order is a
    //     non-strict 200. axum's typed `Query<Struct>` used to reject the
    //     duplicate with serde's `duplicate_field` -> 400 before the handler.
    let (status, body) = admin_request(
        admin_port,
        "GET",
        "/api/reload?strictConfig=true&strictConfig=false",
        None,
    )
    .await;
    assert!(
        status.contains("400"),
        "duplicate ?strictConfig must take the FIRST value (true -> strict 400), got: {status} / {body}"
    );
    let (status, body) = admin_request(
        admin_port,
        "GET",
        "/api/reload?strictConfig=false&strictConfig=true",
        None,
    )
    .await;
    assert!(
        status.contains("200"),
        "duplicate ?strictConfig must take the FIRST value (false -> non-strict 200), got: {status} / {body}"
    );

    // 5c. Go discards `url.ParseQuery`'s error and keeps every pair it could
    //     unescape, so a malformed escape makes `strictConfig` *absent*
    //     (non-strict 200), not a 400. Real Go v0.71.0-equivalent behaviour
    //     (`net/url.ParseQuery`, verified with go1.27.1):
    //       strictConfig=%zz            -> Get("") -> non-strict 200
    //       strictConfig=%ff            -> Get("\xff") -> non-strict 200
    //       foo=%zz&strictConfig=true   -> Get("true") -> strict 400
    //     These are Go-parity pins, not regression pins: the previous
    //     `Query<..>` extractor answered 200 here too (`form_urlencoded` is
    //     infallible and leaves invalid escapes literal); only the repeated
    //     parameter in 5b was a genuine base 400.
    let (status, body) =
        admin_request(admin_port, "GET", "/api/reload?strictConfig=%zz", None).await;
    assert!(
        status.contains("200"),
        "?strictConfig=%zz drops only its own pair (Go) -> non-strict 200, got: {status} / {body}"
    );
    let (status, body) = admin_request(
        admin_port,
        "GET",
        "/api/reload?foo=%zz&strictConfig=true",
        None,
    )
    .await;
    assert!(
        status.contains("400"),
        "a malformed pair elsewhere must not hide strictConfig=true, got: {status} / {body}"
    );
    // A bare key (no `=`) is the empty value -> ParseBool error -> non-strict.
    let (status, body) = admin_request(admin_port, "GET", "/api/reload?strictConfig", None).await;
    assert!(
        status.contains("200"),
        "bare ?strictConfig must be the empty value -> non-strict 200, got: {status} / {body}"
    );
    // `%ff` unescapes fine (Go does not validate UTF-8) but ParseBool rejects
    // the byte -> non-strict 200. `%ff` is unchanged from base: a well-formed
    // escape is kept lossily, so the key stays present.
    let (status, body) =
        admin_request(admin_port, "GET", "/api/reload?strictConfig=%ff", None).await;
    assert!(
        status.contains("200"),
        "?strictConfig=%ff must be a non-strict 200, got: {status} / {body}"
    );

    // 5d. A pair dropped for a malformed escape is *absent*, so the frp-rs
    //     JSON-body extension applies: `%zz` + body true is strict (400 on the
    //     unknown key). The old extractor kept the key present with the literal
    //     "%zz" (ParseBool error -> false) and ignored the body, so this pins
    //     the second, body-dependent behaviour change end-to-end.
    let (status, body) = admin_request(
        admin_port,
        "POST",
        "/api/reload?strictConfig=%zz",
        Some(r#"{"strict_config": true}"#),
    )
    .await;
    assert!(
        status.contains("400"),
        "a dropped query pair must let the JSON body select strict (400), got: {status} / {body}"
    );

    // 6. Preserved frp-rs extension: POST + JSON body (snake_case).
    let (status, body) = admin_request(
        admin_port,
        "POST",
        "/api/reload",
        Some(r#"{"strict_config": true}"#),
    )
    .await;
    assert!(
        status.contains("400"),
        "POST {{\"strict_config\": true}} must be strict, got: {status} / {body}"
    );

    // 7. frpc's own CLI sends the camelCase spelling (`frpc/src/main.rs`
    //    run_reload), so it must select strict mode too rather than being
    //    silently ignored as an unknown JSON field.
    let (status, body) = admin_request(
        admin_port,
        "POST",
        "/api/reload",
        Some(r#"{"strictConfig": true}"#),
    )
    .await;
    assert!(
        status.contains("400"),
        "POST {{\"strictConfig\": true}} (frpc CLI spelling) must be strict, got: {status} / {body}"
    );

    // 8. Explicit false in the body -> non-strict 200.
    let (status, body) = admin_request(
        admin_port,
        "POST",
        "/api/reload",
        Some(r#"{"strict_config": false}"#),
    )
    .await;
    assert!(
        status.contains("200"),
        "POST {{\"strict_config\": false}} must be non-strict, got: {status} / {body}"
    );

    // 9. Precedence: the query wins over a conflicting body, both ways.
    let (status, body) = admin_request(
        admin_port,
        "POST",
        "/api/reload?strictConfig=true",
        Some(r#"{"strict_config": false}"#),
    )
    .await;
    assert!(
        status.contains("400"),
        "query true must win over body false (strict 400), got: {status} / {body}"
    );
    let (status, body) = admin_request(
        admin_port,
        "POST",
        "/api/reload?strictConfig=false",
        Some(r#"{"strict_config": true}"#),
    )
    .await;
    assert!(
        status.contains("200"),
        "query false must win over body true (non-strict 200), got: {status} / {body}"
    );

    // 10. A body that is present but malformed is a 400 on every method —
    //     `Option<Json<..>>` would have swallowed it as "no body".
    for method in ["POST", "GET"] {
        let (status, body) = admin_request(
            admin_port,
            method,
            "/api/reload",
            Some(r#"{"strict_config": "#),
        )
        .await;
        assert!(
            status.contains("400"),
            "malformed JSON body on {method} must answer 400, got: {status} / {body}"
        );
        assert!(
            body.contains("invalid JSON body"),
            "malformed-body 400 must say so, got: {body}"
        );
    }

    // 11. None of the rejected reloads disturbed the running proxy or the
    //     client run loop.
    assert!(
        !runner.is_finished(),
        "client run task ended after the admin reload matrix"
    );
    assert_echo_serving(
        p1_addr,
        "proxy keeps serving across the admin reload matrix",
    )
    .await;

    client.request_stop();
    tokio::time::timeout(Duration::from_secs(5), runner)
        .await
        .expect("client did not shut down after request_stop")
        .expect("client run() panicked");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Tests 4-6 — request-target rules that Go's admin router and net/url impose.
// All three arm the same unknown-key oracle as test 3 (strict -> 400,
// non-strict -> 200), so the status reveals the strictness *decision*, not
// just that the request was answered.
// ---------------------------------------------------------------------------

/// A running frpc with an admin `[webServer]`, started from a valid config,
/// with the unknown-key oracle armed over the same config file (the service
/// holds the initial valid config, so startup does not reject it).
#[cfg(feature = "admin")]
struct AdminOracle {
    client: Arc<ClientService>,
    runner: tokio::task::JoinHandle<()>,
    admin_port: u16,
    proxy_addr: std::net::SocketAddr,
    dir: std::path::PathBuf,
    /// Kept so a pin can re-write the config file itself (e.g. to arm a
    /// would-be port change with `write_valid_config_with_admin_auth`).
    server_port: u16,
    echo_port: u16,
    _frps: tokio::task::JoinHandle<()>,
    _echo: tokio::task::JoinHandle<()>,
}

#[cfg(feature = "admin")]
async fn start_admin_oracle(tag: &str) -> AdminOracle {
    start_admin_oracle_with_auth(tag, "", "").await
}

/// [`start_admin_oracle`] with admin Basic Auth configured (`user`/`password`
/// non-empty). The running admin server's auth is fixed at startup, so the
/// unknown-key arming write (which carries no credentials) does not turn it
/// off; the pin probes auth before any successful reload.
#[cfg(feature = "admin")]
async fn start_admin_oracle_with_auth(tag: &str, user: &str, password: &str) -> AdminOracle {
    init_tracing();
    let echo_port = allocate_port();
    let server_port = allocate_port();
    let admin_port = allocate_port();
    let p1 = allocate_port();

    let echo = start_echo_server(echo_port);
    let frps = common::start_frps(server_port, "reload-malformed-token").await;
    let server_addr: std::net::SocketAddr = format!("127.0.0.1:{server_port}").parse().unwrap();
    wait_for_port(server_addr, Duration::from_secs(5))
        .await
        .expect("server ready");

    let dir = std::env::temp_dir().join(format!("frp-reload-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let cfg_path = dir.join("frpc.toml");
    write_valid_config_with_admin_auth(
        &cfg_path,
        server_port,
        echo_port,
        p1,
        Some(admin_port),
        user,
        password,
    );

    let cfg = load_client_config(cfg_path.to_str().unwrap(), false).expect("load initial config");
    let client = Arc::new(
        ClientService::new(cfg, Some(cfg_path.to_string_lossy().into()))
            .await
            .expect("create client service"),
    );
    let runner = {
        let client = client.clone();
        tokio::spawn(async move {
            let _ = client.run().await;
        })
    };
    let proxy_addr: std::net::SocketAddr = format!("127.0.0.1:{p1}").parse().unwrap();
    wait_for_port(proxy_addr, Duration::from_secs(15))
        .await
        .expect("initial proxy port ready");
    assert_echo_serving(proxy_addr, "baseline echo before any reload").await;

    let admin_addr: std::net::SocketAddr = format!("127.0.0.1:{admin_port}").parse().unwrap();
    wait_for_port(admin_addr, Duration::from_secs(10))
        .await
        .expect("frpc admin server never came up");

    // Arm the oracle: the on-disk config now carries the unknown top-level key.
    write_unknown_key_config(&cfg_path, server_port, echo_port, p1, Some(admin_port));

    AdminOracle {
        client,
        runner,
        admin_port,
        proxy_addr,
        dir,
        server_port,
        echo_port,
        _frps: frps,
        _echo: echo,
    }
}

#[cfg(feature = "admin")]
async fn shutdown_admin_oracle(oracle: AdminOracle) {
    let AdminOracle {
        client,
        runner,
        dir,
        ..
    } = oracle;
    client.request_stop();
    tokio::time::timeout(Duration::from_secs(5), runner)
        .await
        .expect("client did not shut down after request_stop")
        .expect("client run() panicked");
    let _ = std::fs::remove_dir_all(&dir);
}

/// (c) HEAD must never reach an admin GET handler. Measured against the
/// shipped Go frp v0.71.0 binary: Go matches methods exactly and answers 405
/// for `HEAD` on a registered GET route.
#[cfg(feature = "admin")]
#[tokio::test]
async fn admin_head_is_405_and_never_runs_a_get_handler() {
    let oracle = start_admin_oracle("head-405").await;

    // Controls: the routes are live and the oracle is armed.
    let (status, body) = admin_request(oracle.admin_port, "GET", "/api/status", None).await;
    assert!(
        status.contains("200"),
        "GET /api/status control must be 200, got: {status} / {body}"
    );
    let (status, body) = admin_request(
        oracle.admin_port,
        "GET",
        "/api/reload?strictConfig=true",
        None,
    )
    .await;
    assert!(
        status.contains("400"),
        "armed oracle control: strict reload must be 400, got: {status} / {body}"
    );

    // The discriminating case: HEAD /api/reload?strictConfig=true is 405, NOT
    // 400. A 400 would prove axum ran the GET handler and performed a strict
    // reload (a real, unrequested side effect for a HEAD); 405 proves it did
    // not. Before the fix this was 400 *with the armed oracle*; with a valid
    // config the strict reload succeeded and the pre-change HEAD answered 200
    // (measured on the pre-change binary).
    let (status, body) = admin_request(
        oracle.admin_port,
        "HEAD",
        "/api/reload?strictConfig=true",
        None,
    )
    .await;
    assert!(
        status.contains("405"),
        "HEAD /api/reload?strictConfig=true must be 405 (handler must not run; \
         a 400 would mean a strict reload happened), got: {status} / {body}"
    );

    // Before the fix this was a 200, because axum served HEAD through `get`
    // and the non-strict reload succeeded.
    let (status, body) = admin_request(oracle.admin_port, "HEAD", "/api/reload", None).await;
    assert!(
        status.contains("405"),
        "HEAD /api/reload must be 405, got: {status} / {body}"
    );

    // Uniform across every GET route this harness registers. Go measured 405
    // on /api/status, /api/config, /api/proxy/{name}/config and
    // /api/visitor/{name}/config. The `/api/store/*` routes are NOT registered
    // here (this config sets no `store.path`), so they are covered by the
    // `admin_router(true)` unit test instead.
    //
    // This list is hand-maintained: axum exposes no route introspection, so a
    // GET route added to `admin_router` must be added here (and to the unit
    // test's list) or the "every GET route" property silently stops holding.
    // Reviewer 2 showed exactly that: removing `.head()` from
    // `/api/visitor/{name}/config` was caught by the unit test but not by an
    // earlier, shorter version of this loop.
    for path in [
        "/api/status",
        "/api/metrics",
        "/api/reload",
        "/api/config",
        "/api/proxy/main/config",
        "/api/visitor/main/config",
    ] {
        let (status, body) = admin_request(oracle.admin_port, "HEAD", path, None).await;
        assert!(
            status.contains("405"),
            "HEAD {path} must be 405, got: {status} / {body}"
        );
    }

    // Non-vacuous control: the proxy route is live (GET 200), so the 405 above
    // is the method check rather than a missing route. GET on the visitor route
    // is 404 (no visitor named `main`), which itself distinguishes it from an
    // unregistered path only via the 405 HEAD above.
    let (status, body) =
        admin_request(oracle.admin_port, "GET", "/api/proxy/main/config", None).await;
    assert!(
        status.contains("200"),
        "GET /api/proxy/main/config control must be 200, got: {status} / {body}"
    );

    // An unknown path keeps axum's natural 404 — Go answers 404 there too.
    // This is exactly why a blanket router-level HEAD layer was not used.
    let (status, _) = admin_request(oracle.admin_port, "HEAD", "/api/nonexistent", None).await;
    assert!(
        status.contains("404"),
        "HEAD on an unknown path must stay 404, got: {status}"
    );

    // POST support is untouched (frpc/src/main.rs sends POST + JSON body).
    let (status, body) = admin_request(oracle.admin_port, "POST", "/api/reload", Some("{}")).await;
    assert!(
        status.contains("200"),
        "POST /api/reload must still work, got: {status} / {body}"
    );

    assert!(
        !oracle.runner.is_finished(),
        "client run task ended after the HEAD probes"
    );
    assert_echo_serving(
        oracle.proxy_addr,
        "proxy keeps serving across the HEAD probes",
    )
    .await;
    shutdown_admin_oracle(oracle).await;
}

/// (d) Wire-level max-parameter boundary. Go's `parseQuery` guard
/// (`net/url/url.go:1019-1020` in go1.25.12 — line numbers drift between Go
/// releases, `:979-980` in go1.27.1; `defaultMaxParams = 10000`, `:1001` in
/// go1.25.12) makes an over-limit query parse as empty, so `strictConfig` is
/// absent and the reload is non-strict. The limit is inclusive and counts
/// `&`s + 1.
#[cfg(feature = "admin")]
#[tokio::test]
async fn admin_max_query_params_boundary_matches_go() {
    let oracle = start_admin_oracle("max-params").await;

    // Baseline: the oracle rejects strict mode.
    let (status, body) = admin_request(
        oracle.admin_port,
        "GET",
        "/api/reload?strictConfig=true",
        None,
    )
    .await;
    assert!(
        status.contains("400"),
        "?strictConfig=true control must be strict 400, got: {status} / {body}"
    );

    // + 9999 `&` = 10000 parameters: within Go's inclusive limit -> the
    // parameter is read -> strict 400.
    let target = format!("/api/reload?strictConfig=true{}", "&".repeat(9999));
    let (status, body) = admin_request(oracle.admin_port, "GET", &target, None).await;
    assert!(
        status.contains("400"),
        "10000 parameters is within Go's limit, so strictConfig=true must still \
         be strict (400), got: {status} / {body}"
    );

    // + 10000 `&` = 10001 parameters: the guard trips, `URL.Query()` discards
    // the error with an empty Values, so the reload is non-strict 200.
    // Measured on the shipped Go frp v0.71.0 binary: 200.
    let target = format!("/api/reload?strictConfig=true{}", "&".repeat(10000));
    let (status, body) = admin_request(oracle.admin_port, "GET", &target, None).await;
    assert!(
        status.contains("200"),
        "10001 parameters must trip Go's guard (non-strict 200), got: {status} / {body}"
    );

    assert!(
        !oracle.runner.is_finished(),
        "client run task ended after the max-parameter probes"
    );
    assert_echo_serving(
        oracle.proxy_addr,
        "proxy keeps serving across the max-parameter probes",
    )
    .await;
    shutdown_admin_oracle(oracle).await;
}

/// (e) The `#` divergence, pinned as a KNOWN, DOCUMENTED, UNFIXABLE
/// divergence — these assertions encode frp-rs's side, which is *wrong*
/// relative to Go, so a future change that "fixes" either one makes this test
/// fail on purpose and forces the doc/comment record to be updated too.
///
/// Reason it cannot be fixed here: `RawQuery` comes from `http::Uri`, which
/// truncates the request target at the first `#` inside hyper's request-line
/// parsing (`http-1.5.0/src/uri/path.rs:28-29`), before any frp-rs code runs.
#[cfg(feature = "admin")]
#[tokio::test]
async fn admin_hash_fragment_divergence_is_pinned() {
    let oracle = start_admin_oracle("hash").await;

    // Manifestation 1 — strictness flip. Go parses the request target with
    // `viaRequest=true`, which never splits a fragment, so it reads the value
    // `true#strictConfig=false`; ParseBool rejects it and Go reloads
    // NON-strict (200, measured). frp-rs drops the fragment and reads
    // `strictConfig=true`, so it is strict (400). PIN: frp-rs 400, Go 200.
    let (status, body) = admin_request(
        oracle.admin_port,
        "GET",
        "/api/reload?strictConfig=true#strictConfig=false",
        None,
    )
    .await;
    assert!(
        status.contains("400"),
        "KNOWN DIVERGENCE PIN: frp-rs is strict 400 here where Go v0.71.0 is \
         non-strict 200 (Go's value is `true#strictConfig=false`); if this is \
         now 200, the `#` divergence was fixed and the TODO/doc/comment record \
         must be updated. got: {status} / {body}"
    );

    // Manifestation 2 — `#` before `?`. Go's path is `/api/reload#x`, which
    // matches no route (404, measured). frp-rs drops the fragment, sees
    // `/api/reload`, and reloads (200). PIN: frp-rs 200, Go 404.
    let (status, body) = admin_request(
        oracle.admin_port,
        "GET",
        "/api/reload#x?strictConfig=true",
        None,
    )
    .await;
    assert!(
        status.contains("200"),
        "KNOWN DIVERGENCE PIN: frp-rs reloads 200 here where Go v0.71.0 is 404 \
         (Go's path is `/api/reload#x`); if this is now 404, the `#` divergence \
         was fixed and the TODO/doc/comment record must be updated. \
         got: {status} / {body}"
    );

    assert!(
        !oracle.runner.is_finished(),
        "client run task ended after the `#` probes"
    );
    assert_echo_serving(
        oracle.proxy_addr,
        "proxy keeps serving across the `#` probes",
    )
    .await;
    shutdown_admin_oracle(oracle).await;
}

/// Permanent divergence pin: the two *unauthenticated* admin cells where frp-rs
/// does not match Go, recorded in `docs/deployment.md` and explained in the
/// `admin_router` comment (`frp-client/src/admin.rs`). The auth middleware is
/// applied to the whole router before method/path routing, so an unauthenticated
/// `HEAD` on a registered route is `401` here where Go v0.71.0 answers `405`,
/// and an unauthenticated request to an unknown path is `401` for `GET` and
/// `HEAD` where Go answers `404`. The authenticated controls below show the
/// divergence is exactly those two cells: with valid credentials, an unknown
/// path is `404` and `HEAD` on a registered route is `405`, matching Go.
///
/// The unknown-path cell is deliberate and permanent: `401` hides which paths
/// exist, and authenticating only matched routes would disclose configuration
/// state too (`GET /api/store/proxies` is 401 with `[store]` set, 404 without).
///
/// The `HEAD` cell is **not** unmatchable and needs no path list. The rejected
/// construction C — auth on the registered GET/POST handlers, the existing
/// unauthenticated `handle_head_not_allowed` left on each `.head(...)`, and an
/// auth-wrapped `Router::fallback` — was measured to answer `405` there while
/// keeping unmatched paths at `401`, with no route introspection. It is rejected
/// because per-route auth is opt-in: a route added later without the wrapper is
/// unauthenticated by default, whereas the single outer layer authenticates
/// every route, present and future, by default. A future "fix" must first close
/// that fail-open foot-gun (a wrapping helper plus a test that every registered
/// route answers 401 unauthenticated); until then this pin fails on purpose and
/// forces `docs/deployment.md` to be updated with it.
#[cfg(feature = "admin")]
#[tokio::test]
async fn admin_head_auth_divergence_is_pinned() {
    const USER: &str = "admin";
    const PASSWORD: &str = "head-divergence-pin";
    let oracle = start_admin_oracle_with_auth("head-auth-divergence", USER, PASSWORD).await;
    let basic = format!(
        "Basic {}",
        frp_core::base64::encode(format!("{USER}:{PASSWORD}").as_bytes())
    );

    // Arm an OBSERVABLE would-be reload: rewrite the config so a reload moves
    // proxy `main` from p1 to `moved`. This is what makes the "no reload
    // happened" assertions below non-vacuous — if any probe below reached the
    // GET handler, p1 would stop serving and `moved` would open. (The sibling
    // negative tests use the same would-be-port-change check.)
    let moved = allocate_port();
    write_valid_config_with_admin_auth(
        &oracle.dir.join("frpc.toml"),
        oracle.server_port,
        oracle.echo_port,
        moved,
        Some(oracle.admin_port),
        USER,
        PASSWORD,
    );
    let moved_addr: std::net::SocketAddr = format!("127.0.0.1:{moved}").parse().unwrap();
    assert_echo_serving(oracle.proxy_addr, "baseline p1 before the armed probes").await;
    assert!(
        wait_for_port(moved_addr, Duration::from_secs(2))
            .await
            .is_err(),
        "armed `moved` port must be closed before any reload: something \
         already applied the rewritten config"
    );

    // Unauthenticated cells: no `Authorization` header. Every one of these is
    // 401 here because auth runs before routing. `/api/store/proxies` is
    // unmatched in this harness (no `[store]`), so it is one more unknown-path
    // probe; with `[store]` enabled it would be a registered route and would
    // answer 401 too (never 404), which is exactly the configuration-state
    // leak the alternative would reintroduce.
    for (method, path) in [
        ("GET", "/api/reload"),
        ("HEAD", "/api/reload"),
        ("GET", "/api/nope"),
        ("HEAD", "/api/nope"),
        ("GET", "/api/store/proxies"),
    ] {
        let (status, body) = admin_request(oracle.admin_port, method, path, None).await;
        assert!(
            status.contains("401"),
            "KNOWN DIVERGENCE PIN: unauthenticated {method} {path} is 401 in \
             frp-rs because auth runs before routing (Go v0.71.0 answers 405 \
             for HEAD on a registered route and 404 for an unknown path); if \
             this is now 404/405, the divergence was fixed by moving auth off \
             unmatched paths and docs/deployment.md must be updated with the \
             new posture. got: {status} / {body}"
        );
    }

    // "No reload happened" for the unauthenticated probes above: p1 still
    // serves and the armed `moved` port never opened. A 401 that had
    // nonetheless run the GET handler would have moved the proxy — the
    // positive control at the end proves the armed config really does that.
    assert_echo_serving(
        oracle.proxy_addr,
        "p1 still serves after the unauthenticated probes (no reload ran)",
    )
    .await;
    assert!(
        wait_for_port(moved_addr, Duration::from_secs(2))
            .await
            .is_err(),
        "unauthenticated probes must not reload: proxy `main` moved to the \
         armed port, so a 401 reached the GET handler"
    );

    // Authenticated controls — the cells that DO match Go. Unknown path passes
    // auth and falls through to axum's natural 404 (both methods).
    for (method, path) in [("GET", "/api/nope"), ("HEAD", "/api/nope")] {
        let (status, body) =
            admin_request_with_auth(oracle.admin_port, method, path, None, Some(&basic)).await;
        assert!(
            status.contains("404"),
            "authenticated {method} {path} must be Go's 404 (auth admits it, \
             then no route matches); got: {status} / {body}"
        );
    }
    // HEAD on a registered route passes auth and hits the per-route HEAD
    // handler, which is Go's 405.
    let (status, body) =
        admin_request_with_auth(oracle.admin_port, "HEAD", "/api/reload", None, Some(&basic)).await;
    assert!(
        status.contains("405"),
        "authenticated HEAD /api/reload must be 405 (Go parity); got: \
         {status} / {body}"
    );

    // Positive control: the armed config really does move the proxy, so the
    // unchanged p1 / closed `moved` above are evidence that no probe reloaded.
    let (status, body) =
        admin_request_with_auth(oracle.admin_port, "GET", "/api/reload", None, Some(&basic)).await;
    assert!(
        status.contains("200"),
        "authenticated GET /api/reload must apply the armed config (positive \
         control for the no-reload assertions); got: {status} / {body}"
    );
    wait_for_port(moved_addr, Duration::from_secs(15))
        .await
        .expect("the armed reload never applied");
    assert_echo_serving(moved_addr, "echo through the reloaded proxy").await;

    assert!(
        !oracle.runner.is_finished(),
        "client run task ended across the divergence probes"
    );
    shutdown_admin_oracle(oracle).await;
}

// ---------------------------------------------------------------------------
// Test 3 — `[auth]` changes are refused: the reload must not report success
// and must not apply the rest of the new config either.
//
// `TODO.md`, "The client's admin-triggered reload never re-derives auth": with
// a running `frpc-tiny` and an OIDC config, `frpc-tiny reload -c <file>` used
// to return rc 0 with `reload success: reload success: no changes detected` and
// zero log lines about auth. The decision (`reload::auth_reload_refusal`) is
// now to refuse, naming the changed field, because auth is startup-only in the
// client (`Service::auth_cfg`/`encryption_key` are not behind a lock, and the
// bridge key is copied by value per session) and Go's `frpc` reload reloads
// proxies/visitors only (`client/service.go:494-525`).
//
// Observability note: the SIGUSR1 path (`Service::request_reload`) drops the
// reply oneshot, so the Err *string* is not observable here — the same
// limitation the module docs above record for the malformed-config case. What
// this test witnesses is the *effect*: a refused reload applies NOTHING, so a
// config that also moves the proxy to a new remote port must leave the old port
// serving and never open the new one.
// ---------------------------------------------------------------------------

/// The valid config plus an explicit `[auth]` section, parameterised by the
/// `method` and by whether an extra `additionalAuthScopes` entry is present. An
/// explicit section (rather than adding or removing one) keeps the rewrites on
/// `auth_reload_refusal`'s field arms — `[auth] section added`/`removed` are
/// different arms.
///
/// Two properties matter to the test below:
///
/// * `[auth.oidc]` credentials are present in **every** variant. This is the
///   canonical Go sub-table, which `normalize_client_config` flattens to the
///   `oidc_*` fields. With `method = "token"` the loader does not validate them,
///   so they sit in the *running* config as the baseline from which a later
///   rewrite can change **only** `method` — that is what gives
///   `auth_reload_refusal`'s `auth.method` arm its own end-to-end witness instead
///   of riding on another field's refusal. (Without the baseline creds, a
///   `token`→`oidc` rewrite would also add clientID/clientSecret/issuer, and the
///   test would still pass with the `auth.method` arm deleted.)
/// * `additionalAuthScopes` is the one field no flat top-level key can supply,
///   so a variant that adds it is a genuine `[auth]` difference the loader
///   accepts. A `[auth] token` change is **not** usable for that: the flat
///   top-level `token` is promoted into `[auth]`, so the nested value is
///   overwritten and the two sections end up identical — measured by deleting
///   the reload check and re-running, the arm stayed green, i.e. it was vacuous.
fn write_config_with_token_auth_and_token(
    path: &std::path::Path,
    server_port: u16,
    echo_port: u16,
    remote_port: u16,
    method: &str,
    extra_scope: bool,
) {
    let scope = if extra_scope { "\"HeartBeats\"" } else { "" };
    std::fs::write(
        path,
        format!(
            r#"serverAddr = "127.0.0.1"
serverPort = {server_port}
loginFailExit = false
token = "reload-malformed-token"

[auth]
method = "{method}"
token = "reload-malformed-token"
additionalAuthScopes = [{scope}]

[auth.oidc]
clientID = "reload-test-client"
clientSecret = "reload-test-secret"
issuer = "http://127.0.0.1:1"

[transport]
tcpMux = false

[[proxies]]
name = "main"
type = "tcp"
localIp = "127.0.0.1"
localPort = {echo_port}
remotePort = {remote_port}
"#
        ),
    )
    .expect("write token-auth config");
}

/// [`write_config_with_token_auth_and_token`] with `method = "token"` and no
/// extra scope — the running config and the positive control. The token matches
/// `common::start_frps`'s, so this config really logs in.
fn write_valid_config_with_token_auth(
    path: &std::path::Path,
    server_port: u16,
    echo_port: u16,
    remote_port: u16,
) {
    write_config_with_token_auth_and_token(
        path,
        server_port,
        echo_port,
        remote_port,
        "token",
        false,
    );
}

#[tokio::test]
async fn reload_that_changes_auth_is_refused_and_applies_nothing() {
    init_tracing();
    let echo_port = allocate_port();
    let server_port = allocate_port();
    let p1 = allocate_port(); // the running proxy's remote port
    let p2 = allocate_port(); // the port a refused config would move it to
    let p3 = allocate_port(); // witness port for the non-method `[auth]` arm
    let p4 = allocate_port(); // witness port for the method-only `[auth]` arm

    let _echo = start_echo_server(echo_port);
    let _server = common::start_frps(server_port, "reload-malformed-token").await;
    let server_addr: std::net::SocketAddr = format!("127.0.0.1:{server_port}").parse().unwrap();
    wait_for_port(server_addr, Duration::from_secs(5))
        .await
        .expect("server ready");

    let dir = std::env::temp_dir().join(format!("frp-reload-auth-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let cfg_path = dir.join("frpc.toml");
    write_valid_config_with_token_auth(&cfg_path, server_port, echo_port, p1);

    let cfg = load_client_config(cfg_path.to_str().unwrap(), false).expect("load initial config");
    let client = Arc::new(
        ClientService::new(cfg, Some(cfg_path.to_string_lossy().into()))
            .await
            .expect("create client service"),
    );
    let runner = {
        let client = client.clone();
        tokio::spawn(async move {
            let _ = client.run().await;
        })
    };
    let p1_addr: std::net::SocketAddr = format!("127.0.0.1:{p1}").parse().unwrap();
    wait_for_port(p1_addr, Duration::from_secs(15))
        .await
        .expect("initial proxy port ready");
    assert_echo_serving(p1_addr, "baseline echo before the auth-changing reload").await;

    // 1. Change the method to a spelling the one policy rejects (`"OIDC"` — Go
    //    exits 1 on it) and move the proxy, so a partial apply is visible. The
    //    *load* refuses this, so `load_client_config(...)?` returns before any
    //    mutation.
    let rejected = format!(
        r#"serverAddr = "127.0.0.1"
serverPort = {server_port}
loginFailExit = false
token = "reload-malformed-token"

[auth]
method = "OIDC"
token = "reload-malformed-token"

[transport]
tcpMux = false

[[proxies]]
name = "main"
type = "tcp"
localIp = "127.0.0.1"
localPort = {echo_port}
remotePort = {p2}
"#
    );
    std::fs::write(&cfg_path, &rejected).expect("write rejected config");
    client.request_reload();
    tokio::time::sleep(RELOAD_SETTLE).await;
    assert!(
        !runner.is_finished(),
        "client run task ended after an auth-method reload"
    );
    assert_echo_serving(
        p1_addr,
        "the running proxy must keep serving after a refused auth reload",
    )
    .await;
    let p2_addr: std::net::SocketAddr = format!("127.0.0.1:{p2}").parse().unwrap();
    assert!(
        wait_for_port(p2_addr, Duration::from_secs(2))
            .await
            .is_err(),
        "a refused reload must apply nothing: proxy 'main' moved to p2"
    );

    // 2. A config that the LOADER ACCEPTS and that still differs from the
    //    running auth: only the `[auth] token` changes (the method stays
    //    `"token"`, the file still parses and validates — the client does not
    //    check its token against the server). So this arm's refusal can only
    //    come from `auth_reload_refusal`, which is what makes it the witness
    //    that the check is wired into the reload path at all. p3 is this arm's
    //    own partial-apply witness.
    //
    //    (The first cut of this arm used `method = "oidc"` with an issuer and
    //    expected the same thing; it was wrong. With a client `[auth]` section
    //    the loader reported `auth.oidc.clientID is required` for it, so the
    //    refusal came from the loader and the test would have passed with the
    //    reload check deleted — measured by deleting the check and re-running:
    //    the test stayed green, which is why this arm exists.)
    write_config_with_token_auth_and_token(&cfg_path, server_port, echo_port, p3, "token", true);
    client.request_reload();
    tokio::time::sleep(RELOAD_SETTLE).await;
    assert!(
        !runner.is_finished(),
        "client run task ended after an auth-token reload"
    );
    assert_echo_serving(
        p1_addr,
        "the running proxy must keep serving after a refused auth reload",
    )
    .await;
    let p3_addr: std::net::SocketAddr = format!("127.0.0.1:{p3}").parse().unwrap();
    assert!(
        wait_for_port(p3_addr, Duration::from_secs(2))
            .await
            .is_err(),
        "a refused auth reload must apply nothing: proxy 'main' moved to p3"
    );

    // 3. A rewrite whose ONLY `[auth]` difference is `method` (the base config
    //    already carries the same `[auth.oidc]` credentials, see the writer).
    //    This is the arm that witnesses `auth_reload_refusal`'s `auth.method`
    //    entry specifically: delete that entry from `auth_field_changes` and
    //    nothing else fires for this rewrite, so the reload applies and the
    //    proxy moves to p4. (The arm above witnesses the *wiring*; this one
    //    witnesses the method field.)
    write_config_with_token_auth_and_token(&cfg_path, server_port, echo_port, p4, "oidc", false);
    client.request_reload();
    tokio::time::sleep(RELOAD_SETTLE).await;
    assert!(
        !runner.is_finished(),
        "client run task ended after a method-only auth reload"
    );
    assert_echo_serving(
        p1_addr,
        "the running proxy must keep serving after a refused method-only auth reload",
    )
    .await;
    let p4_addr: std::net::SocketAddr = format!("127.0.0.1:{p4}").parse().unwrap();
    assert!(
        wait_for_port(p4_addr, Duration::from_secs(2))
            .await
            .is_err(),
        "a refused method-only auth reload must apply nothing: proxy 'main' moved to p4"
    );

    // 4. Positive control: a rewrite that leaves `[auth]` alone still applies,
    //    so the two refusals above are not vacuous (the proxy really can move
    //    on this harness).
    write_valid_config_with_token_auth(&cfg_path, server_port, echo_port, p2);
    client.request_reload();
    wait_for_port(p2_addr, Duration::from_secs(15))
        .await
        .expect("a reload that does not touch [auth] must still apply");
    assert_echo_serving(p2_addr, "echo through the validly reloaded proxy (p2)").await;

    client.request_stop();
    tokio::time::timeout(Duration::from_secs(5), runner)
        .await
        .expect("client did not shut down after request_stop")
        .expect("client run() panicked");
    let _ = std::fs::remove_dir_all(&dir);
}
