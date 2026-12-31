//! HTTP server plugin protocol tests (Go frp v0.70.1 compat):
//! - POST {url}?version=0.1.0&op=Login with X-Frp-Reqid header
//! - HTTP 200 required; transport/status errors fail closed (login rejected)
//! - reject:true rejects with rejectReason
//!
//! The whole file needs `http-proxy`: every test configures
//! `ServerConfig::http_plugins` and asserts a hook fired (or that its
//! mutation took effect), while the `#[cfg(not(feature = "http-proxy"))]`
//! stub at frp-server/src/plugin/mod.rs:17-55 makes `notify` return
//! `Ok(None)`, `record_login_user` a no-op and `user_info` return `None`.
//! Measured in that configuration: 22 of the file's 23 tests fail
//! (`cargo test -p frp-server --no-default-features --test http_plugin` ->
//! 1 passed, 22 failed); the one that passes,
//! `test_plugin_ops_filtering`, asserts a plugin was NOT called, which the
//! stub satisfies trivially. Feature floor, measured:
//! `cargo test -p frp-server --no-default-features --features http-proxy
//! --test http_plugin` -> 23 passed / 0 failed, so `http-proxy` alone is
//! the floor.
#![cfg(feature = "http-proxy")]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::{extract::State, http::HeaderMap, routing::post, Json, Router};
use serde_json::json;
use tokio::io::AsyncReadExt;

use common::{
    allocate_port, login_with_identity, login_with_test_token, raw_login_full, start_test_server,
    start_test_server_tcpmux_on, test_auth_cfg, TEST_TOKEN,
};
use frp_core::config::{AuthServerConfig, HttpPluginConfig, ServerConfig};
use frp_core::msg::{self, FrpMessage, NewProxy};
use frp_core::protocol::{read_msg_v1, write_msg_v1};
use frp_core::transport::IoStream;

/// Mock plugin state: captures the request shape and decides the response.
#[derive(Default)]
struct MockPluginState {
    captured: std::sync::Mutex<Option<serde_json::Value>>,
    /// Every request in arrival order: (op, content). The Login and
    /// NewProxy hooks can both fire in one test.
    requests: std::sync::Mutex<Vec<(String, serde_json::Value)>>,
    reject: bool,
    reject_reason: String,
    status_code: u16,
    /// When true, respond with a non-JSON body (fail-closed check).
    bad_json: bool,
    /// When Some, respond with `unchange:false` + this content (mutation).
    mutate_response: Option<serde_json::Value>,
}

type SharedState = Arc<MockPluginState>;

async fn mock_handler(
    State(state): State<SharedState>,
    headers: HeaderMap,
    query: axum::extract::RawQuery,
    Json(body): Json<serde_json::Value>,
) -> axum::response::Response {
    *state.captured.lock().unwrap() = Some(json!({
        "query": query.0,
        "reqid": headers.get("x-frp-reqid").and_then(|v| v.to_str().ok()),
        "body": body,
    }));
    if let (Some(op), Some(content)) = (
        body["op"].as_str().map(String::from),
        body.get("content").cloned(),
    ) {
        state.requests.lock().unwrap().push((op, content));
    }
    if state.status_code != 0 && state.status_code != 200 {
        return axum::response::Response::builder()
            .status(state.status_code)
            .body(axum::body::Body::from("boom"))
            .unwrap();
    }
    if state.bad_json {
        return axum::response::Response::builder()
            .header("Content-Type", "text/plain")
            .body(axum::body::Body::from("this is not json"))
            .unwrap();
    }
    if state.reject {
        return axum::response::IntoResponse::into_response(axum::Json(json!({
            "reject": true,
            "rejectReason": state.reject_reason,
        })));
    }
    if let Some(mutation) = state.mutate_response.clone() {
        if mutation.is_null() {
            // unchange:false + explicit `"content": null` (Go #5792/#5802):
            // serve the null verbatim so the server rejects mutable ops and
            // ignores it on CloseProxy.
            return axum::response::IntoResponse::into_response(axum::Json(json!({
                "reject": false,
                "unchange": false,
                "content": null,
            })));
        }
        // Real Go plugins echo the received content with their changes:
        // the server decodes the response `content` into a FRESH struct
        // (http.go:78), so fields the plugin omits are zeroed. Echo the
        // request content with the mutation's keys applied on top.
        let mut content = body
            .get("content")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        if let (Some(c), Some(m)) = (content.as_object_mut(), mutation.as_object()) {
            for (k, v) in m {
                c.insert(k.clone(), v.clone());
            }
        }
        // unchange:false + content → the server must apply the mutation.
        return axum::response::IntoResponse::into_response(axum::Json(json!({
            "reject": false,
            "unchange": false,
            "content": content,
        })));
    }
    axum::response::IntoResponse::into_response(axum::Json(json!({
        "reject": false,
        "unchange": true
    })))
}

async fn start_mock_plugin(state: SharedState) -> u16 {
    let app = Router::new()
        .route("/handler", post(mock_handler))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    port
}

fn plugin_cfg(port: u16, ops: Vec<&str>, enable_control: bool) -> HttpPluginConfig {
    HttpPluginConfig {
        name: format!("mock-{port}"),
        addr: format!("http://127.0.0.1:{port}"),
        path: "/handler".to_string(),
        ops: ops.into_iter().map(String::from).collect(),
        timeout_seconds: None,
        timeout: 3,
        enable_control,
        tls_verify: true,
    }
}

/// Login goes through the mock plugin with the Go wire shape and succeeds.
#[tokio::test]
async fn test_plugin_login_wire_format_and_success() {
    let state = Arc::new(MockPluginState::default());
    let port = start_mock_plugin(state.clone()).await;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: test_auth_cfg(),
        http_plugins: vec![plugin_cfg(port, vec!["Login"], true)],
        ..Default::default()
    };
    let bind_port = cfg.bind_port;
    let (_handle, _) = start_test_server(cfg).await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", bind_port).parse().unwrap();
    let (_provider, resp) = login_with_test_token(addr)
        .await
        .expect("login should succeed");
    assert!(resp.error.is_none(), "login rejected: {:?}", resp.error);

    let captured = state
        .captured
        .lock()
        .unwrap()
        .clone()
        .expect("plugin called");
    let query = captured["query"].as_str().unwrap_or("");
    assert!(
        query.contains("version=0.1.0") && query.contains("op=Login"),
        "query must carry version=0.1.0&op=Login, got: {query}"
    );
    assert!(
        captured["reqid"].as_str().is_some_and(|r| !r.is_empty()),
        "X-Frp-Reqid header must be set"
    );
    assert_eq!(
        captured["body"]["op"], "Login",
        "body op must be Go-style uppercase"
    );
    assert_eq!(captured["body"]["version"], "0.1.0");

    // Content must carry the full flat Go Login (Go service.go LoginContent
    // = msg.Login + client_address). `user`/`metas` are absent here because
    // raw_login sends None (serde skips, Go omitempty parity).
    let content = &captured["body"]["content"];
    assert_eq!(content["version"], frp_core::VERSION);
    assert_eq!(content["hostname"], "test-host");
    assert!(
        content["os"].as_str().is_some(),
        "os must be present (Go Login always sets it)"
    );
    assert!(
        content["arch"].as_str().is_some(),
        "arch must be present (Go Login always sets it)"
    );
    assert_eq!(content["pool_count"], 1);
    assert!(
        content["timestamp"].as_i64().is_some(),
        "timestamp must be present"
    );
    assert!(
        content["privilege_key"]
            .as_str()
            .is_some_and(|k| !k.is_empty()),
        "privilege_key must be present"
    );
    assert!(
        content["run_id"].as_str().is_some_and(|r| !r.is_empty()),
        "run_id must be present (server assigns it pre-hook)"
    );
    assert!(
        content["client_spec"].is_object(),
        "client_spec must be serialized (Go always emits it, even empty)"
    );
    let client_address = content["client_address"]
        .as_str()
        .expect("client_address must be present");
    assert!(
        client_address.starts_with("127.0.0.1:"),
        "client_address must be the peer address, got: {client_address}"
    );
    assert_eq!(
        content["remote_addr"], content["client_address"],
        "frp-rs keeps remote_addr additive (Go parity: same value)"
    );
    assert!(
        content.get("user").is_none(),
        "Login content has no user object (Go LoginContent is flat)"
    );
    assert!(
        content.get("metas").is_none(),
        "metas omitted when None (Go omitempty parity)"
    );
}

/// A rejecting plugin fails the login with its rejectReason.
#[tokio::test]
async fn test_plugin_reject_rejects_login() {
    let state = Arc::new(MockPluginState {
        reject: true,
        reject_reason: "denied by policy".into(),
        ..Default::default()
    });
    let port = start_mock_plugin(state.clone()).await;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: test_auth_cfg(),
        http_plugins: vec![plugin_cfg(port, vec!["login"], true)],
        ..Default::default()
    };
    let bind_port = cfg.bind_port;
    let (_handle, _) = start_test_server(cfg).await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", bind_port).parse().unwrap();
    let (conn, resp) = login_with_test_token(addr)
        .await
        .expect("login returns a response");
    assert!(
        resp.error
            .as_deref()
            .unwrap_or("")
            .contains("denied by policy"),
        "login must be rejected with plugin reason, got: {:?}",
        resp.error
    );
    drop(conn);
}

/// Round-6 B5 DoS gate: the pre-auth plugin failure paths must consume a
/// login-throttle slot like the auth failure paths do (verify_login_auth →
/// throttled_login_error). A plugin that rejects on attacker-controlled
/// fields (user, metas) must not get unbounded pre-auth HTTP calls per IP:
/// 5 plugin-rejected logins from one IP → the 6th is rejected pre-auth by
/// the throttle gate and never reaches the plugin.
///
/// This is ALSO the only lane that pins the pre-auth throttle gate's *position*
/// in the login sequence (`TODO.md:11472`, PR #454 auth-method split). The
/// `assert_eq!` on the plugin request count below is an observable that the
/// in-crate tests cannot see, because their state has no login plugins: the
/// gate is the only thing standing between the hook and a throttled attempt.
/// Measured: moving the gate call from `frp-server/src/control/login.rs:302`
/// to after the plugin block, and independently to after the run_id-validation
/// block (`:448`), both red the count assertion below with `left: 6, right: 5`
/// — run_id validation sits after the plugin hook (`:388`), so the second
/// placement re-opens the hook too. Any mutation campaign over `login.rs` must
/// therefore include `--test http_plugin` in its lane set; a campaign that runs
/// only `--lib` plus the `login_*` lanes records both mutants as SURVIVED, which
/// is a lane-selection artifact and not a pin gap.
#[tokio::test]
async fn test_plugin_reject_consumes_login_throttle_slots() {
    let state = Arc::new(MockPluginState {
        reject: true,
        reject_reason: "denied by policy".into(),
        ..Default::default()
    });
    let port = start_mock_plugin(state.clone()).await;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: test_auth_cfg(),
        http_plugins: vec![plugin_cfg(port, vec!["login"], true)],
        ..Default::default()
    };
    let bind_port = cfg.bind_port;
    let (_handle, _) = start_test_server(cfg).await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", bind_port).parse().unwrap();

    for attempt in 1..=6u32 {
        let (conn, resp) = login_with_test_token(addr)
            .await
            .expect("login returns a response");
        let error = resp.error.unwrap_or_default();
        if attempt <= 5 {
            assert!(
                error.contains("denied by policy"),
                "attempt {attempt} must be plugin-rejected, got: {error}"
            );
        } else {
            assert!(
                error.contains("throttled"),
                "6th attempt must hit the throttle gate, got: {error}"
            );
        }
        drop(conn);
    }
    // The 6th attempt was rejected pre-auth: the plugin must have seen
    // exactly 5 requests (one per slot-consuming plugin rejection).
    assert_eq!(
        state.requests.lock().unwrap().len(),
        5,
        "the throttled attempt must not reach the plugin"
    );
}

/// An unreachable plugin fails closed: login is rejected.
#[tokio::test]
async fn test_plugin_unreachable_fails_closed() {
    let dead_port = allocate_port();
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: test_auth_cfg(),
        http_plugins: vec![plugin_cfg(dead_port, vec!["login"], true)],
        ..Default::default()
    };
    let bind_port = cfg.bind_port;
    let (_handle, _) = start_test_server(cfg).await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", bind_port).parse().unwrap();

    let (conn, resp) = login_with_test_token(addr)
        .await
        .expect("login returns a response");
    assert!(
        resp.error.as_deref().unwrap_or("").contains("plugin"),
        "unreachable plugin must fail the login, got: {:?}",
        resp.error
    );
    drop(conn);
}

/// A non-200 status from the plugin fails closed.
#[tokio::test]
async fn test_plugin_non_200_fails_closed() {
    let state = Arc::new(MockPluginState {
        status_code: 500,
        ..Default::default()
    });
    let port = start_mock_plugin(state.clone()).await;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: test_auth_cfg(),
        http_plugins: vec![plugin_cfg(port, vec!["login"], true)],
        ..Default::default()
    };
    let bind_port = cfg.bind_port;
    let (_handle, _) = start_test_server(cfg).await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", bind_port).parse().unwrap();
    let (conn, resp) = login_with_test_token(addr)
        .await
        .expect("login returns a response");
    assert!(
        resp.error.as_deref().unwrap_or("").contains("error code"),
        "non-200 plugin response must fail the login, got: {:?}",
        resp.error
    );
    drop(conn);
}

/// ops filtering: a plugin subscribed to a different op is not called.
#[tokio::test]
async fn test_plugin_ops_filtering() {
    let state = Arc::new(MockPluginState::default());
    let port = start_mock_plugin(state.clone()).await;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: test_auth_cfg(),
        http_plugins: vec![plugin_cfg(port, vec!["NewProxy"], true)],
        ..Default::default()
    };
    let bind_port = cfg.bind_port;
    let (_handle, _) = start_test_server(cfg).await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", bind_port).parse().unwrap();
    let (_provider, resp) = login_with_test_token(addr).await.expect("login succeeds");
    assert!(resp.error.is_none());
    // Plugin must NOT have been called for login.
    assert!(
        state.captured.lock().unwrap().is_none(),
        "plugin subscribed to NewProxy must not be called for login"
    );
}

/// ops filtering is exact-after-load-time-normalization: a config op the
/// OLD case-insensitive filter (`eq_ignore_ascii_case`) would have matched
/// must NOT fire now. "newProxy" is only a case mismatch from "NewProxy"
/// — normalization has no mapping for it and the exact compare fails, so
/// the plugin is never called. The snake_case "new_proxy" (mapped to
/// "NewProxy" at load) still fires. ("bogus" never matched under either
/// filter, so a bogus-only test proved nothing — this test discriminates.)
#[tokio::test]
async fn test_plugin_unknown_op_never_fires() {
    // Case-mismatch-only op "newProxy": the OLD filter matched it against
    // "NewProxy"; the new exact compare must not.
    let state = Arc::new(MockPluginState::default());
    let port = start_mock_plugin(state.clone()).await;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: test_auth_cfg(),
        http_plugins: vec![plugin_cfg(port, vec!["newProxy"], true)],
        ..Default::default()
    };
    let bind_port = cfg.bind_port;
    let (_handle, _) = start_test_server(cfg).await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", bind_port).parse().unwrap();

    let (mut provider, resp) = login_with_test_token(addr).await.expect("login succeeds");
    assert!(resp.error.is_none(), "login rejected: {:?}", resp.error);
    // Fire the NewProxy hook too: a login-only check would be vacuous for
    // this op — "newProxy" only conflicts with "NewProxy".
    let remote_port = allocate_port();
    let resp = send_new_proxy(
        &mut provider,
        full_new_proxy("case-mismatch-tcp", remote_port as i32),
    )
    .await;
    assert!(resp.error.is_none(), "NewProxy rejected: {:?}", resp.error);
    drop(provider);
    assert!(
        state.captured.lock().unwrap().is_none(),
        "plugin with a case-mismatched op must never be called"
    );

    // Control: the snake_case spelling is normalized to the Go name at
    // load (HttpPluginManager::new) and the same NewProxy hook fires.
    let snake = Arc::new(MockPluginState::default());
    let snake_port = start_mock_plugin(snake.clone()).await;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: test_auth_cfg(),
        http_plugins: vec![plugin_cfg(snake_port, vec!["new_proxy"], true)],
        ..Default::default()
    };
    let bind_port = cfg.bind_port;
    let (_handle, _) = start_test_server(cfg).await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", bind_port).parse().unwrap();

    let (mut provider, resp) = login_with_test_token(addr).await.expect("login succeeds");
    assert!(resp.error.is_none(), "login rejected: {:?}", resp.error);
    let remote_port = allocate_port();
    let resp = send_new_proxy(
        &mut provider,
        full_new_proxy("snake-case-tcp", remote_port as i32),
    )
    .await;
    assert!(resp.error.is_none(), "NewProxy rejected: {:?}", resp.error);
    drop(provider);

    let requests = snake.requests.lock().unwrap();
    assert_eq!(
        requests.len(),
        1,
        "snake_case op must fire exactly once (NewProxy hook only), got: {requests:?}"
    );
    assert_eq!(requests[0].0, "NewProxy", "wire op is the Go name");
    assert!(
        snake.captured.lock().unwrap().is_some(),
        "plugin with a snake_case op must fire after load-time normalization"
    );
}

/// A malformed (non-JSON) plugin response fails closed — the operation must
/// be rejected, not silently passed through (Go handleMutableContent parity).
#[tokio::test]
async fn test_plugin_invalid_json_fails_closed() {
    let state = Arc::new(MockPluginState {
        bad_json: true,
        ..Default::default()
    });
    let port = start_mock_plugin(state.clone()).await;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: test_auth_cfg(),
        http_plugins: vec![plugin_cfg(port, vec!["login"], true)],
        ..Default::default()
    };
    let bind_port = cfg.bind_port;
    let (_handle, _) = start_test_server(cfg).await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", bind_port).parse().unwrap();
    let (conn, resp) = login_with_test_token(addr)
        .await
        .expect("login returns a response");
    assert!(
        resp.error
            .as_deref()
            .unwrap_or("")
            .contains("invalid response"),
        "non-JSON plugin response must fail the login, got: {:?}",
        resp.error
    );
    drop(conn);
}

/// Build a NewProxy carrying every field Go frp sends (types.go
/// NewProxyContent = msg.NewProxy + UserInfo). `subdomain` stays None: the
/// test server has no sub_domain_host, and Go rejects a subdomain then too.
fn full_new_proxy(name: &str, remote_port: i32) -> NewProxy {
    let mut headers = std::collections::HashMap::new();
    headers.insert("X-Custom".to_string(), "h1".to_string());
    let mut response_headers = std::collections::HashMap::new();
    response_headers.insert("X-Resp".to_string(), "r1".to_string());
    let mut annotations = std::collections::HashMap::new();
    annotations.insert("note".to_string(), "n1".to_string());
    let mut np_metas = std::collections::HashMap::new();
    np_metas.insert("proxy-meta".to_string(), "m1".to_string());
    NewProxy {
        proxy_name: name.into(),
        proxy_type: "tcp".into(),
        use_encryption: Some(true),
        use_compression: Some(true),
        group: Some("g1".into()),
        group_key: Some("gk".into()),
        local_str: Some("127.0.0.1:8080".into()),
        remote_port: Some(remote_port),
        sk: Some("skey".into()),
        custom_domains: Some(vec!["t.example.com".into()]),
        subdomain: None,
        locations: Some(vec!["/".into()]),
        http_user: Some("hu".into()),
        http_pwd: Some("hp".into()),
        host_header_rewrite: Some("rewrite.example.com".into()),
        headers: Some(headers),
        response_headers: Some(response_headers),
        route_by_http_user: Some("rbu".into()),
        allow_users: Some(vec!["bob".into()]),
        bandwidth_limit: Some("1MB".into()),
        bandwidth_limit_mode: Some("client".into()),
        annotations: Some(annotations),
        metas: Some(np_metas),
        multiplexer: Some("yamux".into()),
        virtual_net: None,
        proxy_protocol_version: None,
        advertise_subnet: None,
        vnet_ip: None,
        vnet_netmask: None,
        vnet_mtu: None,
    }
}

/// Send a NewProxy on an established control and return the NewProxyResp.
async fn send_new_proxy(
    provider: &mut frp_core::transport::IoStream,
    np: NewProxy,
) -> msg::NewProxyResp {
    write_msg_v1(provider, &FrpMessage::NewProxy(Box::new(np)))
        .await
        .expect("send NewProxy");
    match read_msg_v1(provider).await.expect("NewProxyResp") {
        FrpMessage::NewProxyResp(r) => r,
        other => panic!("expected NewProxyResp, got {:?}", other.v1_type_byte()),
    }
}

/// The NewProxy hook payload carries the Go `user` object (login identity)
/// plus every flat msg.NewProxy field Go sends (P2 audit fix).
#[tokio::test]
async fn test_plugin_new_proxy_content_user_object_and_fields() {
    let state = Arc::new(MockPluginState::default());
    let port = start_mock_plugin(state.clone()).await;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: test_auth_cfg(),
        http_plugins: vec![plugin_cfg(port, vec!["Login", "NewProxy"], true)],
        ..Default::default()
    };
    let bind_port = cfg.bind_port;
    let (_handle, _) = start_test_server(cfg).await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", bind_port).parse().unwrap();

    let mut metas = std::collections::HashMap::new();
    metas.insert("env".to_string(), "test".to_string());
    let (mut provider, resp) = login_with_identity(addr, "alice", metas)
        .await
        .expect("login succeeds");
    assert!(resp.error.is_none(), "login rejected: {:?}", resp.error);

    let remote_port = allocate_port();
    let resp = send_new_proxy(
        &mut provider,
        full_new_proxy("tcp-test", remote_port as i32),
    )
    .await;
    assert!(resp.error.is_none(), "NewProxy rejected: {:?}", resp.error);
    drop(provider);

    let requests = state.requests.lock().unwrap();
    let (_, content) = requests
        .iter()
        .find(|(op, _)| op == "NewProxy")
        .unwrap_or_else(|| panic!("NewProxy hook must fire; got requests: {requests:?}"));
    // Go UserInfo object: {user, metas, run_id} from the login.
    assert_eq!(content["user"]["user"], "alice");
    assert_eq!(content["user"]["metas"]["env"], "test");
    assert!(
        content["user"]["run_id"]
            .as_str()
            .is_some_and(|r| !r.is_empty()),
        "user.run_id must be present"
    );
    assert_eq!(
        content["user"]["run_id"], content["run_id"],
        "user.run_id must equal the top-level run_id"
    );
    // Every flat msg.NewProxy field Go sends (missing-field audit fix).
    assert_eq!(content["proxy_name"], "tcp-test");
    assert_eq!(content["proxy_type"], "tcp");
    assert_eq!(content["use_encryption"], true);
    assert_eq!(content["use_compression"], true);
    assert_eq!(content["group"], "g1");
    assert_eq!(content["group_key"], "gk");
    assert_eq!(content["local_str"], "127.0.0.1:8080");
    assert_eq!(content["remote_port"], remote_port);
    assert_eq!(content["sk"], "skey");
    assert_eq!(content["custom_domains"][0], "t.example.com");
    assert_eq!(content["locations"][0], "/");
    assert_eq!(content["http_user"], "hu", "Go wire name http_user");
    assert_eq!(content["http_pwd"], "hp", "Go wire name http_pwd");
    assert_eq!(content["host_header_rewrite"], "rewrite.example.com");
    assert_eq!(content["headers"]["X-Custom"], "h1");
    assert_eq!(content["response_headers"]["X-Resp"], "r1");
    assert_eq!(content["route_by_http_user"], "rbu");
    assert_eq!(content["allow_users"][0], "bob");
    assert_eq!(content["bandwidth_limit"], "1MB");
    assert_eq!(content["bandwidth_limit_mode"], "client");
    assert_eq!(content["annotations"]["note"], "n1");
    assert_eq!(content["metas"]["proxy-meta"], "m1");
    assert_eq!(content["multiplexer"], "yamux");
    // Login content stays flat (no user object) — Go LoginContent parity.
    let (_, login_content) = requests
        .iter()
        .find(|(op, _)| op == "Login")
        .expect("Login hook must fire");
    assert!(
        login_content.get("user").is_none_or(|u| u.is_string()),
        "Login content carries the flat user string, never the user object (Go LoginContent parity)"
    );
    assert_eq!(
        login_content["user"], "alice",
        "flat user field must round-trip"
    );
}

/// A plugin returning unchange:false + mutated Login content has its
/// mutation applied BEFORE the server continues (Go service.go ordering):
/// pool_count drives the ReqWorkConn batch, and the mutated metas land in
/// the recorded user object seen by the NewProxy hook.
#[tokio::test]
async fn test_plugin_login_mutation_applied() {
    // Plugin A mutates the Login; plugin B (NewProxy-only) observes the
    // recorded identity after mutation.
    let mutator = Arc::new(MockPluginState {
        mutate_response: Some(json!({
            "pool_count": 3,
            "metas": { "env": "mutated" },
        })),
        ..Default::default()
    });
    let observer = Arc::new(MockPluginState::default());
    let mutator_port = start_mock_plugin(mutator.clone()).await;
    let observer_port = start_mock_plugin(observer.clone()).await;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: test_auth_cfg(),
        http_plugins: vec![
            plugin_cfg(mutator_port, vec!["Login"], true),
            plugin_cfg(observer_port, vec!["NewProxy"], true),
        ],
        ..Default::default()
    };
    let bind_port = cfg.bind_port;
    let (_handle, _) = start_test_server(cfg).await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", bind_port).parse().unwrap();

    let mut metas = std::collections::HashMap::new();
    metas.insert("orig".to_string(), "1".to_string());
    let (mut provider, resp) = login_with_identity(addr, "alice", metas)
        .await
        .expect("login succeeds");
    assert!(resp.error.is_none(), "login rejected: {:?}", resp.error);

    // Sent pool_count was 1 (drained by raw_login_full); the mutated
    // pool_count 3 must trigger 2 more ReqWorkConn right after login.
    for _ in 0..2 {
        match tokio::time::timeout(Duration::from_secs(3), read_msg_v1(&mut provider)).await {
            Ok(Ok(FrpMessage::ReqWorkConn(_))) => {}
            Ok(Ok(other)) => panic!("expected ReqWorkConn, got {:?}", other.v1_type_byte()),
            Ok(Err(e)) => panic!("read error: {e}"),
            Err(_) => panic!("pool_count mutation not applied: no extra ReqWorkConn arrived"),
        }
    }

    // The NewProxy hook's user object must carry the MUTATED metas.
    let remote_port = allocate_port();
    let resp = send_new_proxy(&mut provider, full_new_proxy("tcp-mut", remote_port as i32)).await;
    assert!(resp.error.is_none(), "NewProxy rejected: {:?}", resp.error);
    drop(provider);

    let requests = observer.requests.lock().unwrap();
    let (_, content) = requests
        .iter()
        .find(|(op, _)| op == "NewProxy")
        .expect("NewProxy hook must fire");
    assert_eq!(
        content["user"]["metas"]["env"], "mutated",
        "user.metas must reflect the plugin-mutated login"
    );
    assert_eq!(content["user"]["user"], "alice");
    assert!(
        content["user"]["metas"].get("orig").is_none(),
        "the original metas key must be replaced by the mutation"
    );
}

/// Go #5792/#5802: `unchange:false` with an explicit `"content": null`
/// must fail closed immediately in the plugin manager with
/// `"send login request to plugin [<name>] error"` (rather than zero-filling
/// Login fields and failing later in auth).
#[tokio::test]
async fn test_plugin_null_content_mutation_rejects_login() {
    let state = Arc::new(MockPluginState {
        mutate_response: Some(serde_json::Value::Null),
        ..Default::default()
    });
    let port = start_mock_plugin(state.clone()).await;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: test_auth_cfg(),
        http_plugins: vec![plugin_cfg(port, vec!["login"], true)],
        ..Default::default()
    };
    let bind_port = cfg.bind_port;
    let (_handle, _) = start_test_server(cfg).await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", bind_port).parse().unwrap();

    let (conn, resp) = login_with_test_token(addr)
        .await
        .expect("login returns a response");
    assert_eq!(
        resp.error.as_deref(),
        Some(format!("send login request to plugin [mock-{port}] error").as_str()),
        "explicit null content on Login must fail closed in plugin manager"
    );
    drop(conn);
}

/// A plugin returning unchange:false + mutated NewProxy content has its
/// mutation applied BEFORE port allocation/registration (Go control.go
/// ordering): the response names the mutated proxy.
#[tokio::test]
async fn test_plugin_new_proxy_mutation_applied() {
    let state = Arc::new(MockPluginState {
        mutate_response: Some(json!({ "proxy_name": "renamed-tcp" })),
        ..Default::default()
    });
    let port = start_mock_plugin(state.clone()).await;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: test_auth_cfg(),
        http_plugins: vec![plugin_cfg(port, vec!["Login", "NewProxy"], true)],
        ..Default::default()
    };
    let bind_port = cfg.bind_port;
    let (_handle, _) = start_test_server(cfg).await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", bind_port).parse().unwrap();

    let (mut provider, resp) = login_with_test_token(addr).await.expect("login succeeds");
    assert!(resp.error.is_none(), "login rejected: {:?}", resp.error);

    let remote_port = allocate_port();
    let resp = send_new_proxy(
        &mut provider,
        full_new_proxy("orig-tcp", remote_port as i32),
    )
    .await;
    assert_eq!(
        resp.proxy_name, "renamed-tcp",
        "NewProxyResp must carry the plugin-mutated proxy_name"
    );
    assert!(resp.error.is_none(), "NewProxy rejected: {:?}", resp.error);
    drop(provider);
}

/// Mutating plugins chain (Go handleMutableContent, manager.go:79-83):
/// plugin N receives plugin N-1's output, not the original content.
#[tokio::test]
async fn test_plugin_mutations_chain() {
    let first = Arc::new(MockPluginState {
        mutate_response: Some(json!({ "chain_stage": 1 })),
        ..Default::default()
    });
    let second = Arc::new(MockPluginState {
        mutate_response: Some(json!({ "chain_stage": 2 })),
        ..Default::default()
    });
    let first_port = start_mock_plugin(first.clone()).await;
    let second_port = start_mock_plugin(second.clone()).await;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: test_auth_cfg(),
        http_plugins: vec![
            plugin_cfg(first_port, vec!["Login"], true),
            plugin_cfg(second_port, vec!["Login"], true),
        ],
        ..Default::default()
    };
    let bind_port = cfg.bind_port;
    let (_handle, _) = start_test_server(cfg).await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", bind_port).parse().unwrap();
    let (provider, resp) = login_with_test_token(addr).await.expect("login succeeds");
    assert!(resp.error.is_none(), "login rejected: {:?}", resp.error);
    drop(provider);

    // The second plugin must have received the FIRST plugin's output
    // (chain_stage:1) — not the original login content.
    let requests = second.requests.lock().unwrap();
    let (_, content) = requests
        .iter()
        .find(|(op, _)| op == "Login")
        .expect("second plugin's Login hook must fire");
    assert_eq!(
        content["chain_stage"], 1,
        "plugin 2 must see plugin 1's mutated content (chaining)"
    );
}

/// Go parity (server/service.go handleConnection): the plugin hook runs
/// BEFORE VerifyLogin (inside RegisterControl) — a failed-auth (bad token)
/// login STILL reaches the plugin. Monitoring/security plugins depend on
/// seeing every login attempt. The plugin's rejection reason surfaces in
/// the LoginResp error, not the token-auth error.
#[tokio::test]
async fn test_plugin_reached_before_auth_on_bad_token() {
    let state = Arc::new(MockPluginState {
        reject: true,
        reject_reason: "denied by policy".into(),
        ..Default::default()
    });
    let port = start_mock_plugin(state.clone()).await;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: test_auth_cfg(),
        http_plugins: vec![plugin_cfg(port, vec!["Login"], true)],
        ..Default::default()
    };
    let bind_port = cfg.bind_port;
    let (_handle, _) = start_test_server(cfg).await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", bind_port).parse().unwrap();

    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let (conn, resp) = raw_login_full(
        addr,
        Some("wrong-privilege-key".into()),
        Some(ts),
        TEST_TOKEN,
        None,
        None,
        Some(1),
    )
    .await
    .expect("login returns a response");
    assert!(
        resp.error
            .as_deref()
            .unwrap_or("")
            .contains("denied by policy"),
        "the plugin (not auth) must reject a bad-token login, got: {:?}",
        resp.error
    );
    assert!(
        state.captured.lock().unwrap().is_some(),
        "the Login hook must fire before auth — a failed-auth login still reaches the plugin"
    );
    drop(conn);
}

/// Go parity: VerifyLogin verifies the MUTATED login (`m = &retContent.Login`,
/// service.go:467-473) — a plugin that repairs the privilege_key (and
/// timestamp) turns a bad-token login into a successful one.
#[tokio::test]
async fn test_plugin_mutation_repairs_bad_token() {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let good_key = frp_core::auth::generate_token(TEST_TOKEN, ts);
    let mutator = Arc::new(MockPluginState {
        mutate_response: Some(json!({
            "privilege_key": good_key,
            "timestamp": ts,
        })),
        ..Default::default()
    });
    let port = start_mock_plugin(mutator.clone()).await;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: test_auth_cfg(),
        http_plugins: vec![plugin_cfg(port, vec!["Login"], true)],
        ..Default::default()
    };
    let bind_port = cfg.bind_port;
    let (_handle, _) = start_test_server(cfg).await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", bind_port).parse().unwrap();

    let (conn, resp) = raw_login_full(
        addr,
        Some("wrong-privilege-key".into()),
        Some(ts),
        TEST_TOKEN,
        None,
        None,
        Some(1),
    )
    .await
    .expect("login returns a response");
    assert!(
        resp.error.is_none(),
        "auth must verify the MUTATED login (plugin repaired the token), got: {:?}",
        resp.error
    );
    drop(conn);
}

/// Go parity: the negative pool_count rejection runs in NewControl AFTER
/// VerifyLogin (server/control.go:437), so it sees the MUTATED login — a
/// plugin that repairs pool_count (-1 → 1) lets the login proceed instead
/// of the rejection firing on the pre-mutation value.
#[tokio::test]
async fn test_plugin_mutation_repairs_negative_pool_count() {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let key = frp_core::auth::generate_token(TEST_TOKEN, ts);
    let mutator = Arc::new(MockPluginState {
        mutate_response: Some(json!({ "pool_count": 1 })),
        ..Default::default()
    });
    let port = start_mock_plugin(mutator.clone()).await;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: test_auth_cfg(),
        http_plugins: vec![plugin_cfg(port, vec!["Login"], true)],
        ..Default::default()
    };
    let bind_port = cfg.bind_port;
    let (_handle, _) = start_test_server(cfg).await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", bind_port).parse().unwrap();

    let (conn, resp) = raw_login_full(addr, Some(key), Some(ts), TEST_TOKEN, None, None, Some(-1))
        .await
        .expect("login returns a response");
    assert!(
        resp.error.is_none(),
        "pool_count must be validated on the MUTATED login (plugin repaired -1), got: {:?}",
        resp.error
    );
    drop(conn);
}

/// Go parity (server/service.go:852-888): the NewWorkConn plugin hook runs
/// BEFORE auth verification and its mutation REPLACES the message
/// (`newMsg = &retContent.NewWorkConn`), then VerifyNewWorkConn verifies
/// the MUTATED message. A plugin that rewrites privilege_key to a WRONG
/// value turns a VALID work conn into a rejected one — under the old
/// auth-before-plugin order the valid key passed auth first and the conn
/// would have been pooled.
#[tokio::test]
async fn test_plugin_new_work_conn_mutation_bad_key_rejects_valid_conn() {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let good_key = frp_core::auth::generate_token(TEST_TOKEN, ts);
    let mutator = Arc::new(MockPluginState {
        mutate_response: Some(json!({ "privilege_key": "bogus" })),
        ..Default::default()
    });
    let port = start_mock_plugin(mutator.clone()).await;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: AuthServerConfig {
            additional_auth_scopes: vec!["NewWorkConns".into()],
            ..test_auth_cfg()
        },
        http_plugins: vec![plugin_cfg(port, vec!["NewWorkConn"], true)],
        ..Default::default()
    };
    let bind_port = cfg.bind_port;
    let (_handle, _) = start_test_server(cfg).await;
    let addr: SocketAddr = format!("127.0.0.1:{bind_port}").parse().unwrap();

    let (provider, resp) = login_with_test_token(addr).await.expect("login succeeds");
    assert!(resp.error.is_none(), "login rejected: {:?}", resp.error);
    let run_id = resp.run_id.expect("run_id");

    // A VALID-key work conn; the plugin rewrites the key to a wrong one, so
    // auth (which runs AFTER the hook, on the mutated message) rejects it
    // and the server closes the connection.
    let mut work = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect work conn");
    write_msg_v1(
        &mut work,
        &FrpMessage::NewWorkConn(msg::NewWorkConn {
            run_id: Some(run_id.clone()),
            timestamp: Some(ts),
            privilege_key: Some(good_key.clone()),
        }),
    )
    .await
    .expect("send NewWorkConn");

    // Round-11 F2 (Go parity, service.go:512-522): the rejection arrives as
    // a StartWorkConn error frame on the conn, then the conn closes.
    let mut work = &mut work;
    let frame = tokio::time::timeout(Duration::from_secs(2), read_msg_v1(&mut work))
        .await
        .expect("rejection StartWorkConn frame must arrive")
        .expect("read rejection frame");
    match frame {
        FrpMessage::StartWorkConn(swc) => assert_eq!(
            swc.error.as_deref(),
            Some("token in login doesn't match token from configuration"),
            "rejection error text for plugin-rewritten privilege_key"
        ),
        other => panic!(
            "expected StartWorkConn rejection, got {:?}",
            other.v1_type_byte()
        ),
    }
    let mut buf = [0u8; 64];
    match tokio::time::timeout(Duration::from_secs(2), work.read(&mut buf)).await {
        Ok(Ok(0)) => {}
        Ok(Ok(n)) => panic!("rejected work conn must close after the frame, got {n} bytes"),
        Ok(Err(_)) => {} // RST is also a valid close
        Err(_) => panic!("rejected work conn must be closed after the rejection frame"),
    }

    // The hook must have fired with the Go wire shape: `user` object + the
    // flat NewWorkConn msg (run_id, timestamp, privilege_key).
    let requests = mutator.requests.lock().unwrap();
    let (_, content) = requests
        .iter()
        .find(|(op, _)| op == "NewWorkConn")
        .expect("new_work_conn hook must fire");
    assert_eq!(content["run_id"], run_id);
    assert_eq!(content["timestamp"], ts);
    assert_eq!(content["privilege_key"], good_key);
    assert_eq!(content["user"]["run_id"], run_id);
    drop(provider);
}

/// Go parity: VerifyNewWorkConn verifies the MUTATED message — a plugin
/// that repairs privilege_key (for the client's timestamp) turns a
/// mismatched work conn into an accepted (pooled) one.
#[tokio::test]
async fn test_plugin_new_work_conn_mutation_repairs_bad_key() {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let good_key = frp_core::auth::generate_token(TEST_TOKEN, ts);
    let mutator = Arc::new(MockPluginState {
        mutate_response: Some(json!({ "privilege_key": good_key })),
        ..Default::default()
    });
    let port = start_mock_plugin(mutator.clone()).await;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: AuthServerConfig {
            additional_auth_scopes: vec!["NewWorkConns".into()],
            ..test_auth_cfg()
        },
        http_plugins: vec![plugin_cfg(port, vec!["NewWorkConn"], true)],
        ..Default::default()
    };
    let bind_port = cfg.bind_port;
    let (_handle, _) = start_test_server(cfg).await;
    let addr: SocketAddr = format!("127.0.0.1:{bind_port}").parse().unwrap();

    let (provider, resp) = login_with_test_token(addr).await.expect("login succeeds");
    assert!(resp.error.is_none(), "login rejected: {:?}", resp.error);
    let run_id = resp.run_id.expect("run_id");

    // A WRONG-key work conn; the plugin repairs the key, so auth (which
    // runs AFTER the hook, on the mutated message) passes and the conn is
    // pooled (held open — no StartWorkConn without a pending proxy request).
    let mut work = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect work conn");
    write_msg_v1(
        &mut work,
        &FrpMessage::NewWorkConn(msg::NewWorkConn {
            run_id: Some(run_id),
            timestamp: Some(ts),
            privilege_key: Some("wrong-key".into()),
        }),
    )
    .await
    .expect("send NewWorkConn");

    let mut buf = [0u8; 64];
    let pooled = tokio::time::timeout(Duration::from_millis(300), work.read(&mut buf)).await;
    assert!(
        pooled.is_err(),
        "plugin-repaired work conn must be accepted (pooled, stream stays open)"
    );
    drop(provider);
}

/// Regression: with a plugin configured that does NOT mutate
/// (`unchange:true` default), a VALID work conn must still pool — the hook
/// must not consume or drop the connection.
#[tokio::test]
async fn test_plugin_new_work_conn_noop_keeps_valid_conn_pooled() {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let good_key = frp_core::auth::generate_token(TEST_TOKEN, ts);
    let noop = Arc::new(MockPluginState::default());
    let port = start_mock_plugin(noop.clone()).await;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: AuthServerConfig {
            additional_auth_scopes: vec!["NewWorkConns".into()],
            ..test_auth_cfg()
        },
        http_plugins: vec![plugin_cfg(port, vec!["NewWorkConn"], true)],
        ..Default::default()
    };
    let bind_port = cfg.bind_port;
    let (_handle, _) = start_test_server(cfg).await;
    let addr: SocketAddr = format!("127.0.0.1:{bind_port}").parse().unwrap();

    let (provider, resp) = login_with_test_token(addr).await.expect("login succeeds");
    assert!(resp.error.is_none(), "login rejected: {:?}", resp.error);
    let run_id = resp.run_id.expect("run_id");

    let mut work = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect work conn");
    write_msg_v1(
        &mut work,
        &FrpMessage::NewWorkConn(msg::NewWorkConn {
            run_id: Some(run_id),
            timestamp: Some(ts),
            privilege_key: Some(good_key),
        }),
    )
    .await
    .expect("send NewWorkConn");

    let mut buf = [0u8; 64];
    let pooled = tokio::time::timeout(Duration::from_millis(300), work.read(&mut buf)).await;
    assert!(
        pooled.is_err(),
        "valid work conn must pool even with a no-op plugin hook (stream stays open)"
    );
    assert!(
        noop.requests
            .lock()
            .unwrap()
            .iter()
            .any(|(op, _)| op == "NewWorkConn"),
        "the new_work_conn hook must fire for a no-op plugin too"
    );
    drop(provider);
}

/// Log in over a yamux control stream (V1, tcp_mux ON): dial, wrap in
/// yamux, open the control stream, send Login, read LoginResp, drain the
/// pre-warm ReqWorkConn. Returns the encrypted control stream, the yamux
/// session (for opening work streams), and the run_id.
///
/// Same pattern as work_conn_auth.rs::yamux_login (test files are separate
/// crates; helpers are duplicated). The login uses pool_count 1 (the
/// production frpc default): the server prewarms exactly `pool_count`
/// ReqWorkConns (Go control.go:690, no floor — round-8 F3 removed the old
/// clamp that prewarmed one even for pool_count 0).
async fn yamux_login(addr: SocketAddr) -> (IoStream, frp_core::mux::YamuxSession, String) {
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect to server");
    let (control_yamux, session) =
        frp_core::mux::client_mux(tcp, &frp_core::mux::TcpMuxConfig::default())
            .await
            .expect("yamux client init");
    let mut control = IoStream::Yamux(control_yamux);

    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let key = frp_core::auth::generate_token(TEST_TOKEN, ts);
    let login = FrpMessage::Login(Box::new(msg::Login {
        version: Some(frp_core::VERSION.into()),
        hostname: Some("yamux-plugin-test".into()),
        os: Some(std::env::consts::OS.into()),
        arch: Some(std::env::consts::ARCH.into()),
        user: None,
        run_id: None,
        client_id: None,
        pool_count: Some(1),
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

    // The pre-warm ReqWorkConn arrives through the encrypted writer.
    let mut control = control
        .into_encrypted(frp_core::encryption::derive_key(TEST_TOKEN))
        .expect("wrap control in encryption");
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
    (control, session, run_id)
}

/// Open a fresh yamux stream on `session` and write one message on it.
async fn open_yamux_and_write(session: &frp_core::mux::YamuxSession, msg: &FrpMessage) -> IoStream {
    let stream = session.open_stream().await.expect("open yamux stream");
    let mut io = IoStream::Yamux(stream);
    write_msg_v1(&mut io, msg)
        .await
        .expect("write message on yamux stream");
    io
}

/// Assert the server DROPS the yamux stream: EOF or RST within 2s.
async fn assert_stream_closed(mut io: IoStream, what: &str) {
    let mut buf = [0u8; 64];
    match tokio::time::timeout(Duration::from_secs(2), io.read(&mut buf)).await {
        Ok(Ok(0)) => {}
        Ok(Ok(n)) => panic!("{what}: expected EOF, got {n} bytes"),
        Ok(Err(_)) => {} // RST is also a valid close
        Err(_) => panic!("{what}: stream was NOT closed by the server (still open / pooled)"),
    }
}

/// Go parity on the yamux work-conn path (control/mod.rs): the plugin hook
/// runs BEFORE auth on the yamux stream too — a plugin that rewrites
/// privilege_key to a WRONG value drops a VALID work stream.
#[tokio::test]
async fn test_plugin_new_work_conn_mutation_yamux_rejects_valid_stream() {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let good_key = frp_core::auth::generate_token(TEST_TOKEN, ts);
    let mutator = Arc::new(MockPluginState {
        mutate_response: Some(json!({ "privilege_key": "bogus" })),
        ..Default::default()
    });
    let port = start_mock_plugin(mutator.clone()).await;

    let bind_port = allocate_port();
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port,
        auth: AuthServerConfig {
            additional_auth_scopes: vec!["NewWorkConns".into()],
            ..test_auth_cfg()
        },
        http_plugins: vec![plugin_cfg(port, vec!["NewWorkConn"], true)],
        ..Default::default()
    };
    let (_handle, _) = start_test_server_tcpmux_on(cfg).await;
    let addr: SocketAddr = format!("127.0.0.1:{bind_port}").parse().unwrap();

    let (_control, session, run_id) = yamux_login(addr).await;

    let io = open_yamux_and_write(
        &session,
        &FrpMessage::NewWorkConn(msg::NewWorkConn {
            run_id: Some(run_id),
            timestamp: Some(ts),
            privilege_key: Some(good_key),
        }),
    )
    .await;
    // Round-11 F2 (Go parity, service.go:512-522): the rejection is a
    // StartWorkConn error frame on the stream, then the stream closes.
    let mut io = io;
    let frame = tokio::time::timeout(Duration::from_secs(2), read_msg_v1(&mut io))
        .await
        .expect("rejection StartWorkConn frame must arrive on the yamux stream")
        .expect("read rejection frame");
    match frame {
        FrpMessage::StartWorkConn(swc) => assert_eq!(
            swc.error.as_deref(),
            Some("token in login doesn't match token from configuration"),
            "rejection error text for plugin-rewritten privilege_key (yamux)"
        ),
        other => panic!(
            "expected StartWorkConn rejection on yamux stream, got type {}",
            other.v1_type_byte()
        ),
    }
    assert_stream_closed(io, "valid-key yamux work stream rewritten by plugin").await;

    assert!(
        mutator
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|(op, _)| op == "NewWorkConn"),
        "the new_work_conn hook must fire on the yamux path"
    );
}

/// Go parity on the yamux work-conn path (control/mod.rs): a plugin that
/// repairs privilege_key turns a mismatched work stream into a pooled one.
#[tokio::test]
async fn test_plugin_new_work_conn_mutation_yamux_repairs_bad_key() {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let good_key = frp_core::auth::generate_token(TEST_TOKEN, ts);
    let mutator = Arc::new(MockPluginState {
        mutate_response: Some(json!({ "privilege_key": good_key })),
        ..Default::default()
    });
    let port = start_mock_plugin(mutator.clone()).await;

    let bind_port = allocate_port();
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port,
        auth: AuthServerConfig {
            additional_auth_scopes: vec!["NewWorkConns".into()],
            ..test_auth_cfg()
        },
        http_plugins: vec![plugin_cfg(port, vec!["NewWorkConn"], true)],
        ..Default::default()
    };
    let (_handle, _) = start_test_server_tcpmux_on(cfg).await;
    let addr: SocketAddr = format!("127.0.0.1:{bind_port}").parse().unwrap();

    let (_control, session, run_id) = yamux_login(addr).await;

    let mut io = open_yamux_and_write(
        &session,
        &FrpMessage::NewWorkConn(msg::NewWorkConn {
            run_id: Some(run_id),
            timestamp: Some(ts),
            privilege_key: Some("wrong-key".into()),
        }),
    )
    .await;
    let mut buf = [0u8; 64];
    let kept = tokio::time::timeout(Duration::from_millis(300), async {
        io.read(&mut buf).await
    })
    .await;
    assert!(
        kept.is_err(),
        "plugin-repaired yamux work stream must be pooled (stays open), not closed"
    );
}

/// Plugin REJECT on the raw-TCP work-conn hook (dispatch.rs plugin-Err
/// arm): a plugin whose handler answers `{"reject":true,
/// "rejectReason":...}` makes `notify` return Err(reason), and the reason
/// is forwarded VERBATIM in the StartWorkConn rejection frame — the
/// round-11 F2 error-frame-before-close shape, distinct from the mutation
/// arms (bad-key mutation → auth text) pinned above.
#[tokio::test]
async fn test_plugin_new_work_conn_reject_arm_raw() {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let good_key = frp_core::auth::generate_token(TEST_TOKEN, ts);
    let rejector = Arc::new(MockPluginState {
        reject: true,
        reject_reason: "no new work conns for you".into(),
        ..Default::default()
    });
    let port = start_mock_plugin(rejector.clone()).await;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: AuthServerConfig {
            additional_auth_scopes: vec!["NewWorkConns".into()],
            ..test_auth_cfg()
        },
        http_plugins: vec![plugin_cfg(port, vec!["NewWorkConn"], true)],
        ..Default::default()
    };
    let bind_port = cfg.bind_port;
    let (_handle, _) = start_test_server(cfg).await;
    let addr: SocketAddr = format!("127.0.0.1:{bind_port}").parse().unwrap();

    let (provider, resp) = login_with_test_token(addr).await.expect("login succeeds");
    assert!(resp.error.is_none(), "login rejected: {:?}", resp.error);
    let run_id = resp.run_id.expect("run_id");

    // A VALID-key work conn; the plugin rejects the hook outright, so the
    // rejection text is the plugin's own reason, not an auth error.
    let mut work = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect work conn");
    write_msg_v1(
        &mut work,
        &FrpMessage::NewWorkConn(msg::NewWorkConn {
            run_id: Some(run_id.clone()),
            timestamp: Some(ts),
            privilege_key: Some(good_key),
        }),
    )
    .await
    .expect("send NewWorkConn");

    let mut work = &mut work;
    let frame = tokio::time::timeout(Duration::from_secs(2), read_msg_v1(&mut work))
        .await
        .expect("rejection StartWorkConn frame must arrive")
        .expect("read rejection frame");
    match frame {
        FrpMessage::StartWorkConn(swc) => assert_eq!(
            swc.error.as_deref(),
            Some("no new work conns for you"),
            "rejection error text must carry the plugin's rejectReason verbatim"
        ),
        other => panic!(
            "expected StartWorkConn rejection, got type {}",
            other.v1_type_byte()
        ),
    }
    let mut buf = [0u8; 64];
    match tokio::time::timeout(Duration::from_secs(2), work.read(&mut buf)).await {
        Ok(Ok(0)) => {}
        Ok(Ok(n)) => panic!("rejected work conn must close after the frame, got {n} bytes"),
        Ok(Err(_)) => {} // RST is also a valid close
        Err(_) => panic!("rejected work conn must be closed after the rejection frame"),
    }

    assert!(
        rejector
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|(op, _)| op == "NewWorkConn"),
        "the new_work_conn hook must fire before the reject"
    );
    drop(provider);
}

/// The same plugin-reject arm on the yamux work-conn path
/// (control/mod.rs plugin-Err arm): rejectReason forwarded verbatim, then
/// the stream closes.
#[tokio::test]
async fn test_plugin_new_work_conn_reject_arm_yamux() {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let good_key = frp_core::auth::generate_token(TEST_TOKEN, ts);
    let rejector = Arc::new(MockPluginState {
        reject: true,
        reject_reason: "no new work conns for you".into(),
        ..Default::default()
    });
    let port = start_mock_plugin(rejector.clone()).await;

    let bind_port = allocate_port();
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port,
        auth: AuthServerConfig {
            additional_auth_scopes: vec!["NewWorkConns".into()],
            ..test_auth_cfg()
        },
        http_plugins: vec![plugin_cfg(port, vec!["NewWorkConn"], true)],
        ..Default::default()
    };
    let (_handle, _) = start_test_server_tcpmux_on(cfg).await;
    let addr: SocketAddr = format!("127.0.0.1:{bind_port}").parse().unwrap();

    let (_control, session, run_id) = yamux_login(addr).await;

    let io = open_yamux_and_write(
        &session,
        &FrpMessage::NewWorkConn(msg::NewWorkConn {
            run_id: Some(run_id),
            timestamp: Some(ts),
            privilege_key: Some(good_key),
        }),
    )
    .await;
    let mut io = io;
    let frame = tokio::time::timeout(Duration::from_secs(2), read_msg_v1(&mut io))
        .await
        .expect("rejection StartWorkConn frame must arrive on the yamux stream")
        .expect("read rejection frame");
    match frame {
        FrpMessage::StartWorkConn(swc) => assert_eq!(
            swc.error.as_deref(),
            Some("no new work conns for you"),
            "rejection error text must carry the plugin's rejectReason verbatim (yamux)"
        ),
        other => panic!(
            "expected StartWorkConn rejection on yamux stream, got type {}",
            other.v1_type_byte()
        ),
    }
    assert_stream_closed(io, "plugin-rejected yamux work stream").await;

    assert!(
        rejector
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|(op, _)| op == "NewWorkConn"),
        "the new_work_conn hook must fire on the yamux path before the reject"
    );
}

/// Read one HTTP/1.1 POST request (headers + `Content-Length` JSON body) from
/// a raw TCP socket. Returns `None` on clean EOF before any request bytes.
async fn read_raw_http_json_request(sock: &mut tokio::net::TcpStream) -> Option<serde_json::Value> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match sock.read(&mut tmp).await {
            Ok(0) if buf.is_empty() => return None,
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return None,
        }
    };
    let headers_str = String::from_utf8_lossy(&buf[..header_end]);
    let content_len = headers_str
        .lines()
        .find_map(|line| {
            let (name, val) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("content-length") {
                val.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        match sock.read(&mut tmp).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    }
    serde_json::from_slice(&buf[header_end..header_end + content_len]).ok()
}

/// Go `#5696`:
/// - `200 OK` response body capped at `4 MiB` (`4 MiB` succeeds, `4 MiB + 1` fails closed);
/// - strict `200 OK` required (`201 Created` fails closed);
/// - non-200 error body drains at most `4 KiB`: normal `<= 4 KiB` non-200 bodies
///   drain to EOF and preserve HTTP/1.1 keep-alive connection reuse, whereas a
///   `500` with `64 KiB` `Content-Length` drains at most `4 KiB` and fails
///   promptly with `error code` without waiting for the remaining `60 KiB`.
#[tokio::test]
async fn test_http_plugin_rejects_oversized_4mib_body_and_non_200_status() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncWriteExt;

    const FOUR_MIB: usize = 4 * 1024 * 1024;
    let prefix = b"{\"reject\":false,\"unchange\":true,\"pad\":\"";
    let suffix = b"\"}";
    let exact_pad = FOUR_MIB - prefix.len() - suffix.len();

    let mut exact_4mib_body = Vec::with_capacity(FOUR_MIB);
    exact_4mib_body.extend_from_slice(prefix);
    exact_4mib_body.resize(prefix.len() + exact_pad, b'a');
    exact_4mib_body.extend_from_slice(suffix);
    assert_eq!(exact_4mib_body.len(), FOUR_MIB);

    let mut over_4mib_body = Vec::with_capacity(FOUR_MIB + 1);
    over_4mib_body.extend_from_slice(prefix);
    over_4mib_body.resize(prefix.len() + exact_pad + 1, b'a');
    over_4mib_body.extend_from_slice(suffix);
    assert_eq!(over_4mib_body.len(), FOUR_MIB + 1);

    // 1) 4 MiB exact succeeds; 4 MiB + 1 fails closed; 201 Created fails closed.
    let step = Arc::new(AtomicUsize::new(0));
    let step_srv = step.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plugin_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let step_conn = step_srv.clone();
            let exact = exact_4mib_body.clone();
            let over = over_4mib_body.clone();
            tokio::spawn(async move {
                while read_raw_http_json_request(&mut sock).await.is_some() {
                    match step_conn.fetch_add(1, Ordering::SeqCst) {
                        0 => {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                                exact.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(&exact).await;
                        }
                        1 => {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                                over.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(&over).await;
                        }
                        _ => {
                            let ok_json = b"{\"reject\":false,\"unchange\":true}";
                            let hdr = format!(
                                "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                                ok_json.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(ok_json).await;
                        }
                    }
                    let _ = sock.flush().await;
                }
            });
        }
    });

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: test_auth_cfg(),
        http_plugins: vec![plugin_cfg(plugin_port, vec!["Login"], true)],
        ..Default::default()
    };
    let addr: SocketAddr = format!("127.0.0.1:{}", cfg.bind_port).parse().unwrap();
    let (_handle, _) = start_test_server(cfg).await;

    // Request 0: exact 4 MiB 200 OK -> succeeds.
    let (conn0, resp0) = login_with_test_token(addr).await.expect("4 MiB login");
    assert!(
        resp0.error.is_none(),
        "exact 4 MiB 200 OK plugin response must succeed, got: {:?}",
        resp0.error
    );
    drop(conn0);

    // Request 1: 4 MiB + 1 200 OK -> fails closed.
    let (conn1, resp1) = login_with_test_token(addr).await.expect("4 MiB + 1 login");
    assert!(
        resp1.error.is_some(),
        "4 MiB + 1 200 OK plugin response must fail closed"
    );
    drop(conn1);

    // Request 2: 201 Created -> fails closed with error code (strict 200 OK).
    let (conn2, resp2) = login_with_test_token(addr)
        .await
        .expect("201 Created login");
    let err2 = resp2.error.unwrap_or_default();
    assert!(
        err2.contains("error code") && err2.contains("201"),
        "201 Created must fail closed (strict 200 OK required), got: {err2:?}"
    );
    drop(conn2);

    // 2) Keep-alive reuse on <= 4 KiB 500 body, and <= 4 KiB drain cap on 64 KiB 500 body.
    let accepts = Arc::new(AtomicUsize::new(0));
    let req_idx = Arc::new(AtomicUsize::new(0));
    let (large_err_closed_tx, large_err_closed_rx) = tokio::sync::oneshot::channel::<()>();
    let large_err_closed_tx = Arc::new(std::sync::Mutex::new(Some(large_err_closed_tx)));

    let accepts_srv = accepts.clone();
    let req_idx_srv = req_idx.clone();
    let closed_tx_srv = large_err_closed_tx.clone();
    let drain_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let drain_port = drain_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = drain_listener.accept().await {
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            let req_idx_conn = req_idx_srv.clone();
            let closed_tx_conn = closed_tx_srv.clone();
            tokio::spawn(async move {
                while read_raw_http_json_request(&mut sock).await.is_some() {
                    match req_idx_conn.fetch_add(1, Ordering::SeqCst) {
                        0 => {
                            // Normal <= 4 KiB (1024 B) 500 error body on keep-alive.
                            let body = [b'e'; 1024];
                            let hdr = format!(
                                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(&body).await;
                            let _ = sock.flush().await;
                        }
                        1 => {
                            // Subsequent 200 OK must reuse the SAME TCP connection.
                            let ok_json = b"{\"reject\":false,\"unchange\":true}";
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                ok_json.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(ok_json).await;
                            let _ = sock.flush().await;
                        }
                        _ => {
                            // 500 with 64 KiB Content-Length: send 4 KiB and hold the remaining
                            // 60 KiB unsent. A <= 4 KiB drain stops immediately after 4 KiB,
                            // returns `error code: 500`, and closes the socket without waiting.
                            let first_4k = [b'x'; 4096];
                            let hdr = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 65536\r\nConnection: keep-alive\r\n\r\n";
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(&first_4k).await;
                            let _ = sock.flush().await;
                            let mut probe = [0u8; 16];
                            let _ =
                                tokio::time::timeout(Duration::from_secs(6), sock.read(&mut probe))
                                    .await;
                            if let Some(tx) = closed_tx_conn.lock().unwrap().take() {
                                let _ = tx.send(());
                            }
                            break;
                        }
                    }
                }
            });
        }
    });

    let mut pcfg = plugin_cfg(drain_port, vec!["Login"], true);
    pcfg.timeout = 4;
    let cfg2 = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: test_auth_cfg(),
        http_plugins: vec![pcfg],
        ..Default::default()
    };
    let addr2: SocketAddr = format!("127.0.0.1:{}", cfg2.bind_port).parse().unwrap();
    let (_handle2, _) = start_test_server(cfg2).await;

    // Call 0: 500 with 1 KiB body -> fails with error code 500.
    let (c0, r0) = login_with_test_token(addr2).await.expect("1 KiB 500 login");
    assert!(
        r0.error.as_deref().unwrap_or("").contains("error code"),
        "1 KiB 500 must fail with error code, got: {:?}",
        r0.error
    );
    drop(c0);

    // Call 1: 200 OK -> succeeds AND reuses the exact same keep-alive socket.
    let (c1, r1) = login_with_test_token(addr2)
        .await
        .expect("keep-alive 200 login");
    assert!(
        r1.error.is_none(),
        "keep-alive follow-up 200 OK must succeed, got: {:?}",
        r1.error
    );
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "<= 4 KiB non-200 error drain must preserve HTTP/1.1 keep-alive connection reuse"
    );
    drop(c1);

    // Call 2: 500 with 64 KiB Content-Length (only 4 KiB sent) -> drains <= 4 KiB and
    // returns `error code` promptly (well under the 4s timeout).
    let started = std::time::Instant::now();
    let (c2, r2) = login_with_test_token(addr2)
        .await
        .expect("64 KiB 500 login");
    let elapsed = started.elapsed();
    let err_large = r2.error.unwrap_or_default();
    assert!(
        err_large.contains("error code") && err_large.contains("500"),
        "64 KiB 500 must return status error after 4 KiB drain (not timeout), got: {err_large:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "64 KiB 500 must finish immediately after 4 KiB drain, took {elapsed:?}"
    );
    tokio::time::timeout(Duration::from_secs(2), large_err_closed_rx)
        .await
        .expect("client must close truncated 64 KiB 500 socket promptly")
        .expect("closed signal");
    drop(c2);
}

/// Go `#5696` lifecycle hook cancellation & disconnect `CloseProxy`:
/// 1. A stalled `NewUserConn` plugin does NOT block `Ping`/`Pong` on the control
///    session, and cancels promptly when `CloseProxy` arrives;
/// 2. A stalled `NewProxy` plugin cancels promptly when the control disconnects
///    without registering a zombie proxy;
/// 3. Disconnecting `frpc` with a live registered proxy fires `CloseProxy` on
///    the plugin server (surviving control teardown).
#[tokio::test]
async fn test_http_plugin_hooks_cancel_on_control_or_proxy_close_and_close_proxy_fires_on_disconnect(
) {
    use tokio::io::AsyncWriteExt;

    let new_user_conn_entered = Arc::new(tokio::sync::Notify::new());
    let new_user_conn_cancelled = Arc::new(tokio::sync::Notify::new());
    let new_proxy_entered = Arc::new(tokio::sync::Notify::new());
    let new_proxy_cancelled = Arc::new(tokio::sync::Notify::new());
    let ping_entered = Arc::new(tokio::sync::Notify::new());
    let ping_cancelled = Arc::new(tokio::sync::Notify::new());
    let nwc_entered = Arc::new(tokio::sync::Notify::new());
    let nwc_cancelled = Arc::new(tokio::sync::Notify::new());
    let (close_tx, mut close_rx) =
        tokio::sync::mpsc::unbounded_channel::<(String, serde_json::Value)>();

    let nuc_enter_srv = new_user_conn_entered.clone();
    let nuc_cancel_srv = new_user_conn_cancelled.clone();
    let np_enter_srv = new_proxy_entered.clone();
    let np_cancel_srv = new_proxy_cancelled.clone();
    let ping_enter_srv = ping_entered.clone();
    let ping_cancel_srv = ping_cancelled.clone();
    let nwc_enter_srv = nwc_entered.clone();
    let nwc_cancel_srv = nwc_cancelled.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plugin_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let nuc_enter = nuc_enter_srv.clone();
            let nuc_cancel = nuc_cancel_srv.clone();
            let np_enter = np_enter_srv.clone();
            let np_cancel = np_cancel_srv.clone();
            let ping_enter = ping_enter_srv.clone();
            let ping_cancel = ping_cancel_srv.clone();
            let nwc_enter = nwc_enter_srv.clone();
            let nwc_cancel = nwc_cancel_srv.clone();
            let close_tx = close_tx.clone();
            tokio::spawn(async move {
                while let Some(body) = read_raw_http_json_request(&mut sock).await {
                    let op = body["op"].as_str().unwrap_or_default().to_string();
                    let content = body.get("content").cloned().unwrap_or_default();
                    let proxy_name = content["proxy_name"].as_str().unwrap_or_default();
                    let priv_key = content["privilege_key"].as_str().unwrap_or_default();

                    if op == "NewUserConn" && proxy_name == "p-user" {
                        nuc_enter.notify_one();
                        let mut probe = [0u8; 32];
                        let _ = sock.read(&mut probe).await;
                        nuc_cancel.notify_one();
                        break;
                    }
                    if op == "Ping" && priv_key == "stall-ping" {
                        ping_enter.notify_one();
                        let mut probe = [0u8; 32];
                        let _ = sock.read(&mut probe).await;
                        ping_cancel.notify_one();
                        break;
                    }
                    if op == "NewWorkConn" && priv_key == "stall-nwc" {
                        nwc_enter.notify_one();
                        let mut probe = [0u8; 32];
                        let _ = sock.read(&mut probe).await;
                        nwc_cancel.notify_one();
                        break;
                    }
                    if op == "NewProxy" && proxy_name == "p-stalled" {
                        np_enter.notify_one();
                        let mut probe = [0u8; 32];
                        if tokio::time::timeout(Duration::from_secs(2), sock.read(&mut probe))
                            .await
                            .is_ok()
                        {
                            np_cancel.notify_one();
                            break;
                        }
                        // Uncancelled fallback (pre-fix behavior): answer 200 OK so any
                        // lack of cancellation also exposes zombie registration.
                    }
                    if op == "CloseProxy" {
                        let _ = close_tx.send((proxy_name.to_string(), content));
                    }

                    let ok_json = b"{\"reject\":false,\"unchange\":true}";
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                        ok_json.len()
                    );
                    if sock.write_all(hdr.as_bytes()).await.is_err() {
                        break;
                    }
                    if sock.write_all(ok_json).await.is_err() {
                        break;
                    }
                    let _ = sock.flush().await;
                }
            });
        }
    });

    let mut pcfg = plugin_cfg(
        plugin_port,
        vec![
            "NewProxy",
            "CloseProxy",
            "Ping",
            "NewWorkConn",
            "NewUserConn",
        ],
        true,
    );
    pcfg.timeout = 15;
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: test_auth_cfg(),
        http_plugins: vec![pcfg],
        ..Default::default()
    };
    let addr: SocketAddr = format!("127.0.0.1:{}", cfg.bind_port).parse().unwrap();
    let (_handle, _) = start_test_server(cfg).await;

    // ── Part 1: stalled NewUserConn does not freeze Ping/Pong and cancels on CloseProxy ──
    let (mut ctl1, login1) = login_with_test_token(addr).await.expect("ctl1 login");
    assert!(login1.error.is_none());
    let user_port = allocate_port();
    let mut np_user = full_new_proxy("p-user", user_port as i32);
    np_user.group = None;
    np_user.group_key = None;
    let np_user_resp = send_new_proxy(&mut ctl1, np_user).await;
    assert!(
        np_user_resp.error.is_none(),
        "p-user registration failed: {:?}",
        np_user_resp.error
    );

    let nuc_entered_wait = new_user_conn_entered.notified();
    let mut user_sock = tokio::net::TcpStream::connect(("127.0.0.1", user_port))
        .await
        .expect("connect user_sock to p-user");
    tokio::time::timeout(Duration::from_secs(2), nuc_entered_wait)
        .await
        .expect("NewUserConn hook must start for p-user");

    // While NewUserConn is stalled on its 15s plugin, Ping/Pong on ctl1 must still work promptly!
    write_msg_v1(
        &mut ctl1,
        &FrpMessage::Ping(msg::Ping {
            privilege_key: None,
            timestamp: None,
        }),
    )
    .await
    .expect("send Ping while NewUserConn stalled");
    let pong_frame = tokio::time::timeout(Duration::from_secs(1), read_msg_v1(&mut ctl1))
        .await
        .expect("stalled NewUserConn must NOT block Ping/Pong on the control loop")
        .expect("read Pong");
    match pong_frame {
        FrpMessage::Pong(p) => assert!(p.error.is_none(), "unexpected Pong error: {:?}", p.error),
        other => panic!("expected Pong, got {:?}", other.v1_type_byte()),
    }

    // Send CloseProxy for p-user -> stalled NewUserConn must cancel promptly (< 1.5s, not 15s).
    let nuc_cancel_wait = new_user_conn_cancelled.notified();
    write_msg_v1(
        &mut ctl1,
        &FrpMessage::CloseProxy(msg::CloseProxy {
            proxy_name: "p-user".into(),
        }),
    )
    .await
    .expect("send CloseProxy for p-user");

    tokio::time::timeout(Duration::from_millis(1500), nuc_cancel_wait)
        .await
        .expect("CloseProxy must promptly cancel stalled NewUserConn HTTP call");

    let mut eof_buf = [0u8; 16];
    let user_eof =
        tokio::time::timeout(Duration::from_millis(1500), user_sock.read(&mut eof_buf)).await;
    assert!(
        matches!(user_eof, Ok(Ok(0)) | Ok(Err(_))),
        "cancelled NewUserConn must promptly close user_sock, got: {user_eof:?}"
    );

    let (closed_name, _) = tokio::time::timeout(Duration::from_secs(2), close_rx.recv())
        .await
        .expect("CloseProxy webhook for p-user must arrive")
        .expect("close_rx open");
    assert_eq!(closed_name, "p-user");
    drop(ctl1);

    // ── Part 2: stalled NewProxy cancels on control disconnect without registering proxy ──
    let (mut ctl2, login2) = login_with_test_token(addr).await.expect("ctl2 login");
    assert!(login2.error.is_none());
    let stalled_port = allocate_port();
    let mut np_stalled = full_new_proxy("p-stalled", stalled_port as i32);
    np_stalled.group = None;
    np_stalled.group_key = None;
    let np_entered_wait = new_proxy_entered.notified();
    let np_cancel_wait = new_proxy_cancelled.notified();
    write_msg_v1(&mut ctl2, &FrpMessage::NewProxy(Box::new(np_stalled)))
        .await
        .expect("send NewProxy for p-stalled");
    tokio::time::timeout(Duration::from_secs(2), np_entered_wait)
        .await
        .expect("NewProxy hook must start for p-stalled");

    // Disconnect control session while NewProxy webhook is in flight.
    drop(ctl2);

    tokio::time::timeout(Duration::from_millis(1500), np_cancel_wait)
        .await
        .expect("control disconnect must promptly cancel stalled NewProxy HTTP call");

    // Give the server a brief moment and verify stalled_port was never bound/registered.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let probe_bind = tokio::net::TcpListener::bind(("127.0.0.1", stalled_port)).await;
    assert!(
        probe_bind.is_ok(),
        "cancelled NewProxy must not bind or register zombie proxy on port {stalled_port}: {probe_bind:?}"
    );
    drop(probe_bind);

    // ── Part 3: disconnecting frpc with a live registered proxy fires CloseProxy ──
    let mut metas = std::collections::HashMap::new();
    metas.insert("role".to_string(), "edge".to_string());
    let (mut ctl3, login3) = login_with_identity(addr, "carol", metas)
        .await
        .expect("ctl3 login");
    assert!(login3.error.is_none());
    let disc_port = allocate_port();
    let mut np_disc = full_new_proxy("p-disconnect", disc_port as i32);
    np_disc.group = None;
    np_disc.group_key = None;
    let np_disc_resp = send_new_proxy(&mut ctl3, np_disc).await;
    assert!(
        np_disc_resp.error.is_none(),
        "p-disconnect registration failed: {:?}",
        np_disc_resp.error
    );

    // Disconnect ctl3 abruptly without sending CloseProxy -> cleanup must fire CloseProxy.
    drop(ctl3);

    let (disc_closed_name, disc_closed_content) =
        tokio::time::timeout(Duration::from_secs(2), close_rx.recv())
            .await
            .expect("disconnecting frpc must fire CloseProxy on plugin server")
            .expect("close_rx open");
    assert_eq!(
        disc_closed_name, "p-disconnect",
        "only the registered p-disconnect (never cancelled p-stalled) must fire CloseProxy"
    );
    assert_eq!(disc_closed_content["proxy_name"], "p-disconnect");
    assert_eq!(disc_closed_content["user"]["user"], "carol");
    assert_eq!(disc_closed_content["user"]["metas"]["role"], "edge");

    // ── Part 4: stalled Ping & non-yamux NewWorkConn cancel promptly on control disconnect ──
    let (mut ctl4, login4) = login_with_test_token(addr).await.expect("ctl4 login");
    assert!(login4.error.is_none());
    let run_id4 = login4.run_id.expect("ctl4 run_id");

    let ping_enter_wait = ping_entered.notified();
    let ping_cancel_wait = ping_cancelled.notified();
    write_msg_v1(
        &mut ctl4,
        &FrpMessage::Ping(msg::Ping {
            privilege_key: Some("stall-ping".into()),
            timestamp: None,
        }),
    )
    .await
    .expect("send stalled Ping");
    tokio::time::timeout(Duration::from_secs(2), ping_enter_wait)
        .await
        .expect("Ping hook must start");

    let nwc_enter_wait = nwc_entered.notified();
    let nwc_cancel_wait = nwc_cancelled.notified();
    let mut work4 = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect work4");
    write_msg_v1(
        &mut work4,
        &FrpMessage::NewWorkConn(msg::NewWorkConn {
            run_id: Some(run_id4),
            timestamp: None,
            privilege_key: Some("stall-nwc".into()),
        }),
    )
    .await
    .expect("send stalled NewWorkConn");
    tokio::time::timeout(Duration::from_secs(2), nwc_enter_wait)
        .await
        .expect("NewWorkConn hook must start");

    // Disconnect ctl4 -> both stalled Ping and stalled NewWorkConn cancel promptly!
    drop(ctl4);

    tokio::time::timeout(Duration::from_millis(1500), ping_cancel_wait)
        .await
        .expect("control disconnect must promptly cancel stalled Ping HTTP call");
    tokio::time::timeout(Duration::from_millis(1500), nwc_cancel_wait)
        .await
        .expect("control disconnect must promptly cancel stalled NewWorkConn HTTP call");

    let mut work_eof_buf = [0u8; 16];
    let work_eof =
        tokio::time::timeout(Duration::from_millis(1500), work4.read(&mut work_eof_buf)).await;
    assert!(
        matches!(work_eof, Ok(Ok(0)) | Ok(Err(_))),
        "cancelled NewWorkConn must close work4 socket promptly, got: {work_eof:?}"
    );
}

/// Regression for pipelined `NewProxy` bursts > 64 proxies + queued `CloseProxy` pruning:
/// 1. `frpc` pipelines all `NewProxy` frames back-to-back at startup/reload before
///    reading `NewProxyResp`. Pipelining 80 `NewProxy` frames with a `NewProxy` HTTP
///    plugin enabled must succeed for all 80 proxies while capping concurrent HTTP
///    plugin requests at `<= 64`.
/// 2. A queued `NewProxy` (> 64th in flight) cancelled by `CloseProxy` before reaching
///    an active HTTP slot is pruned without calling the plugin or registering a zombie proxy.
#[tokio::test]
async fn test_http_plugin_pipelined_80_new_proxies_and_queued_close_proxy() {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncWriteExt;

    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let hold_release = Arc::new(tokio::sync::Notify::new());
    let held_64 = Arc::new(tokio::sync::Notify::new());
    let held_count = Arc::new(AtomicUsize::new(0));
    let seen_names = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));

    let active_srv = active.clone();
    let peak_srv = peak.clone();
    let hold_rel_srv = hold_release.clone();
    let held_64_srv = held_64.clone();
    let held_cnt_srv = held_count.clone();
    let seen_srv = seen_names.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plugin_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let active = active_srv.clone();
            let peak = peak_srv.clone();
            let hold_rel = hold_rel_srv.clone();
            let held_64 = held_64_srv.clone();
            let held_cnt = held_cnt_srv.clone();
            let seen = seen_srv.clone();
            tokio::spawn(async move {
                while let Some(body) = read_raw_http_json_request(&mut sock).await {
                    let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(cur, Ordering::SeqCst);

                    let name = body["content"]["proxy_name"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string();
                    seen.lock().unwrap().push(name.clone());

                    if name.starts_with("hold-") {
                        let waiter = hold_rel.notified();
                        if held_cnt.fetch_add(1, Ordering::SeqCst) + 1 == 64 {
                            held_64.notify_one();
                        }
                        waiter.await;
                    } else {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }

                    active.fetch_sub(1, Ordering::SeqCst);
                    let ok_json = b"{\"reject\":false,\"unchange\":true}";
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                        ok_json.len()
                    );
                    if sock.write_all(hdr.as_bytes()).await.is_err() {
                        break;
                    }
                    if sock.write_all(ok_json).await.is_err() {
                        break;
                    }
                    let _ = sock.flush().await;
                }
            });
        }
    });

    let mut pcfg = plugin_cfg(plugin_port, vec!["NewProxy"], false);
    pcfg.timeout = 15;
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        allow_port_start: 35000,
        allow_port_end: 45000,
        auth: test_auth_cfg(),
        http_plugins: vec![pcfg],
        ..Default::default()
    };
    let addr: SocketAddr = format!("127.0.0.1:{}", cfg.bind_port).parse().unwrap();
    let (_handle, _) = start_test_server(cfg).await;

    // ── Part 1: Pipeline 80 NewProxy frames back-to-back before reading responses ──
    let (mut ctl, login) = login_with_test_token(addr).await.expect("login");
    assert!(login.error.is_none());

    const PIPELINED: usize = 80;
    for i in 0..PIPELINED {
        let mut np = full_new_proxy(&format!("pipe-{i}"), 0);
        np.group = None;
        np.group_key = None;
        write_msg_v1(&mut ctl, &FrpMessage::NewProxy(Box::new(np)))
            .await
            .expect("pipeline NewProxy");
    }

    let mut succeeded = HashSet::with_capacity(PIPELINED);
    for _ in 0..PIPELINED {
        let frame = tokio::time::timeout(Duration::from_secs(10), read_msg_v1(&mut ctl))
            .await
            .expect("timed out reading pipelined NewProxyResp")
            .expect("read NewProxyResp");
        match frame {
            FrpMessage::NewProxyResp(resp) => {
                assert!(
                    resp.error.is_none(),
                    "pipelined proxy '{}' must not be rejected under >64 burst: {:?}",
                    resp.proxy_name,
                    resp.error
                );
                succeeded.insert(resp.proxy_name);
            }
            other => panic!("expected NewProxyResp, got {:?}", other.v1_type_byte()),
        }
    }
    assert_eq!(succeeded.len(), PIPELINED, "all 80 proxies must register");
    let observed_peak = peak.load(Ordering::SeqCst);
    assert!(
        observed_peak <= 64,
        "HTTP plugin concurrency must stay capped at 64, observed peak {observed_peak}"
    );
    drop(ctl);

    // ── Part 2: 65th queued NewProxy cancelled by CloseProxy before reaching HTTP slot ──
    let (mut ctl2, login2) = login_with_test_token(addr).await.expect("ctl2 login");
    assert!(login2.error.is_none());
    let wait_64 = held_64.notified();
    for i in 0..64 {
        let mut np = full_new_proxy(&format!("hold-{i}"), 0);
        np.group = None;
        np.group_key = None;
        write_msg_v1(&mut ctl2, &FrpMessage::NewProxy(Box::new(np)))
            .await
            .expect("send hold NewProxy");
    }
    tokio::time::timeout(Duration::from_secs(5), wait_64)
        .await
        .expect("64 hold NewProxy requests must be in flight");

    let pruned_port = allocate_port();
    let mut np_queued = full_new_proxy("queued-then-closed", pruned_port as i32);
    np_queued.group = None;
    np_queued.group_key = None;
    write_msg_v1(&mut ctl2, &FrpMessage::NewProxy(Box::new(np_queued)))
        .await
        .expect("send 65th queued NewProxy");
    write_msg_v1(
        &mut ctl2,
        &FrpMessage::CloseProxy(msg::CloseProxy {
            proxy_name: "queued-then-closed".into(),
        }),
    )
    .await
    .expect("send CloseProxy for queued-then-closed");

    // Give the control loop a brief moment to read both frames while 64 hooks are held,
    // then release all 64 held hooks.
    tokio::time::sleep(Duration::from_millis(80)).await;
    hold_release.notify_waiters();

    for _ in 0..64 {
        let frame = tokio::time::timeout(Duration::from_secs(5), read_msg_v1(&mut ctl2))
            .await
            .expect("read hold NewProxyResp")
            .expect("frame");
        match frame {
            FrpMessage::NewProxyResp(resp) => {
                assert!(resp.proxy_name.starts_with("hold-"));
                assert!(resp.error.is_none(), "unexpected err: {:?}", resp.error);
            }
            other => panic!("expected NewProxyResp, got {:?}", other.v1_type_byte()),
        }
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        !seen_names
            .lock()
            .unwrap()
            .iter()
            .any(|n| n == "queued-then-closed"),
        "pruned queued NewProxy must never hit the plugin server"
    );
    let probe_bind = tokio::net::TcpListener::bind(("127.0.0.1", pruned_port)).await;
    assert!(
        probe_bind.is_ok(),
        "pruned queued NewProxy must not bind port {pruned_port}: {probe_bind:?}"
    );
    drop(probe_bind);
    drop(ctl2);
}

/// Go #5792/#5802 end-to-end across all server lifecycle hooks:
/// - Explicit `{"reject":false,"unchange":false,"content":null}` fails closed
///   with `"send <op> request to plugin [<name>] error"` on `login`,
///   `new_proxy`, `ping`, `new_work_conn`, and `new_user_conn`, and aborts a
///   2-plugin chain before plugin #2 is called.
/// - On `close_proxy`, explicit `"content": null` is tolerated and plugin #2
///   still receives the `CloseProxy` notification.
#[tokio::test]
async fn test_plugin_null_content_fails_closed_across_all_mutable_hooks_and_allows_close_proxy() {
    let p1 = Arc::new(MockPluginState {
        mutate_response: Some(serde_json::Value::Null),
        ..Default::default()
    });
    let p2 = Arc::new(MockPluginState::default());
    let p1_port = start_mock_plugin(p1.clone()).await;
    let p2_port = start_mock_plugin(p2.clone()).await;
    let p1_name = format!("mock-{p1_port}");

    // 1) Login: explicit null rejects with exact plugin error and stops p2.
    let login_cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: test_auth_cfg(),
        http_plugins: vec![
            plugin_cfg(p1_port, vec!["Login"], true),
            plugin_cfg(p2_port, vec!["Login"], true),
        ],
        ..Default::default()
    };
    let login_addr: SocketAddr = format!("127.0.0.1:{}", login_cfg.bind_port)
        .parse()
        .unwrap();
    let (_h_login, _) = start_test_server(login_cfg).await;
    let (conn, login_resp) = login_with_test_token(login_addr)
        .await
        .expect("login returns response");
    assert_eq!(
        login_resp.error.as_deref(),
        Some(format!("send login request to plugin [{p1_name}] error").as_str())
    );
    assert!(
        p2.requests.lock().unwrap().is_empty(),
        "plugin #2 must not be called on Login null content"
    );
    drop(conn);

    // 2) NewProxy, Ping, NewWorkConn, NewUserConn, and CloseProxy on one server.
    p1.requests.lock().unwrap().clear();
    p2.requests.lock().unwrap().clear();
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: AuthServerConfig {
            additional_auth_scopes: vec!["NewWorkConns".into()],
            ..test_auth_cfg()
        },
        http_plugins: vec![
            plugin_cfg(
                p1_port,
                vec![
                    "NewProxy",
                    "Ping",
                    "NewWorkConn",
                    "NewUserConn",
                    "CloseProxy",
                ],
                true,
            ),
            plugin_cfg(
                p2_port,
                vec![
                    "NewProxy",
                    "Ping",
                    "NewWorkConn",
                    "NewUserConn",
                    "CloseProxy",
                ],
                true,
            ),
        ],
        ..Default::default()
    };
    let addr: SocketAddr = format!("127.0.0.1:{}", cfg.bind_port).parse().unwrap();
    let (_h, _) = start_test_server(cfg).await;

    let (mut ctl, login_ok) = login_with_test_token(addr).await.expect("login ok");
    assert!(login_ok.error.is_none());
    let run_id = login_ok.run_id.expect("run_id");

    // NewProxy fails closed with plugin error.
    let np_port = allocate_port();
    let np_resp = send_new_proxy(&mut ctl, full_new_proxy("null-np", np_port as i32)).await;
    assert_eq!(
        np_resp.error.as_deref(),
        Some(format!("send new_proxy request to plugin [{p1_name}] error").as_str())
    );

    // Ping fails closed with plugin error.
    write_msg_v1(
        &mut ctl,
        &FrpMessage::Ping(msg::Ping {
            privilege_key: None,
            timestamp: None,
        }),
    )
    .await
    .expect("send Ping");
    match tokio::time::timeout(Duration::from_secs(2), read_msg_v1(&mut ctl))
        .await
        .expect("Pong timeout")
        .expect("read Pong")
    {
        FrpMessage::Pong(pong) => assert_eq!(
            pong.error.as_deref(),
            Some(format!("send ping request to plugin [{p1_name}] error").as_str())
        ),
        other => panic!("expected Pong, got {:?}", other.v1_type_byte()),
    }

    // NewWorkConn fails closed with plugin error frame and closes.
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let good_key = frp_core::auth::generate_token(TEST_TOKEN, ts);
    let mut work = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect work");
    write_msg_v1(
        &mut work,
        &FrpMessage::NewWorkConn(msg::NewWorkConn {
            run_id: Some(run_id),
            timestamp: Some(ts),
            privilege_key: Some(good_key),
        }),
    )
    .await
    .expect("send NewWorkConn");
    match tokio::time::timeout(Duration::from_secs(2), read_msg_v1(&mut work))
        .await
        .expect("StartWorkConn rejection timeout")
        .expect("read StartWorkConn rejection")
    {
        FrpMessage::StartWorkConn(swc) => assert_eq!(
            swc.error.as_deref(),
            Some(format!("send new_work_conn request to plugin [{p1_name}] error").as_str())
        ),
        other => panic!("expected StartWorkConn, got {:?}", other.v1_type_byte()),
    }

    // Verify none of NewProxy, Ping, or NewWorkConn reached plugin #2.
    assert!(
        p2.requests.lock().unwrap().is_empty(),
        "plugin #2 must not be called after null content on NewProxy/Ping/NewWorkConn, got: {:?}",
        *p2.requests.lock().unwrap()
    );

    // Register a proxy with a separate server whose plugins only intercept NewUserConn & CloseProxy.
    drop(ctl);
    let nuc_p1 = Arc::new(MockPluginState {
        mutate_response: Some(serde_json::Value::Null),
        ..Default::default()
    });
    let nuc_p2 = Arc::new(MockPluginState::default());
    let nuc_p1_port = start_mock_plugin(nuc_p1.clone()).await;
    let nuc_p2_port = start_mock_plugin(nuc_p2.clone()).await;
    let cfg_nuc = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: allocate_port(),
        auth: test_auth_cfg(),
        http_plugins: vec![
            plugin_cfg(nuc_p1_port, vec!["NewUserConn", "CloseProxy"], true),
            plugin_cfg(nuc_p2_port, vec!["NewUserConn", "CloseProxy"], true),
        ],
        ..Default::default()
    };
    let addr_nuc: SocketAddr = format!("127.0.0.1:{}", cfg_nuc.bind_port).parse().unwrap();
    let (_h_nuc, _) = start_test_server(cfg_nuc).await;

    let (mut ctl_nuc, login_nuc) = login_with_test_token(addr_nuc).await.expect("login ok");
    assert!(login_nuc.error.is_none());
    let user_port = allocate_port();
    let mut np_user = full_new_proxy("null-nuc", user_port as i32);
    np_user.group = None;
    np_user.group_key = None;
    let np_user_resp = send_new_proxy(&mut ctl_nuc, np_user).await;
    assert!(np_user_resp.error.is_none());

    // Connecting a user socket triggers NewUserConn -> null content closes user_sock and stops plugin #2.
    let mut user_sock = tokio::net::TcpStream::connect(("127.0.0.1", user_port))
        .await
        .expect("connect user_sock");
    let mut buf = [0u8; 16];
    let eof = tokio::time::timeout(Duration::from_secs(2), user_sock.read(&mut buf)).await;
    assert!(
        matches!(eof, Ok(Ok(0)) | Ok(Err(_))),
        "null content on NewUserConn must close user socket, got: {eof:?}"
    );
    assert!(
        nuc_p1
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|(op, _)| op == "NewUserConn"),
        "plugin #1 must receive NewUserConn"
    );
    assert!(
        !nuc_p2
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|(op, _)| op == "NewUserConn"),
        "plugin #2 must not receive NewUserConn after plugin #1 returned null content"
    );

    // CloseProxy with explicit null content must succeed and still notify plugin #2.
    write_msg_v1(
        &mut ctl_nuc,
        &FrpMessage::CloseProxy(msg::CloseProxy {
            proxy_name: "null-nuc".into(),
        }),
    )
    .await
    .expect("send CloseProxy");
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        let seen_p2 = nuc_p2
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|(op, _)| op == "CloseProxy");
        if seen_p2 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "plugin #2 must receive CloseProxy even when plugin #1 returned null content"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(ctl_nuc);
}
