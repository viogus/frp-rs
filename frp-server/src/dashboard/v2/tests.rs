use super::*;
use axum::extract::FromRequest as _;

fn test_state() -> Arc<AppState> {
    test_state_with(frp_core::auth::AuthConfig::with_token("test-token"))
}

/// Same state with a caller-chosen auth config (the OIDC-method case):
/// `/api/v2/config` reports `auth.method` from the live config, so the
/// dashboard arm that maps `AuthMethod::Oidc => "oidc"` needs a state
/// whose method is OIDC. Kept ungated — the variant exists in every
/// build.
fn test_state_with(auth: frp_core::auth::AuthConfig) -> Arc<AppState> {
    let cfg = frp_core::config::ServerConfig::default();
    Arc::new(AppState::new(
        auth,
        "127.0.0.1".into(),
        frp_core::encryption::derive_key("test-token"),
        vec![frp_core::config::PortsRange {
            start: 1,
            end: u16::MAX,
            single: 0,
        }],
        String::new(),
        true,
        30,
        None,
        7200,
        0,
        0,
        90,
        1500,
        false,
        None,
        0,
        60,
        10,
        false,
        String::new(),
        Arc::new(crate::plugin::HttpPluginManager::new(Vec::new())),
        0,
        0,
        0,
        168,
        true,
        0,
        0,
        frp_core::config::ServerConfigSnapshot::from_config(&cfg),
    ))
}

fn proxy_info(name: &str, proxy_type: &str) -> crate::proxy::ProxyInfo {
    crate::proxy::ProxyInfo {
        name: name.into(),
        proxy_type: proxy_type.into(),
        run_id: "run-1".into(),
        control_id: 0,
        remote_port: Some(10001),
        sk: None,
        group: None,
        group_key: None,
        local_addr: Some("127.0.0.1:80".into()),
        use_encryption: false,
        use_compression: false,
        virtual_net: None,
        allow_users: Vec::new(),
        proxy_protocol_version: String::new(),
        response_headers: HashMap::new(),
        compiled_response_headers: Default::default(),
        custom_domains: Vec::new(),
        route_by_http_user: String::new(),
        multiplexer: String::new(),
        bandwidth_limit: String::new(),
        bandwidth_limit_mode: String::new(),
        bandwidth_limiter: None,
        user: String::new(),
        user_conn_sem: None,
        udp_packet_codec: String::new(),
    }
}

/// Serialize a handler response to JSON for leak assertions.
fn to_json<T: Serialize>(v: &T) -> serde_json::Value {
    serde_json::to_value(v).unwrap()
}

/// Unwrap the `Err` side of a handler result, panicking on success
/// (avoids a `Debug` bound on the `Ok` type for `expect_err`).
fn expect_err<T, E>(r: Result<T, E>, msg: &str) -> E {
    match r {
        Err(e) => e,
        Ok(_) => panic!("{msg}"),
    }
}

/// GET /api/serverinfo serves the Go `model.ServerInfoResp` shape —
/// camelCase keys, all non-omitempty keys always present, zero
/// values included; `allowPortsStr`/`tlsForce` follow Go's
/// omitempty rules. The Rust-native keys stay on /api/status.
#[tokio::test]
async fn test_serverinfo_go_shape() {
    let state = test_state();
    let resp = handle_serverinfo(State(state.clone())).await;
    let obj = serde_json::to_value(&resp.0).unwrap();
    let obj = obj.as_object().unwrap();

    // Full Go key set, correct camelCase names (types.go:21-40).
    //
    // The two transport keys are gated exactly the way
    // `ServerInfoResp` gates the fields that carry them: a build
    // without `kcp`/`quic` compiles `kcpBindPort`/`quicBindPort` out
    // of the struct, so demanding them here made
    // `--no-default-features --features dashboard` red on a shape
    // that structurally cannot produce them (the feature-shape
    // honesty item). The default-feature lane still checks the full
    // Go set, because there both features are on.
    let mut go_keys = vec![
        "version",
        "bindPort",
        "vhostHTTPPort",
        "vhostHTTPSPort",
        "tcpmuxHTTPConnectPort",
    ];
    #[cfg(feature = "kcp")]
    go_keys.push("kcpBindPort");
    #[cfg(feature = "quic")]
    go_keys.push("quicBindPort");
    go_keys.extend_from_slice(&[
        "subdomainHost",
        "maxPoolCount",
        "maxPortsPerClient",
        "heartbeatTimeout",
        "totalTrafficIn",
        "totalTrafficOut",
        "curConns",
        "clientCounts",
        "proxyTypeCount",
    ]);
    for key in go_keys {
        assert!(obj.contains_key(key), "missing Go key {key}");
    }
    // No Rust-native status keys may leak into the Go-shaped payload.
    for key in ["uptime_secs", "client_count", "proxy_count", "pool_hits"] {
        assert!(!obj.contains_key(key), "Rust-native key {key} leaked");
    }
    // Go omitempty: allowPortsStr empty and tlsForce false are absent
    // on a default server.
    assert!(
        obj.get("allowPortsStr").is_none(),
        "empty allowPortsStr must be omitted"
    );
    assert!(
        obj.get("tlsForce").is_none(),
        "false tlsForce must be omitted"
    );

    // Zero-value rules + defaults of the test_state config.
    assert_eq!(obj["version"], frp_core::VERSION);
    assert_eq!(obj["bindPort"], 7000, "default bind port");
    assert_eq!(obj["vhostHTTPPort"], 0);
    assert_eq!(obj["vhostHTTPSPort"], 0);
    assert_eq!(obj["tcpmuxHTTPConnectPort"], 0);
    assert_eq!(obj["subdomainHost"], "");
    assert_eq!(obj["maxPoolCount"], 5, "transport max pool default");
    assert_eq!(obj["heartbeatTimeout"], 90, "heartbeat timeout default");
    assert_eq!(obj["clientCounts"], 0);
    assert_eq!(obj["totalTrafficIn"], 0);
    assert_eq!(obj["totalTrafficOut"], 0);
    assert_eq!(obj["curConns"], 0);
    assert_eq!(
        obj["proxyTypeCount"].as_object().unwrap().len(),
        0,
        "no proxies registered"
    );

    // Live-state semantics: per-type counts from registered proxies,
    // traffic totals = today bytes (Go DateCounter TodayCount),
    // curConns = live open-connection gauge.
    state
        .proxy_manager
        .register("run-1".into(), proxy_info("p1", "tcp"))
        .await
        .unwrap();
    state
        .proxy_manager
        .register("run-2".into(), proxy_info("p2", "udp"))
        .await
        .unwrap();
    let m1 = state.proxy_metrics.get_or_create("p1");
    m1.record_traffic(1000, 2000);
    m1.current_conns.fetch_add(3, Ordering::Relaxed);
    let m2 = state.proxy_metrics.get_or_create("p2");
    m2.record_traffic(3000, 4000);
    m2.current_conns.fetch_add(1, Ordering::Relaxed);

    let resp = handle_serverinfo(State(state)).await;
    let obj = serde_json::to_value(&resp.0).unwrap();
    let obj = obj.as_object().unwrap();
    let types = obj["proxyTypeCount"].as_object().unwrap();
    assert_eq!(types.len(), 2);
    assert_eq!(types["tcp"], 1);
    assert_eq!(types["udp"], 1);
    assert_eq!(
        obj["totalTrafficIn"], 4000,
        "today-bytes sum across proxies"
    );
    assert_eq!(obj["totalTrafficOut"], 6000);
    assert_eq!(obj["curConns"], 4);
    assert_eq!(
        obj["clientCounts"], 0,
        "no control connections in test state"
    );
}

#[tokio::test]
async fn test_v2_config_is_sanitized() {
    let state = test_state();
    let resp = handle_v2_config(
        State(state.clone()),
        "127.0.0.1:7500".to_string(),
        "admin".to_string(),
        true,
    )
    .await;
    assert_eq!(resp.bind_port, 7000, "default bind port");
    assert_eq!(resp.version, frp_core::VERSION);
    assert_eq!(resp.dashboard.port, 7500);
    assert_eq!(resp.dashboard.user, "admin");
    assert!(resp.dashboard.enable_prometheus);
    assert_eq!(resp.auth.method, "token");

    // Secret material must never be present in the serialized config.
    let json = to_json(&resp.0);
    let s = serde_json::to_string(&json).unwrap().to_lowercase();
    assert!(!s.contains("test-token"), "auth token leaked: {s}");
    assert!(
        !s.contains("\"token\":"),
        "token field must not be serialized"
    );
    assert!(
        !s.contains("password"),
        "dashboard password field must not be serialized"
    );
}

/// Coverage for the arm that made this gate non-exhaustive: an
/// `AuthMethod::Oidc` config must be reported as `"oidc"` by
/// `/api/v2/config`, in every build (the variant is always present; the
/// arm is no longer `#[cfg(feature = "oidc")]`).
#[tokio::test]
async fn test_v2_config_reports_oidc_method() {
    let mut auth = frp_core::auth::AuthConfig::with_token("test-token");
    auth.method = frp_core::auth::AuthMethod::Oidc;
    let state = test_state_with(auth);
    let resp = handle_v2_config(
        State(state),
        "127.0.0.1:7500".to_string(),
        "admin".to_string(),
        true,
    )
    .await;
    assert_eq!(resp.auth.method, "oidc");
    // The method is reported; the token still never is.
    let s = serde_json::to_string(&to_json(&resp.0))
        .unwrap()
        .to_lowercase();
    assert!(!s.contains("test-token"), "auth token leaked: {s}");
}

#[tokio::test]
async fn test_proxy_update_applies_bandwidth_limit() {
    let state = test_state();
    state
        .proxy_manager
        .register("run-1".into(), proxy_info("p1", "tcp"))
        .await
        .unwrap();

    let req = UpdateProxyRequest {
        bandwidth_limit: Some("2MB".into()),
        bandwidth_limit_mode: Some("server".into()),
        ..Default::default()
    };
    let result =
        handle_proxy_update(State(state.clone()), Path("p1".into()), V2JsonBody(req)).await;
    let resp = result.expect("update should succeed");
    assert_eq!(
        resp.0
            .spec
            .tcp
            .as_ref()
            .unwrap()
            .base
            .transport
            .as_ref()
            .unwrap()
            .bandwidth_limit,
        "2MB"
    );
    assert_eq!(
        resp.0
            .spec
            .tcp
            .as_ref()
            .unwrap()
            .base
            .transport
            .as_ref()
            .unwrap()
            .bandwidth_limit_mode,
        "server"
    );

    // The stored record must reflect the new value (hot-applied to
    // subsequently established bridges).
    let stored = state.proxy_manager.get("p1").await.unwrap();
    assert_eq!(stored.bandwidth_limit, "2MB");
    assert_eq!(stored.bandwidth_limit_mode, "server");

    // The by_client index must be in sync (list_client sees the new
    // record, not the pre-update clone).
    let clients = state.proxy_manager.list_client("run-1").await;
    let client_proxy = clients
        .into_iter()
        .find(|p| p.name == "p1")
        .expect("p1 present in by_client index");
    assert_eq!(client_proxy.bandwidth_limit, "2MB");
    assert_eq!(client_proxy.bandwidth_limit_mode, "server");
}

#[tokio::test]
async fn test_proxy_update_rejects_provider_dependent_fields() {
    let state = test_state();
    state
        .proxy_manager
        .register("run-1".into(), proxy_info("p1", "tcp"))
        .await
        .unwrap();

    let req = UpdateProxyRequest {
        local_port: Some(8080),
        ..Default::default()
    };
    let (status, json) = expect_err(
        handle_proxy_update(State(state.clone()), Path("p1".into()), V2JsonBody(req)).await,
        "provider-dependent fields must be rejected",
    );
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        json.0.error.contains("frpc"),
        "error should mention frpc reload, got: {}",
        json.0.error
    );

    // Nothing changed.
    let stored = state.proxy_manager.get("p1").await.unwrap();
    assert!(stored.bandwidth_limit.is_empty());
}

#[tokio::test]
async fn test_proxy_update_rejects_invalid_bandwidth() {
    let state = test_state();
    state
        .proxy_manager
        .register("run-1".into(), proxy_info("p1", "tcp"))
        .await
        .unwrap();

    let req = UpdateProxyRequest {
        bandwidth_limit: Some("not-a-limit".into()),
        ..Default::default()
    };
    let (status, _) = expect_err(
        handle_proxy_update(State(state.clone()), Path("p1".into()), V2JsonBody(req)).await,
        "invalid bandwidth limit must be rejected",
    );
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_proxy_update_unknown_proxy_returns_not_found() {
    let state = test_state();
    let req = UpdateProxyRequest {
        bandwidth_limit: Some("1MB".into()),
        ..Default::default()
    };
    let (status, _) = expect_err(
        handle_proxy_update(State(state), Path("missing".into()), V2JsonBody(req)).await,
        "unknown proxy must 404",
    );
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_proxy_update_empty_body_rejected() {
    let state = test_state();
    state
        .proxy_manager
        .register("run-1".into(), proxy_info("p1", "tcp"))
        .await
        .unwrap();
    let (status, _) = expect_err(
        handle_proxy_update(
            State(state),
            Path("p1".into()),
            V2JsonBody(UpdateProxyRequest::default()),
        )
        .await,
        "empty update body must be rejected",
    );
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_store_proxy_cap_rejects_when_full() {
    // The store is write-only per name (stored configs are inert and
    // never reach the registry), so without a cap an authenticated
    // client could grow the map + the rewritten store file without
    // bound. Each POST clones the full map and rewrites the whole
    // file, so the cap bounds both memory and per-request cost.
    let state = test_state();
    for i in 0..MAX_STORE_PROXIES {
        let resp = handle_store_proxy_create(
            State(state.clone()),
            JsonBody(StoreProxyConfig {
                name: format!("s{i}"),
                proxy_type: "tcp".into(),
                remote_port: Some(6000 + i as u16),
                custom_domains: Vec::new(),
                local_addr: "127.0.0.1:80".into(),
                group: String::new(),
            }),
        )
        .await;
        assert!(resp.is_ok(), "insert {i} must succeed");
    }
    let (status, _) = expect_err(
        handle_store_proxy_create(
            State(state.clone()),
            JsonBody(StoreProxyConfig {
                name: "overflow".into(),
                proxy_type: "tcp".into(),
                remote_port: Some(7000),
                custom_domains: Vec::new(),
                local_addr: "127.0.0.1:80".into(),
                group: String::new(),
            }),
        )
        .await,
        "cap must reject the insert past MAX_STORE_PROXIES",
    );
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn test_ws_subscriber_cap_rejects_when_exhausted() {
    // Regression: concurrent /api/events WebSocket connections are
    // capped; once the semaphore is exhausted, further upgrades are
    // rejected with 429 instead of accumulating unboundedly.
    let sem = Arc::new(tokio::sync::Semaphore::new(1));
    let Ok(permit) = try_acquire_ws_permit(&sem) else {
        panic!("first subscriber must acquire a permit");
    };
    let (status, _) = expect_err(
        try_acquire_ws_permit(&sem),
        "cap must reject the second concurrent subscriber",
    );
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    drop(permit);
    if try_acquire_ws_permit(&sem).is_err() {
        panic!("permit released → acquisition succeeds again");
    }
}

#[tokio::test]
async fn test_traffic_events_sweeps_stale_last_values() {
    // Regression: last_values must not grow without bound across
    // proxy churn — entries for proxies that are no longer
    // registered are dropped each tick.
    let state = test_state();
    state
        .proxy_manager
        .register("run-1".into(), proxy_info("p1", "tcp"))
        .await
        .unwrap();
    let metrics = state.proxy_metrics.get_or_create("p1");
    metrics.record_traffic(100, 200);

    let (event_tx, mut rx) = tokio::sync::broadcast::channel(64);
    let mut last_values = HashMap::new();
    last_values.insert("gone".into(), MetricsSnapshot::default());
    last_values.insert("p1".into(), MetricsSnapshot::default());

    emit_traffic_events_tick(&state, &event_tx, &mut last_values).await;

    assert!(
        !last_values.contains_key("gone"),
        "stale proxy entry must be swept from last_values"
    );
    let p1 = last_values.get("p1").expect("p1 is tracked");
    assert_eq!(p1.bytes_in, 100);
    assert_eq!(p1.bytes_out, 200);

    let ev = rx.try_recv().expect("changed traffic emits an event");
    match ev {
        crate::event::ServerEvent::Traffic {
            proxy_name,
            bytes_in,
            bytes_out,
            ..
        } => {
            assert_eq!(proxy_name, "p1");
            assert_eq!(bytes_in, 100);
            assert_eq!(bytes_out, 200);
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

#[tokio::test]
async fn test_json_body_malformed_returns_generic_422() {
    // Regression: a malformed JSON body must yield a generic 422 that
    // does not leak internal type paths (axum's default rejection
    // embeds e.g. `frp_server::dashboard::StoreProxyConfig`).
    let state = test_state();
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/api/store/proxies")
        .header("content-type", "application/json")
        .body(axum::body::Body::from("{\"name\": 123"))
        .unwrap();
    let (status, json) = expect_err(
        JsonBody::<StoreProxyConfig>::from_request(req, &state).await,
        "malformed JSON must be rejected",
    );
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(json.0.error, "invalid JSON body");
    assert!(
        !json.0.error.contains("StoreProxyConfig"),
        "rejection must not leak internal type paths"
    );
}

#[tokio::test]
async fn test_json_body_missing_content_type_returns_415() {
    // Audit-fix regression: a request without a JSON Content-Type
    // must be rejected with 415 (axum's MissingJsonContentType), not
    // 422 — and with the same generic, non-leaking body.
    let state = test_state();
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/api/store/proxies")
        .body(axum::body::Body::from("{\"name\":\"p1\"}"))
        .unwrap();
    let (status, json) = expect_err(
        JsonBody::<StoreProxyConfig>::from_request(req, &state).await,
        "missing content type must be rejected",
    );
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(json.0.error, "invalid JSON body");
    assert!(
        !json.0.error.contains("StoreProxyConfig"),
        "rejection must not leak internal type paths"
    );
}

#[tokio::test]
async fn test_json_body_wrong_content_type_returns_415() {
    // Audit-fix regression: a wrong Content-Type is a
    // MissingJsonContentType rejection in axum → 415, not 422.
    let state = test_state();
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/api/store/proxies")
        .header("content-type", "text/plain")
        .body(axum::body::Body::from("{\"name\":\"p1\"}"))
        .unwrap();
    let (status, json) = expect_err(
        JsonBody::<StoreProxyConfig>::from_request(req, &state).await,
        "wrong content type must be rejected",
    );
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(json.0.error, "invalid JSON body");
}

#[tokio::test]
async fn test_v2_json_body_malformed_returns_v2_422() {
    // Audit-fix regression: v2 endpoints must reject malformed JSON
    // with 422 and the V2 error shape ({error}), not the V1
    // ErrorResponse shape.
    let state = test_state();
    let req = axum::http::Request::builder()
        .method("PUT")
        .uri("/api/v2/proxies/p1")
        .header("content-type", "application/json")
        .body(axum::body::Body::from("{\"bandwidthLimit\": \"2MB"))
        .unwrap();
    let (status, json) = expect_err(
        V2JsonBody::<UpdateProxyRequest>::from_request(req, &state).await,
        "malformed JSON must be rejected",
    );
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(json.0.error, "invalid JSON body");
}

#[tokio::test]
async fn test_v2_json_body_missing_content_type_returns_415() {
    // Audit-fix regression: the V2 extractor maps a missing
    // Content-Type to 415 like the V1 one.
    let state = test_state();
    let req = axum::http::Request::builder()
        .method("PUT")
        .uri("/api/v2/proxies/p1")
        .body(axum::body::Body::from("{\"bandwidthLimit\":\"2MB\"}"))
        .unwrap();
    let (status, json) = expect_err(
        V2JsonBody::<UpdateProxyRequest>::from_request(req, &state).await,
        "missing content type must be rejected",
    );
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(json.0.error, "invalid JSON body");
}

#[test]
fn percent_decode_path_go_parity() {
    // Go url.PathUnescape parity: '+' stays a literal plus, %XX
    // decodes to its byte; only malformed escapes error (EscapeError),
    // and the error text mirrors Go decodeV2PathParam labels
    // (controller_v2.go:297-306: `invalid {label}`).
    // Plus is literal (PathUnescape, NOT QueryUnescape).
    assert_eq!(percent_decode_path("client key", "a+b").unwrap(), "a+b");
    // ASCII escape.
    assert_eq!(percent_decode_path("client key", "a%20b").unwrap(), "a b");
    // Non-ASCII: %C3%A9 = é (UTF-8) — the old Latin-1 cast mojibaked
    // this into two chars.
    assert_eq!(
        percent_decode_path("client key", "caf%C3%A9").unwrap(),
        "café"
    );
    // Raw non-ASCII bytes pass through.
    assert_eq!(percent_decode_path("client key", "café").unwrap(), "café");
    // Empty is fine.
    assert_eq!(percent_decode_path("client key", "").unwrap(), "");
    // Missing hex digits → invalid (Go EscapeError).
    let e = expect_err(
        percent_decode_path("proxy name", "%zz"),
        "bad escape must fail",
    );
    assert_eq!(e.0, StatusCode::BAD_REQUEST);
    assert_eq!(e.1 .0.error, "invalid proxy name");
    // Trailing lone '%' → invalid (Go: i+2 >= len → EscapeError).
    let e = expect_err(
        percent_decode_path("proxy name", "abc%"),
        "lone % must fail",
    );
    assert_eq!(e.0, StatusCode::BAD_REQUEST);
    let e = expect_err(
        percent_decode_path("proxy name", "100%"),
        "lone % must fail",
    );
    assert_eq!(e.0, StatusCode::BAD_REQUEST);
    // Client-key label on the same malformed escapes.
    let e = expect_err(
        percent_decode_path("client key", "%zz"),
        "bad escape must fail",
    );
    assert_eq!(e.1 .0.error, "invalid client key");
    // %FF%FE bytes are NOT valid UTF-8: fail-closed divergence — Go's
    // unescape performs no UTF-8 check and returns the raw bytes (the
    // later registry lookup 404s on them); frp-rs 400s on non-UTF-8.
    let e = expect_err(
        percent_decode_path("client key", "%FF%FE"),
        "invalid UTF-8 must fail",
    );
    assert_eq!(e.0, StatusCode::BAD_REQUEST);
    assert_eq!(e.1 .0.error, "invalid client key");
    // Lowercase hex accepted.
    assert_eq!(percent_decode_path("client key", "%e2%82%ac").unwrap(), "€");
}
