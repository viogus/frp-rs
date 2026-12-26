use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpStream;
use tracing::{debug, warn};

use frp_core::bridge;
use frp_core::metrics::{ConnGuard, ProxyMetricsRegistry};
use frp_core::msg::{self, FrpMessage};
use frp_core::transport::{split_work_conn_halves, IoStream};

use crate::util::opt_if_empty;

/// Build the wire-level proxy name matching Go frp's `naming.AddUserPrefix`.
/// When `user` is non-empty, returns `{user}.{name}`; otherwise returns `name`.
pub fn wire_proxy_name(user: &str, name: &str) -> String {
    if user.is_empty() {
        name.to_string()
    } else {
        format!("{user}.{name}")
    }
}

/// Wire-level visitor target name matching Go frp's BuildTargetServerProxyName:
///
/// - If server_user is non-empty: {server_user}.{server_name}
/// - Else if client user is non-empty: {user}.{server_name}
/// - Otherwise: {server_name}
///
/// The server echoes this name back in NewVisitorConnResp, so registration
/// response matching (pipelined registration) keys on it.
pub fn visitor_wire_name(
    server_user: Option<&str>,
    user: Option<&str>,
    server_name: &str,
) -> String {
    match (server_user, user) {
        (Some(su), _) if !su.is_empty() => format!("{su}.{server_name}"),
        (_, Some(u)) if !u.is_empty() => format!("{u}.{server_name}"),
        _ => server_name.to_string(),
    }
}

/// Build a NewVisitorConn message for an STCP/XTCP visitor connection.
/// sign_key = MD5(sk + timestamp) matching Go frp v0.69.1 behaviour.
pub fn create_visitor_conn_msg(
    server_name: &str,
    secret_key: &str,
    use_encryption: bool,
    use_compression: bool,
    server_user: Option<&str>,
    user: Option<&str>,
    run_id: Option<&str>,
) -> FrpMessage {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64;
    let sign_key = if secret_key.is_empty() {
        None
    } else {
        let hash = frp_core::auth::generate_token(secret_key, timestamp);
        debug!(
            server_name = %server_name,
            "STCP visitor auth credentials generated"
        );
        Some(hash)
    };
    // Build proxy_name matching Go frp's BuildTargetServerProxyName:
    // - If server_user is non-empty: {server_user}.{server_name}
    // - Else if client user is non-empty: {user}.{server_name}
    // - Otherwise: {server_name}
    let proxy_name = visitor_wire_name(server_user, user, server_name);
    // Go NewVisitorConn carries plain bools with `json:",omitempty"`
    // (pkg/msg/msg.go:168-169) — false flags are ABSENT from the wire, not
    // `"use_encryption":false`. Conditional-Some (same shape as
    // `create_new_proxy_msg`) keeps the frp-rs wire byte-identical to Go
    // frpc for off flags.
    FrpMessage::NewVisitorConn(msg::NewVisitorConn {
        proxy_name,
        sign_key,
        timestamp: Some(timestamp),
        run_id: run_id.map(|s| s.to_string()),
        use_encryption: if use_encryption { Some(true) } else { None },
        use_compression: if use_compression { Some(true) } else { None },
    })
}

/// Creates the NewProxy message for registering a proxy with the server.
/// When `user` is non-empty, the proxy_name is prefixed as `{user}.{name}`
/// matching Go frp's `naming.AddUserPrefix` (multi-tenant wire naming).
pub fn create_new_proxy_msg(
    p: &frp_core::config::ProxyConfig,
    local_addr: &str,
    user: &str,
) -> FrpMessage {
    let wire_name = wire_proxy_name(user, &p.name);
    let mut result = FrpMessage::NewProxy(Box::new(msg::NewProxy {
        proxy_name: wire_name,
        proxy_type: p.proxy_type.clone(),
        use_encryption: if p.use_encryption { Some(true) } else { None },
        use_compression: if p.use_compression { Some(true) } else { None },
        group: opt_if_empty!(p.group),
        group_key: opt_if_empty!(p.group_key),
        local_str: Some(local_addr.to_string()),
        remote_port: if p.remote_port == 0 {
            None
        } else {
            Some(p.remote_port as i32)
        },
        sk: opt_if_empty!(p.sk),
        custom_domains: opt_if_empty!(p.custom_domains),
        subdomain: opt_if_empty!(p.subdomain),
        locations: opt_if_empty!(p.locations),
        http_user: opt_if_empty!(p.http_user),
        http_pwd: {
            // Prefer http_pwd; fall back to http_password for Go compat
            let pwd = if !p.http_pwd.is_empty() {
                &p.http_pwd
            } else {
                &p.http_password
            };
            if pwd.is_empty() {
                None
            } else {
                Some(pwd.clone())
            }
        },
        host_header_rewrite: opt_if_empty!(p.host_header_rewrite),
        headers: opt_if_empty!(p.headers),
        response_headers: opt_if_empty!(p.response_headers),
        route_by_http_user: opt_if_empty!(p.route_by_http_user),
        allow_users: opt_if_empty!(p.allow_users),
        bandwidth_limit: opt_if_empty!(p.bandwidth_limit),
        bandwidth_limit_mode: opt_if_empty!(p.bandwidth_limit_mode),
        annotations: opt_if_empty!(p.annotations),
        metas: opt_if_empty!(p.metas),
        multiplexer: opt_if_empty!(p.multiplexer),
        virtual_net: opt_if_empty!(p.virtual_net),
        proxy_protocol_version: opt_if_empty!(p.proxy_protocol_version),
        advertise_subnet: opt_if_empty!(p.advertise_subnet),
        vnet_ip: opt_if_empty!(p.vnet_ip),
        vnet_netmask: opt_if_empty!(p.vnet_netmask),
        vnet_mtu: if p.vnet_mtu == 0 {
            None
        } else {
            Some(p.vnet_mtu)
        },
    }));

    // Strip local_str for Go frps compatibility — Go frps v0.69.1
    // NewProxy struct does not have this field. While Go json.Unmarshal
    // ignores unknown fields, removing it produces wire-identical JSON
    // to Go frpc and eliminates a potential compatibility variable.
    if let FrpMessage::NewProxy(ref mut np) = result {
        np.local_str = None;
    }
    result
}

/// Connects to a local service and returns the TCP stream.
///
/// `addr` may be a hostname like `"localhost:8080"` or an IP literal.
/// Resolves hostnames via the system resolver.
pub async fn connect_local(addr: &str) -> Result<TcpStream, frp_core::Error> {
    connect_local_with_dns(addr, None).await
}

/// Connects to a local service, resolving hostnames via `dns_server` when
/// set (Go frp compat: `dnsServer` applies to local backend dials too).
pub async fn connect_local_with_dns(
    addr: &str,
    dns_server: Option<&str>,
) -> Result<TcpStream, frp_core::Error> {
    connect_local_with_resolver(
        addr,
        // Go parity: libnet.Dial(..., WithTimeout(10*time.Second)) at
        // client/proxy/proxy.go:231 — the local backend gets 10s, not 5s
        // (a busy backend on a slow box could exceed 5s on a legit dial;
        // the old budget raced Go's own client behavior).
        std::time::Duration::from_secs(10),
        |query| async move {
            match dns_server.filter(|d| !d.is_empty()) {
                Some(dns) => {
                    // Split host:port, resolve host via the custom DNS server.
                    let (host, port) = match query.rsplit_once(':') {
                        Some((h, p)) => (h, p),
                        None => (query.as_str(), ""),
                    };
                    if host.parse::<std::net::IpAddr>().is_ok() {
                        frp_core::transport::resolve_peers_cached(&query).await
                    } else {
                        match frp_core::transport::resolve_host_with_dns(host, dns).await {
                            Ok(ip) => {
                                let addr = if port.is_empty() {
                                    ip
                                } else {
                                    format!("{ip}:{port}")
                                };
                                frp_core::transport::resolve_peers_cached(&addr).await
                            }
                            Err(e) => Err(std::io::Error::other(e.to_string())),
                        }
                    }
                }
                None => frp_core::transport::resolve_peers_cached(&query).await,
            }
        },
    )
    .await
}

async fn connect_local_with_resolver<R, F>(
    addr: &str,
    timeout: std::time::Duration,
    resolver: R,
) -> Result<TcpStream, frp_core::Error>
where
    R: FnOnce(String) -> F,
    F: Future<Output = std::io::Result<Vec<SocketAddr>>>,
{
    // Bound each address attempt well below the overall wall deadline so a
    // blackholed first address cannot consume the whole window and leave
    // later addresses with zero remaining time.
    let per_attempt_timeout = std::cmp::min(timeout, std::time::Duration::from_secs(1));
    connect_local_with_resolver_and_connector(
        addr,
        timeout,
        resolver,
        TcpStream::connect,
        per_attempt_timeout,
    )
    .await
}

async fn connect_local_with_resolver_and_connector<R, F, C, G>(
    addr: &str,
    timeout: std::time::Duration,
    resolver: R,
    connector: C,
    per_attempt_timeout: std::time::Duration,
) -> Result<TcpStream, frp_core::Error>
where
    R: FnOnce(String) -> F,
    F: Future<Output = std::io::Result<Vec<SocketAddr>>>,
    C: Fn(SocketAddr) -> G,
    G: Future<Output = std::io::Result<TcpStream>>,
{
    // Resolved addresses are attempted sequentially under one wall deadline
    // shared by DNS and all connects. Each attempt gets its own bounded timeout
    // so a blackholed address cannot consume the whole window: on per-address
    // timeout we continue with the next address until the wall deadline expires.
    // This is deliberately not a Happy Eyeballs race.
    let deadline = tokio::time::Instant::now() + timeout;
    let addresses = tokio::time::timeout_at(deadline, resolver(addr.to_owned()))
        .await
        .map_err(|_| frp_core::Error::Transport(format!("resolve {}: timed out", addr).into()))?
        .map_err(|e| frp_core::Error::Transport(format!("resolve {}: {}", addr, e).into()))?;

    if addresses.is_empty() {
        return Err(frp_core::Error::Transport(
            format!("no address found for {}", addr).into(),
        ));
    }

    let mut last_error = None;
    for socket_addr in addresses {
        let now = tokio::time::Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        let attempt_deadline = now + std::cmp::min(per_attempt_timeout, remaining);
        match tokio::time::timeout_at(attempt_deadline, connector(socket_addr)).await {
            Ok(Ok(stream)) => {
                frp_core::transport::set_nodelay(&stream);
                // Local-service dial keepalive: Go net.Dialer default is 15s
                // (this was the only dial side without one — server dials
                // already use 7200s). Idle tunnels to the local service are
                // detected by the peer's kernel after ~30s instead of
                // hanging until a read error surfaces.
                frp_core::transport::set_keepalive(&stream, 15);
                return Ok(stream);
            }
            Ok(Err(error)) => last_error = Some(error.to_string()),
            Err(_) => {
                last_error = Some("timed out".to_string());
            }
        }
    }

    let detail = last_error.unwrap_or_else(|| "no address succeeded".to_string());
    Err(frp_core::Error::Transport(
        format!("connect {}: {}", addr, detail).into(),
    ))
}

/// Bridge data between two streams with optional encryption, compression,
/// Parameters for `bridge_streams`.
pub struct BridgeStreamsParams<'a> {
    pub local: tokio::net::TcpStream,
    pub work: IoStream,
    pub name: &'a str,
    pub use_encryption: bool,
    pub use_compression: bool,
    pub enc_key: Option<&'a [u8; 16]>,
    /// Per-proxy SHARED bandwidth limiter (Go frp v0.71.0 `BaseProxy.limiter`
    /// parity): one bucket covers BOTH directions and all concurrent
    /// connections. Created once at registration when the client side owns
    /// the limiting (mode ""/"client"/"both"); None in "server" mode (the
    /// server's responsibility). The mode no longer picks a direction — the
    /// limiting side applies the single budget to the whole proxy.
    pub bw_limiter: Option<&'a frp_core::bandwidth::SharedBandwidthLimiter>,
    pub metrics: Arc<ProxyMetricsRegistry>,
}

/// Bridge user↔work connections with optional encryption, compression,
/// and bandwidth limiting.
///
/// `bw_limiter` is the proxy's shared limiter (one bucket for both
/// directions, Go v0.71.0 single-`rate.Limiter` parity).
pub async fn bridge_streams(params: BridgeStreamsParams<'_>) {
    let BridgeStreamsParams {
        local,
        work,
        name,
        use_encryption,
        use_compression,
        enc_key,
        bw_limiter,
        metrics,
    } = params;
    debug!(name = %name, encrypted = %use_encryption, compressed = %use_compression, bw_limited = %bw_limiter.is_some(),
        "Bridging streams for proxy: {} (encrypted: {}, compressed: {}, bandwidth-limited: {})",
        name, use_encryption, use_compression, bw_limiter.is_some());

    let proxy_metrics = metrics.get_or_create(name);
    let _guard = ConnGuard::new(proxy_metrics.clone());

    // One decision table for the three shapes: encrypted work connection (the
    // core splits it), plain with compression or a limiter (split, plain
    // core), bare plain (fast relay with splice(2) — see `bridge_plan`).
    let plan = match (use_encryption, enc_key) {
        (true, Some(key)) => bridge::BridgePlan::encrypted(key, use_compression),
        (true, None) => {
            warn!(name = %name, "Proxy {}: encryption requested but no key available, falling back to plain", name);
            bridge::BridgePlan::plain(use_compression)
        }
        (false, _) => bridge::BridgePlan::plain(use_compression),
    };
    let plan = plan
        .pre_read(Vec::new())
        .limiter(bw_limiter)
        .metrics(Some(proxy_metrics.clone()));

    match plan.choice() {
        bridge::BridgeChoice::EncryptedWhole => {
            let Some(key) = enc_key else {
                // Unreachable: a plan is only `EncryptedWhole` when a key was
                // present. Log rather than return silently if that changes.
                warn!(name = %name, "Proxy {}: encrypted shape without a key", name);
                return;
            };
            let local_io = IoStream::Tcp(local);
            if let Err(e) = bridge::bridge_encrypted_io(
                local_io,
                work,
                key,
                use_compression,
                Vec::new(),
                bw_limiter,
                Some(proxy_metrics.clone()),
            )
            .await
            {
                debug!(name = %name, error = %e, "Proxy {} encrypted bridge could not split streams", name);
            }
            debug!(name = %name, "Proxy {} encrypted bridge closed", name);
        }
        bridge::BridgeChoice::PlainSplit => {
            let (l_r, l_w) = local.into_split();
            let (w_r, w_w) = match split_work_conn_halves(work) {
                Ok(pair) => pair,
                Err(e) => {
                    warn!(name = %name, error = e, "Proxy {} bridge could not split work conn: {}", name, e);
                    return;
                }
            };
            plan.run_plain(l_r, l_w, w_r, w_w).await;
            debug!(name = %name, "Proxy {} rate-limited bridge closed", name);
        }
        bridge::BridgeChoice::PlainFastRelay => {
            relay_plain_fast(local, work, name, &proxy_metrics).await;
        }
    }
}

/// Relay plain traffic between the local service and the work connection.
/// When both sides are raw TCP, uses `relay_tcp_fast` (zero-copy `splice(2)`
/// on Linux with automatic pooled fallback; lock-free `into_split()` pooled
/// buffers elsewhere); otherwise uses `relay_plain_pooled`.
async fn relay_plain_fast(
    local: tokio::net::TcpStream,
    work: IoStream,
    name: &str,
    metrics: &Arc<frp_core::metrics::ProxyMetrics>,
) {
    if work.try_tcp().is_some() {
        let work = work.into_tcp().expect("try_tcp confirmed raw TCP above");
        match frp_core::bridge::relay_tcp_fast(local, work, Some(metrics)).await {
            Ok((to_work, to_local)) => {
                debug!(name = %name, to_work = %to_work, to_local = %to_local, "Proxy {} closed: {}B to server, {}B to local", name, to_work, to_local);
            }
            Err(e) => {
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::NotConnected
                        | std::io::ErrorKind::UnexpectedEof
                ) {
                    debug!(name = %name, error = %e, "Proxy {} bridge error: {}", name, e);
                } else {
                    warn!(name = %name, error = %e, "Proxy {} fast TCP bridge closed with error: {}", name, e);
                }
            }
        }
    } else {
        copy_bidirectional_sized(local, work, name, metrics).await;
    }
}

/// Bidirectional copy with pooled FRP_BRIDGE_BUF_KB-sized buffers so the
/// plain path honors the same knob as the encrypted/compressed bridge path
/// and recycles buffers across connections (mirror of the server's
/// relay_plain_fast pool — P3).
async fn copy_bidirectional_sized(
    local: tokio::net::TcpStream,
    work: IoStream,
    name: &str,
    metrics: &Arc<frp_core::metrics::ProxyMetrics>,
) {
    match frp_core::bridge::relay_plain_pooled(local, work, Some(metrics)).await {
        Ok((to_work, to_local)) => {
            debug!(name = %name, to_work = %to_work, to_local = %to_local, "Proxy {} closed: {}B to server, {}B to local", name, to_work, to_local);
        }
        Err(e) => {
            debug!(name = %name, error = %e, "Proxy {} bridge error: {}", name, e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use md5::Digest;
    use std::io::{self, Write};
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};

    #[tokio::test]
    async fn slow_dns_does_not_starve_runtime_timers() {
        let ticks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let timer_ticks = ticks.clone();
        let ticker = tokio::spawn(async move {
            for _ in 0..5 {
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                timer_ticks.fetch_add(1, Ordering::Relaxed);
            }
        });

        let result = connect_local_with_resolver(
            "slow.invalid:80",
            std::time::Duration::from_millis(20),
            |_| std::future::pending(),
        )
        .await;
        ticker.await.unwrap();

        assert!(result.is_err());
        assert_eq!(ticks.load(Ordering::Relaxed), 5);
    }

    #[tokio::test]
    async fn failed_dns_returns_transport_error() {
        let result = connect_local_with_resolver(
            "missing.invalid:80",
            std::time::Duration::from_secs(1),
            |_| async { Err(std::io::Error::other("injected DNS failure")) },
        )
        .await;

        assert!(result.unwrap_err().to_string().contains("resolve"));
    }

    #[tokio::test]
    async fn connect_tries_second_resolved_address_after_first_fails() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let success = listener.local_addr().unwrap();
        let failed: SocketAddr = "127.0.0.1:0".parse().unwrap();

        let stream = connect_local_with_resolver(
            "local.test:80",
            std::time::Duration::from_secs(1),
            move |_| async move { Ok(vec![failed, success]) },
        )
        .await
        .unwrap();

        assert_eq!(stream.peer_addr().unwrap(), success);
    }

    #[tokio::test]
    async fn connect_supports_resolved_ipv6_loopback() {
        let Ok(listener) = tokio::net::TcpListener::bind("[::1]:0").await else {
            return; // IPv6 may be disabled in a minimal CI network namespace.
        };
        let address = listener.local_addr().unwrap();

        let stream = connect_local_with_resolver(
            "ipv6.test:80",
            std::time::Duration::from_secs(1),
            move |_| async move { Ok(vec![address]) },
        )
        .await
        .unwrap();

        assert!(stream.peer_addr().unwrap().is_ipv6());
    }

    #[tokio::test]
    async fn connect_continues_after_first_address_stalls_until_deadline() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let success = listener.local_addr().unwrap();
        let stalled: SocketAddr = "127.0.0.1:1".parse().unwrap();

        let stream = connect_local_with_resolver_and_connector(
            "local.test:80",
            std::time::Duration::from_secs(2),
            move |_| async move { Ok(vec![stalled, success]) },
            move |addr| {
                async move {
                    if addr.port() == 1 {
                        // Simulate a blackholed first address: wait for the shared
                        // deadline instead of returning an immediate error.
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                        Err(std::io::Error::other("stalled address"))
                    } else {
                        tokio::net::TcpStream::connect(addr).await
                    }
                }
            },
            std::time::Duration::from_millis(100),
        )
        .await
        .unwrap();

        assert_eq!(stream.peer_addr().unwrap(), success);
    }

    #[derive(Clone)]
    struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

    impl Write for CapturedLogs {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn test_create_new_proxy_msg_user_prefix() {
        let cfg = frp_core::config::ProxyConfig {
            name: "test-proxy".to_string(),
            proxy_type: "tcp".to_string(),
            local_ip: "127.0.0.1".to_string(),
            local_port: 8080,
            ..Default::default()
        };
        let msg = create_new_proxy_msg(&cfg, "127.0.0.1:8080", "alice");
        match msg {
            FrpMessage::NewProxy(np) => {
                assert_eq!(np.proxy_name, "alice.test-proxy");
            }
            _ => panic!("expected NewProxy variant"),
        }
    }

    #[test]
    fn test_create_new_proxy_msg_empty_user() {
        let cfg = frp_core::config::ProxyConfig {
            name: "test-proxy".to_string(),
            proxy_type: "tcp".to_string(),
            local_ip: "127.0.0.1".to_string(),
            local_port: 8080,
            ..Default::default()
        };
        let msg = create_new_proxy_msg(&cfg, "127.0.0.1:8080", "");
        match msg {
            FrpMessage::NewProxy(np) => {
                assert_eq!(np.proxy_name, "test-proxy");
            }
            _ => panic!("expected NewProxy variant"),
        }
    }

    #[test]
    fn test_create_new_proxy_msg_user_prefix_serialization() {
        let cfg = frp_core::config::ProxyConfig {
            name: "test".to_string(),
            proxy_type: "tcp".to_string(),
            local_ip: "127.0.0.1".to_string(),
            local_port: 8080,
            ..Default::default()
        };
        let msg = create_new_proxy_msg(&cfg, "127.0.0.1:8080", "alice");
        match &msg {
            FrpMessage::NewProxy(np) => {
                assert_eq!(np.proxy_name, "alice.test");
            }
            _ => unreachable!(),
        }
        let wire = serde_json::to_string(&msg).unwrap();
        assert!(wire.contains(r#""proxy_name":"alice.test""#));
    }

    #[test]
    fn test_wire_proxy_name_used_for_map_keys_and_health() {
        // Simulates what Service::new() does: build a proxy config with user="alice",
        // verify proxy_info_map and health_proxy_configs keys are prefixed.
        let cfg = frp_core::config::ProxyConfig {
            name: "http-proxy".to_string(),
            proxy_type: "tcp".to_string(),
            local_ip: "127.0.0.1".to_string(),
            local_port: 3000,
            health_check_type: "tcp".to_string(),
            ..Default::default()
        };

        let user = "alice";
        let expected_wire = "alice.http-proxy";

        // proxy_info_map key = wire_proxy_name(&cfg.user, &p.name)
        let map_key = wire_proxy_name(user, &cfg.name);
        assert_eq!(
            map_key, expected_wire,
            "proxy_info_map key must be prefixed: {map_key} != {expected_wire}"
        );

        // health_proxy_configs key = wire_proxy_name(&cfg.user, &p.name)
        let hc_key = wire_proxy_name(user, &cfg.name);
        assert_eq!(
            hc_key, expected_wire,
            "health_proxy_configs key must be prefixed: {hc_key} != {expected_wire}"
        );

        // create_new_proxy_msg also produces the prefixed wire name
        let msg = create_new_proxy_msg(&cfg, "127.0.0.1:3000", user);
        match msg {
            FrpMessage::NewProxy(np) => {
                assert_eq!(
                    np.proxy_name, expected_wire,
                    "NewProxy.proxy_name must be {expected_wire}"
                );
            }
            _ => panic!("expected NewProxy variant"),
        }
    }

    #[test]
    fn test_visitor_auth_debug_log_does_not_leak_secret_or_replay_proof() {
        const SECRET_SENTINEL: &str = "S3KR-secret-key-sentinel";
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .without_time()
            .with_writer({
                let output = output.clone();
                move || CapturedLogs(output.clone())
            })
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let msg = create_visitor_conn_msg(
            "proxy-safe-name",
            SECRET_SENTINEL,
            false,
            false,
            None,
            None,
            None,
        );
        let (proof, timestamp) = match msg {
            FrpMessage::NewVisitorConn(nvc) => (nvc.sign_key.unwrap(), nvc.timestamp.unwrap()),
            _ => unreachable!(),
        };
        let logs = String::from_utf8(output.lock().unwrap().clone()).unwrap();

        assert!(logs.contains("STCP visitor auth"));
        assert!(!logs.contains("S3KR"), "secret prefix leaked: {logs}");
        assert!(!logs.contains(&proof), "replay proof leaked: {logs}");
        assert!(
            !logs.contains(&timestamp.to_string()),
            "auth timestamp leaked: {logs}"
        );
    }

    /// Compute the expected MD5 sign_key the same way `create_visitor_conn_msg`
    /// does internally via `frp_core::auth::generate_token(sk, timestamp)`.
    fn expected_sign_key(sk: &str, ts: i64) -> String {
        let mut hasher = md5::Md5::new();
        hasher.update(sk.as_bytes());
        hasher.update(ts.to_string().as_bytes());
        frp_core::hex_encode(hasher.finalize().as_slice())
    }

    #[test]
    fn test_create_visitor_conn_sign_key_with_sk() {
        let sk = "test_secret";
        let msg = create_visitor_conn_msg("stcp-proxy", sk, false, false, None, None, None);

        match msg {
            FrpMessage::NewVisitorConn(ref nvc) => {
                let ts = nvc.timestamp.expect("timestamp should be set");
                let got = nvc.sign_key.as_ref().expect("sign_key should be Some");
                let expected = expected_sign_key(sk, ts);
                assert_eq!(*got, expected, "sign_key mismatch");
                // MD5 hex digest is always 32 characters
                assert_eq!(got.len(), 32, "sign_key should be 32-char hex string");
            }
            _ => panic!("expected NewVisitorConn variant"),
        }
    }

    #[test]
    fn test_create_visitor_conn_sign_key_empty_sk() {
        let msg = create_visitor_conn_msg("stcp-proxy", "", false, false, None, None, None);

        match msg {
            FrpMessage::NewVisitorConn(ref nvc) => {
                assert!(
                    nvc.sign_key.is_none(),
                    "sign_key should be None for empty sk"
                );
            }
            _ => panic!("expected NewVisitorConn variant"),
        }
    }

    #[test]
    fn test_create_visitor_conn_sign_key_format() {
        // sign_key should be a 32-char hex string (MD5 digest)
        let msg =
            create_visitor_conn_msg("stcp-proxy", "another_key", true, true, None, None, None);

        match msg {
            FrpMessage::NewVisitorConn(ref nvc) => {
                let sig = nvc.sign_key.as_ref().expect("sign_key should be Some");
                assert_eq!(sig.len(), 32, "sign_key length should be 32");
                assert!(
                    sig.chars().all(|c| c.is_ascii_hexdigit()),
                    "all chars must be hex digits"
                );
            }
            _ => panic!("expected NewVisitorConn variant"),
        }
    }

    #[test]
    fn test_create_visitor_conn_msg_omits_false_flags() {
        // Go NewVisitorConn has `json:",omitempty"` bools (pkg/msg/msg.go
        // 168-169): false flags are ABSENT from the wire, never
        // `"use_encryption":false`. The builder must emit the
        // conditional-Some shape (like create_new_proxy_msg), not
        // unconditional Some(false).
        let off = create_visitor_conn_msg("stcp-proxy", "", false, false, None, None, None);
        match off {
            FrpMessage::NewVisitorConn(ref nvc) => {
                assert_eq!(
                    nvc.use_encryption, None,
                    "false use_encryption must be omitted from the wire"
                );
                assert_eq!(
                    nvc.use_compression, None,
                    "false use_compression must be omitted from the wire"
                );
            }
            _ => panic!("expected NewVisitorConn variant"),
        }
        // On flags still serialize as Some(true).
        let on = create_visitor_conn_msg("stcp-proxy", "", true, true, None, None, None);
        match on {
            FrpMessage::NewVisitorConn(ref nvc) => {
                assert_eq!(nvc.use_encryption, Some(true));
                assert_eq!(nvc.use_compression, Some(true));
            }
            _ => panic!("expected NewVisitorConn variant"),
        }
        // Mixed arm: only the on flag is Some.
        let mixed = create_visitor_conn_msg("stcp-proxy", "", true, false, None, None, None);
        match mixed {
            FrpMessage::NewVisitorConn(ref nvc) => {
                assert_eq!(nvc.use_encryption, Some(true));
                assert_eq!(nvc.use_compression, None);
            }
            _ => panic!("expected NewVisitorConn variant"),
        }
    }

    #[tokio::test]
    async fn bridge_streams_fast_relay_reports_live_traffic_without_double_count_and_preserves_on_cancel(
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let registry = Arc::new(ProxyMetricsRegistry::new());

        // 1. Live open reporting + clean EOF (zero double-counting).
        let l1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut local_peer, local_srv) = {
            let c = TcpStream::connect(l1.local_addr().unwrap()).await.unwrap();
            let s = l1.accept().await.unwrap().0;
            (c, s)
        };
        let (mut work_peer, work_srv) = {
            let c = TcpStream::connect(l2.local_addr().unwrap()).await.unwrap();
            let s = l2.accept().await.unwrap().0;
            (c, s)
        };

        let reg1 = registry.clone();
        let bridge1 = tokio::spawn(async move {
            bridge_streams(BridgeStreamsParams {
                local: local_srv,
                work: IoStream::Tcp(work_srv),
                name: "client-fast-tcp",
                use_encryption: false,
                use_compression: false,
                enc_key: None,
                bw_limiter: None,
                metrics: reg1,
            })
            .await;
        });

        let out_payload = vec![0x11u8; 64 * 1024];
        let in_payload = vec![0x22u8; 16 * 1024];
        local_peer.write_all(&out_payload).await.unwrap();
        work_peer.write_all(&in_payload).await.unwrap();

        let mut got_work = vec![0u8; out_payload.len()];
        work_peer.read_exact(&mut got_work).await.unwrap();
        assert_eq!(got_work, out_payload);

        let mut got_local = vec![0u8; in_payload.len()];
        local_peer.read_exact(&mut got_local).await.unwrap();
        assert_eq!(got_local, in_payload);

        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let pm = registry.get_or_create("client-fast-tcp");
        assert_eq!(
            pm.bytes_in(),
            65_536,
            "client fast relay must report live bytes_in while open"
        );
        assert_eq!(
            pm.bytes_out(),
            16_384,
            "client fast relay must report live bytes_out while open"
        );

        local_peer.shutdown().await.unwrap();
        work_peer.shutdown().await.unwrap();
        drop(local_peer);
        drop(work_peer);
        tokio::time::timeout(std::time::Duration::from_secs(2), bridge1)
            .await
            .expect("bridge1 must exit cleanly")
            .unwrap();

        assert_eq!(
            pm.bytes_in(),
            65_536,
            "client fast relay must not double-count bytes_in on clean close"
        );
        assert_eq!(
            pm.bytes_out(),
            16_384,
            "client fast relay must not double-count bytes_out on clean close"
        );

        // 2. Mid-stream abort preserves transferred bytes.
        let l3 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut local_peer2, local_srv2) = {
            let c = TcpStream::connect(l3.local_addr().unwrap()).await.unwrap();
            let s = l3.accept().await.unwrap().0;
            (c, s)
        };
        let (mut work_peer2, work_srv2) = tokio::io::duplex(128 * 1024);
        let reg2 = registry.clone();
        let bridge2 = tokio::spawn(async move {
            bridge_streams(BridgeStreamsParams {
                local: local_srv2,
                work: IoStream::SshChannel(Box::new(work_srv2)),
                name: "client-fast-tcp",
                use_encryption: false,
                use_compression: false,
                enc_key: None,
                bw_limiter: None,
                metrics: reg2,
            })
            .await;
        });

        let extra = vec![0x44u8; 32 * 1024];
        local_peer2.write_all(&extra).await.unwrap();
        let mut got_extra = vec![0u8; extra.len()];
        work_peer2.read_exact(&mut got_extra).await.unwrap();
        assert_eq!(got_extra, extra);

        bridge2.abort();
        let _ = bridge2.await;

        assert_eq!(
            pm.bytes_in(),
            65_536 + 32_768,
            "client non-TCP fast relay must preserve bytes_in on mid-stream abort"
        );
    }
}
