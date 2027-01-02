use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tracing::{debug, warn};

use frp_core::auth::{AuthConfig, AuthMethod};
use frp_core::config::PluginConfig;
use frp_core::msg::{self, FrpMessage};
use frp_core::mux::YamuxSession;
use frp_core::protocol::{read_msg_v1, write_msg_v1};
use frp_core::transport::{self, BoxedReadHalf, BoxedWriteHalf, DialOptions, TransportProtocol};
use frp_core::VERSION;

use super::{PluginContext, PluginHandle};

/// Recombine split read/write halves into a duplex stream for the pooled
/// bidirectional relay (`frp_core::bridge::relay_plain_pooled`, whose
/// internal BiLock split re-splits it).
struct Duplex<R, W> {
    r: R,
    w: W,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> AsyncRead for Duplex<R, W> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.r).poll_read(cx, buf)
    }
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> AsyncWrite for Duplex<R, W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        Pin::new(&mut this.w).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.w).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.w).poll_shutdown(cx)
    }
}

/// Start a visitor plugin that tunnels connections to a remote STCP/XTCP proxy.
///
/// Binds a local TCP listener unless `bind_port == -1` (no-bind mode).
/// Each accepted connection: dials frps, authenticates, sends NewVisitorConn,
/// reads response, bridges bidirectionally.
pub async fn start_visitor_plugin(
    cfg: &PluginConfig,
    ctx: PluginContext,
) -> Result<PluginHandle, frp_core::Error> {
    let server_name = cfg.server_name.clone();
    let secret_key = cfg.secret_key.clone();

    if server_name.is_empty() {
        return Err(frp_core::Error::Config(
            "visitor_plugin: serverName is required".into(),
        ));
    }

    // Determine bind address: bind_addr:bind_port takes priority.
    // Fall back to local_addr for backward compatibility.
    // bind_port == -1 disables the local listener (no-bind mode).
    let no_bind = cfg.bind_port == -1;
    let bind_addr = if no_bind {
        String::new()
    } else if !cfg.bind_addr.is_empty() {
        format!("{}:{}", cfg.bind_addr, cfg.bind_port.max(0))
    } else if !cfg.local_addr.is_empty() {
        cfg.local_addr.clone()
    } else {
        "127.0.0.1:0".to_string()
    };

    // In no-bind mode, return a handle with no listener task.
    if no_bind {
        debug!("visitor plugin: no-bind mode (bindPort = -1), skipping listener");
        let (shutdown_tx, _shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        return Ok(PluginHandle {
            local_addr: "0.0.0.0:0"
                .parse()
                .expect("constant literal socket addr always parses"),
            _task: tokio::spawn(std::future::ready(())),
            cancel: tokio_util::sync::CancellationToken::new(),
            shutdown: Some(shutdown_tx),
        });
    }

    let listener = TcpListener::bind(&bind_addr).await.map_err(|e| {
        frp_core::Error::Transport(format!("visitor plugin bind {}: {}", bind_addr, e).into())
    })?;
    let local_addr = listener.local_addr().map_err(|e| {
        frp_core::Error::Transport(format!("visitor plugin local_addr: {}", e).into())
    })?;

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    let auth_token = ctx.token.clone();
    let server_addr = ctx.server_addr.clone();
    let server_port = ctx.server_port;
    let tls_enable = ctx.tls_enable;
    let tls_server_name = ctx.tls_server_name.clone();
    let tls_ca_file = ctx.tls_ca_file.clone();
    let use_encryption = ctx.use_encryption;
    let use_compression = ctx.use_compression;
    let transport_protocol = ctx.transport_protocol.clone();
    let oidc_client = ctx.oidc_client.clone();
    let ctx_tcp_mux = ctx.tcp_mux;
    let ctx_tcp_mux_keepalive = ctx.tcp_mux_keepalive_interval;
    let ctx_tcp_mux_keepalive_timeout = ctx.tcp_mux_keepalive_timeout;
    let ctx_dns = ctx.dns_server.clone();
    let ctx_keepalive = ctx.keepalive_secs;
    let ctx_bind = ctx.connect_bind_addr.clone();
    let ctx_tls_cert = ctx.tls_cert_file.clone();
    let ctx_tls_key = ctx.tls_key_file.clone();
    let ctx_proxy = ctx.proxy_url.clone();
    let ctx_nocustomtls = ctx.disable_custom_tls_first_byte;
    let ctx_dial_timeout = ctx.dial_timeout_secs;

    let task = tokio::spawn(async move {
        debug!(local_addr = %local_addr, "visitor plugin listening on {}", local_addr);
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    debug!("visitor plugin shutting down");
                    break;
                }
                result = listener.accept() => {
                    match result {
                        Ok((user_conn, peer)) => {
                            while tasks.try_join_next().is_some() {}
                            // Disable Nagle for low-latency interactive data
                            // (Go frp parity: user connections use NoDelay(true)).
                            frp_core::transport::set_nodelay(&user_conn);
                            debug!(peer = %peer, "visitor plugin: new connection from {}", peer);
                            let sn = server_name.clone();
                            let sk = secret_key.clone();
                            let at = auth_token.clone();
                            let sa = server_addr.clone();
                            let sp = server_port;
                            let te = tls_enable;
                            let tsn = tls_server_name.clone();
                            let tcf = tls_ca_file.clone();
                            let ue = use_encryption;
                            let uc = use_compression;
                            let tp = transport_protocol.clone();
                            let oidc = oidc_client.clone();

                            let ctx_v2 = ctx.v2;

                            let dns = ctx_dns.clone();
                            let bind = ctx_bind.clone();
                            let tls_cert = ctx_tls_cert.clone();
                            let tls_key = ctx_tls_key.clone();
                            let tls_system_ca = ctx.tls_use_system_ca;
                            let proxy = ctx_proxy.clone();
                            tasks.spawn(async move {
                                if let Err(e) = handle_visitor_conn(
                                    user_conn, &sn, &sk, &at, &sa, sp, te, &tsn,
                                    tcf.as_deref(), tls_system_ca, ue, uc, &tp, oidc,
                                    ctx_tcp_mux, ctx_tcp_mux_keepalive,
                                    ctx_tcp_mux_keepalive_timeout,
                                    &dns, ctx_keepalive, &bind,
                                    &tls_cert, &tls_key, &proxy,
                                    ctx_nocustomtls, ctx_dial_timeout,
                                    ctx_v2,
                                ).await {
                                    debug!(error = %e, "visitor plugin handler: {}", e);
                                }
                            });
                        }
                        Err(e) => {
                            // Warn at most once per second while the accept
                            // failure persists (the first failure warns too).
                            static VISITOR_PLUGIN_ACCEPT_WARN_LIMITER:
                                frp_core::transport::AcceptWarnLimiter =
                                frp_core::transport::AcceptWarnLimiter::new(1);
                            match VISITOR_PLUGIN_ACCEPT_WARN_LIMITER.allow_now() {
                                Some(0) => warn!(error = %e, "visitor plugin: accept error: {}", e),
                                Some(suppressed) => warn!(
                                    error = %e,
                                    suppressed,
                                    "visitor plugin: accept error ({} suppressed since previous warning): {}",
                                    suppressed,
                                    e
                                ),
                                None => {}
                            }
                            // Transient accept errors (EMFILE/ENFILE fd
                            // exhaustion, etc.) must not kill the listener:
                            // Go's Accept loop retries (same pattern as
                            // serve_plugin). Pause briefly to avoid
                            // hot-spinning while the condition persists, racing
                            // the backoff against the shutdown signal.
                            tokio::select! {
                                _ = &mut shutdown_rx => {
                                    debug!("visitor plugin shutting down");
                                    break;
                                }
                                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                            }
                        }
                    }
                }
            }
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    });

    Ok(PluginHandle {
        local_addr,
        _task: task,
        cancel: tokio_util::sync::CancellationToken::new(),
        shutdown: Some(shutdown_tx),
    })
}

/// Handle one visitor connection: dial frps, login, send NewVisitorConn, bridge.
#[allow(clippy::too_many_arguments)]
async fn handle_visitor_conn(
    user_conn: tokio::net::TcpStream,
    server_name: &str,
    secret_key: &str,
    auth_token: &str,
    server_addr: &str,
    server_port: u16,
    tls_enable: bool,
    tls_server_name: &str,
    tls_ca_file: Option<&str>,
    tls_use_system_ca: bool,
    use_encryption: bool,
    use_compression: bool,
    transport_protocol: &str,
    oidc_client: Option<Arc<frp_core::auth::OidcClient>>,
    // Transport options
    tcp_mux: bool,
    tcp_mux_keepalive_interval: i64,
    tcp_mux_keepalive_timeout: i64,
    dns_server: &Option<String>,
    keepalive_secs: u64,
    bind_addr: &Option<String>,
    tls_cert_file: &Option<String>,
    tls_key_file: &Option<String>,
    proxy_url: &Option<String>,
    disable_custom_tls_first_byte: bool,
    dial_timeout_secs: u64,
    v2: bool,
) -> Result<(), String> {
    // 1. Dial frps server
    let protocol = match transport_protocol {
        #[cfg(feature = "kcp")]
        "kcp" => TransportProtocol::Kcp,
        #[cfg(feature = "quic")]
        "quic" => TransportProtocol::Quic,
        #[cfg(feature = "websocket")]
        "websocket" | "wss" => TransportProtocol::WebSocket,
        _ => TransportProtocol::Tcp,
    };
    let opts = DialOptions {
        server_addr: server_addr.to_string(),
        server_port,
        protocol,
        tls_enable,
        tls_server_name: tls_server_name.to_string(),
        tls_ca_file: tls_ca_file.map(|s| s.to_string()),
        tls_skip_verify: false,
        tls_use_system_ca,
        tls_cert_file: tls_cert_file.clone(),
        tls_key_file: tls_key_file.clone(),
        dns_server: dns_server.clone(),
        disable_custom_tls_first_byte,
        keepalive_secs,
        bind_addr: bind_addr.clone(),
        tcp_send_buffer_size: 0,
        tcp_recv_buffer_size: 0,
        proxy_url: proxy_url.clone(),
        dial_timeout_secs,
        // Visitor dials take the kcp-go default: the visitor transport section
        // does not expose `[transport.kcp]` (see docs/deployment.md).
        kcp_dead_link: frp_core::KCP_DEAD_LINK_DEFAULT,
        // The visitor transport section does not expose
        // `[transport.kcp] probe`, so the probe stays on. The send pool follows
        // the platform default, like any dial with no `[transport.kcp]`.
        kcp_liveness_probe: true,
        kcp_sender_thread: frp_core::KCP_SENDER_THREAD_DEFAULT,
        v2,
    };
    let raw_stream = transport::dial_server(&opts)
        .await
        .map_err(|e| format!("dial server: {e}"))?;
    // Wrap in yamux when tcp_mux is enabled (Go frp compat).
    let mut _yamux_sess: Option<YamuxSession> = None;
    let mut server_stream = if tcp_mux {
        match crate::control::wrap_client_mux(
            raw_stream,
            tcp_mux_keepalive_interval,
            tcp_mux_keepalive_timeout,
        )
        .await
        {
            Ok((io, session)) => {
                _yamux_sess = session;
                io
            }
            Err(e) => return Err(format!("yamux wrap: {e}")),
        }
    } else {
        raw_stream
    };

    // Bound the handshake response waits (`#5706` preserves a 10s read timeout
    // when `dial_timeout_secs == 0`): a server that accepts the dial but never
    // answers must not pin this connection's task (and its user connection)
    // forever.
    let resp_timeout = crate::visitor::visitor_response_read_timeout(dial_timeout_secs);

    // 2. Login
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64;
    let auth_cfg = AuthConfig {
        method: AuthMethod::Token,
        token: auth_token.to_string(),
        token_source: None,
        oidc_issuer: String::new(),
        oidc_audience: String::new(),
        oidc_skip_expiry: false,
        oidc_skip_issuer: false,
        oidc_skip_nbf: false,
        oidc_skip_audience: false,
        oidc_additional_audience: Vec::new(),
        oidc_tls_trusted_ca_file: String::new(),
        additional_data: None,
        oidc_proxy_url: String::new(),
        additional_auth_scopes: Vec::new(),
        authentication_timeout: 0,
        token_auth_timeout: true,
        use_encryption: false,
    };
    let mut login = msg::Login {
        version: Some(VERSION.into()),
        hostname: None,
        os: None,
        arch: None,
        user: None,
        run_id: None,
        client_id: None,
        pool_count: Some(1),
        timestamp: Some(timestamp),
        privilege_key: None,
        metas: None,
        client_spec: None,
        multiplexer: None,
    };
    if let Some(ref oidc) = oidc_client {
        oidc.set_login(&mut login)
            .await
            .map_err(|e| format!("OIDC: {e}"))?;
    } else {
        login.privilege_key = auth_cfg.generate_login_key(timestamp);
    }
    write_plugin_v1_handshake(
        &mut server_stream,
        &FrpMessage::Login(Box::new(login)),
        dial_timeout_secs,
        "write login",
    )
    .await?;

    match tokio::time::timeout(resp_timeout, read_msg_v1(&mut server_stream))
        .await
        .map_err(|_| format!("read login resp: timeout after {}s", resp_timeout.as_secs()))?
        .map_err(|e| format!("read login resp: {e}"))?
    {
        FrpMessage::LoginResp(resp) => {
            if let Some(err) = resp.error.filter(|e| !e.is_empty()) {
                return Err(format!("login rejected: {err}"));
            }
        }
        other => return Err(format!("unexpected login response: {:?}", other)),
    }

    // 3. Send NewVisitorConn
    // Note: plugin visitors have no user/run_id context; pass None.
    let nvc = crate::proxy::create_visitor_conn_msg(
        server_name,
        secret_key,
        use_encryption,
        use_compression,
        None,
        None,
        None,
    );
    write_plugin_v1_handshake(
        &mut server_stream,
        &nvc,
        dial_timeout_secs,
        "write NewVisitorConn",
    )
    .await?;

    // 4. Read NewVisitorConnResp
    match tokio::time::timeout(resp_timeout, read_msg_v1(&mut server_stream))
        .await
        .map_err(|_| {
            format!(
                "read NewVisitorConnResp: timeout after {}s",
                resp_timeout.as_secs()
            )
        })?
        .map_err(|e| format!("read NewVisitorConnResp: {e}"))?
    {
        FrpMessage::NewVisitorConnResp(resp) => {
            if let Some(err) = resp.error.filter(|e| !e.is_empty()) {
                return Err(format!("visitor conn rejected: {err}"));
            }
        }
        other => return Err(format!("unexpected visitor response: {:?}", other)),
    }

    // 5. Bridge user_conn ↔ server_stream
    let use_enc = use_encryption && !secret_key.is_empty();
    if !use_enc && !use_compression && server_stream.try_tcp().is_some() {
        let server_tcp = server_stream
            .into_tcp()
            .expect("try_tcp confirmed raw TCP above");
        match frp_core::bridge::relay_tcp_fast(user_conn, server_tcp, None).await {
            Ok((n1, n2)) => {
                debug!(
                    n1,
                    n2, "visitor plugin: fast TCP bridge done ({n1}B→server, {n2}B→user)"
                )
            }
            Err(e) => debug!(error = %e, "visitor plugin: fast TCP bridge closed: {}", e),
        }
        return Ok(());
    }

    let (u_r, u_w) = user_conn.into_split();
    let (s_r, s_w) = match frp_core::transport::split_work_conn_halves(server_stream) {
        Ok(pair) => pair,
        Err(e) => {
            return Err(format!(
                "visitor plugin: could not split server stream: {e}"
            ))
        }
    };

    // Visitor-segment encryption/compression, symmetric with the server's
    // `split_user_side` (Go three-segment model stage 1): the server wraps
    // its user-side half in CipherReader/CipherWriter (`derive_key(sk)`) and
    // SnappyStream when the visitor declared use_encryption/use_compression,
    // so the plugin bridge must apply the same wrappers (snappy inner, CFB
    // outer) or the server would decrypt/decompress a plaintext stream.
    let enc_key = use_enc.then(|| frp_core::encryption::derive_key(secret_key));
    let s_r: BoxedReadHalf = if use_compression {
        let inner: BoxedReadHalf = if let Some(key) = enc_key {
            Box::new(frp_core::cipher_stream::CipherReader::new(s_r, key))
        } else {
            s_r
        };
        Box::new(frp_core::snappy_stream::SnappyStreamReader::new(inner))
    } else if let Some(key) = enc_key {
        Box::new(frp_core::cipher_stream::CipherReader::new(s_r, key))
    } else {
        s_r
    };
    let s_w: BoxedWriteHalf = if use_compression {
        let inner: BoxedWriteHalf = if let Some(key) = enc_key {
            // Audit B2: OS-RNG failure (IV generation) is a conn error.
            Box::new(
                frp_core::cipher_stream::CipherWriter::new(s_w, key)
                    .map_err(|e| format!("CipherWriter::new: {e}"))?,
            )
        } else {
            s_w
        };
        Box::new(frp_core::snappy_stream::SnappyStreamWriter::new(inner))
    } else if let Some(key) = enc_key {
        // Audit B2: OS-RNG failure (IV generation) is a conn error.
        Box::new(
            frp_core::cipher_stream::CipherWriter::new(s_w, key)
                .map_err(|e| format!("CipherWriter::new: {e}"))?,
        )
    } else {
        s_w
    };

    let user_side = Duplex { r: u_r, w: u_w };
    let server_side = Duplex { r: s_r, w: s_w };
    // Pooled-buffer relay (audit round-8 P1): relay_plain_pooled keeps
    // copy_bidirectional semantics (both directions to completion, FIN
    // propagated) without the per-conn buffer pair; its internal BiLock
    // split re-splits the recombined Duplex wrappers.
    match frp_core::bridge::relay_plain_pooled(user_side, server_side, None).await {
        Ok((n1, n2)) => {
            debug!(n1 = ?n1, n2 = ?n2, "visitor plugin: bridge done ({:?}B→server, {:?}B→user)", n1, n2)
        }
        Err(e) => debug!(error = %e, "visitor plugin: bridge closed: {}", e),
    }

    Ok(())
}

async fn write_plugin_v1_handshake(
    stream: &mut transport::IoStream,
    msg: &FrpMessage,
    dial_timeout_secs: u64,
    step: &'static str,
) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;

    let deadline = frp_core::transport::dial_deadline_from_secs(dial_timeout_secs);
    let write_fut = async {
        write_msg_v1(stream, msg)
            .await
            .map_err(|e| format!("{step}: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("{step} flush: {e}"))
    };
    match deadline {
        Some(dl) => tokio::time::timeout_at(dl, write_fut)
            .await
            .map_err(|_| format!("{step}: timeout after {dial_timeout_secs}s"))?,
        None => write_fut.await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn plugin_visitor_handshake_write_timeout_enforced_and_zero_disables() {
        use tokio::io::AsyncReadExt;

        let nvc = crate::proxy::create_visitor_conn_msg(
            "plugin-stcp",
            "sk",
            false,
            false,
            None,
            None,
            None,
        );

        let (client_dup, _held_peer) = tokio::io::duplex(4);
        let mut stalled = transport::IoStream::SshChannel(Box::new(client_dup));
        let started = std::time::Instant::now();
        let res = tokio::time::timeout(
            Duration::from_millis(2500),
            write_plugin_v1_handshake(&mut stalled, &nvc, 1, "write NewVisitorConn"),
        )
        .await
        .expect("plugin visitor write timeout must fire within 2.5s");
        assert!(res.is_err());
        assert!(started.elapsed() < Duration::from_millis(2500));

        let (client_dup, mut peer_dup) = tokio::io::duplex(4);
        let mut stream = transport::IoStream::SshChannel(Box::new(client_dup));
        let drain = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(1200)).await;
            let mut buf = [0u8; 256];
            let mut total = 0usize;
            while let Ok(n) = peer_dup.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                total += n;
            }
            total
        });
        write_plugin_v1_handshake(&mut stream, &nvc, 0, "write NewVisitorConn")
            .await
            .expect("dial_timeout_secs = 0 must disable plugin visitor write timeout");
        drop(stream);
        assert!(drain.await.unwrap() > 10);
    }

    #[tokio::test]
    async fn visitor_plugin_accepts_empty_error_and_aborts_inflight_handlers_on_shutdown() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mock_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock frps");
        let server_port = mock_listener.local_addr().expect("mock local_addr").port();
        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();

        let server_task = tokio::spawn(async move {
            let (mut conn, _) = mock_listener.accept().await.expect("accept visitor dial");
            let login = read_msg_v1(&mut conn).await.expect("read Login");
            assert!(matches!(login, FrpMessage::Login(_)));
            write_msg_v1(
                &mut conn,
                &FrpMessage::LoginResp(msg::LoginResp {
                    version: Some(VERSION.into()),
                    run_id: Some("run-visitor-test".into()),
                    error: Some(String::new()),
                    server_additional_auth_scopes: None,
                }),
            )
            .await
            .expect("write LoginResp");

            let nvc = read_msg_v1(&mut conn).await.expect("read NewVisitorConn");
            assert!(matches!(nvc, FrpMessage::NewVisitorConn(_)));
            write_msg_v1(
                &mut conn,
                &FrpMessage::NewVisitorConnResp(msg::NewVisitorConnResp {
                    proxy_name: "stcp-target".to_string(),
                    error: Some(String::new()),
                }),
            )
            .await
            .expect("write NewVisitorConnResp");
            conn.flush().await.expect("flush NewVisitorConnResp");

            let mut buf = [0u8; 4];
            conn.read_exact(&mut buf).await.expect("read tunnel ping");
            assert_eq!(&buf, b"ping");
            conn.write_all(b"pong").await.expect("write tunnel pong");
            conn.flush().await.expect("flush tunnel pong");

            let _ = hold_rx.await;
        });

        let cfg = PluginConfig {
            plugin_type: "visitor_plugin".to_string(),
            server_name: "stcp-target".to_string(),
            secret_key: "secret".to_string(),
            bind_addr: "127.0.0.1".to_string(),
            bind_port: 0,
            ..Default::default()
        };
        let ctx = PluginContext {
            server_addr: "127.0.0.1".to_string(),
            server_port,
            transport_protocol: "tcp".to_string(),
            tls_enable: false,
            tls_server_name: String::new(),
            tls_ca_file: None,
            tls_use_system_ca: false,
            use_encryption: false,
            use_compression: false,
            token: "test-token".to_string(),
            oidc_client: None,
            tcp_mux: false,
            tcp_mux_keepalive_interval: 0,
            tcp_mux_keepalive_timeout: 0,
            proxy_url: None,
            dns_server: None,
            dial_timeout_secs: 5,
            keepalive_secs: 0,
            connect_bind_addr: None,
            disable_custom_tls_first_byte: false,
            tls_cert_file: None,
            tls_key_file: None,
            v2: false,
        };

        let handle = start_visitor_plugin(&cfg, ctx)
            .await
            .expect("start visitor plugin");
        let mut client = tokio::net::TcpStream::connect(handle.local_addr)
            .await
            .expect("connect to visitor plugin listener");

        client.write_all(b"ping").await.expect("client write ping");
        let mut reply = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut reply))
            .await
            .expect("tunnel reply timed out")
            .expect("tunnel must bridge payload when NewVisitorConnResp error is Some(\"\")");
        assert_eq!(&reply, b"pong");

        // Trigger plugin shutdown (PluginHandle::Drop sends on shutdown_tx)
        // while the mock server still holds its side of the stream open.
        drop(handle);

        let mut eof_buf = [0u8; 16];
        let closed = tokio::time::timeout(Duration::from_millis(500), client.read(&mut eof_buf))
            .await
            .expect("in-flight visitor handler must be aborted within 500ms on shutdown");
        match closed {
            Ok(0) | Err(_) => {}
            Ok(n) => panic!("expected EOF or connection reset after shutdown, read {n} bytes"),
        }

        drop(hold_tx);
        let _ = server_task.await;
    }
}
