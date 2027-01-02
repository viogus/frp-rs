use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tracing::{info, warn};

use frp_core::auth::{AuthConfig, OidcClient};
use frp_core::msg::{self, ClientSpec, FrpMessage};
use frp_core::mux::{self, YamuxSession};
use frp_core::protocol::write_msg_v1;
#[cfg(feature = "quic")]
use frp_core::quic::QuicConnection;
use frp_core::transport::{dial_server, DialOptions, IoStream, TransportProtocol};
use frp_core::VERSION;

use crate::util::opt_if_empty;

#[cfg(feature = "quic")]
type LoginRet = (
    IoStream,
    String,
    Option<YamuxSession>,
    Option<QuicConnection>,
    String,
);
#[cfg(not(feature = "quic"))]
type LoginRet = (IoStream, String, Option<YamuxSession>, String);

/// Whether the control connection should wrap its transport stream in yamux
/// when `tcp_mux` is enabled. Go frp v0.70.1 applies yamux over TCP, KCP,
/// WebSocket, and WSS; QUIC remains unmuxed.
fn propose_mux_for_transport(tcp_mux: bool, protocol: &TransportProtocol) -> bool {
    if !tcp_mux {
        return false;
    }
    match protocol {
        TransportProtocol::Tcp => true,
        #[cfg(feature = "kcp")]
        TransportProtocol::Kcp => true,
        #[cfg(feature = "websocket")]
        TransportProtocol::WebSocket => true,
        #[cfg(feature = "websocket")]
        TransportProtocol::Wss => true,
        // Reachable when the relevant transport feature is disabled.
        #[allow(unreachable_patterns)]
        _ => false,
    }
}

/// Wrap an established client transport stream in yamux (matching Go frp
/// v0.70.1, which wraps the connector result for every non-QUIC transport).
pub(crate) async fn wrap_client_mux(
    raw_stream: IoStream,
    keepalive_interval: i64,
    idle_dead_timeout: i64,
) -> Result<(IoStream, Option<YamuxSession>), frp_core::Error> {
    let mux_cfg = mux::TcpMuxConfig {
        keepalive_interval: Duration::from_secs(keepalive_interval.max(1) as u64),
        max_stream_window_size: 6 * 1024 * 1024,
        idle_dead_timeout: mux::idle_dead_timeout_from_secs(idle_dead_timeout),
        ..Default::default()
    };
    // Go frp v0.70.1 wraps every non-QUIC transport in yamux; QUIC never
    // gets wrapped (the QUIC connection itself multiplexes streams).
    let transport_name = raw_stream.debug_name();
    if raw_stream.is_yamux_wrappable() {
        let (control_stream, session) = mux::client_mux_iostream(raw_stream, &mux_cfg).await?;
        info!(transport = %transport_name, "Yamux session established over {}", transport_name);
        Ok((IoStream::Yamux(control_stream), Some(session)))
    } else {
        warn!(transport = %transport_name, "Unexpected transport for mux proposal — yamux not applied");
        Ok((raw_stream, None))
    }
}

/// Control connection state for the client.
pub struct ControlConnection {
    server_addr: String,
    server_port: u16,
    auth_cfg: Arc<AuthConfig>,
    transport_protocol: TransportProtocol,
    pool_count: i32,
    user: String,
    client_id: String,
    run_id: String,
    tls_enable: bool,
    tls_server_name: String,
    tls_ca_file: Option<String>,
    tls_skip_verify: bool,
    tls_use_system_ca: bool,
    tls_cert_file: Option<String>,
    tls_key_file: Option<String>,
    dns_server: Option<String>,
    tcp_mux: bool,
    disable_custom_tls_first_byte: bool,
    keepalive_secs: u64,
    tcp_mux_keepalive_interval: i64,
    tcp_mux_keepalive_timeout: i64,
    bind_addr: Option<String>,
    v2: bool,
    /// SO_SNDBUF (0 = OS default). frp-rs extension.
    tcp_send_buffer_size: u32,
    /// SO_RCVBUF (0 = OS default). frp-rs extension.
    tcp_recv_buffer_size: u32,
    /// KCP retransmission bound before the session is declared dead
    /// (`[transport.kcp] deadLink`, frp-rs extension).
    kcp_dead_link: u32,
    /// Whether the driver probes a quiet KCP session for liveness
    /// (`[transport.kcp] probe`, frp-rs extension).
    kcp_liveness_probe: bool,
    kcp_sender_thread: bool,
    oidc_client: Option<Arc<OidcClient>>,
    /// Server's additional auth scopes from LoginResp. Combined with client
    /// config to decide whether Ping/NewWorkConn need auth.
    pub server_auth_scopes: Vec<String>,
    metas: std::collections::HashMap<String, String>,
    proxy_url: String,
    /// Client spec passed in Login message (Go frp compat).
    client_spec: Option<ClientSpec>,
    /// Timeout in seconds for dialing the frp server.
    /// Go frp compat: dialServerTimeout. Default: 10.
    dial_server_timeout: i64,
    /// QUIC transport parameters (keepalive / idle timeout / max streams).
    /// Go frp compat: [transport.quic].
    #[cfg(feature = "quic")]
    quic_params: frp_core::quic::QuicTransportParams,
}

impl ControlConnection {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        server_addr: String,
        server_port: u16,
        auth_cfg: Arc<AuthConfig>,
        transport_protocol: TransportProtocol,
        pool_count: i32,
        user: String,
        client_id: String,
        tls_enable: bool,
        tls_server_name: String,
        tls_ca_file: Option<String>,
        tls_skip_verify: bool,
        tls_use_system_ca: bool,
        tls_cert_file: Option<String>,
        tls_key_file: Option<String>,
        dns_server: Option<String>,
        tcp_mux: bool,
        disable_custom_tls_first_byte: bool,
        keepalive_secs: u64,
        tcp_mux_keepalive_interval: i64,
        tcp_mux_keepalive_timeout: i64,
        bind_addr: Option<String>,
        v2: bool,
        tcp_send_buffer_size: u32,
        tcp_recv_buffer_size: u32,
        kcp_dead_link: u32,
        kcp_liveness_probe: bool,
        kcp_sender_thread: bool,
        oidc_client: Option<Arc<OidcClient>>,
        metas: std::collections::HashMap<String, String>,
        proxy_url: String,
        previous_run_id: String,
        client_spec: Option<ClientSpec>,
        dial_server_timeout: i64,
        #[cfg(feature = "quic")] quic_params: frp_core::quic::QuicTransportParams,
    ) -> Self {
        Self {
            server_addr,
            server_port,
            auth_cfg,
            transport_protocol,
            pool_count,
            user,
            client_id,
            run_id: previous_run_id,
            tls_enable,
            tls_server_name,
            tls_ca_file,
            tls_skip_verify,
            tls_use_system_ca,
            tls_cert_file,
            tls_key_file,
            dns_server,
            tcp_mux,
            disable_custom_tls_first_byte,
            keepalive_secs,
            tcp_mux_keepalive_interval,
            tcp_mux_keepalive_timeout,
            bind_addr,
            v2,
            tcp_send_buffer_size,
            tcp_recv_buffer_size,
            kcp_dead_link,
            kcp_liveness_probe,
            kcp_sender_thread,
            oidc_client,
            server_auth_scopes: Vec::new(),
            metas,
            proxy_url,
            client_spec,
            dial_server_timeout,
            #[cfg(feature = "quic")]
            quic_params,
        }
    }

    /// Connect to the server and login.
    /// Returns the control stream, run_id, optional yamux session, and optional
    /// QUIC connection (for opening additional streams for work connections).
    pub async fn login(&mut self) -> Result<LoginRet, frp_core::Error> {
        // Go frp servers with tcpMux=true wrap every incoming non-QUIC
        // connection in yamux immediately, so the client MUST wrap BEFORE
        // sending Login. This applies to TCP, TLS, KCP, WebSocket, and WSS
        // (yamux sits on top of the transport stream).
        let propose_mux = propose_mux_for_transport(self.tcp_mux, &self.transport_protocol);

        let opts = DialOptions {
            server_addr: self.server_addr.clone(),
            server_port: self.server_port,
            protocol: self.transport_protocol.clone(),
            tls_enable: self.tls_enable,
            tls_server_name: self.tls_server_name.clone(),
            tls_ca_file: self.tls_ca_file.clone(),
            tls_skip_verify: self.tls_skip_verify,
            tls_use_system_ca: self.tls_use_system_ca,
            tls_cert_file: self.tls_cert_file.clone(),
            tls_key_file: self.tls_key_file.clone(),
            dns_server: self.dns_server.clone(),
            disable_custom_tls_first_byte: self.disable_custom_tls_first_byte,
            keepalive_secs: self.keepalive_secs,
            bind_addr: self.bind_addr.clone(),
            tcp_send_buffer_size: self.tcp_send_buffer_size,
            tcp_recv_buffer_size: self.tcp_recv_buffer_size,
            kcp_dead_link: self.kcp_dead_link,
            kcp_liveness_probe: self.kcp_liveness_probe,
            kcp_sender_thread: self.kcp_sender_thread,
            proxy_url: opt_if_empty!(self.proxy_url),
            v2: self.v2,
            dial_timeout_secs: self.dial_server_timeout.max(0) as u64,
        };

        // Establish transport connection.
        // QUIC transport: dial directly via dial_quic() to capture the
        // QuicConnection handle. Other transports go through dial_server().
        #[cfg(feature = "quic")]
        let (mut io_stream, yamux_session, quic_conn): (
            IoStream,
            Option<YamuxSession>,
            Option<QuicConnection>,
        ) = {
            if self.transport_protocol == TransportProtocol::Quic {
                let addr = frp_core::format_socket_addr(&self.server_addr, self.server_port);
                let server_name = if !self.tls_server_name.is_empty() {
                    &self.tls_server_name
                } else {
                    &self.server_addr
                };
                let ca_file = self.tls_ca_file.as_deref();
                let quic_dial_timeout =
                    (self.dial_server_timeout > 0).then_some(self.dial_server_timeout as u64);
                let (stream, qc) = frp_core::quic::dial_quic_with_params(
                    &addr,
                    server_name,
                    ca_file,
                    self.tls_cert_file.as_deref(),
                    self.tls_key_file.as_deref(),
                    self.quic_params.clone(),
                    quic_dial_timeout,
                    self.tls_use_system_ca,
                    self.tls_skip_verify,
                )
                .await
                .map_err(|e| frp_core::Error::Transport(format!("QUIC dial: {e}").into()))?;
                (IoStream::Quic(stream), None, Some(qc))
            } else {
                let raw_stream = dial_server(&opts).await?;
                // Wrap in yamux BEFORE V2 handshake (matches Go frp flow).
                // The server wraps its side on accept, so the client must wrap
                // before sending ClientHello.
                if propose_mux {
                    let (io_stream, session) = wrap_client_mux(
                        raw_stream,
                        self.tcp_mux_keepalive_interval,
                        self.tcp_mux_keepalive_timeout,
                    )
                    .await?;
                    (io_stream, session, None)
                } else {
                    // No yamux: raw stream directly (V2 handshake happens below).
                    (raw_stream, None, None)
                }
            }
        };

        #[cfg(not(feature = "quic"))]
        let (mut io_stream, yamux_session): (IoStream, Option<YamuxSession>) = {
            let raw_stream = dial_server(&opts).await?;
            // Wrap in yamux BEFORE V2 handshake (matches Go frp flow).
            // The server wraps its side on accept, so the client must wrap
            // before sending ClientHello.
            if propose_mux {
                let (io_stream, session) = wrap_client_mux(
                    raw_stream,
                    self.tcp_mux_keepalive_interval,
                    self.tcp_mux_keepalive_timeout,
                )
                .await?;
                (io_stream, session)
            } else {
                // No yamux: raw stream directly (V2 handshake happens below).
                (raw_stream, None)
            }
        };

        // Construct Login (including hostname resolution and OIDC token fetch)
        // BEFORE starting wire writes so slow OIDC token endpoints do not
        // consume the shared [write_v2_magic + ClientHello + Login] write
        // deadline (Go frp `#5706` parity).
        //
        // Milliseconds precision: the server's duplicate-(run_id, ts) replay
        // detection keys on this value, and frpc reuses its run_id across
        // reconnects — a seconds-precision ts collides when a reconnect
        // happens within the same second (false "replay attack" rejection).
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;

        let mut login = msg::Login {
            version: Some(VERSION.into()),
            hostname: Some(hostname().await),
            os: Some(std::env::consts::OS.into()),
            arch: Some(std::env::consts::ARCH.into()),
            user: opt_if_empty!(self.user),
            run_id: if self.run_id.is_empty() {
                None
            } else {
                Some(self.run_id.clone())
            },
            client_id: opt_if_empty!(self.client_id),
            pool_count: Some(self.pool_count),
            timestamp: Some(timestamp),
            privilege_key: None,
            metas: opt_if_empty!(self.metas),
            client_spec: self.client_spec.clone(),
            multiplexer: if propose_mux {
                Some("yamux".into())
            } else {
                None
            },
        };

        // Set auth: OIDC path or token path
        if let Some(ref oidc) = self.oidc_client {
            oidc.set_login(&mut login)
                .await
                .map_err(|e| frp_core::Error::Auth(format!("OIDC login: {e}").into()))?;
        } else {
            login.privilege_key = Some(
                self.auth_cfg
                    .try_generate_login_key(timestamp)
                    .map_err(|e| frp_core::Error::Auth(e.into()))?,
            );
        }

        let login = FrpMessage::Login(Box::new(login));

        // SECURITY: V2 Login (containing privilege_key) is sent as a plaintext
        // V2 frame before AEAD keys are derived from the handshake. Without
        // transport encryption (TLS or QUIC's built-in TLS 1.3), a passive
        // network observer can capture the privilege_key credential.
        // This matches Go frp's protocol design: ClientHello/ServerHello +
        // Login/LoginResp are always plaintext at the V2 frame level; AEAD
        // encryption is established only after login completes.
        // Enable tls_enable or use QUIC transport to protect credentials.
        #[cfg(feature = "quic")]
        let transport_encrypted =
            self.tls_enable || matches!(self.transport_protocol, TransportProtocol::Quic);
        #[cfg(not(feature = "quic"))]
        let transport_encrypted = self.tls_enable;
        if self.v2 && !transport_encrypted {
            warn!(
                "V2 Login credential sent in plaintext: tls_enable=false and \
                 transport={} is not encrypted. Enable tls_enable or use QUIC \
                 to protect the privilege_key from passive network observers.",
                match self.transport_protocol {
                    TransportProtocol::Tcp => "TCP",
                    #[cfg(feature = "kcp")]
                    TransportProtocol::Kcp => "KCP",
                    #[cfg(feature = "websocket")]
                    TransportProtocol::WebSocket => "WebSocket",
                    #[cfg(feature = "websocket")]
                    TransportProtocol::Wss => "WSS",
                    #[allow(unreachable_patterns)]
                    _ => "unknown",
                }
            );
        }

        let transport_name = match self.transport_protocol {
            TransportProtocol::Tcp => "tcp",
            #[cfg(feature = "kcp")]
            TransportProtocol::Kcp => "kcp",
            #[cfg(feature = "quic")]
            TransportProtocol::Quic => "quic",
            #[cfg(feature = "websocket")]
            TransportProtocol::WebSocket => "websocket",
            #[cfg(feature = "websocket")]
            TransportProtocol::Wss => "wss",
            #[allow(unreachable_patterns)]
            _ => "tcp",
        };

        // V2: ClientHello/ServerHello handshake on yamux-wrapped stream.
        // Go frp compat (v0.70.1): Login is pipelined after ClientHello,
        // BEFORE receiving ServerHello. `[write_v2_magic + ClientHello + Login]`
        // (or V1 `[Login + flush]`) share one `dial_server_timeout` write
        // budget when `dial_server_timeout > 0` (`#5706`).
        let mut crypto_ctx = None;
        let mut client_hello_json = write_control_login_handshake(
            &mut io_stream,
            self.v2,
            transport_name,
            self.tls_enable,
            self.tcp_mux,
            &login,
            self.dial_server_timeout,
        )
        .await?;
        info!("Login sent, waiting for response...");

        // Step 3: Read ServerHello (Go frp compat: ServerHello arrives after Login).
        if self.v2 {
            if let Some(ch_json) = client_hello_json.take() {
                crypto_ctx = frp_core::v2_handshake::v2_handshake_client_recv_hello(
                    &mut io_stream,
                    &ch_json,
                    match self.transport_protocol {
                        TransportProtocol::Tcp => "tcp",
                        #[cfg(feature = "kcp")]
                        TransportProtocol::Kcp => "kcp",
                        #[cfg(feature = "quic")]
                        TransportProtocol::Quic => "quic",
                        #[cfg(feature = "websocket")]
                        TransportProtocol::WebSocket => "websocket",
                        #[cfg(feature = "websocket")]
                        TransportProtocol::Wss => "wss",
                        #[allow(unreachable_patterns)]
                        _ => "tcp",
                    },
                    self.tls_enable,
                    self.tcp_mux,
                    true, // with_crypto
                )
                .await?;
            }
        }

        // Step 4: Read LoginResp
        let resp_msg = if self.v2 {
            match tokio::time::timeout(
                std::time::Duration::from_secs(10),
                io_stream.read_v2_frame(),
            )
            .await
            {
                Ok(Ok(msg)) => msg,
                Ok(Err(e)) => {
                    return Err(frp_core::Error::Protocol(
                        format!("Login response read error: {e}").into(),
                    ))
                }
                Err(_) => {
                    return Err(frp_core::Error::Protocol(
                        "Login response timeout (10s)".into(),
                    ))
                }
            }
        } else {
            match tokio::time::timeout(
                std::time::Duration::from_secs(10),
                io_stream.read_v1_frame(),
            )
            .await
            {
                Ok(Ok(msg)) => msg,
                Ok(Err(e)) => {
                    return Err(frp_core::Error::Protocol(
                        format!("Login response read error: {e}").into(),
                    ))
                }
                Err(_) => {
                    return Err(frp_core::Error::Protocol(
                        "Login response timeout (10s)".into(),
                    ))
                }
            }
        };

        // If AEAD crypto negotiated, wrap stream after LoginResp (matching Go frp flow).
        // Login/LoginResp are exchanged in plaintext; all subsequent messages use AEAD.
        if self.v2 {
            if let Some(ref ctx) = crypto_ctx {
                let token = self.auth_cfg.token.clone();
                // derive_aead_control_keys returns (client_to_server, server_to_client)
                let (write_key, read_key) = frp_core::crypto::derive_aead_control_keys(
                    token.as_bytes(),
                    ctx.algorithm,
                    &ctx.transcript_hash,
                )
                .map_err(|e| frp_core::Error::Protocol(e.into()))?;
                // Client reads from server → server_to_client
                // Client writes to server → client_to_server
                let aead = frp_core::crypto::AeadStream::new(
                    Box::new(io_stream),
                    ctx.algorithm,
                    &read_key,
                    &write_key,
                )
                .map_err(|e| frp_core::Error::Protocol(e.into()))?;
                io_stream = IoStream::Aead(Box::new(aead));
            }
        }
        match resp_msg {
            FrpMessage::LoginResp(resp) => {
                if let Some(err) = resp.error.as_deref().filter(|e| !e.is_empty()) {
                    return Err(frp_core::Error::Auth(
                        format!("Login failed: {}", err).into(),
                    ));
                }
                self.run_id = resp.run_id.clone().unwrap_or_default();
                self.server_auth_scopes = resp.server_additional_auth_scopes.unwrap_or_default();
                info!(run_id = %self.run_id, "Logged in. run_id: {}", self.run_id);
                #[cfg(feature = "quic")]
                {
                    let udp_codec = crypto_ctx
                        .as_ref()
                        .map(|c| c.udp_packet_codec.clone())
                        .unwrap_or_default();
                    Ok((
                        io_stream,
                        self.run_id.clone(),
                        yamux_session,
                        quic_conn,
                        udp_codec,
                    ))
                }
                #[cfg(not(feature = "quic"))]
                {
                    let udp_codec = crypto_ctx
                        .as_ref()
                        .map(|c| c.udp_packet_codec.clone())
                        .unwrap_or_default();
                    Ok((io_stream, self.run_id.clone(), yamux_session, udp_codec))
                }
            }
            _ => Err(frp_core::Error::Protocol(
                "Unexpected response to login".into(),
            )),
        }
    }

    /// Send a ping to the server.
    pub async fn send_ping(
        writer: &mut (impl AsyncWriteExt + Unpin),
    ) -> Result<(), frp_core::Error> {
        let ping = FrpMessage::Ping(msg::Ping {
            privilege_key: None,
            timestamp: None,
        });
        write_msg_v1(writer, &ping).await
    }
}

/// Resolve the local hostname. Cached via OnceLock — blocking I/O runs in
/// `spawn_blocking` on first call to avoid stalling the tokio worker thread.
static HOSTNAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();

fn resolve_hostname() -> String {
    // Read /etc/hostname
    if let Ok(s) = std::fs::read_to_string("/etc/hostname") {
        let trimmed = s.trim().to_string();
        if !trimmed.is_empty() {
            return trimmed;
        }
    }
    // Fallback: run hostname command
    if let Ok(o) = std::process::Command::new("hostname").output() {
        if let Ok(s) = String::from_utf8(o.stdout) {
            let trimmed = s.trim().to_string();
            if !trimmed.is_empty() {
                return trimmed;
            }
        }
    }
    "unknown".into()
}

async fn hostname() -> String {
    if let Some(h) = HOSTNAME.get() {
        return h.clone();
    }
    let h = tokio::task::spawn_blocking(resolve_hostname)
        .await
        .unwrap_or_else(|_| "unknown".to_string());
    HOSTNAME.get_or_init(|| h).clone()
}

/// Write the client control login wire frames (`[write_v2_magic + ClientHello + Login]`
/// in V2, or `[Login + flush]` in V1) under one shared `dial_server_timeout`
/// deadline when `dial_server_timeout > 0` (`None` when `<= 0`).
pub(crate) async fn write_control_login_handshake(
    io_stream: &mut IoStream,
    v2: bool,
    transport_name: &'static str,
    tls_enable: bool,
    tcp_mux: bool,
    login: &FrpMessage,
    dial_server_timeout: i64,
) -> Result<Option<Vec<u8>>, frp_core::Error> {
    let timeout_secs = dial_server_timeout.max(0) as u64;
    let deadline = frp_core::transport::dial_deadline_from_secs(timeout_secs);
    let write_fut = async {
        if v2 {
            frp_core::protocol::write_v2_magic(io_stream).await?;
            let ch_json = frp_core::v2_handshake::v2_handshake_client_send_hello(
                io_stream,
                transport_name,
                tls_enable,
                tcp_mux,
                true, // with_crypto
            )
            .await?;
            io_stream.write_v2_frame(login).await?;
            Ok::<Option<Vec<u8>>, frp_core::Error>(Some(ch_json))
        } else {
            io_stream.write_v1_frame(login).await?;
            io_stream
                .flush()
                .await
                .map_err(|e| frp_core::Error::Transport(format!("flush login: {e}").into()))?;
            Ok::<Option<Vec<u8>>, frp_core::Error>(None)
        }
    };
    match deadline {
        Some(dl) => tokio::time::timeout_at(dl, write_fut).await.map_err(|_| {
            frp_core::Error::Transport(
                format!("control login handshake write timeout ({timeout_secs}s)").into(),
            )
        })?,
        None => write_fut.await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn propose_mux_covers_non_tcp_transports_and_skips_quic() {
        assert!(propose_mux_for_transport(true, &TransportProtocol::Tcp));
        #[cfg(feature = "kcp")]
        assert!(propose_mux_for_transport(true, &TransportProtocol::Kcp));
        #[cfg(feature = "websocket")]
        assert!(propose_mux_for_transport(
            true,
            &TransportProtocol::WebSocket
        ));
        #[cfg(feature = "websocket")]
        assert!(propose_mux_for_transport(true, &TransportProtocol::Wss));
        #[cfg(feature = "quic")]
        assert!(!propose_mux_for_transport(true, &TransportProtocol::Quic));

        assert!(!propose_mux_for_transport(false, &TransportProtocol::Tcp));
        #[cfg(feature = "kcp")]
        assert!(!propose_mux_for_transport(false, &TransportProtocol::Kcp));
    }

    /// Runtime pin for `#5706`: `ControlConnection::login` with `dial_server_timeout <= 0`
    /// must pass `dial_timeout_secs = 0` (disabled) rather than clamping via `.max(1)`.
    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn control_login_negative_dial_timeout_disables_clamp_and_handshake_write_timeout() {
        use tokio::io::AsyncReadExt;

        let tls_cfg =
            Arc::new(frp_core::transport::generate_self_signed_tls_config().expect("tls cfg"));
        let acceptor = tokio_rustls::TlsAcceptor::from(tls_cfg);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut head = [0u8; 1];
            sock.read_exact(&mut head).await.unwrap();
            assert_eq!(head[0], frp_core::transport::FRP_TLS_HEAD_BYTE);
            // Delay > 1.0s during TLS handshake: `.max(1)` clamp fails here at 1s.
            tokio::time::sleep(Duration::from_millis(1250)).await;
            let tls = acceptor.accept(sock).await.expect("accept TLS");
            let mut io = IoStream::Tls(Box::new(tls), "127.0.0.1:0".parse().unwrap());
            let frame = io.read_v1_frame().await.expect("read Login");
            assert!(matches!(frame, FrpMessage::Login(_)));
            io.write_v1_frame(&FrpMessage::LoginResp(msg::LoginResp {
                version: Some(VERSION.into()),
                run_id: Some("run-no-clamp".into()),
                error: None,
                server_additional_auth_scopes: None,
            }))
            .await
            .expect("write LoginResp");
            let _ = io.flush().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let mut ctl = ControlConnection::new(
            "127.0.0.1".into(),
            port,
            Arc::new(AuthConfig::with_token("secret")),
            TransportProtocol::Tcp,
            0,
            String::new(),
            String::new(),
            true, // tls_enable
            "localhost".into(),
            None,
            true, // tls_skip_verify
            false,
            None,
            None,
            None,
            false, // tcp_mux
            false,
            0,
            30,
            0,
            None,
            false, // v1
            0,
            0,
            frp_core::KCP_DEAD_LINK_DEFAULT,
            true,
            frp_core::KCP_SENDER_THREAD_DEFAULT,
            None,
            std::collections::HashMap::new(),
            String::new(),
            String::new(),
            None,
            -1, // dial_server_timeout <= 0 disables dial & handshake write timeouts
            #[cfg(feature = "quic")]
            frp_core::quic::QuicTransportParams::default(),
        );

        let login_res = tokio::time::timeout(Duration::from_secs(5), ctl.login())
            .await
            .expect("login hung")
            .expect("dial_server_timeout = -1 must disable dial clamp and succeed past 1.25s");
        assert_eq!(login_res.1, "run-no-clamp");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn control_login_handshake_write_timeout_enforced_and_zero_disables() {
        use tokio::io::AsyncReadExt;

        assert_eq!(
            frp_core::transport::handshake_write_timeout_from_secs(0),
            None
        );
        assert_eq!(
            frp_core::transport::handshake_write_timeout_from_secs(1),
            Some(Duration::from_secs(1))
        );

        let login = FrpMessage::Login(Box::new(msg::Login {
            version: Some(VERSION.into()),
            hostname: Some("test-host".into()),
            os: Some("linux".into()),
            arch: Some("amd64".into()),
            user: None,
            run_id: None,
            client_id: None,
            pool_count: Some(1),
            timestamp: Some(12345),
            privilege_key: Some("deadbeef".into()),
            metas: None,
            client_spec: None,
            multiplexer: None,
        }));

        // 1) `dial_server_timeout = 1`: stalled 4-byte DuplexStream times out
        //    [write_v2_magic + ClientHello + Login] within < 2.5s.
        let (client_dup, _held_peer) = tokio::io::duplex(4);
        let mut stalled_io = IoStream::SshChannel(Box::new(client_dup));
        let started = std::time::Instant::now();
        let res = tokio::time::timeout(
            Duration::from_millis(2500),
            write_control_login_handshake(&mut stalled_io, true, "tcp", false, false, &login, 1),
        )
        .await
        .expect("control login write timeout must fire within 2.5s");
        assert!(res.is_err(), "stalled V2 login write must fail");
        assert!(
            started.elapsed() < Duration::from_millis(2500),
            "elapsed {:?}",
            started.elapsed()
        );

        // 2) `dial_server_timeout = 0` (and `-1`): write deadline is disabled
        //    (`None`), so a peer that starts draining after 1.2s succeeds; and
        //    `i64::MAX` does not overflow `Instant`.
        for raw_timeout in [0i64, -1i64, i64::MAX] {
            let delay_ms = if raw_timeout <= 0 { 1200u64 } else { 10u64 };
            let (client_dup, mut peer_dup) = tokio::io::duplex(4);
            let mut io = IoStream::SshChannel(Box::new(client_dup));
            let drain = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                let mut total = 0usize;
                let mut buf = [0u8; 256];
                while let Ok(n) = peer_dup.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                total
            });
            let ch = write_control_login_handshake(
                &mut io,
                true,
                "tcp",
                false,
                false,
                &login,
                raw_timeout,
            )
            .await
            .expect("disabled or huge timeout must not fail while peer eventually drains");
            assert!(ch.is_some(), "V2 ClientHello JSON returned");
            drop(io);
            let drained = drain.await.unwrap();
            assert!(drained > frp_core::protocol::V2_MAGIC_LEN);
        }
    }

    #[cfg(feature = "oidc")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn control_login_oidc_fetch_excluded_from_handshake_write_timeout() {
        use frp_core::config::{ExecSource, ValueSource};

        // Token source sleeps 1.2s (> dial_server_timeout = 1s) before emitting
        // the OIDC token. Because `ControlConnection::login` resolves `hostname()`
        // and `oidc.set_login()` BEFORE starting the [write_v2_magic + ClientHello + Login]
        // write budget, the 1.2s OIDC fetch must NOT exhaust the 1s socket write deadline.
        let dir = tempfile::tempdir().expect("tempdir");
        let script_path = dir.path().join("slow-oidc.sh");
        std::fs::write(&script_path, "sleep 1.2\nprintf 'oidc-jwt-token'\n").unwrap();

        let source = ValueSource {
            source_type: "exec".to_string(),
            file: None,
            exec: Some(ExecSource {
                command: "sh".to_string(),
                args: vec![script_path.to_str().unwrap().to_owned()],
                env: Vec::new(),
            }),
        };
        let oidc = OidcClient::new(
            "oidc-client".into(),
            String::new(),
            String::new(),
            None,
            String::new(),
            None,
            &std::collections::HashMap::new(),
            None,
            false,
            None,
            Some(source),
        )
        .await
        .expect("oidc client");

        // Full V2 server responder to verify end-to-end login succeeds despite
        // 1.2s OIDC delay AND that V2 magic/ClientHello/Login arrive back-to-back
        // after OIDC completes.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let replay = frp_core::protocol::read_v2_magic_or_replay(&mut sock)
                .await
                .expect("read V2 magic");
            assert!(replay.is_none(), "expected V2 magic");
            let first_wire_byte_at = std::time::Instant::now();
            let mut io = IoStream::Tcp(sock);
            let (pre, _ctx) = frp_core::v2_handshake::v2_handshake_server(&mut io)
                .await
                .expect("v2 server handshake");
            assert!(pre.is_none());
            match io.read_v2_frame().await.expect("read V2 Login") {
                FrpMessage::Login(l) => {
                    assert_eq!(l.privilege_key.as_deref(), Some("oidc-jwt-token"));
                }
                other => panic!("expected Login, got {other:?}"),
            }
            assert!(
                first_wire_byte_at.elapsed() < Duration::from_millis(500),
                "OIDC fetch must complete before V2 magic is written (wire gap {:?})",
                first_wire_byte_at.elapsed()
            );
            io.write_v2_frame(&FrpMessage::LoginResp(msg::LoginResp {
                version: Some(VERSION.into()),
                run_id: Some("run-oidc-ok".into()),
                error: None,
                server_additional_auth_scopes: None,
            }))
            .await
            .expect("write V2 LoginResp");
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let mut ctl = ControlConnection::new(
            "127.0.0.1".into(),
            port,
            Arc::new(AuthConfig::with_token("")),
            TransportProtocol::Tcp,
            0,
            String::new(),
            String::new(),
            false,
            String::new(),
            None,
            false,
            false,
            None,
            None,
            None,
            false,
            false,
            0,
            30,
            0,
            None,
            true, // v2 = true
            0,
            0,
            frp_core::KCP_DEAD_LINK_DEFAULT,
            true,
            frp_core::KCP_SENDER_THREAD_DEFAULT,
            Some(Arc::new(oidc)),
            std::collections::HashMap::new(),
            String::new(),
            String::new(),
            None,
            1, // dial_server_timeout = 1s
            #[cfg(feature = "quic")]
            frp_core::quic::QuicTransportParams::default(),
        );

        let res = tokio::time::timeout(Duration::from_secs(5), ctl.login())
            .await
            .expect("oidc login hung")
            .expect("1.2s OIDC fetch must be excluded from 1s login handshake write budget");
        assert_eq!(res.1, "run-oidc-ok");
        srv.await.unwrap();
    }
}
