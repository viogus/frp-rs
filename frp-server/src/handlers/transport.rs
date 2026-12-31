#[cfg(feature = "quic")]
use std::future::Future;
use std::sync::Arc;
#[cfg(feature = "quic")]
use std::time::Duration;

use tokio::io::AsyncReadExt;
#[cfg(any(feature = "tls", feature = "websocket"))]
use tracing::debug;
use tracing::{info, warn};

use frp_core::mux;
#[cfg(feature = "websocket")]
use frp_core::transport::accept_websocket;
use frp_core::transport::IoStream;
#[cfg(feature = "tls")]
use frp_core::transport::PreReadStream;
// Round 6 (feature-matrix cleanup): split cfg — `accept_websocket` is used
// only from `handle_websocket_connection` (cfg websocket), while
// `accept_websocket_from_peeked` (TLS+WS upgrade, frp-server/src/handlers/transport.rs:243) and
// `RwLockExt` (read_ok in `handle_tls_connection`, cfg tls) live inside the
// TLS handler. The old `any(tls, websocket)` gates warned unused on a
// websocket-only build (no tls → whole TLS handler configured out); the
// WS-over-TLS call site needs BOTH features.
#[cfg(all(feature = "tls", feature = "websocket"))]
use frp_core::transport::accept_websocket_from_peeked;
#[cfg(feature = "quic")]
use tokio_util::sync::CancellationToken;

#[cfg(feature = "quic")]
use crate::control;
#[cfg(feature = "tls")]
use crate::lock::RwLockExt;
use crate::state::AppState;

// ---------------------------------------------------------------
// Accepted-connection handlers (extracted from the accept-loop
// dispatch so each transport path gets its own state machine
// instead of one ~100 KiB combined closure in Service::run)
// ---------------------------------------------------------------

/// Build the server-side [`mux::TcpMuxConfig`] with the pre-login stream
/// count/timeout gate enabled (`#5653`).
pub(crate) fn server_mux_config(state: &AppState) -> mux::TcpMuxConfig {
    mux::TcpMuxConfig {
        keepalive_interval: std::time::Duration::from_secs(state.tcp_mux_keepalive.max(1) as u64),
        idle_dead_timeout: state.tcp_mux_keepalive_timeout,
        pre_login_gate: Some((
            mux::DEFAULT_PRE_LOGIN_MAX_STREAMS,
            mux::DEFAULT_PRE_LOGIN_TIMEOUT,
        )),
        ..Default::default()
    }
}

#[cfg(feature = "tls")]
#[inline(never)]
pub(crate) async fn handle_tls_connection(
    state: Arc<AppState>,
    addr: std::net::SocketAddr,
    accept_deadline: tokio::time::Instant,
    first_byte: u8,
    stream_io: IoStream,
) {
    // Post-handshake reads (V2 handshake, first frame, V1 Login) get
    // their own deadline anchored at handshake completion: the 10s
    // accept_deadline covers magic detection + TLS/WS/yamux handshakes
    // (Go connReadTimeout parity), but reads after those handshakes —
    // including the pre-Login OIDC JWT fetch via proxyURL, which can
    // take >10s — must not be cut off at 10s, nor be unbounded
    // (slowloris holding every conn_semaphore permit indefinitely).
    // POST_HANDSHAKE_READ_TIMEOUT (30s) is the bound; the max() keeps
    // the deadline after accept_deadline even if the handshakes took
    // the full 10s.
    let post_deadline =
        accept_deadline.max(tokio::time::Instant::now() + POST_HANDSHAKE_READ_TIMEOUT);
    // Read the TLS acceptor lazily: only TLS
    // connections need it. Taking the RwLock read
    // + clone on every accepted connection
    // (including plain V1/WS traffic) was pure
    // overhead on the hot accept path.
    let acceptor = state.tls_acceptor.read_ok().clone();
    // Extract inner transport and pre-read bytes.
    // detect_and_strip_magic consumed 7 bytes; replay them
    // (minus the Go frp 0x17 prefix) for TLS.
    let (mut pre_read_bytes, inner_stream) = match stream_io.into_parts() {
        Some(parts) => parts,
        None => {
            warn!(addr = %addr, "Expected PreRead for TLS connection from {}", addr);
            return;
        }
    };

    // 0x17 = Go frp TLS prefix (already consumed, strip from replay)
    // 0x16 = standard TLS ClientHello (keep all bytes)
    if first_byte == frp_core::transport::FRP_TLS_HEAD_BYTE && !pre_read_bytes.is_empty() {
        pre_read_bytes.remove(0); // discard 0x17
    }

    // Go frp parity: the main port NEVER parses the TLS ClientHello. Go's
    // CheckAndEnableTLSServerConnWithTimeout (pkg/util/net/tls.go) reads a
    // single byte (0x17/0x16) for TLS detection; HTTPS proxies are served
    // exclusively on vhost_https_port (service.rs vhost_https accept path,
    // which reads the SNI itself). The pre-read magic bytes (0x17 already
    // stripped above) are replayed into the TLS acceptor — a frpc TLS
    // control connection must never be diverted to an HTTPS route by its
    // SNI (route collision previously hijacked TLS control logins).

    // No SNI match — check acceptor before creating stream.
    let acceptor = match acceptor {
        Some(a) => a,
        None => {
            // TLS.Force mode: if tls_only is set, reject connections
            // that attempt TLS without a configured acceptor.
            if state.tls_only {
                warn!(addr = %addr,
                                                "TLS-only mode: TLS byte (0x{:02x}) but TLS not configured, rejecting",
                                                first_byte);
                return;
            }
            // Go frp compat: Go frpc sends 0x17 (FRP_TLS_HEAD_BYTE)
            // or 0x16 (FRP_TLS_DIRECT_BYTE) as the first byte when
            // TLS is enabled on the client but not on the server.
            // Go frps falls back to plain TCP via
            // CheckAndEnableTLSServerConnWithTimeout.
            // Match that behavior: strip the first byte and
            // treat the remaining data as V1.
            if first_byte == frp_core::transport::FRP_TLS_HEAD_BYTE
                || first_byte == frp_core::transport::FRP_TLS_DIRECT_BYTE
            {
                info!(addr = %addr, first_byte = first_byte,
                                                "TLS byte (0x{:02x}) but TLS not configured, falling back to V1",
                                                first_byte);
                // 0x17 is already stripped from pre_read_bytes above,
                // but 0x16 is not (kept for TLS handshake path).
                // Strip it here so V1 dispatch sees valid data.
                if first_byte == frp_core::transport::FRP_TLS_DIRECT_BYTE
                    && !pre_read_bytes.is_empty()
                {
                    pre_read_bytes.remove(0);
                }
                let stream = IoStream::PreRead(pre_read_bytes, inner_stream);
                crate::handlers::dispatch_v1_message(
                    stream,
                    state,
                    Some(addr),
                    None,
                    Some(addr.to_string()),
                    post_deadline,
                )
                .await;
                return;
            }
            // first_byte is always 0x17 or 0x16 here
            // (ConnectionType::Tls only matches those),
            // but the compiler needs an explicit fallback.
            debug!(addr = %addr, first_byte = first_byte,
                                            "TLS byte (0x{:02x}) — unexpected, dropping",
                                            first_byte);
            return;
        }
    };

    // TLS acceptor exists — wrap stream to replay consumed bytes
    // for the TLS handshake.
    let stream = PreReadStream::new(pre_read_bytes, inner_stream);
    // Bound the TLS handshake by the accept deadline: a client that sends
    // only the TLS marker byte (0x17/0x16) then goes silent would otherwise
    // park here forever, holding a task, fd, and a conn_semaphore permit
    // (slowloris / permit exhaustion). Same deadline and shape as the
    // WS+TLS accept above.
    let tls_stream = match tokio::time::timeout_at(accept_deadline, acceptor.accept(stream)).await {
        Ok(r) => match r {
            Ok(s) => s,
            Err(e) => {
                warn!(addr = %addr, error = %e, "TLS handshake failed from {}: {}", addr, e);
                return;
            }
        },
        Err(_elapsed) => {
            warn!(addr = %addr, "TLS handshake timeout from {}", addr);
            return;
        }
    };
    info!(addr = %addr, "TLS connection from {}", addr);

    // Wrap TLS stream for unified V2/V1/WS handling.
    let mut io = IoStream::Tls(Box::new(tokio_rustls::TlsStream::Server(tls_stream)), addr);

    // Peek for WebSocket upgrade inside TLS (Go frp 'ws'
    // transport sends TLS ClientHello first, then WebSocket
    // upgrade inside the TLS tunnel).
    //
    // Two-phase detection to avoid false positives from
    // health checks, scanners, and other non-frp HTTP
    // clients that connect to the frps TLS port.
    // Two-phase WebSocket detection.
    // Peek reads the first bytes of the post-TLS byte
    // stream (i.e. the first message); Go frp reads this
    // under its connReadTimeout = 10s deadline, so use
    // the same value instead of a shorter hardcoded one.
    let mut ws_peek = vec![0u8; 4];
    #[cfg(feature = "websocket")]
    let got_http =
        match tokio::time::timeout_at(accept_deadline, io.read_exact(&mut ws_peek[..4])).await {
            Ok(Ok(n)) if n >= 4 => &ws_peek[..4] == b"GET ",
            _ => false,
        };
    #[cfg(not(feature = "websocket"))]
    let _ = tokio::time::timeout_at(accept_deadline, io.read_exact(&mut ws_peek[..4])).await;

    // Secondary validation: read more bytes and confirm
    // WebSocket upgrade headers are present before committing
    // to the WS path (which sends a 101 response and cannot
    // be undone).
    #[cfg(feature = "websocket")]
    let is_ws_tls = if got_http {
        ws_peek.resize(1024, 0);
        let extra = match tokio::time::timeout(
            std::time::Duration::from_millis(500),
            io.read(&mut ws_peek[4..]),
        )
        .await
        {
            Ok(Ok(n)) => n,
            _ => 0,
        };
        ws_peek.truncate(4 + extra);
        let data = String::from_utf8_lossy(&ws_peek);
        let lower = data.to_lowercase();
        lower.contains("upgrade: websocket") && lower.contains("sec-websocket-key:")
    } else {
        false
    };

    #[cfg(feature = "websocket")]
    if is_ws_tls {
        // WebSocket upgrade over TLS (Go frpc ws transport).
        // accept_websocket_from_peeked replays pipelined bytes
        // through a single BufferedRead layer (no BufReader),
        // which preserves the read position on TLS streams —
        // `ws_peek` here is already TLS-decrypted plaintext.
        match accept_websocket_from_peeked(ws_peek, io).await {
            Ok(mut ws) => {
                info!(addr = %addr, "WebSocket upgrade over TLS for {}", addr);
                let mut magic = [0u8; 7];
                // Bounded by POST_HANDSHAKE_READ_TIMEOUT (30s), like the
                // TLS/WS accept reads: a client that completes the WS
                // upgrade then goes silent must not park the task/fd/permit
                // forever (the 10s connReadTimeout covers only the accept
                // phase, not a slow pre-Login OIDC token fetch).
                let is_v2 = match tokio::time::timeout_at(post_deadline, ws.read_exact(&mut magic))
                    .await
                {
                    Ok(Ok(_)) => is_v2_magic(&magic),
                    Ok(Err(e)) => {
                        warn!(addr = %addr, error = %e, "WS+TLS failed to read first 7 bytes: {}", e);
                        return;
                    }
                    Err(_elapsed) => {
                        warn!(addr = %addr, "WS+TLS timed out reading first 7 bytes from {}", addr);
                        return;
                    }
                };
                if is_v2 {
                    let (msg_payload, crypto_ctx) = match tokio::time::timeout_at(
                        post_deadline,
                        frp_core::v2_handshake::v2_handshake_server(&mut ws),
                    )
                    .await
                    {
                        Ok(r) => match r {
                            Ok((Some(p), crypto)) => (p, crypto),
                            Ok((None, crypto)) => {
                                match tokio::time::timeout_at(
                                    post_deadline,
                                    frp_core::v2_handshake::read_first_frame_after_handshake(
                                        &mut ws,
                                    ),
                                )
                                .await
                                {
                                    Ok(r) => match r {
                                        Ok((frp_core::protocol::V2_FRAME_TYPE_MESSAGE, _, p)) => {
                                            (p, crypto)
                                        }
                                        Ok((ft, _, _)) => {
                                            warn!(frame_type = ?ft, addr = %addr, "WS+TLS V2: unexpected frame type {} from {}", ft, addr);
                                            return;
                                        }
                                        Err(e) => {
                                            warn!(addr = %addr, error = %e, "WS+TLS V2: failed to read message: {}", e);
                                            return;
                                        }
                                    },
                                    Err(_elapsed) => {
                                        warn!(addr = %addr, "WS+TLS V2: read first frame after handshake timeout from {}", addr);
                                        return;
                                    }
                                }
                            }
                            Err(e) => {
                                warn!(addr = %addr, error = %e, "WS+TLS V2 handshake error: {}", e);
                                return;
                            }
                        },
                        Err(_elapsed) => {
                            warn!(addr = %addr, "WS+TLS V2 handshake timeout from {}", addr);
                            return;
                        }
                    };
                    crate::handlers::dispatch_v2_message(
                        ws,
                        msg_payload,
                        state,
                        addr,
                        None,
                        None,
                        crypto_ctx,
                    )
                    .await;
                } else if magic[0] == 0x00 {
                    // yamux over WebSocket (Go frp tcpMux + wss).
                    // First byte 0x00 = yamux version; the 7-byte peek
                    // contains the start of a yamux WindowUpdate+SYN frame.
                    let ws = IoStream::BufferedRead(magic.to_vec(), 0, Box::new(ws));
                    let mux_cfg = server_mux_config(&state);
                    match mux::server_mux_iostream(ws, &mux_cfg, accept_deadline).await {
                        Ok((control_stream, incoming)) => {
                            let mut io = IoStream::Yamux(control_stream);
                            info!(addr = %addr, "Yamux over WS+TLS session established for {}", addr);

                            // Try V2 detection on yamux stream. Bounded by
                            // POST_HANDSHAKE_READ_TIMEOUT (30s): a peer that
                            // completes the yamux handshake then sends nothing
                            // must not park the task and conn_semaphore permit
                            // indefinitely (slowloris).
                            let mut v2_magic = [0u8; 7];
                            let is_v2 = match tokio::time::timeout_at(
                                post_deadline,
                                io.read_exact(&mut v2_magic),
                            )
                            .await
                            {
                                Ok(Ok(_)) => is_v2_magic(&v2_magic),
                                Ok(Err(_)) => false,
                                Err(_elapsed) => {
                                    warn!(addr = %addr, "WS+TLS+yamux: timed out reading first 7 bytes from {}", addr);
                                    return;
                                }
                            };
                            if is_v2 {
                                let (msg_payload, crypto_ctx) = match tokio::time::timeout_at(post_deadline, frp_core::v2_handshake::v2_handshake_server(&mut io)).await {
                                                                Ok(r) => match r {
                                                                    Ok((Some(p), crypto)) => (p, crypto),
                                                                    Ok((None, crypto)) => {
                                                                        match tokio::time::timeout_at(post_deadline, frp_core::v2_handshake::read_first_frame_after_handshake(&mut io)).await {
                                                                            Ok(r) => match r {
                                                                                Ok((frp_core::protocol::V2_FRAME_TYPE_MESSAGE, _, p)) => (p, crypto),
                                                                                Ok((ft, _, _)) => {
                                                                                    warn!(frame_type = ?ft, addr = %addr, "WS+TLS+yamux V2: unexpected frame type {} from {}", ft, addr);
                                                                                    return;
                                                                                }
                                                                                Err(e) => {
                                                                                    warn!(addr = %addr, error = %e, "WS+TLS+yamux V2: failed to read message: {}", e);
                                                                                    return;
                                                                                }
                                                                            },
                                                                            Err(_elapsed) => {
                                                                                warn!(addr = %addr, "WS+TLS+yamux V2: read first frame after handshake timeout from {}", addr);
                                                                                return;
                                                                            }
                                                                        }
                                                                    }
                                                                    Err(e) => {
                                                                        warn!(addr = %addr, error = %e, "WS+TLS+yamux V2 handshake error from {}: {}", addr, e);
                                                                        return;
                                                                    }
                                                                },
                                                                Err(_elapsed) => {
                                                                    warn!(addr = %addr, "WS+TLS+yamux V2 handshake timeout from {}", addr);
                                                                    return;
                                                                }
                                                            };
                                crate::handlers::dispatch_v2_message(
                                    io,
                                    msg_payload,
                                    state,
                                    addr,
                                    Some(incoming),
                                    None,
                                    crypto_ctx,
                                )
                                .await;
                            } else {
                                let io = IoStream::BufferedRead(v2_magic.to_vec(), 0, Box::new(io));
                                crate::handlers::dispatch_v1_message(
                                    io,
                                    state,
                                    Some(addr),
                                    Some(incoming),
                                    None,
                                    post_deadline,
                                )
                                .await;
                            }
                        }
                        Err(e) => {
                            warn!(addr = %addr, error = %e, "Failed to start yamux over WS+TLS for {}: {}", addr, e);
                        }
                    }
                } else {
                    let ws = IoStream::BufferedRead(magic.to_vec(), 0, Box::new(ws));
                    crate::handlers::dispatch_v1_message(
                        ws,
                        state,
                        Some(addr),
                        None,
                        None,
                        post_deadline,
                    )
                    .await;
                }
            }
            Err(e) => {
                warn!(addr = %addr, error = %e, "WebSocket upgrade over TLS failed: {}", e);
            }
        }
        return;
    }

    // Not WebSocket — replay peeked bytes.
    let mut io = IoStream::BufferedRead(ws_peek, 0, Box::new(io));

    // When tcp_mux is enabled, wrap TLS stream in yamux
    // before reading the first message (matches Go frp).
    if state.tcp_mux {
        let mux_cfg = server_mux_config(&state);
        match mux::server_mux_iostream(io, &mux_cfg, accept_deadline).await {
            Ok((control_stream, incoming)) => {
                let mut io = IoStream::Yamux(control_stream);
                info!(addr = ?addr, "Yamux over TLS session established for {:?}", addr);

                // Try V2 detection on yamux stream (Go frp: magic on stream).
                // Bounded by POST_HANDSHAKE_READ_TIMEOUT (30s): a peer that
                // completes the yamux handshake then sends nothing must not
                // park the task and conn_semaphore permit indefinitely
                // (slowloris).
                let mut magic = [0u8; 7];
                let is_v2 = match tokio::time::timeout_at(post_deadline, io.read_exact(&mut magic))
                    .await
                {
                    Ok(Ok(_)) => is_v2_magic(&magic),
                    Ok(Err(_)) => false,
                    Err(_elapsed) => {
                        warn!(addr = %addr, "TLS+yamux: timed out reading first 7 bytes from {}", addr);
                        return;
                    }
                };
                if is_v2 {
                    // V2 detected on TLS+yamux stream
                    let (msg_payload, crypto_ctx) = match tokio::time::timeout_at(
                        post_deadline,
                        frp_core::v2_handshake::v2_handshake_server(&mut io),
                    )
                    .await
                    {
                        Ok(r) => match r {
                            Ok((Some(p), crypto)) => (p, crypto),
                            Ok((None, crypto)) => {
                                // Read Login in plaintext. AEAD wrapping happens in
                                // handle_control after LoginResp (matching Go frp flow).
                                match tokio::time::timeout_at(
                                    post_deadline,
                                    frp_core::v2_handshake::read_first_frame_after_handshake(
                                        &mut io,
                                    ),
                                )
                                .await
                                {
                                    Ok(r) => match r {
                                        Ok((frp_core::protocol::V2_FRAME_TYPE_MESSAGE, _, p)) => {
                                            (p, crypto)
                                        }
                                        Ok((ft, _, _)) => {
                                            warn!(frame_type = ?ft, addr = %addr, "Unexpected frame type {} after V2 TLS+yamux handshake from {}", ft, addr);
                                            return;
                                        }
                                        Err(e) => {
                                            warn!(addr = %addr, error = %e, "Failed to read V2 message after TLS+yamux handshake from {}: {}", addr, e);
                                            return;
                                        }
                                    },
                                    Err(_elapsed) => {
                                        warn!(addr = %addr, "V2 TLS+yamux: read first frame after handshake timeout from {}", addr);
                                        return;
                                    }
                                }
                            }
                            Err(e) => {
                                warn!(addr = %addr, error = %e, "V2 TLS+yamux handshake error from {}: {}", addr, e);
                                return;
                            }
                        },
                        Err(_elapsed) => {
                            warn!(addr = %addr, "V2 TLS+yamux handshake timeout from {}", addr);
                            return;
                        }
                    };
                    crate::handlers::dispatch_v2_message(
                        io,
                        msg_payload,
                        state,
                        addr,
                        Some(incoming),
                        None,
                        crypto_ctx,
                    )
                    .await;
                } else {
                    // Not V2. Replay consumed bytes for V1 processing.
                    let io = IoStream::BufferedRead(magic.to_vec(), 0, Box::new(io));
                    crate::handlers::dispatch_v1_message(
                        io,
                        state,
                        Some(addr),
                        Some(incoming),
                        None,
                        post_deadline,
                    )
                    .await;
                }
            }
            Err(e) => {
                warn!(addr = ?addr, error = %e, "Failed to start yamux over TLS for {:?}: {}", addr, e);
            }
        }
    } else {
        // io already includes peeked bytes via BufferedRead.
        // Proceed with V2/V1 detection on the TLS stream.
        // Try V2 magic detection. Bounded by POST_HANDSHAKE_READ_TIMEOUT
        // (30s): a client that finishes the TLS handshake then sends
        // nothing must be dropped instead of parking the task/fd/permit
        // forever (the 10s connReadTimeout covers only the accept phase,
        // not a slow pre-Login OIDC token fetch).
        let mut magic = [0u8; 7];
        let is_v2 = match tokio::time::timeout_at(post_deadline, io.read_exact(&mut magic)).await {
            Ok(Ok(_)) => is_v2_magic(&magic),
            Ok(Err(_)) => false,
            Err(_elapsed) => {
                warn!(addr = %addr, "TLS: timed out reading first 7 bytes from {}", addr);
                return;
            }
        };

        if is_v2 {
            // V2 path: ClientHello/ServerHello handshake
            let (msg_payload, crypto_ctx) = match tokio::time::timeout_at(
                post_deadline,
                frp_core::v2_handshake::v2_handshake_server(&mut io),
            )
            .await
            {
                Ok(r) => match r {
                    Ok((Some(p), crypto)) => (p, crypto),
                    Ok((None, crypto)) => {
                        match tokio::time::timeout_at(
                            post_deadline,
                            frp_core::v2_handshake::read_first_frame_after_handshake(&mut io),
                        )
                        .await
                        {
                            Ok(r) => match r {
                                Ok((frp_core::protocol::V2_FRAME_TYPE_MESSAGE, _, p)) => {
                                    (p, crypto)
                                }
                                Ok((ft, _, _)) => {
                                    tracing::warn!(frame_type = ?ft, addr = %addr, "TLS V2: unexpected frame type {} after handshake from {}", ft, addr);
                                    return;
                                }
                                Err(e) => {
                                    tracing::warn!(addr = %addr, error = %e, "TLS V2: failed to read message after handshake from {}: {}", addr, e);
                                    return;
                                }
                            },
                            Err(_elapsed) => {
                                tracing::warn!(addr = %addr, "TLS V2: read first frame after handshake timeout from {}", addr);
                                return;
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(addr = %addr, error = %e, "TLS V2 handshake error from {}: {}", addr, e);
                        return;
                    }
                },
                Err(_elapsed) => {
                    tracing::warn!(addr = %addr, "TLS V2 handshake timeout from {}", addr);
                    return;
                }
            };
            // Pass visitor_addr to match V1 TLS plain behavior for NatHoleVisitor
            crate::handlers::dispatch_v2_message(
                io,
                msg_payload,
                state,
                addr,
                None,
                Some(addr.to_string()),
                crypto_ctx,
            )
            .await;
        } else {
            // V1 fallback: replay consumed 7 bytes
            let io = IoStream::BufferedRead(magic.to_vec(), 0, Box::new(io));
            crate::handlers::dispatch_v1_message(
                io,
                state,
                Some(addr),
                None,
                Some(addr.to_string()),
                post_deadline,
            )
            .await;
        }
    }
}

#[cfg(not(feature = "tls"))]
#[inline(never)]
pub(crate) async fn handle_tls_connection(
    state: Arc<AppState>,
    addr: std::net::SocketAddr,
    accept_deadline: tokio::time::Instant,
    first_byte: u8,
    stream_io: IoStream,
) {
    // V1 Login read runs on the post-handshake deadline (30s): the 10s
    // accept deadline covers only the magic detection phase; a slow
    // pre-Login OIDC JWT fetch must not be cut off at 10s, nor left
    // unbounded (slowloris).
    let post_deadline =
        accept_deadline.max(tokio::time::Instant::now() + POST_HANDSHAKE_READ_TIMEOUT);
    // Go frp compat: when TLS feature is not compiled in
    // but frpc sends 0x17 prefix, fall back to V1.
    if first_byte == frp_core::transport::FRP_TLS_HEAD_BYTE {
        let (mut pre_read_bytes, inner_stream) = match stream_io.into_parts() {
            Some(parts) => parts,
            None => {
                warn!(addr = %addr, "Expected PreRead for 0x17 connection from {}", addr);
                return;
            }
        };
        // Strip 0x17 (Go frp TLS head byte).
        if !pre_read_bytes.is_empty() {
            pre_read_bytes.remove(0);
        }
        info!(addr = %addr, "TLS head byte (0x17) but TLS feature not enabled, falling back to V1");
        let stream = IoStream::PreRead(pre_read_bytes, inner_stream);
        crate::handlers::dispatch_v1_message(
            stream,
            state,
            Some(addr),
            None,
            Some(addr.to_string()),
            post_deadline,
        )
        .await;
        return;
    }
    warn!(addr = %addr, "TLS connection from {} but TLS feature not enabled", addr);
}

#[cfg(feature = "websocket")]
#[inline(never)]
pub(crate) async fn handle_websocket_connection(
    state: Arc<AppState>,
    addr: std::net::SocketAddr,
    accept_deadline: tokio::time::Instant,
    stream_io: IoStream,
) {
    // Post-handshake reads (V2 handshake, first frame, V1 Login) run on
    // their own deadline: accept_deadline.max(now + POST_HANDSHAKE_READ_TIMEOUT).
    // The 10s accept deadline covers only magic detection + TLS/WS/yamux
    // handshakes (Go connReadTimeout parity); a slow pre-Login OIDC JWT
    // fetch via proxyURL must not be cut off at 10s, nor left unbounded.
    let post_deadline =
        accept_deadline.max(tokio::time::Instant::now() + POST_HANDSHAKE_READ_TIMEOUT);
    if state.tls_only {
        warn!(addr = %addr, "TLS-only mode: rejected WebSocket from {}", addr);
        return;
    }
    // stream_io is IoStream::PreRead — its AsyncRead replays
    // the 7 consumed bytes (starting with 'G' for GET).
    match accept_websocket(stream_io).await {
        Ok(mut ws) => {
            info!(addr = %addr, "WebSocket upgrade on main port for {}", addr);

            // Try V2 magic detection. Bounded by POST_HANDSHAKE_READ_TIMEOUT
            // (30s): a client that completes the WS upgrade then goes silent
            // must not park the task/fd/permit forever (the 10s
            // connReadTimeout covers only the accept phase, not a slow
            // pre-Login OIDC token fetch).
            let mut magic = [0u8; 7];
            let is_v2 = match tokio::time::timeout_at(post_deadline, ws.read_exact(&mut magic))
                .await
            {
                Ok(Ok(_)) => {
                    let matches = is_v2_magic(&magic);
                    debug!(
                        addr = %addr,
                        magic_hex = %magic.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(""),
                        is_v2 = matches,
                        "WS post-upgrade first 7 bytes"
                    );
                    matches
                }
                Ok(Err(_)) => false,
                Err(_elapsed) => {
                    warn!(addr = %addr, "WS: timed out reading first 7 bytes from {}", addr);
                    return;
                }
            };

            if magic[0] == 0x16 {
                // TLS-over-WebSocket: Go frpc (Docker default) sends
                // TLS ClientHello as first WebSocket frame payload.
                // Replay consumed bytes and wrap in TLS, matching
                // Go frps auto-generated cert behavior.
                #[cfg(feature = "tls")]
                {
                    let tls_acceptor = match state.tls_acceptor.read_ok().clone() {
                        Some(a) => a,
                        None => {
                            warn!(addr = %addr, "TLS ClientHello in WS frame but TLS not configured");
                            return;
                        }
                    };
                    // Replay the 7 consumed payload bytes (TLS ClientHello
                    // prefix), then delegate to WsByteStream for subsequent
                    // WebSocket frames. The TLS handshake runs INSIDE the
                    // WebSocket framing — ServerHello/Certificate/etc. are
                    // wrapped in WS frames by WsByteStream.
                    let stream = frp_core::transport::IoStream::BufferedRead(
                        magic.to_vec(),
                        0,
                        Box::new(ws),
                    );
                    let tls_stream = match tokio::time::timeout_at(
                        accept_deadline,
                        tls_acceptor.accept(stream),
                    )
                    .await
                    {
                        Ok(r) => match r {
                            Ok(s) => s,
                            Err(e) => {
                                warn!(addr = %addr, error = %e, "TLS handshake failed on WS from {}: {}", addr, e);
                                return;
                            }
                        },
                        Err(_elapsed) => {
                            warn!(addr = %addr, "TLS handshake timeout from {}", addr);
                            return;
                        }
                    };
                    info!(addr = %addr, "TLS-over-WebSocket connection from {}", addr);

                    // When tcp_mux is enabled, wrap TLS stream in yamux before
                    // reading the first message (matches Go frp — Go frpc uses
                    // tcp_mux by default over all transports, including
                    // WebSocket-tunneled TLS).
                    if state.tcp_mux {
                        let mux_cfg = server_mux_config(&state);
                        match mux::server_mux_iostream(
                            IoStream::Tls(Box::new(tls_stream), addr),
                            &mux_cfg,
                            accept_deadline,
                        )
                        .await
                        {
                            Ok((control_stream, incoming)) => {
                                let mut io = IoStream::Yamux(control_stream);
                                info!(addr = ?addr, "Yamux over WS+TLS session established for {:?}", addr);

                                // V2 detection on yamux stream. Bounded by
                                // POST_HANDSHAKE_READ_TIMEOUT (30s): a peer that
                                // completes the yamux handshake then sends nothing
                                // must not park the task and conn_semaphore permit
                                // indefinitely (slowloris).
                                let mut magic = [0u8; 7];
                                let is_v2 = match tokio::time::timeout_at(
                                    post_deadline,
                                    io.read_exact(&mut magic),
                                )
                                .await
                                {
                                    Ok(Ok(_)) => is_v2_magic(&magic),
                                    Ok(Err(_)) => false,
                                    Err(_elapsed) => {
                                        warn!(addr = ?addr, "WS+TLS+yamux: timed out reading first 7 bytes from {:?}", addr);
                                        return;
                                    }
                                };
                                if is_v2 {
                                    let (msg_payload, crypto_ctx) = match tokio::time::timeout_at(post_deadline, frp_core::v2_handshake::v2_handshake_server(&mut io)).await {
                                                                    Ok(r) => match r {
                                                                        Ok((Some(p), crypto)) => (p, crypto),
                                                                        Ok((None, crypto)) => {
                                                                            match tokio::time::timeout_at(post_deadline, frp_core::v2_handshake::read_first_frame_after_handshake(&mut io)).await {
                                                                                Ok(r) => match r {
                                                                                    Ok((frp_core::protocol::V2_FRAME_TYPE_MESSAGE, _, p)) => (p, crypto),
                                                                                    Ok((ft, _, _)) => {
                                                                                        warn!(frame_type = ?ft, addr = %addr, "WS+TLS+yamux V2: unexpected frame type {} from {}", ft, addr);
                                                                                        return;
                                                                                    }
                                                                                    Err(e) => {
                                                                                        warn!(addr = %addr, error = %e, "WS+TLS+yamux V2: failed to read message from {}: {}", addr, e);
                                                                                        return;
                                                                                    }
                                                                                },
                                                                                Err(_elapsed) => {
                                                                                    warn!(addr = %addr, "WS+TLS+yamux V2: read first frame after handshake timeout from {}", addr);
                                                                                    return;
                                                                                }
                                                                            }
                                                                        }
                                                                        Err(e) => {
                                                                            warn!(addr = %addr, error = %e, "WS+TLS+yamux V2 handshake error from {}: {}", addr, e);
                                                                            return;
                                                                        }
                                                                    },
                                                                    Err(_elapsed) => {
                                                                        warn!(addr = %addr, "WS+TLS+yamux V2 handshake timeout from {}", addr);
                                                                        return;
                                                                    }
                                                                };
                                    crate::handlers::dispatch_v2_message(
                                        io,
                                        msg_payload,
                                        state.clone(),
                                        addr,
                                        Some(incoming),
                                        None,
                                        crypto_ctx,
                                    )
                                    .await;
                                } else {
                                    // V1 over WS+TLS+yamux
                                    let io = frp_core::transport::IoStream::BufferedRead(
                                        magic.to_vec(),
                                        0,
                                        Box::new(io),
                                    );
                                    crate::handlers::dispatch_v1_message(
                                        io,
                                        state.clone(),
                                        Some(addr),
                                        Some(incoming),
                                        None,
                                        post_deadline,
                                    )
                                    .await;
                                }
                            }
                            Err(e) => {
                                warn!(addr = ?addr, error = %e, "Failed to start yamux over WS+TLS for {:?}: {}", addr, e);
                            }
                        }
                    } else {
                        let mut io = IoStream::Tls(Box::new(tls_stream), addr);

                        // V2 chicken check on the decrypted TLS stream.
                        // Bounded by POST_HANDSHAKE_READ_TIMEOUT (30s): a client that
                        // stops after the WS+TLS handshakes must not park
                        // the task/fd/permit forever.
                        let mut chicken = [0u8; 7];
                        let is_tls_v2 = match tokio::time::timeout_at(
                            post_deadline,
                            io.read_exact(&mut chicken),
                        )
                        .await
                        {
                            Ok(Ok(_)) => is_v2_magic(&chicken),
                            Ok(Err(_)) => false,
                            Err(_elapsed) => {
                                warn!(addr = %addr, "WS+TLS: timed out reading first 7 bytes from {}", addr);
                                return;
                            }
                        };
                        if is_tls_v2 {
                            let (msg_payload, crypto_ctx) = match tokio::time::timeout_at(
                                post_deadline,
                                frp_core::v2_handshake::v2_handshake_server(&mut io),
                            )
                            .await
                            {
                                Ok(r) => match r {
                                    Ok((Some(p), crypto)) => (p, crypto),
                                    Ok((None, crypto)) => {
                                        match tokio::time::timeout_at(post_deadline, frp_core::v2_handshake::read_first_frame_after_handshake(&mut io)).await {
                                                                        Ok(r) => match r {
                                                                            Ok((frp_core::protocol::V2_FRAME_TYPE_MESSAGE, _, p)) => (p, crypto),
                                                                            Ok((ft, _, _)) => {
                                                                                warn!(frame_type = ?ft, addr = %addr, "WS+TLS+V2: unexpected frame type {} from {}", ft, addr);
                                                                                return;
                                                                            }
                                                                            Err(e) => {
                                                                                warn!(addr = %addr, error = %e, "WS+TLS+V2: failed to read message from {}: {}", addr, e);
                                                                                return;
                                                                            }
                                                                        },
                                                                        Err(_elapsed) => {
                                                                            warn!(addr = %addr, "WS+TLS+V2: read first frame after handshake timeout from {}", addr);
                                                                            return;
                                                                        }
                                                                    }
                                    }
                                    Err(e) => {
                                        warn!(addr = %addr, error = %e, "WS+TLS+V2 handshake error from {}: {}", addr, e);
                                        return;
                                    }
                                },
                                Err(_elapsed) => {
                                    warn!(addr = %addr, "WS+TLS+V2 handshake timeout from {}", addr);
                                    return;
                                }
                            };
                            crate::handlers::dispatch_v2_message(
                                io,
                                msg_payload,
                                state.clone(),
                                addr,
                                None,
                                None,
                                crypto_ctx,
                            )
                            .await;
                        } else {
                            // V1 over TLS-over-WS
                            let io = frp_core::transport::IoStream::BufferedRead(
                                chicken.to_vec(),
                                0,
                                Box::new(io),
                            );
                            crate::handlers::dispatch_v1_message(
                                io,
                                state.clone(),
                                Some(addr),
                                None,
                                None,
                                post_deadline,
                            )
                            .await;
                        }
                    }
                }
                #[cfg(not(feature = "tls"))]
                {
                    warn!(addr = %addr, "TLS ClientHello in WebSocket frame but TLS feature not enabled, dropping connection from {}", addr);
                }
            } else if state.tcp_mux {
                // Plain WebSocket + tcp_mux: Go frp v0.70.1 wraps the
                // upgraded stream in yamux before any FRP bytes, so
                // wrap here and run V2/V1 detection on the yamux stream.
                let stream = IoStream::BufferedRead(magic.to_vec(), 0, Box::new(ws));
                let mux_cfg = server_mux_config(&state);
                match mux::server_mux_iostream(stream, &mux_cfg, accept_deadline).await {
                    Ok((control_stream, incoming)) => {
                        let mut io = IoStream::Yamux(control_stream);
                        info!(addr = ?addr, "Yamux over WebSocket session established for {:?}", addr);

                        // V2 detection on yamux stream. Bounded by
                        // POST_HANDSHAKE_READ_TIMEOUT (30s): a peer that
                        // completes the yamux handshake then sends nothing
                        // must not park the task and conn_semaphore permit
                        // indefinitely (slowloris).
                        let mut mux_magic = [0u8; 7];
                        let is_v2 = match tokio::time::timeout_at(
                            post_deadline,
                            io.read_exact(&mut mux_magic),
                        )
                        .await
                        {
                            Ok(Ok(_)) => is_v2_magic(&mux_magic),
                            Ok(Err(_)) => false,
                            Err(_elapsed) => {
                                warn!(addr = ?addr, "WS+yamux: timed out reading first 7 bytes from {:?}", addr);
                                return;
                            }
                        };
                        if is_v2 {
                            let (msg_payload, crypto_ctx) = match tokio::time::timeout_at(
                                post_deadline,
                                frp_core::v2_handshake::v2_handshake_server(&mut io),
                            )
                            .await
                            {
                                Ok(r) => match r {
                                    Ok((Some(p), crypto)) => (p, crypto),
                                    Ok((None, crypto)) => {
                                        match tokio::time::timeout_at(post_deadline, frp_core::v2_handshake::read_first_frame_after_handshake(&mut io)).await {
                                                                        Ok(r) => match r {
                                                                            Ok((frp_core::protocol::V2_FRAME_TYPE_MESSAGE, _, p)) => (p, crypto),
                                                                            Ok((ft, _, _)) => {
                                                                                warn!(frame_type = ?ft, addr = %addr, "WS+yamux V2: unexpected frame type {} from {}", ft, addr);
                                                                                return;
                                                                            }
                                                                            Err(e) => {
                                                                                warn!(addr = %addr, error = %e, "WS+yamux V2: failed to read message from {}: {}", addr, e);
                                                                                return;
                                                                            }
                                                                        },
                                                                        Err(_elapsed) => {
                                                                            warn!(addr = %addr, "WS+yamux V2: read first frame after handshake timeout from {}", addr);
                                                                            return;
                                                                        }
                                                                    }
                                    }
                                    Err(e) => {
                                        warn!(addr = %addr, error = %e, "WS+yamux V2 handshake error from {}: {}", addr, e);
                                        return;
                                    }
                                },
                                Err(_elapsed) => {
                                    warn!(addr = %addr, "WS+yamux V2 handshake timeout from {}", addr);
                                    return;
                                }
                            };
                            crate::handlers::dispatch_v2_message(
                                io,
                                msg_payload,
                                state.clone(),
                                addr,
                                Some(incoming),
                                None,
                                crypto_ctx,
                            )
                            .await;
                        } else {
                            // V1 over plain WS+yamux
                            let io = IoStream::BufferedRead(mux_magic.to_vec(), 0, Box::new(io));
                            crate::handlers::dispatch_v1_message(
                                io,
                                state.clone(),
                                Some(addr),
                                Some(incoming),
                                None,
                                post_deadline,
                            )
                            .await;
                        }
                    }
                    Err(e) => {
                        warn!(addr = ?addr, error = %e, "Failed to start yamux over WebSocket for {:?}: {}", addr, e);
                    }
                }
            } else if is_v2 {
                // V2 path: ClientHello/ServerHello handshake
                let (msg_payload, crypto_ctx) = match tokio::time::timeout_at(
                    post_deadline,
                    frp_core::v2_handshake::v2_handshake_server(&mut ws),
                )
                .await
                {
                    Ok(r) => match r {
                        Ok((Some(p), crypto)) => (p, crypto),
                        Ok((None, crypto)) => {
                            match tokio::time::timeout_at(
                                post_deadline,
                                frp_core::v2_handshake::read_first_frame_after_handshake(&mut ws),
                            )
                            .await
                            {
                                Ok(r) => match r {
                                    Ok((frp_core::protocol::V2_FRAME_TYPE_MESSAGE, _, p)) => {
                                        (p, crypto)
                                    }
                                    Ok((ft, _, _)) => {
                                        warn!(frame_type = ?ft, addr = %addr, "WS V2 (main): unexpected frame type {} after handshake from {}", ft, addr);
                                        return;
                                    }
                                    Err(e) => {
                                        warn!(addr = %addr, error = %e, "WS V2 (main): failed to read message after handshake from {}: {}", addr, e);
                                        return;
                                    }
                                },
                                Err(_elapsed) => {
                                    warn!(addr = %addr, "WS V2 (main): read first frame after handshake timeout from {}", addr);
                                    return;
                                }
                            }
                        }
                        Err(e) => {
                            warn!(addr = %addr, error = %e, "WS V2 (main) handshake error from {}: {}", addr, e);
                            return;
                        }
                    },
                    Err(_elapsed) => {
                        warn!(addr = %addr, "WS V2 (main) handshake timeout from {}", addr);
                        return;
                    }
                };
                crate::handlers::dispatch_v2_message(
                    ws,
                    msg_payload,
                    state.clone(),
                    addr,
                    None,
                    None,
                    crypto_ctx,
                )
                .await;
            } else {
                // V1 fallback: replay consumed 7 bytes
                let ws =
                    frp_core::transport::IoStream::BufferedRead(magic.to_vec(), 0, Box::new(ws));
                crate::handlers::dispatch_v1_message(
                    ws,
                    state.clone(),
                    Some(addr),
                    None,
                    None,
                    post_deadline,
                )
                .await;
            }
        }
        Err(e) => {
            warn!(addr = %addr, error = %e, "WebSocket upgrade failed for {}: {}", addr, e);
        }
    }
}

#[inline(never)]
pub(crate) async fn handle_v2_connection(
    state: Arc<AppState>,
    addr: std::net::SocketAddr,
    accept_deadline: tokio::time::Instant,
    stream_io: IoStream,
) {
    // Post-handshake reads (V2 handshake, first frame) run on their own
    // deadline: accept_deadline.max(now + POST_HANDSHAKE_READ_TIMEOUT).
    // The 10s accept deadline covers only magic detection + yamux
    // handshake; reads after that must not be cut off at 10s (slow OIDC
    // JWT fetch) nor left unbounded (slowloris).
    let post_deadline =
        accept_deadline.max(tokio::time::Instant::now() + POST_HANDSHAKE_READ_TIMEOUT);
    // Already consumed V2 magic. Extract TcpStream.
    let inner_stream = match stream_io.into_tcp() {
        Some(s) => s,
        None => {
            warn!(addr = %addr, "Expected TcpStream for V2 connection from {}, got unexpected stream type", addr);
            return;
        }
    };

    if state.tls_only {
        warn!(addr = %addr, "TLS-only mode: rejected V2 from {}", addr);
        return;
    }

    if state.tcp_mux {
        // Wrap in yamux BEFORE handshake (matches Go frp flow).
        let mux_cfg = server_mux_config(&state);
        match mux::server_mux_iostream(IoStream::Tcp(inner_stream), &mux_cfg, accept_deadline).await
        {
            Ok((control_stream, incoming)) => {
                let mut io = IoStream::Yamux(control_stream);
                info!(addr = ?addr, "Yamux over V2 session established for {:?}", addr);

                // Per-stream V2 magic is a post-handshake read: bound it
                // by the post-handshake deadline like the handshake and
                // first-frame reads that follow (slowloris).
                let v2_magic_or_replay = tokio::time::timeout_at(
                    post_deadline,
                    frp_core::protocol::read_v2_magic_or_replay(&mut io),
                )
                .await;
                match v2_magic_or_replay {
                    Ok(Ok(None)) => {} // magic consumed
                    Ok(Ok(Some(bytes))) => {
                        // Older V2 client without per-stream magic —
                        // replay bytes as start of next frame.
                        io = IoStream::BufferedRead(bytes, 0, Box::new(io));
                    }
                    Ok(Err(e)) => {
                        warn!(error = %e, "Failed to read V2 magic from yamux stream: {}", e);
                        return;
                    }
                    Err(_elapsed) => {
                        warn!(addr = %addr, "V2 yamux: timed out reading per-stream magic from {}", addr);
                        return;
                    }
                }

                // V2 handshake: may receive ClientHello or first message
                let (msg_payload, crypto_ctx) = match tokio::time::timeout_at(
                    post_deadline,
                    frp_core::v2_handshake::v2_handshake_server(&mut io),
                )
                .await
                {
                    Ok(r) => match r {
                        Ok((Some(p), crypto)) => (p, crypto),
                        Ok((None, crypto)) => {
                            // Read Login in plaintext. AEAD wrapping happens in
                            // handle_control after LoginResp (matching Go frp flow).
                            match tokio::time::timeout_at(
                                post_deadline,
                                frp_core::v2_handshake::read_first_frame_after_handshake(&mut io),
                            )
                            .await
                            {
                                Ok(r) => match r {
                                    Ok((frp_core::protocol::V2_FRAME_TYPE_MESSAGE, _, p)) => {
                                        (p, crypto)
                                    }
                                    Ok((ft, _, _)) => {
                                        warn!(frame_type = ?ft, addr = %addr, "Unexpected frame type {} after V2 handshake from {}", ft, addr);
                                        return;
                                    }
                                    Err(e) => {
                                        warn!(addr = %addr, error = %e, "Failed to read V2 message after handshake from {}: {}", addr, e);
                                        return;
                                    }
                                },
                                Err(_elapsed) => {
                                    warn!(addr = %addr, "V2 yamux: read first frame after handshake timeout from {}", addr);
                                    return;
                                }
                            }
                        }
                        Err(e) => {
                            warn!(addr = %addr, error = %e, "V2 handshake error from {}: {}", addr, e);
                            return;
                        }
                    },
                    Err(_elapsed) => {
                        warn!(addr = %addr, "V2 yamux handshake timeout from {}", addr);
                        return;
                    }
                };

                crate::handlers::dispatch_v2_message(
                    io,
                    msg_payload,
                    state,
                    addr,
                    Some(incoming),
                    None,
                    crypto_ctx,
                )
                .await;
            }
            Err(e) => {
                warn!(addr = ?addr, error = %e, "Failed to start yamux over V2 for {:?}: {}", addr, e);
            }
        }
    } else {
        // No tcp_mux: V2 directly on raw TCP
        let mut io = IoStream::Tcp(inner_stream);

        // V2 handshake: may receive ClientHello or first message
        let (msg_payload, crypto_ctx) = match tokio::time::timeout_at(
            post_deadline,
            frp_core::v2_handshake::v2_handshake_server(&mut io),
        )
        .await
        {
            Ok(r) => match r {
                Ok((Some(p), crypto)) => (p, crypto),
                Ok((None, crypto)) => {
                    // Read Login in plaintext. AEAD wrapping happens in
                    // handle_control after LoginResp (matching Go frp flow).
                    match tokio::time::timeout_at(
                        post_deadline,
                        frp_core::v2_handshake::read_first_frame_after_handshake(&mut io),
                    )
                    .await
                    {
                        Ok(r) => match r {
                            Ok((frp_core::protocol::V2_FRAME_TYPE_MESSAGE, _, p)) => (p, crypto),
                            Ok((ft, _, _)) => {
                                warn!(frame_type = ?ft, addr = %addr, "Unexpected frame type {} after V2 handshake from {}", ft, addr);
                                return;
                            }
                            Err(e) => {
                                warn!(addr = %addr, error = %e, "Failed to read V2 message after handshake from {}: {}", addr, e);
                                return;
                            }
                        },
                        Err(_elapsed) => {
                            warn!(addr = %addr, "V2: read first frame after handshake timeout from {}", addr);
                            return;
                        }
                    }
                }
                Err(e) => {
                    warn!(addr = %addr, error = %e, "V2 handshake error from {}: {}", addr, e);
                    return;
                }
            },
            Err(_elapsed) => {
                warn!(addr = %addr, "V2 handshake timeout from {}", addr);
                return;
            }
        };

        crate::handlers::dispatch_v2_message(
            io,
            msg_payload,
            state,
            addr,
            None,
            Some(addr.to_string()),
            crypto_ctx,
        )
        .await;
    }
}

#[inline(never)]
pub(crate) async fn handle_v1_connection(
    state: Arc<AppState>,
    addr: std::net::SocketAddr,
    accept_deadline: tokio::time::Instant,
    stream_io: IoStream,
) {
    // Post-handshake reads (V1 Login) run on their own deadline:
    // accept_deadline.max(now + POST_HANDSHAKE_READ_TIMEOUT). The 10s
    // accept deadline covers only magic detection + yamux handshake; the
    // Login read after that must not be cut off at 10s (slow OIDC JWT
    // fetch) nor left unbounded (slowloris).
    let post_deadline =
        accept_deadline.max(tokio::time::Instant::now() + POST_HANDSHAKE_READ_TIMEOUT);
    if state.tls_only {
        warn!(addr = %addr, "TLS-only mode: rejected plain TCP from {}", addr);
        return;
    }
    if state.tcp_mux {
        if stream_io.debug_name() != "IoStream::PreRead" {
            warn!(addr = %addr,
                "Expected PreRead stream after detect_and_strip_magic from {}, got unexpected stream type",
                addr
            );
            return;
        }

        let mux_cfg = server_mux_config(&state);
        match mux::server_mux_iostream(stream_io, &mux_cfg, accept_deadline).await {
            Ok((control_stream, incoming)) => {
                let mut io = IoStream::Yamux(control_stream);
                info!(addr = ?addr, "Yamux session established for {:?}", addr);

                // Try V2 detection: read 7 magic bytes from yamux stream.
                // Go frp sends V2 magic on yamux stream (not raw TCP) when tcpMux.
                // Bounded by POST_HANDSHAKE_READ_TIMEOUT (30s): a peer that completes the
                // yamux handshake then sends nothing must not park the task
                // and conn_semaphore permit until yamux keepalive dead-time
                // (slowloris).
                let mut magic = [0u8; 7];
                let is_v2 = match tokio::time::timeout_at(post_deadline, io.read_exact(&mut magic))
                    .await
                {
                    Ok(Ok(_)) => is_v2_magic(&magic),
                    Ok(Err(_)) => false,
                    Err(_elapsed) => {
                        warn!(addr = ?addr, "TCP+yamux: timed out reading first 7 bytes from {:?}", addr);
                        return;
                    }
                };
                if is_v2 {
                    // V2 detected on yamux stream! Do V2 handshake + dispatch
                    let (msg_payload, crypto_ctx) = match tokio::time::timeout_at(
                        post_deadline,
                        frp_core::v2_handshake::v2_handshake_server(&mut io),
                    )
                    .await
                    {
                        Ok(r) => match r {
                            Ok((Some(p), crypto)) => (p, crypto),
                            Ok((None, crypto)) => {
                                // Read Login in plaintext. AEAD wrapping happens in
                                // handle_control after LoginResp (matching Go frp flow).
                                match tokio::time::timeout_at(
                                    post_deadline,
                                    frp_core::v2_handshake::read_first_frame_after_handshake(
                                        &mut io,
                                    ),
                                )
                                .await
                                {
                                    Ok(r) => match r {
                                        Ok((frp_core::protocol::V2_FRAME_TYPE_MESSAGE, _, p)) => {
                                            (p, crypto)
                                        }
                                        Ok((ft, _, _)) => {
                                            warn!(frame_type = ?ft, addr = %addr, "Unexpected frame type {} after V2 handshake from {}", ft, addr);
                                            return;
                                        }
                                        Err(e) => {
                                            warn!(addr = %addr, error = %e, "Failed to read V2 message after handshake from {}: {}", addr, e);
                                            return;
                                        }
                                    },
                                    Err(_elapsed) => {
                                        warn!(addr = %addr, "V2: read first frame after handshake timeout from {}", addr);
                                        return;
                                    }
                                }
                            }
                            Err(e) => {
                                warn!(addr = %addr, error = %e, "V2 handshake error from {}: {}", addr, e);
                                return;
                            }
                        },
                        Err(_elapsed) => {
                            warn!(addr = %addr, "V2 handshake timeout from {}", addr);
                            return;
                        }
                    };
                    crate::handlers::dispatch_v2_message(
                        io,
                        msg_payload,
                        state,
                        addr,
                        Some(incoming),
                        None,
                        crypto_ctx,
                    )
                    .await;
                } else {
                    // Not V2. Replay consumed bytes and process as V1.
                    let io = IoStream::BufferedRead(magic.to_vec(), 0, Box::new(io));
                    crate::handlers::dispatch_v1_message(
                        io,
                        state,
                        Some(addr),
                        Some(incoming),
                        None,
                        post_deadline,
                    )
                    .await;
                }
            }
            Err(e) => {
                warn!(addr = ?addr, error = %e, "Failed to start yamux server for {:?}: {}", addr, e);
            }
        }
    } else {
        // stream_io is IoStream::PreRead — its AsyncRead replays
        // the consumed bytes (including type byte) before reading
        // the rest from the TcpStream.
        crate::handlers::dispatch_v1_message(
            stream_io,
            state,
            Some(addr),
            None,
            Some(addr.to_string()),
            post_deadline,
        )
        .await;
    }
}

// ---------------------------------------------------------------
// Protocol detection helpers
// ---------------------------------------------------------------

/// Check if a 7-byte buffer matches the V2 protocol magic bytes.
/// This check is repeated across all transport paths (TCP, KCP, QUIC, WS,
/// with/without TLS, with/without yamux).
/// See V2_MAGIC_BYTES in frp_core::protocol.
#[inline]
pub(crate) fn is_v2_magic(buf: &[u8]) -> bool {
    buf.len() >= 7 && buf[..7] == frp_core::protocol::V2_MAGIC_BYTES
}

/// Check if a byte could be a V1 protocol type byte.
/// All V1 type bytes are ASCII alphanumeric (e.g., 'o'=Login, '1'=LoginResp,
/// 'w'=NewWorkConn, 'h'=Ping). Used to distinguish raw V1 data from yamux
/// headers (which start with 0x00).
#[inline]
#[allow(dead_code)] // only used in TLS/WS/KCP accept paths, not in every feature set
pub(crate) fn is_v1_type_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

/// Generous fixed bound for post-handshake FRP first-byte reads (after
/// TLS/WS/yamux setup, before Login). Never tighter than the yamux
/// driver's own idle-kill floor (MIN_IDLE_DEAD_TIME = 30s, mux.rs): a
/// legit client (Go frpc with OIDC) fetches its JWT via auth.oidc.proxyURL
/// after the handshake and before Login, which can take >10s — the 10s
/// accept deadline is reserved for pre-handshake reads (ClientHello, WS
/// upgrade), which legit clients satisfy immediately.
pub(crate) const POST_HANDSHAKE_READ_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(30);

#[cfg(feature = "quic")]
pub(crate) const QUIC_FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(feature = "quic")]
pub(crate) const QUIC_PREAUTH_STREAM_LIMIT: usize = 32;

#[cfg(feature = "quic")]
fn new_quic_preauth_stream_limiter() -> Arc<tokio::sync::Semaphore> {
    Arc::new(tokio::sync::Semaphore::new(QUIC_PREAUTH_STREAM_LIMIT))
}

#[cfg(feature = "quic")]
fn new_quic_authenticated_stream_limiter(configured: usize) -> Arc<tokio::sync::Semaphore> {
    Arc::new(tokio::sync::Semaphore::new(configured.max(1)))
}

#[cfg(feature = "quic")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QuicPreauthError {
    TimedOut,
    Cancelled,
}

#[cfg(feature = "quic")]
pub(crate) async fn await_quic_preauth<F, T>(
    future: F,
    deadline: tokio::time::Instant,
    cancel: &CancellationToken,
) -> Result<T, QuicPreauthError>
where
    F: Future<Output = T>,
{
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(QuicPreauthError::Cancelled),
        result = tokio::time::timeout_at(deadline, future) => {
            result.map_err(|_| QuicPreauthError::TimedOut)
        }
    }
}

/// Run V2 handshake then read the first message frame. Returns `None` on error
/// (already logged). `addr` is `None` for listeners that don't capture peer addr.
///
/// Round 6 (LOW B4): the gate was websocket-only, but the QUIC accept path
/// (frp-server/src/handlers/transport.rs:1644) and all 8 KCP accept paths (service.rs) call this —
/// `cargo check -p frp-server --no-default-features --features quic` failed
/// to compile (E0425). Gate covers every calling transport.
#[cfg(any(feature = "websocket", feature = "kcp", feature = "quic"))]
pub(crate) async fn v2_handshake_and_read(
    io: &mut IoStream,
    addr: Option<std::net::SocketAddr>,
    deadline: tokio::time::Instant,
    log_prefix: &str,
) -> Option<(Vec<u8>, Option<frp_core::v2_handshake::CryptoContext>)> {
    let (msg_payload, crypto_ctx) = match tokio::time::timeout_at(
        deadline,
        frp_core::v2_handshake::v2_handshake_server(io),
    )
    .await
    {
        Ok(r) => match r {
            Ok((Some(p), crypto)) => (p, crypto),
            Ok((None, crypto)) => {
                match tokio::time::timeout_at(
                    deadline,
                    frp_core::v2_handshake::read_first_frame_after_handshake(io),
                )
                .await
                {
                    Ok(r) => match r {
                        Ok((frp_core::protocol::V2_FRAME_TYPE_MESSAGE, _, p)) => (p, crypto),
                        Ok((ft, _, _)) => {
                            tracing::warn!(frame_type = ?ft, peer = ?addr, "{}: unexpected frame type {} after handshake", log_prefix, ft);
                            return None;
                        }
                        Err(e) => {
                            tracing::warn!(peer = ?addr, error = %e, "{}: failed to read message after handshake: {}", log_prefix, e);
                            return None;
                        }
                    },
                    Err(_elapsed) => {
                        tracing::warn!(peer = ?addr, "{}: read first frame after handshake timeout", log_prefix);
                        return None;
                    }
                }
            }
            Err(e) => {
                tracing::warn!(peer = ?addr, error = %e, "{} handshake error: {}", log_prefix, e);
                return None;
            }
        },
        Err(_elapsed) => {
            tracing::warn!(peer = ?addr, "{} handshake timeout", log_prefix);
            return None;
        }
    };
    Some((msg_payload, crypto_ctx))
}

// ---------------------------------------------------------------
// QUIC transport handlers (extracted from Service::run so each
// transport path is a file-level function)
// ---------------------------------------------------------------
/// Handle a QUIC stream (control or work connection).
/// Accepts the first bidirectional stream from `conn`, then runs
/// V1/V2 protocol detection and dispatch. Spawns a drain task to
/// accept additional streams as work connections.
#[cfg(feature = "quic")]
pub(crate) async fn handle_quic_stream(
    first_stream: frp_core::quic::QuicStream,
    conn: frp_core::quic::QuicConnection,
    state: Arc<AppState>,
    first_frame_deadline: tokio::time::Instant,
    authenticated_stream_limit: usize,
) {
    let first_stream_stopped = first_stream.stopped();
    let mut ctl = frp_core::transport::IoStream::Quic(first_stream);
    // Per-stream independence: each QUIC stream gets its own V2 detection,
    // matching Go frp's WriteMagicIfV2() per stream.
    let mut magic = [0u8; 7];
    let Some(is_v2) = read_quic_magic(
        &mut ctl,
        &mut magic,
        &conn,
        first_frame_deadline,
        &state.shutdown_token,
    )
    .await
    else {
        return;
    };

    // Post-handshake reads (V2 handshake, first frame, V1 Login) get the
    // 30s POST_HANDSHAKE_READ_TIMEOUT like every other accept path — the
    // 10s QUIC_FIRST_FRAME_TIMEOUT covers magic detection only, so a slow
    // pre-Login OIDC JWT fetch is not cut off (Go frpc fetches via
    // proxyURL after the yamux/stream handshake, pre-Login).
    let post_deadline =
        first_frame_deadline.max(tokio::time::Instant::now() + POST_HANDSHAKE_READ_TIMEOUT);

    if is_v2 {
        // --- V2 path ---
        let (msg_payload, crypto_ctx) =
            match crate::handlers::v2_handshake_and_read(&mut ctl, None, post_deadline, "QUIC V2")
                .await
            {
                Some((p, crypto)) => (p, crypto),
                None => {
                    conn.close(if state.shutdown_token.is_cancelled() {
                        b"server shutdown"
                    } else {
                        b"control stream error"
                    });
                    return;
                }
            };
        let addr: std::net::SocketAddr = conn.remote_address();
        let (auth_tx, mut auth_rx) = tokio::sync::oneshot::channel();
        let session_close = CancellationToken::new();
        let control = crate::handlers::dispatch_v2_message_with_auth_signal(
            ctl,
            msg_payload,
            Arc::clone(&state),
            addr,
            None,
            None,
            crypto_ctx,
            auth_tx,
            session_close.clone(),
        );
        drive_quic_control_session(
            control,
            &mut auth_rx,
            session_close,
            first_stream_stopped,
            conn,
            state,
            "V2",
            authenticated_stream_limit,
        )
        .await;
    } else {
        // --- V1 fallback ---
        let mut ctl = frp_core::transport::IoStream::BufferedRead(magic.to_vec(), 0, Box::new(ctl));

        match await_quic_preauth(
            frp_core::protocol::read_msg_v1(&mut ctl),
            post_deadline,
            &state.shutdown_token,
        )
        .await
        {
            Err(QuicPreauthError::TimedOut) => {
                tracing::warn!("QUIC V1 control stream timed out before Login");
                conn.close(b"control stream timeout");
            }
            Err(QuicPreauthError::Cancelled) => {
                conn.close(b"server shutdown");
            }
            Ok(result) => match result {
                Ok(frp_core::msg::FrpMessage::Login(login)) => {
                    let (auth_tx, mut auth_rx) = tokio::sync::oneshot::channel();
                    let session_close = CancellationToken::new();
                    let control = control::handle_control_with_auth_signal(
                        ctl,
                        *login,
                        Arc::clone(&state),
                        Some(conn.remote_address()),
                        None,
                        false,
                        None,
                        false,
                        auth_tx,
                        session_close.clone(),
                    );
                    drive_quic_control_session(
                        control,
                        &mut auth_rx,
                        session_close,
                        first_stream_stopped,
                        conn,
                        state,
                        "V1",
                        authenticated_stream_limit,
                    )
                    .await;
                }
                Ok(frp_core::msg::FrpMessage::NewWorkConn(nwc)) => {
                    crate::handlers::handle_work_conn_inner(ctl, nwc, state, false, None).await;
                }
                Ok(other) => {
                    tracing::warn!(other = ?other.v1_type_byte(), "Unexpected QUIC message: {:?}", other.v1_type_byte());
                }
                Err(e) => {
                    tracing::warn!(error = %e, "QUIC read error: {}", e);
                    conn.close(b"control stream error");
                }
            },
        }
    }
}

#[cfg(feature = "quic")]
async fn read_quic_magic(
    ctl: &mut frp_core::transport::IoStream,
    magic: &mut [u8; 7],
    conn: &frp_core::quic::QuicConnection,
    deadline: tokio::time::Instant,
    cancel: &CancellationToken,
) -> Option<bool> {
    match await_quic_preauth(ctl.read_exact(magic), deadline, cancel).await {
        Ok(Ok(_)) => Some(is_v2_magic(magic)),
        Ok(Err(_)) => Some(false),
        Err(QuicPreauthError::TimedOut) => {
            tracing::warn!("QUIC control stream timed out before protocol magic");
            conn.close(b"control stream timeout");
            None
        }
        Err(QuicPreauthError::Cancelled) => {
            conn.close(b"server shutdown");
            None
        }
    }
}

/// Upper bound waiting for a rejected QUIC peer to ACK `LoginResp` + `FIN`
/// before closing the connection (Go frp `#5769`). Keeps silent hostile peers
/// from pinning server tasks indefinitely while letting normal peers receive
/// the full error frame.
#[cfg(feature = "quic")]
pub(crate) const QUIC_LOGIN_REJECT_ACK_TIMEOUT: Duration = Duration::from_millis(500);

#[cfg(feature = "quic")]
#[allow(clippy::too_many_arguments)]
async fn drive_quic_control_session<F, S>(
    control: F,
    auth_rx: &mut tokio::sync::oneshot::Receiver<()>,
    session_close: CancellationToken,
    first_stream_stopped: S,
    conn: frp_core::quic::QuicConnection,
    state: Arc<AppState>,
    tag: &'static str,
    authenticated_stream_limit: usize,
) where
    F: Future<Output = ()>,
    S: Future,
{
    tokio::pin!(control);
    let (authenticated, control_done) = tokio::select! {
        biased;
        _ = &mut control => (auth_rx.try_recv().is_ok(), true),
        auth = &mut *auth_rx => (auth.is_ok(), false),
    };
    if !authenticated {
        if !control_done {
            control.await;
        }
        // Wait briefly for the peer to ACK the finished LoginResp stream
        // before CONNECTION_CLOSE discards un-ACKed packets (Go frp #5769).
        let _ = tokio::time::timeout(QUIC_LOGIN_REJECT_ACK_TIMEOUT, first_stream_stopped).await;
        conn.close(if state.shutdown_token.is_cancelled() {
            b"server shutdown"
        } else {
            b"login failed"
        });
        return;
    }
    if control_done {
        conn.close(if session_close.is_cancelled() {
            b"control replaced"
        } else if state.shutdown_token.is_cancelled() {
            b"server shutdown"
        } else {
            b"control closed"
        });
        return;
    }
    conn.set_max_concurrent_bi_streams(authenticated_stream_limit.min(u32::MAX as usize) as u32);
    // Raise the pre-auth connection receive window (2 MiB,
    // PREAUTH_CONNECTION_RECEIVE_WINDOW) to quinn's open default
    // (VarInt::MAX) — the per-stream 6 MiB windows now apply in
    // full. Unauthenticated conns never reach this arm.
    conn.set_receive_window(u64::MAX);
    let cancel = spawn_quic_drain(
        conn.clone(),
        Arc::clone(&state),
        tag,
        authenticated_stream_limit,
    );
    tokio::select! {
        biased;
        _ = session_close.cancelled() => {
            cancel.cancel();
            conn.close(b"control replaced");
            control.await;
        }
        _ = &mut control => {
            cancel.cancel();
            conn.close(if session_close.is_cancelled() {
                b"control replaced"
            } else if state.shutdown_token.is_cancelled() {
                b"server shutdown"
            } else {
                b"control closed"
            });
        }
    }
}

/// Spawn a drain task that accepts additional QUIC streams as work connections.
/// Returns a `CancellationToken` — call `.cancel()` to stop the drain loop.
#[cfg(feature = "quic")]
fn spawn_quic_drain(
    conn: frp_core::quic::QuicConnection,
    state: Arc<AppState>,
    tag: &'static str,
    authenticated_stream_limit: usize,
) -> CancellationToken {
    let cancel = CancellationToken::new();
    let drain_cancel = cancel.clone();
    let drain_conn = conn;
    tokio::spawn(async move {
        tracing::debug!(tag, "QUIC drain ({tag}) started");
        let preauth_limiter = new_quic_preauth_stream_limiter();
        let authenticated_limiter =
            new_quic_authenticated_stream_limiter(authenticated_stream_limit);
        let mut stream_tasks = tokio::task::JoinSet::new();
        let accept_next = drain_conn.accept_bi();
        tokio::pin!(accept_next);
        loop {
            tokio::select! {
                biased;
                _ = drain_cancel.cancelled() => {
                    tracing::debug!(tag, "QUIC drain ({tag}) cancelled");
                    break;
                }
                Some(result) = stream_tasks.join_next(), if !stream_tasks.is_empty() => {
                    if let Err(e) = result {
                        tracing::debug!(error = %e, tag, "QUIC stream task ended with error");
                    }
                }
                result = &mut accept_next => {
                    let result = if drain_cancel.is_cancelled() {
                        break;
                    } else {
                        result
                    };
                    match result {
                        Ok(work_stream) => {
                            tracing::debug!(tag, "QUIC drain ({tag}): accepted new stream");
                            let s = Arc::clone(&state);
                            let authenticated_limiter = authenticated_limiter.clone();
                            let preauth_limiter = preauth_limiter.clone();
                            stream_tasks.spawn(async move {
                                // Bound concurrent unauthenticated first-frame waits:
                                // acquire only after the stream was accepted so the
                                // limiter caps actual reads, not the accept backlog.
                                let preauth_permit = match preauth_limiter.acquire_owned().await {
                                    Ok(permit) => permit,
                                    Err(_) => return,
                                };
                                let mut wc = frp_core::transport::IoStream::Quic(work_stream);
                                let request = tokio::time::timeout(QUIC_FIRST_FRAME_TIMEOUT, async {
                                    let mut wmagic = [0u8; 7];
                                    let w_is_v2 = match wc.read_exact(&mut wmagic).await {
                                        Ok(_) => is_v2_magic(&wmagic),
                                        Err(e) => return Err(e.into()),
                                    };
                                    if w_is_v2 {
                                        match wc.read_v2_frame().await {
                                            Ok(frp_core::msg::FrpMessage::NewWorkConn(nwc)) => Ok((wc, nwc, true)),
                                            Ok(other) => Err(frp_core::Error::Protocol(format!("unexpected QUIC V2 message {:?}", other.v2_type_id()).into())),
                                            Err(e) => Err(e),
                                        }
                                    } else {
                                        wc = frp_core::transport::IoStream::BufferedRead(wmagic.to_vec(), 0, Box::new(wc));
                                        match frp_core::protocol::read_msg_v1(&mut wc).await {
                                            Ok(frp_core::msg::FrpMessage::NewWorkConn(nwc)) => Ok((wc, nwc, false)),
                                            Ok(other) => Err(frp_core::Error::Protocol(format!("unexpected QUIC V1 message {:?}", other.v1_type_byte()).into())),
                                            Err(e) => Err(e),
                                        }
                                    }
                                }).await;
                                match request {
                                    Ok(Ok((wc, nwc, wv2))) => {
                                        drop(preauth_permit);
                                        let Ok(_authenticated_permit) =
                                            authenticated_limiter.acquire_owned().await
                                        else {
                                            return;
                                        };
                                        crate::handlers::handle_work_conn_inner(wc, nwc, s, wv2, None).await
                                    },
                                    Ok(Err(e)) => tracing::warn!(error = %e, "QUIC drain: invalid first frame"),
                                    Err(_) => tracing::warn!(timeout_secs = QUIC_FIRST_FRAME_TIMEOUT.as_secs(), "QUIC work stream first-frame timeout"),
                                }
                            });
                            accept_next.set(drain_conn.accept_bi());
                        }
                        Err(e) => {
                            tracing::debug!(error = %e, tag, "QUIC drain ({tag}) done: {e}");
                            break;
                        }
                    }
                }
            }
        }
        stream_tasks.abort_all();
        while stream_tasks.join_next().await.is_some() {}
    });
    cancel
}

#[cfg(all(test, feature = "quic"))]
mod quic_admission_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    async fn simulated_silent_first_frame(
        limiter: Arc<tokio::sync::Semaphore>,
        active: Arc<AtomicUsize>,
        max_active: Arc<AtomicUsize>,
    ) {
        let _permit = limiter.acquire_owned().await.unwrap();
        let now = active.fetch_add(1, Ordering::SeqCst) + 1;
        max_active.fetch_max(now, Ordering::SeqCst);
        let _ = tokio::time::timeout(Duration::from_millis(10), std::future::pending::<()>()).await;
        active.fetch_sub(1, Ordering::SeqCst);
    }

    #[tokio::test]
    async fn unauthenticated_silent_streams_are_bounded_and_timeout_releases_permits() {
        let limit = 4;
        let limiter = Arc::new(tokio::sync::Semaphore::new(limit));
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let mut tasks = tokio::task::JoinSet::new();

        for _ in 0..64 {
            tasks.spawn(simulated_silent_first_frame(
                limiter.clone(),
                active.clone(),
                max_active.clone(),
            ));
        }
        while tasks.join_next().await.is_some() {}

        assert_eq!(max_active.load(Ordering::SeqCst), limit);
        assert_eq!(active.load(Ordering::SeqCst), 0);
        assert_eq!(limiter.available_permits(), limit);
    }

    #[tokio::test]
    async fn drain_preauth_limiter_bounds_concurrent_first_frame_waits() {
        // Mirrors the drain loop: the stream is already accepted, then the
        // preauth permit is acquired before the first-frame read. The
        // limiter must cap concurrent waits at QUIC_PREAUTH_STREAM_LIMIT.
        let limiter = new_quic_preauth_stream_limiter();
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let mut tasks = tokio::task::JoinSet::new();

        for _ in 0..(QUIC_PREAUTH_STREAM_LIMIT * 4) {
            let limiter = limiter.clone();
            let active = active.clone();
            let max_active = max_active.clone();
            tasks.spawn(async move {
                let _permit = limiter.acquire_owned().await.unwrap();
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                max_active.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(5)).await;
                active.fetch_sub(1, Ordering::SeqCst);
            });
        }
        while tasks.join_next().await.is_some() {}

        assert_eq!(max_active.load(Ordering::SeqCst), QUIC_PREAUTH_STREAM_LIMIT);
        assert_eq!(active.load(Ordering::SeqCst), 0);
        assert_eq!(limiter.available_permits(), QUIC_PREAUTH_STREAM_LIMIT);
    }

    #[tokio::test]
    async fn preauth_stream_admission_uses_small_safety_cap() {
        let limiter = new_quic_preauth_stream_limiter();
        let mut permits = Vec::new();
        for _ in 0..QUIC_PREAUTH_STREAM_LIMIT {
            permits.push(limiter.clone().try_acquire_owned().unwrap());
        }
        assert!(limiter.clone().try_acquire_owned().is_err());
        drop(permits.pop());
        assert!(limiter.clone().try_acquire_owned().is_ok());
    }

    #[tokio::test]
    async fn authenticated_stream_admission_preserves_configured_boundary_above_256() {
        let configured = 1_024usize;
        let limiter = new_quic_authenticated_stream_limiter(configured);
        let mut permits = Vec::new();
        for _ in 0..configured {
            permits.push(limiter.clone().try_acquire_owned().unwrap());
        }
        assert!(limiter.clone().try_acquire_owned().is_err());
        drop(permits.pop());
        assert!(limiter.clone().try_acquire_owned().is_ok());
    }

    #[tokio::test]
    async fn first_control_accept_obeys_absolute_preauth_deadline() {
        let cancel = CancellationToken::new();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(10);
        let result = await_quic_preauth(std::future::pending::<()>(), deadline, &cancel).await;
        assert!(matches!(result, Err(QuicPreauthError::TimedOut)));
    }

    #[tokio::test]
    async fn real_quic_connection_without_first_stream_times_out() {
        let tls = frp_core::transport::generate_self_signed_tls_config().unwrap();
        let listener = frp_core::quic::QuicListener::new_with_tls_config(
            "127.0.0.1:0".parse().unwrap(),
            tls,
            frp_core::quic::QuicTransportParams::default(),
        )
        .unwrap();
        let address = listener.local_addr().unwrap();

        let client = tokio::spawn(async move {
            frp_core::quic::dial_quic_connection_with_params(
                &address.to_string(),
                "localhost",
                None,
                None,
                None,
                frp_core::quic::QuicTransportParams::default(),
                None,
                false,
                false,
            )
            .await
            .unwrap()
        });
        let server = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("server should complete QUIC handshake")
            .unwrap();
        let _client = tokio::time::timeout(Duration::from_secs(2), client)
            .await
            .expect("client should complete QUIC handshake")
            .unwrap();
        let cancel = CancellationToken::new();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(50);

        let result = await_quic_preauth(server.accept_bi(), deadline, &cancel).await;
        assert!(matches!(result, Err(QuicPreauthError::TimedOut)));
        server.close(b"test timeout");
    }

    #[tokio::test]
    async fn cancelling_stream_tasks_reclaims_all_admission_permits() {
        let limit = 8;
        let limiter = Arc::new(tokio::sync::Semaphore::new(limit));
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..limit {
            let permit = limiter.clone().acquire_owned().await.unwrap();
            tasks.spawn(async move {
                let _permit = permit;
                std::future::pending::<()>().await;
            });
        }
        assert_eq!(limiter.available_permits(), 0);
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        assert_eq!(limiter.available_permits(), limit);
    }

    fn quic_test_state() -> Arc<AppState> {
        let cfg = frp_core::config::ServerConfig::default();
        Arc::new(AppState::new(
            frp_core::auth::AuthConfig::with_token("expected-token"),
            "127.0.0.1".into(),
            frp_core::encryption::derive_key("expected-token"),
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

    fn start_quic_test_server(
        state: Arc<AppState>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let tls = frp_core::transport::generate_self_signed_tls_config().unwrap();
        let listener = frp_core::quic::QuicListener::new_with_tls_config(
            "127.0.0.1:0".parse().unwrap(),
            tls,
            frp_core::quic::QuicTransportParams::default(),
        )
        .unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = state.shutdown_token.cancelled() => break,
                    res = listener.accept() => {
                        let Ok(conn) = res else { break };
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            let Ok(stream) = conn.accept_bi().await else { return };
                            let deadline = tokio::time::Instant::now() + QUIC_FIRST_FRAME_TIMEOUT;
                            handle_quic_stream(stream, conn, st, deadline, 64).await;
                        });
                    }
                }
            }
        });
        (addr, handle)
    }

    fn make_login(token: &str, run_id: &str, client_id: Option<&str>) -> frp_core::msg::Login {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        frp_core::msg::Login {
            version: Some(frp_core::VERSION.into()),
            hostname: None,
            os: None,
            arch: None,
            user: Some("alice".into()),
            run_id: Some(run_id.into()),
            client_id: client_id.map(Into::into),
            pool_count: Some(0),
            timestamp: Some(ts),
            privilege_key: Some(frp_core::auth::generate_token(token, ts)),
            metas: None,
            client_spec: None,
            multiplexer: None,
        }
    }

    #[tokio::test]
    async fn quic_v1_login_reject_bad_token_delivers_login_resp() {
        let state = quic_test_state();
        let (addr, server_task) = start_quic_test_server(Arc::clone(&state));
        for i in 0..10u32 {
            let (mut stream, conn) = frp_core::quic::dial_quic_with_params(
                &addr.to_string(),
                "localhost",
                None,
                None,
                None,
                frp_core::quic::QuicTransportParams::default(),
                Some(2),
                false,
                true,
            )
            .await
            .expect("client QUIC dial");
            let login = frp_core::msg::FrpMessage::Login(Box::new(make_login(
                "wrong-token",
                &format!("bad-{i}"),
                None,
            )));
            frp_core::protocol::write_msg_v1(&mut stream, &login)
                .await
                .expect("write V1 Login");
            let resp = tokio::time::timeout(
                Duration::from_secs(2),
                frp_core::protocol::read_msg_v1(&mut stream),
            )
            .await
            .expect("read V1 LoginResp timeout")
            .unwrap_or_else(|e| panic!("attempt {i}: LoginResp lost before QUIC close: {e}"));
            match resp {
                frp_core::msg::FrpMessage::LoginResp(lr) => {
                    let err = lr.error.unwrap_or_default();
                    assert!(
                        err.contains("token in login doesn't match") || err.contains("throttled"),
                        "attempt {i}: unexpected LoginResp error: {err:?}"
                    );
                }
                other => panic!("expected LoginResp, got {other:?}"),
            }
            conn.close(b"done");
        }
        state.shutdown_token.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(1), server_task).await;
    }

    #[tokio::test]
    async fn quic_v1_login_reject_duplicate_client_id_delivers_login_resp() {
        let state = quic_test_state();
        let (addr, server_task) = start_quic_test_server(Arc::clone(&state));

        let (mut stream1, conn1) = frp_core::quic::dial_quic_with_params(
            &addr.to_string(),
            "localhost",
            None,
            None,
            None,
            frp_core::quic::QuicTransportParams::default(),
            Some(2),
            false,
            true,
        )
        .await
        .expect("client1 QUIC dial");
        frp_core::protocol::write_msg_v1(
            &mut stream1,
            &frp_core::msg::FrpMessage::Login(Box::new(make_login(
                "expected-token",
                "dup-r1",
                Some("dup-cid"),
            ))),
        )
        .await
        .unwrap();
        let resp1 = frp_core::protocol::read_msg_v1(&mut stream1)
            .await
            .expect("client1 LoginResp");
        assert!(matches!(resp1, frp_core::msg::FrpMessage::LoginResp(lr) if lr.error.is_none()));

        for i in 0..5u32 {
            let (mut stream2, conn2) = frp_core::quic::dial_quic_with_params(
                &addr.to_string(),
                "localhost",
                None,
                None,
                None,
                frp_core::quic::QuicTransportParams::default(),
                Some(2),
                false,
                true,
            )
            .await
            .expect("client2 QUIC dial");
            frp_core::protocol::write_msg_v1(
                &mut stream2,
                &frp_core::msg::FrpMessage::Login(Box::new(make_login(
                    "expected-token",
                    &format!("dup-r2-{i}"),
                    Some("dup-cid"),
                ))),
            )
            .await
            .unwrap();
            let resp2 = tokio::time::timeout(
                Duration::from_secs(2),
                frp_core::protocol::read_msg_v1(&mut stream2),
            )
            .await
            .expect("read duplicate LoginResp timeout")
            .unwrap_or_else(|e| {
                panic!("attempt {i}: duplicate client_id LoginResp lost before QUIC close: {e}")
            });
            match resp2 {
                frp_core::msg::FrpMessage::LoginResp(lr) => {
                    assert_eq!(lr.error.as_deref(), Some("client already online"));
                }
                other => panic!("expected LoginResp, got {other:?}"),
            }
            conn2.close(b"done");
        }

        conn1.close(b"done");
        state.shutdown_token.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(1), server_task).await;
    }

    #[tokio::test]
    async fn quic_v2_login_reject_bad_token_delivers_login_resp() {
        let state = quic_test_state();
        let (addr, server_task) = start_quic_test_server(Arc::clone(&state));
        for i in 0..5u32 {
            let (stream, conn) = frp_core::quic::dial_quic_with_params(
                &addr.to_string(),
                "localhost",
                None,
                None,
                None,
                frp_core::quic::QuicTransportParams::default(),
                Some(2),
                false,
                true,
            )
            .await
            .expect("client QUIC dial");
            let mut io = IoStream::Quic(stream);
            tokio::io::AsyncWriteExt::write_all(&mut io, &frp_core::protocol::V2_MAGIC_BYTES)
                .await
                .unwrap();
            let _crypto =
                frp_core::v2_handshake::v2_handshake_client(&mut io, "quic", true, false, true)
                    .await
                    .expect("V2 handshake");
            let login = frp_core::msg::FrpMessage::Login(Box::new(make_login(
                "wrong-token",
                &format!("v2-bad-{i}"),
                None,
            )));
            io.write_v2_frame(&login).await.expect("write V2 Login");
            let resp = tokio::time::timeout(Duration::from_secs(2), io.read_v2_frame())
                .await
                .expect("read V2 LoginResp timeout")
                .unwrap_or_else(|e| {
                    panic!("attempt {i}: V2 LoginResp lost before QUIC close: {e}")
                });
            match resp {
                frp_core::msg::FrpMessage::LoginResp(lr) => {
                    let err = lr.error.unwrap_or_default();
                    assert!(
                        err.contains("token in login doesn't match") || err.contains("throttled"),
                        "attempt {i}: unexpected V2 LoginResp error: {err:?}"
                    );
                }
                other => panic!("expected V2 LoginResp, got {other:?}"),
            }
            conn.close(b"done");
        }
        state.shutdown_token.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(1), server_task).await;
    }

    #[tokio::test]
    async fn quic_same_run_id_replacement_closes_old_connection() {
        let state = quic_test_state();
        let (addr, server_task) = start_quic_test_server(Arc::clone(&state));

        let (mut stream1, conn1) = frp_core::quic::dial_quic_with_params(
            &addr.to_string(),
            "localhost",
            None,
            None,
            None,
            frp_core::quic::QuicTransportParams::default(),
            Some(2),
            false,
            true,
        )
        .await
        .expect("client1 QUIC dial");
        frp_core::protocol::write_msg_v1(
            &mut stream1,
            &frp_core::msg::FrpMessage::Login(Box::new(make_login(
                "expected-token",
                "replace-r1",
                None,
            ))),
        )
        .await
        .unwrap();
        let resp1 = frp_core::protocol::read_msg_v1(&mut stream1)
            .await
            .expect("client1 LoginResp");
        assert!(matches!(resp1, frp_core::msg::FrpMessage::LoginResp(lr) if lr.error.is_none()));

        let (mut stream2, conn2) = frp_core::quic::dial_quic_with_params(
            &addr.to_string(),
            "localhost",
            None,
            None,
            None,
            frp_core::quic::QuicTransportParams::default(),
            Some(2),
            false,
            true,
        )
        .await
        .expect("client2 QUIC dial");
        frp_core::protocol::write_msg_v1(
            &mut stream2,
            &frp_core::msg::FrpMessage::Login(Box::new(make_login(
                "expected-token",
                "replace-r1",
                None,
            ))),
        )
        .await
        .unwrap();
        let resp2 = frp_core::protocol::read_msg_v1(&mut stream2)
            .await
            .expect("client2 LoginResp");
        assert!(matches!(resp2, frp_core::msg::FrpMessage::LoginResp(lr) if lr.error.is_none()));

        tokio::time::timeout(Duration::from_secs(2), async {
            while !conn1.is_closed() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("superseded QUIC connection must be closed promptly");
        let reason = conn1.close_reason().unwrap_or_default();
        assert!(
            reason.contains("control replaced"),
            "expected close reason containing 'control replaced', got: {reason:?}"
        );

        assert!(
            !conn2.is_closed(),
            "replacement QUIC connection must stay open"
        );
        conn2.close(b"done");
        state.shutdown_token.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(1), server_task).await;
    }

    #[tokio::test]
    async fn quic_listener_close_closes_endpoint() {
        let tls = frp_core::transport::generate_self_signed_tls_config().unwrap();
        let listener = Arc::new(
            frp_core::quic::QuicListener::new_with_tls_config(
                "127.0.0.1:0".parse().unwrap(),
                tls,
                frp_core::quic::QuicTransportParams::default(),
            )
            .unwrap(),
        );
        let accepter = Arc::clone(&listener);
        let accept_task = tokio::spawn(async move { accepter.accept().await });
        tokio::task::yield_now().await;
        listener.close(b"server shutdown");
        let err = tokio::time::timeout(Duration::from_secs(1), accept_task)
            .await
            .expect("listener.close must unblock accept promptly")
            .expect("accept task join");
        assert!(err.is_err(), "closed listener accept must return Err");
    }
}
