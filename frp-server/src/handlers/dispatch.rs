use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use tracing::{debug, info, instrument, warn};

use frp_core::msg::{self, FrpMessage};
use frp_core::protocol::write_msg;
use frp_core::transport::{split_work_conn_halves, IoStream};

use crate::control;
use crate::lock::RwLockExt;
use crate::nathole::controller as nathole_ctrl;
use crate::nathole::{classify, NAT_HOLE_TIMEOUT};
use crate::state::{AppState, InternalMsg};

const PRE_LOGIN_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

async fn write_msg_bounded<W: tokio::io::AsyncWriteExt + Unpin>(
    writer: &mut W,
    msg: &FrpMessage,
    v2: bool,
) -> Result<(), frp_core::Error> {
    match tokio::time::timeout(PRE_LOGIN_WRITE_TIMEOUT, write_msg(writer, msg, v2)).await {
        Ok(res) => res,
        Err(_) => Err(frp_core::Error::Protocol(
            "pre-login response write timed out".into(),
        )),
    }
}

/// Go frp visitor authorization: empty `allow_users` is owner-only, `*` is a
/// wildcard, otherwise the list is a specific allow-list.
pub(crate) fn visitor_user_allowed(
    authenticated_user: &str,
    owner: &str,
    allow_users: &[String],
) -> bool {
    if allow_users.is_empty() {
        authenticated_user == owner
    } else {
        allow_users
            .iter()
            .any(|user| user == "*" || user == authenticated_user)
    }
}

// ---------------------------------------------------------------
// STCP visitor connection handler
// ---------------------------------------------------------------

/// Handle an incoming STCP NewVisitorConn on the main accept port.
///
/// Supports two auth modes:
/// 1. Go-compatible: sign_key = MD5(proxy.sk + timestamp), lookup by proxy_name
///    then validate the hash against the registered sk.
/// 2. Legacy Rust: sign_key = raw sk value, looked up directly in sk_index.
pub(crate) async fn handle_visitor_conn_inner(
    mut stream: IoStream,
    msg: msg::NewVisitorConn,
    state: Arc<AppState>,
    v2: bool,
    visitor_peer: Option<std::net::SocketAddr>,
    incoming: Option<&frp_core::mux::IncomingStreams>,
) {
    let sign_key = msg.sign_key.unwrap_or_default();
    let timestamp = msg.timestamp.unwrap_or(0);

    // Visitor-segment encryption/compression flags (Go three-segment model,
    // stage 1). `use_encryption` from the visitor's
    // `[[visitors]] transport.useEncryption` decides whether the bridge wraps
    // the visitor conn with `derive_key(sk)`; `use_compression` from
    // `[[visitors]] transport.useCompression` decides whether it additionally
    // wraps the conn in a Snappy stream (snappy inner, CFB outer). Both flags
    // are carried through to `run_work_bridge` (`split_user_side`).
    let visitor_use_encryption = msg.use_encryption.unwrap_or(false);
    let visitor_use_compression = msg.use_compression.unwrap_or(false);

    // Validate timestamp freshness to prevent replay attacks.
    // A MISSING timestamp skips the freshness window — same semantics as the
    // control-channel Login path — so legacy/Go clients that omit it are not
    // rejected once the server enables authenticationTimeout. A PRESENT ts=0
    // is still validated (and rejected as stale), like Login.
    let auth_timeout = state.reloadable.read_ok().auth_cfg.authentication_timeout;
    let ts_valid = if msg.timestamp.is_none() {
        Ok(())
    } else {
        frp_core::auth::validate_timestamp_freshness(timestamp, auth_timeout)
    };

    // --- Mode 1: Go-compatible — lookup by proxy_name (visitor types only),
    // validate MD5(sk + timestamp) ---
    let proxy_info = state
        .proxy_manager
        .get(&msg.proxy_name)
        .await
        .filter(|p| matches!(p.proxy_type.as_str(), "stcp" | "xtcp" | "sudp"));

    let authed_proxy = if let Some(proxy_info) = proxy_info {
        let mode1_ok = match proxy_info.sk.as_deref().filter(|s| !s.is_empty()) {
            Some(sk) => {
                // Verify the token first, freshness second: an unauthenticated
                // caller must not learn whether the timestamp window was
                // exceeded, and the freshness check runs on attacker-controlled
                // input.
                if sign_key.is_empty() {
                    warn!(proxy_name = %msg.proxy_name, "STCP visitor: missing sign_key for protected proxy '{}'", msg.proxy_name);
                    false
                } else if !frp_core::auth::verify_token(sk, timestamp, &sign_key) {
                    warn!(proxy_name = %msg.proxy_name, "STCP visitor MD5 auth mismatch for proxy '{}'", msg.proxy_name);
                    false
                } else if let Err(e) = &ts_valid {
                    warn!(proxy_name = %msg.proxy_name, error = %e, "STCP visitor: timestamp rejected for proxy '{}'", msg.proxy_name);
                    false
                } else {
                    debug!(proxy_name = %msg.proxy_name, "STCP visitor auth OK (Go-compat MD5, constant-time) for proxy '{}'", msg.proxy_name);
                    true
                }
            }
            None => {
                // No sk configured — no cryptographic proof of access.
                // Go frp parity: admit the visitor (the owner/allow_users
                // check below still applies; empty allow_users is owner-only).
                // A no-sk proxy with no allow_users and an empty owner user
                // is open to any anonymous frps client — surface that loudly
                // per connection so operators configure an sk or allow_users.
                if proxy_info.allow_users.is_empty() && proxy_info.user.is_empty() {
                    warn!(proxy_name = %msg.proxy_name, "STCP visitor: proxy '{}' has no sk and no visitor authorization — anyone with frps access can connect (configure secret_key or allow_users)", msg.proxy_name);
                } else {
                    debug!(proxy_name = %msg.proxy_name, "STCP visitor: proxy '{}' has no sk, relying on visitor authorization", msg.proxy_name);
                }
                true
            }
        };
        if mode1_ok {
            Some(proxy_info)
        } else {
            // --- Mode 2: Legacy Rust — raw sk_index lookup (backward compat, constant-time) ---
            match state.xtcp.sk_index.get(&msg.proxy_name) {
                Some(stored_sk)
                    if !stored_sk.is_empty()
                        && frp_core::auth::constant_time_eq_str(stored_sk.value(), &sign_key) =>
                {
                    debug!(proxy_name = %msg.proxy_name, "STCP visitor auth OK (raw sk_index lookup) for proxy '{}'", msg.proxy_name);
                    Some(proxy_info)
                }
                _ => None,
            }
        }
    } else {
        None
    };

    let Some(proxy_info) = authed_proxy else {
        // The sign_key is attacker-supplied (and may itself be a
        // secret-guessing probe) — never log any part of it.
        // proxy_name is already in the message and stays logged.
        warn!(proxy_name = %msg.proxy_name, "NewVisitorConn: no visitor proxy found or auth failed for proxy_name='{}'", msg.proxy_name);
        // Send error response to visitor (Go frp expects NewVisitorConnResp)
        let resp = FrpMessage::NewVisitorConnResp(msg::NewVisitorConnResp {
            proxy_name: msg.proxy_name.clone(),
            error: Some("proxy not found".into()),
        });
        let _ = write_msg_bounded(&mut stream, &resp, v2).await;
        return;
    };

    let proxy_name = msg.proxy_name.clone();
    let run_id = if proxy_info.run_id.is_empty() {
        warn!(proxy_name = %proxy_name, "NewVisitorConn: no run_id found for proxy '{}'", proxy_name);
        // Send error response to visitor
        let resp = FrpMessage::NewVisitorConnResp(msg::NewVisitorConnResp {
            proxy_name: proxy_name.clone(),
            error: Some("provider not found".into()),
        });
        let _ = write_msg_bounded(&mut stream, &resp, v2).await;
        return;
    } else {
        proxy_info.run_id.clone()
    };

    // Bind fresh visitor authorization to an existing authenticated control.
    // Go v0.70.1 fallback: visitors without a run_id are admitted with the
    // empty identity and the normal owner/allow-users check (Go frpc never
    // sends run_id, so Go visitors always keep identity "" here).
    //
    // The claimed run_id is client-supplied and must NOT be trusted as an
    // identity by itself (low finding 3): a fresh visitor conn has no login
    // of its own, so the claim is only honored when it names an EXISTING
    // authenticated control (run_id_to_ctl_tx, keyed by authenticated
    // run_ids) AND that control originates from the same IP as this
    // connection — a claim naming a control on a different IP is
    // impersonation of that control's user. Residual risk (documented):
    // an attacker who knows the proxy's sk and controls a client behind
    // the SAME egress IP as an allowed user can still claim that user's
    // run_id; closing that gap would require per-connection
    // authentication the wire protocol does not provide. Unverifiable
    // claims fall back to identity "" (Go parity → owner-only/allow-list
    // check against "").
    {
        let visitor_identity = match msg.run_id.as_deref() {
            Some(visitor_run_id) if !visitor_run_id.is_empty() => state
                .run_id_to_ctl_tx
                .get(visitor_run_id)
                .filter(|control| match (&control.client_addr, visitor_peer) {
                    // Canonicalize both sides: plain IPv4 vs IPv4-mapped
                    // IPv6 (mixed transports/bind families) must compare
                    // equal — otherwise a legit visitor degrades to
                    // identity "" and is denied when allow_users is set.
                    (Some(ctl_addr), Some(peer)) => {
                        ctl_addr.ip().to_canonical() == peer.ip().to_canonical()
                    }
                    // Unknown control origin (client_addr unset) or unknown
                    // visitor peer — the claim cannot be verified.
                    _ => false,
                })
                .map(|control| control.user.clone())
                .unwrap_or_default(),
            _ => String::new(),
        };
        if !visitor_user_allowed(&visitor_identity, &proxy_info.user, &proxy_info.allow_users) {
            warn!(visitor_run_id = ?msg.run_id, proxy_name = %proxy_name, "STCP visitor has no trusted identity allowed for proxy '{}'", proxy_name);
            let resp = FrpMessage::NewVisitorConnResp(msg::NewVisitorConnResp {
                proxy_name: proxy_name.clone(),
                error: Some("visitor not allowed".into()),
            });
            let _ = write_msg_bounded(&mut stream, &resp, v2).await;
            return;
        }
    }

    // Go frp v0.71.0: a visitor connection carrying a run_id must use the
    // same wire protocol as the control session that run_id names
    // (RegisterVisitorConn "visitor connection wire protocol mismatch"). A
    // mixed-protocol visitor conn would be misparsed by the provider bridge.
    //
    // NOTE (intentional asymmetry): only the v2-visitor + v1-control combo is
    // rejected here. The reverse (v1 visitor + v2 control) is served through
    // the SUDP message-level transcoding bridge (V1 JSON <-> V2 binary) — a
    // deliberate frp-rs extension that lets an older V1 visitor talk to a V2
    // provider during upgrades (Go would reject it; the compat suite covers
    // this scenario in go-to-rust-sudp-v2-v1).
    if v2 {
        if let Some(rid) = msg.run_id.as_deref().filter(|r| !r.is_empty()) {
            if let Some(ctl) = state.run_id_to_ctl_tx.get(rid) {
                if !ctl.wire_v2 {
                    warn!(
                        visitor_run_id = ?rid, proxy_name = %proxy_name,
                        "Visitor connection wire protocol mismatch: visitor uses v2 but control {} is v1; rejecting",
                        rid
                    );
                    let resp = FrpMessage::NewVisitorConnResp(msg::NewVisitorConnResp {
                        proxy_name: proxy_name.clone(),
                        error: Some("visitor connection wire protocol mismatch".into()),
                    });
                    let _ = write_msg_bounded(&mut stream, &resp, v2).await;
                    return;
                }
            }
        }
    }

    // Visitor-segment UDPPacket codec (Go frp v0.71.0 `admitVisitorByRunID`):
    // a V2 visitor connection inherits the negotiated codec of the control
    // session its run_id names — the visitor's own frpc session, which is
    // also the provider in the single-frpc deployment (Go frpc sends its
    // controller's run_id in NewVisitorConn; a cross-frpc visitor keeps its
    // own session's codec, NOT the provider's). V1 visitors always use JSON
    // (empty codec).
    let visitor_udp_packet_codec = if v2 {
        msg.run_id
            .as_deref()
            .and_then(|rid| state.run_id_to_ctl_tx.get(rid))
            .map(|c| c.udp_packet_codec.clone())
            .unwrap_or_default()
    } else {
        String::new()
    };
    // Check for graceful shutdown before proceeding — if the server is shutting
    // down, the control handler may no longer be accepting messages and the
    // visitor connection would be silently dropped. Return an error immediately
    // so the visitor can retry against a healthy server.
    //
    // NOTE: This check may produce false-positive rejections during the drain
    // phase. The CancellationToken fires before individual control handlers
    // finish draining, so a visitor arriving during drain can be rejected even
    // though the control handler is still processing VisitorConn messages.
    // This is acceptable defense-in-depth: the visitor receives a clean error
    // response ("server shutting down") and retries, which is better than
    // silently dropping the connection with no response.
    if state.shutdown_token.is_cancelled() {
        warn!(
            proxy_name = %proxy_name, run_id = %run_id,
            "STCP visitor for proxy '{}' rejected: server is shutting down",
            proxy_name
        );
        let resp = FrpMessage::NewVisitorConnResp(msg::NewVisitorConnResp {
            proxy_name: proxy_name.clone(),
            error: Some("server shutting down".into()),
        });
        let _ = write_msg_bounded(&mut stream, &resp, v2).await;
        return;
    }

    // Only the mpsc::Sender is consumed here — cloning the full ControlTx
    // (two Strings + two Arc bumps) per visitor conn was pure waste
    // (round-3 server finding 6).
    let ctl_tx = state.run_id_to_ctl_tx.get(&run_id).map(|v| v.tx.clone());

    match ctl_tx {
        Some(ctl) => {
            if let Some(inc) = incoming {
                inc.disarm_pre_login_timeout();
            }
            info!(proxy_name = %proxy_name, run_id = %run_id, "STCP visitor for proxy '{}' routed to provider {}", proxy_name, run_id);
            // Send success response to visitor BEFORE forwarding the stream
            // (Go frp visitor expects NewVisitorConnResp on the same connection)
            let resp = FrpMessage::NewVisitorConnResp(msg::NewVisitorConnResp {
                proxy_name: proxy_name.clone(),
                error: None,
            });
            if let Err(e) = write_msg_bounded(&mut stream, &resp, v2).await {
                warn!(proxy_name = %proxy_name, error = %e, "Failed to send NewVisitorConnResp for proxy '{}': {}", proxy_name, e);
                return;
            }
            // Use send().await, not try_send: we already sent success to the
            // visitor, so this connection MUST be delivered. Backpressure is
            // correct here — the visitor is waiting anyway. Bounded (audit
            // H3): a provider control that stops draining must not pin this
            // task + fd + permit forever; after CTL_SEND_TIMEOUT the visitor
            // conn drops and the visitor retries.
            match tokio::time::timeout(
                crate::state::CTL_SEND_TIMEOUT,
                ctl.send(InternalMsg::VisitorConn {
                    proxy_name,
                    visitor_conn: stream,
                    visitor_use_encryption,
                    visitor_use_compression,
                    // Wire protocol of this visitor connection (V2 frame
                    // detection) — the SUDP bridge uses it to pick the
                    // visitor-side packet codec (Go frp v0.71.0
                    // RegisterVisitorConn wireProtocol).
                    visitor_v2: v2,
                    visitor_udp_packet_codec,
                }),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    // Channel closed: provider disconnected between auth check
                    // and delivery. Visitor will time out and retry.
                    warn!(run_id = %run_id, "Provider for run_id {} disconnected during visitor delivery", run_id);
                }
                Err(_elapsed) => {
                    warn!(run_id = %run_id, "Visitor delivery for run_id {} timed out; dropping visitor conn", run_id);
                }
            }
        }
        None => {
            warn!(run_id = %run_id, "No provider found for run_id {}", run_id);
            // Send error response to visitor
            let resp = FrpMessage::NewVisitorConnResp(msg::NewVisitorConnResp {
                proxy_name: proxy_name.clone(),
                error: Some("provider disconnected".into()),
            });
            let _ = write_msg_bounded(&mut stream, &resp, v2).await;
        }
    }
}

// ---------------------------------------------------------------
// XTCP NAT hole visitor handler
// ---------------------------------------------------------------

/// Handle an incoming XTCP NatHoleVisitor connection.
///
/// Uses transaction_id and proxy_name from the message directly.
/// Validates proxy exists, looks up the provider, creates a NAT session,
/// forwards NatHoleClient to the provider via InternalMsg,
/// writes NatHoleResp (OK or error) to the visitor via the accept-loop writer,
/// and waits for the provider's report signal.
#[instrument(skip(stream, state, incoming), fields(proxy_name = %msg.proxy_name, transaction_id = %msg.transaction_id))]
pub(crate) async fn handle_nat_hole_visitor(
    stream: IoStream,
    msg: msg::NatHoleVisitor,
    state: Arc<AppState>,
    _visitor_addr: Option<String>, // not used in Go compat path; kept for callers
    v2: bool,
    incoming: Option<&frp_core::mux::IncomingStreams>,
) {
    let transaction_id = msg.transaction_id.clone();
    let proxy_name = msg.proxy_name.clone();

    if proxy_name.is_empty() {
        warn!("NatHoleVisitor without proxy_name, ignoring");
        return;
    }

    // Validate XTCP proxy exists and capture its snapshot for auth.
    let proxy_info = match state
        .proxy_manager
        .get(&proxy_name)
        .await
        .filter(|p| p.proxy_type == "xtcp")
    {
        Some(info) => info,
        None => {
            warn!(proxy_name = %proxy_name, "NatHoleVisitor: proxy '{}' not found", proxy_name);
            let Ok((_, mut writer)) = split_work_conn_halves(stream) else {
                warn!(proxy_name = %proxy_name, "NatHoleVisitor: cannot split visitor stream, dropping");
                return;
            };
            // Go literal — precheck (controller.go:159) and full path (:187)
            // share it.
            let resp = FrpMessage::NatHoleResp(Box::new(msg::NatHoleResp {
                transaction_id: transaction_id.clone(),
                error: Some(format!("xtcp server for [{proxy_name}] doesn't exist")),
                ..Default::default()
            }));
            let _ = write_msg_bounded(&mut writer, &resp, v2).await;
            return;
        }
    };

    // Reuse the provider's run_id from the single ProxyInfo snapshot.
    let run_id = if proxy_info.run_id.is_empty() {
        warn!(proxy_name = %proxy_name, "NatHoleVisitor: no run_id found for proxy '{}'", proxy_name);
        let Ok((_, mut writer)) = split_work_conn_halves(stream) else {
            warn!(proxy_name = %proxy_name, "NatHoleVisitor: cannot split visitor stream, dropping");
            return;
        };
        // Rust-only arm — Go sends no response here (session timeout at
        // controller.go:215-220).
        let resp = FrpMessage::NatHoleResp(Box::new(msg::NatHoleResp {
            transaction_id: transaction_id.clone(),
            error: Some("provider offline".into()),
            ..Default::default()
        }));
        let _ = write_msg_bounded(&mut writer, &resp, v2).await;
        return;
    } else {
        proxy_info.run_id.clone()
    };

    // Only the mpsc::Sender is consumed here — the full-ControlTx clone per
    // NatHoleVisitor (two Strings + two Arc bumps) was pure waste
    // (round-3 server finding 6).
    let ctl_tx = state.run_id_to_ctl_tx.get(&run_id).map(|v| v.tx.clone());

    let ctl_tx = match ctl_tx {
        Some(ctl) => ctl,
        None => {
            warn!(run_id = %run_id, "No provider control handler for run_id {}", run_id);
            let Ok((_, mut writer)) = split_work_conn_halves(stream) else {
                warn!(proxy_name = %proxy_name, "NatHoleVisitor: cannot split visitor stream, dropping");
                return;
            };
            // Rust-only arm — Go sends no response here (session timeout at
            // controller.go:215-220).
            let resp = FrpMessage::NatHoleResp(Box::new(msg::NatHoleResp {
                transaction_id: transaction_id.clone(),
                error: Some("provider disconnected".into()),
                ..Default::default()
            }));
            let _ = write_msg_bounded(&mut writer, &resp, v2).await;
            return;
        }
    };

    // --- Go frp v0.69.1 compat: pre_check validates proxy and permissions
    // without creating a session. Visitor proceeds to STUN after receiving OK.
    // Go frp controller.go: checks proxy exists + user in allow_users
    // (fresh-TCP path uses visitorUser="", so only "*" wildcard passes).
    if msg.pre_check {
        // Validate allow_users: on fresh TCP the visitor identity is "".
        // Empty allow_users is owner-only, so an owner-less proxy admits;
        // otherwise the normal Go v0.70.1 owner/allow-list check applies.
        let allowed = visitor_user_allowed("", &proxy_info.user, &proxy_info.allow_users);
        if !allowed {
            debug!(
                proxy_name = %proxy_name,
                allow_users = ?proxy_info.allow_users,
                "NatHoleVisitor pre_check for proxy '{}': denied (fresh-TCP identity '' does not match owner/allow_users)",
                proxy_name
            );
            let Ok((_, mut writer)) = split_work_conn_halves(stream) else {
                warn!(proxy_name = %proxy_name, "NatHoleVisitor: cannot split visitor stream, dropping");
                return;
            };
            let resp = FrpMessage::NatHoleResp(Box::new(msg::NatHoleResp {
                transaction_id: transaction_id.clone(),
                error: Some("access denied: restricted to authenticated users".into()),
                ..Default::default()
            }));
            let _ = write_msg_bounded(&mut writer, &resp, v2).await;
            return;
        }
        debug!(
            proxy_name = %proxy_name,
            "NatHoleVisitor pre_check for proxy '{}': OK",
            proxy_name
        );
        let Ok((_, mut writer)) = split_work_conn_halves(stream) else {
            warn!(proxy_name = %proxy_name, "NatHoleVisitor: cannot split visitor stream, dropping");
            return;
        };
        let resp = FrpMessage::NatHoleResp(Box::new(msg::NatHoleResp {
            transaction_id: transaction_id.clone(),
            error: None,
            ..Default::default()
        }));
        let _ = write_msg_bounded(&mut writer, &resp, v2).await;
        return;
    }

    // --- Auth: verify visitor knows the shared secret ---
    // NatHoleVisitor on a fresh TCP connection must prove knowledge of the
    // proxy's secret key, just like NewVisitorConn. Without this check, an
    // attacker can trigger NAT traversal and provider simultaneous-open for
    // any proxy they can name.
    {
        let sign_key = msg.sign_key.as_deref().unwrap_or("");
        let timestamp = msg.timestamp.unwrap_or(0);

        // Require sign_key for non-pre_check requests on fresh connections.
        // The sign_key must equal MD5(proxy_sk + timestamp), verified with
        // constant-time comparison and timestamp freshness check to prevent
        // replay attacks. A missing sign_key fails Go's ConstantTimeEqString
        // (controller.go:189-191) like a wrong one, so both arms share the Go
        // literal.
        if sign_key.is_empty() {
            warn!(proxy_name = %proxy_name, "NatHoleVisitor: missing sign_key, rejecting");
            let Ok((_, mut writer)) = split_work_conn_halves(stream) else {
                warn!(proxy_name = %proxy_name, "NatHoleVisitor: cannot split visitor stream, dropping");
                return;
            };
            let resp = FrpMessage::NatHoleResp(Box::new(msg::NatHoleResp {
                transaction_id: transaction_id.clone(),
                error: Some(format!("xtcp connection of [{proxy_name}] auth failed")),
                ..Default::default()
            }));
            let _ = write_msg_bounded(&mut writer, &resp, v2).await;
            return;
        }

        let proxy_sk = proxy_info.sk.as_deref().unwrap_or("");
        if proxy_sk.is_empty() {
            // Rust-only arm — Go's ConstantTimeEqString runs against
            // authKey(sk, ts) with no empty-sk gate, so its signKey path
            // differs for shared-secret-less proxies; on fresh connections a
            // sk-less XTCP proxy cannot authenticate the visitor.
            warn!(proxy_name = %proxy_name, "NatHoleVisitor: proxy has no sk configured — rejecting fresh connection");
            let Ok((_, mut writer)) = split_work_conn_halves(stream) else {
                warn!(proxy_name = %proxy_name, "NatHoleVisitor: cannot split visitor stream, dropping");
                return;
            };
            let resp = FrpMessage::NatHoleResp(Box::new(msg::NatHoleResp {
                transaction_id: transaction_id.clone(),
                error: Some("proxy has no shared secret".into()),
                ..Default::default()
            }));
            let _ = write_msg_bounded(&mut writer, &resp, v2).await;
            return;
        }

        // Verify the token first, timestamp freshness second: an unauthenticated
        // caller must not learn whether the timestamp window was exceeded.
        if !frp_core::auth::verify_token(proxy_sk, timestamp, sign_key) {
            warn!(proxy_name = %proxy_name, "NatHoleVisitor auth failed for proxy '{}'", proxy_name);
            let Ok((_, mut writer)) = split_work_conn_halves(stream) else {
                warn!(proxy_name = %proxy_name, "NatHoleVisitor: cannot split visitor stream, dropping");
                return;
            };
            let resp = FrpMessage::NatHoleResp(Box::new(msg::NatHoleResp {
                transaction_id: transaction_id.clone(),
                error: Some(format!("xtcp connection of [{proxy_name}] auth failed")),
                ..Default::default()
            }));
            let _ = write_msg_bounded(&mut writer, &resp, v2).await;
            return;
        }

        // Validate timestamp freshness (replay attack prevention).
        //
        // Rust-only hardening: Go controller.go:189-191 accepts any timestamp
        // (ConstantTimeEqString only); a clock-skewed Go frpc beyond
        // authentication_timeout is rejected here but admitted by Go frps.
        let auth_timeout = state.reloadable.read_ok().auth_cfg.authentication_timeout;
        if let Err(freshness_err) =
            frp_core::auth::validate_timestamp_freshness(timestamp, auth_timeout)
        {
            warn!(proxy_name = %proxy_name, error = %freshness_err, "NatHoleVisitor: timestamp rejected for proxy '{}'", proxy_name);
            let Ok((_, mut writer)) = split_work_conn_halves(stream) else {
                warn!(proxy_name = %proxy_name, "NatHoleVisitor: cannot split visitor stream, dropping");
                return;
            };
            let resp = FrpMessage::NatHoleResp(Box::new(msg::NatHoleResp {
                transaction_id: transaction_id.clone(),
                error: Some(freshness_err),
                ..Default::default()
            }));
            let _ = write_msg_bounded(&mut writer, &resp, v2).await;
            return;
        }
        debug!(proxy_name = %proxy_name, "NatHoleVisitor auth OK (constant-time) for proxy '{}'", proxy_name);

        // --- allow_users check on fresh connections ---
        // Fresh TCP connections carry no user identity, so the Go v0.70.1
        // admission identity is "". Empty allow_users is owner-only, so an
        // owner-less proxy admits; restricted proxies require the control
        // channel path (control/mod.rs NatHoleVisitor handler).
        if !visitor_user_allowed("", &proxy_info.user, &proxy_info.allow_users) {
            warn!(proxy_name = %proxy_name, "NatHoleVisitor: fresh connection identity '' denied for proxy '{}'", proxy_name);
            let Ok((_, mut writer)) = split_work_conn_halves(stream) else {
                warn!(proxy_name = %proxy_name, "NatHoleVisitor: cannot split visitor stream, dropping");
                return;
            };
            let resp = FrpMessage::NatHoleResp(Box::new(msg::NatHoleResp {
                transaction_id: transaction_id.clone(),
                error: Some("access denied: use control channel for user-based auth".into()),
                ..Default::default()
            }));
            let _ = write_msg_bounded(&mut writer, &resp, v2).await;
            return;
        }
    }

    if let Some(inc) = incoming {
        inc.disarm_pre_login_timeout();
    }

    let Ok((reader, writer)) = split_work_conn_halves(stream) else {
        warn!(proxy_name = %proxy_name, "NatHoleVisitor: cannot split visitor stream, dropping");
        return;
    };
    let sid = transaction_id.clone();

    // --- Step 1: Create session and notify provider ---
    let (session, report_rx) = match state
        .xtcp
        .nat_hole
        .create_session_with_writer(sid.clone(), proxy_name.clone(), msg.clone(), writer)
        .await
    {
        Ok(s) => s,
        Err(e) => {
            warn!(error = %e, "NatHole session creation failed: {}", e);
            return;
        }
    };

    // --- Step 2: Set up notify channel BEFORE sending to provider ---
    // Must happen before the provider notification to avoid a race:
    // if the provider responds with NatHoleClient before we set up
    // notify_rx, the signal is lost and we timeout spuriously.
    let notify_rx = {
        let mut guard = session.notify_ch.lock().await;
        let (tx, rx) = oneshot::channel();
        *guard = Some(tx);
        rx
    };

    // Send NatHoleSid to provider ON A WORK CONNECTION (Go frp v0.69.1 compat).
    // The provider reads NatHoleSid from the work connection, does its own STUN,
    // and sends NatHoleClient back on its control connection with its mapped addresses.
    // handle_client() signals notify_ch when the provider's response arrives.
    //
    // Use send().await with a 5s timeout instead of try_send(). try_send() conflates
    // two distinct failure modes:
    //   - Channel full (temporary backpressure): the provider is alive but busy.
    //     try_send() returns TrySendError::Full, but is_err() discards the variant.
    //   - Provider disconnected (permanent): the channel is closed. try_send()
    //     returns TrySendError::Closed.
    // With send().await + timeout we wait briefly for capacity, and can distinguish
    // timeout from SendError in the log message.
    let send_result = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        ctl_tx.send(InternalMsg::NatHoleSidOnWorkConn {
            sid: sid.clone(),
            proxy_name: proxy_name.clone(),
        }),
    )
    .await;
    match send_result {
        Ok(Ok(())) => {
            // Message delivered successfully.
        }
        Ok(Err(_send_err)) => {
            warn!(run_id = %run_id, "Provider for run_id {} has disconnected (channel closed)", run_id);
            state.xtcp.nat_hole.remove(&transaction_id).await;
            return;
        }
        Err(_elapsed) => {
            warn!(run_id = %run_id, "Provider for run_id {} is overloaded (channel full for 5s)", run_id);
            state.xtcp.nat_hole.remove(&transaction_id).await;
            return;
        }
    }

    info!(
        proxy_name = %proxy_name, sid = %sid,
        "NatHoleVisitor for proxy '{}': created session {}, waiting for provider",
        proxy_name, sid
    );

    // Wait for provider's NatHoleClient with STUN addresses.
    // The provider does its own STUN discovery and sends
    // NatHoleClient back with mapped_addrs/assisted_addrs.
    // Go frp v0.69.1 compat: server is a pure relay.
    // handle_client() signals notify_ch when the message arrives.

    let client_msg_received =
        tokio::time::timeout(Duration::from_secs(NAT_HOLE_TIMEOUT), notify_rx).await;

    if client_msg_received.is_err() {
        warn!(
            sid = %sid,
            "NatHole session {}: timeout waiting for provider NatHoleClient",
            sid
        );
        // Take the writer out of the option so we can perform async I/O
        // without holding the tokio::sync::Mutex guard.
        let mut taken_writer = session.visitor_writer.lock().await.take();
        if let Some(ref mut w) = taken_writer {
            // Rust-only arm — Go sends no response here (session timeout at
            // controller.go:215-220).
            let resp = FrpMessage::NatHoleResp(Box::new(msg::NatHoleResp {
                transaction_id: transaction_id.clone(),
                error: Some("provider NAT detection timeout".into()),
                sid: None,
                protocol: None,
                candidate_addrs: None,
                assisted_addrs: None,
                detect_behavior: None,
            }));
            let _ = write_msg_bounded(w, &resp, v2).await;
            // Return the writer to the session
            *session.visitor_writer.lock().await = taken_writer;
        }
        state.xtcp.nat_hole.remove(&sid).await;
        drop(reader);
        return;
    }

    // --- Step 3: Get provider's addresses from session ---
    let client_msg_opt = session.client_msg.lock().await.take();
    let client_msg = match client_msg_opt {
        Some(m) => m,
        None => {
            warn!(sid = %sid, "NatHole session {}: no client message after notify", sid);
            state.xtcp.nat_hole.remove(&sid).await;
            drop(reader);
            return;
        }
    };

    let client_mapped = client_msg.mapped_addrs.unwrap_or_default();
    let client_assisted = client_msg.assisted_addrs.unwrap_or_default();
    let visitor_mapped = msg.mapped_addrs.unwrap_or_default();
    let visitor_assisted = msg.assisted_addrs.unwrap_or_default();

    // --- Step 4: Classify both NAT features ---
    let visitor_local_ips = classify::parse_ips(&visitor_assisted);
    let client_local_ips = classify::parse_ips(&client_assisted);
    let v_feature = classify::classify_nat_feature(&visitor_mapped, &visitor_local_ips).ok();
    let c_feature = classify::classify_nat_feature(&client_mapped, &client_local_ips).ok();

    // Store features on session
    if let Some(ref vf) = v_feature {
        *session.v_nat_feature.lock().await = Some(vf.clone());
    }
    if let Some(ref cf) = c_feature {
        *session.c_nat_feature.lock().await = Some(cf.clone());
    }

    // --- Step 5: Run analysis and build responses ---
    let (v_resp, c_resp) = if let (Some(ref vf), Some(ref cf)) = (&v_feature, &c_feature) {
        let key = nathole_ctrl::gen_analysis_key(cf, vf, &client_mapped, &visitor_mapped);
        *session
            .analysis_key
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(key.clone());
        let (mode, index, c_behavior, v_behavior) = state
            .xtcp
            .nat_hole
            .analyzer
            .get_recommend_behaviors(&key, cf, vf);
        *session.selected_index.lock().await = Some(index);

        let extra_timeout =
            if c_behavior.listen_random_ports > 0 || v_behavior.listen_random_ports > 0 {
                30000
            } else {
                0
            };
        let timeout_ms =
            c_behavior.send_delay_ms.max(v_behavior.send_delay_ms) + 5000 + extra_timeout;
        let v_read_timeout = timeout_ms - v_behavior.send_delay_ms;
        let c_read_timeout = timeout_ms - c_behavior.send_delay_ms;
        let c_ports_diff = cf.ports_difference;
        let v_ports_diff = vf.ports_difference;

        let v_resp = nathole_ctrl::build_nat_hole_response(nathole_ctrl::NatHoleResponseParams {
            transaction_id: transaction_id.clone(),
            sid: sid.clone(),
            protocol: msg.protocol.clone(),
            mode,
            candidate_addrs: client_mapped.clone(), // visitor gets PROVIDER's addresses
            assisted_addrs: client_assisted.clone(),
            behavior: v_behavior,
            read_timeout_ms: v_read_timeout,
            ports_difference: c_ports_diff,
        });

        // Use visitor's protocol for provider's response too —
        // Go frp provider reads NatHoleResp.protocol to decide
        // KCP vs TCP transport. If empty, Go falls back to TCP
        // which is incompatible with visitor's KCP.
        let protocol_for_provider = msg.protocol.clone().or_else(|| client_msg.protocol.clone());
        let c_resp = nathole_ctrl::build_nat_hole_response(nathole_ctrl::NatHoleResponseParams {
            transaction_id: client_msg.transaction_id.clone(),
            sid: sid.clone(),
            protocol: protocol_for_provider,
            mode,
            candidate_addrs: visitor_mapped.clone(), // provider gets VISITOR's addresses
            assisted_addrs: visitor_assisted.clone(),
            behavior: c_behavior,
            read_timeout_ms: c_read_timeout,
            ports_difference: v_ports_diff,
        });

        (v_resp, Some(c_resp))
    } else {
        // Fallback: simple exchange without analysis
        let v_resp = msg::NatHoleResp {
            transaction_id: transaction_id.clone(),
            error: None,
            sid: Some(sid.clone()),
            protocol: msg.protocol.clone(),
            candidate_addrs: if client_mapped.is_empty() {
                None
            } else {
                Some(client_mapped)
            },
            assisted_addrs: if client_assisted.is_empty() {
                None
            } else {
                Some(client_assisted)
            },
            ..Default::default()
        };
        let protocol_for_provider = msg.protocol.clone().or_else(|| client_msg.protocol.clone());
        let c_resp = msg::NatHoleResp {
            transaction_id: client_msg.transaction_id.clone(),
            error: None,
            sid: Some(sid.clone()),
            protocol: protocol_for_provider,
            candidate_addrs: if visitor_mapped.is_empty() {
                None
            } else {
                Some(visitor_mapped)
            },
            assisted_addrs: if visitor_assisted.is_empty() {
                None
            } else {
                Some(visitor_assisted)
            },
            ..Default::default()
        };
        (v_resp, Some(c_resp))
    };

    // Store v_resp for reporting
    *session.v_resp.lock().await = Some(v_resp.clone());

    // --- Step 6: Send NatHoleResp to both sides ---

    // Go frp dev compat: if the visitor has the "sender" role, wait 1s
    // before sending NatHoleResp. This gives the sender time to complete
    // STUN and start sending detect messages before the receiver gets
    // the response and starts detecting.
    if v_resp
        .detect_behavior
        .as_ref()
        .is_some_and(|db| db.role.as_deref() == Some("sender"))
    {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    // Send to visitor via writer. Same take/release/return shape as the
    // provider-timeout arm above: `write_msg` is a network write, so it must
    // not run while the session's writer mutex is held (audit §3 item 2 —
    // holding it here serialized every other user of the session, and
    // multiplied with the nathole controller's own lock nesting).
    let mut taken_writer = session.visitor_writer.lock().await.take();
    if let Some(ref mut w) = taken_writer {
        if let Err(e) = write_msg_bounded(w, &FrpMessage::NatHoleResp(Box::new(v_resp)), v2).await {
            warn!(error = %e, "failed to write NatHoleResp to visitor");
        }
        // Return the writer to the session
        *session.visitor_writer.lock().await = taken_writer;
        // The slot was None for the whole network write, so a concurrent
        // `Controller::complete` that grabbed the mutex observed None and
        // skipped dropping the visitor writer — the socket would then stay
        // open until this handler's Arc dropped (audit review LOW). If the
        // session has left the table in the meantime, that drop is ours now.
        if state.xtcp.nat_hole.sessions.get(&sid).await.is_none() {
            drop(session.visitor_writer.lock().await.take());
        }
    }

    // Go frp dev compat: if the provider has the "sender" role, wait 1s
    // before sending NatHoleResp (see comment above for rationale).
    if let Some(ref cr) = c_resp {
        if cr
            .detect_behavior
            .as_ref()
            .is_some_and(|db| db.role.as_deref() == Some("sender"))
        {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    // Send to provider via control channel.
    // send().await: backpressure to a LIVE provider is correct — a dropped
    // NatHoleResp would hang the visitor permanently. Bounded (F14, audit
    // round 8): a provider control handler that stops draining must not park
    // the flow task + visitor fd + session forever; after CTL_SEND_TIMEOUT
    // the session dies, the visitor fd closes, and the visitor retries.
    if let Some(ref cr) = c_resp {
        match tokio::time::timeout(
            crate::state::CTL_SEND_TIMEOUT,
            ctl_tx.send(InternalMsg::WriteNatHoleResp {
                transaction_id: cr.transaction_id.clone(),
                error: cr.error.clone(),
                sid: cr.sid.clone(),
                protocol: cr.protocol.clone(),
                candidate_addrs: cr.candidate_addrs.clone(),
                assisted_addrs: cr.assisted_addrs.clone(),
                detect_behavior: cr.detect_behavior.clone(),
            }),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                // Channel closed: provider disconnected between step 2 and 6.
                warn!(run_id = %run_id, "Provider for run_id {} disconnected before NatHoleResp delivery", run_id);
                state.xtcp.nat_hole.remove(&sid).await;
                drop(reader);
                return;
            }
            Err(_elapsed) => {
                warn!(run_id = %run_id, "Provider for run_id {} is wedged (channel full for {:?}); dropping NatHole session", run_id, crate::state::CTL_SEND_TIMEOUT);
                state.xtcp.nat_hole.remove(&sid).await;
                drop(reader);
                return;
            }
        }
    }

    info!(sid = %sid, "NatHole session {}: NatHoleResp sent to both sides", sid);

    // --- Step 7: Wait for report ---
    // Go frp v0.69.1 compat: sleep ReadTimeoutMs + 30000ms after sending
    // NatHoleResp to keep the session alive for hole-punch completion and
    // NatHoleReport. Use a dynamic timeout from the provider's detect_behavior
    // rather than a fixed 30s timeout.
    let wait_ms = c_resp
        .as_ref()
        .and_then(|cr| cr.detect_behavior.as_ref())
        .map(|db| (db.read_timeout_ms.max(0) as u64) + 30000)
        .unwrap_or(30000);
    match tokio::time::timeout(Duration::from_millis(wait_ms), report_rx).await {
        Ok(Ok(_report)) => {
            debug!(sid = %sid, "NatHole session {}: provider completed", sid);
        }
        Ok(Err(_)) => {
            debug!(sid = %sid, "NatHole session {}: provider dropped without report", sid);
            state.xtcp.nat_hole.remove(&sid).await;
        }
        Err(_) => {
            warn!(sid = %sid, "NatHole session {}: timed out waiting for provider report", sid);
            state.xtcp.nat_hole.remove(&sid).await;
            drop(reader);
        }
    }
    // reader dropped → connection closes
}

// ---------------------------------------------------------------
// V2 message dispatch
// ---------------------------------------------------------------

/// Decode a V2 message from raw frame payload and dispatch to the appropriate handler.
/// `payload` is the frame payload: [type_id: u16 BE][JSON bytes].
pub(crate) async fn dispatch_v2_message(
    io: IoStream,
    payload: Vec<u8>,
    state: std::sync::Arc<AppState>,
    addr: std::net::SocketAddr,
    incoming: Option<frp_core::mux::IncomingStreams>,
    visitor_addr: Option<String>,
    crypto_ctx: Option<frp_core::v2_handshake::CryptoContext>,
) {
    dispatch_v2_message_inner(
        io,
        payload,
        state,
        addr,
        incoming,
        visitor_addr,
        crypto_ctx,
        None,
        true,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
#[cfg(feature = "quic")]
pub(crate) async fn dispatch_v2_message_with_auth_signal(
    io: IoStream,
    payload: Vec<u8>,
    state: std::sync::Arc<AppState>,
    addr: std::net::SocketAddr,
    incoming: Option<frp_core::mux::IncomingStreams>,
    visitor_addr: Option<String>,
    crypto_ctx: Option<frp_core::v2_handshake::CryptoContext>,
    auth_success: tokio::sync::oneshot::Sender<()>,
    session_close: tokio_util::sync::CancellationToken,
) {
    dispatch_v2_message_inner_with_session_close(
        io,
        payload,
        state,
        addr,
        incoming,
        visitor_addr,
        crypto_ctx,
        Some(auth_success),
        Some(session_close),
        true,
    )
    .await;
}

/// `throttle_keyed`: whether the login's peer source IP may key the per-IP
/// login throttle. True for TCP/TLS/WS/QUIC (real source); false for
/// KCP-sourced logins (spoofable UDP source — audit E1/S1; see
/// `AppState::login_throttle` docs). Forwarded via `handle_control_inner`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_v2_message_inner(
    io: IoStream,
    payload: Vec<u8>,
    state: std::sync::Arc<AppState>,
    addr: std::net::SocketAddr,
    incoming: Option<frp_core::mux::IncomingStreams>,
    visitor_addr: Option<String>,
    crypto_ctx: Option<frp_core::v2_handshake::CryptoContext>,
    auth_success: Option<tokio::sync::oneshot::Sender<()>>,
    throttle_keyed: bool,
) {
    dispatch_v2_message_inner_with_session_close(
        io,
        payload,
        state,
        addr,
        incoming,
        visitor_addr,
        crypto_ctx,
        auth_success,
        None,
        throttle_keyed,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_v2_message_inner_with_session_close(
    io: IoStream,
    payload: Vec<u8>,
    state: std::sync::Arc<AppState>,
    addr: std::net::SocketAddr,
    incoming: Option<frp_core::mux::IncomingStreams>,
    visitor_addr: Option<String>,
    crypto_ctx: Option<frp_core::v2_handshake::CryptoContext>,
    auth_success: Option<tokio::sync::oneshot::Sender<()>>,
    session_close: Option<tokio_util::sync::CancellationToken>,
    throttle_keyed: bool,
) {
    if payload.len() < 2 {
        warn!(addr = %addr, "V2 message payload too short from {}", addr);
        return;
    }
    let type_id = u16::from_be_bytes([payload[0], payload[1]]);
    let msg = match frp_core::protocol::deserialize_v2(type_id, &payload[2..]) {
        Ok(m) => m,
        Err(e) => {
            warn!(addr = %addr, error = %e, "Failed to decode V2 message from {}: {}", addr, e);
            return;
        }
    };
    match msg {
        FrpMessage::Login(login) => {
            // `throttle_keyed` forwarded as-is: the public wrappers (TCP/TLS/
            // WS/QUIC) pass true; KCP-sourced logins call *_inner directly
            // with false (spoofable UDP source — see
            // `AppState::login_throttle` docs in state.rs).
            control::handle_control_inner_with_session_close(
                io,
                *login,
                state,
                Some(addr),
                incoming,
                true,
                crypto_ctx,
                false,
                auth_success,
                session_close,
                throttle_keyed,
            )
            .await;
        }
        FrpMessage::NewWorkConn(nwc) => {
            handle_work_conn_inner(io, nwc, state, true, incoming.as_ref()).await;
        }
        FrpMessage::NewVisitorConn(vc) => {
            handle_visitor_conn_inner(io, vc, state, true, Some(addr), incoming.as_ref()).await;
        }
        FrpMessage::NatHoleVisitor(nhv) => {
            handle_nat_hole_visitor(io, nhv, state, visitor_addr, true, incoming.as_ref()).await;
        }
        other => {
            warn!(addr = %addr, type_id = ?other.v2_type_id(), "Unexpected V2 first message from {}: {:?}", addr, other.v2_type_id());
        }
    }
}

/// V1 mirror of `dispatch_v2_message`: read one V1 message off `io` and route
/// it to the matching handler. `addr`/`incoming`/`visitor_addr` vary per call
/// site; everything else is uniform (V1 => v2=false, no crypto context).
///
/// Go frp compat: applies the post-handshake read deadline (30s,
/// `POST_HANDSHAKE_READ_TIMEOUT` — deliberately longer than Go's 10s
/// connReadTimeout, see v2_handshake.rs) to the first message to prevent
/// slow/malicious clients from holding connections open.
pub(crate) async fn dispatch_v1_message(
    mut io: IoStream,
    state: std::sync::Arc<AppState>,
    addr: Option<std::net::SocketAddr>,
    incoming: Option<frp_core::mux::IncomingStreams>,
    visitor_addr: Option<String>,
    deadline: tokio::time::Instant,
) {
    match tokio::time::timeout_at(deadline, frp_core::protocol::read_msg_v1(&mut io)).await {
        Ok(Ok(FrpMessage::Login(login))) => {
            control::handle_control(io, *login, state, addr, incoming, false, None, false).await;
        }
        Ok(Ok(FrpMessage::NewWorkConn(nwc))) => {
            handle_work_conn_inner(io, nwc, state, false, incoming.as_ref()).await;
        }
        Ok(Ok(FrpMessage::NewVisitorConn(nvc))) => {
            handle_visitor_conn_inner(io, nvc, state, false, addr, incoming.as_ref()).await;
        }
        Ok(Ok(FrpMessage::NatHoleVisitor(nhv))) => {
            handle_nat_hole_visitor(io, nhv, state, visitor_addr, false, incoming.as_ref()).await;
        }
        Ok(Ok(other)) => {
            warn!(other = ?other.v1_type_byte(), "Unexpected V1 first message: {:?}", other.v1_type_byte());
        }
        Ok(Err(e)) => {
            warn!(error = %e, "V1 read error: {}", e);
        }
        Err(_elapsed) => {
            warn!("V1 first message read timed out at the post-handshake deadline");
        }
    }
}

// ---------------------------------------------------------------
// Work connection handler
// ---------------------------------------------------------------

/// Validate NewWorkConn credentials (privilege_key + timestamp) for both
/// standalone TCP work connections and yamux-stream work connections.
///
/// Go frp v0.69.1 compat: always attempt work connection auth verification.
/// Go's RegisterWorkConn unconditionally calls AuthVerifier.VerifyNewWorkConn
/// — the verifier decides whether to enforce based on additional_auth_scopes.
///
/// When "NewWorkConns" is NOT in the scope, we skip verification only if no
/// privilege_key was sent (backward compat). If a key IS present, it must be
/// valid — this catches invalid credentials even when the scope is not
/// configured. When the scope IS set, a privilege_key is always required.
#[instrument(skip(state), fields(run_id = %run_id))]
pub(crate) async fn validate_new_work_conn_auth(
    msg: &msg::NewWorkConn,
    run_id: &str,
    state: &AppState,
) -> Result<(), String> {
    let nwc_auth_scope = state
        .reloadable
        .read_ok()
        .additional_auth_scopes
        .iter()
        .any(|s| s == "NewWorkConns");
    let has_key = msg
        .privilege_key
        .as_deref()
        .map(|k| !k.is_empty())
        .unwrap_or(false);

    if !has_key && !nwc_auth_scope {
        // No key sent and scope does not require it — skip auth.
        return Ok(());
    }
    if let Some(ref verifier) = state.oidc.verifier {
        let expected_sub = state
            .oidc
            .subjects
            .read()
            .await
            .get(run_id)
            .map(|(subject, _)| subject.clone())
            .unwrap_or_default();
        verifier
            .verify_new_work_conn(msg.privilege_key.as_deref().unwrap_or(""), &expected_sub)
            .await
    } else {
        let auth_cfg = state.reloadable.read_ok().auth_cfg.clone();
        auth_cfg.resolve_token().and_then(|token| {
            auth_cfg
                .validate_login_with_token(&token, msg.privilege_key.as_deref(), msg.timestamp)
                .map(|_| ())
        })
    }
}

/// Run the NewWorkConn plugin hook. Returns `Err(reason)` if a plugin
/// rejects the connection, `Ok(Some(mutated))` when a plugin replaced the
/// message with its mutated content, `Ok(None)` when no plugin mutated it
/// (or none are configured).
///
/// Both work-conn paths (dispatch.rs standalone TCP, control/mod.rs yamux
/// stream) carry the full `NewWorkConn` message — Go's RegisterWorkConn
/// payload is always `{user, NewWorkConn msg}`.
#[instrument(skip(state, cancel), fields(run_id = %run_id))]
pub(crate) async fn run_new_work_conn_plugin_with_msg(
    msg: &msg::NewWorkConn,
    run_id: &str,
    state: &AppState,
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<Option<msg::NewWorkConn>, crate::plugin::NotifyError> {
    // Skip payload construction entirely when no NewWorkConn plugin is
    // configured (the default) — every work conn / yamux stream used to build
    // a full json! Value just for the notify loop.
    if !state.plugin_manager.has_op("new_work_conn") {
        return Ok(None);
    }
    // Go pkg/plugin/server/types.go NewWorkConnContent: `user` object +
    // the flat NewWorkConn msg (run_id, timestamp, privilege_key).
    let user_info = state.plugin_manager.user_info(run_id).unwrap_or_default();
    let nwc_content = serde_json::json!({
        "user": user_info,
        "run_id": run_id,
        "timestamp": msg.timestamp,
        "privilege_key": msg.privilege_key.clone(),
    });
    let ret = state
        .plugin_manager
        .notify_cancellable("new_work_conn", nwc_content, cancel)
        .await?;
    match ret {
        // Go parity (server/service.go:878-885): on success
        // `newMsg = &retContent.NewWorkConn` — the plugin's mutated content
        // REPLACES the message, and auth verifies the mutation.
        // `apply_plugin_mutation` mirrors Go handleMutableContent
        // (manager.go:75-96): `unchange:false` + content decoded into a
        // FRESH zero-value struct — fields the plugin omits are zeroed, not
        // preserved. Fail closed on an undecodable mutation.
        Some(mutated) => crate::plugin::apply_plugin_mutation(msg, mutated)
            .map(Some)
            .map_err(crate::plugin::NotifyError::Rejected),
        None => Ok(None),
    }
}

/// Handle an incoming work connection. Go frp v0.71.0 `RegisterWorkConn`
/// ordering (server/service.go:852-888): run_id present → wire-protocol
/// match → NewWorkConn plugin hook (may REPLACE the message) → auth on the
/// mutated message → route the IoStream to the control handler via
/// InternalMsg.
#[instrument(skip(stream, state, incoming), fields(run_id = %msg.run_id.clone().unwrap_or_default()))]
pub(crate) async fn handle_work_conn_inner(
    mut stream: IoStream,
    mut msg: msg::NewWorkConn,
    state: Arc<AppState>,
    v2: bool,
    incoming: Option<&frp_core::mux::IncomingStreams>,
) {
    let run_id = match &msg.run_id {
        Some(id) => id.clone(),
        None => {
            warn!("NewWorkConn without run_id, ignoring");
            // Go parity (F2): a rejected work conn gets a StartWorkConn
            // error frame before the close, so the client's control loop
            // learns why (server/service.go:512-522).
            control::reply_work_conn_rejection(
                &mut stream,
                v2,
                state.detailed_errors_to_client,
                "no client control found for run id []".to_string(),
            )
            .await;
            return;
        }
    };

    // Go frp v0.71.0 RegisterWorkConn (server/service.go:849-888): the
    // control lookup happens FIRST — a work conn for an unregistered run_id
    // is rejected before the plugin hook runs, so plugins are never invoked
    // for garbage run_ids (Go's GetByID returns early with a warn + error).
    // Extract only what the handler consumes (wire protocol bool + the
    // mpsc::Sender) from one Ref — the old full-ControlTx clone (two Strings
    // + two Arc bumps) per work conn was pure waste, and the Ref itself must
    // be dropped before the send().await below (round-3 server finding 6).
    let (ctl_wire_v2, ctl_tx, ctl_cancel) = {
        let Some(ctl) = state.run_id_to_ctl_tx.get(&run_id) else {
            warn!(run_id = %run_id, "no client control found for run id [{}]", run_id);
            // Go parity (F2): reject with a StartWorkConn error frame
            // (Go GetByID miss → RegisterWorkConn err → reply, service.go:512-522).
            control::reply_work_conn_rejection(
                &mut stream,
                v2,
                state.detailed_errors_to_client,
                format!("no client control found for run id [{run_id}]"),
            )
            .await;
            return;
        };
        (ctl.wire_v2, ctl.tx.clone(), ctl.ctl_cancel.clone())
    };

    // Go frp v0.71.0: the work connection's wire protocol must match the
    // control session it references ("work connection wire protocol
    // mismatch"). A mixed-protocol work conn would be misparsed by the
    // control's frame reader.
    if ctl_wire_v2 != v2 {
        warn!(
            run_id = %run_id,
            work_wire = if v2 { "v2" } else { "v1" },
            control_wire = if ctl_wire_v2 { "v2" } else { "v1" },
            "Work conn wire protocol mismatch for run_id {} (work={}, control={}); rejecting",
            run_id,
            if v2 { "v2" } else { "v1" },
            if ctl_wire_v2 { "v2" } else { "v1" }
        );
        // Go parity (F2): error frame before close (Go text "work
        // connection wire protocol mismatch: got %s want %s").
        control::reply_work_conn_rejection(
            &mut stream,
            v2,
            state.detailed_errors_to_client,
            format!(
                "work connection wire protocol mismatch: got {} want {}",
                if v2 { "v2" } else { "v1" },
                if ctl_wire_v2 { "v2" } else { "v1" }
            ),
        )
        .await;
        return;
    }

    // NewWorkConn plugin hook — Go parity: runs BEFORE auth and may
    // REPLACE the message (`newMsg = &retContent.NewWorkConn`), so a
    // plugin that rewrites privilege_key/timestamp changes what auth
    // validates. Control-enabled plugins can also reject; control/server
    // teardown cancels in-flight HTTP calls immediately.
    match run_new_work_conn_plugin_with_msg(&msg, &run_id, &state, &ctl_cancel).await {
        Ok(Some(mutated)) => msg = mutated,
        Ok(None) => {}
        Err(crate::plugin::NotifyError::Cancelled) => {
            debug!(run_id = %run_id, "NewWorkConn plugin hook cancelled");
            return;
        }
        Err(crate::plugin::NotifyError::Rejected(reason)) => {
            warn!(run_id = %run_id, reason = %reason, "NewWorkConn plugin hook rejected: {}", reason);
            // Go parity (F2): plugin rejection → StartWorkConn error frame.
            control::reply_work_conn_rejection(
                &mut stream,
                v2,
                state.detailed_errors_to_client,
                reason,
            )
            .await;
            return;
        }
    }

    // Auth verifies the (possibly plugin-mutated) message.
    if let Err(e) = validate_new_work_conn_auth(&msg, &run_id, &state).await {
        warn!(run_id = %run_id, error = %e, "Work conn auth failed for run_id {}: {}", run_id, e);
        // Go parity (F2): auth failure → StartWorkConn error frame before
        // close (Go VerifyNewWorkConn err → RegisterWorkConn err → reply).
        control::reply_work_conn_rejection(
            &mut stream,
            v2,
            state.detailed_errors_to_client,
            e.to_string(),
        )
        .await;
        return;
    }

    if let Some(inc) = incoming {
        inc.disarm_pre_login_timeout();
    }

    // Use send().await: a dropped NewWorkConn leaves the proxy
    // without a work connection until the control handler times out
    // and requests a new one. Backpressure is correct — but bounded
    // (audit H3): a control handler that stops draining its channel
    // must not pin this task + fd + permit forever; after
    // CTL_SEND_TIMEOUT the work conn drops and the control side
    // re-requests.
    match tokio::time::timeout(
        crate::state::CTL_SEND_TIMEOUT,
        ctl_tx.send(InternalMsg::NewWorkConn(stream)),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            warn!(run_id = %run_id, "Control handler for {} has gone away", run_id);
            // Go parity (F2): a work conn whose control is gone gets a
            // StartWorkConn error frame (Go: "client control for run id
            // [...] is no longer current", control.go RegisterWorkConn),
            // not a silent close. Recover the stream from the send error —
            // tokio mpsc hands the payload back on a closed channel.
            if let InternalMsg::NewWorkConn(mut recovered) = err.0 {
                control::reply_work_conn_rejection(
                    &mut recovered,
                    v2,
                    state.detailed_errors_to_client,
                    format!("client control for run id [{run_id}] is no longer current"),
                )
                .await;
            }
        }
        Err(_elapsed) => {
            // The timed-out send future owns the stream and drops it on
            // cancel, so no reply is possible here — documented divergence
            // (Go blocks on workConnCh with no timeout; frp-rs bounds the
            // wait at CTL_SEND_TIMEOUT and the control handler re-requests).
            warn!(run_id = %run_id, "NewWorkConn delivery for {} timed out; dropping work conn", run_id);
        }
    }
}

#[cfg(test)]
mod visitor_admission_tests {
    use super::*;

    #[test]
    fn legacy_visitor_without_run_id_uses_empty_identity_admission() {
        // Go v0.70.1: empty run_id falls back to identity "" and the normal
        // owner/allow-users check, so an owner-less unrestricted proxy admits.
        assert!(visitor_user_allowed("", "", &[]));
        assert!(visitor_user_allowed("", "", &["*".to_string()]));
        assert!(!visitor_user_allowed("", "", &["alice".to_string()]));
        assert!(!visitor_user_allowed("", "owner", &[]));
    }
}

#[cfg(test)]
mod nat_hole_visitor_bounded_send_tests {
    use super::*;
    use crate::control::proxy_ops::unregister_generation_tests::{proxy_info, test_state};

    /// F14 (audit round 8): the step-6 provider NatHoleResp hand-off must be
    /// bounded by CTL_SEND_TIMEOUT like its siblings — NewWorkConn
    /// (dispatch.rs ~1262), VisitorConn (~314), and step-2's own
    /// NatHoleSidOnWorkConn send (5s, ~637). Pre-fix the `.send().await` at
    /// step 6 was unbounded: a provider control handler that stopped
    /// draining its 1024-cap channel parked the flow task + visitor fd +
    /// session forever — step-3's NAT_HOLE_TIMEOUT only bounds the
    /// NatHoleClient wait, and step-7's report wait is never reached, so no
    /// timer ever fires on the wedged send.
    #[tokio::test(start_paused = true)]
    async fn provider_resp_send_times_out_on_full_ctl_channel() {
        let state = test_state();
        // XTCP proxy under run_id "run-1" with a shared secret.
        let mut info = proxy_info("xtcp-proxy", "xtcp", "run-1", None, 1);
        info.sk = Some("secret-sk".into());
        state
            .proxy_manager
            .register("run-1".into(), info)
            .await
            .unwrap();
        assert_eq!(
            state
                .proxy_manager
                .get_run_id("xtcp-proxy")
                .await
                .as_deref(),
            Some("run-1")
        );

        // Provider control handle. A drain task consumes EXACTLY step-2's
        // NatHoleSidOnWorkConn (the flow needs one free slot for it), then
        // exits — leaving the channel permanently full for step-6's
        // NatHoleResp, exactly like a control handler that stops draining.
        let (ctl_tx, mut ctl_rx) = tokio::sync::mpsc::channel::<InternalMsg>(8);
        state.run_id_to_ctl_tx.insert(
            "run-1".to_string(),
            crate::state::ControlTx {
                tx: ctl_tx.clone(),
                mux_shutdown: None,
                session_close: None,
                client_addr: None,
                login_time: std::time::Instant::now(),
                login_time_unix: 0,
                pool_stats: Arc::new(crate::state::PoolStats::default()),
                user: String::new(),
                control_id: 1,
                udp_packet_codec: String::new(),
                wire_v2: false,
                superseded: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                ctl_cancel: tokio_util::sync::CancellationToken::new(),
            },
        );
        let (step2_tx, step2_rx) = oneshot::channel::<()>();
        let drain = tokio::spawn(async move {
            // First message on the channel is step-2's NatHoleSidOnWorkConn.
            let first = ctl_rx.recv().await;
            assert!(matches!(
                first,
                Some(InternalMsg::NatHoleSidOnWorkConn { .. })
            ));
            let _ = step2_tx.send(());
            // Park holding the receiver: never read again (the channel must
            // stay FULL for the step-6 bounded send to time out) but never
            // drop it either — dropping closes the channel and the fillers
            // below would fail with SendError instead of filling it. The
            // test runtime tears the task down at shutdown.
            tokio::time::sleep(Duration::from_secs(120)).await;
        });

        // Visitor end of the TCP pair; the server end becomes the session's
        // visitor_writer. The peer socket is held open (v_resp is small and
        // the kernel send buffer absorbs it without a reader).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let _visitor_peer = client;

        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let visitor_msg = msg::NatHoleVisitor {
            transaction_id: "sid-f14-1".into(),
            proxy_name: "xtcp-proxy".into(),
            pre_check: false,
            protocol: None,
            sign_key: Some(frp_core::auth::generate_token("secret-sk", ts)),
            timestamp: Some(ts),
            mapped_addrs: None,   // empty => classify errs => fallback arm
            assisted_addrs: None, // (both sides still produce a c_resp)
        };

        let state2 = state.clone();
        let flow = tokio::spawn(async move {
            handle_nat_hole_visitor(
                IoStream::Tcp(server),
                visitor_msg,
                state2,
                None,
                false,
                None,
            )
            .await;
        });

        // Wait for step-2's NatHoleSidOnWorkConn to be consumed, then fill the
        // channel to capacity so step-6's NatHoleResp send has no slot.
        step2_rx.await.unwrap();
        for i in 0..8 {
            ctl_tx
                .send(InternalMsg::NatHoleSidOnWorkConn {
                    sid: format!("filler-{i}"),
                    proxy_name: "xtcp-proxy".into(),
                })
                .await
                .unwrap();
        }
        assert_eq!(ctl_tx.capacity(), 0);

        // Deliver the provider's NatHoleClient (STUN addrs) as the control
        // handler would — fires the session notify so the flow reaches the
        // step-6 send.
        state
            .xtcp
            .nat_hole
            .handle_client(msg::NatHoleClient {
                transaction_id: "provider-tx".into(),
                proxy_name: "xtcp-proxy".into(),
                sid: Some("sid-f14-1".into()),
                protocol: None,
                mapped_addrs: Some(vec!["1.2.3.4:1000".into(), "5.6.7.8:2000".into()]),
                assisted_addrs: None,
                visitor_addr: None,
            })
            .await;

        // Advance past CTL_SEND_TIMEOUT (15s). Pre-fix the flow parks on the
        // full channel forever; post-fix the bounded send fires, the session
        // is expired, and the flow task completes.
        tokio::time::advance(crate::state::CTL_SEND_TIMEOUT + Duration::from_secs(5)).await;
        // Let the woken flow task run its cleanup to completion before
        // asserting (advance returns without a final scheduler yield).
        tokio::time::advance(crate::state::CTL_SEND_TIMEOUT + Duration::from_secs(5)).await;
        // advance() returns before tasks woken at the advanced time have
        // completed their cleanup polls — yield until the flow task's final
        // poll (session removal + reader drop) has run.
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            flow.is_finished(),
            "F14: step-6 NatHoleResp send must be bounded by CTL_SEND_TIMEOUT — \
             a wedged provider control handler must not park the flow task + \
             visitor fd + session forever"
        );
        assert!(
            state.xtcp.nat_hole.sessions.is_empty(),
            "F14: session must be expired after the bounded send times out"
        );

        drain.abort();
        flow.abort();
        let _ = drain.await;
        let _ = flow.await;
        drop(_visitor_peer);
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_peer_reply_work_conn_rejection_is_bounded() {
        let (_client_io, server_io) = tokio::io::duplex(8);
        let mut io = IoStream::SshChannel(Box::new(server_io));
        let task = tokio::spawn(async move {
            control::reply_work_conn_rejection(
                &mut io,
                false,
                true,
                "invalid NewWorkConn".to_string(),
            )
            .await;
        });

        tokio::task::yield_now().await;
        assert!(
            !task.is_finished(),
            "write must block while peer stops reading"
        );

        tokio::time::advance(Duration::from_secs(6)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            task.is_finished(),
            "reply_work_conn_rejection must abort after the 5s write bound"
        );
        drop(_client_io);
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_peer_visitor_rejection_write_is_bounded() {
        let state = test_state();
        let (_client_io, server_io) = tokio::io::duplex(8);
        let io = IoStream::SshChannel(Box::new(server_io));
        let msg = msg::NewVisitorConn {
            proxy_name: "missing-stcp".into(),
            sign_key: Some("bad".into()),
            timestamp: Some(0),
            use_encryption: None,
            use_compression: None,
            run_id: None,
        };

        let task = tokio::spawn(async move {
            handle_visitor_conn_inner(io, msg, state, false, None, None).await;
        });

        tokio::task::yield_now().await;
        assert!(
            !task.is_finished(),
            "visitor rejection write must block while peer stops reading"
        );

        tokio::time::advance(PRE_LOGIN_WRITE_TIMEOUT + Duration::from_secs(1)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            task.is_finished(),
            "handle_visitor_conn_inner must bound rejection writes at PRE_LOGIN_WRITE_TIMEOUT"
        );
        drop(_client_io);
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_peer_nat_hole_rejection_write_is_bounded() {
        let state = test_state();
        let (_client_io, server_io) = tokio::io::duplex(8);
        let io = IoStream::SshChannel(Box::new(server_io));
        let nhv = msg::NatHoleVisitor {
            transaction_id: "tx-stalled".into(),
            proxy_name: "missing-xtcp".into(),
            pre_check: false,
            protocol: None,
            sign_key: None,
            timestamp: None,
            mapped_addrs: None,
            assisted_addrs: None,
        };

        let task = tokio::spawn(async move {
            handle_nat_hole_visitor(io, nhv, state, None, false, None).await;
        });

        tokio::task::yield_now().await;
        assert!(
            !task.is_finished(),
            "NatHoleVisitor rejection write must block while peer stops reading"
        );

        tokio::time::advance(PRE_LOGIN_WRITE_TIMEOUT + Duration::from_secs(1)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            task.is_finished(),
            "handle_nat_hole_visitor must bound rejection writes at PRE_LOGIN_WRITE_TIMEOUT"
        );
        drop(_client_io);
    }
}
