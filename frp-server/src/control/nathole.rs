//! XTCP NAT hole punch handlers for the control connection select! loop.
//!
//! Handles InternalMsg forwarding (WriteNatHoleSid/Resp/Report, NatHoleSidOnWorkConn,
//! VnetPacketForward) and FrpMessage dispatch (NatHoleClient, NatHoleSid, NatHoleResp,
//! NatHoleReport, NatHoleVisitor, NewVisitorConn) plus VNet route management.

use std::sync::atomic::Ordering;
#[cfg(feature = "vnet")]
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::sync::oneshot;
use tokio::time::{Duration, Instant};
use tracing::{debug, info, warn};

use frp_core::msg::{self, FrpMessage};

use crate::lock::RwLockExt;
use crate::nathole::NAT_HOLE_TIMEOUT;
use crate::service::InternalMsg;

use super::pool;
use super::pool::MAX_PENDING_REQUESTS;
use super::{write_ctl_msg, ControlContext, ControlState};

// ── InternalMsg handlers ────────────────────────────────────────────

/// Write NatHoleSid to the visitor via the control channel.
pub(crate) async fn handle_write_sid<W: AsyncWriteExt + Unpin>(
    ctx: &ControlContext,
    _ctl: &mut ControlState,
    writer: &mut W,
    sid: String,
) {
    debug!(sid = %sid, "Writing NatHoleSid to visitor via control channel for {}", sid);
    let forward = FrpMessage::NatHoleSid(msg::NatHoleSid {
        sid: Some(sid),
        ..Default::default()
    });
    if let Err(e) = write_ctl_msg(writer, &forward, ctx.v2).await {
        warn!(error = %e, "Failed to write NatHoleSid to visitor: {}", e);
    }
}

/// Write NatHoleResp to the visitor via the control channel.
pub(crate) async fn handle_write_resp<W: AsyncWriteExt + Unpin>(
    ctx: &ControlContext,
    _ctl: &mut ControlState,
    writer: &mut W,
    resp: msg::NatHoleResp,
) {
    debug!(transaction_id = %resp.transaction_id, "Writing NatHoleResp to visitor via control channel for {}", resp.transaction_id);
    let forward = FrpMessage::NatHoleResp(Box::new(resp));
    if let Err(e) = write_ctl_msg(writer, &forward, ctx.v2).await {
        warn!(error = %e, "Failed to write NatHoleResp to visitor: {}", e);
    }
}

/// Write NatHoleReport to the visitor via the control channel.
pub(crate) async fn handle_write_report<W: AsyncWriteExt + Unpin>(
    ctx: &ControlContext,
    _ctl: &mut ControlState,
    writer: &mut W,
    sid: String,
) {
    debug!(sid = %sid, "Writing NatHoleReport to visitor via control channel for {}", sid);
    let forward = FrpMessage::NatHoleReport(msg::NatHoleReport {
        sid: Some(sid),
        success: false,
    });
    if let Err(e) = write_ctl_msg(writer, &forward, ctx.v2).await {
        warn!(error = %e, "Failed to write NatHoleReport to visitor: {}", e);
    }
}

/// Handle NatHoleSidOnWorkConn: deliver a NatHoleSid to the provider on a
/// pooled work connection, or queue + ReqWorkConn if pool is empty.
pub(crate) async fn handle_sid_on_work_conn<W: AsyncWriteExt + Unpin>(
    ctx: &mut ControlContext,
    ctl: &mut ControlState,
    writer: &mut W,
    sid: String,
    proxy_name: String,
) -> Result<(), ()> {
    debug!(sid = %sid, proxy_name = %proxy_name, "Sending NatHoleSid {} for proxy {} to provider on work conn", sid, proxy_name);
    if let Some(entry) = ctl.work_pool.pop_front() {
        let mut work_conn = entry.conn;
        ctx.state.pool.hits.fetch_add(1, Ordering::Relaxed);
        ctx.pool_stats
            .pool_size
            .store(ctl.work_pool.len() as i64, Ordering::Relaxed);
        // Look up proxy flags for StartWorkConn (encryption/compression propagation)
        let (use_enc, use_comp, sk) = ctx
            .state
            .proxy_manager
            .get(&proxy_name)
            .await
            .map(|p| (p.use_encryption, p.use_compression, p.sk.clone()))
            .unwrap_or((false, false, None));
        pool::write_start_work_conn_with_nat_hole_sid(
            &mut work_conn,
            &pool::NatHoleWorkConnParams {
                proxy_name: &proxy_name,
                use_enc,
                use_comp,
                sk: sk.as_deref(),
                sid: &sid,
                v2: ctx.v2,
                context: " on work conn",
            },
        )
        .await;
        // Replenish the work connection pool only when it drops below the
        // client-requested size; let surplus late arrivals drain
        // (Go frp #5662 GetWorkConn).
        let replace = ctl.work_pool.len() < ctx.pool_count;
        if replace {
            if let Err(e) = super::write_req_work_conn(writer, ctx.v2).await {
                warn!(error = %e, "Failed to send ReqWorkConn for NatHoleSid pool replenish: {}", e);
                return Err(());
            }
        }
        pool::note_refill(ctx, ctl, replace);
        // Connection consumed — Go frp doesn't reuse after NatHoleSid.
        drop(work_conn);
    } else {
        ctx.state.pool.misses.fetch_add(1, Ordering::Relaxed);
        // No pooled work conn — request one, queue sid.
        debug!(sid = %sid, "No pooled work conn for NatHoleSid {}, requesting via ReqWorkConn", sid);
        // The queued sid owns one active-request token until served/expired.
        ctl.active_work_conn_requests += 1;
        if let Err(e) = super::write_req_work_conn(writer, ctx.v2).await {
            warn!(error = %e, "Failed to send ReqWorkConn for NatHoleSid: {}", e);
            ctl.active_work_conn_requests = ctl.active_work_conn_requests.saturating_sub(1);
            return Err(());
        }
        ctl.pending_nat_hole_sids
            .push_back((sid, proxy_name, Instant::now()));
        // Bounded queue (finding 3): same cap + oldest-evict as
        // pending_requests (pool::MAX_PENDING_REQUESTS). A flood of
        // NatHoleSids with no work conns available would otherwise grow
        // the queue until the loop-top expiry prunes it.
        if ctl.pending_nat_hole_sids.len() > MAX_PENDING_REQUESTS {
            tracing::warn!(
                pending = %ctl.pending_nat_hole_sids.len(),
                "pending_nat_hole_sids queue full (>{MAX_PENDING_REQUESTS}), dropping oldest"
            );
            if ctl.pending_nat_hole_sids.pop_front().is_some() {
                pool::finish_work_conn_request(ctx, ctl, true);
            }
        }
    }
    Ok(())
}

/// Forward a VNet packet to the client via the control channel.
#[cfg(feature = "vnet")]
pub(crate) async fn handle_vnet_packet_forward<W: AsyncWriteExt + Unpin>(
    ctx: &ControlContext,
    _ctl: &mut ControlState,
    writer: &mut W,
    proxy_name: Arc<str>,
    data: Arc<str>,
) {
    let pkt = FrpMessage::VnetPacket(msg::VnetPacket {
        proxy_name: proxy_name.to_string(),
        data: data.to_string(),
    });
    if let Err(e) = write_ctl_msg(writer, &pkt, ctx.v2).await {
        warn!(error = %e, "Failed to forward VnetPacket: {}", e);
    }
}

/// Forward a VNet route advertisement to the client via the control channel.
#[cfg(feature = "vnet")]
pub(crate) async fn handle_vnet_route_advertise_forward<W: AsyncWriteExt + Unpin>(
    ctx: &ControlContext,
    _ctl: &mut ControlState,
    writer: &mut W,
    adv: msg::VnetRouteAdvertise,
) {
    let forward = FrpMessage::VnetRouteAdvertise(adv);
    if let Err(e) = write_ctl_msg(writer, &forward, ctx.v2).await {
        warn!(error = %e, "Failed to forward VnetRouteAdvertise: {}", e);
    }
}

/// Forward a VNet route removal to the client via the control channel.
#[cfg(feature = "vnet")]
pub(crate) async fn handle_vnet_route_remove_forward<W: AsyncWriteExt + Unpin>(
    ctx: &ControlContext,
    _ctl: &mut ControlState,
    writer: &mut W,
    rem: msg::VnetRouteRemove,
) {
    let forward = FrpMessage::VnetRouteRemove(rem);
    if let Err(e) = write_ctl_msg(writer, &forward, ctx.v2).await {
        warn!(error = %e, "Failed to forward VnetRouteRemove: {}", e);
    }
}

// ── FrpMessage handlers ─────────────────────────────────────────────

/// Handle NatHoleClient from the provider: forward to NAT hole coordinator.
pub(crate) async fn handle_nat_hole_client(
    ctx: &ControlContext,
    _ctl: &mut ControlState,
    _writer: &mut (impl AsyncWriteExt + Unpin),
    client_msg: msg::NatHoleClient,
) {
    debug!(
        transaction_id = %client_msg.transaction_id,
        mapped_addrs = ?client_msg.mapped_addrs,
        "Received NatHoleClient from provider: txn={}, addrs={:?}",
        client_msg.transaction_id, client_msg.mapped_addrs
    );
    ctx.state.xtcp.nat_hole.handle_client(client_msg).await;
}

/// Handle NatHoleSid from the provider: relay the SID to the visitor.
pub(crate) async fn handle_nat_hole_sid(
    ctx: &ControlContext,
    _ctl: &mut ControlState,
    _writer: &mut (impl AsyncWriteExt + Unpin),
    sid_msg: msg::NatHoleSid,
) {
    debug!(sid = ?sid_msg.sid, "Received NatHoleSid from provider: {:?}", sid_msg.sid);
    if let Some(ref sid) = sid_msg.sid {
        // Try control-channel path first (Go frp compat).
        if ctx.state.xtcp.nat_hole.forward_sid_via_ctl(sid).await {
            debug!(sid = %sid, "Forwarded NatHoleSid via control channel for {}", sid);
        } else if let Some(mut accept_writer) = ctx.state.xtcp.nat_hole.take_writer(sid).await {
            // Fallback: accept-loop writer path
            let forward = FrpMessage::NatHoleSid(msg::NatHoleSid {
                sid: Some(sid.clone()),
                ..Default::default()
            });
            if write_ctl_msg(&mut accept_writer, &forward, ctx.v2)
                .await
                .is_ok()
            {
                debug!(sid = %sid, "Forwarded NatHoleSid to visitor for session {}", sid);
            } else {
                warn!(sid = %sid, "Failed to write NatHoleSid to visitor for session {}", sid);
            }
            ctx.state
                .xtcp
                .nat_hole
                .return_writer(sid, accept_writer)
                .await;
        } else {
            warn!(sid = %sid, "NatHoleSid for unknown session {}", sid);
        }
    }
}

/// Handle NatHoleResp from the provider: relay to visitor.
pub(crate) async fn handle_nat_hole_resp(
    ctx: &ControlContext,
    _ctl: &mut ControlState,
    _writer: &mut (impl AsyncWriteExt + Unpin),
    resp_msg: msg::NatHoleResp,
) {
    debug!(transaction_id = %resp_msg.transaction_id, error = ?resp_msg.error, candidate_addrs = ?resp_msg.candidate_addrs, "Received NatHoleResp from provider: txn={}, error={:?}, candidates={:?}",
        resp_msg.transaction_id, resp_msg.error, resp_msg.candidate_addrs);
    // Relay provider's NAT hole response to visitor.
    // Go frp XTCP compat: visitor needs provider's candidate addresses
    // for TCP simultaneous open.
    let tid = &resp_msg.transaction_id;
    // Try accept-writer path first (cheap: take_writer takes &str, no clones needed).
    // A session has either a writer OR a ctl_tx (never both), so the order
    // doesn't change behavior — exactly one path will succeed.
    if let Some(mut accept_writer) = ctx.state.xtcp.nat_hole.take_writer(tid).await {
        let forward = FrpMessage::NatHoleResp(Box::new(msg::NatHoleResp {
            transaction_id: tid.clone(),
            error: resp_msg.error.clone(),
            sid: resp_msg.sid.clone(),
            protocol: resp_msg.protocol.clone(),
            candidate_addrs: resp_msg.candidate_addrs.clone(),
            assisted_addrs: resp_msg.assisted_addrs.clone(),
            detect_behavior: resp_msg.detect_behavior.clone(),
        }));
        // Accept-loop writer broken — visitor will time out and retry
        let _ = write_ctl_msg(&mut accept_writer, &forward, ctx.v2).await;
        ctx.state
            .xtcp
            .nat_hole
            .return_writer(tid, accept_writer)
            .await;
    } else if ctx
        .state
        .xtcp
        .nat_hole
        .forward_nat_hole_resp_via_ctl(
            tid,
            resp_msg.error.clone(),
            resp_msg.sid.clone(),
            resp_msg.protocol.clone(),
            resp_msg.candidate_addrs.clone(),
            resp_msg.assisted_addrs.clone(),
            resp_msg.detect_behavior.clone(),
        )
        .await
    {
        debug!(tid = %tid, "Forwarded NatHoleResp via control channel for {}", tid);
    } else {
        warn!(tid = %tid, "NatHoleResp for unknown session {}", tid);
    }
    // Signal the session so handle_nat_hole_visitor wakes up.
    // Go frp v0.69.1 sends NatHoleResp (type 'm') from provider
    // with its discovered addresses. We store them as if they
    // arrived via NatHoleClient so the accept-loop path can
    // build the combined NatHoleResp for both sides.
    ctx.state
        .xtcp
        .nat_hole
        .handle_client(msg::NatHoleClient {
            sid: resp_msg.sid.clone().or_else(|| Some(tid.clone())),
            transaction_id: tid.clone(),
            proxy_name: String::new(),
            protocol: resp_msg.protocol.clone(),
            mapped_addrs: resp_msg.candidate_addrs.clone(),
            assisted_addrs: resp_msg.assisted_addrs.clone(),
            visitor_addr: None,
        })
        .await;
}

/// Handle NatHoleReport from the provider: forward to visitor + complete session.
pub(crate) async fn handle_nat_hole_report(
    ctx: &ControlContext,
    _ctl: &mut ControlState,
    _writer: &mut (impl AsyncWriteExt + Unpin),
    report_msg: msg::NatHoleReport,
) {
    debug!(sid = ?report_msg.sid, "Received NatHoleReport from provider: {:?}", report_msg.sid);
    if let Some(ref sid) = report_msg.sid {
        // Try control-channel path first (Go frp compat).
        if !ctx.state.xtcp.nat_hole.forward_report_via_ctl(sid).await {
            // Fallback: accept-loop writer path
            if let Some(mut accept_writer) = ctx.state.xtcp.nat_hole.take_writer(sid).await {
                let forward = FrpMessage::NatHoleReport(msg::NatHoleReport {
                    sid: Some(sid.clone()),
                    success: report_msg.success,
                });
                // Accept-loop writer broken — visitor will time out and retry
                let _ = write_ctl_msg(&mut accept_writer, &forward, ctx.v2).await;
            }
        }
        ctx.state.xtcp.nat_hole.complete(sid).await;
    }
}

/// Handle NewVisitorConn on the control channel: visitor registration with auth.
pub(crate) async fn handle_new_visitor_conn<W: AsyncWriteExt + Unpin>(
    ctx: &ControlContext,
    _ctl: &mut ControlState,
    writer: &mut W,
    nvc: msg::NewVisitorConn,
    login_user: &str,
) {
    debug!(proxy_name = %nvc.proxy_name, "NewVisitorConn on control channel: proxy='{}'", nvc.proxy_name);
    // Visitor registration on the control connection.
    // Rust frpc sends NewVisitorConn on control before sending
    // NatHoleVisitor for XTCP hole punching. Go frps v0.69.1
    // responds with ReqWorkConn but we send NewVisitorConnResp
    // with no error — the visitor just needs acknowledgment.
    let sign_key = nvc.sign_key.unwrap_or_default();
    let timestamp = nvc.timestamp.unwrap_or(0);

    // Validate timestamp freshness (replay attack prevention). A MISSING
    // timestamp skips the window — same semantics as control Login — so
    // legacy/Go clients that omit it are not rejected. A present ts=0 is
    // still validated (and rejected as stale).
    let auth_timeout = ctx
        .state
        .reloadable
        .read_ok()
        .auth_cfg
        .authentication_timeout;
    let ts_fresh = if nvc.timestamp.is_none() {
        Ok(())
    } else {
        frp_core::auth::validate_timestamp_freshness(timestamp, auth_timeout)
    };

    // Validate proxy exists and sign_key matches.
    // Uses constant-time comparison (verify_token) instead of
    // plain string == to prevent timing side-channel attacks.
    let ok = if let Some(proxy_info) = ctx
        .state
        .proxy_manager
        .get(&nvc.proxy_name)
        .await
        .filter(|p| matches!(p.proxy_type.as_str(), "stcp" | "xtcp" | "sudp"))
    {
        // allow_users check on control channel: match Path A
        // (accept loop) semantics. Empty = owner-only (Go frp compat);
        // if both owner and visitor have no user (empty string),
        // they are the same identity and access is allowed.
        let user_ok = crate::handlers::visitor_user_allowed(
            login_user,
            &proxy_info.user,
            &proxy_info.allow_users,
        );
        if !user_ok {
            warn!(proxy_name = %nvc.proxy_name, "NewVisitorConn on ctl: user denied for proxy '{}'", nvc.proxy_name);
            false
        } else {
            match proxy_info.sk.as_deref().filter(|s| !s.is_empty()) {
                Some(sk) => {
                    // Verify the token first, freshness second: an
                    // unauthenticated caller must not learn whether the
                    // timestamp window was exceeded.
                    if !frp_core::auth::verify_token(sk, timestamp, &sign_key) {
                        warn!(proxy_name = %nvc.proxy_name, "NewVisitorConn on ctl: auth mismatch for proxy '{}'", nvc.proxy_name);
                        false
                    } else if let Err(e) = &ts_fresh {
                        warn!(proxy_name = %nvc.proxy_name, error = %e, "NewVisitorConn on ctl: timestamp stale for proxy '{}'", nvc.proxy_name);
                        false
                    } else {
                        true
                    }
                }
                None => {
                    // No sk configured — Go frp parity: admit the visitor;
                    // the owner/allow_users check above still applies. Warn
                    // when the proxy is open to anonymous frps clients.
                    if proxy_info.allow_users.is_empty() && proxy_info.user.is_empty() {
                        warn!(proxy_name = %nvc.proxy_name, "NewVisitorConn on ctl: proxy '{}' has no sk and no visitor authorization — anyone with frps access can connect (configure secret_key or allow_users)", nvc.proxy_name);
                    }
                    true
                }
            }
        }
    } else {
        // Without ProxyInfo the owner/allow_users policy is unknown. A shared
        // secret alone is not an authenticated user identity, so fail closed.
        false
    };

    if ok {
        info!(proxy_name = %nvc.proxy_name, "Visitor '{}' registered on control channel for proxy '{}'",
            nvc.proxy_name, nvc.proxy_name);
        // Go frps v0.69.1 compat: respond with ReqWorkConn.
        // Rust frpc control.rs register_visitor() treats
        // ReqWorkConn as success (just like Go frps does).
        // Write failure — peer disconnected, non-recoverable at this point
        let _ = super::write_req_work_conn(writer, ctx.v2).await;
    } else {
        warn!(proxy_name = %nvc.proxy_name, "NewVisitorConn auth failed on control channel for proxy '{}'",
            nvc.proxy_name);
        let resp = FrpMessage::NewVisitorConnResp(msg::NewVisitorConnResp {
            proxy_name: nvc.proxy_name.clone(),
            error: Some("auth failed".into()),
        });
        // Write failure — peer disconnected, non-recoverable at this point
        let _ = write_ctl_msg(writer, &resp, ctx.v2).await;
    }
}

/// Handle NatHoleVisitor on the control channel: full auth + session creation
/// + spawn NAT analysis task.
#[allow(clippy::too_many_lines)]
pub(crate) async fn handle_nat_hole_visitor_on_ctl<W: AsyncWriteExt + Unpin>(
    ctx: &mut ControlContext,
    _ctl: &mut ControlState,
    writer: &mut W,
    nhv: msg::NatHoleVisitor,
    login_user: &str,
) -> Result<(), ()> {
    debug!(proxy_name = %nhv.proxy_name, transaction_id = %nhv.transaction_id, "NatHoleVisitor on control channel: proxy='{}', txn='{}'",
        nhv.proxy_name, nhv.transaction_id);
    let transaction_id = nhv.transaction_id.clone();
    let proxy_name = nhv.proxy_name.clone();

    // Validate proxy exists and capture info for auth. Go checks
    // proxy-exists in BOTH branches with the same literal — precheck
    // (controller.go:159) and full path (:187).
    let proxy_info = match ctx
        .state
        .proxy_manager
        .get(&proxy_name)
        .await
        .filter(|p| p.proxy_type == "xtcp")
    {
        Some(info) => info,
        None => {
            let resp = FrpMessage::NatHoleResp(Box::new(msg::NatHoleResp {
                transaction_id: transaction_id.clone(),
                error: Some(format!("xtcp server for [{proxy_name}] doesn't exist")),
                ..Default::default()
            }));
            // Write failure — peer disconnected, non-recoverable at this point
            let _ = write_ctl_msg(writer, &resp, ctx.v2).await;
            return Ok(());
        }
    };

    // Enforce allow_users on pre_check (Go frp controller.go:154-167).
    // Empty allow_users is normalized to owner-only via `visitor_user_allowed`;
    // pre_check verifies existence + user access before any sign_key/session work.
    if nhv.pre_check {
        if !crate::handlers::visitor_user_allowed(
            login_user,
            &proxy_info.user,
            &proxy_info.allow_users,
        ) {
            // Go controller.go:163: ONE literal for both the owner-only and
            // the allow-list denial (Go's empty-allowUsers case was already
            // normalized to [owner] at registration).
            warn!(proxy_name = %proxy_name, user = %login_user, "NatHoleVisitor pre_check denied for user '{}' on proxy '{}'", login_user, proxy_name);
            let resp = FrpMessage::NatHoleResp(Box::new(msg::NatHoleResp {
                transaction_id: transaction_id.clone(),
                error: Some(format!(
                    "xtcp visitor user [{login_user}] not allowed for [{proxy_name}]"
                )),
                ..Default::default()
            }));
            // Write failure — peer disconnected, non-recoverable at this point
            let _ = write_ctl_msg(writer, &resp, ctx.v2).await;
            return Ok(());
        }
        debug!(proxy_name = %proxy_name, user = %login_user, "NatHoleVisitor pre_check on ctl channel: proxy='{}' OK", proxy_name);
        let resp = FrpMessage::NatHoleResp(Box::new(msg::NatHoleResp {
            transaction_id: transaction_id.clone(),
            error: None,
            ..Default::default()
        }));
        // Write failure — peer disconnected, non-recoverable at this point
        let _ = write_ctl_msg(writer, &resp, ctx.v2).await;
        return Ok(());
    }

    // Full path: verify sign_key if the proxy has a shared secret (Go
    // controller.go:189-191 — ConstantTimeEqString(m.SignKey,
    // GetAuthKey(sk, ts))), then enforce `allow_users` (Go v0.72.1 #5656).
    // Uses constant-time comparison (verify_token). A missing sign_key fails
    // the Go equality just like a wrong one, so both arms carry the same Go
    // literal.
    let sign_key = nhv.sign_key.as_deref().unwrap_or("");
    let timestamp = nhv.timestamp.unwrap_or(0);
    match proxy_info.sk.as_deref().filter(|s| !s.is_empty()) {
        Some(sk) => {
            if sign_key.is_empty() {
                warn!(proxy_name = %proxy_name, "NatHoleVisitor: missing sign_key for protected proxy '{}'", proxy_name);
                let resp = FrpMessage::NatHoleResp(Box::new(msg::NatHoleResp {
                    transaction_id: transaction_id.clone(),
                    error: Some(format!("xtcp connection of [{proxy_name}] auth failed")),
                    ..Default::default()
                }));
                // Write failure — peer disconnected, non-recoverable at this point
                let _ = write_ctl_msg(writer, &resp, ctx.v2).await;
                return Ok(());
            }
            if !frp_core::auth::verify_token(sk, timestamp, sign_key) {
                warn!(proxy_name = %proxy_name, "NatHoleVisitor auth failed on ctl for proxy '{}'", proxy_name);
                let resp = FrpMessage::NatHoleResp(Box::new(msg::NatHoleResp {
                    transaction_id: transaction_id.clone(),
                    error: Some(format!("xtcp connection of [{proxy_name}] auth failed")),
                    ..Default::default()
                }));
                // Write failure — peer disconnected, non-recoverable at this point
                let _ = write_ctl_msg(writer, &resp, ctx.v2).await;
                return Ok(());
            }
            // Freshness only when the client sent a timestamp (a MISSING
            // timestamp skips the window for legacy/Go parity; a present
            // ts=0 is validated and rejected as stale).
            //
            // Rust-only hardening: Go controller.go:189-191 accepts any
            // timestamp (ConstantTimeEqString only, no window); a
            // clock-skewed Go frpc beyond authentication_timeout is rejected
            // here but admitted by Go frps.
            if nhv.timestamp.is_some() {
                let auth_timeout = ctx
                    .state
                    .reloadable
                    .read_ok()
                    .auth_cfg
                    .authentication_timeout;
                if let Err(freshness_err) =
                    frp_core::auth::validate_timestamp_freshness(timestamp, auth_timeout)
                {
                    warn!(proxy_name = %proxy_name, error = %freshness_err, "NatHoleVisitor on ctl: timestamp stale for proxy '{}'", proxy_name);
                    let resp = FrpMessage::NatHoleResp(Box::new(msg::NatHoleResp {
                        transaction_id: transaction_id.clone(),
                        error: Some(freshness_err),
                        ..Default::default()
                    }));
                    // Write failure — peer disconnected, non-recoverable at this point
                    let _ = write_ctl_msg(writer, &resp, ctx.v2).await;
                    return Ok(());
                }
            }
            debug!(proxy_name = %proxy_name, "NatHoleVisitor auth OK (constant-time) on ctl for proxy '{}'", proxy_name);
        }
        None => {
            // No sk configured: allow_users gate below still enforces
            // owner/allow-list membership. Warn when open to anonymous clients.
            if proxy_info.allow_users.is_empty() && proxy_info.user.is_empty() {
                warn!(proxy_name = %proxy_name, "NatHoleVisitor: proxy '{}' has no sk and no visitor authorization — anyone with frps access can connect (configure secret_key or allow_users)", proxy_name);
            }
        }
    }

    // Enforce allow_users on the full session path too (Go frp v0.72.1 #5656),
    // AFTER sign_key verification so an attacker without the proxy's secret key
    // cannot probe the allowlist from this path.
    if !crate::handlers::visitor_user_allowed(login_user, &proxy_info.user, &proxy_info.allow_users)
    {
        warn!(
            proxy_name = %proxy_name,
            user = %login_user,
            "NatHoleVisitor denied for user '{}' on proxy '{}'",
            login_user,
            proxy_name
        );
        let resp = FrpMessage::NatHoleResp(Box::new(msg::NatHoleResp {
            transaction_id: transaction_id.clone(),
            error: Some(format!(
                "xtcp visitor user [{login_user}] not allowed for [{proxy_name}]"
            )),
            ..Default::default()
        }));
        let _ = write_ctl_msg(writer, &resp, ctx.v2).await;
        return Ok(());
    }

    // Reuse provider run_id from the single ProxyInfo snapshot
    let provider_run_id = if proxy_info.run_id.is_empty() {
        // Rust-only arm — Go sends no response here (session timeout at
        // controller.go:215-220).
        let resp = FrpMessage::NatHoleResp(Box::new(msg::NatHoleResp {
            transaction_id: transaction_id.clone(),
            error: Some("provider offline".into()),
            ..Default::default()
        }));
        // Write failure — peer disconnected, non-recoverable at this point
        let _ = write_ctl_msg(writer, &resp, ctx.v2).await;
        return Ok(());
    } else {
        proxy_info.run_id.clone()
    };

    let provider_ctl = ctx
        .state
        .run_id_to_ctl_tx
        .get(&provider_run_id)
        .map(|v| v.tx.clone());
    let provider_ctl = match provider_ctl {
        Some(ctl) => ctl,
        None => {
            // Rust-only arm — Go sends no response here (session timeout at
            // controller.go:215-220).
            let resp = FrpMessage::NatHoleResp(Box::new(msg::NatHoleResp {
                transaction_id: transaction_id.clone(),
                error: Some("provider disconnected".into()),
                ..Default::default()
            }));
            // Write failure — peer disconnected, non-recoverable at this point
            let _ = write_ctl_msg(writer, &resp, ctx.v2).await;
            return Ok(());
        }
    };

    // Create session via control-channel path
    let (session, report_rx) = match ctx
        .state
        .xtcp
        .nat_hole
        .create_session_with_ctl(
            transaction_id.clone(),
            proxy_name.clone(),
            nhv.clone(),
            ctx.internal_tx.clone(),
        )
        .await
    {
        Ok(s) => s,
        Err(e) => {
            warn!(error = %e, "NatHole session creation failed: {}", e);
            return Ok(());
        }
    };

    // Set up notify channel BEFORE sending to provider
    let notify_rx = {
        let mut guard = session.notify_ch.lock().await;
        let (tx, rx) = oneshot::channel();
        *guard = Some(tx);
        rx
    };

    // Send NatHoleSid to provider ON A WORK CONNECTION (Go frp compat).
    if provider_ctl
        .try_send(InternalMsg::NatHoleSidOnWorkConn {
            sid: transaction_id.clone(),
            proxy_name: proxy_name.clone(),
        })
        .is_err()
    {
        warn!(provider_run_id = %provider_run_id, "Provider for run_id {} has gone away", provider_run_id);
        ctx.state.xtcp.nat_hole.remove(&transaction_id).await;
        return Ok(());
    }

    // Spawn task for full Go-compat analysis flow.
    // Waits for provider's NatHoleClient on control, runs NAT analysis,
    // and sends NatHoleResp to both sides.
    let nat_hole = ctx.state.xtcp.nat_hole.clone();
    let visitor_tx = ctx.internal_tx.clone();
    let provider_tx = provider_ctl.clone();
    let tid = transaction_id.clone();
    let visitor_msg = nhv.clone();
    let _proxy = proxy_name.clone();
    tokio::spawn(async move {
        // Wait for provider's NatHoleClient with STUN addresses
        let client_received =
            tokio::time::timeout(Duration::from_secs(NAT_HOLE_TIMEOUT), notify_rx).await;

        if client_received.is_err() {
            warn!(tid = %tid, "NatHole ctl session {}: timeout waiting for provider", tid);
            nat_hole.remove(&tid).await;
            return;
        }

        // Shard lookup clones the Arc and releases the shard lock before the
        // per-session `client_msg` lock is awaited.
        let client_msg_opt = match nat_hole.sessions.get(&tid).await {
            Some(s) => s.client_msg.lock().await.take(),
            None => None,
        };
        let client_msg = match client_msg_opt {
            Some(m) => m,
            None => {
                warn!(tid = %tid, "NatHole ctl session {}: no client msg", tid);
                nat_hole.remove(&tid).await;
                return;
            }
        };

        let client_mapped = client_msg.mapped_addrs.unwrap_or_default();
        let client_assisted = client_msg.assisted_addrs.unwrap_or_default();
        let visitor_mapped = visitor_msg.mapped_addrs.unwrap_or_default();
        let visitor_assisted = visitor_msg.assisted_addrs.unwrap_or_default();

        // Classify NAT features
        use crate::nathole::classify;
        use crate::nathole::controller as nathole_ctrl;
        let visitor_local_ips = classify::parse_ips(&visitor_assisted);
        let client_local_ips = classify::parse_ips(&client_assisted);
        debug!(
            tid = %tid,
            v_mapped = ?visitor_mapped,
            v_assisted = ?visitor_assisted,
            c_mapped = ?client_mapped,
            "XTCP: classify inputs"
        );
        let v_feature = classify::classify_nat_feature(&visitor_mapped, &visitor_local_ips).ok();
        let c_feature = classify::classify_nat_feature(&client_mapped, &client_local_ips).ok();
        debug!(tid = %tid, v_feature = ?v_feature, c_feature = ?c_feature, "XTCP: classify results");

        // Run analysis and build responses
        let analysis_index;
        let (v_resp, c_resp) = if let (Some(ref vf), Some(ref cf)) = (&v_feature, &c_feature) {
            let key = nathole_ctrl::gen_analysis_key(cf, vf, &client_mapped, &visitor_mapped);
            // `with_session` keeps the shard read lock for this synchronous
            // std-Mutex write (same window the old table read lock covered).
            nat_hole
                .sessions
                .with_session(&tid, |s| {
                    *s.analysis_key.lock().unwrap_or_else(|e| e.into_inner()) = Some(key.clone());
                })
                .await;
            let (mode, index, c_behavior, v_behavior) =
                nat_hole.analyzer.get_recommend_behaviors(&key, cf, vf);
            analysis_index = Some(index);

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

            let v_resp =
                nathole_ctrl::build_nat_hole_response(nathole_ctrl::NatHoleResponseParams {
                    transaction_id: tid.clone(),
                    sid: tid.clone(),
                    protocol: visitor_msg.protocol.clone(),
                    mode,
                    candidate_addrs: client_mapped.clone(),
                    assisted_addrs: client_assisted.clone(),
                    behavior: v_behavior,
                    read_timeout_ms: v_read_timeout,
                    ports_difference: cf.ports_difference,
                });
            // Use visitor's protocol in c_resp so the provider
            // knows which transport to use (Go frp compat:
            // provider reads NatHoleResp.protocol to decide
            // KCP vs TCP). If empty, Go falls back to TCP
            // which is incompatible with visitor's KCP.
            let protocol_for_provider = visitor_msg
                .protocol
                .clone()
                .or_else(|| client_msg.protocol.clone());
            let c_resp =
                nathole_ctrl::build_nat_hole_response(nathole_ctrl::NatHoleResponseParams {
                    transaction_id: client_msg.transaction_id.clone(),
                    sid: tid.clone(),
                    protocol: protocol_for_provider,
                    mode,
                    candidate_addrs: visitor_mapped.clone(),
                    assisted_addrs: visitor_assisted.clone(),
                    behavior: c_behavior,
                    read_timeout_ms: c_read_timeout,
                    ports_difference: vf.ports_difference,
                });
            (v_resp, Some(c_resp))
        } else {
            analysis_index = None;
            let v_resp = msg::NatHoleResp {
                transaction_id: tid.clone(),
                error: None,
                sid: Some(tid.clone()),
                protocol: visitor_msg.protocol.clone(),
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
            let protocol_for_provider2 = visitor_msg
                .protocol
                .clone()
                .or_else(|| client_msg.protocol.clone());
            let c_resp = msg::NatHoleResp {
                transaction_id: client_msg.transaction_id.clone(),
                error: None,
                sid: Some(tid.clone()),
                protocol: protocol_for_provider2,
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

        // Store v_resp, NAT features, and selected_index on
        // session for analyzer feedback in handle_report
        // (C15, C16). The accept-loop path stores these in
        // handlers.rs; the Go frp compat control-path did not,
        // so report_success always used index=0 with no features.
        // Shard lookup clones the Arc and releases the shard lock before the
        // per-session locks below are awaited.
        if let Some(s) = nat_hole.sessions.get(&tid).await {
            *s.v_resp.lock().await = Some(v_resp.clone());
            *s.selected_index.lock().await = analysis_index;
            if let Some(ref vf) = v_feature {
                *s.v_nat_feature.lock().await = Some(vf.clone());
            }
            if let Some(ref cf) = c_feature {
                *s.c_nat_feature.lock().await = Some(cf.clone());
            }
        }

        // Go frp dev compat: if the visitor has the "sender" role, wait 1s
        // before sending NatHoleResp. This gives the sender time to complete
        // STUN and start sending detect messages before the receiver gets
        // the response and starts detecting. Without this delay, hole punch
        // may fail in certain NAT configurations.
        if v_resp
            .detect_behavior
            .as_ref()
            .is_some_and(|db| db.role.as_deref() == Some("sender"))
        {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }

        // Send NatHoleResp to visitor via control channel.
        // send().await: backpressure is correct — silently
        // dropping NatHoleResp would permanently hang the
        // visitor (protocol-critical message).
        if let Err(e) = visitor_tx
            .send(InternalMsg::WriteNatHoleResp {
                transaction_id: v_resp.transaction_id.clone(),
                error: v_resp.error.clone(),
                sid: v_resp.sid.clone(),
                protocol: v_resp.protocol.clone(),
                candidate_addrs: v_resp.candidate_addrs.clone(),
                assisted_addrs: v_resp.assisted_addrs.clone(),
                detect_behavior: v_resp.detect_behavior.clone(),
            })
            .await
        {
            warn!(error = %e, "failed to send NatHoleResp to visitor via control channel");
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

        // Send NatHoleResp to provider via control channel
        if let Some(ref cr) = c_resp {
            if let Err(e) = provider_tx
                .send(InternalMsg::WriteNatHoleResp {
                    transaction_id: cr.transaction_id.clone(),
                    error: cr.error.clone(),
                    sid: cr.sid.clone(),
                    protocol: cr.protocol.clone(),
                    candidate_addrs: cr.candidate_addrs.clone(),
                    assisted_addrs: cr.assisted_addrs.clone(),
                    detect_behavior: cr.detect_behavior.clone(),
                })
                .await
            {
                warn!(error = %e, "failed to send NatHoleResp to provider via control channel");
            }
        }

        // Wait for report.
        // Go frp v0.69.1 compat: sleep ReadTimeoutMs + 30000ms after sending
        // NatHoleResp to keep the session alive for hole-punch completion and
        // NatHoleReport. Use a dynamic timeout from the provider's detect_behavior.
        let wait_ms = c_resp
            .as_ref()
            .and_then(|cr| cr.detect_behavior.as_ref())
            .map(|db| (db.read_timeout_ms.max(0) as u64) + 30000)
            .unwrap_or(30000);
        match tokio::time::timeout(Duration::from_millis(wait_ms), report_rx).await {
            Ok(Ok(_)) => debug!(tid = %tid, "NatHole ctl session {}: completed", tid),
            Ok(Err(_)) | Err(_) => {
                debug!(tid = %tid, "NatHole ctl session {}: cleanup", tid);
                nat_hole.remove(&tid).await;
            }
        }
    });

    Ok(())
}

// ── VNet FrpMessage handlers ────────────────────────────────────────

/// Store a VNet route advertisement.
///
/// Ownership guard, liveness-aware: the first run_id to advertise a
/// `(virtual_net, subnet)` key owns that route. A different run_id claiming the
/// same key while the original owner is still online must not silently
/// overwrite it (one live client hijacking another client's subnet routing) —
/// refuse the takeover, warn, and leave the route and peers untouched. But if
/// the owner's control connection is gone (its run_id is absent from
/// `run_id_to_ctl_tx`), the owner is dead and its stale route must not lock out
/// a restarted client: run_id persists only within a process, so a crashed
/// client restarts with a fresh run_id and re-advertises its subnet once at
/// startup — it would be refused until the dead route is reaped. Allow that
/// takeover: log it, then insert + broadcast normally. Same run_id
/// re-advertising (clients carry run_id over reconnects, Go frp `previousRunID`)
/// is a normal update and always proceeds.
#[cfg(feature = "vnet")]
/// Per-run_id cap on accepted vnet route advertisements (round 10 HIGH).
/// Without a cap, an authenticated client can grow `vnet_routes` unboundedly
/// and each advertisement is broadcast to every peer in the net — every peer
/// with a local TUN then runs an `ip route add` subprocess for the fake
/// subnet (K advertisements × M peers = K×M fork/execs and attacker-chosen
/// subnets injected into peers' kernel routing tables).
pub(crate) const MAX_VNET_ROUTES_PER_CLIENT: usize = 64;

/// Reject default-route / near-default hijack prefixes before they reach
/// peers' kernel routing tables (via `ip route add` targeting the tun
/// device).
///
/// A broad prefix here is an authenticated-net escalation: a malicious or
/// compromised vnet member advertising `0.0.0.0/0` (or the `0.0.0.0/1` +
/// `128.0.0.0/1` pair that together cover all IPv4, or the `::/1` +
/// `8000::/1` pair for IPv6) redirects a peer's ENTIRE outbound traffic
/// into the TUN.
///
/// Membership checks gate WHO may advertise, not WHAT — so the prefix
/// itself is validated here as defense-in-depth (the client-side
/// `valid_cidr` also rejects these prefixes).
#[cfg(feature = "vnet")]
pub(crate) fn is_route_hijack_prefix(subnet: &str) -> bool {
    let Some((_ip, prefix)) = subnet.split_once('/') else {
        return false;
    };
    let Ok(len) = prefix.parse::<u8>() else {
        return false;
    };
    // `/0` is the clearest form of default-route hijack (both families).
    // ANY `/1` is the same attack split in two — a non-canonical base is
    // the identical network once the route table masks it (`10.0.0.0/1`
    // ≡ `0.0.0.0/1`, `200.0.0.0/1` ≡ `128.0.0.0/1`, zero-padded IPv6 ≡
    // `::/1`), so the pole-string check was bypassable (round-17 review,
    // both finders). The per-client cap of 64 routes bounds how many
    // prefixes one peer can install — and 64 × `/6` covers exactly
    // 2^32 (v4) / 2^128 (v6), the ENTIRE address family — so any prefix
    // ≤ `/6` is a full default-route-equivalent hijack within the cap
    // (round-18 review; `10.0.0.0/2` in the old test was itself such a
    // 2^30-coverage attack). Legitimate vnet routes (RFC1918 /8-/12,
    // ULA /8) are all ≥ `/8`.
    len <= 6
}

#[cfg(feature = "vnet")]
pub(crate) async fn handle_vnet_route_advertise(
    ctx: &ControlContext,
    _ctl: &mut ControlState,
    _writer: &mut (impl AsyncWriteExt + Unpin),
    adv: msg::VnetRouteAdvertise,
) {
    let vn = adv.virtual_net.clone().unwrap_or_default();

    // Defense-in-depth (route-hijack MED): reject default/near-default
    // prefixes BEFORE any membership accounting — a vnet member must not
    // be able to add `0.0.0.0/0` to peers' kernel routing tables even when
    // it legitimately holds a membership in the net.
    if is_route_hijack_prefix(&adv.subnet) {
        warn!(
            run_id = %ctx.run_id,
            virtual_net = %vn,
            subnet = %adv.subnet,
            "vnet route advertise refused: hijack prefix (default /0 or its /1 split)"
        );
        return;
    }
    // Membership guard (round 10 HIGH): the advertiser must hold a vnet
    // proxy registered in `vn`. `control_txs_in_vnet` derives broadcast
    // membership from `vnet_routes`, so without this check any
    // authenticated control can advertise subnets for a virtual net it
    // does not belong to, reaching that net's real peers.
    //
    // Empty-net normalization (HIGH fix): the server stores an empty
    // virtual_net as None (proxy_ops.rs NewProxy), while the wire default
    // is "" — compare through `unwrap_or("")` so default-net proxies match
    // default-net advertisements. The old `as_deref() == Some(vn.as_str())`
    // made None == Some("") always false and refused every default-net
    // advertise.
    //
    // Default-net visitor path: a client whose only membership is a
    // `virtual_net` visitor registers no proxy of its own (its tunnel
    // targets a peer's provider proxy), and frpc sends every virtual_net
    // visitor's host-route advertisement with virtual_net: None
    // (frp-client vnet.rs). The server cannot observe visitors —
    // NewVisitorConn carries no plugin-type field and there is no
    // per-control visitor registry — so a default-net advertisement of a
    // HOST ROUTE (/32 or /128, the visitor's destinationIP shape) is
    // admitted without a proxy, as long as the advertiser holds no
    // named-net vnet proxy (a named-net member must not inject
    // default-net routes). Wide-subnet default-net ads still require a
    // default-net vnet proxy; the per-client 64-route cap bounds the
    // round-10 fork/exec blast radius in every net.
    //
    // DESIGN PREMISE (tighten in sync): the proxy-less host-route
    // admission above is justified ONLY by the server's inability to
    // observe visitors — NewVisitorConn carries no plugin-type field, so
    // a visitor-only client is indistinguishable from a bare control.
    // Future code that adds a per-control visitor registry MUST tighten
    // this logic in the same change: host-route admission must then also
    // require the advertiser to hold an actual visitor (or vnet proxy) in
    // the default net, or the round-14 HIGH guard relaxes back into an
    // injection hole.
    let (owns_vnet_proxy, owns_named_net_proxy) = {
        let proxies = ctx.state.proxy_manager.list_client(&ctx.run_id).await;
        (
            proxies
                .iter()
                .any(|p| p.proxy_type == "vnet" && p.virtual_net.as_deref().unwrap_or("") == vn),
            proxies.iter().any(|p| {
                p.proxy_type == "vnet" && !p.virtual_net.as_deref().unwrap_or("").is_empty()
            }),
        )
    };
    let is_host_route = adv.subnet.ends_with("/32") || adv.subnet.ends_with("/128");
    let membership_ok =
        owns_vnet_proxy || (vn.is_empty() && !owns_named_net_proxy && is_host_route);
    if !membership_ok {
        warn!(
            run_id = %ctx.run_id,
            virtual_net = %vn,
            subnet = %adv.subnet,
            proxy_name = %adv.proxy_name,
            "vnet route advertise refused: run_id holds no membership in virtual_net '{vn}'"
        );
        return;
    }
    let key = (vn.clone(), adv.subnet.clone());
    {
        let mut routes = ctx.state.vnet_routes.write().await;
        // Route-count cap: reject new keys once this client owns the cap.
        // Re-advertising an already-owned key stays allowed (normal update).
        if !routes.contains_key(&key) {
            // Precomputed per-run_id route count — O(1), no table scan.
            let owned = routes.run_route_count(&ctx.run_id);
            if owned >= MAX_VNET_ROUTES_PER_CLIENT {
                warn!(
                    run_id = %ctx.run_id,
                    virtual_net = %vn,
                    subnet = %adv.subnet,
                    owned,
                    "vnet route advertise refused: per-client route cap ({MAX_VNET_ROUTES_PER_CLIENT}) reached"
                );
                return;
            }
        }
        if let Some((owner_run_id, owner_proxy)) = routes.get(&key) {
            if owner_run_id != &ctx.run_id {
                // Liveness check: a route is only "owned" while its owner's
                // control connection is alive. A dead owner (crashed client that
                // restarted with a fresh run_id) must not block the reclaiming of
                // its stale route — allow the takeover instead.
                let owner_alive = ctx
                    .state
                    .run_id_to_ctl_tx
                    .contains_key(owner_run_id.as_str());
                if owner_alive {
                    warn!(
                        run_id = %ctx.run_id,
                        virtual_net = %vn,
                        subnet = %adv.subnet,
                        proxy_name = %adv.proxy_name,
                        owner_run_id = %owner_run_id,
                        owner_proxy = %owner_proxy,
                        "vnet route advertise refused: subnet already owned by a live run_id"
                    );
                    return;
                }
                warn!(
                    run_id = %ctx.run_id,
                    virtual_net = %vn,
                    subnet = %adv.subnet,
                    proxy_name = %adv.proxy_name,
                    owner_run_id = %owner_run_id,
                    owner_proxy = %owner_proxy,
                    "vnet route advertise: taking over subnet from dead run_id"
                );
            }
        }
        routes.insert(key, (ctx.run_id.clone(), adv.proxy_name.clone()));
    }
    info!(
        proxy_name = %adv.proxy_name,
        subnet = %adv.subnet,
        "vnet route advertised: {} → {}",
        adv.subnet, adv.proxy_name
    );
    ctx.state
        .broadcast_vnet_route_advertise(&ctx.run_id, &adv)
        .await;
}

/// Look up target proxy and forward a VNet packet via internal message.
#[cfg(feature = "vnet")]
pub(crate) async fn handle_vnet_packet(
    ctx: &ControlContext,
    _ctl: &mut ControlState,
    _writer: &mut (impl AsyncWriteExt + Unpin),
    pkt: msg::VnetPacket,
) {
    // Isolation + visitor resolution in ONE read guard.
    //
    // Both answers come from the pre-grouped indexes on `VnetRoutes`
    // (`source_allowed` = "source owns a route in some vnet where a route
    // named `proxy_name` lives"; `visitor_route_target` = "smallest
    // (vnet, run_id) owner of that name among the source's vnets"), so this
    // is a handful of hash lookups with no clone of the table — the previous
    // shape took the lock twice and scanned the table (O(n²)) per packet.
    // The returned run_id is an `Arc<str>` refcount bump, so the visitor
    // branch below clones nothing either.
    //
    // Snapshot note: the old code re-read the table after `proxy_manager.get`
    // awaited, so the visitor target could reflect a route registered during
    // that await. Using one coherent snapshot means such a race drops (or
    // delivers) a single packet against a slightly earlier view — the same
    // class of race, resolved consistently instead of split across two
    // different table states.
    let (source_allowed, visitor_target) = {
        let routes = ctx.state.vnet_routes.read().await;
        (
            routes.source_allowed(&ctx.run_id, &pkt.proxy_name),
            routes.visitor_route_target(&ctx.run_id, &pkt.proxy_name),
        )
    };
    if !source_allowed {
        debug!(
            run_id = %ctx.run_id,
            proxy_name = %pkt.proxy_name,
            "vnet packet dropped: source run_id is not in the target route's virtual net"
        );
        return;
    }
    // Look up the target control connection and forward the packet.
    //
    // Proxy path: `proxy_manager.get` returns an `Arc<ProxyInfo>` whose run_id
    // we borrow directly (no String clone) to index `run_id_to_ctl_tx`. If the
    // same client owns a registered proxy it handles the packet locally and
    // does not need a control-conn echo. Visitor path: not a proxy, so resolve
    // virtual_net visitor routes advertised over the control connection
    // (visitor name → advertising client) and deliver the packet back to that
    // client's control connection. The resolution is scoped to virtual nets
    // the source participates in, so it agrees with the isolation check above
    // — a same-named visitor in a different vnet is never chosen.
    if let Some(target_info) = ctx.state.proxy_manager.get(&pkt.proxy_name).await {
        if target_info.run_id != ctx.run_id {
            if let Some(ctl_tx) = ctx.state.run_id_to_ctl_tx.get(&target_info.run_id) {
                let _ = ctl_tx.tx.try_send(InternalMsg::VnetPacketForward {
                    proxy_name: Arc::from(pkt.proxy_name.as_str()),
                    data: Arc::from(pkt.data.as_str()),
                });
            }
        }
    } else if let Some(target_run_id) = visitor_target {
        if let Some(ctl_tx) = ctx.state.run_id_to_ctl_tx.get(target_run_id.as_ref()) {
            let _ = ctl_tx.tx.try_send(InternalMsg::VnetPacketForward {
                proxy_name: Arc::from(pkt.proxy_name.as_str()),
                data: Arc::from(pkt.data.as_str()),
            });
        }
    }
}

/// Remove a VNet route.
#[cfg(feature = "vnet")]
pub(crate) async fn handle_vnet_route_remove(
    ctx: &ControlContext,
    _ctl: &mut ControlState,
    _writer: &mut (impl AsyncWriteExt + Unpin),
    rem: msg::VnetRouteRemove,
) {
    let vn = rem.virtual_net.clone().unwrap_or_default();
    let removed = {
        let mut routes = ctx.state.vnet_routes.write().await;
        // Only the run_id that advertised the route may remove it. A stale or
        // replayed remove from an older control must not clobber a newer one.
        // Index lookup instead of a pre-scan of the table.
        let existed = routes.has_route(&ctx.run_id, &vn, &rem.proxy_name);
        routes.retain(|(vn_k, _), (run_id, name)| {
            !(run_id == &ctx.run_id && vn_k == &vn && name == &rem.proxy_name)
        });
        existed
    };
    if !removed {
        debug!(
            proxy_name = %rem.proxy_name,
            "vnet route remove ignored: no matching route for this run_id"
        );
        return;
    }
    info!(proxy_name = %rem.proxy_name, "vnet route removed: {}", rem.proxy_name);
    ctx.state
        .broadcast_vnet_route_remove(&ctx.run_id, &rem)
        .await;
}

// Visitor route resolution now lives on `crate::state::VnetRoutes` as
// `visitor_route_target` (pre-grouped `virtual_net → proxy_name → run_ids`
// index instead of a nested table scan; see that method for the determinism
// rule, which is unchanged: smallest (virtual_net, run_id) wins).

#[cfg(test)]
mod identity_binding_tests {
    #[test]
    fn oidc_keeps_claimed_user_a_even_when_subject_is_b() {
        let identity = super::super::login::authenticated_user(Some("A"), Some("B"));
        assert_eq!(identity, "A");
        assert!(crate::handlers::visitor_user_allowed(
            &identity,
            "A",
            &["A".to_string()]
        ));
        assert!(crate::handlers::visitor_user_allowed(&identity, "A", &[]));
    }

    #[test]
    fn oidc_does_not_substitute_subject_a_for_claimed_user_b() {
        let identity = super::super::login::authenticated_user(Some("B"), Some("A"));
        assert_eq!(identity, "B");
        assert!(!crate::handlers::visitor_user_allowed(
            &identity,
            "owner",
            &["A".to_string()]
        ));
    }

    #[test]
    fn oidc_without_claimed_user_keeps_empty_go_identity() {
        let identity = super::super::login::authenticated_user(None, Some("A"));
        assert_eq!(identity, "");
        assert!(crate::handlers::visitor_user_allowed(&identity, "", &[]));
        assert!(!crate::handlers::visitor_user_allowed(
            &identity,
            "owner",
            &[]
        ));
    }

    #[test]
    fn token_auth_preserves_claimed_user_compatibility() {
        let identity = super::super::login::authenticated_user(Some("A"), None);
        assert_eq!(identity, "A");
        assert!(crate::handlers::visitor_user_allowed(&identity, "A", &[]));
        assert!(crate::handlers::visitor_user_allowed(
            &identity,
            "owner",
            &["A".to_string()]
        ));
    }

    #[cfg(feature = "vnet")]
    #[test]
    fn vnet_visitor_route_resolves_advertising_run_id() {
        use crate::state::VnetRoutes;

        let mut routes = VnetRoutes::new();
        routes.insert(
            (String::new(), "10.0.0.1/32".to_string()),
            ("run-a".to_string(), "vnet-visitor".to_string()),
        );
        routes.insert(
            (String::new(), "10.0.0.0/24".to_string()),
            ("run-b".to_string(), "vnet-proxy-b".to_string()),
        );

        // The source owns a route in the default vnet, so same-vnet visitors
        // resolve; the target route itself counts as the source's membership.
        assert_eq!(
            routes.visitor_route_target("run-a", "vnet-visitor"),
            Some(std::sync::Arc::from("run-a"))
        );
        // Route advertisements from regular vnet proxies also appear in the
        // table; proxy_manager remains the primary resolver for those names.
        assert_eq!(
            routes.visitor_route_target("run-b", "vnet-proxy-b"),
            Some(std::sync::Arc::from("run-b"))
        );
        // A source with no route in the visitor's vnet cannot resolve it.
        assert_eq!(routes.visitor_route_target("run-z", "vnet-visitor"), None);
        assert_eq!(routes.visitor_route_target("run-a", "missing"), None);
        // The isolation gate must agree with the resolution above.
        assert!(routes.source_allowed("run-a", "vnet-visitor"));
        assert!(!routes.source_allowed("run-z", "vnet-visitor"));
        assert!(!routes.source_allowed("run-a", "missing"));
    }

    #[cfg(feature = "vnet")]
    #[test]
    fn vnet_visitor_route_same_name_other_vnet_not_resolved() {
        use crate::state::VnetRoutes;

        let mut routes = VnetRoutes::new();
        // Same visitor name in two virtual nets, advertised by two run_ids.
        routes.insert(
            ("vnet-a".to_string(), "10.0.0.1/32".to_string()),
            ("run-a".to_string(), "visitor".to_string()),
        );
        routes.insert(
            ("vnet-b".to_string(), "10.0.0.1/32".to_string()),
            ("run-b".to_string(), "visitor".to_string()),
        );
        // run-c participates only in vnet-a.
        routes.insert(
            ("vnet-a".to_string(), "10.99.0.0/24".to_string()),
            ("run-c".to_string(), "peer-c".to_string()),
        );

        // run-c must resolve the vnet-a visitor (run-a), never the vnet-b one.
        assert_eq!(
            routes.visitor_route_target("run-c", "visitor"),
            Some(std::sync::Arc::from("run-a"))
        );
        assert!(routes.source_allowed("run-c", "visitor"));
        // A client with no route in either vnet cannot resolve it at all.
        assert_eq!(routes.visitor_route_target("run-z", "visitor"), None);
        assert!(!routes.source_allowed("run-z", "visitor"));
    }

    #[cfg(feature = "vnet")]
    #[test]
    fn vnet_visitor_route_deterministic_when_source_in_multiple_vnets() {
        use crate::state::VnetRoutes;

        let mut routes = VnetRoutes::new();
        // Same visitor name in two virtual nets, advertised by two run_ids.
        routes.insert(
            ("vnet-a".to_string(), "10.0.0.1/32".to_string()),
            ("run-a".to_string(), "visitor".to_string()),
        );
        routes.insert(
            ("vnet-b".to_string(), "10.0.0.1/32".to_string()),
            ("run-b".to_string(), "visitor".to_string()),
        );
        // run-c participates in both vnets, so both visitors are reachable.
        routes.insert(
            ("vnet-a".to_string(), "10.99.0.0/24".to_string()),
            ("run-c".to_string(), "peer-a".to_string()),
        );
        routes.insert(
            ("vnet-b".to_string(), "10.99.0.0/24".to_string()),
            ("run-c".to_string(), "peer-b".to_string()),
        );

        // Both candidates qualify; the result must not depend on HashMap
        // iteration order. The lexicographically smallest vnet wins
        // ("vnet-a" < "vnet-b" → run-a). Repeatedly asserting the same value
        // guards the determinism guarantee.
        for _ in 0..25 {
            assert_eq!(
                routes.visitor_route_target("run-c", "visitor"),
                Some(std::sync::Arc::from("run-a"))
            );
        }
    }
}

#[cfg(all(test, feature = "vnet"))]
mod vnet_route_tests {
    use std::collections::{HashMap, VecDeque};
    use std::sync::Arc;
    use std::time::Instant as StdInstant;

    use tokio::sync::mpsc;
    use tokio::time::{Duration, Instant};

    use frp_core::msg::{self, FrpMessage};
    use frp_core::protocol::read_msg_v1;

    use crate::control::{ControlContext, ControlState};
    use crate::state::{AppState, ControlTx, InternalMsg, PoolStats};

    fn test_state() -> Arc<AppState> {
        let cfg = frp_core::config::ServerConfig::default();
        Arc::new(AppState::new(
            frp_core::auth::AuthConfig::with_token("test-token"),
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

    async fn insert_control(state: &Arc<AppState>, run_id: &str) -> mpsc::Receiver<InternalMsg> {
        let (tx, rx) = mpsc::channel(16);
        state.run_id_to_ctl_tx.insert(
            run_id.to_string(),
            ControlTx {
                tx,
                mux_shutdown: None,
                session_close: None,
                client_addr: None,
                login_time: StdInstant::now(),
                login_time_unix: 0,
                pool_stats: Arc::new(PoolStats::default()),
                user: String::new(),
                control_id: 1,
                udp_packet_codec: String::new(),
                wire_v2: false,
                superseded: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                ctl_cancel: tokio_util::sync::CancellationToken::new(),
            },
        );
        rx
    }

    fn test_context(state: &Arc<AppState>, run_id: &str) -> (ControlContext, ControlState) {
        let (_, run_mu_guard) = state.get_run_mu(run_id);
        let (internal_tx, _internal_rx) = mpsc::channel(16);
        let ctx = ControlContext {
            state: Arc::clone(state),
            pool_stats: Arc::new(PoolStats::default()),
            reloadable: state
                .reloadable
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            v2: false,
            run_id: run_id.to_string(),
            control_id: 1,
            pool_cap: 0,
            pool_count: 0,
            internal_tx,
            peer: None,
            authenticated_user: String::new(),
            udp_packet_codec: String::new(),
            ctl_cancel: tokio_util::sync::CancellationToken::new(),
            _run_mu_guard: run_mu_guard,
        };
        let (retry_tx, retry_rx) = tokio::sync::mpsc::channel(64);
        let ctl = ControlState {
            shutting_down: false,
            shutdown_done: None,
            udp_cancel: tokio_util::sync::CancellationToken::new(),
            udp_cancels: HashMap::new(),
            proxy_cancels: HashMap::new(),
            pending_new_proxy_cancels: HashMap::new(),
            queued_ctl_plugin_hooks: VecDeque::new(),
            next_hook_id: 0,
            bridge_cancel: tokio_util::sync::CancellationToken::new(),
            work_pool: VecDeque::new(),
            pending_requests: VecDeque::new(),
            pending_udp: VecDeque::new(),
            pending_nat_hole_sids: VecDeque::new(),
            active_work_conn_requests: 0,
            refill_after: None,
            listener_handles: HashMap::new(),
            udp_sockets: HashMap::new(),
            last_ping: Instant::now(),
            superseded: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            retry_tx,
            retry_rx,
            reject_sem: std::sync::Arc::new(tokio::sync::Semaphore::new(16)),
        };
        (ctx, ctl)
    }

    /// Register a vnet proxy for `run_id` in `vnet` (`None` = the default
    /// net — the server stores an empty virtual_net as None, proxy_ops.rs
    /// NewProxy normalization). The round-10 membership guard requires the
    /// advertiser to hold one before any route advertise.
    async fn register_vnet_proxy(
        state: &Arc<AppState>,
        run_id: &str,
        name: &str,
        vnet: Option<&str>,
    ) {
        let info = crate::proxy::ProxyInfo {
            name: name.to_string(),
            proxy_type: "vnet".into(),
            run_id: run_id.to_string(),
            control_id: 1,
            remote_port: None,
            sk: None,
            group: None,
            group_key: None,
            local_addr: None,
            use_encryption: false,
            use_compression: false,
            virtual_net: vnet.map(|v| v.to_string()),
            allow_users: Vec::new(),
            proxy_protocol_version: String::new(),
            udp_packet_codec: String::new(),
            response_headers: std::collections::HashMap::new(),
            compiled_response_headers: Default::default(),
            custom_domains: Vec::new(),
            route_by_http_user: String::new(),
            multiplexer: String::new(),
            bandwidth_limit: String::new(),
            bandwidth_limit_mode: String::new(),
            bandwidth_limiter: None,
            user: String::new(),
            user_conn_sem: None,
        };
        state
            .proxy_manager
            .register(run_id.to_string(), info)
            .await
            .unwrap();
    }

    fn assert_advertise_eq(actual: &msg::VnetRouteAdvertise, expected: &msg::VnetRouteAdvertise) {
        assert_eq!(actual.proxy_name, expected.proxy_name);
        assert_eq!(actual.subnet, expected.subnet);
        assert_eq!(actual.virtual_net, expected.virtual_net);
    }

    fn assert_remove_eq(actual: &msg::VnetRouteRemove, expected: &msg::VnetRouteRemove) {
        assert_eq!(actual.proxy_name, expected.proxy_name);
        assert_eq!(actual.virtual_net, expected.virtual_net);
    }

    #[tokio::test]
    async fn advertise_is_recorded_and_forwarded_to_other_online_clients() {
        let state = test_state();
        let mut sender_rx = insert_control(&state, "run-a").await;
        let mut peer_rx = insert_control(&state, "run-b").await;
        register_vnet_proxy(&state, "run-a", "vnet-visitor", Some("vnet-a")).await;
        let (ctx, mut ctl) = test_context(&state, "run-a");
        let adv = msg::VnetRouteAdvertise {
            proxy_name: "vnet-visitor".to_string(),
            subnet: "2001:db8::1/128".to_string(),
            virtual_net: Some("vnet-a".to_string()),
        };

        // Pre-seed run-b with a vnet-a route so the broadcast filter (which
        // only forwards to controls that have a route in the same virtual
        // net) considers run-b a peer; otherwise peer_rx would block forever.
        {
            let mut routes = state.vnet_routes.write().await;
            routes.insert(
                ("vnet-a".to_string(), "10.0.0.0/24".to_string()),
                ("run-b".to_string(), "peer-b".to_string()),
            );
        }

        super::handle_vnet_route_advertise(&ctx, &mut ctl, &mut tokio::io::sink(), adv.clone())
            .await;

        let routes = state.vnet_routes.read().await;
        assert_eq!(
            routes.get(&("vnet-a".to_string(), "2001:db8::1/128".to_string())),
            Some(&("run-a".to_string(), "vnet-visitor".to_string()))
        );
        drop(routes);

        match tokio::time::timeout(Duration::from_secs(5), peer_rx.recv()).await {
            Ok(Some(InternalMsg::VnetRouteAdvertiseForward { msg })) => {
                assert_advertise_eq(&msg, &adv);
            }
            other => panic!("expected forwarded advertise, got {:?}", other),
        }
        assert!(sender_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn advertise_from_different_run_id_cannot_take_over_subnet() {
        let state = test_state();
        let mut owner_rx = insert_control(&state, "run-a").await;
        let mut hijack_rx = insert_control(&state, "run-b").await;
        // Pre-seed the (vnet, subnet) route as owned by run-a.
        {
            let mut routes = state.vnet_routes.write().await;
            routes.insert(
                ("vnet-a".to_string(), "10.0.0.0/24".to_string()),
                ("run-a".to_string(), "owner-proxy".to_string()),
            );
        }
        register_vnet_proxy(&state, "run-b", "hijack-proxy", Some("vnet-a")).await;
        let (ctx, mut ctl) = test_context(&state, "run-b");
        let adv = msg::VnetRouteAdvertise {
            proxy_name: "hijack-proxy".to_string(),
            subnet: "10.0.0.0/24".to_string(),
            virtual_net: Some("vnet-a".to_string()),
        };

        super::handle_vnet_route_advertise(&ctx, &mut ctl, &mut tokio::io::sink(), adv).await;

        // The original owner's route must survive; the takeover is refused.
        let routes = state.vnet_routes.read().await;
        assert_eq!(
            routes.get(&("vnet-a".to_string(), "10.0.0.0/24".to_string())),
            Some(&("run-a".to_string(), "owner-proxy".to_string()))
        );
        drop(routes);

        // Refused takeovers are not broadcast: neither the owner nor the
        // hijacker sees a forwarded advertise.
        assert!(owner_rx.try_recv().is_err());
        assert!(hijack_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn advertise_takes_over_route_whose_owner_is_dead() {
        let state = test_state();
        // run-a owns the route but has NO live control connection (its run_id
        // is absent from run_id_to_ctl_tx — a crashed client's stale route).
        let mut peer_rx = insert_control(&state, "run-c").await;
        // Pre-seed the (vnet, subnet) route as owned by dead run-a, plus a
        // vnet-a route for run-c so the broadcast has a same-vnet peer to reach.
        {
            let mut routes = state.vnet_routes.write().await;
            routes.insert(
                ("vnet-a".to_string(), "10.0.0.0/24".to_string()),
                ("run-a".to_string(), "dead-owner".to_string()),
            );
            routes.insert(
                ("vnet-a".to_string(), "2001:db8::/64".to_string()),
                ("run-c".to_string(), "peer-c".to_string()),
            );
        }
        register_vnet_proxy(&state, "run-b", "new-owner", Some("vnet-a")).await;
        let (ctx, mut ctl) = test_context(&state, "run-b");
        let adv = msg::VnetRouteAdvertise {
            proxy_name: "new-owner".to_string(),
            subnet: "10.0.0.0/24".to_string(),
            virtual_net: Some("vnet-a".to_string()),
        };

        super::handle_vnet_route_advertise(&ctx, &mut ctl, &mut tokio::io::sink(), adv.clone())
            .await;

        // The dead owner's route is taken over by the advertiser.
        let routes = state.vnet_routes.read().await;
        assert_eq!(
            routes.get(&("vnet-a".to_string(), "10.0.0.0/24".to_string())),
            Some(&("run-b".to_string(), "new-owner".to_string()))
        );
        drop(routes);

        // A takeover is a normal advertise: broadcast to same-vnet peers.
        match tokio::time::timeout(Duration::from_secs(5), peer_rx.recv()).await {
            Ok(Some(InternalMsg::VnetRouteAdvertiseForward { msg })) => {
                assert_advertise_eq(&msg, &adv);
            }
            other => panic!("expected forwarded advertise, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn advertise_from_same_run_id_updates_route() {
        let state = test_state();
        register_vnet_proxy(&state, "run-a", "vnet-visitor", Some("vnet-a")).await;
        let (ctx, mut ctl) = test_context(&state, "run-a");
        let adv1 = msg::VnetRouteAdvertise {
            proxy_name: "vnet-visitor".to_string(),
            subnet: "10.0.0.0/24".to_string(),
            virtual_net: Some("vnet-a".to_string()),
        };
        super::handle_vnet_route_advertise(&ctx, &mut ctl, &mut tokio::io::sink(), adv1).await;
        // Re-advertising the same subnet from the same run_id (a reconnect
        // carries run_id over, Go frp previousRunID) is a normal update.
        let adv2 = msg::VnetRouteAdvertise {
            proxy_name: "vnet-visitor-v2".to_string(),
            subnet: "10.0.0.0/24".to_string(),
            virtual_net: Some("vnet-a".to_string()),
        };
        super::handle_vnet_route_advertise(&ctx, &mut ctl, &mut tokio::io::sink(), adv2).await;

        let routes = state.vnet_routes.read().await;
        assert_eq!(
            routes.get(&("vnet-a".to_string(), "10.0.0.0/24".to_string())),
            Some(&("run-a".to_string(), "vnet-visitor-v2".to_string()))
        );
    }

    #[tokio::test]
    async fn advertise_without_vnet_proxy_is_refused() {
        // Round 10 (HIGH): the membership guard — a control that holds no
        // vnet proxy in the advertised virtual net cannot inject routes.
        let state = test_state();
        let mut peer_rx = insert_control(&state, "run-b").await;
        // run-b holds a vnet-a route (so it would receive any broadcast).
        {
            let mut routes = state.vnet_routes.write().await;
            routes.insert(
                ("vnet-a".to_string(), "10.0.0.0/24".to_string()),
                ("run-b".to_string(), "peer-b".to_string()),
            );
        }
        // run-a registers a vnet proxy in a DIFFERENT virtual net.
        register_vnet_proxy(&state, "run-a", "other-net-proxy", Some("vnet-b")).await;
        let (ctx, mut ctl) = test_context(&state, "run-a");
        let adv = msg::VnetRouteAdvertise {
            proxy_name: "other-net-proxy".to_string(),
            subnet: "2001:db8::1/128".to_string(),
            virtual_net: Some("vnet-a".to_string()),
        };

        super::handle_vnet_route_advertise(&ctx, &mut ctl, &mut tokio::io::sink(), adv).await;

        let routes = state.vnet_routes.read().await;
        assert!(
            !routes.contains_key(&("vnet-a".to_string(), "2001:db8::1/128".to_string())),
            "advertise from a run_id without a vnet-a proxy must not register"
        );
        drop(routes);
        assert!(
            peer_rx.try_recv().is_err(),
            "refused advertise must not be broadcast"
        );
    }

    #[tokio::test]
    async fn advertise_in_default_net_with_default_net_proxy_is_accepted_and_broadcast() {
        // HIGH fix: the server stores an empty virtual_net as None
        // (proxy_ops.rs NewProxy) while the wire default is "" — the old
        // `as_deref() == Some("")` guard comparison refused every
        // default-net advertisement. A default-net (virtual_net: None)
        // proxy must satisfy the default-net membership check.
        let state = test_state();
        let mut peer_rx = insert_control(&state, "run-b").await;
        register_vnet_proxy(&state, "run-a", "vnet-proxy", None).await;
        let (ctx, mut ctl) = test_context(&state, "run-a");
        let adv = msg::VnetRouteAdvertise {
            proxy_name: "vnet-proxy".to_string(),
            subnet: "10.0.0.1/32".to_string(),
            virtual_net: None,
        };

        // Pre-seed run-b with a default-net route so the broadcast filter
        // (which only forwards to controls that have a route in the same
        // virtual net — the empty default-net key "") considers run-b a
        // peer; otherwise peer_rx would block forever.
        {
            let mut routes = state.vnet_routes.write().await;
            routes.insert(
                (String::new(), "10.0.0.0/24".to_string()),
                ("run-b".to_string(), "peer-b".to_string()),
            );
        }

        super::handle_vnet_route_advertise(&ctx, &mut ctl, &mut tokio::io::sink(), adv.clone())
            .await;

        let routes = state.vnet_routes.read().await;
        assert_eq!(
            routes.get(&(String::new(), "10.0.0.1/32".to_string())),
            Some(&("run-a".to_string(), "vnet-proxy".to_string()))
        );
        drop(routes);

        match tokio::time::timeout(Duration::from_secs(5), peer_rx.recv()).await {
            Ok(Some(InternalMsg::VnetRouteAdvertiseForward { msg })) => {
                assert_advertise_eq(&msg, &adv);
            }
            other => panic!("expected forwarded advertise, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn advertise_in_default_net_with_named_net_proxy_is_refused() {
        // Default-net membership is not implied by a vnet proxy in a
        // NAMED net: a vnet-b holder cannot inject default-net routes
        // (host routes included) without a default-net proxy.
        let state = test_state();
        let mut peer_rx = insert_control(&state, "run-b").await;
        // run-b holds a default-net route (so it would receive any broadcast).
        {
            let mut routes = state.vnet_routes.write().await;
            routes.insert(
                (String::new(), "10.0.0.0/24".to_string()),
                ("run-b".to_string(), "peer-b".to_string()),
            );
        }
        // run-a registers a vnet proxy in a NAMED virtual net.
        register_vnet_proxy(&state, "run-a", "named-net-proxy", Some("vnet-b")).await;
        let (ctx, mut ctl) = test_context(&state, "run-a");
        let adv = msg::VnetRouteAdvertise {
            proxy_name: "named-net-proxy".to_string(),
            subnet: "10.0.0.9/32".to_string(),
            virtual_net: None,
        };

        super::handle_vnet_route_advertise(&ctx, &mut ctl, &mut tokio::io::sink(), adv).await;

        let routes = state.vnet_routes.read().await;
        assert!(
            !routes.contains_key(&(String::new(), "10.0.0.9/32".to_string())),
            "advertise from a run_id holding only a named-net proxy must not register in the default net"
        );
        drop(routes);
        assert!(
            peer_rx.try_recv().is_err(),
            "refused advertise must not be broadcast"
        );
    }

    #[tokio::test]
    async fn advertise_in_default_net_without_proxy_is_accepted_and_broadcast() {
        // A client whose only membership is a `virtual_net` visitor
        // registers no proxy of its own (its tunnel targets a peer's
        // provider proxy), and frpc sends the visitor's destinationIP
        // host-route ad with virtual_net: None (frp-client vnet.rs). The
        // default-net host-route path admits it — the server cannot
        // observe visitors (NewVisitorConn has no plugin-type field), so
        // the proxy check alone would refuse every visitor advertise.
        let state = test_state();
        let mut peer_rx = insert_control(&state, "run-b").await;
        // run-a registers NO proxy — visitor-only membership.
        let (ctx, mut ctl) = test_context(&state, "run-a");
        let adv = msg::VnetRouteAdvertise {
            proxy_name: "vnet-visitor".to_string(),
            subnet: "100.86.0.1/32".to_string(),
            virtual_net: None,
        };
        // Pre-seed run-b with a default-net route (broadcast filter peer).
        {
            let mut routes = state.vnet_routes.write().await;
            routes.insert(
                (String::new(), "10.0.0.0/24".to_string()),
                ("run-b".to_string(), "peer-b".to_string()),
            );
        }

        super::handle_vnet_route_advertise(&ctx, &mut ctl, &mut tokio::io::sink(), adv.clone())
            .await;

        let routes = state.vnet_routes.read().await;
        assert_eq!(
            routes.get(&(String::new(), "100.86.0.1/32".to_string())),
            Some(&("run-a".to_string(), "vnet-visitor".to_string()))
        );
        drop(routes);

        match tokio::time::timeout(Duration::from_secs(5), peer_rx.recv()).await {
            Ok(Some(InternalMsg::VnetRouteAdvertiseForward { msg })) => {
                assert_advertise_eq(&msg, &adv);
            }
            other => panic!("expected forwarded advertise, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn advertise_in_default_net_without_proxy_wide_subnet_is_refused() {
        // The default-net visitor path admits only HOST routes (/32 or
        // /128 — the visitor's destinationIP shape). A proxy-less control
        // cannot inject a wide subnet into the default net: wide-subnet
        // membership still requires a default-net vnet proxy.
        let state = test_state();
        let mut peer_rx = insert_control(&state, "run-b").await;
        // run-b holds a default-net route (so it would receive any broadcast).
        {
            let mut routes = state.vnet_routes.write().await;
            routes.insert(
                (String::new(), "10.0.0.0/24".to_string()),
                ("run-b".to_string(), "peer-b".to_string()),
            );
        }
        // run-a registers NO proxy.
        let (ctx, mut ctl) = test_context(&state, "run-a");
        let adv = msg::VnetRouteAdvertise {
            proxy_name: "attacker".to_string(),
            subnet: "0.0.0.0/0".to_string(),
            virtual_net: None,
        };

        super::handle_vnet_route_advertise(&ctx, &mut ctl, &mut tokio::io::sink(), adv).await;

        let routes = state.vnet_routes.read().await;
        assert!(
            !routes.contains_key(&(String::new(), "0.0.0.0/0".to_string())),
            "wide default-net advertise from a proxy-less run_id must not register"
        );
        drop(routes);
        assert!(
            peer_rx.try_recv().is_err(),
            "refused advertise must not be broadcast"
        );
    }

    #[tokio::test]
    async fn advertise_respects_per_client_route_cap() {
        // Round 10 (HIGH): 64-route per-client cap — the 65th NEW route is
        // refused, while updating an already-owned key stays allowed.
        let state = test_state();
        register_vnet_proxy(&state, "run-a", "vnet-visitor", Some("vnet-a")).await;
        let (ctx, mut ctl) = test_context(&state, "run-a");
        {
            let mut routes = state.vnet_routes.write().await;
            for i in 0..super::MAX_VNET_ROUTES_PER_CLIENT {
                routes.insert(
                    ("vnet-a".to_string(), format!("10.{}.0.0/24", i)),
                    ("run-a".to_string(), format!("p{i}")),
                );
            }
        }
        let overflow = msg::VnetRouteAdvertise {
            proxy_name: "overflow".to_string(),
            subnet: "192.168.0.0/24".to_string(),
            virtual_net: Some("vnet-a".to_string()),
        };
        super::handle_vnet_route_advertise(&ctx, &mut ctl, &mut tokio::io::sink(), overflow).await;
        {
            let routes = state.vnet_routes.read().await;
            assert!(
                !routes.contains_key(&("vnet-a".to_string(), "192.168.0.0/24".to_string())),
                "65th new route must be refused at the cap"
            );
            // Updating an already-owned key is a normal update, not a new
            // route: allowed at the cap.
            let update = msg::VnetRouteAdvertise {
                proxy_name: "p0-v2".to_string(),
                subnet: "10.0.0.0/24".to_string(),
                virtual_net: Some("vnet-a".to_string()),
            };
            drop(routes);
            super::handle_vnet_route_advertise(&ctx, &mut ctl, &mut tokio::io::sink(), update)
                .await;
            let routes = state.vnet_routes.read().await;
            assert_eq!(
                routes.get(&("vnet-a".to_string(), "10.0.0.0/24".to_string())),
                Some(&("run-a".to_string(), "p0-v2".to_string()))
            );
        }
    }

    #[tokio::test]
    async fn route_remove_is_forwarded_to_other_online_clients() {
        let state = test_state();
        let mut sender_rx = insert_control(&state, "run-a").await;
        let mut peer_rx = insert_control(&state, "run-b").await;
        let (ctx, mut ctl) = test_context(&state, "run-a");
        {
            let mut routes = state.vnet_routes.write().await;
            routes.insert(
                ("vnet-a".to_string(), "10.0.0.0/24".to_string()),
                ("run-a".to_string(), "vnet-visitor".to_string()),
            );
            routes.insert(
                ("vnet-a".to_string(), "2001:db8::/64".to_string()),
                ("run-a".to_string(), "vnet-visitor".to_string()),
            );
            routes.insert(
                ("vnet-b".to_string(), "10.1.0.0/24".to_string()),
                ("run-b".to_string(), "peer-proxy".to_string()),
            );
            // Same proxy name advertised by a different run_id must survive
            // run-a's remove (run_id-guarded deletion).
            routes.insert(
                ("vnet-a".to_string(), "10.2.0.0/24".to_string()),
                ("run-b".to_string(), "vnet-visitor".to_string()),
            );
        }
        let rem = msg::VnetRouteRemove {
            proxy_name: "vnet-visitor".to_string(),
            virtual_net: Some("vnet-a".to_string()),
        };

        super::handle_vnet_route_remove(&ctx, &mut ctl, &mut tokio::io::sink(), rem.clone()).await;

        let routes = state.vnet_routes.read().await;
        assert!(routes.iter().all(|((vn, _), (rid, name))| {
            !(vn == "vnet-a" && rid == "run-a" && name == "vnet-visitor")
        }));
        assert!(routes.contains_key(&("vnet-b".to_string(), "10.1.0.0/24".to_string())));
        assert!(
            routes.contains_key(&("vnet-a".to_string(), "10.2.0.0/24".to_string())),
            "run-b's same-named route must not be removed by run-a"
        );
        drop(routes);

        match tokio::time::timeout(Duration::from_secs(5), peer_rx.recv()).await {
            Ok(Some(InternalMsg::VnetRouteRemoveForward { msg })) => {
                assert_remove_eq(&msg, &rem);
            }
            other => panic!("expected forwarded remove, got {:?}", other),
        }
        assert!(sender_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn dispatch_writes_forwarded_route_messages_to_client_writer() {
        let state = test_state();
        let (mut ctx, mut ctl) = test_context(&state, "run-b");
        let (mut writer, mut reader) = tokio::io::duplex(4096);
        let adv = msg::VnetRouteAdvertise {
            proxy_name: "vnet-visitor".to_string(),
            subnet: "2001:db8::1/128".to_string(),
            virtual_net: Some("vnet-a".to_string()),
        };

        crate::control::dispatch::dispatch_internal(
            &mut ctx,
            &mut ctl,
            &mut writer,
            InternalMsg::VnetRouteAdvertiseForward { msg: adv.clone() },
        )
        .await
        .unwrap();
        match read_msg_v1(&mut reader).await.unwrap() {
            FrpMessage::VnetRouteAdvertise(forwarded) => assert_advertise_eq(&forwarded, &adv),
            other => panic!("expected advertise frame, got {:?}", other),
        }

        let rem = msg::VnetRouteRemove {
            proxy_name: "vnet-visitor".to_string(),
            virtual_net: Some("vnet-a".to_string()),
        };
        crate::control::dispatch::dispatch_internal(
            &mut ctx,
            &mut ctl,
            &mut writer,
            InternalMsg::VnetRouteRemoveForward { msg: rem.clone() },
        )
        .await
        .unwrap();
        match read_msg_v1(&mut reader).await.unwrap() {
            FrpMessage::VnetRouteRemove(forwarded) => assert_remove_eq(&forwarded, &rem),
            other => panic!("expected remove frame, got {:?}", other),
        }
    }
    #[cfg(feature = "vnet")]
    #[test]
    fn hijack_prefix_detection() {
        // Route-hijack MED: default / near-default prefixes must be refused.
        assert!(crate::control::nathole::is_route_hijack_prefix("0.0.0.0/0"));
        assert!(crate::control::nathole::is_route_hijack_prefix("::/0"));
        // The /1 splits covering a whole family.
        assert!(crate::control::nathole::is_route_hijack_prefix("0.0.0.0/1"));
        assert!(crate::control::nathole::is_route_hijack_prefix(
            "128.0.0.0/1"
        ));
        assert!(crate::control::nathole::is_route_hijack_prefix("::/1"));
        assert!(crate::control::nathole::is_route_hijack_prefix("8000::/1"));
        // ANY /1 is a hijack — non-canonical bases are the same network
        // once the route table masks the base (round-17 review MEDIUM).
        assert!(crate::control::nathole::is_route_hijack_prefix(
            "10.0.0.0/1"
        ));
        assert!(crate::control::nathole::is_route_hijack_prefix(
            "200.0.0.0/1"
        ));
        assert!(crate::control::nathole::is_route_hijack_prefix(
            "8000:0000:0000:0000:0000:0000:0000:0000/1"
        ));
        // Prefixes ≤ /6 are full-family hijacks within the 64-route
        // per-client cap: 64 × /6 = 2^32 (v4) / 2^128 (v6) (round-18
        // review). Non-canonical bases included.
        assert!(crate::control::nathole::is_route_hijack_prefix(
            "10.0.0.0/2"
        ));
        assert!(crate::control::nathole::is_route_hijack_prefix("0.0.0.0/6"));
        assert!(crate::control::nathole::is_route_hijack_prefix(
            "128.0.0.0/6"
        ));
        assert!(crate::control::nathole::is_route_hijack_prefix("::/6"));
        assert!(crate::control::nathole::is_route_hijack_prefix("8000::/6"));
        // /7 is above the family-coverage threshold, but still no
        // legitimate vnet route needs one — the boundary is pinned so a
        // future relaxer sees it is intentional.
        assert!(!crate::control::nathole::is_route_hijack_prefix(
            "0.0.0.0/7"
        ));
        // Legitimate vnet routes are NOT hijack prefixes.
        assert!(!crate::control::nathole::is_route_hijack_prefix(
            "10.0.0.0/8"
        ));
        assert!(!crate::control::nathole::is_route_hijack_prefix(
            "172.16.0.0/12"
        ));
        assert!(!crate::control::nathole::is_route_hijack_prefix(
            "10.0.0.0/24"
        ));
        assert!(!crate::control::nathole::is_route_hijack_prefix(
            "100.86.0.1/32"
        ));
        assert!(!crate::control::nathole::is_route_hijack_prefix("fd00::/8"));
    }
}

#[cfg(test)]
mod sid_pool_tests {
    use super::*;
    use std::collections::{HashMap, VecDeque};
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll};
    use tokio::sync::mpsc;

    use crate::state::{AppState, PoolStats};
    use frp_core::transport::{IoStream, Transport};

    struct DummyWorkTransport;

    impl tokio::io::AsyncRead for DummyWorkTransport {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    impl tokio::io::AsyncWrite for DummyWorkTransport {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Transport for DummyWorkTransport {
        fn debug_name(&self) -> &'static str {
            "DummyWorkTransport"
        }
    }

    struct FailingWriter;

    impl tokio::io::AsyncWrite for FailingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "broken control",
            )))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "broken control",
            )))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn dummy_io() -> IoStream {
        IoStream::from(Box::new(DummyWorkTransport) as Box<dyn Transport>)
    }

    fn make_ctx_ctl(pool_count: usize) -> (ControlContext, ControlState) {
        let cfg = frp_core::config::ServerConfig::default();
        let state = Arc::new(AppState::new(
            frp_core::auth::AuthConfig::with_token("test-token"),
            "127.0.0.1".into(),
            frp_core::encryption::derive_key("test-token"),
            vec![],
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
        ));
        let (_, run_mu_guard) = state.get_run_mu("run-sid");
        let (internal_tx, _internal_rx) = mpsc::channel(16);
        let reloadable = state
            .reloadable
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let ctx = ControlContext {
            state,
            pool_stats: Arc::new(PoolStats::default()),
            reloadable,
            v2: false,
            run_id: "run-sid".into(),
            control_id: 1,
            pool_cap: pool_count + pool::WORK_POOL_EXTRA,
            pool_count,
            internal_tx,
            peer: None,
            authenticated_user: String::new(),
            udp_packet_codec: String::new(),
            ctl_cancel: tokio_util::sync::CancellationToken::new(),
            _run_mu_guard: run_mu_guard,
        };
        let (retry_tx, retry_rx) = mpsc::channel(64);
        let ctl = ControlState {
            shutting_down: false,
            shutdown_done: None,
            udp_cancel: tokio_util::sync::CancellationToken::new(),
            udp_cancels: HashMap::new(),
            proxy_cancels: HashMap::new(),
            pending_new_proxy_cancels: HashMap::new(),
            queued_ctl_plugin_hooks: VecDeque::new(),
            next_hook_id: 0,
            bridge_cancel: tokio_util::sync::CancellationToken::new(),
            work_pool: VecDeque::new(),
            pending_requests: VecDeque::new(),
            pending_udp: VecDeque::new(),
            pending_nat_hole_sids: VecDeque::new(),
            active_work_conn_requests: 0,
            refill_after: None,
            listener_handles: HashMap::new(),
            udp_sockets: HashMap::new(),
            last_ping: Instant::now(),
            superseded: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            retry_tx,
            retry_rx,
            reject_sem: Arc::new(tokio::sync::Semaphore::new(16)),
        };
        (ctx, ctl)
    }

    #[tokio::test]
    async fn nat_hole_sid_pool_hit_replenishes_only_below_pool_count_and_propagates_write_err() {
        let (mut ctx, mut ctl) = make_ctx_ctl(1);
        // 2 pooled conns for pool_count = 1: popping first leaves 1 >= 1 -> no replenish.
        ctl.work_pool
            .push_back(pool::PoolEntry { conn: dummy_io() });
        ctl.work_pool
            .push_back(pool::PoolEntry { conn: dummy_io() });
        let mut writer = Vec::new();
        handle_sid_on_work_conn(&mut ctx, &mut ctl, &mut writer, "sid-1".into(), "px".into())
            .await
            .unwrap();
        assert!(
            writer.is_empty(),
            "surplus drain must not write ReqWorkConn"
        );

        // Second pop leaves 0 < 1 -> must attempt replenish; failing writer returns Err(()).
        let mut bad_writer = FailingWriter;
        let res = handle_sid_on_work_conn(
            &mut ctx,
            &mut ctl,
            &mut bad_writer,
            "sid-2".into(),
            "px".into(),
        )
        .await;
        assert!(
            res.is_err(),
            "failed control replenish write must fail session"
        );
    }

    #[tokio::test]
    async fn nat_hole_sid_miss_and_eviction_keep_active_token_count_exact() {
        let (mut ctx, mut ctl) = make_ctx_ctl(2);
        let mut writer = Vec::new();
        for i in 0..(MAX_PENDING_REQUESTS + 20) {
            handle_sid_on_work_conn(
                &mut ctx,
                &mut ctl,
                &mut writer,
                format!("sid-{i}"),
                "px".into(),
            )
            .await
            .unwrap();
        }
        assert_eq!(ctl.pending_nat_hole_sids.len(), MAX_PENDING_REQUESTS);
        assert_eq!(
            ctl.active_work_conn_requests, MAX_PENDING_REQUESTS,
            "evicting oldest NatHoleSid must release its active_work_conn_requests token"
        );
    }
}
