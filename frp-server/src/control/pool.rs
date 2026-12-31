//! Work connection pool lifecycle management.
//!
//! Handles NewWorkConn, VisitorConn, ProxyUserConn, and UDP work connection
//! InternalMsg dispatch, pool assignment, and XTCP NatHoleSid delivery.

use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tokio::time::{Duration, Instant};
use tracing::{debug, info, warn};

use frp_core::msg::{self, FrpMessage};
use frp_core::transport::IoStream;

use crate::proxy::ProxyInfo;
use crate::service::InternalMsg;

use super::bridge;
use super::{write_ctl_msg, ControlContext, ControlState};

// ---- Constants ----

/// Default max age of a pending request when no user_conn_timeout configured.
const DEFAULT_PENDING_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Hard cap for the control's pending work-request queues
/// (pending_requests / pending_udp / pending_nat_hole_sids). Within the
/// 10s expiry window a burst of user connections / UDP proxies /
/// NatHoleSids with no work conns available can pile up live state; cap
/// the queue and evict the OLDEST entry instead. For pending_requests,
/// evicting closes the user's socket (HTTP-style backpressure) rather
/// than holding the fd until expiry.
pub(super) const MAX_PENDING_REQUESTS: usize = 256;

/// Maximum times a request may be re-dispatched after hitting dead pooled work
/// connections before waiting in `pending_requests` for a fresh work conn.
const MAX_POOL_WORK_CONN_RETRIES: u8 = 2;

/// Maximum concurrent background `reply_work_conn_rejection` tasks per control
/// when `work_pool` is full, preventing excess work-conn floods from retaining
/// unbounded tasks and socket fds.
pub(super) const MAX_CONCURRENT_POOL_REJECTIONS: usize = 16;

/// Return the pending request timeout from the configured user_conn_timeout (seconds),
/// or the 10s default when the configured value is 0 (unset).
#[inline]
pub(super) fn pending_request_timeout(user_conn_timeout_secs: u64) -> Duration {
    if user_conn_timeout_secs > 0 {
        Duration::from_secs(user_conn_timeout_secs)
    } else {
        DEFAULT_PENDING_REQUEST_TIMEOUT
    }
}

/// Per-attempt budget for writing one `StartWorkConn` frame to a work conn.
///
/// A request lives for `pending_request_timeout` counted from admission, and
/// the retry path refuses requests already past that deadline
/// (`handle_retry_pending_request`). Spending the whole request budget on a
/// single write therefore makes retry unreachable: by the time `timeout_at`
/// fires, the request is expired by construction and the user conn is closed
/// even though the retry could have handed it to a healthy pooled conn.
/// Bounding the attempt to a fraction of the budget leaves the rest for a
/// re-dispatch.
pub(super) const START_WORK_CONN_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// Write budget for one `StartWorkConn` attempt: at most
/// [`START_WORK_CONN_WRITE_TIMEOUT`], and at most a quarter of the request
/// budget so a small configured `user_conn_timeout` still leaves retry room.
/// The 100 ms floor is unreachable today (`pending_request_timeout` only
/// yields whole seconds ≥ 1 s, so `budget / 4` ≥ 250 ms); it stays as a guard
/// against a future sub-second budget producing a zero-length write window.
#[inline]
pub(super) fn start_work_conn_write_timeout(request_budget: Duration) -> Duration {
    let quarter = request_budget / 4;
    quarter
        .min(START_WORK_CONN_WRITE_TIMEOUT)
        .max(Duration::from_millis(100))
}

/// Expire stale pending NatHoleSid entries from the front of the queue.
/// Returns the number of entries removed.
///
/// Shared by the control loop-top expiry (control/mod.rs) and the
/// delivery-time expiry in `handle_new_work_conn`. Without the loop-top
/// arm, entries only expired when a work conn arrived — a provider that
/// never delivers work conns let the queue grow unbounded (each entry
/// otherwise only expired inside `handle_new_work_conn`).
///
/// The timeout deliberately reuses the pending-request budget
/// (`pending_request_timeout` → `user_conn_timeout`, default 10s) instead
/// of the server-side `NAT_HOLE_TIMEOUT` (10s, nathole/controller.rs):
/// the two are the same order of magnitude by default, and a sid that
/// lives past its server session is harmless — delivery writes a
/// StartWorkConn+NatHoleSid into a dead session and the provider's
/// NatHoleReport error arm already handles that. A longer operator-set
/// `user_conn_timeout` only delays that self-healing, never breaks it
/// (round-13 audit note; deliberately not a separate constant).
pub(crate) fn expire_pending_nat_hole_sids(
    pending: &mut VecDeque<(String, String, Instant)>,
    timeout: Duration,
) -> usize {
    let mut expired = 0;
    while let Some((sid, _pn, ts)) = pending.pop_front() {
        if ts.elapsed() >= timeout {
            expired += 1;
            debug!(sid = %sid, timeout = ?timeout, "Pending NatHoleSid {} timed out after {:?}", sid, timeout);
        } else {
            pending.push_front((sid, _pn, ts));
            break;
        }
    }
    expired
}

/// Max work connections to pool beyond what the client requested (Go frp: poolCount + 10).
pub(crate) const WORK_POOL_EXTRA: usize = 10;

// ---- Work-conn request accounting / idle refill (Go frp #5662) ----

/// Idle refill delay, or `None` when refill is disabled (`pool_count == 0`).
/// When `user_conn_timeout == 0` (unset), uses the 10s default matching Go
/// `ServerConfig.Complete()` (`EmptyOr(0, 10)`) and [`pending_request_timeout`].
fn refill_delay(ctx: &ControlContext) -> Option<Duration> {
    if ctx.pool_count == 0 {
        return None;
    }
    Some(pending_request_timeout(ctx.state.user_conn_timeout))
}

/// Record a completed work-conn request: drop one active request token and
/// arm/refresh the idle refill deadline. `expect_reply` is true for the
/// initial batch, pool-hit replacements, and failed/expired requests — a
/// successful miss alone must not keep pushing the deadline into the future.
pub(crate) fn finish_work_conn_request(
    ctx: &ControlContext,
    ctl: &mut ControlState,
    expect_reply: bool,
) {
    ctl.active_work_conn_requests = ctl.active_work_conn_requests.saturating_sub(1);
    note_refill(ctx, ctl, expect_reply);
}

/// Deadline update only (no active-token change), used by pool-hit
/// replacement accounting where the request starts and finishes inline.
pub(crate) fn note_refill(ctx: &ControlContext, ctl: &mut ControlState, expect_reply: bool) {
    let Some(delay) = refill_delay(ctx) else {
        return;
    };
    if expect_reply || ctl.refill_after.is_none() {
        ctl.refill_after = Instant::now().checked_add(delay);
    }
}

/// Deadline for the idle refill wake arm, or `None` when the check must not
/// run (requests outstanding, refill disabled/unset, or pool already at or
/// above the requested size).
pub(crate) fn refill_deadline(ctx: &ControlContext, ctl: &ControlState) -> Option<Instant> {
    if ctl.active_work_conn_requests != 0
        || refill_delay(ctx).is_none()
        || ctl.work_pool.len() >= ctx.pool_count
    {
        return None;
    }
    ctl.refill_after
}

/// Idle work-conn refill check (Go checkWorkConnPool): on a silent client
/// dial failure there is no reply, so once idle below target after the
/// deadline, ask for the missing connections — bounded by
/// `WORK_POOL_EXTRA` so a late original batch cannot overfill the pool.
/// Never retries on its own without new request activity.
pub(crate) async fn check_work_conn_pool<W>(
    ctx: &ControlContext,
    ctl: &mut ControlState,
    writer: &mut W,
) -> Result<(), ()>
where
    W: AsyncWriteExt + Unpin,
{
    if ctl.active_work_conn_requests != 0 {
        return Ok(());
    }
    let Some(after) = ctl.refill_after else {
        return Ok(());
    };
    if after > Instant::now() {
        return Ok(());
    }
    ctl.refill_after = None;
    if ctx.pool_count == 0 || ctl.work_pool.len() >= ctx.pool_count {
        return Ok(());
    }
    let missing = (ctx.pool_count - ctl.work_pool.len()).min(WORK_POOL_EXTRA);
    debug!(
        run_id = %ctx.run_id,
        missing = missing,
        pool_size = ctl.work_pool.len(),
        pool_count = ctx.pool_count,
        "Refilling idle work connection pool"
    );
    ctl.active_work_conn_requests += 1;
    for _ in 0..missing {
        if let Err(e) = super::write_req_work_conn(writer, ctx.v2).await {
            warn!(error = %e, "Failed to send ReqWorkConn for idle pool refill: {}", e);
            // A failed or timed-out write on CipherStream / AeadStream leaves
            // the encrypted control framing mid-chunk; tear down the session.
            ctl.active_work_conn_requests = ctl.active_work_conn_requests.saturating_sub(1);
            return Err(());
        }
    }
    ctl.active_work_conn_requests = ctl.active_work_conn_requests.saturating_sub(1);
    Ok(())
}

// ---- Types ----

/// A pooled work connection. (Idle expiry was removed 2026-08-09 — audit
/// D2-3: `idle_timeout` is never configured and Go frp parity keeps pooled
/// conns alive until control disconnect, so `pooled_at` was dead.)
pub(crate) struct PoolEntry {
    pub(crate) conn: IoStream,
}

/// A pending request from a proxy listener waiting for a work connection.
///
/// The metadata below (local_addr/bandwidth limits via `proxy_info`) is
/// snapshotted when the request is enqueued; a config reload in the
/// enqueue→bridge window bridges to the stale backend. Self-limiting (the
/// bridge is one-shot) and narrow (one work-conn round trip), so no refresh
/// is done.
pub(crate) struct PendingRequest {
    pub(crate) proxy_name: String,
    pub(crate) user_conn: IoStream,
    pub(crate) pre_read: Vec<u8>,
    pub(crate) use_encryption: bool,
    pub(crate) use_compression: bool,
    /// Visitor-segment encryption (Go 三段式第 1 段): set from the visitor's
    /// NewVisitorConn use_encryption flag. When true, `run_work_bridge` wraps
    /// the visitor conn with `derive_key(proxy.sk)` before the provider-segment
    /// bridge (token encryption or plaintext). `use_encryption` above stays the
    /// provider-segment (work conn) flag from the proxy config.
    pub(crate) visitor_use_encryption: bool,
    /// Visitor-segment compression (Go 三段式第 1 段): set from the visitor's
    /// NewVisitorConn use_compression flag. When true, `run_work_bridge` wraps
    /// the visitor conn in a Snappy stream (inside the CFB layer when
    /// visitor-segment encryption is also on — snappy inner, CFB outer).
    pub(crate) visitor_use_compression: bool,
    /// Wire protocol of the visitor's connection (V2 frame detection). The
    /// SUDP message bridge needs it (with `visitor_udp_packet_codec`) to
    /// detect a mixed packet encoding between the visitor and provider
    /// segments (Go frp v0.71.0 `isMixedSUDPPacketEncoding`).
    pub(crate) visitor_v2: bool,
    /// Visitor-segment UDPPacket codec (`"binary-v1"` or empty). Inherited
    /// from the provider control's negotiated codec for V2 visitor
    /// connections; empty for V1 visitors (JSON) — Go frp v0.71.0
    /// `admitVisitorByRunID` semantics.
    pub(crate) visitor_udp_packet_codec: String,
    pub(crate) created_at: Instant,
    /// Per-proxy user-conn cap permit (audit D2-2). Held for the connection's
    /// full lifetime: dropped when this request is bridged and completes, or
    /// when the pending entry is expired/cleaned. None = unlimited.
    /// Never read directly — its `Drop` releases the semaphore permit, which
    /// is the entire point.
    #[allow(dead_code)]
    pub(crate) user_conn_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    /// Proxy metadata fetched once by the dispatcher. `assign_work_to_proxy`
    /// reads local_addr/remote_port/bandwidth_limit/etc. from it instead of
    /// re-acquiring the proxy-map RwLock per user connection.
    pub(crate) proxy_info: Option<Arc<ProxyInfo>>,
    /// The routed HTTP request method was CONNECT (HTTP/1.1 vhost
    /// connectHandler + h2c CONNECT arms). Only the two vhost HTTP send
    /// sites set this; every other producer sends false. The bridge's
    /// response-header injector reads it to skip CONNECT tunnels (Go
    /// connectHandler joins raw — ModifyResponse never runs) and to narrow
    /// its http-type gate from `starts_with("http")` to `== "http"`
    /// (https tunnels bypass injectors entirely — Go drops the wire
    /// response_headers field on HTTPSProxyConfig).
    pub(crate) request_is_connect: bool,
    /// Number of dead pooled work-conn retries already attempted for this request.
    pub(crate) retry_count: u8,
}

// ---- Helpers ----

/// Push a pending request under the bounded-queue guard shared by the
/// pool-miss and dead-conn-re-enqueue paths (audit finding 6c): cap the
/// queue at `MAX_PENDING_REQUESTS` and evict the oldest entry — dropping
/// that user's connection (HTTP-style backpressure) instead of holding
/// live fds until the 10s expiry sweep. Without this, repeated
/// dead-pooled-conn cycles (client closes a conn after pooling; the
/// replenish ReqWorkConn races it) grew `pending_requests` unboundedly —
/// a slow accumulation under churn, but unbounded all the same.
fn push_pending_request(
    pending_requests: &mut VecDeque<PendingRequest>,
    req: PendingRequest,
) -> Option<PendingRequest> {
    pending_requests.push_back(req);
    if pending_requests.len() > MAX_PENDING_REQUESTS {
        tracing::warn!(
            pending = %pending_requests.len(),
            "pending_requests queue full (>{MAX_PENDING_REQUESTS}), dropping oldest"
        );
        return pending_requests.pop_front();
    }
    None
}

/// Re-insert a retried `PendingRequest` in ascending `created_at` order so the
/// queue's front-only expiry sweep (`control/mod.rs`), `pending_timer`, FIFO
/// fairness, and oldest-eviction stay strictly monotonic even when a dead
/// pooled work conn returns an older request behind newer arrivals.
fn reinsert_pending_request(
    pending_requests: &mut VecDeque<PendingRequest>,
    req: PendingRequest,
) -> Option<PendingRequest> {
    let pos = pending_requests
        .iter()
        .position(|existing| existing.created_at > req.created_at)
        .unwrap_or(pending_requests.len());
    pending_requests.insert(pos, req);
    if pending_requests.len() > MAX_PENDING_REQUESTS {
        tracing::warn!(
            pending = %pending_requests.len(),
            "pending_requests queue full (>{MAX_PENDING_REQUESTS}), dropping oldest"
        );
        return pending_requests.pop_front();
    }
    None
}

/// Assign `req` to a pooled work connection if one is available (pool hit),
/// otherwise record a miss, send `ReqWorkConn`, and queue the request.
/// Returns `Err(())` if the `ReqWorkConn` write failed — caller must break.
pub(crate) async fn assign_or_queue<W>(
    ctx: &ControlContext,
    ctl: &mut ControlState,
    writer: &mut W,
    req: PendingRequest,
    bridge_cancel: tokio_util::sync::CancellationToken,
    retry_tx: Option<mpsc::Sender<Box<PendingRequest>>>,
) -> Result<(), ()>
where
    W: AsyncWriteExt + Unpin,
{
    if let Some(entry) = ctl.work_pool.pop_front() {
        if req.retry_count == 0 {
            ctx.state.pool.hits.fetch_add(1, Ordering::Relaxed);
        }
        ctx.pool_stats
            .pool_size
            .store(ctl.work_pool.len() as i64, Ordering::Relaxed);
        // Replace a consumed spare only when the pool is below the
        // client-requested size; let surplus late arrivals drain
        // (Go frp #5662 GetWorkConn).
        let replace = ctl.work_pool.len() < ctx.pool_count;
        if replace {
            if let Err(e) = super::write_req_work_conn(writer, ctx.v2).await {
                // A failed or timed-out control write taints CipherStream /
                // AeadStream framing; terminate the session rather than
                // reusing a corrupted encrypted writer.
                warn!(error = %e, "Failed to send ReqWorkConn for pool replenish: {}", e);
                return Err(());
            }
        }
        note_refill(ctx, ctl, replace);
        // Offload StartWorkConn + flush + bridge off the control loop so a
        // stalled work conn never head-of-line blocks control frames. If the
        // pooled work conn turns out to be dead, the spawned task sends `req`
        // back through `retry_tx` for re-dispatch / re-enqueue.
        //
        // Never gate the channel on the retry count here: the retry budget is
        // owned by `handle_retry_pending_request`, which re-dispatches while
        // `retry_count < MAX_POOL_WORK_CONN_RETRIES` and otherwise falls back
        // to `pending_requests` (the pre-diff unconditional behaviour). Gating
        // here would make that fallback unreachable and silently close the
        // user conn once the budget was spent.
        bridge::assign_work_to_proxy(
            entry.conn,
            req,
            ctx.reloadable.encryption_key,
            ctx.state.clone(),
            ctx.v2,
            bridge_cancel,
            retry_tx,
        );
    } else {
        ctx.state.pool.misses.fetch_add(1, Ordering::Relaxed);
        // A miss requests its own work conn; asking again on success would
        // create one extra spare per concurrent miss (Go frp #5662). The
        // pending entry owns one active-request token until served/expired.
        ctl.active_work_conn_requests += 1;
        if let Err(e) = super::write_req_work_conn(writer, ctx.v2).await {
            warn!(error = %e, "Failed to send ReqWorkConn: {}", e);
            ctl.active_work_conn_requests = ctl.active_work_conn_requests.saturating_sub(1);
            return Err(());
        }
        if push_pending_request(&mut ctl.pending_requests, req).is_some() {
            // Evicted oldest entry never got its work conn: failure-like.
            finish_work_conn_request(ctx, ctl, true);
        }
        ctx.pool_stats
            .pending_requests
            .store(ctl.pending_requests.len() as i64, Ordering::Relaxed);
    }
    Ok(())
}

/// Handle a `PendingRequest` returned by a spawned bridge task after its
/// pooled work connection failed while writing `StartWorkConn`.
///
/// If a replacement work connection has already arrived in `ctl.work_pool`
/// (and retry budget remains), dispatch immediately so the request is not
/// stranded behind an idle pooled conn; otherwise request a fresh work conn
/// and re-enqueue into `ctl.pending_requests`.
pub(crate) async fn handle_retry_pending_request<W>(
    ctx: &ControlContext,
    ctl: &mut ControlState,
    writer: &mut W,
    mut req: PendingRequest,
) -> Result<(), ()>
where
    W: AsyncWriteExt + Unpin,
{
    if req.created_at.elapsed() >= pending_request_timeout(ctx.state.user_conn_timeout) {
        debug!(
            proxy_name = %req.proxy_name,
            "Retried pending request expired before replacement work conn"
        );
        return Ok(());
    }
    let can_retry_pool = !ctl.work_pool.is_empty() && req.retry_count < MAX_POOL_WORK_CONN_RETRIES;
    req.retry_count = req.retry_count.saturating_add(1);
    if can_retry_pool {
        warn!(
            proxy_name = %req.proxy_name,
            retry_count = req.retry_count,
            "Pooled work conn died before StartWorkConn; retrying with next pooled work conn"
        );
        let bridge_cancel = ctl.bridge_cancel.clone();
        let retry_tx = ctl.retry_tx.clone();
        assign_or_queue(ctx, ctl, writer, req, bridge_cancel, Some(retry_tx)).await
    } else {
        warn!(
            proxy_name = %req.proxy_name,
            "Pooled work conn died before StartWorkConn; requesting fresh work conn and re-enqueueing"
        );
        // Always emit a dedicated ReqWorkConn for the re-enqueued request:
        // any replenish ReqWorkConn sent during the earlier pool pop replaced
        // the destroyed pool slot (and may already have arrived into
        // `work_pool` or been consumed by another request), so relying on it
        // breaks the F >= Q in-flight invariant and can strand this request
        // until user_conn_timeout. Since one pooled connection died,
        // ΔQ = +1 and ΔF = +1 keeps E = P + F - Q non-increasing.
        ctl.active_work_conn_requests += 1;
        if let Err(e) = super::write_req_work_conn(writer, ctx.v2).await {
            warn!(error = %e, "Failed to send ReqWorkConn for retried pending request: {}", e);
            ctl.active_work_conn_requests = ctl.active_work_conn_requests.saturating_sub(1);
            return Err(());
        }
        if reinsert_pending_request(&mut ctl.pending_requests, req).is_some() {
            finish_work_conn_request(ctx, ctl, true);
        }
        ctx.pool_stats
            .pending_requests
            .store(ctl.pending_requests.len() as i64, Ordering::Relaxed);
        Ok(())
    }
}

/// Parameters for a NAT hole-punched StartWorkConn message.
pub(crate) struct NatHoleWorkConnParams<'a> {
    pub proxy_name: &'a str,
    pub use_enc: bool,
    pub use_comp: bool,
    pub sk: Option<&'a str>,
    pub sid: &'a str,
    pub v2: bool,
    pub context: &'a str,
}

/// Write StartWorkConn with embedded `nat_hole_sid` + a separate NatHoleSid
/// frame for Go frpc compat. Go frp ignores unknown JSON fields, so the
/// standalone frame is needed for XTCP notification recognition.
///
/// NOTE: Go frp v0.70.1 server only writes NatHoleSid on the work connection
/// (no StartWorkConn). See /tmp/frp-source/server/proxy/xtcp.go:88-92.
/// The Rust frpc currently expects StartWorkConn first (frp-client/src/work_conn.rs:853),
/// so Go frps → Rust frpc XTCP is NOT compatible for the provider side.
/// Rust frps sends both StartWorkConn (Rust frpc compat) + NatHoleSid
/// (Go frpc compat) to support both.
pub(crate) async fn write_start_work_conn_with_nat_hole_sid<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    params: &NatHoleWorkConnParams<'_>,
) {
    let swc = FrpMessage::StartWorkConn(Box::new(msg::StartWorkConn {
        proxy_name: params.proxy_name.to_string(),
        src_addr: None,
        src_port: None,
        dst_addr: None,
        dst_port: None,
        error: None,
        use_encryption: if params.use_enc { Some(true) } else { None },
        use_compression: if params.use_comp { Some(true) } else { None },
        nat_hole_sid: Some(params.sid.to_string()),
        nat_hole_visitor_addr: None,
        sk: params.sk.map(|s| s.to_string()),
    }));
    if let Err(e) = write_ctl_msg(writer, &swc, params.v2).await {
        warn!(error = %e, "Failed to send StartWorkConn with NatHoleSid{}: {}", params.context, e);
    } else {
        debug!(sid = %params.sid, "Sent StartWorkConn with embedded NatHoleSid {} to provider{}", params.sid, params.context);
        // Standalone NatHoleSid V1 frame for Go frpc compat.
        let nhs = FrpMessage::NatHoleSid(msg::NatHoleSid {
            sid: Some(params.sid.to_string()),
            ..Default::default()
        });
        if let Err(e) = write_ctl_msg(writer, &nhs, params.v2).await {
            debug!(error = %e, "Failed to send separate NatHoleSid frame (non-fatal): {}", e);
        }
    }
}

// ---- InternalMsg Handlers ----

/// Go frps parity (server/service.go:512-522): a rejected NewWorkConn gets a
/// best-effort `StartWorkConn{error}` reply before the conn/stream is
/// dropped, so the client sees the rejection REASON instead of a bare EOF
/// (round-11 audit finding F2). Go's StartWorkConn is all-omitempty
/// (msg.go:154-161), so the wire frame carries ONLY the error key
/// (round-12 audit B3 — `proxy_name` skips serialization when empty, see
/// msg.rs; earlier comment here claimed an empty proxy_name was serialized).
/// Best-effort: a dead conn makes the write fail and we drop anyway. Error
/// text mirrors Go GenerateResponseErrorString via `proxy_ops::err_msg`:
/// full detail in detailed mode, the "invalid NewWorkConn" summary
/// otherwise.
pub(crate) async fn reply_work_conn_rejection(
    stream: &mut IoStream,
    v2: bool,
    detailed: bool,
    detail: String,
) {
    let error = crate::control::proxy_ops::err_msg(detailed, detail, "invalid NewWorkConn");
    let swc = FrpMessage::StartWorkConn(Box::new(msg::StartWorkConn {
        proxy_name: String::new(),
        src_addr: None,
        src_port: None,
        dst_addr: None,
        dst_port: None,
        error: Some(error),
        use_encryption: None,
        use_compression: None,
        nat_hole_sid: None,
        nat_hole_visitor_addr: None,
        sk: None,
    }));
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        if v2 {
            stream.write_v2_frame(&swc).await
        } else {
            stream.write_v1_frame(&swc).await
        }
    })
    .await;
    match result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            debug!(error = %e, "Failed to write work-conn rejection frame: {}", e);
        }
        Err(_) => {
            debug!("Timed out writing work-conn rejection frame");
        }
    }
}

/// Handle a new work connection arriving for this control session.
///
/// Priority order: (1) deliver pending NatHoleSid, (2) assign to waiting UDP
/// proxy, (3) assign to oldest pending TCP request, (4) pool if below cap,
/// (5) drop if pool is full.
pub(crate) async fn handle_new_work_conn<W: AsyncWriteExt + Unpin>(
    ctx: &mut ControlContext,
    ctl: &mut ControlState,
    _writer: &mut W,
    mut stream: IoStream,
) -> Result<(), ()> {
    debug!(run_id = %ctx.run_id, "Got work conn for run_id {}", ctx.run_id);
    // Expire stale pending NatHoleSid entries first (shared helper — the
    // control loop-top also expires them so the queue cannot grow while no
    // work conns arrive).
    let expired_sids = expire_pending_nat_hole_sids(
        &mut ctl.pending_nat_hole_sids,
        pending_request_timeout(ctx.state.user_conn_timeout),
    );
    for _ in 0..expired_sids {
        finish_work_conn_request(ctx, ctl, true);
    }
    // Check NatHoleSid delivery first (Go frp XTCP compat).
    // Pending sids take priority — they unblock waiting visitors.
    if let Some((sid, proxy_name, _ts)) = ctl.pending_nat_hole_sids.pop_front() {
        finish_work_conn_request(ctx, ctl, false);
        debug!(sid = %sid, proxy_name = %proxy_name, "Delivering pending NatHoleSid {} for {} to provider", sid, proxy_name);
        // Look up proxy flags for StartWorkConn (encryption/compression propagation)
        let (use_enc, use_comp, sk) = ctx
            .state
            .proxy_manager
            .get(&proxy_name)
            .await
            .map(|p| (p.use_encryption, p.use_compression, p.sk.clone()))
            .unwrap_or((false, false, None));
        write_start_work_conn_with_nat_hole_sid(
            &mut stream,
            &NatHoleWorkConnParams {
                proxy_name: &proxy_name,
                use_enc,
                use_comp,
                sk: sk.as_deref(),
                sid: &sid,
                v2: ctx.v2,
                context: " (pending)",
            },
        )
        .await;
        // Work conn consumed for XTCP notification — drop it.
    } else {
        // Expire stale pending UDP requests first
        while let Some((pn, ts)) = ctl.pending_udp.pop_front() {
            if ts.elapsed() >= pending_request_timeout(ctx.state.user_conn_timeout) {
                debug!(proxy_name = %pn, "Pending UDP work conn for '{}' timed out", pn);
                finish_work_conn_request(ctx, ctl, true);
            } else {
                ctl.pending_udp.push_front((pn, ts));
                break;
            }
        }
        // Check if a UDP proxy needs this work connection
        if let Some((proxy_name, _)) = ctl.pending_udp.pop_front() {
            finish_work_conn_request(ctx, ctl, false);
            info!(proxy_name = %proxy_name, "Assigning work conn to UDP proxy '{}'", proxy_name);
            let info = ctx.state.proxy_manager.get(&proxy_name).await;
            let local_addr = info
                .as_ref()
                .and_then(|info| info.local_addr.clone())
                .and_then(|s| msg::UdpAddr::from_string(&s));
            let udp_use_enc = info.as_ref().is_some_and(|i| i.use_encryption);
            // UDP bandwidth limiting: the per-proxy SHARED limiter built at
            // registration (server mode — one bucket for both directions
            // and all connections, Go v0.71.0 single-`rate.Limiter` parity).
            // Empty/unset stays unlimited (limiter is None).
            let bw_limiter = info.as_ref().and_then(|i| i.bandwidth_limiter.clone());
            bridge::assign_udp_work_conn(
                stream,
                &proxy_name,
                &ctl.udp_sockets,
                local_addr,
                udp_use_enc,
                ctx.reloadable.encryption_key,
                ctx.v2,
                ctx.state.udp_packet_size,
                bw_limiter,
                // Per-proxy cancel token (low finding 5): a wedged bridge
                // exits when the proxy closes (handle_close_proxy cancels
                // it) instead of lingering until control teardown. Falls
                // back to the shared control token when the proxy never
                // registered one (cleanup path).
                ctl.udp_cancels
                    .get(&proxy_name)
                    .cloned()
                    .unwrap_or_else(|| ctl.udp_cancel.clone()),
                // Negotiated UDP packet codec from the V2 handshake
                // (Go frp v0.71.0 binary-v1 or empty JSON fallback).
                ctx.udp_packet_codec.clone(),
                // M1 (audit round 3): control-loop channel for the bridge
                // supervisor's replacement re-request after work-conn death.
                ctx.internal_tx.clone(),
            )
            .await;
        } else {
            // Drain expired TCP requests
            while let Some(req) = ctl.pending_requests.front() {
                if req.created_at.elapsed() >= pending_request_timeout(ctx.state.user_conn_timeout)
                {
                    ctl.pending_requests.pop_front();
                    finish_work_conn_request(ctx, ctl, true);
                    ctx.pool_stats
                        .pending_requests
                        .store(ctl.pending_requests.len() as i64, Ordering::Relaxed);
                } else {
                    break;
                }
            }
            if let Some(req) = ctl.pending_requests.pop_front() {
                finish_work_conn_request(ctx, ctl, false);
                if req.retry_count == 0 {
                    ctx.state.pool.hits.fetch_add(1, Ordering::Relaxed);
                }
                ctx.pool_stats
                    .pending_requests
                    .store(ctl.pending_requests.len() as i64, Ordering::Relaxed);
                ctx.pool_stats
                    .pool_size
                    .store(ctl.work_pool.len() as i64, Ordering::Relaxed);
                let enc_key = ctx.reloadable.encryption_key;
                // Freshly delivered work conn: do not retry on failure (a dead
                // fresh conn indicates the client is gone; pass `None`).
                bridge::assign_work_to_proxy(
                    stream,
                    req,
                    enc_key,
                    ctx.state.clone(),
                    ctx.v2,
                    ctl.bridge_cancel.clone(),
                    None,
                );
            } else if ctl.work_pool.len() < ctx.pool_cap {
                ctl.work_pool.push_back(PoolEntry { conn: stream });
                ctx.pool_stats
                    .pool_size
                    .store(ctl.work_pool.len() as i64, Ordering::Relaxed);
                debug!(run_id = %ctx.run_id, pool_size = %ctl.work_pool.len(), pool_cap = %ctx.pool_cap, "Work conn pooled for {} (pool size: {}/{})", ctx.run_id, ctl.work_pool.len(), ctx.pool_cap);
            } else {
                ctx.state.pool.drops.fetch_add(1, Ordering::Relaxed);
                debug!(run_id = %ctx.run_id, pool_size = %ctl.work_pool.len(), pool_cap = %ctx.pool_cap, "Work pool full for {} ({}/{}), dropping work conn", ctx.run_id, ctl.work_pool.len(), ctx.pool_cap);
                // Go frps parity (control.go:329-335 + service.go:517-522):
                // reject with a StartWorkConn error frame off the control loop
                // under a short timeout AND a per-control concurrency cap so an
                // excess work-conn flood cannot accumulate unbounded tasks/fds.
                if let Ok(permit) = ctl.reject_sem.clone().try_acquire_owned() {
                    let v2 = ctx.v2;
                    let detailed = ctx.state.detailed_errors_to_client;
                    let bridge_cancel = ctl.bridge_cancel.clone();
                    let shutdown = ctx.state.shutdown_token.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let reject = tokio::time::timeout(
                            Duration::from_secs(2),
                            reply_work_conn_rejection(
                                &mut stream,
                                v2,
                                detailed,
                                "work connection pool is full, discarding".to_string(),
                            ),
                        );
                        tokio::select! {
                            _ = reject => {}
                            _ = bridge_cancel.cancelled() => {}
                            _ = shutdown.cancelled() => {}
                        }
                    });
                }
            }
        }
    }
    Ok(())
}

/// Pre-validated user or visitor connection ready for off-loop `NewUserConn`
/// HTTP plugin execution under its per-proxy `proxy_cancel` token.
pub(crate) struct PreparedUserConn {
    pub(crate) proxy_name: String,
    pub(crate) user_conn: IoStream,
    pub(crate) pre_read: Vec<u8>,
    pub(crate) use_encryption: bool,
    pub(crate) use_compression: bool,
    pub(crate) visitor_use_encryption: bool,
    pub(crate) visitor_use_compression: bool,
    pub(crate) visitor_v2: bool,
    pub(crate) visitor_udp_packet_codec: String,
    pub(crate) user_conn_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    pub(crate) proxy_info: Option<Arc<ProxyInfo>>,
    pub(crate) request_is_connect: bool,
    pub(crate) proxy_cancel: tokio_util::sync::CancellationToken,
    pub(crate) user_content: serde_json::Value,
}

impl PreparedUserConn {
    pub(crate) fn into_pending_request(self, created_at: Instant) -> PendingRequest {
        PendingRequest {
            proxy_name: self.proxy_name,
            user_conn: self.user_conn,
            pre_read: self.pre_read,
            use_encryption: self.use_encryption,
            use_compression: self.use_compression,
            visitor_use_encryption: self.visitor_use_encryption,
            visitor_use_compression: self.visitor_use_compression,
            visitor_v2: self.visitor_v2,
            visitor_udp_packet_codec: self.visitor_udp_packet_codec,
            created_at,
            user_conn_permit: self.user_conn_permit,
            proxy_info: self.proxy_info,
            request_is_connect: self.request_is_connect,
            retry_count: 0,
        }
    }
}

/// Prepare a `VisitorConn` for off-loop `NewUserConn` plugin validation.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn prepare_visitor_conn(
    ctx: &ControlContext,
    ctl: &mut ControlState,
    proxy_name: String,
    visitor_conn: IoStream,
    visitor_use_encryption: bool,
    visitor_use_compression: bool,
    visitor_v2: bool,
    visitor_udp_packet_codec: String,
) -> Option<PreparedUserConn> {
    let proxy_info = ctx.state.proxy_manager.get(&proxy_name).await;
    if !proxy_info
        .as_ref()
        .is_some_and(|p| matches!(p.proxy_type.as_str(), "stcp" | "xtcp" | "sudp"))
    {
        warn!(
            proxy_name = %proxy_name,
            run_id = %ctx.run_id,
            "Ignoring VisitorConn for missing or non-visitor proxy '{}'",
            proxy_name
        );
        return None;
    }
    let proxy_cancel = ctl
        .proxy_cancels
        .get(&proxy_name)
        .cloned()
        .unwrap_or_else(|| ctx.ctl_cancel.clone());
    if proxy_cancel.is_cancelled() {
        return None;
    }
    let (enc, comp, proxy_type) = proxy_info
        .as_ref()
        .map(|p| (p.use_encryption, p.use_compression, p.proxy_type.clone()))
        .unwrap_or((false, false, String::new()));
    let user_info = ctx
        .state
        .plugin_manager
        .user_info(&ctx.run_id)
        .unwrap_or_default();
    let user_content = serde_json::json!({
        "user": user_info,
        "proxy_name": proxy_name,
        "proxy_type": proxy_type,
        "remote_addr": visitor_conn.peer_addr().map(|a| a.to_string()),
        "run_id": ctx.run_id,
    });
    Some(PreparedUserConn {
        proxy_name,
        user_conn: visitor_conn,
        pre_read: Vec::new(),
        use_encryption: enc,
        use_compression: comp,
        visitor_use_encryption,
        visitor_use_compression,
        visitor_v2,
        visitor_udp_packet_codec,
        user_conn_permit: None,
        proxy_info,
        request_is_connect: false,
        proxy_cancel,
        user_content,
    })
}

/// Handle a visitor connection for STCP (secret TCP) proxy.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_visitor_conn<W: AsyncWriteExt + Unpin>(
    ctx: &mut ControlContext,
    ctl: &mut ControlState,
    writer: &mut W,
    proxy_name: String,
    visitor_conn: IoStream,
    visitor_use_encryption: bool,
    visitor_use_compression: bool,
    visitor_v2: bool,
    visitor_udp_packet_codec: String,
) -> Result<(), ()> {
    if ctx.state.plugin_manager.has_op("new_user_conn") {
        let Some(mut prepared) = prepare_visitor_conn(
            ctx,
            ctl,
            proxy_name,
            visitor_conn,
            visitor_use_encryption,
            visitor_use_compression,
            visitor_v2,
            visitor_udp_packet_codec,
        )
        .await
        else {
            return Ok(());
        };
        let user_content = std::mem::take(&mut prepared.user_content);
        if let Err(err) = ctx
            .state
            .plugin_manager
            .notify_cancellable("new_user_conn", user_content, &prepared.proxy_cancel)
            .await
        {
            debug!(
                proxy_name = %prepared.proxy_name,
                error = ?err,
                "NewUserConn plugin hook did not admit VisitorConn"
            );
            return Ok(());
        }
        if prepared.proxy_cancel.is_cancelled() {
            return Ok(());
        }
        return assign_or_queue(
            ctx,
            ctl,
            writer,
            prepared.into_pending_request(Instant::now()),
            ctl.bridge_cancel.clone(),
            Some(ctl.retry_tx.clone()),
        )
        .await;
    }
    debug!(proxy_name = %proxy_name, run_id = %ctx.run_id, "STCP visitor conn for proxy {} on run_id {}", proxy_name, ctx.run_id);
    // Fetch proxy metadata once and carry it in the request — the bridge
    // reads it from here instead of re-locking the proxy map.
    let proxy_info = ctx.state.proxy_manager.get(&proxy_name).await;
    if !proxy_info
        .as_ref()
        .is_some_and(|p| matches!(p.proxy_type.as_str(), "stcp" | "xtcp" | "sudp"))
    {
        warn!(
            proxy_name = %proxy_name,
            run_id = %ctx.run_id,
            "Ignoring VisitorConn for missing or non-visitor proxy '{}'",
            proxy_name
        );
        return Ok(());
    }
    let (enc, comp) = proxy_info
        .as_ref()
        .map(|p| (p.use_encryption, p.use_compression))
        .unwrap_or((false, false));
    // Visitor-segment UDPPacket codec was determined at accept time (Go
    // frp v0.71.0 admitVisitorByRunID) and carried in the InternalMsg.
    assign_or_queue(
        ctx,
        ctl,
        writer,
        PendingRequest {
            proxy_name,
            user_conn: visitor_conn,
            pre_read: Vec::new(),
            use_encryption: enc,
            use_compression: comp,
            visitor_use_encryption,
            visitor_use_compression,
            visitor_v2,
            visitor_udp_packet_codec,
            created_at: Instant::now(),
            // STCP/XTCP visitors are not bounded by the provider's
            // user-conn cap (Go semantics: visitor conns are peer-initiated
            // and already gated by sk auth).
            user_conn_permit: None,
            proxy_info,
            // Visitors arrive on their own control-plane handshake
            // (NewVisitorConn) — never an HTTP vhost request, so never CONNECT.
            request_is_connect: false,
            retry_count: 0,
        },
        ctl.bridge_cancel.clone(),
        Some(ctl.retry_tx.clone()),
    )
    .await
}

/// Handle a user connection arriving for a proxy.
///
/// Includes plugin hook, group load balancing with cross-run_id forwarding,
/// and pool assignment.
///
/// `forwarded_permit` is the user-conn cap permit acquired by a FORWARDER
/// (group-LB cross-run_id path, audit M5) and carried inside
/// `InternalMsg::ProxyUserConn`. When `Some`, it is consumed directly — the
/// backend must NOT re-acquire (the forwarder already counted this
/// connection against the backend's cap). When `None` (local sends from
/// vhost/tcpmux/proxy listeners, or an unlimited backend), the permit is
/// acquired here as usual.
///
/// `group_selected` is set by forwarders that already chose the backend (the
/// TCP group shared listener and the M5 cross-run_id forwarder). When `true`,
/// group re-selection is SKIPPED and the conn routes directly to the named
/// `proxy_name` — re-selecting an already-selected conn bounces it between
/// group members forever (manager-level round-robin counter) when the group
/// spans run_ids without a group_key, pinning both controls and never
/// bridging the conn.
/// Resolve TCP group load balancing (including cross-`run_id` forwarding),
/// acquire the per-proxy user-conn permit, and build a [`PreparedUserConn`]
/// ready for off-loop `NewUserConn` HTTP plugin validation.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn prepare_proxy_user_conn(
    ctx: &ControlContext,
    ctl: &mut ControlState,
    proxy_name: String,
    user_conn: IoStream,
    pre_read: Vec<u8>,
    forwarded_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    group_selected: bool,
    request_is_connect: bool,
) -> Option<PreparedUserConn> {
    let (target_proxy, target_run_id, orig_info) =
        select_proxy_user_conn_backend(ctx, &proxy_name, group_selected).await;
    if target_run_id != ctx.run_id {
        forward_cross_run_id_user_conn(
            ctx,
            &target_proxy,
            &target_run_id,
            user_conn,
            pre_read,
            request_is_connect,
        )
        .await;
        return None;
    }
    let proxy_info = if target_proxy == proxy_name {
        orig_info
    } else {
        ctx.state.proxy_manager.get(&target_proxy).await
    };
    proxy_info.as_ref()?;
    let proxy_cancel = ctl
        .proxy_cancels
        .get(&target_proxy)
        .cloned()
        .unwrap_or_else(|| ctx.ctl_cancel.clone());
    if proxy_cancel.is_cancelled() {
        return None;
    }
    let user_conn_permit = match forwarded_permit {
        Some(permit) => Some(permit),
        None => match proxy_info.as_ref().and_then(|p| p.user_conn_sem.clone()) {
            Some(sem) => match sem.try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    debug!(proxy_name = %target_proxy, "Proxy '{}' at user-conn cap, dropping connection", target_proxy);
                    return None;
                }
            },
            None => None,
        },
    };
    let (enc, comp, proxy_type) = proxy_info
        .as_ref()
        .map(|p| (p.use_encryption, p.use_compression, p.proxy_type.clone()))
        .unwrap_or((false, false, String::new()));
    let user_info = ctx
        .state
        .plugin_manager
        .user_info(&ctx.run_id)
        .unwrap_or_default();
    let user_content = serde_json::json!({
        "user": user_info,
        "proxy_name": target_proxy,
        "proxy_type": proxy_type,
        "remote_addr": user_conn.peer_addr().map(|a| a.to_string()),
        "run_id": ctx.run_id,
    });
    Some(PreparedUserConn {
        proxy_name: target_proxy,
        user_conn,
        pre_read,
        use_encryption: enc,
        use_compression: comp,
        visitor_use_encryption: false,
        visitor_use_compression: false,
        visitor_v2: false,
        visitor_udp_packet_codec: String::new(),
        user_conn_permit,
        proxy_info,
        request_is_connect,
        proxy_cancel,
        user_content,
    })
}

async fn select_proxy_user_conn_backend(
    ctx: &ControlContext,
    proxy_name: &str,
    group_selected: bool,
) -> (String, String, Option<Arc<ProxyInfo>>) {
    let p = ctx.state.proxy_manager.get(proxy_name).await;
    if group_selected {
        return (proxy_name.to_string(), ctx.run_id.clone(), p);
    }
    let group = p
        .as_ref()
        .filter(|p| p.proxy_type == "tcp")
        .and_then(|p| p.group.clone())
        .filter(|g| !g.is_empty());
    let group_key = p
        .as_ref()
        .and_then(|p| p.group_key.clone())
        .unwrap_or_default();
    if let Some(ref group_name) = group {
        if let Some((backend, backend_run_id)) = ctx
            .state
            .proxy_manager
            .select_group_backend_with_run_id(group_name, &group_key)
            .await
        {
            info!(proxy_name = %proxy_name, backend = %backend, backend_run_id = %backend_run_id, "Group LB: {} -> backend {} (run_id {})", proxy_name, backend, backend_run_id);
            return (backend, backend_run_id, p);
        }
    }
    (proxy_name.to_string(), ctx.run_id.clone(), p)
}

async fn forward_cross_run_id_user_conn(
    ctx: &ControlContext,
    target_proxy: &str,
    target_run_id: &str,
    user_conn: IoStream,
    pre_read: Vec<u8>,
    request_is_connect: bool,
) {
    let forwarded_permit = match ctx.state.proxy_manager.get(target_proxy).await {
        Some(p) => match p.user_conn_sem.clone() {
            Some(sem) => match sem.try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    debug!(proxy_name = %target_proxy, "Group backend '{}' at user-conn cap, dropping connection", target_proxy);
                    return;
                }
            },
            None => None,
        },
        None => None,
    };
    let ctl_tx = ctx
        .state
        .run_id_to_ctl_tx
        .get(target_run_id)
        .map(|v| v.tx.clone());
    if let Some(ctl) = ctl_tx {
        match ctl.try_send(InternalMsg::ProxyUserConn {
            proxy_name: target_proxy.to_string(),
            user_conn,
            pre_read,
            user_conn_permit: forwarded_permit,
            group_selected: true,
            request_is_connect,
        }) {
            Ok(()) => {
                ctx.state
                    .proxy_manager
                    .report_backend_success(target_proxy)
                    .await;
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                debug!(target_run_id = %target_run_id, "Group backend channel full (overloaded), dropping connection");
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                ctx.state
                    .proxy_manager
                    .report_backend_failure(target_proxy)
                    .await;
                debug!(target_run_id = %target_run_id, "Group backend handler closed, dropping connection");
            }
        }
    } else {
        ctx.state
            .proxy_manager
            .report_backend_failure(target_proxy)
            .await;
        warn!(target_run_id = %target_run_id, target_proxy = %target_proxy, "Group backend run_id {} not found for proxy {}", target_run_id, target_proxy);
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_proxy_user_conn<W: AsyncWriteExt + Unpin>(
    ctx: &mut ControlContext,
    ctl: &mut ControlState,
    writer: &mut W,
    proxy_name: String,
    user_conn: IoStream,
    pre_read: Vec<u8>,
    forwarded_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    group_selected: bool,
    request_is_connect: bool,
) -> Result<(), ()> {
    if ctx.state.plugin_manager.has_op("new_user_conn") {
        let Some(mut prepared) = prepare_proxy_user_conn(
            ctx,
            ctl,
            proxy_name,
            user_conn,
            pre_read,
            forwarded_permit,
            group_selected,
            request_is_connect,
        )
        .await
        else {
            return Ok(());
        };
        let user_content = std::mem::take(&mut prepared.user_content);
        if let Err(err) = ctx
            .state
            .plugin_manager
            .notify_cancellable("new_user_conn", user_content, &prepared.proxy_cancel)
            .await
        {
            debug!(
                proxy_name = %prepared.proxy_name,
                error = ?err,
                "NewUserConn plugin hook did not admit ProxyUserConn"
            );
            return Ok(());
        }
        if prepared.proxy_cancel.is_cancelled() {
            return Ok(());
        }
        return assign_or_queue(
            ctx,
            ctl,
            writer,
            prepared.into_pending_request(Instant::now()),
            ctl.bridge_cancel.clone(),
            Some(ctl.retry_tx.clone()),
        )
        .await;
    }
    debug!(proxy_name = %proxy_name, run_id = %ctx.run_id, "User conn for proxy {} on run_id {}", proxy_name, ctx.run_id);
    let (target_proxy, target_run_id, orig_info) =
        select_proxy_user_conn_backend(ctx, &proxy_name, group_selected).await;
    if target_run_id != ctx.run_id {
        forward_cross_run_id_user_conn(
            ctx,
            &target_proxy,
            &target_run_id,
            user_conn,
            pre_read,
            request_is_connect,
        )
        .await;
        return Ok(());
    }
    // Fetch the backend's metadata once (reusing the group-selection fetch
    // when the backend is the same proxy) and carry it in the request.
    let proxy_info = if target_proxy == proxy_name {
        orig_info
    } else {
        ctx.state.proxy_manager.get(&target_proxy).await
    };
    let (enc, comp) = proxy_info
        .as_ref()
        .map(|p| (p.use_encryption, p.use_compression))
        .unwrap_or((false, false));
    // Per-proxy user-conn cap (audit D2-2): acquire the permit before
    // enqueueing so a flood cannot grow pending_requests + fds unbounded.
    // The permit lives in the PendingRequest and drops when the bridge
    // ends (or the pending entry expires), covering the conn's lifetime.
    // 0 = unlimited (Go frp default; no equivalent option upstream).
    // A forwarded permit (audit M5, cross-run_id group-LB path) is
    // consumed as-is — the forwarder already counted this conn against
    // the backend's cap, so re-acquiring would double-count and fail
    // spuriously at cap.
    let user_conn_permit = match forwarded_permit {
        Some(permit) => Some(permit),
        None => match proxy_info.as_ref().and_then(|p| p.user_conn_sem.clone()) {
            Some(sem) => match sem.try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    debug!(proxy_name = %target_proxy, "Proxy '{}' at user-conn cap, dropping connection", target_proxy);
                    return Ok(());
                }
            },
            None => None,
        },
    };
    assign_or_queue(
        ctx,
        ctl,
        writer,
        PendingRequest {
            proxy_name: target_proxy,
            user_conn,
            pre_read,
            use_encryption: enc,
            use_compression: comp,
            // Group load-balancing forwards a provider-side user conn (not a
            // visitor conn), so visitor-segment encryption/compression never
            // apply here.
            visitor_use_encryption: false,
            visitor_use_compression: false,
            // Group forwarder carries a provider-side conn — not a visitor
            // conn — so visitor wire protocol/codec never apply here.
            visitor_v2: false,
            visitor_udp_packet_codec: String::new(),
            created_at: Instant::now(),
            user_conn_permit,
            proxy_info,
            request_is_connect,
            retry_count: 0,
        },
        ctl.bridge_cancel.clone(),
        Some(ctl.retry_tx.clone()),
    )
    .await
}

/// Handle a UDP proxy requesting a work connection.
pub(crate) async fn handle_udp_work_conn<W: AsyncWriteExt + Unpin>(
    ctx: &mut ControlContext,
    ctl: &mut ControlState,
    writer: &mut W,
    proxy_name: String,
) -> Result<(), ()> {
    // M1 (audit round 3) race guard: UdpNeedsWorkConn can now arrive from a
    // bridge supervisor AFTER CloseProxy removed the proxy (bridge death
    // and close crossed; the supervisor's cancel-token check lost the
    // race). Sending ReqWorkConn for a dead proxy would make the client
    // dial a work conn into nothing — assign_udp_work_conn would find no
    // socket and drop it. The udp_sockets entry is removed synchronously
    // with proxy close and inserted before NewProxyResp at registration,
    // so its presence is the authoritative liveness check.
    if !ctl.udp_sockets.contains_key(&proxy_name) {
        debug!(
            proxy_name = %proxy_name,
            "UDP proxy '{}' no longer has a socket; dropping late work-conn request",
            proxy_name
        );
        return Ok(());
    }
    debug!(proxy_name = %proxy_name, "UDP proxy '{}' needs work connection", proxy_name);
    // This request owns one active-request token until served / expired.
    ctl.active_work_conn_requests += 1;
    if let Err(e) = super::write_req_work_conn(writer, ctx.v2).await {
        warn!(error = %e, "Failed to send ReqWorkConn for UDP: {}", e);
        ctl.active_work_conn_requests = ctl.active_work_conn_requests.saturating_sub(1);
        return Err(());
    }
    ctl.pending_udp.push_back((proxy_name, Instant::now()));
    // Bounded queue (finding 3): same cap + oldest-evict as
    // pending_requests. A burst of UDP proxies requesting work conns with
    // none available would otherwise grow the queue without bound (entries
    // only expire when a work conn arrives or the loop-top expiry runs).
    if ctl.pending_udp.len() > MAX_PENDING_REQUESTS {
        tracing::warn!(
            pending = %ctl.pending_udp.len(),
            "pending_udp queue full (>{MAX_PENDING_REQUESTS}), dropping oldest"
        );
        if ctl.pending_udp.pop_front().is_some() {
            finish_work_conn_request(ctx, ctl, true);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use frp_core::transport::Transport;

    /// Work transport whose writes fail deterministically — a pooled conn
    /// the client closed after pooling.
    struct BrokenWorkTransport;

    impl tokio::io::AsyncRead for BrokenWorkTransport {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    impl tokio::io::AsyncWrite for BrokenWorkTransport {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "injected writer failure",
            )))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Transport for BrokenWorkTransport {
        fn debug_name(&self) -> &'static str {
            "BrokenWorkTransport"
        }
    }

    fn broken_io() -> IoStream {
        IoStream::from(Box::new(BrokenWorkTransport) as Box<dyn Transport>)
    }

    /// Work transport that accepts writes into a black hole but never flushes —
    /// a TLS/cipher-wrapped conn whose peer stopped reading. `write_*_frame`
    /// only hands bytes to the cipher layer, so the stall surfaces at `flush`.
    struct FlushStalledWorkTransport;

    impl tokio::io::AsyncRead for FlushStalledWorkTransport {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    impl tokio::io::AsyncWrite for FlushStalledWorkTransport {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Transport for FlushStalledWorkTransport {
        fn debug_name(&self) -> &'static str {
            "FlushStalledWorkTransport"
        }
    }

    fn test_state() -> Arc<crate::state::AppState> {
        let cfg = frp_core::config::ServerConfig::default();
        Arc::new(crate::state::AppState::new(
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

    fn test_context(
        state: &Arc<crate::state::AppState>,
        run_id: &str,
    ) -> (ControlContext, ControlState) {
        let (_, run_mu_guard) = state.get_run_mu(run_id);
        let (internal_tx, _internal_rx) = mpsc::channel(16);
        let ctx = ControlContext {
            state: Arc::clone(state),
            pool_stats: Arc::new(crate::state::PoolStats::default()),
            reloadable: state
                .reloadable
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            v2: false,
            run_id: run_id.to_string(),
            control_id: 1,
            pool_cap: 10,
            pool_count: 10,
            internal_tx,
            peer: None,
            authenticated_user: String::new(),
            udp_packet_codec: String::new(),
            ctl_cancel: tokio_util::sync::CancellationToken::new(),
            _run_mu_guard: run_mu_guard,
        };
        let (retry_tx, retry_rx) = mpsc::channel(MAX_PENDING_REQUESTS);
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
            reject_sem: std::sync::Arc::new(tokio::sync::Semaphore::new(
                MAX_CONCURRENT_POOL_REJECTIONS,
            )),
        };
        (ctx, ctl)
    }

    fn test_req(proxy_name: &str) -> PendingRequest {
        PendingRequest {
            proxy_name: proxy_name.to_string(),
            user_conn: broken_io(),
            pre_read: Vec::new(),
            use_encryption: false,
            use_compression: false,
            visitor_use_encryption: false,
            visitor_use_compression: false,
            visitor_v2: false,
            visitor_udp_packet_codec: String::new(),
            created_at: Instant::now(),
            user_conn_permit: None,
            proxy_info: None,
            request_is_connect: false,
            retry_count: 0,
        }
    }

    /// A pooled work conn that dies at StartWorkConn must re-enqueue the
    /// request (the replenish ReqWorkConn is already on the wire) instead
    /// of failing the user connection (audit fix).
    #[tokio::test]
    async fn dead_pooled_conn_reenqueues_request() {
        let state = test_state();
        let (ctx, mut ctl) = test_context(&state, "run-1");
        let (retry_tx, retry_rx) = mpsc::channel(64);
        ctl.retry_tx = retry_tx;
        ctl.retry_rx = retry_rx;
        ctl.work_pool.push_back(PoolEntry { conn: broken_io() });
        let mut writer = Vec::new();

        let retry_tx_clone = ctl.retry_tx.clone();
        let res = assign_or_queue(
            &ctx,
            &mut ctl,
            &mut writer,
            test_req("p1"),
            tokio_util::sync::CancellationToken::new(),
            Some(retry_tx_clone),
        )
        .await;
        assert!(res.is_ok(), "assign_or_queue must not fail the control");

        // The dead conn was consumed and the spawned task sends the untouched
        // request back on retry_rx for re-enqueueing.
        assert!(ctl.work_pool.is_empty(), "dead conn consumed");
        let retried = tokio::time::timeout(Duration::from_secs(2), ctl.retry_rx.recv())
            .await
            .expect("retry_rx must receive failed pooled request promptly")
            .expect("retry_tx must remain open");
        handle_retry_pending_request(&ctx, &mut ctl, &mut writer, *retried)
            .await
            .expect("handle_retry_pending_request must succeed");

        assert_eq!(ctl.pending_requests.len(), 1, "request must be re-enqueued");
        assert_eq!(ctl.pending_requests[0].proxy_name, "p1");
        // Replenish ReqWorkConn was written to the control channel.
        assert!(!writer.is_empty(), "ReqWorkConn replenish must be written");
    }

    /// A `StartWorkConn` that is written but never flushed never reaches the
    /// client, so the request must come back for re-dispatch instead of being
    /// parked in a bridge nobody will ever drive. Pre-fix the flush arm only
    /// logged a warning and fell through, leaving the user conn owned by an
    /// empty bridge (no retry, no pending entry, no timeout).
    #[tokio::test]
    async fn stalled_flush_requeues_request() {
        let state = test_state();
        let (ctx, mut ctl) = test_context(&state, "run-flush");
        let (retry_tx, retry_rx) = mpsc::channel(64);
        ctl.retry_tx = retry_tx;
        ctl.retry_rx = retry_rx;
        ctl.work_pool.push_back(PoolEntry {
            conn: IoStream::from(Box::new(FlushStalledWorkTransport) as Box<dyn Transport>),
        });
        let mut writer = Vec::new();

        let retry_tx_clone = ctl.retry_tx.clone();
        assign_or_queue(
            &ctx,
            &mut ctl,
            &mut writer,
            test_req("p-flush"),
            tokio_util::sync::CancellationToken::new(),
            Some(retry_tx_clone),
        )
        .await
        .expect("assign_or_queue must not fail the control");

        // The attempt budget is 2 s for the default 10 s request budget.
        let retried = tokio::time::timeout(Duration::from_secs(5), ctl.retry_rx.recv())
            .await
            .expect("a stalled flush must requeue the request after the write budget")
            .expect("retry_tx must remain open");
        assert_eq!(retried.proxy_name, "p-flush");
        assert_eq!(
            retried.retry_count, 0,
            "requeue must hand over the untouched request"
        );
        assert!(
            ctl.pending_requests.is_empty(),
            "request must travel through retry_rx, not be double-queued"
        );
    }

    /// Round-11 audit F1: StartWorkConn's DstAddr/DstPort must be the
    /// server-side endpoint the user actually dialed (Go
    /// `GetWorkConnFromPool(userConn.RemoteAddr(), userConn.LocalAddr())`
    /// — server/proxy/proxy.go:288; dst fields at 178-186), NOT the
    /// client-declared local service. The frpc client feeds these into the
    /// PROXY-protocol header pair (client proxy.go:179-211), so a backend
    /// must see the real dialed destination. RED pre-fix: with no
    /// proxy_info (the STCP/XTCP visitor-before-registration race snapshot
    /// being None) the old local_str fallback produced EMPTY DstAddr/DstPort.
    #[tokio::test]
    async fn start_work_conn_carries_user_dialed_destination() {
        use frp_core::protocol::read_msg_v1;

        // User-side pair: the accepted half stands in for the proxy
        // listener accept (its local_addr IS the endpoint the user dialed);
        // the client half stays open so the spawned bridge parks on reads.
        let (user_client, user_accepted) = {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (c, a) = tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
            (c.unwrap(), a.unwrap().0)
        };
        let dialed = user_accepted.local_addr().unwrap();
        // Work-conn pair: the server-side pooled conn is handed to
        // assign_work_to_proxy; the client half receives the frame.
        let (work_client, work_server) = {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (c, a) = tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
            (c.unwrap(), a.unwrap().0)
        };

        let mut req = test_req("f1-dst");
        req.user_conn = IoStream::Tcp(user_accepted);
        req.proxy_info = None; // no client-declared local_str available

        let state = test_state();
        let enc_key = state
            .reloadable
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .encryption_key;
        let cancel = tokio_util::sync::CancellationToken::new();
        bridge::assign_work_to_proxy(
            IoStream::Tcp(work_server),
            req,
            enc_key,
            state,
            false,
            cancel.clone(),
            None,
        );

        let mut work_client = work_client;
        let msg = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            read_msg_v1(&mut work_client),
        )
        .await
        .expect("StartWorkConn must be written to the work conn")
        .expect("frame must parse");
        let FrpMessage::StartWorkConn(swc) = msg else {
            panic!("expected StartWorkConn, got {:?}", msg.v1_type_byte());
        };
        assert_eq!(
            swc.src_addr.as_deref(),
            Some("127.0.0.1"),
            "src = user conn peer (user_client dialed from 127.0.0.1)"
        );
        assert_eq!(
            swc.dst_addr.as_deref(),
            Some(dialed.ip().to_string()).as_deref(),
            "dst = the endpoint the user dialed, not the client-declared local service"
        );
        assert_eq!(
            swc.dst_port,
            Some(dialed.port()),
            "dst port = the proxy port the user dialed"
        );
        assert!(
            swc.dst_port != Some(0),
            "dst must not fall back to empty when proxy_info is None"
        );

        cancel.cancel();
        drop(work_client);
        drop(user_client);
    }

    /// Register a control channel for a run_id and hand back the receiver so
    /// tests can assert what (if anything) the forwarder sent to the backend.
    async fn insert_control_rx(
        state: &Arc<crate::state::AppState>,
        run_id: &str,
        control_id: u64,
    ) -> mpsc::Receiver<crate::state::InternalMsg> {
        let (tx, rx) = mpsc::channel(8);
        state.run_id_to_ctl_tx.insert(
            run_id.to_string(),
            crate::state::ControlTx {
                tx,
                mux_shutdown: None,
                session_close: None,
                client_addr: None,
                login_time: std::time::Instant::now(),
                login_time_unix: 0,
                pool_stats: Arc::new(crate::state::PoolStats::default()),
                user: String::new(),
                control_id,
                udp_packet_codec: String::new(),
                wire_v2: false,
                superseded: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                ctl_cancel: tokio_util::sync::CancellationToken::new(),
            },
        );
        rx
    }

    /// Low finding 1: stale pending NatHoleSid entries must expire from the
    /// queue front (the loop-top expiry arm in control/mod.rs), not linger
    /// until a work conn happens to arrive.
    #[test]
    fn expire_pending_nat_hole_sids_removes_stale_keeps_fresh() {
        let mut pending = VecDeque::new();
        pending.push_back((
            "sid-stale-1".to_string(),
            "p1".to_string(),
            Instant::now() - Duration::from_secs(120),
        ));
        pending.push_back((
            "sid-stale-2".to_string(),
            "p2".to_string(),
            Instant::now() - Duration::from_secs(90),
        ));
        pending.push_back(("sid-fresh".to_string(), "p3".to_string(), Instant::now()));
        let removed = expire_pending_nat_hole_sids(&mut pending, Duration::from_secs(60));
        assert_eq!(removed, 2, "two stale entries must expire");
        assert_eq!(pending.len(), 1, "fresh entry must survive");
        assert_eq!(pending[0].0, "sid-fresh");
    }

    /// Finding 3: pending_udp must be bounded like pending_requests — a
    /// burst of UDP proxies requesting work conns with none available evicts
    /// the OLDEST entry instead of growing without bound.
    #[tokio::test]
    async fn pending_udp_queue_capped_with_oldest_eviction() {
        let state = test_state();
        let (mut ctx, mut ctl) = test_context(&state, "run-1");
        // The M1 liveness guard drops requests for proxies without a live
        // udp_sockets entry — register one per name so the cap path (not
        // the guard) is what this test exercises.
        for i in 0..(MAX_PENDING_REQUESTS + 50) {
            let name = format!("udp-proxy-{i}");
            let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
            ctl.udp_sockets.insert(name.clone(), sock);
        }
        let mut writer = Vec::new();
        for i in 0..(MAX_PENDING_REQUESTS + 50) {
            let res =
                handle_udp_work_conn(&mut ctx, &mut ctl, &mut writer, format!("udp-proxy-{i}"))
                    .await;
            assert!(
                res.is_ok(),
                "handle_udp_work_conn must not fail the control"
            );
        }
        assert_eq!(
            ctl.pending_udp.len(),
            MAX_PENDING_REQUESTS,
            "pending_udp must be capped at MAX_PENDING_REQUESTS"
        );
        assert_eq!(
            ctl.active_work_conn_requests, MAX_PENDING_REQUESTS,
            "evicted pending_udp entries must release their active_work_conn_requests token"
        );
        // Oldest entry was evicted: the front survivor is udp-proxy-50.
        assert_eq!(ctl.pending_udp[0].0, "udp-proxy-50");
        // The newest entry survives at the back.
        assert_eq!(
            ctl.pending_udp[MAX_PENDING_REQUESTS - 1].0,
            format!("udp-proxy-{}", MAX_PENDING_REQUESTS + 49)
        );
    }

    /// Audit M5: a group-LB cross-run_id forward to an at-cap backend must
    /// drop the connection AT THE FORWARDER (acquiring the backend's permit
    /// fails first) — the raw socket must never be queued into the backend's
    /// internal channel, which would starve that control's other traffic.
    #[tokio::test]
    async fn cross_run_id_forward_drops_conn_when_backend_at_cap() {
        let state = test_state();
        // Register g2 (run-2) FIRST so the group round-robin counter (0)
        // picks it as the backend for the first user conn.
        let mut info_g2 = crate::control::proxy_ops::unregister_generation_tests::proxy_info(
            "g2",
            "tcp",
            "run-2",
            Some(24002),
            2,
        );
        info_g2.group = Some("grp".to_string());
        let sem = Arc::new(tokio::sync::Semaphore::new(1));
        // Hold the single permit: g2 is at cap, one conn in flight.
        let _held = sem
            .clone()
            .try_acquire_owned()
            .expect("hold the only permit");
        info_g2.user_conn_sem = Some(sem.clone());
        state
            .proxy_manager
            .register("run-2".into(), info_g2)
            .await
            .expect("register g2");
        // g1 (run-1) joins AFTER g2 → group members [g2, g1].
        let mut info_g1 = crate::control::proxy_ops::unregister_generation_tests::proxy_info(
            "g1",
            "tcp",
            "run-1",
            Some(24001),
            1,
        );
        info_g1.group = Some("grp".to_string());
        state
            .proxy_manager
            .register("run-1".into(), info_g1)
            .await
            .expect("register g1");

        let mut rx_run2 = insert_control_rx(&state, "run-2", 2).await;
        let (mut ctx, mut ctl) = test_context(&state, "run-1");
        let mut writer = Vec::new();

        let res = handle_proxy_user_conn(
            &mut ctx,
            &mut ctl,
            &mut writer,
            "g1".to_string(),
            broken_io(),
            Vec::new(),
            None,
            // Local conn, no prior group selection — selection runs here.
            false,
            false,
        )
        .await;
        assert!(
            res.is_ok(),
            "dropping at the forwarder must not fail the control"
        );
        assert!(
            rx_run2.try_recv().is_err(),
            "at-cap backend conn must be dropped at the forwarder, not queued into the backend channel"
        );
        assert_eq!(sem.available_permits(), 0, "permit must not leak");
        assert!(ctl.pending_requests.is_empty());
    }

    /// Audit M5 positive path: the forwarder acquires the BACKEND's permit
    /// and ships it inside the message; the backend consumes it without
    /// re-acquiring (no double-count — a re-acquire would fail spuriously
    /// at cap).
    #[tokio::test]
    async fn cross_run_id_forward_carries_permit_backend_consumes_it() {
        let state = test_state();
        // g1 registered FIRST → members [g1, g2]. group_key "a" hashes to
        // index 1 → BOTH controls deterministically select g2, so the
        // forwarded conn terminates at the backend (no re-forward loop).
        let mut info_g1 = crate::control::proxy_ops::unregister_generation_tests::proxy_info(
            "g1",
            "tcp",
            "run-1",
            Some(24001),
            1,
        );
        info_g1.group = Some("grp".to_string());
        info_g1.group_key = Some("a".to_string());
        state
            .proxy_manager
            .register("run-1".into(), info_g1)
            .await
            .expect("register g1");
        let mut info_g2 = crate::control::proxy_ops::unregister_generation_tests::proxy_info(
            "g2",
            "tcp",
            "run-2",
            Some(24002),
            2,
        );
        info_g2.group = Some("grp".to_string());
        info_g2.group_key = Some("a".to_string());
        let sem = Arc::new(tokio::sync::Semaphore::new(1));
        info_g2.user_conn_sem = Some(sem.clone());
        state
            .proxy_manager
            .register("run-2".into(), info_g2)
            .await
            .expect("register g2");

        let mut rx_run2 = insert_control_rx(&state, "run-2", 2).await;
        let (mut ctx_fwd, mut ctl_fwd) = test_context(&state, "run-1");
        let mut writer_fwd = Vec::new();

        let res = handle_proxy_user_conn(
            &mut ctx_fwd,
            &mut ctl_fwd,
            &mut writer_fwd,
            "g1".to_string(),
            broken_io(),
            Vec::new(),
            None,
            // Local conn, no prior group selection — selection runs here.
            false,
            false,
        )
        .await;
        assert!(res.is_ok());

        // Forwarder acquired the backend's permit and shipped it in the
        // message: available is 0 and the message carries it.
        let msg = rx_run2
            .recv()
            .await
            .expect("forwarded conn must reach the backend");
        let crate::state::InternalMsg::ProxyUserConn {
            proxy_name,
            user_conn,
            pre_read,
            user_conn_permit,
            group_selected,
            ..
        } = msg
        else {
            panic!("unexpected internal message: {msg:?}");
        };
        assert_eq!(proxy_name, "g2");
        assert!(
            group_selected,
            "forwarder must mark the message as group-selected"
        );
        assert!(
            user_conn_permit.is_some(),
            "forwarder must carry the backend's permit in the message"
        );
        assert_eq!(
            sem.available_permits(),
            0,
            "permit held by the in-flight forwarded message"
        );

        // Backend consumes the carried permit WITHOUT re-acquiring: the
        // request is queued (not dropped at cap) with the permit inside it.
        let (mut ctx_bk, mut ctl_bk) = test_context(&state, "run-2");
        let mut writer_bk = Vec::new();
        let res = handle_proxy_user_conn(
            &mut ctx_bk,
            &mut ctl_bk,
            &mut writer_bk,
            proxy_name,
            user_conn,
            pre_read,
            user_conn_permit,
            // The message was forwarded with group_selected — the backend
            // routes directly to the named proxy.
            true,
            false,
        )
        .await;
        assert!(res.is_ok());
        assert_eq!(
            ctl_bk.pending_requests.len(),
            1,
            "backend must accept the conn — consuming the carried permit, not re-acquiring"
        );
        assert!(
            ctl_bk.pending_requests[0].user_conn_permit.is_some(),
            "permit must live inside the pending request"
        );
        assert_eq!(sem.available_permits(), 0, "permit moved, not leaked");
    }

    /// Pre-existing finding 2: a conn forwarded with group_selected=true
    /// (TCP group shared listener / M5 forwarder) must NOT be re-selected by
    /// the receiving backend handler. With a 2-member cross-run_id group
    /// WITHOUT group_key, re-selection bounces the conn between members
    /// forever — the manager-level round-robin counter makes every hop pick
    /// the next member, so the conn never settles (CPU livelock on both
    /// controls, never bridged). Same-run_id groups and group_key-sticky
    /// paths terminate fine; only the no-key cross-run_id case bounces.
    #[tokio::test]
    async fn group_forwarded_conn_does_not_bounce_without_group_key() {
        let state = test_state();
        // g1 registered FIRST → members [g1, g2]. NO group_key: the group
        // listener's first round-robin selection (counter 0) picks g1.
        let mut info_g1 = crate::control::proxy_ops::unregister_generation_tests::proxy_info(
            "g1",
            "tcp",
            "run-1",
            Some(24001),
            1,
        );
        info_g1.group = Some("grp".to_string());
        state
            .proxy_manager
            .register("run-1".into(), info_g1)
            .await
            .expect("register g1");
        let mut info_g2 = crate::control::proxy_ops::unregister_generation_tests::proxy_info(
            "g2",
            "tcp",
            "run-2",
            Some(24002),
            2,
        );
        info_g2.group = Some("grp".to_string());
        state
            .proxy_manager
            .register("run-2".into(), info_g2)
            .await
            .expect("register g2");

        // run-2's control channel receives anything the handlers forward.
        let mut rx_run2 = insert_control_rx(&state, "run-2", 2).await;
        let (mut ctx_fwd, mut ctl_fwd) = test_context(&state, "run-1");
        let mut writer_fwd = Vec::new();

        // Simulate the group listener's FIRST selection (counter 0 → g1,
        // advancing the shared round-robin counter to 1). Without this the
        // counter would sit at 0 and even a re-selection would re-pick g1 —
        // the bounce needs the counter to have advanced past g1.
        let (first_backend, first_run_id) = state
            .proxy_manager
            .select_group_backend_with_run_id("grp", "")
            .await
            .expect("group has members");
        assert_eq!(
            (first_backend.as_str(), first_run_id.as_str()),
            ("g1", "run-1"),
            "first round-robin selection must pick g1"
        );

        // Conn 1: the group listener selected g1 (run-1) and forwarded with
        // group_selected=true. The handler must route DIRECTLY to g1 — a
        // re-selection would advance the shared counter, pick g2, and bounce
        // the conn into run-2's channel.
        let res = handle_proxy_user_conn(
            &mut ctx_fwd,
            &mut ctl_fwd,
            &mut writer_fwd,
            "g1".to_string(),
            broken_io(),
            Vec::new(),
            None,
            true,
            false,
        )
        .await;
        assert!(res.is_ok());
        assert_eq!(
            ctl_fwd.pending_requests.len(),
            1,
            "group-selected conn must be queued at the named backend (g1), not re-selected"
        );
        assert!(
            rx_run2.try_recv().is_err(),
            "group-selected conn must not bounce to the other member (run-2)"
        );

        // Conn 2: the listener's counter advanced, so it selected g2
        // (run-2) and forwarded there with group_selected=true. It must
        // stay at run-2 — not bounce back to run-1.
        let (mut ctx_bk, mut ctl_bk) = test_context(&state, "run-2");
        let mut writer_bk = Vec::new();
        let res = handle_proxy_user_conn(
            &mut ctx_bk,
            &mut ctl_bk,
            &mut writer_bk,
            "g2".to_string(),
            broken_io(),
            Vec::new(),
            None,
            true,
            false,
        )
        .await;
        assert!(res.is_ok());
        assert_eq!(
            ctl_bk.pending_requests.len(),
            1,
            "group-selected conn must stay at the named backend (g2)"
        );
        // Nothing bounced: run-1 kept its conn and run-2 kept its own.
        assert_eq!(ctl_fwd.pending_requests.len(), 1, "no conn left run-1");
        assert!(
            rx_run2.try_recv().is_err(),
            "run-2 must not forward anything onward either"
        );
    }

    /// A work connection whose write side never becomes ready (simulating a
    /// congested yamux/KCP/TCP work conn) must NOT block `assign_or_queue`:
    /// `StartWorkConn` runs in the spawned bridge task, keeping the control
    /// loop responsive for heartbeats and other proxies.
    #[tokio::test]
    async fn stalled_work_conn_does_not_block_assign_or_queue() {
        struct StalledIo;

        impl tokio::io::AsyncRead for StalledIo {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Pending
            }
        }

        impl tokio::io::AsyncWrite for StalledIo {
            fn poll_write(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::task::Poll::Pending
            }

            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Pending
            }

            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Pending
            }
        }

        impl frp_core::transport::Transport for StalledIo {
            fn debug_name(&self) -> &'static str {
                "StalledIo"
            }
        }

        let state = test_state();
        let (ctx, mut ctl) = test_context(&state, "run-stalled");
        ctl.work_pool.push_back(PoolEntry {
            conn: IoStream::from(Box::new(StalledIo) as Box<dyn frp_core::transport::Transport>),
        });
        let mut writer = Vec::new();
        let cancel = tokio_util::sync::CancellationToken::new();

        let started = std::time::Instant::now();
        let retry_tx_clone = ctl.retry_tx.clone();
        let res = tokio::time::timeout(
            Duration::from_millis(500),
            assign_or_queue(
                &ctx,
                &mut ctl,
                &mut writer,
                test_req("p-stalled"),
                cancel.clone(),
                Some(retry_tx_clone),
            ),
        )
        .await
        .expect("assign_or_queue must return immediately even when work_conn stalls");
        assert!(res.is_ok());
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "assign_or_queue took {:?}",
            started.elapsed()
        );
        cancel.cancel();
    }

    /// When a retried request returns from a dead pooled work conn and a
    /// replacement work conn has ALREADY arrived in `work_pool`,
    /// `handle_retry_pending_request` must dispatch it immediately rather than
    /// parking it in `pending_requests` behind an idle pooled conn.
    #[tokio::test]
    async fn retry_pending_request_dispatches_into_available_pool_conn() {
        use frp_core::protocol::read_msg_v1;

        let state = test_state();
        let (ctx, mut ctl) = test_context(&state, "run-retry");
        let (mut work_client, work_server) = {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (c, a) = tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
            (c.unwrap(), a.unwrap().0)
        };
        ctl.work_pool.push_back(PoolEntry {
            conn: IoStream::Tcp(work_server),
        });
        let mut writer = Vec::new();

        handle_retry_pending_request(&ctx, &mut ctl, &mut writer, test_req("p-retry"))
            .await
            .expect("retry dispatch must succeed");

        assert!(ctl.work_pool.is_empty(), "replacement work conn consumed");
        assert!(
            ctl.pending_requests.is_empty(),
            "request dispatched immediately instead of idling in pending_requests"
        );
        let msg = tokio::time::timeout(Duration::from_secs(2), read_msg_v1(&mut work_client))
            .await
            .expect("StartWorkConn must arrive on replacement work conn")
            .expect("frame must parse");
        assert!(matches!(msg, FrpMessage::StartWorkConn(swc) if swc.proxy_name == "p-retry"));
        ctl.bridge_cancel.cancel();
    }

    /// The per-attempt write budget must stay strictly below the request
    /// budget, otherwise a wedged pooled conn burns the whole lifetime and the
    /// retry in `handle_retry_pending_request` is a no-op by construction.
    #[test]
    fn start_work_conn_write_timeout_clamps_to_a_fraction_of_the_budget() {
        // Default 10 s request budget → capped at the 2 s attempt budget.
        assert_eq!(
            start_work_conn_write_timeout(Duration::from_secs(10)),
            START_WORK_CONN_WRITE_TIMEOUT
        );
        // Unset `user_conn_timeout` falls back to the same 10 s default.
        assert_eq!(
            start_work_conn_write_timeout(pending_request_timeout(0)),
            START_WORK_CONN_WRITE_TIMEOUT
        );
        // A 1 s configured timeout must still leave retry room (a quarter).
        assert_eq!(
            start_work_conn_write_timeout(Duration::from_secs(1)),
            Duration::from_millis(250)
        );
        // Floor: never a zero-length write window, even for a tiny budget.
        assert_eq!(
            start_work_conn_write_timeout(Duration::from_millis(100)),
            Duration::from_millis(100)
        );
    }

    /// Re-inserting an older retried request after newer arrivals must preserve
    /// ascending `created_at` order so front-only expiry and FIFO dispatch work.
    #[test]
    fn reinsert_pending_request_preserves_created_at_monotonicity() {
        let mut q = VecDeque::new();
        let t0 = Instant::now();
        let mut newer = test_req("newer");
        newer.created_at = t0 + Duration::from_secs(2);
        let mut older = test_req("older");
        older.created_at = t0;
        let mut newest = test_req("newest");
        newest.created_at = t0 + Duration::from_secs(4);

        push_pending_request(&mut q, newer);
        push_pending_request(&mut q, newest);
        reinsert_pending_request(&mut q, older);

        let names: Vec<&str> = q.iter().map(|r| r.proxy_name.as_str()).collect();
        assert_eq!(names, vec!["older", "newer", "newest"]);
    }

    /// Excess stalled work connections arriving when `work_pool` is full must
    /// be capped by `ctl.reject_sem` (`MAX_CONCURRENT_POOL_REJECTIONS`) rather
    /// than spawning unbounded tasks.
    #[tokio::test]
    async fn pool_full_rejection_is_bounded_by_reject_sem() {
        struct StalledRejectIo;

        impl tokio::io::AsyncRead for StalledRejectIo {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
        }
        impl tokio::io::AsyncWrite for StalledRejectIo {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Poll::Pending
            }
            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
        }
        impl Transport for StalledRejectIo {
            fn debug_name(&self) -> &'static str {
                "StalledRejectIo"
            }
        }

        let state = test_state();
        let (mut ctx, mut ctl) = test_context(&state, "run-flood");
        ctx.pool_cap = 0; // force every incoming work conn into the pool-full branch
        let mut writer = Vec::new();

        for _ in 0..(MAX_CONCURRENT_POOL_REJECTIONS * 3) {
            let io = IoStream::from(Box::new(StalledRejectIo) as Box<dyn Transport>);
            handle_new_work_conn(&mut ctx, &mut ctl, &mut writer, io)
                .await
                .unwrap();
        }
        assert_eq!(ctl.reject_sem.available_permits(), 0);
        // Cancel frees all 16 permits promptly.
        ctl.bridge_cancel.cancel();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            ctl.reject_sem.available_permits(),
            MAX_CONCURRENT_POOL_REJECTIONS
        );
    }

    fn count_req_work_conns(buf: &[u8]) -> usize {
        buf.windows(super::super::REQ_WORK_CONN_V1_FRAME.len())
            .filter(|w| *w == super::super::REQ_WORK_CONN_V1_FRAME.as_slice())
            .count()
    }

    /// Go frp #5662: a pool hit replenishes only while the pool is below the
    /// client-requested size, so surplus (late) work connections drain.
    #[tokio::test]
    async fn pool_hit_replenishes_only_below_requested_size() {
        let state = test_state();
        let (mut ctx, mut ctl) = test_context(&state, "run-replenish");
        ctx.pool_count = 2;
        ctx.pool_cap = 2 + WORK_POOL_EXTRA;
        let mut writer = Vec::new();

        // Below requested size (1 < 2): consuming sends one replacement.
        ctl.work_pool.push_back(PoolEntry { conn: broken_io() });
        assign_or_queue(
            &ctx,
            &mut ctl,
            &mut writer,
            test_req("p1"),
            tokio_util::sync::CancellationToken::new(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(count_req_work_conns(&writer), 1);

        // Exact boundary (popped 2 -> 1 < 2): consuming MUST still replenish.
        writer.clear();
        for _ in 0..2 {
            ctl.work_pool.push_back(PoolEntry { conn: broken_io() });
        }
        assign_or_queue(
            &ctx,
            &mut ctl,
            &mut writer,
            test_req("p-exact-below"),
            tokio_util::sync::CancellationToken::new(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(ctl.work_pool.len(), 1);
        assert_eq!(
            count_req_work_conns(&writer),
            1,
            "pool dropping to pool_count - 1 must request 1 replacement"
        );

        // At requested size after pop (3 -> 2 >= 2): consuming must NOT replenish.
        writer.clear();
        ctl.work_pool.clear();
        for _ in 0..3 {
            ctl.work_pool.push_back(PoolEntry { conn: broken_io() });
        }
        assign_or_queue(
            &ctx,
            &mut ctl,
            &mut writer,
            test_req("p2"),
            tokio_util::sync::CancellationToken::new(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(ctl.work_pool.len(), 2);
        assert_eq!(
            count_req_work_conns(&writer),
            0,
            "surplus pooled work conns must drain without replenishment"
        );
        assert!(
            refill_deadline(&ctx, &ctl).is_none(),
            "pool at requested size needs no idle refill"
        );
    }

    /// Go frp #5662: a pool miss asks for exactly one work conn (previously
    /// it asked once, then again after the next conn arrived).
    #[tokio::test]
    async fn miss_requests_one_work_conn() {
        let state = test_state();
        let (mut ctx, mut ctl) = test_context(&state, "run-miss");
        ctx.pool_count = 2;
        ctx.pool_cap = 2 + WORK_POOL_EXTRA;
        let mut writer = Vec::new();

        assign_or_queue(
            &ctx,
            &mut ctl,
            &mut writer,
            test_req("p1"),
            tokio_util::sync::CancellationToken::new(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(ctl.pending_requests.len(), 1);
        assert_eq!(ctl.active_work_conn_requests, 1);
        assert_eq!(count_req_work_conns(&writer), 1);

        // Serving the pending request releases the token, and the work conn
        // does not trigger another ReqWorkConn.
        handle_new_work_conn(&mut ctx, &mut ctl, &mut writer, broken_io())
            .await
            .unwrap();
        assert!(ctl.pending_requests.is_empty());
        assert_eq!(ctl.active_work_conn_requests, 0);
        assert_eq!(count_req_work_conns(&writer), 1);
    }

    /// Go frp #5662: after the initial batch a client whose work-conn dials
    /// fail silently gets one idle top-up of the missing connections once
    /// `user_conn_timeout` passes, bounded by `WORK_POOL_EXTRA`.
    #[tokio::test]
    async fn idle_refill_requests_missing_up_to_cap() {
        let state = test_state();
        let (mut ctx, mut ctl) = test_context(&state, "run-refill");
        ctx.pool_count = 20;
        ctx.pool_cap = 20 + WORK_POOL_EXTRA;
        assert!(
            refill_delay(&ctx).is_some(),
            "test_state user_conn_timeout must be > 0"
        );
        let mut writer = Vec::new();

        // An outstanding request suppresses refill while still pending.
        ctl.active_work_conn_requests = 1;
        ctl.refill_after = Some(Instant::now() - Duration::from_secs(1));
        assert!(refill_deadline(&ctx, &ctl).is_none());
        check_work_conn_pool(&ctx, &mut ctl, &mut writer)
            .await
            .unwrap();
        assert!(writer.is_empty());
        assert!(ctl.refill_after.is_some());

        // Idle + deadline passed: request min(missing, WORK_POOL_EXTRA)=10.
        ctl.active_work_conn_requests = 0;
        assert!(refill_deadline(&ctx, &ctl).is_some());
        check_work_conn_pool(&ctx, &mut ctl, &mut writer)
            .await
            .unwrap();
        assert_eq!(count_req_work_conns(&writer), WORK_POOL_EXTRA);
        assert!(ctl.refill_after.is_none());

        // Partial gap below WORK_POOL_EXTRA (pool_count=4, len=1 -> missing=3):
        // pin the exact subtraction `pool_count - work_pool.len()`.
        writer.clear();
        ctx.pool_count = 4;
        ctx.pool_cap = 4 + WORK_POOL_EXTRA;
        ctl.work_pool.clear();
        ctl.work_pool.push_back(PoolEntry { conn: broken_io() });
        ctl.refill_after = Some(Instant::now() - Duration::from_secs(1));
        check_work_conn_pool(&ctx, &mut ctl, &mut writer)
            .await
            .unwrap();
        assert_eq!(count_req_work_conns(&writer), 3);

        // Before the deadline nothing is sent.
        writer.clear();
        ctl.refill_after = Some(Instant::now() + Duration::from_secs(60));
        check_work_conn_pool(&ctx, &mut ctl, &mut writer)
            .await
            .unwrap();
        assert!(writer.is_empty());
    }

    /// Go frp TestWorkConnRefillAfterLostReply invariant: a finish without an
    /// expected reply must not push an existing refill deadline forward.
    #[tokio::test]
    async fn finish_without_reply_preserves_refill_deadline() {
        let state = test_state();
        let (ctx, mut ctl) = test_context(&state, "run-preserve");
        let original = Instant::now() + Duration::from_secs(5);
        ctl.refill_after = Some(original);
        ctl.active_work_conn_requests = 2;
        finish_work_conn_request(&ctx, &mut ctl, false);
        assert_eq!(ctl.active_work_conn_requests, 1);
        assert_eq!(ctl.refill_after, Some(original));
    }

    /// Any retry re-enqueue (pool empty or retry budget exhausted) must emit
    /// its own ReqWorkConn so the queued entry never starves waiting for an
    /// already-delivered or non-existent pool replenish.
    #[tokio::test]
    async fn retry_without_pending_replenish_requests_work_conn() {
        let state = test_state();
        let (mut ctx, mut ctl) = test_context(&state, "run-retry-req");
        ctx.pool_count = 2;
        ctx.pool_cap = 2 + WORK_POOL_EXTRA;
        let mut writer = Vec::new();
        let mut req = test_req("p-retry");
        req.retry_count = 1;
        handle_retry_pending_request(&ctx, &mut ctl, &mut writer, req)
            .await
            .unwrap();
        assert_eq!(ctl.pending_requests.len(), 1);
        assert_eq!(ctl.active_work_conn_requests, 1);
        assert_eq!(
            count_req_work_conns(&writer),
            1,
            "retry must request the replacement work conn it is waiting for"
        );
    }

    /// Go frp TestWorkConnBurst: pool 2 + N concurrent misses ask for
    /// exactly pool + N work conns; late arrivals restore the pool to target.
    #[tokio::test]
    async fn burst_requests_exactly_pool_plus_misses() {
        let state = test_state();
        let (mut ctx, mut ctl) = test_context(&state, "run-burst");
        ctx.pool_count = 2;
        ctx.pool_cap = 2 + WORK_POOL_EXTRA;
        for _ in 0..2 {
            ctl.work_pool.push_back(PoolEntry { conn: broken_io() });
        }
        let mut writer = Vec::new();
        for _ in 0..2 {
            assign_or_queue(
                &ctx,
                &mut ctl,
                &mut writer,
                test_req("hit"),
                tokio_util::sync::CancellationToken::new(),
                None,
            )
            .await
            .unwrap();
        }
        for _ in 0..5 {
            assign_or_queue(
                &ctx,
                &mut ctl,
                &mut writer,
                test_req("miss"),
                tokio_util::sync::CancellationToken::new(),
                None,
            )
            .await
            .unwrap();
        }
        assert_eq!(count_req_work_conns(&writer), 7);
        assert_eq!(ctl.pending_requests.len(), 5);
        assert_eq!(ctl.active_work_conn_requests, 5);
        for _ in 0..7 {
            handle_new_work_conn(&mut ctx, &mut ctl, &mut writer, broken_io())
                .await
                .unwrap();
        }
        assert!(ctl.pending_requests.is_empty());
        assert_eq!(ctl.work_pool.len(), 2);
        assert_eq!(ctl.active_work_conn_requests, 0);
        assert_eq!(count_req_work_conns(&writer), 7);
    }

    struct FailingControlWriter;

    impl tokio::io::AsyncWrite for FailingControlWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "control stream broken",
            )))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "control stream broken",
            )))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn pool_hit_replenish_write_error_fails_control_session() {
        let state = test_state();
        let (mut ctx, mut ctl) = test_context(&state, "run-hit-write-err");
        ctx.pool_count = 2;
        ctx.pool_cap = 2 + WORK_POOL_EXTRA;
        ctl.work_pool.push_back(PoolEntry { conn: broken_io() });
        let mut writer = FailingControlWriter;

        let res = assign_or_queue(
            &ctx,
            &mut ctl,
            &mut writer,
            test_req("p-hit-err"),
            tokio_util::sync::CancellationToken::new(),
            None,
        )
        .await;
        assert!(
            res.is_err(),
            "a failed replenish write taints the encrypted control writer and must terminate the session"
        );
    }

    #[tokio::test]
    async fn idle_refill_write_error_fails_control_session_and_restores_counter() {
        let state = test_state();
        let (mut ctx, mut ctl) = test_context(&state, "run-refill-write-err");
        ctx.pool_count = 3;
        ctx.pool_cap = 3 + WORK_POOL_EXTRA;
        ctl.refill_after = Some(Instant::now() - Duration::from_secs(1));
        let mut writer = FailingControlWriter;

        let res = check_work_conn_pool(&ctx, &mut ctl, &mut writer).await;
        assert!(
            res.is_err(),
            "a failed idle-refill write taints the encrypted control writer and must return Err(())"
        );
        assert_eq!(ctl.active_work_conn_requests, 0);
    }

    async fn tcp_pair_io() -> (IoStream, tokio::net::TcpStream) {
        let ln = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = ln.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let (server, _) = ln.accept().await.expect("accept");
        (IoStream::Tcp(server), client)
    }

    fn test_state_with_timeout(user_conn_timeout: u64) -> Arc<crate::state::AppState> {
        let cfg = frp_core::config::ServerConfig::default();
        Arc::new(crate::state::AppState::new(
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
            user_conn_timeout,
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

    #[tokio::test]
    async fn retry_exhausted_with_arrived_pool_conn_dispatches_instead_of_stranding() {
        let state = test_state();
        let (mut ctx, mut ctl) = test_context(&state, "run-retry-cap-pool");
        ctx.pool_count = 3;
        ctx.pool_cap = 3 + WORK_POOL_EXTRA;
        // Even when work_pool is non-empty (either remaining stale conns from
        // the same batch or replacements that arrived ahead of retry_rx), once
        // MAX_POOL_WORK_CONN_RETRIES is exhausted re-enqueueing into
        // pending_requests MUST request a fresh work conn so an arriving
        // NewWorkConn wakes and serves the queued request rather than stranding
        // it with 0 in-flight requests.
        let (work_server, _work_client) = tcp_pair_io().await;
        ctl.work_pool.push_back(PoolEntry { conn: work_server });

        let mut writer = Vec::new();
        let mut req = test_req("p-exhausted");
        req.retry_count = MAX_POOL_WORK_CONN_RETRIES;

        handle_retry_pending_request(&ctx, &mut ctl, &mut writer, req)
            .await
            .unwrap();

        assert_eq!(ctl.pending_requests.len(), 1);
        assert_eq!(ctl.active_work_conn_requests, 1);
        assert_eq!(
            count_req_work_conns(&writer),
            1,
            "exhausted pool retry must emit a fresh ReqWorkConn so pending_requests cannot hang 10s"
        );

        let (fresh_server, mut fresh_client) = tcp_pair_io().await;
        handle_new_work_conn(&mut ctx, &mut ctl, &mut writer, fresh_server)
            .await
            .unwrap();
        assert!(ctl.pending_requests.is_empty());
        assert_eq!(ctl.active_work_conn_requests, 0);
        let msg = frp_core::protocol::read_msg_v1(&mut fresh_client)
            .await
            .expect("freshly delivered NewWorkConn must immediately serve the queued request");
        assert!(matches!(msg, frp_core::msg::FrpMessage::StartWorkConn(_)));
    }

    #[tokio::test]
    async fn concurrent_dead_pooled_conns_never_strand_delayed_retry_without_req_work_conn() {
        let state = test_state();
        let (mut ctx, mut ctl) = test_context(&state, "run-concurrent-dead");
        ctx.pool_count = 1;
        ctx.pool_cap = 1 + WORK_POOL_EXTRA;
        let mut writer = Vec::new();

        // t=0: work_pool has dead1 (stalls on flush). req1 pops dead1 (sends ReqWorkConn #1)
        // and stalls for 2s in a spawned StartWorkConn flush task.
        let stalled_work =
            IoStream::from(Box::new(FlushStalledWorkTransport) as Box<dyn Transport>);
        ctl.work_pool.push_back(PoolEntry { conn: stalled_work });
        let cancel = ctl.bridge_cancel.clone();
        let retry_tx1 = ctl.retry_tx.clone();
        assign_or_queue(
            &ctx,
            &mut ctl,
            &mut writer,
            test_req("req1"),
            cancel.clone(),
            Some(retry_tx1),
        )
        .await
        .unwrap();
        assert_eq!(count_req_work_conns(&writer), 1);

        // t=0.05s: client responds to ReqWorkConn #1 with dead2, which enters work_pool.
        handle_new_work_conn(&mut ctx, &mut ctl, &mut writer, broken_io())
            .await
            .unwrap();
        assert_eq!(ctl.work_pool.len(), 1);

        // t=0.10s: req2 pops dead2 (sends ReqWorkConn #2), fails immediately,
        // and re-enqueues into pending_requests.
        let retry_tx2 = ctl.retry_tx.clone();
        assign_or_queue(
            &ctx,
            &mut ctl,
            &mut writer,
            test_req("req2"),
            cancel,
            Some(retry_tx2),
        )
        .await
        .unwrap();
        assert_eq!(count_req_work_conns(&writer), 2);
        let retried_req2 = tokio::time::timeout(Duration::from_secs(1), ctl.retry_rx.recv())
            .await
            .expect("req2 must fail immediately")
            .expect("req2 retry msg");
        handle_retry_pending_request(&ctx, &mut ctl, &mut writer, *retried_req2)
            .await
            .unwrap();

        // Client delivers healthy conn for ReqWorkConn #2, serving req2.
        let (healthy2_s, _healthy2_c) = tcp_pair_io().await;
        handle_new_work_conn(&mut ctx, &mut ctl, &mut writer, healthy2_s)
            .await
            .unwrap();
        assert!(ctl.pending_requests.is_empty());
        assert!(ctl.work_pool.is_empty());

        // Now req1's stalled write fails and returns via retry_rx while
        // work_pool is empty and 0 ReqWorkConns are in flight on the wire!
        let before_req1_retry = count_req_work_conns(&writer);
        let retried_req1 = tokio::time::timeout(Duration::from_secs(4), ctl.retry_rx.recv())
            .await
            .expect("req1 stalled flush must return via retry_rx")
            .expect("req1 retry msg");
        handle_retry_pending_request(&ctx, &mut ctl, &mut writer, *retried_req1)
            .await
            .unwrap();

        assert_eq!(ctl.pending_requests.len(), 1);
        assert_eq!(
            count_req_work_conns(&writer),
            before_req1_retry + 1,
            "req1 re-enqueue must emit a fresh ReqWorkConn instead of starving with 0 in-flight requests"
        );
    }

    #[tokio::test]
    async fn huge_user_conn_timeout_does_not_overflow_instant_and_zero_uses_default() {
        let state_huge = test_state_with_timeout(u64::MAX);
        let (mut ctx_huge, mut ctl_huge) = test_context(&state_huge, "run-huge-timeout");
        ctx_huge.pool_count = 2;
        // Must degrade gracefully to None rather than panicking on Instant + Duration::MAX.
        note_refill(&ctx_huge, &mut ctl_huge, true);
        assert!(ctl_huge.refill_after.is_none());

        let state_zero = test_state_with_timeout(0);
        let (mut ctx_zero, mut ctl_zero) = test_context(&state_zero, "run-zero-timeout");
        ctx_zero.pool_count = 2;
        assert_eq!(
            refill_delay(&ctx_zero),
            Some(DEFAULT_PENDING_REQUEST_TIMEOUT),
            "user_conn_timeout == 0 means unset (10s default, matching Go EmptyOr and pending_request_timeout)"
        );
        note_refill(&ctx_zero, &mut ctl_zero, true);
        assert!(ctl_zero.refill_after.is_some());
    }

    #[tokio::test]
    async fn miss_enqueue_does_not_anchor_refill_deadline_before_completion() {
        let state = test_state();
        let (mut ctx, mut ctl) = test_context(&state, "run-miss-anchor");
        ctx.pool_count = 2;
        ctx.pool_cap = 2 + WORK_POOL_EXTRA;
        ctl.refill_after = None;
        let mut writer = Vec::new();

        assign_or_queue(
            &ctx,
            &mut ctl,
            &mut writer,
            test_req("p-miss"),
            tokio_util::sync::CancellationToken::new(),
            None,
        )
        .await
        .unwrap();
        assert!(
            ctl.refill_after.is_none(),
            "enqueuing a miss must not anchor refill_after before the request finishes"
        );

        handle_new_work_conn(&mut ctx, &mut ctl, &mut writer, broken_io())
            .await
            .unwrap();
        assert!(
            ctl.refill_after.is_some(),
            "completing the miss arms refill_after at completion time"
        );
    }
}
