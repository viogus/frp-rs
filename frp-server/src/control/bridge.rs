use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf};
use tracing::{debug, warn};

use futures_util::FutureExt;

use frp_core::cipher_stream::{CipherReader, CipherWriter};
use frp_core::encryption::derive_key;
use frp_core::metrics::ConnGuard;
use frp_core::msg::{self, FrpMessage};
use frp_core::protocol::{
    read_msg_v1, read_msg_v2_udp_binary_socket, read_msg_v2_with_udp_codec, write_msg_v1,
    write_msg_v2_with_udp_codec, write_v1_frame_scratch, write_v2_frame_in_place, UdpBinaryRead,
    V2_FRAME_HEADER_LEN, V2_FRAME_TYPE_MESSAGE,
};
use frp_core::snappy_stream::{SnappyStreamReader, SnappyStreamWriter};
use frp_core::transport::{split_work_conn_halves, IoStream};

use crate::service::AppState;

use super::pool::PendingRequest;

mod injector;
use injector::ResponseHeaderInjector;

mod sudp;
use sudp::run_sudp_message_bridge;

mod udp;
pub(crate) use udp::assign_udp_work_conn;
#[cfg(test)]
use udp::run_udp_work_conn;
#[cfg(test)]
use udp::UDP_WORK_CONN_READ_TIMEOUT;

mod assign;
pub(crate) use assign::assign_work_to_proxy;
#[cfg(test)]
use assign::http_leg_head_deadline;

/// RAII guard that tracks an active bridge connection for graceful shutdown drain.
struct ActiveGuard(std::sync::Arc<AppState>);
impl ActiveGuard {
    fn new(state: &std::sync::Arc<AppState>) -> Self {
        state.active_connections.fetch_add(1, Ordering::Relaxed);
        Self(state.clone())
    }
}
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.active_connections.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Log a bridge-task panic. Bridge tasks are spawned fire-and-forget and
/// their JoinHandles deliberately dropped, so a panic used to be silently
/// swallowed by Tokio (audit round 5, MEDIUM). The RAII `ConnGuard` still
/// releases the connection slot during unwind, but the panic cause was lost
/// — `catch_unwind` at the spawn sites preserves the diagnostic.
/// Which shape a plain (unencrypted work connection) request takes, in priority
/// order. Spelled inline, the third arm is a six-term condition whose terms each
/// exist because of an incident; naming it makes the list reviewable and
/// testable, and forces a comment per term.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PlainPath {
    /// XTCP/STCP fallback: needs the pooled relay, not `splice`.
    PooledXttpFallback,
    /// A bandwidth limit is configured.
    RateLimited,
    /// Compression off, no VHost pre-read, no header injector, no visitor-segment
    /// wrapping: the only shape where `splice(2)` applies directly.
    FastRelay,
    /// Non-empty pre-read (e.g. VHost HTTPS SNI, TCPMux passthrough, or HTTP
    /// CONNECT head) with no compression, no header injector, and no visitor
    /// wrapping: write + flush `pre_read` first, credit inbound metrics, then
    /// enter `relay_plain_fast`.
    FastRelayPreRead,
    /// Everything else: split both sides, let the plain core (de)compress.
    Slow,
}

fn plain_path(
    xctp_visitor_fallback: bool,
    bw_limited: bool,
    comp_key: bool,
    pre_read_is_empty: bool,
    has_header_injector: bool,
    visitor_encrypted: bool,
    visitor_comp: bool,
) -> PlainPath {
    if xctp_visitor_fallback {
        PlainPath::PooledXttpFallback
    } else if bw_limited {
        PlainPath::RateLimited
    } else if !comp_key && !has_header_injector && !visitor_encrypted && !visitor_comp {
        if pre_read_is_empty {
            PlainPath::FastRelay
        } else {
            PlainPath::FastRelayPreRead
        }
    } else {
        PlainPath::Slow
    }
}

fn log_bridge_panic(proxy_name: &str, what: &str, p: Box<dyn std::any::Any + Send>) {
    let msg = p
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| p.downcast_ref::<String>().map(|s| s.as_str()))
        .unwrap_or("(unknown)");
    tracing::error!(
        proxy_name = %proxy_name,
        panic = %msg,
        "Bridge task panicked: {what} (proxy '{}', panic: {})",
        proxy_name,
        msg
    );
}

/// Relay plain traffic between two IoStreams, preferring zero-copy splice
/// on Linux when both sides are raw TCP.
async fn relay_plain_fast(
    user_conn: IoStream,
    work_conn: IoStream,
    metrics: &Arc<frp_core::metrics::ProxyMetrics>,
) {
    relay_plain_fast_inner(user_conn, work_conn, metrics).await
}

/// Fast plain relay: when both sides are raw TCP, uses `relay_tcp_fast`
/// (zero-copy `splice(2)` on Linux; lock-free `TcpStream::into_split()` with
/// pooled buffers on non-Linux). Falls back to `relay_plain_pooled` for
/// non-TCP transports (yamux, QUIC, KCP, TLS, WebSocket).
async fn relay_plain_fast_inner(
    user_conn: IoStream,
    work_conn: IoStream,
    metrics: &Arc<frp_core::metrics::ProxyMetrics>,
) {
    // Two-arm dispatch so the Tcp arm consumes the streams while the other
    // arm hands them to `relay_plain_pooled`. `try_tcp()` (borrow check) then
    // `into_tcp()` (owned) — no await between, so the transport cannot change.
    if user_conn.try_tcp().is_some() && work_conn.try_tcp().is_some() {
        let user = user_conn
            .into_tcp()
            .expect("try_tcp confirmed raw TCP above");
        let work = work_conn
            .into_tcp()
            .expect("try_tcp confirmed raw TCP above");
        if let Err(e) = frp_core::bridge::relay_tcp_fast(user, work, Some(metrics)).await {
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::NotConnected
                    | std::io::ErrorKind::UnexpectedEof
            ) {
                tracing::debug!(error = %e, "TCP fast-path bridge closed: {}", e);
            } else {
                tracing::warn!(error = %e, "TCP fast-path bridge closed with error: {}", e);
            }
        }
    } else {
        // Pooled-buffer relay (P3): copy_bidirectional_with_sizes allocated
        // two fresh 32 KiB buffers per bridge call; PoolGuard recycles them
        // across connections (FRP_BRIDGE_BUF_KB still governs the size).
        if let Err(e) =
            frp_core::bridge::relay_plain_pooled(user_conn, work_conn, Some(metrics)).await
        {
            tracing::debug!(error = %e, "plain fast-path bridge closed: {}", e);
        }
    }
}

/// Type-erased user-side bridge halves: erasing the per-transport types lets
/// `bridge_encrypted` & friends share one monomorphization, and lets the
/// visitor-segment Cipher wrapper (`CipherReader`/`CipherWriter`) and the
/// plain boxed halves be handled uniformly.
type UserBridgeHalves = (
    Box<dyn tokio::io::AsyncRead + Unpin + Send>,
    Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
);

/// Split the visitor (user) conn into bridge halves, wrapping them in
/// `CipherReader`/`CipherWriter` with `derive_key(sk)` when visitor-segment
/// encryption is enabled (`visitor_enc_key = Some(key)`) and in
/// `SnappyStreamReader`/`SnappyStreamWriter` when visitor-segment compression
/// is enabled (`visitor_comp`).
///
/// Wire order matches Go frp's `VisitorManager.NewConn` (`WithEncryption`
/// outer, `WithCompression` inner): write plaintext → snappy → CFB → socket,
/// so the enc+comp wrapper is `SnappyStreamReader::new(CipherReader::new(...))`
/// / `SnappyStreamWriter::new(CipherWriter::new(...))`. A compression-only
/// visitor wraps the raw halves in Snappy directly.
///
/// When the `compression` feature is disabled, `SnappyStream*` degrades to a
/// transparent passthrough, so a compression-only visitor bridges plaintext
/// (same behavior as the provider-segment `compress_chunk_into` passthrough).
///
/// Returns `Err` (with a warn-worthy message) only when the underlying
/// transport cannot be split (same guard as `split_work_conn_halves`).
fn split_user_side(
    visitor_enc_key: Option<[u8; 16]>,
    visitor_comp: bool,
    user_conn: IoStream,
) -> Result<UserBridgeHalves, &'static str> {
    let (u_r, u_w) = split_work_conn_halves(user_conn)?;
    let (u_r, u_w): UserBridgeHalves = if let Some(key) = visitor_enc_key {
        (
            Box::new(CipherReader::new(u_r, key)),
            // Audit B2: IV-generation failure is an error, not an abort.
            Box::new(CipherWriter::new(u_w, key).map_err(|_| "OS random generator failed")?),
        )
    } else {
        (u_r, u_w)
    };
    if visitor_comp {
        Ok((
            Box::new(SnappyStreamReader::new(u_r)),
            Box::new(SnappyStreamWriter::new(u_w)),
        ))
    } else {
        Ok((u_r, u_w))
    }
}

/// Compute the visitor-segment encryption key from the proxy's `sk`
/// (`derive_key(sk)`), when the visitor declared `use_encryption`. Empty sk is
/// treated as "no key": we warn and bridge plaintext (robustness over exact
/// Go parity — Go would PBKDF2 an empty string into a weak key). Shared by the
/// byte-stream and SUDP message bridges so the logic (and its warn) cannot
/// drift apart (audit #12).
fn visitor_encryption_key(
    proxy_info: Option<&std::sync::Arc<crate::proxy::ProxyInfo>>,
    proxy_name: &str,
    use_encryption: bool,
) -> Option<[u8; 16]> {
    if !use_encryption {
        return None;
    }
    match proxy_info
        .and_then(|p| p.sk.as_deref())
        .filter(|s| !s.is_empty())
    {
        Some(sk) => Some(derive_key(sk)),
        None => {
            warn!(
                proxy_name = %proxy_name,
                "visitor declared use_encryption but proxy '{}' has no secret_key; \
                 bridging visitor segment in plaintext",
                proxy_name
            );
            None
        }
    }
}

/// Checked split of the user-side (visitor-segment) conn: calls `split_user_side`
/// and turns the `Err(&'static str)` into a `warn!`-and-None, so call sites use
/// `let Some((u_r, u_w)) = try_split_user_side(...) else { return };` instead of
/// repeating the five-line warn-return match (audit #12 — the pattern drifted
/// across SUDP and byte-stream bridges).
fn try_split_user_side(
    visitor_enc_key: Option<[u8; 16]>,
    visitor_comp: bool,
    user_conn: IoStream,
) -> Option<UserBridgeHalves> {
    match split_user_side(visitor_enc_key, visitor_comp, user_conn) {
        Ok(pair) => Some(pair),
        Err(msg) => {
            warn!("{msg}");
            None
        }
    }
}

/// Checked split of the work-conn halves: turns the `Err(&'static str)` into a
/// `warn!`-and-None (audit #12, dedup of the repeated warn-return match).
fn try_split_work_halves(
    work_conn: IoStream,
) -> Option<(
    Box<dyn tokio::io::AsyncRead + Unpin + Send>,
    Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
)> {
    match split_work_conn_halves(work_conn) {
        Ok(pair) => Some(pair),
        Err(msg) => {
            warn!("{msg}");
            None
        }
    }
}

/// Holds split user-side halves as one `AsyncRead`+`AsyncWrite` object so the
/// XTCP STCP fallback can keep its `copy_bidirectional` semantics via the
/// pooled relay `relay_plain_pooled` (both directions run to completion — or
/// the still-open direction gives up after one idle `HALF_CLOSE_LINGER_TIMEOUT`
/// window, `frp-core/src/bridge.rs`; the work side is only shut down after the
/// full bidirectional copy — avoids the premature-FIN race that a
/// join-of-two-halves bridge would reintroduce).
struct UserSide<R, W> {
    r: R,
    w: W,
}

impl<R: AsyncRead + Unpin, W: tokio::io::AsyncWrite + Unpin> AsyncRead for UserSide<R, W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.r).poll_read(cx, buf)
    }
}

impl<R: AsyncRead + Unpin, W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite
    for UserSide<R, W>
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.w).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.w).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.w).poll_shutdown(cx)
    }
}

/// Connections served by the `PlainPath::PooledXttpFallback` arm.
///
/// Test support only. Off Linux the arm is behaviourally indistinguishable
/// from its neighbour — `relay_plain_fast_inner` *is* `relay_plain_pooled`
/// there, so a `tcp`/XTCP pair bridges identically whichever arm runs, and a
/// byte-level e2e passes even with the plan's `xtcp` term rewritten to
/// `false` (measured). This counter is the only portable way to pin that the
/// arm is SELECTED: `frp-client/tests/xtcp_pooled_relay_e2e.rs` asserts it
/// moved, and that assertion goes red under the same mutation. Same shape and
/// rationale as [`frp_core::splice::bridge_splice_calls`].
static POOLED_XTCP_FALLBACK_BRIDGES: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Connections this process has served through [`PlainPath::PooledXttpFallback`].
///
/// Test support only — see the static's docs for why the arm needs a counter
/// to be pinned at all.
#[doc(hidden)]
pub fn pooled_xtcp_fallback_bridges() -> u64 {
    POOLED_XTCP_FALLBACK_BRIDGES.load(std::sync::atomic::Ordering::Relaxed)
}

/// Bridge a user connection to a work connection for one proxy.
///
/// Runs inside the spawned bridge task. Extracted from `assign_work_to_proxy`
/// so the spawn site is a plain call and the bridge logic lives in its own
/// state machine instead of a 54 KiB inline closure.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
async fn run_work_bridge(
    mut work_conn: IoStream,
    req: PendingRequest,
    proxy_info: Option<Arc<crate::proxy::ProxyInfo>>,
    encryption_key: [u8; 16],
    metrics: Arc<frp_core::metrics::ProxyMetrics>,
    header_timeout: Option<std::time::Duration>,
    state: Arc<AppState>,
    v2: bool,
) {
    let _guard = ConnGuard::new(metrics.clone());
    let _drain = ActiveGuard::new(&state);

    // --- Encryption decisions (Go frp three-stage model) ---
    // Provider segment (work conn): token-based encryption from the proxy
    // config (`req.use_encryption`). SUDP previously forced plaintext here —
    // the per-packet transform model is now aligned with Go's stream
    // encryption, so SUDP honors the provider-segment encryption too.
    // (SUDP compression stays off — see `comp_key` below.)
    let is_sudp = proxy_info.as_ref().is_some_and(|p| p.proxy_type == "sudp");
    let use_enc = req.use_encryption;

    // SUDP data plane: when the visitor and provider segments use the same
    // wire protocol + packet codec, the byte-stream bridge below is
    // correct (Go `libio.Join`); when they differ, Go frp v0.71.0 routes
    // the pair through `joinSUDPMessageBridge`, which decodes and re-encodes
    // every packet on each side. The mismatch happens during upgrades —
    // e.g. a V1/JSON visitor talking to a V2/binary provider — and a plain
    // byte-stream relay would make the provider misparse the visitor's
    // frames ("unexpected V2 frame type"). Route mismatches to the
    // message-level bridge; identical encodings keep the zero-copy path.
    if is_sudp {
        let provider_codec = proxy_info
            .as_ref()
            .map(|p| p.udp_packet_codec.clone())
            .unwrap_or_default();
        let visitor_codec = req.visitor_udp_packet_codec.as_str();
        let mixed = normalize_wire_protocol(v2) != normalize_wire_protocol(req.visitor_v2)
            || provider_codec != visitor_codec;
        if mixed {
            tracing::info!(
                proxy_name = %req.proxy_name,
                provider_wire = %normalize_wire_protocol(v2),
                provider_codec = %provider_codec,
                visitor_wire = %normalize_wire_protocol(req.visitor_v2),
                visitor_codec = %visitor_codec,
                "bridging mixed SUDP packet encodings (message-level bridge)"
            );
            return run_sudp_message_bridge(
                work_conn,
                req,
                proxy_info,
                encryption_key,
                metrics,
                v2,
                &provider_codec,
            )
            .await;
        }
    }

    // Visitor segment (user conn): sk-based encryption when the visitor
    // declared `use_encryption` in NewVisitorConn (Go three-stage model,
    // stage 1). The visitor conn is wrapped in CipherReader/CipherWriter with
    // `derive_key(sk)` and only then joined to the provider segment
    // (token encryption or plaintext) — two nested layers, mirroring Go's
    // three-stage model.
    //
    // Empty sk: Go frp would still PBKDF2 an empty string and encrypt (the
    // key is just weak); we warn and bridge plaintext to keep the tunnel
    // usable (robustness over exact parity).
    let visitor_enc_key = visitor_encryption_key(
        proxy_info.as_ref(),
        &req.proxy_name,
        req.visitor_use_encryption,
    );

    // Whether visitor-segment encryption/compression is on. The user conn is
    // NOT split here — each bridge branch below calls
    // `split_user_side(visitor_enc_key, visitor_comp, req.user_conn)`, which
    // wraps the halves in CipherReader/CipherWriter (when the key is present)
    // and SnappyStreamReader/SnappyStreamWriter (when compression is on),
    // keeping the plain IoStream available for the relay_plain_fast splice
    // path (only taken when neither wrapping applies). CipherWriter::poll_flush
    // already sends the IV eagerly, and the first write to the user side
    // carries it, so no manual IV flush is needed.
    let visitor_encrypted = visitor_enc_key.is_some();
    if visitor_encrypted {
        debug!(
            proxy_name = %req.proxy_name,
            "Visitor-segment encryption on for proxy '{}' (derive_key(sk))", req.proxy_name
        );
    }

    // Visitor-segment compression: from the visitor's NewVisitorConn
    // use_compression declaration (`[[visitors]] transport.useCompression`),
    // Go 三段式第 1 段. Applied in `split_user_side` below — Snappy stream
    // inside the CFB layer when visitor-segment encryption is also on.
    let visitor_comp = req.visitor_use_compression;
    if visitor_comp {
        debug!(
            proxy_name = %req.proxy_name,
            "Visitor-segment compression on for proxy '{}'", req.proxy_name
        );
    }

    // The per-proxy SHARED bandwidth limiter (F1/F2): created once at proxy
    // registration (build_proxy_info) when mode == "server"/"both" and a
    // rate is set; one bucket covers BOTH directions and all concurrent
    // connections (Go frp v0.71.0 single-`rate.Limiter` parity — the mode
    // gate lives at registration, not per bridge call). "client"/empty mode
    // is the client's responsibility (Go: server creates a limiter only in
    // "server" mode).
    let bw_limiter = proxy_info
        .as_ref()
        .and_then(|p| p.bandwidth_limiter.clone());

    // The response-header injector runs for EVERY plain-HTTP non-CONNECT
    // leg (`proxy_type == "http"`, NOT `starts_with("http")`); clone the
    // HashMap at bridge time instead of deep-cloning it into every pending
    // request at enqueue time. Uses the resolved metadata (bridge-time
    // re-fetch when the enqueue-time snapshot was None).
    //
    // The empty-map case is deliberate: when
    // `response_headers` is not configured the injector carries NO headers
    // and is a pure deadline-only pass-through — splice no-ops over the
    // empty map and the response bytes are byte-identical to the
    // injector-less bridge, with TWO deliberate wire mutations (round-16
    // + round-18 C3b): a final 204/304 head loses its framing headers at
    // the splice (Go's write-layer suppression — Content-Length and
    // Transfer-Encoding on both, Content-Type on a 304 — see the inject
    // branch above), and a declared body a lying backend writes behind
    // that head is consumed, never relayed. Exactly those two statuses
    // differ from the raw bridge by design.
    // But the leg still gets Go
    // ResponseHeaderTimeout parity: the injector's absolute deadline
    // (armed at construction, never extended by interim 1xx) must run for
    // http non-CONNECT legs even with no headers configured — Go's
    // ReverseProxy arms ResponseHeaderTimeoutS from the transport config,
    // independent of any ModifyResponse. Routing these legs through the
    // injector also removes the duplicate one-shot first-read timeout in
    // the frp-core bridge (see the injector arms below).
    //
    // The two exclusions mirror Go v0.71.0 exactly:
    //   * https tunnels: HTTPSProxyConfig (pkg/config/v1/proxy.go:369) has
    //     no ResponseHeaders field — a wire-declared response_headers on an
    //     https proxy is silently dropped by Go, and the bridge here sees
    //     raw TLS bytes anyway (injecting would corrupt the ciphertext).
    //   * CONNECT tunnels on an http proxy: Go's connectHandler joins raw
    //     (http.go:282-285) — no host rewrite, no ModifyResponse, no
    //     ResponseHeaderTimeout — so the injector must not splice into the
    //     tunnel stream nor arm a head deadline on it. `request_is_connect`
    //     is set by the two vhost HTTP send sites (h1 + h2c) and rides the
    //     PendingRequest, including across run_id group forwarders.
    let injector_headers = proxy_info
        .as_ref()
        .filter(|p| p.proxy_type == "http" && !req.request_is_connect)
        .map(|p| p.compiled_response_headers.clone());

    // For encrypted bridges, pre_read bytes are passed into bridge_encrypted
    // which writes them through the CipherWriter (matching Go frp streaming CFB).
    if use_enc {
        let key = encryption_key;
        let Some((u_r, u_w)) = try_split_user_side(visitor_enc_key, visitor_comp, req.user_conn)
        else {
            return;
        };
        // One boxed split for every IoStream variant — a single
        // monomorphization of bridge_encrypted instead of one per variant.
        let Some((w_r, w_w)) = try_split_work_halves(work_conn) else {
            return;
        };
        // SUDP provider-segment compression stays off in BOTH bridge modes:
        // bridge_encrypted's Snappy stream would be misread by the provider's
        // frame reader as a V1 header (sNaPpY magic → "invalid V1 msg length").
        // Go's streaming compression model for the per-packet SUDP plane is
        // not unified here yet — this change is encryption-focused.
        let comp_key = req.use_compression && !is_sudp;
        if let Some(headers) = injector_headers {
            // Response-header injection MUST observe plaintext: the work
            // conn carries AES-128-CFB ciphertext, so decrypt FIRST via
            // CipherReader, THEN wrap in the injector. Audit round-14 A1:
            // with use_compression the decrypted stream is STILL
            // Snappy-encoded — the bridge's own decompressor runs below any
            // reader passed as work_r — so a `SnappyStreamReader` goes
            // between the CipherReader and the injector, and the
            // `_decompressed_read` bridge variant skips its read-side decode
            // (the user→work write side keeps compressing). Go parity: frp's
            // vhost ReverseProxy/ModifyResponse sits ABOVE the transport's
            // snappy layer and always injects into plaintext. Without this a
            // compressed http proxy + response_headers would splice into
            // Snappy bytes (corrupt stream) or silently never inject.
            let decrypted: Box<dyn AsyncRead + Unpin + Send> =
                Box::new(CipherReader::new(w_r, key));
            let injector_r: Box<dyn AsyncRead + Unpin + Send> = if comp_key {
                Box::new(frp_core::snappy_stream::SnappyStreamReader::new(decrypted))
            } else {
                decrypted
            };
            let injector =
                ResponseHeaderInjector::with_compiled(injector_r, headers, header_timeout);
            // The injector owns the absolute response-head deadline (armed
            // at construction above); the frp-core bridge gets NO one-shot
            // header_timeout here — a duplicate would consume on the first
            // read (an interim 100 already served raw would burn it, and a
            // backend stalling after interim bytes would park the bridge
            // task + conns forever). The injector's TimedOut errors through
            // the bridge Err arm into the Go-shaped 504.
            frp_core::bridge::bridge_encrypted_decompressed_read(
                u_r,
                u_w,
                injector,
                w_w,
                &key,
                comp_key,
                req.pre_read,
                bw_limiter.as_ref(),
                Some(metrics.clone()),
            )
            .await;
            // Matches the original inline closure: the injector path skips
            // the "bridge completed" debug below.
            return;
        }
        frp_core::bridge::bridge_encrypted(
            u_r,
            u_w,
            w_r,
            w_w,
            &key,
            comp_key,
            req.pre_read,
            bw_limiter.as_ref(),
            Some(metrics.clone()),
            false,
        )
        .await;
    } else {
        // Pass VHost pre-read bytes through bridge_plain so the bridge
        // can coordinate: write pre_read first, then skip work_w shutdown
        // to let the backend response flow back to the user.
        let bridge_pre_read = req.pre_read;
        // SUDP: compression stays forced off — bridge_plain wraps the stream
        // in Snappy when comp_key is set, which the provider's plaintext
        // read_msg_v1 would misread as a V1 frame header (sNaPpY magic →
        // "invalid V1 msg length"). Go's streaming compression model for the
        // per-packet SUDP plane is not unified here yet; this change is
        // encryption-focused, so SUDP compression remains off (only the
        // provider-segment encryption restriction was lifted above).
        let comp_key = req.use_compression && !is_sudp;

        // XTCP STCP fallback: keep copy_bidirectional semantics for both
        // directions — bridge_plain's join! pattern drops the work writer
        // (sending FIN) as soon as the user reader reaches EOF. For STCP
        // fallback the visitor's test client half-closes after sending data,
        // so the server sees EOF on the user side ~60ms before the provider
        // starts its bridge. The premature FIN on the work connection races
        // with the provider's copy_bidirectional startup and produces
        // ECONNRESET on VPS. relay_plain_pooled avoids this exactly like
        // copy_bidirectional: both directions run to completion within the
        // same function, and the work side is only shut down after the full
        // bidirectional copy finishes (pooled buffers — audit round-8 P1).
        //
        // Visitor-segment encryption/compression (if on) split the user conn
        // into wrapped halves (via `split_user_side`), re-combined via
        // `UserSide` for the same relay call.
        //
        // Rows 3-6 of the decision table
        // (docs/archive/notes/2026-11-20-server-bridge-branches.md) are one
        // predicate, evaluated once here, and the arms below are a single
        // `match` over that value — the fallback (row 3) is an ordinary arm
        // rather than a guard in front of the chain. What the compiler now
        // guarantees is that no view of the plan lacks a body: deleting the
        // arm or widening the enum fails to compile, where the old chain
        // silently fell through to the release-live `else`. It does not
        // guarantee that the plan routes an `xtcp` proxy here — that is the
        // first term's job, and
        // `plain_path_priorities_put_the_fallback_and_the_limit_first`
        // (`frp-server/src/control/bridge/tests.rs`) pins both destinations it
        // could move to.
        let path = plain_path(
            proxy_info.as_ref().is_some_and(|p| p.proxy_type == "xtcp"),
            bw_limiter.is_some(),
            comp_key,
            bridge_pre_read.is_empty(),
            injector_headers.is_some(),
            visitor_encrypted,
            visitor_comp,
        );

        match path {
            PlainPath::PooledXttpFallback => {
                POOLED_XTCP_FALLBACK_BRIDGES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some((u_r, u_w)) =
                    try_split_user_side(visitor_enc_key, visitor_comp, req.user_conn)
                else {
                    return;
                };
                // Pooled-buffer relay (audit round-8 P1): relay_plain_pooled
                // keeps the copy_bidirectional semantics this arm's comment above
                // requires — both directions run to completion and the work side
                // is only shut down after the full bidirectional copy
                // (FIN-propagation, no premature-FIN race), without the
                // per-conn buffer pair. Buffer size stays FRP_BRIDGE_BUF_KB
                // (the pool's BUFFER_SIZE governs the XTCP STCP fallback path).
                //
                // Difference from copy_bidirectional: once one direction has hit
                // EOF, the other is bounded by HALF_CLOSE_LINGER_TIMEOUT (30 s of
                // idleness) so a silent peer cannot pin both sockets forever.
                let user_side = UserSide { r: u_r, w: u_w };
                if let Err(e) =
                    frp_core::bridge::relay_plain_pooled(user_side, work_conn, Some(&metrics)).await
                {
                    debug!(error = %e, "XTCP STCP fallback bridge closed: {}", e);
                }
            }
            PlainPath::RateLimited => {
                // Bandwidth limiting active: use rate-limited plain bridge. The
                // body is copied verbatim from the arm this condition replaced
                // (`bw_limiter.is_some()`), including the injector's decompressor
                // ordering — `ResponseHeaderInjector` above `SnappyStreamReader`.
                let Some((u_r, u_w)) =
                    try_split_user_side(visitor_enc_key, visitor_comp, req.user_conn)
                else {
                    return;
                };
                let Some((w_r, w_w)) = try_split_work_halves(work_conn) else {
                    return;
                };
                if let Some(headers) = injector_headers {
                    // A1: decompress the work stream before the injector when the
                    // proxy uses compression (see the encrypted arm above).
                    let injector_r: Box<dyn AsyncRead + Unpin + Send> = if comp_key {
                        Box::new(frp_core::snappy_stream::SnappyStreamReader::new(w_r))
                    } else {
                        w_r
                    };
                    let injector =
                        ResponseHeaderInjector::with_compiled(injector_r, headers, header_timeout);
                    // No one-shot header_timeout to the bridge: the injector
                    // owns the absolute response-head deadline (see the
                    // encrypted arm above).
                    frp_core::bridge::bridge_plain_rate_limited_decompressed_read(
                        u_r,
                        u_w,
                        injector,
                        w_w,
                        comp_key,
                        bridge_pre_read,
                        bw_limiter.as_ref(),
                        Some(metrics.clone()),
                    )
                    .await;
                } else {
                    frp_core::bridge::bridge_plain_rate_limited(
                        u_r,
                        u_w,
                        w_r,
                        w_w,
                        comp_key,
                        bridge_pre_read,
                        bw_limiter.as_ref(),
                        Some(metrics.clone()),
                    )
                    .await;
                }
            }
            PlainPath::FastRelay => {
                // Fast path: pure plain relay with no compression, no VHost
                // pre-read, no header injection, and no visitor-segment
                // encryption/compression (splice needs the raw IoStream; visitor
                // wrapping already split it into wrapped halves). On Linux, try
                // zero-copy splice for Tcp-to-Tcp; otherwise use
                // copy_bidirectional.
                relay_plain_fast(req.user_conn, work_conn, &metrics).await;
            }
            PlainPath::FastRelayPreRead => {
                let pre_len = bridge_pre_read.len() as u64;
                if let Err(e) = work_conn.write_all(&bridge_pre_read).await {
                    debug!(error = %e, "fast-path pre_read write failed: {}", e);
                    return;
                }
                if let Err(e) = work_conn.flush().await {
                    debug!(error = %e, "fast-path pre_read flush failed: {}", e);
                    return;
                }
                metrics.record_traffic(pre_len, 0);
                relay_plain_fast(req.user_conn, work_conn, &metrics).await;
            }
            PlainPath::Slow => {
                // Slow path: compression, VHost pre-read, header injection, or
                // visitor-segment encryption.
                let Some((u_r, u_w)) =
                    try_split_user_side(visitor_enc_key, visitor_comp, req.user_conn)
                else {
                    return;
                };
                let Some((w_r, w_w)) = try_split_work_halves(work_conn) else {
                    return;
                };
                if let Some(headers) = injector_headers {
                    // A1: decompress the work stream before the injector when the
                    // proxy uses compression (see the encrypted arm above).
                    let injector_r: Box<dyn AsyncRead + Unpin + Send> = if comp_key {
                        Box::new(frp_core::snappy_stream::SnappyStreamReader::new(w_r))
                    } else {
                        w_r
                    };
                    let injector =
                        ResponseHeaderInjector::with_compiled(injector_r, headers, header_timeout);
                    // No one-shot header_timeout to the bridge: the injector
                    // owns the absolute response-head deadline (see the
                    // encrypted arm above).
                    frp_core::bridge::bridge_plain_decompressed_read(
                        u_r,
                        u_w,
                        injector,
                        w_w,
                        comp_key,
                        bridge_pre_read,
                        Some(metrics.clone()),
                    )
                    .await;
                } else {
                    frp_core::bridge::bridge_plain(
                        u_r,
                        u_w,
                        w_r,
                        w_w,
                        comp_key,
                        bridge_pre_read,
                        Some(metrics.clone()),
                    )
                    .await;
                }
            }
        }
    }
    debug!(proxy_name = %req.proxy_name, "Proxy '{}' bridge completed", req.proxy_name);
}

/// Go frp v0.71.0 `normalizeWireProtocol`: "" and "v1" both normalize to
/// "v1"; only "v2" stays "v2".
fn normalize_wire_protocol(v2: bool) -> &'static str {
    if v2 {
        "v2"
    } else {
        "v1"
    }
}

#[cfg(test)]
mod tests;
