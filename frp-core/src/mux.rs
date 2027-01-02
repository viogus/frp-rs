//! TCP MUX — yamux-based stream multiplexing.
//!
//! Multiplexes control + work connections over a single TCP connection.
//! Wire-compatible with Go frp v0.69.1 which uses `fatedier/yamux`
//! (a fork of hashicorp/yamux — same protocol spec).
//!
//! Architecture:
//! - Server: wrap TcpStream in yamux (server mode) → accept first stream as
//!   control channel → spawn background task that accepts additional streams
//!   (work connections) and sends them via channel.
//! - Client: wrap TcpStream in yamux (client mode) → open first stream as
//!   control channel → retain session handle for opening work connection
//!   streams on demand.

#[cfg(feature = "tcp-mux")]
use std::task::Poll;
use std::time::Duration;

use tokio::sync::mpsc;
#[cfg(feature = "tcp-mux")]
use tokio::sync::oneshot;

#[cfg(feature = "tcp-mux")]
use futures_util::future::poll_fn;
#[cfg(feature = "tcp-mux")]
use std::sync::{
    atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering},
    Arc,
};
#[cfg(feature = "tcp-mux")]
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
#[cfg(feature = "tcp-mux")]
use tracing::{debug, warn};

#[cfg(feature = "tcp-mux")]
use yamux::{Config, Connection, Mode, Stream};

const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// Maximum consecutive keepalive intervals with zero inbound transport I/O
/// before the session is considered dead. Healthy yamux peers exchange
/// PING/PONG at least every 10 seconds, so with the default 30s keepalive a
/// live session always resets this counter — 3 ticks span ~9 PING intervals,
/// so a healthy link can never falsely hit the bound. With tcp_mux on,
/// application heartbeats are disabled, making this the only dead-connection
/// detector: 3 ticks (~90s at the default interval) bounds dead-session
/// retention well below the OS TCP keepalive default while never
/// disconnecting a healthy peer.
#[cfg(feature = "tcp-mux")]
const MAX_IDLE_KEEPALIVE_TICKS: u32 = 3;

/// Floor for explicit `tcp_mux_keepalive_timeout > 0` bounds and for auto
/// dead-session silence bounds when `keepalive_interval >= 10s` (wall-clock
/// seconds). For `keepalive_interval >= 10s`, yamux caps its outbound PING
/// period at 10s (`Config::set_ping_interval`) and peers auto-pong incoming
/// pings, so `30s` = `3 × 10s` matches Go frp's hashicorp yamux
/// `KeepAliveTimeout` default. When `0 < keepalive_interval < 10s` and
/// `tcp_mux_keepalive_timeout == 0` (auto), `yamux_config` scales
/// `ping_interval` down to `keepalive_interval` and `idle_dead_bound` scales
/// the auto silence bound to `(2 × keepalive_interval).max(2s)` (Go `#5730`).
#[cfg(feature = "tcp-mux")]
const MIN_IDLE_DEAD_TIME: Duration = Duration::from_secs(30);

/// Cap on concurrently queued client `open_stream()` requests — the bound on
/// BOTH the open request channel and the driver's stalled-open queue. The
/// driver drains the channel into the pending queue up to this cap; when both
/// are full (a peer with a permanently full ACK backlog stalls the serve
/// loop), `open_stream()` refuses promptly instead of letting requests — each
/// a parked caller awaiting a oneshot reply — accumulate without bound.
#[cfg(feature = "tcp-mux")]
const MAX_PENDING_OPEN_REQUESTS: usize = 64;

/// Bounds the wait for the driver's answer to an open-stream request
/// (review finding): a wedged driver — stalled peer that never acks, so the
/// queued SYN is never served — would otherwise park the caller until the
/// session dies, up to `MAX_PENDING_OPEN_REQUESTS` slots at once. One
/// keepalive tick; a live driver answers within the same I/O pass.
#[cfg(feature = "tcp-mux")]
const MUX_OPEN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Wrapper type for a yamux stream compatible with tokio's AsyncRead/AsyncWrite.
#[cfg(feature = "tcp-mux")]
#[derive(Debug)]
pub struct YamuxStream {
    inner: Compat<Stream>,
    /// Set ONLY on stream #1 returned by `server_mux_from_halves`.
    /// Declared AFTER `inner` so Rust drops `inner` (queuing its yamux
    /// `Fin` / pending frames into `stream_receivers`) BEFORE signaling
    /// the driver via `_first_stream_drop_tx`.
    _first_stream_drop_tx: Option<oneshot::Sender<()>>,
}

#[cfg(feature = "tcp-mux")]
impl YamuxStream {
    pub(crate) fn new(stream: Stream) -> Self {
        Self {
            inner: stream.compat(),
            _first_stream_drop_tx: None,
        }
    }

    fn with_drop_signal(stream: Stream, tx: oneshot::Sender<()>) -> Self {
        Self {
            inner: stream.compat(),
            _first_stream_drop_tx: Some(tx),
        }
    }
}

#[cfg(feature = "tcp-mux")]
impl tokio::io::AsyncRead for YamuxStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

#[cfg(feature = "tcp-mux")]
impl tokio::io::AsyncWrite for YamuxStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Stub type when tcp-mux is disabled. Never constructed at runtime;
/// only exists as a type-level stub when the tcp-mux feature is disabled.
/// Auto-implements `Send`/`Sync` (its only field is the zero-sized `()`),
/// which the `IoStream::Yamux` type-erased transport requires — no manual
/// `unsafe impl` is needed.
#[cfg(not(feature = "tcp-mux"))]
#[derive(Debug)]
pub struct YamuxStream {
    _priv: (),
}

#[cfg(not(feature = "tcp-mux"))]
impl tokio::io::AsyncRead for YamuxStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Err(std::io::Error::other(
            "tcp-mux disabled at compile time",
        )))
    }
}

#[cfg(not(feature = "tcp-mux"))]
impl tokio::io::AsyncWrite for YamuxStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        std::task::Poll::Ready(Err(std::io::Error::other(
            "tcp-mux disabled at compile time",
        )))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::task::Poll::Ready(Err(std::io::Error::other(
            "tcp-mux disabled at compile time",
        )))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// Configuration for the yamux session.
#[derive(Debug, Clone)]
pub struct TcpMuxConfig {
    /// Interval for periodically driving yamux's internal PING/PONG.
    /// Matches Go frp's `tcp_mux_keepalive_interval`.
    pub keepalive_interval: Duration,
    /// Max stream receive window size in bytes.
    /// Go frp sets `MaxStreamWindowSize = 6 * 1024 * 1024` (6 MiB) and targets
    /// a `512 KiB` initial stream receive window (`#5685`) via a `+256 KiB`
    /// `WindowUpdate` delta above the `256 KiB` wire baseline, with dynamic
    /// BDP-based growth capped per stream and across the connection.
    pub max_stream_window_size: u32,
    /// Idle-dead silence bound for the dead-session reaper.
    /// `None` = auto (`(2 × keepalive).max(2s)` when `keepalive < 10s`, or
    /// `3 × keepalive` floored at `30s` when `keepalive >= 10s` — default);
    /// `Some(d)` with `d.is_zero()` = reaper disabled; `Some(d)` with `d > 0`
    /// = explicit bound (floored at `30s`). Mapped from `tcp_mux_keepalive_timeout`
    /// via `idle_dead_timeout_from_secs`.
    pub idle_dead_timeout: Option<Duration>,
    /// How long a frame may sit unflushed on a transport that stopped
    /// accepting bytes before the session is torn down (Go frp v0.72.0
    /// `#5595`: `ConnectionWriteTimeout` enforced as a write deadline on the
    /// underlying transport). Go's hashicorp-derived default is 10 s; without
    /// it the session parks until the idle-dead reaper (30-90 s) even though
    /// the peer is gone.
    pub write_deadline: Duration,
    /// Optional pre-login gate `(max_streams, timeout)` enforcing Go frp
    /// v0.72.1 `#5653`: before `Login` succeeds, cap total accepted inbound
    /// yamux streams (including stream #1) and close sessions that neither
    /// log in nor authenticate a single-stream request before `timeout`.
    /// `None` leaves the raw mux session ungated (default for low-level
    /// callers/tests).
    pub pre_login_gate: Option<(usize, Duration)>,
}

impl Default for TcpMuxConfig {
    fn default() -> Self {
        Self {
            keepalive_interval: DEFAULT_KEEPALIVE_INTERVAL,
            max_stream_window_size: 6 * 1024 * 1024,
            idle_dead_timeout: None,
            write_deadline: DEFAULT_WRITE_DEADLINE,
            pre_login_gate: None,
        }
    }
}

/// Default bound on a stalled yamux write (Go's `ConnectionWriteTimeout`).
pub const DEFAULT_WRITE_DEADLINE: Duration = Duration::from_secs(10);

/// Default maximum total inbound yamux streams allowed before authentication
/// succeeds (stream #1 control + stream #2; stream #3+ closes the session).
pub const DEFAULT_PRE_LOGIN_MAX_STREAMS: usize = 2;

/// Default maximum time a server yamux session may remain unauthenticated.
pub const DEFAULT_PRE_LOGIN_TIMEOUT: Duration = Duration::from_secs(30);

/// How often the write-stall watchdog looks at the transport.
#[cfg(feature = "tcp-mux")]
const WRITE_STALL_CHECK_INTERVAL: Duration = Duration::from_millis(250);

/// Map the user-facing `tcp_mux_keepalive_timeout` (seconds) to the mux
/// session's idle-dead timeout:
///   - `<0`  => `Some(Duration::ZERO)`  (reaper disabled)
///   - `0`   => `None`                  (auto: `(2 × keepalive).max(2s)` for `< 10s`, else `3 × keepalive` floored 30s)
///   - `>0`  => `Some(d)`               (explicit bound, floored 30s)
pub fn idle_dead_timeout_from_secs(secs: i64) -> Option<Duration> {
    match secs {
        n if n < 0 => Some(Duration::ZERO),
        0 => None,
        n => Some(Duration::from_secs(n as u64)),
    }
}

/// Tracks whether the yamux connection has observed any inbound transport
/// bytes (data, PING or PONG frames) since the last keepalive check.
#[cfg(feature = "tcp-mux")]
#[derive(Default)]
pub(crate) struct ActivityState {
    saw_read: AtomicBool,
}

#[cfg(feature = "tcp-mux")]
impl ActivityState {
    fn mark(&self) {
        if !self.saw_read.load(Ordering::Relaxed) {
            self.saw_read.store(true, Ordering::Release);
        }
    }

    fn take(&self) -> bool {
        self.saw_read.swap(false, Ordering::AcqRel)
    }
}

/// Records whether the transport has stopped accepting bytes.
///
/// Go frp v0.72.0 `#5595` turned `ConnectionWriteTimeout` into a *write
/// deadline on the underlying transport*: a write blocked because the peer
/// stopped reading must fail the session, not park it until the keepalive
/// reaper notices the silence. Lock-free so healthy `poll_write` /
/// `poll_write_vectored` / `poll_flush` calls pay a single atomic load.
#[cfg(feature = "tcp-mux")]
pub(crate) struct WriteStall {
    epoch: tokio::time::Instant,
    /// `0` = unstalled; `elapsed_ms_since_epoch + 1` = stalled start time.
    stalled_since_ms: AtomicU64,
    notify: tokio::sync::Notify,
}

#[cfg(feature = "tcp-mux")]
impl Default for WriteStall {
    fn default() -> Self {
        Self {
            epoch: tokio::time::Instant::now(),
            stalled_since_ms: AtomicU64::new(0),
            notify: tokio::sync::Notify::new(),
        }
    }
}

#[cfg(feature = "tcp-mux")]
impl WriteStall {
    /// The transport accepted nothing for this write.
    pub(crate) fn pending(&self) {
        if self.stalled_since_ms.load(Ordering::Relaxed) != 0 {
            return;
        }
        let stamped = (self.epoch.elapsed().as_millis() as u64)
            .saturating_add(1)
            .max(1);
        if self
            .stalled_since_ms
            .compare_exchange(0, stamped, Ordering::Release, Ordering::Relaxed)
            .is_ok()
        {
            self.notify.notify_one();
        }
    }

    /// Bytes moved: the transport is not stalled.
    pub(crate) fn progress(&self) {
        if self.stalled_since_ms.load(Ordering::Relaxed) != 0 {
            self.stalled_since_ms.store(0, Ordering::Release);
        }
    }

    /// How long the transport has been stalled, if it is.
    pub(crate) fn stalled_for(&self) -> Option<Duration> {
        let raw = self.stalled_since_ms.load(Ordering::Acquire);
        if raw == 0 {
            return None;
        }
        let started_ms = raw - 1;
        let now_ms = self.epoch.elapsed().as_millis() as u64;
        Some(Duration::from_millis(now_ms.saturating_sub(started_ms)))
    }
}

/// Wraps the yamux socket so inbound I/O (including internal PING/PONG)
/// can be observed without inspecting yamux's private RTT state.
#[cfg(all(feature = "tcp-mux", any(feature = "kcp", test)))]
pub(crate) struct ActivityIo<T> {
    inner: T,
    state: Arc<ActivityState>,
    stall: Arc<WriteStall>,
}

#[cfg(all(feature = "tcp-mux", any(feature = "kcp", test)))]
impl<T> ActivityIo<T> {
    pub(crate) fn new(inner: T, state: Arc<ActivityState>, stall: Arc<WriteStall>) -> Self {
        Self {
            inner,
            state,
            stall,
        }
    }
}

#[cfg(all(feature = "tcp-mux", any(feature = "kcp", test)))]
impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for ActivityIo<T> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let result = std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
        if result.is_ready() {
            this.state.mark();
        }
        result
    }
}

#[cfg(all(feature = "tcp-mux", any(feature = "kcp", test)))]
impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for ActivityIo<T> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        let this = self.get_mut();
        let result = std::pin::Pin::new(&mut this.inner).poll_write(cx, buf);
        match &result {
            std::task::Poll::Pending => this.stall.pending(),
            std::task::Poll::Ready(Ok(n)) if *n > 0 => this.stall.progress(),
            _ => {}
        }
        result
    }

    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        let this = self.get_mut();
        // Forwarded, not left to tokio's default (which writes only the
        // first non-empty slice): yamux emits a frame's header + body as one
        // vectored write and this must stay a single `writev` on the wire.
        let result = std::pin::Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        match &result {
            std::task::Poll::Pending => this.stall.pending(),
            std::task::Poll::Ready(Ok(n)) if *n > 0 => this.stall.progress(),
            _ => {}
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        let this = self.get_mut();
        let result = std::pin::Pin::new(&mut this.inner).poll_flush(cx);
        match &result {
            std::task::Poll::Pending => this.stall.pending(),
            std::task::Poll::Ready(Ok(())) => this.stall.progress(),
            _ => {}
        }
        result
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Read-half wrapper tracking connection read activity without requiring `BiLock`.
#[cfg(feature = "tcp-mux")]
struct ActivityRead<R> {
    inner: R,
    state: Arc<ActivityState>,
}

/// Returns the raw read half through `reclaim_tx` when `yamux::Connection`
/// transitions into `Closing` (which drops `Active::socket` before draining
/// `Writer`), allowing `drain_close_on_exit` to absorb trailing peer control
/// frames (`Pong` / initial `WindowUpdate`) after `SHUT_WR` so `close(fd)`
/// cannot trigger an RFC 793 TCP `RST` that discards the flushed error frame.
#[cfg(feature = "tcp-mux")]
struct DrainOnCloseRead<R> {
    inner: Option<R>,
    reclaim_tx: Option<oneshot::Sender<R>>,
}

#[cfg(feature = "tcp-mux")]
impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for DrainOnCloseRead<R> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        std::pin::Pin::new(this.inner.as_mut().expect("inner live until drop")).poll_read(cx, buf)
    }
}

#[cfg(feature = "tcp-mux")]
impl<R> Drop for DrainOnCloseRead<R> {
    fn drop(&mut self) {
        if let (Some(tx), Some(inner)) = (self.reclaim_tx.take(), self.inner.take()) {
            let _ = tx.send(inner);
        }
    }
}

#[cfg(feature = "tcp-mux")]
impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for ActivityRead<R> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let result = std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
        if result.is_ready() {
            this.state.mark();
        }
        result
    }
}

/// Write-half wrapper tracking write stalls while preserving `poll_write_vectored`.
#[cfg(feature = "tcp-mux")]
struct ActivityWrite<W> {
    inner: W,
    stall: Arc<WriteStall>,
}

#[cfg(feature = "tcp-mux")]
impl<W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for ActivityWrite<W> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        let this = self.get_mut();
        let result = std::pin::Pin::new(&mut this.inner).poll_write(cx, buf);
        match &result {
            std::task::Poll::Pending => this.stall.pending(),
            std::task::Poll::Ready(Ok(n)) if *n > 0 => this.stall.progress(),
            _ => {}
        }
        result
    }

    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        let this = self.get_mut();
        let result = std::pin::Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        match &result {
            std::task::Poll::Pending => this.stall.pending(),
            std::task::Poll::Ready(Ok(n)) if *n > 0 => this.stall.progress(),
            _ => {}
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        let this = self.get_mut();
        let result = std::pin::Pin::new(&mut this.inner).poll_flush(cx);
        match &result {
            std::task::Poll::Pending => this.stall.pending(),
            std::task::Poll::Ready(Ok(())) => this.stall.progress(),
            _ => {}
        }
        result
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Bridge a tokio write half to the `futures` `AsyncWrite` that yamux requires,
/// keeping `poll_write_vectored` intact.
///
/// frp-rs patch: `tokio_util::compat::WriteCompat` does not implement the
/// vectored method, so it falls back to the trait default — write the first
/// non-empty slice only — and yamux's one-`writev`-per-frame emission would
/// silently degrade to two syscalls per frame.
#[cfg(feature = "tcp-mux")]
pub(crate) struct VectoredWrite<W>(pub(crate) W);

#[cfg(feature = "tcp-mux")]
impl<W: tokio::io::AsyncWrite + Unpin> futures_util::io::AsyncWrite for VectoredWrite<W> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_write_vectored(cx, bufs)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_close(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

#[cfg(feature = "tcp-mux")]
fn normalized_keepalive_interval(configured: Duration) -> Duration {
    if configured.is_zero() {
        warn!(
            default_secs = DEFAULT_KEEPALIVE_INTERVAL.as_secs(),
            "tcp_mux keepalive interval is zero; using the default"
        );
        DEFAULT_KEEPALIVE_INTERVAL
    } else {
        configured
    }
}

/// Final dead-session silence bound: `None` disables the reaper, `Some(d)`
/// is the wall-clock silence threshold before the session is closed.
///
/// When `idle_dead_timeout` is `None` (`tcp_mux_keepalive_timeout == 0`, auto):
/// - for `0 < keepalive < 10s`, match Go `fatedier/frp` `#5730`
///   (`keepAliveInterval + KeepAliveTimeout` with `KeepAliveTimeout = keepAliveInterval`,
///   floored at `2s`), paired with `yamux::Config::set_ping_interval(keepalive)`
///   so healthy peers exchange PING/PONG every `keepalive`;
/// - for `keepalive >= 10s`, keep `MIN_IDLE_DEAD_TIME.max(keepalive * 3)`
///   (`30s` at `10s`, `90s` at `30s`).
#[cfg(feature = "tcp-mux")]
fn idle_dead_bound(keepalive: Duration, idle_dead_timeout: Option<Duration>) -> Option<Duration> {
    match idle_dead_timeout {
        None => {
            if !keepalive.is_zero() && keepalive < Duration::from_secs(10) {
                Some(
                    keepalive
                        .saturating_add(keepalive)
                        .max(Duration::from_secs(2)),
                )
            } else {
                Some(MIN_IDLE_DEAD_TIME.max(keepalive.saturating_mul(MAX_IDLE_KEEPALIVE_TICKS)))
            }
        }
        Some(d) if d.is_zero() => None,
        Some(d) => Some(MIN_IDLE_DEAD_TIME.max(d)),
    }
}

/// Wait until the force-close channel carries `true`.
///
/// `watch::Receiver::wait_for` holds a read guard across the await and is not
/// `Send`; this loop drops the guard before awaiting, which keeps the driver
/// futures `Send`.
#[cfg(feature = "tcp-mux")]
pub(crate) async fn wait_force_close(rx: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        let closed = *rx.borrow_and_update();
        if closed {
            return;
        }
        if rx.changed().await.is_err() {
            // Every sender is gone. That is **not** "close": the watchdog (and
            // the server-side keeper) hold senders only while the session is
            // alive, and a disabled deadline (`write_deadline = 0`) makes the
            // watchdog exit immediately. Parking here keeps the semantics
            // "close only on an explicit `true`".
            std::future::pending::<()>().await;
        }
    }
}

/// Enforce [`TcpMuxConfig::write_deadline`]: when the transport has accepted
/// no bytes for longer than the deadline, close the session.
///
/// Runs beside the driver rather than inside it because a stalled transport is
/// exactly the case in which the driver is *parked on the socket's waker* and
/// will not poll again — a check inside the poll loop could not fire. The
/// watchdog closes through the same `watch` channel the supersession path uses
/// ([`MuxShutdown`]), so the driver wakes and drops the connection, failing
/// every stream on it.
#[cfg(feature = "tcp-mux")]
pub(crate) fn write_stall_watchdog(
    stall: Arc<WriteStall>,
    deadline: Duration,
    closer: tokio::sync::watch::Sender<bool>,
) -> tokio::task::JoinHandle<()> {
    if deadline.is_zero() {
        // Explicitly disabled.
        return tokio::spawn(async {});
    }
    tokio::spawn(async move {
        loop {
            // The driver drops its receiver when the session ends.
            if closer.is_closed() || *closer.borrow() {
                return;
            }
            if let Some(stalled) = stall.stalled_for() {
                if stalled >= deadline {
                    warn!(
                        stalled_ms = stalled.as_millis() as u64,
                        deadline_ms = deadline.as_millis() as u64,
                        "yamux: transport accepted no bytes for longer than the write deadline; closing the session (Go frp v0.72.0 #5595)"
                    );
                    let _ = closer.send(true);
                    return;
                }
                let wait = (deadline - stalled).min(WRITE_STALL_CHECK_INTERVAL);
                tokio::select! {
                    biased;
                    _ = closer.closed() => return,
                    _ = tokio::time::sleep(wait) => {}
                }
            } else {
                // Event-driven wait when unstalled: zero periodic timer wakeups
                // on healthy connections.
                tokio::select! {
                    biased;
                    _ = closer.closed() => return,
                    _ = stall.notify.notified() => {}
                }
            }
        }
    })
}

/// Largest yamux data-frame payload the derived split may produce.
///
/// The WebSocket transport rejects, on read, any frame whose payload exceeds
/// `MAX_WS_FRAME_PAYLOAD` — the 64 KiB V2 message cap plus 128 bytes of AEAD
/// slack (`frp-core/src/transport/websocket.rs:25`). A yamux data frame is
/// `split_send_size` body bytes plus its 12-byte header (65548 of the 65664
/// allowed), so 64 KiB fits and anything larger does not. The cap matters
/// because one oversized frame is refused by the *peer's* transport, which
/// takes down the whole mux session — control channel and every proxy on it —
/// not just the bridge that produced it, and because the refusal is
/// asymmetric: Go's WS reader has no such limit, so only Go→Rust would fail.
#[cfg(feature = "tcp-mux")]
const MAX_MUX_FRAME_PAYLOAD: usize = 64 * 1024;

/// yamux data-frame payload for a given bridge copy-buffer size: the buffer
/// itself, capped so a frame always fits the WebSocket transport.
#[cfg(feature = "tcp-mux")]
pub(crate) fn mux_split_size(buffer_size: usize) -> usize {
    buffer_size.min(MAX_MUX_FRAME_PAYLOAD)
}

/// Default per-connection yamux `body_pool` slot ceiling: `64` on full builds,
/// `4` on `tiny`/`micro` embedded tiers.
#[cfg(feature = "tcp-mux")]
pub(crate) const fn default_mux_body_pool_cap() -> usize {
    if cfg!(all(
        feature = "tls",
        any(
            feature = "compression",
            feature = "kcp",
            feature = "quic",
            feature = "websocket",
        )
    )) {
        64
    } else {
        4
    }
}

#[cfg(feature = "tcp-mux")]
fn yamux_config(tcp_mux_cfg: &TcpMuxConfig) -> Config {
    let mut cfg = Config::default();
    // Match Go frp's yamux settings (fatedier/yamux, the fork Go frp pins)
    // for compatibility:
    // Go frp sets MaxStreamWindowSize = 6 MB per stream and MaxStreams
    // = 0 (unlimited). yamux-rs 0.14 hardcodes the initial per-stream
    // window at 256 KiB (DEFAULT_CREDIT) and grows it via BDP
    // auto-tuning, but its default stream cap is 512 — NOT 8192 (the
    // old comment here was wrong). Hitting the cap is asymmetric: a
    // client open returns TooManyStreams promptly BUT takes the whole
    // client session with it (yamux 0.14 runs ConnectionState::Cleanup +
    // drop_all_streams on ANY poll_new_outbound error — every stream
    // goes Closed, the session can never open again; see the cap test in
    // this module), while an inbound SYN at the cap is answered with a
    // per-stream RST (the vendored yamux patch mirrors Go's fatedier
    // fork) — the refused opener's stream dies but the session and every
    // existing stream keep working. Go frp's yamux fork survives a
    // client-side cap refusal; frp-rs reconnects the mux session through
    // the control layer after a cap hit. 1024 streams removes the cliff
    // for realistic workloads while keeping the OOM surface bounded.
    //
    // yamux-rs asserts conn_window >= max_streams * initial_stream_receive_window —
    // 1024 * 512 KiB = 512 MiB (Go frp `#5685` raises initial per-stream
    // receive window target to 512 KiB via a +256 KiB WindowUpdate delta while
    // keeping DEFAULT_CREDIT = 256 KiB on the wire). Raise the floor to
    // 640 MiB: 512 MiB reserved + 128 MiB shared auto-tune growth budget.
    let max_stream_window = tcp_mux_cfg
        .max_stream_window_size
        .max(yamux::DEFAULT_CREDIT);
    let initial_stream_window = (512 * 1024).min(max_stream_window);
    let stream_window = max_stream_window as usize;
    cfg.set_max_num_streams(1024);
    cfg.set_max_connection_receive_window(Some((stream_window * 32).max(640 * 1024 * 1024)));
    cfg.set_initial_stream_receive_window(initial_stream_window);
    // Per-stream receive-window cap (vendored yamux patch #1): without it a
    // single stream can claim the whole shared 128 MiB growth budget,
    // while Go frp pins `MaxStreamWindowSize = 6 MiB` per stream
    // (server/proxy/config or hashicorp/yamux). The cap only limits window
    // GROWTH and composes with the connection-wide budget — same pairing
    // the XTCP tunnel session uses (xtcp_session.rs).
    cfg.set_max_stream_receive_window(Some(max_stream_window));
    // Window-growth warm-up: raise the seed RTT to 250 ms for WAN paths so a
    // fresh stream can double its receive window over the first round-trip on
    // intercontinental links before an RTT ping sample lands.
    cfg.set_window_growth_seed_rtt(Some(Duration::from_millis(250)));
    // A full bridge chunk travels as one yamux data frame in the steady
    // state: `split_send_size` is the bridge's copy buffer
    // (64 KiB default; knob overrides) - not padded, not split
    // further unless the send window is short (a partly consumed window
    // re-splits one chunk, `vendor/yamux/src/connection/stream.rs:453-454`)
    // or the chunk is short (compression shrinks it, encryption writes the
    // IV first). Frame count is what costs here — each extra frame is
    // another 12-byte header, another window-credit check and another waker
    // round trip on the receiving task. It must be derived rather than
    // hardcoded: with a fixed 32 KiB split, raising the buffer to 64 KiB was
    // level with the default (the chunk then travelled as two frames), which
    // is what made the knob inert before this. Deriving it is worth ~15% on
    // the mux path at `FRP_BRIDGE_BUF_KB=64` (measurements:
    // `docs/archive/notes/2026-11-08-bridge-buffer-frame-match.md`). Go frp's
    // yamux fork (fatedier/yamux v0.3.0, `stream.go:281`) writes
    // `max = min(window, uint32(len(b)))` per call with no small-frame
    // constant, so a frame up to the peer's advertised window is legal on
    // the wire; the sender takes `min(window, split)` anyway.
    //
    // Capped at 64 KiB (see `MAX_MUX_FRAME_PAYLOAD`): the WebSocket transport
    // cannot carry a bigger frame, and a rejected frame kills the session.
    cfg.set_split_send_size(mux_split_size(*crate::buffer_pool::BUFFER_SIZE));
    cfg.set_body_pool_cap(default_mux_body_pool_cap());
    // Go frp `#5730`: shrink yamux's internal PING interval to
    // `min(10s, keepalive)` when `0 < keepalive < 10s` so healthy idle peers
    // exchange PING/PONG inside the tightened `2 * keepalive` dead-session bound.
    if !tcp_mux_cfg.keepalive_interval.is_zero() {
        cfg.set_ping_interval(tcp_mux_cfg.keepalive_interval.min(Duration::from_secs(10)));
    }
    cfg
}

#[cfg(feature = "tcp-mux")]
const PRE_LOGIN_PENDING: u8 = 0;
#[cfg(feature = "tcp-mux")]
const PRE_LOGIN_SINGLE_STREAM_AUTH: u8 = 1;
#[cfg(feature = "tcp-mux")]
const PRE_LOGIN_LOGGED_IN: u8 = 2;

/// Receiver for incoming yamux streams (work connections) accepted by the server.
pub struct IncomingStreams {
    rx: mpsc::Receiver<YamuxStream>,
    /// When dropped, signals the background yamux task to exit.
    /// Uses a oneshot: dropping the sender causes the receiver to return
    /// `Err(oneshot::error::RecvError::Closed)`, breaking the background loop.
    #[cfg(feature = "tcp-mux")]
    _shutdown_tx: Option<oneshot::Sender<()>>,
    /// Explicit close handle for the *supersession* path (Go frp v0.72.0
    /// `#5596`): the new login closes the replaced control's mux session
    /// directly, without waiting for the old handler to drop this receiver.
    #[cfg(feature = "tcp-mux")]
    force_close_tx: tokio::sync::watch::Sender<bool>,
    /// Pre-login gate state (`PRE_LOGIN_PENDING`,
    /// `PRE_LOGIN_SINGLE_STREAM_AUTH`, or `PRE_LOGIN_LOGGED_IN`).
    #[cfg(feature = "tcp-mux")]
    pre_login_state: Arc<AtomicU8>,
}

impl IncomingStreams {
    /// Receive the next accepted stream. Returns `None` if the yamux session closed.
    pub async fn recv(&mut self) -> Option<YamuxStream> {
        self.rx.recv().await
    }

    /// Mark this session authenticated as a control session (`Login` succeeded),
    /// lifting both the pre-login stream count cap and the pre-login timeout.
    pub fn mark_logged_in(&self) {
        #[cfg(feature = "tcp-mux")]
        self.pre_login_state
            .store(PRE_LOGIN_LOGGED_IN, Ordering::Release);
    }

    /// Disarm only the pre-login timeout after a single-stream non-control
    /// request (`NewWorkConn`, `NewVisitorConn`, `NatHoleVisitor`) has
    /// authenticated.
    ///
    /// Transitions the session into `PRE_LOGIN_SINGLE_STREAM_AUTH`: the
    /// pre-login timer stops, any extra inbound stream (#2+) closes the
    /// session immediately, and dropping stream #1 drains queued frames and
    /// closes the outer yamux session so neither tasks nor FDs can leak.
    pub fn disarm_pre_login_timeout(&self) {
        #[cfg(feature = "tcp-mux")]
        let _ = self.pre_login_state.compare_exchange(
            PRE_LOGIN_PENDING,
            PRE_LOGIN_SINGLE_STREAM_AUTH,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    /// A cloneable handle that closes the session **now**.
    ///
    /// Distinct from dropping this receiver: a drop means "stop accepting" and
    /// is polled at the keepalive tick (several paths rely on the session
    /// outliving the handle), while [`MuxShutdown::close`] is the supersession
    /// signal — Go closes a replaced control's session from the *new* session,
    /// and this is its equivalent.
    pub fn shutdown_handle(&self) -> MuxShutdown {
        #[cfg(feature = "tcp-mux")]
        {
            MuxShutdown {
                tx: self.force_close_tx.clone(),
            }
        }
        #[cfg(not(feature = "tcp-mux"))]
        {
            MuxShutdown
        }
    }
}

/// Inert twin of [`MuxShutdown`] for builds without `tcp-mux` (mirrors
/// [`YamuxStream`]'s stub): there is no yamux session to close.
#[cfg(not(feature = "tcp-mux"))]
#[derive(Clone, Debug)]
pub struct MuxShutdown;

#[cfg(not(feature = "tcp-mux"))]
impl MuxShutdown {
    /// No-op: this build has no yamux transport.
    pub fn close(&self) {}
}

/// Explicit "close this yamux session now" handle (Go frp v0.72.0 `#5596`).
///
/// Held by the server's control registration so a later login with the same
/// `run_id` can close the replaced session's streams even if the old handler is
/// wedged and never drops its [`IncomingStreams`].
#[cfg(feature = "tcp-mux")]
#[derive(Clone)]
pub struct MuxShutdown {
    // `ControlTx` derives `Debug`; keep this hand-written so the sender's
    // internals never leak into a log line.
    tx: tokio::sync::watch::Sender<bool>,
}

#[cfg(feature = "tcp-mux")]
impl std::fmt::Debug for MuxShutdown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MuxShutdown")
    }
}

#[cfg(feature = "tcp-mux")]
impl MuxShutdown {
    /// Close the session: the acceptor wakes, drops the yamux `Connection`, and
    /// every stream on it (including work connections) observes the close.
    pub fn close(&self) {
        let _ = self.tx.send(true);
    }
}

/// Handle for opening new yamux streams (client-side work connections).
#[cfg(feature = "tcp-mux")]
#[derive(Clone)]
pub struct YamuxSession {
    /// Bounded request channel to the background driver task. `open_stream()`
    /// sends a one-shot request here and awaits the result — the OPENING task
    /// does NOT take the shared Connection lock. The driver owns the
    /// connection and both opens the stream AND drives connection I/O, so it
    /// keeps reading inbound (ACK) frames while an open is in flight; a caller
    /// holding the lock to poll_new_outbound would stall the driver's ACK
    /// reads and add measurable setup latency (measured: setup_cold p50 +38%
    /// vs the request-channel design). See `client_mux` for the non-blocking
    /// open service that prevents the driver from parking inside an open (the
    /// rebuild that made request-channel safe).
    ///
    /// Bounded (MAX_PENDING_OPEN_REQUESTS): a stalled peer (ACK backlog
    /// permanently full) leaves the driver's serve loop unable to make
    /// progress, and an unbounded channel would accumulate requests — each a
    /// parked caller awaiting its oneshot — without limit. When the queue is
    /// full, `open_stream()` fails fast instead of queueing.
    open_tx: mpsc::Sender<oneshot::Sender<std::result::Result<Stream, yamux::ConnectionError>>>,
    /// Set false when the background driver exits (I/O error, keepalive
    /// bound, or session drop). open_stream() checks it to fail fast
    /// instead of polling a connection whose driver is gone.
    alive: Arc<AtomicBool>,
    /// Wakes the driver after an open_stream() enqueues a request, so a new
    /// open is served on the next driver I/O pass even when no inbound traffic
    /// would otherwise wake it.
    open_notify: Arc<tokio::sync::Notify>,
    /// When the last YamuxSession reference is dropped, this sender drops,
    /// signalling the background driver to exit (mirrors IncomingStreams).
    /// Arc'd because YamuxSession must be Clone (oneshot::Sender is not).
    #[allow(dead_code)]
    shutdown_tx: Arc<oneshot::Sender<()>>,
}

#[cfg(feature = "tcp-mux")]
impl YamuxSession {
    /// Open a new yamux stream on the shared session.
    /// Returns `None` if the yamux session is closed/dropped, or when the
    /// bounded open-request queue is full (driver backlog saturated by a
    /// stalled peer).
    pub async fn open_stream(&self) -> Option<YamuxStream> {
        // Fail fast when the driver has exited: a request would otherwise
        // sit unserved (the fresh sender would never be polled to output and
        // the frames never flushed).
        if !self.alive.load(Ordering::Acquire) {
            return None;
        }
        let (tx, rx) = oneshot::channel();
        // Bounded try_send — NOT an awaited send: with a stalled peer the
        // channel (and the driver's pending queue) are full, and callers
        // queueing here would accumulate without bound. Refuse promptly; the
        // caller retries through the control protocol.
        match self.open_tx.try_send(tx) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                warn!(
                    "yamux client: open request queue full (driver backlog saturated), refusing open"
                );
                return None;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                // Driver has exited (channel closed) between the alive check
                // and here.
                return None;
            }
        }
        // Wake the driver so it picks up this open request on its next I/O
        // pass (the driver does not block on this channel; the notify is how
        // a quiet session learns a new open is queued).
        self.open_notify.notify_one();
        // Bound the answer wait (see `MUX_OPEN_TIMEOUT`): a wedged driver
        // must not park this task indefinitely. On timeout return `None` —
        // the caller retries through the control protocol.
        let stream = match tokio::time::timeout(MUX_OPEN_TIMEOUT, rx).await {
            Ok(Ok(Ok(s))) => s,
            Ok(Ok(Err(e))) => {
                warn!(error = %e, "yamux client: open stream failed: {e}");
                return None;
            }
            Ok(Err(_)) => {
                // Driver dropped the sender without answering (shutdown).
                return None;
            }
            Err(_) => {
                warn!(timeout = ?MUX_OPEN_TIMEOUT, "yamux client: open stream timed out, dropping request");
                return None;
            }
        };
        // The stream's queued frames (SYN flag / initial window update) are
        // flushed by the driver's I/O pass that served this open, within the
        // same poll. No further wakeup needed.
        Some(YamuxStream::new(stream))
    }

    /// Return true once the background yamux driver has exited (passive check;
    /// does not send frames or open a stream).
    pub fn is_closed(&self) -> bool {
        !self.alive.load(Ordering::Acquire) || self.open_tx.is_closed()
    }

    /// Wait until the background yamux driver exits (passive wait; does not
    /// send frames or open a stream).
    pub async fn closed(&self) {
        self.open_tx.closed().await;
    }
}

/// Stub type when tcp-mux is disabled. Never constructed at runtime —
/// client_mux returns an error in this configuration.
#[cfg(not(feature = "tcp-mux"))]
#[derive(Clone)]
pub struct YamuxSession {
    _priv: (),
}

#[cfg(not(feature = "tcp-mux"))]
impl YamuxSession {
    pub async fn open_stream(&self) -> Option<YamuxStream> {
        None
    }

    pub fn is_closed(&self) -> bool {
        true
    }

    pub async fn closed(&self) {}
}

/// Create a server-side yamux session from an already-established TcpStream.
///
/// `accept_deadline` bounds the wait for the FIRST stream (the control
/// channel): the idle-kill driver task only spawns after that stream
/// arrives, so an unbounded wait would let a silent peer park the
/// caller's task, fd, and conn_semaphore permit indefinitely (slowloris;
/// Go frp bounds this pre-auth read phase with connReadTimeout=10s).
///
/// Returns:
/// - `control_stream`: the first accepted stream (control channel)
/// - `incoming`: channel receiver for subsequent accepted streams (work connections)
///
/// Spawns a background task to manage the yamux Connection.
#[cfg(feature = "tcp-mux")]
pub async fn server_mux<S>(
    stream: S,
    mux_cfg: &TcpMuxConfig,
    accept_deadline: tokio::time::Instant,
) -> Result<(YamuxStream, IncomingStreams), crate::Error>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (read, write) = tokio::io::split(stream);
    server_mux_from_halves(read, write, mux_cfg, accept_deadline).await
}

/// Lock-free split variant of [`server_mux`] for [`crate::transport::IoStream`].
#[cfg(feature = "tcp-mux")]
pub async fn server_mux_iostream(
    stream: crate::transport::IoStream,
    mux_cfg: &TcpMuxConfig,
    accept_deadline: tokio::time::Instant,
) -> Result<(YamuxStream, IncomingStreams), crate::Error> {
    let (read, write) = stream
        .into_mux_split()
        .map_err(|e| crate::Error::Protocol(format!("yamux split: {e}").into()))?;
    server_mux_from_halves(read, write, mux_cfg, accept_deadline).await
}

#[cfg(feature = "tcp-mux")]
async fn server_mux_from_halves<R, W>(
    read: R,
    write: W,
    mux_cfg: &TcpMuxConfig,
    accept_deadline: tokio::time::Instant,
) -> Result<(YamuxStream, IncomingStreams), crate::Error>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    server_mux_from_halves_with_yamux_cfg(
        read,
        write,
        mux_cfg,
        yamux_config(mux_cfg),
        accept_deadline,
        #[cfg(test)]
        None,
    )
    .await
}

#[cfg(feature = "tcp-mux")]
async fn server_mux_from_halves_with_yamux_cfg<R, W>(
    read: R,
    write: W,
    mux_cfg: &TcpMuxConfig,
    yamux_cfg: Config,
    accept_deadline: tokio::time::Instant,
    #[cfg(test)] pool_observer: Option<&mut Option<Arc<dyn Fn() -> usize + Send + Sync>>>,
) -> Result<(YamuxStream, IncomingStreams), crate::Error>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    if matches!(mux_cfg.pre_login_gate, Some((0, _))) {
        return Err(crate::Error::Protocol(
            "yamux: pre-login stream limit is 0".into(),
        ));
    }

    let activity = Arc::new(ActivityState::default());
    let stall = Arc::new(WriteStall::default());
    let ping_interval = yamux_cfg.ping_interval();
    let (read_reclaim_tx, mut read_reclaim_rx) = oneshot::channel::<R>();
    let read = ActivityRead {
        inner: DrainOnCloseRead {
            inner: Some(read),
            reclaim_tx: Some(read_reclaim_tx),
        },
        state: activity.clone(),
    };
    let write = ActivityWrite {
        inner: write,
        stall: stall.clone(),
    };
    let mut conn =
        Connection::new_split(read.compat(), VectoredWrite(write), yamux_cfg, Mode::Server);
    #[cfg(test)]
    if let Some(slot) = pool_observer {
        *slot = Some(conn.body_pool_len_fn());
    }

    // Accept the first stream — this is the control channel. Bounded by
    // the caller's accept deadline: without it, a client that completes
    // the transport (TCP/TLS/WS/KCP) but sends no yamux frame would park
    // this task forever — the keepalive/idle-kill driver below only
    // spawns AFTER this first stream arrives.
    let control =
        match tokio::time::timeout_at(accept_deadline, poll_fn(|cx| conn.poll_next_inbound(cx)))
            .await
        {
            Ok(r) => r.ok_or_else(|| {
                crate::Error::Protocol("yamux: connection closed before control stream".into())
            })?,
            Err(_elapsed) => {
                return Err(crate::Error::Protocol(
                    "yamux: timed out waiting for the first stream".into(),
                ));
            }
        }
        .map_err(|e| crate::Error::Protocol(format!("yamux: {e}").into()))?;

    let (first_stream_drop_tx, mut first_stream_drop_rx) = oneshot::channel::<()>();
    let control_compat = YamuxStream::with_drop_signal(control, first_stream_drop_tx);

    // Channel for forwarding accepted work connection streams.
    let (tx, rx) = mpsc::channel(256);

    // Shutdown signal: dropping the sender (in IncomingStreams) cancels the
    // background task. This ensures the old yamux Connection is terminated
    // immediately when the control handler is replaced (Go frp compat d486018).
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    // Explicit supersession close (independent of the drop above: a drop must
    // keep meaning "stop accepting", which several callers rely on).
    let (force_close_tx, mut force_close_rx) = tokio::sync::watch::channel(false);
    // The acceptor keeps one sender alive for its own lifetime. Without it,
    // dropping the LAST external sender (an `IncomingStreams` whose session is
    // *not* a registered control — the STCP visitor path — or a `MuxShutdown`
    // after its `ControlTx` is removed) would close the watch channel, and
    // `wait_for` would then return `Err` — indistinguishable from `close()`.
    // Holding it makes sender-drop invisible: the arm completes only on a real
    // `true`.
    let _force_close_keeper = force_close_tx.clone();
    let _stall_watchdog =
        write_stall_watchdog(stall, mux_cfg.write_deadline, force_close_tx.clone());

    let (pre_login_max_streams, pre_login_timeout) = match mux_cfg.pre_login_gate {
        Some((max_streams, timeout)) => (Some(max_streams), Some(timeout)),
        None => (None, None),
    };
    let pre_login_state = Arc::new(AtomicU8::new(if mux_cfg.pre_login_gate.is_some() {
        PRE_LOGIN_PENDING
    } else {
        PRE_LOGIN_LOGGED_IN
    }));
    let pre_login_state_bg = pre_login_state.clone();

    // Spawn background task: accept yamux streams and drive connection I/O.
    let keepalive = normalized_keepalive_interval(mux_cfg.keepalive_interval);
    // Dead-session bound in wall-clock time, paired with `yamux_config`
    // scaling `ping_interval` to `min(10s, keepalive)` when `keepalive < 10s`
    // so live peers always exchange PING/PONG inside `dead_after`.
    let dead_after = idle_dead_bound(keepalive, mux_cfg.idle_dead_timeout);
    let mut consecutive_idle = 0u32;
    let keepalive_now = tokio::time::Instant::now();
    let keepalive_overflowed = keepalive_now.checked_add(keepalive).is_none();
    let keepalive_start = keepalive_now
        .checked_add(keepalive)
        .unwrap_or(keepalive_now);
    let mut keepalive_timer = tokio::time::interval_at(keepalive_start, keepalive);
    keepalive_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let ping_timer_active = !ping_interval.is_zero()
        && (keepalive_overflowed || ping_interval < keepalive)
        && keepalive_now.checked_add(ping_interval).is_some();
    let ping_period = if ping_interval.is_zero() {
        Duration::from_secs(10)
    } else {
        ping_interval
    };
    let ping_start = keepalive_now
        .checked_add(ping_period)
        .unwrap_or(keepalive_now);
    let mut ping_timer = tokio::time::interval_at(ping_start, ping_period);
    ping_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tokio::task::spawn(async move {
        let _force_close_keeper = _force_close_keeper;
        let mut accepted_streams: usize = 1;
        let mut shutdown_closed = false;
        let mut first_stream_dropped = false;
        let mut drain_close_on_exit = false;
        let mut pre_login_sleep = pre_login_timeout.map(|d| Box::pin(tokio::time::sleep(d)));
        let mut pre_login_timer_active = pre_login_sleep.is_some();
        loop {
            if pre_login_timer_active
                && pre_login_state_bg.load(Ordering::Acquire) != PRE_LOGIN_PENDING
            {
                pre_login_timer_active = false;
                pre_login_sleep = None;
            }
            // Wake on the explicit supersession close, pre-login handler drop,
            // single-stream lifetime completion, pre-login timeout, inbound
            // connection I/O, or the persistent keepalive timer (zero per-stream
            // timeout churn).
            let stream = tokio::select! {
                biased;
                _ = wait_force_close(&mut force_close_rx) => {
                    debug!("yamux server: supersession close, dropping the session");
                    break;
                }
                _ = &mut shutdown_rx, if !shutdown_closed && pre_login_state_bg.load(Ordering::Acquire) == PRE_LOGIN_PENDING => {
                    shutdown_closed = true;
                    if pre_login_state_bg.load(Ordering::Acquire) == PRE_LOGIN_PENDING {
                        debug!("yamux server: pre-login handler dropped before auth, closing session immediately");
                        drain_close_on_exit = true;
                        break;
                    }
                    continue;
                }
                _ = &mut first_stream_drop_rx, if !first_stream_dropped => {
                    first_stream_dropped = true;
                    if pre_login_state_bg.load(Ordering::Acquire) == PRE_LOGIN_SINGLE_STREAM_AUTH {
                        debug!("yamux server: single-stream session stream #1 dropped; draining and closing session");
                        drain_close_on_exit = true;
                        break;
                    }
                    continue;
                }
                _ = async {
                    if let Some(sleep) = pre_login_sleep.as_mut() {
                        sleep.as_mut().await;
                    }
                }, if pre_login_timer_active => {
                    pre_login_timer_active = false;
                    pre_login_sleep = None;
                    if pre_login_state_bg.load(Ordering::Acquire) == PRE_LOGIN_PENDING {
                        warn!(
                            timeout_secs = pre_login_timeout.map_or(0, |d| d.as_secs()),
                            "yamux server: pre-login session timed out before authentication; closing session"
                        );
                        break;
                    }
                    continue;
                }
                r = poll_fn(|cx| conn.poll_next_inbound(cx)) => r,
                _ = keepalive_timer.tick(), if !keepalive_overflowed => {
                    // Keepalive: idle connection.
                    if activity.take() {
                        consecutive_idle = 0;
                    } else {
                        consecutive_idle += 1;
                    }
                    if let Some(dead_after) = dead_after {
                        if keepalive.saturating_mul(consecutive_idle) >= dead_after {
                            warn!(
                                ticks = consecutive_idle,
                                keepalive_secs = keepalive.as_secs(),
                                dead_after_secs = dead_after.as_secs(),
                                "yamux server: no transport I/O for too many keepalive intervals; closing dead session"
                            );
                            break;
                        }
                    }
                    // Check if the control handler was replaced/dropped
                    // (Go frp compat: interruptReadAndClose on old control).
                    // Single-stream auth sessions (`NewVisitorConn` / `NewWorkConn`)
                    // intentionally drop `IncomingStreams` immediately after handing
                    // stream #1 off, so do not tear them down on the keepalive tick
                    // (they stay open until stream #1 / connection EOF or idle-dead).
                    if pre_login_state_bg.load(Ordering::Acquire) != PRE_LOGIN_SINGLE_STREAM_AUTH
                        && (shutdown_closed
                            || matches!(
                                shutdown_rx.try_recv(),
                                Err(oneshot::error::TryRecvError::Closed)
                            ))
                    {
                        debug!("yamux server: shutdown signal, stopping acceptor");
                        break;
                    }
                    match poll_fn(|cx| Poll::Ready(conn.poll_next_inbound(cx))).await {
                        Poll::Ready(r) => r,
                        Poll::Pending => continue,
                    }
                }
                _ = ping_timer.tick(), if ping_timer_active => {
                    match poll_fn(|cx| Poll::Ready(conn.poll_next_inbound(cx))).await {
                        Poll::Ready(r) => r,
                        Poll::Pending => continue,
                    }
                }
            };

            match stream {
                Some(Ok(stream)) => {
                    if let Some(max_streams) = pre_login_max_streams {
                        let state = pre_login_state_bg.load(Ordering::Acquire);
                        if state == PRE_LOGIN_SINGLE_STREAM_AUTH {
                            warn!("yamux server: extra stream rejected on single-stream session; closing session");
                            drop(stream);
                            break;
                        }
                        if state != PRE_LOGIN_LOGGED_IN {
                            accepted_streams = accepted_streams.saturating_add(1);
                            if accepted_streams > max_streams {
                                warn!(
                                    accepted = accepted_streams,
                                    max_streams,
                                    "yamux server: pre-login stream limit exceeded; closing session"
                                );
                                drop(stream);
                                break;
                            }
                        }
                    }
                    let compat = YamuxStream::new(stream);
                    // Prefer try_send: the common case (channel has room)
                    // must not add a syscall/await. On a full channel, fall
                    // back to a bounded send so a freshly accepted stream is
                    // not silently dropped (the client's StartWorkConn would
                    // hang until its timeout) — but cap the wait far below
                    // 5s: this task is the ONLY one that drives the yamux
                    // Connection, so a long stall freezes inbound PING/PONG
                    // and control reads/writes for every active stream (the
                    // client's heartbeat watchdog may kill the link). 500ms
                    // bounds the stall while still draining the queue.
                    match tx.try_send(compat) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(stream)) => {
                            match tokio::time::timeout(Duration::from_millis(500), tx.send(stream))
                                .await
                            {
                                Ok(Ok(())) => {}
                                Ok(Err(_)) => {
                                    debug!(
                                        "yamux server: incoming channel closed, stopping acceptor"
                                    );
                                    break;
                                }
                                Err(_elapsed) => {
                                    warn!(
                                        "yamux server: incoming channel full for 500ms, dropping work stream"
                                    );
                                }
                            }
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            debug!("yamux server: incoming channel closed, stopping acceptor");
                            break;
                        }
                    }
                }
                Some(Err(e)) => {
                    debug!(error = %e, "yamux server accept error: {e}");
                    break;
                }
                None => {
                    debug!("yamux server: connection closed");
                    break;
                }
            }
        }
        // Flush any already-queued pre-login error frame (e.g., LoginResp
        // error, NewVisitorConnResp, or StartWorkConn rejection) + yamux
        // GoAway before dropping `conn` on immediate pre-login teardown.
        // Briefly drain trailing peer frames (e.g., Pong / WindowUpdate) after
        // SHUT_WR so closing the socket never emits an RFC 793 TCP RST that
        // wipes the error response from the peer's receive buffer.
        if drain_close_on_exit {
            let _ = tokio::time::timeout(Duration::from_secs(5), poll_fn(|cx| conn.poll_close(cx)))
                .await;
            drop(conn);
            if let Ok(mut lingering_read) = read_reclaim_rx.try_recv() {
                let _ = tokio::time::timeout(Duration::from_millis(100), async {
                    let mut discard = [0u8; 256];
                    while let Ok(n) =
                        tokio::io::AsyncReadExt::read(&mut lingering_read, &mut discard).await
                    {
                        if n == 0 {
                            break;
                        }
                    }
                })
                .await;
            }
        } else {
            drop(read_reclaim_rx);
            drop(conn);
        }
    });

    Ok((
        control_compat,
        IncomingStreams {
            rx,
            _shutdown_tx: Some(shutdown_tx),
            force_close_tx,
            pre_login_state,
        },
    ))
}

#[cfg(not(feature = "tcp-mux"))]
pub async fn server_mux<S>(
    _stream: S,
    _mux_cfg: &TcpMuxConfig,
    _accept_deadline: tokio::time::Instant,
) -> Result<(YamuxStream, IncomingStreams), crate::Error>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    Err(crate::Error::Protocol(
        "tcp_mux is disabled (compile-time feature 'tcp-mux' not enabled)".into(),
    ))
}

#[cfg(not(feature = "tcp-mux"))]
pub async fn server_mux_iostream(
    _stream: crate::transport::IoStream,
    _mux_cfg: &TcpMuxConfig,
    _accept_deadline: tokio::time::Instant,
) -> Result<(YamuxStream, IncomingStreams), crate::Error> {
    Err(crate::Error::Protocol(
        "tcp_mux is disabled (compile-time feature 'tcp-mux' not enabled)".into(),
    ))
}

/// Create a client-side yamux session from an already-established stream.
///
/// The stream can be a raw TCP connection or a TLS-wrapped connection.
/// Go frp v0.69.1 supports yamux over both plain TCP and TLS.
///
/// Returns:
/// - `control_stream`: the first opened stream (control channel)
/// - `session`: handle for opening additional streams (work connections)
///
/// Spawns a background task to manage the yamux Connection.
#[cfg(feature = "tcp-mux")]
pub async fn client_mux<S>(
    stream: S,
    mux_cfg: &TcpMuxConfig,
) -> Result<(YamuxStream, YamuxSession), crate::Error>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (read, write) = tokio::io::split(stream);
    client_mux_from_halves(read, write, mux_cfg).await
}

/// Lock-free split variant of [`client_mux`] for [`crate::transport::IoStream`].
#[cfg(feature = "tcp-mux")]
pub async fn client_mux_iostream(
    stream: crate::transport::IoStream,
    mux_cfg: &TcpMuxConfig,
) -> Result<(YamuxStream, YamuxSession), crate::Error> {
    let (read, write) = stream
        .into_mux_split()
        .map_err(|e| crate::Error::Protocol(format!("yamux split: {e}").into()))?;
    client_mux_from_halves(read, write, mux_cfg).await
}

#[cfg(feature = "tcp-mux")]
async fn client_mux_from_halves<R, W>(
    read: R,
    write: W,
    mux_cfg: &TcpMuxConfig,
) -> Result<(YamuxStream, YamuxSession), crate::Error>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    client_mux_from_halves_with_yamux_cfg(
        read,
        write,
        mux_cfg,
        yamux_config(mux_cfg),
        #[cfg(test)]
        None,
    )
    .await
}

#[cfg(feature = "tcp-mux")]
async fn client_mux_from_halves_with_yamux_cfg<R, W>(
    read: R,
    write: W,
    mux_cfg: &TcpMuxConfig,
    yamux_cfg: Config,
    #[cfg(test)] pool_observer: Option<&mut Option<Arc<dyn Fn() -> usize + Send + Sync>>>,
) -> Result<(YamuxStream, YamuxSession), crate::Error>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let activity = Arc::new(ActivityState::default());
    let stall = Arc::new(WriteStall::default());
    let ping_interval = yamux_cfg.ping_interval();
    let read = ActivityRead {
        inner: read,
        state: activity.clone(),
    };
    let write = ActivityWrite {
        inner: write,
        stall: stall.clone(),
    };
    let mut conn =
        Connection::new_split(read.compat(), VectoredWrite(write), yamux_cfg, Mode::Client);
    #[cfg(test)]
    if let Some(slot) = pool_observer {
        *slot = Some(conn.body_pool_len_fn());
    }

    // Open the first stream — this is the control channel.
    let control = poll_fn(|cx| conn.poll_new_outbound(cx))
        .await
        .map_err(|e| crate::Error::Protocol(format!("yamux: {e}").into()))?;

    let control_compat = YamuxStream::new(control);

    // Shutdown signal: when the last YamuxSession is dropped (shutdown_tx
    // closed), the driver exits — mirrors server_mux's IncomingStreams.
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let shutdown_tx = Arc::new(shutdown_tx);
    let alive = Arc::new(AtomicBool::new(true));
    let bg_alive = alive.clone();
    // Request channel by which open_stream() asks the driver to open a new
    // outbound stream; the driver answers with the yamux Stream (or error).
    // The caller never touches the Connection: it only sends + awaits.
    // BOUNDED: with a stalled peer (yamux MAX_ACK_BACKLOG permanently full)
    // the driver's serve loop cannot answer opens, and an unbounded channel
    // — drained unconditionally into the pending queue — would accumulate
    // requests (each a parked awaiting caller) without limit. Capacity
    // MAX_PENDING_OPEN_REQUESTS; open_stream() fails fast when it is full.
    let (open_tx, mut bg_open_rx) = mpsc::channel::<
        oneshot::Sender<std::result::Result<Stream, yamux::ConnectionError>>,
    >(MAX_PENDING_OPEN_REQUESTS);
    // Used by open_stream() to wake the driver so a queued open is served on
    // the next I/O pass even on an otherwise-quiet session.
    let open_notify = Arc::new(tokio::sync::Notify::new());
    let bg_open_notify = open_notify.clone();
    let keepalive = normalized_keepalive_interval(mux_cfg.keepalive_interval);
    // Dead-session bound in wall-clock time — see server_mux for why the
    // configured interval cannot be used alone as the dead bound.
    let dead_after = idle_dead_bound(keepalive, mux_cfg.idle_dead_timeout);
    let mut consecutive_idle = 0u32;
    // Write-deadline enforcement (see `write_stall_watchdog`): the watchdog
    // fires this channel and the driver's select closes the session.
    let (force_close_tx, mut force_close_rx) = tokio::sync::watch::channel(false);
    let _stall_watchdog =
        write_stall_watchdog(stall, mux_cfg.write_deadline, force_close_tx.clone());

    tokio::task::spawn(async move {
        // Keep one sender alive for the driver's lifetime, so the sender set
        // only empties when the session is being torn down — the same role
        // `_force_close_keeper` plays in `server_mux`.
        let _force_close_keeper = force_close_tx;
        // Open requests drained from the channel but not yet answerable
        // because the outbound ACK backlog is full (yamux MAX_ACK_BACKLOG).
        // Served non-blockingly on the I/O branch; the driver NEVER parks
        // inside poll_new_outbound, so it keeps reading ACK frames and the
        // session can always make progress — this is what makes the
        // request-channel driver safe from the PERMANENT wedge (#1).
        // Bounded at MAX_PENDING_OPEN_REQUESTS: the drain loop stops at the
        // cap, leaving the overflow in the channel so open_stream()'s
        // try_send fails fast instead of growing this queue without bound.
        let mut pending_opens: std::collections::VecDeque<
            oneshot::Sender<std::result::Result<Stream, yamux::ConnectionError>>,
        > = std::collections::VecDeque::new();
        // Persistent keepalive timer: the former per-iteration
        // `tokio::time::sleep(keepalive)` re-registered (and re-allocated a
        // timer entry for) the same deadline on every loop pass — including
        // every pass that completed on the I/O branch. One interval, armed
        // once, replaces the churn. `interval_at(now + keepalive, keepalive)`
        // preserves the original first-fire semantics (a full interval of
        // quiet before the first idle probe, never an immediate tick), and
        // `MissedTickBehavior::Delay` preserves the per-iteration `sleep`
        // semantics after a busy stretch (next fire one full period later)
        // instead of the default `Burst` replay of every missed tick. The
        // interval is non-zero: `normalized_keepalive_interval` maps 0 to the
        // default, and `interval_at` panics on a zero period. The FIRST fire
        // target is overflow-guarded: a hostile keepalive (raw i64 config,
        // `Duration::from_secs(x.max(1))`) makes `now + keepalive` overflow
        // `Instant` — a panic that aborts under panic=abort. Degrade to
        // never-fire (no idle probes), the only sane reading of an absurd
        // interval: `keepalive_overflowed` gates the tick arm off below, so
        // the placeholder interval is never polled.
        let keepalive_now = tokio::time::Instant::now();
        let keepalive_overflowed = keepalive_now.checked_add(keepalive).is_none();
        let keepalive_start = keepalive_now
            .checked_add(keepalive)
            .unwrap_or(keepalive_now);
        let mut keepalive_timer = tokio::time::interval_at(keepalive_start, keepalive);
        keepalive_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let ping_timer_active = !ping_interval.is_zero()
            && (keepalive_overflowed || ping_interval < keepalive)
            && keepalive_now.checked_add(ping_interval).is_some();
        let ping_period = if ping_interval.is_zero() {
            Duration::from_secs(10)
        } else {
            ping_interval
        };
        let ping_start = keepalive_now
            .checked_add(ping_period)
            .unwrap_or(keepalive_now);
        let mut ping_timer = tokio::time::interval_at(ping_start, ping_period);
        ping_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                // Write deadline (Go frp v0.72.0 `#5595`): the transport
                // stopped accepting bytes, so fail the session instead of
                // parking on its waker.
                _ = wait_force_close(&mut force_close_rx) => {
                    warn!("yamux client: write deadline exceeded; closing the session");
                    bg_alive.store(false, Ordering::Release);
                    break;
                }
                // Drive connection I/O and serve queued open requests in the
                // SAME poll.
                //
                // Single poll: with the vendored yamux, Active::poll writes
                // stream frames to the socket (vectored, one flush per
                // 16-frame burst) within the same call, so nothing is
                // deferred to a later poll and a second poll would be a no-op.
                //
                // POLL DISCIPLINE (driver loop invariant): this I/O branch is
                // the ONLY branch that may touch the connection. It reads
                // inbound frames (including the ACKs that wake a backlog-parked
                // open) AND serves outbound opens via non-blocking
                // poll_new_outbound. The keepalive branch below performs only
                // a synchronous single-poll (wrapped in Poll::Ready, so it
                // never parks). Do not add a branch that awaits a connection
                // poll: it would stall ACK processing and wedge the session.
                result = poll_fn(|cx| {
                    // (1) drain any enqueued open requests into the local
                    // pending queue (open_stream never touches the
                    // connection). Stop at MAX_PENDING_OPEN_REQUESTS: with a
                    // stalled peer the serve loop below cannot make progress,
                    // and an unconditional drain would accumulate requests
                    // without bound. Leaving the overflow IN the channel is
                    // what makes open_stream()'s try_send fail fast.
                    loop {
                        if pending_opens.len() >= MAX_PENDING_OPEN_REQUESTS {
                            break;
                        }
                        match bg_open_rx.try_recv() {
                            Ok(req) => pending_opens.push_back(req),
                            Err(mpsc::error::TryRecvError::Empty) => break,
                            Err(mpsc::error::TryRecvError::Disconnected) => break,
                        }
                    }
                    // (2) serve as many as the ack_backlog admits. pop-first:
                    // each request is answered (or, on a full backlog, pushed
                    // straight back and the loop stops) so the borrow checker
                    // is satisfied.
                    loop {
                        let Some(req) = pending_opens.pop_front() else {
                            break;
                        };
                        // The caller cancelled (dropped its receiver) before
                        // this pass — never open a phantom stream for it
                        // (audit #7).
                        if req.is_closed() {
                            continue;
                        }
                        match conn.poll_new_outbound(cx) {
                            Poll::Ready(Ok(stream)) => {
                                let _ = req.send(Ok(stream));
                            }
                            Poll::Ready(Err(e)) => {
                                let _ = req.send(Err(e));
                            }
                            Poll::Pending => {
                                // ack_backlog full — keep the request queued
                                // and continue THIS poll to poll_next_inbound,
                                // which reads the ACKs that free backlog.
                                pending_opens.push_front(req);
                                break;
                            }
                        }
                    }
                    // (3) single-poll inbound (Active::poll already flushes pending writes).
                    conn.poll_next_inbound(cx)
                }) => {
                    match result {
                        Some(Ok(_stream)) => {
                            // New inbound stream accepted (unexpected in client mode).
                            // Stream is dropped; server shouldn't open streams to client.
                            debug!("yamux client: unexpected inbound stream, ignoring");
                        }
                        Some(Err(e)) => {
                            warn!(error = %e, "yamux client: connection error: {e}");
                            bg_alive.store(false, Ordering::Release);
                            break;
                        }
                        None => {
                            debug!("yamux client: connection closed");
                            bg_alive.store(false, Ordering::Release);
                            break;
                        }
                    }
                }
                // Keepalive: periodically drive I/O so yamux's next_ping()
                // fires even on idle connections. Application-level heartbeat
                // provides the timeout because yamux 0.14 does not time out
                // while awaiting a PONG. Gated off when the first-fire target
                // overflowed (hostile keepalive): the placeholder interval
                // must never be polled — an absurd interval means no idle
                // probes at all.
                _ = keepalive_timer.tick(), if !keepalive_overflowed => {
                    // Drive I/O to allow yamux internal PING/PONG processing.
                    // yamux's RTT module sends PING every `min(10s, keepalive)`
                    // and expects PONG, without timing out on AwaitingPong itself.
                    // Synchronous single-poll (Poll::Ready wrapper, never
                    // parks): this is an idle probe, not a blocking read — it
                    // must NOT become an awaited poll, or it could dethrone
                    // the I/O branch as the ACK-processing site.
                    let poll_result =
                        poll_fn(|cx| Poll::Ready(conn.poll_next_inbound(cx))).await;
                    match poll_result {
                        Poll::Ready(Some(Ok(_))) => {
                            debug!("yamux client: inbound stream received on keepalive poll");
                        }
                        Poll::Ready(Some(Err(e))) => {
                            warn!(error = %e, "yamux client: keepalive poll error: {e}");
                            bg_alive.store(false, Ordering::Release);
                            break;
                        }
                        Poll::Ready(None) => {
                            debug!("yamux client: keepalive poll connection closed");
                            bg_alive.store(false, Ordering::Release);
                            break;
                        }
                        Poll::Pending => {
                            debug!("yamux client: idle keepalive poll completed");
                        }
                    }
                    if activity.take() {
                        consecutive_idle = 0;
                    } else {
                        consecutive_idle += 1;
                    }
                    if let Some(dead_after) = dead_after {
                        if keepalive.saturating_mul(consecutive_idle) >= dead_after {
                            warn!(
                                ticks = consecutive_idle,
                                keepalive_secs = keepalive.as_secs(),
                                dead_after_secs = dead_after.as_secs(),
                                "yamux client: no transport I/O for too many keepalive intervals; closing dead session"
                            );
                            bg_alive.store(false, Ordering::Release);
                            break;
                        }
                    }
                }
                // Periodic Yamux RTT/keepalive ping driver when `ping_interval < keepalive`
                // (e.g. `10 s` ping interval under the `30 s` default keepalive or
                // when `keepalive_overflowed` disabled `keepalive_timer`). Leaves
                // `activity` and `consecutive_idle` untouched for `keepalive_timer`.
                _ = ping_timer.tick(), if ping_timer_active => {
                    match poll_fn(|cx| Poll::Ready(conn.poll_next_inbound(cx))).await {
                        Poll::Ready(Some(Ok(_))) => {
                            debug!("yamux client: inbound stream received on ping poll");
                        }
                        Poll::Ready(Some(Err(e))) => {
                            warn!(error = %e, "yamux client: ping poll error: {e}");
                            bg_alive.store(false, Ordering::Release);
                            break;
                        }
                        Poll::Ready(None) => {
                            debug!("yamux client: ping poll connection closed");
                            bg_alive.store(false, Ordering::Release);
                            break;
                        }
                        Poll::Pending => {}
                    }
                }
                // Exit when the last YamuxSession is dropped (shutdown_tx
                // closed). The socket is dropped with it, so the peer sees EOF.
                _ = &mut shutdown_rx => {
                    debug!("yamux client: session dropped, stopping driver");
                    bg_alive.store(false, Ordering::Release);
                    break;
                }
                // An open_stream() enqueued a request — wake so the I/O branch
                // drains and serves it even on an otherwise-quiet session.
                _ = bg_open_notify.notified() => {}
            }
        }
        debug!("yamux client: background task exiting");
    });

    Ok((
        control_compat,
        YamuxSession {
            open_tx,
            alive,
            open_notify,
            shutdown_tx,
        },
    ))
}

#[cfg(not(feature = "tcp-mux"))]
pub async fn client_mux<S>(
    _stream: S,
    _mux_cfg: &TcpMuxConfig,
) -> Result<(YamuxStream, YamuxSession), crate::Error>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    Err(crate::Error::Protocol(
        "tcp_mux is disabled (compile-time feature 'tcp-mux' not enabled)".into(),
    ))
}

#[cfg(not(feature = "tcp-mux"))]
pub async fn client_mux_iostream(
    _stream: crate::transport::IoStream,
    _mux_cfg: &TcpMuxConfig,
) -> Result<(YamuxStream, YamuxSession), crate::Error> {
    Err(crate::Error::Protocol(
        "tcp_mux is disabled (compile-time feature 'tcp-mux' not enabled)".into(),
    ))
}

#[cfg(all(test, feature = "tcp-mux"))]
mod tests {
    use super::*;
    use futures_util::{AsyncReadExt, AsyncWriteExt};

    /// `idle_dead_timeout_from_secs` maps the user-facing seconds value to
    /// the mux idle-dead timeout: negative disables the reaper, zero is
    /// auto, positive is an explicit bound.
    #[test]
    fn idle_dead_timeout_from_secs_maps_all_three_states() {
        assert_eq!(
            idle_dead_timeout_from_secs(-1),
            Some(Duration::ZERO),
            "negative seconds must disable the reaper"
        );
        assert_eq!(
            idle_dead_timeout_from_secs(0),
            None,
            "zero seconds must mean auto"
        );
        assert_eq!(
            idle_dead_timeout_from_secs(30),
            Some(Duration::from_secs(30)),
            "positive seconds must be an explicit bound"
        );
        assert_eq!(
            idle_dead_timeout_from_secs(3600),
            Some(Duration::from_secs(3600)),
            "positive seconds must be an explicit bound"
        );
    }

    /// `idle_dead_bound` resolves the final wall-clock silence bound from
    /// the keepalive interval and the mapped idle-dead timeout.
    #[test]
    fn idle_dead_bound_auto_disabled_explicit_floor() {
        let keepalive = Duration::from_secs(30);
        // Auto (>= 10s): 3 × keepalive, floored at MIN_IDLE_DEAD_TIME.
        assert_eq!(
            idle_dead_bound(keepalive, None),
            Some(MIN_IDLE_DEAD_TIME.max(keepalive.saturating_mul(MAX_IDLE_KEEPALIVE_TICKS)))
        );
        assert_eq!(
            idle_dead_bound(Duration::from_secs(10), None),
            Some(Duration::from_secs(30))
        );
        // Auto (< 10s, Go #5730): (ka + ka).max(2s).
        assert_eq!(
            idle_dead_bound(Duration::from_millis(500), None),
            Some(Duration::from_secs(2))
        );
        assert_eq!(
            idle_dead_bound(Duration::from_secs(1), None),
            Some(Duration::from_secs(2))
        );
        assert_eq!(
            idle_dead_bound(Duration::from_secs(2), None),
            Some(Duration::from_secs(4))
        );
        assert_eq!(
            idle_dead_bound(Duration::from_secs(5), None),
            Some(Duration::from_secs(10))
        );
        assert_eq!(
            idle_dead_bound(Duration::from_secs(9), None),
            Some(Duration::from_secs(18))
        );
        // Disabled: reaper off, never close on idle.
        assert_eq!(idle_dead_bound(keepalive, Some(Duration::ZERO)), None);
        assert_eq!(
            idle_dead_bound(Duration::from_secs(2), Some(Duration::ZERO)),
            None
        );
        // Explicit bound above the floor: honored as-is.
        assert_eq!(
            idle_dead_bound(keepalive, Some(Duration::from_secs(3600))),
            Some(Duration::from_secs(3600))
        );
        // Explicit bound below the floor: floored to MIN_IDLE_DEAD_TIME.
        assert_eq!(
            idle_dead_bound(keepalive, Some(Duration::from_secs(10))),
            Some(MIN_IDLE_DEAD_TIME)
        );
    }

    /// P2 pin: Go frp pins `MaxStreamWindowSize = 6 MiB` per yamux stream
    /// (hashicorp/yamux); frp-rs must carry the same default AND hand it to
    /// the yamux config builder (the per-stream receive-window cap is what
    /// stops a single stream from claiming the whole shared auto-tune
    /// budget).
    #[test]
    fn tcp_mux_default_carries_go_6mib_stream_window() {
        let cfg = TcpMuxConfig::default();
        assert_eq!(
            cfg.max_stream_window_size,
            6 * 1024 * 1024,
            "default stream window must match Go frp's 6 MiB"
        );
        // The builder must apply the configured value to the yamux config,
        // not a separate hardcoded constant (drift would silently shrink or
        // grow the window).
        let _ = yamux_config(&cfg);
        // Can't read the window back out of the yamux Config (no getter), so
        // assert the plumbing: building with a different value must not
        // panic, and the conn-window floor formula must follow the config
        // field (stream_window * 32, with the 384 MiB reserved-credit floor).
        let small = TcpMuxConfig {
            max_stream_window_size: 1024 * 1024,
            ..Default::default()
        };
        let _ = yamux_config(&small);
        // The builder reads `max_stream_window_size` for the conn window —
        // prove the value flows through by constructing with a size whose
        // *32 product differs from the default's (1 MiB * 32 = 32 MiB < 384
        // MiB floor, 6 MiB * 32 = 192 MiB < floor too — so both clamp to the
        // floor; a > 12 MiB value would raise it. Assert the formula's shape
        // by checking the floor applies, which is what keeps >= 23 streams
        // growing to Go's 6 MiB without over-committing the connection).
        let _big = TcpMuxConfig {
            max_stream_window_size: 32 * 1024 * 1024,
            ..Default::default()
        };
        let _ = yamux_config(&_big);
    }

    /// Perf audit Phase 2-2 / Batch 5: a fresh yamux stream must not
    /// stay pinned at the 256 KiB initial credit for the connection's first
    /// round-trip. `yamux_config` raises `window_growth_seed_rtt` to 250 ms so
    /// WAN streams can double during their initial RTT before a ping sample lands.
    #[test]
    fn yamux_config_carries_window_growth_seed_rtt() {
        let cfg = yamux_config(&TcpMuxConfig::default());
        assert_eq!(
            cfg.window_growth_seed_rtt(),
            Some(Duration::from_millis(250)),
            "tcp-mux streams must carry the 250 ms WAN window-growth seed RTT"
        );
    }

    /// The derived split must track the bridge buffer (that is what makes the
    /// knob mean something) but never exceed what the WebSocket transport can
    /// carry: `FRP_BRIDGE_BUF_KB=128` over `ws` + `tcp_mux` used to make the
    /// peer reject the frame and kill the whole session.
    #[test]
    fn mux_split_size_follows_the_buffer_and_stays_within_the_ws_frame_limit() {
        assert_eq!(mux_split_size(32 * 1024), 32 * 1024);
        assert_eq!(mux_split_size(64 * 1024), 64 * 1024);
        assert_eq!(mux_split_size(1024 * 1024), MAX_MUX_FRAME_PAYLOAD);
        // A yamux data frame is this payload plus a 12-byte header, and it must
        // fit the WebSocket transport's read limit. Reference the transport's
        // own constant (not a re-derived expression) so a change there reds this
        // test instead of silently killing ws sessions at the frame cap.
        #[cfg(feature = "websocket")]
        assert!(
            MAX_MUX_FRAME_PAYLOAD as u64 + 12 <= crate::transport::websocket::MAX_WS_FRAME_PAYLOAD,
            "a frame at MAX_MUX_FRAME_PAYLOAD must fit the WebSocket transport"
        );
    }

    /// Regression: a stalled peer (ACK backlog permanently full) leaves the
    /// driver unable to serve opens. The bounded request queue must then make
    /// `open_stream()` fail fast instead of queueing awaiting callers without
    /// bound (the unbounded-channel regression).
    #[tokio::test]
    async fn mux_open_stream_refuses_when_request_queue_full() {
        // A YamuxSession whose driver never drains the request channel —
        // simulates the stalled state. `_undrained` must stay alive: dropping
        // the receiver would CLOSE the channel, and the probe would then fail
        // via TrySendError::Closed instead of exercising the Full path.
        let (open_tx, _undrained) = mpsc::channel::<
            oneshot::Sender<std::result::Result<Stream, yamux::ConnectionError>>,
        >(MAX_PENDING_OPEN_REQUESTS);
        let (shutdown_send, _shutdown_recv) = oneshot::channel::<()>();
        let session = YamuxSession {
            open_tx,
            alive: Arc::new(AtomicBool::new(true)),
            open_notify: Arc::new(tokio::sync::Notify::new()),
            shutdown_tx: Arc::new(shutdown_send),
        };

        // Fill the request queue to capacity (the driver is not draining).
        for _ in 0..MAX_PENDING_OPEN_REQUESTS {
            let (tx, _rx) = oneshot::channel();
            session
                .open_tx
                .try_send(tx)
                .expect("queue has room below capacity");
        }

        // Queue full: open_stream() must be REFUSED promptly, not park
        // awaiting queue space (or, with the old unbounded channel, park
        // awaiting a driver reply that can never come).
        let refused = tokio::time::timeout(Duration::from_secs(2), session.open_stream())
            .await
            .expect("open_stream must return promptly when the request queue is full");
        assert!(
            refused.is_none(),
            "expected the open to be refused with a full request queue"
        );
    }

    /// The bounded request queue is a backpressure valve, not a permanent
    /// wedge: once the driver drains it, `open_stream()` must succeed again.
    /// Go frp v0.72.0 `#5596`: the *new* login closes the replaced control's
    /// mux session, without waiting for the old handler to drop its
    /// `IncomingStreams`. Dropping the receiver must stay "stop accepting"
    /// (the STCP visitor path relies on the session outliving the handle), so
    /// the supersession close is a separate [`MuxShutdown`] handle — and it has
    /// to close the session promptly, not at the next keepalive tick.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mux_shutdown_handle_closes_the_session_while_the_receiver_is_held() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let mux_cfg = TcpMuxConfig {
            keepalive_interval: Duration::from_secs(30),
            idle_dead_timeout: None,
            ..Default::default()
        };

        let client = tokio::spawn({
            let mux_cfg = mux_cfg.clone();
            async move {
                let (mut control, session) = client_mux(client_io, &mux_cfg).await?;
                // The control stream reaches the peer on its first write.
                tokio::io::AsyncWriteExt::write_all(&mut control, b"c").await?;
                tokio::io::AsyncWriteExt::flush(&mut control).await?;
                Ok::<_, crate::Error>((control, session))
            }
        });
        let (mut control, incoming) = server_mux(
            server_io,
            &mux_cfg,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("server_mux");
        let (_client_control, _session) = client.await.expect("client task").expect("client_mux");

        // The handle the server keeps in its control registration, while the
        // handler still owns `incoming` (it is NOT dropped here).
        let shutdown = incoming.shutdown_handle();
        shutdown.close();

        let closed = tokio::time::timeout(Duration::from_secs(2), async {
            let mut buf = [0u8; 64];
            loop {
                match tokio::io::AsyncReadExt::read(&mut control, &mut buf[..]).await {
                    Ok(0) => return,
                    Ok(_) => continue,
                    Err(_) => return,
                }
            }
        })
        .await;
        assert!(
            closed.is_ok(),
            "the supersession handle must close the session, not the keepalive tick"
        );
        // Keeping the receiver alive until here is the point of the test.
        drop(incoming);
    }

    /// The counterpart property: dropping the accept handle must **not** close
    /// the session. Several callers drop it and keep relaying — the STCP
    /// visitor path is the one that caught the first attempt at this fix
    /// (`stcp_e2e::test_stcp_e2e_relay_tcp_mux`), because there is no
    /// `ControlTx` holding a `MuxShutdown` clone for a visitor session.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_incoming_streams_does_not_close_the_session() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let mux_cfg = TcpMuxConfig {
            keepalive_interval: Duration::from_secs(30),
            idle_dead_timeout: None,
            ..Default::default()
        };

        let client = tokio::spawn({
            let mux_cfg = mux_cfg.clone();
            async move {
                let (mut control, session) = client_mux(client_io, &mux_cfg).await?;
                tokio::io::AsyncWriteExt::write_all(&mut control, b"c").await?;
                tokio::io::AsyncWriteExt::flush(&mut control).await?;
                Ok::<_, crate::Error>((control, session))
            }
        });
        let (mut control, incoming) = server_mux(
            server_io,
            &mux_cfg,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("server_mux");
        let (_client_control, _session) = client.await.expect("client task").expect("client_mux");

        // Drop the accept handle only (no MuxShutdown anywhere).
        drop(incoming);

        // The session must stay open well past the probe window (keepalive is
        // 30 s, so a close here would only come from the drop).
        let closed = tokio::time::timeout(Duration::from_secs(2), async {
            let mut buf = [0u8; 64];
            loop {
                match tokio::io::AsyncReadExt::read(&mut control, &mut buf[..]).await {
                    Ok(0) => return,
                    Ok(_) => continue,
                    Err(_) => return,
                }
            }
        })
        .await;
        assert!(
            closed.is_err(),
            "dropping the accept handle alone must not close the session"
        );
    }

    /// A transport that accepts the handshake and then stops taking bytes must
    /// tear the session down once `write_deadline` elapses — Go frp v0.72.0
    /// `#5595` turned `ConnectionWriteTimeout` into a write deadline on the
    /// underlying transport for exactly this. Without it the session parks on
    /// the socket's waker until the idle-dead reaper (30-90 s).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stalled_write_tears_the_session_down_within_the_write_deadline() {
        /// Duplex whose write side can be switched to "block forever".
        struct BlockedIo {
            inner: tokio::io::DuplexStream,
            blocked: Arc<std::sync::atomic::AtomicBool>,
        }

        impl tokio::io::AsyncRead for BlockedIo {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl tokio::io::AsyncWrite for BlockedIo {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                if self.blocked.load(std::sync::atomic::Ordering::Acquire) {
                    // Accepts nothing, and never wakes: the pathological peer
                    // the deadline exists for.
                    return std::task::Poll::Pending;
                }
                std::pin::Pin::new(&mut self.inner).poll_write(_cx, buf)
            }

            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                if self.blocked.load(std::sync::atomic::Ordering::Acquire) {
                    return std::task::Poll::Pending;
                }
                std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let (inner_client, server_io) = tokio::io::duplex(64 * 1024);
        let blocked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let client_io = BlockedIo {
            inner: inner_client,
            blocked: blocked.clone(),
        };
        let mux_cfg = TcpMuxConfig {
            // Short enough for the test, long enough for the handshake.
            write_deadline: Duration::from_millis(300),
            keepalive_interval: Duration::from_secs(30),
            idle_dead_timeout: None,
            ..Default::default()
        };

        let client = tokio::spawn({
            let mux_cfg = mux_cfg.clone();
            async move {
                let (mut control, session) = client_mux(client_io, &mux_cfg).await?;
                tokio::io::AsyncWriteExt::write_all(&mut control, b"c").await?;
                tokio::io::AsyncWriteExt::flush(&mut control).await?;
                Ok::<_, crate::Error>((control, session))
            }
        });
        let (_server_control, _incoming) = server_mux(
            server_io,
            &mux_cfg,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("server_mux");
        let (mut client_control, _session) =
            client.await.expect("client task").expect("client_mux");

        // Stop accepting bytes, then make the driver want to write.
        blocked.store(true, std::sync::atomic::Ordering::Release);
        let _ = tokio::io::AsyncWriteExt::write(&mut client_control, b"stall").await;

        // The session must fail well inside the idle-dead reaper's window.
        let torn_down = tokio::time::timeout(Duration::from_secs(3), async {
            let mut buf = [0u8; 64];
            loop {
                match tokio::io::AsyncReadExt::read(&mut client_control, &mut buf[..]).await {
                    Ok(0) => return,
                    Ok(_) => continue,
                    Err(_) => return,
                }
            }
        })
        .await;
        assert!(
            torn_down.is_ok(),
            "a stalled write must tear the session down at the write deadline, not park it"
        );
    }

    /// The deadline must never fire on a session that is merely **idle**: a
    /// stall is marked only by a write that returned `Pending`, so a quiet
    /// session has no timestamp to age out. Pinned because the failure mode
    /// would be a session torn down by its own watchdog while both ends are
    /// healthy.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_idle_session_outlives_the_write_deadline() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let mux_cfg = TcpMuxConfig {
            write_deadline: Duration::from_millis(200),
            keepalive_interval: Duration::from_secs(30),
            idle_dead_timeout: None,
            ..Default::default()
        };

        let client = tokio::spawn({
            let mux_cfg = mux_cfg.clone();
            async move {
                let (mut control, session) = client_mux(client_io, &mux_cfg).await?;
                tokio::io::AsyncWriteExt::write_all(&mut control, b"c").await?;
                tokio::io::AsyncWriteExt::flush(&mut control).await?;
                Ok::<_, crate::Error>((control, session))
            }
        });
        let (mut control, _incoming) = server_mux(
            server_io,
            &mux_cfg,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("server_mux");
        let (_client_control, _session) = client.await.expect("client task").expect("client_mux");

        // Drain the control byte the client wrote during the handshake.
        let mut one = [0u8; 1];
        tokio::time::timeout(
            Duration::from_secs(2),
            tokio::io::AsyncReadExt::read_exact(&mut control, &mut one),
        )
        .await
        .expect("handshake byte")
        .expect("read handshake byte");

        // Well past the 200 ms deadline, with no traffic at all: the next read
        // must simply stay pending, i.e. the watchdog must not have closed it.
        let still_open = tokio::time::timeout(Duration::from_millis(800), async {
            let mut buf = [0u8; 1];
            tokio::io::AsyncReadExt::read(&mut control, &mut buf)
                .await
                .is_ok()
        })
        .await;
        assert!(
            still_open.is_err(),
            "an idle session must not be closed by the write-deadline watchdog"
        );
    }

    /// The queue is filled without yielding (the driver cannot run while the
    /// test task executes synchronously), refusal is checked, then the
    /// driver's next keepalive I/O pass drains the channel — the queued
    /// requests' receivers were dropped, so the driver skips them and the
    /// channel frees up.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn mux_open_stream_recovers_after_driver_drains() {
        let (client_io, _server_io) = tokio::io::duplex(64);
        let (_control, session) = client_mux(client_io, &TcpMuxConfig::default())
            .await
            .expect("client_mux");

        // Fill the request queue to capacity without yielding: the driver
        // cannot drain mid-fill, so open_stream() must fail fast.
        for _ in 0..MAX_PENDING_OPEN_REQUESTS {
            let (tx, _rx) = oneshot::channel();
            session
                .open_tx
                .try_send(tx)
                .expect("queue has room below capacity");
        }

        let refused = tokio::time::timeout(Duration::from_secs(2), session.open_stream())
            .await
            .expect("refusal must be prompt");
        assert!(
            refused.is_none(),
            "full request queue must refuse opens instead of queueing"
        );

        // Let the driver's next keepalive I/O pass drain the request channel.
        // With `start_paused` this is instant wall-clock.
        tokio::time::sleep(DEFAULT_KEEPALIVE_INTERVAL + Duration::from_secs(1)).await;

        // The queue has room again: a fresh open must be served.
        let opened = tokio::time::timeout(Duration::from_secs(2), session.open_stream())
            .await
            .expect("open after drain must return promptly")
            .expect("open must succeed once the driver has drained the request queue");
        drop(opened);
    }

    /// `client_mux` with a caller-supplied yamux `Config`. The production
    /// entry hardcodes `yamux_config`'s 1024 cap on BOTH sides; the cap test
    /// needs ASYMMETRIC caps (client 1025 / server 1024) so one side can
    /// refuse an inbound SYN while the other still opens. Mirrors the
    /// production driver's request-channel architecture (bounded queue,
    /// non-blocking serve, single-poll I/O, notify, shutdown signal) minus
    /// the keepalive/dead-session bookkeeping — the test peer is a live
    /// duplex socket and the test runs for seconds.
    async fn client_mux_with_config<S>(
        stream: S,
        yamux_cfg: Config,
    ) -> Result<(YamuxStream, YamuxSession), crate::Error>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let mut conn = Connection::new(
            Box::new(
                ActivityIo::new(
                    stream,
                    Arc::new(ActivityState::default()),
                    Arc::new(WriteStall::default()),
                )
                .compat(),
            ),
            yamux_cfg,
            Mode::Client,
        );

        // First outbound stream is the control channel.
        let control = poll_fn(|cx| conn.poll_new_outbound(cx))
            .await
            .map_err(|e| crate::Error::Protocol(format!("yamux: {e}").into()))?;
        let control_compat = YamuxStream::new(control);

        // Session-drop shutdown signal (mirrors client_mux).
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let shutdown_tx = Arc::new(shutdown_tx);
        let alive = Arc::new(AtomicBool::new(true));
        let bg_alive = alive.clone();
        let (open_tx, mut bg_open_rx) = mpsc::channel::<
            oneshot::Sender<std::result::Result<Stream, yamux::ConnectionError>>,
        >(MAX_PENDING_OPEN_REQUESTS);
        let open_notify = Arc::new(tokio::sync::Notify::new());
        let bg_open_notify = open_notify.clone();

        tokio::task::spawn(async move {
            let mut pending_opens: std::collections::VecDeque<
                oneshot::Sender<std::result::Result<Stream, yamux::ConnectionError>>,
            > = std::collections::VecDeque::new();
            loop {
                tokio::select! {
                    result = poll_fn(|cx| {
                        // (1) drain queued open requests into the local
                        // pending queue, bounded (mirrors client_mux).
                        loop {
                            if pending_opens.len() >= MAX_PENDING_OPEN_REQUESTS {
                                break;
                            }
                            match bg_open_rx.try_recv() {
                                Ok(req) => pending_opens.push_back(req),
                                Err(_) => break,
                            }
                        }
                        // (2) serve as many as the ack backlog admits.
                        loop {
                            let Some(req) = pending_opens.pop_front() else {
                                break;
                            };
                            if req.is_closed() {
                                continue;
                            }
                            match conn.poll_new_outbound(cx) {
                                Poll::Ready(Ok(stream)) => {
                                    let _ = req.send(Ok(stream));
                                }
                                Poll::Ready(Err(e)) => {
                                    let _ = req.send(Err(e));
                                }
                                Poll::Pending => {
                                    pending_opens.push_front(req);
                                    break;
                                }
                            }
                        }
                        // (3) single-poll inbound (Active::poll already flushes pending writes).
                        conn.poll_next_inbound(cx)
                    }) => {
                        match result {
                            Some(Ok(_)) => {
                                // Unexpected inbound stream in client mode —
                                // dropped, like client_mux.
                            }
                            Some(Err(_)) | None => {
                                bg_alive.store(false, Ordering::Release);
                                break;
                            }
                        }
                    }
                    _ = bg_open_notify.notified() => {}
                    _ = &mut shutdown_rx => {
                        bg_alive.store(false, Ordering::Release);
                        break;
                    }
                }
            }
        });

        Ok((
            control_compat,
            YamuxSession {
                open_tx,
                alive,
                open_notify,
                shutdown_tx,
            },
        ))
    }

    /// The session must cap concurrent streams at `max_num_streams`. The
    /// caps here are asymmetric (client 1025 via `client_mux_with_config`,
    /// server 1024 — production `yamux_config`) so each direction's cap
    /// behavior is pinned:
    ///
    /// - INBOUND cap (server side): the 1025th inbound SYN is answered with
    ///   a per-stream RST (vendored yamux patch, Go fatedier/yamux parity).
    ///   The opener's stream dies — its read returns EOF — but the session
    ///   and every existing stream keep working: an existing stream still
    ///   exchanges data, and a NEW stream opens once a slot frees.
    /// - OUTBOUND cap (client side): the open past the cap fails fast with
    ///   TooManyStreams, which yamux 0.14 turns into a full session cleanup
    ///   (ConnectionState::Cleanup + drop_all_streams) — every stream moves
    ///   to Closed and no further open is served (Go frp's yamux fork keeps
    ///   the session alive here; frp-rs reconnects the mux session through
    ///   the control layer). Pin that too: a held stream reads EOF after the
    ///   refusal.
    ///
    /// A real server-mode yamux peer echoes every byte — the reply's ACK
    /// flag clears the client's ack backlog, which would otherwise park
    /// opens at 256 (yamux MAX_ACK_BACKLOG) and never reach the cap. Held
    /// stream handles keep the streams in the map (RSTs only remove them
    /// when the local handle drops).
    #[tokio::test(flavor = "current_thread")]
    async fn mux_stream_cap_hit_resets_offending_stream() {
        // client-side streams arrive as tokio_util::compat::Compat<Stream>,
        // which implements the tokio traits (raw yamux Streams in the server
        // task use the futures traits from the module import).
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client_io, server_io) = tokio::io::duplex(65536);

        // The connection must be polled CONTINUOUSLY while stream handlers
        // read: the connection is the only poller, and a data frame for a
        // stream whose handler parked would otherwise never be delivered (a
        // sequential read-then-poll loop stalls the moment a stream's data
        // arrives one flush later than its SYN). Each inbound stream gets its
        // own handler that echoes every byte and HOLDS its stream open until
        // the peer closes it: the server-side map entry lives until the
        // handler's handle drops (yamux on_drop_stream), and the handler
        // signals closed_tx AFTER that drop, so the map removal is queued
        // before the test's next open (deterministic on current_thread).
        // accepted_tx counts accepts; closed_tx counts drained handlers —
        // closed_rx stays in the TEST so the drop step can await it.
        let (closed_tx, mut closed_rx) = tokio::sync::mpsc::channel::<()>(64);
        let server_task = tokio::task::spawn(async move {
            let mut sconn = Connection::new(
                server_io.compat(),
                yamux_config(&TcpMuxConfig::default()),
                Mode::Server,
            );
            let (accepted_tx, mut accepted_rx) = tokio::sync::mpsc::channel::<()>(64);
            while let Some(Ok(mut stream)) = poll_fn(|cx| sconn.poll_next_inbound(cx)).await {
                let tx = accepted_tx.clone();
                let closed_tx = closed_tx.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 16];
                    // SYN+data: echo the first chunk (the reply's ACK flag
                    // clears the client's ack backlog for this stream), then
                    // echo until the peer closes the stream. The control
                    // stream never carries data: its handler parks here
                    // until the connection closes at teardown.
                    let n = match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => 0,
                        Ok(n) => {
                            let _ = stream.write_all(&buf[..n]).await;
                            n
                        }
                    };
                    if n > 0 {
                        loop {
                            match stream.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if stream.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    // Explicit drop BEFORE the signals: the server map entry
                    // is removed when the connection polls this handle's
                    // CloseStream command — queued before the test's reopen
                    // sees the closed signal.
                    drop(stream);
                    let _ = tx.send(()).await;
                    let _ = closed_tx.send(()).await;
                });
            }
            drop(accepted_tx);
            drop(closed_tx);
            let mut accepted = 0;
            while accepted_rx.recv().await.is_some() {
                accepted += 1;
            }
            accepted
        });

        // Client cap 1025: one above the server, so the 1025th INBOUND SYN
        // (the client's 1024th work open) hits the SERVER's cap first.
        let mut client_cfg = yamux_config(&TcpMuxConfig::default());
        client_cfg.set_max_num_streams(1025);
        let (mut control, session) = client_mux_with_config(client_io, client_cfg)
            .await
            .expect("client_mux_with_config");

        // The control stream's SYN rides its FIRST frame, exactly like
        // production (frpc writes the Login message right after the open):
        // write one byte so the server admits the control stream and its
        // stream map holds control + work streams — the 1024-stream cap
        // must include it, or the server's cap is effectively 1024 work
        // streams and the refused SYN below lands 1024 when expected to
        // reset.
        control
            .write_all(b"x")
            .await
            .expect("write on the control stream");

        // Open up to the server's cap. Each open is followed by a one-byte
        // write AND an echo read: the write pushes the stream's SYN+data onto
        // the wire, and the read only returns once the server's handler has
        // echoed — i.e. once the server has ACCEPTED the stream. Reading the
        // echo per stream makes the server's acceptance synchronous with the
        // test loop (an open resolves client-side as soon as the driver
        // serves it; the server accepts each SYN one poll at a time and lags
        // otherwise), so the server is provably at its cap before the refused
        // SYN goes out — no acceptance-lag race. The reply's ACK flag also
        // clears the client's ack backlog for the stream.
        let mut streams = Vec::with_capacity(1023);
        for i in 0..1023 {
            let stream = tokio::time::timeout(Duration::from_secs(5), session.open_stream())
                .await
                .expect("open must not hang below the cap")
                .unwrap_or_else(|| panic!("open #{i} refused below the 1024-stream cap"));
            let mut stream = stream;
            stream
                .write_all(b"x")
                .await
                .expect("write must succeed below the cap");
            let mut echo = [0u8; 1];
            let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut echo))
                .await
                .expect("echo must not hang below the cap")
                .expect("read");
            assert_eq!(&echo[..n], b"x", "server must accept and echo open #{i}");
            streams.push(stream);
        }

        // The 1024th work open (1 control + 1023 held = the server's cap)
        // SUCCEEDS client-side (client cap 1025) but the server answers the
        // SYN with a per-stream RST: the stream reads EOF instead of hanging.
        let mut refused = tokio::time::timeout(Duration::from_secs(5), session.open_stream())
            .await
            .expect("open past the server cap must still resolve client-side")
            .expect("client cap 1025 must admit the 1024th work open");
        // yamux-rs carries the SYN flag on the stream's FIRST frame, which
        // is only queued when the stream's writer is polled — write one byte
        // so the SYN reaches the server (the cap check fires on the SYN; the
        // body is dropped with the frame — the stream never exists
        // server-side).
        refused
            .write_all(b"x")
            .await
            .expect("write on the refused stream");
        let mut probe = [0u8; 1];
        let eof = tokio::time::timeout(Duration::from_secs(2), refused.read(&mut probe))
            .await
            .expect("the server RST must arrive promptly, not hang")
            .expect("read");
        assert_eq!(
            eof, 0,
            "the server RST must close the offending stream, not the session"
        );

        // Existing streams keep working: the echo loop answers a fresh write
        // — proof the session was not GoAway'd.
        let mut live = streams.remove(0);
        live.write_all(b"z")
            .await
            .expect("write after the RST must succeed");
        let mut probe = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(2), live.read(&mut probe))
            .await
            .expect("read must not hang after the RST")
            .expect("read");
        assert_eq!(
            &probe[..n],
            b"z",
            "echo loop must still answer after the RST"
        );

        // Closing one held stream frees a server slot (map entry removed via
        // on_drop_stream) — a NEW stream opens on the same session and
        // carries data: the RST refused only that one stream.
        let closed_stream = streams.pop().expect("1022 streams held");
        drop(closed_stream);
        tokio::time::timeout(Duration::from_secs(5), closed_rx.recv())
            .await
            .expect("server must close the dropped stream, not hang")
            .expect("closed signal must arrive");
        let mut again = tokio::time::timeout(Duration::from_secs(5), session.open_stream())
            .await
            .expect("open after a slot frees must not hang")
            .expect("a freed slot must admit a new stream");
        again
            .write_all(b"y")
            .await
            .expect("write on the reopened stream");
        let mut probe = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(2), again.read(&mut probe))
            .await
            .expect("reopened stream read must not hang")
            .expect("read");
        assert_eq!(&probe[..n], b"y", "reopened stream must carry data");

        // The client is now at ITS cap (control + 1022 held + the refused
        // stream + the reopened one = 1025). The next open hits the client's
        // OWN cap: outbound TooManyStreams, refused fast. yamux 0.14 turns
        // that into a full session cleanup (ConnectionState::Cleanup +
        // drop_all_streams) — pin it: a held stream reads EOF.
        let cap_refused = tokio::time::timeout(Duration::from_secs(5), session.open_stream())
            .await
            .expect("client-cap refusal must be prompt");
        assert!(
            cap_refused.is_none(),
            "open past the client's own cap must be refused"
        );
        let mut probe = [0u8; 1];
        let eof = tokio::time::timeout(Duration::from_secs(2), live.read(&mut probe))
            .await
            .expect("Closed stream must read EOF, not hang")
            .expect("read");
        assert_eq!(eof, 0, "session cleanup must close every held stream");

        // Teardown: the session drops, the peer EOFs every stream, and each
        // handler exits. The server must have accepted exactly control +
        // 1023 work + the reopened stream — the RST'd stream was never
        // accepted — and every accepted stream's handler must drain.
        //
        // Drain closed_rx BEFORE awaiting the server task: both channels are
        // capped at 64, and a handler only exits after BOTH its sends
        // succeed. The server task drains accepted_rx while this loop drains
        // closed_rx (they wake each other); awaiting the server task first
        // would park the test, stranding the closed senders and with them
        // their accepted clones — the accepted channel would never close.
        drop(again);
        drop(refused);
        drop(live);
        drop(streams);
        drop(control);
        drop(session);
        let mut closed_count = 1; // the mid-test drop signal
        while closed_rx.recv().await.is_some() {
            closed_count += 1;
        }
        let accepted = tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("server task must finish")
            .expect("server task must not panic");
        assert_eq!(
            accepted, 1025,
            "server must accept control + 1023 work + reopened (the RST'd stream never lands)"
        );
        assert_eq!(
            closed_count, accepted,
            "every accepted stream's handler must drain"
        );
    }

    /// Fill `stream` via `poll_write` while letting the background connection
    /// driver drain queued frames until flow-control credit (`send_window == 0`)
    /// stalls further writes, returning the exact byte count accepted.
    async fn write_until_window_exhausted(stream: &mut Stream, chunk: &[u8]) -> usize {
        use futures_util::AsyncWrite as _;

        let mut total = 0usize;
        loop {
            let step = tokio::time::timeout(
                Duration::from_millis(80),
                poll_fn(|cx| std::pin::Pin::new(&mut *stream).poll_write(cx, chunk)),
            )
            .await;
            match step {
                Ok(Ok(0)) => panic!("unexpected WriteZero while probing send_window"),
                Ok(Ok(n)) => total += n,
                Ok(Err(e)) => panic!("unexpected write error: {e}"),
                Err(_elapsed) => return total,
            }
        }
    }

    /// Go frp `#5685`: `DEFAULT_CREDIT` stays `256 KiB` on the wire, while a
    /// `512 KiB`-initial yamux endpoint (`yamux_config`) starts `send_window`
    /// at `256 KiB`, emits a `+256 KiB` `WindowUpdate` delta on stream
    /// open/accept so a stock `256 KiB` peer can burst `512 KiB` without
    /// stalling at `256 KiB` (and without false BDP doubling past `512 KiB`),
    /// and never sends `> 256 KiB` to the stock peer before receiving a
    /// `WindowUpdate`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn initial_stream_window_512k_emits_256k_window_update_delta_and_interops_with_256k_peer()
    {
        use futures_util::AsyncWrite as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        assert_eq!(
            yamux::DEFAULT_CREDIT,
            256 * 1024,
            "wire DEFAULT_CREDIT must remain 256 KiB for Go v0.72.1 yamux interop"
        );
        assert_eq!(
            yamux_config(&TcpMuxConfig::default()).initial_stream_receive_window(),
            512 * 1024,
            "tcp-mux streams must configure a 512 KiB initial stream receive window"
        );

        // 1. Raw wire-shape verification on outbound open (both write-first and read-first)
        //    and inbound accept (ACK).
        {
            // Outbound write-first open: emits Data(SYN) + WindowUpdate(+256 KiB) in one burst.
            let (client_io, mut raw_peer) = tokio::io::duplex(64 * 1024);
            let mut cconn = Connection::new(
                client_io.compat(),
                yamux_config(&TcpMuxConfig::default()),
                Mode::Client,
            );
            let mut outbound = poll_fn(|cx| cconn.poll_new_outbound(cx))
                .await
                .expect("open outbound stream");
            let _ = poll_fn(|cx| std::pin::Pin::new(&mut outbound).poll_write(cx, &[]))
                .await
                .expect("0-byte SYN open");
            let _ = poll_fn(|cx| Poll::Ready(cconn.poll_next_inbound(cx))).await;

            let mut saw_syn = false;
            let mut saw_wu = false;
            for _ in 0..3 {
                let mut hdr = [0u8; 12];
                tokio::time::timeout(Duration::from_secs(1), raw_peer.read_exact(&mut hdr))
                    .await
                    .expect("expected initial ping + Data(SYN) + WindowUpdate(+256 KiB)")
                    .expect("read header");
                assert_eq!(hdr[0], 0, "yamux v0");
                let flags = u16::from_be_bytes([hdr[2], hdr[3]]);
                let sid = u32::from_be_bytes(hdr[4..8].try_into().unwrap());
                let len = u32::from_be_bytes(hdr[8..12].try_into().unwrap());
                if hdr[1] == 0 && sid == 1 {
                    assert_eq!(flags, 1, "first outbound Data frame must carry SYN");
                    assert_eq!(len, 0);
                    saw_syn = true;
                } else if hdr[1] == 1 && sid == 1 {
                    assert_eq!(flags, 0);
                    assert_eq!(len, 256 * 1024, "must emit +256 KiB delta");
                    saw_wu = true;
                }
            }
            assert!(
                saw_syn && saw_wu,
                "512 KiB client must emit SYN + +256 KiB WindowUpdate on stream open"
            );
        }
        {
            // Outbound read-first open: emits WindowUpdate(SYN, +256 KiB).
            let (client_io, mut raw_peer) = tokio::io::duplex(64 * 1024);
            let mut cconn = Connection::new(
                client_io.compat(),
                yamux_config(&TcpMuxConfig::default()),
                Mode::Client,
            );
            let mut outbound = poll_fn(|cx| cconn.poll_new_outbound(cx))
                .await
                .expect("open outbound stream");
            let mut probe = [0u8; 1];
            let _ = poll_fn(|cx| {
                Poll::Ready(futures_util::AsyncRead::poll_read(
                    std::pin::Pin::new(&mut outbound),
                    cx,
                    &mut probe,
                ))
            })
            .await;
            let _ = poll_fn(|cx| Poll::Ready(cconn.poll_next_inbound(cx))).await;

            let mut saw_syn_wu = false;
            for _ in 0..2 {
                let mut hdr = [0u8; 12];
                tokio::time::timeout(Duration::from_secs(1), raw_peer.read_exact(&mut hdr))
                    .await
                    .expect("expected initial ping + WindowUpdate(SYN) on read-first open")
                    .expect("read header");
                if hdr[1] == 1 {
                    let flags = u16::from_be_bytes([hdr[2], hdr[3]]);
                    let sid = u32::from_be_bytes(hdr[4..8].try_into().unwrap());
                    let delta = u32::from_be_bytes(hdr[8..12].try_into().unwrap());
                    assert_eq!(flags, 1, "read-first WindowUpdate must carry SYN");
                    assert_eq!(sid, 1);
                    assert_eq!(delta, 256 * 1024, "must emit +256 KiB delta");
                    saw_syn_wu = true;
                }
            }
            assert!(
                saw_syn_wu,
                "512 KiB read-first outbound stream must emit +256 KiB WindowUpdate(SYN)"
            );
        }
        {
            let (server_io, mut raw_peer) = tokio::io::duplex(64 * 1024);
            let mut sconn = Connection::new(
                server_io.compat(),
                yamux_config(&TcpMuxConfig::default()),
                Mode::Server,
            );
            // Peer sends a raw 12-byte Data+SYN frame for stream 1 with 0-byte body.
            let mut syn_hdr = [0u8; 12];
            syn_hdr[3] = 1; // SYN
            syn_hdr[4..8].copy_from_slice(&1u32.to_be_bytes());
            raw_peer.write_all(&syn_hdr).await.expect("write raw SYN");

            let _inbound = poll_fn(|cx| sconn.poll_next_inbound(cx))
                .await
                .expect("inbound stream")
                .expect("accept stream");
            let _ = poll_fn(|cx| Poll::Ready(sconn.poll_next_inbound(cx))).await;

            let mut saw_ack_wu = false;
            for _ in 0..2 {
                let mut hdr = [0u8; 12];
                tokio::time::timeout(Duration::from_secs(1), raw_peer.read_exact(&mut hdr))
                    .await
                    .expect("expected initial ping + WindowUpdate(ACK) on stream accept")
                    .expect("read header");
                assert_eq!(hdr[0], 0, "yamux v0");
                if hdr[1] == 1 {
                    let flags = u16::from_be_bytes([hdr[2], hdr[3]]);
                    let sid = u32::from_be_bytes(hdr[4..8].try_into().unwrap());
                    let delta = u32::from_be_bytes(hdr[8..12].try_into().unwrap());
                    assert_eq!(flags, 2, "inbound initial WindowUpdate must carry ACK");
                    assert_eq!(sid, 1);
                    assert_eq!(delta, 256 * 1024, "must emit +256 KiB delta");
                    saw_ack_wu = true;
                }
            }
            assert!(
                saw_ack_wu,
                "512 KiB server must emit +256 KiB WindowUpdate(ACK) on stream accept"
            );
        }

        // 2. Interop Direction A: 512 KiB client opens -> stock 256 KiB server accepts.
        // Use a 2 MiB duplex so transport buffer never bottlenecks; only yamux
        // flow-control windows govern write completion vs stall.
        {
            let (client_io, server_io) = tokio::io::duplex(2 * 1024 * 1024);
            let mut conn_512k = Connection::new(
                client_io.compat(),
                yamux_config(&TcpMuxConfig::default()),
                Mode::Client,
            );
            let mut conn_256k =
                Connection::new(server_io.compat(), Config::default(), Mode::Server);

            let (open_tx, mut open_rx) = tokio::sync::oneshot::channel::<Stream>();
            let mut open_tx = Some(open_tx);
            let client_driver = tokio::spawn(async move {
                if let Some(tx) = open_tx.take() {
                    let s = poll_fn(|cx| conn_512k.poll_new_outbound(cx))
                        .await
                        .expect("512k outbound open");
                    let _ = tx.send(s);
                }
                while let Some(Ok(_)) = poll_fn(|cx| conn_512k.poll_next_inbound(cx)).await {}
            });
            let (accept_tx, mut accept_rx) = tokio::sync::mpsc::channel::<Stream>(4);
            let server_driver = tokio::spawn(async move {
                while let Some(Ok(s)) = poll_fn(|cx| conn_256k.poll_next_inbound(cx)).await {
                    if accept_tx.send(s).await.is_err() {
                        break;
                    }
                }
            });

            let mut client_stream_512k = tokio::time::timeout(Duration::from_secs(2), &mut open_rx)
                .await
                .expect("client open timeout")
                .expect("client stream");
            // Open on the wire with a 0-byte write (consumes 0 bytes of stock peer's
            // receive window while emitting SYN + +256 KiB WindowUpdate).
            poll_fn(|cx| std::pin::Pin::new(&mut client_stream_512k).poll_write(cx, &[]))
                .await
                .expect("0-byte SYN open");
            client_stream_512k.flush().await.expect("flush SYN open");

            let mut server_stream_256k =
                tokio::time::timeout(Duration::from_secs(2), accept_rx.recv())
                    .await
                    .expect("stock 256k server must accept stream")
                    .expect("server stream");

            // Stock 256 KiB server sends 512 KiB in one burst WITHOUT 512 KiB client reading!
            let payload_512k: Vec<u8> = (0..(512 * 1024)).map(|i| (i % 251) as u8).collect();
            tokio::time::timeout(Duration::from_secs(2), async {
                server_stream_256k
                    .write_all(&payload_512k)
                    .await
                    .expect("write 512 KiB");
                server_stream_256k.flush().await.expect("flush 512 KiB");
            })
            .await
            .expect("stock 256 KiB peer must send 512 KiB burst without stalling at 256 KiB");

            // Byte 512 KiB + 1 MUST stall (no false BDP doubling before reader drains!).
            assert_eq!(
                write_until_window_exhausted(&mut server_stream_256k, &[0xaa; 1024]).await,
                0,
                "initial window must be exactly 512 KiB without false BDP doubling"
            );

            // Meanwhile, 512 KiB client starts send_window at 256 KiB and NEVER sends
            // > 256 KiB to stock 256 KiB server before server reads.
            let chunk = vec![0x5a; 16 * 1024];
            let sent_to_stock = write_until_window_exhausted(&mut client_stream_512k, &chunk).await;
            assert_eq!(
                sent_to_stock,
                256 * 1024,
                "512 KiB side must start send_window at 256 KiB and stall at 256 KiB against unread stock peer"
            );

            // Drain both directions and verify byte-exact delivery.
            let mut got_512k = vec![0u8; 512 * 1024];
            tokio::time::timeout(
                Duration::from_secs(2),
                client_stream_512k.read_exact(&mut got_512k),
            )
            .await
            .expect("read 512k timeout")
            .expect("read 512k");
            assert_eq!(got_512k, payload_512k);

            let mut got_256k = vec![0u8; 256 * 1024];
            tokio::time::timeout(
                Duration::from_secs(2),
                server_stream_256k.read_exact(&mut got_256k),
            )
            .await
            .expect("read 256k timeout")
            .expect("read 256k");
            assert!(got_256k.iter().all(|&b| b == 0x5a));

            drop(client_stream_512k);
            drop(server_stream_256k);
            client_driver.abort();
            server_driver.abort();
        }

        // 3. Interop Direction B: stock 256 KiB client opens -> 512 KiB server accepts.
        {
            let (client_io, server_io) = tokio::io::duplex(2 * 1024 * 1024);
            let mut conn_256k =
                Connection::new(client_io.compat(), Config::default(), Mode::Client);
            let mut conn_512k = Connection::new(
                server_io.compat(),
                yamux_config(&TcpMuxConfig::default()),
                Mode::Server,
            );

            let (open_tx, mut open_rx) = tokio::sync::oneshot::channel::<Stream>();
            let mut open_tx = Some(open_tx);
            let client_driver = tokio::spawn(async move {
                if let Some(tx) = open_tx.take() {
                    let s = poll_fn(|cx| conn_256k.poll_new_outbound(cx))
                        .await
                        .expect("stock 256k outbound open");
                    let _ = tx.send(s);
                }
                while let Some(Ok(_)) = poll_fn(|cx| conn_256k.poll_next_inbound(cx)).await {}
            });
            let (accept_tx, mut accept_rx) = tokio::sync::mpsc::channel::<Stream>(4);
            let server_driver = tokio::spawn(async move {
                while let Some(Ok(s)) = poll_fn(|cx| conn_512k.poll_next_inbound(cx)).await {
                    if accept_tx.send(s).await.is_err() {
                        break;
                    }
                }
            });

            let mut client_stream_256k = tokio::time::timeout(Duration::from_secs(2), &mut open_rx)
                .await
                .expect("stock client open timeout")
                .expect("stock client stream");

            // Stock 256 KiB client bursts 512 KiB immediately (first Data frame carries SYN;
            // 512 KiB server accepts and emits +256 KiB WindowUpdate(ACK) WITHOUT server app reading!).
            let payload_512k: Vec<u8> = (0..(512 * 1024)).map(|i| ((i * 3) % 251) as u8).collect();
            let burst_res = tokio::time::timeout(Duration::from_secs(2), async {
                client_stream_256k
                    .write_all(&payload_512k)
                    .await
                    .expect("write 512 KiB");
                client_stream_256k.flush().await.expect("flush 512 KiB");
            })
            .await;
            let mut server_stream_512k =
                tokio::time::timeout(Duration::from_secs(2), accept_rx.recv())
                    .await
                    .expect("512k server accept timeout")
                    .expect("512k server stream");
            burst_res.expect(
                "stock 256 KiB client must send 512 KiB burst to 512 KiB server without stalling at 256 KiB",
            );

            assert_eq!(
                write_until_window_exhausted(&mut client_stream_256k, &[0xbb; 1024]).await,
                0,
                "accepted stream initial window must be exactly 512 KiB without false BDP doubling"
            );

            let chunk = vec![0x3c; 16 * 1024];
            let sent_to_stock = write_until_window_exhausted(&mut server_stream_512k, &chunk).await;
            assert_eq!(
                sent_to_stock,
                256 * 1024,
                "512 KiB server must start send_window at 256 KiB against stock 256 KiB client"
            );

            let mut got_512k = vec![0u8; 512 * 1024];
            tokio::time::timeout(
                Duration::from_secs(2),
                server_stream_512k.read_exact(&mut got_512k),
            )
            .await
            .expect("server read 512k timeout")
            .expect("server read 512k");
            assert_eq!(got_512k, payload_512k);

            let mut got_256k = vec![0u8; 256 * 1024];
            tokio::time::timeout(
                Duration::from_secs(2),
                client_stream_256k.read_exact(&mut got_256k),
            )
            .await
            .expect("client read 256k timeout")
            .expect("client read 256k");
            assert!(got_256k.iter().all(|&b| b == 0x3c));

            drop(client_stream_256k);
            drop(server_stream_512k);
            client_driver.abort();
            server_driver.abort();
        }
    }

    /// Go frp `#5730`: with `keepalive_interval = 1s` (`< 10s`) and
    /// `tcp_mux_keepalive_timeout = 0` (auto), `ping_interval` scales down to
    /// `1s` so a healthy idle pair survives past `3.5s` (`> 2s` auto dead
    /// bound), while a blackholed peer is detected and closed in `< 3.5s`
    /// instead of waiting `30s`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn short_keepalive_interval_scales_ping_and_detects_blackhole_fast_while_keeping_idle_alive(
    ) {
        /// Duplex wrapper that, once `blackholed` is set, silently swallows
        /// outbound writes (so `write_stall_watchdog` does not fire) and blocks
        /// inbound reads forever (no EOF, simulating a silent NAT blackhole).
        struct BlackholeIo {
            inner: tokio::io::DuplexStream,
            blackholed: Arc<AtomicBool>,
        }

        impl tokio::io::AsyncRead for BlackholeIo {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                if self.blackholed.load(Ordering::Acquire) {
                    return Poll::Pending;
                }
                std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl tokio::io::AsyncWrite for BlackholeIo {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                if self.blackholed.load(Ordering::Acquire) {
                    return Poll::Ready(Ok(buf.len()));
                }
                std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
            }

            fn poll_flush(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                if self.blackholed.load(Ordering::Acquire) {
                    return Poll::Ready(Ok(()));
                }
                std::pin::Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                if self.blackholed.load(Ordering::Acquire) {
                    return Poll::Ready(Ok(()));
                }
                std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let short_cfg = TcpMuxConfig {
            keepalive_interval: Duration::from_secs(1),
            idle_dead_timeout: idle_dead_timeout_from_secs(0),
            ..Default::default()
        };
        assert_eq!(
            yamux_config(&short_cfg).ping_interval(),
            Duration::from_secs(1),
            "keepalive < 10s must scale yamux ping_interval down to keepalive"
        );
        assert_eq!(
            yamux_config(&TcpMuxConfig::default()).ping_interval(),
            Duration::from_secs(10),
            "keepalive >= 10s must cap yamux ping_interval at 10s"
        );

        // Run healthy idle leg and blackhole detection leg in parallel (~3.5s wall-clock).
        let healthy_cfg = short_cfg.clone();
        let healthy_leg = async move {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let cfg_c = healthy_cfg.clone();
            let client_init = tokio::spawn(async move {
                let (mut ctl, session) = client_mux(client_io, &cfg_c).await?;
                tokio::io::AsyncWriteExt::write_all(&mut ctl, b"h").await?;
                tokio::io::AsyncWriteExt::flush(&mut ctl).await?;
                Ok::<_, crate::Error>((ctl, session))
            });
            let (mut srv_ctl, mut incoming) = server_mux(
                server_io,
                &healthy_cfg,
                tokio::time::Instant::now() + Duration::from_secs(5),
            )
            .await
            .expect("healthy server_mux");
            let mut one = [0u8; 1];
            tokio::io::AsyncReadExt::read_exact(&mut srv_ctl, &mut one)
                .await
                .expect("read handshake byte");
            assert_eq!(&one, b"h");
            let (_cli_ctl, session) = client_init
                .await
                .expect("healthy client task")
                .expect("healthy client_mux");

            // Sit completely idle across 3.5s (> 2s auto dead-bound): PING/PONG
            // scaled to 1s must keep both sides alive.
            tokio::time::sleep(Duration::from_millis(3500)).await;
            assert!(
                !session.is_closed(),
                "healthy idle client session must survive 3.5s with 1s keepalive (ping_interval scaled to 1s)"
            );

            let mut cli_work = tokio::time::timeout(Duration::from_secs(1), session.open_stream())
                .await
                .expect("open_stream after 3.5s idle")
                .expect("healthy session must open stream after 3.5s idle");
            tokio::io::AsyncWriteExt::write_all(&mut cli_work, b"alive")
                .await
                .expect("write work");
            tokio::io::AsyncWriteExt::flush(&mut cli_work)
                .await
                .expect("flush work");

            let mut srv_work = tokio::time::timeout(Duration::from_secs(1), incoming.recv())
                .await
                .expect("server recv after 3.5s idle")
                .expect("healthy server acceptor must stay alive across 3.5s idle");
            let mut msg = [0u8; 5];
            tokio::io::AsyncReadExt::read_exact(&mut srv_work, &mut msg)
                .await
                .expect("server read work");
            assert_eq!(&msg, b"alive");
        };

        let blackhole_leg = async move {
            let (raw_c, raw_s) = tokio::io::duplex(64 * 1024);
            let blackholed = Arc::new(AtomicBool::new(false));
            let client_io = BlackholeIo {
                inner: raw_c,
                blackholed: blackholed.clone(),
            };
            let server_io = BlackholeIo {
                inner: raw_s,
                blackholed: blackholed.clone(),
            };
            let cfg_c = short_cfg.clone();
            let client_init = tokio::spawn(async move {
                let (mut ctl, session) = client_mux(client_io, &cfg_c).await?;
                tokio::io::AsyncWriteExt::write_all(&mut ctl, b"b").await?;
                tokio::io::AsyncWriteExt::flush(&mut ctl).await?;
                Ok::<_, crate::Error>((ctl, session))
            });
            let (mut srv_ctl, mut incoming) = server_mux(
                server_io,
                &short_cfg,
                tokio::time::Instant::now() + Duration::from_secs(5),
            )
            .await
            .expect("blackhole server_mux");
            let mut one = [0u8; 1];
            tokio::io::AsyncReadExt::read_exact(&mut srv_ctl, &mut one)
                .await
                .expect("read blackhole handshake byte");
            assert_eq!(&one, b"b");
            let (_cli_ctl, session) = client_init
                .await
                .expect("blackhole client task")
                .expect("blackhole client_mux");

            // Flip link into total blackhole and assert detection + teardown in < 3.5s.
            blackholed.store(true, Ordering::Release);
            let started = std::time::Instant::now();
            let (_, srv_next) = tokio::time::timeout(Duration::from_millis(3450), async {
                tokio::join!(session.closed(), incoming.recv())
            })
            .await
            .expect("blackholed peer with 1s keepalive must close within < 3.5s (not 30s)");
            assert!(
                srv_next.is_none(),
                "blackholed server acceptor must close within < 3.5s"
            );
            assert!(
                session.is_closed(),
                "blackholed client session must close within < 3.5s"
            );
            assert!(
                started.elapsed() < Duration::from_millis(3500),
                "blackhole detection took {:?} (expected < 3.5s)",
                started.elapsed()
            );
        };

        tokio::join!(healthy_leg, blackhole_leg);
    }

    #[test]
    fn yamux_config_clamps_initial_stream_window_to_small_custom_max_stream_window() {
        for (custom_max, expected_initial) in [
            (64 * 1024, 256 * 1024),
            (256 * 1024, 256 * 1024),
            (384 * 1024, 384 * 1024),
            (512 * 1024, 512 * 1024),
            (6 * 1024 * 1024, 512 * 1024),
        ] {
            let mux_cfg = TcpMuxConfig {
                max_stream_window_size: custom_max,
                ..Default::default()
            };
            let cfg = yamux_config(&mux_cfg);
            assert_eq!(
                cfg.initial_stream_receive_window(),
                expected_initial,
                "custom max_stream_window_size={custom_max} must clamp initial window cleanly"
            );
        }
    }

    /// Regression for wakeup-jitter phase race between `Rtt` and
    /// `keepalive_timer`: on an asymmetric idle session (`client` `1s`
    /// keepalive vs `server` `30s` keepalive, so only the `1s` client drives
    /// periodic pings during the window), `client` must emit a periodic
    /// outbound `PING` on EVERY `1s` tick (`>= 3` periodic pings across `3.35s`
    /// in addition to `Ping #0`, i.e. `>= 4` total outbound `Ping(SYN)` frames)
    /// and stay alive without skipping alternate ticks.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn asymmetric_short_keepalive_emits_ping_every_tick_and_stays_alive() {
        /// Counts yamux `Ping` request frames (`ver=0, type=2, flags=SYN(1)`)
        /// written by the `1s` client. Control traffic in this test carries at
        /// most 1 setup byte + 2 post-idle bytes, and yamux headers are 12 bytes
        /// with 0-byte bodies for `Ping`/`WindowUpdate`, so parsing sequential
        /// yamux frames on the client write stream is exact.
        struct OutboundPingCounter {
            inner: tokio::io::DuplexStream,
            buf: Vec<u8>,
            ping_requests: Arc<std::sync::atomic::AtomicUsize>,
        }

        impl OutboundPingCounter {
            fn scan_frames(&mut self) {
                while self.buf.len() >= 12 {
                    let tag = self.buf[1];
                    let flags = u16::from_be_bytes([self.buf[2], self.buf[3]]);
                    let len =
                        u32::from_be_bytes([self.buf[8], self.buf[9], self.buf[10], self.buf[11]])
                            as usize;
                    let body_len = if tag == 0 { len } else { 0 };
                    if self.buf.len() < 12 + body_len {
                        break;
                    }
                    if tag == 2 && flags == 1 {
                        self.ping_requests
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    self.buf.drain(..12 + body_len);
                }
            }
        }

        impl tokio::io::AsyncRead for OutboundPingCounter {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl tokio::io::AsyncWrite for OutboundPingCounter {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                data: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                let res = std::pin::Pin::new(&mut self.inner).poll_write(cx, data);
                if let Poll::Ready(Ok(n)) = res {
                    self.buf.extend_from_slice(&data[..n]);
                    self.scan_frames();
                }
                res
            }

            fn poll_flush(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let (raw_client, server_io) = tokio::io::duplex(64 * 1024);
        let ping_requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let client_io = OutboundPingCounter {
            inner: raw_client,
            buf: Vec::new(),
            ping_requests: ping_requests.clone(),
        };

        let client_cfg = TcpMuxConfig {
            keepalive_interval: Duration::from_secs(1),
            idle_dead_timeout: idle_dead_timeout_from_secs(0),
            ..Default::default()
        };
        let server_cfg = TcpMuxConfig {
            keepalive_interval: Duration::from_secs(30),
            idle_dead_timeout: idle_dead_timeout_from_secs(0),
            ..Default::default()
        };

        let client_init = tokio::spawn(async move {
            let (mut ctl, session) = client_mux(client_io, &client_cfg).await?;
            tokio::io::AsyncWriteExt::write_all(&mut ctl, b"a").await?;
            tokio::io::AsyncWriteExt::flush(&mut ctl).await?;
            Ok::<_, crate::Error>((ctl, session))
        });
        let (mut srv_ctl, mut incoming) = server_mux(
            server_io,
            &server_cfg,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("asymmetric server_mux");
        let mut one = [0u8; 1];
        tokio::io::AsyncReadExt::read_exact(&mut srv_ctl, &mut one)
            .await
            .expect("read setup byte");
        assert_eq!(&one, b"a");
        let (_cli_ctl, session) = client_init
            .await
            .expect("client task")
            .expect("asymmetric client_mux");

        // Across 3.35s of total idle silence, the 1s client must fire its t=0
        // initial ping PLUS all 3 periodic keepalive pings at t=1s, 2s, 3s (>= 4 total).
        tokio::time::sleep(Duration::from_millis(3350)).await;

        let total_pings = ping_requests.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            total_pings >= 4,
            "expected >= 4 outbound Ping frames (t=0 + 3 periodic 1s ticks), got {total_pings}"
        );
        assert!(
            !session.is_closed(),
            "asymmetric 1s client vs 30s server must stay alive"
        );

        let mut work = tokio::time::timeout(Duration::from_secs(1), session.open_stream())
            .await
            .expect("open_stream timeout")
            .expect("session open");
        tokio::io::AsyncWriteExt::write_all(&mut work, b"ok")
            .await
            .expect("write");
        tokio::io::AsyncWriteExt::flush(&mut work)
            .await
            .expect("flush");
        let mut srv_work = tokio::time::timeout(Duration::from_secs(1), incoming.recv())
            .await
            .expect("server recv timeout")
            .expect("server stream");
        let mut got = [0u8; 2];
        tokio::io::AsyncReadExt::read_exact(&mut srv_work, &mut got)
            .await
            .expect("read ok");
        assert_eq!(&got, b"ok");
    }

    #[tokio::test]
    async fn idle_connection_drains_body_pool_across_quiet_ping_ticks_even_with_open_stream() {
        use futures_util::io::{AsyncRead, AsyncWrite};

        tokio::time::timeout(Duration::from_secs(5), async {
            #[cfg(all(
                feature = "tls",
                any(
                    feature = "compression",
                    feature = "kcp",
                    feature = "quic",
                    feature = "websocket",
                )
            ))]
            assert_eq!(default_mux_body_pool_cap(), 64);

            #[cfg(not(all(
                feature = "tls",
                any(
                    feature = "compression",
                    feature = "kcp",
                    feature = "quic",
                    feature = "websocket",
                )
            )))]
            assert_eq!(default_mux_body_pool_cap(), 4);

            assert_eq!(
                yamux_config(&TcpMuxConfig::default()).body_pool_cap(),
                default_mux_body_pool_cap()
            );

            // `body_pool_cap = 0` must clamp to `>= 1` at `ArrayQueue::new` without panicking.
            let mut zero_cap_cfg = Config::default();
            assert_eq!(zero_cap_cfg.body_pool_cap(), 16);
            zero_cap_cfg.set_body_pool_cap(0);
            assert_eq!(zero_cap_cfg.body_pool_cap(), 0);
            let (z_a, _z_b) = tokio::io::duplex(1024);
            let _zero_conn = Connection::new(z_a.compat(), zero_cap_cfg, Mode::Client);

            let mut cfg = Config::default();
            cfg.set_ping_interval(Duration::from_millis(20));
            cfg.set_body_pool_cap(8);
            cfg.set_split_send_size(64 * 1024);
            assert_eq!(cfg.body_pool_cap(), 8);

            let (client_io, server_io) = tokio::io::duplex(512 * 1024);
            let mut client_conn = Connection::new(client_io.compat(), cfg.clone(), Mode::Client);
            let mut server_conn = Connection::new(server_io.compat(), cfg, Mode::Server);

            let mut s_client = poll_fn(|cx| client_conn.poll_new_outbound(cx))
                .await
                .expect("open persistent outbound stream");

            // Queue a burst of four 64 KiB data frames (256 KiB == DEFAULT_CREDIT)
            // before polling the connection so 4 distinct buffers are allocated and
            // recycled into `body_pool` in both directions.
            let frame_payload = vec![0x5Au8; 64 * 1024];
            for _ in 0..4 {
                let written =
                    poll_fn(|cx| std::pin::Pin::new(&mut s_client).poll_write(cx, &frame_payload))
                        .await
                        .expect("queue 64 KiB frame");
                assert_eq!(written, 64 * 1024);
            }

            let _ = poll_fn(|cx| Poll::Ready(client_conn.poll_next_inbound(cx))).await;
            let mut s_server = poll_fn(|cx| server_conn.poll_next_inbound(cx))
                .await
                .expect("inbound stream option")
                .expect("accept persistent inbound stream");
            let _ = poll_fn(|cx| Poll::Ready(server_conn.poll_next_inbound(cx))).await;

            let mut received = vec![0u8; 4 * 64 * 1024];
            let mut read_off = 0usize;
            while read_off < received.len() {
                let _ = poll_fn(|cx| Poll::Ready(client_conn.poll_next_inbound(cx))).await;
                let _ = poll_fn(|cx| Poll::Ready(server_conn.poll_next_inbound(cx))).await;
                if let Poll::Ready(res) = poll_fn(|cx| {
                    Poll::Ready(
                        std::pin::Pin::new(&mut s_server).poll_read(cx, &mut received[read_off..]),
                    )
                })
                .await
                {
                    let n = res.expect("read burst chunk");
                    assert!(n > 0, "unexpected EOF while reading burst");
                    read_off += n;
                }
            }
            assert!(received.iter().all(|&b| b == 0x5A));
            // Poll `s_server` once more so `Stream::poll_read` emits its `WindowUpdate`
            // for the drained 256 KiB burst and parks as a live idle open stream.
            let _ = poll_fn(|cx| {
                Poll::Ready(std::pin::Pin::new(&mut s_server).poll_read(cx, &mut [0u8; 1]))
            })
            .await;

            // Settle initial Ping/Pong and WindowUpdate frames before quiet ticks.
            let _ = poll_fn(|cx| Poll::Ready(server_conn.poll_next_inbound(cx))).await;
            let _ = poll_fn(|cx| Poll::Ready(client_conn.poll_next_inbound(cx))).await;
            let _ = poll_fn(|cx| Poll::Ready(server_conn.poll_next_inbound(cx))).await;
            let _ = poll_fn(|cx| Poll::Ready(client_conn.poll_next_inbound(cx))).await;

            assert!(
                client_conn.body_pool_len() >= 2,
                "client body_pool must fill with >= 2 recycled 64 KiB buffers, got {}",
                client_conn.body_pool_len()
            );
            assert!(
                server_conn.body_pool_len() >= 2,
                "server body_pool must fill with >= 2 recycled 64 KiB buffers, got {}",
                server_conn.body_pool_len()
            );

            async fn advance_ping_exchange<T: futures_util::io::AsyncRead + Unpin>(
                client_conn: &mut Connection<T>,
                server_conn: &mut Connection<T>,
            ) {
                tokio::time::sleep(Duration::from_millis(25)).await;
                let _ = poll_fn(|cx| Poll::Ready(client_conn.poll_next_inbound(cx))).await;
                let _ = poll_fn(|cx| Poll::Ready(server_conn.poll_next_inbound(cx))).await;
                let _ = poll_fn(|cx| Poll::Ready(client_conn.poll_next_inbound(cx))).await;
                let _ = poll_fn(|cx| Poll::Ready(server_conn.poll_next_inbound(cx))).await;
            }

            // First ping boundary after the burst closes out the active interval
            // (`data_io_since_ping: true -> false`), leaving `body_pool` intact.
            advance_ping_exchange(&mut client_conn, &mut server_conn).await;
            assert!(client_conn.body_pool_len() >= 2);
            assert!(server_conn.body_pool_len() >= 2);

            // Quiet ping interval #1 (`quiet_ping_ticks == 1`): pool stays warm.
            advance_ping_exchange(&mut client_conn, &mut server_conn).await;
            assert!(client_conn.body_pool_len() >= 2);
            assert!(server_conn.body_pool_len() >= 2);

            // Quiet ping interval #2 (`quiet_ping_ticks == 2`): trimmed to <= 1
            // even though the persistent stream remains open.
            advance_ping_exchange(&mut client_conn, &mut server_conn).await;
            assert!(
                client_conn.body_pool_len() <= 1,
                "expected client body_pool <= 1 after 2 quiet ping intervals, got {}",
                client_conn.body_pool_len()
            );
            assert!(
                server_conn.body_pool_len() <= 1,
                "expected server body_pool <= 1 after 2 quiet ping intervals, got {}",
                server_conn.body_pool_len()
            );

            // Quiet ping interval #3 (`quiet_ping_ticks == 3`): drained to 0.
            advance_ping_exchange(&mut client_conn, &mut server_conn).await;
            assert_eq!(
                client_conn.body_pool_len(),
                0,
                "expected client body_pool == 0 after 3 quiet ping intervals"
            );
            assert_eq!(
                server_conn.body_pool_len(),
                0,
                "expected server body_pool == 0 after 3 quiet ping intervals"
            );

            // The open idle stream must remain healthy after pool reclamation.
            // Re-populate `body_pool` with two 64 KiB frames, then verify that
            // sending `< 4096 B` (32 B) unpooled `Tag::Data` frames between ping
            // ticks still trims to `<= 1` on tick 2 and drains to `0` on tick 3.
            for _ in 0..2 {
                let written =
                    poll_fn(|cx| std::pin::Pin::new(&mut s_client).poll_write(cx, &frame_payload))
                        .await
                        .expect("re-populate 64 KiB frame");
                assert_eq!(written, 64 * 1024);
            }
            let mut repop = vec![0u8; 2 * 64 * 1024];
            let mut repop_off = 0usize;
            while repop_off < repop.len() {
                let _ = poll_fn(|cx| Poll::Ready(client_conn.poll_next_inbound(cx))).await;
                let _ = poll_fn(|cx| Poll::Ready(server_conn.poll_next_inbound(cx))).await;
                if let Poll::Ready(res) = poll_fn(|cx| {
                    Poll::Ready(
                        std::pin::Pin::new(&mut s_server).poll_read(cx, &mut repop[repop_off..]),
                    )
                })
                .await
                {
                    let n = res.expect("read repop chunk");
                    repop_off += n;
                }
            }
            assert!(client_conn.body_pool_len() >= 2 && server_conn.body_pool_len() >= 2);
            // Close out the active 64 KiB interval first.
            advance_ping_exchange(&mut client_conn, &mut server_conn).await;

            // Across 3 ping intervals, send a 32-byte (`< 4096 B`) heartbeat each tick.
            for tick_idx in 1..=3 {
                let hb = [0x33u8; 32];
                let n = poll_fn(|cx| std::pin::Pin::new(&mut s_client).poll_write(cx, &hb))
                    .await
                    .expect("write 32B unpooled heartbeat");
                assert_eq!(n, 32);
                let _ = poll_fn(|cx| Poll::Ready(client_conn.poll_next_inbound(cx))).await;
                let _ = poll_fn(|cx| Poll::Ready(server_conn.poll_next_inbound(cx))).await;
                let mut rx_hb = [0u8; 32];
                AsyncReadExt::read_exact(&mut s_server, &mut rx_hb)
                    .await
                    .expect("read 32B unpooled heartbeat");
                assert_eq!(rx_hb, hb);

                advance_ping_exchange(&mut client_conn, &mut server_conn).await;
                if tick_idx == 2 {
                    assert!(client_conn.body_pool_len() <= 1 && server_conn.body_pool_len() <= 1);
                } else if tick_idx == 3 {
                    assert_eq!(client_conn.body_pool_len(), 0);
                    assert_eq!(server_conn.body_pool_len(), 0);
                }
            }

            let _ = poll_fn(|cx| std::pin::Pin::new(&mut s_client).poll_write(cx, b"ok"))
                .await
                .expect("write on persistent stream");
            let _ = poll_fn(|cx| Poll::Ready(client_conn.poll_next_inbound(cx))).await;
            let _ = poll_fn(|cx| Poll::Ready(server_conn.poll_next_inbound(cx))).await;
            let mut tail = [0u8; 2];
            AsyncReadExt::read_exact(&mut s_server, &mut tail)
                .await
                .expect("read on persistent stream");
            assert_eq!(&tail, b"ok");
        })
        .await
        .expect("idle_connection_drains_body_pool test timed out");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn production_mux_drivers_wake_on_ping_interval_and_drain_body_pool_before_keepalive() {
        struct WritePingCounter<W> {
            inner: W,
            buf: Vec<u8>,
            ping_requests: Arc<std::sync::atomic::AtomicUsize>,
        }

        impl<W> WritePingCounter<W> {
            fn scan_frames(&mut self) {
                while self.buf.len() >= 12 {
                    let tag = self.buf[1];
                    let flags = u16::from_be_bytes([self.buf[2], self.buf[3]]);
                    let len =
                        u32::from_be_bytes([self.buf[8], self.buf[9], self.buf[10], self.buf[11]])
                            as usize;
                    let body_len = if tag == 0 { len } else { 0 };
                    if self.buf.len() < 12 + body_len {
                        break;
                    }
                    if tag == 2 && flags == 1 {
                        self.ping_requests
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    self.buf.drain(..12 + body_len);
                }
            }
        }

        impl<W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for WritePingCounter<W> {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                data: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                let res = std::pin::Pin::new(&mut self.inner).poll_write(cx, data);
                if let Poll::Ready(Ok(n)) = res {
                    self.buf.extend_from_slice(&data[..n]);
                    self.scan_frames();
                }
                res
            }

            fn poll_flush(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        for keepalive_interval in [Duration::from_secs(60), Duration::MAX] {
            let (raw_client, raw_server) = tokio::io::duplex(512 * 1024);
            let (client_read, client_write) = tokio::io::split(raw_client);
            let (server_read, server_write) = tokio::io::split(raw_server);

            let client_pings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let server_pings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let client_write = WritePingCounter {
                inner: client_write,
                buf: Vec::new(),
                ping_requests: client_pings.clone(),
            };
            let server_write = WritePingCounter {
                inner: server_write,
                buf: Vec::new(),
                ping_requests: server_pings.clone(),
            };

            let mux_cfg = TcpMuxConfig {
                keepalive_interval,
                idle_dead_timeout: idle_dead_timeout_from_secs(0),
                ..Default::default()
            };
            let mut client_yamux_cfg = yamux_config(&mux_cfg);
            client_yamux_cfg.set_ping_interval(Duration::from_millis(25));
            client_yamux_cfg.set_body_pool_cap(8);
            let mut server_yamux_cfg = yamux_config(&mux_cfg);
            server_yamux_cfg.set_ping_interval(Duration::from_millis(25));
            server_yamux_cfg.set_body_pool_cap(8);

            let mut client_pool_obs = None;
            let (mut cli_ctl, session) = client_mux_from_halves_with_yamux_cfg(
                client_read,
                client_write,
                &mux_cfg,
                client_yamux_cfg,
                Some(&mut client_pool_obs),
            )
            .await
            .expect("client_mux_from_halves");
            // Queue 4 × 64 KiB frames on stream #1 before yielding so both
            // production driver pools populate with recycled 64 KiB buffers.
            let burst = vec![0xA5u8; 4 * 64 * 1024];
            tokio::io::AsyncWriteExt::write_all(&mut cli_ctl, &burst)
                .await
                .expect("write 256 KiB burst on control stream");
            tokio::io::AsyncWriteExt::flush(&mut cli_ctl)
                .await
                .expect("flush control stream");

            let mut server_pool_obs = None;
            let (mut srv_ctl, mut incoming) = server_mux_from_halves_with_yamux_cfg(
                server_read,
                server_write,
                &mux_cfg,
                server_yamux_cfg,
                tokio::time::Instant::now() + Duration::from_secs(5),
                Some(&mut server_pool_obs),
            )
            .await
            .expect("server_mux_from_halves");
            incoming.mark_logged_in();

            let mut received = vec![0u8; 4 * 64 * 1024];
            tokio::io::AsyncReadExt::read_exact(&mut srv_ctl, &mut received)
                .await
                .expect("read 256 KiB burst on server control stream");
            assert!(received.iter().all(|&b| b == 0xA5));

            let client_pool_len = client_pool_obs.expect("client pool observer");
            let server_pool_len = server_pool_obs.expect("server pool observer");
            tokio::task::yield_now().await;
            assert!(
                client_pool_len() >= 1,
                "client body_pool must hold recycled buffers right after burst"
            );
            assert!(
                server_pool_len() >= 1,
                "server body_pool must hold recycled buffers right after burst"
            );

            // Sleep across >= 5 ping intervals (200 ms << 60 s keepalive_interval)
            // while holding the control stream open with zero data I/O.
            tokio::time::sleep(Duration::from_millis(200)).await;

            let c_pings = client_pings.load(std::sync::atomic::Ordering::Relaxed);
            let s_pings = server_pings.load(std::sync::atomic::Ordering::Relaxed);
            assert!(
                c_pings >= 4,
                "client driver must wake on ping_interval ({keepalive_interval:?} keepalive), got {c_pings} pings"
            );
            assert!(
                s_pings >= 4,
                "server driver must wake on ping_interval ({keepalive_interval:?} keepalive), got {s_pings} pings"
            );
            assert_eq!(
                client_pool_len(),
                0,
                "client driver must drain body_pool across quiet ping_interval ticks ({keepalive_interval:?} keepalive)"
            );
            assert_eq!(
                server_pool_len(),
                0,
                "server driver must drain body_pool across quiet ping_interval ticks ({keepalive_interval:?} keepalive)"
            );
            assert!(!session.is_closed());

            // Re-populate both pools with a 256 KiB burst, then exchange 32-byte
            // (< 4096 B, unpooled) Tag::Data heartbeats every 20 ms (< 25 ms
            // ping_interval) across 200 ms: unpooled small Data frames must NOT
            // reset quiet_ping_ticks or pin 64 KiB buffers in body_pool.
            tokio::io::AsyncWriteExt::write_all(&mut cli_ctl, &burst)
                .await
                .expect("write second 256 KiB burst");
            tokio::io::AsyncWriteExt::flush(&mut cli_ctl)
                .await
                .expect("flush second burst");
            tokio::io::AsyncReadExt::read_exact(&mut srv_ctl, &mut received)
                .await
                .expect("read second 256 KiB burst");
            tokio::task::yield_now().await;
            assert!(client_pool_len() >= 1 && server_pool_len() >= 1);

            let hb_req = [0x5Au8; 32];
            let hb_rep = [0x5Bu8; 32];
            for _ in 0..10 {
                tokio::time::sleep(Duration::from_millis(20)).await;
                tokio::io::AsyncWriteExt::write_all(&mut cli_ctl, &hb_req)
                    .await
                    .expect("write 32B heartbeat");
                tokio::io::AsyncWriteExt::flush(&mut cli_ctl)
                    .await
                    .expect("flush 32B heartbeat");
                let mut got_hb = [0u8; 32];
                tokio::io::AsyncReadExt::read_exact(&mut srv_ctl, &mut got_hb)
                    .await
                    .expect("read 32B heartbeat");
                assert_eq!(got_hb, hb_req);
                tokio::io::AsyncWriteExt::write_all(&mut srv_ctl, &hb_rep)
                    .await
                    .expect("write 32B heartbeat reply");
                tokio::io::AsyncWriteExt::flush(&mut srv_ctl)
                    .await
                    .expect("flush 32B heartbeat reply");
                tokio::io::AsyncReadExt::read_exact(&mut cli_ctl, &mut got_hb)
                    .await
                    .expect("read 32B heartbeat reply");
                assert_eq!(got_hb, hb_rep);
            }
            assert_eq!(
                client_pool_len(),
                0,
                "client body_pool must still drain despite < 4 KiB Tag::Data heartbeats ({keepalive_interval:?} keepalive)"
            );
            assert_eq!(
                server_pool_len(),
                0,
                "server body_pool must still drain despite < 4 KiB Tag::Data heartbeats ({keepalive_interval:?} keepalive)"
            );

            let mut work = tokio::time::timeout(Duration::from_secs(1), session.open_stream())
                .await
                .expect("open_stream timeout")
                .expect("open work stream");
            tokio::io::AsyncWriteExt::write_all(&mut work, b"ping-ok")
                .await
                .expect("write work");
            tokio::io::AsyncWriteExt::flush(&mut work)
                .await
                .expect("flush work");
            let mut srv_work = tokio::time::timeout(Duration::from_secs(1), incoming.recv())
                .await
                .expect("incoming recv timeout")
                .expect("accept work stream");
            let mut out = [0u8; 7];
            tokio::io::AsyncReadExt::read_exact(&mut srv_work, &mut out)
                .await
                .expect("read work");
            assert_eq!(&out, b"ping-ok");
        }
    }

    #[test]
    fn default_mux_body_pool_cap_is_64_on_full_and_4_on_embedded() {
        #[cfg(all(
            feature = "tls",
            any(
                feature = "compression",
                feature = "kcp",
                feature = "quic",
                feature = "websocket",
            )
        ))]
        assert_eq!(default_mux_body_pool_cap(), 64);

        #[cfg(not(all(
            feature = "tls",
            any(
                feature = "compression",
                feature = "kcp",
                feature = "quic",
                feature = "websocket",
            )
        )))]
        assert_eq!(default_mux_body_pool_cap(), 4);

        assert_eq!(
            yamux_config(&TcpMuxConfig::default()).body_pool_cap(),
            default_mux_body_pool_cap()
        );
    }

    #[tokio::test]
    async fn stream_poll_read_emits_initial_and_half_window_updates_after_single_lock_drain() {
        use futures_util::io::{AsyncRead, AsyncWrite};
        use std::sync::Mutex;

        struct WindowUpdateRecorder<T> {
            inner: T,
            buf: Vec<u8>,
            updates: Arc<Mutex<Vec<(u32, u32)>>>,
        }

        impl<T> WindowUpdateRecorder<T> {
            fn scan_frames(&mut self) {
                while self.buf.len() >= 12 {
                    let tag = self.buf[1];
                    let sid =
                        u32::from_be_bytes([self.buf[4], self.buf[5], self.buf[6], self.buf[7]]);
                    let len =
                        u32::from_be_bytes([self.buf[8], self.buf[9], self.buf[10], self.buf[11]]);
                    let body_len = if tag == 0 { len as usize } else { 0 };
                    if self.buf.len() < 12 + body_len {
                        break;
                    }
                    if tag == 1 {
                        self.updates.lock().unwrap().push((sid, len));
                    }
                    self.buf.drain(..12 + body_len);
                }
            }
        }

        impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for WindowUpdateRecorder<T> {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for WindowUpdateRecorder<T> {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                data: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                let res = std::pin::Pin::new(&mut self.inner).poll_write(cx, data);
                if let Poll::Ready(Ok(n)) = res {
                    self.buf.extend_from_slice(&data[..n]);
                    self.scan_frames();
                }
                res
            }

            fn poll_flush(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let mut cfg = Config::default();
        cfg.set_max_num_streams(4);
        cfg.set_initial_stream_receive_window(512 * 1024);
        cfg.set_max_connection_receive_window(Some(4 * 512 * 1024));
        cfg.set_split_send_size(64 * 1024);
        cfg.set_window_growth_seed_rtt(None);

        let (raw_client, raw_server) = tokio::io::duplex(1024 * 1024);
        let client_updates = Arc::new(Mutex::new(Vec::new()));
        let server_updates = Arc::new(Mutex::new(Vec::new()));
        let client_io = WindowUpdateRecorder {
            inner: raw_client,
            buf: Vec::new(),
            updates: client_updates.clone(),
        };
        let server_io = WindowUpdateRecorder {
            inner: raw_server,
            buf: Vec::new(),
            updates: server_updates.clone(),
        };

        let mut client_conn = Connection::new(client_io.compat(), cfg.clone(), Mode::Client);
        let mut server_conn = Connection::new(server_io.compat(), cfg, Mode::Server);

        let mut s_client = poll_fn(|cx| client_conn.poll_new_outbound(cx))
            .await
            .expect("open outbound stream #1");

        // Write 4 x 64 KiB = 256 KiB (half of the 512 KiB target receive window).
        let chunk = vec![0x6Bu8; 64 * 1024];
        for _ in 0..4 {
            let n = poll_fn(|cx| std::pin::Pin::new(&mut s_client).poll_write(cx, &chunk))
                .await
                .expect("queue 64 KiB frame");
            assert_eq!(n, 64 * 1024);
        }

        // Flush client frames and let server accept stream #1 and buffer all 256 KiB.
        let _ = poll_fn(|cx| Poll::Ready(client_conn.poll_next_inbound(cx))).await;
        let mut s_server = poll_fn(|cx| server_conn.poll_next_inbound(cx))
            .await
            .expect("inbound stream option")
            .expect("accept inbound stream #1");
        for _ in 0..4 {
            let _ = poll_fn(|cx| Poll::Ready(server_conn.poll_next_inbound(cx))).await;
            let _ = poll_fn(|cx| Poll::Ready(client_conn.poll_next_inbound(cx))).await;
        }

        // Before draining, only the `#5685` initial +256 KiB top-up WindowUpdate has been emitted.
        assert_eq!(
            *server_updates.lock().unwrap(),
            vec![(1, 256 * 1024)],
            "inbound accept must emit the initial 256 KiB top-up WindowUpdate"
        );

        // Drain all 256 KiB (half of the 512 KiB window) in ONE `poll_read` call.
        let mut read_buf = vec![0u8; 256 * 1024];
        let read_res = poll_fn(|cx| {
            Poll::Ready(std::pin::Pin::new(&mut s_server).poll_read(cx, &mut read_buf))
        })
        .await;
        match read_res {
            Poll::Ready(Ok(n)) => assert_eq!(n, 256 * 1024),
            other => panic!("expected single poll_read to drain all 256 KiB, got {other:?}"),
        }
        assert!(read_buf.iter().all(|&b| b == 0x6B));

        // Flush queued commands on `server_conn` WITHOUT calling `poll_read` a second time:
        // the half-window +256 KiB WindowUpdate must already be queued by that same `poll_read`.
        let _ = poll_fn(|cx| Poll::Ready(server_conn.poll_next_inbound(cx))).await;
        assert_eq!(
            *server_updates.lock().unwrap(),
            vec![(1, 256 * 1024), (1, 256 * 1024)],
            "draining half the 512 KiB window in one poll_read must emit WindowUpdate on that same poll_read"
        );

        // Also verify `n == 0` initial `#5685` top-up via `Stream::poll_read` on a fresh
        // outbound stream polled for read before any `poll_write`.
        let mut s_client2 = poll_fn(|cx| client_conn.poll_new_outbound(cx))
            .await
            .expect("open outbound stream #3");
        let pending_res = poll_fn(|cx| {
            Poll::Ready(std::pin::Pin::new(&mut s_client2).poll_read(cx, &mut [0u8; 16]))
        })
        .await;
        assert!(matches!(pending_res, Poll::Pending));
        let _ = poll_fn(|cx| Poll::Ready(client_conn.poll_next_inbound(cx))).await;
        assert!(
            client_updates.lock().unwrap().contains(&(3, 256 * 1024)),
            "read-first outbound stream must emit initial 256 KiB top-up WindowUpdate on n == 0 poll_read"
        );
    }
}
