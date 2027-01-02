//! KCP socket driver — UDP event loop shared across all sessions.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use crossbeam_queue::ArrayQueue;
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Notify};
use tokio::time::{interval, Duration};

use super::config::{KcpConfig, KCP_WIRE_OVERHEAD, MAX_KCP_MTU};
use super::send_thread::{Dispatch, SendJob, SenderPool, Worker};
use super::session::KcpSession;
use super::stream::KcpStream;

/// Max unprocessed write requests before KcpStream::poll_write applies
/// backpressure (returns Poll::Pending). Prevents unbounded memory growth
/// in the write_rx mpsc channel under high packet loss.
/// Threshold must be strictly less than the write channel capacity (256)
/// so the backlog gate triggers BEFORE the channel is full. This prevents
/// the try_send-Full lost-wake race in poll_write and poll_flush.
pub(crate) const KCP_WRITE_BACKLOG_THRESHOLD: usize = 200;

/// Max KCP segments pending send (`snd_buf + snd_queue`, via `wait_snd()`) before
/// KcpStream::poll_write applies backpressure (returns Poll::Pending). Bounds
/// memory when a stalled peer (remote window 0, never ACKing) would otherwise
/// let the KCP send queue grow without limit.
/// 2x the widest window the autotune can pick ([`AUTO_WINDOW_BUDGET`]): with a
/// ~1376-byte MSS this caps un-acked + queued data at ~5.6 MiB per session, so
/// a session running its full window still has a window's worth of write-ahead
/// queue (snd_buf drains to the window, snd_queue drains every flush). At 1x it
/// would gate as soon as the window filled, which removes that headroom.
/// Keep it below a single `Kcp`'s practical ceiling; it is a memory bound, not
/// a flow-control signal (KCP's own window remains the flow-control authority).
pub(crate) const KCP_SND_BACKLOG_THRESHOLD: usize = 4096;

/// Max recycled stream write chunks kept in the per-socket chunk pool. Each
/// chunk is a reused bridge-write buffer (64 KiB by default), isolated from
/// 1.5 KiB UDP datagrams so stream chunks and datagrams never thrash capacities.
pub(crate) const CHUNK_POOL_CAP: usize = 16;

/// Max recycled datagram/segment buffers (~1.5 KiB each) kept per socket for
/// KCP output packets, FEC parity shards, and delivered read segments.
/// 256 × 1.5 KiB ≈ 384 KiB ceiling per socket — large enough to absorb multi-flush
/// bursts queued on `frp-kcp-send` without falling through to cross-thread malloc/free.
pub(crate) const DATAGRAM_POOL_CAP: usize = 256;

/// Socket-wide inactivity window (ms) after which an idle KCP driver drains
/// `chunk_pool` and `datagram_pool`.
const IDLE_POOL_RECLAIM_MS: u32 = 30_000;

/// Capacity ceiling above which empty session/index maps are shrunk back via
/// `shrink_to_fit()`.
const EMPTY_MAP_SHRINK_THRESHOLD: usize = 64;

/// Pop a reusable write chunk from the pool, or allocate one with
/// `min_capacity` when the pool is empty (first write, or the pool drained
/// by a burst of in-flight writes). The pool is bounded by CHUNK_POOL_CAP.
/// Lock-free (`crossbeam` `ArrayQueue` — the same queue type the bridge
/// buffer pool uses), so the pop/push on the driver hot path never
/// contends on a mutex.
pub(crate) fn chunk_pool_pop(pool: &ArrayQueue<Vec<u8>>, min_capacity: usize) -> Vec<u8> {
    pool.pop()
        .unwrap_or_else(|| Vec::with_capacity(min_capacity))
}

/// Max buffer capacity retained in `chunk_pool` (128 KiB). Oversized buffers
/// are dropped instead of pinned in the pool.
const CHUNK_POOL_MAX_BUF_CAP: usize = 128 * 1024;

/// Minimum stream write-chunk capacity eligible for `chunk_pool` reuse (4 KiB,
/// matching `yamux`'s pooled body threshold). Smaller writes (12 B Yamux
/// `Ping`/`Pong` keepalives, heartbeats) allocate an exact-sized `Vec` directly
/// and drop on completion so they neither pull a 64 KiB buffer out of
/// `chunk_pool` nor pollute `chunk_pool` with tiny allocations.
pub(crate) const MIN_POOLED_CHUNK_CAP: usize = 4096;

/// Return a consumed write chunk to the pool. Clears the payload (keeping
/// the allocation so the next writer reuses it) and drops the chunk when
/// oversized or when the pool is at its cap (`push` returns it as `Err`).
pub(crate) fn chunk_pool_push(pool: &ArrayQueue<Vec<u8>>, mut chunk: Vec<u8>) {
    if chunk.capacity() > CHUNK_POOL_MAX_BUF_CAP {
        return;
    }
    chunk.clear();
    let _ = pool.push(chunk);
}

/// Return a consumed stream write chunk (`>= MIN_POOLED_CHUNK_CAP`) to
/// `chunk_pool`. Tiny control/keepalive writes are dropped instead of pooled.
pub(crate) fn write_chunk_pool_push(pool: &ArrayQueue<Vec<u8>>, chunk: Vec<u8>) {
    if chunk.capacity() < MIN_POOLED_CHUNK_CAP {
        return;
    }
    chunk_pool_push(pool, chunk);
}

/// Hard limit on total KCP sessions. Prevents an attacker from exhausting
/// server memory by sending UDP packets with random conv values.
const MAX_SESSIONS: usize = 1024;

// NOTE: a per-IP steady-state session cap was deliberately NOT kept
// (formerly MAX_SESSIONS_PER_IP = 64). Two reasons:
//   1. Same-NAT collateral DoS: UDP source IPs are shared by NAT, and one
//      frpc legitimately holds multiple sessions (a control conn plus one
//      KCP session per work conn). 64 sessions — a few loaded frpc behind
//      one NAT — blocked ALL new sessions from that NAT, including control
//      reconnects: a real availability regression vs Go (kcp-go has no
//      per-IP limit).
//   2. The cap defended nothing: UDP source IPs are spoofable, so per-IP
//      accounting is trivially bypassed by attackers. The actual flood
//      defenses are the global MAX_SESSIONS cap, the global + per-IP
//      session-creation RATE limits (32/IP/10 s), the 24-byte minimum
//      packet check, first-packet input() validation, and the 30 s
//      unaccepted-session reaper — all retained.

/// Maximum time a KCP session can exist without being accepted by the
/// listener. Sessions that haven't been picked up within this window
/// are cleaned up by the tick loop.
const UNACCEPTED_SESSION_TIMEOUT_MS: u32 = 30_000; // 30 seconds

/// Idle grace for the accepted-session reaper (M11): a session whose read
/// channel has closed (its KcpStream was dropped — the frp conn it served
/// ended or its handler's bounded read deadline fired) AND which has seen no
/// inbound packet for this window AND has nothing left to send is removed by
/// the tick arm. Live sessions are untouched — a KcpStream holds the read
/// channel open for the connection's whole lifetime, so the frp layer's own
/// liveness machinery (heartbeats, yamux keepalive) decides when a conn is
/// dead, not this transport timer (a client with a long heartbeat interval
/// keeps its stream open indefinitely — never reaped). The grace exceeds the
/// KCP retransmission ceiling (RTO max 2s), so a peer that is still alive and
/// merely retransmitting re-stamps the session and survives. Together with
/// the ~30s bounded reads of the accept-side handlers this keeps a crafted-
/// session flood's steady-state footprint well under MAX_SESSIONS, so the
/// KCP listener recovers after the flood ends instead of wedging forever.
const ACCEPTED_SESSION_REAP_GRACE_MS: u32 = 5_000; // 5 seconds

/// Session-creation rate window (ms). Bursts of brand-new sessions are
/// limited per window so a UDP packet flood cannot fill the 256-entry
/// accept queue (or the session table) faster than legitimate handshakes.
/// Timestamps are `elapsed().as_millis() as u32`; age checks use
/// `wrapping_sub` so the counter's 2^32-ms (~49.7-day) wrap is handled
/// the same way as the `session_created_at` cleanup (window << wrap
/// period, so wrapping subtraction yields the correct elapsed time).
const SESSION_CREATE_WINDOW_MS: u32 = 10_000;

/// Max new sessions the driver accepts per window across all peers.
/// 256 (== accept queue depth) over 10 s — filling the queue now takes a
/// sustained 10 s flood instead of one 256-packet burst.
const MAX_SESSION_CREATES_PER_WINDOW: usize = 256;

/// Max new sessions per IP per window. A single host cannot churn the
/// session table / accept queue with new convs faster than this.
const MAX_SESSION_CREATES_PER_IP_PER_WINDOW: usize = 32;

/// Driver receive buffer size. The recv buffer must absorb ANY wire packet
/// from a peer whose mtu is at most `MAX_KCP_MTU` (1492 + 8 FEC overhead =
/// 1500 wire bytes); the local session's mtu only bounds what we send.
/// Peers are clamped to `MAX_KCP_MTU` (see `KcpSocket::new` and
/// `KcpConfig::clamped`), so 1500 bytes covers every legitimately-sized packet.
pub(crate) const DRIVER_RECV_BUF_SIZE: usize = 1500;

/// UDP socket receive buffer size (4 MiB), matching Go frp's KCP listener
/// (`SetReadBuffer(4194304)`). Linux allocates skb memory dynamically on demand,
/// so raising the cap eliminates loopback/WAN `RcvbufErrors` without inflating
/// idle RSS.
const KCP_UDP_RCVBUF: usize = 4 * 1024 * 1024;

/// UDP socket send buffer size (4 MiB), matching [`KCP_UDP_RCVBUF`].
const KCP_UDP_SNDBUF: usize = 4 * 1024 * 1024;

/// Window (segments) a lone busy session is given.
///
/// The driver advertises this when exactly one session on it is moving data and
/// falls back to [`AUTO_WINDOW_FLOOR`] as soon as a second one is. See
/// [`desired_window`] for why the window is not simply a fixed value.
const AUTO_WINDOW_BUDGET: u16 = 2048;

/// Window (segments) advertised whenever more than one session is busy — the
/// value every session ran before the window became load-aware.
const AUTO_WINDOW_FLOOR: u16 = 1024;

/// A session counts as busy if it moved payload within this many milliseconds.
pub(crate) const ACTIVE_WINDOW_MS: u32 = 250;

/// How long a session with nothing in flight stays quiet before the driver
/// asks the peer for its window. That request is the session's liveness
/// probe: KCP answers `IKCP_CMD_WASK` with `IKCP_CMD_WINS`, so silence
/// becomes observable instead of waiting for the application's next write
/// (which is how a frozen peer used to survive for the 20-30 s heartbeat
/// period regardless of `[transport.kcp] deadLink`).
pub(crate) const PROBE_IDLE_MS: u32 = 500;

/// Consecutive unanswered probes before the session is declared dead.
///
/// Three probes leave at the first three 500 ms intervals (t = 0.5 s,
/// 1.0 s, 1.5 s after the session goes quiet) and the tear-down waits one
/// more interval so the third `IKCP_CMD_WINS` still has time to arrive:
/// a frozen peer is removed ~2.0 s after its last datagram, while a single
/// dropped probe or a slow answer costs nothing. Two consecutive losses do
/// not kill a live session either — the peer must miss all three.
///
/// Set `[transport.kcp] probe = false` on the side whose probes cannot reach
/// the peer (normally the public side, when the peer's NAT mapping expired):
/// those probes are dropped for reasons that say nothing about the peer.
pub(crate) const PROBE_MAX_UNANSWERED: u32 = 3;

/// Window (segments) to advertise when `active` sessions are moving data.
///
/// KCP paces one connection at roughly `window × segment / interval`, so a
/// lone session needs a *wide* window to fill the link: at a 20 ms tick with
/// ~1376-byte segments, 1024 segments cap a single flow near 70 MiB/s while
/// 2048 measured 95 (the sweep ran 79.6-101.5, because the driver's per-tick
/// flush scan — not the window — becomes the limit). Several concurrent
/// sessions are not paced that way: the scan is the limit and it grows with the
/// window (four flows lose ~25% of their throughput at 2048 and burn ~40% more
/// CPU), so they keep the 1024 floor and behave exactly as before.
///
/// The policy is therefore binary: one busy session gets
/// [`AUTO_WINDOW_BUDGET`], anything more gets [`AUTO_WINDOW_FLOOR`]. It is not
/// a shared budget — 200 busy sessions still get 1024 each, which is what they
/// had before.
///
/// `cap` is the configured `KcpConfig::wnd_size` element, an upper bound *above*
/// the floor: a configuration narrower than [`AUTO_WINDOW_FLOOR`] is raised to
/// it, because a narrower window cannot carry a saturating flow at all.
fn desired_window(active: usize, cap: u16) -> u16 {
    let cap = cap.max(AUTO_WINDOW_FLOOR);
    if active <= 1 {
        AUTO_WINDOW_BUDGET.min(cap)
    } else {
        AUTO_WINDOW_FLOOR
    }
}

/// Raise a KCP socket's kernel buffers to [`KCP_UDP_RCVBUF`]/[`KCP_UDP_SNDBUF`].
///
/// Failure is not fatal — the OS default still works, just with less burst
/// tolerance — so this logs at debug and continues. Every socket this crate
/// hands to a driver goes through here, whether the driver runs on the caller's
/// runtime or on its own thread (see [`super::driver_thread`]).
pub(crate) fn tune_udp_buffers(socket: &UdpSocket) {
    if let Err(e) = socket2::SockRef::from(socket).set_recv_buffer_size(KCP_UDP_RCVBUF) {
        tracing::debug!(error = %e, "KCP: failed to set SO_RCVBUF to {} (continuing with OS default)", KCP_UDP_RCVBUF);
    }
    if let Err(e) = socket2::SockRef::from(socket).set_send_buffer_size(KCP_UDP_SNDBUF) {
        tracing::debug!(error = %e, "KCP: failed to set SO_SNDBUF to {} (continuing with OS default)", KCP_UDP_SNDBUF);
    }
}

pub(crate) enum WriteRequest {
    Data(Vec<u8>),
    Flush(tokio::sync::oneshot::Sender<()>),
}

pub(crate) struct KcpSocketHandle {
    pub write_tx: mpsc::Sender<(u32, WriteRequest)>,
    pub register_tx: mpsc::Sender<(u32, SocketAddr, KcpSession)>,
    /// Channel to send newly accepted streams back to KcpListener::accept().
    /// Held here to keep the sender alive; streams are sent internally by KcpSocket.
    #[allow(dead_code)]
    pub accept_tx: mpsc::Sender<KcpStream>,
    /// Notify the socket driver that a session has been accepted by the
    /// listener, so it should no longer be subject to the unaccepted-
    /// session timeout. Carries (conv, peer_addr) to identify the session.
    pub accept_notify_tx: mpsc::Sender<(u32, SocketAddr)>,
    /// Shared write backlog counter: incremented by KcpSocket on recv from
    /// write_rx, decremented after processing. KcpStream reads this to gate
    /// poll_write before sending.
    pub write_backlog: Arc<AtomicUsize>,
    /// Wakes KcpStream poll_write tasks blocked on write backpressure.
    pub write_notify: Arc<Notify>,
    /// Count of live KcpStreams bound to this socket — incremented on
    /// stream creation, decremented on stream drop. The dial driver
    /// self-exits when this reaches zero AND the register channel is
    /// closed (no listener to keep it alive); the listen path keeps
    /// register_tx open, so the driver never exits there.
    pub alive_streams: Arc<AtomicUsize>,
    /// Recycled write-chunk pool shared with the streams of this socket.
    /// poll_write pops a chunk (avoiding a fresh 32 KiB Vec + memcpy per
    /// bridge write); the driver returns chunks after the session's
    /// Recycled stream write-chunk pool (64 KiB bridge writes).
    pub chunk_pool: Arc<ArrayQueue<Vec<u8>>>,
    /// Recycled ~1.5 KiB datagram & read-segment pool shared by KcpSession,
    /// `frp-kcp-send`, and KcpStream::poll_read.
    pub datagram_pool: Arc<ArrayQueue<Vec<u8>>>,
}

pub(crate) struct KcpSocket {
    socket: Arc<UdpSocket>,
    config: KcpConfig,
    sessions: HashMap<(u32, SocketAddr), KcpSession>,
    /// conv → peer addr index for O(1) write-path lookups.
    /// Avoids O(n) `iter().find()` on `sessions` in Data/Flush handlers.
    conv_index: HashMap<u32, SocketAddr>,
    /// Session creation timestamps for sessions not yet accepted by the
    /// listener. Removed on accept (via accept_notify_rx) or on session
    /// removal (dead/error).
    session_created_at: HashMap<(u32, SocketAddr), u32>,
    /// Rolling log of session-creation timestamps (ms) for global rate
    /// limiting. Trimmed on every admission check; bounded by
    /// MAX_SESSION_CREATES_PER_WINDOW.
    session_create_log: VecDeque<u32>,
    /// Per-IP rolling creation logs (ms) for per-source rate limiting.
    /// Entries whose window expires are trimmed; empty logs remove the key
    /// so a flood from many IPs does not accumulate map entries.
    ip_session_create_log: HashMap<IpAddr, VecDeque<u32>>,
    write_tx: mpsc::Sender<(u32, WriteRequest)>,
    write_rx: mpsc::Receiver<(u32, WriteRequest)>,
    register_rx: mpsc::Receiver<(u32, SocketAddr, KcpSession)>,
    accept_tx: mpsc::Sender<KcpStream>,
    /// Back-channel: listener sends (conv, addr) when it accepts a stream,
    /// so the driver can remove it from the unaccepted timeout set.
    accept_notify_rx: mpsc::Receiver<(u32, SocketAddr)>,
    write_backlog: Arc<AtomicUsize>,
    write_notify: Arc<Notify>,
    /// Live KcpStream count — shared with KcpSocketHandle, drives the
    /// dial-path driver self-exit check in run().
    alive_streams: Arc<AtomicUsize>,
    /// Recycled stream write-chunk pool (64 KiB bridge writes).
    chunk_pool: Arc<ArrayQueue<Vec<u8>>>,
    /// Recycled ~1.5 KiB datagram & read-segment pool.
    datagram_pool: Arc<ArrayQueue<Vec<u8>>>,
    /// The pool worker this socket sends through, or `None` when
    /// `[transport.kcp] senderThread = false` asked for the inline path.
    /// Bound once, at construction: all of a socket's runs enter one FIFO,
    /// which is what keeps datagrams in order while several sockets share a
    /// worker. See [`super::send_thread`].
    sender: Option<&'static Worker>,
    start: Instant,
    /// Monotonic timestamp (ms since `start`) of the last payload-scale inbound
    /// or outbound activity observed on this socket.
    last_activity_ms: u32,
    /// Inactivity window (ms) before draining `chunk_pool` and `datagram_pool`.
    idle_pool_reclaim_ms: u32,
    /// Liveness probe interval (ms) passed to `KcpSession` probe checks.
    probe_idle_ms: u32,
    /// Start of the current outbound payload-activity window (ms since `start`).
    tx_window_start_ms: u32,
    /// Outbound stream payload bytes queued inside the current activity window.
    tx_window_bytes: u32,
    /// Start of the current inbound payload-activity window (ms since `start`).
    rx_window_start_ms: u32,
    /// Inbound wire bytes received inside the current activity window.
    rx_window_bytes: u32,
    /// UDP packets that could not be sent immediately because the socket
    /// send buffer was full (try_send_to). Drained on the next tick — keeps
    /// the driver from blocking on `send_to().await` (head-of-line stall
    /// for every other session on this socket).
    pending_udp: VecDeque<(SocketAddr, Vec<u8>)>,
    /// Pre-allocated Vec for session removal during tick (avoids per-tick allocation).
    to_remove: Vec<(u32, SocketAddr)>,
    /// Pre-allocated Vec for expired unaccepted sessions cleanup during tick.
    expired: Vec<(u32, SocketAddr)>,
    /// Reusable per-burst session tracking Vecs for `handle_data_burst`
    /// (eliminates 2 heap allocations per write burst).
    burst_touched: Vec<(u32, SocketAddr)>,
    burst_full: Vec<(u32, SocketAddr)>,
    /// Reverse index from SocketAddr -> conv for O(1) FEC fallback lookup.
    /// Avoids O(n) iter().find(|(_, a)| *a == src) on every FEC non-matching packet.
    peer_addr_index: HashMap<SocketAddr, u32>,
}

impl KcpSocket {
    pub fn new(
        socket: Arc<UdpSocket>,
        mut config: KcpConfig,
    ) -> (Self, KcpSocketHandle, mpsc::Receiver<KcpStream>) {
        // Clamp a configured MTU that would overflow the driver's fixed recv
        // buffer: `mtu + KCP_WIRE_OVERHEAD` (max wire packet with FEC) must
        // fit in DRIVER_RECV_BUF_SIZE. The default MTU 1400 is below the
        // cap; only an explicitly oversized config hits this. This is the
        // listen-path clamp; the dial path clamps earlier via
        // `KcpConfig::clamped` (before both KcpSocket::new and KcpSession::new)
        // so socket and session agree. Sessions created from this socket
        // inherit the clamped value.
        if config.mtu > MAX_KCP_MTU {
            tracing::warn!(
                configured_mtu = config.mtu,
                max_mtu = MAX_KCP_MTU,
                "KCP MTU clamped to {MAX_KCP_MTU} (mtu + FEC overhead {}B must fit the {}B driver recv buffer)",
                KCP_WIRE_OVERHEAD,
                DRIVER_RECV_BUF_SIZE
            );
            config.mtu = MAX_KCP_MTU;
        }
        const CAP_WRITE: usize = 256;
        const CAP_REGISTER: usize = 64;
        const CAP_ACCEPT: usize = 256;
        const CAP_ACCEPT_NOTIFY: usize = 256;
        let (write_tx, write_rx) = mpsc::channel(CAP_WRITE);
        let (register_tx, register_rx) = mpsc::channel(CAP_REGISTER);
        let (accept_tx, accept_rx) = mpsc::channel(CAP_ACCEPT);
        let (accept_notify_tx, accept_notify_rx) = mpsc::channel(CAP_ACCEPT_NOTIFY);
        let write_backlog = Arc::new(AtomicUsize::new(0));
        let write_notify = Arc::new(Notify::new());
        let alive_streams = Arc::new(AtomicUsize::new(0));
        let chunk_pool = Arc::new(ArrayQueue::new(CHUNK_POOL_CAP));
        let datagram_pool = Arc::new(ArrayQueue::new(DATAGRAM_POOL_CAP));
        // `[transport.kcp] senderThread = false` keeps the send syscalls on
        // the driver thread: the CPU-cheap shape for a host already saturated
        // by several tunnels (see `KcpConfig::sender_thread`).
        let sender = config.sender_thread.then(SenderPool::pick);
        let this = Self {
            socket,
            config,
            sessions: HashMap::new(),
            conv_index: HashMap::new(),
            session_created_at: HashMap::new(),
            session_create_log: VecDeque::new(),
            ip_session_create_log: HashMap::new(),
            write_tx: write_tx.clone(),
            write_rx,
            register_rx,
            accept_tx: accept_tx.clone(),
            accept_notify_rx,
            write_backlog: write_backlog.clone(),
            write_notify: write_notify.clone(),
            alive_streams: alive_streams.clone(),
            chunk_pool: chunk_pool.clone(),
            datagram_pool: datagram_pool.clone(),
            sender,
            start: Instant::now(),
            last_activity_ms: 0,
            idle_pool_reclaim_ms: IDLE_POOL_RECLAIM_MS,
            probe_idle_ms: PROBE_IDLE_MS,
            tx_window_start_ms: 0,
            tx_window_bytes: 0,
            rx_window_start_ms: 0,
            rx_window_bytes: 0,
            pending_udp: VecDeque::new(),
            to_remove: Vec::with_capacity(16),
            expired: Vec::with_capacity(16),
            burst_touched: Vec::with_capacity(16),
            burst_full: Vec::with_capacity(16),
            peer_addr_index: HashMap::new(),
        };
        let handle = KcpSocketHandle {
            write_tx,
            register_tx,
            accept_tx,
            accept_notify_tx,
            write_backlog,
            write_notify,
            alive_streams,
            chunk_pool,
            datagram_pool,
        };
        (this, handle, accept_rx)
    }

    fn payload_activity_floor(&self) -> u32 {
        self.config.mtu.min(MIN_POOLED_CHUNK_CAP) as u32
    }

    fn note_outbound_bytes(&mut self, now_ms: u32, bytes: usize) {
        if bytes == 0 {
            return;
        }
        if now_ms.wrapping_sub(self.tx_window_start_ms) > ACTIVE_WINDOW_MS {
            self.tx_window_start_ms = now_ms;
            self.tx_window_bytes = 0;
        }
        let add = u32::try_from(bytes).unwrap_or(u32::MAX);
        self.tx_window_bytes = self.tx_window_bytes.saturating_add(add);
        if self.tx_window_bytes >= self.payload_activity_floor() {
            self.last_activity_ms = now_ms;
            self.tx_window_start_ms = now_ms;
            self.tx_window_bytes = 0;
        }
    }

    fn note_inbound_bytes(&mut self, now_ms: u32, bytes: usize) {
        if bytes == 0 {
            return;
        }
        if now_ms.wrapping_sub(self.rx_window_start_ms) > ACTIVE_WINDOW_MS {
            self.rx_window_start_ms = now_ms;
            self.rx_window_bytes = 0;
        }
        let add = u32::try_from(bytes).unwrap_or(u32::MAX);
        self.rx_window_bytes = self.rx_window_bytes.saturating_add(add);
        if self.rx_window_bytes >= self.payload_activity_floor() {
            self.last_activity_ms = now_ms;
            self.rx_window_start_ms = now_ms;
            self.rx_window_bytes = 0;
        }
    }

    /// Force a flush of one session (control-plane write or explicit flush).
    async fn handle_flush(&mut self, conv: u32, tx: tokio::sync::oneshot::Sender<()>) {
        let addr = self.conv_index.get(&conv).copied();
        let npkts = if let Some(peer_addr) = addr {
            if let Some(session) = self.sessions.get_mut(&(conv, peer_addr)) {
                if let Err(e) = session.flush_carry() {
                    tracing::debug!(conv, error = %e, "KCP SOCKET: flush carry error");
                }
            }
            self.flush_session_output(conv, peer_addr).await
        } else {
            0
        };
        tracing::trace!(conv, npkts, "KCP SOCKET: flush sent {} packets", npkts);
        let _ = tx.send(());
    }

    /// Remember that a batch touched a session, at most once per session:
    /// a flush drains everything queued so far, so a second mention would
    /// only re-run the retransmission scan over an unchanged send buffer.
    fn record_touched(
        touched: &mut Vec<(u32, SocketAddr)>,
        full: &mut Vec<(u32, SocketAddr)>,
        conv: u32,
        addr: SocketAddr,
        queued: bool,
    ) {
        if !touched.contains(&(conv, addr)) {
            touched.push((conv, addr));
        }
        if queued && !full.contains(&(conv, addr)) {
            full.push((conv, addr));
        }
    }

    /// Decrement the write backlog and wake one blocked writer.
    fn release_write_slot(&mut self) {
        let _prev = self.write_backlog.fetch_sub(1, Ordering::Release);
        self.write_notify.notify_one();
    }

    /// Queue a batch of bridge writes and issue one flush per touched session.
    async fn handle_data_burst(&mut self, queue: &mut Vec<(u32, Vec<u8>)>) {
        let mut burst_bytes = 0usize;
        self.burst_touched.clear();
        self.burst_full.clear();
        for (c, data) in queue.drain(..) {
            let len = data.len();
            burst_bytes = burst_bytes.saturating_add(len);
            let addr = self.conv_index.get(&c).copied();
            let result = match addr.and_then(|a| self.sessions.get_mut(&(c, a))) {
                Some(session) => session.send_carry(&data),
                None => Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "session not found",
                )),
            };
            match result {
                Ok(queued) => {
                    tracing::trace!(conv = c, len, "KCP SOCKET: write queued {len} bytes");
                    if let Some(addr) = addr {
                        Self::record_touched(
                            &mut self.burst_touched,
                            &mut self.burst_full,
                            c,
                            addr,
                            queued,
                        );
                    }
                }
                Err(e) => {
                    tracing::error!(conv = c, len, error = %e, "KCP SOCKET: write failed");
                }
            }
            write_chunk_pool_push(&self.chunk_pool, data);
            self.release_write_slot();
        }
        if burst_bytes > 0 {
            let now_ms = self.start.elapsed().as_millis() as u32;
            self.note_outbound_bytes(now_ms, burst_bytes);
        }
        // A write that filled a whole segment may go out now; a short write
        // waits for the next one — except at the end of a burst, where a reply
        // ending mid-segment would otherwise sit until the 10 ms tick (a 10x
        // ping-pong regression, measured on #611).
        let burst_end = self.write_rx.is_empty();
        for idx in 0..self.burst_touched.len() {
            let (conv, addr) = self.burst_touched[idx];
            if burst_end {
                if let Some(session) = self.sessions.get_mut(&(conv, addr)) {
                    if let Err(e) = session.flush_carry() {
                        tracing::debug!(conv, error = %e, "KCP SOCKET: carry flush error");
                    }
                }
            }
            if burst_end || self.burst_full.contains(&(conv, addr)) {
                self.flush_session_output(conv, addr).await;
            }
        }
    }

    /// Batch receive on Linux: one `recvmmsg` per burst, falling back to a
    /// single `recv_from` elsewhere. Returns `(slot, len, src)` per datagram,
    /// empty when the socket has nothing left.
    async fn drain_recv(&mut self, slots: &mut [Vec<u8>], recv_batch: &mut RecvBatch) {
        // `try_io` clears tokio's readiness when a batch comes back empty; a
        // raw `recvmmsg` would leave the socket marked readable and starve
        // every other arm of the driver's `select!`.
        //
        // The datagrams of a batch are handed over before the next syscall:
        // subsequent rounds reuse the same slots and RecvBatch scratch buffers.
        let count = slots.len().min(RECV_BATCH);
        let mut rounds = 0;
        loop {
            let got_msgs = {
                let socket = &self.socket;
                match socket.try_io(Interest::READABLE, || {
                    recv_datagrams_into(socket, slots, recv_batch)
                }) {
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                    Err(e) => {
                        tracing::warn!(error = %e, "KCP UDP recv error");
                        return;
                    }
                }
            };
            // Sample the monotonic clock ONCE per `recvmmsg` batch instead of
            // once per datagram (saves ~1% total CPU in `__vdso_clock_gettime`).
            let now_ms = self.start.elapsed().as_millis() as u32;
            for &(slot, off, len, src) in &recv_batch.out {
                self.handle_datagram(&slots[slot][off..off + len], src, now_ms)
                    .await;
            }
            rounds += 1;
            if !another_drain_round(got_msgs, count, rounds) {
                return;
            }
        }
    }

    async fn handle_datagram(&mut self, data: &[u8], src: SocketAddr, now_ms: u32) {
        if data.is_empty() {
            return;
        }
        // `data` is the received datagram, borrowed from the driver's receive
        // slot for this call only; nothing below holds it across an await.
        let key = Self::resolve_key(data, src);
        let is_fec = data.len() >= 6
            && (u16::from_le_bytes([data[4], data[5]]) == 0xf1
                || u16::from_le_bytes([data[4], data[5]]) == 0xf2);
        tracing::trace!(conv = key.0, peer = %src, len = data.len(), is_fec, "KCP SOCKET: recv {} bytes conv={} fec={}", data.len(), key.0, is_fec);
        let mut accepted_known_session = false;
        if let Some(session) = self.sessions.get_mut(&key) {
            if let Err(e) = session.input(data) {
                tracing::debug!(conv = key.0, peer = %src, error = %e, "KCP input error");
            } else {
                // Any inbound activity disproves idleness:
                // stamp for the accepted-session reaper
                // (M11) before delivering the data.
                session.note_inbound(now_ms, data.len());
                accepted_known_session = true;
                // Deliver received data to the stream
                // immediately instead of waiting for the
                // next 10ms tick (Go kcp-go reads on
                // arrival).
                if let Err(e) = session.recv_and_push() {
                    tracing::debug!(conv = key.0, peer = %src, error = %e, "KCP recv push error");
                    self.to_remove.push(key);
                }
            }
            if accepted_known_session {
                self.note_inbound_bytes(now_ms, data.len());
            }
        } else {
            // FEC fallback: parity shards and data shards whose conv
            // wasn't found in sessions are routed by peer_addr.
            // With 6-byte FEC header (Go kcp-go format), conv is only
            // available in data shards at offset 8.
            let fec_key = if is_fec {
                // O(1) reverse index lookup instead of O(n) sessions scan.
                self.peer_addr_index.get(&src).map(|conv| (*conv, src))
            } else {
                None
            };
            if let Some(fk) = fec_key {
                if let Some(session) = self.sessions.get_mut(&fk) {
                    if let Err(e) = session.input(data) {
                        tracing::debug!(conv = fk.0, peer = %src, error = %e, "KCP FEC fallback input error");
                    } else if let Err(e) = session.recv_and_push() {
                        // Same immediate-delivery path as
                        // the direct-session lookup above.
                        tracing::debug!(conv = fk.0, peer = %src, error = %e, "KCP FEC fallback recv push error");
                        self.to_remove.push(fk);
                    }
                    // No reaper stamp here (M11): the
                    // fallback sees parity shards whose
                    // conv is not in the packet, and a
                    // parity-only flood from a reused
                    // peer addr must not keep a dead
                    // session alive. Real data frames
                    // always resolve via the direct
                    // lookup above, which stamps.
                }
            } else if key.0 != 0 {
                // New peer — validate packet before admission.
                // FEC-enabled sessions accept <6 byte packets as
                // Ok(()) (too short for header → no-op), which
                // would create a permanent session from garbage.
                // Require at minimum a valid KCP header (24 bytes
                // per kcp crate IKCP_OVERHEAD).
                const MIN_KCP_PACKET: usize = 24;
                if data.len() < MIN_KCP_PACKET {
                    tracing::debug!(conv = key.0, peer = %src, len = data.len(), "KCP new peer: packet too short ({}, min {})", data.len(), MIN_KCP_PACKET);
                    return;
                }

                // Admission control — reject if the global
                // session limit is reached (see the note
                // above the constants: the per-IP
                // steady-state cap was removed — same-NAT
                // collateral DoS, and spoofable source IPs
                // make per-IP accounting useless against
                // attackers; rate limits below are the
                // flood defense).
                let ip = src.ip();
                if self.sessions.len() >= MAX_SESSIONS {
                    tracing::warn!(conv = key.0, peer = %src, total = self.sessions.len(), "KCP: session limit reached ({MAX_SESSIONS}), dropping new conv={}", key.0);
                    return;
                }
                // Session-creation RATE limiting (defense
                // vs the steady-state caps above): a UDP
                // flood of 24-byte packets with random
                // convs must not fill the 256-entry accept
                // queue (or churn the session table) in
                // one burst. Limits: 256 new sessions per
                // 10 s globally, 32 per IP per 10 s.
                // Reuse the batch-sampled `now_ms`.
                // Trim global log outside the window.
                while let Some(&t) = self.session_create_log.front() {
                    if now_ms.wrapping_sub(t) > SESSION_CREATE_WINDOW_MS {
                        self.session_create_log.pop_front();
                    } else {
                        break;
                    }
                }
                if self.session_create_log.len() >= MAX_SESSION_CREATES_PER_WINDOW {
                    tracing::warn!(conv = key.0, peer = %src, "KCP: session-creation rate limit reached ({MAX_SESSION_CREATES_PER_WINDOW}/{SESSION_CREATE_WINDOW_MS}ms), dropping new conv={}", key.0);
                    return;
                }
                // Trim per-IP log (empty keys are dropped
                // by the tick cleanup).
                {
                    let log = self.ip_session_create_log.entry(ip).or_default();
                    while let Some(&t) = log.front() {
                        if now_ms.wrapping_sub(t) > SESSION_CREATE_WINDOW_MS {
                            log.pop_front();
                        } else {
                            break;
                        }
                    }
                    if log.len() >= MAX_SESSION_CREATES_PER_IP_PER_WINDOW {
                        tracing::warn!(conv = key.0, peer = %src, "KCP: per-IP session-creation rate limit reached ({MAX_SESSION_CREATES_PER_IP_PER_WINDOW}/{SESSION_CREATE_WINDOW_MS}ms), dropping new conv={}", key.0);
                        return;
                    }
                    // NOTE: the rate counters are NOT incremented
                    // here — they are charged only after the
                    // session is actually created and queued
                    // (below), so garbage packets that fail
                    // input() or a saturated accept queue cannot
                    // consume quota and starve legitimate peers.
                }
                // Create session and validate the first packet.
                // If input() fails on the very first packet, the
                // data is garbage — don't create a permanent session.
                let (read_tx, read_rx) = mpsc::channel(256);
                let mut session = KcpSession::with_chunk_pool(
                    key.0,
                    src,
                    self.config.clone(),
                    read_tx,
                    self.datagram_pool.clone(),
                );
                if let Err(e) = session.input(data) {
                    tracing::debug!(conv = key.0, peer = %src, error = %e, "KCP new peer: first input failed, dropping");
                    return;
                }
                // Baseline the reaper clock (M11) at the
                // admission packet — an accepted session
                // that never receives more data is idle
                // from its creation instant.
                session.note_inbound(now_ms, data.len());
                // Share the session's send-queue backlog counter with the
                // stream so poll_write can gate on a stalled peer (window 0)
                // instead of letting snd_queue grow without bound.
                let (snd_backlog, snd_notify) = session.snd_backlog_handle();
                let stream = KcpStream::new(
                    key.0,
                    src,
                    self.write_tx.clone(),
                    read_rx,
                    self.write_backlog.clone(),
                    self.write_notify.clone(),
                    self.chunk_pool.clone(),
                    self.datagram_pool.clone(),
                    snd_backlog,
                    snd_notify,
                    session.alive_handle(),
                    self.alive_streams.clone(),
                );
                if let Err(mpsc::error::TrySendError::Full(_)) = self.accept_tx.try_send(stream) {
                    tracing::warn!(
                        conv = key.0,
                        peer = %key.1,
                        "KCP: accept channel full, dropping new session"
                    );
                    // Clean up the partially-created session.
                    // peer_addr_index is NOT removed here: the
                    // session was never inserted (insertion happens
                    // only after successful try_send below). Removing
                    // it would clobber the reverse-index entry of a
                    // sibling session sharing the same SocketAddr,
                    // silently dropping their FEC parity shards.
                    self.sessions.remove(&key);
                    self.conv_index.remove(&key.0);
                    return;
                }
                self.conv_index.insert(key.0, key.1);
                self.peer_addr_index.insert(key.1, key.0);
                self.sessions.insert(key, session);
                self.last_activity_ms = now_ms;
                // Seed the newcomer at the load-appropriate window instead of
                // letting it run the configured cap until the next tick (which
                // would briefly advertise and buffer 4x the old bound).
                let window = desired_window(self.busy_sessions(now_ms), self.config.wnd_size.1);
                self.sync_windows(window);
                self.session_created_at.insert(key, now_ms);
                // Charge the rate counters only now that the
                // session is actually created and queued — the
                // early-return paths above (input() failure,
                // accept queue full) must not consume quota.
                self.session_create_log.push_back(now_ms);
                self.ip_session_create_log
                    .entry(ip)
                    .or_default()
                    .push_back(now_ms);
            }
        }
    }

    /// Sessions on this driver that are actually moving payload.
    ///
    /// Keepalives must not count: yamux pings every 10 s and the app heartbeat
    /// every 30 s, so a datagram recency test would mark N/40 + N/120 of the
    /// idle sessions busy and — on a server with a few dozen clients — pin the
    /// driver at the floor forever. A session therefore counts only when it
    /// moved at least one MTU of payload inside the window (a keepalive is tens
    /// of bytes), or when it has data queued *and* is still being acked; a peer
    /// that stopped ACKing is not "busy", it is stalled.
    ///
    /// `wrapping_sub` is the file's convention for clock arithmetic: the driver
    /// clock is a `u32` of milliseconds and wraps after ~49.7 days.
    fn busy_sessions(&self, now_ms: u32) -> usize {
        let data_floor = self.config.mtu as u32;
        self.sessions
            .values()
            .filter(|session| {
                let acked_recently =
                    now_ms.wrapping_sub(session.last_inbound_ms()) <= ACTIVE_WINDOW_MS;
                (acked_recently && session.wait_snd() > 0)
                    || session.data_window_bytes(now_ms) >= data_floor
            })
            .count()
    }

    /// Push `window` to every session that disagrees, returning how many moved.
    ///
    /// Comparing each session — rather than caching the last applied target —
    /// is what catches a session created after the last change: it starts at
    /// the configured cap and would otherwise keep it.
    fn sync_windows(&mut self, window: u16) -> usize {
        let mut moved = 0;
        for session in self.sessions.values_mut() {
            if session.rcv_wnd() != window || session.snd_wnd() != window {
                session.set_window(window);
                moved += 1;
            }
        }
        moved
    }

    pub async fn run(mut self) {
        // Drain any pending registrations sent before the driver was spawned.
        // This prevents a race where recv_from fires before register_tx is processed,
        // causing FEC fallback to create a duplicate session with wrong conv.
        while let Ok((conv, addr, session)) = self.register_rx.try_recv() {
            self.conv_index.insert(conv, addr);
            self.peer_addr_index.insert(addr, conv);
            self.sessions.insert((conv, addr), session);
            self.last_activity_ms = self.start.elapsed().as_millis() as u32;
        }

        let mut tick = interval(Duration::from_millis(10));
        // Fixed-size recv buffer: must hold any wire packet from a peer with
        // mtu <= MAX_KCP_MTU (1492 + 8 overhead = 1500 bytes). The local
        // session's mtu only bounds what WE send — sizing the buffer from it
        // would truncate legit mixed-mtu peers' packets, causing
        // InvalidSegmentDataSize → retransmit loop → dead link.
        // Batch receive buffers: one `recvmmsg` fills as many as are queued,
        // so the driver pays one syscall for a burst of datagrams instead of
        // one per packet (the recv counterpart of `send_udp_batch`).
        // On Linux, enable `UDP_GRO` so GSO super-packets arrive unsegmented
        // in one skb (up to 64 KiB) instead of triggering kernel `skb_segment`
        // + 44 separate `udp_recvmsg`/`__slab_free` calls. Fall back to 32 ×
        // 1500 B slots on kernels without `UDP_GRO` or non-Linux targets.
        let gro_enabled = enable_udp_gro(&self.socket);
        let (slot_count, slot_size) = if gro_enabled {
            (GRO_RECV_BATCH, DRIVER_GRO_BUF_SIZE)
        } else {
            (RECV_BATCH, DRIVER_RECV_BUF_SIZE)
        };
        let mut recv_slots: Vec<Vec<u8>> = (0..slot_count).map(|_| vec![0u8; slot_size]).collect();
        let mut recv_batch = RecvBatch::new(gro_enabled);
        let mut write_queue: Vec<(u32, Vec<u8>)> = Vec::with_capacity(WRITE_BATCH);

        loop {
            tokio::select! {
                _ = tick.tick() => {
                    let now_ms = self.start.elapsed().as_millis() as u32;
                    if self.sessions.values().any(|s| {
                        s.wait_snd() > 1
                            && now_ms.wrapping_sub(s.last_inbound_ms()) <= ACTIVE_WINDOW_MS
                    }) {
                        self.last_activity_ms = now_ms;
                    }
                    // Resize the window by load: one busy session is paced by
                    // its window, several are paced by the driver.
                    // `.1` is the advertised receive bound and the cap for both
                    // directions — `set_window` equalizes the pair.
                    let window = desired_window(self.busy_sessions(now_ms), self.config.wnd_size.1);
                    self.sync_windows(window);
                    // Re-send packets queued by a full send buffer.
                    self.drain_pending_udp();
                    self.to_remove.clear();
                    for (key, session) in &mut self.sessions {
                        // A session with nothing in flight cannot reach the
                        // retransmission bound, so a peer that vanished while
                        // the tunnel was idle would be noticed only on the
                        // next application write. Ask for the peer's window
                        // instead (`should_probe`) and count the unanswered
                        // requests; the answer arrives through the normal
                        // receive path and clears the count.
                        if session.probe_expired_with_interval(now_ms, self.probe_idle_ms) {
                            tracing::warn!(
                                conv = key.0,
                                peer = %key.1,
                                "KCP session dead link (unanswered window probes)"
                            );
                            self.to_remove.push(*key);
                            continue;
                        }
                        if session.should_probe_with_interval(now_ms, self.probe_idle_ms) {
                            session.request_probe(now_ms);
                        }
                        // A paused stream must not strand its last bytes: any
                        // held-back tail goes out on the tick.
                        if let Err(e) = session.flush_carry() {
                            tracing::debug!(conv = key.0, peer = %key.1, error = %e, "KCP carry flush error");
                            self.to_remove.push(*key);
                            continue;
                        }
                        match session.update(now_ms) {
                            Ok(packets) => {
                                Self::send_run(
                                    self.sender,
                                    &self.socket,
                                    &mut self.pending_udp,
                                    &self.datagram_pool,
                                    key.1,
                                    packets,
                                );
                            }
                            Err(e) => {
                                tracing::debug!(conv = key.0, peer = %key.1, error = %e, "KCP session error");
                                self.to_remove.push(*key);
                                continue;
                            }
                        }
                        if let Err(e) = session.recv_and_push() {
                            tracing::debug!(conv = key.0, peer = %key.1, error = %e, "KCP recv error");
                            self.to_remove.push(*key);
                            continue;
                        }
                        // Remove dead sessions (retransmission exhaustion).
                        // is_dead_link() was previously defined but never called.
                        if session.is_dead_link() {
                            tracing::warn!(conv = key.0, peer = %key.1, "KCP session dead link (retransmission limit)");
                            self.to_remove.push(*key);
                        }
                    }
                    self.drain_to_remove();
                    // Clean up sessions that were never accepted by the listener.
                    // These are created from garbage packets that happen to pass
                    // the first input() check but are never picked up.
                    self.expired.clear();
                    for (key, created_at) in &self.session_created_at {
                        if now_ms.wrapping_sub(*created_at) > UNACCEPTED_SESSION_TIMEOUT_MS {
                            self.expired.push(*key);
                        }
                    }
                    // Mark dead before removal.
                    for key in &self.expired {
                        if let Some(session) = self.sessions.get(key) {
                            session.mark_dead();
                        }
                    }
                    for key in self.expired.drain(..) {
                        tracing::debug!(conv = key.0, peer = %key.1, "KCP: removing unaccepted session");
                        self.sessions.remove(&key);
                        self.conv_index.remove(&key.0);
                        // Remove from reverse addr index only if this was the last session for this addr.
                        if let Some(&conv) = self.peer_addr_index.get(&key.1) {
                            if conv == key.0 {
                                let has_other = self.sessions.iter().any(|((_, a), _)| *a == key.1);
                                if !has_other {
                                    self.peer_addr_index.remove(&key.1);
                                }
                            }
                        }
                        self.session_created_at.remove(&key);
                    }
                    // Accepted-session idle reaper (M11) — see
                    // `reap_accepted_idle_sessions`; extracted into its own
                    // method so the three guards are unit-testable.
                    self.reap_accepted_idle_sessions(now_ms);
                    // Trim per-IP session-creation logs and drop empty keys so
                    // a many-IP flood cannot accumulate map entries after their
                    // rate window expires.
                    self.ip_session_create_log.retain(|_, log| {
                        while let Some(&t) = log.front() {
                            if now_ms.wrapping_sub(t) > SESSION_CREATE_WINDOW_MS {
                                log.pop_front();
                            } else {
                                break;
                            }
                        }
                        !log.is_empty()
                    });
                    self.reclaim_idle_pools_and_maps(now_ms);
                    // Dial-path self-exit (HIGH leak fix): once the last
                    // stream is dropped and no more registrations can
                    // arrive, the driver has no work left — looping on
                    // tick/recv with an empty session table would hold the
                    // UDP socket + task for the process lifetime (every KCP
                    // dial leaked one; reconnect churn grew unbounded).
                    // `register_rx.is_closed()` separates the dial path
                    // (register_tx is dropped when dial_kcp returns) from
                    // the listen path (KcpListener keeps the handle, and
                    // must keep accepting new wire sessions forever). The
                    // stream counter is the authoritative liveness signal:
                    // the sessions map can lag a dropped stream (the
                    // accepted-session reaper above reclaims idle
                    // closed-channel sessions within the 5s grace, and the
                    // dial path registers no accepted sessions at all) and
                    // must not gate exit. No grace period
                    // is needed — register_tx cannot close before the dial
                    // stream exists (KcpStream::new increments before
                    // dial_kcp returns), so this condition is never
                    // observed while a stream is alive.
                    // Check closed FIRST (round 6, LOW C2): observing the
                    // channel close happens-after every register send, and
                    // every send happens-after its stream's increment, so
                    // the subsequent Acquire read of alive_streams is
                    // guaranteed to see the final count. Reading the counter
                    // first could observe a stale 0 while a concurrent
                    // KcpStream::new is mid-increment.
                    //
                    // Pending-work gates: the driver must not exit while
                    // sessions still hold unsent/unacked segments, or while
                    // WriteRequests handed off by a dropped stream sit
                    // unprocessed in the write channel. `write_all` +
                    // `shutdown` + stream drop completes in milliseconds —
                    // long before the peer ACKs a full window — so
                    // `alive_streams == 0` alone (the round-7 leak fix)
                    // silently discarded trailing data: the session keeps
                    // its 268 queued segments forever, the peer's ACKs are
                    // never read, and the connection wedges. Once the stream
                    // is gone no new writes can arrive (write_tx dropped
                    // with it), so the write channel drains monotonically
                    // and `is_empty()` is race-free here.
                    if self.register_rx.is_closed()
                        && self.alive_streams.load(Ordering::Acquire) == 0
                        && self.write_rx.is_empty()
                        && !self.sessions.values().any(|s| s.wait_snd() > 0)
                    {
                        tracing::debug!(
                            "KCP SOCKET: dial driver exiting (no live streams, register channel closed)"
                        );
                        break;
                    }
                }

                Some((conv, req)) = self.write_rx.recv() => {
                    // Backlog was incremented by KcpStream before try_send
                    // for Data requests only (not Flush). Decrement inside
                    // each arm.
                    match req {
                        WriteRequest::Data(data) => {
                            // Coalesce up to WRITE_BATCH queued writes into
                            // one flush: a bridge write is ~16 KiB (12-13
                            // segments), so batching turns one sendmmsg and
                            // one KCP update per write into one per batch.
                            write_queue.clear();
                            write_queue.push((conv, data));
                            let mut taken = 1;
                            while taken < WRITE_BATCH {
                                match self.write_rx.try_recv() {
                                    Ok((c, WriteRequest::Data(d))) => {
                                        write_queue.push((c, d));
                                        taken += 1;
                                    }
                                    // A flush is ordered after the writes that
                                    // preceded it, so drain them first and let
                                    // the flush run once the batch is done.
                                    Ok((c, WriteRequest::Flush(tx))) => {
                                        self.handle_data_burst(&mut write_queue).await;
                                        self.handle_flush(c, tx).await;
                                        // A flush is ordered after the writes
                                        // that preceded it; returning to the
                                        // driver now would starve the tick arm
                                        // once the batch budget is spent.
                                        break;
                                    }
                                    Err(_) => break,
                                }
                            }
                            self.handle_data_burst(&mut write_queue).await;
                        }
                        WriteRequest::Flush(tx) => {
                            // Force immediate KCP flush: update → drain output →
                            // FEC encode → hand the datagrams to the sender.
                            // Critical for protocol correctness: StartWorkConn
                            // must reach the peer before the bridge data that
                            // follows it, so it cannot still be sitting in this
                            // socket's send queue when the next write is queued.
                            // The ack means "accepted by the only producer, or
                            // dropped under backpressure" — never "on the wire".
                            // An accepted run is FIFO, so ordering holds; a
                            // dropped one is retransmitted by KCP.
                            // No backlog decrement — poll_flush does not
                            // increment the backlog (it uses a oneshot for
                            // wakeup, not the backlog gate).
                            tracing::trace!(conv, "KCP SOCKET: flush");
                            self.handle_flush(conv, tx).await;
                        }
                    }
                }

                _ = self.socket.readable() => {
                    self.drain_recv(&mut recv_slots, &mut recv_batch).await;
                    // Drain sessions whose read channel closed during this
                    // recv. The tick arm clears `to_remove` before its own
                    // scan, so entries pushed here would otherwise never be
                    // removed — session objects, index entries, and per-IP
                    // counts would leak.
                    self.drain_to_remove();
                }

                Some((conv, addr)) = self.accept_notify_rx.recv() => {
                    // KcpListener accepted this session — it is no longer
                    // subject to the unaccepted-session timeout.
                    let key = (conv, addr);
                    if self.session_created_at.remove(&key).is_some() {
                        tracing::debug!(conv, peer = %addr, "KCP: session accepted by listener, removed from expiry set");
                    }
                }

                Some((conv, addr, session)) = self.register_rx.recv() => {
                    let key = (conv, addr);
                    self.conv_index.insert(conv, addr);
                    self.peer_addr_index.insert(addr, conv);
                    self.sessions.insert(key, session);
                    let now_ms = self.start.elapsed().as_millis() as u32;
                    self.last_activity_ms = now_ms;
                    let window = desired_window(self.busy_sessions(now_ms), self.config.wnd_size.1);
                    self.sync_windows(window);
                }
            }
        }
    }

    /// Accepted-session idle reaper (M11): reclaim sessions whose stream was
    /// dropped (read channel closed) and that saw no inbound for the grace
    /// period with nothing left to send. Before this reaper, an accepted
    /// session whose stream dropped could only be reclaimed by inbound
    /// traffic or dead-link retransmission exhaustion — a silent peer left
    /// it pinned forever, and the 30-60s accept-handler deadlines made
    /// attacker-created sessions recyclable only at the 1024-session cap.
    /// Live streams are never reaped (channel open): the frp heartbeat
    /// layer — including configs that never heartbeat — owns that
    /// connection's lifetime, the transport does not override it. The grace
    /// exceeds KCP_RTO_MAX (2s) so a session mid-retransmission is never
    /// cut.
    ///
    /// Called from the tick arm with the driver clock. Extracted (round R6)
    /// so the guards are unit-testable; the call site is byte-identical to
    /// the original inline block.
    fn reap_accepted_idle_sessions(&mut self, now_ms: u32) {
        for (key, session) in &mut self.sessions {
            if self.session_created_at.contains_key(key) {
                continue; // unaccepted — the 30s expiry above owns it
            }
            if !session.read_channel_closed() {
                continue; // live stream — frp-layer liveness owns the conn
            }
            if session.wait_snd() > 0 {
                continue; // undelivered data — mirror the dial self-exit gate
            }
            let idle_ms = now_ms.wrapping_sub(session.last_inbound_ms());
            if idle_ms > ACCEPTED_SESSION_REAP_GRACE_MS {
                tracing::debug!(conv = key.0, peer = %key.1, idle_ms, "KCP: reaping accepted idle session (stream dropped, no inbound)");
                self.to_remove.push(*key);
            }
        }
        self.drain_to_remove();
    }

    /// Reclaim pooled chunk/datagram buffers after 30 s of socket inactivity
    /// (once all pending UDP packets and KCP send queues have drained) and
    /// shrink empty session/index maps whose capacity grew past 64 entries.
    pub(crate) fn reclaim_idle_pools_and_maps(&mut self, now_ms: u32) {
        let idle_ms = now_ms.wrapping_sub(self.last_activity_ms);
        if idle_ms >= self.idle_pool_reclaim_ms {
            if self.pending_udp.is_empty()
                && (!self.chunk_pool.is_empty() || !self.datagram_pool.is_empty())
                && !self.sessions.values().any(|s| s.wait_snd() > 0)
            {
                while self.chunk_pool.pop().is_some() {}
                while self.datagram_pool.pop().is_some() {}
            }
            if idle_ms > self.idle_pool_reclaim_ms.saturating_mul(2) {
                self.last_activity_ms = now_ms.wrapping_sub(self.idle_pool_reclaim_ms);
            }
        }

        if self.sessions.is_empty() && self.sessions.capacity() > EMPTY_MAP_SHRINK_THRESHOLD {
            self.sessions.shrink_to_fit();
        }
        if self.conv_index.is_empty() && self.conv_index.capacity() > EMPTY_MAP_SHRINK_THRESHOLD {
            self.conv_index.shrink_to_fit();
        }
        if self.peer_addr_index.is_empty()
            && self.peer_addr_index.capacity() > EMPTY_MAP_SHRINK_THRESHOLD
        {
            self.peer_addr_index.shrink_to_fit();
        }
        if self.session_created_at.is_empty()
            && self.session_created_at.capacity() > EMPTY_MAP_SHRINK_THRESHOLD
        {
            self.session_created_at.shrink_to_fit();
        }
        if self.ip_session_create_log.is_empty()
            && self.ip_session_create_log.capacity() > EMPTY_MAP_SHRINK_THRESHOLD
        {
            self.ip_session_create_log.shrink_to_fit();
        }
    }

    /// Remove the sessions queued on `to_remove` (marking them dead first
    /// so KcpStream::poll_write fails fast) and drop their index entries.
    /// Called from the tick arm after its scan and from the recv arm after
    /// each receive — the tick arm clears `to_remove` before scanning, so
    /// sessions pushed by the recv arm (read channel closed mid-recv) would
    /// otherwise be wiped without ever being removed.
    fn drain_to_remove(&mut self) {
        // Mark dead before removal so KcpStream::poll_write fails fast.
        for key in &self.to_remove {
            if let Some(session) = self.sessions.get(key) {
                session.mark_dead();
            }
        }
        for key in self.to_remove.drain(..) {
            self.sessions.remove(&key);
            self.conv_index.remove(&key.0);
            // Remove from reverse addr index only if this was the last session for this addr.
            if let Some(&conv) = self.peer_addr_index.get(&key.1) {
                if conv == key.0 {
                    let has_other = self.sessions.iter().any(|((_, a), _)| *a == key.1);
                    if !has_other {
                        self.peer_addr_index.remove(&key.1);
                    }
                }
            }
            self.session_created_at.remove(&key);
        }
    }

    /// Send a UDP packet best-effort: `try_send_to` never blocks the driver.
    /// On a full kernel send buffer the packet is queued for the next tick;
    /// when the queue is full the packet is dropped (KCP retransmission will
    /// resend it, so dropping is safe). Prevents a slow receiver from
    /// stalling UDP receives and every other session on this socket.
    ///
    /// An associated function taking fields explicitly so it can be called
    /// while `self.sessions` is mutably borrowed (field-level borrows).
    fn send_udp_packet(
        socket: &UdpSocket,
        pending_udp: &mut VecDeque<(SocketAddr, Vec<u8>)>,
        pkt: Vec<u8>,
        peer: SocketAddr,
        pool: &ArrayQueue<Vec<u8>>,
    ) {
        match socket.try_send_to(&pkt, peer) {
            Ok(_) => {
                // Sent — recycle the datagram buffer (F3). Only terminal
                // states return to the pool: a WouldBlock-queued packet keeps
                // its buffer until `drain_pending_udp` actually sends it.
                chunk_pool_push(pool, pkt);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if pending_udp.len() < 2048 {
                    pending_udp.push_back((peer, pkt));
                } else {
                    // Queue full — KCP retransmission resends the packet, so
                    // dropping is safe; recycle its buffer.
                    chunk_pool_push(pool, pkt);
                }
            }
            Err(e) => {
                tracing::debug!(peer = %peer, error = %e, "KCP UDP send error");
                // Terminal failure — the datagram is not going anywhere
                // (retransmission re-encodes it); recycle its buffer.
                chunk_pool_push(pool, pkt);
            }
        }
    }

    /// Hand a run of datagrams to the sender thread, or send them here when the
    /// socket has no sender thread at all (`senderThread = false`) or the one it
    /// was bound to is gone (`Dispatch::NoThread`).
    ///
    /// A *full* queue is not a fallback: that run is dropped, because the
    /// worker still holds the earlier runs and a second producer on the same
    /// socket would reorder segments against them.
    ///
    /// Fields are taken explicitly so this stays callable while `self.sessions`
    /// is mutably borrowed — the tick loop sends retransmissions from inside
    /// its `iter_mut`.
    fn send_run(
        sender: Option<&Worker>,
        socket: &Arc<UdpSocket>,
        pending_udp: &mut VecDeque<(SocketAddr, Vec<u8>)>,
        pool: &Arc<ArrayQueue<Vec<u8>>>,
        peer: SocketAddr,
        packets: Vec<Vec<u8>>,
    ) {
        if packets.is_empty() {
            return;
        }
        // Inline mode (`senderThread = false`): the driver is the only writer,
        // exactly as it was before the sender thread existed.
        let Some(sender) = sender else {
            Self::send_packets(socket, pending_udp, packets, peer, pool);
            return;
        };
        let job = SendJob {
            socket: Arc::clone(socket),
            pool: Arc::clone(pool),
            peer,
            packets,
        };
        match sender.try_dispatch(job) {
            Dispatch::Queued => {}
            // No sender thread, or it died since: nobody else will write this
            // socket, so the driver is still the only producer and the inline
            // path is safe. Without this a panicking sender would blackhole
            // every datagram on the socket for the connection's lifetime.
            Dispatch::NoThread(job) => {
                tracing::debug!(
                    peer = %job.peer,
                    packets = job.packets.len(),
                    "KCP SEND: no sender thread, sending inline"
                );
                Self::send_packets(socket, pending_udp, job.packets, job.peer, pool);
            }
            // Queue full: the sender is a whole queue behind (~5 MiB, tens of
            // milliseconds), i.e. the peer has stopped draining its socket.
            // Drop the run — every datagram in it is either re-sent by KCP or
            // a bare ACK the peer retransmits for — and never send it from the
            // driver: two producers writing the same socket would reorder
            // segments against the queued runs.
            Dispatch::QueueFull(mut job) => {
                tracing::debug!(
                    peer = %job.peer,
                    packets = job.packets.len(),
                    "KCP SEND: queue full, dropping run"
                );
                for pkt in job.packets.drain(..) {
                    chunk_pool_push(pool, pkt);
                }
                super::session::batch_pool_push(job.packets);
            }
        }
    }

    /// Send a run of datagrams aimed at one peer, batching where the platform
    /// allows it and queueing whatever the kernel did not take.
    ///
    /// Both the flush path and the tick path (ACKs, retransmits) produce runs
    /// for a single peer, so they share this. It is the only path when the
    /// socket has no sender thread (`senderThread = false`), and with one it is
    /// the fallback for a socket whose thread is missing or dead
    /// (`Dispatch::NoThread`); the worker calls `send_udp_batch` directly.
    fn send_packets(
        socket: &UdpSocket,
        pending_udp: &mut VecDeque<(SocketAddr, Vec<u8>)>,
        mut packets: Vec<Vec<u8>>,
        peer: SocketAddr,
        pool: &ArrayQueue<Vec<u8>>,
    ) {
        #[cfg(target_os = "linux")]
        let sent = Self::send_udp_batch(socket, &packets, peer);
        #[cfg(not(target_os = "linux"))]
        let sent = 0usize;

        for (i, pkt) in packets.drain(..).enumerate() {
            if i < sent {
                chunk_pool_push(pool, pkt);
            } else {
                Self::send_udp_packet(socket, pending_udp, pkt, peer, pool);
            }
        }
        super::session::batch_pool_push(packets);
    }

    /// Send a run of datagrams that all target the same peer.
    ///
    /// On Linux this is one `sendmmsg(2)` — a KCP flush produces several
    /// segments at once (a 1376-byte MSS with 10+3 FEC means ~13 datagrams per
    /// 16 KiB input burst), and one syscall per segment is measurable at
    /// stream rates. Everything else keeps the one-syscall-per-packet loop.
    ///
    /// Returns how many were sent; the caller recycles those buffers into the
    /// chunk pool and queues the rest.
    /// Send a run of datagrams to one peer using Linux UDP GSO (`UDP_SEGMENT`)
    /// when consecutive datagrams share the same length (the common case for
    /// full-MSS KCP + FEC bursts), falling back to `sendmmsg`. Returns the
    /// number of datagrams sent from the front of `packets` (0 if the kernel
    /// buffer is full or `packets.len() < 2`).
    #[cfg(target_os = "linux")]
    pub(crate) fn send_udp_batch(
        socket: &UdpSocket,
        packets: &[Vec<u8>],
        peer: SocketAddr,
    ) -> usize {
        use std::os::fd::AsRawFd;
        use std::sync::atomic::AtomicBool;

        if packets.len() < 2 {
            return 0;
        }

        // Runtime latch for Linux `UDP_SEGMENT` (kernel >= 4.18). Flips to
        // false once if the kernel/NIC rejects the cmsg with EINVAL/EIO/etc.,
        // falling back seamlessly to `sendmmsg`.
        static UDP_GSO_SUPPORTED: AtomicBool = AtomicBool::new(true);

        let (addr, addr_len) = Self::sockaddr_of(&peer);

        // Fast path: UDP GSO (`UDP_SEGMENT`) over scatter-gather `iovec`s.
        // Zero extra user-space copy; the kernel does one route lookup, one
        // netfilter pass, and one skb allocation for up to 44 equal-length
        // KCP/FEC datagrams (~62 KiB).
        const MAX_GSO_SEGS: usize = 44;
        const MAX_GSO_BYTES: usize = 62 * 1024;
        const UDP_SEGMENT: libc::c_int = 103;

        if UDP_GSO_SUPPORTED.load(Ordering::Relaxed) {
            let seg_len = packets[0].len();
            if seg_len > 0 && seg_len <= u16::MAX as usize {
                let mut gso_count = 1usize;
                let mut total_bytes = seg_len;
                let max_check = packets.len().min(MAX_GSO_SEGS);
                while gso_count < max_check {
                    let plen = packets[gso_count].len();
                    if plen == 0 || total_bytes + plen > MAX_GSO_BYTES {
                        break;
                    }
                    if plen == seg_len {
                        gso_count += 1;
                        total_bytes += plen;
                    } else if plen < seg_len {
                        // Linux UDP_SEGMENT allows the final segment to be
                        // strictly shorter than `gso_size`.
                        gso_count += 1;
                        break;
                    } else {
                        break;
                    }
                }

                if gso_count >= 2 {
                    let mut iovs = [libc::iovec {
                        iov_base: std::ptr::null_mut(),
                        iov_len: 0,
                    }; MAX_GSO_SEGS];
                    for (i, p) in packets.iter().take(gso_count).enumerate() {
                        iovs[i] = libc::iovec {
                            iov_base: p.as_ptr() as *mut libc::c_void,
                            iov_len: p.len(),
                        };
                    }

                    #[repr(C, align(8))]
                    struct CmsgBuf([u8; 64]);
                    let mut cmsg_buf = CmsgBuf([0u8; 64]);

                    // SAFETY: `msghdr` is a C POD; all pointers point into
                    // live stack locals for the duration of `sendmsg`.
                    let rc = unsafe {
                        let cmsg_space =
                            libc::CMSG_SPACE(std::mem::size_of::<u16>() as libc::c_uint) as usize;
                        let mut msg: libc::msghdr = std::mem::zeroed();
                        msg.msg_name = (&addr as *const libc::sockaddr_storage).cast_mut().cast();
                        msg.msg_namelen = addr_len;
                        msg.msg_iov = iovs.as_mut_ptr();
                        msg.msg_iovlen = gso_count as _;
                        msg.msg_control = cmsg_buf.0.as_mut_ptr().cast();
                        msg.msg_controllen = cmsg_space as _;

                        let cmsg = libc::CMSG_FIRSTHDR(&msg);
                        if !cmsg.is_null() {
                            (*cmsg).cmsg_level = libc::SOL_UDP;
                            (*cmsg).cmsg_type = UDP_SEGMENT;
                            (*cmsg).cmsg_len =
                                libc::CMSG_LEN(std::mem::size_of::<u16>() as libc::c_uint) as _;
                            std::ptr::write_unaligned(
                                libc::CMSG_DATA(cmsg).cast::<u16>(),
                                seg_len as u16,
                            );
                        }

                        libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_DONTWAIT)
                    };

                    if rc > 0 {
                        return gso_count;
                    }
                    let err = io::Error::last_os_error();
                    match err.raw_os_error() {
                        Some(libc::EAGAIN) => return 0,
                        Some(libc::EINVAL | libc::EIO | libc::ENOPROTOOPT | libc::EOPNOTSUPP) => {
                            // Disable GSO permanently if the kernel/interface
                            // does not support `UDP_SEGMENT` (EMSGSIZE falls
                            // through to `sendmmsg` below without latching off).
                            tracing::debug!(
                                error = %err,
                                "KCP: UDP_SEGMENT (GSO) unsupported, falling back to sendmmsg"
                            );
                            UDP_GSO_SUPPORTED.store(false, Ordering::Relaxed);
                        }
                        _ => {}
                    }
                }
            }
        }

        const SEND_BATCH_MAX: usize = 64;
        let count = packets.len().min(SEND_BATCH_MAX);
        let mut iovs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; SEND_BATCH_MAX];
        // SAFETY: `mmsghdr` is a C POD and an all-zeroed one is a valid empty
        // header (null name/iov/control, zero lengths) that the loop below
        // fills in before the array is handed to the kernel.
        let mut msgs: [libc::mmsghdr; SEND_BATCH_MAX] = unsafe { std::mem::zeroed() };
        // SAFETY: every pointer handed to the kernel points into a live
        // `iovs`/`addr` on this stack frame, and only `0..count` are passed.
        unsafe {
            for (i, p) in packets.iter().take(count).enumerate() {
                iovs[i] = libc::iovec {
                    iov_base: p.as_ptr() as *mut libc::c_void,
                    iov_len: p.len(),
                };
                msgs[i].msg_hdr.msg_name =
                    (&addr as *const libc::sockaddr_storage).cast_mut().cast();
                msgs[i].msg_hdr.msg_namelen = addr_len;
                msgs[i].msg_hdr.msg_iov = &mut iovs[i];
                msgs[i].msg_hdr.msg_iovlen = 1;
            }
            let sent = libc::sendmmsg(
                socket.as_raw_fd(),
                msgs.as_mut_ptr(),
                count as libc::c_uint,
                libc::MSG_DONTWAIT as _,
            );
            if sent <= 0 {
                return 0;
            }
            sent as usize
        }
    }

    /// Send a single datagram directly via non-blocking `sendto(2)` without
    /// touching Tokio's `ScheduledIo` readiness bits (safe to call from the
    /// foreign `frp-kcp-send` thread).
    #[cfg(target_os = "linux")]
    pub(crate) fn send_udp_one(
        socket: &UdpSocket,
        packet: &[u8],
        peer: SocketAddr,
    ) -> io::Result<usize> {
        use std::os::fd::AsRawFd;

        let (addr, addr_len) = Self::sockaddr_of(&peer);
        // SAFETY: `packet` and `addr` are live for the duration of `sendto`.
        let rc = unsafe {
            libc::sendto(
                socket.as_raw_fd(),
                packet.as_ptr().cast(),
                packet.len(),
                libc::MSG_DONTWAIT,
                (&addr as *const libc::sockaddr_storage).cast(),
                addr_len,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    }

    /// Build a `sockaddr` for `sendmmsg`.
    ///
    /// Returns the storage plus the length to pass in `msg_namelen`. The
    /// storage is `sockaddr_storage` rather than a byte array so that the
    /// `sockaddr_in`/`sockaddr_in6` writes below are aligned for their types
    /// (a `[u8; 128]` is only byte-aligned, and writing through a misaligned
    /// pointer is undefined even when the runtime address happens to be fine).
    #[cfg(target_os = "linux")]
    fn sockaddr_of(peer: &SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
        // SAFETY: `sockaddr_storage` is a C POD; an all-zero value is a valid
        // empty storage for any address family, and both arms overwrite the
        // header they use before the value is handed to the kernel.
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        match peer {
            SocketAddr::V4(v4) => {
                // SAFETY: `storage` is aligned for `sockaddr_in` (the family it
                // is being filled for) and large enough to hold it.
                unsafe {
                    let sa = std::ptr::addr_of_mut!(storage).cast::<libc::sockaddr_in>();
                    (*sa).sin_family = libc::AF_INET as libc::sa_family_t;
                    (*sa).sin_port = v4.port().to_be();
                    (*sa).sin_addr = libc::in_addr {
                        s_addr: u32::from_ne_bytes(v4.ip().octets()),
                    };
                }
                (
                    storage,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
            SocketAddr::V6(v6) => {
                // SAFETY: as above, for `sockaddr_in6`.
                unsafe {
                    let sa = std::ptr::addr_of_mut!(storage).cast::<libc::sockaddr_in6>();
                    (*sa).sin6_family = libc::AF_INET6 as libc::sa_family_t;
                    (*sa).sin6_port = v6.port().to_be();
                    (*sa).sin6_addr = libc::in6_addr {
                        s6_addr: v6.ip().octets(),
                    };
                    (*sa).sin6_scope_id = v6.scope_id();
                }
                (
                    storage,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    }

    /// Re-send packets queued by a previous full send buffer (FIFO).
    fn drain_pending_udp(&mut self) {
        Self::drain_pending(&self.socket, &mut self.pending_udp, &self.datagram_pool);
    }

    /// Retry a queue of datagrams the kernel refused before (FIFO), recycling
    /// each buffer that actually goes out. Only the driver's inline fallback
    /// path fills that queue now: the sender thread blocks on writability
    /// instead of parking datagrams (`super::send_thread`).
    fn drain_pending(
        socket: &UdpSocket,
        pending_udp: &mut VecDeque<(SocketAddr, Vec<u8>)>,
        pool: &ArrayQueue<Vec<u8>>,
    ) {
        let mut still_pending = VecDeque::new();
        while let Some((pa, pkt)) = pending_udp.pop_front() {
            match socket.try_send_to(&pkt, pa) {
                Ok(_) => chunk_pool_push(pool, pkt),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    still_pending.push_back((pa, pkt));
                }
                Err(e) => {
                    tracing::debug!(peer = %pa, error = %e, "KCP UDP pending send error");
                    chunk_pool_push(pool, pkt);
                }
            }
        }
        *pending_udp = still_pending;
    }

    /// Flush a session's pending KCP output to the wire immediately.
    /// Shared by the Data handler (flush-on-write, matching kcp-go's
    /// flush-on-every-Write behavior) and the Flush handler (StartWorkConn
    /// ordering guarantee). No-op when the session is gone. Returns the
    /// number of output packets force_flush produced.
    async fn flush_session_output(&mut self, conv: u32, peer_addr: SocketAddr) -> usize {
        // Retry what the kernel refused earlier before adding this flush's
        // output, so the inline fallback keeps its own FIFO order.
        self.drain_pending_udp();
        let packets = if let Some(session) = self.sessions.get_mut(&(conv, peer_addr)) {
            let now_ms = self.start.elapsed().as_millis() as u32;
            match session.force_flush(now_ms) {
                Ok(pkts) => pkts,
                Err(e) => {
                    tracing::debug!(conv, error = %e, "KCP SOCKET: force_flush error");
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };
        let n = packets.len();
        Self::send_run(
            self.sender,
            &self.socket,
            &mut self.pending_udp,
            &self.datagram_pool,
            peer_addr,
            packets,
        );
        n
    }

    /// Extract (conv, peer_addr) key from a raw UDP packet.
    /// Plain KCP: conv is first 4 bytes (little-endian u32).
    /// FEC data shard: 6-byte header [seqid: u32 LE][flag: u16 LE], then
    ///   SIZE(2B) + raw KCP data; conv at offset 8 (skip 6B header + 2B SIZE).
    /// FEC parity shard: 6-byte header, no conv available → return (0, src);
    ///   routing handled by FEC fallback below.
    fn resolve_key(data: &[u8], src: SocketAddr) -> (u32, SocketAddr) {
        if data.len() >= 6 {
            let flag = u16::from_le_bytes([data[4], data[5]]);
            if flag == 0xf1 || flag == 0xf2 {
                // FEC packet: 6-byte header, no conv field.
                if flag == 0xf1 && data.len() >= 12 {
                    // Data shard: KCP conv at offset 8 (6B header + 2B SIZE).
                    let conv = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
                    if conv != 0 {
                        return (conv, src);
                    }
                }
                // Parity shard or short data shard: can't extract conv.
                return (0, src);
            }
        }
        if data.len() >= 4 {
            let conv = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
            return (conv, src);
        }
        (0, src)
    }
}

/// Datagrams per `recvmmsg` call when `UDP_GRO` is off.
const RECV_BATCH: usize = 32;

/// Slots per `recvmmsg` call when Linux `UDP_GRO` is active (each slot holds up
/// to one 64 KiB GRO super-packet, i.e. up to ~44 KCP datagrams per slot).
const GRO_RECV_BATCH: usize = 8;

/// Receive buffer size per slot when Linux `UDP_GRO` is active (64 KiB).
const DRIVER_GRO_BUF_SIZE: usize = 65_536;

/// Linux `SOL_UDP` option for UDP Generic Receive Offload (kernel >= 5.0).
#[cfg(target_os = "linux")]
const UDP_GRO: libc::c_int = 104;

/// Enable Linux `UDP_GRO` on `socket`. Returns `true` if the kernel accepted
/// the option (caller must then provide `DRIVER_GRO_BUF_SIZE` receive buffers).
#[cfg(target_os = "linux")]
fn enable_udp_gro(socket: &UdpSocket) -> bool {
    use std::os::fd::AsRawFd;

    let enable: libc::c_int = 1;
    // SAFETY: `enable` is a valid `c_int` and `socket` owns a live UDP fd.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_UDP,
            UDP_GRO,
            (&enable as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        true
    } else {
        tracing::debug!(
            error = %io::Error::last_os_error(),
            "KCP: UDP_GRO unsupported on this kernel, using standard recvmmsg"
        );
        false
    }
}

#[cfg(not(target_os = "linux"))]
fn enable_udp_gro(_socket: &UdpSocket) -> bool {
    false
}

/// Reusable scratch storage for `recvmmsg` / `recv_from`, allocated once per
/// driver loop instead of allocating 4 heap `Vec`s + zeroing 6 KiB per syscall.
struct RecvBatch {
    #[cfg(target_os = "linux")]
    gro_enabled: bool,
    #[cfg(target_os = "linux")]
    iovecs: [libc::iovec; RECV_BATCH],
    #[cfg(target_os = "linux")]
    names: [libc::sockaddr_storage; RECV_BATCH],
    #[cfg(target_os = "linux")]
    msgs: [libc::mmsghdr; RECV_BATCH],
    /// 8-byte-aligned control-message scratch buffers for `UDP_GRO` cmsgs.
    #[cfg(target_os = "linux")]
    cmsgs: [[u64; 8]; GRO_RECV_BATCH],
    /// Decoded `(slot_idx, byte_offset, byte_len, src)` tuples for this batch.
    out: Vec<(usize, usize, usize, SocketAddr)>,
}

// SAFETY: `RecvBatch` is owned exclusively by a single driver task. The raw
// pointers inside `iovecs` and `msgs` are freshly initialized from `slots` and
// `self.names`/`self.iovecs`/`self.cmsgs` immediately before each synchronous
// `recvmmsg` call and are never dereferenced across `.await` points.
unsafe impl Send for RecvBatch {}

impl RecvBatch {
    fn new(#[allow(unused_variables)] gro_enabled: bool) -> Self {
        Self {
            #[cfg(target_os = "linux")]
            gro_enabled,
            #[cfg(target_os = "linux")]
            iovecs: [libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            }; RECV_BATCH],
            // SAFETY: `sockaddr_storage` is a C POD; all-zero is valid.
            #[cfg(target_os = "linux")]
            names: unsafe { std::mem::zeroed() },
            // SAFETY: `mmsghdr` is a C POD; all-zero is a valid empty header.
            #[cfg(target_os = "linux")]
            msgs: unsafe { std::mem::zeroed() },
            #[cfg(target_os = "linux")]
            cmsgs: [[0u64; 8]; GRO_RECV_BATCH],
            out: Vec::with_capacity(64),
        }
    }
}

/// Receive every datagram (or GRO super-packet) the socket has queued, up to
/// `slots.len()`, writing `(slot_idx, offset, len, src)` into `batch.out` and
/// returning the number of kernel messages filled (`rc`).
#[cfg(target_os = "linux")]
fn recv_datagrams_into(
    socket: &UdpSocket,
    slots: &mut [Vec<u8>],
    batch: &mut RecvBatch,
) -> io::Result<usize> {
    use std::os::fd::AsRawFd;

    batch.out.clear();
    let max_slots = if batch.gro_enabled {
        GRO_RECV_BATCH
    } else {
        RECV_BATCH
    };
    let count = slots.len().min(max_slots);
    if count == 0 {
        return Ok(0);
    }
    let namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let cmsg_cap = std::mem::size_of::<[u64; 8]>();
    for (idx, slot) in slots.iter_mut().enumerate().take(count) {
        batch.iovecs[idx] = libc::iovec {
            iov_base: slot.as_mut_ptr().cast(),
            iov_len: slot.len(),
        };
        batch.msgs[idx].msg_hdr.msg_iov = std::ptr::addr_of_mut!(batch.iovecs[idx]);
        batch.msgs[idx].msg_hdr.msg_iovlen = 1;
        batch.msgs[idx].msg_hdr.msg_name = std::ptr::addr_of_mut!(batch.names[idx]).cast();
        batch.msgs[idx].msg_hdr.msg_namelen = namelen;
        if batch.gro_enabled {
            batch.msgs[idx].msg_hdr.msg_control = batch.cmsgs[idx].as_mut_ptr().cast();
            batch.msgs[idx].msg_hdr.msg_controllen = cmsg_cap as _;
        } else {
            batch.msgs[idx].msg_hdr.msg_control = std::ptr::null_mut();
            batch.msgs[idx].msg_hdr.msg_controllen = 0;
        }
        batch.msgs[idx].msg_hdr.msg_flags = 0;
        batch.msgs[idx].msg_len = 0;
    }
    // SAFETY: `batch` outlives the call and each `msg_hdr` points at its own
    // entry in `batch.iovecs`/`batch.names`/`batch.cmsgs`; the kernel writes at
    // most one message per slot, bounded by the slot's length.
    let rc = unsafe {
        libc::recvmmsg(
            socket.as_raw_fd(),
            batch.msgs.as_mut_ptr(),
            count as libc::c_uint,
            libc::MSG_DONTWAIT as _,
            std::ptr::null_mut(),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    for (idx, slot) in slots.iter().enumerate().take(rc as usize) {
        let len = (batch.msgs[idx].msg_len as usize).min(slot.len());
        let src = match socket_addr_from_storage(&batch.names[idx]) {
            Some(addr) => addr,
            None => continue,
        };
        let mut gso_size = 0usize;
        if batch.gro_enabled && batch.msgs[idx].msg_hdr.msg_controllen > 0 {
            // SAFETY: `msg_control` was populated by the kernel in `recvmmsg`
            // within `batch.cmsgs[idx]`; walk cmsgs with standard macros.
            unsafe {
                let mut cmsg = libc::CMSG_FIRSTHDR(&batch.msgs[idx].msg_hdr);
                while !cmsg.is_null() {
                    if (*cmsg).cmsg_level == libc::SOL_UDP && (*cmsg).cmsg_type == UDP_GRO {
                        gso_size =
                            std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<u16>()) as usize;
                        break;
                    }
                    cmsg = libc::CMSG_NXTHDR(&batch.msgs[idx].msg_hdr, cmsg);
                }
            }
        }
        if gso_size > 0 && gso_size < len {
            let mut off = 0usize;
            while off < len {
                let seg_len = (len - off).min(gso_size);
                batch.out.push((idx, off, seg_len, src));
                off += seg_len;
            }
        } else {
            batch.out.push((idx, 0, len, src));
        }
    }
    Ok(rc as usize)
}

#[cfg(not(target_os = "linux"))]
fn recv_datagrams_into(
    socket: &UdpSocket,
    slots: &mut [Vec<u8>],
    batch: &mut RecvBatch,
) -> io::Result<usize> {
    batch.out.clear();
    let limit = slots.len().min(RECV_BATCH);
    for (idx, slot) in slots.iter_mut().enumerate().take(limit) {
        match socket.try_recv_from(slot) {
            Ok((len, src)) => batch.out.push((idx, 0, len, src)),
            Err(e) if batch.out.is_empty() => return Err(e),
            Err(_) => break,
        }
    }
    Ok(batch.out.len())
}

#[cfg(test)]
fn recv_datagrams(
    socket: &UdpSocket,
    slots: &mut [Vec<u8>],
) -> io::Result<Vec<(usize, usize, SocketAddr)>> {
    let mut batch = RecvBatch::new(false);
    recv_datagrams_into(socket, slots, &mut batch)?;
    Ok(batch
        .out
        .into_iter()
        .map(|(slot, _off, len, src)| (slot, len, src))
        .collect())
}

/// Writes coalesced into one flush in the driver's write arm.
const WRITE_BATCH: usize = 4;

/// Rounds (syscalls) one wakeup may drain before the driver returns to its
/// `select!`.
///
/// Without a bound, a peer that keeps the receive queue full would keep this
/// task inside the receive arm and starve the tick (KCP `update`, ACKs,
/// retransmits) and the write arms — the same starvation the readiness bug in
/// `drain_recv` caused, by another route. Four rounds still amortise the
/// syscall over up to `4 * RECV_BATCH` datagrams.
const MAX_DRAIN_ROUNDS: usize = 4;

/// Whether the driver should issue another receive syscall in this wakeup.
///
/// A short batch means the socket is drained; the round bound keeps a
/// persistently full queue from starving the other arms of the `select!`.
fn another_drain_round(got: usize, count: usize, rounds_done: usize) -> bool {
    got >= count && rounds_done < MAX_DRAIN_ROUNDS
}

/// Decode a `sockaddr_storage` filled by the kernel into a `SocketAddr`.
#[cfg(target_os = "linux")]
fn socket_addr_from_storage(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            let addr = {
                // SAFETY: `ss_family` says the storage holds a `sockaddr_in`;
                // the read is bounded by the storage's own size and only
                // scalar fields (address, port) are touched.
                unsafe { &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() }
            };
            let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
            Some(SocketAddr::new(ip.into(), u16::from_be(addr.sin_port)))
        }
        libc::AF_INET6 => {
            // SAFETY: `ss_family` says the storage holds a `sockaddr_in6`; the
            // read is bounded by the storage's own size and only scalar fields
            // (address, port) are touched.
            let addr = unsafe {
                &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
            };
            let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
            // Keep the scope id: a link-local peer is only addressable (and
            // only matches its registered session) with it.
            Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                ip,
                u16::from_be(addr.sin6_port),
                0,
                addr.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

#[cfg(all(test, target_os = "linux"))]
mod batch_tests;

#[cfg(test)]
mod drain_tests;

#[cfg(test)]
mod recv_batch_tests;

#[cfg(test)]
mod tests;
