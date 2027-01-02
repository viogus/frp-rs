//! KCP session — per-conversation KCP state machine with optional FEC.
//!
//! FEC wire format matches Go kcp-go (xtaci/kcp-go v5):
//!   | FEC SEQID(4B LE) | FEC TYPE(2B LE) | SIZE(2B LE) | PAYLOAD |
//!
//! SIZE = 2 + len(PAYLOAD) (matches Go's `len(b[payloadOffset:])`).
//! FEC is inter-packet: dataShards consecutive KCP output packets form one
//! RS group; parity shards are generated from the equal-length RS blocks.
//!
//! XOR encryption (`kcp_compat::XorBlock`) is NOT needed for Go frp compat —
//! Go frp (`pkg/util/net/kcp.go`) passes `nil` for the blockCrypt parameter in
//! both `kcp.ListenWithOptions()` and `kcp.NewConn3()`, meaning NO KCP-level
//! encryption is used. The `kcp_compat::XorBlock` code is unused unless frp-rs
//! adds a proprietary KCP encryption extension.

use std::collections::HashMap;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use crossbeam_queue::ArrayQueue;
use tokio::sync::{mpsc, Notify};

use super::config::{KcpConfig, KCP_WIRE_OVERHEAD};
use super::protocol::{Error as KcpError, Kcp, KCP_WND_RCV};
use super::socket::{chunk_pool_pop, chunk_pool_push, CHUNK_POOL_CAP, KCP_SND_BACKLOG_THRESHOLD};
use crate::kcp_compat::Fec;

/// FEC wire header size (SEQID 4B + TYPE 2B) before the per-shard SIZE(2B)
/// field. `pub(crate)` so `kcp/config.rs` can compute the MTU clamp bound
/// (a full-MTU segment + this overhead + SIZE must fit the driver's fixed
/// recv buffer).
pub(crate) const FEC_HEADER_SIZE: usize = 6;
const TYPE_DATA: u16 = 0xf1;
const TYPE_PARITY: u16 = 0xf2;
const MAX_SHARD_SETS: usize = 3;
/// Max recycled FEC receive shard buffers kept in the session-private free
/// list (single-threaded driver-owned, zero atomics, zero contention with
/// `datagram_pool`).
const FEC_RX_POOL_CAP: usize = 32;
/// Max capacity retained in `fec_rx_pool` (4 KiB, well above max wire MTU
/// 1500 B). Jumbo datagrams are dropped on retire instead of pinning 64 KiB
/// buffers in the free list.
const FEC_RX_BUF_MAX_CAP: usize = 4096;
/// Max recycled outer `ShardGroup::shards` slot vectors kept per session.
const FEC_GROUP_POOL_CAP: usize = 4;
/// kcp-go `fecExpire` (fec.go, ms): a shard that sits in the FEC decoder
/// longer than this is treated as stale residue and dropped by the time-based
/// continuity check (`fecDecoder.decode()` timeout policy, applied on every
/// incoming packet). Mirrored here per shard group: a group that receives no
/// shard for this long is discarded even if it never filled to data_shards
/// (partial group after extreme reordering / a long silent period).
const FEC_GROUP_EXPIRE_MS: u64 = 60_000;

struct ShardGroup {
    shards: Vec<Option<Vec<u8>>>,
    received_count: usize,
    /// Monotonic millisecond timestamp (session FEC clock) of the last shard
    /// received into this group — mirrors kcp-go's `fecElement.ts`.
    last_active_ms: u64,
}

/// Writer that collects each `write_all` call as a separate packet.
///
/// `drain()` replaces the internal Vec with a fresh pre-allocated one so that
/// `write()` calls between drains don't reallocate the outer Vec on every push.
///
/// frp-rs patch (F3): each KCP output datagram is drawn from a buffer pool
/// instead of a fresh `to_vec()` — a 64 KiB bridge write over KCP costs ~48
/// segment allocs in `Kcp::send` plus ~48 datagram allocs here; the datagram
/// side drops to pool pops. The pool is the socket's shared `chunk_pool`: the
/// sender returns a datagram to it after the send finishes (the pool worker on
/// the normal path, the driver on the inline fallback; terminal states only — a
/// queued datagram stays in `pending_udp` until sent), and `KcpStream` write
/// chunks cycle through the same pool. Best-effort like every pool in this
/// codebase: a full pool just allocates fresh.
///
/// FEC sessions (`fec_prefix = KCP_WIRE_OVERHEAD`) reserve the full FEC wire
/// prefix ahead of the segment: the payload is written at offset 8 with bytes
/// 0..8 blank, and `fec_encode_output` patches the SEQID/TYPE/SIZE prefix in
/// place — the pooled chunk itself becomes the FEC datagram (no second wire
/// Vec per datagram, and the chunk keeps cycling through the pool after the
/// driver sends it). Non-FEC sessions write at offset 0 with `fec_prefix = 0`,
/// byte-identical to the pre-headroom layout.
struct KcpWriter {
    packets: Vec<Vec<u8>>,
    pool: Arc<ArrayQueue<Vec<u8>>>,
    /// Bytes reserved before each KCP segment: `KCP_WIRE_OVERHEAD` when FEC
    /// is enabled, 0 otherwise.
    fec_prefix: usize,
}

/// Typical number of KCP output packets per tick. Pre-allocating avoids
/// repeated reallocation of the outer Vec during the `write()` flush loop.
const PACKET_POOL_CAPACITY: usize = 64;
const BATCH_POOL_CAP: usize = 256;
const BATCH_POOL_MAX_VEC_CAP: usize = 512;
static BATCH_POOL: OnceLock<ArrayQueue<Vec<Vec<u8>>>> = OnceLock::new();

fn batch_pool() -> &'static ArrayQueue<Vec<Vec<u8>>> {
    BATCH_POOL.get_or_init(|| ArrayQueue::new(BATCH_POOL_CAP))
}

pub(crate) fn batch_pool_pop() -> Vec<Vec<u8>> {
    batch_pool()
        .pop()
        .unwrap_or_else(|| Vec::with_capacity(PACKET_POOL_CAPACITY))
}

pub(crate) fn batch_pool_push(mut batch: Vec<Vec<u8>>) {
    if batch.capacity() == 0 || batch.capacity() > BATCH_POOL_MAX_VEC_CAP {
        return;
    }
    batch.clear();
    let _ = batch_pool().push(batch);
}

impl KcpWriter {
    fn new(pool: Arc<ArrayQueue<Vec<u8>>>, fec_prefix: usize) -> Self {
        Self {
            packets: batch_pool_pop(),
            pool,
            fec_prefix,
        }
    }

    fn drain(&mut self) -> Vec<Vec<u8>> {
        // Skip the 64-element Vec allocation on idle ticks (100 ticks/s per
        // idle session would otherwise allocate and immediately drop ~1.5 KiB).
        if self.packets.is_empty() {
            return Vec::new();
        }
        // Replace current batch with a pooled pre-allocated Vec.
        // The old batch is returned; the new Vec starts with capacity >= 64,
        // ready for the next KCP tick's output without reallocation.
        std::mem::replace(&mut self.packets, batch_pool_pop())
    }
}

impl Write for KcpWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // frp-rs patch (F3): reuse a pooled datagram buffer instead of a
        // fresh `to_vec()` per KCP output packet. The driver returns the
        // buffer to the pool after `try_send_to`.
        let mut out = chunk_pool_pop(&self.pool, buf.len() + self.fec_prefix);
        out.clear();
        if self.fec_prefix > 0 {
            // Blank prefix; `fec_encode_output` patches SEQID/TYPE/SIZE in
            // place before the chunk is sent.
            crate::buffer_pool::extend_zeroes(&mut out, self.fec_prefix);
        }
        out.extend_from_slice(buf);
        self.packets.push(out);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub struct KcpSession {
    conv: u32,
    _peer_addr: std::net::SocketAddr,
    kcp: Kcp<KcpWriter>,
    fec: Option<Fec>,
    config: KcpConfig,
    fec_seqid: u32,
    /// Received FEC shard groups, keyed by shard_begin (seqid - seqid % total).
    shard_groups: HashMap<u32, ShardGroup>,
    /// Session-private, single-threaded free list of FEC receive shard buffers.
    /// Avoids cross-thread atomic CAS contention with `self.pool`
    /// (`datagram_pool`, shared with `frp-kcp-send` and `KcpStream::poll_read`).
    fec_rx_pool: Vec<Vec<u8>>,
    /// Session-private free list of `ShardGroup::shards` outer Vecs.
    fec_group_pool: Vec<Vec<Option<Vec<u8>>>>,
    /// Monotonic clock used for FEC group expiry (ms since session creation).
    fec_clock_base: std::time::Instant,
    /// Clock override: when set, `fec_now_ms()` returns it instead of the
    /// real clock, so tests can simulate long silent gaps deterministically.
    fec_clock_override: Option<u64>,
    read_tx: mpsc::Sender<Vec<u8>>,
    /// Read-side buffer pool (M4): shared with KcpWriter and the owning
    /// KcpSocket/KcpStream via `with_chunk_pool`. `recv_and_push` pops a
    /// pooled buffer for each delivered KCP message (mirroring how the send
    /// side pops datagram buffers) and the stream returns the buffer once
    /// fully consumed — the per-message `Vec::with_capacity` + drop churn
    /// is gone. `KcpSession::new`'s private pool is never refilled, so
    /// those sessions degrade to one fresh alloc per message, identical to
    /// the pre-pool behavior.
    pool: Arc<ArrayQueue<Vec<u8>>>,
    /// Driver-clock ms of the last successfully processed inbound packet
    /// (stamped by the KcpSocket driver on every input() success; 0 before
    /// the first). Feeds the accepted-session idle reaper (M11): a session
    /// whose read channel has closed and which stays silent past
    /// ACCEPTED_SESSION_REAP_GRACE_MS is removed by the tick arm.
    last_rx_ms: u32,
    /// Start of the current payload-activity window (driver clock, ms).
    data_window_start_ms: u32,
    /// Payload bytes received since `data_window_start_ms`.
    data_window_bytes: u32,
    /// Driver-clock ms of the last window probe this session sent (0: none).
    probe_sent_ms: u32,
    /// Consecutive window probes the peer has not answered. Reset by any
    /// inbound packet, so a single `IKCP_CMD_WINS` verdict clears it.
    probes_unanswered: u32,
    shutdown: bool,
    /// Frame that couldn't be delivered to the read channel on the previous
    /// tick because the channel was full. Must be flushed before consuming
    /// additional KCP data — the sender already ACK'd the lost frame and
    /// retransmission will NOT recover it.
    pending_read: Option<Vec<u8>>,
    /// Inter-packet FEC: pending data shard RS payloads (SIZE + raw KCP data).
    /// Reusable data-shard buffers accumulated for the current FEC group.
    /// Pre-allocated with `data_shards` slots when FEC is enabled; `pending_shard_count`
    /// tracks how many slots are populated so each group incurs zero heap allocations.
    pending_shards: Vec<Vec<u8>>,
    /// Number of populated slots in `pending_shards` (`0..=config.data_shards`).
    pending_shard_count: usize,
    /// Bytes held back because they do not fill a whole KCP segment.
    ///
    /// `send_carry` sends only whole `mss`-sized segments and keeps the
    /// remainder here, so the next write tops it up instead of starting a
    /// new, short segment. Without this every bridge write ends with a
    /// partial segment: at a 16 KiB write against a 1376-byte mss that is
    /// 12 segments where 11.9 would do: one short tail per write, ~5% more
    /// segments than the payload needs, and the tail also drags the average
    /// payload per segment below mss.
    ///
    /// Bounded by `mss - 1` bytes in the worst case (anything smaller is
    /// flushed by the 10 ms tick or by an explicit flush).
    carry: Vec<u8>,
    /// Max RS payload length in current pending group.
    pending_max_size: usize,
    /// Set to false when the session is removed from the KcpSocket driver.
    /// KcpStream checks this on poll_write/poll_read to fail fast instead of
    /// silently dropping data.
    alive: Arc<AtomicBool>,
    /// Shared with KcpStream. Mirrors `Kcp::wait_snd()` (snd_buf + snd_queue
    /// segment count). Poll_write gates on this so a stalled peer (remote
    /// window 0, never ACKing) cannot make the send queue grow without bound.
    /// Reconciliated after every send/input/update/force_flush (single-threaded
    /// driver, so store is safe); on crossing the threshold downward, waiters
    /// blocked in poll_write are woken via `snd_notify` (notify_one).
    snd_backlog: Arc<AtomicUsize>,
    /// Woken by reconcile_snd_backlog when snd_backlog drains below
    /// KCP_SND_BACKLOG_THRESHOLD, and by mark_dead when the session is
    /// removed. Shares the KcpStream::backpressure_fut slot with the
    /// write-channel backlog Notify.
    snd_notify: Arc<Notify>,
    /// Reusable output packet Vec. Pre-allocated with PACKET_POOL_CAPACITY,
    /// cleared and filled each update/force_flush call to avoid per-call allocation.
    packets: Vec<Vec<u8>>,
}

impl KcpSession {
    /// Create a session with a private datagram buffer pool. Used where no
    /// shared socket pool is in play (unit tests, `XtcpP2pStream`); the pool
    /// is a harmless cache — never refilled, it degrades to one fresh alloc
    /// per datagram, identical to the pre-pool `to_vec()` behavior.
    pub fn new(
        conv: u32,
        peer_addr: std::net::SocketAddr,
        config: KcpConfig,
        read_tx: mpsc::Sender<Vec<u8>>,
    ) -> Self {
        Self::with_chunk_pool(
            conv,
            peer_addr,
            config,
            read_tx,
            Arc::new(ArrayQueue::new(CHUNK_POOL_CAP)),
        )
    }

    /// Create a session whose KCP output datagrams AND delivered-message
    /// buffers are drawn from `chunk_pool` (F3 send side; M4 read side).
    /// The driver uses this for sessions on its socket, sharing the
    /// socket's `chunk_pool` so datagrams are recycled across ticks (sent
    /// packets are pushed back by `send_udp_packet`/`drain_pending_udp`)
    /// and delivered messages are recycled once the owning `KcpStream`
    /// fully consumes them. Callers without a shared pool use [`Self::new`].
    pub fn with_chunk_pool(
        conv: u32,
        peer_addr: std::net::SocketAddr,
        mut config: KcpConfig,
        read_tx: mpsc::Sender<Vec<u8>>,
        chunk_pool: Arc<ArrayQueue<Vec<u8>>>,
    ) -> Self {
        let fec = if config.data_shards > 0 && config.parity_shards > 0 {
            // FEC data shards are capped at 256 by the GF(2^8) Vandermonde
            // field (Fec::new clamps internally); clamp the session's copy
            // too so the send path (shard counting in update/force_flush)
            // matches the codec instead of asserting in encode_parity at
            // runtime for oversized configs.
            config.data_shards = config.data_shards.min(256);
            Some(Fec::new(config.data_shards, config.parity_shards))
        } else {
            None
        };

        let writer = KcpWriter::new(
            chunk_pool.clone(),
            if fec.is_some() { KCP_WIRE_OVERHEAD } else { 0 },
        );
        let mut kcp = if config.stream {
            Kcp::new_stream(conv, writer)
        } else {
            Kcp::new(conv, writer)
        };
        kcp.set_mtu(config.mtu).ok();
        kcp.set_wndsize(config.wnd_size.0, config.wnd_size.1);
        kcp.set_nodelay(
            config.nodelay.nodelay,
            config.nodelay.interval,
            config.nodelay.resend,
            config.nodelay.nc,
        );
        // Retransmission bound before the driver declares the session dead
        // (kcp-go's `dead_link`). The config layer refuses anything below
        // `KCP_DEAD_LINK_MIN`, because the first transmission already consumes
        // one count; the clamp here is the second line of defence.
        kcp.set_maximum_resend_times(config.dead_link.max(crate::KCP_DEAD_LINK_MIN));

        // Go frp (kcp-go) calls SetACKNoDelay(false) on its KCP sessions.
        // Our in-tree KCP implementation does not expose a set_ack_no_delay
        // API; its default behavior is equivalent to ACKNoDelay=false (ACKs
        // are accumulated in acklist and flushed on the next tick rather than
        // sent immediately) — no action needed.

        let has_fec = fec.is_some();
        let alive = Arc::new(AtomicBool::new(true));
        let pending_shards = if has_fec {
            (0..config.data_shards)
                .map(|_| Vec::with_capacity(config.mtu + 2))
                .collect()
        } else {
            Vec::new()
        };

        Self {
            conv,
            _peer_addr: peer_addr,
            kcp,
            fec,
            config,
            fec_seqid: 0,
            shard_groups: HashMap::new(),
            fec_rx_pool: Vec::new(),
            fec_group_pool: Vec::new(),
            fec_clock_base: std::time::Instant::now(),
            fec_clock_override: None,
            read_tx,
            pool: chunk_pool,
            last_rx_ms: 0,
            probe_sent_ms: 0,
            probes_unanswered: 0,
            data_window_start_ms: 0,
            data_window_bytes: 0,
            shutdown: false,
            pending_read: None,
            pending_shards,
            pending_shard_count: 0,
            carry: Vec::new(),
            pending_max_size: 0,
            alive,
            snd_backlog: Arc::new(AtomicUsize::new(0)),
            snd_notify: Arc::new(Notify::new()),
            packets: if has_fec {
                batch_pool_pop()
            } else {
                Vec::new()
            },
        }
    }

    /// Handles for KcpStream: the shared send-queue backlog counter and the
    /// Notify that wakes a poll_write task blocked on it. The stream gates on
    /// `snd_backlog >= KCP_SND_BACKLOG_THRESHOLD` and waits on `snd_notify`.
    pub fn snd_backlog_handle(&self) -> (Arc<AtomicUsize>, Arc<Notify>) {
        (self.snd_backlog.clone(), self.snd_notify.clone())
    }

    /// Refresh the shared send-queue backlog counter from `Kcp::wait_snd()`.
    /// Called after every operation that can change `snd_buf`/`snd_queue`
    /// (send adds, input ACKs remove; flush just moves between the two).
    /// Notifies a blocked poll_write only on the over→under crossing. Uses
    /// `notify_one()` rather than `notify_waiters()` to close the lost-wakeup
    /// race: poll_write may load `snd_backlog >= threshold`, then the driver
    /// crosses below the threshold and notifies before poll_write registers
    /// its waiter via `notified_owned()` — `notify_waiters()` does not store a
    /// permit, so that notification is lost and the writer stays parked even
    /// though the queue has drained. `notify_one()` stores a permit when no
    /// waiter is registered, which the just-registered waiter consumes
    /// immediately. There is no busy-loop risk: we only notify on the crossing
    /// (at which point the queue is already under the threshold, so a stored
    /// permit merely makes poll_write re-check the gate once and proceed);
    /// while the queue stays full there is no crossing and no notification.
    fn reconcile_snd_backlog(&mut self) {
        let len = self.kcp.wait_snd();
        let prev = self.snd_backlog.swap(len, Ordering::Relaxed);
        if prev >= KCP_SND_BACKLOG_THRESHOLD && len < KCP_SND_BACKLOG_THRESHOLD {
            self.snd_notify.notify_one();
        }
    }

    #[cfg(test)]
    pub fn conv(&self) -> u32 {
        self.conv
    }

    /// Segments still waiting to be sent (`snd_buf + snd_queue`). The dial
    /// driver's self-exit check uses this: a dropped stream must not kill the
    /// driver while unacked data is still in flight (write_all → shutdown →
    /// drop completes in milliseconds, long before the peer ACKs a full
    /// window's worth of segments).
    pub fn wait_snd(&self) -> usize {
        self.kcp.wait_snd()
    }

    /// Whether the driver should probe this session for liveness now.
    ///
    /// A session with nothing in flight cannot reach the retransmission
    /// bound, so a peer that vanished while the tunnel was idle is noticed
    /// only when the application next writes. The probe is a KCP window
    /// request (`IKCP_CMD_WASK`), answered by `IKCP_CMD_WINS`; the answer
    /// arrives through the normal receive path, so liveness needs no new
    /// message on the wire.
    ///
    /// The gate is "nothing in flight", not "nothing waiting to be sent":
    /// data parked in `snd_queue` behind a zero peer window never reaches
    /// the wire, so `wait_snd() > 0` there and the retransmission bound can
    /// never fire. Probing on an empty `snd_buf` covers that state too,
    /// which is why this checks in-flight segments rather than `wait_snd`.
    pub fn should_probe(&self, driver_clock_ms: u32) -> bool {
        self.should_probe_with_interval(driver_clock_ms, crate::kcp::socket::PROBE_IDLE_MS)
    }

    pub(crate) fn should_probe_with_interval(
        &self,
        driver_clock_ms: u32,
        probe_idle_ms: u32,
    ) -> bool {
        self.config.liveness_probe
            && self.kcp.in_flight() == 0
            && driver_clock_ms.wrapping_sub(self.last_rx_ms) >= probe_idle_ms
            && driver_clock_ms.wrapping_sub(self.probe_sent_ms) >= probe_idle_ms
    }

    /// Queue one window request and count it as unanswered until a datagram
    /// arrives. Called right before `update()`, whose flush emits the probe.
    pub fn request_probe(&mut self, driver_clock_ms: u32) {
        self.kcp.request_window_probe();
        self.probe_sent_ms = driver_clock_ms;
        self.probes_unanswered = self.probes_unanswered.saturating_add(1);
    }

    /// Whether the peer has missed enough probes to be declared dead.
    ///
    /// The bound is counted in probes rather than milliseconds so the
    /// interval stays the driver's (`PROBE_IDLE_MS`) and a session that
    /// answers slowly is not killed for being slow — only for silence.
    ///
    /// The last probe must also have had its own interval to be answered:
    /// without that, the count reaches the bound on the tick *after* the one
    /// that sends the final `WASK`, so the answer can never arrive — which
    /// makes the documented tolerance a lie and costs a premature reconnect
    /// whenever one answer is slow.
    pub fn probe_expired(&self, driver_clock_ms: u32) -> bool {
        self.probe_expired_with_interval(driver_clock_ms, crate::kcp::socket::PROBE_IDLE_MS)
    }

    pub(crate) fn probe_expired_with_interval(
        &self,
        driver_clock_ms: u32,
        probe_idle_ms: u32,
    ) -> bool {
        self.probes_unanswered >= crate::kcp::socket::PROBE_MAX_UNANSWERED
            && driver_clock_ms.wrapping_sub(self.probe_sent_ms) >= probe_idle_ms
    }

    /// Window the driver currently has this session at, in segments.
    ///
    /// The driver autotunes this by load (see `socket::desired_window`), so it
    /// can differ from `KcpConfig::wnd_size`.
    pub fn rcv_wnd(&self) -> u16 {
        self.kcp.rcv_wnd()
    }

    /// Window this session may keep in flight, in segments.
    pub fn snd_wnd(&self) -> u16 {
        self.kcp.snd_wnd()
    }

    /// Apply the driver's load-tuned window: both how much this session may
    /// advertise (receive) and how much it may keep in flight (send).
    ///
    /// The send side has to follow, or the configured cap alone would let a
    /// busy server keep `MAX(wnd_size)` segments in flight per session — the
    /// exact configuration that was measured to cost four flows ~25% of their
    /// throughput. `Kcp` clamps both to its own minimums.
    pub fn set_window(&mut self, wnd: u16) {
        self.kcp.set_wndsize(wnd, wnd);
    }

    /// Common FEC encode logic for both update() and force_flush().
    /// Processes output packets through FEC encoding (if enabled), or returns
    /// them directly if FEC is disabled.
    fn fec_encode_output(&mut self, mut output: Vec<Vec<u8>>) -> io::Result<Vec<Vec<u8>>> {
        self.packets.clear();
        if let Some(ref fec) = self.fec {
            for mut raw in output.drain(..) {
                // `raw` is the pooled chunk KcpWriter filled with the KCP
                // segment at offset KCP_WIRE_OVERHEAD (bytes 0..8 blank — see
                // KcpWriter::fec_prefix). Patch the FEC wire prefix in place
                // (layout per the module header: SEQID(4B LE) | TYPE(2B LE) |
                // SIZE(2B LE) | KCP segment) so the pooled chunk ITSELF is
                // the data-shard datagram: no per-datagram rs_data Vec, no
                // fresh wire Vec, and the chunk cycles back to the pool after
                // the driver sends it (previously the drained chunk was
                // dropped here and the datagram was a throwaway allocation).
                let payload_len = raw.len() - KCP_WIRE_OVERHEAD;
                raw[0..4].copy_from_slice(&self.fec_seqid.to_le_bytes());
                raw[4..6].copy_from_slice(&TYPE_DATA.to_le_bytes());
                // SIZE = 2 + payload len, matching Go's
                // len(b[payloadOffset:]) — raw[6..] now IS the RS payload.
                raw[6..8].copy_from_slice(&(2u16 + payload_len as u16).to_le_bytes());
                self.fec_seqid = self.fec_seqid.wrapping_add(1);

                let rs_len = raw.len() - FEC_HEADER_SIZE;
                let n = self.config.data_shards;
                let p = self.config.parity_shards;
                let is_group_complete = self.pending_shard_count + 1 == n;

                if !is_group_complete {
                    // Buffer for parity generation into a pre-allocated reusable
                    // slot (zero heap allocation per data shard). The parity-input
                    // row (SIZE + payload = raw[6..]) must outlive the datagram
                    // because the chunk is sent and recycled this tick while the
                    // RS group completes once `data_shards` have accumulated.
                    let slot = &mut self.pending_shards[self.pending_shard_count];
                    slot.clear();
                    slot.extend_from_slice(&raw[FEC_HEADER_SIZE..]);
                    self.pending_shard_count += 1;
                    self.pending_max_size = self.pending_max_size.max(rs_len);
                    self.packets.push(raw);
                } else {
                    // Final data shard of the FEC group: emit it BEFORE parity
                    // shards (identical wire order), and when it already meets
                    // `max_size` (the common full-MTU case), borrow `&raw[6..]`
                    // directly out of `self.packets` instead of copying it into
                    // `pending_shards[n - 1]`.
                    let max_size = self.pending_max_size.max(rs_len);
                    for shard in &mut self.pending_shards[..n - 1] {
                        crate::buffer_pool::pad_zeroes_to(shard, max_size);
                    }
                    let last_in_place = rs_len == max_size;
                    if !last_in_place {
                        let slot = &mut self.pending_shards[n - 1];
                        slot.clear();
                        slot.extend_from_slice(&raw[FEC_HEADER_SIZE..]);
                        crate::buffer_pool::pad_zeroes_to(slot, max_size);
                    }
                    let last_data_idx = self.packets.len();
                    self.packets.push(raw);

                    // Allocate pooled output buffers with 6-byte FEC header +
                    // zeroed `max_size` parity payload, then encode directly
                    // into them.
                    let start_idx = self.packets.len();
                    for _ in 0..p {
                        let mut packet = chunk_pool_pop(&self.pool, FEC_HEADER_SIZE + max_size);
                        packet.clear();
                        packet.extend_from_slice(&self.fec_seqid.to_le_bytes());
                        packet.extend_from_slice(&TYPE_PARITY.to_le_bytes());
                        debug_assert_eq!(packet.len(), FEC_HEADER_SIZE);
                        crate::buffer_pool::extend_zeroes(&mut packet, max_size);
                        self.packets.push(packet);
                        self.fec_seqid = self.fec_seqid.wrapping_add(1);
                    }

                    let (data_part, parity_part) = self.packets.split_at_mut(start_idx);
                    let last_slice: &[u8] = if last_in_place {
                        &data_part[last_data_idx][FEC_HEADER_SIZE..]
                    } else {
                        self.pending_shards[n - 1].as_slice()
                    };

                    // Fast stack-slice path for standard configs (e.g. 10+3).
                    if n <= 16 && p <= 8 {
                        let mut shard_refs: [&[u8]; 16] = [&[]; 16];
                        for (i, s) in self.pending_shards[..n - 1].iter().enumerate() {
                            shard_refs[i] = s.as_slice();
                        }
                        shard_refs[n - 1] = last_slice;
                        let mut parity_refs: [&mut [u8]; 8] = Default::default();
                        for (i, pkt) in parity_part[..p].iter_mut().enumerate() {
                            parity_refs[i] = &mut pkt[FEC_HEADER_SIZE..];
                        }
                        fec.encode_parity_into(&shard_refs[..n], &mut parity_refs[..p]);
                    } else {
                        let mut shard_refs: Vec<&[u8]> = Vec::with_capacity(n);
                        shard_refs.extend(self.pending_shards[..n - 1].iter().map(Vec::as_slice));
                        shard_refs.push(last_slice);
                        let mut parity_refs: Vec<&mut [u8]> = parity_part[..p]
                            .iter_mut()
                            .map(|pkt| &mut pkt[FEC_HEADER_SIZE..])
                            .collect();
                        fec.encode_parity_into(&shard_refs, &mut parity_refs);
                    }

                    self.pending_shard_count = 0;
                    self.pending_max_size = 0;
                }
            }
            batch_pool_push(output);
            if self.packets.is_empty() {
                Ok(Vec::new())
            } else {
                Ok(std::mem::replace(&mut self.packets, batch_pool_pop()))
            }
        } else {
            // Non-FEC path: return output directly without going through
            // self.packets. KcpWriter used fec_prefix = 0 for this session,
            // so the chunks are plain KCP segments at offset 0.
            Ok(output)
        }
    }

    /// Called by driver on each tick. Updates KCP clock, returns output packets.
    /// `now_ms` is a monotonic millisecond timestamp.
    pub fn update(&mut self, now_ms: u32) -> io::Result<Vec<Vec<u8>>> {
        if self.shutdown {
            return Ok(Vec::new());
        }
        self.kcp.update(now_ms).map_err(io::Error::other)?;
        // flush() may have drained snd_queue into snd_buf (or, under window 0,
        // left it untouched); keep the shared backlog counter in sync.
        self.reconcile_snd_backlog();

        let output = self.kcp.output_mut().drain();
        if output.is_empty() {
            return Ok(Vec::new());
        }

        tracing::trace!(
            conv = self.conv,
            output_count = output.len(),
            fec_avail = self.fec.is_some(),
            "KCP SESSION: update produced {} output packets",
            output.len()
        );
        self.fec_encode_output(output)
    }

    /// Enqueue data to send via KCP. The payload is borrowed (the KCP
    /// segmentation copies each byte into its segments), so the caller
    /// retains ownership and can recycle the buffer — KcpStream's pooled
    /// write chunks rely on this.
    pub fn send(&mut self, data: impl AsRef<[u8]>) -> io::Result<usize> {
        let n = self.kcp.send(data.as_ref()).map_err(io::Error::other)?;
        // send() grew snd_queue; refresh the shared backlog counter so a
        // poll_write blocked on it can re-evaluate.
        self.reconcile_snd_backlog();
        Ok(n)
    }

    /// Send a buffer that may exceed the single-send window limit.
    ///
    /// `kcp.send` rejects one buffer larger than the send window
    /// (`KCP_WND_RCV` = 128 segments); callers with big buffers must split.
    /// This splits by the exact window bound (`(KCP_WND_RCV - 1) * mss`
    /// bytes per piece), so every piece passes the gate. Two callers:
    /// the socket driver's write path (`socket.rs` — a single
    /// `WriteRequest::Data` chunk may exceed one window, and `send` would
    /// drop it AFTER poll_write already claimed the bytes), and the
    /// XtcpP2pStream HWM drain (a high-water-parked writer can accumulate
    /// up to PENDING_SEND_HIGH_WATER + one write chunk while the drain is
    /// stalled — the pre-fix code handed the whole buffer to `send`, a
    /// burst bigger than ~176 KiB that killed the link with
    /// `UserBufTooBig` instead of recovering).
    pub fn send_chunked(&mut self, data: &[u8]) -> io::Result<usize> {
        let mss = self.kcp.mss();
        let window = ((KCP_WND_RCV as usize).saturating_sub(1)) * mss.max(1);
        let mut sent = 0;
        for chunk in data.chunks(window) {
            sent += self.send(chunk)?;
        }
        Ok(sent)
    }

    /// Queue `data`, holding back a trailing partial segment.
    ///
    /// Sends only whole `mss`-sized segments and keeps the remainder in
    /// `self.carry`, so the next write tops it up instead of starting a
    /// short segment. Every bridge write ends on a chunk boundary that is
    /// almost never a segment boundary (a 16 KiB read is 12.4 segments), so
    /// without this each write wastes one segment: the measured payload was
    /// 1,244 bytes per segment against an mss of 1,326.
    ///
    /// Returns `Ok(true)` when a flush has something to send: either a whole
    /// segment was queued, or a write smaller than one segment was sent
    /// straight through (the interactive path, which adds no latency but also
    /// does not fill a segment). Returns `Ok(false)` only when the bytes were
    /// held back in the carry and nothing was queued.
    pub fn send_carry(&mut self, data: &[u8]) -> io::Result<bool> {
        let mss = self.kcp.mss().max(1);
        if data.is_empty() {
            return Ok(false);
        }
        if self.carry.is_empty() {
            if data.len() < mss {
                self.send_chunked(data)?;
                return Ok(true);
            }
            let full = (data.len() / mss) * mss;
            self.send_chunked(&data[..full])?;
            self.carry.extend_from_slice(&data[full..]);
            return Ok(true);
        }

        // `self.carry` holds a trailing partial segment (< mss). Top up ONLY
        // `need` bytes to complete that single segment, then pass the middle
        // full-MSS runs of `data` directly to `send_chunked` without copying
        // the entire 64 KiB payload through `self.carry`.
        let need = mss.saturating_sub(self.carry.len());
        if data.len() < need {
            self.carry.extend_from_slice(data);
            return Ok(false);
        }

        self.carry.extend_from_slice(&data[..need]);
        let mut buf = std::mem::take(&mut self.carry);
        let carry_full = (buf.len() / mss) * mss;
        if let Err(e) = self.send_chunked(&buf[..carry_full]) {
            buf.extend_from_slice(&data[need..]);
            self.carry = buf;
            return Err(e);
        }
        buf.copy_within(carry_full.., 0);
        buf.truncate(buf.len() - carry_full);
        self.carry = buf;

        let rest = &data[need..];
        let full = (rest.len() / mss) * mss;
        if full > 0 {
            self.send_chunked(&rest[..full])?;
        }
        self.carry.extend_from_slice(&rest[full..]);
        Ok(true)
    }

    /// Send the held-back tail, if any. Called from the 10 ms tick (so a
    /// paused stream does not strand its last bytes) and on explicit flush
    /// (control messages must reach the wire immediately).
    pub fn flush_carry(&mut self) -> io::Result<bool> {
        if self.carry.is_empty() {
            return Ok(false);
        }
        let mut buf = std::mem::take(&mut self.carry);
        match self.send_chunked(&buf) {
            Ok(_) => {
                buf.clear();
                self.carry = buf;
                Ok(true)
            }
            Err(e) => {
                // Keep the bytes: a control message that failed to enqueue
                // must not be reported as flushed.
                self.carry = buf;
                Err(e)
            }
        }
    }

    /// Bytes currently held back because they do not fill a segment.
    #[cfg(test)]
    pub fn carry_len(&self) -> usize {
        self.carry.len()
    }

    /// Force KCP to flush pending data and produce output packets immediately.
    /// Does update (flush stream data + move snd_queue→snd_buf), then drains
    /// and FEC-encodes output. Returns packets ready for UDP send.
    pub fn force_flush(&mut self, now_ms: u32) -> io::Result<Vec<Vec<u8>>> {
        // update() handles timing-based flush and ensures updated=true.
        self.kcp.update(now_ms).map_err(io::Error::other)?;
        // Force another flush in case update() skipped due to interval timing.
        // This is a no-op if snd_queue was already drained, but critical when
        // poll_flush is called between ticks (e.g. StartWorkConn → flush →
        // bridge data sequence).
        self.kcp.flush().map_err(io::Error::other)?;
        self.reconcile_snd_backlog();
        let output = self.kcp.output_mut().drain();
        if output.is_empty() {
            return Ok(Vec::new());
        }
        tracing::trace!(
            conv = self.conv,
            output_count = output.len(),
            "KCP SESSION: force_flush produced {} packets",
            output.len()
        );
        self.fec_encode_output(output)
    }

    /// Return every buffered shard Vec (and optionally the outer slot Vec)
    /// back to the session-private, non-atomic FEC receive free lists.
    /// Oversized buffers (`> FEC_RX_BUF_MAX_CAP`) are dropped so jumbo UDP
    /// datagrams cannot inflate steady-state RSS.
    fn recycle_fec_shards(
        rx_pool: &mut Vec<Vec<u8>>,
        group_pool: &mut Vec<Vec<Option<Vec<u8>>>>,
        mut shards: Vec<Option<Vec<u8>>>,
    ) {
        for slot in &mut shards {
            if let Some(mut v) = slot.take() {
                if v.capacity() <= FEC_RX_BUF_MAX_CAP && rx_pool.len() < FEC_RX_POOL_CAP {
                    v.clear();
                    rx_pool.push(v);
                }
            }
        }
        if !shards.is_empty() && group_pool.len() < FEC_GROUP_POOL_CAP {
            shards.clear();
            group_pool.push(shards);
        }
    }

    /// Feed received UDP data into KCP. Handles FEC decode if enabled.
    pub fn input(&mut self, data: &[u8]) -> io::Result<()> {
        if !self.shard_groups.is_empty() {
            self.prune_old_groups();
        }
        if let Some(ref fec) = self.fec {
            if data.len() < FEC_HEADER_SIZE {
                tracing::debug!(
                    conv = self.conv,
                    len = data.len(),
                    "KCP SESSION: input too short for FEC header ({} bytes)",
                    data.len()
                );
                return Ok(());
            }
            let seqid = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
            let flag = u16::from_le_bytes([data[4], data[5]]);

            if flag != TYPE_DATA && flag != TYPE_PARITY {
                // Not FEC — treat as raw KCP.
                tracing::trace!(
                    conv = self.conv,
                    len = data.len(),
                    flag,
                    "KCP SESSION: input raw KCP (non-FEC), {} bytes",
                    data.len()
                );
                self.kcp.input(data).map_err(io::Error::other)?;
                // ACKs parsed here shrink snd_buf; refresh the shared backlog.
                self.reconcile_snd_backlog();
                return Ok(());
            }

            tracing::trace!(
                conv = self.conv,
                len = data.len(),
                seqid,
                flag,
                "KCP SESSION: input FEC {} shard seqid={}",
                if flag == TYPE_DATA { "DATA" } else { "PARITY" },
                seqid
            );

            let shard_data = &data[FEC_HEADER_SIZE..];
            // saturating_add: parity_shards is a compile-time constant today
            // (never user-config), so the add cannot overflow — but the
            // guard below is the perimeter for a future gate that admits a
            // huge shard count, and the add itself must not be the panic.
            let total = self
                .config
                .data_shards
                .saturating_add(self.config.parity_shards);
            // Defense-in-depth: `self.fec` is Some only when BOTH shard
            // counts are > 0 (see the constructor gate), so `total >= 2` and
            // the modulo below is well-defined. If that gate ever changes, a
            // zero total would divide by zero on the first FEC-shard input —
            // drop the shard instead of panicking. It must NOT be re-fed as
            // raw KCP (round-12): this branch only sees FEC-tagged packets
            // (flag == TYPE_DATA/TYPE_PARITY, checked above), and a shard
            // carries a 6-byte FEC header + shard payload, not a raw KCP
            // segment — kcp.input would misparse it as garbage (the raw
            // fallback for non-FEC flags sits above). Unreachable today
            // (constructor gate), so no test can drive it; kept as the
            // perimeter for a future shard-count gate.
            if total == 0 {
                tracing::debug!(
                    conv = self.conv,
                    "KCP SESSION: FEC enabled with zero total shards, dropping FEC shard"
                );
                return Ok(());
            }

            // Group shards by shard_begin (Go: seqid - seqid % total).
            let shard_begin = seqid.wrapping_sub(seqid % total as u32);
            let shard_index = seqid as usize % total;

            // Refresh activity: any shard received for this group keeps it
            // alive (kcp-go stamps every inserted fecElement with currentMs()).
            let now = self.fec_now_ms();
            let group_pool = &mut self.fec_group_pool;
            let group = self.shard_groups.entry(shard_begin).or_insert_with(|| {
                let mut shards = group_pool
                    .pop()
                    .unwrap_or_else(|| Vec::with_capacity(total));
                shards.clear();
                shards.resize_with(total, || None);
                ShardGroup {
                    shards,
                    received_count: 0,
                    last_active_ms: now,
                }
            });
            group.last_active_ms = now;

            // Belt-and-braces: an entry whose shards vec no longer matches
            // `total` can only be a stranded leftover of a decode error path
            // (see the recovery feed below) — indexing it would panic. Reset
            // it to a fresh group instead of touching the empty vec.
            if group.shards.len() != total {
                tracing::warn!(
                    conv = self.conv,
                    shard_begin,
                    "KCP SESSION: resetting malformed FEC group (shards.len()={}, total={})",
                    group.shards.len(),
                    total
                );
                let old = std::mem::replace(&mut group.shards, vec![None; total]);
                Self::recycle_fec_shards(&mut self.fec_rx_pool, &mut self.fec_group_pool, old);
                group.received_count = 0;
            }

            // Feed data shards to KCP immediately (Go kcp-go behavior).
            // Raw KCP data = shard_data[2..][..SIZE-2] where SIZE is first 2 bytes.
            if flag == TYPE_DATA && group.shards[shard_index].is_none() && shard_data.len() >= 2 {
                let size = u16::from_le_bytes([shard_data[0], shard_data[1]]) as usize;
                if size >= 2 {
                    let payload_end = (size - 2).min(shard_data.len() - 2);
                    if payload_end > 0 {
                        self.kcp
                            .input(&shard_data[2..2 + payload_end])
                            .map_err(io::Error::other)?;
                    }
                }
            }

            if group.shards[shard_index].is_none() {
                // Zero-copy fast path: when this is the final missing data
                // shard of a loss-free group, it was already fed to KCP above
                // — skip copying it into the group, recycle the earlier
                // shards to the session-private pool, and retire immediately.
                if flag == TYPE_DATA
                    && shard_index < self.config.data_shards
                    && group.received_count + 1 >= self.config.data_shards
                    && (0..self.config.data_shards)
                        .all(|i| i == shard_index || group.shards[i].is_some())
                {
                    if let Some(done) = self.shard_groups.remove(&shard_begin) {
                        Self::recycle_fec_shards(
                            &mut self.fec_rx_pool,
                            &mut self.fec_group_pool,
                            done.shards,
                        );
                    }
                    self.reconcile_snd_backlog();
                    return Ok(());
                }
                let mut buf = self
                    .fec_rx_pool
                    .pop()
                    .unwrap_or_else(|| Vec::with_capacity(shard_data.len()));
                buf.clear();
                buf.extend_from_slice(shard_data);
                group.shards[shard_index] = Some(buf);
                group.received_count += 1;
            }

            // Attempt FEC recovery when we have enough shards.
            if group.received_count >= self.config.data_shards {
                // Fast path: all data shards present, no recovery needed.
                // Avoid allocating a Vec for had_data by using a slice check first.
                if group.shards[..self.config.data_shards]
                    .iter()
                    .all(|s| s.is_some())
                {
                    if let Some(done) = self.shard_groups.remove(&shard_begin) {
                        Self::recycle_fec_shards(
                            &mut self.fec_rx_pool,
                            &mut self.fec_group_pool,
                            done.shards,
                        );
                    }
                    // Data shards fed above may carry ACKs; keep counter in sync.
                    self.reconcile_snd_backlog();
                    return Ok(());
                }

                // Track which data shards were already received (to avoid double-feed).
                // `config.data_shards <= 256` (clamped at construction).
                let mut had_data = [false; 256];
                for (i, s) in group
                    .shards
                    .iter()
                    .enumerate()
                    .take(self.config.data_shards)
                {
                    had_data[i] = s.is_some();
                }

                // Normalize shard lengths to max (Go: zero-extend shorter shards).
                let max_len = group
                    .shards
                    .iter()
                    .flatten()
                    .map(|s| s.len())
                    .max()
                    .unwrap_or(0);

                // Take ownership of shards to avoid cloning+resizing each one.
                // The shard_groups entry will be removed after decode, so we
                // don't need to preserve the original shards.
                let mut decode_shards = std::mem::take(&mut group.shards);
                for ref mut v in decode_shards.iter_mut().flatten() {
                    v.resize(max_len, 0);
                }

                // Feed recovered (previously missing) data shards to KCP.
                // Errors are collected, NOT propagated with `?`: the group
                // must be removed unconditionally. A hostile SIZE field
                // (recovered slice < KCP_OVERHEAD → Err) used to return
                // early with the mem::take'd empty vec still registered —
                // the next datagram for this shard_begin indexed it and
                // panicked (abort under panic="abort").
                let mut feed_err: Option<io::Error> = None;
                if fec.decode(&mut decode_shards) {
                    for i in 0..self.config.data_shards {
                        if had_data[i] {
                            continue;
                        }
                        if let Some(ref recovered) = decode_shards[i] {
                            if recovered.len() >= 2 {
                                let size =
                                    u16::from_le_bytes([recovered[0], recovered[1]]) as usize;
                                if size >= 2 {
                                    let payload_end = (size - 2).min(recovered.len() - 2);
                                    if payload_end > 0 && feed_err.is_none() {
                                        if let Err(e) = self
                                            .kcp
                                            .input(&recovered[2..2 + payload_end])
                                            .map_err(io::Error::other)
                                        {
                                            feed_err = Some(e);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Self::recycle_fec_shards(
                    &mut self.fec_rx_pool,
                    &mut self.fec_group_pool,
                    decode_shards,
                );
                self.shard_groups.remove(&shard_begin);
                if let Some(e) = feed_err {
                    return Err(e);
                }
            }
        } else {
            self.kcp.input(data).map_err(io::Error::other)?;
        }

        // ACKs parsed in input() shrink snd_buf; refresh the shared backlog so
        // a poll_write blocked on a full send queue can resume promptly.
        self.reconcile_snd_backlog();

        Ok(())
    }

    /// Push any received KCP data to the stream's read channel.
    /// Called by driver on each tick after update().
    pub fn recv_and_push(&mut self) -> io::Result<()> {
        // Flush pending frame from previous tick first. Data already consumed
        // from KCP receive queue and ACK'd — retransmission will NOT recover it.
        if let Some(pending) = self.pending_read.take() {
            match self.read_tx.try_send(pending) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(data)) => {
                    self.pending_read = Some(data);
                    return Ok(());
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.shutdown = true;
                    return Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "KCP read channel closed",
                    ));
                }
            }
        }

        loop {
            match self.kcp.peeksize() {
                Ok(0) => {
                    // len=0 PUSH frame (empty heartbeat segment): consume it
                    // from the receive queue but do NOT forward an empty frame.
                    // KcpStream::poll_read would return Ok(0) for it, which
                    // tokio treats as EOF and tears down the connection.
                    // kcp-go never sends empty PUSH, but a malicious or buggy
                    // peer may. A zero total peek size only happens when the
                    // whole fragment chain is empty, so `recv` below pops the
                    // entire chain — reassembly of non-empty chains is untouched.
                    tracing::trace!(
                        conv = self.conv,
                        "KCP SESSION: consuming empty frame (len=0 PUSH), not forwarding"
                    );
                    let mut empty = [0u8; 0];
                    self.kcp.recv(&mut empty).map_err(io::Error::other)?;
                    continue;
                }
                Ok(size) => {
                    // Zero-copy recv: kcp.recv writes directly into the
                    // buffer handed to the read channel — the per-frame
                    // `recv_buf[..n].to_vec()` copy is gone. The channel
                    // message owns the allocation. `size` is bounded by the
                    // reassembly window (`(KCP_WND_RCV-1) * mss`, see
                    // frp-core/src/kcp/frp-core/src/kcp/protocol.rs:59), so a hostile peer cannot inflate it.
                    //
                    // Read-side pool (M4): the buffer is drawn from the
                    // shared chunk pool (the same pool KcpWriter draws
                    // output datagrams from, shared socket-wide) and the
                    // stream returns it after full consumption — mirroring
                    // the send side, delivered messages no longer cost a
                    // fresh alloc each. A popped buffer can carry less
                    // capacity than `size` (it was sized for an earlier
                    // message), so reserve first — `set_len` below requires
                    // capacity >= size. Best-effort: an empty pool (or a
                    // KcpSession::new private pool, never refilled) just
                    // allocates fresh, identical to pre-pool behavior.
                    let mut data = chunk_pool_pop(&self.pool, size);
                    data.reserve(size);
                    // SAFETY: kcp.recv below fills `[..size]` before
                    // returning; on error the Vec is returned to the pool
                    // and `u8` is always-initialized, so the unwritten tail
                    // is never observed.
                    #[allow(clippy::uninit_vec)] // sound: u8, filled before read or dropped
                    unsafe {
                        data.set_len(size)
                    };
                    match self.kcp.recv(&mut data[..size]) {
                        Ok(n) => {
                            data.truncate(n);
                            tracing::trace!(
                                conv = self.conv,
                                n,
                                "KCP SESSION: recv_and_push got {} bytes",
                                n
                            );
                            match self.read_tx.try_send(data) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(d)) => {
                                    // Save for next tick — data was already
                                    // consumed from KCP receive queue and ACK'd.
                                    // Dropping it would cause a permanent byte-stream
                                    // hole (KCP retransmission won't recover it).
                                    tracing::debug!(
                                        conv = self.conv,
                                        n,
                                        "KCP SESSION: read_tx full, holding frame ({} bytes) for retry",
                                        n
                                    );
                                    self.pending_read = Some(d);
                                    return Ok(());
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => {
                                    self.shutdown = true;
                                    tracing::debug!(
                                        conv = self.conv,
                                        "KCP SESSION: read_tx closed, shutting down conv {}",
                                        self.conv
                                    );
                                    return Err(io::Error::new(
                                        io::ErrorKind::NotConnected,
                                        "KCP read channel closed",
                                    ));
                                }
                            }
                        }
                        Err(e) => {
                            // Return the unused pooled buffer before
                            // failing (its bytes are never observed —
                            // chunk_pool_push clears on return, so no stale
                            // data can leak into a later message).
                            chunk_pool_push(&self.pool, data);
                            return Err(io::Error::other(e));
                        }
                    }
                }
                Err(KcpError::RecvQueueEmpty) => return Ok(()),
                Err(e) => return Err(io::Error::other(e)),
            }
        }
    }

    /// Check if the KCP connection is dead (too many retransmissions).
    pub fn is_dead_link(&self) -> bool {
        self.kcp.is_dead_link()
    }

    /// Returns a handle that becomes false when the session is removed from
    /// the driver. KcpStream uses this to detect a dead session.
    pub fn alive_handle(&self) -> Arc<AtomicBool> {
        self.alive.clone()
    }

    /// Stamp the driver-clock time of the last successfully processed
    /// inbound packet (M11 idle reaper feed). Called by the KcpSocket driver
    /// on every input() success, including the first packet at creation.
    pub fn note_inbound(&mut self, driver_clock_ms: u32, bytes: usize) {
        self.last_rx_ms = driver_clock_ms;
        // Any inbound datagram — including the `IKCP_CMD_WINS` answer to a
        // probe — proves the peer is alive.
        self.probes_unanswered = 0;
        if driver_clock_ms.wrapping_sub(self.data_window_start_ms)
            > crate::kcp::socket::ACTIVE_WINDOW_MS
        {
            self.data_window_start_ms = driver_clock_ms;
            self.data_window_bytes = 0;
        }
        let bytes = u32::try_from(bytes).unwrap_or(u32::MAX);
        self.data_window_bytes = self.data_window_bytes.saturating_add(bytes);
    }

    /// Payload bytes received inside the current activity window (`0` once the
    /// window has lapsed) — the driver's test for "this session carries data",
    /// as opposed to a keepalive.
    pub fn data_window_bytes(&self, driver_clock_ms: u32) -> u32 {
        if driver_clock_ms.wrapping_sub(self.data_window_start_ms)
            > crate::kcp::socket::ACTIVE_WINDOW_MS
        {
            0
        } else {
            self.data_window_bytes
        }
    }

    /// Driver-clock ms of the last inbound packet (0 before the first).
    pub fn last_inbound_ms(&self) -> u32 {
        self.last_rx_ms
    }

    /// Whether every receiver of this session's read channel has been
    /// dropped — i.e. no live KcpStream serves this session (M11). The
    /// session's single stream owns the channel's rx end for the whole
    /// connection lifetime, so a closed channel means the frp connection
    /// this session carried has ended and nothing will ever consume its
    /// data again; the session is dead weight.
    pub fn read_channel_closed(&self) -> bool {
        self.read_tx.is_closed()
    }

    /// Mark the session as dead -- called by KcpSocket when removing.
    pub fn mark_dead(&self) {
        self.alive.store(false, Ordering::Release);
        // Wake any poll_write task blocked on send-queue backpressure so it
        // observes the dead session (poll_write checks alive first). Uses
        // notify_one(): after the session is dead there will never be another
        // over→under crossing to trigger a wakeup, so a lost notification
        // would leave a just-registered waiter parked forever. notify_one()
        // stores a permit when no waiter is registered yet, guaranteeing the
        // wakeup arrives once the waiter registers.
        self.snd_notify.notify_one();
    }

    /// Mark session for shutdown. Driver will remove it on next tick.
    #[cfg(test)]
    pub fn shutdown(&mut self) {
        self.shutdown = true;
    }

    /// Time-based FEC continuity detection (mirrors kcp-go fec.go timeout
    /// policy): drop any group that hasn't received a shard within
    /// `FEC_GROUP_EXPIRE_MS`. A partially-filled group can otherwise pin
    /// memory indefinitely after extreme reordering or a long silent period.
    fn prune_old_groups(&mut self) {
        let now = self.fec_now_ms();
        let rx_pool = &mut self.fec_rx_pool;
        let group_pool = &mut self.fec_group_pool;
        self.shard_groups.retain(|_, g| {
            if now.saturating_sub(g.last_active_ms) <= FEC_GROUP_EXPIRE_MS {
                true
            } else {
                Self::recycle_fec_shards(rx_pool, group_pool, std::mem::take(&mut g.shards));
                false
            }
        });

        // Keep the existing "max 3 shard sets" cap on top of the time check.
        while self.shard_groups.len() > MAX_SHARD_SETS {
            let oldest = self.shard_groups.keys().copied().min();
            if let Some(key) = oldest {
                if let Some(done) = self.shard_groups.remove(&key) {
                    Self::recycle_fec_shards(
                        &mut self.fec_rx_pool,
                        &mut self.fec_group_pool,
                        done.shards,
                    );
                }
            } else {
                break;
            }
        }
    }

    /// Current FEC continuity-clock time in milliseconds. Uses a monotonic
    /// clock in production; tests may pin an explicit value via
    /// `set_fec_clock_ms`.
    fn fec_now_ms(&self) -> u64 {
        match self.fec_clock_override {
            Some(ms) => ms,
            None => self.fec_clock_base.elapsed().as_millis() as u64,
        }
    }

    /// Pin the FEC continuity clock to a fixed value (test helper).
    #[cfg(test)]
    pub fn set_fec_clock_ms(&mut self, ms: u64) {
        self.fec_clock_override = Some(ms);
    }
}

impl Drop for KcpSession {
    fn drop(&mut self) {
        if let Some(pending) = self.pending_read.take() {
            chunk_pool_push(&self.pool, pending);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::config::{KcpConfig, KcpNoDelayConfig, KCP_DEAD_LINK_DEFAULT};
    use super::*;

    fn test_config() -> KcpConfig {
        KcpConfig {
            mtu: 1400,
            wnd_size: (128, 128),
            stream: true,
            data_shards: 0,
            parity_shards: 0,
            nodelay: KcpNoDelayConfig {
                nodelay: true,
                interval: 10,
                resend: 2,
                nc: true,
            },
            dead_link: KCP_DEAD_LINK_DEFAULT,
            liveness_probe: true,
            sender_thread: true,
        }
    }

    #[test]
    fn the_configured_dead_link_reaches_the_state_machine() {
        let (read_tx, _read_rx) = tokio::sync::mpsc::channel(16);
        let mut config = test_config();
        config.dead_link = 3;
        let session = KcpSession::new(9, "127.0.0.1:9000".parse().unwrap(), config, read_tx);
        assert_eq!(session.kcp.maximum_resend_times(), 3);
    }

    #[test]
    fn a_dead_link_below_the_minimum_is_clamped() {
        // 1 dies on the first write and 2 on the first retransmission, which
        // cannot be what an operator meant; the config layer refuses them and
        // the session constructor clamps as a second line of defence.
        let (read_tx, _read_rx) = tokio::sync::mpsc::channel(16);
        let mut config = test_config();
        config.dead_link = 0;
        let session = KcpSession::new(9, "127.0.0.1:9000".parse().unwrap(), config, read_tx);
        assert_eq!(session.kcp.maximum_resend_times(), crate::KCP_DEAD_LINK_MIN);
    }

    #[test]
    fn send_carry_holds_back_a_partial_segment() {
        let (read_tx, _read_rx) = tokio::sync::mpsc::channel(16);
        let mut session =
            KcpSession::new(7, "127.0.0.1:9000".parse().unwrap(), test_config(), read_tx);
        let mss = session.kcp.mss();
        assert_eq!(session.carry_len(), 0);

        // A write smaller than one segment on an empty carry is the
        // interactive path: sent immediately, so latency-sensitive callers
        // are unaffected.
        assert!(session.send_carry(&[1u8; 64]).unwrap());
        assert_eq!(session.carry_len(), 0);

        // A write that ends mid-segment holds the remainder back and reports
        // that a whole segment was queued.
        assert!(session.send_carry(&vec![2u8; mss + 100]).unwrap());
        assert_eq!(session.carry_len(), 100);

        // Top the carry up without reaching a whole segment: nothing queued.
        assert!(!session.send_carry(&vec![3u8; mss - 101]).unwrap());
        assert_eq!(session.carry_len(), mss - 1);

        // One more byte completes the segment and empties the carry.
        assert!(session.send_carry(&[4u8; 1]).unwrap());
        assert_eq!(session.carry_len(), 0);

        // Explicit flush releases a held-back tail (the control-message path).
        assert!(session.send_carry(&vec![5u8; mss + 50]).unwrap());
        assert_eq!(session.carry_len(), 50);
        assert!(session.flush_carry().unwrap());
        assert_eq!(session.carry_len(), 0);
        assert!(!session.flush_carry().unwrap());
    }

    #[test]
    fn test_session_create_no_fec() {
        let (read_tx, _read_rx) = tokio::sync::mpsc::channel(16);
        let session = KcpSession::new(
            12345,
            "127.0.0.1:9000".parse().unwrap(),
            test_config(),
            read_tx,
        );
        assert_eq!(session.conv(), 12345);
        assert!(!session.is_dead_link());
    }

    /// Build a bare KCP header segment (24 bytes) with the given command and
    /// advertised window. No payload.
    fn make_header_pkt(conv: u32, cmd: u8, wnd: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 24];
        pkt[0..4].copy_from_slice(&conv.to_le_bytes());
        pkt[4] = cmd;
        pkt[6..8].copy_from_slice(&wnd.to_le_bytes());
        pkt
    }

    #[test]
    fn test_snd_backlog_bounded_when_remote_window_zero() {
        // A peer advertising window 0 never ACKs; without a bound the KCP send
        // queue grows without limit. Verify the shared snd_backlog counter
        // (the value KcpStream::poll_write gates on) tracks wait_snd() past
        // KCP_SND_BACKLOG_THRESHOLD.
        let (read_tx, _read_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
        let mut session = KcpSession::new(
            77,
            "127.0.0.1:9999".parse().unwrap(),
            test_config(),
            read_tx,
        );

        // Tell the sender the remote receive window is 0 (WINS cmd, wnd=0).
        session.input(&make_header_pkt(77, 0x54, 0)).unwrap();
        assert_eq!(session.kcp.rmt_wnd(), 0);

        // Send 1-segment chunks. With rmt_wnd=0, flush() cannot move segments
        // out of snd_queue, so wait_snd() grows past the threshold and the
        // shared counter follows (poll_write will then return Pending).
        let mss = session.kcp.mss();
        let mut sends = 0;
        while session.kcp.wait_snd() < KCP_SND_BACKLOG_THRESHOLD {
            session.send(vec![0u8; mss]).unwrap();
            sends += 1;
            assert!(
                sends < 100_000,
                "snd_queue should grow but remain observable/bounded"
            );
        }

        assert_eq!(
            session.snd_backlog.load(Ordering::Relaxed),
            session.kcp.wait_snd()
        );
        assert!(session.snd_backlog.load(Ordering::Relaxed) >= KCP_SND_BACKLOG_THRESHOLD);
    }

    #[test]
    fn test_snd_backlog_recovers_when_window_reopens() {
        // Security scenario + recovery: fill snd_queue past the threshold with
        // the peer window closed, then reopen the window and confirm ACKs drain
        // the shared backlog below the threshold (so poll_write resumes instead
        // of deadlocking).
        let (tx1, _rx1) = tokio::sync::mpsc::channel::<Vec<u8>>(512);
        let mut s1 = KcpSession::new(88, "127.0.0.1:9001".parse().unwrap(), test_config(), tx1);
        let (tx2, mut rx2) = tokio::sync::mpsc::channel::<Vec<u8>>(512);
        let mut s2 = KcpSession::new(88, "127.0.0.1:9000".parse().unwrap(), test_config(), tx2);

        // Close the peer's window.
        s1.input(&make_header_pkt(88, 0x54, 0)).unwrap();
        assert_eq!(s1.kcp.rmt_wnd(), 0);

        // Fill snd_queue past the threshold.
        let mss = s1.kcp.mss();
        let mut sends = 0;
        while s1.kcp.wait_snd() < KCP_SND_BACKLOG_THRESHOLD {
            s1.send(vec![0u8; mss]).unwrap();
            sends += 1;
            assert!(sends < 100_000);
        }
        assert!(s1.snd_backlog.load(Ordering::Relaxed) >= KCP_SND_BACKLOG_THRESHOLD);

        // Reopen the peer's window.
        s1.input(&make_header_pkt(88, 0x54, 128)).unwrap();
        assert_eq!(s1.kcp.rmt_wnd(), 128);

        // Pump both directions until s1's backlog drains below the threshold.
        let mut now_ms = 0u32;
        let mut rounds = 0;
        while s1.snd_backlog.load(Ordering::Relaxed) >= KCP_SND_BACKLOG_THRESHOLD {
            now_ms += 10;
            let pkts1 = s1.update(now_ms).unwrap();
            for p in &pkts1 {
                s2.input(p).unwrap();
            }
            s2.recv_and_push().unwrap();
            let pkts2 = s2.update(now_ms).unwrap();
            for p in &pkts2 {
                s1.input(p).unwrap();
            }
            s1.recv_and_push().unwrap();
            while rx2.try_recv().is_ok() {
                // Keep s2's receive window open by draining delivered data.
            }
            rounds += 1;
            assert!(
                rounds < 1000,
                "snd_backlog should drain below threshold after window reopens"
            );
        }
        assert!(s1.snd_backlog.load(Ordering::Relaxed) < KCP_SND_BACKLOG_THRESHOLD);
    }

    #[test]
    fn test_session_send_recv_roundtrip() {
        let config = test_config();
        let (read_tx1, _read_rx1) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
        let mut s1 = KcpSession::new(
            1,
            "127.0.0.1:9001".parse().unwrap(),
            config.clone(),
            read_tx1,
        );
        let (read_tx2, mut read_rx2) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
        let mut s2 = KcpSession::new(1, "127.0.0.1:9000".parse().unwrap(), config, read_tx2);

        s1.send(b"hello kcp").unwrap();

        let mut now_ms = 0u32;
        for _ in 0..20 {
            now_ms += 10;
            let packets = s1.update(now_ms).unwrap();
            for pkt in &packets {
                s2.input(pkt).unwrap();
            }
            s2.update(now_ms).unwrap();
            s2.recv_and_push().unwrap();

            if let Ok(data) = read_rx2.try_recv() {
                assert_eq!(data, b"hello kcp");
                return;
            }
        }
        panic!("timed out waiting for data");
    }

    #[test]
    fn test_session_send_no_fec_produces_packets() {
        let config = test_config();
        let (read_tx, _) = tokio::sync::mpsc::channel(16);
        let mut session = KcpSession::new(42, "127.0.0.1:9999".parse().unwrap(), config, read_tx);

        session.send(b"test data").unwrap();

        let mut got_packets = false;
        for tick in 0..10 {
            let packets = session.update((tick + 1) * 10).unwrap();
            if !packets.is_empty() {
                got_packets = true;
                break;
            }
        }
        assert!(got_packets, "should produce output after send+flush");
    }

    #[test]
    fn test_session_shutdown_produces_no_output() {
        let (read_tx, _) = tokio::sync::mpsc::channel(16);
        let mut session =
            KcpSession::new(1, "127.0.0.1:9999".parse().unwrap(), test_config(), read_tx);

        session.shutdown();
        let packets = session.update(10).unwrap();
        assert!(
            packets.is_empty(),
            "shutdown session should produce no output"
        );
    }

    fn fec_config() -> KcpConfig {
        KcpConfig {
            mtu: 1400,
            wnd_size: (128, 128),
            // Non-stream mode: each send() = one KCP output packet = one FEC data shard.
            stream: false,
            data_shards: 3,
            parity_shards: 2,
            nodelay: KcpNoDelayConfig {
                nodelay: true,
                interval: 10,
                resend: 2,
                nc: true,
            },
            dead_link: KCP_DEAD_LINK_DEFAULT,
            liveness_probe: true,
            sender_thread: true,
        }
    }

    #[test]
    fn test_fec_encode_decode_roundtrip() {
        let config = fec_config();
        let (tx1, _rx1) = tokio::sync::mpsc::channel(16);
        let mut sender = KcpSession::new(1, "127.0.0.1:9001".parse().unwrap(), config.clone(), tx1);
        let (tx2, mut rx2) = tokio::sync::mpsc::channel(16);
        let mut receiver = KcpSession::new(1, "127.0.0.1:9000".parse().unwrap(), config, tx2);

        sender.send(b"hello fec").unwrap();

        let mut now_ms = 0u32;
        for _ in 0..50 {
            now_ms += 10;
            let packets = sender.update(now_ms).unwrap();
            for pkt in &packets {
                receiver.input(pkt).unwrap();
            }
            receiver.update(now_ms).unwrap();
            receiver.recv_and_push().unwrap();

            if let Ok(data) = rx2.try_recv() {
                assert_eq!(data, b"hello fec");
                return;
            }
        }
        panic!("timed out waiting for FEC data");
    }

    #[test]
    fn test_fec_encode_decode_multiple_packets() {
        // Test inter-packet FEC: multiple sends produce data+parity shards.
        let config = fec_config();
        let (tx1, _rx1) = tokio::sync::mpsc::channel(16);
        let mut sender = KcpSession::new(2, "127.0.0.1:9001".parse().unwrap(), config.clone(), tx1);
        let (tx2, mut rx2) = tokio::sync::mpsc::channel(16);
        let mut receiver = KcpSession::new(2, "127.0.0.1:9000".parse().unwrap(), config, tx2);

        // Send 3 packets interleaved with update to force KCP to produce
        // separate output packets (stream mode would otherwise coalesce).
        sender.send(b"pkt1").unwrap();
        let _ = sender.update(10).unwrap();
        sender.send(b"pkt2").unwrap();
        let _ = sender.update(20).unwrap();
        sender.send(b"pkt3").unwrap();

        let mut received = Vec::new();
        let mut now_ms = 30u32;
        for _ in 0..80 {
            now_ms += 10;
            let packets = sender.update(now_ms).unwrap();
            for pkt in &packets {
                receiver.input(pkt).unwrap();
            }
            receiver.update(now_ms).unwrap();
            receiver.recv_and_push().unwrap();

            while let Ok(data) = rx2.try_recv() {
                received.push(data);
            }
            if received.len() >= 3 {
                break;
            }
        }
        assert_eq!(received.len(), 3);
        assert_eq!(received[0], b"pkt1");
        assert_eq!(received[1], b"pkt2");
        assert_eq!(received[2], b"pkt3");
    }

    #[test]
    fn test_fec_encode_decode_data_ending_with_zero() {
        let config = fec_config();
        let (tx1, _rx1) = tokio::sync::mpsc::channel(16);
        let mut sender = KcpSession::new(3, "127.0.0.1:9001".parse().unwrap(), config.clone(), tx1);
        let (tx2, mut rx2) = tokio::sync::mpsc::channel(16);
        let mut receiver = KcpSession::new(3, "127.0.0.1:9000".parse().unwrap(), config, tx2);

        // Data ending with zero bytes. SIZE field protects against
        // trailing-zero corruption (SIZE tells exact payload length).
        let data = b"hello\0\0\0\x01\x00";
        sender.send(data).unwrap();

        let mut now_ms = 0u32;
        for _ in 0..50 {
            now_ms += 10;
            let packets = sender.update(now_ms).unwrap();
            for pkt in &packets {
                receiver.input(pkt).unwrap();
            }
            receiver.update(now_ms).unwrap();
            receiver.recv_and_push().unwrap();

            if let Ok(received) = rx2.try_recv() {
                assert_eq!(received, data, "data with trailing zero preserved");
                return;
            }
        }
        panic!("timed out waiting for FEC data with trailing zero");
    }

    /// Direct `fec_encode_output` pin: chunks laid out by KcpWriter under FEC
    /// (KCP segment at offset KCP_WIRE_OVERHEAD, bytes 0..8 blank) must come
    /// back with the SEQID/TYPE/SIZE prefix patched into 0..8 in place and
    /// the segment untouched at 8.. — no rs_data copy, no fresh wire Vec.
    #[test]
    fn test_fec_encode_output_patches_prefix_in_place() {
        let config = fec_config(); // data_shards = 3, parity_shards = 2
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let mut sender = KcpSession::new(12, "127.0.0.1:9999".parse().unwrap(), config.clone(), tx);

        // Crafted inputs, byte-layout as the writer produces them for FEC
        // sessions: blank 8-byte prefix + KCP segment (here "seg0..seg2").
        let segs: [&[u8]; 3] = [b"seg0", b"seg12", b"seg34567"];
        let crafted: Vec<Vec<u8>> = segs
            .iter()
            .map(|seg| {
                let mut c = vec![0u8; KCP_WIRE_OVERHEAD];
                c.extend_from_slice(seg);
                c
            })
            .collect();
        let out = sender.fec_encode_output(crafted).unwrap();

        // 3 data shards (one per input) + 2 parity shards (group completed).
        assert_eq!(out.len(), 5, "3 data + 2 parity shards");
        let (data, parity): (Vec<&Vec<u8>>, Vec<&Vec<u8>>) = out
            .iter()
            .partition(|p| u16::from_le_bytes([p[4], p[5]]) == TYPE_DATA);
        assert_eq!(data.len(), 3);
        assert_eq!(parity.len(), 2);

        // Data shards: prefix patched in place — seqid 0..3 at 0..4, TYPE at
        // 4..6, SIZE(2 + payload) at 6..8 — and the original payload bytes
        // preserved verbatim at 8.. .
        for (i, pkt) in data.iter().enumerate() {
            assert_eq!(&pkt[0..4], &(i as u32).to_le_bytes(), "seqid {i}");
            assert_eq!(&pkt[4..6], &TYPE_DATA.to_le_bytes(), "data type {i}");
            let size = u16::from_le_bytes([pkt[6], pkt[7]]) as usize;
            assert_eq!(size, pkt.len() - 6, "SIZE = 2 + payload ({i})");
            assert_eq!(&pkt[8..], segs[i], "segment payload at offset 8 ({i})");
        }

        // Parity shards keep their existing wire shape: TYPE at 4..6, equal
        // length (padded RS rows), seqids continuing after the data shards.
        let expected_parity_len = data.iter().map(|p| p.len()).max().unwrap() - 6;
        for (j, pkt) in parity.iter().enumerate() {
            assert_eq!(&pkt[4..6], &TYPE_PARITY.to_le_bytes(), "parity type {j}");
            assert_eq!(
                pkt.len() - 6,
                expected_parity_len,
                "parity row padded ({j})"
            );
            assert_eq!(
                &pkt[0..4],
                &(3u32 + j as u32).to_le_bytes(),
                "parity seqid continues after data ({j})"
            );
        }
        // RS round-trip: parity over the 3 data rows must equal the emitted
        // parity bytes (decode of data0+data2+parity0 recovers data1).
        // Rows are ragged here (segs 4/5/8 bytes → rows 6/7/10): decode
        // zero-extends each row to the group max (kcp_compat Fec::decode
        // normalizes like the receive path — "Go: zero-extend shorter
        // shards"), so the recovered row carries that zero padding and is
        // compared against the padded expectation.
        let fec = Fec::new(3, 2);
        let mut shards: Vec<Option<Vec<u8>>> = vec![None; 5];
        shards[0] = Some(data[0][6..].to_vec());
        shards[2] = Some(data[2][6..].to_vec());
        shards[3] = Some(parity[0][6..].to_vec());
        assert!(fec.decode(&mut shards), "RS decode must succeed");
        let mut expected_row1 = data[1][6..].to_vec();
        expected_row1.resize(expected_parity_len, 0);
        assert_eq!(
            shards[1].as_deref(),
            Some(&expected_row1[..]),
            "recovered row 1 (zero-padded to the group max)"
        );
    }

    /// A session with nothing queued and no inbound traffic must start
    /// probing after `PROBE_IDLE_MS`, and keep quiet inside the interval.
    #[test]
    fn a_quiet_session_probes_for_the_peer_window() {
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let mut session = KcpSession::with_chunk_pool(
            4242,
            "127.0.0.1:9001".parse().unwrap(),
            test_config(),
            tx,
            Arc::new(ArrayQueue::new(CHUNK_POOL_CAP)),
        );
        session.note_inbound(1_000, 40);
        assert!(
            !session.should_probe(1_000 + super::super::socket::PROBE_IDLE_MS - 1),
            "a fresh session must not probe inside the idle interval"
        );
        assert!(session.should_probe(1_000 + super::super::socket::PROBE_IDLE_MS));
        session.request_probe(1_500);
        assert_eq!(
            session.probes_unanswered, 1,
            "requesting a probe must count it until the peer answers"
        );
        assert!(
            !session.should_probe(1_500),
            "the driver must not stack probes inside one interval"
        );
    }

    /// One inbound datagram — the `IKCP_CMD_WINS` answer to a `WASK` — clears
    /// the unanswered count, so a live peer is never declared dead.
    #[test]
    fn an_inbound_datagram_clears_unanswered_probes() {
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let mut session = KcpSession::with_chunk_pool(
            4243,
            "127.0.0.1:9002".parse().unwrap(),
            test_config(),
            tx,
            Arc::new(ArrayQueue::new(CHUNK_POOL_CAP)),
        );
        let interval = super::super::socket::PROBE_IDLE_MS;
        let mut now = 1_000;
        for _ in 0..super::super::socket::PROBE_MAX_UNANSWERED {
            session.request_probe(now);
            now += interval;
        }
        assert!(
            !session.probe_expired(now - interval),
            "the last probe must get its own interval to be answered"
        );
        assert!(
            session.probe_expired(now),
            "three unanswered probes plus their interval is a dead peer"
        );
        session.note_inbound(now, 24);
        assert_eq!(session.probes_unanswered, 0, "an answer proves liveness");
        assert!(!session.probe_expired(now));
    }

    /// A session carrying data must not be probed: the retransmission bound
    /// already covers it, and a probe would compete with the payload for the
    /// driver's flush.
    #[test]
    fn a_session_with_data_in_flight_is_not_probed() {
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let mut session = KcpSession::with_chunk_pool(
            4244,
            "127.0.0.1:9003".parse().unwrap(),
            test_config(),
            tx,
            Arc::new(ArrayQueue::new(CHUNK_POOL_CAP)),
        );
        session.send(b"payload").unwrap();
        // `send` parks the payload in `snd_queue`; the flush is what puts
        // segments on the wire, and only those can reach the bound.
        session.update(0).unwrap();
        assert!(
            session.wait_snd() > 0 && session.kcp.in_flight() > 0,
            "the flush must leave a segment in flight"
        );
        assert!(
            !session.should_probe(10_000),
            "in-flight data is the retransmission bound's job"
        );
    }

    /// `[transport.kcp] probe = false` must reach the session, not merely the
    /// parsed option: the driver asks `should_probe`, so this is the pin that
    /// keeps the operator's escape hatch wired end to end.
    #[test]
    fn a_session_with_probing_off_never_probes() {
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let mut config = test_config();
        config.liveness_probe = false;
        let session = KcpSession::with_chunk_pool(
            4248,
            "127.0.0.1:9007".parse().unwrap(),
            config,
            tx,
            Arc::new(ArrayQueue::new(CHUNK_POOL_CAP)),
        );
        assert!(
            !session.should_probe(60_000),
            "probe = false must leave a quiet session alone"
        );
    }

    /// The complement: data waiting behind a zero peer window never reaches
    /// the wire, so the bound cannot fire and the probe has to cover it.
    #[test]
    fn a_flow_controlled_session_is_probed() {
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let mut session = KcpSession::with_chunk_pool(
            4246,
            "127.0.0.1:9005".parse().unwrap(),
            test_config(),
            tx,
            Arc::new(ArrayQueue::new(CHUNK_POOL_CAP)),
        );
        // Peer advertised a zero window: `send` can only park the payload.
        session.kcp.set_remote_window(0);
        session.send(b"parked behind a closed window").unwrap();
        session.update(0).unwrap();
        assert_eq!(
            session.kcp.in_flight(),
            0,
            "a closed peer window must keep the segment out of `snd_buf`"
        );
        assert!(session.wait_snd() > 0, "the payload is still queued");
        assert!(
            session.should_probe(10_000),
            "queued-but-unsent data is exactly the case the bound cannot see"
        );
    }

    /// The probe has to reach the wire as `IKCP_CMD_WASK`, or the peer has
    /// nothing to answer and the count only measures our own silence.
    #[test]
    fn a_probe_request_emits_a_wask_segment() {
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let mut session = KcpSession::with_chunk_pool(
            4245,
            "127.0.0.1:9004".parse().unwrap(),
            test_config(),
            tx,
            Arc::new(ArrayQueue::new(CHUNK_POOL_CAP)),
        );
        session.request_probe(1_000);
        let packets = session.update(1_000).unwrap();
        assert!(
            packets
                .iter()
                .any(|packet| packet.len() > 4 && packet[4] == super::super::protocol::KCP_CMD_WASK),
            "a probe must flush as a WASK segment, got {:?}",
            packets.iter().map(|p| p.get(4).copied()).collect::<Vec<_>>()
        );
    }

    /// Real-path pin: with a pool pre-seeded by an oversized chunk, the
    /// emitted data shard must BE that pooled chunk (its capacity survives),
    /// proving the datagram is the pool-cycled buffer, not a fresh wire Vec.
    #[test]
    fn test_fec_data_shard_is_pooled_chunk() {
        let config = fec_config();
        let pool = Arc::new(ArrayQueue::new(CHUNK_POOL_CAP));
        pool.push(vec![0x5a; 4096]).unwrap();
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let mut sender =
            KcpSession::with_chunk_pool(4242, "127.0.0.1:9001".parse().unwrap(), config, tx, pool);

        // One send = one KCP output segment = one data shard on the first
        // flush; KCP writer pops the seeded chunk for it.
        sender.send(b"hello in-place fec").unwrap();
        let packets = sender.update(10).unwrap();
        let data: Vec<&Vec<u8>> = packets
            .iter()
            .filter(|p| p.len() >= 8 && u16::from_le_bytes([p[4], p[5]]) == TYPE_DATA)
            .collect();
        assert!(!data.is_empty(), "first update must flush a data shard");
        for pkt in &data {
            // Wire layout: seqid at 0..4, TYPE at 4..6, SIZE at 6..8, KCP
            // segment (conv first) at 8.. — payload at offset 8 verified
            // against the session conv.
            assert_eq!(&pkt[0..4], &0u32.to_le_bytes(), "first data seqid is 0");
            assert_eq!(&pkt[4..6], &TYPE_DATA.to_le_bytes());
            let size = u16::from_le_bytes([pkt[6], pkt[7]]) as usize;
            assert_eq!(size, pkt.len() - 6, "SIZE = 2 + payload");
            assert_eq!(
                &pkt[8..12],
                &4242u32.to_le_bytes(),
                "KCP segment (conv) must start at offset 8"
            );
        }
        let first = data[0];
        assert!(
            first.capacity() >= 4096,
            "data shard must be the seeded pooled chunk (capacity = {}; a \
             fresh wire Vec would be ~segment-sized)",
            first.capacity()
        );
    }

    /// Build one FEC wire datagram: seqid u32 LE + flag u16 LE + body.
    fn fec_datagram(seqid: u32, flag: u16, body: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(FEC_HEADER_SIZE + body.len());
        v.extend_from_slice(&seqid.to_le_bytes());
        v.extend_from_slice(&flag.to_le_bytes());
        v.extend_from_slice(body);
        v
    }

    /// Audit round 10 BLOCKER regression: a recovery-feed error must not
    /// strand a taken-but-unremoved shard group.
    ///
    /// Old code `mem::take`d the group's shards, fed the RS-recovered data
    /// shard to KCP with `?` BEFORE `shard_groups.remove()`, so a hostile
    /// SIZE field (recovered slice < KCP_OVERHEAD → `Err`) returned early
    /// with the group still registered: `shards == []`, `received_count >=
    /// data_shards`. The next FEC datagram for the same group then indexed
    /// the empty vec at the DATA/parity store sites → panic → abort under
    /// `panic="abort"` — unauthenticated remote crash.
    #[test]
    fn test_fec_recovery_feed_error_does_not_strand_group() {
        let config = fec_config(); // data_shards = 3, parity_shards = 2
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let mut session = KcpSession::new(7, "127.0.0.1:9999".parse().unwrap(), config, tx);

        // Offline search for a parity byte that makes the RS-recovered data
        // shard carry SIZE >= 3 (recovered.len() == 4 here, so the feed
        // slice is SIZE-2 <= 2 bytes — always < KCP_OVERHEAD → Err). The
        // decode matrix is content-independent, so the winner is
        // deterministic for a fixed (parity_slot, byte) pair.
        let fec = Fec::new(3, 2);
        let mut steering: Option<(usize, u8)> = None;
        'search: for parity_slot in [3usize, 4] {
            for e in 0u8..=255 {
                let mut shards: Vec<Option<Vec<u8>>> = vec![None; 5];
                shards[0] = Some(vec![2, 0, 0xaa, 0xbb]);
                shards[1] = Some(vec![2, 0, 0xcc, 0xdd]);
                shards[parity_slot] = Some(vec![e, 0x11, 0x22, 0x33]);
                if !fec.decode(&mut shards) {
                    continue; // singular selection for this slot — try next
                }
                let recovered = shards[2].as_ref().expect("slot 2 recovered");
                let size = u16::from_le_bytes([recovered[0], recovered[1]]) as usize;
                if size >= 3 {
                    steering = Some((parity_slot, e));
                    break 'search;
                }
            }
        }
        let (parity_slot, e) = steering.expect("steering byte found");

        // Session-level sequence (all datagrams share shard_begin 0).
        let data0 = fec_datagram(0, TYPE_DATA, &[2, 0, 0xaa, 0xbb]);
        let data1 = fec_datagram(1, TYPE_DATA, &[2, 0, 0xcc, 0xdd]);
        let parity = fec_datagram(parity_slot as u32, TYPE_PARITY, &[e, 0x11, 0x22, 0x33]);

        session.input(&data0).expect("data shard 0 accepted");
        session.input(&data1).expect("data shard 1 accepted");
        // Third shard fills data_shards → decode path → recovered slot 2
        // feeds KCP a < 24-byte slice → Err. Pre-fix code returned BEFORE
        // removing the group, stranding `shards == []`.
        assert!(
            session.input(&parity).is_err(),
            "hostile SIZE on the recovered shard must surface as an error"
        );

        // Fourth datagram for the same group: pre-fix it indexed the
        // stranded empty vec → panic. Must return Ok (fresh group) instead.
        let panicked =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| session.input(&data0)));
        match panicked {
            Ok(res) => assert!(res.is_ok(), "post-recovery group must restart cleanly"),
            Err(_) => {
                panic!("stranded FEC group panicked on the next datagram (abort under panic=abort)")
            }
        }
    }

    #[test]
    fn test_fec_parity_recovery() {
        let config = fec_config(); // non-stream: each send = one output packet
        let (tx1, _rx1) = tokio::sync::mpsc::channel(16);
        let mut sender = KcpSession::new(4, "127.0.0.1:9001".parse().unwrap(), config.clone(), tx1);
        let (tx2, mut rx2) = tokio::sync::mpsc::channel(16);
        let mut receiver = KcpSession::new(4, "127.0.0.1:9000".parse().unwrap(), config, tx2);

        // Send 3 packets, running update after each to flush individually.
        let mut all_packets = Vec::new();
        let mut now_ms = 0u32;

        sender.send(b"parity test payload").unwrap();
        for _ in 0..10 {
            now_ms += 10;
            all_packets.extend(sender.update(now_ms).unwrap());
        }
        sender.send(b"filler-a").unwrap();
        for _ in 0..10 {
            now_ms += 10;
            all_packets.extend(sender.update(now_ms).unwrap());
        }
        sender.send(b"filler-b").unwrap();
        for _ in 0..20 {
            now_ms += 10;
            all_packets.extend(sender.update(now_ms).unwrap());
        }

        let data_packets: Vec<_> = all_packets
            .iter()
            .filter(|p| p.len() >= 6 && u16::from_le_bytes([p[4], p[5]]) == TYPE_DATA)
            .collect();
        assert!(
            data_packets.len() >= 3,
            "should have at least 3 data shards, got {} data / {} total",
            data_packets.len(),
            all_packets.len()
        );

        // Drop the second data shard (data_idx=1), feed rest to receiver.
        let mut skipped = false;
        let mut data_idx = 0u32;
        for pkt in &all_packets {
            if pkt.len() < 6 {
                continue;
            }
            let flag = u16::from_le_bytes([pkt[4], pkt[5]]);
            if flag == TYPE_DATA {
                if data_idx == 1 && !skipped {
                    skipped = true;
                    data_idx += 1;
                    continue;
                }
                data_idx += 1;
            }
            receiver.input(pkt).unwrap();
        }
        assert!(skipped, "should have skipped second data shard");

        // Drive receiver to complete FEC decode.
        for _ in 0..40 {
            now_ms += 10;
            let rpkts = receiver.update(now_ms).unwrap();
            for pkt in rpkts {
                sender.input(&pkt).unwrap();
            }
            receiver.recv_and_push().unwrap();
            sender.update(now_ms + 100).unwrap();
            sender.recv_and_push().unwrap();
        }

        let mut got = Vec::new();
        while let Ok(data) = rx2.try_recv() {
            got.push(data);
        }
        let payload_found = got.iter().any(|d| d == b"parity test payload");
        assert!(
            payload_found,
            "should recover parity test payload, got: {:?}",
            got
        );
    }

    #[test]
    fn test_fec_enabled_parity_shards_on_wire() {
        // Verify parity shards appear when data_shards packets are collected.
        let config = fec_config(); // data_shards=3, parity_shards=2
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let mut sender = KcpSession::new(5, "127.0.0.1:9999".parse().unwrap(), config, tx);

        // Send 3 packets interleaved with update to force KCP to produce
        // separate output packets (stream mode coalesces otherwise).
        sender.send(b"a").unwrap();
        let packets1 = sender.update(10).unwrap();
        sender.send(b"b").unwrap();
        let packets2 = sender.update(20).unwrap();
        sender.send(b"c").unwrap();
        let packets3 = sender.update(30).unwrap();

        let all_packets: Vec<&Vec<u8>> = packets1
            .iter()
            .chain(packets2.iter())
            .chain(packets3.iter())
            .collect();

        // Should have at least 3 data shards. Parity may follow in later updates.
        let data_count = all_packets
            .iter()
            .filter(|p| p.len() >= 6 && u16::from_le_bytes([p[4], p[5]]) == TYPE_DATA)
            .count();
        assert!(
            data_count >= 3,
            "should have at least 3 data shards, got {}",
            data_count
        );

        // Run more updates to flush parity.
        let mut parity_count = 0usize;
        for tick in 0..20 {
            let packets = sender.update(40 + tick * 10).unwrap();
            parity_count += packets
                .iter()
                .filter(|p| p.len() >= 6 && u16::from_le_bytes([p[4], p[5]]) == TYPE_PARITY)
                .count();
            if parity_count >= 2 {
                break;
            }
        }
        assert!(
            parity_count >= 2,
            "should have at least 2 parity shards, got {}",
            parity_count
        );
    }

    #[test]
    fn test_fec_decode_drops_non_fec_packets() {
        // Non-FEC packets (flag != 0xf1/0xf2) should be treated as raw KCP.
        // Use no-FEC config so the session passes through to kcp directly.
        let config = test_config(); // data_shards=0, parity_shards=0
        let (tx1, _rx1) = tokio::sync::mpsc::channel(16);
        let mut receiver = KcpSession::new(
            0, // conv must match raw packet's embedded conv (0 for all-zeros)
            "127.0.0.1:9999".parse().unwrap(),
            config,
            tx1,
        );

        // Build a raw KCP packet (not FEC format, but valid KCP header).
        // KCP header: conv(4B) + cmd(1B) + frg(1B) + wnd(2B) + ...
        // All zeros = conv=0, cmd=0 (invalid — PUSH is 0x51), frg=0 — will not cause panic.
        let raw_pkt = [0u8; 24]; // minimum KCP header size
                                 // This may or may not produce an error from kcp (depends on internal
                                 // validation), but it should NOT panic.
        let _ = receiver.input(&raw_pkt);
    }

    /// Build a raw KCP PUSH segment with a 24-byte header (same wire layout
    /// as the `make_push` helper in protocol.rs tests). 0x51 = KCP_CMD_PUSH.
    fn make_push(conv: u32, sn: u32, frg: u8, ts: u32, data: &[u8]) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(24 + data.len());
        pkt.extend_from_slice(&conv.to_le_bytes());
        pkt.push(0x51);
        pkt.push(frg);
        pkt.extend_from_slice(&128u16.to_le_bytes()); // wnd
        pkt.extend_from_slice(&ts.to_le_bytes());
        pkt.extend_from_slice(&sn.to_le_bytes());
        pkt.extend_from_slice(&0u32.to_le_bytes()); // una
        pkt.extend_from_slice(&(data.len() as u32).to_le_bytes());
        pkt.extend_from_slice(data);
        pkt
    }

    #[test]
    fn test_fec_stale_partial_group_pruned_by_timeout() {
        // A partially-filled FEC group must be dropped once it receives no
        // shard for FEC_GROUP_EXPIRE_MS, mirroring kcp-go fec.go's timeout
        // policy (`fecExpire`). The existing MAX_SHARD_SETS cap stays on top.
        let config = fec_config(); // data_shards=3, parity_shards=2
        let (tx1, _rx1) = tokio::sync::mpsc::channel(16);
        let mut sender = KcpSession::new(6, "127.0.0.1:9001".parse().unwrap(), config.clone(), tx1);
        let (tx2, _rx2) = tokio::sync::mpsc::channel(16);
        let mut receiver = KcpSession::new(6, "127.0.0.1:9000".parse().unwrap(), config, tx2);

        // Pin the FEC clock so the silent gap can be simulated deterministically.
        receiver.set_fec_clock_ms(0);

        // Produce one complete FEC group and feed only 2 of its 3 data shards,
        // so the group never completes.
        sender.send(b"one").unwrap();
        sender.send(b"two").unwrap();
        sender.send(b"three").unwrap();
        let mut packets = Vec::new();
        for tick in 0..30 {
            packets.extend(sender.update(10 + tick * 10).unwrap());
            if packets
                .iter()
                .filter(|p| p.len() >= 6 && u16::from_le_bytes([p[4], p[5]]) == TYPE_DATA)
                .count()
                >= 3
            {
                break;
            }
        }
        let mut fed = 0usize;
        for pkt in &packets {
            if pkt.len() >= 6 && u16::from_le_bytes([pkt[4], pkt[5]]) == TYPE_DATA && fed < 2 {
                receiver.input(pkt).unwrap();
                fed += 1;
            }
        }
        assert_eq!(fed, 2);
        assert_eq!(receiver.shard_groups.len(), 1, "partial group retained");

        // Still within the expiry window: prune must keep the group.
        receiver.set_fec_clock_ms(FEC_GROUP_EXPIRE_MS - 1);
        receiver.prune_old_groups();
        assert_eq!(
            receiver.shard_groups.len(),
            1,
            "active group survives prune"
        );

        // Group silent longer than FEC_GROUP_EXPIRE_MS: prune (as invoked from
        // input()) must drop the stale residue.
        receiver.set_fec_clock_ms(FEC_GROUP_EXPIRE_MS + 1);
        receiver.prune_old_groups();
        assert!(
            receiver.shard_groups.is_empty(),
            "stale partial group must be pruned after FEC_GROUP_EXPIRE_MS"
        );
    }

    #[test]
    fn test_zero_len_push_consumed_without_forwarding() {
        // A len=0 PUSH segment must be consumed without being forwarded as an
        // empty frame — an empty frame would make KcpStream::poll_read return
        // Ok(0), which tokio treats as EOF and tears the connection down.
        let config = test_config();
        let (tx2, mut rx2) = tokio::sync::mpsc::channel(16);
        let mut s2 = KcpSession::new(9, "127.0.0.1:9000".parse().unwrap(), config, tx2);

        // Empty PUSH first (sn=0), then a real PUSH (sn=1) from the same peer.
        s2.input(&make_push(9, 0, 0, 0, b"")).unwrap();
        s2.input(&make_push(9, 1, 0, 0, b"after empty")).unwrap();

        s2.update(10).unwrap();
        s2.recv_and_push().unwrap();

        let mut frames = Vec::new();
        while let Ok(d) = rx2.try_recv() {
            frames.push(d);
        }
        assert!(
            frames.iter().all(|f| !f.is_empty()),
            "no empty frame may be forwarded, got {:?}",
            frames
        );
        assert_eq!(frames, vec![b"after empty".to_vec()]);
    }

    #[test]
    fn test_zero_len_push_in_fragment_chain_reassembles() {
        // An empty segment in the MIDDLE of a fragment chain (frg=1 empty,
        // frg=0 carries data) must not corrupt reassembly: the chain's total
        // peek size is non-zero, so the normal path merges it into one frame.
        // Non-stream mode: stream-mode sessions reject frg>0 PUSH segments
        // outright (see `stream_mode_rejects_frg_positive_push_without_killing_session`),
        // so the fragment-chain path is only reachable with `stream: false`.
        let config = KcpConfig {
            stream: false,
            ..test_config()
        };
        let (tx2, mut rx2) = tokio::sync::mpsc::channel(16);
        let mut s2 = KcpSession::new(10, "127.0.0.1:9000".parse().unwrap(), config, tx2);

        s2.input(&make_push(10, 0, 1, 0, b"")).unwrap();
        s2.input(&make_push(10, 1, 0, 0, b"tail")).unwrap();

        s2.update(10).unwrap();
        s2.recv_and_push().unwrap();

        let mut frames = Vec::new();
        while let Ok(d) = rx2.try_recv() {
            frames.push(d);
        }
        assert_eq!(frames, vec![b"tail".to_vec()]);
    }

    #[tokio::test]
    async fn test_snd_backlog_crossing_wakes_parked_writer() {
        // Regression test for the snd_notify notification path. The existing
        // counter-only tests prove snd_backlog drains below the threshold, but
        // never check that a poll_write already parked on the snd_notify waiter
        // is actually woken. When snd_backlog crosses below
        // KCP_SND_BACKLOG_THRESHOLD, reconcile_snd_backlog must notify_one()
        // (which fires a registered waiter); if it used notify_waiters with no
        // stored-permit fallback the parked writer would sleep forever even
        // though the queue drained.
        let (tx1, _rx1) = tokio::sync::mpsc::channel::<Vec<u8>>(512);
        let mut s1 = KcpSession::new(89, "127.0.0.1:9001".parse().unwrap(), test_config(), tx1);
        let (tx2, mut rx2) = tokio::sync::mpsc::channel::<Vec<u8>>(512);
        let mut s2 = KcpSession::new(89, "127.0.0.1:9000".parse().unwrap(), test_config(), tx2);

        // Close the peer's window and fill snd_queue past the threshold.
        s1.input(&make_header_pkt(89, 0x54, 0)).unwrap();
        assert_eq!(s1.kcp.rmt_wnd(), 0);
        let mss = s1.kcp.mss();
        let mut sends = 0;
        while s1.kcp.wait_snd() < KCP_SND_BACKLOG_THRESHOLD {
            s1.send(vec![0u8; mss]).unwrap();
            sends += 1;
            assert!(sends < 100_000);
        }
        assert!(s1.snd_backlog.load(Ordering::Relaxed) >= KCP_SND_BACKLOG_THRESHOLD);

        // Simulate a poll_write that has parked on snd_notify: register the
        // waiter and confirm it is pending (not yet woken).
        let (_, notify) = s1.snd_backlog_handle();
        let mut notified = Box::pin(notify.clone().notified_owned());
        assert!(futures_util::poll!(&mut notified).is_pending());

        // Reopen the peer's window and pump both directions until the backlog
        // drains below the threshold — the crossing fires notify_one() and must
        // wake the parked waiter above.
        s1.input(&make_header_pkt(89, 0x54, 128)).unwrap();
        let mut now_ms = 0u32;
        let mut rounds = 0;
        while s1.snd_backlog.load(Ordering::Relaxed) >= KCP_SND_BACKLOG_THRESHOLD {
            now_ms += 10;
            let pkts1 = s1.update(now_ms).unwrap();
            for p in &pkts1 {
                s2.input(p).unwrap();
            }
            s2.recv_and_push().unwrap();
            let pkts2 = s2.update(now_ms).unwrap();
            for p in &pkts2 {
                s1.input(p).unwrap();
            }
            s1.recv_and_push().unwrap();
            while rx2.try_recv().is_ok() {
                // Keep s2's receive window open by draining delivered data.
            }
            rounds += 1;
            assert!(
                rounds < 1000,
                "snd_backlog should drain below threshold after window reopens"
            );
        }
        assert!(s1.snd_backlog.load(Ordering::Relaxed) < KCP_SND_BACKLOG_THRESHOLD);
        // The parked writer must have been woken by the crossing notification.
        assert!(
            futures_util::poll!(&mut notified).is_ready(),
            "parked poll_write must be woken once snd_backlog crosses below the threshold"
        );
    }

    #[tokio::test]
    async fn test_snd_notify_stores_permit_for_late_writer() {
        // Locks in the stored-permit contract of snd_notify. reconcile_snd_backlog
        // and mark_dead use notify_one() (NOT notify_waiters()) so a notification
        // fired before poll_write registers its waiter is not lost.
        //
        // This is the exact lost-wakeup window: the driver crosses the backlog
        // threshold downward while poll_write sits between its gate check and
        // waiter registration. notify_one() stores a permit when no waiter is
        // registered, which the just-registered notified_owned() consumes
        // immediately. notify_waiters() stores NO permit in this scenario, so the
        // late waiter would stay Pending and the writer would sleep forever — this
        // test pins the implementation to notify_one().
        let (read_tx, _read_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
        let session = KcpSession::new(
            90,
            "127.0.0.1:9999".parse().unwrap(),
            test_config(),
            read_tx,
        );
        let (_, notify) = session.snd_backlog_handle();

        // Driver finishes the crossing notification before any waiter registered.
        notify.notify_one();

        // A late-arriving writer must consume the stored permit right away.
        let mut n = Box::pin(notify.notified_owned());
        assert!(
            futures_util::poll!(&mut n).is_ready(),
            "notify_one must store a permit that a late waiter consumes immediately"
        );
    }

    #[test]
    fn test_fec_last_shard_zero_copy_parity_and_pool_recycling() {
        // Exercise both FEC encode paths for the final data shard in a 4+2
        // group: (1) equal-length full-MTU shards (in-place borrow from
        // `self.packets`), and (2) shorter final shard (padded copy), plus
        // verify decode recovery and datagram pool recycling on group retire.
        let mut cfg = test_config();
        cfg.data_shards = 4;
        cfg.parity_shards = 2;

        let tx_pool = Arc::new(ArrayQueue::new(64));
        let rx_pool = Arc::new(ArrayQueue::new(64));
        let (tx1, _rx1) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        let (tx2, mut rx2) = tokio::sync::mpsc::channel::<Vec<u8>>(64);

        let mut sender = KcpSession::with_chunk_pool(
            77,
            "127.0.0.1:10001".parse().unwrap(),
            cfg.clone(),
            tx1,
            tx_pool,
        );
        let mut receiver = KcpSession::with_chunk_pool(
            77,
            "127.0.0.1:10002".parse().unwrap(),
            cfg,
            tx2,
            rx_pool.clone(),
        );

        // Send enough bytes to produce at least two full FEC groups: one full
        // equal-length group and one tail group with a shorter last shard.
        let mss = sender.kcp.mss();
        let payload: Vec<u8> = (0..(mss * 7 + 137)).map(|i| (i % 251) as u8).collect();
        sender.send_chunked(&payload).unwrap();
        let pkts = sender.force_flush(10).unwrap();
        assert!(
            pkts.len() >= 12,
            "expected >= 2 complete 4+2 FEC groups, got {} packets",
            pkts.len()
        );

        // Group 1 (pkts 0..6): drop data shard #3 (last data shard, equal-len
        // in-place path) and deliver the remaining 3 data shards + 1st parity
        // shard to prove the zero-copy parity reconstructs shard #3 bit-for-bit.
        for (i, p) in pkts[..5].iter().enumerate() {
            if i == 3 {
                continue;
            }
            receiver.input(p).unwrap();
        }
        assert!(
            receiver.shard_groups.is_empty(),
            "recovered FEC group 1 must be retired immediately"
        );
        assert!(
            !receiver.fec_rx_pool.is_empty(),
            "decoded FEC group must return shard buffers to session-private fec_rx_pool"
        );
        assert!(
            !receiver.fec_group_pool.is_empty(),
            "decoded FEC group must return outer shard slot vec to fec_group_pool"
        );

        // Group 2 (pkts 6..12): deliver all 4 data shards loss-free (with a
        // shorter tail shard #9) to exercise the zero-copy last-data-shard
        // fast path + pool return.
        for p in &pkts[6..10] {
            receiver.input(p).unwrap();
        }
        assert!(
            receiver.shard_groups.is_empty(),
            "loss-free FEC group 2 must be retired via zero-copy last-shard fast path"
        );

        // Also verify the shorter-tail-shard parity encode path by dropping
        // tail shard #9 on a fresh receiver and reconstructing it from parity.
        let (tx3, mut rx3) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        let mut receiver2 = KcpSession::with_chunk_pool(
            77,
            "127.0.0.1:10003".parse().unwrap(),
            sender.config.clone(),
            tx3,
            Arc::new(ArrayQueue::new(64)),
        );
        for p in &pkts[..4] {
            receiver2.input(p).unwrap();
        }
        for (i, p) in pkts[6..11].iter().enumerate() {
            if i == 3 {
                continue; // drop shorter tail data shard #9
            }
            receiver2.input(p).unwrap();
        }
        assert!(receiver2.shard_groups.is_empty());
        receiver2.recv_and_push().unwrap();
        let mut got2 = Vec::new();
        while let Ok(chunk) = rx3.try_recv() {
            got2.extend_from_slice(&chunk);
        }
        assert_eq!(got2, payload);

        receiver.recv_and_push().unwrap();
        let mut got = Vec::new();
        while let Ok(chunk) = rx2.try_recv() {
            got.extend_from_slice(&chunk);
        }
        assert_eq!(got, payload);
    }
}
