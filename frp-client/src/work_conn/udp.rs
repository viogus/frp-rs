//! Client-side UDP/SUDP work-connection family.
//!
//! Split out of `work_conn.rs` as a pure text move; the parent imports
//! `run_udp_work_conn` and its inline test module re-imports the UDP session
//! helpers it drives.

use std::collections::VecDeque;
use std::sync::Weak;

use super::*;

#[allow(clippy::too_many_arguments)]
/// Per-remote UDP session: receives replies from the local service on its
/// dedicated socket and forwards them to the work-conn writer channel.
/// Exits after `UDP_SESSION_IDLE_TIMEOUT` of no traffic and removes itself
/// from the session table so its ephemeral port is released.
///
/// 30s = Go parity (pkg/proto/udp/udp.go writerFn): Go sets a 30s
/// `SetReadDeadline` on the REAL dialed UDP conn, refreshed on every packet
/// in BOTH directions — a session that goes 30s without ANY traffic (inbound
/// reply or outbound write) is evicted. frp-rs was 60s; the extra 30s held
/// ephemeral ports + a session-table entry on idle remotes.
pub(super) const UDP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// The same idle threshold in milliseconds, for the u64 epoch-millis
/// liveness timestamps (kept in sync with `UDP_SESSION_IDLE_TIMEOUT`).
pub(super) const UDP_SESSION_IDLE_TIMEOUT_MS: u64 = UDP_SESSION_IDLE_TIMEOUT.as_millis() as u64;

/// Application-level keepalive Ping interval on UDP/SUDP work conns,
/// FIXED at 30s (audit F1).
///
/// Go parity: client/proxy/udp.go heartbeatFn hardcodes 30s and is wired
/// unconditionally — no config can change it (Go has no per-proxy
/// transport keepalive knob for this; dial_server_keepalive in frp-rs is a
/// socket-level SO_KEEPALIVE setting for the control/TCP dials and never
/// reaches this pinger). The server side relies on it: server/proxy/udp.go
/// workConnReaderFn sets a 60s per-read deadline on the UDP work conn, so a
/// configurable (7200s default) interval killed idle conns after 60s — the
/// Rust server's UDP_WORK_CONN_READ_TIMEOUT is the same 60s.
pub(super) const UDP_WORK_CONN_PING_INTERVAL: Duration = Duration::from_secs(30);

/// Monotonic timestamp in milliseconds for per-packet UDP session liveness.
///
/// Backed by a process-wide `OnceLock<std::time::Instant>` rather than
/// `SystemTime::now()` so liveness checks are immune to NTP/wall-clock jumps
/// and avoid wall-clock queries on the hot path. Offset by 24 hours (`BASE_MS`)
/// so values are strictly non-zero and relative backdating via `saturating_sub`
/// never underflows near process startup.
pub(super) fn now_epoch_ms() -> u64 {
    static MONO_EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    const BASE_MS: u64 = 86_400_000;
    BASE_MS.saturating_add(
        MONO_EPOCH
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_millis() as u64,
    )
}

/// One remote visitor's UDP session: its own local socket (bound to a fresh
/// ephemeral port on the local IP) plus bookkeeping.
///
/// `last_active` is an `Arc<AtomicU64>` holding epoch milliseconds, SHARED
/// with the session's reader task (`run_udp_session`). The reader task
/// refreshes it per inbound packet (local replies) with one lock-free
/// Relaxed store — that side of the per-packet path takes no shard lock.
/// The work-conn reader refreshes it per remote datagram in place under the
/// shard lock (one Relaxed store with pre-sampled epoch ms — avoiding an
/// `Arc<AtomicU64>` clone/drop pair per packet).
pub(super) struct UdpSession {
    pub(super) socket: Arc<UdpSocket>,
    pub(super) last_active: Arc<AtomicU64>,
    pub(super) first_packet: bool,
}

/// Per-session unreplied tracking metadata paired with [`UdpSessionTable`]'s
/// FIFO eviction queue (`#5701`).
///
/// Kept alongside the sharded [`UdpSession`] maps so steady-state hit paths
/// never touch the unreplied mutex or refresh FIFO eviction order, and `socket`
/// is held as a [`Weak`] reference so table metadata never pins an OS socket FD
/// after eviction or idle reap.
struct UdpSessionEntry {
    session_id: u64,
    socket: Weak<UdpSocket>,
    replied: Arc<AtomicBool>,
    abort_handle: tokio::task::AbortHandle,
}

struct UnrepliedState {
    entries: HashMap<SocketAddr, UdpSessionEntry>,
    fifo: VecDeque<(SocketAddr, u64)>,
}

/// Sharded remote-visitor session table (8 shards).
///
/// The session reader task's per-packet liveness refresh is lock-free: it
/// shares an `Arc<AtomicU64>` with the table entry, so its per-packet path
/// is one Relaxed store with no shard-lock acquire or hash lookup. The
/// work-conn reader's per-packet path DOES take the shard — a short
/// lock + hash lookup to fetch the session's send socket (via the
/// reader-owned mirror) and its `last_active` Arc — but concurrent remotes
/// hash to different shards, so traffic never serializes on a single cache
/// line, and no critical section is held across an await (bind/connect
/// happen outside any lock). The `first_packet` flag is written only by the
/// work-conn reader between the map insert and the same iteration's clear
/// (no await in between), so mirror-arm hits can only ever observe it as
/// `false`; the session reader task never touches it.
pub(super) struct UdpSessionTable {
    // Lock ordering: `unreplied` (outer) -> `shards[i]` (inner). Never acquire
    // `unreplied` while holding any shard lock.
    unreplied: std::sync::Mutex<UnrepliedState>,
    shards: [std::sync::Mutex<HashMap<SocketAddr, UdpSession>>; UDP_SESSION_SHARDS],
    next_session_id: AtomicU64,
    cap: usize,
}

const UDP_SESSION_SHARDS: usize = 8;

/// Reply datagram routed from a per-remote session socket to the single
/// work-conn writer task, carrying the buffer-return channel for P1 reuse.
type UdpReplyItem = (SocketAddr, Vec<u8>, mpsc::Sender<Vec<u8>>);

impl UdpSessionTable {
    pub(super) fn new() -> Self {
        Self::with_cap(UDP_SESSION_CAP)
    }

    pub(super) fn with_cap(cap: usize) -> Self {
        Self {
            unreplied: std::sync::Mutex::new(UnrepliedState {
                entries: HashMap::new(),
                fifo: VecDeque::new(),
            }),
            shards: std::array::from_fn(|_| std::sync::Mutex::new(HashMap::new())),
            next_session_id: AtomicU64::new(0),
            cap,
        }
    }

    #[cfg(test)]
    pub(super) fn cap(&self) -> usize {
        self.cap
    }

    pub(super) fn contains(&self, remote: &SocketAddr) -> bool {
        self.shard(remote).contains_key(remote)
    }

    /// Evict the oldest live session that has not yet received any datagram
    /// from the local backend (`replied == false`), in strict FIFO creation
    /// order (`#5701`).
    ///
    /// Stale `(addr, gen_id)` nodes from sessions that already idle-reaped (or
    /// were recreated under a newer `session_id`) and sessions that have since
    /// received a backend reply (`replied == true`) are skipped and discarded.
    /// When an unreplied victim is found, it is removed from its shard and its
    /// `run_udp_session` task is aborted immediately so its UDP socket FD can
    /// close without waiting for the 30s idle timeout.
    pub(super) fn evict_oldest_unreplied(&self) -> Option<SocketAddr> {
        let mut unreplied = self.unreplied.lock().unwrap_or_else(|e| e.into_inner());
        while let Some((addr, gen_id)) = unreplied.fifo.pop_front() {
            let expected_ptr = match unreplied.entries.get(&addr) {
                Some(meta)
                    if meta.session_id == gen_id && !meta.replied.load(Ordering::Acquire) =>
                {
                    meta.socket.as_ptr()
                }
                _ => continue,
            };
            let removed_from_shard = {
                let mut map = self.shard(&addr);
                let matches = map
                    .get(&addr)
                    .is_some_and(|live| std::ptr::eq(Arc::as_ptr(&live.socket), expected_ptr));
                if matches {
                    map.remove(&addr);
                    true
                } else {
                    false
                }
            };
            let Some(meta) = unreplied.entries.remove(&addr) else {
                continue;
            };
            if removed_from_shard {
                drop(unreplied);
                meta.abort_handle.abort();
                return Some(addr);
            }
        }
        None
    }

    fn remove_session_if_matches(
        &self,
        remote: &SocketAddr,
        session_id: u64,
        socket: &Arc<UdpSocket>,
    ) {
        let mut unreplied = self.unreplied.lock().unwrap_or_else(|e| e.into_inner());
        {
            let mut map = self.shard(remote);
            if map
                .get(remote)
                .is_some_and(|entry| Arc::ptr_eq(&entry.socket, socket))
            {
                map.remove(remote);
            }
        }
        if unreplied
            .entries
            .get(remote)
            .is_some_and(|meta| meta.session_id == session_id)
        {
            unreplied.entries.remove(remote);
        }
    }

    /// Look up `remote` (refreshing `last_active` without disturbing unreplied
    /// FIFO eviction order) or create a new per-remote UDP session, evicting
    /// the oldest unreplied session first when at capacity (`#5701`).
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn get_or_create_session(
        self: &Arc<Self>,
        remote: SocketAddr,
        local_addr: SocketAddr,
        proxy_name: &str,
        write_tx: &mpsc::Sender<UdpReplyItem>,
        session_alive: &Arc<AtomicBool>,
        udp_packet_size: usize,
        reader_cancel: &tokio::sync::watch::Receiver<bool>,
        reader_socks: &mut HashMap<SocketAddr, Arc<UdpSocket>>,
        last_cap_warn: &mut Option<tokio::time::Instant>,
    ) -> Option<bool> {
        let now_ms = now_epoch_ms();
        let hit = {
            let map = self.shard(&remote);
            match map.get(&remote) {
                Some(entry) => {
                    entry.last_active.store(now_ms, Ordering::Relaxed);
                    let need_mirror_sync = reader_socks
                        .get(&remote)
                        .is_none_or(|m| !Arc::ptr_eq(m, &entry.socket));
                    let sync_sock = if need_mirror_sync {
                        Some(entry.socket.clone())
                    } else {
                        None
                    };
                    Some((sync_sock, entry.first_packet))
                }
                None => None,
            }
        };
        if let Some((sync_sock, first_packet)) = hit {
            if let Some(s) = sync_sock {
                reader_socks.insert(remote, s);
            }
            return Some(first_packet);
        }

        if self.cap == 0 {
            return None;
        }

        while self.at_session_cap() {
            if let Some(evicted) = self.evict_oldest_unreplied() {
                reader_socks.remove(&evicted);
            } else if self.at_session_cap() {
                let now = tokio::time::Instant::now();
                if last_cap_warn.is_none_or(|t| now.duration_since(t) > Duration::from_secs(5)) {
                    warn!(
                        proxy_name = %proxy_name,
                        cap = %self.cap,
                        remote = %remote,
                        "UDP '{}': session cap {} reached with no unreplied sessions to evict; dropping datagram from new remote {}",
                        proxy_name,
                        self.cap,
                        remote
                    );
                    *last_cap_warn = Some(now);
                }
                return None;
            }
        }

        let bind = SocketAddr::new(local_addr.ip(), 0);
        let sock = match UdpSocket::bind(bind).await {
            Ok(s) => s,
            Err(e) => {
                warn!(
                    proxy_name = %proxy_name,
                    remote = %remote,
                    error = %e,
                    "UDP: failed to bind per-remote socket"
                );
                return None;
            }
        };
        // Connect to the local service so replies can only arrive from it
        // (source filtering — a local process can no longer inject datagrams
        // tagged as this remote). Requests still go out via send().
        if let Err(e) = sock.connect(local_addr).await {
            warn!(
                proxy_name = %proxy_name,
                remote = %remote,
                error = %e,
                "UDP: failed to connect per-remote socket to local service"
            );
            return None;
        }
        let sock = Arc::new(sock);

        // Re-check cap in case a concurrent caller inserted during bind/connect.
        while !self.contains(&remote) && self.at_session_cap() {
            if let Some(evicted) = self.evict_oldest_unreplied() {
                reader_socks.remove(&evicted);
            } else if self.at_session_cap() {
                return None;
            }
        }

        let mut unreplied = self.unreplied.lock().unwrap_or_else(|e| e.into_inner());
        let mut map = self.shard(&remote);
        if let Some(entry) = map.get(&remote) {
            if reader_socks
                .get(&remote)
                .is_none_or(|m| !Arc::ptr_eq(m, &entry.socket))
            {
                reader_socks.insert(remote, entry.socket.clone());
            }
            return Some(entry.first_packet);
        }

        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let replied = Arc::new(AtomicBool::new(false));
        let last_active = Arc::new(AtomicU64::new(now_epoch_ms()));
        let (ret_tx, ret_rx) = mpsc::channel::<Vec<u8>>(8);
        let task = tokio::spawn(run_udp_session(
            sock.clone(),
            remote,
            session_id,
            replied.clone(),
            write_tx.clone(),
            session_alive.clone(),
            udp_packet_size,
            self.clone(),
            last_active.clone(),
            reader_cancel.clone(),
            ret_tx,
            ret_rx,
        ));
        let abort_handle = task.abort_handle();
        map.insert(
            remote,
            UdpSession {
                socket: sock.clone(),
                last_active,
                first_packet: true,
            },
        );
        drop(map);

        let state = &mut *unreplied;
        state.entries.insert(
            remote,
            UdpSessionEntry {
                session_id,
                socket: Arc::downgrade(&sock),
                replied,
                abort_handle,
            },
        );
        state.fifo.push_back((remote, session_id));
        let compact_threshold = self.cap.saturating_mul(2).max(16);
        if state.fifo.len() > compact_threshold {
            let entries = &state.entries;
            state.fifo.retain(|&(addr, id)| {
                entries
                    .get(&addr)
                    .is_some_and(|e| e.session_id == id && !e.replied.load(Ordering::Acquire))
            });
        }
        if state.entries.len() > compact_threshold {
            state.entries.retain(|_, e| e.socket.strong_count() > 0);
        }
        drop(unreplied);

        reader_socks.insert(remote, sock);
        Some(true)
    }

    /// Fast deterministic shard index over `(IpAddr, u16)` using SplitMix64
    /// integer mixing — zero SipHash setup per packet while spreading
    /// sequential ports and adjacent IPs evenly across all shards.
    #[inline]
    pub(super) fn shard_idx(remote: &SocketAddr) -> usize {
        let mut h: u64 = match remote.ip() {
            IpAddr::V4(v4) => u32::from_be_bytes(v4.octets()) as u64,
            IpAddr::V6(v6) => {
                let b = v6.octets();
                let hi = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                let lo = u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
                hi.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ lo
            }
        };
        h ^= (remote.port() as u64).wrapping_mul(0x517c_c1b7_2722_0a95);
        h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        h ^= h >> 31;
        (h as usize) % UDP_SESSION_SHARDS
    }

    /// Lock the shard owning `remote`.
    pub(super) fn shard(
        &self,
        remote: &SocketAddr,
    ) -> std::sync::MutexGuard<'_, HashMap<SocketAddr, UdpSession>> {
        let idx = Self::shard_idx(remote);
        self.shards[idx].lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Lock every shard (cold paths: sweep, global inspection).
    fn lock_all(
        &self,
    ) -> [std::sync::MutexGuard<'_, HashMap<SocketAddr, UdpSession>>; UDP_SESSION_SHARDS] {
        std::array::from_fn(|i| self.shards[i].lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Total live sessions across all shards. Cold path — called only when
    /// creating a NEW remote session, so the 8 lock acquisitions amortize
    /// over the session's lifetime.
    pub(super) fn total_len(&self) -> usize {
        self.lock_all().iter().map(|m| m.len()).sum()
    }

    /// True when the per-work-conn session cap is reached (audit F6).
    pub(super) fn at_session_cap(&self) -> bool {
        self.total_len() >= self.cap
    }
}

/// Per-work-conn cap on concurrent remote-visitor UDP sessions (audit F6, `#5701`).
///
/// Each distinct remote source address costs a bound local socket (an fd + an
/// ephemeral port), a spawned reader task, a writer-channel slot, and two map
/// entries (sessions + reader mirror) — and `remote_addr` values on the wire
/// are attacker-influenced, so a spoofing peer could otherwise pin an unbounded
/// number of fds until the 30s idle reap frees them. 1024 bounds that exposure
/// at roughly the fd ceiling a default process gets while dwarfing realistic
/// concurrent-visitor counts.
///
/// Unreplied FIFO eviction semantics (`#5701`): when an unknown remote arrives
/// at the cap, the oldest session that has not yet received any datagram from
/// the local backend (`replied == false`) is evicted in FIFO creation order
/// (repeat client retries do not refresh FIFO position) and its reader task is
/// aborted immediately so its socket FD closes at once. Sessions that have
/// received at least one backend reply (`replied == true`) are never evicted by
/// unreplied pressure; when all active sessions at the cap are replied, new
/// unknown remotes have their datagrams dropped (rate-limited warn).
pub(super) const UDP_SESSION_CAP: usize = 1024;

/// Read one client-side UDP work-conn frame into `read_scratch`.
///
/// Stack-pinned via `tokio::pin!` inside `run_udp_work_conn`'s reader loop so
/// a 5s `housekeep.tick()` or benign `false -> false` `reader_cancel` wakeup
/// never cancels an in-flight `read_exact` and desynchronizes the wire framing.
async fn read_one_client_udp_frame(
    w_r: &mut tokio::io::BufReader<BoxedReadHalf>,
    read_scratch: &mut Vec<u8>,
    v2: bool,
    udp_codec: &str,
) -> Result<UdpBinaryRead, frp_core::Error> {
    if v2 && !udp_codec.is_empty() {
        // Binary UDP codec negotiated (Go v0.71.0): type-19 frames decode to
        // native SocketAddr form, skipping the per-packet String alloc +
        // reparse the message path performs.
        read_msg_v2_udp_binary_socket(w_r, read_scratch).await
    } else if v2 {
        read_msg_v2_with_udp_codec(w_r, None, read_scratch)
            .await
            .map(UdpBinaryRead::Message)
    } else {
        read_msg_v1(w_r).await.map(UdpBinaryRead::Message)
    }
}

/// Maximum consecutive ready reply datagrams written before issuing a single
/// `flush()` on buffered transports (yamux, TLS, KCP, `CipherWriter`).
const UDP_FLUSH_BATCH_MAX: usize = 16;

/// Bounded wait for the writer to return the buffer of the packet it is
/// still encoding (P1). Under a reply burst the session recv loop can outrun
/// the writer by one packet; a miss is a scheduling race, not a lost
/// steady-state buffer — this window reuses it instead of allocating a fresh
/// Vec per datagram. An absent spare still falls through to the alloc after
/// at most this delay. It must stay a *race* window: a buffer that comes back
/// is never rejected for being small (see `next_payload`), so if this wait is
/// hot again the caller is dropping hand-backs, not the writer being slow.
const UDP_SPARE_RETURN_WAIT: Duration = Duration::from_millis(1);

/// Build the buffer handed to the writer for one datagram, reusing the one
/// the writer returned for the previous packet when it is usable.
///
/// The rule that matters is that a hand-back is never discarded for being
/// smaller than the recv window. The writer returns the buffer of the
/// datagram it just encoded, which can be an uncompressed buffer of exactly
/// the datagram length or the compression scratch of a smaller compressed
/// frame. Comparing `capacity()` against the window and *rejecting* such a
/// buffer sent every later datagram back through the bounded wait in
/// `run_udp_session`: one 1 ms timer per packet, which cost 8.7x throughput
/// on the reply path before it was fixed (mechanism and measurements:
/// `docs/archive/notes/2026-11-08-udp-spare-reuse.md`). So a small hand-back
/// is replaced by one window-sized allocation rather than rejected, and the
/// alloc fallback goes through this function too, so what it produces is
/// usable next time.
///
/// Wire output is unaffected — `src` is copied verbatim either way; only
/// allocation behaviour differs. `window` is `udp_packet_size`, which is also
/// the length of the recv buffer, so `src.len() <= window` in production.
fn next_payload(spare: Option<Vec<u8>>, src: &[u8], window: usize) -> Vec<u8> {
    let window = window.max(1);
    let mut buf = match spare {
        Some(spare) if spare.capacity() >= window => spare,
        // Too small to serve the next datagram: one allocation at the window
        // size, which the writer hands back as a usable spare next time.
        _ => Vec::with_capacity(window),
    };
    buf.clear();
    buf.extend_from_slice(src);
    buf
}

#[allow(clippy::too_many_arguments)]
async fn run_udp_session(
    socket: Arc<UdpSocket>,
    remote: SocketAddr,
    session_id: u64,
    replied: Arc<AtomicBool>,
    tx: mpsc::Sender<UdpReplyItem>,
    session_alive: Arc<AtomicBool>,
    udp_packet_size: usize,
    sessions: Arc<UdpSessionTable>,
    last_active: Arc<AtomicU64>,
    mut cancel_rx: tokio::sync::watch::Receiver<bool>,
    // Buffer-return channel pair: ret_tx rides along with each packet so the
    // writer can hand the content Vec back; ret_rx receives it for reuse as
    // the next payload buffer. Receive scratch itself is borrowed on demand
    // from `frp_core::buffer_pool::PoolGuard` inside a synchronous `try_recv`
    // block so idle UDP sessions hold zero packet buffers.
    ret_tx: mpsc::Sender<Vec<u8>>,
    mut ret_rx: mpsc::Receiver<Vec<u8>>,
) {
    const MAX_DATAGRAMS_PER_WAKE: usize = 16;
    enum RecvOutcome {
        WouldBlock,
        Fatal(std::io::Error),
        Ready(Vec<u8>),
        WaitForSpare(Vec<u8>),
    }

    let window = udp_packet_size.max(1);
    let mut has_replied = false;
    let mut idle = tokio::time::interval(Duration::from_secs(1));
    idle.tick().await;
    'session: loop {
        tokio::select! {
            biased;
            changed = cancel_rx.changed() => {
                if changed.is_err() || *cancel_rx.borrow() { break; }
            }
            res = socket.readable() => {
                if let Err(e) = res {
                    debug!(remote = %remote, error = %e, "UDP session readable error");
                    break;
                }
                for _ in 0..MAX_DATAGRAMS_PER_WAKE {
                    if *cancel_rx.borrow() {
                        break 'session;
                    }
                    // Strictly synchronous receive block: `PoolGuard` is
                    // dropped before leaving this expression and never held
                    // across any `.await`.
                    let outcome = {
                        if *frp_core::buffer_pool::BUFFER_SIZE >= window {
                            let mut guard = frp_core::buffer_pool::PoolGuard::acquire();
                            match socket.try_recv_from(&mut guard.as_mut_slice()[..window]) {
                                Ok((n, _src)) => {
                                    let recv_slice = &guard.raw_buf()[..n];
                                    match ret_rx.try_recv() {
                                        Ok(spare) => RecvOutcome::Ready(next_payload(
                                            Some(spare),
                                            recv_slice,
                                            udp_packet_size,
                                        )),
                                        Err(_) => RecvOutcome::WaitForSpare(recv_slice.to_vec()),
                                    }
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                    RecvOutcome::WouldBlock
                                }
                                Err(e) => RecvOutcome::Fatal(e),
                            }
                        } else {
                            let mut tmp = vec![0u8; window];
                            match socket.try_recv_from(&mut tmp) {
                                Ok((n, _src)) => {
                                    let recv_slice = &tmp[..n];
                                    match ret_rx.try_recv() {
                                        Ok(spare) => RecvOutcome::Ready(next_payload(
                                            Some(spare),
                                            recv_slice,
                                            udp_packet_size,
                                        )),
                                        Err(_) => RecvOutcome::WaitForSpare(recv_slice.to_vec()),
                                    }
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                    RecvOutcome::WouldBlock
                                }
                                Err(e) => RecvOutcome::Fatal(e),
                            }
                        }
                    };

                    let payload = match outcome {
                        RecvOutcome::WouldBlock => break,
                        RecvOutcome::Fatal(e) => {
                            debug!(remote = %remote, error = %e, "UDP session recv error");
                            break 'session;
                        }
                        RecvOutcome::Ready(payload) => payload,
                        RecvOutcome::WaitForSpare(small_copy) => {
                            // No spare waiting: `PoolGuard` has already been
                            // dropped above, so wait out at most one bounded
                            // scheduling quantum for the writer's hand-back.
                            match tokio::time::timeout(UDP_SPARE_RETURN_WAIT, ret_rx.recv()).await {
                                Ok(Some(spare)) => {
                                    next_payload(Some(spare), &small_copy, udp_packet_size)
                                }
                                _ => next_payload(None, &small_copy, udp_packet_size),
                            }
                        }
                    };

                    if !has_replied {
                        replied.store(true, Ordering::Release);
                        has_replied = true;
                    }
                    // Refresh the shared liveness timestamp so inbound-heavy
                    // remotes (rare/no replies) are not reaped. The
                    // per-packet path is lock-free: one Relaxed atomic
                    // store into the Arc shared with the session table —
                    // no shard-lock acquire, no hash lookup.
                    last_active.store(now_epoch_ms(), Ordering::Relaxed);
                    if tx.send((remote, payload, ret_tx.clone())).await.is_err() {
                        break 'session;
                    }
                }
            }
            _ = idle.tick() => {
                // Reap only when BOTH directions have been idle: the shared
                // `last_active` AtomicU64 is refreshed by the reader on inbound
                // remote packets and by us on local replies — read it directly
                // without locking the shard every second.
                let idle_for = now_epoch_ms().saturating_sub(last_active.load(Ordering::Relaxed));
                if idle_for >= 5_000 {
                    while ret_rx.try_recv().is_ok() {}
                }
                if idle_for > UDP_SESSION_IDLE_TIMEOUT_MS {
                    debug!(remote = %remote, "UDP session idle for >30s, closing");
                    break;
                }
                if !session_alive.load(Ordering::Acquire) {
                    break;
                }
            }
        }
    }
    // Remove self from the session table (only if it still refers to us).
    sessions.remove_session_if_matches(&remote, session_id, &socket);
}

/// Go frp v0.70.1 compat (client/proxy/udp.go + pkg/proto/udp/udp.go):
/// each distinct remote visitor gets its OWN local UDP socket bound to a
/// fresh ephemeral port on the local IP. The local service therefore sees a
/// different source address per remote and replies to the right one. A
/// single shared socket + single `last_remote` (the old model) misrouted
/// responses when multiple remotes were active concurrently — every reply
/// went to whoever sent last.
///
/// Layout:
///   work-conn read loop   -> per-remote socket (keyed by UDPPacket.remote_addr)
///   per-remote socket     -> work-conn write loop (mpsc; single writer)
///   idle sessions         -> closed after UDP_SESSION_IDLE_TIMEOUT
/// Resolve the UDP local-service target from its config `host:port` string
/// (audit F2).
///
/// Go parity: the UDP proxy's Run() resolves local_ip via net.ResolveUDPAddr
/// and rebinds with JoinHostPort (client/proxy/udp.go:62-65) — a full DNS
/// lookup when local_ip is a hostname, a plain parse when it is an IP
/// literal. frp-rs configs carry the already-joined `host:port` string:
/// the fast path is a SocketAddr parse; on failure the LAST-colon split
/// isolates a numeric port so UNBRACKETED IPv6 (`"::1:8080"`) and hostnames
/// (`"db.internal:5300"`) both resolve. IP literals never hit DNS
/// (tokio lookup_host parses them as IpAddr first — same as Go, which
/// resolves IP literals without querying DNS).
pub(super) async fn resolve_udp_local_addr(
    local_addr_str: &str,
    proxy_name: &str,
) -> Option<SocketAddr> {
    if let Ok(sa) = local_addr_str.parse::<SocketAddr>() {
        return Some(sa);
    }
    let (host, port) = match local_addr_str.rsplit_once(':') {
        Some(pair) => pair,
        None => {
            warn!(proxy_name = %proxy_name, local_addr = %local_addr_str,
                "UDP work conn '{}': invalid local_addr '{}': no ':' separator", proxy_name, local_addr_str);
            return None;
        }
    };
    if host.is_empty() || port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        warn!(proxy_name = %proxy_name, local_addr = %local_addr_str,
            "UDP work conn '{}': invalid local_addr '{}': malformed host or port", proxy_name, local_addr_str);
        return None;
    }
    // The host half of a ':'-bearing string must itself be a valid IPv6
    // literal (bare "::1" without a port splits into host ":" → rejected).
    if host.contains(':') && host.parse::<IpAddr>().is_err() {
        warn!(proxy_name = %proxy_name, local_addr = %local_addr_str,
            "UDP work conn '{}': invalid local_addr '{}': malformed IPv6 host", proxy_name, local_addr_str);
        return None;
    }
    let port: u16 = match port.parse() {
        Ok(p) => p,
        Err(_) => {
            warn!(proxy_name = %proxy_name, local_addr = %local_addr_str,
                "UDP work conn '{}': invalid local_addr '{}': port out of range", proxy_name, local_addr_str);
            return None;
        }
    };
    let host_owned = host.to_string();
    // Bind the lookup iterator to a local: it borrows host_owned, and a
    // tail-expression temporary would outlive the local (E0597).
    let mut lookup = match tokio::net::lookup_host((host_owned.as_str(), port)).await {
        Ok(addrs) => addrs,
        Err(e) => {
            warn!(proxy_name = %proxy_name, local_addr = %local_addr_str, error = %e,
                "UDP work conn '{}': local_addr '{}' failed to resolve: {}", proxy_name, local_addr_str, e);
            return None;
        }
    };
    match lookup.next() {
        Some(sa) => Some(sa),
        None => {
            warn!(proxy_name = %proxy_name, local_addr = %local_addr_str,
                "UDP work conn '{}': local_addr '{}' resolved to no addresses", proxy_name, local_addr_str);
            None
        }
    }
}

/// msg::UdpAddr for a resolved local SocketAddr — the value Go sends as
/// UDPPacket.LocalAddr: the real bound socket's address (resolved, so a
/// hostname local_ip arrives here already canonical — never the raw config
/// string, which would fail UdpAddr::from_string for hostnames).
pub(super) fn udp_addr_of(sa: &SocketAddr) -> msg::UdpAddr {
    msg::UdpAddr {
        ip: sa.ip().to_string(),
        port: sa.port(),
        zone: String::new(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_udp_work_conn(
    work: IoStream,
    proxy_name: String,
    local_addr_str: String,
    enc_key: [u8; 16],
    use_enc: bool,
    use_comp: bool,
    v2: bool,
    session_alive: Arc<AtomicBool>,
    udp_packet_size: usize,
    proxy_protocol_version: String,
    // Per-proxy SHARED bandwidth limiter (Go frp v0.71.0 `BaseProxy.limiter`
    // parity — one bucket covers both directions and all concurrent
    // connections). None when the server owns the limiting or no rate set.
    // Note: Go frp v0.70.1 has no client-side UDP limiter at all; frp-rs
    // keeps one for consistency with the TCP shared-limiter model.
    bw_limiter: Option<SharedBandwidthLimiter>,
    // Negotiated UDPPacket codec (`"binary-v1"` or empty; Go frp v0.71.0).
    // When set on a V2 work conn, UDPPacket frames use the binary codec.
    udp_packet_codec: String,
) {
    let local_addr = match resolve_udp_local_addr(&local_addr_str, &proxy_name).await {
        Some(a) => a,
        None => {
            // Already warned with the reason by the resolver.
            return;
        }
    };
    // UDP bandwidth limiting (frp-rs extension; Go frp has no UDP limiter).
    // Shared-limiter model (F1): one bucket for both directions, already
    // created at registration when mode == ""/"client"/"both" (the client
    // side owns the limiting); None in "server" mode. rate 0 → None.
    // Skip trailing flush on raw unencrypted TcpStream (TCP_NODELAY already
    // pushes immediately; buffered transports and CipherWriter still flush).
    let no_flush = work.try_tcp().is_some() && !use_enc;
    let (w_r, w_w) = match split_work_conn_halves(work) {
        Ok(pair) => pair,
        Err(e) => {
            warn!(proxy_name = %proxy_name, error = e, "UDP work conn '{}' could not be split: {}", proxy_name, e);
            return;
        }
    };
    // Provider-segment encryption (Go frp v0.70.1 three-stage model): when
    // use_enc is set, the whole work-conn byte stream is wrapped in
    // CipherReader/CipherWriter with the token-derived key — the same stream
    // cipher the server applies via bridge_encrypted. The V1/V2 frame
    // protocol then runs over the encrypted stream (CipherWriter sends its
    // random IV on the first write, so no manual IV flush is needed).
    // Per-packet payload transforms are gone: encryption is stream-level.
    let w_r: BoxedReadHalf = if use_enc {
        Box::new(CipherReader::new(w_r, enc_key)) as BoxedReadHalf
    } else {
        w_r
    };
    let mut w_w: BoxedWriteHalf = if use_enc {
        // Audit B2: OS-RNG failure (IV generation) ends this tunnel setup
        // instead of aborting the process.
        match CipherWriter::new(w_w, enc_key) {
            Ok(w) => Box::new(w) as BoxedWriteHalf,
            Err(e) => {
                warn!(error = %e, "vnet tunnel: IV generation failed");
                return;
            }
        }
    } else {
        w_w
    };
    // Buffer the frame reads: read_msg_v1/v2 issue two read_exact calls per
    // packet (header + payload), so BufReader amortizes them into one
    // syscall per packet — and one syscall for several small packets. The
    // write half is untouched (separate object), so no flush semantics
    // change. The BufReader sits on top of the CipherReader (already
    // decrypted plaintext), so exact-read framing is safe.
    let mut w_r = tokio::io::BufReader::with_capacity(16 * 1024, w_r);
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);

    // Remote-visitor session table. std Mutex (short critical sections,
    // never held across an await — bind() happens outside the lock).
    let sessions: Arc<UdpSessionTable> = Arc::new(UdpSessionTable::new());
    // Per-session socket -> single writer aggregation channel. Each packet
    // carries its session's buffer-return channel (P1): the writer returns
    // the content Vec after wire encode and the session reuses it for the
    // next packet — the per-datagram allocation is gone in the steady state
    // (one copy into `buf` remains: `buf` is the only recv target).
    let (write_tx, mut write_rx) = mpsc::channel::<UdpReplyItem>(64);

    // ---- Reader: work conn -> per-remote sockets ----
    let pn_r = proxy_name.clone();
    let session_alive_r = session_alive.clone();
    let mut reader_cancel = cancel_rx.clone();
    let reader_udp_codec = udp_packet_codec.clone();
    let reader_lim = bw_limiter.clone();
    let reader = async move {
        debug!(proxy_name = %pn_r, "UDP reader '{}' started", pn_r);
        // Ping-pong scratch for the per-packet decompress chain (per-session).
        let mut scratch_b: Vec<u8> = Vec::new();
        // Reader-owned mirror of the per-remote session sockets. The hot path
        // sends on `&Arc<UdpSocket>` from here instead of cloning the Arc out
        // of the shared `sessions` map (an atomic refcount inc/dec pair per
        // packet). Invariant: an entry is (re)inserted in the same bind path
        // that (re)inserts into `sessions`, so a shared-map hit implies a
        // mirror hit. A reaped session may leave a stale mirror entry until
        // the next periodic sweep (every ~5s); the next packet from that
        // remote misses the shared map, re-creates the session, and replaces
        // the entry.
        let mut reader_socks: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
        // F6: rate-limiter for the session-cap warning (one per 5s).
        let mut last_cap_warn: Option<tokio::time::Instant> = None;
        // Reusable payload buffer for the V2 UDP read path (avoids a heap
        // alloc per UDP packet).
        let mut read_scratch: Vec<u8> = Vec::new();
        // Persistent 5s housekeeping interval (replaces per-iteration
        // `tokio::time::sleep(5s)` which churned the timer wheel on every
        // packet AND never fired under continuous traffic, leaking stale
        // `reader_socks` FDs/ports).
        let mut housekeep = tokio::time::interval(Duration::from_secs(5));
        housekeep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        housekeep.tick().await;
        'frames: loop {
            // Stack-pin the frame read (mirroring server bridge/udp.rs M1) so
            // `housekeep.tick()` and benign `reader_cancel.changed()` wakeups
            // never cancel a partially-read frame. Listing `housekeep.tick()`
            // BEFORE `&mut read_fut` also ensures 5s housekeeping cannot be
            // starved under saturated inbound traffic.
            let result = {
                let read_fut =
                    read_one_client_udp_frame(&mut w_r, &mut read_scratch, v2, &reader_udp_codec);
                tokio::pin!(read_fut);
                loop {
                    tokio::select! {
                        biased;
                        changed = reader_cancel.changed() => {
                            if changed.is_err() || *reader_cancel.borrow() {
                                break 'frames;
                            }
                            continue;
                        }
                        _ = housekeep.tick() => {
                            if !session_alive_r.load(Ordering::Acquire) {
                                debug!(proxy_name = %pn_r, "UDP reader '{}': session dead, stopping", pn_r);
                                break 'frames;
                            }
                            // Sweep stale mirror entries for sessions reaped by
                            // the idle timeout in O(1) per entry (locking only
                            // each key's shard instead of all 8 shards in an
                            // O(N^2) scan).
                            reader_socks.retain(|k, v| {
                                sessions
                                    .shard(k)
                                    .get(k)
                                    .is_some_and(|e| Arc::ptr_eq(&e.socket, v))
                            });
                            continue;
                        }
                        res = &mut read_fut => break res,
                    }
                }
            };
            match result {
                Ok(rd) => {
                    // Normalize both read forms to a (remote, payload)
                    // pair; the session machinery below is form-agnostic.
                    let (remote, mut payload) = match rd {
                        // Native-address form: destination is already a
                        // SocketAddr, no text round trip.
                        UdpBinaryRead::Socket(pkt) => (pkt.remote_addr, pkt.content),
                        UdpBinaryRead::Message(FrpMessage::UDPPacket(up)) => {
                            let remote = match up.remote_addr {
                                Some(ref ra) => match ra.ip.parse::<IpAddr>() {
                                    Ok(ip) => SocketAddr::new(ip, ra.port),
                                    // The `%zone` scope suffix can never
                                    // appear here: the wire format carries
                                    // the zone in the SEPARATE `Zone` field
                                    // (msg.rs UdpAddr mirrors Go
                                    // net.UDPAddr marshal), so `ra.ip` is
                                    // always zone-free and this arm is
                                    // dead code — kept as defense-in-depth
                                    // (round-13 audit note: the real
                                    // zoned-v6 loss is the `Zone` field
                                    // being dropped below — Rust std
                                    // SocketAddr cannot carry a scope id,
                                    // and Go's own V2 binary codec drops
                                    // zones in Go↔Go too, so this is
                                    // parity, not a regression).
                                    Err(_) => {
                                        warn!(ip = %ra.ip, port = ra.port,
                                                    "UDP packet: unparseable remote IP, dropping");
                                        continue;
                                    }
                                },
                                None => {
                                    debug!(proxy_name = %pn_r, "UDP packet without remote_addr; dropping");
                                    continue;
                                }
                            };
                            (remote, up.content)
                        }
                        UdpBinaryRead::Message(FrpMessage::Ping(_))
                        | UdpBinaryRead::Message(FrpMessage::Pong(_)) => continue,
                        UdpBinaryRead::Message(other) => {
                            debug!(proxy_name = %pn_r, v1_type = ?other.v1_type_byte(),
                                        "UDP work conn '{}': unexpected msg 0x{:02x}", pn_r, other.v1_type_byte());
                            continue;
                        }
                    };
                    // Per-packet decompression only (compression stays
                    // per-packet for UDP; stream-level encryption was
                    // already applied by the CipherReader above).
                    if use_comp && encryption::decompress_into(&payload, &mut scratch_b).is_ok() {
                        std::mem::swap(&mut payload, &mut scratch_b);
                    }
                    let Some(first_packet) = sessions
                        .get_or_create_session(
                            remote,
                            local_addr,
                            &pn_r,
                            &write_tx,
                            &session_alive_r,
                            udp_packet_size,
                            &reader_cancel,
                            &mut reader_socks,
                            &mut last_cap_warn,
                        )
                        .await
                    else {
                        continue;
                    };
                    let Some(sock) = reader_socks.get(&remote) else {
                        continue;
                    };
                    // PROXY header on the first packet of each remote
                    // session (Go: first packet of each remote conn).
                    // Go parity (pkg/proto/udp/udp.go Forwarder +
                    // go-proxyproto v0.15.0): the ONLY gate is the
                    // remote address being present
                    // (`!ok && proxyProtocolVersion != "" &&
                    // udpMsg.RemoteAddr != nil`) — there is NO
                    // source-port-0 skip on the UDP path (the TCP
                    // `m.SrcAddr != "" && m.SrcPort != 0` gate of
                    // client/proxy/proxy.go does not apply here).
                    // `remote` is always a parsed SocketAddr, so the
                    // header is emitted for every new remote session
                    // when a version is configured — a port-0 source
                    // (legal on the wire) rides in the header block
                    // exactly as Go would write it. The transport kind
                    // threads into the builder so UDP sessions are
                    // never mislabeled as TCP: v1 collapses to the
                    // literal `PROXY UNKNOWN\r\n` (the v1 grammar has
                    // no UDP address line) and v2 emits the
                    // UDP-DATAGRAM frame (transport 0x12/0x22).
                    let mut final_payload = payload;
                    if first_packet && !proxy_protocol_version.is_empty() {
                        if let Ok(header) = frp_core::proxy_protocol::build_proxy_protocol_header(
                            &remote.ip().to_string(),
                            // Local service address as an IP string.
                            // The old `split(':').next()` on the raw
                            // config string mis-split hostnames and
                            // IPv6 (F2): the resolved socket addr is
                            // always canonical.
                            &local_addr.ip().to_string(),
                            remote.port(),
                            local_addr.port(),
                            &proxy_protocol_version,
                            frp_core::proxy_protocol::ProxyTransport::Udp,
                        ) {
                            let mut buf = Vec::with_capacity(header.len() + final_payload.len());
                            buf.extend_from_slice(&header);
                            buf.extend_from_slice(&final_payload);
                            final_payload = buf;
                        }
                    }
                    // Clear `first_packet` only when THIS datagram was
                    // the session's first (create arm). Mirror-arm
                    // hits carry `first_packet == false` — the flag is
                    // true only between the create arm's insert and
                    // this clear, with no await in between, and the
                    // session reader task never writes it — so gating
                    // the clear on the observed flag turns the old
                    // unconditional second shard-lock + hash lookup
                    // per packet into a no-op on the steady-state
                    // path.
                    if first_packet {
                        if let Some(entry) = sessions.shard(&remote).get_mut(&remote) {
                            entry.first_packet = false;
                        }
                    }
                    debug!(proxy_name = %pn_r, byte_count = final_payload.len(),
                                "UDP reader '{}': forwarding {} bytes to local", pn_r, final_payload.len());
                    // The session socket is connect()ed to local_addr,
                    // so use send() — send_to() on a connected socket
                    // returns EISCONN on macOS/BSD after the first
                    // packet (platform divergence; Linux allows it).
                    // A failure here (e.g. ECONNREFUSED while the
                    // local service restarts) drops the packet but
                    // must NOT tear down the whole work conn —
                    // Go frp logs and skips (per-remote model means
                    // other remotes and future packets still work).
                    if let Some(lim) = reader_lim.as_ref() {
                        frp_core::bandwidth::BandwidthLimiter::consume_shared(
                            lim,
                            final_payload.len(),
                        )
                        .await;
                    }
                    if let Err(e) = sock.send(&final_payload).await {
                        debug!(proxy_name = %pn_r, error = %e, local = %local_addr,
                                    "UDP '{}' send to local failed, dropping packet: {}", pn_r, e);
                    }
                    frp_core::udp_binary::udp_payload_pool_push(final_payload);
                }
                Err(e) => {
                    debug!(proxy_name = %pn_r, error = %e,
                                "UDP work conn '{}' read closed: {}", pn_r, e);
                    break;
                }
            }
        }
    };

    // ---- Writer: per-session channel -> work conn (single writer) ----
    let bridge_name = proxy_name.clone();
    let pn_w = proxy_name;
    let session_alive_w = session_alive;
    let mut writer_cancel = cancel_rx;
    let writer_lim = bw_limiter;
    let writer = async move {
        debug!(proxy_name = %pn_w, "UDP writer '{}' started", pn_w);
        // Each packet brings its own Vec by move (round-17 audit B); the slot
        // is (re)assigned before every use, so no initializer is needed.
        let mut payload: Vec<u8>;
        // local_addr is loop-invariant (already resolved to a SocketAddr at
        // startup); pre-build the UdpAddr once and move it in/out per packet
        // instead of re-formatting every packet (audit D1-5). The value is
        // built from the RESOLVED socket addr (F2) — the raw config string
        // would fail UdpAddr::from_string for hostnames and unbracketed
        // IPv6, and Go sends the real bound address (resolved, canonical).
        let mut local_udp_addr: Option<msg::UdpAddr> = Some(udp_addr_of(&local_addr));
        // Ping-pong scratch for the per-packet compress chain (per-session).
        let mut scratch_c: Vec<u8> = Vec::new();
        // Reused binary-codec wire buffer: type ID + encoded packet. The V1
        // JSON arm below shares it (the two arms are mutually exclusive per
        // packet, and both writers clear it first), so the per-packet
        // `serde_json` Vec allocation is gone on the V1 path too (perf audit
        // TOP 2; `write_v1_frame_scratch` is byte-identical to
        // `write_v1_frame`).
        let mut wire_scratch: Vec<u8> = Vec::new();
        // Per-remote IP-string cache. UDPPacket.remote_addr.ip is a String
        // (Go msg.UDPPacket.RemoteAddr parity), so the IpAddr would be
        // re-formatted per packet. Cache the formatted string per remote:
        // repeated packets to the same remote (the dominant UDP pattern)
        // skip the formatting work (IPv6 to_string scans for zero runs).
        // Bounded: distinct remotes mirror the reader-side session map
        // (idle-swept), but a hostile flood of distinct source addrs must
        // not grow this unboundedly — clear on overflow (cheap fail-safe;
        // the cache is a perf aid, not state). V1 JSON frames and V2
        // JSON-fallback frames only: the V2 binary-codec path encodes the
        // remote straight from the SocketAddr (audit B1), no String needed.
        let mut ip_cache: HashMap<SocketAddr, String> = HashMap::new();
        // Application-level keepalive Ping, FIXED at 30s (audit F1): Go
        // frp's UDP heartbeatFn hardcodes 30s with no config knob, and the
        // server enforces a 60s per-read deadline on the work conn. This
        // interval deliberately never reads any config (the old wiring to
        // dial_server_keepalive — default 7200s — let idle UDP conns hit the
        // server's 60s read deadline and die); dial_server_keepalive remains
        // the socket-level TCP keepalive for the dial phase only.
        let mut keepalive = tokio::time::interval(UDP_WORK_CONN_PING_INTERVAL);
        keepalive.tick().await;
        // Persistent 5s liveness check (replaces per-iteration
        // `tokio::time::sleep(5s)` which churned the timer wheel on every
        // reply datagram and never fired under continuous traffic).
        let mut liveness_tick = tokio::time::interval(Duration::from_secs(5));
        liveness_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        liveness_tick.tick().await;
        let binary_codec = v2 && udp_packet_codec == frp_core::udp_binary::UDP_PACKET_CODEC_BINARY;
        let codec_opt = if udp_packet_codec.is_empty() {
            None
        } else {
            Some(udp_packet_codec.as_str())
        };
        // Only coalesce bursts on unthrottled buffered/encrypted V2 transports:
        // when `writer_lim` is active, flushing per packet prevents already-
        // written packets from stalling behind the next packet's limiter sleep
        // and keeps cancellation/keepalive responsive; V1 does not flush.
        let batch_flush = !no_flush && v2 && writer_lim.is_none();
        'writer: loop {
            tokio::select! {
                biased;
                changed = writer_cancel.changed() => {
                    if changed.is_err() || *writer_cancel.borrow() { break; }
                }
                // Check liveness and 30s keepalive Ping BEFORE `write_rx.recv()`
                // (`write_rx.recv()` is cancel-safe), so saturated local reply
                // traffic cannot starve session-dead detection or heartbeats.
                _ = liveness_tick.tick() => {
                    if !session_alive_w.load(Ordering::Acquire) {
                        debug!(proxy_name = %pn_w, "UDP writer '{}': session dead, stopping", pn_w);
                        break;
                    }
                }
                _ = keepalive.tick() => {
                    let ping = FrpMessage::Ping(msg::Ping { privilege_key: None, timestamp: None });
                    let result = if v2 {
                        write_msg_v2(&mut w_w, &ping).await
                    } else {
                        write_msg_v1(&mut w_w, &ping).await
                    };
                    if let Err(e) = result {
                        debug!(proxy_name = %pn_w, error = %e,
                            "UDP work conn '{}' keepalive ping failed: {}", pn_w, e);
                        break;
                    }
                }
                Some((mut remote, mut data, mut ret_tx)) = write_rx.recv() => {
                    // Drain up to `UDP_FLUSH_BATCH_MAX` immediately-ready
                    // reply datagrams and flush `w_w` once at the end of the
                    // burst (zero extra latency for single packets).
                    let mut written_in_burst = 0usize;
                    loop {
                        payload = data;
                        if use_comp && encryption::compress_into(&payload, &mut scratch_c).is_ok()
                        {
                            std::mem::swap(&mut payload, &mut scratch_c);
                        }
                        let pkt_len = payload.len();
                        if let Some(lim) = writer_lim.as_ref() {
                            // Limiter counts the (compressed) payload the tunnel
                            // actually carries.
                            frp_core::bandwidth::BandwidthLimiter::consume_shared(lim, pkt_len).await;
                        }
                        let result = if binary_codec {
                            // Reserve 8B V2 frame header headroom so
                            // `write_v2_frame_in_place` patches in place and
                            // emits one contiguous write (zero alloc, zero
                            // merge copy).
                            wire_scratch.clear();
                            wire_scratch.resize(V2_FRAME_HEADER_LEN, 0);
                            wire_scratch
                                .extend_from_slice(&msg::V2_TYPE_UDP_PACKET_BINARY.to_be_bytes());
                            let result = match frp_core::udp_binary::encode_udp_packet_binary_socket_addr_local(
                                &payload,
                                Some(&local_addr),
                                &remote,
                                &mut wire_scratch,
                            ) {
                                Err(e) => Err(frp_core::Error::Protocol(format!(
                                    "encode binary UDP packet: {e}"
                                )
                                .into())),
                                Ok(()) => {
                                    write_v2_frame_in_place(
                                        &mut w_w,
                                        V2_FRAME_TYPE_MESSAGE,
                                        0,
                                        &mut wire_scratch,
                                    )
                                    .await
                                }
                            };
                            let _ = ret_tx.try_send(payload);
                            result
                        } else {
                            let pkt = FrpMessage::UDPPacket(msg::UDPPacket {
                                content: std::mem::take(&mut payload),
                                local_addr: local_udp_addr.take().or_else(|| {
                                    Some(udp_addr_of(&local_addr))
                                }),
                                remote_addr: Some(msg::UdpAddr {
                                    ip: match ip_cache.get(&remote) {
                                        Some(s) => s.clone(),
                                        None => {
                                            let s = remote.ip().to_string();
                                            if ip_cache.len() >= 256 {
                                                ip_cache.clear();
                                            }
                                            ip_cache.insert(remote, s.clone());
                                            s
                                        }
                                    },
                                    port: remote.port(),
                                    zone: String::new(),
                                }),
                            });
                            let result = if v2 {
                                write_msg_v2_with_udp_codec(
                                    &mut w_w,
                                    &pkt,
                                    codec_opt,
                                    true, // flushed once at burst end below
                                    &mut wire_scratch,
                                )
                                .await
                            } else {
                                write_v1_frame_scratch(&mut w_w, &pkt, &mut wire_scratch).await
                            };
                            if let FrpMessage::UDPPacket(p) = pkt {
                                local_udp_addr = p.local_addr;
                                let _ = ret_tx.try_send(p.content);
                            }
                            result
                        };
                        if let Err(e) = result {
                            debug!(proxy_name = %pn_w, error = %e,
                                "UDP '{}' send to work conn failed: {}", pn_w, e);
                            break 'writer;
                        }
                        written_in_burst += 1;
                        if !batch_flush || written_in_burst >= UDP_FLUSH_BATCH_MAX {
                            break;
                        }
                        match write_rx.try_recv() {
                            Ok((r, d, tx)) => {
                                remote = r;
                                data = d;
                                ret_tx = tx;
                            }
                            Err(_) => break,
                        }
                    }
                    if !no_flush && v2 {
                        if let Err(e) = w_w.flush().await {
                            debug!(proxy_name = %pn_w, error = %e,
                                "UDP '{}' flush after write burst failed: {}", pn_w, e);
                            break;
                        }
                    }
                }
            }
        }
    };

    tokio::pin!(reader, writer);
    tokio::select! {
        _ = &mut reader => {
            debug!(proxy_name = %bridge_name, "UDP reader exited; draining then cancelling writer");
            let _ = cancel_tx.send(true);
            let _ = tokio::time::timeout(Duration::from_millis(100), &mut writer).await;
        }
        _ = &mut writer => {
            debug!(proxy_name = %bridge_name, "UDP writer exited; draining then cancelling reader");
            let _ = cancel_tx.send(true);
            let _ = tokio::time::timeout(Duration::from_millis(100), &mut reader).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::next_payload;

    const WINDOW: usize = 1500;

    /// The defect this module exists to pin: the alloc fallback used to hand
    /// back a buffer of exactly the datagram length, which the old capacity
    /// gate then rejected, sending every later datagram through the bounded
    /// wait. Driving the fallback *into* the next call is what a call-site
    /// mutation has to survive (identity, not just capacity: a tightened
    /// `capacity() > window` gate allocates a fresh window-sized buffer, so
    /// capacity alone would not notice).
    #[test]
    fn fallback_output_is_reused_by_the_next_datagram() {
        let first = next_payload(None, &[7u8; 512], WINDOW);
        assert!(
            first.capacity() >= WINDOW,
            "fallback must allocate at the window, got {}",
            first.capacity()
        );
        let ptr = first.as_ptr();

        let second = next_payload(Some(first), &[8u8; 512], WINDOW);

        assert_eq!(second, vec![8u8; 512]);
        assert_eq!(
            second.as_ptr(),
            ptr,
            "a usable hand-back must be reused, not reallocated"
        );
    }

    /// A spare larger than the window is accepted as-is. A reject-and-realloc
    /// path would return exactly `WINDOW` here, so the assertion is decisive
    /// rather than allocator-dependent.
    #[test]
    fn oversized_spare_is_never_rejected() {
        let spare = Vec::with_capacity(4096);

        let payload = next_payload(Some(spare), &[1u8; 512], WINDOW);

        assert_eq!(payload, vec![1u8; 512]);
        assert_eq!(payload.capacity(), 4096);
    }

    /// The compression scratch can come back smaller than the datagram it
    /// carried. That is a usable spare for the *next* packet only after being
    /// replaced by a window-sized buffer — but it must not be rejected.
    #[test]
    fn compressed_hand_back_is_replaced_with_a_window_buffer() {
        let spare = Vec::with_capacity(100);

        let payload = next_payload(Some(spare), &[2u8; 512], WINDOW);

        assert_eq!(payload, vec![2u8; 512]);
        assert!(payload.capacity() >= WINDOW);
    }

    /// Reuse must not leak stale bytes from the previous, longer datagram.
    #[test]
    fn reuse_truncates_to_the_current_datagram() {
        let mut spare = Vec::with_capacity(4096);
        spare.extend_from_slice(&[0u8; 4096]);

        let payload = next_payload(Some(spare), &[3u8, 4, 5], WINDOW);

        assert_eq!(payload, vec![3u8, 4, 5]);
        assert_eq!(payload.len(), 3);
    }

    #[test]
    fn empty_source_yields_an_empty_buffer() {
        let payload = next_payload(None, &[], WINDOW);
        assert!(payload.is_empty());
        assert!(payload.capacity() >= WINDOW);
    }

    /// `window` is clamped, so a zero-configured `udpPacketSize` cannot produce
    /// a zero-capacity buffer. The empty source is what makes the clamp
    /// observable: a non-empty `src` grows capacity regardless.
    #[test]
    fn zero_window_is_clamped_to_one() {
        let payload = next_payload(None, &[], 0);
        assert!(payload.is_empty());
        assert!(payload.capacity() >= 1);
    }

    async fn wait_for_socket_closed(
        weak_sock: &std::sync::Weak<tokio::net::UdpSocket>,
        bound_addr: std::net::SocketAddr,
    ) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(500);
        loop {
            tokio::task::yield_now().await;
            if weak_sock.upgrade().is_none()
                && tokio::net::UdpSocket::bind(bound_addr).await.is_ok()
            {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "evicted session task/socket at {bound_addr} did not close promptly (strong_count={})",
                weak_sock.strong_count()
            );
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
    }

    #[tokio::test]
    async fn udp_session_table_evicts_oldest_unreplied_in_fifo_order_and_aborts_task() {
        use super::*;

        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_addr = backend.local_addr().unwrap();

        let sessions = Arc::new(UdpSessionTable::with_cap(3));
        assert_eq!(sessions.cap(), 3);
        let (write_tx, _write_rx) =
            mpsc::channel::<(SocketAddr, Vec<u8>, mpsc::Sender<Vec<u8>>)>(16);
        let session_alive = Arc::new(AtomicBool::new(true));
        let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let mut reader_socks: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
        let mut last_cap_warn = None;

        let addr_a: SocketAddr = "203.0.113.10:1001".parse().unwrap();
        let addr_b: SocketAddr = "203.0.113.10:1002".parse().unwrap();
        let addr_c: SocketAddr = "203.0.113.10:1003".parse().unwrap();
        let addr_d: SocketAddr = "203.0.113.10:1004".parse().unwrap();

        for remote in [addr_a, addr_b, addr_c] {
            let admitted = sessions
                .get_or_create_session(
                    remote,
                    local_addr,
                    "udp-test",
                    &write_tx,
                    &session_alive,
                    1500,
                    &cancel_rx,
                    &mut reader_socks,
                    &mut last_cap_warn,
                )
                .await;
            assert_eq!(admitted, Some(true), "initial session {remote} must admit");
            if let Some(entry) = sessions.shard(&remote).get_mut(&remote) {
                entry.first_packet = false;
            }
        }
        assert_eq!(sessions.total_len(), 3);
        assert!(sessions.at_session_cap());

        let weak_a = Arc::downgrade(reader_socks.get(&addr_a).unwrap());
        let bound_a = reader_socks.get(&addr_a).unwrap().local_addr().unwrap();

        // Client retries to unreplied session A refresh its idle timestamp,
        // NOT its unreplied FIFO eviction position.
        for _ in 0..3 {
            let hit = sessions
                .get_or_create_session(
                    addr_a,
                    local_addr,
                    "udp-test",
                    &write_tx,
                    &session_alive,
                    1500,
                    &cancel_rx,
                    &mut reader_socks,
                    &mut last_cap_warn,
                )
                .await;
            assert_eq!(hit, Some(false));
            reader_socks
                .get(&addr_a)
                .unwrap()
                .send(b"client-retry")
                .await
                .unwrap();
        }

        // Admitting D at cap=3 must evict A (still oldest unreplied), abort
        // its reader task, and release its OS UDP socket FD immediately.
        let admitted_d = sessions
            .get_or_create_session(
                addr_d,
                local_addr,
                "udp-test",
                &write_tx,
                &session_alive,
                1500,
                &cancel_rx,
                &mut reader_socks,
                &mut last_cap_warn,
            )
            .await;
        assert_eq!(
            admitted_d,
            Some(true),
            "D must be admitted by evicting oldest unreplied session A"
        );
        assert!(!sessions.contains(&addr_a));
        assert!(!reader_socks.contains_key(&addr_a));
        assert!(sessions.contains(&addr_b));
        assert!(sessions.contains(&addr_c));
        assert!(sessions.contains(&addr_d));
        assert_eq!(sessions.total_len(), 3);

        wait_for_socket_closed(&weak_a, bound_a).await;
    }

    #[tokio::test]
    async fn udp_session_table_preserves_replied_sessions_and_drops_when_all_replied() {
        use super::*;

        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_addr = backend.local_addr().unwrap();

        let sessions = Arc::new(UdpSessionTable::with_cap(3));
        let (write_tx, mut write_rx) =
            mpsc::channel::<(SocketAddr, Vec<u8>, mpsc::Sender<Vec<u8>>)>(16);
        let session_alive = Arc::new(AtomicBool::new(true));
        let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let mut reader_socks: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
        let mut last_cap_warn = None;

        let addr_a: SocketAddr = "203.0.113.20:2001".parse().unwrap();
        let addr_b: SocketAddr = "203.0.113.20:2002".parse().unwrap();
        let addr_c: SocketAddr = "203.0.113.20:2003".parse().unwrap();
        let addr_d: SocketAddr = "203.0.113.20:2004".parse().unwrap();
        let addr_e: SocketAddr = "203.0.113.20:2005".parse().unwrap();
        let addr_f: SocketAddr = "203.0.113.20:2006".parse().unwrap();

        // Populate A, B, C, then insert D so A is evicted and [B, C, D] remain.
        for remote in [addr_a, addr_b, addr_c, addr_d] {
            let admitted = sessions
                .get_or_create_session(
                    remote,
                    local_addr,
                    "udp-test",
                    &write_tx,
                    &session_alive,
                    1500,
                    &cancel_rx,
                    &mut reader_socks,
                    &mut last_cap_warn,
                )
                .await;
            assert_eq!(admitted, Some(true));
        }
        assert!(!sessions.contains(&addr_a));
        assert!(sessions.contains(&addr_b));
        assert!(sessions.contains(&addr_c));
        assert!(sessions.contains(&addr_d));

        // Deliver one backend reply to B so B transitions to replied = true.
        let bound_b = reader_socks.get(&addr_b).unwrap().local_addr().unwrap();
        backend.send_to(b"reply-b", bound_b).await.unwrap();
        let (replied_remote, payload, _) =
            tokio::time::timeout(Duration::from_secs(1), write_rx.recv())
                .await
                .expect("B's session task must forward backend reply")
                .unwrap();
        assert_eq!(replied_remote, addr_b);
        assert_eq!(payload, b"reply-b");

        let weak_c = Arc::downgrade(reader_socks.get(&addr_c).unwrap());
        let bound_c = reader_socks.get(&addr_c).unwrap().local_addr().unwrap();

        // Inserting E must skip replied B and evict C (oldest remaining unreplied).
        let admitted_e = sessions
            .get_or_create_session(
                addr_e,
                local_addr,
                "udp-test",
                &write_tx,
                &session_alive,
                1500,
                &cancel_rx,
                &mut reader_socks,
                &mut last_cap_warn,
            )
            .await;
        assert_eq!(admitted_e, Some(true));
        assert!(sessions.contains(&addr_b), "replied session B must survive");
        assert!(
            !sessions.contains(&addr_c),
            "oldest remaining unreplied session C must be evicted"
        );
        assert!(sessions.contains(&addr_d));
        assert!(sessions.contains(&addr_e));
        assert_eq!(sessions.total_len(), 3);
        wait_for_socket_closed(&weak_c, bound_c).await;

        // Deliver backend replies to D and E so all 3 active sessions [B, D, E] are replied.
        for (remote, msg_bytes) in [(addr_d, &b"reply-d"[..]), (addr_e, &b"reply-e"[..])] {
            let bound = reader_socks.get(&remote).unwrap().local_addr().unwrap();
            backend.send_to(msg_bytes, bound).await.unwrap();
            let (got_remote, got_payload, _) =
                tokio::time::timeout(Duration::from_secs(1), write_rx.recv())
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(got_remote, remote);
            assert_eq!(got_payload, msg_bytes);
        }

        // With all 3 active sessions replied, F must be dropped without evicting any session.
        let admitted_f = sessions
            .get_or_create_session(
                addr_f,
                local_addr,
                "udp-test",
                &write_tx,
                &session_alive,
                1500,
                &cancel_rx,
                &mut reader_socks,
                &mut last_cap_warn,
            )
            .await;
        assert_eq!(
            admitted_f, None,
            "new session must be dropped when all cap sessions have replied"
        );
        assert_eq!(sessions.evict_oldest_unreplied(), None);
        assert!(!sessions.contains(&addr_f));
        assert!(sessions.contains(&addr_b));
        assert!(sessions.contains(&addr_d));
        assert!(sessions.contains(&addr_e));
        assert_eq!(sessions.total_len(), 3);
    }

    #[tokio::test]
    async fn udp_session_table_stale_generation_does_not_evict_recreated_session() {
        use super::*;

        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_addr = backend.local_addr().unwrap();

        let sessions = Arc::new(UdpSessionTable::with_cap(2));
        let (write_tx, _write_rx) =
            mpsc::channel::<(SocketAddr, Vec<u8>, mpsc::Sender<Vec<u8>>)>(16);
        let session_alive = Arc::new(AtomicBool::new(true));
        let (cancel_a1_tx, cancel_a1_rx) = tokio::sync::watch::channel(false);
        let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let mut reader_socks: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
        let mut last_cap_warn = None;

        let addr_a: SocketAddr = "203.0.113.30:3001".parse().unwrap();
        let addr_b: SocketAddr = "203.0.113.30:3002".parse().unwrap();
        let addr_c: SocketAddr = "203.0.113.30:3003".parse().unwrap();

        // Create A (gen 0), then let its session task exit naturally so A is
        // removed from its shard while its stale (A, gen 0) node still sits at
        // the front of unreplied_fifo.
        assert_eq!(
            sessions
                .get_or_create_session(
                    addr_a,
                    local_addr,
                    "udp-test",
                    &write_tx,
                    &session_alive,
                    1500,
                    &cancel_a1_rx,
                    &mut reader_socks,
                    &mut last_cap_warn,
                )
                .await,
            Some(true)
        );
        let weak_a1 = Arc::downgrade(reader_socks.get(&addr_a).unwrap());
        let bound_a1 = reader_socks.get(&addr_a).unwrap().local_addr().unwrap();
        reader_socks.remove(&addr_a);
        let _ = cancel_a1_tx.send(true);
        wait_for_socket_closed(&weak_a1, bound_a1).await;
        assert!(!sessions.contains(&addr_a));

        // Insert B (gen 1), then re-create A (gen 2). FIFO order of live
        // unreplied sessions is [B, A], even though stale (A, gen 0) sits
        // ahead of B in the raw queue.
        for remote in [addr_b, addr_a] {
            assert_eq!(
                sessions
                    .get_or_create_session(
                        remote,
                        local_addr,
                        "udp-test",
                        &write_tx,
                        &session_alive,
                        1500,
                        &cancel_rx,
                        &mut reader_socks,
                        &mut last_cap_warn,
                    )
                    .await,
                Some(true)
            );
        }
        assert_eq!(sessions.total_len(), 2);

        let weak_b = Arc::downgrade(reader_socks.get(&addr_b).unwrap());
        let bound_b = reader_socks.get(&addr_b).unwrap().local_addr().unwrap();

        // Inserting C at cap=2 must skip stale (A, gen 0), evict B (gen 1),
        // and keep recreated A (gen 2) alive.
        assert_eq!(
            sessions
                .get_or_create_session(
                    addr_c,
                    local_addr,
                    "udp-test",
                    &write_tx,
                    &session_alive,
                    1500,
                    &cancel_rx,
                    &mut reader_socks,
                    &mut last_cap_warn,
                )
                .await,
            Some(true)
        );
        assert!(
            sessions.contains(&addr_a),
            "recreated session A must not be false-matched by stale queue node"
        );
        assert!(
            !sessions.contains(&addr_b),
            "older live session B must be evicted"
        );
        assert!(sessions.contains(&addr_c));
        wait_for_socket_closed(&weak_b, bound_b).await;
    }

    #[tokio::test(start_paused = true)]
    async fn udp_session_relays_oversized_datagram_and_drains_idle_spare_buffers() {
        use super::*;

        let jumbo_window = (*frp_core::buffer_pool::BUFFER_SIZE).max(65_536) + 4_464;
        assert!(jumbo_window > *frp_core::buffer_pool::BUFFER_SIZE);

        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_addr = backend.local_addr().unwrap();
        let session_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        session_sock.connect(local_addr).await.unwrap();
        let bound_addr = session_sock.local_addr().unwrap();
        let sock = Arc::new(session_sock);

        let sessions = Arc::new(UdpSessionTable::new());
        let (write_tx, mut write_rx) = mpsc::channel::<UdpReplyItem>(32);
        let session_alive = Arc::new(AtomicBool::new(true));
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let replied = Arc::new(AtomicBool::new(false));
        let last_active = Arc::new(AtomicU64::new(now_epoch_ms()));
        let (ret_tx, ret_rx) = mpsc::channel::<Vec<u8>>(8);
        let remote: SocketAddr = "203.0.113.40:4001".parse().unwrap();

        let task = tokio::spawn(run_udp_session(
            sock.clone(),
            remote,
            1,
            replied.clone(),
            write_tx.clone(),
            session_alive.clone(),
            jumbo_window,
            sessions.clone(),
            last_active.clone(),
            cancel_rx.clone(),
            ret_tx.clone(),
            ret_rx,
        ));

        // Send the largest loopback datagram the host kernel permits (60 KiB on
        // Linux; 8 KiB fallback on macOS where net.inet.udp.maxdgram=9216) while
        // `udp_packet_size = jumbo_window` (> BUFFER_SIZE) forces the fallback
        // receive buffer path without truncation.
        let large_candidate: Vec<u8> = (0..60_000usize).map(|i| (i % 251) as u8).collect();
        let sent_payload = match backend.send_to(&large_candidate, bound_addr).await {
            Ok(n) if n == large_candidate.len() => large_candidate,
            _ => {
                let fallback: Vec<u8> = (0..8_192usize).map(|i| (i % 251) as u8).collect();
                let n = backend.send_to(&fallback, bound_addr).await.unwrap();
                assert_eq!(n, fallback.len());
                fallback
            }
        };

        let (got_remote, payload1, got_ret_tx) = write_rx.recv().await.unwrap();
        assert_eq!(got_remote, remote);
        assert_eq!(payload1, sent_payload);
        assert!(payload1.capacity() >= jumbo_window);
        assert!(replied.load(Ordering::Acquire));

        // Return two jumbo spare buffers to `ret_rx`, then relay a second
        // datagram to verify spare reuse and leave two spares sitting in `ret_rx`.
        got_ret_tx.try_send(payload1).unwrap();
        got_ret_tx
            .try_send(Vec::with_capacity(jumbo_window))
            .unwrap();
        assert_eq!(ret_tx.capacity(), ret_tx.max_capacity() - 2);

        backend.send_to(b"second-jumbo", bound_addr).await.unwrap();
        let (_, payload2, got_ret_tx2) = write_rx.recv().await.unwrap();
        assert_eq!(payload2, b"second-jumbo");
        assert!(payload2.capacity() >= jumbo_window);
        got_ret_tx2.try_send(payload2).unwrap();
        assert_eq!(ret_tx.capacity(), ret_tx.max_capacity() - 2);

        // While active (< 5_000 ms since last_active), idle ticks must keep spares.
        last_active.store(now_epoch_ms(), Ordering::Relaxed);
        tokio::time::advance(Duration::from_secs(2)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            ret_tx.capacity(),
            ret_tx.max_capacity() - 2,
            "active UDP session (< 5s idle) must retain spare buffers"
        );

        // Once inactive for >= 5_000 ms (but < 30s session reap), the 1s idle
        // tick must drain `ret_rx` so quiet sessions retain 0 B of packet buffers.
        last_active.store(now_epoch_ms().saturating_sub(6_000), Ordering::Relaxed);
        tokio::time::advance(Duration::from_secs(2)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            ret_tx.capacity(),
            ret_tx.max_capacity(),
            "quiet UDP session (>= 5s inactive) must drain spare buffers in ret_rx"
        );
        assert!(
            !task.is_finished(),
            "session at 6s inactivity must stay alive until 30s timeout"
        );

        // Session must still relay traffic normally after draining idle spares.
        backend.send_to(b"post-drain", bound_addr).await.unwrap();
        let (_, payload3, _) = write_rx.recv().await.unwrap();
        assert_eq!(payload3, b"post-drain");

        let _ = cancel_tx.send(true);
        task.await.unwrap();

        // Also exercise the `PoolGuard` fast path (`window <= *BUFFER_SIZE`)
        // across a >16-datagram burst (`MAX_DATAGRAMS_PER_WAKE = 16`).
        let normal_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        normal_sock.connect(local_addr).await.unwrap();
        let normal_bound = normal_sock.local_addr().unwrap();
        let (n_cancel_tx, n_cancel_rx) = tokio::sync::watch::channel(false);
        let (n_ret_tx, n_ret_rx) = mpsc::channel::<Vec<u8>>(8);
        let normal_task = tokio::spawn(run_udp_session(
            Arc::new(normal_sock),
            remote,
            2,
            Arc::new(AtomicBool::new(false)),
            write_tx.clone(),
            session_alive,
            1500,
            sessions,
            Arc::new(AtomicU64::new(now_epoch_ms())),
            n_cancel_rx,
            n_ret_tx,
            n_ret_rx,
        ));
        for seq in 0u8..20 {
            backend.send_to(&[seq; 64], normal_bound).await.unwrap();
        }
        for seq in 0u8..20 {
            let (_, got, ret) = write_rx.recv().await.unwrap();
            assert_eq!(got, vec![seq; 64]);
            let _ = ret.try_send(got);
        }
        let _ = n_cancel_tx.send(true);
        normal_task.await.unwrap();
    }

    #[test]
    fn fast_shard_hash_distributes_sequential_ports_across_shards() {
        use super::*;

        let mut v4_counts = [0usize; UDP_SESSION_SHARDS];
        let mut v6_counts = [0usize; UDP_SESSION_SHARDS];

        for offset in 0..64u16 {
            let port = 10_000 + offset;
            let v4 = SocketAddr::from(([127, 0, 0, 1], port));
            let v6 = SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port));

            let idx4 = UdpSessionTable::shard_idx(&v4);
            let idx6 = UdpSessionTable::shard_idx(&v6);
            assert!(idx4 < UDP_SESSION_SHARDS);
            assert!(idx6 < UDP_SESSION_SHARDS);
            assert_eq!(
                idx4,
                UdpSessionTable::shard_idx(&v4),
                "shard_idx must be deterministic for IPv4"
            );
            assert_eq!(
                idx6,
                UdpSessionTable::shard_idx(&v6),
                "shard_idx must be deterministic for IPv6"
            );
            v4_counts[idx4] += 1;
            v6_counts[idx6] += 1;
        }

        let v4_used = v4_counts.iter().filter(|&&c| c > 0).count();
        let v6_used = v6_counts.iter().filter(|&&c| c > 0).count();
        assert!(
            v4_used >= 6,
            "64 sequential IPv4 ports must spread across >= 6 shards, got {v4_counts:?}"
        );
        assert!(
            v6_used >= 6,
            "64 sequential IPv6 ports must spread across >= 6 shards, got {v6_counts:?}"
        );
        assert!(
            v4_counts.iter().all(|&c| c <= 20),
            "IPv4 shard distribution skewed: {v4_counts:?}"
        );
        assert!(
            v6_counts.iter().all(|&c| c <= 20),
            "IPv6 shard distribution skewed: {v6_counts:?}"
        );

        let t1 = now_epoch_ms();
        let t2 = now_epoch_ms();
        assert!(
            t1 >= 60_000,
            "monotonic timestamp base must be well above 0"
        );
        assert!(t2 >= t1, "now_epoch_ms must be monotonic");
    }
}
