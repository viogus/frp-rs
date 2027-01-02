# Vendored yamux 0.14.1 (frp-rs)

This directory vendors `yamux` 0.14.1 (crates.io, Parity Technologies)
with eight frp-rs patches, wired in via `[patch.crates-io]` in the
workspace root `Cargo.toml` (`yamux = { path = "vendor/yamux" }`). On top
of the eight patches it carries a small **vendoring repair** that makes the
crate's own test targets buildable at all — see
[Vendoring hygiene](#vendoring-hygiene-tests-and-standalone-checks). The
crate is a `[patch.crates-io]` path dependency, **not** a workspace
member, so nothing in CI compiles its test targets; the repair is only
exercised by the standalone check documented there.

Re-vendored from 0.14.0 on 2026-10-29. The previous fork's separate
`Sender` for window updates is **not** carried as a patch any more:
upstream 0.14.1 fixes the same lost-wakeup bug itself (same design,
field named `window_update_sender`), so that section below is kept only
as a record of what the fork used to carry. The remaining five patches
are unchanged in intent and semantics; each was re-applied on top of the
pristine 0.14.1 sources.

## License

Upstream: `Apache-2.0 OR MIT` (see `Cargo.toml` `license` field and the
`LICENSE-APACHE` / `LICENSE-MIT` files copied from
`https://github.com/paritytech/yamux`). This is the same dual license as
upstream; the vendored copy keeps it.

## Patch: per-stream RST on inbound stream-cap hit (instead of GoAway)

Upstream yamux 0.14, when an inbound SYN arrives while the connection is
at `Config::max_num_streams`, answers with `Action::Terminate` — a
GoAway that kills the ENTIRE session (every stream, the control channel
included) (`src/connection.rs`, `on_data` and `on_window_update` SYN
sites). An outbound open at the cap already fails per-open
(`poll_new_outbound` returns `ConnectionError::TooManyStreams`); that
path is unchanged.

frp-rs uses a 1024-stream cap (`frp-core/src/mux.rs` `yamux_config`) as
deliberate DoS hardening, but a cap hit must not take down the session:
frp's control channel and all work connections share one yamux
connection, so a session-killing GoAway would drop every active proxy
for the cost of one hostile open. Go frp's yamux fork (fatedier/yamux,
same semantics as hashicorp yamux v0.1.1) handles the equivalent case
per-stream: on backlog-exceeded inbound SYN it sends a per-stream RST
(`session.go` `incomingStream`: `hdr.encode(typeWindowUpdate, flagRST,
id, 0)` + `sendNoWait`) and the session survives. Go has no concurrent
stream cap at all; the frp-rs cap stays, but the cap-hit response now
matches Go's per-stream reset semantics.

### What changed (src/connection.rs only)

- `Action` gains a `Reset(StreamId)` variant.
- Both inbound-SYN cap sites (`on_data` and `on_window_update`, the
  `self.streams.len() == self.config.max_num_streams` arms) return
  `Action::Reset(stream_id)` instead of `Action::Terminate(...)`.
  The OTHER `Terminate` arms (invalid stream id, duplicate stream,
  bad credit / body) are untouched.
- The `Action` dispatch in `poll` handles `Reset(id)` by queueing a
  Data-typed frame with the `RST` flag for `id` into the dedicated
  `pending_reset_frames` queue — the same frame shape the crate already
  sends when a stream handle is dropped without `poll_close`
  (`on_drop_stream`, `State::Open` arm).
- `pending_reset_frames` is a bounded FIFO `VecDeque` (cap 32,
  `RESET_QUEUE_CAP`) distinct from `pending_read_frame`. A burst of
  cap-hit SYNs while the socket write is backpressured queues one RST
  per stream in FIFO order; at cap the OLDEST pending RST is dropped
  (a reset that can't be sent promptly still ends the stream locally,
  and the peer's lingering entry is bounded by its own session
  timeout). RSTs are idempotent 12-byte headers, so a dropped one costs
  the remote at most a briefly-open stream we no-op as unknown.
- Unlike a queued pong/GoAway, queued RSTs do NOT gate the read branch
  of `poll`. This is deliberate: gating reads behind an un-sendable RST
  would let a hostile SYN burst freeze the whole session — every
  stream, the control channel included — until the socket drains or
  the keepalive fires. The send loop drains the queue one frame per
  iteration (FIFO `pop_front`) at the same site the original single
  slot drained: after pongs/GoAways and before stream frames, with no
  extra wake mechanism — while the socket is writable the whole queue
  goes out within one poll round. `close()` flushes the whole queue
  with the other pending frames.

### Wire semantics

- The receiving yamux-rs side already handles inbound `RST` frames
  per-stream (`on_data` / `on_window_update` RST arms: that stream
  closes, `Action::None`), so the opener's refused stream dies while
  the session survives. Go's yamux fork likewise processes `flagRST`
  per-stream from both Data- and WindowUpdate-typed frames
  (`stream.go` `processFlags`).
- The rejected SYN's body (if any) is dropped with the frame; the
  stream is never created, and `Reset` short-circuits the handler
  before any code that assumes the stream exists.

### Upgrade note

When bumping yamux upstream: re-apply the `Action::Reset` machinery
above to the new `src/connection.rs` (the `Action` enum variant, the two
cap sites, the `pending_reset_frames` bounded queue + send-loop +
`close()` wiring, and the read-gate exception), or — better — carry the
patch upstream. The other deviations from crates.io yamux are listed
below.

## Upstream in 0.14.1: separate mpsc `Sender` for window updates (read-side lost-wakeup deadlock)

**No local patch needed any more.** Upstream 0.14.1 ships exactly this
fix: PR **[libp2p/rust-yamux#233](https://github.com/libp2p/rust-yamux/pull/233)**
("Fix deadlock when a stream is split", merged 2026-09-21 as merge commit
[`a9ea49e484`](https://github.com/libp2p/rust-yamux/commit/a9ea49e484eeba894e04c0b3cc5718adb26305f9)),
which closes
[issue #232](https://github.com/libp2p/rust-yamux/issues/232). (The
`paritytech/yamux` repository URL redirects to `libp2p/rust-yamux`; there
is no PR #279 upstream — an earlier revision of this README cited one, and
that citation was wrong.) `Stream` gains
`window_update_sender: mpsc::Sender<StreamCommand>` (a clone of the same
channel) and `send_window_update` polls/sends through it, with the same
one-poller-per-`Sender` rationale documented on the field. The frp-rs
fork carried the same change as `sender_wu` in the previous vendored
copy; the two implementations are semantically identical, and the vendor
tree now uses the upstream one.

`futures::channel::mpsc` assumes a single task polls each `Sender` for
readiness. While a `Sender` is parked (queue full), `poll_ready` stores
the polling task's waker in the shared `sender_task` handle, and the
receiver's `unpark_one` wakes exactly that stored waker when capacity
frees. If two tasks poll the *same* `Sender`, a `poll_ready` from task B
overwrites task A's stored waker — the next `unpark_one` wakes B (or
nobody, when the handle was re-parked with `task = None`) and A stays
parked forever: a lost wakeup.

Upstream yamux puts one `mpsc::Sender<StreamCommand>` in `Stream` and
polls it from both the write path (`poll_write`/`poll_close`) and the
read path (`poll_read`/`poll_next` → `send_window_update`). A stream
driven through `tokio::io::split` halves (two tasks, serialized by the
`BiLock`) hits the race: while the writer is parked on a full queue, the
reader's `send_window_update` polls the same `Sender`, overwrites the
stored waker, and the writer is orphaned — the transfer hangs forever
with both directions idle. Reproduced intermittently (~7.5% of runs) by
`frp-core/tests/mux.rs::mux_2mib_bidirectional_byte_exact` (2 MiB each
way over a 1 MiB duplex, 4 tasks, `tokio::io::split`), in either
direction, and in the `poll_close` park as well.

The upstream fix is the same shape the fork had (`sender_wu`: one
dedicated `Sender` handle for the read path, data frames and
`CloseStream` on the write path), so the fork's fix is retired here.
`frp-core/tests/mux.rs::mux_2mib_bidirectional_byte_exact` still pins
the behaviour through the data plane.

## Patch: per-stream receive-window cap (Go `MaxStreamWindowSize` parity)

crates.io yamux auto-tunes each stream's receive window up to the
connection-wide limit (`Config::set_max_connection_receive_window`):
with a large connection window, a single stream can claim hundreds of
MiB (e.g. ~320 MiB at a 384 MiB connection window with 256 streams). Go
frp pins `MaxStreamWindowSize = 6 MiB` (`util/conn.go`), bounding how
much in-flight data one stream can demand of us.

frp-rs sets this cap on the XTCP tunnel session
(`frp-core/src/xtcp_session.rs`, 6 MiB). This is a receive-side policy
change only: the cap bounds the credit we grant per stream, so the only
wire-visible effect is smaller window-update increments — no framing
change, and Go peers are unaffected.

### What changed

- `Config` gains `max_stream_receive_window: Option<u32>` (default
  `None` = crates.io auto-tuning) and
  `Config::set_max_stream_receive_window` (`src/lib.rs`), which asserts
  the cap is `>= 256 KiB (DEFAULT_CREDIT)`.
- `FlowController::next_window_update` clamps the auto-tuned
  `max_receive_window` to the cap (`src/connection/stream/flow_control.rs`).
  The cap only limits GROWTH and only when it is above the current max
  (a window that already exceeds the cap is left unchanged), preserving
  the accumulated-credit accounting invariants.

### Upgrade note

When bumping yamux upstream: re-apply the `Config` field + setter and
the `flow_control.rs` clamp, or carry the patch upstream.

## Patch: window-growth seed RTT (warm-start of the per-stream window ramp)

crates.io yamux doubles a stream's receive window only when the peer has
drained half of its credit in less than two round-trips (QUIC-style BDP
auto-tuning), and it evaluates that condition **only when a PING/PONG RTT
sample exists** — the gate is literally
`.rtt.get().map(|rtt| elapsed < rtt * 2).unwrap_or(false)`
(`src/connection/stream/flow_control.rs`). The first ping is sent as soon
as the connection is polled (`Rtt::new` arms `next`, so `next_ping` fires
on the first iteration — `src/connection/rtt.rs`), but the sample still
arrives a full RTT later. For that first round-trip the `.unwrap_or(false)`
arm wins and the window never grows, so a fresh stream is pinned at
`DEFAULT_CREDIT` (256 KiB): at 100 ms RTT a single tcp-mux stream is
capped at ~20 Mbit/s until the sample lands, then ramps. Go frp's yamux
fork sidesteps this by pinning 6 MiB per stream outright
(`util/conn.go` `MaxStreamWindowSize`) with no growth gate at all.

frp-rs keeps the auto-tuning (it is the only bound that adapts to the
actual BDP) but removes the dead first round-trip: while the connection
has no sample of its own, a **conservative seed RTT (100 ms)** is
substituted for the missing measurement. Growth then requires what the
real gate requires anyway — the peer drained half of `DEFAULT_CREDIT`
that is 128 KiB within `2 * 100 ms`, i.e. it is running at >= 5.2 Mbit/s,
which is exactly "the BDP exceeds the current window" for any link with
RTT <= 100 ms. Nothing else changes: the seed is only consulted when
`Rtt::get()` is `None`, it never widens a measured RTT, growth is still
bounded by `max_connection_receive_window` / `max_stream_receive_window`
(the second patch), and a peer that drains its credit slower than the seed
window keeps the 256 KiB window. This is perf-audit TOP 5 / Phase 2-2,
option (b).

### What changed

- `Config` gains `window_growth_seed_rtt: Option<Duration>` and
  `Config::set_window_growth_seed_rtt` / `Config::window_growth_seed_rtt`
  (`src/lib.rs`). **The fork's `Config::default()` is `Some(100 ms)`** —
  a deliberate deviation from crates.io (documented in the `Config` doc
  header); `None` restores upstream gating exactly. Because the seed rides
  in on the default, every frp-rs yamux user gets it without opting in:
  the tcp-mux config builder (`frp-core/src/mux.rs`, pinned by
  `yamux_config_carries_window_growth_seed_rtt`) and the XTCP tunnel
  session (`frp-core/src/xtcp_session.rs`), both of which start from
  `Config::default()`.
- `FlowController::next_window_update` evaluates
  `self.rtt.get().or(self.config.window_growth_seed_rtt)` through the new
  pure `window_growth_gate_open(assumed_rtt, since_last_window_update)`
  helper (`src/connection/stream/flow_control.rs`); the multiplication is
  `saturating_mul` so a nonsensical configured seed cannot overflow.
- `assert_invariants`'s "the maximum is only increased iff an rtt
  measurement is available" check now applies only when no seed is
  configured, i.e. it still pins the upstream configuration.
- Tests: `mod window_growth_tests` in `flow_control.rs` (gate matrix
  including the `None`/upstream row, no-sample doubling, slow-consumption
  no-growth, and "a sample wins over the seed"), plus the frp-core wiring
  pin above. These live in the vendored crate's `#[cfg(test)]` modules,
  which the workspace does not build — see
  [Vendoring hygiene](#vendoring-hygiene-tests-and-standalone-checks) for
  the standalone commands that do.

### Upgrade note

When bumping yamux upstream: re-apply the `Config` field + accessors +
default, the `assumed_rtt` fallback in `next_window_update` (and the
`saturating_mul`), and the `assert_invariants` guard, or carry the patch
upstream. `WINDOW_GROWTH_SEED_RTT` (`src/lib.rs`) holds the value.

## Patch: send-side body-buffer pool (no per-chunk `Vec` allocation)

Every data frame on the write path built its body with
`Vec::from(&buf[..k])` — one fresh allocation + copy per chunk
(k ≤ `split_send_size`, 16 KiB default) on the default tcp-mux data
plane; Go's fatedier/yamux fork writes the user slice zero-copy. This
was the last per-chunk allocation in the frp-rs bridge data path.

### What changed

- `Connection::new` / `Connection::new_split` creates a connection-scoped
  `crossbeam_queue::ArrayQueue<Vec<u8>>` sized from `Config::body_pool_cap`
  (`Config::set_body_pool_cap`, default cap `16`, clamped to `>= 1`) and
  threads it into `frame::Io` and every `Stream` (`src/lib.rs`,
  `src/connection.rs`, `src/connection/stream.rs`).
- Idle connections progressively reclaim pooled slabs across quiet outbound
  keepalive `Ping` ticks (`data_io_since_ping` / `quiet_ping_ticks` in
  `src/connection.rs`): only pooled-size `Tag::Data` frames
  (`>= MIN_POOLED_BODY_LEN`, 4 KiB) mark an interval active, while quiet
  intervals trim `body_pool` to `<= 1` buffer on quiet tick `2` and drain it
  to `0` on quiet tick `3` even when persistent streams remain open.
- `Stream::poll_write` pops a buffer from the pool and copies the chunk
  into it instead of allocating (`src/connection/stream.rs`); a full
  pool just allocates fresh — the pool is a cache, not a guarantee.
- `frame::Io` returns the body to the pool when the frame is fully
  written — `WriteState::Body` completion in `poll_ready`
  (`src/frame/io.rs`), the point where the body `Vec` becomes
  exclusively owned and would otherwise be dropped. Buffers with
  capacity above the configured `split_send_size`, and any lost to
  WriteZero / Poisoned / teardown, are simply dropped — the pool dies
  with the connection.
- The read side is pooled too (round-17 follow-up): `frame::Io` draws
  read bodies from the same queue at `ReadState::Body` init instead of
  `vec![0; body_len]` (which zero-filled every byte `poll_read` then
  overwrote), and `Stream::poll_read` returns a chunk's buffer to the
  pool once the chunk is fully consumed (`src/connection/stream.rs`).
  Safety is unchanged: the buffer moves into `Shared::buffer` only after
  the frame has released it, and comes back to the pool only after the
  chunk is empty and exclusively owned again.
- `Stream::poll_read` drains `Shared::buffer`, registers the reader waker on
  `n == 0`, and checks `FlowController::window_update_needed` under a single
  `Shared` mutex acquisition (`src/connection/stream.rs`,
  `src/connection/stream/flow_control.rs`), dropping the lock before polling
  `window_update_sender` so steady-state reads pay one lock and half-window
  credits are emitted on the draining `poll_read` itself.
- New dependency: `crossbeam-queue = "0.3"` (`Cargo.toml`), already in
  the workspace dependency tree (frp-core's KCP chunk pool uses the
  same queue), so no new crates enter the build.

### Red line: never return a body while it is still referenced

A read body moves into `Shared::buffer` (`Chunks`) and `Stream::poll_read`
consumes it lazily, long after the frame object is dropped. The read
side therefore only returns a buffer once the chunk is empty (fully
consumed and popped) and exclusively owned; returning it at driver time
would be a use-after-free. The write-side return happens only at
`WriteState::Body` completion, where the same ownership argument
holds.

### Why this is not the round-4 batched write path

The earlier batched-write attempt (reverted, 114 vs 150.1 MB/s) changed
write timing and packetization. This patch only reuses the allocation:
frame boundaries, write timing, and the header-then-body Sink structure
are unchanged, so throughput behavior is preserved.

### Upgrade note

When bumping yamux upstream: re-apply the `body_pool` field threading
(`Connection::new`/`Active`/`Io`/`Stream`) and the hunk sites
(`poll_write`, `WriteState::Body` completion, `ReadState::Body` init,
`poll_read` consumed-chunk return), or carry the patch upstream.

## Patch: write path split into read half + driver-owned writer (burst flush)

Why: upstream's `frame::Io` couples the read and write halves of the socket
in one type and flushes after every frame. On the frp data plane that is one
`write` + one `flush` per frame, and the socket halves cannot carry separate
transport-level bookkeeping (frp wraps both halves of a `tokio::io::split`
in an activity/stall tracker).

### What changed

- `frame::Io` (`src/frame/io.rs`) is split into `Reader<R>` (read state
  machine) and `Writer<W>` (write state machine). `Writer` holds a single
  in-flight frame (`WriteState`) — a frame's header and body must reach the
  socket contiguously, written as one vectored write (`writev`) — plus a FIFO
  `queue` used only by `Closing` (`poll_drain`) to drain remaining frames.
  `poll_finish_current`, `poll_send_frame` and `poll_flush_io` let the driver
  write each frame immediately (returning pooled bodies at once) and flush
  at most once per burst of up to 16 frames (never when idle).
- `Connection::new(socket)` splits the socket
  (`futures::AsyncReadExt::split`) and delegates to
  `Connection::new_split(read, write, cfg, mode)`. `Connection<T>`'s
  type parameter is the read half; the write half is type-erased
  (`Box<dyn AsyncWrite + Unpin + Send>`) wrapped directly in
  `frame::Writer`, owned by `Active` (and transferred to `Closing` on
  close), so there is only ever one writer on the wire, with no mutex,
  `Arc` or `AtomicWaker`. `Stream`s send frames to the driver through the
  bounded channel.
- No extra `tokio` dependency.

### Upgrade note

This patch replaces `frame::Io` wholesale and changes `Connection::new`'s
signature surface (`new_split`) — carry it upstream rather than
re-applying it as hunks on a yamux bump.

## Patch: exact outbound-ACK backlog counter (O(1) instead of O(N) scan)

Upstream's `ack_backlog()` scans the whole stream map on every
`poll_new_outbound`, locking every stream, to see how many outbound
streams are still awaiting an ACK. frp-rs keeps an exact
`outbound_unacked: usize` counter in `Active`
(`src/connection.rs`): incremented on outbound creation and
decremented on every transition out of `Open { acknowledged: false }`
(remote ACK, RST, FIN on either frame type, or removal).

Documented divergence: `Stream::poll_close` on an *unacked* outbound
stream moves it to `SendClosed` without decrementing (the counter lives
in `Active`, the transition in `Stream`), so a `poll_close`-happy
caller would see the gate fire 256 streams early. frp never calls
`poll_close` on mux streams — they are dropped, which goes through
`on_drop_stream` and does decrement — so the counter is exact for every
reachable transition. `drop_active` resets it to 0.

## Audit: Go frp v0.72.0's yamux bump (`#5595`) against this port

Go frp v0.72.0's release notes record: *"Updated yamux to fix a 100% CPU busy
loop after a session shuts down and a session close that could hang when the
underlying connection (for example WebSocket) blocks on a write, which could
also delay reconnection."* The bump is frp-go commit **`967a7505`**
(`deps: bump fatedier/yamux to v0.3.0 (#5595)`); the fix itself lives in
`fatedier/yamux` v0.3.0, whose changelog names **four** lifecycle problems:

1. *a read or write blocked on a shutting-down session returns instead of
   spinning*;
2. the stream close lifecycle is safe to retry;
3. failed stream opens release their tracking state;
4. `ConnectionWriteTimeout` is now enforced as a **write deadline on the
   underlying transport** instead of only bounding how long a caller waits for
   its own frame.

frp-rs uses the **Rust** `yamux` 0.14.1 port, so the commit cannot be applied.
What follows is the reachability answer per symptom, and it is not uniform:
(1) and (2) cannot occur here, but (4) — the blocked-write half — **can**, and
this audit records that gap rather than closing over it.

### Busy loop after shutdown: no reachable path

The port's one terminal state, `ConnectionState::Closed`, returns
`Poll::Ready(None)` (`vendor/yamux/src/connection.rs:241`) or
`Poll::Ready(Err(ConnectionError::Closed))` (`:184`) — a caller that keeps
polling a closed connection would indeed spin. There are **four** live poll
sites under `tcp-mux`, and all four treat that as terminal:

- the server acceptor (`frp-core/src/mux.rs:1321` is its `select!`; terminal at
  `:1469`/`:1473`) — `break` on `Some(Err(e))`/`None`, with a persistent
  `keepalive_timer.tick()` branch;
- the client driver (`frp-core/src/mux.rs:1807`/`:1812`) — same, inside a
  `select!` whose other branch is a synchronous single poll (never parks);
- the XTCP P2P driver (`frp-core/src/xtcp_p2p.rs:1206`/`:1212`) — tick-bounded;
- the XTCP tunnel driver (`frp-core/src/xtcp_session.rs:857`/`:1010`, terminal at
  `:1092`/`:1096`) — timeout-bounded.

So a `Ready`-forever terminal state has no caller that can keep polling it.

### Blocked write: enforced **above** the port, not inside it

`Active::poll` drives writes through `Active::poll_writes`
(`vendor/yamux/src/connection.rs:646`) using `Writer::poll_finish_current` /
`poll_send_frame` / `poll_flush_io` (`vendor/yamux/src/frame/io.rs:125-141`)
and, when the transport is not writable, falls through to `return Poll::Pending`
(`vendor/yamux/src/connection.rs:640`) after the socket registered its waker. The crate itself still has **no
write deadline** — `grep -rn "write_timeout\|WriteTimeout\|write deadline"
vendor/yamux/src/` is empty and `Config` (`vendor/yamux/src/lib.rs:102-131`) has
no timeout field — and it is deliberately runtime-agnostic, so a timer cannot
live there without a new dependency.

frp-rs therefore enforces the deadline **above** the crate, in
`frp-core/src/mux.rs`: `ActivityIo` marks a `WriteStall` on the first
`poll_write`/`poll_flush` that returns `Pending` and clears it on any progress,
and `write_stall_watchdog` closes the session through the same force-close
channel the supersession path uses once
`TcpMuxConfig::write_deadline` (10 s by default, Go's
`ConnectionWriteTimeout`) has elapsed. It covers all four surfaces — the
control/data mux on both sides and both XTCP planes — and `0` disables it for
the mux. That is the Go v0.3.0 behaviour (a stalled write fails the session);
the difference is only where the deadline lives.

### Not measured

This is a code-path audit: neither Go symptom was reproduced here, because the
busy-loop argument is a reachability one (no caller can spin) and the
blocked-write finding is a *missing* mechanism (no deadline exists to test).

## Patch: small-frame `body_pool` threshold & `Chunks` tail coalescing

When a peer emits bursts of small (< 4096 B) yamux frames (SSH keystrokes,
DNS packets, HTTP/2 control frames), drawing 64 KiB `body_pool` buffers for
each tiny frame or holding one `Vec<u8>` + `VecDeque<Chunk>` entry per frame
amplifies per-stream RSS:

- `src/frame/io.rs`: bypass `body_pool.pop()` when `body_len < 4096`,
  allocating exact-size `vec![0u8; body_len]` instead.
- `src/connection/stream.rs`: return drained buffers to `body_pool` only when
  `buf.capacity() >= 4096 && buf.capacity() <= self.config.split_send_size`, so
  small exact-size allocations never displace pooled 64 KiB slabs.
- `src/chunks.rs`: coalesce small incoming chunks (`<= 4096` bytes) into the
  tail `Chunk` up to `16 KiB` total vector length, and shrink `seq` back toward
  `16` when drained after exceeding capacity `64`.

## Patch: configurable target initial stream receive window (Go `fatedier/frp` `#5685`)

Go `fatedier/frp` `#5685` raises each yamux stream's target initial receive
window from `256 KiB` to `512 KiB` while keeping the wire baseline credit at
`DEFAULT_CREDIT = 256 KiB` so unmodified yamux peers agree on the initial
`256 KiB` window before any `WindowUpdate` frame arrives:

- `src/lib.rs`: `Config` gains `initial_stream_receive_window: u32` (default
  `DEFAULT_CREDIT = 256 KiB`) plus `Config::set_initial_stream_receive_window`
  and `Config::initial_stream_receive_window`, asserting
  `>= DEFAULT_CREDIT`, `<= max_stream_receive_window` (when set), and
  `initial_stream_receive_window * max_num_streams <= max_connection_receive_window`
  across `set_max_num_streams`, `set_max_connection_receive_window`,
  `set_initial_stream_receive_window`, and `set_max_stream_receive_window`.
- `src/connection/stream/flow_control.rs`: `FlowController::new` keeps
  `receive_window = DEFAULT_CREDIT`, sets `max_receive_window = initial_window`,
  and arms `pending_initial_window_update` whenever
  `initial_window > DEFAULT_CREDIT` so the first `next_window_update` grants
  the exact `+256 KiB` delta (`initial_window - DEFAULT_CREDIT`) without
  tripping false BDP doubling under the seed-RTT growth gate.
- `src/connection/stream.rs` and `src/connection.rs`: `Stream::send_initial_window_update`
  queues that initial `WindowUpdate` delta frame on outbound first write and
  inbound stream accept (`Active::on_data` and `Active::on_window_update`).

## Patch: configurable RTT ping interval and phase-locked keepalive grid (Go `fatedier/frp` `#5730`)

Upstream hard-codes a `10 s` RTT `PING` period inside `Rtt`, which starves
liveness detection when a caller configures `tcp_mux_keepalive_interval < 10 s`
(Go `fatedier/frp` `#5730` scales short keepalive intervals and idle bounds
down below `10 s`):

- `src/lib.rs` and `src/connection.rs`: `Config` gains `ping_interval: Duration`
  (default `DEFAULT_PING_INTERVAL = 10 s`) with `Config::set_ping_interval`
  (asserting non-zero) and `Config::ping_interval`, threaded into
  `Rtt::with_ping_interval(cfg.ping_interval)` in `Active::new`.
- `src/connection/rtt.rs`: `Rtt::handle_pong` schedules the next `PING` along a
  phase-locked grid (`next_ping_deadline(due, now, ping_interval)`) instead of
  `sent_at + ping_interval`, so sub-interval wakeup jitter on the caller's
  keepalive timer never causes alternate ticks to see `next > now`; when an
  initial stream-open wait or transport stall delays polling by
  `>= ping_interval`, `Rtt::next_ping` re-anchors `due` to `now` so subsequent
  ticks stay locked to the active timer phase without skipping alternate ticks.

## Minor deviations (not patches)

- `frame::header::internal_error()` / `Frame::internal_error()` (GoAway
  code 2) carry `#[allow(dead_code)]` (`src/frame/header.rs`,
  `src/frame.rs`): the only caller — the inbound stream-cap `Terminate`
  arm in `src/connection.rs` — now sends a per-stream Reset. Kept for
  upstream parity; benign, remove when upstream drops them.

## Vendoring hygiene: tests and standalone checks

This crate is wired in through `[patch.crates-io]`, so it is **not a
workspace member**: `cargo test --workspace` never compiles its
`#[cfg(test)]` modules, and CI has no gate that would notice if they
stopped building. They had in fact stopped building:

1. The published 0.14.1 tarball cannot carry a path dependency, so cargo's
   manifest normalization silently dropped upstream's
   `quickcheck = { package = "quickcheck-ext", path = "../quickcheck-ext" }`
   dev-dependency (`Cargo.toml.orig`, kept for provenance, still has it).
   Every `quickcheck` use in the test modules was therefore an unresolved
   crate name — which masked the next defect behind ten name-resolution
   errors.
2. `src/connection/stream.rs`'s `read_half_does_not_steal_the_write_half_wakeup`
   test still called `Stream::new_outbound` with six arguments after the
   body-pool patch gave it a seventh (`body_pool`), so the test target
   failed with `E0061: this function takes 7 arguments but 6 were supplied`.
3. The frp-rs-added `#[cfg(test)] impl quickcheck::Arbitrary for Config`
   (`src/lib.rs`) called `g.gen_range(DEFAULT_CREDIT..=u32::MAX)`; upstream
   `GenRange::gen_range` only accepts an exclusive `Range`, so this never
   compiled either.

All three are repaired here: a `quickcheck-ext` copy is vendored beside the
manifest (upstream source, `Unlicense/MIT` as upstream declares it, `publish = false`) and wired
up as the `quickcheck` dev-dependency, the call site passes a one-slot
`ArrayQueue` body pool, and the range is exclusive. They are **test-only**
repairs — no non-test code changed for them.

Because the crate has no workspace membership, it also needs its own empty
`[workspace]` table to be checkable standalone (without it cargo refuses:
"current package believes it is in a workspace when it is not"). The
standalone commands, which are the only way to compile or run the test
targets:

```bash
cargo check --manifest-path vendor/yamux/Cargo.toml --all-targets
cargo test  --manifest-path vendor/yamux/Cargo.toml --lib
```

Set `CARGO_TARGET_DIR` to a scratch path if you do not want a `target/`
inside the vendor tree; the check also generates a lock file in the vendored
crate's directory (the tarball's lock is not vendored), which `.gitignore`
ignores — so it is deliberately not a tracked path.
Nothing about this crate's own resolution enters the workspace
`Cargo.lock` — verified: adding the dev-dependency leaves `git diff
Cargo.lock` empty.

**When bumping yamux, re-run both commands.** A green workspace build says
nothing about this crate's test targets.

## Diff from crates.io yamux 0.14.1

0.14.1; the full delta from the crates.io tarball against the normalized
`Cargo.toml` is the table below. Re-diffed against the unpacked
`yamux-0.14.1.crate` (30 018 bytes from crates.io; line counts are
`git diff --no-index --numstat` `+ins/-del` totals). Every difference, by file:

| File | Changed lines | What |
|------|---------------|------|
| `Cargo.toml` | 23 (`+23/-0`) | `crossbeam-queue = "0.3"` (body-pool patch); restored `[dev-dependencies.quickcheck]` + empty `[workspace]` (vendoring repair); the unused `[dependencies.tokio]` is removed (write-path split no longer needs it) |
| `src/connection.rs` | 556 (`+455/-101`) | per-stream RST on inbound cap; exact outbound-ACK counter; configurable `body_pool_cap` + quiet-ping-tick `body_pool` drain (`>= MIN_POOLED_BODY_LEN` `Data` activity gate, `<= 1` on tick 2, `0` on tick 3) + hidden pool-length observers; `new_split` + driver-owned `Writer` with burst flush (`poll_writes`, `writer_needs_flush`, `reply_in_flight`); wires `Rtt::with_ping_interval(cfg.ping_interval)` and inbound `Stream::send_initial_window_update` |
| `src/connection/rtt.rs` | 202 (`+183/-19`) | `DEFAULT_PING_INTERVAL`, `Rtt::with_ping_interval`, phase-locked `next_ping_deadline` grid with `>= ping_interval` delay re-anchoring in `next_ping`, `Arbitrary` update, and unit tests (`#5730`) |
| `src/connection/stream/flow_control.rs` | 400 (`+362/-38`) | receive-window cap clamp; seed-RTT growth gate (`window_growth_gate_open`); `initial_stream_receive_window` baseline + `pending_initial_window_update` initial delta without false BDP doubling (`#5685`); non-mutating `window_update_needed` predicate |
| `src/lib.rs` | 452 (`+435/-17`) | `initial_stream_receive_window`, `max_stream_receive_window`, `window_growth_seed_rtt` (`WINDOW_GROWTH_SEED_RTT` default seed), `ping_interval`, and `body_pool_cap` (`set_body_pool_cap` / `body_pool_cap`) fields + accessors + cross-field window assertions (`DEFAULT_CREDIT = 256 KiB` preserved); `web_time::Duration` import; `#[cfg(test)] impl Arbitrary for Config` repair + config invariant tests |
| `src/frame/io.rs` | 368 (`+280/-88`) | `Io` split into `Reader`/`Writer`; `pub(crate) const MIN_POOLED_BODY_LEN = 4096` + pooled read/write bodies (`vec![0u8; len]` + `ZERO_CHUNK` slab fill under `opt-level = "z"`), `split_send_size` field, body return at `WriteState::Body` completion; `poll_finish_current`/`poll_send_frame`/`poll_flush_io` |
| `src/chunks.rs` | 86 (`+79/-7`) | coalesce small (`<= 4096 B`) incoming chunks up to `16 KiB` per tail `Chunk`; shrink drained `VecDeque` capacity > 64 back to 16; unit tests |
| `src/connection/stream.rs` | 264 (`+238/-26`) | body-pool field + `poll_write` reuse + single-lock `poll_read` drain, consumed-chunk return (`capacity >= 4096`), and post-drain `window_update_needed` check; `send_initial_window_update` + `Shared::has_pending_initial_window_update` (`#5685`); unit tests |
| `src/connection/closing.rs` | 106 (`+53/-53`) | takes ownership of the `frame::Writer` transferred from `Active` and drains it (`poll_drain`) |
| `src/frame/header.rs` | 4 (`+4/-0`) | `#[allow(dead_code)]` on `internal_error()` |
| `src/frame.rs` | 8 (`+6/-2`) | `pub(crate) mod io` + `#[allow(dead_code)]` on `Frame::internal_error()` |
| `Cargo.lock` | — | present in the tarball, not vendored (regenerated by the standalone check) |
| `LICENSE-APACHE`, `LICENSE-MIT` | added | license files, copied verbatim from upstream |
| `README-FRP-RS.md` | added | this file |
| `quickcheck-ext/` | added | vendored upstream test helper (repair #1 above) |

Everything else — `Cargo.toml.orig`, `.cargo_vcs_info.json`, and every
other file under `src/**` (`src/connection/cleanup.rs`, `src/error.rs`, and
`src/tagged_stream.rs`) — is byte-identical to the tarball. Note an
earlier revision of this section claimed the delta was only the initial five
patches plus the two `#[allow(dead_code)]` annotations; it now enumerates every
modified file across all eight patches (plus the `chunks.rs` / small-frame
threshold refinement), the `closing.rs` writer-drain split, and the test-only
vendoring repairs. `src/connection/stream.rs` previously carried two gratuitous
rewrites of upstream idioms (`ready!(…?)` rewritten into explicit `match` arms
in `poll_write`/`poll_flush`); those rewrites were **dropped** because the
upstream form compiles unchanged on the pinned toolchain.

