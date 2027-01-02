// Copyright (c) 2018-2019 Parity Technologies (UK) Ltd.
//
// Licensed under the Apache License, Version 2.0 or MIT license, at your option.
//
// A copy of the Apache License, Version 2.0 is included in the software as
// LICENSE-APACHE and a copy of the MIT license is included in the software
// as LICENSE-MIT. You may also obtain a copy of the Apache License, Version 2.0
// at https://www.apache.org/licenses/LICENSE-2.0 and a copy of the MIT license
// at https://opensource.org/licenses/MIT.

//! This module contains the `Connection` type and associated helpers.
//! A `Connection` wraps an underlying (async) I/O resource and multiplexes
//! `Stream`s over it.

mod cleanup;
mod closing;
pub(crate) mod rtt;
mod stream;

use std::sync::atomic::{AtomicU32, Ordering};

use crate::tagged_stream::TaggedStream;
use crate::{
    error::ConnectionError,
    frame::header::{self, Data, GoAway, Header, Ping, StreamId, Tag, WindowUpdate, CONNECTION_ID},
    frame::{self, Frame},
    Config, DEFAULT_CREDIT,
};
use crate::{Result, MAX_ACK_BACKLOG};
use cleanup::Cleanup;
use closing::Closing;
use crossbeam_queue::ArrayQueue;
use futures::io::ReadHalf;
use futures::stream::SelectAll;
use futures::{channel::mpsc, future::Either, prelude::*, stream::Fuse};
use nohash_hasher::IntMap;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::task::{Context, Waker};
use std::{fmt, sync::Arc, task::Poll};

pub use stream::{Packet, State, Stream};

/// Next connection identifier, used for debug logging.
static NEXT_ID: AtomicU32 = AtomicU32::new(1);

/// Capacity of the connection-scoped send-side body-buffer pool (frp-rs
/// patch). At most one `Vec` per in-flight data frame is retained: ~1 MiB per
/// connection at frp-rs' 64 KiB default split, ~1 MiB at its 64 KiB cap.
/// The pool is a cache only — a full pool just allocates fresh.
pub(crate) const BODY_POOL_CAP: usize = 16;

/// frp-rs patch: cap of the per-stream RST queue (bounded FIFO). A cap-hit
/// SYN queues a 12-byte RST; at cap the OLDEST pending RST is dropped — a
/// reset that can't be sent promptly still ends the stream locally, and the
/// peer's lingering entry is bounded by its own session timeout. 32 covers
/// any realistic burst of inbound SYNs at the stream cap while the socket
/// write is backpressured, keeping the worst-case backlog at 384 bytes.
const RESET_QUEUE_CAP: usize = 32;

/// How the connection is used.
#[derive(Copy, Clone, Debug, Hash, PartialEq, Eq)]
pub enum Mode {
    /// Client to server connection.
    Client,
    /// Server to client connection.
    Server,
}

/// The connection identifier.
///
/// Sequentially generated, this is mainly intended to improve log output.
#[derive(Clone, Copy)]
pub(crate) struct Id(u32);

impl Id {
    /// Create a new connection ID.
    pub(crate) fn next() -> Self {
        Id(NEXT_ID.fetch_add(1, Ordering::Relaxed))
    }
}

impl fmt::Debug for Id {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{:08x}", self.0)
    }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{:08x}", self.0)
    }
}

/// A Yamux connection object.
///
/// Wraps the underlying I/O resource and makes progress via its
/// [`Connection::poll_next_inbound`] method which must be called repeatedly
/// until `Ok(None)` signals EOF or an error is encountered.
#[derive(Debug)]
pub struct Connection<T> {
    inner: ConnectionState<T>,
}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Connection<ReadHalf<T>> {
    pub fn new(socket: T, cfg: Config, mode: Mode) -> Self {
        let (read, write) = socket.split();
        Self::new_split(read, write, cfg, mode)
    }
}

impl<T: AsyncRead + Unpin> Connection<T> {
    /// Create a `Connection` from already-split I/O halves.
    ///
    /// frp-rs patch: the write half is type-erased (`Send + 'static` is
    /// required for that) and owned by the connection driver. Taking the
    /// halves separately (rather than the whole socket) lets a caller keep
    /// transport-level bookkeeping on both halves, e.g. frp's activity/stall
    /// wrapper around a `tokio::io::split`.
    pub fn new_split(
        read: T,
        write: impl AsyncWrite + Unpin + Send + 'static,
        cfg: Config,
        mode: Mode,
    ) -> Self {
        let body_pool_cap = cfg.body_pool_cap().max(1);
        Self {
            inner: ConnectionState::Active(Active::new(
                read,
                Box::new(write),
                cfg,
                mode,
                Arc::new(ArrayQueue::new(body_pool_cap)),
            )),
        }
    }

    /// Poll for a new outbound stream.
    ///
    /// This function will fail if the current state does not allow opening new outbound streams.
    pub fn poll_new_outbound(&mut self, cx: &mut Context<'_>) -> Poll<Result<Stream>> {
        loop {
            match std::mem::replace(&mut self.inner, ConnectionState::Poisoned) {
                ConnectionState::Active(mut active) => match active.poll_new_outbound(cx) {
                    Poll::Ready(Ok(stream)) => {
                        self.inner = ConnectionState::Active(active);
                        return Poll::Ready(Ok(stream));
                    }
                    Poll::Pending => {
                        self.inner = ConnectionState::Active(active);
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(e)) => {
                        self.inner = ConnectionState::Cleanup(active.cleanup(e));
                        continue;
                    }
                },
                ConnectionState::Closing(mut inner) => match inner.poll_unpin(cx) {
                    Poll::Ready(Ok(())) => {
                        self.inner = ConnectionState::Closed;
                        return Poll::Ready(Err(ConnectionError::Closed));
                    }
                    Poll::Ready(Err(e)) => {
                        self.inner = ConnectionState::Closed;
                        return Poll::Ready(Err(e));
                    }
                    Poll::Pending => {
                        self.inner = ConnectionState::Closing(inner);
                        return Poll::Pending;
                    }
                },
                ConnectionState::Cleanup(mut inner) => match inner.poll_unpin(cx) {
                    Poll::Ready(e) => {
                        self.inner = ConnectionState::Closed;
                        return Poll::Ready(Err(e));
                    }
                    Poll::Pending => {
                        self.inner = ConnectionState::Cleanup(inner);
                        return Poll::Pending;
                    }
                },
                ConnectionState::Closed => {
                    self.inner = ConnectionState::Closed;
                    return Poll::Ready(Err(ConnectionError::Closed));
                }
                ConnectionState::Poisoned => unreachable!(),
            }
        }
    }

    /// Poll for the next inbound stream.
    ///
    /// If this function returns `None`, the underlying connection is closed.
    pub fn poll_next_inbound(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Stream>>> {
        loop {
            match std::mem::replace(&mut self.inner, ConnectionState::Poisoned) {
                ConnectionState::Active(mut active) => match active.poll(cx) {
                    Poll::Ready(Ok(stream)) => {
                        self.inner = ConnectionState::Active(active);
                        return Poll::Ready(Some(Ok(stream)));
                    }
                    Poll::Ready(Err(e)) => {
                        self.inner = ConnectionState::Cleanup(active.cleanup(e));
                        continue;
                    }
                    Poll::Pending => {
                        self.inner = ConnectionState::Active(active);
                        return Poll::Pending;
                    }
                },
                ConnectionState::Closing(mut closing) => match closing.poll_unpin(cx) {
                    Poll::Ready(Ok(())) => {
                        self.inner = ConnectionState::Closed;
                        return Poll::Ready(None);
                    }
                    Poll::Ready(Err(e)) => {
                        self.inner = ConnectionState::Closed;
                        return Poll::Ready(Some(Err(e)));
                    }
                    Poll::Pending => {
                        self.inner = ConnectionState::Closing(closing);
                        return Poll::Pending;
                    }
                },
                ConnectionState::Cleanup(mut cleanup) => match cleanup.poll_unpin(cx) {
                    Poll::Ready(ConnectionError::Closed) => {
                        self.inner = ConnectionState::Closed;
                        return Poll::Ready(None);
                    }
                    Poll::Ready(other) => {
                        self.inner = ConnectionState::Closed;
                        return Poll::Ready(Some(Err(other)));
                    }
                    Poll::Pending => {
                        self.inner = ConnectionState::Cleanup(cleanup);
                        return Poll::Pending;
                    }
                },
                ConnectionState::Closed => {
                    self.inner = ConnectionState::Closed;
                    return Poll::Ready(None);
                }
                ConnectionState::Poisoned => unreachable!(),
            }
        }
    }

    /// Close the connection.
    pub fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        loop {
            match std::mem::replace(&mut self.inner, ConnectionState::Poisoned) {
                ConnectionState::Active(active) => {
                    self.inner = ConnectionState::Closing(active.close());
                }
                ConnectionState::Closing(mut inner) => match inner.poll_unpin(cx) {
                    Poll::Ready(Ok(())) => {
                        self.inner = ConnectionState::Closed;
                    }
                    Poll::Ready(Err(e)) => {
                        log::warn!("Failure while closing connection: {e}");
                        self.inner = ConnectionState::Closed;
                        return Poll::Ready(Err(e));
                    }
                    Poll::Pending => {
                        self.inner = ConnectionState::Closing(inner);
                        return Poll::Pending;
                    }
                },
                ConnectionState::Cleanup(mut cleanup) => match cleanup.poll_unpin(cx) {
                    Poll::Ready(reason) => {
                        log::warn!("Failure while closing connection: {reason}");
                        self.inner = ConnectionState::Closed;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Pending => {
                        self.inner = ConnectionState::Cleanup(cleanup);
                        return Poll::Pending;
                    }
                },
                ConnectionState::Closed => {
                    self.inner = ConnectionState::Closed;
                    return Poll::Ready(Ok(()));
                }
                ConnectionState::Poisoned => {
                    unreachable!()
                }
            }
        }
    }
}

impl<T> Connection<T> {
    /// Current number of recycled body buffers held by this connection's pool.
    #[doc(hidden)]
    pub fn body_pool_len(&self) -> usize {
        match &self.inner {
            ConnectionState::Active(active) => active.body_pool.len(),
            _ => 0,
        }
    }

    /// Shareable observer returning the live length of this connection's body
    /// pool even after `Connection` moves into a background driver task.
    #[doc(hidden)]
    pub fn body_pool_len_fn(&self) -> Arc<dyn Fn() -> usize + Send + Sync> {
        match &self.inner {
            ConnectionState::Active(active) => {
                let pool = active.body_pool.clone();
                Arc::new(move || pool.len())
            }
            _ => Arc::new(|| 0),
        }
    }
}

impl<T> Drop for Connection<T> {
    fn drop(&mut self) {
        match &mut self.inner {
            ConnectionState::Active(active) => active.drop_all_streams(),
            ConnectionState::Closing(_) => {}
            ConnectionState::Cleanup(_) => {}
            ConnectionState::Closed => {}
            ConnectionState::Poisoned => {}
        }
    }
}

// `Active` is the live connection (read state machine + stream map); the
// other variants are small and short-lived, so boxing it to shrink the enum
// would add a pointer chase on the hot poll path.
#[allow(clippy::large_enum_variant)]
enum ConnectionState<T> {
    /// The connection is alive and healthy.
    Active(Active<T>),
    /// Our user requested to shutdown the connection, we are working on it.
    Closing(Closing),
    /// An error occurred and we are cleaning up our resources.
    Cleanup(Cleanup),
    /// The connection is closed.
    Closed,
    /// Something went wrong during our state transitions. Should never happen unless there is a bug.
    Poisoned,
}

impl<T> fmt::Debug for ConnectionState<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConnectionState::Active(_) => write!(f, "Active"),
            ConnectionState::Closing(_) => write!(f, "Closing"),
            ConnectionState::Cleanup(_) => write!(f, "Cleanup"),
            ConnectionState::Closed => write!(f, "Closed"),
            ConnectionState::Poisoned => write!(f, "Poisoned"),
        }
    }
}

/// The write half of the socket, type-erased so [`Stream`] and [`Closing`]
/// need no socket type parameter.
pub(crate) type WriteBox = Box<dyn AsyncWrite + Unpin + Send>;

/// The active state of [`Connection`].
///
/// frp-rs patch: the driver owns the `frame::Writer` directly. Each frame is
/// written as soon as it is produced (one vectored write per frame) and the
/// socket is flushed at most once per burst of frames, never when idle.
struct Active<T> {
    id: Id,
    mode: Mode,
    config: Arc<Config>,
    /// The read half of the socket: inbound frames are decoded here, in the
    /// connection driver's task.
    socket: Fuse<frame::Reader<T>>,
    /// The write half, owned directly by the connection driver (and handed to
    /// [`Closing`] on shutdown) — zero mutex/AtomicWaker overhead.
    writer: frame::Writer<WriteBox>,
    next_id: u32,

    streams: IntMap<StreamId, Arc<Mutex<stream::Shared>>>,
    stream_receivers: SelectAll<TaggedStream<StreamId, mpsc::Receiver<StreamCommand>>>,
    no_streams_waker: Option<Waker>,

    pending_read_frame: Option<Frame<()>>,
    /// frp-rs patch: bounded FIFO of queued per-stream RSTs (cap-hit
    /// replies), cap `RESET_QUEUE_CAP` (32).
    ///
    /// Kept separate from `pending_read_frame`: a burst of cap-hit SYNs while
    /// the socket write is backpressured queues one RST per stream in FIFO
    /// order, and at cap the oldest is dropped (a reset that can't be sent
    /// promptly still ends the stream locally; the peer's lingering entry is
    /// bounded by its own timeout). The queue never gates the read branch —
    /// inbound frames keep being processed while the socket write is
    /// backpressured. Pongs/GoAways keep the read gate (they must answer
    /// per-ping, see `poll`).
    pending_reset_frames: VecDeque<Frame<()>>,
    new_outbound_stream_waker: Option<Waker>,

    /// frp-rs patch: connection-scoped body-buffer pool (send + read side).
    /// Data-frame bodies are drawn from here in `Stream::poll_write` and
    /// returned by `frame::Io` once the frame is fully written; read bodies
    /// are drawn at ReadState::Body init and returned once the chunk is
    /// fully consumed in `Stream::poll_read`. Removes the per-chunk `Vec`
    /// allocation in both directions, and the read side's `vec![0; len]`
    /// zero-fill as well (the send side never zero-filled — it wrote the
    /// payload bytes directly).
    body_pool: Arc<ArrayQueue<Vec<u8>>>,
    /// frp-rs patch: exact count of outbound streams still awaiting
    /// acknowledgment, replacing the O(N) `ack_backlog()` scan (which locked
    /// every stream on each `poll_new_outbound`). Incremented on outbound
    /// creation; decremented when an outbound stream leaves
    /// `Open { acknowledged: false }` (remote ACK, RST, FIN, or removal).
    /// Saturating ops keep it drift-bounded.
    ///
    /// Documented divergence: `Stream::poll_close` on an *unacked* outbound
    /// stream moves it to `SendClosed` without decrementing here (the counter
    /// lives in `Active`, the update in `Stream`). Upstream's scan excludes
    /// such streams, so a `poll_close`-happy caller would see the gate
    /// trigger 256 streams early. frp never calls `poll_close` on mux streams
    /// (they are dropped — `on_drop_stream` — not gracefully closed), so the
    /// counter is exact for every reachable transition.
    outbound_unacked: usize,
    /// True once at least one frame has been handed to `writer` since the last flush.
    writer_needs_flush: bool,
    /// True while a `Pong`/`GoAway` reply moved out of `pending_read_frame` is
    /// still mid-write inside `writer`, preserving the per-ping read gate.
    reply_in_flight: bool,
    /// frp-rs patch: whether at least one pooled-size (`>= MIN_POOLED_BODY_LEN`)
    /// `Tag::Data` frame was sent or received since the last outbound `Ping`.
    data_io_since_ping: bool,
    /// frp-rs patch: consecutive outbound keepalive `Ping` ticks with zero
    /// payload `Tag::Data` I/O (`2` trims `body_pool` to `<= 1`; `>= 3` drains
    /// `body_pool` completely).
    quiet_ping_ticks: u8,

    rtt: rtt::Rtt,

    /// A stream's `max_stream_receive_window` can grow beyond [`DEFAULT_CREDIT`], see
    /// [`Stream::next_window_update`]. This field is the sum of the bytes by which all streams'
    /// `max_stream_receive_window` have each exceeded [`DEFAULT_CREDIT`]. Used to enforce
    /// [`Config::max_connection_receive_window`].
    accumulated_max_stream_windows: Arc<Mutex<usize>>,
}
/// `Stream` to `Connection` commands.
#[derive(Debug)]
pub(crate) enum StreamCommand {
    /// A new frame should be sent to the remote.
    SendFrame(Frame<Either<Data, WindowUpdate>>),
    /// Close a stream.
    CloseStream { ack: bool },
}

/// Possible actions as a result of incoming frame handling.
#[derive(Debug)]
pub(crate) enum Action {
    /// Nothing to be done.
    None,
    /// A new stream has been opened by the remote.
    New(Stream),
    /// A ping should be answered.
    Ping(Frame<Ping>),
    /// A stream should be reset: the remote opened a stream that cannot
    /// be admitted (e.g. past `Config::max_num_streams`). Send a
    /// per-stream RST and keep the connection alive — frp-rs patch
    /// mirroring Go's fatedier/yamux fork, which resets the offending
    /// stream instead of GoAway-ing the whole session.
    Reset(StreamId),
    /// The connection should be terminated.
    Terminate(Frame<GoAway>),
}

impl<T> fmt::Debug for Active<T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("Connection")
            .field("id", &self.id)
            .field("mode", &self.mode)
            .field("streams", &self.streams.len())
            .field("next_id", &self.next_id)
            .finish()
    }
}

impl<T> fmt::Display for Active<T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "(Connection {} {:?} (streams {}))",
            self.id,
            self.mode,
            self.streams.len()
        )
    }
}

impl<T: AsyncRead + Unpin> Active<T> {
    /// Create a new `Connection` from the given I/O halves.
    fn new(
        read: T,
        write: WriteBox,
        cfg: Config,
        mode: Mode,
        body_pool: Arc<ArrayQueue<Vec<u8>>>,
    ) -> Self {
        let (id, rtt) = (Id::next(), rtt::Rtt::with_ping_interval(cfg.ping_interval));
        log::debug!("new connection: {id} ({mode:?})");
        let writer = frame::Writer::new(id, write, body_pool.clone(), cfg.split_send_size);
        let socket = frame::Reader::new(id, read, body_pool.clone()).fuse();
        Active {
            id,
            mode,
            config: Arc::new(cfg),
            socket,
            writer,
            streams: IntMap::default(),
            stream_receivers: SelectAll::default(),
            no_streams_waker: None,
            next_id: match mode {
                Mode::Client => 1,
                Mode::Server => 2,
            },
            pending_read_frame: None,
            pending_reset_frames: VecDeque::new(),
            new_outbound_stream_waker: None,
            rtt,
            accumulated_max_stream_windows: Default::default(),
            body_pool,
            outbound_unacked: 0,
            writer_needs_flush: false,
            reply_in_flight: false,
            data_io_since_ping: false,
            quiet_ping_ticks: 0,
        }
    }

    /// Gracefully close the connection to the remote.
    fn close(self) -> Closing {
        let pending_frames = self
            .pending_read_frame
            .into_iter()
            .chain(self.pending_reset_frames)
            .collect::<VecDeque<Frame<()>>>();
        Closing::new(self.stream_receivers, pending_frames, self.writer)
    }

    /// Cleanup all our resources.
    ///
    /// This should be called in the context of an unrecoverable error on the connection.
    fn cleanup(mut self, error: ConnectionError) -> Cleanup {
        self.drop_all_streams();

        Cleanup::new(self.stream_receivers, error)
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<Stream>> {
        loop {
            // frp-rs patch: writes are driven first (frame-by-frame, burst
            // flush). Backpressure on the write side does not skip the read
            // branch below — inbound frames keep being processed either way.
            if let Poll::Ready(Err(e)) = self.poll_writes(cx) {
                return Poll::Ready(Err(e));
            }

            // The read gate only guards `pending_read_frame` (pongs/GoAways):
            // a queued pong while the socket write is backpressured stops
            // inbound processing rather than pile up more answerable frames
            // (pings must be answered per-ping). frp-rs patch: queued RSTs in
            // `pending_reset_frames` deliberately do NOT gate reads — they are
            // idempotent 12-byte headers held in a bounded FIFO queue, and a
            // session-wide stall while cap-hit RSTs wait for the socket would
            // let one hostile SYN burst freeze the whole connection (all
            // streams, the control channel included) for up to the keepalive
            // timeout.
            if self.pending_read_frame.is_none() && !self.reply_in_flight {
                match self.socket.poll_next_unpin(cx) {
                    Poll::Ready(Some(frame)) => {
                        match self.on_frame(frame?)? {
                            Action::None => {}
                            Action::New(stream) => {
                                log::trace!("{}: new inbound {} of {}", self.id, stream, self);
                                return Poll::Ready(Ok(stream));
                            }
                            Action::Ping(f) => {
                                log::trace!("{}/{}: pong", self.id, f.header().stream_id());
                                self.pending_read_frame.replace(f.into());
                            }
                            Action::Terminate(f) => {
                                log::trace!("{}: sending term", self.id);
                                self.pending_read_frame.replace(f.into());
                            }
                            Action::Reset(id) => {
                                // Per-stream reset: queue a Data-typed RST
                                // frame for `id` (same shape as the drop
                                // path's reset in `on_drop_stream`). The
                                // receiving yamux-rs side closes just that
                                // stream; the session survives.
                                //
                                // Wire-shape note: Go's fatedier fork sends
                                // this RST as a WindowUpdate-typed frame
                                // (stream.go closeTimeout:
                                // `hdr.encode(typeWindowUpdate, flagRST, ...)`),
                                // while this patch uses a Data-typed frame.
                                // Both peers key off the RST flag, not the
                                // frame type, so this is a deliberate
                                // wire-shape choice, not a bug.
                                //
                                // Queued into `pending_reset_frames` (NOT
                                // `pending_read_frame`): RSTs are idempotent
                                // 12-byte headers, so a burst of cap-hit SYNs
                                // while the socket write is backpressured
                                // queues one RST per stream in FIFO order. The
                                // queue is bounded (`RESET_QUEUE_CAP` = 32):
                                // at cap the OLDEST pending RST is dropped — a
                                // reset that can't be sent promptly still ends
                                // the stream locally, and the peer's lingering
                                // entry is bounded by its own timeout. Reads
                                // keep running during backpressure instead of
                                // stalling the whole session behind an
                                // un-sendable RST.
                                log::trace!("{}/{}: sending stream reset", self.id, id);
                                let mut header = Header::data(id, 0);
                                header.rst();
                                if self.pending_reset_frames.len() >= RESET_QUEUE_CAP {
                                    // Drop the oldest so the queue stays
                                    // bounded (a dropped RST costs the remote
                                    // at most a briefly-open stream we no-op
                                    // as unknown).
                                    self.pending_reset_frames.pop_front();
                                }
                                self.pending_reset_frames
                                    .push_back(Frame::new(header).into());
                            }
                        }
                        continue;
                    }
                    Poll::Ready(None) => {
                        return Poll::Ready(Err(ConnectionError::Closed));
                    }
                    Poll::Pending => {}
                }
            }

            // If we make it this far, at least one of the above must have registered a waker.
            return Poll::Pending;
        }
    }

    /// Write everything ready to the wire immediately (returning pooled bodies
    /// as soon as written) and call `io.poll_flush` once per burst of up to
    /// `MAX_BATCH_FRAMES` frames.
    fn poll_writes(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        const MAX_BATCH_FRAMES: usize = 16;

        loop {
            if !self.writer.is_idle() {
                match self.writer.poll_finish_current(cx) {
                    Poll::Ready(Ok(())) => {
                        self.reply_in_flight = false;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                    Poll::Pending => return Poll::Pending,
                }
            }

            let mut sent = 0usize;
            let mut polled_receivers = false;

            if let Some(frame) = self.rtt.next_ping() {
                if !std::mem::replace(&mut self.data_io_since_ping, false) {
                    self.quiet_ping_ticks = self.quiet_ping_ticks.saturating_add(1);
                    if self.quiet_ping_ticks == 2 {
                        while self.body_pool.len() > 1 {
                            let _ = self.body_pool.pop();
                        }
                    } else if self.quiet_ping_ticks >= 3 {
                        while self.body_pool.pop().is_some() {}
                    }
                } else {
                    self.quiet_ping_ticks = 0;
                }
                self.writer_needs_flush = true;
                match self.writer.poll_send_frame(cx, frame.into()) {
                    Poll::Ready(Ok(())) => sent += 1,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if let Some(frame) = self.pending_read_frame.take() {
                self.writer_needs_flush = true;
                match self.writer.poll_send_frame(cx, frame) {
                    Poll::Ready(Ok(())) => sent += 1,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                    Poll::Pending => {
                        self.reply_in_flight = true;
                        return Poll::Pending;
                    }
                }
            }
            while let Some(frame) = self.pending_reset_frames.pop_front() {
                self.writer_needs_flush = true;
                match self.writer.poll_send_frame(cx, frame) {
                    Poll::Ready(Ok(())) => sent += 1,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                    Poll::Pending => return Poll::Pending,
                }
            }

            while sent < MAX_BATCH_FRAMES {
                let frame = match self.stream_receivers.poll_next_unpin(cx) {
                    Poll::Ready(Some((_, Some(StreamCommand::SendFrame(frame))))) => {
                        log::trace!(
                            "{}/{}: sending: {}",
                            self.id,
                            frame.header().stream_id(),
                            frame.header()
                        );
                        let frame: Frame<()> = frame.into();
                        if frame.header().tag() == Tag::Data
                            && (frame.header().len().val() as usize)
                                >= frame::io::MIN_POOLED_BODY_LEN
                        {
                            self.data_io_since_ping = true;
                            self.quiet_ping_ticks = 0;
                        }
                        Some(frame)
                    }
                    Poll::Ready(Some((id, Some(StreamCommand::CloseStream { ack })))) => {
                        log::trace!("{}/{}: sending close", self.id, id);
                        Some(Frame::close_stream(id, ack).into())
                    }
                    Poll::Ready(Some((id, None))) => {
                        if let Some(frame) = self.on_drop_stream(id) {
                            log::trace!("{}/{}: sending: {}", self.id, id, frame.header());
                            Some(frame)
                        } else {
                            None
                        }
                    }
                    Poll::Ready(None) => {
                        self.no_streams_waker = Some(cx.waker().clone());
                        polled_receivers = true;
                        break;
                    }
                    Poll::Pending => {
                        polled_receivers = true;
                        break;
                    }
                };
                if let Some(frame) = frame {
                    self.writer_needs_flush = true;
                    match self.writer.poll_send_frame(cx, frame) {
                        Poll::Ready(Ok(())) => sent += 1,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }

            if self.writer_needs_flush {
                match self.writer.poll_flush_io(cx) {
                    Poll::Ready(Ok(())) => {
                        self.writer_needs_flush = false;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                    Poll::Pending => return Poll::Pending,
                }
            }

            if polled_receivers
                && self.pending_read_frame.is_none()
                && self.pending_reset_frames.is_empty()
            {
                return Poll::Ready(Ok(()));
            }
        }
    }

    fn poll_new_outbound(&mut self, cx: &mut Context<'_>) -> Poll<Result<Stream>> {
        if self.streams.len() >= self.config.max_num_streams {
            log::error!("{}: maximum number of streams reached", self.id);
            return Poll::Ready(Err(ConnectionError::TooManyStreams));
        }

        if self.ack_backlog() >= MAX_ACK_BACKLOG {
            log::debug!("{MAX_ACK_BACKLOG} streams waiting for ACK, registering task for wake-up until remote acknowledges at least one stream");
            self.new_outbound_stream_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }

        log::trace!("{}: creating new outbound stream", self.id);

        let id = self.next_stream_id()?;
        let stream = self.make_new_outbound_stream(id);

        log::debug!("{}: new outbound {} of {}", self.id, stream, self);
        self.streams.insert(id, stream.clone_shared());
        // frp-rs patch: the new outbound stream is pending-ack until the
        // remote ACKs it; the `outbound_unacked` counter (not an O(N) scan)
        // gates `ack_backlog()`.
        self.outbound_unacked += 1;

        Poll::Ready(Ok(stream))
    }

    fn on_drop_stream(&mut self, stream_id: StreamId) -> Option<Frame<()>> {
        let s = self.streams.remove(&stream_id).expect("stream not found");

        log::trace!("{}: removing dropped stream {}", self.id, stream_id);
        let frame = {
            let mut shared = s.lock();
            let prev = shared.update_state(self.id, stream_id, State::Closed);
            // frp-rs patch: a dropped outbound stream that was never acked no
            // longer counts toward the ACK backlog.
            if Self::is_outbound_id(self.mode, stream_id)
                && matches!(prev, State::Open { acknowledged: false })
            {
                self.outbound_unacked = self.outbound_unacked.saturating_sub(1);
            }
            let frame = match prev {
                // The stream was dropped without calling `poll_close`.
                // We reset the stream to inform the remote of the closure.
                State::Open { .. } => {
                    let mut header = Header::data(stream_id, 0);
                    header.rst();
                    Some(Frame::new(header))
                }
                // The stream was dropped without calling `poll_close`.
                // We have already received a FIN from remote and send one
                // back which closes the stream for good.
                State::RecvClosed => {
                    let mut header = Header::data(stream_id, 0);
                    header.fin();
                    Some(Frame::new(header))
                }
                // The stream was properly closed. We already sent our FIN frame.
                // The remote may be out of credit though and blocked on
                // writing more data. We may need to reset the stream.
                State::SendClosed => {
                    // The remote has either still credit or will be given more
                    // due to an enqueued window update or we already have
                    // inbound frames in the socket buffer which will be
                    // processed later. In any case we will reply with an RST in
                    // `Connection::on_data` because the stream will no longer
                    // be known.
                    None
                }
                // The stream was properly closed. We already have sent our FIN frame. The
                // remote end has already done so in the past.
                State::Closed => None,
            };
            if let Some(w) = shared.reader.take() {
                w.wake()
            }
            if let Some(w) = shared.writer.take() {
                w.wake()
            }
            frame
        };
        frame.map(Into::into)
    }

    /// Process the result of reading from the socket.
    ///
    /// Unless `frame` is `Ok(Some(_))` we will assume the connection got closed
    /// and return a corresponding error, which terminates the connection.
    /// Otherwise we process the frame and potentially return a new `Stream`
    /// if one was opened by the remote.
    fn on_frame(&mut self, frame: Frame<()>) -> Result<Action> {
        log::trace!("{}: received: {}", self.id, frame.header());

        if frame.header().tag() == Tag::Data
            && (frame.header().len().val() as usize) >= frame::io::MIN_POOLED_BODY_LEN
        {
            self.data_io_since_ping = true;
            self.quiet_ping_ticks = 0;
        }

        if frame.header().flags().contains(header::ACK)
            && matches!(frame.header().tag(), Tag::Data | Tag::WindowUpdate)
        {
            let id = frame.header().stream_id();
            // frp-rs patch: an ACK retires a pending outbound stream from the
            // backlog. The flag is computed inside the `streams.get` borrow
            // and applied after it, so the counter mutation does not overlap
            // the map borrow.
            let mut unacked_acked = false;
            if let Some(stream) = self.streams.get(&id) {
                let prev = stream
                    .lock()
                    .update_state(self.id, id, State::Open { acknowledged: true });
                unacked_acked = Self::is_outbound_id(self.mode, id)
                    && matches!(prev, State::Open { acknowledged: false });
            }
            if unacked_acked {
                self.outbound_unacked = self.outbound_unacked.saturating_sub(1);
            }
            if let Some(waker) = self.new_outbound_stream_waker.take() {
                waker.wake();
            }
        }

        let action = match frame.header().tag() {
            Tag::Data => self.on_data(frame.into_data()),
            Tag::WindowUpdate => self.on_window_update(&frame.into_window_update()),
            Tag::Ping => self.on_ping(&frame.into_ping()),
            Tag::GoAway => return Err(ConnectionError::Closed),
        };
        Ok(action)
    }

    fn on_data(&mut self, frame: Frame<Data>) -> Action {
        let stream_id = frame.header().stream_id();

        if frame.header().flags().contains(header::RST) {
            // stream reset
            if let Some(s) = self.streams.get_mut(&stream_id) {
                let mut shared = s.lock();
                let prev = shared.update_state(self.id, stream_id, State::Closed);
                // frp-rs patch: a remote RST retires a pending outbound ACK.
                if Self::is_outbound_id(self.mode, stream_id)
                    && matches!(prev, State::Open { acknowledged: false })
                {
                    self.outbound_unacked = self.outbound_unacked.saturating_sub(1);
                }
                if let Some(w) = shared.reader.take() {
                    w.wake()
                }
                if let Some(w) = shared.writer.take() {
                    w.wake()
                }
            }
            return Action::None;
        }

        let is_finish = frame.header().flags().contains(header::FIN); // half-close

        if frame.header().flags().contains(header::SYN) {
            // new stream
            if !self.is_valid_remote_id(stream_id, Tag::Data) {
                log::error!("{}: invalid stream id {}", self.id, stream_id);
                return Action::Terminate(Frame::protocol_error());
            }
            if self.streams.contains_key(&stream_id) {
                log::error!("{}/{}: stream already exists", self.id, stream_id);
                return Action::Terminate(Frame::protocol_error());
            }
            if self.streams.len() >= self.config.max_num_streams {
                // frp-rs patch: per-stream reset instead of a
                // session-killing GoAway (Go's fatedier/yamux fork
                // semantics). The rejected SYN's body (if any) is dropped
                // with the frame; the stream is never created.
                // `>=` (not `==`): `len` can only be checked here, but every
                // admission site must defend the cap against itself — a
                // future admission path that forgets to check would otherwise
                // overflow the map by one (see on_window_update below).
                return Action::Reset(stream_id);
            }
            if frame.body().len() > DEFAULT_CREDIT as usize {
                log::error!(
                    "{}/{}: 1st body of stream exceeds default credit",
                    self.id,
                    stream_id
                );
                return Action::Terminate(Frame::protocol_error());
            }
            let mut stream = self.make_new_inbound_stream(stream_id, DEFAULT_CREDIT);
            {
                let mut shared = stream.shared();
                if is_finish {
                    shared.update_state(self.id, stream_id, State::RecvClosed);
                }
                if let Err(_err) = shared.consume_receive_window(frame.body_len()) {
                    log::error!(
                        "{}/{}: 1st body of stream exceeds default credit",
                        self.id,
                        stream_id
                    );

                    return Action::Terminate(Frame::protocol_error());
                }
                shared.buffer.push(frame.into_body());
            }
            stream.send_initial_window_update();
            self.streams.insert(stream_id, stream.clone_shared());
            return Action::New(stream);
        }

        if let Some(s) = self.streams.get_mut(&stream_id) {
            let mut shared = s.lock();

            if let Err(_err) = shared.consume_receive_window(frame.body_len()) {
                log::error!(
                    "{}/{}: frame body larger than window of stream",
                    self.id,
                    stream_id
                );

                return Action::Terminate(Frame::protocol_error());
            }

            if is_finish {
                let prev = shared.update_state(self.id, stream_id, State::RecvClosed);
                // frp-rs patch: a remote half-close retires a pending outbound
                // ACK (an inbound stream is never counted).
                if Self::is_outbound_id(self.mode, stream_id)
                    && matches!(prev, State::Open { acknowledged: false })
                {
                    self.outbound_unacked = self.outbound_unacked.saturating_sub(1);
                }
            }

            shared.buffer.push(frame.into_body());
            if let Some(w) = shared.reader.take() {
                w.wake()
            }
        } else {
            log::trace!(
                "{}/{}: data frame for unknown stream, possibly dropped earlier: {:?}",
                self.id,
                stream_id,
                frame
            );
            // We do not consider this a protocol violation and thus do not send a stream reset
            // because we may still be processing pending `StreamCommand`s of this stream that were
            // sent before it has been dropped and "garbage collected". Such a stream reset would
            // interfere with the frames that still need to be sent, causing premature stream
            // termination for the remote.
            //
            // See https://github.com/paritytech/yamux/issues/110 for details.
        }

        Action::None
    }

    fn on_window_update(&mut self, frame: &Frame<WindowUpdate>) -> Action {
        let stream_id = frame.header().stream_id();

        if frame.header().flags().contains(header::RST) {
            // stream reset
            if let Some(s) = self.streams.get_mut(&stream_id) {
                let mut shared = s.lock();
                let prev = shared.update_state(self.id, stream_id, State::Closed);
                // frp-rs patch: a remote RST retires a pending outbound ACK.
                if Self::is_outbound_id(self.mode, stream_id)
                    && matches!(prev, State::Open { acknowledged: false })
                {
                    self.outbound_unacked = self.outbound_unacked.saturating_sub(1);
                }
                if let Some(w) = shared.reader.take() {
                    w.wake()
                }
                if let Some(w) = shared.writer.take() {
                    w.wake()
                }
            }
            return Action::None;
        }

        let is_finish = frame.header().flags().contains(header::FIN); // half-close

        if frame.header().flags().contains(header::SYN) {
            // new stream
            if !self.is_valid_remote_id(stream_id, Tag::WindowUpdate) {
                log::error!("{}: invalid stream id {}", self.id, stream_id);
                return Action::Terminate(Frame::protocol_error());
            }
            if self.streams.contains_key(&stream_id) {
                log::error!("{}/{}: stream already exists", self.id, stream_id);
                return Action::Terminate(Frame::protocol_error());
            }
            if self.streams.len() >= self.config.max_num_streams {
                log::debug!("{}: maximum number of streams reached", self.id);
                // frp-rs patch: per-stream reset instead of a
                // session-killing GoAway (Go's fatedier/yamux fork
                // semantics). `>=` (not `==`): same admission-defense as the
                // SYN path above.
                return Action::Reset(stream_id);
            }

            let Some(credit) = frame.header().credit().checked_add(DEFAULT_CREDIT) else {
                log::error!("{}: header contains invalid credit", self.id);
                return Action::Terminate(Frame::protocol_error());
            };
            let mut stream = self.make_new_inbound_stream(stream_id, credit);

            if is_finish {
                stream
                    .shared()
                    .update_state(self.id, stream_id, State::RecvClosed);
            }
            stream.send_initial_window_update();
            self.streams.insert(stream_id, stream.clone_shared());
            return Action::New(stream);
        }

        if let Some(s) = self.streams.get_mut(&stream_id) {
            let mut shared = s.lock();
            if let Err(err) = shared.increase_send_window_by(frame.header().credit()) {
                log::error!(
                    "{}/{}: could not increase the send window, {err}",
                    self.id,
                    stream_id
                );
                return Action::Terminate(Frame::protocol_error());
            }
            if is_finish {
                let prev = shared.update_state(self.id, stream_id, State::RecvClosed);
                // frp-rs patch: a remote half-close (here carried on a
                // WindowUpdate frame) retires a pending outbound ACK.
                if Self::is_outbound_id(self.mode, stream_id)
                    && matches!(prev, State::Open { acknowledged: false })
                {
                    self.outbound_unacked = self.outbound_unacked.saturating_sub(1);
                }

                if let Some(w) = shared.reader.take() {
                    w.wake()
                }
            }
            if let Some(w) = shared.writer.take() {
                w.wake()
            }
        } else {
            log::trace!(
                "{}/{}: window update for unknown stream, possibly dropped earlier: {:?}",
                self.id,
                stream_id,
                frame
            );
            // We do not consider this a protocol violation and thus do not send a stream reset
            // because we may still be processing pending `StreamCommand`s of this stream that were
            // sent before it has been dropped and "garbage collected". Such a stream reset would
            // interfere with the frames that still need to be sent, causing premature stream
            // termination for the remote.
            //
            // See https://github.com/paritytech/yamux/issues/110 for details.
        }

        Action::None
    }

    fn on_ping(&mut self, frame: &Frame<Ping>) -> Action {
        let stream_id = frame.header().stream_id();
        if frame.header().flags().contains(header::ACK) {
            return self.rtt.handle_pong(frame.id());
        }
        if stream_id == CONNECTION_ID || self.streams.contains_key(&stream_id) {
            let mut hdr = Header::ping(frame.header().id());
            hdr.ack();
            return Action::Ping(Frame::new(hdr));
        }
        log::debug!(
            "{}/{}: ping for unknown stream, possibly dropped earlier: {:?}",
            self.id,
            stream_id,
            frame
        );
        // We do not consider this a protocol violation and thus do not send a stream reset because
        // we may still be processing pending `StreamCommand`s of this stream that were sent before
        // it has been dropped and "garbage collected". Such a stream reset would interfere with the
        // frames that still need to be sent, causing premature stream termination for the remote.
        //
        // See https://github.com/paritytech/yamux/issues/110 for details.

        Action::None
    }

    fn make_new_inbound_stream(&mut self, id: StreamId, credit: u32) -> Stream {
        let config = self.config.clone();

        let (sender, receiver) = mpsc::channel(10); // 10 is an arbitrary number.
        self.stream_receivers.push(TaggedStream::new(id, receiver));
        if let Some(waker) = self.no_streams_waker.take() {
            waker.wake();
        }

        Stream::new_inbound(
            id,
            self.id,
            config,
            credit,
            sender,
            self.rtt.clone(),
            self.accumulated_max_stream_windows.clone(),
            self.body_pool.clone(),
        )
    }

    fn make_new_outbound_stream(&mut self, id: StreamId) -> Stream {
        let config = self.config.clone();

        let (sender, receiver) = mpsc::channel(10); // 10 is an arbitrary number.
        self.stream_receivers.push(TaggedStream::new(id, receiver));
        if let Some(waker) = self.no_streams_waker.take() {
            waker.wake();
        }

        Stream::new_outbound(
            id,
            self.id,
            config,
            sender,
            self.rtt.clone(),
            self.accumulated_max_stream_windows.clone(),
            self.body_pool.clone(),
        )
    }

    fn next_stream_id(&mut self) -> Result<StreamId> {
        let proposed = StreamId::new(self.next_id);
        self.next_id = self
            .next_id
            .checked_add(2)
            .ok_or(ConnectionError::NoMoreStreamIds)?;
        match self.mode {
            Mode::Client => assert!(proposed.is_client()),
            Mode::Server => assert!(proposed.is_server()),
        }
        Ok(proposed)
    }

    /// Whether `id` identifies a stream this endpoint opened (client → odd
    /// ids, server → even ids) — i.e. a stream counted by `outbound_unacked`.
    fn is_outbound_id(mode: Mode, id: StreamId) -> bool {
        match mode {
            Mode::Client => id.is_client(),
            Mode::Server => id.is_server(),
        }
    }

    /// The ACK backlog is defined as the number of outbound streams that have not yet been acknowledged.
    fn ack_backlog(&mut self) -> usize {
        // frp-rs patch: exact counter maintained at outbound creation and on
        // every transition out of `Open { acknowledged: false }` (remote ACK,
        // RST, FIN, or removal) — replaces the O(N) per-`poll_new_outbound`
        // scan that locked every stream in the map.
        self.outbound_unacked
    }

    // Check if the given stream ID is valid w.r.t. the provided tag and our connection mode.
    fn is_valid_remote_id(&self, id: StreamId, tag: Tag) -> bool {
        if tag == Tag::Ping || tag == Tag::GoAway {
            return id.is_session();
        }
        match self.mode {
            Mode::Client => id.is_server(),
            Mode::Server => id.is_client(),
        }
    }
}

impl<T> Active<T> {
    /// Close and drop all `Stream`s and wake any pending `Waker`s.
    fn drop_all_streams(&mut self) {
        for (id, s) in self.streams.drain() {
            let mut shared = s.lock();
            shared.update_state(self.id, id, State::Closed);
            if let Some(w) = shared.reader.take() {
                w.wake()
            }
            if let Some(w) = shared.writer.take() {
                w.wake()
            }
        }
        // frp-rs patch: every stream died with the connection; a fresh
        // `Active` starts at 0.
        self.outbound_unacked = 0;
    }
}
