// Copyright (c) 2018-2019 Parity Technologies (UK) Ltd.
//
// Licensed under the Apache License, Version 2.0 or MIT license, at your option.
//
// A copy of the Apache License, Version 2.0 is included in the software as
// LICENSE-APACHE and a copy of the MIT license is included in the software
// as LICENSE-MIT. You may also obtain a copy of the Apache License, Version 2.0
// at https://www.apache.org/licenses/LICENSE-2.0 and a copy of the MIT license
// at https://opensource.org/licenses/MIT.

use crate::connection::rtt::Rtt;
use crate::frame::header::ACK;
use crate::ConnectionError;
use crate::{
    chunks::Chunks,
    connection::{self, rtt, StreamCommand},
    frame::{
        header::{Data, Header, StreamId, WindowUpdate},
        Frame,
    },
    Config, DEFAULT_CREDIT,
};
use crossbeam_queue::ArrayQueue;
use flow_control::FlowController;
use futures::{
    channel::mpsc,
    future::Either,
    io::{AsyncRead, AsyncWrite},
    ready, SinkExt,
};
use parking_lot::{Mutex, MutexGuard};
use std::{
    fmt, io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};

mod flow_control;

/// The state of a Yamux stream.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// Open bidirectionally.
    Open {
        /// Whether the stream is acknowledged.
        ///
        /// For outbound streams, this tracks whether the remote has acknowledged our stream.
        /// For inbound streams, this tracks whether we have acknowledged the stream to the remote.
        ///
        /// This starts out with `false` and is set to `true` when we receive or send an `ACK` flag for this stream.
        /// We may also directly transition:
        /// - from `Open` to `RecvClosed` if the remote immediately sends `FIN`.
        /// - from `Open` to `Closed` if the remote immediately sends `RST`.
        acknowledged: bool,
    },
    /// Open for incoming messages.
    SendClosed,
    /// Open for outgoing messages.
    RecvClosed,
    /// Closed (terminal state).
    Closed,
}

impl State {
    /// Can we receive messages over this stream?
    pub fn can_read(self) -> bool {
        !matches!(self, State::RecvClosed | State::Closed)
    }

    /// Can we send messages over this stream?
    pub fn can_write(self) -> bool {
        !matches!(self, State::SendClosed | State::Closed)
    }
}

/// Indicate if a flag still needs to be set on an outbound header.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Flag {
    /// No flag needs to be set.
    None,
    /// The stream was opened lazily, so set the initial SYN flag.
    Syn,
    /// The stream still needs acknowledgement, so set the ACK flag.
    Ack,
}

/// A multiplexed Yamux stream.
///
/// Streams are created either outbound via [`crate::Connection::poll_new_outbound`]
/// or inbound via [`crate::Connection::poll_next_inbound`].
///
/// `Stream` implements [`AsyncRead`] and [`AsyncWrite`] and also
/// [`futures::stream::Stream`].
pub struct Stream {
    id: StreamId,
    conn: connection::Id,
    config: Arc<Config>,
    /// Sends the commands of the writing side of this stream to the connection.
    sender: mpsc::Sender<StreamCommand>,
    /// Sends the window updates of the reading side of this stream to the connection.
    ///
    /// This is a second handle to the same channel as [`Stream::sender`]. A
    /// [`mpsc::Sender`] has room for exactly one waker, which it overwrites whenever the
    /// channel is full. Sharing a single handle between the two halves of a split stream
    /// therefore makes the half polled last discard the waker of the other one, which is then
    /// never woken again.
    window_update_sender: mpsc::Sender<StreamCommand>,
    flag: Flag,
    shared: Arc<Mutex<Shared>>,
    /// frp-rs patch: connection-scoped body-buffer pool (send + read side).
    /// Data-frame bodies are drawn from here in `poll_write` (instead of a
    /// fresh `Vec` per chunk) and returned once `frame::Io` has fully
    /// written the frame; read bodies are returned here once a chunk is
    /// fully consumed in `poll_read`.
    body_pool: Arc<ArrayQueue<Vec<u8>>>,
}

impl fmt::Debug for Stream {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("Stream")
            .field("id", &self.id.val())
            .field("connection", &self.conn)
            .finish()
    }
}

impl fmt::Display for Stream {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "(Stream {}/{})", self.conn, self.id.val())
    }
}

impl Stream {
    pub(crate) fn new_inbound(
        id: StreamId,
        conn: connection::Id,
        config: Arc<Config>,
        send_window: u32,
        sender: mpsc::Sender<StreamCommand>,
        rtt: rtt::Rtt,
        accumulated_max_stream_windows: Arc<Mutex<usize>>,
        body_pool: Arc<ArrayQueue<Vec<u8>>>,
    ) -> Self {
        Self {
            id,
            conn,
            config: config.clone(),
            window_update_sender: sender.clone(),
            sender,
            flag: Flag::Ack,
            shared: Arc::new(Mutex::new(Shared::new(
                DEFAULT_CREDIT,
                send_window,
                accumulated_max_stream_windows,
                rtt,
                config,
            ))),
            body_pool,
        }
    }

    pub(crate) fn new_outbound(
        id: StreamId,
        conn: connection::Id,
        config: Arc<Config>,
        sender: mpsc::Sender<StreamCommand>,
        rtt: rtt::Rtt,
        accumulated_max_stream_windows: Arc<Mutex<usize>>,
        body_pool: Arc<ArrayQueue<Vec<u8>>>,
    ) -> Self {
        Self {
            id,
            conn,
            config: config.clone(),
            window_update_sender: sender.clone(),
            sender,
            flag: Flag::Syn,
            shared: Arc::new(Mutex::new(Shared::new(
                DEFAULT_CREDIT,
                DEFAULT_CREDIT,
                accumulated_max_stream_windows,
                rtt,
                config,
            ))),
            body_pool,
        }
    }

    /// Get this stream's identifier.
    pub fn id(&self) -> StreamId {
        self.id
    }

    pub fn is_write_closed(&self) -> bool {
        matches!(self.shared().state(), State::SendClosed)
    }

    pub fn is_closed(&self) -> bool {
        matches!(self.shared().state(), State::Closed)
    }

    /// Whether we are still waiting for the remote to acknowledge this stream.
    pub fn is_pending_ack(&self) -> bool {
        self.shared().is_pending_ack()
    }

    pub(crate) fn shared(&self) -> MutexGuard<'_, Shared> {
        self.shared.lock()
    }

    pub(crate) fn clone_shared(&self) -> Arc<Mutex<Shared>> {
        self.shared.clone()
    }

    fn write_zero_err(&self) -> io::Error {
        let msg = format!("{}/{}: connection is closed", self.conn, self.id);
        io::Error::new(io::ErrorKind::WriteZero, msg)
    }

    /// Set ACK or SYN flag if necessary.
    fn add_flag(&mut self, header: &mut Header<Either<Data, WindowUpdate>>) {
        match self.flag {
            Flag::None => (),
            Flag::Syn => {
                header.syn();
                self.flag = Flag::None
            }
            Flag::Ack => {
                header.ack();
                self.flag = Flag::None
            }
        }
    }

    /// Send new credit to the sending side via a window update message if
    /// permitted.
    fn send_window_update(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        if !self.shared.lock().state.can_read() {
            return Poll::Ready(Ok(()));
        }

        ready!(self
            .window_update_sender
            .poll_ready(cx)
            .map_err(|_| self.write_zero_err())?);

        let Some(credit) = self.shared.lock().next_window_update() else {
            return Poll::Ready(Ok(()));
        };

        let mut frame = Frame::window_update(self.id, credit).right();
        self.add_flag(frame.header_mut());
        let cmd = StreamCommand::SendFrame(frame);
        self.window_update_sender
            .start_send(cmd)
            .map_err(|_| self.write_zero_err())?;

        Poll::Ready(Ok(()))
    }
}

/// Byte data produced by the [`futures::stream::Stream`] impl of [`Stream`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Packet(Vec<u8>);

impl AsRef<[u8]> for Packet {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl futures::stream::Stream for Stream {
    type Item = io::Result<Packet>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Option<Self::Item>> {
        if !self.config.read_after_close && self.sender.is_closed() {
            return Poll::Ready(None);
        }

        match self.send_window_update(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Some(Err(e))),
            // Continue reading buffered data even though sending a window update blocked.
            Poll::Pending => {}
        }

        let mut shared = self.shared();

        if let Some(bytes) = shared.buffer.pop() {
            let off = bytes.offset();
            let mut vec = bytes.into_vec();
            if off != 0 {
                // This should generally not happen when the stream is used only as
                // a `futures::stream::Stream` since the whole point of this impl is
                // to consume chunks atomically. It may perhaps happen when mixing
                // this impl and the `AsyncRead` one.
                log::debug!(
                    "{}/{}: chunk has been partially consumed",
                    self.conn,
                    self.id
                );
                vec = vec.split_off(off)
            }
            return Poll::Ready(Some(Ok(Packet(vec))));
        }

        // Buffer is empty, let's check if we can expect to read more data.
        if !shared.state().can_read() {
            log::debug!("{}/{}: eof", self.conn, self.id);
            return Poll::Ready(None); // stream has been reset
        }

        // Since we have no more data at this point, we want to be woken up
        // by the connection when more becomes available for us.
        shared.reader = Some(cx.waker().clone());

        Poll::Pending
    }
}

// Like the `futures::stream::Stream` impl above, but copies bytes into the
// provided mutable slice.
impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if !self.config.read_after_close && self.sender.is_closed() {
            return Poll::Ready(Ok(0));
        }

        let split_send_size = self.config.split_send_size;
        let (n, can_read, need_window_update) = {
            let mut shared = self.shared.lock();
            let mut n = 0;
            while let Some(chunk) = shared.buffer.front_mut() {
                if chunk.is_empty() {
                    // frp-rs patch: the chunk is fully consumed and exclusively
                    // owned here — return its buffer to the connection-scoped pool
                    // for reuse by the next read (mirror of the write-side return
                    // in `frame::Io`). Best-effort: a full pool or a buffer above
                    // the configured split-send size is simply dropped.
                    if let Some(chunk) = shared.buffer.pop() {
                        let buf = chunk.into_vec();
                        if buf.capacity() >= 4096 && buf.capacity() <= split_send_size {
                            let _ = self.body_pool.push(buf);
                        }
                    }
                    continue;
                }
                let k = std::cmp::min(chunk.len(), buf.len() - n);
                buf[n..n + k].copy_from_slice(&chunk.as_ref()[..k]);
                n += k;
                chunk.advance(k);
                if chunk.is_empty() {
                    if let Some(chunk) = shared.buffer.pop() {
                        let buf = chunk.into_vec();
                        if buf.capacity() >= 4096 && buf.capacity() <= split_send_size {
                            let _ = self.body_pool.push(buf);
                        }
                    }
                }
                if n == buf.len() {
                    break;
                }
            }

            let can_read = shared.state().can_read();
            if n == 0 && can_read {
                shared.reader = Some(cx.waker().clone());
            }
            let need_window_update = can_read && shared.window_update_needed();
            (n, can_read, need_window_update)
        };

        if need_window_update {
            match self.window_update_sender.poll_ready(cx) {
                Poll::Ready(Ok(())) => {
                    let will_ack = self.flag == Flag::Ack;
                    let credit = {
                        let mut shared = self.shared.lock();
                        let credit = if shared.state().can_read() {
                            shared.next_window_update().filter(|&c| c > 0)
                        } else {
                            None
                        };
                        if credit.is_some() && will_ack {
                            shared.update_state(
                                self.conn,
                                self.id,
                                State::Open { acknowledged: true },
                            );
                        }
                        credit
                    };
                    if let Some(credit) = credit {
                        let mut frame = Frame::window_update(self.id, credit).right();
                        self.add_flag(frame.header_mut());
                        let cmd = StreamCommand::SendFrame(frame);
                        if self.window_update_sender.start_send(cmd).is_err() && n == 0 {
                            return Poll::Ready(Err(self.write_zero_err()));
                        }
                    }
                }
                Poll::Ready(Err(_)) => {
                    if n == 0 {
                        return Poll::Ready(Err(self.write_zero_err()));
                    }
                }
                Poll::Pending => {}
            }
        } else if n == 0 && can_read && self.window_update_sender.is_closed() {
            return Poll::Ready(Err(self.write_zero_err()));
        }

        if n > 0 {
            log::trace!("{}/{}: read {} bytes", self.conn, self.id, n);
            return Poll::Ready(Ok(n));
        }

        if !can_read {
            log::debug!("{}/{}: eof", self.conn, self.id);
            return Poll::Ready(Ok(0)); // stream has been reset
        }

        Poll::Pending
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self
            .sender
            .poll_ready(cx)
            .map_err(|_| self.write_zero_err())?);
        let body = {
            let mut shared = self.shared();
            if !shared.state().can_write() {
                log::debug!("{}/{}: can no longer write", self.conn, self.id);
                return Poll::Ready(Err(self.write_zero_err()));
            }
            if shared.send_window() == 0 {
                log::trace!("{}/{}: no more credit left", self.conn, self.id);
                shared.writer = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let k = std::cmp::min(shared.send_window() as usize, buf.len());
            let k = std::cmp::min(k, self.config.split_send_size);
            shared
                .consume_send_window(k as u32)
                .expect("not exceed receive window");
            // frp-rs patch: reuse a body buffer from the connection-scoped
            // pool instead of allocating a fresh `Vec` per chunk (the last
            // per-chunk allocation on the default tcp-mux data plane; Go's
            // fatedier fork writes the user slice zero-copy). The driver
            // returns the buffer to the pool once the frame is fully written
            // (`frame::Io` WriteState::Body completion). A full pool just
            // allocates fresh — this is a cache, not a guarantee.
            let mut body = if k >= 4096 {
                self.body_pool.pop().unwrap_or_default()
            } else {
                Vec::new()
            };
            body.clear();
            body.extend_from_slice(&buf[..k]);
            body
        };
        let n = body.len();
        let mut frame = Frame::data(self.id, body).expect("body <= u32::MAX").left();
        self.add_flag(frame.header_mut());
        log::trace!("{}/{}: write {} bytes", self.conn, self.id, n);

        // technically, the frame hasn't been sent yet on the wire but from the perspective of this data structure, we've queued the frame for sending
        // We are tracking this information:
        // a) to be consistent with outbound streams
        // b) to correctly test our behaviour around timing of when ACKs are sent. See `ack_timing.rs` test.
        if frame.header().flags().contains(ACK) {
            self.shared()
                .update_state(self.conn, self.id, State::Open { acknowledged: true });
        }

        let cmd = StreamCommand::SendFrame(frame);
        self.sender
            .start_send(cmd)
            .map_err(|_| self.write_zero_err())?;
        self.send_initial_window_update();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.sender
            .poll_flush_unpin(cx)
            .map_err(|_| self.write_zero_err())
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        if self.is_closed() {
            return Poll::Ready(Ok(()));
        }
        ready!(self
            .sender
            .poll_ready(cx)
            .map_err(|_| self.write_zero_err())?);
        let ack = if self.flag == Flag::Ack {
            self.flag = Flag::None;
            true
        } else {
            false
        };
        log::trace!("{}/{}: close", self.conn, self.id);
        let cmd = StreamCommand::CloseStream { ack };
        self.sender
            .start_send(cmd)
            .map_err(|_| self.write_zero_err())?;
        self.shared()
            .update_state(self.conn, self.id, State::SendClosed);
        Poll::Ready(Ok(()))
    }
}

impl Stream {
    /// Queue the initial `WindowUpdate` delta frame (`initial_stream_receive_window - DEFAULT_CREDIT`)
    /// on stream open or accept when `initial_stream_receive_window > DEFAULT_CREDIT`.
    pub(crate) fn send_initial_window_update(&mut self) {
        if self.config.initial_stream_receive_window <= DEFAULT_CREDIT {
            return;
        }
        {
            let shared = self.shared.lock();
            if !shared.state.can_read() || !shared.has_pending_initial_window_update() {
                return;
            }
        }
        let waker = futures::task::noop_waker_ref();
        let mut cx = Context::from_waker(waker);
        if !matches!(
            self.window_update_sender.poll_ready(&mut cx),
            Poll::Ready(Ok(()))
        ) {
            return;
        }
        let Some(credit) = self.shared.lock().next_window_update() else {
            return;
        };
        let mut frame = Frame::window_update(self.id, credit).right();
        self.add_flag(frame.header_mut());
        if frame.header().flags().contains(ACK) {
            self.shared()
                .update_state(self.conn, self.id, State::Open { acknowledged: true });
        }
        let cmd = StreamCommand::SendFrame(frame);
        let _ = self.window_update_sender.start_send(cmd);
    }
}

#[derive(Debug)]
pub(crate) struct Shared {
    state: State,
    flow_controller: FlowController,
    pub(crate) buffer: Chunks,
    pub(crate) reader: Option<Waker>,
    pub(crate) writer: Option<Waker>,
}

impl Shared {
    fn new(
        receive_window: u32,
        send_window: u32,
        accumulated_max_stream_windows: Arc<Mutex<usize>>,
        rtt: Rtt,
        config: Arc<Config>,
    ) -> Self {
        Shared {
            state: State::Open {
                acknowledged: false,
            },
            flow_controller: FlowController::new(
                receive_window,
                send_window,
                accumulated_max_stream_windows,
                rtt,
                config,
            ),
            buffer: Chunks::new(),
            reader: None,
            writer: None,
        }
    }

    pub(crate) fn state(&self) -> State {
        self.state
    }

    /// Update the stream state and return the state before it was updated.
    pub(crate) fn update_state(
        &mut self,
        cid: connection::Id,
        sid: StreamId,
        next: State,
    ) -> State {
        use self::State::*;

        let current = self.state;

        match (current, next) {
            (Closed, _) => {}
            (Open { .. }, _) => self.state = next,
            (RecvClosed, Closed) => self.state = Closed,
            (RecvClosed, Open { .. }) => {}
            (RecvClosed, RecvClosed) => {}
            (RecvClosed, SendClosed) => self.state = Closed,
            (SendClosed, Closed) => self.state = Closed,
            (SendClosed, Open { .. }) => {}
            (SendClosed, RecvClosed) => self.state = Closed,
            (SendClosed, SendClosed) => {}
        }

        log::trace!(
            "{}/{}: update state: (from {:?} to {:?} -> {:?})",
            cid,
            sid,
            current,
            next,
            self.state
        );

        current // Return the previous stream state for informational purposes.
    }

    pub(crate) fn has_pending_initial_window_update(&self) -> bool {
        self.flow_controller.has_pending_initial_window_update()
    }

    pub(crate) fn window_update_needed(&self) -> bool {
        self.flow_controller.window_update_needed(self.buffer.len())
    }

    pub(crate) fn next_window_update(&mut self) -> Option<u32> {
        self.flow_controller.next_window_update(self.buffer.len())
    }

    /// Whether we are still waiting for the remote to acknowledge this stream.
    pub fn is_pending_ack(&self) -> bool {
        matches!(
            self.state(),
            State::Open {
                acknowledged: false
            }
        )
    }

    pub(crate) fn send_window(&self) -> u32 {
        self.flow_controller.send_window()
    }

    pub(crate) fn consume_send_window(&mut self, i: u32) -> Result<(), ConnectionError> {
        self.flow_controller.consume_send_window(i)
    }

    pub(crate) fn increase_send_window_by(&mut self, i: u32) -> Result<(), ConnectionError> {
        self.flow_controller.increase_send_window_by(i)
    }

    pub(crate) fn consume_receive_window(&mut self, i: u32) -> Result<(), ConnectionError> {
        self.flow_controller.consume_receive_window(i)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::task::{waker, ArcWake};
    use std::sync::atomic::{AtomicBool, Ordering};

    /// A [`Waker`] that only records whether it has been woken.
    #[derive(Default)]
    struct FlagWaker(AtomicBool);

    impl FlagWaker {
        fn woken(&self) -> bool {
            self.0.load(Ordering::SeqCst)
        }
    }

    impl ArcWake for FlagWaker {
        fn wake_by_ref(arc_self: &Arc<Self>) {
            arc_self.0.store(true, Ordering::SeqCst);
        }
    }

    /// Both halves of a split [`Stream`] send commands to the connection. If they shared a
    /// single [`mpsc::Sender`], the one polled last would overwrite the waker of the other
    /// one, whose wake-up would then be lost forever.
    ///
    /// See https://github.com/libp2p/rust-yamux/issues/232.
    #[test]
    fn read_half_does_not_steal_the_write_half_wakeup() {
        // A channel accepts `buffer + num_senders` commands before the sending handle parks
        // itself, so with a buffer of zero a single frame suffices to fill it up.
        let (sender, mut receiver) = mpsc::channel(0);

        let mut stream = Stream::new_outbound(
            StreamId::new(1),
            connection::Id::next(),
            Arc::new(Config::default()),
            sender,
            Rtt::new(),
            Default::default(),
            // frp-rs: `new_outbound` also takes the body-buffer pool added by
            // the send/read buffer-reuse patch. This test never reads or writes
            // a data-frame body, so a one-slot pool is enough.
            Arc::new(ArrayQueue::new(1)),
        );

        let write_waker = Arc::new(FlagWaker::default());
        let read_waker = Arc::new(FlagWaker::default());
        let (write_waker_ref, read_waker_ref) =
            (waker(write_waker.clone()), waker(read_waker.clone()));
        let mut write_cx = Context::from_waker(&write_waker_ref);
        let mut read_cx = Context::from_waker(&read_waker_ref);

        // The write half queues a frame, filling up the channel.
        assert!(Pin::new(&mut stream)
            .poll_write(&mut write_cx, b"hello")
            .is_ready());

        // It wants to send more, hence it waits for capacity and registers `write_waker`.
        assert!(Pin::new(&mut stream)
            .poll_write(&mut write_cx, b"world")
            .is_pending());

        // In the meantime the read half is polled from another task. It sends window updates
        // over the very same channel and thus must not clobber `write_waker`.
        assert!(Pin::new(&mut stream)
            .poll_read(&mut read_cx, &mut [0u8; 16])
            .is_pending());

        // The connection consumes one command, making room for the write half again.
        receiver.try_recv().unwrap();

        assert!(
            write_waker.woken(),
            "the write half must be woken once the channel has capacity again"
        );
    }

    #[test]
    fn poll_read_preserves_drained_bytes_on_backpressured_or_closed_window_update_channel() {
        let mut cfg = Config::default();
        cfg.set_window_growth_seed_rtt(None);
        let cfg = Arc::new(cfg);

        // 1. Backpressured `window_update_sender`: `n > 0` must still return `Ok(n)`
        // without losing the pending window update credit.
        let (sender, mut receiver) = mpsc::channel(0);
        let mut stream = Stream::new_inbound(
            StreamId::new(1),
            connection::Id::next(),
            cfg.clone(),
            DEFAULT_CREDIT,
            sender,
            Rtt::new(),
            Default::default(),
            Arc::new(ArrayQueue::new(4)),
        );

        let noop = futures::task::noop_waker();
        let mut cx = Context::from_waker(&noop);

        // Park `window_update_sender`'s dedicated slot by queuing one initial half-window update.
        {
            let mut shared = stream.shared();
            shared.consume_receive_window(128 * 1024).unwrap();
            shared.buffer.push(vec![0x11u8; 128 * 1024]);
        }
        let mut out = vec![0u8; 128 * 1024];
        assert!(matches!(
            Pin::new(&mut stream).poll_read(&mut cx, &mut out),
            Poll::Ready(Ok(n)) if n == 128 * 1024
        ));

        // Now `window_update_sender` is full (`poll_ready` -> `Pending`).
        // Receive and drain another 128 KiB: `poll_read` must return `Ok(128 KiB)`
        // and leave the credit unconsumed for the next poll once capacity frees.
        {
            let mut shared = stream.shared();
            shared.consume_receive_window(128 * 1024).unwrap();
            shared.buffer.push(vec![0x22u8; 128 * 1024]);
        }
        assert!(matches!(
            Pin::new(&mut stream).poll_read(&mut cx, &mut out),
            Poll::Ready(Ok(n)) if n == 128 * 1024
        ));
        assert!(out.iter().all(|&b| b == 0x22));
        assert!(stream.shared().window_update_needed());

        // Drain the first queued WindowUpdate from `receiver`, then poll `n == 0`:
        // the deferred WindowUpdate must now be emitted while returning `Pending`.
        assert!(matches!(
            receiver.try_recv().unwrap(),
            StreamCommand::SendFrame(_)
        ));
        assert!(Pin::new(&mut stream)
            .poll_read(&mut cx, &mut [0u8; 16])
            .is_pending());
        assert!(!stream.shared().window_update_needed());
        assert!(matches!(
            receiver.try_recv().unwrap(),
            StreamCommand::SendFrame(_)
        ));

        // 2. Disconnected `window_update_sender` with `read_after_close == true`:
        // `n > 0` returns `Ok(n)` first, then `n == 0` surfaces `WriteZero`.
        drop(receiver);
        {
            let mut shared = stream.shared();
            shared.consume_receive_window(128 * 1024).unwrap();
            shared.buffer.push(vec![0x33u8; 128 * 1024]);
        }
        assert!(matches!(
            Pin::new(&mut stream).poll_read(&mut cx, &mut out),
            Poll::Ready(Ok(n)) if n == 128 * 1024
        ));
        assert!(out.iter().all(|&b| b == 0x33));
        match Pin::new(&mut stream).poll_read(&mut cx, &mut [0u8; 16]) {
            Poll::Ready(Err(e)) => assert_eq!(e.kind(), io::ErrorKind::WriteZero),
            other => panic!("expected WriteZero on n == 0 with closed channel, got {other:?}"),
        }
    }
}
