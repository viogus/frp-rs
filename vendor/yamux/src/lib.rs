// Copyright (c) 2018-2019 Parity Technologies (UK) Ltd.
//
// Licensed under the Apache License, Version 2.0 or MIT license, at your option.
//
// A copy of the Apache License, Version 2.0 is included in the software as
// LICENSE-APACHE and a copy of the MIT license is included in the software
// as LICENSE-MIT. You may also obtain a copy of the Apache License, Version 2.0
// at https://www.apache.org/licenses/LICENSE-2.0 and a copy of the MIT license
// at https://opensource.org/licenses/MIT.

//! This crate implements the [Yamux specification][1].
//!
//! It multiplexes independent I/O streams over reliable, ordered connections,
//! such as TCP/IP.
//!
//! The two primary objects, clients of this crate interact with, are:
//!
//! - [`Connection`], which wraps the underlying I/O resource, e.g. a socket, and
//!   provides methods for opening outbound or accepting inbound streams.
//! - [`Stream`], which implements [`futures::io::AsyncRead`] and
//!   [`futures::io::AsyncWrite`].
//!
//! [1]: https://github.com/hashicorp/yamux/blob/master/spec.md

#![forbid(unsafe_code)]

mod chunks;
mod error;
mod frame;

pub(crate) mod connection;
mod tagged_stream;

use web_time::Duration;

pub use crate::connection::{Connection, Mode, Packet, Stream};
pub use crate::error::ConnectionError;
pub use crate::frame::{
    header::{HeaderDecodeError, StreamId},
    FrameDecodeError,
};

const KIB: usize = 1024;
const MIB: usize = KIB * 1024;
const GIB: usize = MIB * 1024;

pub const DEFAULT_CREDIT: u32 = 256 * KIB as u32; // as per yamux specification

/// frp-rs patch: presumed round-trip time used to gate the auto-tuning growth
/// of a stream's receive window while the connection has no RTT sample yet
/// (the default of `Config::window_growth_seed_rtt`; see
/// `connection::stream::flow_control::next_window_update`).
///
/// crates.io yamux only doubles a stream's window once a PING/PONG sample
/// exists, so a fresh stream is pinned at `DEFAULT_CREDIT` (256 KiB) for its
/// first round-trip — at 100 ms RTT that caps a single stream at ~20 Mbit/s
/// until the sample lands. 100 ms is the conservative end of the
/// public-internet RTT range: a peer that drains half of `DEFAULT_CREDIT`
/// within `2 * 100 ms` is already provably running at >= 5.2 Mbit/s, i.e. its
/// bandwidth-delay-product exceeds the current window — the very condition
/// the RTT-based gate encodes — so growth may start during the first
/// round-trip instead of after it.
const WINDOW_GROWTH_SEED_RTT: Duration = Duration::from_millis(100);

pub type Result<T> = std::result::Result<T, ConnectionError>;

/// The maximum number of streams we will open without an acknowledgement from the other peer.
///
/// This enables a very basic form of backpressure on the creation of streams.
const MAX_ACK_BACKLOG: usize = 256;

/// Default maximum number of bytes a Yamux data frame might carry as its
/// payload when being send. Larger Payloads will be split.
///
/// The data frame payload size is not restricted by the yamux specification.
/// Still, this implementation restricts the size to:
///
/// 1. Reduce delays sending time-sensitive frames, e.g. window updates.
/// 2. Minimize head-of-line blocking across streams.
/// 3. Enable better interleaving of send and receive operations, as each is
///    carried out atomically instead of concurrently with its respective
///    counterpart.
///
/// For details on why this concrete value was chosen, see
/// https://github.com/paritytech/yamux/issues/100.
const DEFAULT_SPLIT_SEND_SIZE: usize = 16 * KIB;

/// Yamux configuration.
///
/// The default configuration values are as follows:
///
/// - max. for the total receive window size across all streams of a connection = 1 GiB
/// - max. number of streams = 512
/// - read after close = true
/// - split send size = 16 KiB
/// - initial per-stream receive window = 256 KiB (`DEFAULT_CREDIT`)
/// - per-stream receive window cap = none (crates.io auto-tuning)
/// - window growth seed RTT = 100 ms (frp-rs patch; crates.io has no seed and
///   gates growth on a real RTT sample only)
/// - RTT ping interval = 10 s
#[derive(Debug, Clone)]
pub struct Config {
    max_connection_receive_window: Option<usize>,
    max_num_streams: usize,
    read_after_close: bool,
    split_send_size: usize,
    /// frp-rs patch: target initial per-stream receive window (`>= DEFAULT_CREDIT`).
    /// Wire `receive_window` and `send_window` still start at `DEFAULT_CREDIT`
    /// (`256 KiB`) per the Yamux v0 specification; any excess above
    /// `DEFAULT_CREDIT` is advertised immediately on stream open/accept via a
    /// standard `WindowUpdate` delta frame (Go `fatedier/frp` `#5685`).
    initial_stream_receive_window: u32,
    /// frp-rs patch: optional per-stream receive-window cap. `None` keeps the
    /// crates.io auto-tuning behavior (a stream's window doubles toward the
    /// connection limit); `Some(cap)` bounds a single stream's window
    /// independently of the connection-wide limit (Go frp pins
    /// `MaxStreamWindowSize=6MiB` on its XTCP data plane).
    max_stream_receive_window: Option<u32>,
    /// frp-rs patch: RTT presumed for receive-window auto-tuning while the
    /// connection has no sample of its own. `Some(seed)` lets a stream's
    /// window start growing during its first round-trip (see
    /// [`Config::set_window_growth_seed_rtt`]); `None` is crates.io behavior.
    window_growth_seed_rtt: Option<Duration>,
    /// frp-rs patch: interval between outbound Yamux PING frames used for RTT
    /// measurement and transport keepalive liveness (`10 s` default; scaled
    /// down when `tcp_mux_keepalive_interval < 10 s`, Go `fatedier/frp` `#5730`).
    ping_interval: Duration,
    /// frp-rs patch: capacity of the per-connection recycled data-frame body
    /// pool (`16` default; clamped to `>= 1` when constructing `ArrayQueue`).
    body_pool_cap: usize,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            max_connection_receive_window: Some(GIB),
            max_num_streams: 512,
            read_after_close: true,
            split_send_size: DEFAULT_SPLIT_SEND_SIZE,
            initial_stream_receive_window: DEFAULT_CREDIT,
            max_stream_receive_window: None,
            window_growth_seed_rtt: Some(WINDOW_GROWTH_SEED_RTT),
            ping_interval: connection::rtt::DEFAULT_PING_INTERVAL,
            body_pool_cap: connection::BODY_POOL_CAP,
        }
    }
}

impl Config {
    /// Set the upper limit for the total receive window size across all streams of a connection.
    ///
    /// Must be `>= initial_stream_receive_window * max_num_streams` to allow each stream at least
    /// its configured initial receive window size.
    ///
    /// The window of a stream starts at `initial_stream_receive_window` (256 KiB by default) and
    /// is increased (auto-tuned) based on the connection's round-trip time and the stream's
    /// bandwidth (striving for the bandwidth-delay-product).
    ///
    /// Set to `None` to disable limit, i.e. allow each stream to grow receive window based on
    /// connection's round-trip time and stream's bandwidth without limit.
    ///
    /// ## DOS attack mitigation
    ///
    /// A remote node (attacker) might trick the local node (target) into allocating large stream
    /// receive windows, trying to make the local node run out of memory.
    ///
    /// This attack is difficult, as the local node only increases the stream receive window up to
    /// 2x the bandwidth-delay-product, where bandwidth is the amount of bytes read, not just
    /// received. In other words, the attacker has to send (and have the local node read)
    /// significant amount of bytes on a stream over a long period of time to increase the stream
    /// receive window. E.g. on a 60ms 10Gbit/s connection the bandwidth-delay-product is ~75 MiB
    /// and thus the local node will at most allocate ~150 MiB (2x bandwidth-delay-product) per
    /// stream.
    ///
    /// Despite the difficulty of the attack one should choose a reasonable
    /// `max_connection_receive_window` to protect against this attack, especially since an attacker
    /// might use more than one stream per connection.
    pub fn set_max_connection_receive_window(&mut self, n: Option<usize>) -> &mut Self {
        assert_connection_window_fits(n, self.max_num_streams, self.initial_stream_receive_window);
        self.max_connection_receive_window = n;

        self
    }

    /// Set the target initial receive window for each stream (frp-rs patch,
    /// Go `fatedier/frp` `#5685`).
    ///
    /// Must be `>= 256 KiB (DEFAULT_CREDIT)`, `<= max_stream_receive_window`
    /// (when configured), and `initial_stream_receive_window * max_num_streams
    /// <= max_connection_receive_window`.
    ///
    /// Preserves `DEFAULT_CREDIT = 256 KiB` as the wire baseline for both
    /// `send_window` and `receive_window` and advertises any excess via a
    /// standard Yamux `WindowUpdate` delta frame on stream open/accept.
    pub fn set_initial_stream_receive_window(&mut self, bytes: u32) -> &mut Self {
        assert!(
            bytes >= DEFAULT_CREDIT,
            "`initial_stream_receive_window` must be `>= 256 KiB (DEFAULT_CREDIT)`"
        );
        if let Some(cap) = self.max_stream_receive_window {
            assert!(
                bytes <= cap,
                "`initial_stream_receive_window` must be `<= max_stream_receive_window`"
            );
        }
        assert_connection_window_fits(
            self.max_connection_receive_window,
            self.max_num_streams,
            bytes,
        );
        self.initial_stream_receive_window = bytes;
        self
    }

    /// Target initial receive window for each stream (frp-rs patch).
    pub fn initial_stream_receive_window(&self) -> u32 {
        self.initial_stream_receive_window
    }

    /// Set the upper limit for a single stream's receive window
    /// (frp-rs patch).
    ///
    /// yamux auto-tunes a stream's receive window up to the connection limit
    /// (`set_max_connection_receive_window`), so with a large connection
    /// window a single stream can claim hundreds of MiB (e.g. ~320 MiB at a
    /// 384 MiB connection window with 256 streams). This cap bounds one
    /// stream's window independently of the connection-wide limit.
    ///
    /// Must be `>= 256 KiB (DEFAULT_CREDIT)` and `>= initial_stream_receive_window`.
    /// The cap only limits window GROWTH: a stream whose window already
    /// exceeds the cap (only possible if the cap is set after traffic) is
    /// left unchanged.
    ///
    /// Go frp pins `MaxStreamWindowSize=6MiB` on the XTCP data plane; the
    /// XTCP tunnel session sets this to the same value. `None` (the default)
    /// keeps the crates.io auto-tuning behavior.
    pub fn set_max_stream_receive_window(&mut self, n: Option<u32>) -> &mut Self {
        if let Some(cap) = n {
            assert!(
                cap >= DEFAULT_CREDIT,
                "`max_stream_receive_window` must be `>= 256 KiB (DEFAULT_CREDIT)`"
            );
            assert!(
                cap >= self.initial_stream_receive_window,
                "`max_stream_receive_window` must be `>= initial_stream_receive_window`"
            );
        }
        self.max_stream_receive_window = n;
        self
    }

    /// Set the RTT presumed for receive-window auto-tuning while the
    /// connection has no RTT sample of its own (frp-rs patch).
    ///
    /// yamux doubles a stream's receive window when the peer has drained half
    /// of its credit in less than two round-trips; without a sample that
    /// condition cannot be evaluated and upstream crates.io yamux leaves the
    /// window at `DEFAULT_CREDIT` (256 KiB) for the connection's first
    /// round-trip. `Some(seed)` substitutes the seed for the missing sample,
    /// so the window can start growing immediately; `None` restores the
    /// upstream behavior (growth only after the first PING/PONG sample).
    ///
    /// The seed only widens the "fast enough to double" test to
    /// `2 * seed` — growth still requires the peer to demonstrably drain half
    /// of the current window, and stays bounded by
    /// `max_connection_receive_window` and `max_stream_receive_window`.
    ///
    /// Default: `Some(100 ms)` (frp-rs fork default; the rationale is on
    /// `WINDOW_GROWTH_SEED_RTT`).
    pub fn set_window_growth_seed_rtt(&mut self, seed: Option<Duration>) -> &mut Self {
        self.window_growth_seed_rtt = seed;
        self
    }

    /// The RTT presumed for receive-window auto-tuning while the connection
    /// has no sample (frp-rs patch; see
    /// [`Config::set_window_growth_seed_rtt`]).
    pub fn window_growth_seed_rtt(&self) -> Option<Duration> {
        self.window_growth_seed_rtt
    }

    /// Set the interval between outbound Yamux PING frames (frp-rs patch,
    /// Go `fatedier/frp` `#5730`).
    ///
    /// Must be non-zero. Defaults to `10 s`.
    pub fn set_ping_interval(&mut self, interval: Duration) -> &mut Self {
        assert!(!interval.is_zero(), "`ping_interval` must be non-zero");
        self.ping_interval = interval;
        self
    }

    /// Interval between outbound Yamux PING frames (frp-rs patch).
    pub fn ping_interval(&self) -> Duration {
        self.ping_interval
    }

    /// Set the capacity of the per-connection recycled data-frame body pool
    /// (frp-rs patch). Defaults to `16`; clamped to `>= 1` when constructing
    /// the connection's `ArrayQueue`.
    pub fn set_body_pool_cap(&mut self, cap: usize) -> &mut Self {
        self.body_pool_cap = cap;
        self
    }

    /// Capacity of the per-connection recycled data-frame body pool
    /// (frp-rs patch).
    pub fn body_pool_cap(&self) -> usize {
        self.body_pool_cap
    }

    /// Set the max. number of streams per connection.
    pub fn set_max_num_streams(&mut self, n: usize) -> &mut Self {
        assert_connection_window_fits(
            self.max_connection_receive_window,
            n,
            self.initial_stream_receive_window,
        );
        self.max_num_streams = n;

        self
    }

    /// Allow or disallow streams to read from buffered data after
    /// the connection has been closed.
    pub fn set_read_after_close(&mut self, b: bool) -> &mut Self {
        self.read_after_close = b;
        self
    }

    /// Set the max. payload size used when sending data frames. Payloads larger
    /// than the configured max. will be split.
    pub fn set_split_send_size(&mut self, n: usize) -> &mut Self {
        self.split_send_size = n;
        self
    }
}

fn assert_connection_window_fits(
    max_connection_receive_window: Option<usize>,
    max_num_streams: usize,
    initial_stream_receive_window: u32,
) {
    let min_conn_window = max_num_streams
        .checked_mul(initial_stream_receive_window as usize)
        .expect("`initial_stream_receive_window * max_num_streams` must not overflow `usize`");
    if let Some(max_conn) = max_connection_receive_window {
        assert!(
            max_conn >= min_conn_window,
            "`max_connection_receive_window` must be `>= initial_stream_receive_window * max_num_streams` to allow each stream at least the configured initial window size"
        );
    }
}

// Check that we can safely cast a `usize` to a `u64`.
static_assertions::const_assert! {
    std::mem::size_of::<usize>() <= std::mem::size_of::<u64>()
}

// Check that we can safely cast a `u32` to a `usize`.
static_assertions::const_assert! {
    std::mem::size_of::<u32>() <= std::mem::size_of::<usize>()
}

#[cfg(test)]
impl quickcheck::Arbitrary for Config {
    fn arbitrary(g: &mut quickcheck::Gen) -> Self {
        use quickcheck::GenRange;

        let max_num_streams = g.gen_range(0..u16::MAX as usize);
        let initial_stream_receive_window = if bool::arbitrary(g) {
            DEFAULT_CREDIT
        } else {
            g.gen_range(DEFAULT_CREDIT..(4 * MIB as u32))
        };
        let min_conn_window =
            (initial_stream_receive_window as usize).saturating_mul(max_num_streams);

        Config {
            max_connection_receive_window: if bool::arbitrary(g) {
                Some(g.gen_range(min_conn_window..usize::MAX))
            } else {
                None
            },
            max_num_streams,
            read_after_close: bool::arbitrary(g),
            split_send_size: g.gen_range(DEFAULT_SPLIT_SEND_SIZE..usize::MAX),
            initial_stream_receive_window,
            max_stream_receive_window: if bool::arbitrary(g) {
                // frp-rs: exclusive range — upstream `quickcheck-ext`'s
                // `GenRange::gen_range` only accepts `Range<T>`, not
                // `RangeInclusive<T>` (this `Arbitrary` impl is an frp-rs
                // addition and had never been compiled).
                Some(g.gen_range(initial_stream_receive_window..u32::MAX))
            } else {
                None
            },
            window_growth_seed_rtt: if bool::arbitrary(g) {
                Some(Duration::from_millis(g.gen_range(0..1_000u64)))
            } else {
                None
            },
            ping_interval: Duration::from_millis(g.gen_range(1..60_000u64)),
            body_pool_cap: g.gen_range(1..65usize),
        }
    }
}

#[cfg(test)]
mod config_tests {
    use super::*;

    #[test]
    #[should_panic(expected = "DEFAULT_CREDIT")]
    fn initial_stream_receive_window_below_default_credit_panics() {
        let mut cfg = Config::default();
        cfg.set_initial_stream_receive_window(DEFAULT_CREDIT - 1);
    }

    #[test]
    #[should_panic(expected = "max_stream_receive_window")]
    fn initial_stream_receive_window_above_stream_cap_panics() {
        let mut cfg = Config::default();
        cfg.set_max_stream_receive_window(Some(512 * 1024));
        cfg.set_initial_stream_receive_window(1024 * 1024);
    }

    #[test]
    #[should_panic(expected = "initial_stream_receive_window * max_num_streams")]
    fn connection_window_below_initial_stream_budget_panics() {
        let mut cfg = Config::default();
        cfg.set_max_num_streams(1024);
        cfg.set_max_connection_receive_window(Some(384 * 1024 * 1024));
        cfg.set_initial_stream_receive_window(512 * 1024);
    }

    #[test]
    #[should_panic(expected = "ping_interval")]
    fn zero_ping_interval_panics() {
        let mut cfg = Config::default();
        cfg.set_ping_interval(Duration::ZERO);
    }

    #[test]
    #[should_panic(expected = "overflow")]
    fn max_num_streams_times_initial_window_overflow_panics_without_conn_cap() {
        let mut cfg = Config::default();
        cfg.set_max_connection_receive_window(None);
        cfg.set_initial_stream_receive_window(512 * 1024);
        cfg.set_max_num_streams(usize::MAX);
    }

    #[test]
    fn initial_stream_window_512k_emits_256k_window_update_delta_and_interops_with_256k_peer() {
        use futures::{
            future::poll_fn,
            io::{AsyncRead, AsyncWrite},
        };
        use parking_lot::Mutex;
        use std::{
            collections::VecDeque,
            io,
            pin::Pin,
            sync::Arc,
            task::{Context, Poll, Waker},
        };

        #[derive(Default)]
        struct Half {
            buf: VecDeque<u8>,
            closed: bool,
            reader: Option<Waker>,
        }

        struct MemPipe {
            rx: Arc<Mutex<Half>>,
            tx: Arc<Mutex<Half>>,
        }

        impl MemPipe {
            fn pair() -> (Self, Self) {
                let a = Arc::new(Mutex::new(Half::default()));
                let b = Arc::new(Mutex::new(Half::default()));
                (
                    Self {
                        rx: a.clone(),
                        tx: b.clone(),
                    },
                    Self { rx: b, tx: a },
                )
            }
        }

        impl AsyncRead for MemPipe {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                out: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                let mut rx = self.rx.lock();
                if rx.buf.is_empty() {
                    if rx.closed {
                        return Poll::Ready(Ok(0));
                    }
                    rx.reader = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                let n = out.len().min(rx.buf.len());
                for slot in &mut out[..n] {
                    *slot = rx.buf.pop_front().unwrap();
                }
                Poll::Ready(Ok(n))
            }
        }

        impl AsyncWrite for MemPipe {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                data: &[u8],
            ) -> Poll<io::Result<usize>> {
                let mut tx = self.tx.lock();
                if tx.closed {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
                tx.buf.extend(data);
                if let Some(w) = tx.reader.take() {
                    w.wake();
                }
                Poll::Ready(Ok(data.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                let mut tx = self.tx.lock();
                tx.closed = true;
                if let Some(w) = tx.reader.take() {
                    w.wake();
                }
                Poll::Ready(Ok(()))
            }
        }

        assert_eq!(DEFAULT_CREDIT, 256 * 1024);

        futures::executor::block_on(async {
            let (io_512k, io_256k) = MemPipe::pair();
            let mut cfg_512k = Config::default();
            cfg_512k.set_initial_stream_receive_window(512 * 1024);
            let mut conn_512k = Connection::new(io_512k, cfg_512k, Mode::Client);
            let mut conn_256k = Connection::new(io_256k, Config::default(), Mode::Server);

            let mut s_512k = poll_fn(|cx| conn_512k.poll_new_outbound(cx))
                .await
                .expect("open outbound stream");
            // 0-byte SYN open queues Data(SYN) + WindowUpdate(+256 KiB).
            let _ = poll_fn(|cx| Pin::new(&mut s_512k).poll_write(cx, &[]))
                .await
                .expect("0-byte open");
            let _ = poll_fn(|cx| Poll::Ready(conn_512k.poll_next_inbound(cx))).await;

            // Stock 256 KiB peer accepts stream AND processes the +256 KiB WindowUpdate.
            let mut s_256k = poll_fn(|cx| conn_256k.poll_next_inbound(cx))
                .await
                .expect("some stream")
                .expect("accept stream");
            let _ = poll_fn(|cx| Poll::Ready(conn_256k.poll_next_inbound(cx))).await;
            let _ = poll_fn(|cx| Poll::Ready(conn_512k.poll_next_inbound(cx))).await;

            // Stock 256 KiB peer writes a full 512 KiB burst without s_512k reading,
            // then stalls on byte 512 KiB + 1 (exact 512 KiB window, no false BDP doubling).
            let chunk = vec![0x42u8; 16 * 1024];
            let mut sent_by_stock = 0usize;
            loop {
                let res =
                    poll_fn(|cx| Poll::Ready(Pin::new(&mut s_256k).poll_write(cx, &chunk))).await;
                let _ = poll_fn(|cx| Poll::Ready(conn_256k.poll_next_inbound(cx))).await;
                let _ = poll_fn(|cx| Poll::Ready(conn_512k.poll_next_inbound(cx))).await;
                match res {
                    Poll::Ready(Ok(n)) => sent_by_stock += n,
                    Poll::Ready(Err(e)) => panic!("unexpected write err: {e}"),
                    Poll::Pending => break,
                }
            }
            assert_eq!(
                sent_by_stock,
                512 * 1024,
                "stock 256 KiB peer must burst 512 KiB without stalling at 256 KiB"
            );

            // Meanwhile, 512 KiB side starts send_window at 256 KiB and stalls at 256 KiB
            // before stock 256 KiB peer reads.
            let mut sent_by_512k = 0usize;
            loop {
                let res =
                    poll_fn(|cx| Poll::Ready(Pin::new(&mut s_512k).poll_write(cx, &chunk))).await;
                let _ = poll_fn(|cx| Poll::Ready(conn_512k.poll_next_inbound(cx))).await;
                let _ = poll_fn(|cx| Poll::Ready(conn_256k.poll_next_inbound(cx))).await;
                match res {
                    Poll::Ready(Ok(n)) => sent_by_512k += n,
                    Poll::Ready(Err(e)) => panic!("unexpected write err: {e}"),
                    Poll::Pending => break,
                }
            }
            assert_eq!(
                sent_by_512k,
                256 * 1024,
                "512 KiB side must never send > 256 KiB to unread stock 256 KiB peer"
            );
        });
    }
}
