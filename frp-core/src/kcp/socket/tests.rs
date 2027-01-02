use super::*;

/// The window has to follow load, not a constant: one busy session gets
/// the whole budget (it is the one being paced by its window); from the
/// second one on, the driver (not the window) is the limit, so every
/// session keeps the floor — the value the old fixed window used — and a
/// busy server behaves exactly as before.
#[test]
fn desired_window_sizes_by_busy_session_count() {
    assert_eq!(desired_window(0, 4096), 2048, "no traffic yet: full budget");
    assert_eq!(
        desired_window(1, 4096),
        2048,
        "one busy session takes it all"
    );
    assert_eq!(desired_window(2, 4096), 1024, "two split the budget");
    assert_eq!(desired_window(4, 4096), 1024, "four land on the floor");
    assert_eq!(
        desired_window(64, 4096),
        1024,
        "busy servers keep the old window"
    );
}

/// The configured window is an upper bound: an operator who narrows it
/// keeps the narrow window, and a configured value below the floor cannot
/// wedge the autotune into an unusable size.
/// The configured window is an upper bound *above* the floor: narrowing it
/// below [`AUTO_WINDOW_FLOOR`] is raised, because a window that narrow
/// cannot carry a saturating flow and the floor is the old fixed value.
#[test]
fn desired_window_respects_the_configured_cap() {
    assert_eq!(desired_window(1, 1024), 1024, "cap below the budget wins");
    assert_eq!(desired_window(1, 4096), 2048);
    assert_eq!(desired_window(1, 2048), 2048, "cap equal to the budget");
    assert_eq!(
        desired_window(1, 512),
        1024,
        "cap below the floor is raised to it"
    );
    assert_eq!(desired_window(3, 512), 1024, "the floor still applies");
}

/// `[transport.kcp] senderThread = false` must leave the socket with no
/// worker and still put bytes on the wire — the inline path is the arm a
/// saturated host selects, so it is worth one round trip. The default is
/// checked in the same test: it must agree with
/// [`default_sender_thread`], and an explicit `true` must bind a worker — a
/// mutation that always yielded `None` would turn pooling off silently and
/// leave every other test green.
#[test]
fn a_socket_without_a_sender_thread_sends_inline() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let mut config = KcpConfig {
            sender_thread: false,
            ..KcpConfig::default()
        };
        config.data_shards = 0;
        config.parity_shards = 0;
        let local = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        assert_eq!(
            KcpConfig::default().sender_thread,
            crate::kcp::default_sender_thread(),
            "the default must follow the platform's batching support"
        );
        let (pooled_driver, _pooled_handle, _pooled_accept) = KcpSocket::new(
            Arc::clone(&local),
            KcpConfig {
                sender_thread: true,
                ..KcpConfig::default()
            },
        );
        assert!(
            pooled_driver.sender.is_some(),
            "`senderThread = true` must bind a pool worker"
        );
        let (driver, _handle, _accept_rx) = KcpSocket::new(Arc::clone(&local), config);
        assert!(
            driver.sender.is_none(),
            "`senderThread = false` must not bind a pool worker"
        );

        let mut pending = VecDeque::new();
        let pool = Arc::new(ArrayQueue::new(CHUNK_POOL_CAP));
        // Prime the readiness cache: tokio's `try_send_to` answers
        // `WouldBlock` from a stale registration without attempting the
        // syscall, and a freshly bound socket has never been polled for
        // writability.
        local.writable().await.unwrap();
        KcpSocket::send_run(
            driver.sender,
            &local,
            &mut pending,
            &pool,
            peer_addr,
            vec![vec![7u8; 32]],
        );
        let mut buf = [0u8; 64];
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
            .await
            .expect("an inline send must reach the peer")
            .unwrap();
        assert_eq!(n, 32);
        assert_eq!(from.port(), local.local_addr().unwrap().port());
        assert!(pending.is_empty());
    });
}

/// A session created *after* the last resize must still be corrected: it
/// is constructed at the configured cap, so a target-only comparison would
/// leave it there forever. This is the bug the per-session compare exists
/// to catch.
#[test]
fn sync_windows_corrects_sessions_created_after_the_last_change() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let config = KcpConfig {
            wnd_size: (4096, 4096),
            ..KcpConfig::default()
        };
        let (mut driver, _handle, _accept_rx) =
            KcpSocket::new(std::sync::Arc::new(socket), config.clone());
        let pool = driver.chunk_pool.clone();
        let make = |conv: u32| {
            let (read_tx, _read_rx) = mpsc::channel(4);
            KcpSession::with_chunk_pool(
                conv,
                format!("127.0.0.1:{}", 9000 + conv).parse().unwrap(),
                config.clone(),
                read_tx,
                pool.clone(),
            )
        };
        for conv in [1u32, 2] {
            driver.sessions.insert(
                (conv, format!("127.0.0.1:{}", 9000 + conv).parse().unwrap()),
                make(conv),
            );
        }
        // Two busy sessions: the floor.
        assert_eq!(driver.sync_windows(desired_window(2, 4096)), 2);
        for session in driver.sessions.values() {
            assert_eq!(session.rcv_wnd(), 1024, "existing sessions take the floor");
            assert_eq!(session.snd_wnd(), 1024, "both bounds move together");
        }
        // A third session appears at the configured cap (4096).
        let conv = 3u32;
        driver.sessions.insert(
            (conv, format!("127.0.0.1:{}", 9000 + conv).parse().unwrap()),
            make(conv),
        );
        let newcomer =
            &driver.sessions[&(conv, format!("127.0.0.1:{}", 9000 + conv).parse().unwrap())];
        assert_eq!(
            newcomer.rcv_wnd(),
            4096,
            "constructed at the configured cap"
        );
        driver.sync_windows(desired_window(3, 4096));
        let newcomer =
            &driver.sessions[&(conv, format!("127.0.0.1:{}", 9000 + conv).parse().unwrap())];
        assert_eq!(newcomer.rcv_wnd(), 1024, "the next tick corrects it");
    });
}

/// The rate-limit trim uses `now.wrapping_sub(ts) > WINDOW` (same
/// convention as `session_created_at` cleanup) so the u32-ms clock's
/// 2^32-ms (~49.7-day) wrap cannot wedge the creation logs full and
/// permanently reject new sessions. Verify the arithmetic both before
/// and after the wrap.
#[test]
fn rate_window_age_handles_u32_wrap() {
    let window = SESSION_CREATE_WINDOW_MS;
    // Before wrap: 5 s before wrap, timestamps recorded 3 s / 60 s earlier.
    let now = u32::MAX - 5_000;
    let fresh = now - 3_000; // 3 s old → inside window
    assert!(now.wrapping_sub(fresh) <= window);
    let old = now - 60_000; // 60 s old → outside window
    assert!(now.wrapping_sub(old) > window);

    // After wrap: clock wrapped to 5 s; ts recorded 1 s before the wrap
    // (~6 s elapsed) and 60 s before the wrap (~65 s elapsed).
    let now_wrapped = 5_000u32;
    let just_before_wrap = u32::MAX - 1_000;
    assert!(now_wrapped.wrapping_sub(just_before_wrap) <= window);
    let long_ago = u32::MAX - 60_000;
    assert!(now_wrapped.wrapping_sub(long_ago) > window);
}

/// A batch must flush each session at most once: a flush drains everything
/// queued so far, so a repeated mention only re-runs the retransmission
/// scan over an unchanged send buffer.
#[test]
fn record_touched_is_idempotent_per_session() {
    let a: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let b: SocketAddr = "127.0.0.1:2".parse().unwrap();
    let mut touched = Vec::new();
    let mut full = Vec::new();
    for _ in 0..3 {
        KcpSocket::record_touched(&mut touched, &mut full, 7, a, true);
    }
    assert_eq!(touched, vec![(7, a)]);
    assert_eq!(full, vec![(7, a)]);

    // A short write after a full one keeps the "flush now" decision of the
    // full write, and a second session is recorded independently.
    KcpSocket::record_touched(&mut touched, &mut full, 7, a, false);
    KcpSocket::record_touched(&mut touched, &mut full, 9, b, false);
    assert_eq!(touched, vec![(7, a), (9, b)]);
    assert_eq!(full, vec![(7, a)], "a short write must not add a flush");
}

/// Regression for the driver recv-buffer clamp defect: the recv buffer
/// must absorb ANY wire packet a peer can legitimately send. A peer's
/// mtu is clamped to MAX_KCP_MTU, so the largest wire packet is
/// `MAX_KCP_MTU + KCP_WIRE_OVERHEAD` = 1500 bytes. The buffer used to be
/// sized `mtu + KCP_WIRE_OVERHEAD` from the LOCAL config (1358 bytes for
/// the default mtu 1350), truncating legit mixed-mtu peers' packets →
/// InvalidSegmentDataSize → retransmit loop → dead link.
#[test]
fn driver_recv_buf_holds_max_peer_wire_packet() {
    // A peer at the clamp cap (mtu MAX_KCP_MTU) sends wire packets of at
    // most `mtu + KCP_WIRE_OVERHEAD` = 1500 bytes.
    let max_peer = KcpConfig {
        mtu: MAX_KCP_MTU,
        ..KcpConfig::default()
    };
    assert!(
        DRIVER_RECV_BUF_SIZE >= max_peer.mtu + KCP_WIRE_OVERHEAD,
        "driver recv buffer {}B < max peer wire packet {}B",
        DRIVER_RECV_BUF_SIZE,
        max_peer.mtu + KCP_WIRE_OVERHEAD
    );
    // The production default (mtu 1400) must also land >= 1500 — the
    // pre-2026-08-13 sizing used the local mtu (1358B at 1350).
    let production = crate::kcp::default_kcp_config();
    assert!(
        DRIVER_RECV_BUF_SIZE >= production.mtu + KCP_WIRE_OVERHEAD,
        "driver recv buffer {}B < production wire packet {}B",
        DRIVER_RECV_BUF_SIZE,
        production.mtu + KCP_WIRE_OVERHEAD
    );
    let default = KcpConfig::default();
    assert!(
        DRIVER_RECV_BUF_SIZE >= default.mtu + KCP_WIRE_OVERHEAD,
        "driver recv buffer {}B < default-config wire packet {}B",
        DRIVER_RECV_BUF_SIZE,
        default.mtu + KCP_WIRE_OVERHEAD
    );
}

/// `KcpConfig::clamped` must match `KcpSocket::new`'s clamp so the dial
/// path's session (which reads config.mtu directly via kcp.set_mtu) and
/// socket agree on the wire mtu — the dial-clamp defect regression.
#[test]
fn clamped_caps_mtu_to_max() {
    let oversized = KcpConfig {
        mtu: 2000,
        ..KcpConfig::default()
    };
    assert_eq!(oversized.clamped().mtu, MAX_KCP_MTU);
    // An in-range mtu is untouched.
    let default = KcpConfig::default();
    assert_eq!(default.clone().clamped().mtu, default.mtu);
}

/// Round-13: pin the chunk-pool contract — pooled reuse without
/// reallocation, the CHUNK_POOL_CAP bound on recycled chunks, and
/// min_capacity allocation when the pool is empty.
#[test]
fn chunk_pool_reuse_and_bounds() {
    let pool = ArrayQueue::new(CHUNK_POOL_CAP);
    // Empty pool: allocate with min_capacity.
    let c = chunk_pool_pop(&pool, 4096);
    assert!(c.capacity() >= 4096);
    // Return then re-pop: same allocation reused, length cleared.
    let cap = c.capacity();
    chunk_pool_push(&pool, c);
    let c2 = chunk_pool_pop(&pool, 4096);
    assert_eq!(
        c2.capacity(),
        cap,
        "pooled chunk must be reused without realloc"
    );
    assert!(c2.is_empty());
    // Cap: returns beyond CHUNK_POOL_CAP are dropped.
    chunk_pool_push(&pool, c2);
    for _ in 0..CHUNK_POOL_CAP + 4 {
        chunk_pool_push(&pool, vec![0u8; 1024]);
    }
    assert!(pool.len() <= CHUNK_POOL_CAP);
    // Empty pool (drained): min_capacity takes effect.
    while pool.pop().is_some() {}
    let c3 = chunk_pool_pop(&pool, 8192);
    assert!(c3.capacity() >= 8192);
}

/// Round R6: the accepted-session idle reaper (`reap_accepted_idle_sessions`,
/// extracted from the tick arm) had zero test coverage. Pin its three
/// guards on a wire-shaped accepted session (registered in the driver's
/// maps, NOT in `session_created_at`, backed by a real KcpStream):
/// 1. a live stream is never reaped no matter how idle (channel open),
/// 2. a closed-channel session survives inside the grace window,
/// 3. past the grace (idle > ACCEPTED_SESSION_REAP_GRACE_MS) it is
///    removed from every index and marked dead (streams observe
///    NotConnected instead of silently buffering).
#[tokio::test]
async fn accepted_session_reaper_guards_idle_and_live() {
    let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (mut driver, _handle, _accept_rx) = KcpSocket::new(udp, KcpConfig::default());

    let conv = 7u32;
    let peer: SocketAddr = "203.0.113.9:4711".parse().unwrap();
    let key = (conv, peer);

    // Wire-shaped accepted session: the driver's wire path builds the
    // session, shares the socket's chunk pool, and hands the read
    // channel to a KcpStream; acceptance removes it from
    // `session_created_at` (here: never inserted — the reaper treats
    // that as accepted).
    let (read_tx, read_rx) = mpsc::channel::<Vec<u8>>(256);
    let mut session = KcpSession::with_chunk_pool(
        conv,
        peer,
        KcpConfig::default(),
        read_tx,
        driver.chunk_pool.clone(),
    );
    session.note_inbound(1000, 1400); // driver stamped the first inbound packet
    let alive = session.alive_handle();
    let (snd_backlog, snd_notify) = session.snd_backlog_handle();
    let stream = KcpStream::new(
        conv,
        peer,
        driver.write_tx.clone(),
        read_rx,
        driver.write_backlog.clone(),
        driver.write_notify.clone(),
        driver.chunk_pool.clone(),
        driver.datagram_pool.clone(),
        snd_backlog,
        snd_notify,
        alive.clone(),
        driver.alive_streams.clone(),
    );
    driver.sessions.insert(key, session);
    driver.conv_index.insert(conv, peer);
    driver.peer_addr_index.insert(peer, conv);

    // Guard 1: live stream — idle far past the grace, channel open.
    driver.reap_accepted_idle_sessions(1000 + ACCEPTED_SESSION_REAP_GRACE_MS + 60_000);
    assert!(
        driver.sessions.contains_key(&key),
        "live stream must never be reaped, however idle"
    );
    assert!(alive.load(Ordering::Relaxed));

    // Closing the read channel is what makes the session reapable:
    // the single stream owned the channel's rx end for the connection
    // lifetime, so a closed channel means the frp connection is gone.
    drop(stream);
    assert!(
        driver.sessions.get(&key).unwrap().read_channel_closed(),
        "dropping the stream must close the session's read channel"
    );

    // Guard 2: inside the grace window the closed session survives.
    driver.reap_accepted_idle_sessions(1000 + ACCEPTED_SESSION_REAP_GRACE_MS - 1);
    assert!(
        driver.sessions.contains_key(&key),
        "closed session must survive inside the grace window"
    );

    // Guard 3: past the grace it is reaped from every index and marked
    // dead, so a KcpStream that somehow still holds a reference observes
    // NotConnected instead of buffering forever.
    driver.reap_accepted_idle_sessions(1000 + ACCEPTED_SESSION_REAP_GRACE_MS + 1);
    assert!(
        !driver.sessions.contains_key(&key),
        "closed idle session must be reaped past the grace"
    );
    assert!(
        !driver.conv_index.contains_key(&conv),
        "reaped session must drop its conv index entry"
    );
    assert!(
        !driver.peer_addr_index.contains_key(&peer),
        "reaped session must drop its peer-addr index entry (no other session on that addr)"
    );
    assert!(
        !alive.load(Ordering::Relaxed),
        "reaped session must be marked dead so streams fail fast"
    );

    // The reap must not disturb the to_remove queue the recv arm may
    // have filled (drain_to_remove contract).
    assert!(driver.to_remove.is_empty());
}

/// Round M4: the receive side must recycle delivered-message buffers
/// through the shared chunk pool exactly like the send side —
/// `KcpSession::recv_and_push` pops a pooled buffer per delivered KCP
/// message and `KcpStream::poll_read` returns it once fully consumed.
/// Before the read-side pool landed, every delivered message allocated a
/// fresh Vec (dropped after the stream consumed it), so the shared pool
/// stayed empty regardless of traffic volume. Red on the pre-fix code:
/// the pool-length assertion below fails on the first message.
#[tokio::test(start_paused = true)]
async fn read_side_recycles_channel_buffers_through_chunk_pool() {
    use tokio::io::AsyncReadExt;
    use tokio::time::{timeout, Duration};

    use super::super::config::KcpNoDelayConfig;

    // Message-boundary mode: each send() is one KCP message = one
    // channel item, so per-message byte-exactness is assertable.
    let cfg = KcpConfig {
        mtu: 1400,
        wnd_size: (128, 128),
        stream: false,
        data_shards: 0,
        parity_shards: 0,
        nodelay: KcpNoDelayConfig {
            nodelay: true,
            interval: 10,
            resend: 2,
            nc: true,
        },
        dead_link: super::super::config::KCP_DEAD_LINK_DEFAULT,
        liveness_probe: true,
        sender_thread: true,
    };
    let (tx1, _rx1) = mpsc::channel::<Vec<u8>>(16);
    let mut sender = KcpSession::new(1, "127.0.0.1:9001".parse().unwrap(), cfg.clone(), tx1);

    // Receiver shares an externally observable pool — the same shape as
    // the driver path (session + stream share the socket's chunk_pool).
    let pool = Arc::new(ArrayQueue::new(CHUNK_POOL_CAP));
    let (tx2, rx2) = mpsc::channel::<Vec<u8>>(256);
    let mut receiver =
        KcpSession::with_chunk_pool(1, "127.0.0.1:9000".parse().unwrap(), cfg, tx2, pool.clone());

    // A real KcpStream over the receiver's read channel — the same
    // construction KcpSocket::run uses for wire sessions.
    let (snd_backlog, snd_notify) = receiver.snd_backlog_handle();
    let (write_tx, _write_rx) = mpsc::channel(16);
    let mut stream = KcpStream::new(
        1,
        "127.0.0.1:9000".parse().unwrap(),
        write_tx,
        rx2,
        Arc::new(AtomicUsize::new(0)),
        Arc::new(Notify::new()),
        Arc::new(ArrayQueue::new(CHUNK_POOL_CAP)),
        pool.clone(),
        snd_backlog,
        snd_notify,
        receiver.alive_handle(),
        Arc::new(AtomicUsize::new(0)),
    );

    let msgs: [&[u8]; 3] = [b"alpha", b"bravo!", b"charlie-42"];
    for (i, msg) in msgs.iter().enumerate() {
        sender.send(msg).unwrap();

        let mut now_ms = 0u32;
        let mut got: Option<Vec<u8>> = None;
        for _ in 0..300 {
            now_ms += 10;
            let packets = sender.update(now_ms).unwrap();
            for pkt in &packets {
                receiver.input(pkt).unwrap();
            }
            receiver.recv_and_push().unwrap();
            // ACK flush — output dropped (window is 128 wide; three tiny
            // messages never depend on ACKs, mirroring the session
            // roundtrip tests).
            receiver.update(now_ms).unwrap();

            let mut buf = [0u8; 128];
            match timeout(Duration::from_millis(1), stream.read(&mut buf)).await {
                Ok(Ok(n)) if n > 0 => {
                    got = Some(buf[..n].to_vec());
                    break;
                }
                Ok(Ok(_)) => panic!("read hit EOF while the read channel is open"),
                Ok(Err(e)) => panic!("stream read error: {e}"),
                Err(_) => {} // not delivered yet — drive more ticks
            }
        }
        let data =
            got.unwrap_or_else(|| panic!("message {i} was not delivered within the tick budget"));
        assert!(
            data.as_slice() == *msg,
            "message {i}: recycled-buffer payload mismatch (got {:?}, want {:?})",
            data,
            msg
        );

        // After full consumption the buffer must be back in the shared
        // pool. RED on the pre-fix code: recv_and_push allocated fresh
        // and poll_read dropped the Vec after consuming it, so the pool
        // stays empty no matter the traffic.
        assert!(
            !pool.is_empty(),
            "message {i}: fully-consumed channel buffer was not recycled to the chunk pool"
        );
    }
}

/// A quiet session whose peer answers the window probe must survive; one
/// whose peer never answers must be removed by the driver tick.
///
/// This is the only test that exercises the tick wiring itself: deleting
/// the probe block from `run` leaves every session-level test green, so
/// without this the feature could be disconnected in a refactor.
#[tokio::test(flavor = "current_thread")]
async fn the_driver_reaps_a_silent_peer_and_keeps_an_answering_one() {
    use super::super::session::KcpSession as Session;

    // Peers are raw UDP sockets: the silent one never replies, the other
    // answers every WASK with a bare WINS segment.
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_addr = silent.local_addr().unwrap();
    let answering = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let answering_addr = answering.local_addr().unwrap();
    let answer_task = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        loop {
            let Ok((n, from)) = answering.recv_from(&mut buf).await else {
                return;
            };
            // KCP header: conv(4) cmd(1) frg(1) wnd(2) ts(4) sn(4)
            // una(4) len(4) = 24 bytes; only answer window requests.
            if n >= 24 && buf[4] == super::super::protocol::KCP_CMD_WASK {
                let mut wins = [0u8; 24];
                wins[..4].copy_from_slice(&buf[..4]);
                wins[4] = 84; // KCP_CMD_WINS
                let _ = answering.send_to(&wins, from).await;
            }
        }
    });

    let local = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut config = crate::kcp::default_kcp_config();
    // No FEC: the stub peers speak bare KCP segments.
    config.data_shards = 0;
    config.parity_shards = 0;
    let (socket, handle, _accept_rx) = KcpSocket::new(Arc::new(local), config.clone());
    let (silent_tx, mut silent_rx) = mpsc::channel::<Vec<u8>>(4);
    let silent_session = Session::with_chunk_pool(
        9101,
        silent_addr,
        config.clone(),
        silent_tx,
        Arc::new(ArrayQueue::new(CHUNK_POOL_CAP)),
    );
    let (answering_tx, mut answering_rx) = mpsc::channel::<Vec<u8>>(4);
    let answering_session = Session::with_chunk_pool(
        9102,
        answering_addr,
        config.clone(),
        answering_tx,
        Arc::new(ArrayQueue::new(CHUNK_POOL_CAP)),
    );
    handle
        .register_tx
        .send((9101, silent_addr, silent_session))
        .await
        .unwrap();
    handle
        .register_tx
        .send((9102, answering_addr, answering_session))
        .await
        .unwrap();
    let driver = tokio::spawn(async move { socket.run().await });

    // The silent session's read channel closes when the driver drops it.
    // Three probes plus their interval is ~2 s; allow slack for a slow CI
    // box without weakening the assertion (a live session never closes).
    let reaped = tokio::time::timeout(std::time::Duration::from_secs(6), silent_rx.recv()).await;
    assert!(
        matches!(reaped, Ok(None)),
        "a session whose peer never answers the window probe must be removed, got {reaped:?}"
    );

    // The answering session must still be there after the same window.
    assert!(
        answering_rx.try_recv().is_err(),
        "the answering peer's session must stay open, not deliver data, and not close"
    );
    assert!(
        matches!(
            answering_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ),
        "the answering peer's read channel must still be open"
    );

    driver.abort();
    answer_task.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn reclaim_idle_pools_and_maps_drains_after_30s_and_shrinks_oversized_empty_maps() {
    let local = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let config = KcpConfig {
        sender_thread: false,
        ..KcpConfig::default()
    };
    let (mut driver, _handle, _accept_rx) = KcpSocket::new(Arc::new(local), config);

    for _ in 0..4 {
        chunk_pool_push(&driver.chunk_pool, Vec::with_capacity(64 * 1024));
    }
    for _ in 0..8 {
        chunk_pool_push(
            &driver.datagram_pool,
            Vec::with_capacity(DRIVER_RECV_BUF_SIZE),
        );
    }
    assert_eq!(driver.chunk_pool.len(), 4);
    assert_eq!(driver.datagram_pool.len(), 8);

    driver.sessions.reserve(256);
    driver.conv_index.reserve(256);
    driver.peer_addr_index.reserve(256);
    driver.session_created_at.reserve(256);
    driver.ip_session_create_log.reserve(256);
    assert!(driver.sessions.capacity() > 64);
    assert!(driver.conv_index.capacity() > 64);
    assert!(driver.peer_addr_index.capacity() > 64);
    assert!(driver.session_created_at.capacity() > 64);
    assert!(driver.ip_session_create_log.capacity() > 64);

    // At 29_999 ms (< 30_000 ms), pools stay warm while oversized empty maps shrink.
    driver.reclaim_idle_pools_and_maps(29_999);
    assert_eq!(driver.chunk_pool.len(), 4);
    assert_eq!(driver.datagram_pool.len(), 8);
    assert!(driver.sessions.capacity() <= 64);
    assert!(driver.conv_index.capacity() <= 64);
    assert!(driver.peer_addr_index.capacity() <= 64);
    assert!(driver.session_created_at.capacity() <= 64);
    assert!(driver.ip_session_create_log.capacity() <= 64);

    // At 30_000 ms (>= 30_000 ms) with no pending UDP or unacked KCP segments,
    // both pools drain completely.
    driver.reclaim_idle_pools_and_maps(30_000);
    assert!(driver.chunk_pool.is_empty());
    assert!(driver.datagram_pool.is_empty());

    // Activity timestamp update resets the 30s window, and pending_udp blocks draining.
    chunk_pool_push(&driver.chunk_pool, Vec::with_capacity(64 * 1024));
    chunk_pool_push(
        &driver.datagram_pool,
        Vec::with_capacity(DRIVER_RECV_BUF_SIZE),
    );
    driver.last_activity_ms = 10_000;
    driver.reclaim_idle_pools_and_maps(39_999);
    assert!(!driver.chunk_pool.is_empty());
    assert!(!driver.datagram_pool.is_empty());

    driver
        .pending_udp
        .push_back(("127.0.0.1:9999".parse().unwrap(), vec![1u8; 32]));
    driver.reclaim_idle_pools_and_maps(40_000);
    assert!(!driver.chunk_pool.is_empty());
    assert!(!driver.datagram_pool.is_empty());

    driver.pending_udp.clear();
    driver.reclaim_idle_pools_and_maps(40_000);
    assert!(driver.chunk_pool.is_empty());
    assert!(driver.datagram_pool.is_empty());
}

/// Regression for `[I1]`: a live connected KCP client+server pair running
/// `KcpSocket::run` with `liveness_probe = true` (window probes) AND periodic
/// 12-byte Yamux-Ping-sized keepalive writes + flushes must still reclaim
/// `chunk_pool` and `datagram_pool` after `idle_pool_reclaim_ms`, and continue
/// relaying payload data cleanly afterward.
#[tokio::test]
async fn live_idle_session_reclaims_pools_despite_probes_and_keepalives() {
    use std::io::IoSlice;
    use std::pin::Pin;
    use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

    let config = KcpConfig {
        liveness_probe: true,
        ..crate::kcp::default_kcp_config()
    };

    // Server KcpSocket running its real event loop with shortened probe (25 ms)
    // and idle-reclaim (220 ms) timers so multiple probe bursts and 12 B
    // keepalive round-trips execute in < 0.5 s wall-clock.
    let server_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let server_addr = server_udp.local_addr().unwrap();
    let (mut server_driver, server_handle, mut accept_rx) =
        KcpSocket::new(server_udp, config.clone());
    server_driver.probe_idle_ms = 25;
    server_driver.idle_pool_reclaim_ms = 220;
    let server_task = tokio::spawn(async move { server_driver.run().await });

    // Client KcpSocket running its real event loop with matching timers.
    let client_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (mut client_driver, client_handle, _client_accept_rx) =
        KcpSocket::new(client_udp, config.clone());
    client_driver.probe_idle_ms = 25;
    client_driver.idle_pool_reclaim_ms = 220;

    let conv = 0x4242_0001u32;
    let (cli_read_tx, cli_read_rx) = mpsc::channel(256);
    let cli_session = KcpSession::with_chunk_pool(
        conv,
        server_addr,
        config.clone(),
        cli_read_tx,
        client_handle.datagram_pool.clone(),
    );
    let cli_alive = cli_session.alive_handle();
    let (cli_snd_backlog, cli_snd_notify) = cli_session.snd_backlog_handle();
    client_handle
        .register_tx
        .try_send((conv, server_addr, cli_session))
        .unwrap();
    let mut client_stream = KcpStream::new(
        conv,
        server_addr,
        client_handle.write_tx.clone(),
        cli_read_rx,
        client_handle.write_backlog.clone(),
        client_handle.write_notify.clone(),
        client_handle.chunk_pool.clone(),
        client_handle.datagram_pool.clone(),
        cli_snd_backlog,
        cli_snd_notify,
        cli_alive,
        client_handle.alive_streams.clone(),
    );
    let client_task = tokio::spawn(async move { client_driver.run().await });

    // 1) Multi-chunk bidirectional burst (>= 64 KiB each way) to populate both
    //    `chunk_pool` and `datagram_pool` on client and server.
    let chunk = vec![0xABu8; 64 * 1024];
    for _ in 0..3 {
        client_stream.write_all(&chunk).await.unwrap();
    }
    client_stream.flush().await.unwrap();

    let mut server_stream = tokio::time::timeout(Duration::from_secs(2), accept_rx.recv())
        .await
        .expect("accept timeout")
        .expect("accept KCP stream");
    let _ = server_handle
        .accept_notify_tx
        .try_send((server_stream.conv(), server_stream.peer_addr));

    let mut srv_received = vec![0u8; 3 * 64 * 1024];
    tokio::time::timeout(
        Duration::from_secs(2),
        server_stream.read_exact(&mut srv_received),
    )
    .await
    .expect("server read burst timeout")
    .expect("server read burst");
    assert!(srv_received.iter().all(|&b| b == 0xAB));

    let reply = vec![0xCDu8; 64 * 1024];
    for _ in 0..2 {
        let written = std::future::poll_fn(|cx| {
            Pin::new(&mut server_stream).poll_write_vectored(
                cx,
                &[
                    IoSlice::new(&reply[..32 * 1024]),
                    IoSlice::new(&reply[32 * 1024..]),
                ],
            )
        })
        .await
        .unwrap();
        assert_eq!(written, 64 * 1024);
    }
    server_stream.flush().await.unwrap();

    let mut cli_received = vec![0u8; 2 * 64 * 1024];
    tokio::time::timeout(
        Duration::from_secs(2),
        client_stream.read_exact(&mut cli_received),
    )
    .await
    .expect("client read burst timeout")
    .expect("client read burst");
    assert!(cli_received.iter().all(|&b| b == 0xCD));

    assert!(
        !client_handle.chunk_pool.is_empty() && client_handle.datagram_pool.len() >= 8,
        "client pools must be populated after burst (chunk={}, datagram={})",
        client_handle.chunk_pool.len(),
        client_handle.datagram_pool.len()
    );
    assert!(
        !server_handle.chunk_pool.is_empty() && server_handle.datagram_pool.len() >= 8,
        "server pools must be populated after burst (chunk={}, datagram={})",
        server_handle.chunk_pool.len(),
        server_handle.datagram_pool.len()
    );

    // 2) Keep the KCP streams live across the 220 ms idle reclaim window while
    //    both `WASK`/`WINS` liveness probes (every 25 ms of quiet) and 12-byte
    //    Yamux-Ping/Pong keepalives (write + vectored write + flush) run.
    let ping_hdr = [0u8, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1];
    let pong_hdr = [0u8, 2, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1];
    for _ in 0..2 {
        // 70 ms quiet window triggers >= 2 WASK/WINS probe exchanges per gap.
        tokio::time::sleep(Duration::from_millis(70)).await;
        client_stream.write_all(&ping_hdr).await.unwrap();
        client_stream.flush().await.unwrap();
        let mut rx_ping = [0u8; 12];
        tokio::time::timeout(
            Duration::from_secs(1),
            server_stream.read_exact(&mut rx_ping),
        )
        .await
        .expect("server read 12B ping timeout")
        .expect("server read 12B ping");
        assert_eq!(rx_ping, ping_hdr);

        let n = std::future::poll_fn(|cx| {
            Pin::new(&mut server_stream).poll_write_vectored(
                cx,
                &[IoSlice::new(&pong_hdr[..6]), IoSlice::new(&pong_hdr[6..])],
            )
        })
        .await
        .unwrap();
        assert_eq!(n, 12);
        server_stream.flush().await.unwrap();
        let mut rx_pong = [0u8; 12];
        tokio::time::timeout(
            Duration::from_secs(1),
            client_stream.read_exact(&mut rx_pong),
        )
        .await
        .expect("client read 12B pong timeout")
        .expect("client read 12B pong");
        assert_eq!(rx_pong, pong_hdr);

        let check_no_tiny = |pool: &ArrayQueue<Vec<u8>>| -> bool {
            let mut drained = Vec::with_capacity(pool.len());
            while let Some(buf) = pool.pop() {
                drained.push(buf);
            }
            let ok = drained.iter().all(|b| b.capacity() >= 4096);
            for buf in drained {
                let _ = pool.push(buf);
            }
            ok
        };
        assert!(
            check_no_tiny(&client_handle.chunk_pool),
            "12B keepalive must never insert < 4 KiB buffers into client chunk_pool"
        );
        assert!(
            check_no_tiny(&server_handle.chunk_pool),
            "12B keepalive must never insert < 4 KiB buffers into server chunk_pool"
        );
    }

    // Wait past the remaining idle reclaim budget (70 + 70 + 130 = 270 ms > 220 ms)
    // while WASK/WINS probes continue firing every 25 ms, and verify both
    // chunk_pool and datagram_pool drain.
    tokio::time::sleep(Duration::from_millis(130)).await;
    let drain_deadline = Instant::now() + Duration::from_millis(150);
    loop {
        if client_handle.chunk_pool.is_empty()
            && server_handle.chunk_pool.is_empty()
            && client_handle.datagram_pool.len() <= 1
            && server_handle.datagram_pool.len() <= 1
        {
            break;
        }
        assert!(
            Instant::now() < drain_deadline,
            "live idle KCP pools failed to drain despite probes + 12B keepalives: client(chunk={}, dgram={}), server(chunk={}, dgram={})",
            client_handle.chunk_pool.len(),
            client_handle.datagram_pool.len(),
            server_handle.chunk_pool.len(),
            server_handle.datagram_pool.len()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // 3) Connected KCP streams must remain healthy and relay payload afterward.
    let post_msg = vec![0x5Eu8; 16 * 1024];
    client_stream.write_all(&post_msg).await.unwrap();
    client_stream.flush().await.unwrap();
    let mut post_rx = vec![0u8; 16 * 1024];
    tokio::time::timeout(
        Duration::from_secs(2),
        server_stream.read_exact(&mut post_rx),
    )
    .await
    .expect("post-drain read timeout")
    .expect("post-drain read");
    assert_eq!(post_rx, post_msg);

    drop(client_stream);
    drop(server_stream);
    drop(client_handle);
    drop(server_handle);
    client_task.abort();
    server_task.abort();
}
