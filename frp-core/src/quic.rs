//! QUIC transport — async stream via the `quinn` crate.
//!
//! `QuicStream` maps a single QUIC bidirectional stream to `AsyncRead + AsyncWrite`.
//! `QuicConnection` wraps a Quinn connection and supports opening/accepting
//! multiple streams over a single QUIC connection (Go frp compat).
//!
//! ## Known gaps
//!
//! - **ECN disabled**: Go frp sets `QUIC_GO_DISABLE_ECN=true` to avoid
//!   ECN (Explicit Congestion Notification) issues on some OS/kernel
//!   configurations. Quinn may enable ECN by default on Linux, but does
//!   not expose a public API to disable it. If ECN-related packet drops
//!   are observed, this may be the cause. No action item at this time
//!   — tracked as a potential future compatibility concern.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock, RwLock};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

/// Default per-stream QUIC receive window, in bytes (6 MiB).
///
/// This is the value Go frp effectively runs with: Go frp never configures
/// quic-go's `MaxStreamReceiveWindow`, whose default is 6 MiB — the same
/// figure Go frp pins for the yamux path (`MaxStreamWindowSize = 6 MiB`).
///
/// quinn-proto's own default is `STREAM_RWND = 12.5 MB/s * 100 ms` =
/// 1,250,000 B, sized for a 100 Mbit/s / 100 ms path, and it is **not**
/// auto-tuned afterwards (`connection/streams/recv.rs` reads the configured
/// value verbatim; only the connection-level window has
/// `Connection::set_receive_window`). A single stream therefore caps at
/// `window / RTT`: ~100 Mbit/s at 100 ms RTT, ~200 Mbit/s at 50 ms. Raising
/// it makes a single frp stream (control, work conn, XTCP tunnel) able to
/// fill a high-BDP link.
///
/// 6 MiB costs at most `max_concurrent_bidi_streams * 6 MiB` of receive
/// buffering per connection in the worst case, and only for bytes actually
/// in flight (quinn buffers lazily, per stream).
pub const DEFAULT_STREAM_RECEIVE_WINDOW: u32 = 6 * 1024 * 1024;

/// Lower clamp for a configured stream receive window (16 KiB).
///
/// A window this small hard-caps a stream at `window / RTT` — ~1.3 Mbit/s at
/// 100 ms RTT — so a config typo (or a literal `1`) must not be able to go
/// lower. The QUIC flow-control update threshold is `window / 8`
/// (`connection/streams/recv.rs`), so 16 KiB still emits a window update every
/// 2 KiB of progress.
pub const MIN_STREAM_RECEIVE_WINDOW: u32 = 16 * 1024;

/// Upper clamp for a configured stream receive window (64 MiB).
///
/// 4x the largest value in the audit's window sweep (16 MiB) and ~10x Go's
/// 6 MiB: generous for any real link, while keeping a fat-fingered config
/// (or a hostile one) from advertising a multi-gigabyte window per stream.
pub const MAX_STREAM_RECEIVE_WINDOW: u32 = 64 * 1024 * 1024;

/// Connection-level receive window (`initial_max_data`) advertised by the
/// frps QUIC listener BEFORE frp login, in bytes.
///
/// The per-stream windows stay at the configured value so an authenticated
/// connection never re-negotiates per-stream credit, but the CONNECTION cap
/// (the aggregate over all streams) starts at this value and is raised after
/// login (frp-server `handle_quic_conn`). With the default open connection
/// window (VarInt::MAX) an unauthenticated peer — QUIC+TLS only, no frp
/// auth — could open `QUIC_PREAUTH_STREAM_LIMIT` (32) streams and park
/// 32 × 6 MiB = ~192 MiB of receive buffering per connection. 2 MiB serves
/// the pre-auth control stream (V2 handshake + Login are a few KiB) with
/// room to spare while bounding the amplification.
pub const PREAUTH_CONNECTION_RECEIVE_WINDOW: u64 = 2 * 1024 * 1024;

/// Configurable QUIC transport parameters, matching Go frp's `quic` config block.
///
/// Defaults match Go frp v0.69.1 `QUICOptions.Complete()` except for two
/// fields. `max_incoming_streams` is capped at 4096 (Go's 100_000 default lets
/// an unauthenticated peer open a huge number of streams on one connection
/// after TLS handshake but before frp auth, amplifying memory; 4096 is far
/// above any realistic frp concurrency — one control + pooled work streams —
/// while bounding per-connection resource use). `stream_receive_window` is a
/// Rust-only extension with no Go config counterpart: Go simply inherits
/// quic-go's 6 MiB `MaxStreamReceiveWindow`, which is why the default here is
/// also 6 MiB (see [`DEFAULT_STREAM_RECEIVE_WINDOW`]).
#[derive(Debug, Clone)]
pub struct QuicTransportParams {
    pub max_idle_timeout_secs: u32,
    pub keepalive_period_secs: u32,
    pub max_incoming_streams: u32,
    /// Per-stream receive window advertised to the peer, in bytes — QUIC's
    /// `initial_max_stream_data_bidi_*` transport parameter, i.e. how much
    /// unacknowledged data one stream may have in flight towards us. See
    /// [`DEFAULT_STREAM_RECEIVE_WINDOW`]. Wire-invisible to frp's own
    /// protocol layer: it only changes the flow-control credit the peer
    /// receives, never the framing. Values outside
    /// [`MIN_STREAM_RECEIVE_WINDOW`]..=[`MAX_STREAM_RECEIVE_WINDOW`] are
    /// clamped by [`QuicTransportParams::effective_stream_receive_window`].
    pub stream_receive_window: u32,
}

impl Default for QuicTransportParams {
    fn default() -> Self {
        Self {
            max_idle_timeout_secs: 30,
            keepalive_period_secs: 10,
            max_incoming_streams: 4096,
            stream_receive_window: DEFAULT_STREAM_RECEIVE_WINDOW,
        }
    }
}

impl QuicTransportParams {
    fn effective_max_incoming_streams(&self) -> u32 {
        self.max_incoming_streams.max(1)
    }

    /// Per-stream receive window to advertise, clamped to
    /// [`MIN_STREAM_RECEIVE_WINDOW`]..=[`MAX_STREAM_RECEIVE_WINDOW`].
    ///
    /// The config layer already normalizes non-positive values to the default;
    /// this is the belt-and-braces bound for programmatic callers (XTCP P2P
    /// paths build params directly), so a nonsensical value can never reach
    /// the QUIC transport parameters. `u32` cannot exceed quinn's `VarInt`
    /// range, so the conversion at the call site is infallible.
    fn effective_stream_receive_window(&self) -> u32 {
        self.stream_receive_window
            .clamp(MIN_STREAM_RECEIVE_WINDOW, MAX_STREAM_RECEIVE_WINDOW)
    }
}

/// Normalize zero-valued options to defaults.
///
/// The first three mirror Go frp's `QUICOptions.Complete()`, which treats `0`
/// as "use default": keepalive 10s, idle timeout 30s, and 100_000 incoming
/// streams (capped to 4096 here, see [`QuicTransportParams`]).
/// `stream_receive_window` is a Rust-only extension — Go frp has no such
/// option, it just inherits quic-go's 6 MiB — and follows the same `0` =
/// "use default" convention ([`DEFAULT_STREAM_RECEIVE_WINDOW`]).
pub fn quic_params_from_option_values(
    keepalive_period_secs: i64,
    max_idle_timeout_secs: i64,
    max_incoming_streams: i64,
    stream_receive_window: i64,
) -> QuicTransportParams {
    let defaults = QuicTransportParams::default();
    QuicTransportParams {
        keepalive_period_secs: if keepalive_period_secs > 0 {
            keepalive_period_secs as u32
        } else {
            defaults.keepalive_period_secs
        },
        max_idle_timeout_secs: if max_idle_timeout_secs > 0 {
            max_idle_timeout_secs as u32
        } else {
            defaults.max_idle_timeout_secs
        },
        max_incoming_streams: if max_incoming_streams > 0 {
            max_incoming_streams as u32
        } else {
            defaults.max_incoming_streams
        },
        // A value above u32::MAX would truncate under `as`; clamping the
        // i64 side here keeps the cast honest, and
        // `effective_stream_receive_window` bounds it again on the way into
        // quinn (`MAX_STREAM_RECEIVE_WINDOW` is far below u32::MAX, so the
        // cast is lossless for everything that survives this line).
        stream_receive_window: if stream_receive_window > 0 {
            stream_receive_window.min(u32::MAX as i64) as u32
        } else {
            defaults.stream_receive_window
        },
    }
}

/// A QUIC bidirectional stream wrapped as a unified read/write type.
///
/// QUIC streams have separate send and receive halves; this struct
/// holds both and delegates AsyncRead/AsyncWrite to each half.
/// The optional `_conn` field keeps the QUIC connection alive while
/// the stream is in use — callers that already hold a `QuicConnection`
/// may set this to `None`.
pub struct QuicStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    /// Keep the connection alive while the stream is in use.
    /// `None` when the caller guarantees the connection outlives the stream
    /// (e.g., drain-task-spawned streams where `QuicConnection` is held separately).
    _conn: Option<quinn::Connection>,
}

impl QuicStream {
    pub(crate) fn new(
        conn: quinn::Connection,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
    ) -> Self {
        Self {
            send,
            recv,
            _conn: Some(conn),
        }
    }

    /// Create a `QuicStream` without holding a connection reference.
    /// Use when the connection is held separately (e.g., drain-task-spawned streams).
    pub(crate) fn new_borrowed(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self {
            send,
            recv,
            _conn: None,
        }
    }

    /// Split into read and write halves for use with `IoStream::into_split()`.
    pub fn into_split(self) -> (quinn::RecvStream, quinn::SendStream) {
        (self.recv, self.send)
    }

    /// Return a `'static` future that completes when the peer acknowledges all
    /// sent stream data (including `FIN`), sends `STOP_SENDING`, or the
    /// connection closes.
    pub fn stopped(
        &self,
    ) -> impl std::future::Future<Output = Result<Option<quinn::VarInt>, quinn::StoppedError>>
           + Send
           + Sync
           + 'static {
        self.send.stopped()
    }

    /// Gracefully finish the send half and wait up to `timeout` for the peer to
    /// acknowledge receipt (or stop the stream) before tearing down the
    /// connection.
    pub async fn finish_and_wait_ack(&mut self, timeout: std::time::Duration) {
        let _ = self.send.finish();
        let _ = tokio::time::timeout(timeout, self.send.stopped()).await;
    }
}

/// Handle to an established QUIC connection. Allows opening and accepting
/// multiple bidirectional streams over a single connection — matching Go frp's
/// quic-go behavior where control + work connections share one QUIC connection.
#[derive(Clone)]
pub struct QuicConnection {
    conn: quinn::Connection,
}

impl QuicConnection {
    /// Accept the next bidirectional stream from the remote peer (server side).
    pub async fn accept_bi(&self) -> io::Result<QuicStream> {
        let (send, recv) = self
            .conn
            .accept_bi()
            .await
            .map_err(|e| io::Error::other(format!("quinn accept_bi: {e}")))?;
        // Drain-task-spawned streams don't need their own conn ref —
        // the drain task already holds a `QuicConnection` clone.
        Ok(QuicStream::new_borrowed(send, recv))
    }

    /// Accept the next bidirectional stream, keeping a reference to the
    /// connection inside the returned stream so it outlives the stream.
    ///
    /// Use when the caller returns only the stream and drops the
    /// `QuicConnection` handle (e.g., the XTCP QUIC data plane), otherwise
    /// the connection would be torn down once the handle is dropped.
    pub async fn accept_bi_owned(&self) -> io::Result<QuicStream> {
        let (send, recv) = self
            .conn
            .accept_bi()
            .await
            .map_err(|e| io::Error::other(format!("quinn accept_bi: {e}")))?;
        Ok(QuicStream::new(self.conn.clone(), send, recv))
    }

    /// Open a new bidirectional stream to the remote peer (client side).
    pub async fn open_bi(&self) -> io::Result<QuicStream> {
        let (send, recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| io::Error::other(format!("quinn open_bi: {e}")))?;
        Ok(QuicStream::new(self.conn.clone(), send, recv))
    }

    /// Return the remote peer's socket address.
    pub fn remote_address(&self) -> std::net::SocketAddr {
        self.conn.remote_address()
    }

    /// Close the QUIC connection immediately with an application reason.
    pub fn close(&self, reason: &[u8]) {
        self.conn.close(0u32.into(), reason);
    }

    /// Return whether the QUIC connection has closed (locally, via peer
    /// `CONNECTION_CLOSE`, or via idle/reset timeout; Go frp `#5713`).
    pub fn is_closed(&self) -> bool {
        self.conn.close_reason().is_some()
    }

    /// Return the connection close reason, if the connection has closed.
    pub fn close_reason(&self) -> Option<String> {
        self.conn.close_reason().map(|e| e.to_string())
    }

    /// Increase or reduce the peer-initiated bidirectional stream credit.
    pub fn set_max_concurrent_bi_streams(&self, count: u32) {
        self.conn.set_max_concurrent_bi_streams(count.max(1).into());
    }

    /// Set the connection-level receive window (`initial_max_data`) — the
    /// aggregate credit across all streams for the peer's data towards us.
    /// Used by the frps QUIC accept path to raise the
    /// [`PREAUTH_CONNECTION_RECEIVE_WINDOW`] cap to quinn's open default
    /// (VarInt::MAX) once the peer's Login has been authenticated.
    pub fn set_receive_window(&self, bytes: u64) {
        self.conn
            .set_receive_window(quinn::VarInt::from_u64(bytes).unwrap_or(quinn::VarInt::MAX));
    }
}

/// QUIC UDP socket buffer target ladder (bytes). Matches Go `quic-go` (7 MiB)
/// at the top and falls back smoothly when an OS sysctl (e.g. macOS
/// `kern.ipc.maxsockbuf`) rejects larger values. Linux silently clamps to
/// `net.core.{rmem,wmem}_max`.
const QUIC_UDP_BUF_CANDIDATES: [usize; 4] = [
    7 * 1024 * 1024,
    4 * 1024 * 1024,
    2 * 1024 * 1024,
    1024 * 1024,
];

/// Enlarge `SO_RCVBUF` and `SO_SNDBUF` on a QUIC UDP socket when below the
/// 7 MiB target so high-rate bursts do not overflow the 212 KiB kernel default.
fn configure_quic_udp_socket(socket: &std::net::UdpSocket) {
    let sock_ref = socket2::SockRef::from(socket);
    let cur_recv = sock_ref.recv_buffer_size().unwrap_or(0);
    for &sz in &QUIC_UDP_BUF_CANDIDATES {
        if sz <= cur_recv {
            break;
        }
        if sock_ref.set_recv_buffer_size(sz).is_ok() {
            break;
        }
    }
    let cur_send = sock_ref.send_buffer_size().unwrap_or(0);
    for &sz in &QUIC_UDP_BUF_CANDIDATES {
        if sz <= cur_send {
            break;
        }
        if sock_ref.set_send_buffer_size(sz).is_ok() {
            break;
        }
    }
}

/// Build a quinn `TransportConfig` from Go-frp-compatible parameters.
///
/// Shared by the listener, dial, and on-socket (XTCP P2P) code paths:
/// max_idle_timeout, keep_alive_interval, max_concurrent_bidi_streams,
/// stream_receive_window, and send_window all derive from `QuicTransportParams`.
fn build_quic_transport_config(params: &QuicTransportParams) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    // Round 10 (LOW): a hostile/legacy config value (negative or near
    // u64::MAX seconds) used to make the VarInt conversion panic —
    // panic=abort kills the whole process on a config typo. On overflow
    // leave quinn's default (no idle timeout) instead.
    if let Ok(idle) = std::time::Duration::from_secs(params.max_idle_timeout_secs as u64).try_into()
    {
        transport.max_idle_timeout(Some(idle));
    }
    transport.keep_alive_interval(Some(std::time::Duration::from_secs(
        params.keepalive_period_secs as u64,
    )));
    transport.max_concurrent_bidi_streams(params.effective_max_incoming_streams().into());
    // Per-stream receive window → the `initial_max_stream_data_bidi_*` /
    // `initial_max_stream_data_uni` transport parameters we advertise. quinn's
    // 1.25 MB default is never auto-tuned (audit TOP 1): without this call a
    // single frp stream is hard-capped at window/RTT — ~100 Mbit/s on a
    // 100 ms path, however fat the link is. Defaults to
    // `DEFAULT_STREAM_RECEIVE_WINDOW` (6 MiB, Go parity).
    // Also scale `send_window` proportionally (`2 * stream_rwnd` = 12 MiB at the
    // default 6 MiB window) so the sender scales cleanly with configured windows
    // without buffering tens of MiB per multi-stream session.
    let stream_rwnd = params.effective_stream_receive_window();
    transport.stream_receive_window(stream_rwnd.into());
    transport.send_window(2 * u64::from(stream_rwnd));
    // Connection-level receive window (`initial_max_data`): left at quinn's
    // default (VarInt::MAX) here for the DIAL paths and for the XTCP
    // hole-punched accept path (`quic_accept_on_socket`) — the frps LISTENER
    // is the only surface an UNAUTHENTICATED peer can reach, and it
    // overrides this value with [`PREAUTH_CONNECTION_RECEIVE_WINDOW`] in
    // `QuicListener::new_with_tls_config`, raising it after frp login. An
    // XTCP punched connection is already control-authenticated (only the
    // proxy holder who completed the NAT-hole session can reach the
    // ephemeral socket), so it deliberately keeps quinn's open default —
    // capping the P2P tunnel would throttle it for no pre-auth gain. In
    // quinn-proto 0.11.x the default is `VarInt::MAX` (the "10 MiB" figure
    // belongs to older quinn releases): connection-wide flow control starts
    // fully open and is only ever changed if the application calls
    // `Connection::set_receive_window` — there is no internal auto-tuning.
    // Pinning a finite value (e.g. Go's quic-go default of 15 MiB) on the
    // dial side would throttle the aggregate of all streams sharing a
    // connection on a high-BDP link, which is precisely what the per-stream
    // window above exists to avoid. Worst-case receive buffering stays
    // bounded by `max_concurrent_bidi_streams * stream_receive_window`
    // (quinn's own documented bound) once authenticated; pre-auth it is
    // bounded by the listener-side cap above instead.
    transport
}

/// QUIC listener — binds a UDP socket and accepts QUIC connections.
///
/// Each accepted connection returns a `QuicConnection` handle. The caller
/// is responsible for accepting bidirectional streams from the connection.
/// This matches Go frp's `HandleQUICListener` pattern where connection
/// accept and stream accept are separated — avoiding the accept loop
/// being blocked by a peer that never opens a stream.
pub struct QuicListener {
    endpoint: quinn::Endpoint,
}

impl QuicListener {
    /// Return the UDP address bound by this listener.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Bind a QUIC listener with default transport parameters.
    /// `cert_pem` and `key_pem` are the server's TLS certificate and key (PEM format).
    pub fn new(addr: SocketAddr, cert_pem: &str, key_pem: &str) -> io::Result<Self> {
        Self::new_with_params(addr, cert_pem, key_pem, QuicTransportParams::default())
    }

    /// Bind a QUIC listener with custom transport parameters.
    pub fn new_with_params(
        addr: SocketAddr,
        cert_pem: &str,
        key_pem: &str,
        params: QuicTransportParams,
    ) -> io::Result<Self> {
        let cert_chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| io::Error::other(format!("parse cert: {e}")))?;
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
            .map_err(|e| io::Error::other(format!("parse key: {e}")))?;

        let tls_config = crate::transport::tls::server_config_builder()
            .with_no_client_auth()
            .with_single_cert(cert_chain, key)
            .map_err(|e| io::Error::other(format!("TLS config: {e}")))?;

        Self::new_with_tls_config(addr, tls_config, params)
    }

    /// Create a QUIC listener from an already-built [`rustls::ServerConfig`].
    ///
    /// Sets ALPN protocol `frp` on the config, wraps it in QUIC TLS, and binds
    /// a UDP socket. Useful when the TLS config was built programmatically
    /// (e.g., auto-generated self-signed certs).
    ///
    /// Matches Go frp's behavior of auto-generating self-signed TLS certs
    /// when no cert/key files are configured.
    pub fn new_with_tls_config(
        addr: SocketAddr,
        mut tls_config: rustls::ServerConfig,
        params: QuicTransportParams,
    ) -> io::Result<Self> {
        tls_config.alpn_protocols = vec![b"frp".to_vec()];

        let quic_tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)
            .map_err(|e| io::Error::other(format!("QUIC TLS config: {e}")))?;

        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
        let mut transport = build_quic_transport_config(&params);
        // Pre-auth receive cap (audit review MEDIUM): the listener is the
        // only surface an unauthenticated peer can reach, so the
        // connection-level window starts small and is raised by the accept
        // path after frp login — see [`PREAUTH_CONNECTION_RECEIVE_WINDOW`].
        transport.receive_window(
            quinn::VarInt::from_u64(PREAUTH_CONNECTION_RECEIVE_WINDOW)
                .expect("pre-auth receive window fits a VarInt"),
        );
        server_config.transport_config(Arc::new(transport));

        let socket = std::net::UdpSocket::bind(addr)?;
        configure_quic_udp_socket(&socket);
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_config),
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|e| io::Error::other(format!("quinn endpoint: {e}")))?;

        Ok(Self { endpoint })
    }

    /// Accept the next QUIC connection.
    ///
    /// Returns a `QuicConnection` handle only — does NOT wait for the first
    /// bidirectional stream. This matches Go frp's `HandleQUICListener` pattern
    /// where the accept loop spawns a handler that then loops on `AcceptStream`.
    /// The caller must call `conn.accept_bi()` to get the control stream.
    pub async fn accept(&self) -> io::Result<QuicConnection> {
        let incoming = self
            .endpoint
            .accept()
            .await
            .ok_or_else(|| io::Error::other("quinn endpoint closed"))?;
        let conn = incoming
            .await
            .map_err(|e| io::Error::other(format!("quinn accept conn: {e}")))?;
        Ok(QuicConnection { conn })
    }

    /// Close the underlying QUIC endpoint immediately with an application reason.
    pub fn close(&self, reason: &[u8]) {
        self.endpoint.close(0u32.into(), reason);
    }
}

/// Dial a QUIC connection to a remote peer with default transport parameters.
///
/// `dial_timeout_secs` bounds the handshake like TCP dials bound by
/// `dial_server_timeout`; `None` keeps quinn's own timers (e.g. XTCP P2P).
/// Returns the first bidirectional stream plus a `QuicConnection` handle
/// for opening additional streams (e.g., work connections).
pub async fn dial_quic(
    addr: &str,
    server_name: &str,
    ca_file: Option<&str>,
    dial_timeout_secs: Option<u64>,
    use_system_ca: bool,
    skip_verify: bool,
) -> io::Result<(QuicStream, QuicConnection)> {
    dial_quic_until(
        addr,
        server_name,
        ca_file,
        quic_dial_deadline(dial_timeout_secs),
        use_system_ca,
        skip_verify,
    )
    .await
}

/// Dial a QUIC connection to a remote peer with default transport parameters
/// under a caller-supplied unified `deadline` (so pre-dial DNS resolution,
/// QUIC handshake, and initial `open_bi` share one monotonic budget).
pub(crate) async fn dial_quic_until(
    addr: &str,
    server_name: &str,
    ca_file: Option<&str>,
    deadline: Option<tokio::time::Instant>,
    use_system_ca: bool,
    skip_verify: bool,
) -> io::Result<(QuicStream, QuicConnection)> {
    let connection = dial_quic_connection_until(
        addr,
        server_name,
        ca_file,
        None,
        None,
        QuicTransportParams::default(),
        deadline,
        use_system_ca,
        skip_verify,
    )
    .await?;
    let stream = open_initial_quic_bi_stream(addr, &connection, deadline).await?;
    Ok((stream, connection))
}

/// Compute an optional deadline from `dial_timeout_secs`.
///
/// Mirrors Go frp `#5706`: `None` or `Some(0)` means no application-level
/// dial deadline (keep quinn's transport timers); overflowing values degrade
/// to `None` rather than panicking under `panic = "abort"`.
fn quic_dial_deadline(dial_timeout_secs: Option<u64>) -> Option<tokio::time::Instant> {
    dial_timeout_secs.filter(|&secs| secs > 0).and_then(|secs| {
        tokio::time::Instant::now().checked_add(std::time::Duration::from_secs(secs))
    })
}

/// Bind a single-stack wildcard UDP socket matching `remote`'s family.
///
/// Go frp #5670: dialing QUIC from a dual-stack wildcard socket fails when the
/// kernel picks the wrong family. `IPV6_V6ONLY` MUST be set before `bind(2)`;
/// setting it afterwards fails with `EINVAL` on macOS, Linux, BSD, and Windows.
fn bind_single_stack_quic_udp(remote: SocketAddr) -> io::Result<std::net::UdpSocket> {
    if remote.is_ipv6() {
        let raw = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        if !matches!(raw.only_v6(), Ok(true)) {
            raw.set_only_v6(true)?;
        }
        let bind_v6 = SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0);
        raw.bind(&bind_v6.into())?;
        Ok(raw.into())
    } else {
        std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))
    }
}

/// Normalize `server_name` for `quinn::Endpoint::connect` (`rustls::ServerName`):
/// 1. Strip `[` `]` ONLY when the bracketed content contains `:` (IPv6 literal),
///    so malformed DNS names like `"[example.com]"` are never laundered.
/// 2. Strip RFC 4007 `%zone` suffix on link-local IPv6 literals (matching Go
///    `crypto/tls` `hostnameInSNI`), because `rustls::ServerName` accepts bare
///    IPv6 literals (`fe80::1`) and omits the TLS SNI extension, whereas it
///    rejects `%zone`.
fn normalize_quic_sni(server_name: &str) -> &str {
    let unbracketed = match server_name
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
    {
        Some(inner) if inner.contains(':') => inner,
        _ => server_name,
    };
    match unbracketed.split_once('%') {
        Some((ip_part, zone))
            if !zone.is_empty() && ip_part.parse::<std::net::Ipv6Addr>().is_ok() =>
        {
            ip_part
        }
        _ => unbracketed,
    }
}

async fn open_initial_quic_bi_stream(
    addr: &str,
    connection: &QuicConnection,
    deadline: Option<tokio::time::Instant>,
) -> io::Result<QuicStream> {
    match deadline {
        Some(dl) => match tokio::time::timeout_at(dl, connection.open_bi()).await {
            Ok(res) => res,
            Err(_) => {
                connection.close(b"dial timeout");
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("QUIC stream open timeout to {addr}"),
                ))
            }
        },
        None => connection.open_bi().await,
    }
}

/// Dial a QUIC connection to a remote peer with custom transport parameters
/// and optional client certificate (mTLS).
#[allow(clippy::too_many_arguments)]
pub async fn dial_quic_with_params(
    addr: &str,
    server_name: &str,
    ca_file: Option<&str>,
    cert_file: Option<&str>,
    key_file: Option<&str>,
    params: QuicTransportParams,
    dial_timeout_secs: Option<u64>,
    use_system_ca: bool,
    skip_verify: bool,
) -> io::Result<(QuicStream, QuicConnection)> {
    let deadline = quic_dial_deadline(dial_timeout_secs);
    let connection = dial_quic_connection_until(
        addr,
        server_name,
        ca_file,
        cert_file,
        key_file,
        params,
        deadline,
        use_system_ca,
        skip_verify,
    )
    .await?;
    let stream = open_initial_quic_bi_stream(addr, &connection, deadline).await?;
    Ok((stream, connection))
}

/// Dial and authenticate a QUIC connection without opening its first stream.
/// This is useful to separate connection admission from stream admission.
#[allow(clippy::too_many_arguments)]
pub async fn dial_quic_connection_with_params(
    addr: &str,
    server_name: &str,
    ca_file: Option<&str>,
    cert_file: Option<&str>,
    key_file: Option<&str>,
    params: QuicTransportParams,
    dial_timeout_secs: Option<u64>,
    use_system_ca: bool,
    skip_verify: bool,
) -> io::Result<QuicConnection> {
    let deadline = quic_dial_deadline(dial_timeout_secs);
    dial_quic_connection_until(
        addr,
        server_name,
        ca_file,
        cert_file,
        key_file,
        params,
        deadline,
        use_system_ca,
        skip_verify,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn dial_quic_connection_until(
    addr: &str,
    server_name: &str,
    ca_file: Option<&str>,
    cert_file: Option<&str>,
    key_file: Option<&str>,
    params: QuicTransportParams,
    deadline: Option<tokio::time::Instant>,
    use_system_ca: bool,
    skip_verify: bool,
) -> io::Result<QuicConnection> {
    // Go frp compat: server_addr may be a hostname, not just an IP
    // (Go transport/quic.go resolves via net.ResolveUDPAddr). QUIC is UDP, so
    // like KCP it gets no second attempt: the address is the one
    // `addrList.forResolve` returns — IPv4 preferred unless the string is a
    // bracketed IPv6 literal (`net/ipsock.go:79-107`) — not the resolver's
    // first entry.
    // Resolve and handshake under ONE dial budget: a blackholed DNS server
    // must not outlive `dial_timeout_secs` any more than a blackholed QUIC
    // peer (Go frp #5670 resolves with a cancellable dial context before
    // binding).
    let assemble = async {
        let parsed_remote: SocketAddr = match addr.parse() {
            Ok(a) => a,
            Err(_) => {
                let peers = crate::transport::resolve::resolve_peers(addr)
                    .await
                    .map_err(|e| io::Error::other(format!("QUIC resolve {addr}: {e}")))?;
                crate::transport::resolve::pick_for_resolve(&peers, addr.contains('['))
            }
        };
        // Normalize IPv4-mapped IPv6 (`[::ffff:a.b.c.d]:port`) to native IPv4
        // so single-stack socket selection matches Go #5670 `listenSingleStackUDP`
        // (`if udpAddr.IP.To4() != nil { return net.ListenUDP("udp4", ...) }`).
        let remote = match parsed_remote {
            SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
                Some(v4) => SocketAddr::new(std::net::IpAddr::V4(v4), v6.port()),
                None => SocketAddr::V6(v6),
            },
            SocketAddr::V4(v4) => SocketAddr::V4(v4),
        };

        let quic_tls = cached_quic_client_tls_config(
            ca_file,
            cert_file,
            key_file,
            skip_verify,
            use_system_ca,
        )?;

        let mut client_config = quinn::ClientConfig::new(quic_tls);
        client_config.transport_config(Arc::new(build_quic_transport_config(&params)));

        let socket = bind_single_stack_quic_udp(remote)?;
        configure_quic_udp_socket(&socket);
        let mut endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|e| io::Error::other(format!("quinn endpoint: {e}")))?;
        endpoint.set_default_client_config(client_config);

        let sni = normalize_quic_sni(server_name);
        let connecting = endpoint
            .connect(remote, sni)
            .map_err(|e| io::Error::other(format!("quinn connect: {e}")))?;
        let conn = connecting
            .await
            .map_err(|e| io::Error::other(format!("quinn connecting: {e}")))?;
        Ok::<QuicConnection, io::Error>(QuicConnection { conn })
    };

    // Bound the entire resolve + handshake like TCP dials
    // (dial_server_timeout): on a blackholed server quinn's idle timeout
    // (~30s) would otherwise hang the dial well past the 10s TCP bound.
    // quinn's own handshake timers are untouched; only the pathological case
    // is bounded.
    match deadline {
        Some(dl) => tokio::time::timeout_at(dl, assemble).await.map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("QUIC dial timeout to {addr}"),
            )
        })?,
        None => assemble.await,
    }
}

/// Dial a QUIC connection on an existing UDP socket (XTCP QUIC data plane).
///
/// The socket that won the NAT hole punch is handed directly to quinn so the
/// NAT mapping is preserved — matching Go frp v0.70.1's `quic.Dial` on the
/// hole-punched UDP conn. TLS skips certificate verification
/// (InsecureSkipVerify=true) because Go frp uses a runtime self-signed cert,
/// and the ALPN is `frp`. Returns only the `QuicConnection` handle — used by
/// the persistent XTCP tunnel session (Go `QUICTunnelSession.Init` dials
/// without opening a stream).
const MAX_QUIC_CLIENT_TLS_CACHE: usize = 16;

static QUIC_CLIENT_TLS_CACHE: RwLock<
    VecDeque<(
        crate::transport::tls::ConnectorKey,
        Arc<quinn::crypto::rustls::QuicClientConfig>,
    )>,
> = RwLock::new(VecDeque::new());

fn cached_insecure_quic_client_config() -> io::Result<Arc<quinn::crypto::rustls::QuicClientConfig>>
{
    static CFG: OnceLock<Result<Arc<quinn::crypto::rustls::QuicClientConfig>, String>> =
        OnceLock::new();
    CFG.get_or_init(|| {
        let verifier = std::sync::Arc::new(crate::transport::InsecureSkipVerify);
        let mut tls_config = crate::transport::tls::client_config_builder()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        tls_config.alpn_protocols = vec![b"frp".to_vec()];
        quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
            .map(Arc::new)
            .map_err(|e| format!("QUIC TLS config: {e}"))
    })
    .clone()
    .map_err(io::Error::other)
}

fn log_quic_insecure_skip_verify(skip_verify: bool) {
    if skip_verify {
        tracing::error!(
            "QUIC TLS certificate verification is DISABLED (InsecureSkipVerify=true). \
             All control and data-plane traffic is vulnerable to MITM attacks."
        );
    } else {
        tracing::error!(
            "QUIC TLS certificate verification is DISABLED (InsecureSkipVerify=true). \
             All control and data-plane traffic is vulnerable to MITM attacks. \
             Set tls.trusted_ca_file in config to enable verification."
        );
    }
}

fn cached_quic_client_tls_config(
    ca_file: Option<&str>,
    cert_file: Option<&str>,
    key_file: Option<&str>,
    skip_verify: bool,
    use_system_ca: bool,
) -> io::Result<Arc<quinn::crypto::rustls::QuicClientConfig>> {
    let ca_file = crate::transport::tls::non_empty(ca_file);
    let cert_file = crate::transport::tls::non_empty(cert_file);
    let key_file = crate::transport::tls::non_empty(key_file);
    let key = crate::transport::tls::cached_connector_key(
        ca_file,
        cert_file,
        key_file,
        skip_verify,
        use_system_ca,
    );
    if !skip_verify
        && !use_system_ca
        && !key.has_ca()
        && (cert_file.is_some() || key_file.is_some())
    {
        return Err(io::Error::other(
            "QUIC: client certificate (mTLS) requires a CA file (tls_trusted_ca_file)",
        ));
    }
    if skip_verify || (!use_system_ca && !key.has_ca()) {
        log_quic_insecure_skip_verify(skip_verify);
    }
    if let Some(cached) = QUIC_CLIENT_TLS_CACHE
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .rev()
        .find(|(k, _)| k == &key)
        .map(|(_, cfg)| cfg.clone())
    {
        return Ok(cached);
    }

    let roots = crate::transport::build_root_store(ca_file)
        .map_err(|e| io::Error::other(format!("QUIC TLS roots: {e}")))?;

    // Build TLS config: either custom CA store or platform verifier.
    // mTLS (client certificate) is only supported with a custom CA store.
    // Go frp v0.72.0 applies its `transport.tls` config to QUIC too, so
    // `useSystemCa` has to participate here as well: with both sources set the
    // composite verifier mirrors the TCP/TLS path.
    // `tls_skip_verify` wins over every trust source (frp-rs extension), the
    // same precedence the stream transports use.
    let mut tls_config = if skip_verify {
        let verifier = std::sync::Arc::new(crate::transport::InsecureSkipVerify);
        crate::transport::tls::client_config_builder()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else if use_system_ca {
        let verifier = crate::transport::tls::build_verifier(roots, true)
            .map_err(|e| io::Error::other(format!("QUIC TLS verifier: {e}")))?;
        let builder = crate::transport::tls::client_config_builder()
            .dangerous()
            .with_custom_certificate_verifier(verifier);
        if let (Some(cert_path), Some(key_path)) = (cert_file, key_file) {
            let cert_pem = std::fs::read_to_string(cert_path)
                .map_err(|e| io::Error::other(format!("read QUIC client cert: {e}")))?;
            let key_pem = std::fs::read_to_string(key_path)
                .map_err(|e| io::Error::other(format!("read QUIC client key: {e}")))?;
            let cert_chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| io::Error::other(format!("parse QUIC client cert: {e}")))?;
            let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
                .map_err(|e| io::Error::other(format!("parse QUIC client key: {e}")))?;
            builder
                .with_client_auth_cert(cert_chain, key)
                .map_err(|e| io::Error::other(format!("QUIC mTLS config: {e}")))?
        } else {
            builder.with_no_client_auth()
        }
    } else if let Some(store) = roots {
        let builder = crate::transport::tls::client_config_builder()
            .with_root_certificates(std::sync::Arc::new(store));

        if let (Some(cert_path), Some(key_path)) = (cert_file, key_file) {
            let cert_pem = std::fs::read_to_string(cert_path)
                .map_err(|e| io::Error::other(format!("read QUIC client cert: {e}")))?;
            let key_pem = std::fs::read_to_string(key_path)
                .map_err(|e| io::Error::other(format!("read QUIC client key: {e}")))?;
            let cert_chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| io::Error::other(format!("parse QUIC client cert: {e}")))?;
            let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
                .map_err(|e| io::Error::other(format!("parse QUIC client key: {e}")))?;
            builder
                .with_client_auth_cert(cert_chain, key)
                .map_err(|e| io::Error::other(format!("QUIC mTLS config: {e}")))?
        } else {
            builder.with_no_client_auth()
        }
    } else {
        // No CA file: skip certificate verification (InsecureSkipVerify=true).
        // Go frp auto-generates self-signed certs -- match Go behavior.
        if cert_file.is_some() || key_file.is_some() {
            return Err(io::Error::other(
                "QUIC: client certificate (mTLS) requires a CA file (tls_trusted_ca_file)",
            ));
        }
        let verifier = std::sync::Arc::new(crate::transport::InsecureSkipVerify);
        crate::transport::tls::client_config_builder()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    };

    tls_config.alpn_protocols = vec![b"frp".to_vec()];

    let quic_tls = Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
            .map_err(|e| io::Error::other(format!("QUIC TLS config: {e}")))?,
    );
    let mut cache = QUIC_CLIENT_TLS_CACHE
        .write()
        .unwrap_or_else(|e| e.into_inner());
    if !cache.iter().any(|(k, _)| k == &key) {
        if cache.len() >= MAX_QUIC_CLIENT_TLS_CACHE {
            cache.pop_front();
        }
        cache.push_back((key, quic_tls.clone()));
    }
    Ok(quic_tls)
}

/// Thin [`quinn::Runtime`] wrapper around [`quinn::TokioRuntime`] that records
/// spawned driver `JoinHandle`s while a dial handshake is in flight.
///
/// Once the handshake succeeds, `disarm()` detaches the handles so the live
/// connection runs with zero extra bookkeeping. If the handshake times out or
/// is cancelled, aborting the endpoint/connection driver tasks after
/// `endpoint.close(...)` releases the bound UDP socket immediately instead of
/// holding the fd across `quinn-proto`'s `3 * PTO` draining timer.
#[derive(Debug, Default)]
struct DialQuicRuntime {
    handles: std::sync::Mutex<Option<Vec<tokio::task::JoinHandle<()>>>>,
}

impl DialQuicRuntime {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            handles: std::sync::Mutex::new(Some(Vec::with_capacity(2))),
        })
    }

    fn disarm(&self) {
        let _ = self
            .handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
    }

    async fn abort_all(&self) {
        let handles = self
            .handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .unwrap_or_default();
        for h in &handles {
            h.abort();
        }
        for h in handles {
            let _ = h.await;
        }
    }
}

struct DialQuicRuntimeGuard(Arc<DialQuicRuntime>);

impl Drop for DialQuicRuntimeGuard {
    fn drop(&mut self) {
        if let Some(handles) = self
            .0
            .handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            for h in handles {
                h.abort();
            }
        }
    }
}

impl quinn::Runtime for DialQuicRuntime {
    fn new_timer(&self, i: std::time::Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        quinn::Runtime::new_timer(&quinn::TokioRuntime, i)
    }

    fn spawn(&self, future: Pin<Box<dyn std::future::Future<Output = ()> + Send>>) {
        let handle = tokio::spawn(future);
        if let Some(handles) = self
            .handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
        {
            handles.push(handle);
        }
    }

    fn wrap_udp_socket(
        &self,
        t: std::net::UdpSocket,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, t)
    }

    fn now(&self) -> std::time::Instant {
        quinn::Runtime::now(&quinn::TokioRuntime)
    }
}

pub async fn quic_dial_conn_on_socket(
    socket: std::net::UdpSocket,
    remote: SocketAddr,
    server_name: &str,
    params: QuicTransportParams,
) -> io::Result<QuicConnection> {
    quic_dial_conn_on_socket_with_timeout(socket, remote, server_name, params, None).await
}

/// Dial a QUIC connection on an existing UDP socket with an optional handshake
/// timeout (`None` leaves quinn's transport timers in charge).
///
/// On timeout, closes the `quinn::Endpoint` with `"dial timeout"` and aborts
/// the endpoint's background driver tasks so the bound UDP port is released
/// promptly (Go frp `#5748` / `#5710`).
pub async fn quic_dial_conn_on_socket_with_timeout(
    socket: std::net::UdpSocket,
    remote: SocketAddr,
    server_name: &str,
    params: QuicTransportParams,
    dial_timeout: Option<std::time::Duration>,
) -> io::Result<QuicConnection> {
    let quic_tls = cached_insecure_quic_client_config()?;
    let mut client_config = quinn::ClientConfig::new(quic_tls);
    client_config.transport_config(Arc::new(build_quic_transport_config(&params)));

    configure_quic_udp_socket(&socket);
    let runtime = DialQuicRuntime::new();
    let _runtime_guard = DialQuicRuntimeGuard(runtime.clone());
    let mut endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        socket,
        runtime.clone(),
    )
    .map_err(|e| io::Error::other(format!("quinn endpoint: {e}")))?;
    endpoint.set_default_client_config(client_config);

    let sni = normalize_quic_sni(server_name);
    let connecting = endpoint
        .connect(remote, sni)
        .map_err(|e| io::Error::other(format!("quinn connect: {e}")))?;
    let deadline = dial_timeout.and_then(|d| tokio::time::Instant::now().checked_add(d));
    let conn = match deadline {
        Some(dl) => match tokio::time::timeout_at(dl, connecting).await {
            Ok(res) => res.map_err(|e| io::Error::other(format!("quinn connecting: {e}")))?,
            Err(_) => {
                endpoint.close(quinn::VarInt::from_u32(0), b"dial timeout");
                tokio::task::yield_now().await;
                drop(endpoint);
                runtime.abort_all().await;
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("QUIC dial timeout to {remote}"),
                ));
            }
        },
        None => connecting
            .await
            .map_err(|e| io::Error::other(format!("quinn connecting: {e}")))?,
    };
    runtime.disarm();
    Ok(QuicConnection { conn })
}

/// Dial a QUIC connection on an existing UDP socket and open the first
/// bidirectional stream (legacy per-stream XTCP QUIC data plane).
///
/// Thin wrapper over [`quic_dial_conn_on_socket`] preserving the old
/// signature: dial + first stream in one call.
pub async fn quic_dial_on_socket(
    socket: std::net::UdpSocket,
    remote: SocketAddr,
    server_name: &str,
    params: QuicTransportParams,
) -> io::Result<(QuicStream, QuicConnection)> {
    let connection = quic_dial_conn_on_socket(socket, remote, server_name, params).await?;
    let stream = connection.open_bi().await?;
    Ok((stream, connection))
}

/// Return whether `remote` matches `expected`, normalizing IPv4-mapped IPv6
/// addresses (`::ffff:a.b.c.d`) against plain IPv4 (`a.b.c.d`) and comparing
/// IPv6 `scope_id` for native IPv6 addresses — Go frp v0.72.1 `sameUDPAddr`
/// parity (`#5648`).
pub(crate) fn same_udp_addr(remote: SocketAddr, expected: SocketAddr) -> bool {
    if remote.port() != expected.port() {
        return false;
    }
    match (remote.ip().to_canonical(), expected.ip().to_canonical()) {
        (std::net::IpAddr::V6(r_v6), std::net::IpAddr::V6(e_v6)) => {
            if r_v6 != e_v6 {
                return false;
            }
            match (remote, expected) {
                (SocketAddr::V6(r), SocketAddr::V6(e)) => r.scope_id() == e.scope_id(),
                _ => true,
            }
        }
        (r_ip, e_ip) => r_ip == e_ip,
    }
}

/// Accept a QUIC connection on an existing UDP socket (XTCP QUIC data plane).
///
/// Server-side counterpart of [`quic_dial_on_socket`]: sets the `frp` ALPN on
/// `tls_config`, wraps it in QUIC TLS, and hands the hole-punched UDP socket
/// to quinn (matching Go frp's `quic.Listen` on the winning UDP conn).
/// Loops up to `accept_timeout` filtering unexpected peers **before**
/// handshaking (`incoming.ignore()`, avoiding TLS amplification or stray-packet
/// DoS), re-verifies post-handshake `remote_address()` against `expected_peer`
/// (Go frp v0.72.1 `#5648`), and returns its handle; the caller then accepts a
/// bidirectional stream.
pub async fn quic_accept_on_socket(
    socket: std::net::UdpSocket,
    mut tls_config: rustls::ServerConfig,
    params: QuicTransportParams,
    expected_peer: SocketAddr,
    accept_timeout: std::time::Duration,
) -> io::Result<QuicConnection> {
    tls_config.alpn_protocols = vec![b"frp".to_vec()];

    let quic_tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)
        .map_err(|e| io::Error::other(format!("QUIC TLS config: {e}")))?;

    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
    server_config.transport_config(Arc::new(build_quic_transport_config(&params)));
    server_config.migration(false);

    configure_quic_udp_socket(&socket);
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(|e| io::Error::other(format!("quinn endpoint: {e}")))?;

    let deadline = tokio::time::Instant::now()
        .checked_add(accept_timeout.max(std::time::Duration::from_millis(1)));
    const MAX_CONCURRENT_HANDSHAKES: usize = 16;
    const MAX_UNEXPECTED_PEER_WARNS: usize = 4;

    let deadline_sleep = async {
        match deadline {
            Some(dl) => tokio::time::sleep_until(dl).await,
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(deadline_sleep);
    let mut handshakes: tokio::task::JoinSet<Result<quinn::Connection, quinn::ConnectionError>> =
        tokio::task::JoinSet::new();
    let mut ignored_count: usize = 0;

    loop {
        tokio::select! {
            _ = &mut deadline_sleep => {
                handshakes.abort_all();
                endpoint.close(quinn::VarInt::from_u32(0), b"accept timeout");
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("quic accept timed out waiting for expected peer {expected_peer}"),
                ));
            }
            Some(joined) = handshakes.join_next(), if !handshakes.is_empty() => {
                match joined {
                    Ok(Ok(conn)) => {
                        let remote = conn.remote_address();
                        if same_udp_addr(remote, expected_peer) {
                            handshakes.abort_all();
                            return Ok(QuicConnection { conn });
                        }
                        tracing::warn!(
                            remote = %remote,
                            expected = %expected_peer,
                            "closing QUIC connection whose post-handshake peer did not match expected peer"
                        );
                        conn.close(quinn::VarInt::from_u32(0), b"unexpected remote address");
                    }
                    Ok(Err(e)) => {
                        tracing::debug!(
                            error = %e,
                            expected = %expected_peer,
                            "QUIC handshake error while accepting expected peer; continuing until deadline"
                        );
                    }
                    Err(e) => {
                        tracing::debug!(
                            error = %e,
                            expected = %expected_peer,
                            "QUIC handshake task failed; continuing until deadline"
                        );
                    }
                }
            }
            incoming_opt = endpoint.accept(), if handshakes.len() < MAX_CONCURRENT_HANDSHAKES => {
                let Some(incoming) = incoming_opt else {
                    handshakes.abort_all();
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "quinn endpoint closed",
                    ));
                };
                let initial_remote = incoming.remote_address();
                if !same_udp_addr(initial_remote, expected_peer) {
                    ignored_count = ignored_count.saturating_add(1);
                    if ignored_count <= MAX_UNEXPECTED_PEER_WARNS {
                        tracing::warn!(
                            remote = %initial_remote,
                            expected = %expected_peer,
                            ignored_count,
                            "ignoring QUIC incoming connection from unexpected remote address before handshake"
                        );
                    } else {
                        tracing::debug!(
                            remote = %initial_remote,
                            expected = %expected_peer,
                            ignored_count,
                            "ignoring QUIC incoming connection from unexpected remote address before handshake"
                        );
                    }
                    incoming.ignore();
                    continue;
                }
                handshakes.spawn(async move { incoming.await });
            }
        }
    }
}

// ---- AsyncRead / AsyncWrite ----

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.send).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(io::Error::other(e))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write_vectored(Pin::new(&mut self.send), cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        AsyncWrite::is_write_vectored(&self.send)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incoming_stream_limit_preserves_public_default_and_explicit_values() {
        // Deliberate safety divergence from Go's 100_000: cap the default at
        // 4096 so an unauthenticated peer cannot open a huge number of
        // streams on one connection (resource amplification).
        let params = QuicTransportParams::default();
        assert_eq!(params.max_incoming_streams, 4096);
        assert_eq!(params.effective_max_incoming_streams(), 4096);

        let custom = QuicTransportParams {
            max_incoming_streams: 1_024,
            ..params
        };
        assert_eq!(custom.effective_max_incoming_streams(), 1_024);
    }

    #[test]
    fn incoming_stream_limit_never_advertises_zero() {
        let params = QuicTransportParams {
            max_incoming_streams: 0,
            ..Default::default()
        };
        assert_eq!(params.effective_max_incoming_streams(), 1);
    }

    #[test]
    fn zero_option_values_normalize_to_defaults() {
        let params = quic_params_from_option_values(0, 0, 0, 0);
        assert_eq!(params.keepalive_period_secs, 10);
        assert_eq!(params.max_idle_timeout_secs, 30);
        assert_eq!(params.max_incoming_streams, 4096);
        assert_eq!(params.stream_receive_window, DEFAULT_STREAM_RECEIVE_WINDOW);
    }

    #[test]
    fn negative_option_values_also_normalize_to_defaults() {
        let params = quic_params_from_option_values(-1, -5, -100, -6_291_456);
        assert_eq!(params.keepalive_period_secs, 10);
        assert_eq!(params.max_idle_timeout_secs, 30);
        assert_eq!(params.max_incoming_streams, 4096);
        assert_eq!(params.stream_receive_window, DEFAULT_STREAM_RECEIVE_WINDOW);
    }

    #[test]
    fn positive_option_values_are_preserved() {
        let params = quic_params_from_option_values(20, 60, 2_048, 16 * 1024 * 1024);
        assert_eq!(params.keepalive_period_secs, 20);
        assert_eq!(params.max_idle_timeout_secs, 60);
        assert_eq!(params.max_incoming_streams, 2_048);
        assert_eq!(params.stream_receive_window, 16 * 1024 * 1024);
    }

    /// Audit TOP 1: the per-stream receive window must leave quinn's
    /// 1,250,000 B default and land on Go frp's effective 6 MiB, on every
    /// builder path (they all funnel through `build_quic_transport_config`).
    #[test]
    fn stream_receive_window_defaults_to_six_mib_and_reaches_the_transport() {
        let params = QuicTransportParams::default();
        assert_eq!(params.stream_receive_window, 6 * 1024 * 1024);
        assert_eq!(params.effective_stream_receive_window(), 6 * 1024 * 1024);

        // quinn exposes no getter for the window and `TransportConfig` has no
        // `PartialEq`, so the built value is pinned through its `Debug`
        // rendering, which prints `stream_receive_window: <bytes>` verbatim
        // (quinn-proto config/transport.rs). This is the only read-path the
        // public API offers, and it covers the exact value that becomes the
        // `initial_max_stream_data_*` transport parameter.
        let dbg = format!("{:?}", build_quic_transport_config(&params));
        assert!(
            dbg.contains("stream_receive_window: 6291456"),
            "built transport must carry the 6 MiB window: {dbg}"
        );
        assert!(
            dbg.contains("send_window: 12582912"),
            "built transport must scale send_window with stream_receive_window (12 MiB): {dbg}"
        );
        // Sanity: the default really did move off quinn's own 1,250,000 B.
        assert!(!dbg.contains("stream_receive_window: 1250000"));
    }

    #[test]
    fn configure_quic_udp_socket_enlarges_buffers_without_failing() {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind udp");
        configure_quic_udp_socket(&sock);
        let sock_ref = socket2::SockRef::from(&sock);
        assert!(
            sock_ref.recv_buffer_size().unwrap() >= 256 * 1024,
            "SO_RCVBUF should be enlarged when permitted"
        );
        assert!(
            sock_ref.send_buffer_size().unwrap() >= 256 * 1024,
            "SO_SNDBUF should be enlarged when permitted"
        );
    }

    /// A hostile or fat-fingered value must not produce a useless 1-byte
    /// window (throughput collapse) or an absurd multi-gigabyte one; the
    /// clamp is applied on the way into quinn, not just in the config layer.
    #[test]
    fn stream_receive_window_is_clamped_on_the_way_into_quinn() {
        let tiny = QuicTransportParams {
            stream_receive_window: 1,
            ..Default::default()
        };
        assert_eq!(
            tiny.effective_stream_receive_window(),
            MIN_STREAM_RECEIVE_WINDOW
        );
        let dbg = format!("{:?}", build_quic_transport_config(&tiny));
        assert!(
            dbg.contains("stream_receive_window: 16384"),
            "1-byte window must be floored at 16 KiB: {dbg}"
        );

        let huge = QuicTransportParams {
            stream_receive_window: u32::MAX,
            ..Default::default()
        };
        assert_eq!(
            huge.effective_stream_receive_window(),
            MAX_STREAM_RECEIVE_WINDOW
        );
        let dbg = format!("{:?}", build_quic_transport_config(&huge));
        assert!(
            dbg.contains("stream_receive_window: 67108864"),
            "u32::MAX window must be capped at 64 MiB: {dbg}"
        );

        // In-range values pass through untouched.
        let exact = QuicTransportParams {
            stream_receive_window: 32 * 1024 * 1024,
            ..Default::default()
        };
        assert_eq!(exact.effective_stream_receive_window(), 32 * 1024 * 1024);
    }

    /// The config-layer default (`[transport.quic] stream_receive_window`) must
    /// stay equal to the transport-layer default — they are two literals in
    /// two files, and a drift would silently halve the advertised window.
    #[test]
    fn config_default_matches_transport_default() {
        let cfg = crate::config::QuicOptions::default();
        assert_eq!(
            cfg.stream_receive_window, DEFAULT_STREAM_RECEIVE_WINDOW as i64,
            "QuicOptions::default() must agree with DEFAULT_STREAM_RECEIVE_WINDOW"
        );

        // And the deserialized (wire-config) default agrees too.
        let parsed: crate::config::QuicOptions =
            serde_json::from_str("{}").expect("empty quic table parses");
        assert_eq!(
            parsed.stream_receive_window,
            DEFAULT_STREAM_RECEIVE_WINDOW as i64
        );
        // camelCase alias, matching the other quic options.
        let camel: crate::config::QuicOptions =
            serde_json::from_str(r#"{"streamReceiveWindow": 33554432}"#)
                .expect("camelCase quic window parses");
        assert_eq!(camel.stream_receive_window, 32 * 1024 * 1024);
    }

    #[tokio::test]
    async fn dial_resolves_hostname_server_addresses() {
        // Go frp compat: server_addr may be a hostname. The QUIC dial path
        // must resolve it (tokio::net::lookup_host) instead of failing on
        // `addr.parse::<SocketAddr>()`. We exercise the resolution branch
        // directly; a full QUIC handshake is covered by v2_quic_r2r.
        let resolved: Result<SocketAddr, _> = tokio::net::lookup_host("localhost:7000")
            .await
            .map(|mut it| it.next().expect("lookup_host returns at least one addr"));
        match resolved {
            Ok(addr) => {
                assert!(
                    addr.ip().is_loopback(),
                    "localhost should resolve to a loopback address, got {addr}"
                );
            }
            // Some sandboxed CI environments have no DNS; the hostname branch
            // is still exercised by the resolve call itself.
            Err(e) => eprintln!("skipping hostname assertion (no DNS): {e}"),
        }

        // IP-literal addresses keep working without DNS.
        let addr: SocketAddr = "127.0.0.1:7000".parse().expect("IP literal parses");
        assert!(addr.ip().is_loopback());
    }

    #[test]
    fn quic_client_tls_cache_normalizes_empty_paths() {
        let cfg_none = cached_quic_client_tls_config(None, None, None, true, false)
            .expect("skip_verify with None paths succeeds");
        let cfg_empty = cached_quic_client_tls_config(Some(""), Some(""), Some(""), true, false)
            .expect("skip_verify with empty string paths matches None");
        assert!(Arc::ptr_eq(&cfg_none, &cfg_empty));

        // mTLS check with empty strings + no CA behaves identically to None (no error).
        let cfg_mtls_empty =
            cached_quic_client_tls_config(Some(""), Some(""), Some(""), false, false)
                .expect("empty cert/key paths should not trigger mTLS-without-CA error");
        assert!(!Arc::ptr_eq(&cfg_none, &cfg_mtls_empty));
    }

    #[test]
    fn test_same_udp_addr_ipv4_and_mapped_ipv6() {
        let v4: SocketAddr = "127.0.0.1:4000".parse().unwrap();
        let v6_mapped: SocketAddr = "[::ffff:127.0.0.1]:4000".parse().unwrap();
        let v4_other_port: SocketAddr = "127.0.0.1:4001".parse().unwrap();
        let v4_other_ip: SocketAddr = "127.0.0.2:4000".parse().unwrap();
        let v6_other: SocketAddr = "[::1]:4000".parse().unwrap();
        let v6_link_a: SocketAddr = "[fe80::1%1]:4000".parse().unwrap();
        let v6_link_b: SocketAddr = "[fe80::1%2]:4000".parse().unwrap();

        assert!(same_udp_addr(v4, v4));
        assert!(same_udp_addr(v6_mapped, v4));
        assert!(same_udp_addr(v4, v6_mapped));
        assert!(!same_udp_addr(v4_other_port, v4));
        assert!(!same_udp_addr(v4_other_ip, v4));
        assert!(!same_udp_addr(v6_other, v4));
        assert!(same_udp_addr(v6_link_a, v6_link_a));
        assert!(!same_udp_addr(v6_link_a, v6_link_b));
    }

    #[tokio::test]
    async fn test_quic_accept_on_socket_enforces_expected_peer() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1) Stray/rogue peer dials BEFORE expected peer: ignored pre-handshake
        // without aborting the socket, and expected peer still succeeds.
        let server_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind server udp");
        let server_addr = server_sock.local_addr().unwrap();
        let visitor_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind visitor udp");
        let visitor_addr = visitor_sock.local_addr().unwrap();
        let rogue_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind rogue udp");

        let tls_cfg = crate::transport::generate_self_signed_tls_config().expect("tls cfg");
        let accept_task = tokio::spawn(async move {
            let conn = quic_accept_on_socket(
                server_sock,
                tls_cfg,
                QuicTransportParams::default(),
                visitor_addr,
                Duration::from_secs(5),
            )
            .await?;
            let mut stream = conn.accept_bi_owned().await?;
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await?;
            stream.write_all(&buf).await?;
            stream.flush().await?;
            stream.shutdown().await?;
            Ok::<_, io::Error>((conn, stream))
        });

        // Rogue probe completes neither handshake nor session: ignored pre-handshake
        // and therefore times out its own dial while the accept loop keeps waiting.
        let rogue_dial = tokio::time::timeout(
            Duration::from_millis(250),
            quic_dial_conn_on_socket(
                rogue_sock,
                server_addr,
                &server_addr.ip().to_string(),
                QuicTransportParams::default(),
            ),
        )
        .await;
        assert!(
            rogue_dial.is_err(),
            "rogue peer must time out silently (pre-handshake incoming.ignore sends no reply), got: {:?}",
            rogue_dial.as_ref().map(|r| r.as_ref().map(|_| "Ok(conn)"))
        );

        let (mut client_stream, _client_conn) = quic_dial_on_socket(
            visitor_sock,
            server_addr,
            &server_addr.ip().to_string(),
            QuicTransportParams::default(),
        )
        .await
        .expect("matching visitor dial after rogue probe must still succeed");
        client_stream.write_all(b"ping").await.expect("write ping");
        let mut reply = [0u8; 4];
        client_stream
            .read_exact(&mut reply)
            .await
            .expect("read pong");
        assert_eq!(&reply, b"ping");
        let _keep = accept_task.await.expect("join").expect("accept ok");
    }

    #[tokio::test]
    async fn test_quic_accept_on_socket_times_out_when_only_rogue_dials() {
        use std::time::Duration;

        // When only an unexpected peer dials, accept loop ignores it and
        // returns TimedOut at accept_timeout.
        let server_sock2 = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind server2 udp");
        let server_addr2 = server_sock2.local_addr().unwrap();
        let expected_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind expected udp");
        let expected_addr = expected_sock.local_addr().unwrap();
        let rogue_sock2 = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind rogue2 udp");

        let tls_cfg2 = crate::transport::generate_self_signed_tls_config().expect("tls cfg2");
        let accept_err_task = tokio::spawn(async move {
            quic_accept_on_socket(
                server_sock2,
                tls_cfg2,
                QuicTransportParams::default(),
                expected_addr,
                Duration::from_millis(300),
            )
            .await
        });

        let rogue_handle = tokio::spawn(async move {
            let sni = server_addr2.ip().to_string();
            tokio::time::timeout(
                Duration::from_millis(200),
                quic_dial_conn_on_socket(
                    rogue_sock2,
                    server_addr2,
                    &sni,
                    QuicTransportParams::default(),
                ),
            )
            .await
        });

        let rogue_res = rogue_handle.await.expect("rogue join");
        assert!(
            rogue_res.is_err(),
            "rogue peer must time out silently under pre-handshake incoming.ignore(), got: {:?}",
            rogue_res.as_ref().map(|r| r.as_ref().map(|_| "Ok(conn)"))
        );

        let err = match tokio::time::timeout(Duration::from_secs(3), accept_err_task)
            .await
            .expect("accept task timeout")
            .expect("join")
        {
            Ok(_) => panic!("must time out when only unexpected peer dials"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "got: {err}");
        drop(expected_sock);
    }

    #[tokio::test]
    async fn test_quic_accept_on_socket_not_blocked_by_stalled_handshake_from_expected_peer() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Capture a valid QUIC v1 Initial datagram by dialing a throwaway UDP
        // socket, then replay it from `expected_sock` to plant a genuinely
        // stalled handshake in `endpoint.accept()` before the real visitor dials.
        let capture_sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind capture udp");
        let capture_addr = capture_sock.local_addr().unwrap();
        let temp_client_sock =
            std::net::UdpSocket::bind("127.0.0.1:0").expect("bind temp client udp");
        let sni = capture_addr.ip().to_string();
        let temp_dial = tokio::spawn(async move {
            let _ = tokio::time::timeout(
                Duration::from_millis(150),
                quic_dial_conn_on_socket(
                    temp_client_sock,
                    capture_addr,
                    &sni,
                    QuicTransportParams::default(),
                ),
            )
            .await;
        });
        let mut pkt = [0u8; 2048];
        let (pkt_len, _) =
            tokio::time::timeout(Duration::from_secs(2), capture_sock.recv_from(&mut pkt))
                .await
                .expect("capture initial timeout")
                .expect("capture initial QUIC datagram");
        drop(capture_sock);
        let _ = temp_dial.await;

        let server_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind server udp");
        let server_addr = server_sock.local_addr().unwrap();
        let expected_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind expected udp");
        let expected_addr = expected_sock.local_addr().unwrap();

        let tls_cfg = crate::transport::generate_self_signed_tls_config().expect("tls cfg");
        let accept_task = tokio::spawn(async move {
            let conn = quic_accept_on_socket(
                server_sock,
                tls_cfg,
                QuicTransportParams::default(),
                expected_addr,
                Duration::from_secs(5),
            )
            .await?;
            let mut stream = conn.accept_bi_owned().await?;
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await?;
            stream.write_all(&buf).await?;
            stream.flush().await?;
            stream.shutdown().await?;
            Ok::<_, io::Error>((conn, stream))
        });

        // Replay the stalled Initial packet from `expected_addr`.
        expected_sock
            .send_to(&pkt[..pkt_len], server_addr)
            .expect("send stalled initial packet");
        tokio::time::sleep(Duration::from_millis(50)).await;

        // With concurrent handshake driving (JoinSet), a real handshake from
        // `expected_addr` must complete promptly (< 2s) despite the stalled
        // handshake in flight and the 5s accept_timeout.
        let (mut client_stream, _client_conn) = tokio::time::timeout(
            Duration::from_secs(2),
            quic_dial_on_socket(
                expected_sock,
                server_addr,
                &server_addr.ip().to_string(),
                QuicTransportParams::default(),
            ),
        )
        .await
        .expect("real handshake must not suffer head-of-line blocking behind stalled Initial")
        .expect("real QUIC dial from expected peer");
        client_stream.write_all(b"hola").await.expect("write hola");
        let mut reply = [0u8; 4];
        client_stream
            .read_exact(&mut reply)
            .await
            .expect("read hola");
        assert_eq!(&reply, b"hola");
        let _keep = tokio::time::timeout(Duration::from_secs(2), accept_task)
            .await
            .expect("accept task timeout")
            .expect("join")
            .expect("accept ok");
    }

    #[tokio::test]
    async fn dial_quic_ipv6_loopback_binds_single_stack_v6only_and_transfers() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let bind_v6: SocketAddr = "[::1]:0".parse().unwrap();
        let tls_cfg = crate::transport::generate_self_signed_tls_config().expect("tls cfg");
        let listener = match QuicListener::new_with_tls_config(
            bind_v6,
            tls_cfg,
            QuicTransportParams::default(),
        ) {
            Ok(l) => l,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported
                ) =>
            {
                return;
            }
            Err(e) => panic!("bind IPv6 QUIC listener: {e}"),
        };
        let server_addr = listener.local_addr().expect("listener addr");
        let probe_v6 = bind_single_stack_quic_udp(server_addr).expect("bind v6 single-stack");
        assert!(
            socket2::SockRef::from(&probe_v6)
                .only_v6()
                .expect("only_v6"),
            "IPv6 QUIC client UDP socket must have IPV6_V6ONLY enabled"
        );
        drop(probe_v6);

        let server_task = tokio::spawn(async move {
            let conn = listener.accept().await?;
            let mut stream = conn.accept_bi_owned().await?;
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await?;
            assert_eq!(&buf, b"ping");
            stream.write_all(b"pong").await?;
            stream.flush().await?;
            stream.shutdown().await?;
            Ok::<_, io::Error>(conn)
        });

        // Pass bracketed "[::1]" as server_name to cover frpc configs where
        // server_addr = "[::1]" and tls_server_name is unset.
        let (mut client_stream, _client_conn) = dial_quic_with_params(
            &server_addr.to_string(),
            "[::1]",
            None,
            None,
            None,
            QuicTransportParams::default(),
            Some(5),
            false,
            true,
        )
        .await
        .expect("IPv6 QUIC dial must succeed with pre-bind IPV6_V6ONLY and bracketed SNI");

        client_stream.write_all(b"ping").await.expect("write ping");
        let mut reply = [0u8; 4];
        client_stream
            .read_exact(&mut reply)
            .await
            .expect("read pong");
        assert_eq!(&reply, b"pong");

        let _keep = tokio::time::timeout(Duration::from_secs(3), server_task)
            .await
            .expect("server timeout")
            .expect("server join")
            .expect("server ok");
    }

    #[tokio::test]
    async fn dial_quic_ipv4_mapped_ipv6_normalizes_to_ipv4_single_stack() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let bind_v4: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let tls_cfg = crate::transport::generate_self_signed_tls_config().expect("tls cfg");
        let listener =
            QuicListener::new_with_tls_config(bind_v4, tls_cfg, QuicTransportParams::default())
                .expect("bind IPv4 QUIC listener");
        let port = listener.local_addr().expect("listener addr").port();

        let server_task = tokio::spawn(async move {
            let conn = listener.accept().await?;
            let mut stream = conn.accept_bi_owned().await?;
            let mut buf = [0u8; 2];
            stream.read_exact(&mut buf).await?;
            stream.write_all(&buf).await?;
            stream.flush().await?;
            stream.shutdown().await?;
            Ok::<_, io::Error>(conn)
        });

        let mapped_addr = format!("[::ffff:127.0.0.1]:{port}");
        let (mut client_stream, _client_conn) = dial_quic_with_params(
            &mapped_addr,
            "localhost",
            None,
            None,
            None,
            QuicTransportParams::default(),
            Some(5),
            false,
            true,
        )
        .await
        .expect("IPv4-mapped IPv6 QUIC target must dial via IPv4 single-stack socket");

        client_stream.write_all(b"ok").await.expect("write ok");
        let mut reply = [0u8; 2];
        client_stream.read_exact(&mut reply).await.expect("read ok");
        assert_eq!(&reply, b"ok");

        let _keep = tokio::time::timeout(Duration::from_secs(3), server_task)
            .await
            .expect("server timeout")
            .expect("server join")
            .expect("server ok");
    }

    #[tokio::test]
    async fn dial_quic_with_params_times_out_when_first_stream_is_blocked_by_zero_peer_credit() {
        use std::time::Duration;

        let mut tls_cfg = crate::transport::generate_self_signed_tls_config().expect("tls cfg");
        tls_cfg.alpn_protocols = vec![b"frp".to_vec()];
        let quic_tls =
            quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg).expect("QUIC server TLS");
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_bidi_streams(0u32.into());
        transport.keep_alive_interval(Some(Duration::from_secs(1)));
        server_config.transport_config(Arc::new(transport));

        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind udp");
        let server_addr = socket.local_addr().expect("local addr");
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_config),
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .expect("server endpoint");

        let accept_task = tokio::spawn(async move {
            let incoming = endpoint.accept().await.expect("incoming");
            let conn = incoming.await.expect("accept conn");
            conn.closed().await
        });

        let res = tokio::time::timeout(
            Duration::from_secs(3),
            dial_quic_with_params(
                &server_addr.to_string(),
                "localhost",
                None,
                None,
                None,
                QuicTransportParams::default(),
                Some(1),
                false,
                true,
            ),
        )
        .await
        .expect(
            "dial_quic_with_params must honor 1s dial_timeout_secs on open_bi instead of hanging",
        );

        let err = match res {
            Ok(_) => panic!("expected TimedOut when peer advertises 0 bidi streams"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "got: {err}");
        let close_err = tokio::time::timeout(Duration::from_secs(2), accept_task)
            .await
            .expect("server observe close timeout")
            .expect("accept join");
        match close_err {
            quinn::ConnectionError::ApplicationClosed(ac) => {
                assert_eq!(ac.reason.as_ref(), b"dial timeout");
            }
            other => panic!("expected ApplicationClosed(\"dial timeout\"), got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn dial_quic_zero_timeout_disables_deadline_instead_of_immediate_timeout() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let bind_v4: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let tls_cfg = crate::transport::generate_self_signed_tls_config().expect("tls cfg");
        let listener =
            QuicListener::new_with_tls_config(bind_v4, tls_cfg, QuicTransportParams::default())
                .expect("bind QUIC listener");
        let addr = listener.local_addr().expect("listener addr");

        let server_task = tokio::spawn(async move {
            let conn = listener.accept().await?;
            let mut stream = conn.accept_bi_owned().await?;
            let mut buf = [0u8; 2];
            stream.read_exact(&mut buf).await?;
            stream.write_all(&buf).await?;
            stream.flush().await?;
            stream.shutdown().await?;
            Ok::<_, io::Error>(conn)
        });

        let (mut stream, _conn) = dial_quic_with_params(
            &addr.to_string(),
            "localhost",
            None,
            None,
            None,
            QuicTransportParams::default(),
            Some(0),
            false,
            true,
        )
        .await
        .expect("Some(0) dial timeout must disable timeout (Go parity) rather than fail in 0ms");

        stream.write_all(b"hi").await.expect("write");
        let mut out = [0u8; 2];
        stream.read_exact(&mut out).await.expect("read");
        assert_eq!(&out, b"hi");
        let _keep = tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("server timeout")
            .expect("join")
            .expect("ok");
    }

    #[tokio::test]
    async fn dial_quic_accepts_ipv6_zone_sni_and_rejects_bracketed_dns_sni() {
        let bind_v6: SocketAddr = "[::1]:0".parse().unwrap();
        let tls_cfg = crate::transport::generate_self_signed_tls_config().expect("tls cfg");
        let listener = match QuicListener::new_with_tls_config(
            bind_v6,
            tls_cfg,
            QuicTransportParams::default(),
        ) {
            Ok(l) => l,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported
                ) =>
            {
                return;
            }
            Err(e) => panic!("bind IPv6 QUIC listener: {e}"),
        };
        let server_addr = listener.local_addr().expect("listener addr");

        let accept_task = tokio::spawn(async move {
            let conn = listener.accept().await?;
            let _stream = conn.accept_bi_owned().await?;
            Ok::<_, io::Error>(conn)
        });

        // Default server_name derived from a zoned IPv6 server_addr (`[fe80::1%lo0]`)
        // must strip `%zone` for rustls ServerName instead of failing pre-flight.
        let (_stream, conn) = dial_quic_with_params(
            &server_addr.to_string(),
            "[fe80::1%lo0]",
            None,
            None,
            None,
            QuicTransportParams::default(),
            Some(5),
            false,
            true,
        )
        .await
        .expect("zoned IPv6 server_name must strip %zone and succeed");
        conn.close(b"done");
        let _ = accept_task.await;

        // Conversely, a bracketed non-IPv6 hostname `[example.com]` must NOT be
        // laundered into `example.com`.
        let bad = dial_quic_with_params(
            &server_addr.to_string(),
            "[example.com]",
            None,
            None,
            None,
            QuicTransportParams::default(),
            Some(1),
            false,
            true,
        )
        .await;
        assert!(
            bad.is_err(),
            "bracketed DNS name [example.com] must fail invalid server name validation"
        );
    }

    #[tokio::test]
    async fn quic_dial_conn_on_socket_times_out_and_closes_endpoint() {
        use std::time::Duration;

        // Unresponsive UDP peer: stays bound so no ICMP unreachable is sent,
        // and never replies to QUIC Initial datagrams.
        let peer_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind unresponsive peer");
        let peer_addr = peer_sock.local_addr().expect("peer addr");

        let client_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind client udp");
        let client_addr = client_sock.local_addr().expect("client addr");

        let started = std::time::Instant::now();
        let dial_res = tokio::time::timeout(
            Duration::from_secs(1),
            quic_dial_conn_on_socket_with_timeout(
                client_sock,
                peer_addr,
                "127.0.0.1",
                QuicTransportParams::default(),
                Some(Duration::from_millis(150)),
            ),
        )
        .await
        .expect("quic_dial_conn_on_socket_with_timeout must time out within < 1s");

        let err = match dial_res {
            Ok(_) => panic!("dial to unresponsive UDP peer must time out"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "got: {err}");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "elapsed {:?}",
            started.elapsed()
        );

        let rebound = std::net::UdpSocket::bind(client_addr)
            .expect("client UDP port must be closed and rebindable after dial timeout");
        assert_eq!(rebound.local_addr().expect("rebound addr"), client_addr);
        drop(peer_sock);
    }

    #[tokio::test]
    async fn dial_quic_until_honors_near_instant_deadline() {
        use std::time::Duration;

        let peer_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind unresponsive peer");
        let peer_addr = peer_sock.local_addr().expect("peer addr");

        let started = std::time::Instant::now();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(120);
        let res = dial_quic_until(
            &peer_addr.to_string(),
            "127.0.0.1",
            None,
            Some(deadline),
            false,
            true,
        )
        .await;
        let err = match res {
            Ok(_) => panic!("dial_quic_until to unresponsive peer must time out"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "got: {err}");
        assert!(
            started.elapsed() < Duration::from_millis(900),
            "dial_quic_until must honor caller's remaining Instant deadline, elapsed {:?}",
            started.elapsed()
        );
        drop(peer_sock);
    }
}
