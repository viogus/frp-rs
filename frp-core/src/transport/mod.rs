use std::any::Any;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;

#[cfg(feature = "kcp")]
use crate::kcp::KcpStream;
#[cfg(feature = "quic")]
use crate::quic::QuicStream;
#[cfg(feature = "websocket")]
use crate::TransportError;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::cipher_stream::CipherStream;
use crate::crypto::AeadStream;
use crate::mux::YamuxStream;

mod aead;
mod buffered_read;
mod cipher;
#[cfg(feature = "kcp")]
mod kcp;
mod pre_read;
#[cfg(feature = "quic")]
mod quic;
pub(crate) mod resolve;
mod ssh_channel;
mod tcp;
#[cfg(feature = "tls")]
pub(crate) mod tls;
#[cfg(feature = "websocket")]
pub(crate) mod websocket;
mod yamux;

use buffered_read::BufferedReadTransport;
use pre_read::PreReadTransport;
use ssh_channel::SshChannelTransport;
#[cfg(feature = "tls")]
pub use tls::*;
#[cfg(feature = "websocket")]
use websocket::PrependStream;
#[cfg(feature = "websocket")]
pub use websocket::WsByteStream;

/// Go frp v0.69.1 FRPTLSHeadByte — sent before TLS handshake to allow
/// mixed TLS/plaintext on the same port.
pub const FRP_TLS_HEAD_BYTE: u8 = 0x17;
/// Standard TLS ClientHello record content type (0x16).
/// Go frp v0.69.1 clients may send this directly without the 0x17 prefix.
pub const FRP_TLS_DIRECT_BYTE: u8 = 0x16;

/// Historical 30-second client-side TLS handshake bound, retained for public
/// API compatibility.
///
/// Originally introduced as a Rust-only hardening because older Go frp left
/// client TLS handshakes unbounded after TCP connect. Go frp `#5706` unified
/// outbound client dials — including TCP, KCP, and WSS TLS handshakes in
/// [`dial_server`] — onto one shared `DialOptions::dial_timeout_secs` deadline
/// (`0` disables the deadline), so [`dial_server`] now honors
/// `DialOptions::dial_timeout_secs` rather than this fixed 30s constant.
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Convert `dial_timeout_secs` into an optional handshake write timeout.
///
/// Mirrors Go frp `#5706`: `0` disables the deadline (`None`); positive values
/// yield `Some(Duration::from_secs(secs))`.
pub fn handshake_write_timeout_from_secs(secs: u64) -> Option<Duration> {
    (secs > 0).then(|| Duration::from_secs(secs))
}

/// Compute an optional monotonic deadline from `dial_timeout_secs`.
///
/// `0` disables the deadline (`None`). Huge values that would overflow
/// `Instant` degrade to `None` via `checked_add`.
pub fn dial_deadline_from_secs(secs: u64) -> Option<tokio::time::Instant> {
    handshake_write_timeout_from_secs(secs)
        .and_then(|dur| tokio::time::Instant::now().checked_add(dur))
}

/// Result of peeking the first byte on the main accept port.
#[derive(Debug, PartialEq)]
pub enum ConnectionType {
    /// First byte: 0x17 (Go frp prefix) or 0x16 (standard TLS ClientHello).
    /// The caller must check the byte to decide whether to skip it before TLS handshake.
    Tls(u8),
    /// 'G' (GET) → HTTP WebSocket upgrade.
    ///
    /// Deliberately **not** feature-gated, unlike the `b'G'` arm in
    /// [`detect_and_strip_magic`] that constructs it: `frp-core` can be
    /// compiled with `feature = "websocket"` on even when the *dependent*
    /// crate's own `websocket` feature is off (Cargo feature unification —
    /// e.g. `frp-server`'s dev-dependency on `frp-client` pulls
    /// `frp-core/websocket` in), and a variant that exists only in the
    /// feature-on build makes every `match` in such a dependent crate
    /// non-exhaustive in the feature-off build. That is exactly the E0004
    /// at `frp-server/src/service.rs` that
    /// `cargo check -p frp-server --no-default-features --all-targets`
    /// used to hit; do not "tidy" the `#[cfg]` back on.
    ///
    /// Only ever constructed when `frp-core`'s `websocket` feature is on: with
    /// it off, `detect_and_strip_magic` classifies `b'G'` as
    /// [`ConnectionType::V1`] instead, so the byte-for-byte behaviour of a
    /// websocket-off build is unchanged.
    WebSocket,
    /// V1 type byte → plain frp protocol (the byte is the V1 message type)
    V1(u8),
    /// 0x46 ('F') → V2 protocol (magic bytes: FRP\0\x02\r\n)
    V2,
}

/// The WebSocket path used by frp (matching the Go version).
pub const FRP_WEBSOCKET_PATH: &str = "/~!frp";

/// Transport protocol variant.
#[derive(Debug, Clone, PartialEq)]
pub enum TransportProtocol {
    Tcp,
    #[cfg(feature = "kcp")]
    Kcp,
    #[cfg(feature = "websocket")]
    WebSocket,
    #[cfg(feature = "websocket")]
    Wss,
    #[cfg(feature = "quic")]
    Quic,
}

impl std::str::FromStr for TransportProtocol {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.to_lowercase().as_str() {
            #[cfg(feature = "kcp")]
            "kcp" => TransportProtocol::Kcp,
            #[cfg(feature = "websocket")]
            "websocket" | "ws" => TransportProtocol::WebSocket,
            #[cfg(feature = "websocket")]
            "wss" => TransportProtocol::Wss,
            #[cfg(feature = "quic")]
            "quic" => TransportProtocol::Quic,
            "tcp" => TransportProtocol::Tcp,
            _ => return Err(()),
        })
    }
}

// ---------------------------------------------------------------
// IoStream — unified transport over TCP, TLS, KCP, WebSocket, ...
// ---------------------------------------------------------------

/// Helper trait bundling AsyncRead + AsyncWrite + Unpin + Send for
/// use as a dyn-compatible trait object (Tls/SshChannel erasure).
///
/// `Any` supertrait (implies `'static`): lets the WebSocket write fast path
/// downcast the erased box back to the concrete `IoStream` it actually holds
/// (server accept paths always box one) before reusing the `try_tcp_mut`
/// downcast. All stored streams are owned/boxed, so the `'static` bound
/// changes nothing in practice.
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send + Any {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncReadWrite for T {}

// Transport trait — type-erased transport abstraction
// -----------------------------------------------------------------

/// Type-erased read half of a split [`IoStream`].
pub type BoxedReadHalf = Box<dyn AsyncRead + Unpin + Send>;
/// Type-erased write half of a split [`IoStream`].
pub type BoxedWriteHalf = Box<dyn AsyncWrite + Unpin + Send>;

/// Common trait for every transport layer: raw TCP, TLS, KCP, QUIC,
/// WebSocket, yamux, the AES-128-CFB and AEAD cipher streams, SSH reverse
/// channels, and the PreRead/BufferedRead byte-replay wrappers.
///
/// [`IoStream`] is a type-erased `Box<dyn Transport>`: each implementor is
/// one of the old enum variants, and the consuming methods (`into_encrypted`,
/// `into_split`, `into_tcp`, `into_parts`) replace the per-variant match
/// dispatch.
pub trait Transport: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    /// Variant name for logging / Debug, e.g. `"IoStream::Tcp"`.
    fn debug_name(&self) -> &'static str;

    /// Get the peer address of this stream, if available.
    fn peer_addr(&self) -> Option<SocketAddr> {
        None
    }

    /// Return a reference to the underlying `TcpStream` if this transport is
    /// raw TCP. Useful for zero-copy fast paths (e.g. `splice(2)`) that only
    /// work with raw kernel TCP sockets.
    fn try_tcp(&self) -> Option<&TcpStream> {
        None
    }

    /// Mutable variant of [`Transport::try_tcp`].
    fn try_tcp_mut(&mut self) -> Option<&mut TcpStream> {
        None
    }

    /// Consume and return the underlying `TcpStream` if this transport is raw
    /// TCP. Owned counterpart of [`Transport::try_tcp`] — lets the splice(2)
    /// fast path take ownership of both sockets.
    fn into_tcp(self: Box<Self>) -> Option<TcpStream> {
        None
    }

    /// Consume and return the yamux stream if this is a yamux transport.
    fn into_yamux(self: Box<Self>) -> Option<YamuxStream> {
        None
    }

    /// Wrap this transport in AES-128-CFB encryption for control messages.
    /// Must be called after login (the Login message is NOT encrypted).
    ///
    /// The default wraps in [`CipherStream`]; [`AeadStream`] (already
    /// AEAD-encrypted) and the BufferedRead wrapper override it. `Self` may be
    /// unsized (trait object), so the wrap operates on the box.
    ///
    /// Returns `Err` instead of panicking when the transport cannot be
    /// encrypted safely — e.g. [`BufferedReadTransport`] with unconsumed
    /// read-ahead bytes, where replaying leftover plaintext above the cipher
    /// layer would desync the encrypted stream. This is reachable from
    /// remote input (junk bytes after a proxy CONNECT response), so callers
    /// must propagate the error rather than unwrap.
    fn into_encrypted(self: Box<Self>, key: [u8; 16]) -> io::Result<Box<dyn Transport>> {
        Ok(Box::new(CipherStream::new(self, key)?))
    }

    /// Split the transport into owned boxed read and write halves.
    ///
    /// The default uses `tokio::io::split`; QUIC overrides with quinn's native
    /// stream halves. The byte-replay wrappers error when unconsumed buffered
    /// bytes remain (mirroring the old `IoStream::into_split` semantics).
    fn into_split(self: Box<Self>) -> io::Result<(BoxedReadHalf, BoxedWriteHalf)> {
        let (r, w) = tokio::io::split(self);
        Ok((Box::new(r), Box::new(w)))
    }

    /// Peel the PreRead byte-replay layer: returns the buffered bytes (minus
    /// any already consumed) and the inner transport. Only
    /// [`PreReadTransport`] overrides this; everything else returns `None`.
    fn into_parts(self: Box<Self>) -> Option<(Vec<u8>, Box<dyn Transport>)> {
        None
    }

    /// Return whether this transport is a [`BufferedReadTransport`] (or wraps one
    /// via `IoStream`) so [`IoStream::BufferedRead`] can flatten layers without
    /// consuming non-buffered transports.
    fn is_buffered_read(&self) -> bool {
        false
    }

    /// Unwrap a [`BufferedReadTransport`] layer, returning `(buf, pos, inner)`.
    /// Only [`BufferedReadTransport`] (and `IoStream` forwarding) overrides this.
    fn into_buffered_read_parts(self: Box<Self>) -> Option<(Vec<u8>, usize, Box<dyn Transport>)> {
        None
    }

    /// Whether Go frp would wrap this transport in yamux (every non-QUIC
    /// transport). QUIC never gets yamux-wrapped — the QUIC connection itself
    /// multiplexes streams.
    fn is_yamux_wrappable(&self) -> bool {
        true
    }

    /// Reason this transport must not be split for bridging, if any.
    /// Encrypted control streams (`Cipher`/`Aead`) are never bridgeable —
    /// splitting them would produce a broken double-encrypted bridge.
    fn bridge_split_err(&self) -> Option<&'static str> {
        None
    }

    /// Consume and return the TLS wrapper if this is a TLS transport.
    #[cfg(feature = "tls")]
    fn into_tls(self: Box<Self>) -> Option<TlsTransport> {
        None
    }
}

/// Unified transport type for TCP, TLS, KCP, QUIC, WebSocket, yamux, the
/// AES-128-CFB / AEAD cipher streams, SSH channels, and the PreRead /
/// BufferedRead byte-replay wrappers.
///
/// A type-erased `Box<dyn Transport>`: each old `IoStream` enum variant is now
/// a [`Transport`] implementor, and the consuming methods (`into_encrypted`,
/// `into_split`, `into_tcp`, `into_parts`) replace the per-variant match
/// dispatch. Constructors are named after the old variants so construction
/// sites read identically.
pub struct IoStream(Box<dyn Transport>);

impl IoStream {
    // ---------------------------------------------------------------
    // Constructors — named after the old enum variants
    // ---------------------------------------------------------------

    /// Raw TCP stream.
    #[allow(non_snake_case)]
    pub fn Tcp(stream: TcpStream) -> Self {
        Self(Box::new(stream))
    }

    /// TLS-wrapped stream — type-erased to accept any TLS-wrapped transport
    /// (e.g. TlsStream<TcpStream> or TlsStream<PreReadStream<..>>). Stores
    /// the peer `SocketAddr` alongside the stream so `peer_addr()` can return
    /// it — unlike the boxed trait object which has no such method.
    #[cfg(feature = "tls")]
    #[allow(non_snake_case)]
    pub fn Tls(stream: Box<dyn AsyncReadWrite>, peer_addr: SocketAddr) -> Self {
        Self(Box::new(TlsTransport::new(stream, peer_addr)))
    }

    /// KCP stream.
    #[cfg(feature = "kcp")]
    #[allow(non_snake_case)]
    pub fn Kcp(stream: KcpStream) -> Self {
        Self(Box::new(stream))
    }

    /// QUIC stream.
    #[cfg(feature = "quic")]
    #[allow(non_snake_case)]
    pub fn Quic(stream: QuicStream) -> Self {
        Self(Box::new(stream))
    }

    /// WebSocket stream (WsByteStream adapter).
    #[cfg(feature = "websocket")]
    #[allow(non_snake_case)]
    pub fn WebSocket(ws: WsByteStream) -> Self {
        Self(Box::new(ws))
    }

    /// Yamux stream.
    #[allow(non_snake_case)]
    pub fn Yamux(stream: YamuxStream) -> Self {
        Self(Box::new(stream))
    }

    /// AEAD encrypted V2 control stream (AES-256-GCM or XChaCha20-Poly1305).
    /// Created after V2 handshake with crypto negotiation.
    #[allow(non_snake_case)]
    pub fn Aead(inner: Box<AeadStream>) -> Self {
        Self(inner)
    }

    /// SSH reverse-forward channel (type-erased).
    #[allow(non_snake_case)]
    pub fn SshChannel(inner: Box<dyn AsyncReadWrite>) -> Self {
        Self(Box::new(SshChannelTransport(inner)))
    }

    /// Pre-read bytes followed by an inner transport.
    /// Used after connection type detection when bytes have been consumed
    /// but need to be replayed (e.g., V1 type byte in non-V2 connections).
    #[allow(non_snake_case)]
    pub fn PreRead(bytes: Vec<u8>, inner: Box<dyn Transport>) -> Self {
        Self(Box::new(PreReadTransport::new(bytes, inner)))
    }

    /// Buffered bytes followed by an inner transport.
    /// Used when V2 magic is detected on a yamux stream: if the bytes are NOT
    /// V2 magic, they're buffered and replayed for V1 processing. The usize
    /// tracks the current read position into the buffer.
    ///
    /// Unwraps directly when no unread bytes remain and coalesces nested
    /// `BufferedRead` wrappers so chained protocol sniffs stay one layer deep.
    #[allow(non_snake_case)]
    pub fn BufferedRead(mut buf: Vec<u8>, mut pos: usize, mut inner: Box<dyn Transport>) -> Self {
        loop {
            if !inner.is_buffered_read() {
                return if pos >= buf.len() {
                    Self(inner)
                } else {
                    Self(Box::new(BufferedReadTransport::new(buf, pos, inner)))
                };
            }
            let Some((ibuf, ipos, next_inner)) = inner.into_buffered_read_parts() else {
                return Self(Box::new(SshChannelTransport(Box::new(tokio::io::empty()))));
            };
            if pos >= buf.len() {
                buf = ibuf;
                pos = ipos;
            } else if ipos < ibuf.len() {
                let mut combined = Vec::with_capacity((buf.len() - pos) + (ibuf.len() - ipos));
                combined.extend_from_slice(&buf[pos..]);
                combined.extend_from_slice(&ibuf[ipos..]);
                buf = combined;
                pos = 0;
            }
            inner = next_inner;
        }
    }

    /// Consume and return the inner boxed transport.
    pub fn into_boxed(self) -> Box<dyn Transport> {
        self.0
    }

    // ---------------------------------------------------------------
    // Delegated methods (one level of indirection over the trait object)
    // ---------------------------------------------------------------

    /// Variant name for logging / Debug, e.g. `"IoStream::Tcp"`.
    pub fn debug_name(&self) -> &'static str {
        self.0.debug_name()
    }

    /// Write a V1 protocol frame to this stream.
    pub async fn write_v1_frame(
        &mut self,
        msg: &crate::msg::FrpMessage,
    ) -> Result<(), crate::Error> {
        crate::protocol::write_msg_v1(&mut self.0, msg).await
    }

    /// Read a V1 protocol frame from this stream.
    pub async fn read_v1_frame(&mut self) -> Result<crate::msg::FrpMessage, crate::Error> {
        crate::protocol::read_msg_v1(&mut self.0).await
    }

    /// Write a V2 protocol frame (binary framing + JSON payload) to this
    /// stream.
    pub async fn write_v2_frame(
        &mut self,
        msg: &crate::msg::FrpMessage,
    ) -> Result<(), crate::Error> {
        use tokio::io::AsyncWriteExt;
        crate::protocol::write_msg_v2_inner(&mut self.0, msg).await?;
        self.0
            .flush()
            .await
            .map_err(|e| crate::Error::Transport(format!("flush: {e}").into()))
    }

    /// Read a V2 protocol frame (binary framing + JSON payload) from this
    /// stream.
    pub async fn read_v2_frame(&mut self) -> Result<crate::msg::FrpMessage, crate::Error> {
        crate::protocol::read_msg_v2(&mut self.0).await
    }

    /// Write a raw V2 frame (for handshake frames like ClientHello/ServerHello).
    /// Lower-level than write_v2_frame — caller controls frame_type and raw
    /// payload bytes.
    pub async fn write_raw_v2_frame(
        &mut self,
        frame_type: u16,
        flags: u16,
        payload: &[u8],
    ) -> Result<(), crate::Error> {
        crate::protocol::write_v2_frame_raw(&mut self.0, frame_type, flags, payload).await
    }

    /// Read a raw V2 frame (for handshake). Returns (frame_type, flags,
    /// payload_bytes).
    pub async fn read_raw_v2_frame(&mut self) -> Result<(u16, u16, Vec<u8>), crate::Error> {
        crate::protocol::read_v2_frame_raw(&mut self.0).await
    }

    /// Get the peer address of this stream, if available.
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.0.peer_addr()
    }

    /// Return a reference to the underlying `TcpStream` if this transport is
    /// raw TCP. Returns `None` for a wrapper that still holds unread bytes
    /// (a `PreRead`/`BufferedRead` prefix cannot be spliced past), TLS, KCP,
    /// WebSocket, yamux, cipher, and other wrapped transports.
    ///
    /// A byte-replay wrapper whose prefix is fully consumed *does* answer
    /// with the inner stream: it holds no state the socket cannot supply, so
    /// the server's sniffed work connection still reaches the zero-copy
    /// bridge.
    ///
    /// Useful for zero-copy fast paths (e.g. `splice(2)`) that only work
    /// with raw kernel TCP sockets.
    pub fn try_tcp(&self) -> Option<&TcpStream> {
        self.0.try_tcp()
    }

    /// Mutable variant of [`IoStream::try_tcp`].
    pub fn try_tcp_mut(&mut self) -> Option<&mut TcpStream> {
        self.0.try_tcp_mut()
    }

    /// Consume and return the underlying `TcpStream` if this is raw TCP.
    /// Owned counterpart of [`IoStream::try_tcp`].
    pub fn into_tcp(self) -> Option<TcpStream> {
        self.0.into_tcp()
    }

    /// Consume and return the yamux stream if this is a yamux transport.
    pub fn into_yamux(self) -> Option<YamuxStream> {
        self.0.into_yamux()
    }

    /// Peel the PreRead byte-replay layer: buffered bytes (minus any already
    /// consumed) plus the inner transport. `None` for non-PreRead transports.
    pub fn into_parts(self) -> Option<(Vec<u8>, Box<dyn Transport>)> {
        self.0.into_parts()
    }

    /// Whether Go frp would wrap this transport in yamux (every non-QUIC
    /// transport).
    pub fn is_yamux_wrappable(&self) -> bool {
        self.0.is_yamux_wrappable()
    }

    /// Consume and return the TLS wrapper if this is a TLS transport.
    #[cfg(feature = "tls")]
    pub fn into_tls(self) -> Option<TlsTransport> {
        self.0.into_tls()
    }

    /// Wrap this stream in AES-128-CFB encryption for control messages.
    /// Must be called after login (the Login message is NOT encrypted).
    ///
    /// Returns `Err` when the stream cannot be encrypted safely (e.g.
    /// unconsumed read-ahead bytes in a [`BufferedRead`] wrapper) — callers
    /// must propagate the error, never panic.
    pub fn into_encrypted(self, key: [u8; 16]) -> io::Result<Self> {
        self.0.into_encrypted(key).map(Self)
    }

    /// Split the stream into owned boxed read and write halves.
    pub fn into_split(self) -> io::Result<(BoxedReadHalf, BoxedWriteHalf)> {
        self.0.into_split()
    }

    /// Split an `IoStream` into owned read/write halves for yamux, keeping any
    /// unconsumed `PreRead` / `BufferedRead` prefix on the read half alone so the
    /// write half stays unlocked and `writev`-capable.
    pub fn into_mux_split(self) -> io::Result<(BoxedReadHalf, BoxedWriteHalf)> {
        let mut prefixes: Vec<(Vec<u8>, usize)> = Vec::new();
        let mut cur = self;
        loop {
            if cur.debug_name() == "IoStream::PreRead" {
                let (pre, inner) = cur
                    .into_parts()
                    .expect("IoStream::PreRead implements into_parts");
                if !pre.is_empty() {
                    prefixes.push((pre, 0));
                }
                cur = Self::from(inner);
            } else if cur.0.is_buffered_read() {
                let (buf, pos, inner) = cur
                    .0
                    .into_buffered_read_parts()
                    .expect("BufferedReadTransport implements into_buffered_read_parts");
                if pos < buf.len() {
                    prefixes.push((buf, pos));
                }
                cur = Self::from(inner);
            } else {
                break;
            }
        }
        let (mut read, write) = cur.into_split()?;
        for (prefix, pos) in prefixes.into_iter().rev() {
            read = Box::new(ReplayReadHalf {
                prefix,
                pos,
                inner: read,
            });
        }
        Ok((read, write))
    }
}

struct ReplayReadHalf {
    prefix: Vec<u8>,
    pos: usize,
    inner: BoxedReadHalf,
}

impl AsyncRead for ReplayReadHalf {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if poll_pre_read(&mut this.prefix, &mut this.pos, buf) {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl From<Box<dyn Transport>> for IoStream {
    fn from(inner: Box<dyn Transport>) -> Self {
        Self(inner)
    }
}

impl std::fmt::Debug for IoStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0.debug_name())
    }
}

// IoStream itself is a transport: lets `Box<IoStream>` nest inside the
// PreRead/BufferedRead wrappers (and any future wrapper) without special
// handling — the boxed IoStream delegates down to the concrete transport.
impl Transport for IoStream {
    fn debug_name(&self) -> &'static str {
        self.0.debug_name()
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.0.peer_addr()
    }
    fn try_tcp(&self) -> Option<&TcpStream> {
        self.0.try_tcp()
    }
    fn try_tcp_mut(&mut self) -> Option<&mut TcpStream> {
        self.0.try_tcp_mut()
    }
    fn into_tcp(self: Box<Self>) -> Option<TcpStream> {
        self.0.into_tcp()
    }
    fn into_yamux(self: Box<Self>) -> Option<YamuxStream> {
        self.0.into_yamux()
    }
    fn into_encrypted(self: Box<Self>, key: [u8; 16]) -> io::Result<Box<dyn Transport>> {
        self.0.into_encrypted(key)
    }
    fn into_split(self: Box<Self>) -> io::Result<(BoxedReadHalf, BoxedWriteHalf)> {
        self.0.into_split()
    }
    fn into_parts(self: Box<Self>) -> Option<(Vec<u8>, Box<dyn Transport>)> {
        self.0.into_parts()
    }
    fn is_buffered_read(&self) -> bool {
        self.0.is_buffered_read()
    }
    fn into_buffered_read_parts(self: Box<Self>) -> Option<(Vec<u8>, usize, Box<dyn Transport>)> {
        self.0.into_buffered_read_parts()
    }
    fn is_yamux_wrappable(&self) -> bool {
        self.0.is_yamux_wrappable()
    }
    fn bridge_split_err(&self) -> Option<&'static str> {
        self.0.bridge_split_err()
    }
    #[cfg(feature = "tls")]
    fn into_tls(self: Box<Self>) -> Option<TlsTransport> {
        self.0.into_tls()
    }
}

impl AsyncRead for IoStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl AsyncWrite for IoStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }

    /// Forwarded so a `writev`-capable socket underneath stays one syscall
    /// per frame (yamux emits a frame header + body as one vectored write);
    /// tokio's default would write only the first non-empty slice.
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------
// Per-transport Transport impls (one per old enum variant)
// ---------------------------------------------------------------

// TcpStream's impl lives in `tcp.rs`.

// TlsTransport and the TLS builders live in `tls.rs`.

// YamuxStream's impl lives in `yamux.rs`.

// PreReadTransport lives in `pre_read.rs`.
// BufferedReadTransport lives in `buffered_read.rs`.

/// Split an `IoStream` into boxed read/write halves for bridging.
///
/// The bridge helpers (`bridge_encrypted` & friends) are generic over their
/// stream types, so splitting per-transport would monomorphize each bridge
/// once per `IoStream` variant (~10 copies, each several KiB). Boxing the
/// halves erases the types so a single monomorphization is shared by every
/// transport.
///
/// Splits exactly like [`IoStream::into_split`] per transport, so the halves
/// wrap the same streams. Returns an `Err` with a log message for transports
/// that cannot be bridged.
///
/// Reachability note: on the old encrypted+injector path the work conn was
/// split with `into_split().unwrap()` — panicking on `PreRead`/`BufferedRead`
/// carrying unconsumed buffered bytes, and silently splitting `Cipher`/`Aead`
/// into a broken double-encrypted bridge. Here those cases degrade to an `Err`
/// warn or a plain split instead. Reachable work conns arrive as
/// `Tcp`/`Tls`/`Kcp`/`WS`/`Yamux`/`SshChannel`/empty-`PreRead`/consumed-
/// `BufferedRead` (all split identically to the old code), so the reachable
/// behavior is unchanged.
pub fn split_work_conn_halves(
    work_conn: IoStream,
) -> Result<(BoxedReadHalf, BoxedWriteHalf), &'static str> {
    // Cipher/Aead control streams are never bridgeable (defensive guard —
    // unreachable on the bridge path, preserved from the old match).
    if let Some(msg) = work_conn.bridge_split_err() {
        return Err(msg);
    }
    work_conn
        .into_split()
        .map_err(|_| "BufferedRead with unconsumed bytes in bridge")
}

/// Options for dialing the server.
#[derive(Debug, Clone)]
pub struct DialOptions {
    pub server_addr: String,
    pub server_port: u16,
    pub protocol: TransportProtocol,
    pub tls_enable: bool,
    pub tls_server_name: String,
    pub tls_ca_file: Option<String>,
    /// Force-skip TLS certificate verification (even when `tls_ca_file` is
    /// set). Default `false` → Go-compatible behavior: `tls_ca_file` set ⇒
    /// verify; unset ⇒ skip (self-signed default). See
    /// [`crate::config`] `tls.skip_verify`.
    pub tls_skip_verify: bool,
    /// Verify the server certificate against the host trust store (Go frp
    /// v0.72.0 `transport.tls.useSystemCa`); combined with `tls_ca_file` when
    /// both are set.
    pub tls_use_system_ca: bool,
    pub tls_cert_file: Option<String>,
    pub tls_key_file: Option<String>,
    pub dns_server: Option<String>,
    pub dial_timeout_secs: u64,
    pub disable_custom_tls_first_byte: bool,
    /// TCP keepalive interval in seconds for outbound connections. 0 = disabled.
    pub keepalive_secs: u64,
    /// Local IP address to bind before dialing. None = system default.
    pub bind_addr: Option<String>,
    /// TCP send-buffer size in bytes (SO_SNDBUF). 0 = leave OS default.
    /// frp-rs extension; helps high-BDP single connections fill the pipe.
    pub tcp_send_buffer_size: u32,
    /// TCP receive-buffer size in bytes (SO_RCVBUF). 0 = leave OS default.
    /// frp-rs extension; see [`Self::tcp_send_buffer_size`].
    pub tcp_recv_buffer_size: u32,
    /// Retransmissions of one KCP segment before the session is declared dead.
    /// frp-rs extension (`[transport.kcp] deadLink`); 20 = kcp-go's value.
    pub kcp_dead_link: u32,
    /// Whether the driver probes a quiet KCP session for liveness.
    /// frp-rs extension (`[transport.kcp] probe`); see
    /// [`crate::kcp::KcpConfig::liveness_probe`].
    pub kcp_liveness_probe: bool,
    /// Whether KCP's UDP sends run on the shared `frp-kcp-send` pool instead of
    /// inline on the driver thread. Default is
    /// [`crate::KCP_SENDER_THREAD_DEFAULT`].
    /// frp-rs extension (`[transport.kcp] senderThread`); see
    /// [`crate::kcp::KcpConfig::sender_thread`].
    pub kcp_sender_thread: bool,
    /// Upstream proxy URL. Supports http:// and socks5:// schemes.
    /// When set, the TCP connection goes through the proxy instead of
    /// connecting directly. Empty = direct connection.
    /// Go frp compat: transport.proxyURL.
    pub proxy_url: Option<String>,
    /// Use V2 protocol framing. Client writes V2 magic bytes and performs
    /// ClientHello/ServerHello handshake. Default: false (V1).
    pub v2: bool,
}

impl Default for DialOptions {
    fn default() -> Self {
        Self {
            server_addr: "0.0.0.0".into(),
            server_port: 7000,
            protocol: TransportProtocol::Tcp,
            tls_enable: false,
            tls_server_name: String::new(),
            tls_ca_file: None,
            tls_skip_verify: false,
            tls_use_system_ca: false,
            tls_cert_file: None,
            tls_key_file: None,
            dns_server: None,
            dial_timeout_secs: 10,
            disable_custom_tls_first_byte: false,
            keepalive_secs: 0,
            bind_addr: None,
            tcp_send_buffer_size: 0,
            tcp_recv_buffer_size: 0,
            kcp_dead_link: crate::KCP_DEAD_LINK_DEFAULT,
            kcp_liveness_probe: true,
            kcp_sender_thread: crate::KCP_SENDER_THREAD_DEFAULT,
            proxy_url: None,
            v2: false,
        }
    }
}

/// DNS record types used by the custom resolver.
const DNS_QTYPE_A: u16 = 1;
const DNS_QTYPE_AAAA: u16 = 28;

/// Resolve `addr` (`host:port`, or a literal `SocketAddr`) using the process
/// bounded positive-only 15s DNS cache.
pub async fn resolve_peers_cached(addr: &str) -> io::Result<Vec<SocketAddr>> {
    resolve::resolve_peers(addr).await
}

const MAX_DNS_UDP_CACHE_ENTRIES: usize = 256;
const DNS_UDP_CACHE_TTL: Duration = Duration::from_secs(15);

struct DnsUdpCacheEntry {
    host: String,
    dns_addr: SocketAddr,
    resolved_at: std::time::Instant,
    ip: String,
}

static DNS_UDP_CACHE: std::sync::Mutex<std::collections::VecDeque<DnsUdpCacheEntry>> =
    std::sync::Mutex::new(std::collections::VecDeque::new());

/// Resolve a hostname to an IP address using a specific DNS server.
///
/// Sends standard DNS A and AAAA queries over UDP concurrently and handles
/// name compression pointers in the response. IPv4 is preferred: if the A
/// query succeeds its address wins even when AAAA also succeeds. If A fails
/// but AAAA succeeds, the IPv6 address is returned. When both fail, the A
/// query's error is returned (preserving the pre-AAAA behaviour).
pub async fn resolve_host_with_dns(host: &str, dns_server: &str) -> Result<String, crate::Error> {
    use std::net::SocketAddr;
    use std::str::FromStr;

    // If host is already an IP, return it as-is
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Ok(host.to_string());
    }

    // Parse DNS server address (default port 53)
    let dns_addr = if dns_server.contains(':') {
        SocketAddr::from_str(dns_server).map_err(|e| {
            crate::Error::Transport(format!("invalid dns_server '{dns_server}': {e}").into())
        })?
    } else {
        SocketAddr::from_str(&format!("{dns_server}:53")).map_err(|e| {
            crate::Error::Transport(format!("invalid dns_server '{dns_server}': {e}").into())
        })?
    };

    let now = std::time::Instant::now();
    {
        let cache = DNS_UDP_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = cache.iter().rev().find(|e| {
            e.host == host
                && e.dns_addr == dns_addr
                && now.saturating_duration_since(e.resolved_at) < DNS_UDP_CACHE_TTL
        }) {
            return Ok(entry.ip.clone());
        }
    }

    // Query A and AAAA concurrently. IPv4 is preferred — an A answer wins
    // even when AAAA also succeeds; only fall back to AAAA when A fails.
    // The AAAA query runs in a spawned task so an A success returns
    // immediately (join! would otherwise stall the whole resolution on the
    // AAAA timeout, a 5s regression on every connect when AAAA is dropped).
    let host_for_aaaa = host.to_string();
    let aaaa_task =
        tokio::spawn(async move { dns_query(&host_for_aaaa, dns_addr, DNS_QTYPE_AAAA).await });
    struct AbortDnsTask<T>(Option<tokio::task::JoinHandle<T>>);
    impl<T> Drop for AbortDnsTask<T> {
        fn drop(&mut self) {
            if let Some(ref handle) = self.0 {
                handle.abort();
            }
        }
    }
    let mut aaaa_guard = AbortDnsTask(Some(aaaa_task));
    let a_result = dns_query(host, dns_addr, DNS_QTYPE_A).await;
    let resolved = match a_result {
        Ok(ip) => Ok(ip),
        Err(a_err) => match aaaa_guard
            .0
            .take()
            .expect("aaaa_task initialized above")
            .await
        {
            Ok(Ok(ip)) => Ok(ip),
            _ => Err(a_err),
        },
    };
    if let Ok(ref ip) = resolved {
        let mut cache = DNS_UDP_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = cache
            .iter()
            .position(|e| e.host == host && e.dns_addr == dns_addr)
        {
            cache.remove(pos);
        } else if cache.len() >= MAX_DNS_UDP_CACHE_ENTRIES {
            cache.pop_front();
        }
        cache.push_back(DnsUdpCacheEntry {
            host: host.to_string(),
            dns_addr,
            resolved_at: std::time::Instant::now(),
            ip: ip.clone(),
        });
    }
    resolved
}

/// Send one DNS query for `qtype` (A or AAAA) to `dns_addr` over UDP and
/// return the first matching address as a string.
///
/// Uses a random transaction ID and a 5s timeout, mirroring the historical
/// single-query behaviour.
async fn dns_query(
    host: &str,
    dns_addr: std::net::SocketAddr,
    qtype: u16,
) -> Result<String, crate::Error> {
    use tokio::net::UdpSocket;
    use tokio::time::{timeout, Duration};

    // Build DNS query (single question, RD=1)
    let mut query = Vec::with_capacity(64);
    let txid: u16 = rand::random();
    query.extend_from_slice(&txid.to_be_bytes());
    query.extend_from_slice(&[0x01, 0x00]); // flags: standard query, RD=1
    query.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    query.extend_from_slice(&[0x00, 0x00]); // ANCOUNT = 0
    query.extend_from_slice(&[0x00, 0x00]); // NSCOUNT = 0
    query.extend_from_slice(&[0x00, 0x00]); // ARCOUNT = 0
    for label in host.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0x00); // terminator
    query.extend_from_slice(&qtype.to_be_bytes()); // QTYPE = A / AAAA
    query.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN

    // Send query over UDP
    let socket = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| crate::Error::Transport(format!("DNS: bind: {e}").into()))?;
    socket
        .connect(dns_addr)
        .await
        .map_err(|e| crate::Error::Transport(format!("DNS: connect {dns_addr}: {e}").into()))?;
    socket
        .send(&query)
        .await
        .map_err(|e| crate::Error::Transport(format!("DNS: send to {dns_addr}: {e}").into()))?;

    let mut buf = [0u8; 512];
    let n = timeout(Duration::from_secs(5), socket.recv(&mut buf))
        .await
        .map_err(|_| crate::Error::Transport("DNS: timeout".into()))?
        .map_err(|e| crate::Error::Transport(format!("DNS: recv: {e}").into()))?;

    let ips = parse_dns_response(&buf[..n], txid, qtype)
        .map_err(|e| crate::Error::Transport(format!("DNS resolve {host}: {e}").into()))?;
    // First matching address only (A preferred by the caller; the Vec keeps
    // the door open for future Happy-Eyeballs style multi-address use).
    Ok(ips[0].to_string())
}

/// Parse a DNS response, verifying the transaction ID and collecting every
/// answer record whose type matches `qtype` (1 = A, 28 = AAAA).
///
/// Returns the matching IP addresses or an error string (without the
/// "DNS resolve {host}: " prefix — callers add it) explaining why no
/// matching record was found. Pure function: no I/O, so it is unit-testable
/// against hand-built response bytes.
fn parse_dns_response(
    response: &[u8],
    txid: u16,
    qtype: u16,
) -> Result<Vec<std::net::IpAddr>, String> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    if response.len() < 12 {
        return Err("response too short".into());
    }

    // Verify transaction ID
    let resp_txid = u16::from_be_bytes([response[0], response[1]]);
    if resp_txid != txid {
        return Err(format!("txid mismatch (sent {txid}, got {resp_txid})"));
    }

    let ancount = u16::from_be_bytes([response[6], response[7]]) as usize;
    if ancount == 0 {
        return Err("no records found".into());
    }

    // Skip 12-byte header + question section to reach answers
    let mut pos = 12;
    pos = skip_dns_name(response, pos); // QNAME
    pos += 4; // QTYPE (2) + QCLASS (2)

    let mut ips: Vec<IpAddr> = Vec::new();
    // Read answers
    for _ in 0..ancount {
        if pos + 10 > response.len() {
            return Err("truncated answer section".into());
        }
        pos = skip_dns_name(response, pos); // NAME (may be compression pointer)
                                            // skip_dns_name trusts the wire's label lengths and may advance past
                                            // the buffer on a malformed response — re-check before indexing
                                            // (a crafted DNS reply must never panic the resolver).
        if pos + 10 > response.len() {
            return Err("truncated answer section".into());
        }
        let rdtype = u16::from_be_bytes([response[pos], response[pos + 1]]);
        let rdlength = u16::from_be_bytes([response[pos + 8], response[pos + 9]]) as usize;
        pos += 10; // past TYPE(2)+CLASS(2)+TTL(4)+RDLENGTH(2)
        if pos + rdlength > response.len() {
            return Err("truncated RDATA".into());
        }
        if rdtype == qtype {
            if qtype == DNS_QTYPE_A && rdlength == 4 {
                // A record: 4-byte IPv4 address
                ips.push(IpAddr::V4(Ipv4Addr::new(
                    response[pos],
                    response[pos + 1],
                    response[pos + 2],
                    response[pos + 3],
                )));
            } else if qtype == DNS_QTYPE_AAAA && rdlength == 16 {
                // AAAA record: 16-byte IPv6 address
                let octets: [u8; 16] = response[pos..pos + 16]
                    .try_into()
                    .map_err(|_| "truncated RDATA".to_string())?;
                ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
        }
        pos += rdlength;
    }

    if ips.is_empty() {
        return Err(match qtype {
            DNS_QTYPE_A => "no A record found",
            DNS_QTYPE_AAAA => "no AAAA record found",
            _ => "no matching record found",
        }
        .into());
    }
    Ok(ips)
}

/// Skip a DNS name in the response, handling compression pointers.
/// Returns the new position after the name.
fn skip_dns_name(response: &[u8], mut pos: usize) -> usize {
    loop {
        if pos >= response.len() {
            return pos;
        }
        let len = response[pos];
        if len == 0 {
            return pos + 1; // end of name
        }
        if len & 0xC0 == 0xC0 {
            return pos + 2; // compression pointer (2 bytes total)
        }
        pos += 1 + len as usize; // label
    }
}

/// Direct TCP connection with optional bind and keepalive.
async fn connect_direct(
    addr: &str,
    peer: std::net::SocketAddr,
    opts: &DialOptions,
    timeout_budget: Option<Duration>,
) -> Result<tokio::net::TcpStream, crate::Error> {
    use tokio::net::TcpSocket;
    use tokio::time::timeout;

    // Create socket for optional local bind
    let socket = if peer.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }
    .map_err(|e| crate::Error::Transport(format!("create socket: {e}").into()))?;

    // Bind to specific local IP if configured
    if let Some(ref bind_ip) = opts.bind_addr {
        let bind_addr: std::net::SocketAddr = format!("{bind_ip}:0").parse().map_err(|e| {
            crate::Error::Transport(format!("invalid bind_addr '{bind_ip}': {e}").into())
        })?;
        socket
            .bind(bind_addr)
            .map_err(|e| crate::Error::Transport(format!("bind to {bind_ip}: {e}").into()))?;
    }

    let stream = match timeout_budget {
        Some(budget) => timeout(budget, socket.connect(peer))
            .await
            .map_err(|_| crate::Error::Transport(format!("dial timeout to {addr}").into()))?
            .map_err(|e| crate::Error::Transport(format!("dial to {addr}: {e}").into()))?,
        None => socket
            .connect(peer)
            .await
            .map_err(|e| crate::Error::Transport(format!("dial to {addr}: {e}").into()))?,
    };

    // Configure TCP keepalive after connection: idle time + probe
    // interval/retries via `set_keepalive` (same behavior as server-side
    // accepted connections; a failed socket option is debug-logged and
    // ignored, matching `set_nodelay`).
    crate::transport::set_keepalive(&stream, opts.keepalive_secs);

    // Disable Nagle for low-latency small-message RTT (Go frp parity).
    crate::transport::set_nodelay(&stream);

    // Optional non-default socket buffers (0 = OS default). frp-rs extension.
    crate::transport::set_send_recv_buffer(
        &stream,
        opts.tcp_send_buffer_size,
        opts.tcp_recv_buffer_size,
    );

    Ok(stream)
}

/// Connect to the first of `peers` that accepts, in Go's `net.Dial` order.
///
/// `net.Dial` tries every resolved address (`net/dial.go:552-560`, `:659-745`)
/// and reports "the error from the first address" as most relevant
/// (`net/dial.go:734`, `:764-765`). The budget per attempt is Go's
/// `partialDeadline` (`net/dial.go:273-293`): the remaining time divided by the
/// addresses left, with a two-second floor — *not* the whole remaining budget
/// for the first attempt, which would let a blackholed first address consume the
/// entire `dial_timeout_secs` and never reach the rest (`resolve::partial_deadline`).
///
/// One deliberate divergence: Go races a fallback group after `fallbackDelay`
/// (300 ms, `net/dial.go:295-297`) instead of waiting for the first group's
/// share, so on a dual-stack name Go may reach the second family sooner. The
/// addresses tried and the order within each group are the same.
async fn connect_direct_any(
    addr: &str,
    peers: &[SocketAddr],
    opts: &DialOptions,
    deadline: Option<tokio::time::Instant>,
) -> Result<(tokio::net::TcpStream, SocketAddr), crate::Error> {
    let ordered = resolve::dial_order(peers);
    let mut first_error: Option<crate::Error> = None;
    for (index, peer) in ordered.iter().enumerate() {
        let attempt_budget = match deadline {
            Some(dl) => {
                let now = tokio::time::Instant::now();
                let Some(attempt_deadline) =
                    resolve::partial_deadline(now, dl, ordered.len() - index)
                else {
                    break;
                };
                Some(attempt_deadline.saturating_duration_since(now))
            }
            None => None,
        };
        match connect_direct(addr, *peer, opts, attempt_budget).await {
            Ok(stream) => return Ok((stream, *peer)),
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }
    Err(first_error
        .unwrap_or_else(|| crate::Error::Transport(format!("dial timeout to {addr}").into())))
}

/// Enable TCP_NODELAY (disable Nagle) on a stream, matching Go frp's default
/// (`net.TCPConn` sets NoDelay(true)). A failed socket option must not kill the
/// connection, so errors are logged at debug and ignored. Wire-invisible.
pub fn set_nodelay(stream: &tokio::net::TcpStream) {
    if let Err(e) = stream.set_nodelay(true) {
        tracing::debug!(error = %e, "set_nodelay failed (continuing with Nagle on)");
    }
}

/// Set TCP keepalive on a stream.
///
/// In addition to the idle time, supported platforms also set a short probe
/// interval and a small probe count so a dead peer is reclaimed in minutes
/// instead of hours (kernel defaults can otherwise stretch one probe period
/// to ~75s with 9 retries). A failed socket option is logged at debug and
/// ignored — consistent with `set_nodelay` error-handling policy.
pub fn set_keepalive(stream: &tokio::net::TcpStream, secs: u64) {
    if secs == 0 {
        return;
    }
    let keepalive = socket2::SockRef::from(stream);
    let ka = socket2::TcpKeepalive::new().with_time(Duration::from_secs(secs));
    // Probe interval/retries mirror socket2 0.6.5's `with_interval` support
    // list (allow-list, so platforms added upstream are covered automatically
    // instead of drifting from a denylist). `with_retries` needs the `all`
    // feature, enabled at the workspace level.
    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "emscripten",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "illumos",
        target_os = "ios",
        target_os = "visionos",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "windows",
        target_os = "cygwin",
        target_os = "nuttx",
        target_os = "wasi",
    ))]
    let ka = ka
        .with_interval(Duration::from_secs((secs / 10).clamp(1, 60)))
        .with_retries(3);
    if let Err(e) = keepalive.set_tcp_keepalive(&ka) {
        tracing::debug!(error = %e, keepalive_secs = secs,
            "set_keepalive failed (continuing without keepalive)");
    }
}

/// Set TCP send/receive buffer sizes on a stream (SO_SNDBUF / SO_RCVBUF).
/// 0 leaves the OS default untouched. A failed (or unsupported) socket
/// option is logged at debug and ignored — consistent with the
/// `set_keepalive`/`set_nodelay` error-handling policy. frp-rs extension;
/// helps high-BDP single connections fill the pipe.
pub fn set_send_recv_buffer(stream: &tokio::net::TcpStream, send_bytes: u32, recv_bytes: u32) {
    let s = socket2::SockRef::from(stream);
    if send_bytes > 0 {
        if let Err(e) = s.set_send_buffer_size(send_bytes as usize) {
            tracing::debug!(error = %e, send_bytes,
                "set_send_buffer_size failed (continuing with OS default)");
        }
    }
    if recv_bytes > 0 {
        if let Err(e) = s.set_recv_buffer_size(recv_bytes as usize) {
            tracing::debug!(error = %e, recv_bytes,
                "set_recv_buffer_size failed (continuing with OS default)");
        }
    }
}

/// Connect to a target through an HTTP CONNECT or SOCKS5 proxy.
/// Returns an IoStream that tunnels to `target_host:target_port` — an
/// `IoStream::BufferedRead` when the CONNECT response read-ahead captured
/// bytes past the headers.
#[cfg(any(test, feature = "http-client"))]
pub(crate) async fn connect_via_proxy(
    proxy_url: &str,
    target_host: &str,
    target_port: u16,
    dial_timeout_secs: u64,
    keepalive_secs: u64,
) -> Result<IoStream, crate::Error> {
    connect_via_proxy_until(
        proxy_url,
        target_host,
        target_port,
        dial_deadline_from_secs(dial_timeout_secs),
        keepalive_secs,
    )
    .await
}

async fn maybe_timeout_io<T, F>(
    deadline: Option<tokio::time::Instant>,
    fut: F,
    timeout_msg: &str,
    io_prefix: &str,
) -> Result<T, crate::Error>
where
    F: std::future::Future<Output = io::Result<T>>,
{
    match deadline {
        Some(dl) => tokio::time::timeout_at(dl, fut)
            .await
            .map_err(|_| crate::Error::Transport(timeout_msg.to_string().into()))?
            .map_err(|e| crate::Error::Transport(format!("{io_prefix}: {e}").into())),
        None => fut
            .await
            .map_err(|e| crate::Error::Transport(format!("{io_prefix}: {e}").into())),
    }
}

async fn connect_via_proxy_until(
    proxy_url: &str,
    target_host: &str,
    target_port: u16,
    deadline: Option<tokio::time::Instant>,
    keepalive_secs: u64,
) -> Result<IoStream, crate::Error> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    let (scheme, auth, proxy_host, proxy_port) = parse_proxy_url(proxy_url)?;
    let proxy_addr = format!("{proxy_host}:{proxy_port}");
    let proxy_peer: std::net::SocketAddr = proxy_addr.parse().map_err(|e| {
        crate::Error::Transport(format!("invalid proxy address '{proxy_addr}': {e}").into())
    })?;

    let mut stream = maybe_timeout_io(
        deadline,
        tokio::net::TcpStream::connect(proxy_peer),
        &format!("proxy dial timeout to {proxy_addr}"),
        &format!("proxy dial to {proxy_addr}"),
    )
    .await?;

    // Configure TCP keepalive and disable Nagle on the tunneled connection,
    // matching connect_direct (Go frp parity).
    set_keepalive(&stream, keepalive_secs);
    crate::transport::set_nodelay(&stream);

    match scheme {
        "http" | "https" => {
            // HTTP CONNECT tunnel. Go golib: proxy auth via Basic
            // Authorization on the CONNECT request.
            let auth_header = match auth {
                Some((user, pass)) => format!(
                    "Proxy-Authorization: Basic {}\r\n",
                    base64_encode(format!("{user}:{pass}").as_bytes())
                ),
                None => String::new(),
            };
            let connect_req = format!(
                "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n{auth_header}\r\n"
            );
            maybe_timeout_io(
                deadline,
                async {
                    stream.write_all(connect_req.as_bytes()).await?;
                    stream.flush().await
                },
                "proxy CONNECT write timeout",
                "proxy CONNECT write",
            )
            .await?;

            let mut reader = BufReader::new(stream);

            const HTTP_PROXY_MAX_LINE: usize = 16 * 1024; // 16 KiB per line
            const HTTP_PROXY_MAX_TOTAL: usize = 64 * 1024; // 64 KiB total headers

            let mut total_read = 0usize;

            // Read status line with size limit
            let mut status_buf = Vec::new();
            maybe_timeout_io(
                deadline,
                reader.read_until(b'\n', &mut status_buf),
                "proxy CONNECT read timeout",
                "proxy CONNECT read",
            )
            .await?;

            total_read += status_buf.len();
            if status_buf.len() > HTTP_PROXY_MAX_LINE {
                return Err(crate::Error::Transport(
                    "proxy CONNECT status line too long".into(),
                ));
            }
            if total_read > HTTP_PROXY_MAX_TOTAL {
                return Err(crate::Error::Transport(
                    "proxy CONNECT headers too large".into(),
                ));
            }

            let status_line = String::from_utf8_lossy(&status_buf);
            // Go parity (golib httpProxyAfterHook → http.ReadResponse reads
            // the FIRST status line only — no 1xx hopping — and requires
            // StatusCode == 200). `parse_connect_status_line` below mirrors
            // ReadResponse's line semantics exactly (response.go:168-184:
            // terminator strip, first-space Cut, TrimLeft, 3-char numeric
            // code, ParseHTTPVersion). The code is NOT the second
            // space-delimited token: `contains("200")` accepted a non-200
            // whose reason phrase embeds "200" (or a 4-digit code like
            // "1200"), plain split(' ') mis-reads CRLF-less and multi-space
            // lines, and a tab-separated line ("HTTP/1.1\t200 OK") leaves
            // the tab in Proto so ParseHTTPVersion rejects it — Go
            // strings.Cut splits on ' ' only (round-15 parity).
            if !parse_connect_status_line(&status_line) {
                return Err(crate::Error::Transport(
                    format!("proxy CONNECT rejected: {}", status_line.trim()).into(),
                ));
            }

            // Read remaining headers until the first blank line with
            // per-line and total limits. Blank = textproto.ReadLine empty:
            // a line of "\r\n" OR bare "\n" (one trailing \r stripped) ends
            // the head — the loop must not mistake a bare-LF blank for a
            // header line, or tunneled bytes get consumed as headers until
            // the caps (Go http.ReadResponse, which this loop mirrors,
            // accepts both shapes).
            loop {
                let mut line_buf = Vec::new();
                maybe_timeout_io(
                    deadline,
                    reader.read_until(b'\n', &mut line_buf),
                    "proxy CONNECT headers timeout",
                    "proxy CONNECT headers",
                )
                .await?;

                total_read += line_buf.len();
                if line_buf.len() > HTTP_PROXY_MAX_LINE {
                    return Err(crate::Error::Transport(
                        "proxy CONNECT header line too long".into(),
                    ));
                }
                if total_read > HTTP_PROXY_MAX_TOTAL {
                    return Err(crate::Error::Transport(
                        "proxy CONNECT headers too large".into(),
                    ));
                }

                if line_buf == b"\r\n" || line_buf == b"\n" || line_buf.is_empty() {
                    break;
                }
            }

            // Capture any bytes BufReader read-ahead past the CONNECT response
            // headers — the tunneled peer's first message can arrive in the
            // same TCP segment. Dropping them (the previous behavior) silently
            // ate up to 8 KiB of read-ahead, corrupting the first protocol
            // message. Mirrors the WS upgrade paths' leftover handling.
            let leftover = reader.buffer().to_vec();
            let stream = reader.into_inner();

            if !leftover.is_empty() {
                tracing::debug!(
                    leftover_len = leftover.len(),
                    "proxy CONNECT: replaying {} read-ahead bytes via BufferedRead",
                    leftover.len()
                );
                return Ok(IoStream::BufferedRead(
                    leftover,
                    0,
                    Box::new(IoStream::Tcp(stream)),
                ));
            }
            return Ok(IoStream::Tcp(stream));
        }
        "socks5" | "socks5h" => {
            // SOCKS5 handshake. Go golib semantics:
            // - "socks5": target hostname resolved locally (must be an IP
            //   by the time it reaches us); "socks5h": remote DNS — the
            //   hostname is sent to the proxy via ATYP 0x03.
            // - userinfo → RFC 1929 username/password auth (method 0x02).
            let use_auth = auth.is_some();
            let methods: &[u8] = if use_auth {
                &[0x05, 0x02, 0x00, 0x02] // no-auth + user/pass
            } else {
                &[0x05, 0x01, 0x00] // no-auth only
            };
            maybe_timeout_io(
                deadline,
                async {
                    stream.write_all(methods).await?;
                    stream.flush().await
                },
                "SOCKS5 auth write timeout",
                "SOCKS5 auth write",
            )
            .await?;

            // 2. Read server response: [0x05, method]
            let mut auth_resp = [0u8; 2];
            maybe_timeout_io(
                deadline,
                stream.read_exact(&mut auth_resp),
                "SOCKS5 auth read timeout",
                "SOCKS5 auth read",
            )
            .await?;

            if auth_resp[0] != 0x05 {
                return Err(crate::Error::Transport(
                    format!("SOCKS5 auth rejected: {:02x?}", auth_resp).into(),
                ));
            }

            if auth_resp[1] == 0x02 {
                // RFC 1929 username/password sub-negotiation. The server
                // demanded credentials we never offered (no userinfo in the
                // proxy URL) — a broken or malicious proxy. Fail the dial
                // instead of panicking on remote input.
                let (user, pass) = match auth {
                    Some(creds) => creds,
                    None => {
                        return Err(crate::Error::Transport(
                            "SOCKS5 auth rejected: server requires username/password but none configured"
                                .into(),
                        ));
                    }
                };
                let mut auth_msg = Vec::with_capacity(3 + user.len() + pass.len());
                auth_msg.push(0x01);
                auth_msg.push(user.len() as u8);
                auth_msg.extend_from_slice(user.as_bytes());
                auth_msg.push(pass.len() as u8);
                auth_msg.extend_from_slice(pass.as_bytes());
                maybe_timeout_io(
                    deadline,
                    async {
                        stream.write_all(&auth_msg).await?;
                        stream.flush().await
                    },
                    "SOCKS5 user/pass write timeout",
                    "SOCKS5 user/pass write",
                )
                .await?;
                let mut auth_status = [0u8; 2];
                maybe_timeout_io(
                    deadline,
                    stream.read_exact(&mut auth_status),
                    "SOCKS5 user/pass read timeout",
                    "SOCKS5 user/pass read",
                )
                .await?;
                if auth_status[0] != 0x01 || auth_status[1] != 0x00 {
                    return Err(crate::Error::Transport(
                        format!("SOCKS5 user/pass auth failed: {:02x?}", auth_status).into(),
                    ));
                }
            } else if auth_resp[1] != 0x00 {
                return Err(crate::Error::Transport(
                    format!("SOCKS5 auth rejected: method={}", auth_resp[1]).into(),
                ));
            }

            // 3. Build the CONNECT request. socks5h sends the hostname as a
            // domain (ATYP 0x03) so the proxy performs remote DNS; plain
            // socks5 requires an IP (resolved locally).
            let mut connect_req = Vec::with_capacity(10 + target_host.len());
            connect_req.extend_from_slice(&[0x05, 0x01, 0x00]); // SOCKS5, CONNECT, reserved
            if scheme == "socks5h" {
                let domain = target_host.as_bytes();
                if domain.is_empty() || domain.len() > 255 {
                    return Err(crate::Error::Transport(
                        "SOCKS5h: invalid domain length".into(),
                    ));
                }
                connect_req.push(0x03); // domain
                connect_req.push(domain.len() as u8);
                connect_req.extend_from_slice(domain);
            } else {
                let target_ip: std::net::IpAddr = target_host.parse().map_err(|_| {
                    crate::Error::Transport(
                        format!("SOCKS5: cannot resolve hostname '{target_host}' — use socks5h or an IP").into(),
                    )
                })?;
                match target_ip {
                    std::net::IpAddr::V4(ip) => {
                        connect_req.push(0x01); // IPv4
                        connect_req.extend_from_slice(&ip.octets());
                    }
                    std::net::IpAddr::V6(ip) => {
                        connect_req.push(0x04); // IPv6
                        connect_req.extend_from_slice(&ip.octets());
                    }
                }
            }
            connect_req.extend_from_slice(&target_port.to_be_bytes());

            maybe_timeout_io(
                deadline,
                async {
                    stream.write_all(&connect_req).await?;
                    stream.flush().await
                },
                "SOCKS5 connect write timeout",
                "SOCKS5 connect write",
            )
            .await?;

            // 4. Read connect response: [0x05, rep, 0x00, atyp, bind_addr..., bind_port...]
            let mut resp = [0u8; 10];
            maybe_timeout_io(
                deadline,
                stream.read_exact(&mut resp),
                "SOCKS5 connect read timeout",
                "SOCKS5 connect read",
            )
            .await?;

            if resp[0] != 0x05 || resp[1] != 0x00 {
                return Err(crate::Error::Transport(
                    format!("SOCKS5 connect rejected: rep=0x{:02x}", resp[1]).into(),
                ));
            }

            // Read remaining bind address bytes.
            // resp[4..10] already contains first 6 bytes of bind address.
            // IPv4: 4(IP)+2(port)=6 → all already in resp[4..10] → extra=0.
            // IPv6: 16(IP)+2(port)=18 → 6 in resp[4..10] → extra=12.
            // Domain (ATYP 0x03): resp[4] = name length, then name + 2 port
            // bytes; resp[5..10] already holds up to 5 of those, so a bind
            // reply with a domain address must not leave its tail in the
            // stream (it would be parsed as FRP frame bytes and desync the
            // tunnel). Length 0 would be malformed per RFC 1928.
            let (extra, bad_len) = match resp[3] {
                0x01 => (0, false),
                0x04 => (12, false),
                0x03 => {
                    let len = resp[4] as usize;
                    if len == 0 {
                        (0, true)
                    } else {
                        ((len + 2).saturating_sub(5), false)
                    }
                }
                _ => (0, true),
            };
            if bad_len {
                return Err(crate::Error::Transport(
                    format!(
                        "SOCKS5 connect: malformed bind address ATYP 0x{:02x}",
                        resp[3]
                    )
                    .into(),
                ));
            }
            if extra > 0 {
                let mut extra_buf = vec![0u8; extra];
                maybe_timeout_io(
                    deadline,
                    stream.read_exact(&mut extra_buf),
                    "SOCKS5 bind addr read timeout",
                    "SOCKS5 bind addr read",
                )
                .await?;
            }
        }
        other => {
            return Err(crate::Error::Transport(
                format!("unsupported proxy scheme: '{other}'. Supported: http, socks5, socks5h")
                    .into(),
            ));
        }
    }

    Ok(IoStream::Tcp(stream))
}

/// Decide whether an HTTP CONNECT proxy accepted the tunnel, from its
/// status line as read by `read_until(b'\n')` (i.e. including the trailing
/// "\r\n"). Mirrors Go golib `httpProxyAfterHook` (net/dial_option.go,
/// `http.ReadResponse` + `StatusCode != 200`) status-line parsing exactly
/// (net/http/response.go:168-184):
///
/// - the line terminator is stripped first (textproto.ReadLine elides
///   "\r\n" / "\n");
/// - `strings.Cut(line, " ")` splits on the FIRST space into proto + status
///   — no space at all is "malformed HTTP response", so a tab-separated
///   line leaves the tab in Proto and fails ParseHTTPVersion below;
/// - `strings.TrimLeft(status, " ")` — extra spaces between the version and
///   the code are legal ("HTTP/1.1  200 OK");
/// - the status code is the first space-delimited token of status, and
///   `len(statusCode) != 3` is "malformed HTTP status code" — checked
///   BEFORE Atoi, so "0200" (4 chars) is rejected like "2000";
/// - `strconv.Atoi(statusCode)` must succeed (a non-numeric code like
///   "20O" is rejected);
/// - `ParseHTTPVersion(proto)` must pass (a non-HTTP proto like "FOO" is
///   rejected);
/// - golib then requires `StatusCode == 200` ("201" and friends fail).
///
/// `code.parse::<u16>() == Ok(200)` is outcome-identical to Go's
/// Atoi + `== 200` for a 3-char token (Atoi's "+"/"-" prefixes never
/// produce 200 within 3 characters).
fn parse_connect_status_line(line: &str) -> bool {
    // textproto.ReadLine strips the trailing "\r\n" (bare "\n" too).
    let line = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(line);

    // Go: proto, status, ok := strings.Cut(line, " ")
    let (proto, status) = match line.split_once(' ') {
        Some(pair) => pair,
        None => return false, // "malformed HTTP response"
    };
    // Go: resp.Status = strings.TrimLeft(status, " ")
    let status = status.trim_start_matches(' ');
    // Go: statusCode, _, _ := strings.Cut(resp.Status, " ") — no space in
    // the status means the whole status is the code.
    let code = match status.split_once(' ') {
        Some((code, _)) => code,
        None => status,
    };
    if code.len() != 3 {
        return false; // "malformed HTTP status code" (checked before Atoi)
    }
    if code.parse::<u16>() != Ok(200) {
        // Go: Atoi must succeed and golib requires StatusCode == 200.
        return false;
    }
    crate::textproto::is_valid_http_version(proto)
}

/// Parse a proxy URL into (scheme, auth, host, port).
///
/// Supports `scheme://host:port` and `scheme://user:pass@host:port`
/// (Go golib `ParseProxyURL` semantics). `auth` is `Some((user, pass))`
/// when userinfo is present.
#[allow(clippy::type_complexity)]
fn parse_proxy_url(url: &str) -> Result<(&str, Option<(&str, &str)>, &str, u16), crate::Error> {
    let (scheme, rest) = url.split_once("://").ok_or_else(|| {
        crate::Error::Transport(format!("invalid proxy URL '{url}': missing scheme").into())
    })?;

    // Optional userinfo: "user:pass@host:port" (golib ParseProxyURL).
    let (auth, hostport) = match rest.rsplit_once('@') {
        Some((userinfo, hostport)) if !userinfo.is_empty() && !hostport.is_empty() => {
            let (user, pass) = match userinfo.split_once(':') {
                Some((u, p)) => (u, p),
                None => (userinfo, ""),
            };
            (Some((user, pass)), hostport)
        }
        _ => (None, rest),
    };

    let (host, port_str) = if let Some((h, p)) = hostport.rsplit_once(':') {
        (h, p)
    } else {
        return Err(crate::Error::Transport(
            format!("invalid proxy URL '{url}': missing port").into(),
        ));
    };

    let port: u16 = port_str.parse().map_err(|_| {
        crate::Error::Transport(format!("invalid proxy port '{port_str}' in '{url}'").into())
    })?;

    // Strip brackets from IPv6 addresses
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);

    Ok((scheme, auth, host, port))
}

/// Connect to the server with the given options.
///
/// Mirrors Go frp `#5706`: `opts.dial_timeout_secs == 0` disables the dial
/// deadline; `> 0` enforces one unified deadline across DNS resolution,
/// TCP/KCP/proxy connect, the `0x17` custom TLS head byte write, TLS
/// handshake, and WebSocket HTTP upgrade.
pub async fn dial_server(opts: &DialOptions) -> Result<IoStream, crate::Error> {
    let deadline = dial_deadline_from_secs(opts.dial_timeout_secs);

    #[cfg(feature = "quic")]
    if opts.protocol == TransportProtocol::Quic {
        return dial_server_quic(opts, deadline).await;
    }

    let fut = dial_server_non_quic(opts, deadline);
    match deadline {
        Some(dl) => tokio::time::timeout_at(dl, fut)
            .await
            .map_err(|_| crate::Error::Transport("dial server timeout".into()))?,
        None => fut.await,
    }
}

#[cfg(feature = "quic")]
async fn dial_server_quic(
    opts: &DialOptions,
    deadline: Option<tokio::time::Instant>,
) -> Result<IoStream, crate::Error> {
    let resolve_fut = async {
        let target_ip = if let Some(ref dns) = opts.dns_server {
            if !dns.is_empty() {
                resolve_host_with_dns(&opts.server_addr, dns).await?
            } else {
                opts.server_addr.clone()
            }
        } else {
            opts.server_addr.clone()
        };
        let addr = crate::format_socket_addr(&target_ip, opts.server_port);
        let peers = resolve::resolve_peers(&addr).await.map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                crate::Error::Transport(format!("DNS resolve '{addr}': no records found").into())
            } else {
                crate::Error::Transport(format!("invalid server address '{addr}': {e}").into())
            }
        })?;
        Ok::<SocketAddr, crate::Error>(resolve::pick_for_resolve(&peers, addr.contains('[')))
    };
    let udp_peer = match deadline {
        Some(dl) => tokio::time::timeout_at(dl, resolve_fut)
            .await
            .map_err(|_| crate::Error::Transport("dial server timeout".into()))??,
        None => resolve_fut.await?,
    };
    let addr = udp_peer.to_string();
    let server_name = if !opts.tls_server_name.is_empty() {
        &opts.tls_server_name
    } else {
        &opts.server_addr
    };
    let ca_file = opts.tls_ca_file.as_deref();
    let (stream, _conn) = crate::quic::dial_quic_until(
        &addr,
        server_name,
        ca_file,
        deadline,
        opts.tls_use_system_ca,
        opts.tls_skip_verify,
    )
    .await
    .map_err(|e| crate::Error::Transport(format!("QUIC dial: {e}").into()))?;
    Ok(IoStream::Quic(stream))
}

async fn dial_server_non_quic(
    opts: &DialOptions,
    deadline: Option<tokio::time::Instant>,
) -> Result<IoStream, crate::Error> {
    // Round 6: was `any(tls, websocket)` — websocket-only builds warned
    // unused (every write_all call site sits inside a `cfg(feature =
    // "tls")` branch; the unconditional TCP branch guarantees use whenever
    // tls is on).
    #[cfg(feature = "tls")]
    use tokio::io::AsyncWriteExt;

    // Resolve server_addr via custom DNS server if configured.
    // Otherwise let TcpStream::connect use system DNS.
    let target_ip = if let Some(ref dns) = opts.dns_server {
        if !dns.is_empty() {
            resolve_host_with_dns(&opts.server_addr, dns).await?
        } else {
            opts.server_addr.clone()
        }
    } else {
        opts.server_addr.clone()
    };
    let addr = crate::format_socket_addr(&target_ip, opts.server_port);
    // Resolve once and keep every address. Go's `net.Dial` tries all of them
    // (`net/dial.go:552-560`, `:659-745`), and a name such as `localhost` on
    // macOS answers `[::1]` first — so taking only `.next()` left an IPv4-only
    // listener unreachable on every transport.
    let peers = resolve::resolve_peers(&addr).await.map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            crate::Error::Transport(format!("DNS resolve '{addr}': no records found").into())
        } else {
            crate::Error::Transport(format!("invalid server address '{addr}': {e}").into())
        }
    })?;
    // Go's `Resolve{UDP,TCP}Addr` returns one address, by `addrList.forResolve`
    // (`net/ipsock.go:79-107`): IPv4 is preferred unless the dialled string is a
    // bracketed IPv6 literal. Go tests the *string* for `[`, not the resolved
    // family, so the check is made on `addr` here too.
    let bracketed_literal = addr.contains('[');
    #[cfg_attr(not(feature = "kcp"), allow(unused_variables))]
    let udp_peer = resolve::pick_for_resolve(&peers, bracketed_literal);
    let peer = peers[0];

    match opts.protocol {
        #[cfg(feature = "kcp")]
        TransportProtocol::Kcp => {
            // A datagram transport cannot observe a dead address — a packet to
            // an unreachable peer is dropped, not refused — so there is nothing
            // to fall back on here. Dial the one address Go's
            // `net.ResolveUDPAddr` (what kcp-go's `Dial` uses) would return
            // (`net/ipsock.go:79-107`), resolved exactly once above so the
            // address dialled is the one the KCP+TLS stream reports as its
            // `peer_addr`.
            let addr = udp_peer.to_string();
            let kcp_cfg = crate::kcp::kcp_client_config(
                opts.kcp_dead_link,
                opts.kcp_liveness_probe,
                opts.kcp_sender_thread,
            );
            let stream = crate::kcp::dial_kcp(&addr, kcp_cfg)
                .await
                .map_err(|e| crate::Error::Transport(format!("KCP dial: {e}").into()))?;
            // KCP+TLS (Go frp compat): Go frpc wraps the KCP stream in TLS
            // with the 0x17 head byte; the server accept path handles both
            // 0x17-prefixed and raw ClientHello.
            if opts.tls_enable {
                #[cfg(not(feature = "tls"))]
                {
                    // No `tls` in this build: refuse before any TLS work. Keep
                    // the `return` here: in this arm the diverging statement is
                    // the shape that compiles — the opposite of the TCP arm
                    // below. Both mutations were measured in a scratch copy with
                    // `-D warnings`, `--features kcp`:
                    //   * keyword removed, `;` kept (`Err(..);`): the value is
                    //     discarded and `Result`'s `T` is never constrained —
                    //     `error[E0282]: type annotations needed` ("cannot infer
                    //     type of the type parameter `T` declared on the enum
                    //     `Result`");
                    //   * keyword AND `;` removed (`Err(..)` as the block's
                    //     value): `error[E0308]: mismatched types`, "expected
                    //     `()`, found `Result<_, Error>`", whose `help:` offers
                    //     to put the `;` or the `return` back.
                    // Two things are at work here. First, the enclosing `match`
                    // each refusal sits in: the match holding this arm is an
                    // expression statement with no trailing `;`, so its arms are
                    // `()`, while the match holding the TCP arm is the
                    // function's tail, so its arms must yield
                    // `Result<IoStream, Error>` — which is why a discarded
                    // value is the `E0308` there and a discarded `()` body is
                    // legal here. Second, once the `Err(..)` is discarded as a
                    // statement nothing constrains the `Ok` type parameter `T`
                    // of that `Result`, which is the `E0282` above — the
                    // compiler's own wording is "cannot infer type of the type
                    // parameter `T` declared on the enum `Result`". Give the
                    // `else` a value instead and the same mutation reports
                    // `E0308` on that value, not `E0282`.
                    //
                    // Unlike the TCP and WSS arms, `clippy::needless_return`
                    // does not fire on this one — measured in the four `kcp`
                    // configurations named in the CI residue comment in
                    // `.github/workflows/ci.yml` (`kcp`, `kcp,compression`,
                    // `websocket,kcp`, `kcp,websocket,tcp-mux,stun`); a
                    // `compile_error!` probe confirmed those four compile this
                    // arm. That is the scope of those four names, not the set of
                    // every configuration that enables `kcp` — `default` enables
                    // it, and so does every combination containing it. The cause
                    // of that suppression was NOT isolated (a synthetic `if c
                    // { return Err(..) } else { return Ok(0) }` arm *is*
                    // linted), so read the measurement, not a reason.
                    return Err(crate::Error::Transport(
                        "TLS support not compiled (enable the 'tls' feature)".into(),
                    ));
                }
                #[cfg(feature = "tls")]
                {
                    let mut stream = stream;
                    if !opts.disable_custom_tls_first_byte {
                        stream.write_all(&[FRP_TLS_HEAD_BYTE]).await.map_err(|e| {
                            crate::Error::Transport(format!("write TLS head byte: {e}").into())
                        })?;
                        stream.flush().await.map_err(|e| {
                            crate::Error::Transport(format!("flush TLS head byte: {e}").into())
                        })?;
                    }
                    let connector = build_tls_connector_skip_verify(
                        opts.tls_ca_file.as_deref(),
                        opts.tls_cert_file.as_deref(),
                        opts.tls_key_file.as_deref(),
                        opts.tls_skip_verify,
                        opts.tls_use_system_ca,
                    )?;
                    let server_name = if !opts.tls_server_name.is_empty() {
                        opts.tls_server_name.clone()
                    } else {
                        opts.server_addr.clone()
                    };
                    let server_name = rustls::pki_types::ServerName::try_from(server_name)
                        .map_err(|e| {
                            crate::Error::Transport(format!("invalid server name: {e}").into())
                        })?;
                    let peer_addr = udp_peer;
                    let tls = connector.connect(server_name, stream).await.map_err(|e| {
                        crate::Error::Transport(format!("KCP TLS connect: {e}").into())
                    })?;
                    return Ok(IoStream::Tls(
                        Box::new(tokio_rustls::TlsStream::Client(tls)),
                        peer_addr,
                    ));
                }
            } else {
                return Ok(IoStream::Kcp(stream));
            }
        }
        _ => {}
    }

    // TCP, WebSocket, WSS: connect via upstream proxy if configured, otherwise
    // direct TCP. A direct connection tries every resolved address in Go's
    // `net.Dial` order, so a name whose first address has no listener still
    // connects on a later one; a proxied one keeps the first resolved address,
    // because the proxy — not this process — makes the connection.
    //
    // `connected_peer` is read only by the TLS wrappers (the TCP arm and the
    // WSS arm), so a build without `tls` carries it unused.
    #[cfg_attr(not(feature = "tls"), allow(unused_mut, unused_variables))]
    let (mut stream, connected_peer): (IoStream, SocketAddr) = match opts.proxy_url.as_deref() {
        Some("") | None => {
            // Empty string (or no proxy) = direct connection
            let (stream, used_peer) = connect_direct_any(&addr, &peers, opts, deadline).await?;
            (IoStream::Tcp(stream), used_peer)
        }
        Some(proxy_url) => {
            // socks5h: the proxy resolves the hostname (remote DNS) — pass the
            // original server_addr instead of the locally resolved IP.
            let proxy_target = if proxy_url.starts_with("socks5h://") {
                &opts.server_addr
            } else {
                &target_ip
            };
            (
                connect_via_proxy_until(
                    proxy_url,
                    proxy_target,
                    opts.server_port,
                    deadline,
                    opts.keepalive_secs,
                )
                .await?,
                peer,
            )
        }
    };

    // Tls detect / yamux wrapping / V2-V1 detection are all handled by the
    // accept-side dispatch. The dial side writes V2 magic at the call site
    // (control.rs) after all transport layers are established, matching Go frp
    // v0.70's pattern (WriteMagicIfV2 on the fully-upgraded connector result).
    match opts.protocol {
        TransportProtocol::Tcp => {
            if opts.tls_enable {
                #[cfg(not(feature = "tls"))]
                {
                    // With `tls` off this block's value IS the refusal: it is
                    // the surviving tail expression of this `if` body, so the
                    // arm returns `Err` instead of falling through to the
                    // `else` arm's plaintext stream.
                    //
                    // Measured, not assumed (scratch copies, `-D warnings`).
                    // The `return` keyword was never the load-bearing part —
                    // the tail position is:
                    //   * `return` AND its trailing `;` both removed, leaving
                    //     `Err(..)` as this block's tail expression: rc 0 in
                    //     `--features kcp` and `--features websocket` (tls off),
                    //     and the same `Err` is still what the arm returns —
                    //     pinned at runtime by
                    //     `dial_server_refuses_tls_when_tls_is_not_compiled`;
                    //   * only the keyword removed, `;` kept: the value is
                    //     discarded, this block becomes `()`, and the `if`/`else`
                    //     arms stop unifying — `error[E0308]: mismatched types`,
                    //     "expected `Result<IoStream, Error>`, found `()`", whose
                    //     span is this `if` body's block (the brace above, not
                    //     the `Err(..)` line) and whose `help:` points at the
                    //     `;` to remove. Measured in the bare configuration,
                    //     `--features kcp` and `--features websocket`. That is
                    //     the failure the old "missing `return`" wording
                    //     described, and it is about the `;`, not the keyword.
                    Err(crate::Error::Transport(
                        "TLS support not compiled (enable the 'tls' feature)".into(),
                    ))
                }
                #[cfg(feature = "tls")]
                {
                    if !opts.disable_custom_tls_first_byte {
                        // Write FRPTLSHeadByte (0x17) before TLS handshake, matching Go frp v0.69.1
                        stream.write_all(&[FRP_TLS_HEAD_BYTE]).await.map_err(|e| {
                            crate::Error::Transport(format!("write TLS head byte: {e}").into())
                        })?;
                        stream.flush().await.map_err(|e| {
                            crate::Error::Transport(format!("flush TLS head byte: {e}").into())
                        })?;
                    }
                    let connector = build_tls_connector_skip_verify(
                        opts.tls_ca_file.as_deref(),
                        opts.tls_cert_file.as_deref(),
                        opts.tls_key_file.as_deref(),
                        opts.tls_skip_verify,
                        opts.tls_use_system_ca,
                    )?;
                    let server_name = if !opts.tls_server_name.is_empty() {
                        opts.tls_server_name.clone()
                    } else {
                        opts.server_addr.clone()
                    };
                    let server_name = rustls::pki_types::ServerName::try_from(server_name)
                        .map_err(|e| {
                            crate::Error::Transport(format!("invalid server name: {e}").into())
                        })?;
                    let peer_addr = connected_peer;
                    let tls = connector
                        .connect(server_name, stream)
                        .await
                        .map_err(|e| crate::Error::Transport(format!("TLS connect: {e}").into()))?;
                    Ok(IoStream::Tls(
                        Box::new(tokio_rustls::TlsStream::Client(tls)),
                        peer_addr,
                    ))
                }
            } else {
                Ok(stream)
            }
        }
        #[cfg(feature = "websocket")]
        TransportProtocol::WebSocket | TransportProtocol::Wss => {
            let is_wss = opts.protocol == TransportProtocol::Wss || opts.tls_enable;
            let host = if !opts.tls_server_name.is_empty() {
                opts.tls_server_name.clone()
            } else {
                opts.server_addr.clone()
            };

            if is_wss {
                // WSS raw mode: TLS handshake + manual HTTP upgrade.
                // Avoids tungstenite UTF-8 validation on TEXT frames from Go frps.
                //
                // Same shape as the TCP arm above, and reachable in a second
                // measured configuration: `clippy -p frp-core
                // --no-default-features --features websocket --all-targets`
                // was red here for the same `clippy::needless_return` with tls
                // off. The block's value is this `if` body's tail expression,
                // so the refusal — not the plaintext `else` arm — is what the
                // arm returns.
                #[cfg(not(feature = "tls"))]
                {
                    Err(crate::Error::Transport(
                        "TLS support not compiled (enable the 'tls' feature for WSS)".into(),
                    ))
                }
                #[cfg(feature = "tls")]
                {
                    if !opts.disable_custom_tls_first_byte {
                        stream.write_all(&[FRP_TLS_HEAD_BYTE]).await.map_err(|e| {
                            crate::Error::Transport(format!("write TLS head byte: {e}").into())
                        })?;
                        stream.flush().await.map_err(|e| {
                            crate::Error::Transport(format!("flush TLS head byte: {e}").into())
                        })?;
                    }
                    let connector = build_tls_connector_skip_verify(
                        opts.tls_ca_file.as_deref(),
                        opts.tls_cert_file.as_deref(),
                        opts.tls_key_file.as_deref(),
                        opts.tls_skip_verify,
                        opts.tls_use_system_ca,
                    )?;
                    let server_name = if !opts.tls_server_name.is_empty() {
                        opts.tls_server_name.clone()
                    } else {
                        opts.server_addr.clone()
                    };
                    let server_name = rustls::pki_types::ServerName::try_from(server_name)
                        .map_err(|e| {
                            crate::Error::Transport(format!("invalid server name: {e}").into())
                        })?;
                    let tls_stream = connector
                        .connect(server_name, stream)
                        .await
                        .map_err(|e| crate::Error::Transport(format!("TLS connect: {e}").into()))?;
                    connect_ws_raw_until(
                        tls_stream,
                        &host,
                        opts.server_port,
                        FRP_WEBSOCKET_PATH,
                        "https",
                        deadline,
                    )
                    .await
                }
            } else {
                // Plain WS: use raw mode to tolerate TEXT frames with
                // non-UTF-8 payload from Go frps (golang.org/x/net/websocket).
                connect_ws_raw_until(
                    stream,
                    &host,
                    opts.server_port,
                    FRP_WEBSOCKET_PATH,
                    "http",
                    deadline,
                )
                .await
            }
        }
        #[cfg(feature = "kcp")]
        TransportProtocol::Kcp => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "KCP should be handled before TCP connect path",
        )
        .into()),
        #[cfg(feature = "quic")]
        TransportProtocol::Quic => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "QUIC should be handled before TCP connect path",
        )
        .into()),
    }
}

/// Detect connection type by reading first 7 bytes from the stream (consuming).
///
/// If the 7 bytes match V2 magic, returns `(V2, IoStream::Tcp(stream))` —
/// magic consumed, stream ready for V2 framing.
///
/// If no match, wraps consumed bytes in `IoStream::PreRead` and classifies
/// by the first byte. Downstream handlers receive the exact same byte stream.
///
/// ## Read timeout
///
/// No timeout is applied inside this function: the caller wraps the call with
/// the connection-read timeout so the value stays in one place. frp-server
/// applies 10s, matching the compile-time `connReadTimeout = 10 * time.Second`
/// constant in Go frp v0.70.1 `server/service.go`. That constant is **not**
/// configurable — there is no `ServerConfig.Transport.connReadTimeout` field.
pub async fn detect_and_strip_magic(
    mut stream: tokio::net::TcpStream,
) -> Result<(ConnectionType, IoStream), crate::Error> {
    use tokio::io::AsyncReadExt;

    let mut magic_buf = [0u8; 7];
    if let Err(e) = stream.read_exact(&mut magic_buf).await {
        return Err(crate::Error::Transport(
            format!("read connection magic: {e}").into(),
        ));
    }

    if magic_buf == crate::protocol::V2_MAGIC_BYTES {
        return Ok((ConnectionType::V2, IoStream::Tcp(stream)));
    }

    let first_byte = magic_buf[0];
    let ct = match first_byte {
        FRP_TLS_HEAD_BYTE | FRP_TLS_DIRECT_BYTE => ConnectionType::Tls(first_byte),
        #[cfg(feature = "websocket")]
        b'G' => ConnectionType::WebSocket,
        b => ConnectionType::V1(b),
    };

    Ok((ct, IoStream::PreRead(magic_buf.to_vec(), Box::new(stream))))
}

// consume_tls_head_byte removed — dead code. detect_and_strip_magic
// consumes TLS magic upfront during connection classification.

/// Base64 encode (RFC 4648). Shared by the WebSocket upgrade key and the
/// HTTP proxy Basic auth header — kept outside the websocket feature gate.
fn base64_encode(bytes: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        s.push(CHARS[((triple >> 18) & 0x3f) as usize] as char);
        s.push(CHARS[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            s.push(CHARS[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            s.push('=');
        }
        if chunk.len() > 2 {
            s.push(CHARS[(triple & 0x3f) as usize] as char);
        } else {
            s.push('=');
        }
    }
    s
}

/// Accept a WebSocket connection on a raw TcpStream.
///
/// Does NOT use tungstenite — Go frp v0.70.1 (`golang.org/x/net/websocket`)
/// sends frp V1 frames as BINARY frames (BinaryFrame). The Raw path handles
/// both binary and text frames for backward compatibility.
///
/// This implementation handles the HTTP upgrade manually and returns a
/// WsByteStream in Raw mode — all data frames are treated as opaque bytes.
#[cfg(feature = "websocket")]
pub async fn accept_websocket(stream: IoStream) -> Result<IoStream, crate::Error> {
    use tokio::io::{AsyncWriteExt, BufReader};

    let mut reader = BufReader::new(stream);
    let mut key = String::new();
    let mut is_upgrade = false;
    let mut first_line = true;
    let mut valid_path = false;

    // Read HTTP upgrade request with size limits and timeout.
    // Uses a bounded byte-oriented parser: checks limits BEFORE extending
    // buffers, unlike read_line which extends the String unboundedly until
    // a newline arrives.
    const MAX_LINE_LEN: usize = 16 * 1024; // 16 KiB per header line
    const MAX_TOTAL_HEADERS: usize = 64 * 1024; // 64 KiB total headers
    const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

    let header_result = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::with_capacity(4096);
        let mut total_bytes = 0usize;
        loop {
            // Read one byte at a time to stay bounded. BufReader's internal
            // buffer (default 8 KiB) amortises the syscall cost, so this is
            // not one syscall per byte.
            let mut byte = [0u8; 1];
            reader
                .read_exact(&mut byte)
                .await
                .map_err(|e| crate::Error::Transport(format!("WS read request: {e}").into()))?;
            buf.push(byte[0]);
            total_bytes += 1;

            // Check total limit BEFORE allowing more reads.
            if total_bytes > MAX_TOTAL_HEADERS {
                return Err(crate::Error::Transport(TransportError::WebSocketUpgrade(
                    "request headers too large".into(),
                )));
            }

            // Only parse when we hit a newline.
            if byte[0] != b'\n' {
                continue;
            }

            // Got a complete line — check per-line length.
            if buf.len() > MAX_LINE_LEN {
                return Err(crate::Error::Transport(TransportError::WebSocketUpgrade(
                    format!(
                        "header line too long ({} bytes, max {})",
                        buf.len(),
                        MAX_LINE_LEN
                    ),
                )));
            }

            let line = String::from_utf8_lossy(&buf);
            let line_str = line.as_ref();

            if line_str == "\r\n" || line_str == "\n" || line_str.is_empty() {
                break;
            }
            if first_line {
                // Validate request line: GET /~!frp HTTP/1.x
                first_line = false;
                let parts: Vec<&str> = line_str.split_whitespace().collect();
                if parts.len() < 2 || !parts[0].eq_ignore_ascii_case("GET") {
                    return Err(crate::Error::Transport(TransportError::WebSocketUpgrade(
                        format!("expected GET request, got: {}", line_str.trim()),
                    )));
                }
                if parts[1] == FRP_WEBSOCKET_PATH {
                    valid_path = true;
                }
            }
            if line_str.len() > 1 {
                let lower = line_str.to_lowercase();
                if lower.starts_with("sec-websocket-key:") {
                    key = line_str
                        .split_once(':')
                        .map(|x| x.1)
                        .unwrap_or("")
                        .trim()
                        .to_string();
                } else if lower.starts_with("upgrade:") && lower.contains("websocket") {
                    is_upgrade = true;
                }
            }
            // Reset for next line.
            buf.clear();
        }
        Ok(())
    })
    .await;

    match header_result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_elapsed) => {
            return Err(crate::Error::Transport(TransportError::WebSocketUpgrade(
                "handshake timed out".into(),
            )));
        }
    }

    if key.is_empty() {
        return Err(crate::Error::Transport("Missing Sec-WebSocket-Key".into()));
    }
    if !is_upgrade {
        return Err(crate::Error::Transport(TransportError::WebSocketUpgrade(
            "missing Upgrade: websocket header".into(),
        )));
    }
    if !valid_path {
        return Err(crate::Error::Transport(TransportError::WebSocketUpgrade(
            format!("unexpected path (expected {})", FRP_WEBSOCKET_PATH),
        )));
    }

    // Compute accept key: base64(sha1(key + magic GUID))
    let mut hasher = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    hasher.update(key.as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let hash = hasher.finish();
    let accept = base64_encode(hash.as_ref());

    // Send HTTP 101 Switching Protocols.
    // Capture any bytes BufReader may have read-ahead past headers
    // (defensive: client should wait for 101 before sending frames).
    let leftover = reader.buffer().to_vec();
    tracing::debug!(
        leftover_len = leftover.len(),
        leftover_first16 = %if !leftover.is_empty() {
            leftover.iter().take(16).map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join("")
        } else {
            String::from("(empty)")
        },
        "accept_websocket leftover: {} bytes",
        leftover.len()
    );
    let mut stream = reader.into_inner();

    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream
        .write_all(resp.as_bytes())
        .await
        .map_err(|e| crate::Error::Transport(format!("WS write response: {e}").into()))?;

    // Feed leftover BufReader bytes back so WsByteStream parses them
    // as WebSocket frames. Works with any IoStream variant (Tcp, Tls,
    // BufferedRead, etc.) — no TcpStream extraction needed.
    let raw_stream: Box<dyn AsyncReadWrite> = if !leftover.is_empty() {
        tracing::trace!(
            leftover_len = leftover.len(),
            "Replaying {} BufReader leftover bytes for WS frame parsing",
            leftover.len()
        );
        Box::new(IoStream::BufferedRead(leftover, 0, Box::new(stream)))
    } else {
        Box::new(stream)
    };
    let ws = WsByteStream::from_raw(raw_stream, false);
    Ok(IoStream::WebSocket(ws))
}

/// Accept a WebSocket upgrade from pre-peeked HTTP request bytes and a raw stream.
///
/// Unlike [`accept_websocket`], this function does NOT wrap the stream in a
/// `BufReader` — it parses the HTTP request from `peeked` (already read from the
/// stream) and writes the 101 response directly to `raw`. Any bytes pipelined
/// after the HTTP headers (`extra`) are replayed through a single
/// [`IoStream::BufferedRead`] layer placed *below* the WsByteStream, so they
/// reach the WS frame parser's input before any further socket bytes. This is
/// the correct replay mechanism: a `BufReader` would silently swallow bytes and
/// corrupt reads when the inner stream is TLS, whereas a single `BufferedRead`
/// only prepends the captured plaintext and preserves ordering.
#[cfg(feature = "websocket")]
pub async fn accept_websocket_from_peeked(
    peeked: Vec<u8>,
    mut raw: IoStream,
) -> Result<IoStream, crate::Error> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Parse HTTP headers from peeked data with size limits and timeout,
    // matching accept_websocket()'s protections.
    const MAX_TOTAL_HEADERS: usize = 64 * 1024;
    const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

    let mut buf = peeked;
    let mut read_more = false;
    // `buf` is monotonic here (seeded with the peeked bytes, only extended;
    // the terminal `split_off` happens right after the terminating feed), so
    // one scanner created at entry is safe across reads — its first feed
    // scans the seed, later feeds resume past the scanned watermark (round-17
    // finding D): a 1-byte drip no longer re-scans the full accumulated
    // buffer per iteration.
    let mut scanner = crate::textproto::HeadEndScanner::new();
    let extra: Vec<u8> = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        loop {
            // Go textproto.ReadLine semantics (textproto::head_end): the head
            // ends at the FIRST blank line under '\n' line ends with ONE
            // optional trailing '\r' stripped — LF-only/mixed-EOL heads are
            // legal and terminate here, not at the 64 KiB cap. CRLF heads
            // land at the same byte as the old "\r\n\r\n" window scan.
            if let Some(end) = scanner.feed(&buf) {
                let tail = buf.split_off(end);
                buf.truncate(end);
                return Ok::<_, crate::Error>(tail);
            }
            read_more = true;
            // Check size limit BEFORE reading more.
            if buf.len() >= MAX_TOTAL_HEADERS {
                return Err(crate::Error::Transport(TransportError::WebSocketUpgrade(
                    "request headers too large".into(),
                )));
            }
            let mut chunk = vec![0u8; 1024];
            let n = raw.read(&mut chunk).await.map_err(|e| {
                crate::Error::Transport(format!("WS read remaining headers: {e}").into())
            })?;
            if n == 0 {
                return Err(crate::Error::Transport(
                    "WS: connection closed during headers".into(),
                ));
            }
            tracing::debug!(
                read_n = n,
                chunk_hex = %crate::hex_encode(&chunk[..n.min(32)]),
                "accept_websocket_from_peeked: read {} more bytes from raw stream",
                n
            );
            buf.extend_from_slice(&chunk[..n]);
        }
    })
    .await
    .map_err(|_| {
        crate::Error::Transport(TransportError::WebSocketUpgrade(
            "handshake timed out".into(),
        ))
    })??;

    tracing::debug!(
        peeked_len = buf.len(),
        read_more = read_more,
        extra_len = extra.len(),
        "accept_websocket_from_peeked: headers complete"
    );

    let headers_str = String::from_utf8_lossy(&buf);
    let mut key = String::new();
    let mut is_upgrade = false;
    let mut first_line = true;
    let mut valid_path = false;
    for line in headers_str.lines() {
        if first_line {
            first_line = false;
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                if !parts[0].eq_ignore_ascii_case("GET") {
                    return Err(crate::Error::Transport(TransportError::WebSocketUpgrade(
                        format!("expected GET request, got: {}", line),
                    )));
                }
                if parts[1] == FRP_WEBSOCKET_PATH {
                    valid_path = true;
                }
            }
        }
        if line.len() > 1 {
            let lower = line.to_lowercase();
            if lower.starts_with("sec-websocket-key:") {
                key = line
                    .split_once(':')
                    .map(|x| x.1)
                    .unwrap_or("")
                    .trim()
                    .to_string();
            } else if lower.starts_with("upgrade:") && lower.contains("websocket") {
                is_upgrade = true;
            }
        }
    }

    if key.is_empty() {
        return Err(crate::Error::Transport("Missing Sec-WebSocket-Key".into()));
    }
    if !is_upgrade {
        return Err(crate::Error::Transport(TransportError::WebSocketUpgrade(
            "missing Upgrade: websocket header".into(),
        )));
    }
    if !valid_path {
        return Err(crate::Error::Transport(TransportError::WebSocketUpgrade(
            format!("unexpected path (expected {})", FRP_WEBSOCKET_PATH),
        )));
    }

    // Compute accept key: base64(sha1(key + magic GUID))
    let mut hasher = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    hasher.update(key.as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let hash = hasher.finish();
    let accept = base64_encode(hash.as_ref());

    // Send 101 Switching Protocols
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    raw.write_all(resp.as_bytes())
        .await
        .map_err(|e| crate::Error::Transport(format!("WS write response: {e}").into()))?;

    if !extra.is_empty() {
        tracing::debug!(
            extra_len = extra.len(),
            "Pipelined data after HTTP headers — wrapping in BufferedRead for WS frame parsing"
        );
        let inner = IoStream::BufferedRead(extra, 0, Box::new(raw));
        let ws = WsByteStream::from_raw(Box::new(inner), false);
        Ok(IoStream::WebSocket(ws))
    } else {
        let ws = WsByteStream::from_raw(Box::new(raw), false);
        Ok(IoStream::WebSocket(ws))
    }
}

/// Connect via WebSocket using manual HTTP upgrade (Raw mode, client side).
/// Returns an IoStream with a WsByteStream adapter in client mode,
/// so callers can use read_msg_v1/write_msg_v1 directly.
///
/// Unlike the tungstenite path, Raw mode tolerates TEXT frames containing
/// non-UTF-8 payload — Go frp v0.69.1 (`golang.org/x/net/websocket`) sends
/// encrypted binary data in TEXT frames, which violates RFC 6455 §5.6.
/// Raw mode treats all data frames as opaque bytes.
///
/// The returned WsByteStream masks outgoing frames per RFC 6455 §5.3.
#[cfg(feature = "websocket")]
pub async fn connect_ws_raw<S>(
    stream: S,
    host: &str,
    port: u16,
    path: &str,
    origin_scheme: &str,
) -> Result<IoStream, crate::Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    connect_ws_raw_until(
        stream,
        host,
        port,
        path,
        origin_scheme,
        dial_deadline_from_secs(10),
    )
    .await
}

#[cfg(feature = "websocket")]
async fn connect_ws_raw_until<S>(
    stream: S,
    host: &str,
    port: u16,
    path: &str,
    origin_scheme: &str,
    deadline: Option<tokio::time::Instant>,
) -> Result<IoStream, crate::Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    use tokio::io::{AsyncWriteExt, BufReader};

    let mut stream = stream;

    // Generate WebSocket key: 16 random bytes, base64 encoded
    let key_bytes: [u8; 16] = rand::random();
    let key = base64_encode(&key_bytes);

    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}:{port}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Origin: {origin_scheme}://{host}:{port}\r\n\
         \r\n"
    );

    // Write HTTP upgrade request + read HTTP 101 response under `deadline`.
    // BufReader may buffer WebSocket frame bytes past \r\n\r\n — capture
    // them before into_inner() to avoid permanent stream desync.
    //
    // Bounded byte-oriented parsing (mirroring accept_websocket): read_line
    // grows the String unboundedly until a newline arrives — a hostile peer
    // could stream endless header bytes into RAM. Every line is capped at
    // 16 KiB and the whole response at 64 KiB. BufReader's internal buffer
    // amortises the per-byte reads, so this is not one syscall per byte.
    let upgrade_fut =
        async {
            use tokio::io::AsyncReadExt;

            stream.write_all(req.as_bytes()).await.map_err(|e| {
                crate::Error::Transport(format!("WS raw connect write: {e}").into())
            })?;
            stream.flush().await.map_err(|e| {
                crate::Error::Transport(format!("WS raw connect flush: {e}").into())
            })?;

            const MAX_LINE_LEN: usize = 16 * 1024; // 16 KiB per header line
            const MAX_TOTAL_HEADERS: usize = 64 * 1024; // 64 KiB total headers

            let mut reader = BufReader::new(stream);
            let mut buf = Vec::with_capacity(4096);
            let mut total_bytes = 0usize;
            let mut status_line: Option<String> = None;
            let mut accept_header: Option<String> = None;
            loop {
                let mut byte = [0u8; 1];
                reader.read_exact(&mut byte).await.map_err(|e| {
                    crate::Error::Transport(format!("WS raw connect read: {e}").into())
                })?;
                buf.push(byte[0]);
                total_bytes += 1;

                // Total limit BEFORE allowing more reads.
                if total_bytes > MAX_TOTAL_HEADERS {
                    return Err(crate::Error::Transport(
                        "WS upgrade rejected: response headers too large".into(),
                    ));
                }

                // Only parse when a complete line has arrived.
                if byte[0] != b'\n' {
                    continue;
                }
                if buf.len() > MAX_LINE_LEN {
                    return Err(crate::Error::Transport(
                        format!(
                            "WS upgrade rejected: response header line too long ({} bytes, max {})",
                            buf.len(),
                            MAX_LINE_LEN
                        )
                        .into(),
                    ));
                }

                let line = String::from_utf8_lossy(&buf);
                let line_str = line.as_ref();
                if line_str == "\r\n" || line_str == "\n" || line_str.is_empty() {
                    break;
                }
                if status_line.is_none() {
                    status_line = Some(line_str.to_string());
                    if !line_str.starts_with("HTTP/1.1 101") {
                        return Err(crate::Error::Transport(
                            format!("WS upgrade rejected: {}", line_str.trim()).into(),
                        ));
                    }
                } else if let Some((name, value)) = line_str.split_once(':') {
                    if name.trim().eq_ignore_ascii_case("sec-websocket-accept") {
                        accept_header = Some(value.trim().to_string());
                    }
                }
                buf.clear();
            }

            // Verify Sec-WebSocket-Accept == base64(SHA1(key + RFC 6455 magic
            // GUID)). Exact match, mirroring Go's golang.org/x/net/websocket
            // client handshake — a missing or mismatched accept means the peer
            // did not complete the WebSocket upgrade, and sending the frp
            // control stream to it would leak the stream to an arbitrary HTTP
            // endpoint (or fail cryptically downstream).
            let expected_accept = {
                let mut hasher =
                    ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
                hasher.update(key.as_bytes());
                hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
                base64_encode(hasher.finish().as_ref())
            };
            match accept_header {
                Some(actual) if actual == expected_accept => {}
                Some(_) => {
                    return Err(crate::Error::Transport(
                        "WS upgrade rejected: Sec-WebSocket-Accept mismatch".into(),
                    ));
                }
                None => {
                    return Err(crate::Error::Transport(
                        "WS upgrade rejected: missing Sec-WebSocket-Accept".into(),
                    ));
                }
            }

            let leftover = reader.buffer().to_vec();
            let stream = reader.into_inner();
            Ok::<_, crate::Error>((stream, leftover))
        };

    let (stream, leftover) = match deadline {
        Some(dl) => tokio::time::timeout_at(dl, upgrade_fut)
            .await
            .map_err(|_| {
                crate::Error::Transport("WS raw connect: timeout waiting for 101 response".into())
            })??,
        None => upgrade_fut.await?,
    };

    let ws = if leftover.is_empty() {
        WsByteStream::from_raw(Box::new(stream), true)
    } else {
        // Go frps may pipeline the first WS frame in the same TCP segment
        // as the 101 response. Feed the leftover bytes through the raw WS
        // frame parser (PrependStream) so frame headers are consumed and
        // only the payload reaches the application.
        let prepend = PrependStream {
            prepend: leftover,
            pos: 0,
            inner: Box::new(stream),
        };
        WsByteStream::from_raw(Box::new(prepend), true)
    };
    Ok(IoStream::WebSocket(ws))
}

/// Serve buffered bytes from `pre_read` starting at `pos`, dropping the buffer
/// once exhausted so long-lived connections retain 0 B.
/// Returns `true` if bytes were served from the buffer, `false` if exhausted.
pub(crate) fn poll_pre_read(
    pre_read: &mut Vec<u8>,
    pos: &mut usize,
    buf: &mut ReadBuf<'_>,
) -> bool {
    if *pos < pre_read.len() {
        let remaining = &pre_read[*pos..];
        let n = remaining.len().min(buf.remaining());
        buf.put_slice(&remaining[..n]);
        *pos += n;
        if *pos >= pre_read.len() {
            *pre_read = Vec::new();
            *pos = 0;
        }
        true
    } else {
        false
    }
}

/// A stream wrapper that yields pre-read bytes before the inner stream.
/// Used when bytes have been consumed for protocol detection (e.g., SNI peek)
/// but need to be replayed for the actual protocol handler (e.g., TLS handshake).
pub struct PreReadStream<S> {
    pre_read: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PreReadStream<S> {
    pub fn new(pre_read: Vec<u8>, inner: S) -> Self {
        Self {
            pre_read,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PreReadStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if poll_pre_read(&mut this.pre_read, &mut this.pos, buf) {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PreReadStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    /// Forwarded so the frps accepted-stream path keeps `writev`: tokio's
    /// default writes only the first non-empty slice, which splits every
    /// yamux frame (header + body) into two syscalls.
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Lock-free monotonic rate limiter for transient accept and handshake error warnings.
///
/// Emits the first warning in each `min_interval_secs` window (`Some(suppressed)`)
/// and counts suppressed duplicates (`None`) until the next window opens, backed
/// by a shared monotonic `Instant` epoch immune to wall-clock jumps.
pub struct AcceptWarnLimiter {
    min_interval_secs: u64,
    last_warn_secs: std::sync::atomic::AtomicU64,
    suppressed: std::sync::atomic::AtomicU64,
}

impl AcceptWarnLimiter {
    pub const fn new(min_interval_secs: u64) -> Self {
        Self {
            min_interval_secs,
            last_warn_secs: std::sync::atomic::AtomicU64::new(0),
            suppressed: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub fn allow_at(&self, offset_secs: u64) -> Option<u64> {
        let tick = offset_secs.saturating_add(1);
        let last = self
            .last_warn_secs
            .load(std::sync::atomic::Ordering::Relaxed);
        if last != 0 && tick.saturating_sub(last) < self.min_interval_secs {
            self.suppressed
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return None;
        }
        if self
            .last_warn_secs
            .compare_exchange(
                last,
                tick,
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
            )
            .is_ok()
        {
            Some(
                self.suppressed
                    .swap(0, std::sync::atomic::Ordering::Relaxed),
            )
        } else {
            self.suppressed
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            None
        }
    }

    pub fn allow_now(&self) -> Option<u64> {
        static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        let offset_secs = EPOCH
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_secs();
        self.allow_at(offset_secs)
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod accept_warn_limiter_tests {
    use super::AcceptWarnLimiter;

    #[test]
    fn configurable_interval_throttles_burst_and_returns_suppressed_count() {
        let limiter_10s = AcceptWarnLimiter::new(10);
        assert_eq!(limiter_10s.allow_at(0), Some(0));
        for t in 0..10u64 {
            assert_eq!(limiter_10s.allow_at(t), None);
        }
        assert_eq!(limiter_10s.allow_at(10), Some(10));
        // Subsequent window with no suppressed events resets to Some(0).
        assert_eq!(limiter_10s.allow_at(20), Some(0));
        assert_eq!(limiter_10s.allow_at(29), None);
        assert_eq!(limiter_10s.allow_at(30), Some(1));

        let limiter_1s = AcceptWarnLimiter::new(1);
        assert_eq!(limiter_1s.allow_at(0), Some(0));
        assert_eq!(limiter_1s.allow_at(0), None);
        assert_eq!(limiter_1s.allow_at(0), None);
        assert_eq!(limiter_1s.allow_at(1), Some(2));
        // Subsequent window with no suppressed events resets to Some(0).
        assert_eq!(limiter_1s.allow_at(2), Some(0));

        let live = AcceptWarnLimiter::new(10);
        assert_eq!(live.allow_now(), Some(0));
        assert_eq!(live.allow_now(), None);
    }
}
