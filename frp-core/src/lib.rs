#[cfg(feature = "admin-auth")]
pub mod admin_auth;
pub mod auth;
pub mod backoff;
pub mod bandwidth;
pub mod base64;
pub mod bridge;
pub mod buffer_pool;
pub mod cipher_stream;
pub mod cli;
pub mod config;
pub mod control_sink;
/// CRC-32C (Castagnoli) checksum used by the Snappy frame format.
#[cfg(feature = "compression")]
pub mod crc32c;
pub mod crypto;
pub mod encryption;
pub mod feature_gate;
#[cfg(feature = "http-client")]
pub mod http_client;
pub mod init_error;
pub mod internal_listener;
#[cfg(feature = "kcp")]
pub mod kcp;
#[cfg(feature = "kcp")]
pub mod kcp_compat;
pub mod logging;
#[cfg(feature = "mem-profile")]
pub mod mem_profile;
pub mod metrics;
pub mod msg;
pub mod mux;
#[cfg(feature = "profiling")]
pub mod profiling;
pub mod protocol;
pub mod proxy_protocol;
pub use control_sink::ControlSink;
#[cfg(feature = "quic")]
pub mod quic;
pub mod snappy_stream;
#[cfg(target_os = "linux")]
pub mod splice;
/// STUN RFC 3489/5389 binding helpers, used only by frp-client XTCP/STCP NAT
/// traversal (never by frp-server). Gated behind the `stun` feature (default
/// on) so `--no-default-features` micro/tiny builds drop the ~900 lines.
#[cfg(feature = "stun")]
pub mod stun;
/// Stub mirror of the real `stun` module (same convention as the `xtcp_p2p`
/// stub below) so frp-client's unconditional XTCP/STCP call sites still
/// compile without the feature; those paths fail with a clear error at
/// runtime, which they never reach in feature-less builds.
#[cfg(not(feature = "stun"))]
pub mod stun {
    use tokio::net::UdpSocket;

    /// Mirror of the real [`crate::stun::StunResult`] for call sites compiled
    /// without the `stun` feature.
    #[derive(Debug)]
    pub struct StunResult {
        pub mapped_addr: String,
        pub other_addr: Option<String>,
    }

    pub async fn stun_binding(_stun_addr: &str) -> Result<String, String> {
        Err("STUN feature not compiled".into())
    }
    pub async fn stun_binding_on_socket(
        _socket: &UdpSocket,
        _stun_addr: &str,
    ) -> Result<String, String> {
        Err("STUN feature not compiled".into())
    }
    pub async fn stun_binding_with_socket(_stun_addr: &str) -> Result<(UdpSocket, String), String> {
        Err("STUN feature not compiled".into())
    }
    pub async fn stun_binding_with_details(
        _stun_addr: &str,
    ) -> Result<(UdpSocket, StunResult), String> {
        Err("STUN feature not compiled".into())
    }
    pub fn parse_binding_response(
        _data: &[u8],
        _expected_tx_id: &[u8; 12],
    ) -> Result<String, String> {
        Err("STUN feature not compiled".into())
    }
    pub fn parse_binding_response_full(
        _data: &[u8],
        _expected_tx_id: &[u8; 12],
    ) -> Result<StunResult, String> {
        Err("STUN feature not compiled".into())
    }
}
pub mod system;
pub mod textproto;
pub mod transport;
pub mod udp_binary;
pub mod unsafe_features;
pub mod v2_handshake;
#[cfg(feature = "kcp")]
pub mod xtcp_p2p;
#[cfg(feature = "kcp")]
pub mod xtcp_session;

#[cfg(not(feature = "kcp"))]
pub mod kcp {
    #[derive(Clone, Default)]
    pub struct KcpConfig;
    pub fn default_kcp_config() -> KcpConfig {
        KcpConfig
    }
}
#[cfg(not(feature = "kcp"))]
pub mod xtcp_p2p {
    use tokio::net::UdpSocket;
    /// Mirror of the real `DEFAULT_HOLE_PUNCH_TIMEOUT_MS` (Go MakeHole 5s).
    pub const DEFAULT_HOLE_PUNCH_TIMEOUT_MS: u64 = 5000;
    /// Mirror of the real `MAX_HOLE_PUNCH_TIMEOUT_MS` (60s cap on the
    /// server-supplied detect-wait timeout; `frp-client/src/visitor.rs` clamps
    /// against it unconditionally).
    pub const MAX_HOLE_PUNCH_TIMEOUT_MS: u64 = 60_000;
    pub fn conv_from_sid(_sid: &str) -> u32 {
        0
    }
    pub fn derive_detect_key(_sk: &str) -> [u8; 16] {
        [0u8; 16]
    }
    /// Stub mirror of the real `P2pStream` trait (defined in the kcp-enabled
    /// module) so callers can box either transport behind the same trait
    /// object even when kcp (and the XTCP data planes) are compiled out.
    pub trait P2pStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
    impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> P2pStream for T {}
    #[allow(clippy::too_many_arguments)]
    pub async fn xtcp_p2p_connect_yamux(
        _socket: UdpSocket,
        _candidates: &[String],
        _assisted: &[String],
        _behavior: Option<&crate::msg::NatHoleDetectBehavior>,
        _conv: u32,
        _kcp_config: super::kcp::KcpConfig,
        _hole_punch_timeout_ms: u64,
        _yamux_client: bool,
        _sid: Option<&str>,
        _key: Option<&[u8; 16]>,
    ) -> Result<tokio::net::TcpStream, String> {
        Err("KCP feature not compiled".into())
    }
    /// Stub of the persistent tunnel session ([`crate::xtcp_session::XtcpTunnelSession`])
    /// for builds without `kcp`: every method errors so frp-client's session
    /// dispatch compiles uniformly and XTCP visitors fall back to STCP.
    pub struct XtcpTunnelSession {
        _priv: (),
    }
    impl XtcpTunnelSession {
        pub async fn open_stream(
            &self,
            _timeout: std::time::Duration,
        ) -> Result<Box<dyn P2pStream>, String> {
            Err("KCP feature not compiled".into())
        }
        pub async fn accept_stream(
            &self,
            _timeout: std::time::Duration,
        ) -> Result<Box<dyn P2pStream>, String> {
            Err("KCP feature not compiled".into())
        }
        pub fn is_alive(&self) -> bool {
            false
        }
        pub async fn close(&self) {}
    }
    #[allow(clippy::too_many_arguments)]
    pub async fn xtcp_p2p_connect_yamux_session(
        _socket: UdpSocket,
        _candidates: &[String],
        _assisted: &[String],
        _behavior: Option<&crate::msg::NatHoleDetectBehavior>,
        _conv: u32,
        _kcp_config: super::kcp::KcpConfig,
        _hole_punch_timeout_ms: u64,
        _yamux_client: bool,
        _sid: Option<&str>,
        _key: Option<&[u8; 16]>,
    ) -> Result<XtcpTunnelSession, String> {
        Err("KCP feature not compiled".into())
    }
}
use thiserror::Error;

/// Exit codes for process termination.
///
/// Go frp v0.71.0's CLI contract is two-valued on the config/flag-failure
/// surface: exit 1 on failure, 0 on success. That was measured over that surface
/// (unknown top-level key, missing file, directory instead of file, unparsable
/// field, an invalid `--strict-config` value, the `reload`/`status`/`stop` admin
/// subcommands, `verify`) and over a rejected login and a bind conflict. There
/// is no per-class scheme in Go, and frp-rs has none either: every CLI config or
/// flag failure on `frpc -c` / `frpc verify` / `frps -c` exits 1.
///
/// "0 or 1 only" would be too strong even for Go: `frps` on an oidc config with
/// no issuer **panics** and its runtime exits 2, and `frps` with an empty token
/// does not exit at all (it starts and keeps running — see `EXIT_AUTH` below).
///
/// `EXIT_RUNTIME` is the Go-faithful failure code. The other three are
/// **frp-rs extensions with no Go counterpart**, each kept for a surface Go
/// does not have or does not refuse:
///
/// * `EXIT_CONFIG`/2 — the `--config-dir` refusals (`frpc`/`frps` `main.rs`)
///   and nothing else. Go's `frpc --config-dir` mode exits **0** even for a
///   directory that does not exist, is empty, or holds a config that fails to
///   parse, so strict parity here would mean exiting 0 on a config that was
///   never loaded; frp-rs refuses instead. (Go `frps` has no `--config-dir`
///   flag at all.) See `docs/developing.md` § CLI exit codes.
/// * `EXIT_AUTH`/3 — a service-*construction* failure **tagged
///   [`InitErrorKind::Auth`]** by the constructor (see
///   [`init_error::ConstructError`]) and nothing else. Measured example:
///   `auth.tokenSource` pointing at a missing file exits 3 on both binaries
///   where Go exits 1. The kind is chosen where the failure is raised, never
///   read back out of the message; it used to be
///   `logging::is_token_error(&e.to_string())` (`msg.contains("token") ||
///   msg.contains("auth")`), which let a config *path* pick the code — see
///   `docs/developing.md` § CLI exit codes. Not to be confused with the
///   empty-token hardening refusal, where Go has no exit code to compare
///   because it starts and runs the server; that refusal is now tagged
///   `Auth` too, which is why it is also 3.
/// * `EXIT_BIND`/4 — despite the name, this is not specifically a bind error: it
///   is [`InitErrorKind::Other`], the tag for **any** construction failure that
///   is not `Auth` (the `init error` arms in `frpc`/`frps` `main.rs`). Measured
///   example: an **`frpc`** config with `[store] path` pointing at a file that is
///   not JSON exits 4 where Go exits 1 — now for either file name, where the
///   substring test gave 4 for `plainstore.json` and 3 for `authstore.json`.
///   (It has to be the client: `[store]` is not a key Go's *frps* accepts —
///   `json: unknown field "store"` — and frp-rs frps rejects it too, both
///   rc 1.) A real port conflict does *not* take this arm — frps on an occupied
///   `bindPort` binds inside `service.run()` and exits 1, like Go.
pub const EXIT_RUNTIME: i32 = 1; // any CLI config/flag failure — Go's only failure code
pub const EXIT_CONFIG: i32 = 2; // frp-rs extension: --config-dir refusal (Go exits 0 there)

/// kcp-go's default retransmission bound: a session is torn down after this
/// many retransmissions of one segment (`[transport.kcp] deadLink` overrides
/// it). Declared here rather than in the `kcp` module because the config layer
/// references it in builds without the `kcp` feature.
pub const KCP_DEAD_LINK_DEFAULT: u32 = 20;

/// Smallest accepted bound. The first transmission consumes one count and the
/// state machine tears the session down at `xmit >= dead_link`, so 1 dies on the
/// first write and 2 on the first retransmission — values no operator means.
pub const KCP_DEAD_LINK_MIN: u32 = 3;

/// Whether KCP's UDP sends default to the shared sender pool on this platform.
///
/// The pool pays only where one wake can drain a batch: Linux and Android send
/// with `sendmmsg`, and that is worth +15.1% throughput at eight streams for
/// +38% CPU. Everywhere else the send path issues one `try_send_to` per
/// datagram and a would-blocked worker parks for a fixed 5 ms slice, which
/// measured **+59% client CPU per MiB with no throughput gain** on macOS
/// (`docs/archive/notes/2026-11-23-kcp-send-thread.md` § Limits). Declared
/// here rather than in the `kcp` module because the config and transport layers
/// reference it in builds without the `kcp` feature — the same reason as
/// [`KCP_DEAD_LINK_DEFAULT`].
pub const KCP_SENDER_THREAD_DEFAULT: bool = cfg!(any(target_os = "linux", target_os = "android"));
pub const EXIT_AUTH: i32 = 3; // frp-rs extension: construction failure tagged InitErrorKind::Auth
pub const EXIT_BIND: i32 = 4; // frp-rs extension: construction failure tagged InitErrorKind::Other

// ── Sub-error types with structured context ──────────────────────────

#[derive(Error, Debug)]
pub enum ProtocolError {
    #[error("invalid V1 message length {length}, raw header: {header}")]
    InvalidV1Length { length: u64, header: String },
    #[error("V1 frame too large: {length} (max {max})")]
    V1FrameTooLarge { length: u64, max: u64 },
    #[error("V2 frame payload too large: {payload_len}")]
    V2PayloadTooLarge { payload_len: usize },
    #[error("read V1 payload: {source}")]
    ReadV1Payload {
        #[source]
        source: std::io::Error,
    },
    #[error("read V2 payload: {source}")]
    ReadV2Payload {
        #[source]
        source: std::io::Error,
    },
    #[error("deserialize {msg_type} (v1): {source}")]
    DeserializeV1 {
        msg_type: &'static str,
        #[source]
        source: serde_json::Error,
    },
    #[error("deserialize {msg_type} (v2): {source}")]
    DeserializeV2 {
        msg_type: &'static str,
        #[source]
        source: serde_json::Error,
    },
    #[error("write V1 frame: {source}")]
    WriteV1Frame {
        #[source]
        source: std::io::Error,
    },
    #[error("write V2 frame: {source}")]
    WriteV2Frame {
        #[source]
        source: std::io::Error,
    },
    #[error("serialize V1 msg: {source}")]
    SerializeV1 {
        #[source]
        source: serde_json::Error,
    },
    #[error("{0}")]
    Other(String),
}

impl From<String> for ProtocolError {
    fn from(s: String) -> Self {
        ProtocolError::Other(s)
    }
}

impl From<&str> for ProtocolError {
    fn from(s: &str) -> Self {
        ProtocolError::Other(s.to_string())
    }
}

#[derive(Error, Debug)]
pub enum TransportError {
    #[error("TCP connect to {addr}: {source}")]
    TcpConnect {
        addr: String,
        #[source]
        source: std::io::Error,
    },
    #[error("TLS handshake: {source}")]
    TlsHandshake {
        #[source]
        source: std::io::Error,
    },
    #[error("KCP connect to {addr}: {source}")]
    KcpConnect {
        addr: String,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("QUIC: {0}")]
    Quic(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("WebSocket: {0}")]
    WebSocket(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("TLS config: {source}")]
    TlsConfig {
        #[source]
        source: std::io::Error,
    },
    #[error("plugin TLS connector: {source}")]
    PluginTls {
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("WebSocket upgrade: {0}")]
    WebSocketUpgrade(String),
    #[error("WebSocket TLS: {0}")]
    WebSocketTls(String),
    #[error("{0}")]
    Other(String),
}

impl From<String> for TransportError {
    fn from(s: String) -> Self {
        TransportError::Other(s)
    }
}

impl From<&str> for TransportError {
    fn from(s: &str) -> Self {
        TransportError::Other(s.to_string())
    }
}

#[derive(Error, Debug)]
pub enum AuthError {
    #[error("timestamp required for authentication")]
    TimestampRequired,
    #[error("timestamp outside acceptable window")]
    TimestampOutsideWindow,
    #[error("token in login doesn't match token from configuration")]
    InvalidToken,
    #[error("OIDC auth requires server-side verifier (not configured)")]
    OidcNotConfigured,
    #[error("authentication token must not be empty with token auth method")]
    EmptyToken,
    #[error("login failed: {0}")]
    LoginFailed(String),
    #[error("{0}")]
    Other(String),
}

impl From<String> for AuthError {
    fn from(s: String) -> Self {
        AuthError::Other(s)
    }
}

impl From<&str> for AuthError {
    fn from(s: &str) -> Self {
        AuthError::Other(s.to_string())
    }
}

#[derive(Error, Debug)]
pub enum ConfigError {
    #[error("{0}")]
    Parse(String),
    #[error("{0}")]
    Validation(String),
    #[error("{0}")]
    Other(String),
}

impl From<String> for ConfigError {
    fn from(s: String) -> Self {
        ConfigError::Other(s)
    }
}

impl From<&str> for ConfigError {
    fn from(s: &str) -> Self {
        ConfigError::Other(s.to_string())
    }
}

// ── Parent Error ────────────────────────────────────────────────────

#[derive(Error, Debug)]
pub enum Error {
    #[error("protocol error: {0}")]
    Protocol(#[source] ProtocolError),
    #[error("transport error: {0}")]
    Transport(#[source] TransportError),
    #[error("auth error: {0}")]
    Auth(#[source] AuthError),
    #[error("config error: {0}")]
    Config(#[source] ConfigError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

/// frp version string.
pub const VERSION: &str = "0.73.0";

/// Return the user agent string used in login.
pub fn version_str() -> String {
    format!("frp-rs/{}", VERSION)
}

/// Hex-encode bytes into a `String`. Inline replacement for the `hex` crate
/// (removes one dependency, saves ~30-50KB in release binaries).
/// Uses a 16-byte lookup table and pre-allocates the output string.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX_CHARS[(b >> 4) as usize] as char);
        s.push(HEX_CHARS[(b & 0x0f) as usize] as char);
    }
    s
}

/// Generate a random RFC 4122 version 4 UUID string (`8-4-4-4-12` lowercase hex)
/// using `rand::rngs::SysRng` (removes the `uuid` crate dependency without pulling
/// `ring::rand::SystemRandom` into minimal builds).
pub fn new_uuid_v4() -> String {
    let mut bytes = [0u8; 16];
    if rand::TryRng::try_fill_bytes(&mut rand::rngs::SysRng, &mut bytes).is_err() {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        bytes[..8].copy_from_slice(&(nanos as u64).to_le_bytes());
        // Big-endian keeps the low 56 bits of `seq` out of `bytes[8]`, whose
        // top 2 variant bits are overwritten right below.
        bytes[8..].copy_from_slice(&(((nanos >> 64) as u64) ^ seq).to_be_bytes());
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;

    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(36);
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push(b'-');
        }
        out.push(HEX[(b >> 4) as usize]);
        out.push(HEX[(b & 0x0f) as usize]);
    }
    String::from_utf8(out).expect("UUID ASCII")
}

/// Format a host:port string correctly for IPv4 and IPv6.
/// IPv6 addresses are wrapped in brackets: [::1]:7000.
/// Hostnames and IPv4 addresses use plain format: 0.0.0.0:7000.
pub fn format_socket_addr(host: &str, port: u16) -> String {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        std::net::SocketAddr::new(ip, port).to_string()
    } else if !host.starts_with('[') && host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[cfg(any(feature = "tls", feature = "http-client"))]
pub(crate) mod tls_verifier;

#[cfg(test)]
mod uuid_tests {
    #[test]
    fn new_uuid_v4_matches_rfc4122_shape() {
        let u1 = super::new_uuid_v4();
        let u2 = super::new_uuid_v4();
        assert_eq!(u1.len(), 36);
        assert_eq!(u2.len(), 36);
        assert_ne!(u1, u2);
        let bytes = u1.as_bytes();
        for &dash in &[8usize, 13, 18, 23] {
            assert_eq!(bytes[dash], b'-');
        }
        assert_eq!(bytes[14], b'4');
        assert!(matches!(bytes[19], b'8' | b'9' | b'a' | b'b'));
        assert!(bytes
            .iter()
            .enumerate()
            .filter(|(i, _)| !matches!(i, 8 | 13 | 18 | 23))
            .all(|(_, b)| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    }

    #[test]
    fn format_socket_addr_brackets_ipv6_with_zone_id() {
        assert_eq!(
            super::format_socket_addr("127.0.0.1", 7000),
            "127.0.0.1:7000"
        );
        assert_eq!(super::format_socket_addr("::1", 7000), "[::1]:7000");
        assert_eq!(super::format_socket_addr("[::1]", 7000), "[::1]:7000");
        assert_eq!(
            super::format_socket_addr("fe80::1%lo0", 7000),
            "[fe80::1%lo0]:7000"
        );
        assert_eq!(
            super::format_socket_addr("[fe80::1%lo0]", 7000),
            "[fe80::1%lo0]:7000"
        );
        assert_eq!(
            super::format_socket_addr("example.com", 7000),
            "example.com:7000"
        );
    }
}
