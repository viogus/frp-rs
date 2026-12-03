//! Proxy runtime info — always available (no feature gate).

use std::sync::Arc;
use tokio::sync::oneshot;

/// Tracks the lifecycle phase of a registered proxy.
/// Mirrors Go frp client proxy/proxy_wrapper.go ProxyPhase* constants.
#[derive(Debug, Clone, PartialEq)]
pub enum ProxyPhase {
    New,
    WaitStart,
    StartErr(String),
    Running,
    CheckFailed,
    Closed,
}

impl ProxyPhase {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProxyPhase::New => "new",
            ProxyPhase::WaitStart => "wait start",
            ProxyPhase::StartErr(_) => "start error",
            ProxyPhase::Running => "running",
            ProxyPhase::CheckFailed => "check failed",
            ProxyPhase::Closed => "closed",
        }
    }
}

/// Immutable per-registration metadata for a proxy, shared via `Arc` so
/// hot `StartWorkConn` lookups and admin snapshots do not deep-clone cold
/// configuration strings.
#[derive(Debug, Clone)]
pub struct ProxyRuntimeConfig {
    pub local_addr: String,
    pub proxy_type: String,
    pub use_encryption: bool,
    pub use_compression: bool,
    /// Secret key (sk) for XTCP/STCP proxy encryption.
    pub sk: String,
    pub bandwidth_limit: u64,
    pub bandwidth_limit_mode: String,
    /// Per-proxy SHARED bandwidth limiter (Go frp v0.71.0 `BaseProxy.limiter`).
    pub bandwidth_limiter: Option<frp_core::bandwidth::SharedBandwidthLimiter>,
    pub proxy_protocol_version: String,
    /// Plugin type (e.g. "http_proxy", "socks5"). Empty if no plugin.
    pub plugin: String,
    /// Snapshot of original proxy config (JSON) for reload change detection.
    pub config_snapshot: String,
}

/// Runtime state for a registered proxy.
/// Used by work_conn, reload, and service modules regardless of admin feature.
#[derive(Debug, Clone)]
pub struct ProxyRuntimeInfo {
    /// Immutable registration fields shared by refcount across lookups.
    pub config: Arc<ProxyRuntimeConfig>,
    /// Remote address assigned by frps (from NewProxyResp).
    pub remote_addr: String,
    /// Last registration error, if any. Cleared on success.
    pub err: String,
    /// Current lifecycle phase of this proxy.
    pub phase: ProxyPhase,
}

impl std::ops::Deref for ProxyRuntimeInfo {
    type Target = ProxyRuntimeConfig;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.config
    }
}

/// Request to reload configuration. Sent via channel from admin API or signal handler.
pub struct ReloadRequest {
    pub strict: bool,
    pub reply: oneshot::Sender<Result<String, String>>,
}
