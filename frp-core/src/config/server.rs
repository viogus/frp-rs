use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------
// Server Configuration
// ---------------------------------------------------------------

// NOTE: Clone is a deep copy used at config reload boundaries
// (reload.rs snapshots the full ServerConfig). If config size grows
// significantly, consider Arc-wrapping the large sub-structs instead
// of cloning them wholesale on every reload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_bind_addr", alias = "bindAddr")]
    pub bind_addr: String,
    #[serde(default = "default_bind_port", alias = "bindPort")]
    pub bind_port: u16,
    #[serde(default, alias = "proxyBindAddr")]
    pub proxy_bind_addr: String,
    #[serde(default, alias = "vhostHTTPPort")]
    pub vhost_http_port: u16,
    #[serde(default, alias = "vhostHTTPSPort")]
    pub vhost_https_port: u16,
    #[serde(default, alias = "kcpBindPort")]
    #[cfg(feature = "kcp")]
    pub kcp_bind_port: u16,
    #[serde(default, alias = "quicBindPort")]
    #[cfg(feature = "quic")]
    pub quic_bind_port: u16,
    /// Shared UDP port for SUDP proxies. When > 0, SUDP proxies
    /// share this port instead of allocating individual ports.
    #[serde(default, alias = "sudpPort")]
    pub sudp_port: u16,
    /// Port for tcpmux HTTP CONNECT multiplexing. When > 0, TCPMux
    /// proxies share this port via HTTP CONNECT Host header routing.
    #[serde(default, alias = "tcpmuxHTTPConnectPort")]
    pub tcpmux_httpconnect_port: u16,
    #[serde(default, alias = "subDomainHost", alias = "subdomain_host")]
    pub sub_domain_host: String,
    #[serde(default, alias = "websocketPort")]
    #[cfg(feature = "websocket")]
    pub websocket_port: u16,
    #[serde(default)]
    pub tls_enable: bool,
    #[serde(default)]
    pub tls_cert_file: String,
    #[serde(default)]
    pub tls_key_file: String,
    #[serde(default, alias = "tls_trusted_ca_file")]
    pub tls_ca_file: String,
    /// Go frp v0.72.0 accepts `transport.tls.useSystemCa` only in the client's
    /// transport TLS config; the server rejects it in validation. The field
    /// exists so that key produces Go's error rather than a serde
    /// unknown-field error.
    #[serde(default, alias = "useSystemCa")]
    pub tls_use_system_ca: bool,
    #[serde(default, alias = "tlsServerName")]
    pub tls_server_name: String,
    /// When true, the main bind_port only accepts TLS connections.
    /// Plain TCP and WebSocket upgrades are rejected.
    /// The client must have tls_enable = true to connect.
    #[serde(default)]
    pub tls_only: bool,
    #[serde(default)]
    pub auth: AuthServerConfig,
    #[serde(default)]
    pub log: LogConfig,
    #[serde(default, alias = "webServer")]
    pub web_server: WebServerConfig,
    /// Go frp v0.72.0 `metricsServer`: a separate health/metrics/profiling
    /// listener, disabled unless `port` is set.
    #[serde(default, alias = "metricsServer")]
    pub metrics_server: crate::config::MetricsServerConfig,
    #[serde(default)]
    pub transport: ServerTransportConfig,
    #[serde(default = "default_allow_port_start")]
    pub allow_port_start: u16,
    #[serde(default = "default_allow_port_end")]
    pub allow_port_end: u16,
    /// Comma-separated port ranges, e.g. "10000-20000,30000-40000".
    /// When set, this takes precedence over allow_port_start/allow_port_end.
    /// Each range is inclusive on both ends.
    #[serde(default)]
    pub allow_ports: String,
    /// Maximum number of proxies a single client can register.
    /// Max ports a single client can occupy. Default 50 to prevent port pool
    /// exhaustion; set to 0 for unlimited. Go frp compat: maxPortsPerClient.
    #[serde(default, alias = "maxPortsPerClient")]
    pub max_ports_per_client: u64,
    /// Max total proxies a single client can register (any type — TCP/UDP,
    /// HTTP/HTTPS/tcpmux, STCP/XTCP, vnet). Bound the unbounded growth of
    /// `proxy_manager`, vhost/tcpmux routes, `sk_index` and the prometheus
    /// label set that a single authenticated client could otherwise drive
    /// (per-client proxy DoS; Go frp has no equivalent, so this is a
    /// Rust-only opt-in). Set 0 for unlimited (default, Go-relaxed). Clamped
    /// to 1,048,576 (2^20) at normalization like its port-count sibling.
    #[serde(default, alias = "maxProxiesPerClient")]
    pub max_proxies_per_client: u64,
    /// Max route-claiming domains a single proxy registration may carry.
    /// Counts `custom_domains` + (1 when a `subdomain` is set) + `locations`
    /// — an upper bound on the routing-table entries one NewProxy call can
    /// add. Without it, one authenticated client can register a single
    /// HTTP/HTTPS/tcpmux proxy with an enormous `custom_domains`/`locations`
    /// list and grow the shared vhost/tcpmux routing tables (and per-request
    /// conflict-check cost) without bound (per-client route DoS; Go frp has
    /// no equivalent, so this is a Rust-only opt-in). Pairs with
    /// `max_proxies_per_client` to bound total routes. 0 = unlimited
    /// (default, Go-relaxed).
    #[serde(default, alias = "maxCustomDomainsPerProxy")]
    pub max_custom_domains_per_proxy: u64,
    /// Maximum concurrent user connections per proxy. 0 = unlimited (Go frp
    /// has no per-proxy cap; default). A flood of user connections to one
    /// proxy would otherwise grow `pending_requests` + fds without bound
    /// (audit D2-2). Go frp compat: no equivalent option.
    /// Clamped to 1,048,576 (2^20) at normalization: larger values are
    /// effectively unlimited but would overflow the `i64` normalized field
    /// (u64::MAX -> -1) and truncate on 32-bit `usize` casts.
    #[serde(default, alias = "maxConnsPerProxy")]
    pub max_conns_per_proxy: u64,
    /// Timeout in seconds for backend HTTP response in VHost handler.
    /// Go frp compat: VhostHTTPTimeout. Default: 60.
    /// Signed like Go's `int64` field: Go's `Int64VarP` accepts a negative
    /// value and only the downstream floor/clamp (frp-server) gives it meaning.
    #[serde(default = "default_vhost_http_timeout", alias = "vhostHTTPTimeout")]
    pub vhost_http_timeout: i64,
    /// Idle timeout in seconds on user-facing proxy connections.
    /// Go frp compat: UserConnTimeout. Default: 10.
    #[serde(default = "default_user_conn_timeout", alias = "userConnTimeout")]
    pub user_conn_timeout: u64,
    /// When true (default), internal error details are included in client-facing
    /// error responses. When false, generic messages replace full details.
    /// Go frp compat: detailedErrorsToClient. Default: true.
    #[serde(default = "default_true", alias = "detailedErrorsToClient")]
    pub detailed_errors_to_client: bool,
    /// Maximum time in seconds to wait for active connections to drain
    /// during graceful shutdown. After this timeout, remaining connections
    /// are force-closed. Default: 30.
    #[serde(default = "default_graceful_timeout")]
    pub graceful_shutdown_timeout: u64,
    /// When tcp_mux is enabled and yamux init fails, forward raw bytes
    /// to the VHost handler instead of closing the connection.
    /// Go frp compat: TCPMuxPassthrough. Default: false.
    #[serde(default, alias = "tcpmuxPassthrough")]
    pub tcp_mux_passthrough: bool,
    /// UDP packet buffer size in bytes. Controls the receive buffer for UDP
    /// proxy datagrams. Default: 1500 (Go frp compat). An EXPLICIT 0 also
    /// normalizes to 1500 at load — Go `util.EmptyOr` parity
    /// (pkg/config/v1/server.go:123): a Go-authored `udp_packet_size = 0`
    /// runs at 1500 on Go frps.
    /// Go frp compat: udp_packet_size.
    /// Clamped at load like the client-side field (client.rs): the UDP bridge
    /// allocates `vec![0u8; udp_packet_size]` per proxy (bridge.rs), so an
    /// unclamped hostile value (2^31) would allocate a multi-GiB buffer.
    /// Negative values cannot reach the clamp — the field is usize, so they
    /// fail deserialization on their own (Rust-only reject-early divergence;
    /// Go's int64 leaves negatives unvalidated until runtime breakage).
    #[serde(
        default = "default_udp_packet_size",
        alias = "udpPacketSize",
        deserialize_with = "clamp_udp_packet_size"
    )]
    pub udp_packet_size: usize,
    /// Server-side HTTP plugin configurations. Each plugin is an external
    /// HTTP service called on lifecycle events (login, new_proxy, close_proxy).
    /// Go frp compat: http_plugins.
    #[serde(default, alias = "httpPlugins")]
    pub http_plugins: Vec<HttpPluginConfig>,
    /// Experimental feature gates. Go frp compat: [feature] section.
    #[serde(default, alias = "featureGates")]
    pub feature: FeatureConfig,
    /// Config file include patterns. Each entry is a glob pattern for
    /// additional TOML/INI config files to merge. Relative to the main
    /// config file directory.
    /// Go frp compat: includes.
    #[serde(default)]
    pub includes: Vec<String>,
    /// SSH tunnel gateway configuration.
    /// When bind_port > 0, an SSH server listens for `ssh -R` reverse tunnels.
    #[serde(default)]
    pub ssh_tunnel_gateway: SshTunnelGatewayConfig,
    /// NAT hole analysis data retention in hours.
    /// Controls how long historical NAT behavior records are kept.
    /// Go frp compat: natholeAnalysisDataReserveHours. Default: 168 (7 days, Go frp compat).
    #[serde(
        default = "default_nathole_analysis_data_reserve_hours",
        alias = "natholeAnalysisDataReserveHours"
    )]
    pub nat_hole_analysis_data_reserve_hours: u64,
    /// OpenTelemetry / observability settings.
    #[serde(default)]
    pub observability: ObservabilityConfig,
    /// Maximum concurrent connections allowed. `None` = default (512).
    /// When the limit is reached, new connections are rejected.
    /// Set to 0 to disable the connection limit entirely.
    #[serde(default, alias = "maxConnections")]
    pub max_connections: Option<u32>,
    /// Maximum accept rate in connections per second across all listeners.
    /// 0 = unlimited (default). Uses a token bucket with burst = min(rate, 1024).
    #[serde(default, alias = "maxAcceptRate")]
    pub max_accept_rate: Option<u32>,
}

/// Immutable snapshot of server config fields exposed via the dashboard v2
/// `/api/v2/system/info` endpoint. Captured at startup; not affected by reload.
/// Go frp v0.70.0 compat.
#[derive(Debug, Clone)]
pub struct ServerConfigSnapshot {
    pub bind_port: u16,
    pub vhost_http_port: u16,
    pub vhost_https_port: u16,
    pub tcpmux_httpconnect_port: u16,
    #[cfg(feature = "kcp")]
    pub kcp_bind_port: u16,
    #[cfg(feature = "quic")]
    pub quic_bind_port: u16,
    pub subdomain_host: String,
    pub max_pool_count: i64,
    pub max_ports_per_client: i64,
    pub max_conns_per_proxy: i64,
    pub max_proxies_per_client: i64,
    pub max_custom_domains_per_proxy: i64,
    pub heartbeat_timeout: i64,
    pub allow_ports_str: String,
    pub tls_force: bool,
}

impl ServerConfigSnapshot {
    /// Build from a server config. Fields that don't have a direct Rust
    /// equivalent default to 0 / empty (Go frp compat shape, populated as
    /// the corresponding config fields are added).
    pub fn from_config(cfg: &ServerConfig) -> Self {
        Self {
            bind_port: cfg.bind_port,
            vhost_http_port: cfg.vhost_http_port,
            vhost_https_port: cfg.vhost_https_port,
            tcpmux_httpconnect_port: cfg.tcpmux_httpconnect_port,
            #[cfg(feature = "kcp")]
            kcp_bind_port: cfg.kcp_bind_port,
            #[cfg(feature = "quic")]
            quic_bind_port: cfg.quic_bind_port,
            subdomain_host: cfg.sub_domain_host.clone(),
            max_pool_count: cfg.transport.max_pool_count,
            max_ports_per_client: cfg.max_ports_per_client.min(1_048_576) as i64,
            max_conns_per_proxy: cfg.max_conns_per_proxy.min(1_048_576) as i64,
            max_proxies_per_client: cfg.max_proxies_per_client.min(1_048_576) as i64,
            max_custom_domains_per_proxy: cfg.max_custom_domains_per_proxy.min(1_048_576) as i64,
            heartbeat_timeout: cfg.transport.heartbeat_timeout,
            allow_ports_str: cfg.allow_ports.clone(),
            tls_force: cfg.tls_only,
        }
    }
}

fn default_allow_port_start() -> u16 {
    1
}
fn default_allow_port_end() -> u16 {
    65535
}
fn default_vhost_http_timeout() -> i64 {
    60
}
fn default_user_conn_timeout() -> u64 {
    10
}
fn default_udp_packet_size() -> usize {
    1500
}

/// Maximum UDP payload size (IPv4: 65535 - 8 UDP - 20 IP = 65507). Mirrors
/// client.rs `MAX_UDP_PACKET_SIZE`; usize cannot be negative so only the
/// upper bound needs clamping here.
const MAX_UDP_PACKET_SIZE: usize = 65507;

fn clamp_udp_packet_size<'de, D>(d: D) -> Result<usize, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = usize::deserialize(d)?;
    // Go parity: `UDPPacketSize = util.EmptyOr(UDPPacketSize, 1500)`
    // (pkg/config/v1/server.go:123 Complete(); helper EmptyOr at
    // pkg/util/util/types.go) — an EXPLICIT 0 swaps for the 1500 default
    // at load. A Go-authored config with `udp_packet_size = 0` loads on Go
    // frps and runs at 1500, so it must load here too: the old load-time
    // rejection (audit round 3) failed valid Go configs.
    if v == 0 {
        return Ok(default_udp_packet_size());
    }
    Ok(v.min(MAX_UDP_PACKET_SIZE))
}

fn default_nathole_analysis_data_reserve_hours() -> u64 {
    168
}
fn default_graceful_timeout() -> u64 {
    30
}
pub(super) fn default_authentication_timeout() -> i64 {
    // Default 90s (Go frp upstream defaults to 0 = replay protection off).
    // With 0, timestamp freshness and duplicate-(run_id, ts) detection are
    // both skipped, so a sniffed Login frame can be replayed for the token's
    // lifetime. Deliberate divergence from Go for a safer default; set
    // `authenticationTimeout = 0` explicitly to restore Go behaviour.
    //
    // frp-rs-only hardening: Go frp v0.71.0 does MD5 equality only
    // (pkg/auth/token.go), no freshness check and no replay table. The
    // 90s window + replay table here is a Rust-side addition — normal Go
    // clients pass (timestamps classified <1e12 as seconds; same-second
    // reconnects are allowed); only a clock skew > 90s between client and
    // server drops the connection.
    90
}
pub(super) fn default_token_auth_timeout() -> bool {
    true
}

/// A single allow-ports entry: a range, or `{single=N}` (Go frp
/// `types.PortsRange`). When `single > 0`, only that exact port is allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortsRange {
    pub start: u16,
    pub end: u16,
    pub single: u16,
}

impl PortsRange {
    /// Whether `port` falls inside this entry.
    pub fn contains(&self, port: u16) -> bool {
        if self.single > 0 {
            self.single == port
        } else {
            port >= self.start && port <= self.end
        }
    }

    /// Iterate the ports covered by this entry (single → one port).
    pub fn iter(&self) -> impl Iterator<Item = u16> {
        if self.single > 0 {
            let s = self.single;
            s..=s
        } else {
            self.start..=self.end
        }
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: default_bind_addr(),
            bind_port: default_bind_port(),
            proxy_bind_addr: String::new(),
            vhost_http_port: 0,
            vhost_https_port: 0,
            #[cfg(feature = "kcp")]
            kcp_bind_port: 0,
            #[cfg(feature = "quic")]
            quic_bind_port: 0,
            sudp_port: 0,
            tcpmux_httpconnect_port: 0,
            sub_domain_host: String::new(),
            #[cfg(feature = "websocket")]
            websocket_port: 0,
            tls_enable: false,
            tls_cert_file: String::new(),
            tls_key_file: String::new(),
            tls_ca_file: String::new(),
            tls_use_system_ca: false,
            tls_server_name: String::new(),
            tls_only: false,
            auth: AuthServerConfig::default(),
            log: LogConfig::default(),
            web_server: WebServerConfig::default(),
            metrics_server: crate::config::MetricsServerConfig::default(),
            transport: ServerTransportConfig::default(),
            allow_port_start: default_allow_port_start(),
            allow_port_end: default_allow_port_end(),
            allow_ports: String::new(),
            max_ports_per_client: 0,
            max_conns_per_proxy: 0,
            max_proxies_per_client: 0,
            max_custom_domains_per_proxy: 0,
            vhost_http_timeout: default_vhost_http_timeout(),
            user_conn_timeout: default_user_conn_timeout(),
            tcp_mux_passthrough: false,
            detailed_errors_to_client: true,
            udp_packet_size: default_udp_packet_size(),
            http_plugins: Vec::new(),
            feature: FeatureConfig::default(),
            includes: Vec::new(),
            ssh_tunnel_gateway: SshTunnelGatewayConfig::default(),
            nat_hole_analysis_data_reserve_hours: default_nathole_analysis_data_reserve_hours(),
            observability: ObservabilityConfig::default(),
            max_connections: None,
            max_accept_rate: None,
            graceful_shutdown_timeout: default_graceful_timeout(),
        }
    }
}

impl ServerConfig {
    /// Apply conditional defaults matching Go frp dev (fatedier/frp@d486018)
    /// `ServerConfig.Complete()`. Call after deserialization, before consuming.
    ///
    /// **Call order is part of the contract.** Go completes a
    /// **flag-populated** struct only on its flags-only path
    /// (`cmd/frps/root.go:77-83`: `serverCfg.Complete()` on the struct pflag
    /// bound, no config file involved). Its `-c` path builds a *fresh*
    /// `svrCfg = &v1.ServerConfig{}` (`pkg/config/load.go:313`), unmarshals the
    /// file into that, and completes **it** (`load.go:318-321`); the
    /// pflag-bound `serverCfg` is never completed and is dropped, which is why
    /// Go ignores the flags in that lane (`frp-core/src/cli/tests.rs:798-800` records the
    /// same rule: flags apply only when `cfgFile == ""`). frp-rs mirrors both
    /// lanes — on `-c` it also ignores the flags, and on its override lane it
    /// overlays and *then* completes: the same **order** as Go's flags-only path,
    /// though not the same **values**, because Go pre-seeds every pflag default
    /// into the struct before `Complete()` runs
    /// (`pkg/config/flags.go:230-255`) while frp-rs keeps what the file
    /// deserialized to and overwrites only the flags actually passed. A
    /// caller that overlays CLI flags (or any other late input) must therefore
    /// complete afterwards — take the file from
    /// `load_server_config_uncompleted`, overlay, then complete — and never
    /// complete first and overlay later. Four fields make the difference
    /// observable: `bind_addr` (`""` filled to `0.0.0.0`), `bind_port` (`0`
    /// filled to `7000`), `web_server.addr` (`""` filled to `127.0.0.1`), and
    /// `proxy_bind_addr` (inherits the **effective** `bind_addr`, so a late
    /// `--bind-addr` moves the proxy listeners too — measured end to end, see
    /// `docs/developing.md` § CLI inputs § 2b).
    pub fn complete(&mut self) {
        // Go frp: `ServerConfig.Complete()` runs `c.Auth.Complete()` FIRST
        // (`pkg/config/v1/server.go:102`), before `c.Log.Complete()` (`:105`).
        // This is that call — the empty `auth.method` → `token` fill
        // (`AuthServerConfig::complete`). The load path already runs it inside
        // `validate_server_config` (Go's Complete→Validate order), so by the time
        // a config arrives here the field is normally non-empty and this is a
        // no-op; it matters for a config built directly (tests, future callers)
        // and keeps the two entry points from diverging.
        let _ = self.auth.complete();
        // Go frp: `c.Log.Complete()` (`pkg/config/v1/server.go:105`) is the
        // FIRST field completion in `ServerConfig.Complete()`, right after
        // `c.Auth.Complete()` (`:102`) — before `Transport`, `WebServer` and
        // `SSHTunnelGateway` (`:106-108`) and before the `BindAddr`/`BindPort`/
        // `ProxyBindAddr` fills at `:110-114`. frp-core had no Auth completion
        // step; the two now run in Go's order.
        //
        // Why it is needed: the *config file's* explicit empty/zero values need
        // Go's `util.EmptyOr` fill. The serde defaults on `LogConfig` fire only
        // for an ABSENT key, and the resolvers in `frp-core/src/logging.rs`
        // filter only the **CLI** arm — so without this fill an explicit
        // `level = ""` would reach `init_logging` (`frps/src/main.rs`)
        // unresolved and the server would go **silent while its listener still
        // binds** (tracing-core maps `LevelFilter::from_str("")` to `ERROR` —
        // `metadata.rs:798` — and every startup record is `INFO`). This call is
        // Go's `LogConfig.Complete()` fill (`pkg/config/v1/common.go:119-123`):
        // `level = ""` → `info`, `to = ""` → `console`, `max_days = 0` → `3`.
        // Measured on a config `bindPort = 17532`, `[auth] token =
        // "rev427token"`, `[log] level = ""` run as `frps -c frps.toml` from the
        // config's own directory: both binaries then log at `info` — frp-rs 11
        // `INFO` records, Go **3** `[I]` records (271 B raw stdout / 238 B
        // ANSI-stripped, 0 B stderr). That Go total is invocation-dependent: its
        // first record echoes the `-c` path, so a longer path adds its extra
        // length (an absolute `/tmp/…/frps.toml` measured 295 B raw / 262 B
        // stripped). The fill is reached on the Go side through
        // `pkg/config/load.go:318-321`, since `-c` bypasses its pflag struct.
        //
        // The CLI arm no longer arrives here as a zero either:
        // `override_server_config` skips an empty `--log-level`/`--log-file` and
        // a zero `--log-max-days`, so this call can no longer rewrite a file's
        // explicit `warn` from a flag's zero value — on the implicit
        // `./frps.toml` lane `--log-level ""` now keeps the file's level
        // (measured: 0 B stdout / 0 `INFO` records).
        //
        // The Go call sits after `Auth.Complete()`, which can fail and return
        // early; frp-rs has no fallible completion before this point, so there
        // is no early-return path whose ordering this could change.
        //
        // `[log] to = ""` in a **file** was never part of this: `resolve_log_file`
        // already mapped an empty config value to `console`, so that shape still
        // logged its 7 startup `INFO` records and created no file (measured at
        // this head; the lane passes no CLI flag, so the branch does not touch it).
        // The empty-config defects were `level = ""` (silent) and `max_days = 0`
        // (cleanup disabled, which the fill fixes).
        self.log.complete();
        // Go frp: `BindAddr = util.EmptyOr(BindAddr, "0.0.0.0")`
        // (`pkg/config/v1/server.go:110`), which runs BEFORE the `ProxyBindAddr`
        // and `BindPort` completions in the same function. An explicit
        // `bindAddr = ""` therefore becomes `0.0.0.0` on Go; without this,
        // frp-core handed the empty string to `TcpListener::bind`, which exits
        // the process 1 with `failed to lookup address information` and binds
        // nothing, where Go logs `frps tcp listen on 0.0.0.0:<port>`.
        //
        // Measured on Go v0.71.0 and frp-rs at the head of
        // `fix/server-addr-completion` (base `80199f4`), config
        // `bindAddr: ""` + `bindPort: 19815` (Go YAML) / `bind_addr = ""` +
        // `bind_port = 19815` (frp-rs TOML), credentials set, `-c <file>`:
        // Go v0.71.0 stderr/stdout `frps tcp listen on 0.0.0.0:19815`,
        // `lsof -nP -iTCP:19815 -sTCP:LISTEN` → `frps ... TCP *:19815 (LISTEN)`,
        // rc stays running until SIGTERM; frp-rs logged
        // `frps starting on :19815` then `ERROR frps: frps error: failed to
        // lookup address information...` and exited 1 with nothing listening.
        //
        // Only the **empty string** is filled: an ABSENT key never reaches this
        // (the serde field default already supplies `0.0.0.0`), and any
        // explicit non-empty address is used verbatim. This is *not* Go's
        // `util.EmptyOr` on the other fields: Go's `EmptyOr` also maps the
        // zero/empty value of `BindPort` (see below), while `BindAddr` is a
        // string so `""` is the only empty value.
        if self.bind_addr.is_empty() {
            self.bind_addr = "0.0.0.0".into();
        }
        // Go frp: `BindPort = util.EmptyOr(BindPort, 7000)` (v1/server.go:111)
        // — an EXPLICIT 0 maps to the default too; serde's default fn only
        // fires when the key is absent. Without this, `bindPort = 0` bound
        // an OS-chosen ephemeral port (TcpListener::bind("0.0.0.0:0")).
        if self.bind_port == 0 {
            self.bind_port = 7000;
        }
        // When proxy_bind_addr is empty, inherit from bind_addr (Go compat).
        // Go order matters here: `server.go:112-114` runs this AFTER
        // `BindAddr = util.EmptyOr(...)` at `:110`, so an empty `bindAddr`
        // inherits `0.0.0.0`, not `""`.
        if self.proxy_bind_addr.is_empty() {
            self.proxy_bind_addr = self.bind_addr.clone();
        }
        // An empty `web_server.addr` is completed to `127.0.0.1`, in Go's order.
        //
        // Go's `ServerConfig.Complete()` (`pkg/config/v1/server.go:101`) calls
        // `c.WebServer.Complete()` at `:107` FIRST — `Addr =
        // util.EmptyOr(Addr, "127.0.0.1")` (`pkg/config/v1/common.go:71-72`) —
        // and only then runs `if c.WebServer.Port > 0 { c.WebServer.Addr =
        // util.EmptyOr(c.WebServer.Addr, "0.0.0.0") }` at `:116-117`. That
        // branch is therefore **dead** on Go, and an explicit `addr = ""` with
        // a set port stays loopback. This function used to implement only the
        // second half (`Port > 0 && addr.is_empty()` → `0.0.0.0`), so the
        // dashboard bound every interface where Go keeps it on `127.0.0.1`.
        // Measured on Go v0.71.0 and frp-rs (`--features dashboard`) with
        // `[webServer] addr = "" port = 7597` plus credentials: Go logs
        // `dashboard listen on 127.0.0.1:7597` and `lsof` shows
        // `TCP 127.0.0.1:7597 (LISTEN)`; frp-rs (before) logged
        // `Dashboard listening on 0.0.0.0:7597` / `TCP *:7597 (LISTEN)`.
        //
        // Like Go's `WebServer.Complete()`, this does not look at the port, and
        // it fills only the **empty string**: an ABSENT `addr` key never
        // reaches it (the serde field default already supplies `127.0.0.1`),
        // and any explicit non-empty address — including `"0.0.0.0"` and
        // `"::1"` — is used verbatim.
        if self.web_server.addr.is_empty() {
            self.web_server.addr = "127.0.0.1".into();
        }
        // Auto-force tls_only when tls_ca_file is set (Go frp compat).
        // Go frp auto-sets TLS.Force = true when TrustedCaFile != "".
        if !self.tls_ca_file.is_empty() && !self.tls_only {
            self.tls_only = true;
        }
        // Go #5696: `for i := range c.HTTPPlugins { c.HTTPPlugins[i].Complete() }`
        for plugin in &mut self.http_plugins {
            plugin.complete();
        }
    }
}

fn default_bind_addr() -> String {
    "0.0.0.0".into()
}

fn default_bind_port() -> u16 {
    7000
}

// ---------------------------------------------------------------
// SSH Tunnel Gateway Configuration
// ---------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshTunnelGatewayConfig {
    /// SSH listen port. 0 = disabled (default).
    #[serde(default, alias = "bindPort")]
    pub bind_port: u16,

    /// SSH listen address. Default: "0.0.0.0".
    #[serde(default = "default_bind_addr", alias = "bindAddr")]
    pub bind_addr: String,

    /// Path to SSH host private key file. Auto-generated if empty and
    /// auto_gen_private_key_path does not exist.
    #[serde(default, alias = "privateKeyFile")]
    pub private_key_file: String,

    /// Path where auto-generated SSH host key is written.
    /// Default: "./.autogen_ssh_key".
    #[serde(
        default = "default_autogen_ssh_key_path",
        alias = "autoGenPrivateKeyPath"
    )]
    pub auto_gen_private_key_path: String,

    /// Path to SSH authorized_keys for optional public key auth.
    /// Empty = password auth only.
    #[serde(default, alias = "authorizedKeysFile")]
    pub authorized_keys_file: String,

    /// Authenticated-session idle timeout in seconds. 0 = disabled (default,
    /// Go frp parity — Go has no SSH idle timeout). When enabled, an
    /// authenticated SSH session that stays idle for this long is
    /// disconnected so it cannot hold a connection slot forever.
    #[serde(default, alias = "sshSessionIdleTimeout")]
    pub ssh_session_idle_timeout: u64,

    /// Allow the SSH gateway to start with NO credentials (no
    /// authorized_keys file and no server_token), accepting every SSH
    /// connection without authentication. Default false: with no credentials
    /// the gateway fails closed at startup with a clear error. Set true only
    /// for trusted networks, matching Go frp's NoClientAuth mode.
    #[serde(default, alias = "allowNoneAuth")]
    pub allow_none_auth: bool,
}

fn default_autogen_ssh_key_path() -> String {
    "./.autogen_ssh_key".into()
}

impl Default for SshTunnelGatewayConfig {
    fn default() -> Self {
        Self {
            bind_port: 0,
            bind_addr: default_bind_addr(),
            private_key_file: String::new(),
            auto_gen_private_key_path: default_autogen_ssh_key_path(),
            authorized_keys_file: String::new(),
            ssh_session_idle_timeout: 0,
            allow_none_auth: false,
        }
    }
}

/// Dynamic value source used to resolve the auth token at runtime.
/// Go frp v0.70.1 compat: ValueSource with file and exec sub-sources.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ValueSource {
    #[serde(rename = "type")]
    pub source_type: String,
    #[serde(default)]
    pub file: Option<FileSource>,
    #[serde(default)]
    pub exec: Option<ExecSource>,
}

impl ValueSource {
    /// Validate the source shape. Returns `Ok(())` when the source is
    /// structurally valid, otherwise a human-readable config error.
    pub fn validate(&self) -> Result<(), String> {
        match self.source_type.as_str() {
            "file" => {
                let file = self.file.as_ref().ok_or_else(|| {
                    "file configuration is required when type is 'file'".to_string()
                })?;
                if file.path.is_empty() {
                    return Err("file path cannot be empty".into());
                }
                Ok(())
            }
            "exec" => {
                let exec = self.exec.as_ref().ok_or_else(|| {
                    "exec configuration is required when type is 'exec'".to_string()
                })?;
                if exec.command.is_empty() {
                    return Err("exec command cannot be empty".into());
                }
                for env in &exec.env {
                    if env.name.is_empty() {
                        return Err("exec env name cannot be empty".into());
                    }
                    if env.name.contains('=') {
                        return Err("exec env name cannot contain '='".into());
                    }
                }
                Ok(())
            }
            other => Err(format!(
                "unsupported value source type: {other} (only 'file' and 'exec' are supported)"
            )),
        }
    }
}

/// File source for [`ValueSource`].
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FileSource {
    #[serde(default)]
    pub path: String,
}

/// Exec source for [`ValueSource`].
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExecSource {
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: Vec<ExecEnvVar>,
}

/// Additional environment variable for [`ExecSource`].
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExecEnvVar {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthServerConfig {
    #[serde(
        default,
        alias = "authentication_method",
        alias = "auth_method",
        alias = "authMethod"
    )]
    pub method: String,
    #[serde(default)]
    pub token: String,
    /// Dynamic source for the auth token. Mutually exclusive with `token`.
    /// Go frp v0.70.1 compat: auth.tokenSource.
    #[serde(default, alias = "tokenSource")]
    pub token_source: Option<ValueSource>,
    #[serde(default)]
    pub oidc_issuer: String,
    #[serde(default)]
    pub oidc_audience: String,
    #[serde(default, alias = "oidc_token_endpoint_url")]
    pub oidc_token_endpoint: String,
    #[serde(
        default,
        alias = "oidcSkipExpiry",
        alias = "oidcSkipExpiryCheck",
        alias = "oidc_skip_expiry_check"
    )]
    pub oidc_skip_expiry: bool,
    #[serde(
        default,
        alias = "oidcSkipIssuer",
        alias = "oidcSkipIssuerCheck",
        alias = "oidc_skip_issuer_check"
    )]
    pub oidc_skip_issuer: bool,
    #[serde(default, alias = "oidcSkipNbf")]
    pub oidc_skip_nbf: bool,
    /// Skip audience ("aud" claim) validation on OIDC tokens entirely.
    /// Go frp compat: oidc_skip_audience (when the audience is empty, Go
    /// skips client-ID verification).
    #[serde(default, alias = "oidcSkipAudience")]
    pub oidc_skip_audience: bool,
    /// Additional accepted audiences for OIDC tokens, in addition to
    /// `oidc_audience`. A token is accepted when its "aud" claim matches
    /// `oidc_audience` OR any entry of this list.
    #[serde(default, alias = "oidcAdditionalAudience")]
    pub oidc_additional_audience: Vec<String>,
    /// Path to a custom CA certificate PEM file used to verify the OIDC
    /// provider's TLS certificate (for openid-configuration / JWKS fetches).
    /// Extends the default root store with the file's certificates.
    #[serde(default, alias = "oidcTLSTrustedCAFile")]
    pub oidc_tls_trusted_ca_file: String,
    /// HTTP/SOCKS5 proxy URL for OIDC HTTP client connections.
    /// Go frp compat: oidcProxyURL.
    #[serde(default, alias = "oidcProxyURL")]
    pub oidc_proxy_url: String,
    /// Additional auth scopes: "HeartBeats", "NewWorkConns".
    /// When listed, corresponding message types require authentication.
    /// Go frp compat: additionalAuthScopes.
    #[serde(default, alias = "additionalAuthScopes", alias = "additionalScopes")]
    pub additional_auth_scopes: Vec<String>,
    /// Maximum allowed clock skew for timestamp-based replay protection,
    /// in seconds. 0 disables the check. Default: 15.
    /// Go frp v0.69.1 default: 900. This implementation defaults to 15
    /// for tighter replay protection.
    /// Go frp compat: authentication_timeout.
    #[serde(
        default = "default_authentication_timeout",
        alias = "authenticationTimeout"
    )]
    pub authentication_timeout: i64,
    /// When true (default), token auth validates timestamp freshness and
    /// rejects duplicate (run_id, timestamp) pairs to prevent replay attacks.
    /// Set to false to disable timestamp/replay checking.
    /// Go frp compat: tokenAuthTimeout.
    #[serde(default = "default_token_auth_timeout", alias = "tokenAuthTimeout")]
    pub token_auth_timeout: bool,
    /// Whether to encrypt proxy data-plane bridges (AES-128-CFB).
    /// Go frp compat: use_encryption. Default: false (TLS alone is sufficient).
    /// NOTE: Control-plane encryption (AES-128-CFB after LoginResp) is ALWAYS
    /// applied regardless of this flag, matching Go frp behavior where both
    /// frps and frpc unconditionally wrap the control stream in CryptoReadWriter.
    #[serde(default)]
    pub use_encryption: bool,
}

impl AuthServerConfig {
    /// Go frp v0.71.0 `AuthServerConfig.Complete()`
    /// (`pkg/config/v1/server.go:136-139`): `c.Method = util.EmptyOr(c.Method,
    /// "token")`. Returns `Err` only to mirror Go's signature — the fill itself
    /// cannot fail and Go's `AuthClientConfig.Complete()` is `error`-typed for
    /// the same reason.
    ///
    /// The empty value here comes from the serde lane, not from `Default`:
    /// `#[serde(default)]` on `method` yields the *string* default (`""`) when
    /// the key is absent, while `AuthServerConfig::default()` says `"token"`.
    /// So an absent `[auth] method` and an explicit `method = ""` are both the
    /// zero value, and both are filled — exactly Go's behaviour, where
    /// `EmptyOr` sees the zero value in both cases.
    pub fn complete(&mut self) -> Result<(), String> {
        crate::auth::complete_auth_method(&mut self.method);
        Ok(())
    }
}

impl Default for AuthServerConfig {
    fn default() -> Self {
        Self {
            method: "token".into(),
            token: String::new(),
            token_source: None,
            oidc_issuer: String::new(),
            oidc_audience: String::new(),
            oidc_token_endpoint: String::new(),
            oidc_skip_expiry: false,
            oidc_skip_issuer: false,
            oidc_skip_nbf: false,
            oidc_skip_audience: false,
            oidc_additional_audience: Vec::new(),
            oidc_tls_trusted_ca_file: String::new(),
            oidc_proxy_url: String::new(),
            additional_auth_scopes: Vec::new(),
            authentication_timeout: 0,
            token_auth_timeout: true,
            use_encryption: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
    /// File path for log output. Go frp uses `to` ("console" default).
    /// Both `to` and `file` are accepted; `file` takes precedence.
    #[serde(default = "default_log_file", alias = "to")]
    pub file: String,
    #[serde(default = "default_max_days", alias = "maxDays")]
    pub max_days: i32,
    /// Log output format: "text" or "json" (any other value falls back to
    /// "text"). Go frp `log.format` compat.
    #[serde(default = "default_log_format")]
    pub format: String,
    #[serde(default, alias = "disablePrintColor")]
    pub disable_print_color: bool,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            file: default_log_file(),
            max_days: default_max_days(),
            format: default_log_format(),
            disable_print_color: false,
        }
    }
}

impl LogConfig {
    /// Apply Go frp's `LogConfig.Complete()`
    /// (`pkg/config/v1/common.go:119-123`):
    ///
    /// ```text
    /// c.To = util.EmptyOr(c.To, "console")
    /// c.Level = util.EmptyOr(c.Level, "info")
    /// c.MaxDays = util.EmptyOr(c.MaxDays, 3)
    /// ```
    ///
    /// `util.EmptyOr` (`pkg/util/util/types.go:17-23`) fills the type's **zero
    /// value**, so an *explicit* `""` / `0` is filled, not only an absent key.
    /// The serde field defaults in this file fire only when the key is
    /// **absent**, which is what left the explicit-empty shapes uncompleted.
    ///
    /// **Position.** Go calls `c.Log.Complete()` at `pkg/config/v1/server.go:105`
    /// (server) and `pkg/config/v1/client.go:94` (client), as the first of the
    /// field-completion calls and *after* `c.Auth.Complete()`. frp-rs has no
    /// `Auth::complete` step, so this is the **first** fill in
    /// `ServerConfig::complete` and the first Go-mirroring fill in
    /// `ClientConfig::complete_with_heartbeat_set` — the same slot. Nothing in
    /// either config reads `log` during completion, so the position is
    /// observable only through the ordering of the calls; this is **not** a
    /// claim that moving it changes a value.
    ///
    /// **What it deliberately does not touch.** `format` has no Go completion
    /// to mirror: Go v0.71.0's `LogConfig` (`common.go:103-117`) has no
    /// `Format` field at all, and `--log-format` is `unknown flag` on the real
    /// binary (measured: `frps --log-format ""` → stderr
    /// `Error: unknown flag: --log-format` + usage, rc 1). frp-rs's `format` is
    /// a frp-rs-only extension and
    /// [`resolve_log_format`](crate::logging::resolve_log_format) already maps
    /// an empty value to `"text"`. `disable_print_color` is a bare `bool` on
    /// Go too and has no `EmptyOr` fallback.
    ///
    /// **What it is and is not.** It rewrites the *completion input*; it does
    /// not resolve CLI-vs-config precedence — `frps`/`frpc` call
    /// `logging::resolve_*` with the CLI value first, so an explicit non-empty
    /// flag still wins. An empty `--log-file ""` no longer reaches this field
    /// through `override_server_config` (that overlay skips the zero value), so
    /// the config file's `file` stands and this fill has nothing to rewrite.
    pub fn complete(&mut self) {
        if self.file.is_empty() {
            self.file = default_log_file();
        }
        if self.level.is_empty() {
            self.level = default_log_level();
        }
        if self.max_days == 0 {
            self.max_days = default_max_days();
        }
    }
}

fn default_log_level() -> String {
    "info".into()
}
fn default_log_file() -> String {
    "console".into()
}

fn default_max_days() -> i32 {
    3
}

fn default_log_format() -> String {
    "text".into()
}

/// OpenTelemetry / observability configuration.
/// When `otlp_endpoint` is empty (default), OTel export is disabled even when
/// the `otel` feature is compiled in. The `OTEL_EXPORTER_OTLP_ENDPOINT`
/// environment variable takes precedence over this config field.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ObservabilityConfig {
    #[serde(default)]
    pub otlp_endpoint: String,
    #[serde(default)]
    pub service_name: String,
}

/// Go frp v0.71.0 compat: the nested `webServer.tls` section
/// (`tls.certFile` / `tls.keyFile` / `tls.trustedCaFile` / `tls.serverName`,
/// plus the canonical snake_case spellings and `tls.enable`).
///
/// **Not populated by either loader.** `normalize_web_server_section`
/// (`frp-core/src/config/normalize.rs`) removes the mapped keys of the `tls`
/// table before serde sees it and hoists both spelling families of the four
/// value keys onto the flat `tls_cert_file` / `tls_key_file` / `tls_ca_file` /
/// `tls_server_name` fields, so a loaded config always carries
/// `WebServerTlsConfig::default()` (the table survives only when it holds an
/// unmapped key, which serde ignores). Its values are therefore read through the
/// flat fields (and through
/// [`WebServerConfig::tls_cert`]/[`WebServerConfig::tls_key`], which answer from
/// the flat field whenever the nested one is empty — always).
///
/// **Precedence: the first non-empty nested value wins** — over a flat key **in
/// the same section**, in either key order, and over the flat field's
/// parent-level serde `alias` (`certFile`, …) too. Both of the limits this
/// sentence used to carry are closed: a file defining both `[webServer]` and
/// `[web_server]` now has the two sections **merged per key** (snake_case
/// winning each key it defines), so the camelCase nested table is no longer
/// discarded whole; and an `.ini` file reaches the same mapping, because the INI
/// reader expands a dotted header whose first segment is a v1 section name into
/// nested tables. An explicitly **empty** nested value is *unset* and falls
/// through to the flat/alias spelling rather than clearing it — emptiness means
/// "disabled" for these fields, so "empty wins" would silently drop a configured
/// certificate. See `normalize_web_server_section` for the mechanism and for what
/// happens to `tls.enable`: it is accepted, **ignored in both loader modes**, and
/// warned about on load (nothing reads it; the dashboard TLS is driven by a
/// non-empty cert/key pair; Go refuses the key outright, so accepting it is a
/// deliberate divergence rather than parity).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WebServerTlsConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(default, alias = "certFile")]
    pub cert_file: String,
    #[serde(default, alias = "keyFile")]
    pub key_file: String,
    #[serde(default, alias = "trustedCaFile")]
    pub trusted_ca_file: String,
    /// TLS server name (Go WebServerConfig.TLS.serverName).
    #[serde(default, alias = "serverName")]
    pub server_name: String,
    /// Go frp v0.72.0 rejects `webServer.tls.useSystemCa` (it is a client
    /// transport-only switch). The field exists so the key produces Go's error
    /// instead of being silently ignored.
    #[serde(default, alias = "useSystemCa")]
    pub use_system_ca: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebServerConfig {
    /// Dashboard/admin listen address. Default: "127.0.0.1" (Go frp compat,
    /// security: localhost-only by default). An explicit empty string is
    /// completed to `127.0.0.1` as well (`ServerConfig::complete`, mirroring
    /// Go's `WebServer.Complete()`); only a written address such as
    /// `"0.0.0.0"` binds every interface.
    #[serde(default = "default_web_server_addr")]
    pub addr: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub password: String,
    #[serde(default, alias = "enablePrometheus")]
    pub enable_prometheus: bool,
    #[serde(default, alias = "assetsDir")]
    pub assets_dir: String,
    #[serde(default, alias = "pprofEnable")]
    pub pprof_enable: bool,
    /// TLS certificate file path. When both tls_cert_file and tls_key_file
    /// are non-empty, dashboard/admin server starts with TLS.
    #[serde(default, alias = "certFile")]
    pub tls_cert_file: String,
    /// TLS private key file path.
    #[serde(default, alias = "keyFile")]
    pub tls_key_file: String,
    /// Go frp v0.71.0 nested `webServer.tls` section. Takes precedence over the
    /// flat `tls_cert_file` / `tls_key_file` fields **as a source of values**:
    /// the loader hoists the nested keys onto the flat fields (removing every
    /// other spelling of the same field, including that field's parent-level
    /// `certFile` alias), so the effective answer is the first **non-empty**
    /// nested spelling in either key order — and an empty one falls through to
    /// the flat value instead of clearing it. See [`WebServerTlsConfig`] for the
    /// full rule and for the two limits that used to qualify it (both closed).
    /// This struct itself is always default after a load.
    #[serde(default, rename = "tls")]
    pub tls: WebServerTlsConfig,
    /// TLS CA file for the dashboard/admin HTTPS server (Go
    /// WebServerConfig.TLS.trustedCaFile; flattened by normalize).
    #[serde(default, alias = "trustedCaFile")]
    pub tls_ca_file: String,
    /// TLS server name (Go WebServerConfig.TLS.serverName; flattened by
    /// normalize).
    #[serde(default, alias = "serverName")]
    pub tls_server_name: String,
    /// Custom 404 page body (HTML). When non-empty, VHost and TCPMux
    /// 404 responses include this content with Content-Type: text/html.
    /// Go frp compat: custom_404_page.
    #[serde(default, alias = "custom404Page")]
    pub custom_404_page: String,
    /// Set by `FrpsArgs::override_server_config` when `--dashboard-tls-mode`
    /// was explicitly enabled on the CLI (`Some(true)`), so validation
    /// requires both `certFile` and `keyFile` even when both are empty.
    #[serde(skip)]
    pub cli_tls_mode_requested: bool,
}

impl WebServerConfig {
    /// Effective TLS certificate path: the nested `tls.cert_file` first, then
    /// the flat `tls_cert_file`.
    ///
    /// The loader never leaves the nested field set (the `tls` table is hoisted
    /// onto the flat fields and removed — see [`WebServerTlsConfig`]), so in a
    /// loaded config this returns the flat field, which by then holds the nested
    /// value when the user wrote one. The nested arm is kept so a struct built
    /// in code (tests, callers) can still set either.
    pub fn tls_cert(&self) -> &str {
        if !self.tls.cert_file.is_empty() {
            &self.tls.cert_file
        } else {
            &self.tls_cert_file
        }
    }

    /// Effective TLS key path: the nested `tls.key_file` first, then the flat
    /// `tls_key_file`. Same loader note as [`WebServerConfig::tls_cert`].
    pub fn tls_key(&self) -> &str {
        if !self.tls.key_file.is_empty() {
            &self.tls.key_file
        } else {
            &self.tls_key_file
        }
    }
}

impl Default for WebServerConfig {
    fn default() -> Self {
        Self {
            addr: "127.0.0.1".into(),
            port: 0,
            user: String::new(),
            password: String::new(),
            enable_prometheus: false,
            assets_dir: String::new(),
            pprof_enable: false,
            tls_cert_file: String::new(),
            tls_key_file: String::new(),
            tls: WebServerTlsConfig::default(),
            tls_ca_file: String::new(),
            tls_server_name: String::new(),
            custom_404_page: String::new(),
            cli_tls_mode_requested: false,
        }
    }
}

fn default_web_server_addr() -> String {
    "127.0.0.1".into()
}

/// Default timeout in seconds for server HTTP plugin calls (Go #5696: 30s).
pub const DEFAULT_HTTP_PLUGIN_TIMEOUT_SECS: u64 = 30;

/// Server-side HTTP plugin configuration.
/// Each plugin is an external HTTP service that frps calls on
/// lifecycle events (login, new_proxy, close_proxy).
/// Go frp compat: HTTPPluginOptions.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HttpPluginConfig {
    /// Plugin name for logging.
    #[serde(default)]
    pub name: String,
    /// Plugin server host:port (Go HTTPPluginOptions.Addr). May carry an
    /// http:// or https:// scheme prefix; a bare host:port gets "http://".
    /// Canonical Go field; `url` remains as an alias for legacy frp-rs
    /// configs.
    #[serde(default, alias = "url")]
    pub addr: String,
    /// Plugin URL path (Go HTTPPluginOptions.Path). Appended after `addr`.
    #[serde(default)]
    pub path: String,
    /// Operation this plugin handles: "login", "new_proxy", "close_proxy".
    /// Empty means all operations.
    #[serde(default)]
    pub ops: Vec<String>,
    /// Timeout in seconds for HTTP call (Go #5696 `timeoutSeconds`, default: 30).
    /// Signed so negative values reach `validate_server_config` with Go's error.
    #[serde(default, alias = "timeoutSeconds")]
    pub timeout_seconds: Option<i64>,
    /// Legacy frp-rs timeout alias in seconds (0 before `complete()`).
    #[serde(default)]
    pub timeout: u64,
    /// When true, the plugin response determines approve/reject.
    /// When false (default), the plugin is notify-only.
    #[serde(default)]
    pub enable_control: bool,
    /// Whether to verify the plugin server TLS certificate.
    /// Go frp compat: tlsVerify.
    #[serde(default, alias = "tlsVerify")]
    pub tls_verify: bool,
}

impl HttpPluginConfig {
    /// Effective HTTP request timeout in seconds:
    /// 1. `timeout_seconds` when `Some(v) if v > 0`
    /// 2. legacy `timeout` when `> 0`
    /// 3. `30` (`DEFAULT_HTTP_PLUGIN_TIMEOUT_SECS`)
    pub fn effective_timeout_secs(&self) -> u64 {
        match self.timeout_seconds {
            Some(v) if v > 0 => v as u64,
            _ if self.timeout > 0 => self.timeout,
            _ => DEFAULT_HTTP_PLUGIN_TIMEOUT_SECS,
        }
    }

    /// Complete `None | Some(0)` `timeout_seconds` (and sync legacy `timeout`)
    /// to [`Self::effective_timeout_secs`], preserving negative `timeout_seconds`
    /// so validation still rejects invalid negative values if `complete()` runs
    /// first (Go `HTTPPluginOptions.Complete()`: `EmptyOr(TimeoutSeconds, 30)`).
    pub fn complete(&mut self) {
        match self.timeout_seconds {
            Some(v) if v < 0 => {}
            None | Some(0) => {
                let eff = self.effective_timeout_secs();
                self.timeout_seconds = Some(eff.min(i64::MAX as u64) as i64);
                self.timeout = eff;
            }
            Some(v) => {
                self.timeout = v as u64;
            }
        }
    }
}

/// QUIC transport options.
/// Go frp v0.70.1 compat: quic section in transport config.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuicOptions {
    /// Keepalive period in seconds. Default: 10.
    #[serde(default = "default_quic_keepalive_period", alias = "keepalivePeriod")]
    pub keepalive_period: i64,
    /// Max idle timeout in seconds. Default: 30.
    #[serde(default = "default_quic_max_idle_timeout", alias = "maxIdleTimeout")]
    pub max_idle_timeout: i64,
    /// Max incoming streams. Default: 100000.
    #[serde(
        default = "default_quic_max_incoming_streams",
        alias = "maxIncomingStreams"
    )]
    pub max_incoming_streams: i64,
    /// Per-stream QUIC receive window in bytes. Default: 6291456 (6 MiB).
    ///
    /// frp-rs extension for high-BDP links — Go frp has no equivalent option
    /// (it inherits quic-go's `MaxStreamReceiveWindow` default of 6 MiB, which
    /// is why 6 MiB is the default here too). quinn's own default is
    /// 1,250,000 B, sized for 12.5 MB/s at 100 ms RTT and never auto-tuned,
    /// so a single stream is hard-capped at `window / RTT` — ~100 Mbit/s at
    /// 100 ms RTT regardless of link capacity. Rule of thumb: at least the
    /// link's bandwidth-delay product; `0` (or negative) = the 6 MiB default.
    /// Values are clamped to [16 KiB, 64 MiB] on the way into quinn.
    #[serde(
        default = "default_quic_stream_receive_window",
        alias = "streamReceiveWindow"
    )]
    pub stream_receive_window: i64,
}

/// `[transport.kcp]` — KCP transport tuning.
///
/// frp-rs extension: Go frp hard-codes these in `pkg/util/net/kcp.go`, so a
/// config that sets them is refused by Go frp (`unknown field`), not silently
/// ignored. Values are wire-neutral — they change timers and where the UDP
/// sends run, never the bytes on the wire.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KcpOptions {
    /// Retransmissions of one segment before the session is declared dead.
    /// Default: 20 (kcp-go). Lower fails over faster on a black-holed peer;
    /// higher tolerates a lossier path. Values below 3 are refused at load
    /// (the first transmission counts toward the bound).
    #[serde(
        default = "default_kcp_dead_link",
        alias = "deadLink",
        deserialize_with = "crate::config::deserialize_kcp_dead_link"
    )]
    pub dead_link: u32,
    /// Probe a quiet session to tell a frozen peer from an idle one.
    /// Default: true. frp-rs extension — Go frp has no equivalent, and a Go
    /// peer answers the probe without any configuration of its own.
    ///
    /// Turn it off on the side whose probes cannot get through — normally the
    /// public side, when the peer sits behind a NAT whose mapping expired:
    /// those probes are dropped for reasons that say nothing about the peer's
    /// health. Leave it on for the NATed side, where they keep the mapping
    /// refreshed.
    #[serde(default = "default_kcp_probe")]
    pub probe: bool,
    /// Run KCP's UDP sends on the shared sender pool instead of inline on the
    /// driver thread. Default: [`crate::KCP_SENDER_THREAD_DEFAULT`] — on where
    /// the platform batches sends (Linux/Android), off elsewhere. frp-rs
    /// extension — Go frp always sends inline, so a Go peer is unaffected
    /// either way.
    ///
    /// The pool is what makes a tunnel faster (+15.1% at eight streams) at the
    /// cost of server CPU (0.0089 → 0.0123 cores per MiB per server). On two
    /// independent pairs of one four-vCPU box the pooled build sums 183.6 MiB/s
    /// against 182.1 inline (four interleaved reps, −0.8%, inside the host's
    /// ±3% noise), and inline reproduces the pre-pooling baseline (184.8 on an
    /// earlier run), so this is a footprint/topology control, not a throughput
    /// lever. The −5.3% aggregate row recorded for the sender-thread change is
    /// labelled `per-socket` in the note; the pooled reading that seemed to
    /// confirm it rested on the two valid reps of a run whose other two lost a
    /// stream, and a clean four-rep run does not reproduce it. Wire bytes and
    /// ordering are identical either way.
    #[serde(default = "default_kcp_sender_thread", alias = "senderThread")]
    pub sender_thread: bool,
}

impl Default for KcpOptions {
    fn default() -> Self {
        Self {
            dead_link: default_kcp_dead_link(),
            probe: default_kcp_probe(),
            sender_thread: default_kcp_sender_thread(),
        }
    }
}

fn default_kcp_probe() -> bool {
    true
}

fn default_kcp_sender_thread() -> bool {
    crate::KCP_SENDER_THREAD_DEFAULT
}

fn default_kcp_dead_link() -> u32 {
    crate::KCP_DEAD_LINK_DEFAULT
}

impl Default for QuicOptions {
    fn default() -> Self {
        Self {
            keepalive_period: default_quic_keepalive_period(),
            max_idle_timeout: default_quic_max_idle_timeout(),
            max_incoming_streams: default_quic_max_incoming_streams(),
            stream_receive_window: default_quic_stream_receive_window(),
        }
    }
}

fn default_quic_keepalive_period() -> i64 {
    10
}
fn default_quic_max_idle_timeout() -> i64 {
    30
}
fn default_quic_max_incoming_streams() -> i64 {
    100000
}
/// 6 MiB, matching Go frp's effective quic-go window (`MaxStreamReceiveWindow`)
/// and the yamux path's `MaxStreamWindowSize`. Kept in sync with
/// `crate::quic::DEFAULT_STREAM_RECEIVE_WINDOW` by a unit test in `quic.rs`
/// (the `quic` module is feature-gated, so the value cannot be imported here).
fn default_quic_stream_receive_window() -> i64 {
    6 * 1024 * 1024
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerTransportConfig {
    #[serde(default = "default_tcp_mux_option", alias = "tcpMux")]
    pub tcp_mux: Option<bool>,
    /// Tokio worker-thread count for the server runtime. Unset = one thread
    /// per available CPU (tokio's default). Restart-only: the runtime is
    /// built before the config is served.
    #[serde(
        default,
        alias = "workerThreads",
        deserialize_with = "crate::config::deserialize_worker_threads"
    )]
    pub worker_threads: Option<usize>,
    #[serde(default, alias = "tcpMuxKeepaliveInterval")]
    pub tcp_mux_keepalive_interval: i64,
    /// Idle-dead silence bound for the yamux dead-session reaper, in seconds.
    /// `0` = auto (3 × keepalive, floored 30s); `>0` = explicit bound
    /// (floored 30s); `<0` = disable the reaper. Default: 0. Not reloadable
    /// (restart-only, like the keepalive interval).
    #[serde(default, alias = "tcpMuxKeepaliveTimeout")]
    pub tcp_mux_keepalive_timeout: i64,
    /// Heartbeat timeout in seconds. Server disconnects if no Ping
    /// received within this interval. Default: 90.
    /// Go frp compat: transport.heartbeatTimeout.
    #[serde(default = "default_heartbeat_timeout", alias = "heartbeatTimeout")]
    pub heartbeat_timeout: i64,
    /// Max work-connection pool count per client. The server caps the
    /// client-requested pool_count at this value. 0 = no server-side
    /// cap (the client's pool_count is used as-is). Default: 5.
    /// Go frp compat: transport.maxPoolCount.
    #[serde(default = "default_max_pool_count", alias = "maxPoolCount")]
    pub max_pool_count: i64,
    /// TCP keepalive interval in seconds for server-side connections.
    /// Go frp v0.70.1 compat: tcpKeepalive. Go default: 7200.
    #[serde(default = "default_tcp_keepalive", alias = "tcpKeepalive")]
    pub tcp_keepalive: i64,
    /// TCP send buffer size in bytes for server-side accepted sockets
    /// (SO_SNDBUF). 0 = OS default. frp-rs extension.
    #[serde(default, alias = "tcpSendBuffer")]
    pub tcp_send_buffer_size: u32,
    /// TCP receive buffer size in bytes for server-side accepted sockets
    /// (SO_RCVBUF). 0 = OS default. frp-rs extension.
    #[serde(default, alias = "tcpRecvBuffer")]
    pub tcp_recv_buffer_size: u32,
    /// QUIC protocol options.
    #[serde(default, rename = "quic")]
    pub quic_options: Option<QuicOptions>,
    /// KCP transport tuning (frp-rs extension).
    #[serde(default, rename = "kcp")]
    pub kcp_options: Option<KcpOptions>,
}

impl Default for ServerTransportConfig {
    fn default() -> Self {
        Self {
            tcp_mux: default_tcp_mux_option(),
            tcp_mux_keepalive_interval: 30,
            tcp_mux_keepalive_timeout: 0,
            heartbeat_timeout: default_heartbeat_timeout(),
            max_pool_count: default_max_pool_count(),
            tcp_keepalive: default_tcp_keepalive(),
            tcp_send_buffer_size: 0,
            tcp_recv_buffer_size: 0,
            worker_threads: None,
            quic_options: None,
            kcp_options: None,
        }
    }
}

pub(super) fn default_heartbeat_timeout() -> i64 {
    90
}

// Go frp has NO clamp on `heartbeat_timeout` (Go's watchdog compares
// `time.Since(lastPing) > timeout`), so values like Go frpc's 7200 pass
// through untouched. frp-rs keeps only genuine overflow protection: any
// positive i64 is honored, and the downstream arithmetic is overflow-safe
// by construction — `Duration::from_secs(u64)` never panics, the server
// watchdog uses `Instant::checked_add` with a never-firing fallback
// (frp-server/src/control/mod.rs), and the client watchdog
// (`sleep(saturating_sub(...))` + tokio `interval`) saturates to tokio's
// far-future deadline instead of panicking.

fn default_tcp_keepalive() -> i64 {
    7200
}
fn default_max_pool_count() -> i64 {
    5
}

impl ServerTransportConfig {
    /// Apply conditional defaults matching Go frp v0.70.0
    /// `ServerTransportConfig.Complete()`. Call after deserialization,
    /// before consuming the config.
    pub fn complete(&mut self) {
        self.complete_with_heartbeat_timeout_set(false);
    }

    pub(super) fn complete_with_heartbeat_timeout_set(&mut self, heartbeat_timeout_set: bool) {
        let tcp_mux = self.tcp_mux.unwrap_or(true);
        if tcp_mux && !heartbeat_timeout_set {
            // When tcpMux is enabled, heartbeat of application layer is
            // unnecessary — rely on yamux keepalive instead (Go compat).
            // This branch keeps its exact current behavior.
            if self.heartbeat_timeout == default_heartbeat_timeout() || self.heartbeat_timeout == 0
            {
                self.heartbeat_timeout = -1;
            }
        } else if !tcp_mux && self.heartbeat_timeout == 0 {
            // Go v0.71.0: with tcpMux off, an explicit 0 is the Go zero
            // value (util.EmptyOr) → the default (90), not "disabled".
            self.heartbeat_timeout = default_heartbeat_timeout();
        }
        // No clamp here (Go has none — see the note above). Any positive i64
        // passes through; the downstream watchdog arithmetic is
        // overflow-safe (`Duration::from_secs` + `Instant::checked_add`).
        // Values <= 0 keep their disable semantics untouched.

        // Go v0.71.0: TcpMuxKeepaliveInterval = EmptyOr(0, 30) — an explicit
        // 0 OR an omitted value (`#[serde(default)]` deserializes to 0) means
        // "use the default" (30), not "1s scan". Without this the runtime
        // `.max(1)` clamped yamux to a 1s scan / 30s dead-peer cadence,
        // diverging from Go's 30s keepalive / 90s detection (MED compat
        // deviation).
        if self.tcp_mux_keepalive_interval == 0 {
            self.tcp_mux_keepalive_interval = 30;
        }
    }
}

#[cfg(test)]
mod heartbeat_timeout_tests {
    use super::*;

    #[test]
    fn huge_heartbeat_timeout_is_preserved_not_clamped() {
        // Round-8 blocker: Go frp has no clamp (Go frpc uses 7200) — the
        // old 3600 cap disconnected Go frpc ↔ Rust frps in a loop. Any
        // positive i64 must pass through; overflow protection lives in the
        // watchdog arithmetic (checked_add), not in config.
        let mut t = ServerTransportConfig {
            heartbeat_timeout: i64::MAX,
            ..Default::default()
        };
        t.complete_with_heartbeat_timeout_set(true);
        assert_eq!(t.heartbeat_timeout, i64::MAX);
    }

    #[test]
    fn negative_heartbeat_timeout_preserves_disable_semantics() {
        let mut t = ServerTransportConfig {
            heartbeat_timeout: -1,
            ..Default::default()
        };
        t.complete_with_heartbeat_timeout_set(true);
        assert_eq!(t.heartbeat_timeout, -1);
    }

    #[test]
    fn regular_heartbeat_timeout_is_preserved() {
        let mut t = ServerTransportConfig {
            heartbeat_timeout: 90,
            ..Default::default()
        };
        t.complete_with_heartbeat_timeout_set(true);
        assert_eq!(t.heartbeat_timeout, 90);
    }

    #[test]
    fn large_go_style_heartbeat_timeout_is_preserved() {
        // Go frpc's 7200 (its default when tcpMux is off) must survive
        // complete() untouched.
        let mut t = ServerTransportConfig {
            heartbeat_timeout: 7200,
            ..Default::default()
        };
        t.complete_with_heartbeat_timeout_set(true);
        assert_eq!(t.heartbeat_timeout, 7200);
    }
}

#[cfg(test)]
mod udp_packet_size_tests {
    use super::*;

    fn parse(json: serde_json::Value) -> ServerConfig {
        serde_json::from_value(json).expect("deserialize ServerConfig")
    }

    #[test]
    fn udp_packet_size_clamped_at_load() {
        // Server-side mirror of the client clamp (client.rs): the UDP
        // bridge allocates `vec![0u8; udp_packet_size]` per UDP proxy
        // (frp-server bridge.rs), so an unclamped hostile config value
        // (2^31) would allocate a multi-GiB receive buffer. Tested through
        // the real struct attribute (alias + deserialize_with), which the
        // client-side wrapper test cannot do.
        let cfg = parse(serde_json::json!({ "bind_port": 7000, "udp_packet_size": 2147483647 }));
        assert_eq!(cfg.udp_packet_size, 65507, "hostile snake_case clamped");
        // camelCase alias goes through the same clamp.
        let cfg = parse(serde_json::json!({ "bind_port": 7000, "udpPacketSize": 999999999 }));
        assert_eq!(
            cfg.udp_packet_size, 65507,
            "hostile camelCase alias clamped"
        );
        // Boundary value passes through untouched; default is 1500 (Go).
        let cfg = parse(serde_json::json!({ "bind_port": 7000, "udp_packet_size": 65507 }));
        assert_eq!(cfg.udp_packet_size, 65507);
        let cfg = parse(serde_json::json!({ "bind_port": 7000 }));
        assert_eq!(cfg.udp_packet_size, 1500, "server default 1500 pinned");
        // Explicit 0 → Go `util.EmptyOr` swap to the 1500 default
        // (pkg/config/v1/server.go:123): a Go-authored `udp_packet_size = 0`
        // loads on Go frps and runs at 1500 — the old load-time rejection
        // failed valid Go configs.
        let cfg = parse(serde_json::json!({ "bind_port": 7000, "udp_packet_size": 0 }));
        assert_eq!(
            cfg.udp_packet_size, 1500,
            "explicit 0 must normalize to the 1500 default"
        );
        // Negative fails usize deserialization on its own (Rust-only
        // reject-early divergence; Go's int64 never validates negatives).
        assert!(serde_json::from_value::<ServerConfig>(serde_json::json!({
            "bind_port": 7000,
            "udp_packet_size": -5
        }))
        .is_err());
        // Non-integer still fails deserialization.
        assert!(serde_json::from_value::<ServerConfig>(serde_json::json!({
            "bind_port": 7000,
            "udp_packet_size": "big"
        }))
        .is_err());
    }
}

// ---------------------------------------------------------------
// Plugin Configuration
// ---------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PluginConfig {
    #[serde(rename = "type")]
    pub plugin_type: String,
    #[serde(default, alias = "httpUser")]
    pub http_user: String,
    #[serde(default, alias = "httpPassword")]
    pub http_password: String,
    #[serde(default, alias = "localAddr", alias = "unixPath")]
    pub local_addr: String,
    #[serde(default, alias = "localPath")]
    pub local_path: String,
    #[serde(default, alias = "stripPrefix")]
    pub strip_prefix: String,
    #[serde(default, alias = "hostHeaderRewrite")]
    pub host_header_rewrite: String,
    #[serde(default, alias = "user")]
    pub username: String,
    #[serde(default, alias = "passwd")]
    pub password: String,
    /// TLS certificate file for plugin listener (https2http, https2https).
    #[serde(
        default,
        alias = "pluginCrtPath",
        alias = "plugin_crt_path",
        alias = "crtPath"
    )]
    pub crt_file: String,
    /// TLS key file for plugin listener (https2http, https2https).
    #[serde(
        default,
        alias = "pluginKeyPath",
        alias = "plugin_key_path",
        alias = "keyPath"
    )]
    pub key_file: String,
    /// Server name for STCP/XTCP visitor plugin (Go frp compat: serverName).
    #[serde(default, alias = "serverName")]
    pub server_name: String,
    /// Secret key for STCP/XTCP visitor plugin auth (Go frp compat: sk).
    #[serde(default, alias = "sk")]
    pub secret_key: String,
    /// Local address to bind for the visitor plugin listener.
    /// Go frp compat: bindAddr.
    #[serde(default, alias = "bindAddr")]
    pub bind_addr: String,
    /// Local port for the visitor plugin listener. -1 disables binding.
    /// Go frp compat: bindPort.
    #[serde(default, alias = "bindPort")]
    pub bind_port: i32,
    /// PROXY protocol version for the tls2raw plugin ("v1", "v2", or "").
    /// When set, the plugin reads the proxy protocol header from the tunnel
    /// stream and writes it to the local raw TCP connection before TLS
    /// handshake, so the local TLS service sees the real client IP/port.
    /// Go frp compat: proxyProtocolVersion.
    #[serde(default, alias = "proxyProtocolVersion")]
    pub proxy_protocol_version: String,
    /// Request headers to inject on plugin HTTP requests.
    /// Go frp compat: requestHeaders.set.
    #[serde(default)]
    pub request_headers: std::collections::HashMap<String, String>,
    /// Enable HTTP/2 for the plugin TLS listener (https2http/https2https).
    /// Defaults to true (Go frp's `Complete()` backfills nil → true): the
    /// listener advertises ALPN `h2` + `http/1.1` and inbound h2 requests are
    /// decoded and forwarded to the backend as HTTP/1.1. `false` restricts
    /// the listener to HTTP/1.1. http2http/http2https have no such field
    /// (plaintext inbound, HTTP/1.1 only) — Go parity.
    /// Go frp compat: enableHTTP2.
    #[serde(default, alias = "enableHTTP2")]
    pub enable_http2: Option<bool>,
    /// Enable SOCKS5 UDP ASSOCIATE on the `socks5` plugin (RFC 1928 §7).
    /// frp-rs extension (Go frp's `socks5` plugin is CONNECT-only). Off by
    /// default because the relay is only reachable by clients that can route
    /// to `udp_bind_addr` / `udp_advertise_addr`; see docs/client-plugins.md
    /// for the tunnel-path setup (an automatically registered UDP proxy).
    #[serde(default, alias = "udpEnable")]
    pub udp_enable: bool,
    /// Automatically register a loopback `type = "udp"` proxy for the socks5
    /// UDP relay, reusing the SOCKS5 proxy's `remote_port`. Unless
    /// `udp_bind_addr` says otherwise, the relay binds an ephemeral loopback
    /// port and the companion targets that port. This is what makes UDP work
    /// through frps without a hand-written companion proxy. Default: `true`
    /// (`None` = enabled);
    /// set `false` for a direct deployment or a manually managed companion.
    /// Requires an explicit non-zero `remote_port`. frp-rs extension.
    #[serde(default, alias = "udpAutoCompanion")]
    pub udp_auto_companion: Option<bool>,
    /// UDP relay bind address for `socks5` UDP ASSOCIATE. Empty means
    /// `127.0.0.1:0` (an OS-assigned loopback port) when automatic companion
    /// registration is disabled; with the default auto companion, frpc fills
    /// this with an ephemeral `127.0.0.1:<port>` and registers a companion on
    /// the same `remote_port`. Bind `0.0.0.0:<port>` when the
    /// relay must be reachable directly from remote clients.
    /// frp-rs extension.
    #[serde(default, alias = "udpBindAddr")]
    pub udp_bind_addr: String,
    /// Address returned to the SOCKS5 client in the UDP ASSOCIATE reply
    /// (BND.ADDR/BND.PORT). Empty means the relay socket's own local address.
    /// Set this to the publicly reachable address:port when the relay is
    /// exposed through a companion UDP proxy. A port of 0 is replaced with the
    /// relay's bound port. frp-rs extension.
    #[serde(default, alias = "udpAdvertiseAddr")]
    pub udp_advertise_addr: String,
}

impl PluginConfig {
    /// `true` unless `udp_auto_companion = false`; an absent value means the
    /// automatic companion is enabled (the default for the socks5 plugin).
    pub fn udp_auto_companion_enabled(&self) -> bool {
        self.udp_auto_companion.unwrap_or(true)
    }
}

/// Feature gate configuration ([feature] section in frps.toml / frpc.toml).
/// Go frp v0.69.1 compat: map of feature name → enabled boolean.
/// Experimental features are gated behind these flags.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FeatureConfig {
    #[serde(flatten)]
    pub gates: std::collections::HashMap<String, bool>,
}

// ---------------------------------------------------------------
// Client Configuration
// ---------------------------------------------------------------

/// File-backed store configuration ([store] section in frpc.toml).
/// Go frp v0.70.1 compat: StoreConfig.path.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StoreConfig {
    /// Path to the JSON file that persists dynamically managed proxies and
    /// visitors. Empty disables the store.
    #[serde(default)]
    pub path: String,
}

pub(super) fn default_true() -> bool {
    true
}

fn default_tcp_mux_option() -> Option<bool> {
    Some(true)
}
