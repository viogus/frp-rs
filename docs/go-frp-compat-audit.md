# Go frp v0.73.0 → frp-rs Compatibility Audit

> Source-level comparison. Updated 2026-12-31; local compat re-verified against Go
> frp v0.73.0 2026-12-31 (gates: 86/86 compat on v0.73.0; 17/17 XTCP pairwise VPS
> and protocol-matrix last verified on v0.72.0 2026-11-29:
> 11/11).

## Summary

frp-rs targets Go frp v0.73.0 wire compatibility. Core tunneling (TCP/UDP/HTTP/STCP/XTCP/SUDP/TCPMux), authentication, encryption, compression, all 5 transports, all 10 client plugin types (with `virtual_net` behind opt-in `vnet`), config coverage, SSH tunnel gateway, V2 AEAD protocol, and XTCP Go↔Rust cross-compat align with Go frp behavior (see notes below on feature gating and plugin subtleties).

**86 non-XTCP compatibility tests run against Go frp v0.73.0 (V2 included); the 17-test XTCP pairwise matrix targets Go frp v0.73.0 in CI (`xtcp-compat.yml`).**

---

## Proxy Types

| Type | Status | Notes |
|------|--------|-------|
| TCP | ✅ Compat | PROXY protocol v1/v2, group load balancing |
| UDP | ✅ Compat | Configurable `udp_packet_size` |
| HTTP | ✅ Compat | `response_headers` injection, `route_by_http_user`, `health_check_http_headers` |
| HTTPS | ✅ Compat | SNI-only routing; also supports TLS termination mode |
| STCP | ✅ Compat | Real visitor plugin, `bind_port=-1` no-bind mode, visitor auth via MD5(sk+timestamp) |
| XTCP | ✅ Compat | UDP MakeHole hole punching (KCP-over-UDP or QUIC P2P data plane — no TCP simultaneous open; that pre-v0.7.0 mechanism is incompatible), `keepTunnelOpen`/`maxRetriesAnHour`/`minRetryInterval` retry, `fallbackTimeoutMs` (clamped to 20s), `disableAssistedAddrs` |
| SUDP | ✅ Compat | frp-rs uses explicit `sudp_port` config; Go frp auto-manages via VisitorManager |
| TCPMux | ✅ Compat | Auth: frp-rs uses `Proxy-Authorization` header; Go frp uses HTTP Basic Auth |

---

## Transport Compatibility

| Transport | Dial | Accept | Wire Compat | Notes |
|-----------|------|--------|-------------|-------|
| TCP | ✅ | ✅ | ✅ | Full interop verified by compat tests |
| WebSocket | ✅ | ✅ | ✅ | Both client and server use Raw mode WsByteStream — treats all WS data frames as opaque bytes, tolerating Go frp TEXT frames with non-UTF-8 payload. Client masks outgoing frames per RFC 6455 §5.3. |
| KCP | ✅ | ✅ | ✅ Full interop | Window 1024, MTU 1400. Go↔Rust KCP passes both directions, including KCP+TLS and KCP+tcpMux — Go frp v0.73.0 applies TLS and yamux over its KCP session layer exactly like TCP (frps `server/service.go` HandleListener runs CheckAndEnableTLSServerConn + fmux.Server over kcpListener; frpc `client/connector.go` realConnect applies TLS hooks with WithProtocol("kcp") and Open wraps in fmux.Client). Rust side uses the in-tree KCP implementation (kcp-go v5.6.13 aligned). |
| QUIC | ✅ | ✅ | ✅ Full interop | ALPN `"frp"`. Multi-stream QuicConnection wrapper accepts Go frp quic-go additional streams. Full Go↔Rust cross-compat verified. |
| TLS | ✅ | ✅ | ✅ | `disableCustomTLSFirstByte` controls 0x17 prefix. Full interop with Go frp TLS. |

**Bottom line**: TCP, WebSocket, TLS, KCP, and QUIC are fully cross-compatible with Go frp — including the KCP+TLS and KCP+tcpMux combinations (Go frp applies TLS/yamux over its KCP transport just as over TCP).

---

## Protocol

| Feature | Go frp | frp-rs |
|---------|--------|--------|
| V1 wire protocol | ✅ Full | ✅ Full (all message types) |
| V2 wire protocol | ✅ Full (ClientHello/ServerHello, AEAD, capability negotiation) | ✅ Full (AEAD encryption, capability negotiation, crypto handshake) |
| V2 PROXY protocol binary header | ✅ | ✅ |
| Extra message types | — | `CloseProxyResp` ('7'), `Error` ('8') — frp-rs extensions |

---

## Authentication

| Feature | Go frp | frp-rs |
|---------|--------|--------|
| Token auth (MD5) | ✅ | ✅ |
| OIDC auth | ✅ | ✅ |
| OIDC proxy URL | ✅ | ✅ |
| Dynamic token sourcing (file://, exec://) | ✅ | ✅ |
| OIDC custom TLS (TrustedCaFile, etc.) | ✅ | ✅ |
| OIDC non-caching token source fallback | ✅ | ✅ |
| additionalAuthScopes config | ✅ | ✅ (full implementation) |
| Auth fail delay (brute-force protection) | ✅ (200ms) | ✅ |

---

## Dashboard / Management API

| Endpoint/Feature | Go frp | frp-rs |
|-----------------|--------|--------|
| `/healthz` | ✅ | ✅ |
| `/metrics` | ✅ | ✅ (Prometheus text format) |
| `/api/status` | ✅ | ✅ (version, uptime, client/proxy counts) |
| `/api/proxies` | ✅ | ✅ |
| `/api/proxy/:name` | ✅ | ✅ |
| `/api/proxy/:name/traffic` | ✅ | ✅ |
| `/api/clients` | ✅ | ✅ |
| Dashboard TLS | ✅ | ✅ |
| Static web UI | ✅ | ✅ (inline HTML dashboard) |
| Pprof endpoint | ✅ | ⚠️ placeholder routes (`/debug/pprof/*` return a notice; no Go-style profiles) |
| Standalone `metricsServer` | ✅ | ⚠️ (`/healthz`, `/metrics`, placeholder `/debug/pprof/*`; HTTP or HTTPS via `metricsServer.tls` with inert `trustedCaFile`/`serverName` parity and `useSystemCa` refused at load. Runtime listener serving is gated on opt-in `dashboard` in `frps` / `admin` in `frpc` — default binaries parse `[metricsServer]` and warn without serving; `frpc` `/metrics` exports `frpc_build_info`, `process_start_time_seconds`, and Linux-only RSS rather than Go runtime stats) |

---

## Client Plugins

| Plugin | Status |
|--------|--------|
| `http_proxy` | ✅ |
| `socks5` | ✅ |
| `static_file` | ✅ |
| `unix_domain_socket` | ✅ |
| `http2https` | ✅ |
| `https2http` | ✅ |
| `https2https` | ✅ |
| `http2http` | ✅ |
| `tls2raw` | ✅ |
| `virtual_net` | ⚠️ STCP tunnel + proxy work-conn plugin (opt-in `vnet` feature) |

**10 of 10 Go client plugin types implemented. `virtual_net` is gated behind the
opt-in `vnet` feature (disabled in default `frps`/`frpc` release binaries, which
skip `virtual_net` plugins/visitors). When `vnet` is enabled: the proxy plugin
hands work connections to the vnet controller (TUN ingress + source-IP return
routing, using `VnetPacket` control messages), while the `virtual_net` visitor
establishes an STCP relay tunnel (`NewVisitorConn` only — no XTCP P2P path)
framing length-prefixed IP packets (`TunnelPacketReader`/`TunnelPacketWriter`)
to/from the local TUN. Routing is dual-stack (IPv4/IPv6), encryption/compression
apply to tunnel bytes, and `frps` broadcasts route advertisements/removals with
disconnect cleanup. Extension: `http2connect` adds an HTTP/2 `CONNECT` and RFC
9298 `CONNECT-UDP` forwarder on `frpc` (gated behind default-on `http2http`).**

---

## Config Coverage

| Area | Go frp fields | frp-rs fields |
|------|---------------|---------------|
| Server config | ~55 | ~50 |
| Client config | ~45 | ~43 |
| Proxy config | ~30+ | ~30+ |
| Visitor config | ~20 | ~18 |

All key config fields implemented: `proxy_protocol_version` (v1/v2), `response_headers`, `health_check_http_headers`, `metas`/`metadatas`, `additional_auth_scopes`, `fallback_timeout_ms`, `oidc_proxy_url`, `disable_custom_tls_first_byte`, `bind_port` (including -1), `disable_assisted_addrs`, `udp_packet_size`, `feature_gates`, `dial_server_keepalive`, `connect_server_local_ip`, `transport.proxy_url`, `nat_hole_stun_server`, `start`, `includes`/`include`, `enabled`, `keep_tunnel_open`/`max_retries_an_hour`/`min_retry_interval`, `heartbeat_interval`/`heartbeat_timeout`, `transport.tls.useSystemCa`, `metricsServer.*` (and nested `metricsServer.tls`), `transport.workerThreads`, `[transport.kcp] senderThread` (`frp-rs` extension).

---

## Resolved (2026-06-28)

1. **V2 AEAD encryption + capability negotiation** — ✅ Full implementation: Login plaintext, AEAD after LoginResp, crypto negotiation in handshake. V2 compat tests run against the Go frp v0.73.0 pre-built binary (V2 is included since v0.70.1).

2. **XTCP Go frp cross-compat** — ✅ Full implementation: server coordinates NAT analysis with address exchange. Compat tests guarded behind `RUN_XTCP=1` (requires public internet for STUN/NAT probes; `xtcp-compat.yml` runs 17/17 pairwise Go↔Rust cases cleanly against live RFC 5780 STUN).

3. **QUIC Go↔Rust cross-compat** — ✅ Multi-stream QuicConnection wrapper accepts Go frp quic-go additional streams. Full cross-compat verified (`g2r_quic` compat test enabled since 0.3.1 after fixing stale debug build; `quic` transport feature default-ON since v0.70.1).

## Out of Scope

- **Pprof profiling endpoint** — out of scope (Go-specific; Rust equivalent is tokio-console)
- **gRPC management API** — Go frp v0.73.0 has no gRPC; REST API covers all management

### Go frp v0.73.0 Parity (2026-12-31)

- ✅ Server & transport hardening (`#707`, `#709`, `#711`): pool replenishment & tainted encrypted control writer teardown (`#5662`), `tcpmux` bare `407` before `200 OK` (`#5664`), single-stack IPv6/IPv4-mapped/zoned QUIC dial & deadlines (`#5670`, `#5706`), single trailing-dot domain normalization (`#5674`), capacity eviction of unreplied UDP forwarder sessions (`#5701`), periodic coarse-clock streaming traffic metrics (`#5760`, `#5761`), `httpPlugins` `timeoutSeconds`/4 MiB cap/cancellation/reaper `close_proxy` (`#5696`), `yamux` 512 KiB initial stream window & phase-locked keepalive (`#5685`, `#5730`), null-content rejection on mutable HTTP plugin hooks (`#5792`, `#5802`), bounded-backoff accept loops (`#5790`, `#5804`), QUIC reject `LoginResp` delivery & replaced-session close, SSH `authorized_keys` caching (`#5769`, `#5726`), and atomic metric reset on type-changing supersession (`#5788`, `#5773`).
- ✅ Client, CLI, config & plugin parity (`#708`, `#710`): unified `dial_server`/handshake deadlines (`#5706`), 2 s `WaitDelay` on inherited `exec` pipes (`#5720`), NatHole probe cancellation & TTL restore (`#5709`), XTCP QUIC accept/dial bounds & streamless liveness (`#5748`, `#5710`, `#5713`, `#5714`), `--dashboard-tls-mode` bool hoist & TLS override (`#5721`, `#5722`), `int64` bandwidth & XTCP visitor duration bounds (`#5743`, `#5767`), full-duplex `http_proxy` streaming & `static_file` `HEAD` (`#5780`, `#5682`), `frpc` admin CLI `webServer.tls` + bracketed `[::1]` loopback support (`#5791`), and TUN drop on configure error (`#5766`).
- ✅ Go compat & config-table baseline upgraded to `v0.73.0` (`277` json keys derived from tag `v0.73.0`).

### Go frp v0.72.1 Parity (2026-12-14)

- ✅ `#5654`: password-only / user-only HTTP auth enforced on both `tcpmux` HTTPCONNECT and `http` vhost (`!http_user.is_empty() || !http_pwd.is_empty()`, constant-time check on both fields without `&&` short-circuiting).
- ✅ `#5656`: XTCP control-channel `NatHoleVisitor` full-path enforces `allow_users` (after `sk`/timestamp validation).
- ✅ `#5648`: XTCP QUIC P2P provider filters incoming peer socket addresses pre-handshake (looping until deadline with `migration(false)`, canonical IP+port+`scope_id`) and re-verifies post-handshake.
- ✅ `#5653`: yamux pre-login gate caps inbound streams (`<= 2`) and bounds unauthenticated sessions (`30s`, disarmed cleanly on single-stream auth without killing active stream #1 at keepalive ticks, while closing rejected pre-login sessions immediately on drop), plus 5s bounded pre-login/rejection writes (`reply_work_conn_rejection`, `NewVisitorConnResp`, `NatHoleResp`, and shared `LoginResp` write+flush deadline).
- ✅ Additional hardening verified during audit: visitor-type allowlist (`stcp`/`xtcp`/`sudp` for `NewVisitorConn`, `xtcp` for `NatHoleVisitor`), OIDC cross-subject `run_id` supersession guard, and already-covered upstream fixes `#5655` (yamux send-window `checked_add`), `#5608` (reserved port reuse check), `#5651` (per-connection spawned TLS peek), and post-`v0.72.1` `#5662` (pool miss does not send duplicate `ReqWorkConn`).

### Recently Fixed (2026-06-27)
- ✅ Client reconnect: two-phase fast backoff (escalating phase, 20s cap) — matches Go frp v0.73.0's `fastBackoffImpl`
- ✅ Group load balancing: true round-robin with per-group atomic counter
- ✅ Admin `/api/status`: reports actual `plugin`, `remote_addr`, `err`; status reflects registration state
- ✅ Config reload: detects changed proxies via config_snapshot hash, supports CloseProxy+NewProxy cycle for add/remove/modify without restart
- ✅ Go↔Rust XTCP: server-side routing fixed (handle_client() for NatHoleResp wire path); frp-rs visitors default the P2P protocol to **QUIC** (Go parity — empty protocol normalized to `"quic"` via Go `EmptyOr`), `protocol="kcp"` selects the KCP+yamux data plane
- ✅ KCP parameters: window 128→1024, MTU 1400→1350 (matches Go frp) — *superseded 2026-11-11: the MTU is back to 1400, which is kcp-go's own default; see `docs/archive/notes/2026-11-11-kcp-mtu-1400.md`*
- ✅ QUIC: verified both sides use one bidirectional stream per logical channel
- ✅ Client `/api/metrics`: Prometheus-format metrics endpoint (traffic_in/out, connection_counts, current_conns) — matches server `/metrics`
- ✅ KCP cross-compat: Rust↔Rust KCP + Go↔Rust KCP (plain, TLS, tcpMux) all pass in both directions — in-tree Rust KCP is aligned with Go kcp-go session layer (kcp-go v5.6.13), verified against Go frp v0.73.0
- ✅ QUIC cross-compat: Rust↔Rust QUIC transport test added (r2r); Go↔Rust guarded — stream model mismatch (Go quic-go multi-stream-per-connection vs Rust one-stream-per-connection) — *superseded: full Go↔Rust QUIC cross-compat enabled via multi-stream QuicConnection wrapper (`test_g2r_quic`, `test_r2g_quic`, multi-proxy, encrypted, and XTCP QUIC)*
- ✅ Multi-port STUN, IPv6 parsing, session limit, stable key generation
- ✅ Rust→Go HTTPS compat test: fixed TLS termination architecture (Go frps vhostHTTPSPort forwards raw TLS; local echo server upgraded to HTTPS with proper SSL error resilience)
- ✅ Go→Rust SOCKS5 compat test: symmetric coverage with existing r2g test
- ✅ WebSocket + encryption compat tests: g2r + r2g both pass. Client-side Raw mode WsByteStream (manual WS upgrade + RFC 6455 masking, in-tree framing — tungstenite removed 2026-08-09) tolerates Go frps TEXT frames with encrypted binary payload.

---

## frp-rs Advantages

| Feature | Notes |
|---------|-------|
| `--config-dir` mode | Recursive config directory scanning; Go frp only has `includes` in client config |
| `includes` with glob | Glob-based config file inclusion with deep TOML merge (both server and client) |
| Unified metrics | Single `ProxyMetricsRegistry` for dashboard + Prometheus; Go frp has dual system |
| Streaming Snappy decompressor | Handles partial TCP chunks; Go frp uses simple reader |
| Config normalization | camelCase aliases, `[common]` section flattening for Go-format TOML compatibility |
| Management REST API | PUT /api/config, /api/reload, /api/stop on client; richer than Go frp's client admin |
| `enabled` per-proxy toggle | Disable individual proxies without removing config |
| Selective `start` | Start only named proxies for testing/staging |
| PROXY protocol v1+v2 | Both text and binary HAProxy PROXY protocol support |
| `http2connect` client plugin | `frp-rs` extension: HTTP/2 `CONNECT` + RFC 9298 `CONNECT-UDP` forwarder (default-on `http2http` feature) |
| SSH tunnel gateway | ✅ SSH proxy-registration commands; `ssh -R` reverse forwarding (tcpip-forward/forwarded-tcpip, added in 0.2.1 and restored/hardened in 0.71.0/0.71.1 parity passes) |
| Rust type safety | Memory safety, no data races, compile-time guarantees |

---

## Go frp Compatibility Notes

frp-rs targets protocol compatibility with Go frp v0.73.0. The full Go frp
v0.73.0 cross-compatibility suite runs in CI (including the XTCP pairwise
matrix on VPS and V2 over the v0.73.0 pre-built binaries). Coverage is broad
but not literally 100% — see [Known Limitations](#known-limitations) below.

The per-surface parity details are in the tables above: V1/V2 wire protocol
under [Protocol](#protocol), transports under
[Transport Compatibility](#transport-compatibility), and the ten client
plugins under [Client Plugins](#client-plugins). The remaining Go-compat
specifics that are not already tabulated:

- **XTCP**: Cross-compat with Go frp (requires public internet for STUN/NAT
  probes). Both P2P data planes are supported — KCP+yamux and QUIC
  (`protocol="quic"`, the default; an empty `protocol` normalizes to `"quic"`,
  and the `quic` feature is default ON). Go visitors using the default
  `protocol="quic"` interoperate with Rust providers: Go frp v0.73.0 sends the
  peer `"ip:port"` as the QUIC TLS SNI, which upstream rustls 0.23 rejects as
  an invalid server name — frp-rs vendors rustls with a one-line server-side
  patch treating an invalid SNI as "no SNI" (equivalent to the upstream
  `invalid_sni_policy = IgnoreAll` added in rustls 0.24; see
  [audit note §6](archive/notes/2026-08-04-mimalloc-throughput-ab.md); full
  plan + maintenance notes in
  [2026-08-04-xtcp-quic-sni-compat.md](archive/notes/2026-08-04-xtcp-quic-sni-compat.md)).

---

## Deliberate divergences (probed)

These differences from Go frp v0.71.1 are known, measured and kept on purpose.
Each was probed against the real binaries rather than inferred from source: Go frp
v0.71.1 (darwin/arm64 release build) and an frp-rs `target/debug` build of the
tree that recorded them, on 2026-10-30. The leftovers are listed in [`TODO.md`](../TODO.md)
where they are large enough to be worth tracking; the rest are settled here.

### 404 head shape on the vhost HTTP GET path

Three routes were probed with a raw socket so the head bytes are exact:

| Route | Go v0.71.1 | frp-rs |
|---|---|---|
| (a) tcpmux `CONNECT` route miss | **581 B** = 92-byte head + 489-byte body | identical, byte-for-byte (`GO_404_NOT_FOUND_RESPONSE`) |
| (b) plain-HTTP vhost `GET` route miss | **632 B** = 143-byte head + 489-byte body | **581 B** = 92-byte head + 489-byte body |
| (c) vhost `GET` miss with `custom404Page` | **186 B** = 142-byte head + the custom file's 44 bytes | **135 B** = 91-byte head + the same 44 bytes |

All GET rows above are the **close-requesting** probe shape (`Connection: close`
in the request). A keep-alive GET miss is 613 B on Go (124-byte head + 489) and
167 B with the 44-byte custom page; the frp-rs raw writer always answers with
its 581 B / 135 B shape and closes. Go's (b)/(c) head is written by `net/http`,
not by frp's `NotFoundResponse`:
`HTTPReverseProxy`'s reverse-proxy `ErrorHandler` calls `rw.WriteHeader(404)` then
`rw.Write(getNotFoundPageContent())` (`pkg/util/vhost/http.go:128-138`), so the
server layer adds `Date`, sniffs `Content-Type: text/html; charset=utf-8`, and adds
`Connection: close` for the probed close-requesting client — and no `Server` header
is present. Go's (a) and every frp-rs arm write `NotFoundResponse`
(`pkg/util/vhost/resource.go:70-85`): fixed head order, `Server: frp/<version>`,
no `Date`. The **status, body bytes and `Content-Length` agree on every row**
(the builtin body is 489 B in both, and the configured custom page is served by
both on both routes); only the head layer differs, and only on the plain-HTTP GET
path.

frp-rs keeps the raw `NotFoundResponse` head there instead of re-implementing
`net/http`'s response writer. A faithful copy would have to model date formatting,
keep-alive vs `Connection: close`, header ordering and content sniffing — and the
`Date` value changes every second — for a header set no client routes on. The
difference is pinned as the raw shape in
`frp-server/tests/common/mod.rs` (`GO_404_NOT_FOUND_RESPONSE`) and documented in
`frp-server/src/vhost.rs`; the tcpmux row remains byte-exact.

### TOML 1.1 leniency in the config loader

The loader uses `toml` 1.1, which parses TOML 1.1. Go frp v0.71.1 parses configs
with `github.com/pelletier/go-toml/v2` v2.2.0, which is TOML 1.0. Four 1.1-only
forms are therefore **accepted by frp-rs and rejected by Go**, measured with
`verify -c` on both binaries:

| Document | Go v0.71.1 | frp-rs |
|---|---|---|
| `serverAddr = "\x41"` (`\xNN` escape) | exit 1, `invalid escaped character U+0078 'x'` | exit 0, value `A` |
| `metadatas.ts = 07:32` (seconds-less local time) | exit 1, `times are expected to have the format HH:MM:SS[.NNNNNN]` | exit 0 |
| inline table spanning lines | exit 1, `invalid character at start of key` | exit 0 |
| `auth = { method = "token", token = "t", }` (inline-table trailing comma) | exit 1, `invalid character at start of key: }` | exit 0 |

This is **acceptance-only leniency**, not a value divergence: every document the
0.8 parser accepted is still accepted, and re-parsing one of them (a multi-line
string containing `\r`) now keeps the `\r`, which is also what Go does. Rejecting
the four forms would require a TOML 1.0 validator in front of the parser (the
shapes sit inside strings, dates and table syntax, so a pre-scan would have to
reimplement the grammar); the loader therefore stays on the maintained parser and
warns nothing, which is the deliberate choice recorded here. A config that is
valid for Go is valid for frp-rs, so a shared config directory still works.

### Dashboard daily traffic buckets are UTC days

Go's `DateCounter` rotates on the **server's local calendar date**
(`time.Now()` in `pkg/util/metric/date_counter.go`). frp-core's daily buffer
rotates on UTC epoch days (`days_since_epoch` in `frp-core/src/metrics.rs`), and
the dates in `/api/v2/proxies/{name}/traffic` are formatted from the same UTC
clock, so a deployment west of Greenwich counts the last hours of its local day
into the next bucket (and east of it into the previous one). Totals agree; only
the day boundary differs, and the bucket dates are UTC dates.

A local-date fix needs a timezone source on every shipped target: a tz database
is a new dependency, and `libc`'s `localtime_r` is not available on all of them
(frp-core links `libc` only on Linux, for `splice(2)`). The dashboard therefore
labels its buckets as UTC on purpose, documented here and next to
`days_since_epoch`.

---

## Known Limitations

Current limitations as of frp-rs 0.73.0:

- **HTTP vhost reverse-proxy semantics**: frps forwards HTTP vhost traffic at
  the byte level (X-Forwarded-For and requestHeaders are injected, Host
  rewriting works). `responseHeaders` (ResponseHeaderInjector), per-request
  `vhost_http_timeout` 504s, and HTTP/2 cleartext (h2c) are implemented: h2c
  clients are decoded with the `h2` crate, forwarded to providers as plain
  HTTP/1.1, and backend HTTP/1.1 responses (including chunked bodies) are
  re-encoded as HTTP/2 — matching Go's `httputil.ReverseProxy` semantics.
- **HTTP plugin `enableHTTP2`**: honored on `https2http` / `https2https` (Go
  parity: defaults to true, advertises ALPN `h2` on the TLS listener; inbound
  h2 requests are decoded with the `h2` crate and forwarded to the backend as
  plain HTTP/1.1 — matching Go's `http.Server` + `httputil.ReverseProxy`
  semantics; `false` restricts the listener to HTTP/1.1). `http2http` /
  `http2https` are plaintext HTTP/1.1 only and have no such field (Go parity).
- **`pprof` endpoints**: `/debug/pprof/*` is a placeholder (no Go-style CPU
  profiles); `/healthz` and pprof are outside auth on the `frps` dashboard,
  whereas standalone `metricsServer` (`dashboard` on `frps` / `admin` on `frpc`)
  protects `/metrics` and `/debug/pprof*` behind Basic Auth while leaving
  `/healthz` outside auth (matching Go's `metricsServer`).
- **UDP bandwidth limiting**: frp-rs extension — Go frp v0.73.0's UDP
  forwarder has no limiter. `bandwidthLimit` / `bandwidthLimitMode` throttle both
  TCP and UDP via a shared per-proxy `SharedBandwidthLimiter` with
  side-ownership semantics (`""` / `"client"` builds one shared two-way bucket
  on `frpc`; `"server"` builds one shared two-way bucket on `frps`). While
  internal helpers in `frp-core/src/bandwidth.rs` also branch on `"both"`,
  config validation (`validate_proxy_configs`) and dashboard `update_runtime`
  reject `"both"` (restricting configured modes to `""`, `"client"`, or
  `"server"`). Default stays unlimited when no rate is explicitly configured.
- **SSH gateway anonymity**: when no `authorized_keys` file and no server
  token are configured, the SSH tunnel gateway **fails to start** by default
  (fail-closed). Set `ssh_tunnel_gateway.allowNoneAuth = true` to explicitly
  accept anonymous connections (Go parity) on a trusted network; otherwise
  always set a token or `authorized_keys`.
- **Windows vnet (TUN)**: the `vnet` (L3 VPN) feature runs on Linux and macOS
  only — Windows TUN is a stub (`frp-vnet/src/tun_windows.rs`), every op
  errors out, pending a Wintun (`wintun.dll`) integration. Not a Go-compat
  gap; Go frp's vnet is Linux-focused too.
