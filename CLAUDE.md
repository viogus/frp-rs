# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

**Scope — read this first.** This file holds *rules and non-obvious invariants* only.
It is loaded into every agent context and has a **64 KB instruction budget**, so it
must stay small; anything longer belongs elsewhere:

| Content | Lives in |
|---|---|
| Architecture, wire protocol, transport internals, NAT hole punch | [`docs/architecture.md`](docs/architecture.md) |
| Round-by-round hardening / audit history | [`docs/history/development-log.md`](docs/history/development-log.md) |
| User-facing release notes | [`CHANGELOG.md`](CHANGELOG.md) |
| Config / proxies / plugins / deployment references | [`docs/README.md`](docs/README.md) |
| Open work / known debt (evidence + done-when per item) | [`TODO.md`](TODO.md) |

**Rule: do not append history to this file.** When a hardening or audit round lands,
append it to `docs/history/development-log.md` and update only the snapshot table
under [Current Health](#current-health) here.

## Build / Test / Lint

```bash
cargo build                  # Build all crates
cargo build --release        # Release build (opt-level=z, LTO, panic=abort)
cargo test --workspace       # Run all tests
cargo clippy                 # Lint
cargo run --bin frps -- -c frps.toml
cargo run --bin frpc -- -c frpc.toml
RUST_LOG=debug cargo run --bin frps -- -c frps.toml  # Enable debug logging
```

**Toolchain:** `rust-toolchain.toml` pins an exact `channel`, and every cargo/rustup
invocation reads it — the CI jobs and the Docker source build (which copies it into
the build context and asserts the active compiler); bump deliberately —
[§ Toolchain pinning](docs/developing.md#toolchain-pinning).

### Integration Tests Without Building

Integration tests (`frp-server/tests/`) need an `frps` binary. Without `cargo build`, use a pre-built release:

```bash
bash scripts/download-frp-rs.sh         # Download latest release into target/debug
cargo test --workspace --all-features    # Tests resolve FRPS_BIN/FRPC_BIN env, CARGO_BIN_EXE_<name>, then target/debug
```

Or set `FRPS_BIN`/`FRPC_BIN` env vars to point at any pre-built binary:

```bash
FRPS_BIN=/path/to/frps FRPC_BIN=/path/to/frpc cargo test --workspace --all-features
```

### Binary Variants

Four size tiers via feature flags. QUIC and SSH are default; dashboard is opt-in:

```bash
# Default (SSH + QUIC included; no dashboard; keeps TLS, KCP, WS, compression)
cargo build --release -p frps -p frpc
# → frps (~8.5MB), frpc (~6.8MB)
# Declared profile (2026-09-01 Linux x86_64/rustc 1.98.0): fat-LTO, opt-level=z, strip=symbols, panic=abort
# (macOS arm64 2026-08-08 ~5.3/4.5MB; CI disables LTO / uses opt-level=2 for runner speed).

# Full (all features; dashboard is the main opt-in on top of default)
cargo build --release -p frps -p frpc --features "ssh,quic,dashboard"
# → frps (~9.2MB), frpc (~6.8MB)

# Tiny (no QUIC/KCP/WS/SSH/OIDC/dashboard/compression; keeps TLS)
cargo build --release -p frps -p frpc --no-default-features --features tiny
# → frps-tiny (~5.2MB), frpc-tiny (~4.6MB)

# Micro (core only: no TLS, compression, chacha20, HTTP proxy, tcp-mux)
cargo build --release -p frps -p frpc --no-default-features --features micro
# → frps-micro (~3.2MB), frpc-micro (~3.5MB)
```

Feature flags across crates:
| Feature | Crate | Removes |
|---------|-------|---------|
| `quic` | frp-core | QUIC transport (quinn) — **default ON** |
| `kcp` | frp-core | KCP transport (in-tree, kcp-go v5.6.13 aligned) |
| `websocket` | frp-core/server | WebSocket transport (manual RFC 6455 framing) |
| `oidc` | frp-core | OIDC auth (in-tree ring JWT verify, hyper) |
| `ssh` | frp-server | SSH gateway (russh, rand 0.10) |
| `dashboard` | frp-server | Metrics/status API (prometheus, axum) |
| `tls` | frp-core/server/client | TLS encryption (rustls, rustls-platform-verifier) |
| `compression` | frp-core | Snappy bridge compression (snap) |
| `chacha20` | frp-core | XChaCha20-Poly1305 V2 cipher (AES-256-GCM stays) |
| `http-proxy` | frp-server | HTTP proxy plugin (hyper/http-client) |
| `http2http` | frp-client | HTTP/2 (h2) for https2*/http2connect plugins; implies `tls` + `client-plugins` |
| `client-plugins` | frp-client | Local client plugins (`http_proxy`, `socks5`, `static_file`, `https2*`, `unix_domain_socket`, `tls2raw`; default + tiny ON, micro OFF) |
| `tcp-mux` | frp-core/server/client | yamux stream multiplexing (~80KB) |
| `vnet` | frp-core/server/client | L3 VPN / TUN device routing |
| `admin` | frp-client | frpc admin API (axum) |
| `admin-auth` | frp-core | shared admin auth helpers (token/basic) |
| `mimalloc` | frps/frpc | mimalloc allocator (exclusive with mem-profile; opt-in) |
| `mem-profile` | frp-core/server/client | CountingAlloc + MEMPROFILE emitter (dev only) |
| `profiling` | frp-core | profiling feature gate (dev only) |
| `otel` | frp-core/server/client | OpenTelemetry + OTLP (~+2-3MB; forwarded by frps/frpc) |
| `debug-logs` | frp-core | debug/trace logging (dev only) |

**Default features:**
- `frps`: `websocket`, `kcp`, `quic`, `oidc`, `tls`, `http-proxy`, `compression`, `chacha20`, `tcp-mux`, `ssh`; `frpc`: drops `http-proxy`/`ssh`, adds `http2http`, `client-plugins`, and client-only `stun`
- Implications: `quic`→`tls`, `oidc`→`http-client`; `frp-core` enables `vnet` by default while `frps`/`frpc` keep `tcp-mux` (`frpc` keeps `stun`) and leave `vnet` opt-in

**Opt-in (NOT default):**
- Optional: `admin` (`frpc` ~1MB), `dashboard`, `mimalloc`, `otel`, `debug-logs`, `profiling`, `mem-profile`, `vnet`
- `http-proxy`: **default-on** on `frps` (`[[httpPlugins]]` + h2c vhost); client plugins gated by default-on `client-plugins` (off in `frpc-micro`)
- `mem-profile`: `CountingAlloc` + 1 Hz `MEMPROFILE` stderr emitter, cfg-exclusive with `mimalloc` (off in all release builds)
- Memory baseline only: `cargo build -p frps -p frpc --features mem-profile`

Feature-surface maintenance policy — which surfaces keep Go parity, which are opt-in best-effort, which are frozen, and what would unfreeze them: [**docs/developing.md § Maintenance policy: feature surface**](docs/developing.md#maintenance-policy-feature-surface).

- No `cargo check` variation needed — `cargo build` covers the workspace; `ci.yml` gates the tiny/micro tiers under `RUSTFLAGS="-D warnings"`.
- Unit tests live inline (`#[cfg(test)] mod tests`) or in sibling `#[cfg(test)] mod x;` files (e.g. `frp-core/src/cli/tests.rs`); integration tests live in per-crate `tests/` dirs (`frp-server/tests/`, `frp-client/tests/`, `frp-core/tests/`).

## Versioning (mandatory)

**frp-rs 自身版本号严格对齐 Go frp 的发布号** —— frp-rs 的版本号 = 当前兼容目标 Go frp 的版本号（当前 `0.73.0`），不搞独立版本演进。Go frp 发布新版本号时，frp-rs 同步 bump 到相同号。以下位置必须保持一致：

- 各 crate `Cargo.toml` 的 `version`（`frp-core` / `frp-server` / `frp-client` / `frps` / `frpc`）
- `frp-core/src/lib.rs` 的 `VERSION` 常量
- `scripts/download-frp-rs.sh` 的默认版本
- README 中标注的版本号

例外：`frp-vnet` 保持独立版本 `0.1.0`，不受对齐规则影响。

## Development Workflow (mandatory)

Every feature, fix, and test change follows five rules:

1. **Worktree** — create a git worktree (`EnterWorktree`) before any file modification. Never edit directly on the main branch.
2. **Subagents** — dispatch work to subagents (`Agent` or `Workflow` tool). One subagent per logical task, review between tasks.
3. **Compat tests** — after any protocol, transport, encryption, or proxy change, run the cross-compatibility test suite:
   ```bash
   bash scripts/compat-test.sh --verbose
   ```
   CI gate: `.github/workflows/compat.yml` must stay green. Download Go frp first if needed:
   ```bash
   bash scripts/download-go-frp.sh
   ```
4. **Two reviews, ≥1 adversarial** — every change gets **≥2 independent non-author reviews** (**≥1 adversarial** trying to falsify it), recorded in the PR (**Reviewer 1 / Reviewer 2**: method, checked, findings, disposition).
5. **Pair early** — agree on the claim before coding and try to break edge cases while changes are cheap.

The full protocol — what a review must cover, what makes one adversarial, and what
a review must refuse to accept — is in
[docs/developing.md § Review protocol](docs/developing.md#review-protocol-mandatory).

## Current Health

**Last verified: 2026-12-31 at `633af169`.** Round-by-round history is in
[`docs/history/development-log.md`](docs/history/development-log.md).

Countable figures are **generated, not hand-maintained** — run
`bash scripts/repo-health.sh` (add `--sizes` to also build and measure the
binaries). This matters: the table used to claim 17 `unsafe` blocks in
`frp-core` while the tree actually had 21. The doc-figure gate is a **curated
list of enumerated claim wordings** (`docs/developing.md` § Repository
Invariants), not a general "numbers in docs" sweep: a count restated in new
words, or added to a new doc, is not caught until its entry is added. Two things
are deliberately **not** gated because a text match cannot establish them —
client-plugin wiring and fuzz-target enablement (a `#[cfg]`-disabled target
reads the same as a live one). **No gate covers these**: fuzz targets are
exercised by the unit suite in `frp-core/src/protocol.rs`, and plugin wiring by
the client plugin tests; `scripts/compat-test.sh` exercises neither, so it must
not be cited for them.

| Metric | State / how to check |
|--------|----------------------|
| **Version alignment (mandatory)** | `bash scripts/repo-health.sh` — gate; 5 crates + `VERSION` + download script + README at `0.73.0` (`frp-vnet` `0.1.0`) |
| `cargo fmt --all -- --check` | zero diffs |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | zero warnings (pinned toolchain) |
| `cargo test --workspace --all-features` | must pass (needs an all-features `frps` binary). Pass count and test-function total are runtime/volatile; read "Tests" in `bash scripts/repo-health.sh` |
| `cargo build --release` | all 4 profiles pass — sizes in [Binary Variants](#binary-variants) |
| `unsafe` (`repo-health.sh`) | frp-core: 46 blocks + 5 `unsafe fn` + 2 `unsafe impl` (comment-stripped); frp-vnet: 42 blocks — all carry `// SAFETY:` |
| `scripts/compat-test.sh` vs Go frp v0.73.0 | 86 passed, 0 failed |
| `scripts/protocol-matrix.sh` | 11/11 transport rows move data |
| Security audit | `cargo audit -D warnings` + `cargo deny --all-features check` before release |
| Vendored crates | `rustls`, `yamux` under `[patch.crates-io]` — **each has an exit condition, see [Vendored crates](README.md#vendored-crates)** |

**To update this file's history**: append the round to
`docs/history/development-log.md`, not here. This file is loaded into every agent
context and has a 64 KB instruction budget; keep it under ~25 KB.

## Gotchas

- `login_fail_exit` defaults to `true` in `ClientConfig::default()` but README example shows `false` — be aware the code default is `true`
- `#[serde(untagged)]` on `FrpMessage` enum — ordering matters for serde matching, but V1 protocol dispatches by type byte first via `deserialize_v1()`, so untagged matching is not involved in wire deserialization
- `ProxyRuntimeInfo` must include `sk: String` (XTCP P2P AES-128 key via `derive_key(&sk)`); update all sites (`Service::new()`, `do_reload()` in `frp-client/src/reload.rs`).
- **KCP handler dispatch order** (`frp-server/src/service/listeners.rs:338-840`): MUST interop with Go frps `service.go:670-710` (read 1 byte → TLS detect → TLS accept → tcpMux → V2/V1). frp-rs reads 7 bytes and detects the V2 magic first, then TLS detect, TLS accept, (tcpMux? yamux : direct), then V2/V1 — functionally equivalent and verified against Go frpc v0.70.1. Getting this wrong was root cause of both "invalid V1 message length" (yamux SYN interpreted as FRP) and TLS rejection bugs.
- **NewVisitorConn race**: pre-populate `sk_index` in `proxy_ops.rs` BEFORE `proxy_manager.register()`, and fall back to `sk_index` in `frp-server/src/handlers/` and `control/mod.rs` when `proxy_manager.get()` is `None` (matches Go `startVisitorListener()`).
- **Wire field naming**: NewProxy JSON MUST stay snake_case (`http_user`, `http_pwd`, `host_header_rewrite`, `response_headers`, `route_by_http_user`, `bandwidth_limit_mode`); camelCase is ignored by Go. `proxyProtocolVersion` → `proxy_protocol_version` (Rust extension; Go ignores unknown key). Contract test in `msg.rs`.
- **V1 type bytes 7/8, V2 types 21/22**: Rust-only extensions — never send to Go peers (unknown types fail in Go). Send only after capability negotiation (renumbered from V2 19/20 in 0.71.0).

## Testing & Tooling

> **Green unit tests do not prove Go parity.** Hard evidence requires `scripts/compat-test.sh` against real Go binaries + `scripts/protocol-matrix.sh`. Never cite a unit test as compat proof — cite Go source `file:line` or a real-binary probe; see [docs/developing.md § What a green test run does and does not prove](docs/developing.md#what-a-green-test-run-does-and-does-not-prove).

- **Benchmarks**: `cargo bench -p frp-core` (8 groups: key derivation, compression, cipher stream, STUN, V1+V2 all-types, bridge, bandwidth limiter) + `cargo bench -p frp-server` (`nathole`, `proxy_registration`). CI: `cargo bench --workspace --no-run` in `ci.yml`. Setup latency uses e2e `scripts/latency-baseline.sh`.
- **Property/fuzz tests**: proptest config normalization (`frp-core/src/config/tests.rs`) and V1/V2 protocol fuzzing (`frp-core/src/protocol.rs`, 0 panics). Coverage/enablement is exercised directly by the unit suite (not text-gated).
- **Integration tests**: KCP real-UDP (`frp-core/tests/kcp.rs`), XTCP hole-punch (`frp-server/tests/xtcp_hole_punch.rs`), plus `frp-server/tests` suites (volatile count in `repo-health.sh`).
- **Stress tests**: `scripts/stress-test.sh` + `scripts/frp-stress/` (`stress-test.yml` weekly).
- **Perf baselines**: 4-axis JSONL under `scripts/frp-stress/baselines/` (`throughput-baseline.sh`, `latency-baseline.sh`, `memory-baseline.sh`; manual pre/post data-plane checks; >5% throughput or RTT p99 regression threshold).
- **Cross-compat tests**: `scripts/compat-test.sh` — 86 run_test scenarios + 17 XTCP pairwise scenarios against Go frp v0.73.0 (V2 + KCP+TLS/tcpMux included; `compat.yml` on push, `xtcp-compat.yml` daily on VPS). Subset: `compat-test.sh --test <display-name>`.
- **Protocol connectivity matrix**: `scripts/protocol-matrix.sh` — e2e throughput across 11 transport rows (tcp/ws/wss/kcp/quic × tls × tcp_mux). `--floors scripts/protocol-matrix.floors` checks ratio vs each run's `tcp-plain` rate in `compat.yml` (`scripts/protocol-matrix.floors.macos` locally on macOS).
- **Repo invariants**: `scripts/repo-health.sh` mirrors `health` CI — gates version alignment and tracked-file backticked path resolution (excluding point-in-time `CHANGELOG.md`/`TODO.md`/`performance-audit.md`/`docs/refactor-large-modules.md`; see [docs/developing.md § Repository Invariants](docs/developing.md#repository-invariants-repo-healthsh)).
- **Security audit**: Run `cargo audit -D warnings` and `cargo deny --all-features check` with **no advisory ignores** (`scripts/vendored-advisory-check.sh` rejects `.cargo/audit.toml`; keep `ci.yml` and `deny.toml` synced). All prior ignores retired (`RUSTSEC-2024-0449`, `RUSTSEC-2023-0071`, `RUSTSEC-2026-0194/0195`, `RUSTSEC-2026-0543` via `russh` `0.66.1` / `russh-util` `0.66.0` dropping `chrono`; the vendored russh fork is retired).

## Test Coverage Gaps

Known areas lacking e2e cross-compat coverage:

- **HTTP/HTTPS proxy**: basic VHost, basic auth, `host_header_rewrite`, `subdomain`, `response_headers`, `route_by_http_user`, and `locations` cross-compat tested.
- **Reload config**: `reload_integration.rs` covers SIGUSR1 client-side reload.
- **XTCP NAT traversal**: `xtcp-compat.yml` runs frps on VPS (public IP) + both frpc ends on NATed runner (real STUN/NAT classify, not two independent NATed networks).

## Dependency Policy (mandatory)

**No new dependencies without explicit justification.** Every new crate added to the workspace must have a documented reason covering:

1. **Why it's needed** — what problem it solves that existing deps cannot
2. **Why the alternative was rejected** — why an existing dep can't be used (e.g., ring for crypto, `frp_core::base64`/`hex_encode` for encoding)
3. **Binary size impact** — approximate cost to frps/frpc release binary

Pre-approved tech stack. Use these unless strong reason to deviate:

| Domain | Crate | Notes |
|--------|-------|-------|
| Async runtime | `tokio` | net, io-util, time, sync, macros, rt-multi-thread, signal |
| Serialization | `serde` + `serde_json` | derive feature |
| Config | `toml` | 1.1 (`toml` 1.2.3+spec-1.1.0); `.yaml`/`.yml`/`.json`/`.ini` via `yaml-rust2` 0.13 (`default-features = false`, Go-compatible YAML 1.1 scalar resolution) / `serde_json` — auto-detected by extension |
| Cert generation | `rcgen` | optional under `self-signed-tls` (enabled by frp-server/tls and frp-core/quic; excluded from `frpc-tiny`) — not dev-only: `frp-core/src/transport/tls.rs` generates the frps certificate at runtime when no cert files are configured |
| Crypto (general) | `ring` | 0.17 — SHA256, SHA-1 (WebSocket), PBKDF2-HMAC-SHA1, AES-256-GCM, HKDF, HMAC |
| Crypto (Go compat) | `aes` (in-tree CFB-128), `md-5` | AES-128-CFB, MD5 — ring lacks these |
| Crypto (V2 XChaCha20) | `chacha20poly1305` | ring only has ChaCha20 (96-bit nonce), V2 needs XChaCha20 (192-bit) |
| TLS | `rustls` + `tokio-rustls` + `rustls-platform-verifier` | ring, tls12, native cert verifier. **Vendored** at `vendor/rustls` 0.23.46 (invalid-SNI + deframer `READ_SIZE` patches; remove on ≥0.24, track 0.23.x security releases) |
| SSH | `russh` | `0.66.1` (crates.io, unvendored): `ring` backend (NOT `aws-lc-rs`), explicit features (`cipher-aes-gcm`, `cipher-aes-ctr`, `kex-dh`, `kex-ecdh`, `kex-mlkem`, `key-ecdsa`, `key-rsa`), `key-encryption` disabled |
| HTTP client | inline `frp_core::http_client` | hyper + tokio-rustls direct (not reqwest — size-pruned); OIDC + http-proxy + dashboard health use it |
| HTTP server | `axum` | dashboard, admin auth |
| WebSocket | manual RFC 6455 framing (in-tree `websocket.rs`; `tokio-tungstenite` removed 2026-08-09) |
| Encoding | inline `frp_core::base64` (encode/decode) + `frp_core::hex_encode` | standard base64 alphabet + `=` padding, wire-compatible with Go `base64.StdEncoding` |
| Compression | `snap` | Snappy, pure Rust |
| QUIC | `quinn` | |
| TcpMux | `yamux` | |
| OIDC/JWT | in-tree `frp-core/src/auth/oidc_jwt.rs` | JWS verify on `ring` (HS/RS/PS/ES/EdDSA); replaced `jsonwebtoken` 9.3.1 on 2026-10-30 |
| Logging | `tracing` + `tracing-subscriber` + `tracing-appender` | env-filter |
| Error handling | `anyhow` + `thiserror` | |
| Random | `rand` | 0.10.5 direct; 0.9.5 remains transitively via opt-in `otel` (`opentelemetry_sdk`) and `axum` → `tungstenite` |
| Misc | `bytes`, `futures-util`, `tokio-util`, `socket2`, `prometheus` | |

**Removed and banned as direct dependencies** (do not reintroduce without approval):
- `aws-lc-sys` / `aws-lc-rs` — replaced by ring (russh default → ring feature)
- `hmac` — dead dependency, ring covers HMAC
- `base64` — replaced by inline `frp_core::base64`
- `data-encoding` — replaced by inline `frp_core::base64` (2026-08-06; was ~47KB .text in frps)
- `sha2` — replaced by ring
- `sha1` / `pbkdf2` — replaced by ring (`SHA1_FOR_LEGACY_USE_ONLY`, `PBKDF2_HMAC_SHA1`)
- `async-trait` — removed (only used by dead `config_store` trait)
- `aes-gcm` — replaced by ring (AES-256-GCM)
- `hkdf` — replaced by ring (HKDF-SHA256)
- `hickory-resolver` — replaced by custom DNS-over-UDP client
- `lazy_static` — replaced by `std::sync::LazyLock` (stable since Rust 1.80)
- `hex` — replaced by inline `frp_core::hex_encode`
- `tokio-tungstenite` — replaced by in-tree manual RFC 6455 framing (`frp-core/src/transport/websocket.rs`)
- `jsonwebtoken` — replaced by in-tree ring-based JWS verification (`frp-core/src/auth/oidc_jwt.rs`) on 2026-10-30; 11.x has no `ring` backend, so the 9.3.1 line could not be upgraded
- `uuid` — replaced by inline `frp_core::new_uuid_v4()` on `rand::rngs::SysRng`
- `webpki-roots` — replaced by `rustls-platform-verifier` (OS trust store; Docker `FROM scratch` ships `/etc/ssl/certs/ca-certificates.crt`)
- `libc` — active direct dependency (frp-core Linux splice(2), frp-vnet TUN ioctl)

> Note: "banned" means no **direct** dependency. Several remain **transitively** in default `frps` via `russh` `0.66.1` (`data-encoding` directly; `sha2`, `sha1`, `hkdf`, `hmac` via `ssh-key`) plus `lazy_static` via `tracing-subscriber`. Elsewhere in the workspace/lockfile, `base64` enters via `axum`/dev `rcgen`/dev `reqwest` (and `hyper-util` with client-proxy features) rather than default `frps`, while `aes-gcm`, `ml-dsa`, `ghash`, `polyval`, and `des` survive only as unactivated optional `Cargo.lock` entries. Direct use stays forbidden.

## Workspace Dependencies

Cargo workspace uses `resolver = "2"` with `[workspace.dependencies]` for all crates. Adding a new dependency: add to workspace level, then reference by name (no version) in sub-crates.
