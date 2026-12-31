# Production Deployment Guide

This guide covers deploying frp-rs in production environments: systemd services,
Docker, TLS, monitoring, and performance tuning.

---

## 1. Systemd Service

### Server Unit (`/etc/systemd/system/frps.service`)

```ini
[Unit]
Description=frp-rs server (frps)
Documentation=https://github.com/viogus/frp-rs
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=frp
Group=frp
ExecStart=/usr/local/bin/frps -c /etc/frp/frps.toml
Restart=on-failure
RestartSec=5s
LimitNOFILE=65536
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/log/frp
WorkingDirectory=/var/lib/frp
StandardOutput=journal
StandardError=journal
SyslogIdentifier=frps

# Signal handling
# SIGUSR1: reload the auth token/tokenSource, additionalAuthScopes, the auth
# timeouts, the port range and the TLS files from config. Every other
# restart-only setting the config changed ([log], [transport], [web_server],
# [ssh_tunnel_gateway], the registration caps, ...) is named in the reload
# summary as "restart required" and needs a service restart; settings nothing
# reads (auth.useEncryption, tls_enable, tls_server_name, web_server.pprof_enable, ...) are
# parsed but have no effect at all, so they are not reported.
KillSignal=SIGINT
TimeoutStopSec=30

[Install]
WantedBy=multi-user.target
```

**Note on `ProtectSystem=strict`:** If you use TLS certificates, add `ReadOnlyPaths=/etc/frp` (frps only needs to read certs, not write them). If you write logs to a file, add `ReadWritePaths=/var/log/frp`.

### Client Unit (`/etc/systemd/system/frpc.service`)

```ini
[Unit]
Description=frp-rs client (frpc)
Documentation=https://github.com/viogus/frp-rs
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=frp
Group=frp
ExecStart=/usr/local/bin/frpc -c /etc/frp/frpc.toml
Restart=on-failure
RestartSec=5s
LimitNOFILE=65536
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/log/frp
WorkingDirectory=/var/lib/frp
StandardOutput=journal
StandardError=journal
SyslogIdentifier=frpc

# For login_fail_exit = false, the client retries indefinitely.
# Restart=on-failure catches crashes; set RestartSec higher for
# retry-backoff (e.g. 15s) to avoid fast spin loops on misconfiguration.
RestartSec=15s

KillSignal=SIGINT
TimeoutStopSec=10

[Install]
WantedBy=multi-user.target
```

### Setup Commands

```bash
# Create the frp system user (no login, no home)
sudo useradd --system --no-create-home --shell /usr/sbin/nologin frp

# Create config and working directories
sudo mkdir -p /etc/frp /var/lib/frp /var/log/frp
sudo chown -R frp:frp /etc/frp /var/lib/frp /var/log/frp

# Copy configs and binaries into place
sudo cp frps.toml /etc/frp/
sudo cp target/release/frps /usr/local/bin/

# Install and start
sudo cp frps.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable frps --now
sudo systemctl status frps
```

### Log Viewing

```bash
# Follow live logs
journalctl -u frps -f

# Last 100 lines
journalctl -u frps -n 100

# Since last boot
journalctl -u frps -b

# Filter by severity
journalctl -u frps -p err

# Time range
journalctl -u frps --since "2024-01-01" --until "2024-01-02"

# Export for analysis
journalctl -u frps -o json > frps-logs.json
```

### Adding `logrotate` (if using file logging)

```conf
# /etc/logrotate.d/frp
/var/log/frp/*.log {
    daily
    rotate 7
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
    postrotate
        # frps supports SIGUSR1 reload; no reopen needed if logging to stderr/journal
        /bin/kill -SIGUSR1 $(cat /run/frps.pid) 2>/dev/null || true
    endscript
}
```

---

## 2. Docker Deployment

### Pre-Built Images from GitHub Container Registry

```bash
# Server
docker pull ghcr.io/viogus/frps-rs:latest

# Client
docker pull ghcr.io/viogus/frpc-rs:latest
```

Available tags:
- `latest` — latest release, multi-arch (linux/amd64, linux/arm64)
- `vX.Y.Z` — pinned release version
- `test` — bleeding edge from `main` branch

Images are built from **scratch** (no base image). The Rust binary is linked
statically against musl, and the C entrypoint is compiled with `-static`.
Image size tracks the default-features binary: ~8.5 MB frps / ~6.8 MB frpc
(declared release profile, glibc build measured 2026-09-01 Linux x86_64;
musl link is the same order of magnitude) plus a few hundred KB of
busybox-free C entrypoint — a default frps image is roughly 8.8–9.3 MB. The
`tiny` tier (~5.2 MB frps / ~4.6 MB frpc) is the right choice for small
images.

### Optional UPX Compression

Not recommended by default — see the trade-offs below — but available for
storage-constrained deployments (embedded, air-gapped transfers):

```bash
upx -9 -o frps-upx frps && upx -9 -o frpc-upx frpc
```

Measured 2026-09-01 Linux x86_64, UPX 4.2.4, `-9` on the declared release
profile: frps 8,454,704 → 2,993,996 bytes, frpc 6,805,576 → 2,640,192
(~35–39% of original across all four tiers; `upx --test` verified, 1 MiB
byte-exact data-plane smoke-tested). Costs: **+30% idle RSS** (8.3 → 10.8 MB
frps, decompressed image lives in anonymous memory — raw binaries keep
demand-paged, evictable text), ~60 ms one-time startup decompression, and
classic antivirus false-positive risk (Go frp ships uncompressed for the
same reason). Docker layer compression already shrinks the raw binary in
transit, so the main win is raw artifact download, not image size.

### Docker Compose Example

```yaml
# docker-compose.yml
services:
  frps:
    image: ghcr.io/viogus/frps-rs:latest
    container_name: frps
    restart: unless-stopped
    network_mode: host               # required for correct proxy port binding
    volumes:
      - ./frps.toml:/app/frp.toml:ro   # mounted config skips env generation
    environment:
      # Optional overrides (only applied when /app/frp.toml is missing/empty)
      - FRP_BIND_PORT=7000
      - FRP_AUTH_TOKEN=${FRP_TOKEN}
      # NOTE: the published images build with default features only — the
      # dashboard is opt-in and NOT compiled in, so FRP_DASHBOARD_* vars are
      # ignored by ghcr.io/viogus/frps-rs:latest. To use the dashboard, build
      # your own image with `FRP_FEATURES="dashboard"` (see Dockerfile.source).

  frpc:
    image: ghcr.io/viogus/frpc-rs:latest
    container_name: frpc
    restart: unless-stopped
    network_mode: host
    volumes:
      - ./frpc.toml:/app/frp.toml:ro
    environment:
      - FRP_SERVER_ADDR=${SERVER_IP}
      - FRP_SERVER_PORT=7000
      - FRP_AUTH_TOKEN=${FRP_TOKEN}
```

**Why `network_mode: host`?** The server binds proxy ports dynamically (one per
`remote_port`). Using host networking avoids publishing hundreds of individual
ports. In production, you can restrict port ranges with `allow_ports` or
`allow_port_start`/`allow_port_end` in the server config.

### Building from Source

```bash
# Build the Docker image from Rust source
docker buildx build \
  --platform linux/amd64,linux/arm64 \
  --build-arg FRP_COMPONENT=frps \
  -f docker/Dockerfile.source \
  -t frps-rs:local \
  .

# With feature flags (e.g., tiny build without QUIC/KCP/SSH)
docker buildx build \
  --platform linux/amd64 \
  --build-arg FRP_COMPONENT=frps \
  --build-arg FRP_FEATURES='--no-default-features --features tiny' \
  -f docker/Dockerfile.source \
  -t frps-rs:tiny \
  .
```

The `Dockerfile.source` uses `cargo-zigbuild` for cross-compilation with musl,
producing a fully static binary. The runtime stage is `FROM scratch`, so the
image contains only the Rust binary and the C entrypoint.

### Environment Variable Configuration

When no config file is mounted (or it is empty), the entrypoint auto-generates
a TOML config from environment variables before launching the binary.

**frps environment variables:**

| Variable | Default | Description |
|----------|---------|-------------|
| `FRP_BIND_ADDR` | `0.0.0.0` | Bind address |
| `FRP_BIND_PORT` | `7000` | Control port |
| `FRP_AUTH_TOKEN` | (none) | Authentication token |
| `FRP_SUBDOMAIN_HOST` | (none) | Sub-domain suffix |
| `FRP_TLS_CERT_FILE` | (none) | TLS certificate path |
| `FRP_TLS_KEY_FILE` | (none) | TLS private key path |
| `FRP_DASHBOARD_PORT` | (none) | Dashboard port (enables dashboard) |
| `FRP_DASHBOARD_ADDR` | `0.0.0.0` | Dashboard bind address |
| `FRP_DASHBOARD_USER` | (none) | Dashboard basic auth username |
| `FRP_DASHBOARD_PWD` | (none) | Dashboard basic auth password |

**frpc environment variables:**

| Variable | Default | Description |
|----------|---------|-------------|
| `FRP_SERVER_ADDR` | `127.0.0.1` | Server address |
| `FRP_SERVER_PORT` | `7000` | Server port |
| `FRP_AUTH_TOKEN` | (none) | Authentication token |
| `FRP_TUNNEL_NAME` | (none) | Proxy name |
| `FRP_TUNNEL_TYPE` | `tcp` | Proxy type |
| `FRP_TUNNEL_LOCAL_IP` | `127.0.0.1` | Local IP to forward |
| `FRP_TUNNEL_LOCAL_PORT` | (none) | Local port to forward |
| `FRP_TUNNEL_REMOTE_PORT` | (none) | Remote port to expose |

The env-only mode is convenient for simple single-proxy setups. For multiple
proxies or advanced configuration, mount a config file instead.

---

## 3. TLS Setup

### Self-Signed Certificates (Internal / Testing)

```bash
# Generate a self-signed certificate valid for 365 days
openssl req -x509 -newkey rsa:4096 -nodes \
  -keyout /etc/frp/server.key \
  -out /etc/frp/server.crt \
  -days 365 \
  -subj "/CN=frps.example.com"

# Set permissions
chmod 600 /etc/frp/server.key
chmod 644 /etc/frp/server.crt
```

### Server TLS Configuration (`frps.toml`)

```toml
bind_port = 7000

tls_cert_file = "/etc/frp/server.crt"
tls_key_file = "/etc/frp/server.key"
tls_only = false         # false: accept both TLS and plain TCP
                          # true:  reject non-TLS connections
                          # NOTE: setting tls_ca_file below auto-forces
                          # tls_only = true (Go TrustedCaFile parity)

# Mutual TLS (require client certificates)
tls_ca_file = "/etc/frp/ca.crt"    # CA that signed client certs
```

**`tls_only = true`**: The server will only accept TLS connections on
`bind_port`. Plain TCP and WebSocket-upgrade connections are rejected. All
clients must have `tls_enable = true`.

### Client TLS Configuration (`frpc.toml`)

```toml
server_addr = "frps.example.com"
server_port = 7000
transport_protocol = "tcp"

# Connect with TLS
tls_enable = true
tls_server_name = "frps.example.com"   # SNI hostname
tls_ca_file = "/etc/frp/ca.crt"        # CA to verify server cert

# Mutual TLS (client certificate)
tls_cert_file = "/etc/frp/client.crt"
tls_key_file = "/etc/frp/client.key"
```

### Let's Encrypt with Nginx Reverse Proxy

TLS can also be terminated at a reverse proxy in front of frps. This is the
recommended approach for public deployments: nginx handles certificate renewal
and modern TLS, while frps operates behind it.

```nginx
# /etc/nginx/sites-available/frps
upstream frps_backend {
    server 127.0.0.1:7000;   # frps bind_port (plain TCP)
}

server {
    listen 443 ssl http2;
    server_name frps.example.com;

    ssl_certificate     /etc/letsencrypt/live/frps.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/frps.example.com/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         HIGH:!aNULL:!MD5;

    # frp control traffic is TCP, not HTTP. Stream it.
    location / {
        # N/A — frp is a TCP stream, not HTTP
    }
}
```

For frp's control connection, use nginx's **stream module** (`stream {}` block):

```nginx
# /etc/nginx/nginx.conf — add a stream block
stream {
    upstream frps_control {
        server 127.0.0.1:7000;
    }

    server {
        listen 7000 ssl;
        proxy_pass frps_control;

        ssl_certificate     /etc/letsencrypt/live/frps.example.com/fullchain.pem;
        ssl_certificate_key /etc/letsencrypt/live/frps.example.com/privkey.pem;
        ssl_protocols       TLSv1.2 TLSv1.3;
    }
}
```

With this setup, clients connect to `nginx:7000` (TLS-terminated), and nginx
proxies the decrypted stream to frps on `127.0.0.1:7000` (plain). Frps does not
need `tls_enable` in this configuration.

Certificate renewal with certbot:

```bash
sudo certbot --nginx -d frps.example.com
# certbot automatically updates the nginx config and sets up auto-renewal
```

### Mutual TLS (mTLS) Setup

Mutual TLS requires both server and client to present certificates signed by a
shared CA.

```bash
# 1. Create a CA
openssl genrsa -out ca.key 4096
openssl req -new -x509 -days 3650 -key ca.key -out ca.crt \
  -subj "/CN=frp-internal-ca"

# 2. Create server certificate (signed by CA)
openssl genrsa -out server.key 4096
openssl req -new -key server.key -out server.csr \
  -subj "/CN=frps.example.com"
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key \
  -CAcreateserial -out server.crt -days 365

# 3. Create client certificate (signed by CA)
openssl genrsa -out client.key 4096
openssl req -new -key client.key -out client.csr \
  -subj "/CN=frpc-client-01"
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key \
  -CAcreateserial -out client.crt -days 365

# 4. Distribute:
#    Server: server.crt, server.key, ca.crt
#    Client: client.crt, client.key, ca.crt
```

Server config with mTLS:

```toml
tls_cert_file = "/etc/frp/server.crt"
tls_key_file = "/etc/frp/server.key"
tls_ca_file = "/etc/frp/ca.crt"     # client certs must be signed by this CA
```

Client config with mTLS:

```toml
tls_enable = true
tls_cert_file = "/etc/frp/client.crt"
tls_key_file = "/etc/frp/client.key"
tls_ca_file = "/etc/frp/ca.crt"     # verify server cert against this CA
tls_server_name = "frps.example.com"
```

---

## 4. Monitoring

### Prometheus Metrics

The dashboard (and its `/metrics` endpoint) is **opt-in**: build frps with
the `dashboard` feature — `cargo build --release -p frps --features
"ssh,quic,dashboard"` (or set `FRP_FEATURES="dashboard"` when building the
Docker image). With a default-features binary the `[web_server]` section is
parsed but inert — no dashboard, no `/metrics`.

Enable Prometheus scraping on the dashboard port:

```toml
# frps.toml
[web_server]
addr = "0.0.0.0"
port = 7500
user = "admin"
password = "${DASHBOARD_PASSWORD}"
enable_prometheus = true
```

The `/metrics` endpoint exposes proxy-level counters in Prometheus text format:

- `frp_server_traffic_in` — bytes received from clients (per proxy)
- `frp_server_traffic_out` — bytes sent to clients (per proxy)
- `frp_server_connection_counts` — current active connections (per proxy)

Scrape configuration in Prometheus:

```yaml
# prometheus.yml
scrape_configs:
  - job_name: frps
    scrape_interval: 15s
    basic_auth:
      username: admin
      password: ${DASHBOARD_PASSWORD}
    static_configs:
      - targets: ['frps-host:7500']
```

### Dashboard Web UI

```toml
# frps.toml — plain HTTP (put nginx in front for HTTPS)
[web_server]
addr = "127.0.0.1"        # bind to localhost; put a reverse proxy in front
port = 7500
user = "admin"
password = "secure-password"
```

For direct HTTPS without a reverse proxy, add TLS fields:

```toml
# frps.toml — direct HTTPS
[web_server]
addr = "0.0.0.0"
port = 7500
user = "admin"
password = "secure-password"
tls_cert_file = "/etc/frp/dashboard.crt"
tls_key_file = "/etc/frp/dashboard.key"
```

Both cert and key must be non-empty for TLS to activate (implicit detection, matching Go frp behavior). CLI flags `--dashboard-tls-cert-file` and `--dashboard-tls-key-file` also work.

The dashboard provides:

| Endpoint | Description |
|----------|-------------|
| `GET /` | HTML dashboard (version, uptime, client/proxy counts) — auth-protected |
| `GET /api/status` | JSON status |
| `GET /api/serverinfo` | Server info (Go frp dashboard parity) |
| `GET /api/proxies` | List all proxies with traffic stats |
| `DELETE /api/proxies` | Bulk delete; JSON body `{"proxies": ["name", …]}` |
| `GET /api/proxies/{name}` | Single proxy detail |
| `GET /api/proxy/{type}` | List proxies of one type |
| `GET /api/proxy/{type}/{name}` | Single proxy, scoped by type |
| `GET /api/traffic/{name}` | Proxy traffic counters (the Go v1 route, `api_router.go:46`) |
| `GET /api/proxy/{name}/traffic` | Same body as `/api/traffic/{name}` — frp-rs alias; Go's v1 route table has no such path |
| `GET /api/clients` / `GET /api/clients/{run_id}` | Connected clients |
| `GET /api/events` | WebSocket stream of live dashboard events |
| `GET /api/store/proxies` / `POST /api/store/proxies` | List / create dashboard-managed (stored) proxies |
| `DELETE /api/store/proxy/{name}` | Delete a stored proxy |
| `GET /api/v2/config` | Sanitized server config (the `auth` section carries only the method name; dashboard `user`/`password` are omitted) |
| `PUT /api/v2/proxy/{name}/update` | Hot-update a live proxy's server-side bandwidth settings |
| `GET /api/v2/system/info` | Version, config summary and status (Go `V2SystemInfoResp` parity) |
| `POST /api/v2/system/prune` | Clear offline-proxy statistics; requires `?type=offline_proxies`, the only accepted value (Go `V2SystemPruneResp` parity) |
| `GET /api/v2/users` | User list (Go `APIV2UserList` parity) |
| `GET /api/v2/clients` / `GET /api/v2/clients/{key}` | Connected clients, v2 shape |
| `GET /api/v2/proxies` / `GET /api/v2/proxies/{name}` / `GET /api/v2/proxies/{name}/traffic` | Proxies and per-proxy traffic, v2 shape |
| `GET /metrics` | Prometheus text format (only if `enable_prometheus = true`; still requires Basic auth) |

Outside auth, matching Go frp (`server.go:125-129`): `GET /healthz`,
`GET /debug/pprof` and `GET /debug/pprof/{*path}` — the pprof handlers are
placeholders that serve no Go-style CPU profiles.

`PUT /api/v2/proxy/{name}/update` accepts a JSON body such as
`{"bandwidthLimit": "2MB", "bandwidthLimitMode": "server"}`. Only
`bandwidthLimit` / `bandwidthLimitMode` are hot-applied (enforced on
subsequently established bridges). Provider-dependent fields
(`localIP`, `localPort`, `remotePort`, `customDomains`, `useEncryption`,
`useCompression`) are rejected with 400 — update the frpc config and reload
instead. Unknown proxy names return 404.

For production, put nginx in front of the dashboard with TLS and IP allowlisting:

```nginx
server {
    listen 443 ssl http2;
    server_name dashboard.frps.example.com;
    ssl_certificate     /etc/letsencrypt/live/dashboard.frps.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/dashboard.frps.example.com/privkey.pem;

    allow 10.0.0.0/8;
    allow 172.16.0.0/12;
    deny all;

    location / {
        proxy_pass http://127.0.0.1:7500;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

**Client admin API** (`frpc`):

> The frpc admin API is behind the **opt-in `admin` feature** (it was a default
> until the 2026-08-09 audit round). A default `frpc` build ignores
> `web_server.port` entirely — build with `--features admin` to get it:
> `cargo build --release -p frpc --features admin`.

```toml
# frpc.toml
[web_server]
addr = "127.0.0.1"
port = 7400
user = "admin"
password = "secure-password"
```

Client endpoints:

| Endpoint | Description |
|----------|-------------|
| `GET /api/status` | Proxy status grouped by type |
| `GET /api/metrics` | Prometheus text format |
| `GET /api/config` | Current config (sensitive values redacted) |
| `PUT /api/config` | Update config + trigger reload (body limit 1 MiB) |
| `GET /api/proxy/{name}/config` | Effective config of one proxy |
| `GET /api/visitor/{name}/config` | Effective config of one visitor |
| `GET /api/reload` / `POST /api/reload` | Reload proxies from config file. Go-compatible strict mode via `?strictConfig=true`; the JSON body form is a frp-rs extension |
| `POST /api/stop` | Gracefully stop the client |
| `GET` / `POST /api/store/proxies`, `GET` / `PUT` / `DELETE /api/store/proxies/{name}` | Runtime proxy store CRUD — only when `store.path` is set; the same paths as Go frp (GET 200 / HEAD 405 / OPTIONS 405), but the body/payload shape is **frp-rs-specific** (Go frp's admin API uses a different nested body shape), so it is not wire-compatible with a Go admin client |
| `GET` / `POST /api/store/visitors`, `GET` / `PUT` / `DELETE /api/store/visitors/{name}` | Runtime visitor store CRUD — same conditions and the same frp-rs-specific payload shape |

`frpc reload`, `frpc status` and `frpc stop` load the config named by `-c` — the
same file a daemon started with `-c` uses; with no `-c` frp-rs keeps its
`127.0.0.1:7400` default, where Go defaults `-c` to ./frpc.ini — strictly unless
`--strict-config=false`, which all three accept (Go frp v0.71.0 inherits it as a
persistent root flag). The `=` spelling is the Go-faithful one; frp-rs **also**
accepts a space-separated `--strict-config <bool>` and consumes the token as the
value, which Go's pflag does not — an frp-rs extension, measured and tabulated
in `docs/developing.md` § `--strict-config`: the space-separated value form.
Using it prints one warning line on stderr (`warning: --strict-config <bool> is
an frp-rs extension; …`), because the outcome differs from Go silently
otherwise. Use the `=` spelling for any argv that must behave identically under
both binaries.

The same `--flag=<bool>` spelling (and any value `strconv.ParseBool` accepts:
`1`, `0`, `t`, `f`, `TRUE`, `False`, …) is accepted by every bool flag frp-rs
registers — `frps --tls-only=false`, `--enable-prometheus=false`,
`--dashboard-tls-mode=false`, `frps -v=false`; `frpc --disable-log-color=false`,
`frpc -v=false`; `frpc tcp --use-encryption=false`/`--use-compression=false`;
`frpc status --json=false` — where before only the bare `--flag` parsed. A
non-bool value exits 1 as it does on Go's pflag, and the space-separated
`--flag false` is refused (Go's pflag never consumes that token either). Three
of those names are frp-rs's own (`frpc tcp`'s pair is Go's `--ue`/`--uc`, and
`frpc status --json` has no Go counterpart), and `--dashboard-tls-mode` is an
optional bool flag matching Go v0.73.0 (`#5721`/`#5722`): omitting it preserves
config TLS settings, `=false` clears them, and bare/`=true` requires both
`certFile` and `keyFile`. The per-flag Go comparison, the deliberate
divergences and the Go
flags frp-rs does not register (`--ue`/`--uc`, `--tls-enable`) are tabulated in
`docs/developing.md` § `--flag=<bool>`.
A config that fails to load is
reported on stdout and the command exits 1 **without contacting anything**,
rather than falling back to `127.0.0.1:7400`. When the address comes from the
config, `web_server.port` must be set — otherwise all three print Go's
`web server port should be set if you want to use this feature` and exit 1; the
two exceptions are no `-c` at all (frp-rs keeps its `127.0.0.1:7400` default and
checks no port) and a portless config given **both** `--admin-addr` and
`--admin-port` (the flags win, so the config port is never consulted). The
`--admin-addr` / `--admin-port` / `--admin-user` / `--admin-pwd` flags are an
frp-rs extension (Go frp v0.71.0's `reload`/`status`/`stop` register no such
flags) and override the address **after** a successful load, so they can no
longer mask a broken config; both `--admin-addr` and `--admin-port` must be given
for the override to apply. `stop` is Go's third admin command
(`cmd/frpc/sub/admin.go:42`): it POSTs `/api/stop` with an empty body
(`Content-Length: 0`, measured on the Go v0.71.0 binary) and prints
`stop success` on 200. Connection failures, non-200 responses and timeouts use
frp-rs's message shapes on **stderr** (`reload failed: …` /
`status query failed: …` / `stop failed: …`) — a pre-existing divergence from
Go's `fmt.Println(err)` on stdout, measured for `stop` against a 500: Go prints
`api status code [500]`.

`--api-timeout DURATION` is Go parity with Go's 30 s default
(`adminAPITimeout`). Go registers it *per subcommand*
(`cmd/frpc/sub/admin.go:47`), so `reload`, `status` and `stop` accept it and no
other subcommand does — measured on v0.71.0, `frpc verify --api-timeout=1s` is
`Error: unknown flag: --api-timeout`, exit 1. The value follows Go's
`time.ParseDuration` grammar — compound values, decimal fractions, an optional
sign, units `ns us µs μs ms s m h` — parsed in-tree because `Duration: FromStr`
is not implemented by the pinned toolchain (1.98.1: the trait bound
`Duration: FromStr` is not satisfied). As in Go, a zero or negative value is
accepted and means the deadline has already passed. One exception to that grammar
is recorded rather than copied: when the group sum passes `2^64`, Go's `uint64`
running total wraps and can still survive its own range checks — measured, two
2^63 ns groups wrap to 0 and Go reports `context deadline exceeded` — while
frp-rs rejects the input with `time: invalid duration`. frp-rs is stricter on
that class, never looser, and never panics; `TODO.md` carries the measurements
and `frp-core/src/cli/tests.rs` the unit pin. The deadline covers the whole
admin call (connect, write, read); when it runs out — or had already passed
before dialing — the command prints `reload failed:` / `status query failed:` /
`stop failed:` followed by `admin request timed out after <duration>` on stderr
and exits 1, where Go prints `context deadline exceeded` on stdout (measured with
`--api-timeout=0`, `=0s` and `=-1s`). Both `--api-timeout` and `--api_timeout`
are accepted, and here that is Go parity rather than an frp-rs extension: Go's
`Execute()` installs `config.WordSepNormalizeFunc` globally
(`rootCmd.SetGlobalNormalizationFunc`, `cmd/frpc/sub/root.go`), so its flags
accept the underscore spelling too (measured for `--api_timeout` and
`--strict_config`; `--admin_addr` is `unknown flag` because no such flag exists
there). The one placement difference that used to remain here — Go's cobra also
accepts the flag **before** the subcommand (`frpc --api-timeout 1s stop …`) —
is gone: the shared `frpc` hoist (`frp-core/src/cli/root.rs`, `TODO.md:4710`) now
resolves a leading subcommand after root flags, so that argv dials the admin port
on both binaries and both stop at the 1 s deadline (measured on Go v0.71.0 and
this branch: rc 1, one connection, Go `Post "…/api/stop": context deadline
exceeded`, frp-rs `stop failed: admin request timed out after 1s`). The pin in
`frpc/tests/admin_cli.rs::api_timeout_before_the_subcommand_reaches_the_command`
asserts the connection now.

Four further differences remain in this flag's surface — none of them in the
accepted-value grammar or in the call itself. (1) A rejected value
is reported as bpaf's `Error: couldn't parse <value>: time: …`, where Go wraps
the same inner text in `invalid argument "<value>" for "--api-timeout" flag` —
for ASCII inputs the inner `time: …` wording matches Go verbatim, and the outer
shape is bpaf's, pre-existing across this CLI. (2) For a non-ASCII unit the inner
text does not match: `--api-timeout=1µ` gives Go
`time: unknown unit "\xc2\xb5" in duration "1\xc2\xb5"` and frp-rs
`time: unknown unit "µ" in duration "1µ"` — Go hex-escapes the unit and the
original, frp-rs prints them raw (measured on both binaries; `1d` matches
verbatim, so the inner identity is ASCII-only). (3) `frpc stop --help` renders
the flag as `--api-timeout=DURATION` and omits Go's `(default 30s)`, because bpaf
prints no fallback default. (4) A negative value collapses to `Duration::ZERO`,
so `--api-timeout=-1s` reports `admin request timed out after 0ns` where Go
reports `context deadline exceeded`.

`GET /api/reload` needs no body and no `Content-Type` — the Go-compatible call
`curl -u user:pass http://127.0.0.1:7400/api/reload` reloads in non-strict mode.
Strict mode is selected with Go's query parameter: `?strictConfig=true` (the
full `strconv.ParseBool` true set is `1 t T TRUE true True`; `0 f F FALSE false
False` are non-strict). With no parameter the reload is non-strict. Any other
value — including an empty `?strictConfig=` — is `ParseBool`'s error case, which
Go frp **discards**, so it is a 200 non-strict reload, never a 400. A repeated
parameter (`?strictConfig=true&strictConfig=false`) takes the **first** value,
matching Go's `url.Values.Get`, and a pair whose percent-escape is malformed
(`?strictConfig=%zz`) is dropped — again like `url.ParseQuery` — which leaves
the parameter absent and the reload non-strict. The remaining 400 sources are a
body that cannot be buffered or does not deserialize into the expected
`{"strict_config": bool}` shape, a reload the loader itself rejects (a
strict-mode unknown key, or an `auth.method` that is not exactly `token`/`oidc`),
and a reload that changes the client's `[auth]` section: auth is read once at
startup, so such a reload is refused with a message naming the changed field(s)
and saying a restart is needed. It applies nothing, so the running proxies keep
serving the old config.

Strict mode walks the `[[proxies]]` / `[[visitors]]` array elements and the
server-side `[[httpPlugins]]` array as well. With strict mode on (Go's default,
`strictConfig = true`), Go frp v0.71.0 **refuses to start** on such a config —
`decode proxy at index 0: unmarshal ProxyConfig error: json: unknown field
"bogus_key_in_tcp_proxy"`, exit 1 — and frp-rs now refuses it in the same place,
with the element index in the path: `unknown field
"proxies[0].bogus_key_in_tcp_proxy" in config file …`.

The key set is per **struct**, not per proxy/visitor/plugin type:
`ProxyConfig`, `VisitorConfig`, `PluginConfig`, `VisitorPluginConfig` and
`HttpPluginConfig` are each a single union struct that already carries Go's
camelCase spellings as serde aliases, so one list per struct covers every
element. The same walk descends into the `[proxies.plugin]` / `[visitors.plugin]`
tables and into a proxy's health-check header elements under **both** spellings
the deserializer accepts (`health_check_http_headers` and the alias
`healthCheckHttpHeaders`, which normalization leaves alone) — the only nested
values in an element whose contents are field names. Go nests more (`transport`,
`healthCheck`, `loadBalancer`, `natTraversal`), but `normalize_proxies` flattens
those onto the element before the check runs, so their keys are checked as
element keys; the remaining nested values (`headers`, `response_headers`,
`annotations`, `metas`) are open maps whose keys are user data and are not
walked. A drift guard (`strict_array_element_keys_match_struct_fields` in
`frp-core/src/config/tests.rs`) extracts each struct's field names,
`rename(deserialize = …)` names and `alias` values — for a field with any
visibility, including none at all — and compares them two-way with those lists,
so adding, removing or renaming a field or alias fails the suite.
`skip`/`skip_deserializing` **are** modelled — the field contributes no key, so
it must be absent from the lists. The guard does **not** model a container
`#[serde(rename_all = …)]`, a field `#[serde(flatten)]`, or an unrecognised
serde attribute: those case-rewrite, open up or otherwise change the accepted set
in ways the extractor cannot compute, so it panics rather than guessing (four
`#[should_panic]` tests pin that, and two more cover private fields and a
`rename(serialize = …)`-only field), and every `*_KNOWN_KEYS` list must appear in
the guard's table (`strict_known_key_lists_are_all_covered`). Two latent
`cfg` hazards, both absent from the six structs today: a `#[cfg]`-gated **field**
is read as if it were always present, so a build without that feature has the
lists accept a key its serde ignores — the safe direction (a missed typo, never a
false 400); but a `#[cfg_attr(feature, serde(rename/alias = …))]` is invisible to
the textual guard, which then knows only the field name, so on the
feature-enabled build serde accepts the renamed key while strict mode refuses it
— the **false-400** direction. (Measured with a probe struct under
`--features otel`: with the feature on, `{"cfgAlias": …}` fills the field whose
only attribute is `#[cfg_attr(feature = "otel", serde(alias = "cfgAlias"))]`,
while the extractor still returns just the field name.) The extractor also
panics rather than mis-reading a `#[serde (rename = "…")]` written with a space
before the parenthesis (rustfmt normalises it) or a comment inside the attribute
value; both are fail-closed false alarms. Every
serde-accepted spelling is in the list, so a Go-authored config using Go's names
(`localPort`, `customDomains`, `useEncryption`, …) and an frp-rs-authored one
using snake_case both still load.

What the walk does **not** reach, each cell measured on Go frp v0.71.0
(darwin/arm64) against frp-rs at this commit:

* An unknown key inside `[proxies.requestHeaders]` / `[proxies.responseHeaders]`
  (or the same tables under `plugin`) is still accepted here and rejected by Go:
  `normalize_proxies` removes those tables before the check, keeping only their
  `set` map. Measured: `[proxies.requestHeaders] notAKnownRhKey = 1` →
  Go `decode proxy at index 0: unmarshal ProxyConfig error: json: unknown field
  "notAKnownRhKey"`, exit 1; frp-rs `Config file … is valid`, exit 0 (the
  success line has since moved to Go's `frpc: the configuration file …
  syntax is ok`).
* A mis-cased key is refused where Go accepts **and applies** it. Go's
  `encoding/json` decoder matches object keys case-insensitively, so
  `[[proxies]] … RemotePort = 7198` is read as `remotePort`; frp-rs's lists match
  exactly, so strict mode reports
  `unknown field "proxies[0].RemotePort" … did you mean 'remotePort'?` and exits
  1, and `--strict-config=false` drops the key (leaving `remote_port: 0`).
  Measured on a real Go frps + Go frpc pair, reading `GET /api/proxy/tcp` from
  the frps admin API: `RemotePort`, `REMOTEPORT` and `remoteport` each register
  the requested port verbatim (`remotePort` in the API response equals the
  configured value). This mirrors the top-level behaviour that predates this
  walk: `SERVERADDR` at the top level is Go-accepted (exit 0, measured) and
  frp-rs-refused (`unknown field "SERVERADDR"`, exit 1).
* A **legacy-shaped top-level section** — any top-level mapping that carries a
  `type` key, in **any** config format, because the collector keys on the shape;
  since the typeless-`.ini` rule a section-like mapping carrying
  `local_port`/`remote_port` is legacy-shaped too, in the one format whose
  loader passes the dialect down (`normalize_client_config` takes a
  `ConfigFormat`, and the file path hands it `Ini` —
  `frp-core/src/config/file.rs:127` passes it to `load_config_from_file`, which
  detects the extension at `frp-core/src/config/normalize.rs:630` and applies it
  at `frp-core/src/config/normalize.rs:664`; the TOML-from-string path passes `ConfigFormat::Toml`,
  `frp-core/src/config/loader.rs:186`) — is fed through the
  same check, but with Go's accept-and-ignore semantics rather than the v1
  surface's rejection: the legacy collector folds the prefix mechanisms Go reads
  (`meta_*` → `metadatas`, `header_*` → `headers` for `type = "http"`,
  `plugin_header_*` → the plugin's `request_headers` for the three plugin types
  whose conversion reads them — `http2https`, `https2http`, `https2https`), then
  **drops** every remaining key the typed struct does not name, because Go's
  legacy path (`gopkg.in/ini` `MapTo` plus the explicit field reads in
  `pkg/config/legacy/*.go`) ignores such keys instead of rejecting them.
  Measured: Go frp v0.71.0's own `conf/legacy/frpc_legacy_full.ini` gives
  `frpc verify -c` exit 0, and every one of those mechanisms loads here too
  (`legacy_ini_go_shipped_fixture_passes_strict_mode` runs the shipped file
  through the strict check from
  `frp-core/src/config/fixtures/frpc_legacy_full.ini`, and since
  `TODO.md:2609` closed the INI value-inference gap the file also loads end to
  end — `legacy_ini_go_shipped_frpc_fixture_loads_end_to_end`, 43 proxies and
  2 visitors, exactly the names Go frpc v0.71.0 logs for the file). The keys Go ignores —
  `[common]`-only keys misplaced into a proxy section (`log_level`,
  `privilege_mode`, `pool_count`, `start`, `tcp_mux`, `log_file`,
  `log_max_days`, `log_way`, `login_fail_exit`), a stray `plugin_*` parameter
  (`plugin_enable_http2`), a visitor's `meta_*`/`header_*`, and an unknown key
  inside a legacy `[plugin.xxx]` server section — load and are dropped on both
  sides (all measured; Go exit 0 / frp-rs exit 0).
  The health-check `health_check_interval_s` / `health_check_timeout_s`
  spellings are renamed onto the v1 fields before the check, as Go's own legacy
  conversion does (`pkg/config/legacy/conversion.go:204-206`), and when both
  spellings are present the `_s` value wins: measured on Go v0.71.0 with a real
  frps+frpc pair and a dead local port (health-check log gaps), `_s = 2` gives a
  check every 2.0 s whether or not `_seconds = 99` is also set, `_seconds = 2`
  alone is ignored (one check, then the 10 s default), and `_s = 99` +
  `_seconds = 2` gives one check.
  * **Consequence for an `.ini` extension table that names a port.** On the
    client, a section its extension surface also reads (`[webServer]`,
    `[webServer.tls]`) is collected as a proxy as soon as it carries
    `local_port`/`remote_port`, so the extension keys in that section are dropped
    with it. Measured with `[webServer] port = 7500` + `user = admin` +
    `local_port`/`remote_port` (or only `local_port`):
    before this change the dashboard settings loaded and no proxy existed
    (`webServer` port 7500, user `admin`, `Proxies: 0`); now the dashboard
    settings are empty and one `webServer` `tcp` proxy exists, and a nested
    `[webServer.tls] certFile`/`keyFile` is dropped the same way. Go registers
    the header as a proxy in both shapes, so this is the Go-faithful side — keep
    dashboard and nested-TLS settings in a section that carries no
    `local_port`/`remote_port`. Three limits of the rule: it is the client's
    collector only (`collect_legacy_ini_proxy_sections` is called from
    `normalize_client_config`; on `frps` the same section still loads as settings
    and only strict mode refuses it — `unknown field "web_server.local_port"`),
    it covers the camelCase spellings this table lists (a snake-case
    `[web_server]` root with ports is **not** collected: client `Proxies: 0`
    lenient, strict `unknown field`), and one port key is enough.
  * **Divergence for a legacy-shaped section in a non-INI file.** Go's v1
    decoder rejects the *section name* outright, while frp-rs collects it into a
    proxy and (after this change) ignores the same key again. Measured on
    `serverAddr`/`serverPort` plus `[legacysection] type = "tcp"` + … +
    `notAKnownKey = 1`, with identical results for `.toml`, `.json` and
    `.yaml`: Go `json: unknown field "legacysection"`, exit 1; frp-rs before
    this item exit 0 (`Config file … is valid`); frp-rs at the round-1 head
    exit 1 (`unknown field "proxies[0].notAKnownKey"`); frp-rs now exit 0. So
    this is the **pre-existing** frp-rs extension (the collector has always been
    shape-based), not a new divergence: the round-1 strict walk briefly made it
    Go-like for non-INI files and the strip restored the extension's behaviour.
    It is permissive only — frp-rs loads a config Go rejects — so it cannot
    produce a false 400. Scoping the collection to `.ini` would mean threading
    the file format into `normalize_client_config` and would remove the ability
    to spell a proxy as a top-level table; the divergence is recorded instead.
* Keys frp-rs accepts that Go does not stay accepted, because strict mode must
  accept valid frp-rs configs: `[[http_plugins]]` (Go knows only `httpPlugins`),
  `url` / `timeout` / `enable_control` in an `[[httpPlugins]]` entry,
  `healthCheckHttpHeaders`, `vnetIp` / `vnetNetmask` / `vnetMtu` /
  `advertiseSubnet`, and the snake_case element spellings.

Nested tables in sections that *are* checked but have no key set of their own
are still skipped (`auth.tokenSource.exec.env` — see the `[auth]` note below),
and the sections most likely to be typo'd — `[auth]`, `[log]`, `[webServer]`,
`[transport]` — are checked as before.

With `--strict-config=false`, and in any position this walk does not reach, an
unknown or optional key is still dropped silently: `remote_portt = 7001` loads
as `remote_port: 0`, the same silent-config-loss class as the camelCase
wire-field gotcha. A *required* key left unset is rejected with a message naming
it (`visitor 'v': bind port is required`).

`POST /api/reload` additionally accepts the frp-rs extension body
`{"strict_config": true}` (also accepted as `"strictConfig"`, the spelling
frpc's own CLI sends); when both channels are present the query parameter wins.
A body that is present but malformed JSON is rejected with 400.

Three request-target rules follow from Go and are worth knowing. Go's admin
router matches methods exactly, so every `GET` route *Go registers* answers
`HEAD` with `405 Method Not Allowed` (`/api/metrics` is frp-rs-only — Go has no
such route and answers 404 for every method), and `HEAD /api/reload` never
reloads, whatever the query says.

The authenticated cells match Go; two *unauthenticated* cells do not, and the
two differ in kind. Because the auth middleware is applied to the whole admin
router before method and path routing, an unauthenticated `HEAD` on a registered
route is `401` here where Go answers `405`, and an unauthenticated request to an
unknown path (GET or HEAD) is `401` here where Go answers `404`. The unknown-path
cell is **permanent by decision**: `401` hides which paths exist, and a
construction that authenticates only matched routes (a blanket `route_layer`)
would answer `404` there and disclose configuration state too — measured on that
construction, `GET /api/store/proxies` answers `401` with `[store]` configured
and `404` without it. frp-rs prefers hiding existence to Go's `404`.

The `HEAD` cell is not an impossibility; it is a known alternative, rejected for
the fail-closed default. The Go-matching construction is per-handler auth on the
registered GET/POST routes, the existing unauthenticated
`handle_head_not_allowed` left on each route's `.head(...)`, and an auth-wrapped
`Router::fallback`: the adversarial review measured that construction with an
axum 0.8.9 probe to answer `405` there while keeping unmatched paths at `401`,
and measured Go frp v0.71.0's cells over the wire (unauthenticated `GET` `401`,
unauthenticated `HEAD` on a registered route `405`, unauthenticated unknown path
`404`); the construction needs no route introspection and no path
list. It is not adopted because authentication then becomes opt-in per route — a
route added later without the wrapper is unauthenticated by default, whereas the
single outer layer authenticates every route, present and future, by default.
Any future fix must first close that fail-open foot-gun (a wrapping helper plus a
test that every registered route answers `401` unauthenticated). Only a *blanket*
switch of `apply_admin_auth` to `route_layer` is out of scope here, because that
helper is the frps dashboard's too; the per-handler construction is admin-local.

More than 10000 query parameters disable `strictConfig`:
Go's `net/url.parseQuery` opens with a parameter-count guard (`defaultMaxParams =
10000`, inclusive, counting `&`s + 1) and its error leaves the query empty, so
`?strictConfig=true` plus 9999 `&` is a strict 400 and plus 10000 `&` is a
non-strict 200; frp-rs mirrors the guard, and because an over-limit query means
"parameter absent" the JSON body form can still select strict mode (a frp-rs
extension). Finally, do not put `#` in an admin request target: Go never splits
a fragment, so `/api/reload?strictConfig=true#strictConfig=false` is non-strict
for Go (its value is `true#strictConfig=false`) but strict here, and
`/api/reload#x?strictConfig=true` is Go's 404 but a reload here. The fragment
is dropped inside hyper's request-line parsing before any frp-rs code runs, so
that divergence cannot be fixed without replacing the HTTP stack.

### Health Checks

Client-side health checks for individual proxies:

```toml
[[proxies]]
name = "web-app"
type = "tcp"
local_ip = "127.0.0.1"
local_port = 8080
remote_port = 80
health_check_type = "tcp"
health_check_interval_seconds = 10
health_check_timeout_seconds = 3
health_check_max_failed = 3
```

For HTTP health checks:

```toml
[[proxies]]
name = "api"
type = "http"
local_ip = "127.0.0.1"
local_port = 3000
custom_domains = ["api.example.com"]
health_check_type = "http"
health_check_url = "/health"
health_check_interval_seconds = 30
health_check_timeout_seconds = 5
health_check_max_failed = 2
```

When a health check fails `health_check_max_failed` consecutive times, the proxy
is marked unhealthy and traffic stops being forwarded to it.

### Log Aggregation

frp-rs uses `tracing` for structured logging. Key recommendations:

**1. Journald (systemd, recommended):**

The systemd units above log to journald by default. Use `journald` forwarding
to aggregate:

```bash
# Forward to a central syslog server (add to frps.service)
StandardOutput=journal
StandardError=journal

# On the central host, use systemd-journal-remote or journalbeat
```

**2. File logging with rotation:**

```toml
[log]
level = "info"
file = "/var/log/frp/frps.log"
max_days = 3
```

The `max_days` setting auto-rotates log files. Combined with logrotate
(see Section 1), you get both rotation and compression.

**3. JSON / structured logging (for ELK / Loki):**

frp-rs emits JSON logs natively via `log.format`:

```toml
[log]
level = "info"
file = "/var/log/frp/frps.log"
max_days = 3
format = "json"
```

or from the CLI: `frps -c frps.toml --log-format json` (CLI wins over the
config file; `frpc` supports the same `--log-format`). JSON output combines
with `RUST_LOG` for per-module verbosity:

```bash
# Per-module log levels, JSON output
RUST_LOG=info,frp_server=debug,frp_core::bridge=trace frps -c frps.toml --log-format json
```

---

## 5. Performance Tuning

### File Descriptor Limits

Each proxy connection uses file descriptors. With many concurrent connections,
the default limit (often 1024) is insufficient.

```bash
# Check current limits
ulimit -n

# Set in the systemd unit (recommended):
# /etc/systemd/system/frps.service
[Service]
LimitNOFILE=65536

# Or set system-wide:
# /etc/security/limits.conf
frp  soft  nofile  65536
frp  hard  nofile  1048576
```

A good starting estimate: `max_concurrent_connections * 2` + 100 overhead.
For a server handling 10,000 concurrent proxy connections, plan for ~20,000
file descriptors.

### TCP Tuning

**`tcp_mux` (default: true):**

TCP multiplexing uses yamux to tunnel multiple logical streams over a single
TCP connection. This dramatically reduces connection establishment overhead.

```toml
# frps.toml
[transport]
tcp_mux = true
tcp_mux_keepalive_interval = 30    # seconds between keepalive pings
```

Keep `tcp_mux = true` unless you have a specific reason to disable it. Benefits:
- Fewer TCP handshakes (amortized across proxy connections)
- Reduced TIME_WAIT socket accumulation
- Lower per-connection memory overhead on the server

**`pool_count` (client-side):**

Caps the number of pre-established (idle) work connections. After login
the server issues `pool_count` `ReqWorkConn` requests immediately, so the
pool is **pre-warmed** right after login (Go frp semantics); further
connections are created on-demand when the server requests them, and
surplus connections are kept in the pool up to `pool_count`.

```toml
# frpc.toml
pool_count = 5    # keep up to 5 idle work connections ready
```

Start with `pool_count = 1` and increase if you observe latency spikes on
first connections to infrequently-used proxies. Each pooled connection
consumes negligible resources when idle.

Measured connection-setup latency (64 B probe, 2000 samples, loopback):

| `pool_count` | setup p50 | setup p99 |
|--------------|-----------|-----------|
| `0` (cold)   | 251 µs    | 633 µs    |
| `4` (warm)   | 191 µs    | 372 µs    |

Warming the pool cut setup p50 by ~24% and p99 by ~41% on loopback.
Latency-sensitive deployments can raise `pool_count` further.

`TCP_NODELAY` is enabled on every data-path TCP connection automatically
(matching Go frp), so small request/response and interactive traffic is not
delayed by Nagle's algorithm — no configuration needed.

The per-connection bridge buffer defaults to **64 KiB** and can
be tuned via the `FRP_BRIDGE_BUF_KB` environment variable (range 4–1024). It is
also the tcpMux frame payload, so the default is the largest frame worth having:
the split is capped at 64 KiB to stay inside the WebSocket reader's 65664-byte
limit, and a bigger buffer does not buy more frames. On
`ws`/`wss` without `tcpMux`, `WsByteStream` splits writes larger than 65664 bytes
across multiple WebSocket frames automatically. On a 4-vCPU Linux VM the
64 KiB default measured **+13.5%** on tcpMux + TLS, +12.8% at one stream and
+13.9% on WebSocket without mux, with the plain rows unchanged, and macOS gains
more than any of them on the streaming shape (**+55%** at one flow, +33% at
four without mux, mean-to-mean). The macOS WebSocket numbers that once argued for a 32 KiB
default there came from a one-stream ping-pong row, which measures frame
latency, not throughput — see the note below. For memory-constrained or
high-fan-out servers, lower it (`FRP_BRIDGE_BUF_KB=8` is a 16 KiB footprint per
bridge) — the pool ceiling follows the buffer size.

The mux data path costs ≈11.6 µs more per 32 KiB of frame payload than the plain path, but
only ~5 µs of a frame's ~23 µs is fixed cost — the rest scales with bytes — so
frame size is a lever, not a ceiling. That is what the 64 KiB default buys, and
why going further does not help: the frame is capped at 64 KiB.

Measurements and the frame-cost model:
[`docs/archive/notes/2026-11-10-mux-frame-cost.md`](archive/notes/2026-11-10-mux-frame-cost.md);
the default and the knob that overrides it:
[`docs/archive/notes/2026-11-10-bridge-buffer-64k-default.md`](archive/notes/2026-11-10-bridge-buffer-64k-default.md).

The runtime's worker-pool size is `transport.workerThreads` — **restart-only**,
because tokio fixes the count when the runtime is built. Both binaries default to
one worker per available CPU, like Go's `GOMAXPROCS`. Precedence is the config key,
then `TOKIO_WORKER_THREADS`, then the binary default — for the lanes that start a
bridge runtime; `verify`, `reload`, `status`, `stop` and `--version` never
consult the file, so they size their runtime from the variable or the default.
With `--config-dir` the count must be the same in every file, and a conflict is
refused (exit code 2). `frpc reload` (and a reload through the admin API)
**appends** a changed count to its reply as
`transport.workerThreads: 1 -> 2 (restart required)` — a value that was not
written renders as `unset` — and keeps running with the count the runtime was
built with, rather than reporting success with a config that no longer matches
the process. On `frps` the key is accepted under
`[transport]` and also at the top level of the file (hoisted, like `tcpMux`;
the top level wins over `[transport]`, and writing both spellings at the top
level uses `worker_threads`).

```toml
# frps.toml
[transport]
workerThreads = 4      # snake_case `worker_threads` is accepted too
```

```toml
# frpc.toml — top level, or under [transport] (both spellings work on the client)
workerThreads = 1     # pin one thread for a single fat tunnel
```

The count decides two different things, so the right value depends on the
traffic:

- **Many independent connections want one worker per core.** Each bridged
  connection lives on one thread, so a single-threaded client queues them. With
  the ends on separate cores, four parallel `tcp` connections measured
  **819 → 988 MiB/s through `tcpMux`** and **854 → 1167 MiB/s through TLS**
  going from one client worker to one per CPU, and `websocket` + TLS + `tcpMux`
  472 → 495.
- **One fat tunnel prefers a single worker on a busy machine.** Before the KCP
  driver thread and window autotune landed, one worker on one side measured
  **89.7–91.2 MiB/s against 65.5–66.6 with one per core** (+37%, 28% less CPU) on
  a client sharing four cores with its server; the effect is task migration —
  every hop between workers costs a wake and a cache miss. Those two changes
  removed most of the penalty: on ends that do not share cores the single-stream
  rows are now flat (119.3 → 119.4, 104.7 → 101.0 at two workers), and on a shared
  four-core host the cost is 5-7%. Pin one worker when a laptop client carries one
  fat tunnel alongside other work.

The default is one per CPU because the many-connection case is the common one and
the single-stream penalty only shows on a crowded host; set `workerThreads = 1`
for a single fat tunnel on a busy machine. Either way this only affects frp-rs on
both ends — a Go frp peer ignores the key.
Measurements:
[`docs/archive/notes/2026-11-12-worker-thread-count.md`](archive/notes/2026-11-12-worker-thread-count.md)
and [`docs/archive/notes/2026-11-16-worker-thread-default.md`](archive/notes/2026-11-16-worker-thread-default.md).

A KCP socket's driver also leaves the worker pool when the runtime has more than
one worker: each socket gets a private single-threaded runtime with the socket
bound inside it, which is worth **+29 %** on one `tcpMux` session at `frps`
four workers and **+48 %** when both ends use four
([`docs/archive/notes/2026-11-12-worker-thread-count.md`](archive/notes/2026-11-12-worker-thread-count.md)
§ Driver thread). A single-worker runtime is left alone, so a default `frpc`
creates no extra thread. `FRP_KCP_DRIVER_RUNTIME=0` turns it off (bisecting a
KCP throughput regression), `=1` forces it on.

**KCP dead-link bound (`[transport.kcp] deadLink`):**

```toml
# frps.toml and frpc.toml
[transport.kcp]
dead_link = 5   # default 20, kcp-go's value; values below 3 are refused at load
```

A KCP session is torn down once a segment has been transmitted this many times.
The first transmission counts toward the bound, so `deadLink = 5` tolerates four
retransmissions, and the loader refuses 1 and 2 outright — 1 dies on the first
write and 2 on the first retransmission, which an ordinary reorder triggers.
Timers and reordering share the counter, so a lossy path wants a bound well
above the retransmission count you expect to be wasted.
It is a timer, not a wire field: each side applies its own value, and a Go peer
keeps 20 whatever you write here. Lowering it fails over faster after a silent
peer and gives up sooner on a genuinely lossy link. Two measurements on a
4-vCPU Linux VM (`tcpMux = false`, `heartbeatInterval = 1`, `frps` frozen with
`SIGSTOP` mid-transfer) show what it does and does not buy:

| `deadLink` | declared dead after |
|---|---|
| 5 | 0.7 s |
| 20 (default) | 3.8 s |

The bound only shortens the tail. A session has to *try* to write before it can
be declared dead, so the transport's keepalive cadence dominates: the same freeze
at the defaults was noticed at ~28 s at `deadLink = 5` and ~31 s at 20. What
supplies that traffic depends on `tcpMux`: with it on (the default) the client
heartbeat is disabled (`heartbeat_interval` is normalised to `-1`) and yamux's
own PING — a fixed 10 s in the vendored yamux, not a setting — is the only
traffic; with `tcp_mux = false` the client heartbeat (30 s by default) is. That
is why the measured tail sits near 30 s rather than near the PING: the freeze has
to fall inside a heartbeat window. Lowering `heartbeat_interval` therefore only
helps with `tcp_mux = false`; with yamux there is no knob, and `deadLink` is the
second-order lever either way. Two paths do not read this table and keep the kcp-go default
of 20: visitor dials (`[visitors]`, including the XTCP visitor) and the XTCP
proxy's own P2P data plane, which `[[proxies]] type = "xtcp"` sets up outside the
control connection. On the client the value is read when a session is
dialled, so a `frpc reload` does not re-arm connections that are already up —
the new bound applies on the next reconnect.

**Liveness probing (`[transport.kcp] probe`):**

```toml
# frps.toml and frpc.toml
[transport.kcp]
probe = false   # default true; turn it off where inbound is closed while idle
```

The retransmission bound above can only fire on a segment that is in flight, so
a peer that vanished while the tunnel was idle used to be noticed only when the
application next wrote (or when the keepalive happened to be due — ~30 s). The
driver now asks a quiet session for the peer's window: a KCP `IKCP_CMD_WASK`
the peer answers with `IKCP_CMD_WINS`. Both commands are part of the KCP wire
format, so **a Go peer answers without any configuration**, and liveness needs
no new message.

It runs only for a session with nothing in flight (a session carrying data is
still the retransmission bound's job — and, deliberately, a session whose peer
window is zero too, so flow-controlled silence is covered). The cadence is
fixed: a probe every 500 ms once the session has been quiet that long, and the
session is declared dead after three unanswered probes plus one more interval
for the third answer — about **2 s** after the peer's last datagram. One or two
dropped probes cost nothing; zero answers do.

Measured on a 4-vCPU Linux VM (`tcpMux = false`, `deadLink` at 5 and at 20, so
the bound cannot be the cause):

| scenario | probing on | probing off |
|---|---|---|
| `frps` frozen mid-transfer, 15 s | dead after 1.05 / 1.15 s | nothing within 15 s |
| idle 60 s, control connection only | 41 / 36 CPU ticks | 40 / 39 |
| idle 60 s, 200 proxies | 44 / 40 CPU ticks | 43 / 39 |
| one KCP flow, 512 MiB | 116.0 / 115.6 MiB/s | 107.2 / 119.1 |

Two datagrams per second per idle session per end is invisible in CPU and in
throughput, and the compat suite against Go frp v0.72.1 stays green.

**When to turn it off.** The probe is inbound traffic, so it cannot be told
apart from a dead peer when that direction is closed while the tunnel is idle —
the usual case being a client whose UDP mapping expired. The side that then
reaps is the one *sending* the probes: normally the public `frps`, whose probes
the NATed peer's mapping no longer accepts, while the NATed client's own probes
still reach the server and are answered. Blocking `frps`→client UDP for 5 s on
the test VM reproduced it: with probing on the server reaped three sessions
within ~2 s, with it off none.

So turn it off on the side whose probes cannot get through — normally the
**public** side — and leave it on for the NATed side, where those two datagrams
per second are also what keeps the mapping alive. Turning the NATed side's probe
off is the wrong lever twice over: it does not stop the public side from
reaping, and it removes the traffic that refreshes the mapping. If a side cannot
be reached at all, no probe can help it; lower `heartbeat_interval` for a faster
reconnect instead. Visitor dials and the XTCP proxy P2P plane use their built-in
KCP configs, which do not expose this table. See
[`docs/archive/notes/2026-11-19-kcp-liveness-probe.md`](archive/notes/2026-11-19-kcp-liveness-probe.md).

**Send placement (`[transport.kcp] senderThread`):**

```toml
# frps.toml and frpc.toml
[transport.kcp]
sender_thread = true    # default: on Linux/Android, off elsewhere (see below)
```

On Linux and Android — the targets whose sends batch — the datagrams a KCP flush
has produced are handed to a small pool of `frp-kcp-send` threads by default
(one per core, at most four, started lazily; a socket binds to one of them for
its lifetime, which is what keeps the ordering). `sender_thread = false` binds
no worker for a socket and runs the same `send_packets` inline on the driver
thread — the pre-pool behaviour, and the default on every other platform. The
wire bytes, the event order and the retransmission bound are unaffected either
way, and a Go peer always sends inline and never sees the choice.

The pool buys throughput: +15.1% at eight streams with `tcpMux` and TLS, and
+23.4% at one. It spends server CPU to do it — 0.0089 → 0.0123 cores per MiB per
server (+38%) — because one pipeline's work now runs on two cores. On two
independent pairs of a 4-vCPU box the pool and inline come out level (183.6
against 182.1 MiB/s summed over four interleaved reps, −0.8%, inside the host's
noise), so on a host already busy with several KCP tunnels this key is the way
to get those cores back without losing aggregate capacity. It is not a latency
lever: inline puts the sends back on the driver loop, and the echo p99 cost of
the pool (0.92-1.20 → 1.56-1.65 ms) was not measured against it.

Every number above is **Linux**, where the worker batches with `sendmmsg` and a
full socket buffer returns to KCP instead of parking the thread. Off Linux there
is no batched send and a would-blocked worker waits a fixed 5 ms slice, so the
pool costs instead of paying: on an eight-stream `tcpMux` + TLS shape on macOS
the same comparison gives **+59% client CPU per MiB** with no throughput gain
(43.55 against 27.32 ms/MiB, pooled cheaper in 0/6 paired reps; the rate itself
swung −14.8%, −4.8% and +3.5% across runs on a loaded laptop, so read the CPU
figure and not the rate). That is why the default follows the platform rather
than the release: on a Mac, or on Windows where the same non-Linux path runs,
the pool is **off** unless a host opts in — which is also the behaviour those
platforms had before the pool existed — and `sender_thread = true` there is only
worth setting against a measurement of your own. Reproduce with
`bash scripts/kcp-sender-ab-macos.sh`, whose header documents the shape; the
record is
[§ Limits](archive/notes/2026-11-23-kcp-send-thread.md#limits).

On `frps` the listener's `KcpConfig` is cloned into every socket at bind time, so
a changed `senderThread` is **restart-only**: `frps reload` reports
`transport.kcp.sender_thread: old -> new (restart required)` instead of applying
it. On `frpc` the value is read when a session is dialled, so a `frpc reload`
takes effect on the next reconnect. Visitor dials (`[visitors]`, including the
XTCP visitor) and the XTCP proxy's own P2P data plane build their `KcpConfig`
from the compiled-in default and do not read this table — the same two paths
that keep the kcp-go default for `deadLink`.

**Heartbeat intervals:**

```toml
# frps.toml
[transport]
heartbeat_timeout = 90   # server disconnects if no ping within this window

# frpc.toml
heartbeat_interval = -1   # -1 = disabled under tcp_mux (Go v0.71.0 default)
```

With tcp_mux enabled (the default), app-layer heartbeats are **disabled
by default on the client** (`heartbeat_interval`/`heartbeat_timeout` default
to `-1`, Go v0.71.0 parity): yamux keepalive (30s) plus the server's 90s
control idle watchdog (active when `heartbeat_timeout <= 0`) cover
liveness. The server's `heartbeat_timeout` should be at least 2x the
client's `heartbeat_interval` when you re-enable client pings. For
high-latency or lossy links, increase `heartbeat_timeout` to 180s.

### Connection Pooling

**Server-side work pool:**

The server maintains a per-client work connection pool. When a user connects
to a proxy port, the server first checks the pool; if empty, it sends
`ReqWorkConn` and queues the user's connection. Increasing `pool_count` on the
client reduces this latency.

**Client-side dial keepalive:**

```toml
# frpc.toml
dial_server_keepalive = 60    # TCP keepalive on server connection (seconds)
```

In NAT-heavy environments, long-idle pooled connections may be silently
dropped. `dial_server_keepalive` sends TCP keepalive probes to detect and
re-establish dead connections before they are needed.

### Bandwidth Limiting

Per-proxy bandwidth limits on the client:

```toml
[[proxies]]
name = "file-server"
type = "tcp"
local_ip = "127.0.0.1"
local_port = 8080
remote_port = 80
bandwidth_limit = "10MB"          # 10 MB/s max
bandwidth_limit_mode = "client"   # "client" or "server"
```

| Suffix | Value |
|--------|-------|
| `KB` | kibibytes (1024 bytes) |
| `MB` | mebibytes (1024 × 1024 bytes) |
| Any other suffix (e.g. `K`, `G`, `GB`), a lowercase suffix (`kb`/`mb`), or no suffix | **config-load error** — "invalid bandwidth_limit", proxy rejected at registration |

An empty string or a non-positive value (e.g. `0`, `0KB`) means unlimited
(`Some(0)`), matching Go frp's `BuildBandwidthLimit` semantics.

`bandwidth_limit_mode`:
- `"client"` — limit bandwidth on the frpc side (download from local service)
- `"server"` — limit bandwidth on the frps side (upload to remote user)

### Kernel Tuning (Linux)

```bash
# /etc/sysctl.d/99-frp.conf

# Increase the number of available ephemeral ports
net.ipv4.ip_local_port_range = 1024 65535

# Enable fast recycling of TIME_WAIT sockets
net.ipv4.tcp_tw_reuse = 1

# Increase TCP buffer sizes
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216

# Increase backlog
net.core.somaxconn = 4096
net.core.netdev_max_backlog = 5000

# Apply
sudo sysctl -p /etc/sysctl.d/99-frp.conf
```

### Resource Limits (Docker)

When running frps in Docker with host networking, apply limits at the Docker
or orchestrator level:

```yaml
# docker-compose.yml
services:
  frps:
    image: ghcr.io/viogus/frps-rs:latest
    network_mode: host
    ulimits:
      nofile:
        soft: 65536
        hard: 1048576
    # Optional: CPU/memory limits
    deploy:
      resources:
        limits:
          cpus: '2'
          memory: 512M
```

### Performance Checklist

- [ ] `LimitNOFILE=65536` (or higher) in systemd unit
- [ ] `tcp_mux = true` (unless you have a reason to disable it)
- [ ] `pool_count >= 1` for latency-sensitive workloads
- [ ] `heartbeat_timeout > 2 * heartbeat_interval`
- [ ] `dial_server_keepalive > 0` in NAT environments
- [ ] Kernel TCP buffers tuned for expected throughput
- [ ] `allow_ports` restricted to the ports you actually need
- [ ] Log level `info` (not `debug` or `trace`) in production
- [ ] Log to journald or file with rotation (not stderr to tty)
