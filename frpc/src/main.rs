use std::path::Path;
use std::process;
use std::sync::Arc;
use std::time::Duration;

#[cfg(unix)]
use tokio::signal;

use frp_client::service::Service;
use frp_core::cli::{
    build_single_proxy_config, parse_frpc_args, FrpcCmd, FrpcRunArgs, ReloadArgs, StatusArgs,
    StopArgs,
};
use frp_core::config::{
    collect_config_files, load_client_config, load_client_config_with_presence,
    load_client_config_with_presence_checked, ClientConfig, ProxyConfig,
};
use frp_core::logging;
use frp_core::unsafe_features::UnsafeFeatures;
use frp_core::{EXIT_BIND, EXIT_CONFIG, EXIT_RUNTIME};

use frp_core::base64::encode as base64_encode;

// ── Admin HTTP client (raw TCP, zero deps) ─────────────────────────────────────

#[cfg_attr(not(feature = "tls"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct AdminTlsConfig {
    trusted_ca_file: String,
    server_name: String,
}

#[derive(Debug)]
struct AdminConnection {
    addr: String,
    user: String,
    password: String,
    tls: Option<AdminTlsConfig>,
}

/// Why the admin address could not be resolved for `reload`/`status`/`stop`.
///
/// Go frp v0.71.0 (`cmd/frpc/sub/admin.go:56-71`) loads the config first and, on
/// any error, prints it and exits 1 **without contacting anything**; it then
/// rejects `cfg.WebServer.Port <= 0` with a fixed message and exits 1. There is
/// no `127.0.0.1:7400` fallback anywhere in that path. Both refusals are
/// modelled here so a broken config can never be silently replaced by a default
/// address.
#[derive(Debug)]
enum AdminResolveError {
    /// `load_client_config` failed (missing file, parse error, unknown field in
    /// strict mode, …). The string is the load error, printed verbatim.
    Config(String),
    /// The effective admin port is 0 — from `[web_server] port`, or from the
    /// frp-rs-only `--admin-port` extension when it is explicitly `0`.
    NoPort,
}

impl std::fmt::Display for AdminResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // Go: `fmt.Println(err); os.Exit(1)` (cmd/frpc/sub/admin.go:59-62).
            AdminResolveError::Config(e) => f.write_str(e),
            // Go: `fmt.Println("web server port should be set if you want to
            // use this feature"); os.Exit(1)` (cmd/frpc/sub/admin.go:63-66).
            AdminResolveError::NoPort => {
                f.write_str("web server port should be set if you want to use this feature")
            }
        }
    }
}

/// The four admin rows of `reload`/`status`/`stop` (`frpc_admin_flag_specs`) as
/// one bundle: the rows those subcommands consult, named at the call site
/// instead of passed as four positional arguments.
///
/// Naming the slots is what this buys, and it is worth being exact about what
/// it does not: **three** of the four are `Option<&str>` (`addr`, `user`,
/// `pwd`), so the struct still cannot make `user` and `pwd` distinguishable to
/// the compiler — `AdminCli { user: admin_pwd, pwd: admin_user }` compiles and
/// sends the pair reversed. What stops that being invisible is
/// `admin_cli_credentials_reach_the_connection_by_name`, which asserts the two
/// slots reach `AdminConnection::user` / `::password` in that order.
struct AdminCli<'a> {
    addr: Option<&'a str>,
    port: Option<u16>,
    user: Option<&'a str>,
    pwd: Option<&'a str>,
}

/// Resolve admin server address, user, and password.
///
/// A config path, when given, is **always** loaded and validated; a load error
/// is returned instead of falling back to a default address (Go always loads,
/// and a broken config is exactly what the user must be told). Priority after a
/// successful load: CLI flags (only when BOTH `--admin-addr` AND `--admin-port`
/// are given — the pre-existing rule, unchanged) > config file `[web_server]`.
/// With no config path at all the frp-rs default `127.0.0.1:7400` is used.
///
/// `--admin-addr`/`--admin-port`/`--admin-user`/`--admin-pwd` are an
/// undocumented frp-rs extension: Go v0.71.0's `reload`/`status`/`stop` register
/// no such flags (`cmd/frpc/sub/admin.go:34-50`), so they can never compensate
/// for a config that fails to load.
fn resolve_admin_connection(
    cli: AdminCli<'_>,
    config_path: Option<&str>,
    strict_config: bool,
) -> Result<AdminConnection, AdminResolveError> {
    let AdminCli {
        addr: cli_addr,
        port: cli_port,
        user: cli_user,
        pwd: cli_pwd,
    } = cli;
    if let Some(path) = config_path {
        let cfg = load_client_config(path, strict_config)
            .map_err(|e| AdminResolveError::Config(e.to_string()))?;
        let (addr, port, user, password, tls) = match (cli_addr, cli_port) {
            // Priority 1: CLI flags (need both addr AND port).
            // Explicit CLI admin overrides do not inherit config-file TLS.
            (Some(addr), Some(port)) => (
                addr.to_string(),
                port,
                cli_user.unwrap_or("").to_string(),
                cli_pwd.unwrap_or("").to_string(),
                None,
            ),
            // Priority 2: config file [web_server] section.
            _ => {
                let tls = (!cfg.web_server.tls_cert().is_empty()
                    && !cfg.web_server.tls_key().is_empty())
                .then(|| AdminTlsConfig {
                    trusted_ca_file: cfg.web_server.tls_ca_file.clone(),
                    server_name: cfg.web_server.tls_server_name.clone(),
                });
                (
                    cfg.web_server.addr.clone(),
                    cfg.web_server.port,
                    cfg.web_server.user.clone(),
                    cfg.web_server.password.clone(),
                    tls,
                )
            }
        };
        // An explicit `--admin-port 0` is rejected with Go's message rather than
        // treated as "not supplied": falling back to the config port would
        // silently ignore an explicit flag, and `connect 127.0.0.1:0` is never
        // valid. Same rule Go applies to a port-0 `[web_server]`.
        if port == 0 {
            return Err(AdminResolveError::NoPort);
        }
        return Ok(AdminConnection {
            addr: frp_core::format_socket_addr(&addr, port),
            user,
            password,
            tls,
        });
    }
    // No config path supplied. Go defaults `-c` to `./frpc.ini`; frp-rs keeps
    // `-c` optional for these two subcommands, so there is nothing to load —
    // a recorded divergence, unchanged here.
    if let (Some(addr), Some(port)) = (cli_addr, cli_port) {
        if port == 0 {
            return Err(AdminResolveError::NoPort);
        }
        return Ok(AdminConnection {
            addr: frp_core::format_socket_addr(addr, port),
            user: cli_user.unwrap_or("").into(),
            password: cli_pwd.unwrap_or("").into(),
            tls: None,
        });
    }
    Ok(AdminConnection {
        addr: "127.0.0.1:7400".into(),
        user: String::new(),
        password: String::new(),
        tls: None,
    })
}

fn basic_auth_header(user: &str, password: &str) -> String {
    if user.is_empty() {
        return String::new();
    }
    let creds = format!("{user}:{password}");
    format!(
        "Authorization: Basic {}\r\n",
        base64_encode(creds.as_bytes())
    )
}

/// Error for an admin call that ran out of its `--api-timeout` deadline, or
/// whose deadline had already passed before it started.
///
/// frp-rs's wording is its own: Go wraps the same call in
/// `context.WithTimeout` (`cmd/frpc/sub/admin.go`) and reports
/// `context deadline exceeded`. Measured on v0.71.0 with `--api-timeout=0`,
/// `=0s` and `=-1s`: `Post "http://127.0.0.1:27411/api/stop": context deadline
/// exceeded` on **stdout**, exit 1.
fn admin_timeout_error(timeout: Duration) -> String {
    format!("admin request timed out after {timeout:?}")
}

/// Bounds one whole admin HTTP call — connect, write and read — with
/// `timeout`, exactly the span Go's `context.WithTimeout` covers.
///
/// A zero timeout is checked before dialing: Go treats `0`, `0s` and `-1s` as
/// an already-expired context and reports a timeout rather than whatever the
/// socket does, so a refused port must not win that race. (`-1s` reaches here
/// as [`Duration::ZERO`] — see `parse_go_duration`.)
async fn with_admin_timeout<F>(timeout: Duration, call: F) -> Result<String, String>
where
    F: std::future::Future<Output = Result<String, String>>,
{
    if timeout.is_zero() {
        return Err(admin_timeout_error(timeout));
    }
    match tokio::time::timeout(timeout, call).await {
        Ok(result) => result,
        Err(_elapsed) => Err(admin_timeout_error(timeout)),
    }
}

async fn admin_get(
    conn: &AdminConnection,
    path: &str,
    timeout: Duration,
) -> Result<String, String> {
    with_admin_timeout(timeout, admin_get_inner(conn, path)).await
}

#[cfg(any(feature = "tls", test))]
fn extract_host(addr: &str) -> &str {
    if let Some(rest) = addr.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    match addr.rsplit_once(':') {
        // Unbracketed IPv6 literal (e.g. "::1") contains multiple colons.
        Some((host, _port)) if !host.contains(':') => host,
        _ => addr,
    }
}

#[cfg(any(feature = "tls", test))]
fn tls_server_name_str<'a>(configured: &'a str, addr: &'a str) -> &'a str {
    let raw = if !configured.is_empty() {
        configured
    } else {
        extract_host(addr)
    };
    raw.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw)
}

fn parse_admin_http_response(buf: &[u8]) -> Result<String, String> {
    let response = String::from_utf8_lossy(buf);
    let body = response.split("\r\n\r\n").nth(1).unwrap_or("");
    let status_line = response.lines().next().unwrap_or("");

    if status_line.contains("200") {
        Ok(body.to_string())
    } else {
        Err(status_line.to_string())
    }
}

async fn send_admin_http_request(conn: &AdminConnection, req: &[u8]) -> Result<String, String> {
    #[cfg(not(feature = "tls"))]
    if conn.tls.is_some() {
        return Err("TLS feature not enabled; cannot connect to HTTPS webServer".to_string());
    }

    let mut stream = tokio::net::TcpStream::connect(&conn.addr)
        .await
        .map_err(|e| format!("connect {}: {e}", conn.addr))?;
    frp_core::transport::set_nodelay(&stream);

    let mut buf = Vec::new();
    #[cfg(feature = "tls")]
    if let Some(tls) = &conn.tls {
        let ca_file = (!tls.trusted_ca_file.is_empty()).then_some(tls.trusted_ca_file.as_str());
        let skip_verify = ca_file.is_none();
        let connector = frp_core::transport::build_tls_connector_skip_verify(
            ca_file,
            None,
            None,
            skip_verify,
            false,
        )
        .map_err(|e| format!("tls config: {e}"))?;
        let raw_host = tls_server_name_str(&tls.server_name, &conn.addr);
        let server_name = raw_host
            .to_string()
            .try_into()
            .map_err(|e| format!("invalid tls server name {raw_host:?}: {e}"))?;
        let mut tls_stream = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| format!("tls connect {}: {e}", conn.addr))?;
        tokio::io::AsyncWriteExt::write_all(&mut tls_stream, req)
            .await
            .map_err(|e| format!("write: {e}"))?;
        tokio::io::AsyncWriteExt::flush(&mut tls_stream)
            .await
            .map_err(|e| format!("flush: {e}"))?;
        tokio::io::AsyncReadExt::read_to_end(&mut tls_stream, &mut buf)
            .await
            .map_err(|e| format!("read: {e}"))?;
        return parse_admin_http_response(&buf);
    }

    tokio::io::AsyncWriteExt::write_all(&mut stream, req)
        .await
        .map_err(|e| format!("write: {e}"))?;
    tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut buf)
        .await
        .map_err(|e| format!("read: {e}"))?;
    parse_admin_http_response(&buf)
}

async fn admin_get_inner(conn: &AdminConnection, path: &str) -> Result<String, String> {
    let auth = basic_auth_header(&conn.user, &conn.password);
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\n{}{}\r\n",
        conn.addr, auth, "Connection: close\r\n",
    );
    send_admin_http_request(conn, req.as_bytes()).await
}

async fn admin_post_json(
    conn: &AdminConnection,
    path: &str,
    json_body: &str,
    timeout: Duration,
) -> Result<String, String> {
    with_admin_timeout(timeout, admin_post_json_inner(conn, path, json_body)).await
}

async fn admin_post_json_inner(
    conn: &AdminConnection,
    path: &str,
    json_body: &str,
) -> Result<String, String> {
    let auth = basic_auth_header(&conn.user, &conn.password);
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {}\r\n{}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
        conn.addr, auth, json_body.len(),
    );
    send_admin_http_request(conn, req.as_bytes()).await
}

#[cfg(all(feature = "mimalloc", not(feature = "mem-profile")))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(all(feature = "mem-profile", not(feature = "mimalloc")))]
#[global_allocator]
static GLOBAL: frp_core::mem_profile::CountingAlloc = frp_core::mem_profile::CountingAlloc;

fn main() {
    std::panic::set_hook(Box::new(|info| {
        eprintln!("fatal: {info}");
    }));
    let cmd = parse_frpc_args();
    // The runtime is built before any config is served, so the worker count is
    // read from the same file the service will load. The default is one thread
    // per CPU, like this crate's server and like Go's `GOMAXPROCS`: a single
    // worker caps every multi-connection proxy, because each proxy's bridge
    // lives on one thread. With the two ends on different cores, four parallel
    // `tcp` connections went 819 → 988 MiB/s through `tcpMux` from one worker to
    // one per CPU (+21%) and 854 → 1167 through TLS without `tcpMux` (+37%),
    // while the single-stream KCP rows stayed flat (119.3 → 119.4, 104.7 →
    // 101.0). The reason an earlier version of this default was one thread — a
    // 26% single-stream KCP penalty — has since been removed by the driver
    // thread and the window autotune. `transport.workerThreads` overrides it,
    // and a lone fat tunnel on a busy client can still be pinned to one worker.
    // Measurements: `docs/archive/notes/2026-11-16-worker-thread-default.md`.
    let worker_threads = match &cmd {
        // `--version` has nothing to do with a config: do not read one for it.
        FrpcCmd::Run(args) if !args.show_version => {
            worker_threads_from_args(&args.config, args.config_dir.as_deref(), args.strict_config)
        }
        // The single-proxy lanes have no config file, but the env var still
        // applies to them: `frpc tcp` is a first-class long-running mode, and
        // the documented precedence (config > env > default) has no lane
        // exception.
        _ => resolve_worker_threads(None, env_worker_threads(), default_worker_threads()),
    };
    let runtime = match build_runtime(worker_threads) {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("frpc: failed to build the tokio runtime: {e}");
            process::exit(EXIT_RUNTIME);
        }
    };
    runtime.block_on(async_main(cmd));
}

/// Resolve the runtime's worker count, in precedence order: the config (every
/// file `--config-dir` will start a service from), then
/// `TOKIO_WORKER_THREADS`, then the binary default of one per available CPU.
///
/// The services load their config again once they start; this is a read of the
/// same inputs, needed because tokio fixes its worker count at runtime
/// creation. `--config-dir` is the lane where "the same file" is not a single
/// path: the services start one per file, so the count must come from those
/// files — a count read from `frpc.toml` while the services run `sites/*.toml`
/// would be silently wrong.
///
/// It takes the three rows it reads — `--config`, `--config-dir`,
/// `--strict-config` — rather than `&FrpcRunArgs`, so its dependency is its
/// signature: the rest of the root flag list has no bearing on the runtime's
/// size.
fn worker_threads_from_args(config: &str, config_dir: Option<&str>, strict_config: bool) -> usize {
    let configured = match config_dir {
        Some(dir) => match worker_threads_from_dir(Path::new(dir), strict_config) {
            Ok(value) => value,
            Err(message) => {
                eprintln!("frpc: {message}");
                process::exit(frp_core::EXIT_CONFIG);
            }
        },
        None => {
            let path = if config.is_empty() {
                "frpc.toml"
            } else {
                config
            };
            if is_regular_file(Path::new(path)) {
                load_client_config(path, strict_config)
                    .ok()
                    .and_then(|cfg| cfg.worker_threads)
            } else {
                None
            }
        }
    };
    resolve_worker_threads(configured, env_worker_threads(), default_worker_threads())
}

/// The default worker count: one per CPU.
///
/// A single worker caps every multi-connection proxy, since each proxy's bridge
/// runs on one thread: with the two ends on different cores, four parallel `tcp`
/// connections gained 21% through `tcpMux` and 37% through TLS going from one
/// worker to one per CPU, while the single-stream KCP rows were flat. The server
/// and Go's `GOMAXPROCS` use the same rule.
/// Measurements: `docs/archive/notes/2026-11-16-worker-thread-default.md`.
fn default_worker_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .max(1)
}

/// The count shared by every config file in a `--config-dir` tree. Files that
/// fail to load are skipped here — the service path reports them with its own
/// exit code — but two files naming *different* counts are refused, because the
/// runtime is process-wide and picking one silently would be a coin flip.
fn worker_threads_from_dir(dir: &Path, strict: bool) -> Result<Option<usize>, String> {
    let Some(files) = collect_config_files(dir).ok() else {
        return Ok(None);
    };
    let mut chosen: Option<(usize, String)> = None;
    for path in files {
        if !is_regular_file(&path) {
            continue;
        }
        let path_str = path.display().to_string();
        let Ok(cfg) = load_client_config(&path_str, strict) else {
            continue;
        };
        let Some(value) = cfg.worker_threads else {
            continue;
        };
        match &chosen {
            None => chosen = Some((value, path_str)),
            Some((seen, first)) if *seen != value => {
                return Err(format!(
                    "conflicting transport.workerThreads: {seen} in {first}, {value} in {path_str}; the runtime worker count is process-wide"
                ));
            }
            Some(_) => {}
        }
    }
    Ok(chosen.map(|(value, _)| value))
}

/// `configured` (config) beats `TOKIO_WORKER_THREADS`, which beats `default`.
/// The env var stays honoured: tokio honours it only when `worker_threads` is
/// not called, and both binaries now always call it, so reading it here keeps
/// the documented knob working instead of silently ignoring it.
fn resolve_worker_threads(configured: Option<usize>, env: Option<usize>, default: usize) -> usize {
    configured.or(env).unwrap_or(default).max(1)
}

/// Reading a path the count is taken from must not block: a FIFO (or any other
/// non-regular entry) named like a config blocks in `read_to_string` until a
/// writer opens it, and the count is read **before** logging is initialised, so
/// blocking here would wedge startup with no diagnostics at all. Such an entry
/// is therefore skipped — the service lane still opens it, in its own place,
/// with its own reporting.
fn is_regular_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| meta.is_file())
}

/// `TOKIO_WORKER_THREADS`, when it names a usable count.
fn env_worker_threads() -> Option<usize> {
    parse_worker_threads_env(std::env::var("TOKIO_WORKER_THREADS").ok().as_deref())
}

/// The parsing half of [`env_worker_threads`], split out so the accepted and
/// rejected spellings can be tested without mutating the process environment.
fn parse_worker_threads_env(raw: Option<&str>) -> Option<usize> {
    raw.and_then(|raw| raw.trim().parse::<usize>().ok())
        .filter(|n| *n >= 1)
}

/// Build the runtime with an explicit worker count. Split out so a test can
/// assert the count reaches tokio: the bug this key exists to fix was a
/// resolution that was computed correctly and then not applied.
fn build_runtime(worker_threads: usize) -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .enable_all()
        .build()
}

async fn async_main(cmd: FrpcCmd) {
    // mem-profile and mimalloc are mutually exclusive (the #[global_allocator]
    // guards are cfg-exclusive): with both enabled neither allocator is
    // installed, so the emitter must not run either.
    #[cfg(all(feature = "mem-profile", not(feature = "mimalloc")))]
    frp_core::mem_profile::spawn_emitter();
    match cmd {
        FrpcCmd::Run(args) => run_normal(args).await,
        FrpcCmd::Tcp(args) => {
            run_single_proxy(
                &args.server_addr,
                args.server_port,
                args.token.as_deref(),
                args.to_proxy_config(),
            )
            .await
        }
        FrpcCmd::Udp(args) => {
            run_single_proxy(
                &args.server_addr,
                args.server_port,
                args.token.as_deref(),
                args.to_proxy_config(),
            )
            .await
        }
        FrpcCmd::Http(args) => {
            run_single_proxy(
                &args.server_addr,
                args.server_port,
                args.token.as_deref(),
                args.to_proxy_config(),
            )
            .await
        }
        FrpcCmd::Https(args) => {
            run_single_proxy(
                &args.server_addr,
                args.server_port,
                args.token.as_deref(),
                args.to_proxy_config(),
            )
            .await
        }
        FrpcCmd::Stcp(args) => {
            run_single_proxy(
                &args.server_addr,
                args.server_port,
                args.token.as_deref(),
                args.to_proxy_config(),
            )
            .await
        }
        FrpcCmd::Xtcp(args) => {
            run_single_proxy(
                &args.server_addr,
                args.server_port,
                args.token.as_deref(),
                args.to_proxy_config(),
            )
            .await
        }
        FrpcCmd::Sudp(args) => {
            run_single_proxy(
                &args.server_addr,
                args.server_port,
                args.token.as_deref(),
                args.to_proxy_config(),
            )
            .await
        }
        FrpcCmd::Tcpmux(args) => {
            run_single_proxy(
                &args.server_addr,
                args.server_port,
                args.token.as_deref(),
                args.to_proxy_config(),
            )
            .await
        }
        FrpcCmd::Verify(args) => {
            run_verify(&args.config, args.strict_config, &args.allow_unsafe).await
        }
        FrpcCmd::Reload(args) => run_reload(args).await,
        FrpcCmd::Status(args) => run_status(args).await,
        FrpcCmd::Stop(args) => run_stop(args).await,
    }

    // Flush the OTLP exporter before `main` returns. This covers the lanes that
    // return from `main`: `Run` (the daemon, whose graceful `SIGTERM` tail is
    // `run_normal`) and the one-shot subcommands, plus a `--config-dir` where at
    // least one file survived. The paths that leave through `process::exit`
    // flush at their own call sites: `run_normal`'s error branch, and the
    // `--config-dir` all-failed exit after the join loop. Only the startup
    // refusals reach `process::exit` with no flush — a directory that cannot be
    // read or is empty, every file failing to *load*, and the single-config load
    // or construction error — and that is correct: none of them runs an
    // instrumented unit, so no span was opened and tracing-opentelemetry, which
    // drops records outside a span, has nothing to export for them. The provider
    // used to be `Box::leak`ed, so the batch still queued at exit was lost (the
    // first periodic export is measured at 10.006 s on the SDK defaults). No-op
    // without the `otel` feature and without a configured exporter; idempotent,
    // so an earlier call makes this a second no-op.
    logging::shutdown_otel();
}

// ── Logging / tracing init ────────────────────────────────────────────────────

/// The five `frpc run` CLI log rows `init_logging` applies — `--log-level`,
/// `--log-file`, `--log-max-days`, `--log-format`, `--disable-log-color` — as
/// values. Taking exactly those five, instead of `&FrpcRunArgs`, keeps the
/// logging setup's dependency visible in its signature.
///
/// They are owned rather than borrowed so the bundle can be built *before*
/// `run_normal` consumes `args`, which is what lets [`log_overrides_of`] be the
/// single mapping from rows to slots and a unit test name each slot's row: the
/// fields are two `Option<String>` and an `Option<i32>`, so a hand-written
/// literal in the caller would compile with `level` and `file` swapped (nothing
/// distinguishes them by type) and only a test of the mapping catches it.
struct LogOverrides {
    level: Option<String>,
    file: Option<String>,
    max_days: Option<i32>,
    format: Option<String>,
    disable_color: bool,
}

/// The one place the five log rows become the five slots `init_logging` reads.
fn log_overrides_of(args: &FrpcRunArgs) -> LogOverrides {
    LogOverrides {
        level: args.log_level.clone(),
        file: args.log_file.clone(),
        max_days: args.log_max_days,
        format: args.log_format.clone(),
        disable_color: args.disable_log_color,
    }
}

fn init_logging(cli: &LogOverrides, cfg: Option<&ClientConfig>) {
    let level = logging::resolve_log_level(
        cli.level.clone(),
        cfg.map(|c| c.log.level.as_str()),
        "debug,yamux=trace",
    );
    let file = logging::resolve_log_file(
        cli.file.clone(),
        cfg.map(|c| c.log.file.as_str()).unwrap_or(""),
    );
    // Same zero-value rule as `frps`: Go completes `--log_max_days 0` to 3
    // (`pkg/config/v1/common.go:122`). The client's sibling shape is the config
    // file, which `LogConfig::complete` fills; this covers the flag.
    let max_days = logging::resolve_log_max_days(cli.max_days, cfg.map(|c| c.log.max_days));
    let format = logging::resolve_log_format(
        cli.format.clone(),
        cfg.map(|c| c.log.format.as_str()).unwrap_or("text"),
    );
    // Go frp v0.70.1 compat: log.disablePrintColor from the config file is
    // honored (audit task 9 finding 9); the CLI --disable-log-color flag
    // takes precedence when both are set.
    let ansi = logging::resolve_ansi(
        cli.disable_color || cfg.map(|c| c.log.disable_print_color).unwrap_or(false),
    );
    #[cfg(not(feature = "otel"))]
    logging::init_tracing(&level, file, max_days, &format, ansi, "frpc.log");
    #[cfg(feature = "otel")]
    {
        let otlp_endpoint = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
            .ok()
            .or_else(|| {
                cfg.and_then(|c| {
                    if c.observability.otlp_endpoint.is_empty() {
                        None
                    } else {
                        Some(c.observability.otlp_endpoint.clone())
                    }
                })
            });
        let svc_name = cfg
            .and_then(|c| {
                if c.observability.service_name.is_empty() {
                    None
                } else {
                    Some(c.observability.service_name.clone())
                }
            })
            .unwrap_or_else(|| "frpc".to_string());
        logging::init_tracing_otel(
            &level,
            file,
            max_days,
            &format,
            ansi,
            &svc_name,
            otlp_endpoint,
            "frpc.log",
        );
    }
}

async fn run_normal(args: FrpcRunArgs) {
    // The five log rows are read by `log_overrides_of` — the one mapping, pinned
    // by `log_overrides_carry_each_row_to_its_own_slot` — and are named `_` here
    // only so a row added to `frpc_root_flag_specs` fails to compile in this
    // function too.
    let log_overrides = log_overrides_of(&args);
    // Exhaustive on purpose: every field `frpc_root_flag_specs` generates is
    // named here, so a row added to that list without a reader decision in this
    // function fails to compile (`E0027`, "pattern does not mention field
    // `…`") instead of being parsed and then read by nobody. The compiler asks
    // for a decision, not a correct one — `log_level: _` compiles — which is why
    // each binding below is used, and why the collected rows are pinned by a
    // test rather than by the naming.
    let FrpcRunArgs {
        config,
        config_dir,
        strict_config,
        allow_unsafe,
        show_version,
        log_file: _,
        log_level: _,
        log_max_days: _,
        log_format: _,
        disable_log_color: _,
    } = args;

    if show_version {
        println!("frpc {}", frp_core::VERSION);
        process::exit(0);
    }

    // Build UnsafeFeatures from CLI --allow-unsafe flag
    let refs: Vec<&str> = allow_unsafe.iter().map(|s| s.as_str()).collect();
    let unsafe_features = UnsafeFeatures::new(&refs);

    // Config directory mode
    if let Some(ref dir) = config_dir {
        init_logging(&log_overrides, None);

        // SIGINT/SIGTERM → graceful shutdown of every directory service.
        // One process-wide handler sets SHUTDOWN_REQUESTED and iterates the
        // registered services on each signal; request_stop() is idempotent,
        // so repeat signals are harmless. Services register their Arc as
        // they come up. A signal delivered before a service finishes
        // initializing would otherwise be lost — docker stop sends exactly
        // one signal, so the handler cannot rely on re-firing — and the flag
        // is re-checked at registration time to stop a just-registered
        // service immediately.
        //
        // This is deliberately **not** Go's client contract, and the two
        // `frpc --config-dir` SIGTERM pins in `frpc/tests/cli_exit_codes.rs`
        // (`config_dir_where_one_service_fails_keeps_retrying_and_exits_zero`
        // and `..._the_first_service_fails_...`) assert ours rather than Go's.
        // Go frp v0.71.0 installs its graceful shutdown handler for `kcp`/`quic`
        // only (`cmd/frpc/sub/root.go:207-210` skips the SIGTERM/SIGINT
        // goroutine for the default tcp listener), so a plain tcp client dies
        // by signal — measured on the real binary (v0.71.0, darwin/arm64,
        // `/private/tmp/frp_0.71.0_darwin_arm64/frpc`): `frpc --config-dir
        // <plain tcp>` + SIGTERM → rc 143 with `ExitStatus::code() == None`,
        // and the same config through `-c` → rc 143 as well. frp-rs installs
        // SIGTERM handling for every service, so both lanes drain and exit
        // `Some(0)`; that difference is the record, and the pins assert the
        // frp-rs number. Do not "fix" the pins to Go's signal death.
        #[cfg(unix)]
        static SHUTDOWN_REQUESTED: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        #[cfg(unix)]
        let stop_services: Arc<std::sync::Mutex<Vec<Arc<Service>>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        #[cfg(unix)]
        {
            let stop_services = stop_services.clone();
            tokio::spawn(async move {
                let mut sigterm = match signal::unix::signal(signal::unix::SignalKind::terminate())
                {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(error = %e, "SIGTERM handler init failed: {}", e);
                        return;
                    }
                };
                let mut sigint = match signal::unix::signal(signal::unix::SignalKind::interrupt()) {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(error = %e, "SIGINT handler init failed: {}", e);
                        return;
                    }
                };
                loop {
                    tokio::select! {
                        _ = sigterm.recv() => {
                            tracing::info!(pid = %std::process::id(), "SIGTERM received, initiating graceful shutdown");
                        }
                        _ = sigint.recv() => {
                            tracing::info!(pid = %std::process::id(), "SIGINT received, initiating graceful shutdown");
                        }
                    }
                    SHUTDOWN_REQUESTED.store(true, std::sync::atomic::Ordering::Relaxed);
                    for svc in stop_services.lock().unwrap().iter() {
                        svc.request_stop();
                    }
                }
            });
        }

        // Config-directory mode is a deliberate, measured divergence: Go frp
        // v0.71.0 exits **0** here even when the directory does not exist, is
        // empty, or holds a config that fails to parse (`frpc --config-dir
        // <nonexistent|empty|bad>` → rc 0, the bad case printing only
        // `frpc service error for config file [...]`). frp-rs keeps its
        // pre-existing non-zero `EXIT_CONFIG` refusal rather than reporting a
        // silent success for a config that was never loaded. Stated in
        // `docs/developing.md` § CLI exit codes and pinned by
        // `frpc/tests/cli_exit_codes.rs`; do not "fix" it to 0.
        let files = match collect_config_files(Path::new(dir)) {
            Ok(files) => files,
            Err(e) => {
                tracing::error!(error = %e, "Failed to read config directory: {}", e);
                process::exit(frp_core::EXIT_CONFIG);
            }
        };
        if files.is_empty() {
            tracing::error!(dir = %dir, "No config files found in directory: {dir}");
            process::exit(frp_core::EXIT_CONFIG);
        }
        tracing::info!(
            version = %frp_core::VERSION,
            service_count = %files.len(),
            "frpc (Rust) v{} starting {} services from config directory",
            frp_core::VERSION,
            files.len()
        );
        let mut handles: Vec<(usize, tokio::task::JoinHandle<Result<(), i32>>)> = Vec::new();
        let mut load_failures: Vec<(usize, i32)> = Vec::new();
        for (file_index, path) in files.iter().enumerate() {
            let path_str = path.display().to_string();
            match load_client_config_with_presence(&path_str, strict_config) {
                Ok((cfg, presence)) => {
                    // `init_logging` ran at the top of this branch, so the sink
                    // exists. The loader cannot warn (it would be silent on the
                    // `-c` path below), so the binary owns the diagnostic and
                    // this path emits it once, at its own load site.
                    presence.warn_inert_web_server_tls_enable(
                        frp_client::web_server_tls_enable_reader(),
                    );
                    let uf = unsafe_features.clone();
                    #[cfg(unix)]
                    let stop_services = stop_services.clone();
                    handles.push((
                        file_index,
                        tokio::spawn(async move {
                            let service = match Service::with_unsafe_features(cfg, Some(path_str.clone()), uf).await {
                                Ok(svc) => svc,
                                Err(e) => {
                                    tracing::error!(config_file = %path_str, error = %e, "frpc service init error for config file [{}]: {}", path_str, e);
                                    // A file that never became a service served
                                    // nothing; carry its code out of the task so
                                    // an all-failed directory cannot report
                                    // success. Same code `-c <file>` exits with
                                    // (`e.kind().exit_code()`, above).
                                    return Err(e.kind().exit_code());
                                }
                            };
                            let service = Arc::new(service);
                            #[cfg(unix)]
                            stop_services.lock().unwrap().push(service.clone());
                            #[cfg(unix)]
                            if SHUTDOWN_REQUESTED.load(std::sync::atomic::Ordering::Relaxed) {
                                service.request_stop();
                            }
                            if let Err(e) = service.run().await {
                                tracing::error!(config_file = %path_str, error = %e, "frpc service error for config file [{}]: {}", path_str, e);
                                // Match `-c`: a service that failed to run did
                                // not serve, so the directory lane must be able
                                // to report the failure instead of exiting 0.
                                return Err(EXIT_RUNTIME);
                            }
                            Ok(())
                        }),
                    ));
                }
                Err(e) => {
                    tracing::error!(path = %path_str, error = %e, "Failed to load config from [{}]: {}", path_str, e);
                    // Keep the lane's pre-existing refusal code (see the
                    // `collect_config_files` comment above): a file that fails
                    // to load still counts toward the all-failed decision, and
                    // file order decides which code wins when several failed.
                    load_failures.push((file_index, EXIT_CONFIG));
                }
            }
        }
        if handles.is_empty() {
            tracing::error!("No services started — all config files failed to load");
            let code = load_failures
                .first()
                .map(|(_, code)| *code)
                .unwrap_or(EXIT_CONFIG);
            process::exit(code);
        }
        // A task that returned `Err(code)` — construction or `run()` — served
        // nothing. If **every** file failed (load or run), exit the file-order
        // first failure's code, exactly as `frps --config-dir` does, instead of
        // reporting success for a directory that serves nothing.
        let mut failures = load_failures;
        for (file_index, handle) in handles {
            match handle.await {
                Ok(Ok(())) => {}
                Ok(Err(code)) => failures.push((file_index, code)),
                Err(e) => {
                    tracing::error!(error = %e, "frpc service task panicked: {}", e);
                    failures.push((file_index, EXIT_RUNTIME));
                }
            }
        }
        // Flush the OTLP exporter before the all-failed `process::exit` below:
        // that exit skips the call at the end of `main`, and every service that
        // ran and failed closed a `run` span whose batch is still queued.
        // `frps` flushes at the same point for the same reason. No-op when no
        // exporter was initialised (including the no-`otel` build); idempotent,
        // so the partial-failure case that returns to the tail flush pays
        // nothing extra.
        logging::shutdown_otel();

        if failures.len() == files.len() {
            failures.sort_by_key(|(file_index, _)| *file_index);
            if let Some((_, code)) = failures.first() {
                process::exit(*code);
            }
        }
        return;
    }

    // Single config mode
    let (cfg, presence) = match load_client_config_with_presence(&config, strict_config) {
        Ok(loaded) => loaded,
        Err(e) => {
            // Go frp v0.71.0: a `frpc -c <bad>` config failure is
            // `fmt.Println(err); os.Exit(1)` (`cmd/frpc/sub/root.go`) — one
            // bare line on **stdout**, no log prefix and no ANSI, then exit 1
            // (not a per-class code). Measured against the Go binary, stdout
            // and stderr captured separately; pinned by
            // `frpc/tests/cli_exit_codes.rs`. The `tracing` line this replaces
            // was the last path in `frpc` that wrapped the load error in a log
            // record — the admin subcommands already `println!` it
            // (`run_reload` / `run_status` / `run_stop` below).
            //
            // `init_logging` is deliberately **not** called here: Go installs
            // its logger only after a successful load
            // (`startServiceWithAggregator`, `cmd/frpc/sub/root.go:191`), and
            // this branch exits before any log record is emitted.
            println!("{e}");
            process::exit(EXIT_RUNTIME);
        }
    };

    init_logging(&log_overrides, Some(&cfg));

    // The sink exists from here on. `[web_server.tls] enable` is inert and the
    // loader cannot warn about it — on this path the load above deliberately
    // precedes `init_logging` (Go installs its logger only after a successful
    // load, `cmd/frpc/sub/root.go:191`), so a `tracing::warn` inside the loader
    // reaches no subscriber. The fact is carried out of the loader on
    // `ConfigPresence` and emitted here, once; the `--config-dir` branch above
    // warns at its own load site, so no path double-warns — pinned by the
    // `warn_delivery` lanes, which assert exactly one record on stdout and none
    // on stderr for both paths
    // (`frpc/tests/warn_delivery.rs::web_server_tls_enable_warning_reaches_a_dash_c_user`
    // and its `config_dir` sibling).
    presence.warn_inert_web_server_tls_enable(frp_client::web_server_tls_enable_reader());

    tracing::info!(version = %frp_core::VERSION, "frpc (Rust) v{} connecting...", frp_core::VERSION);
    let service = Arc::new(
        match Service::with_unsafe_features(cfg, Some(config.clone()), unsafe_features.clone())
            .await
        {
            Ok(svc) => svc,
            Err(e) => {
                // The exit code comes from the constructor's typed tag, never
                // from the message: `e.to_string()` embeds the config path and
                // any URL in it, and a substring test over that text made two
                // identical failures exit differently (`…/authstore.json` → 3,
                // `…/plainstore.json` → 4). See `frp-core/src/init_error.rs`.
                let code = e.kind().exit_code();
                tracing::error!(error = %e, "frpc init error: {}", e);
                process::exit(code);
            }
        },
    );

    // SIGUSR1 → config hot reload
    #[cfg(unix)]
    {
        let reload_svc = service.clone();
        tokio::spawn(async move {
            #[cfg(target_os = "macos")]
            const SIGUSR1: std::os::raw::c_int = 30;
            #[cfg(not(target_os = "macos"))]
            const SIGUSR1: std::os::raw::c_int = 10;

            let mut sig = match signal::unix::signal(signal::unix::SignalKind::from_raw(SIGUSR1)) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "SIGUSR1 handler init failed: {}", e);
                    return;
                }
            };
            loop {
                sig.recv().await;
                reload_svc.request_reload();
            }
        });
    }

    // SIGUSR2 → CPU profiling (Unix + profiling) — kill -USR2 <pid>
    // Runs a CPU profile for a configurable duration, writing a flamegraph SVG.
    // Environment variables:
    //   FRP_PROFILE_SECS — profiling duration in seconds (default 30)
    //   FRP_PROFILE_DIR  — output directory (default ".")
    #[cfg(all(unix, feature = "profiling"))]
    let profile_handle = {
        tokio::spawn(async move {
            #[cfg(target_os = "macos")]
            const SIGUSR2: std::os::raw::c_int = 31;
            #[cfg(not(target_os = "macos"))]
            const SIGUSR2: std::os::raw::c_int = 12;

            let mut sig = match signal::unix::signal(signal::unix::SignalKind::from_raw(SIGUSR2)) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "SIGUSR2 handler init failed: {}", e);
                    return;
                }
            };
            tracing::info!(pid = %std::process::id(), "SIGUSR2 profiling ready (pid={})", std::process::id());
            loop {
                sig.recv().await;
                let duration_secs = std::env::var("FRP_PROFILE_SECS")
                    .ok()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(30);
                let output_dir =
                    std::env::var("FRP_PROFILE_DIR").unwrap_or_else(|_| ".".to_string());
                tokio::task::spawn_blocking(move || {
                    match frp_core::profiling::dump_cpu_profile(
                        std::time::Duration::from_secs(duration_secs),
                        std::path::Path::new(&output_dir),
                        "frpc",
                    ) {
                        Ok(path) => {
                            tracing::info!("SIGUSR2: CPU profile saved to {}", path.display())
                        }
                        Err(e) => tracing::error!(error = %e, "SIGUSR2: CPU profile failed: {}", e),
                    }
                });
            }
        })
    };

    // SIGINT/SIGTERM → graceful shutdown (Ctrl+C; docker stop / systemctl stop
    // send SIGTERM). request_stop() cancels the service's CancellationToken;
    // the run loop observes it at startup and in the session loop, so both
    // signals take the same idempotent path and repeat signals are harmless.
    #[cfg(unix)]
    {
        let stop_svc = service.clone();
        tokio::spawn(async move {
            let mut sigterm = match signal::unix::signal(signal::unix::SignalKind::terminate()) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "SIGTERM handler init failed: {}", e);
                    return;
                }
            };
            let mut sigint = match signal::unix::signal(signal::unix::SignalKind::interrupt()) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "SIGINT handler init failed: {}", e);
                    return;
                }
            };
            loop {
                tokio::select! {
                    _ = sigterm.recv() => {
                        tracing::info!(pid = %std::process::id(), "SIGTERM received, initiating graceful shutdown");
                    }
                    _ = sigint.recv() => {
                        tracing::info!(pid = %std::process::id(), "SIGINT received, initiating graceful shutdown");
                    }
                }
                stop_svc.request_stop();
            }
        });
    }

    if let Err(e) = service.run().await {
        tracing::error!(error = %e, "frpc error: {}", e);
        // The `run` span closed when `service.run()` returned; this record sits
        // outside it, and tracing-opentelemetry drops records that belong to
        // no span — the reviewers' probe found the `run` span in the exported
        // body and none of this text. What the flush preserves is that span
        // and its attributes, not the message above. Bounded by the exporter's
        // own request timeout (10 s by default), a no-op when no exporter was
        // initialised, and the exit code is unchanged.
        logging::shutdown_otel();
        process::exit(EXIT_RUNTIME);
    }

    #[cfg(all(unix, feature = "profiling"))]
    profile_handle.abort();
}

async fn run_single_proxy(
    server_addr: &str,
    server_port: u16,
    token: Option<&str>,
    proxy: ProxyConfig,
) {
    logging::init_console_logger();

    let cfg = build_single_proxy_config(server_addr, server_port, token, proxy);
    tracing::info!(version = %frp_core::VERSION, "frpc (Rust) v{} starting single proxy...", frp_core::VERSION);

    let service = match Service::new(cfg, None).await {
        Ok(svc) => svc,
        Err(e) => {
            // Typed tag, not a text match — same reason as `run_normal` above.
            let code = e.kind().exit_code();
            tracing::error!(error = %e, "frpc init error: {}", e);
            process::exit(code);
        }
    };

    if let Err(e) = service.run().await {
        tracing::error!(error = %e, "frpc error: {}", e);
        process::exit(EXIT_RUNTIME);
    }
}

async fn run_verify(config_path: &str, strict_config: bool, allow_unsafe: &[String]) {
    logging::init_console_logger();

    // Go frp v0.70.1: `frpc verify` honors the persistent strictConfigMode
    // root flag (cmd/frpc/sub/verify.go) — with --strict-config=false, unknown
    // fields are accepted.
    //
    // The loader is the post-load-gated one: `auth.tokenSource`/
    // `auth.oidc.tokenSource` pointing at an `exec` command needs the
    // `--allow-unsafe TokenSourceExec` allow-list on **this** path too, because
    // Go's verify runs `ValidateClientConfig`'s unsafe-feature gate (measured on
    // Go v0.71.0: `frpc verify -c <exec cfg>` is rc 1 with the
    // `unsafe feature "TokenSourceExec" is not enabled. …` line and rc 0 with
    // `--allow-unsafe TokenSourceExec`). Without it this command certified a
    // config the daemon refuses at construction with rc 3.
    let refs: Vec<&str> = allow_unsafe.iter().map(|s| s.as_str()).collect();
    let unsafe_features = UnsafeFeatures::new(&refs);
    match load_client_config_with_presence_checked(config_path, strict_config, &unsafe_features) {
        Ok((mut cfg, presence)) => {
            // This path installs its console logger **before** the load, so the
            // sink exists: emit the `[web_server.tls] enable` diagnostic here to
            // keep the coverage this subcommand had while the loader warned (and
            // to keep it to one record).
            presence.warn_inert_web_server_tls_enable(frp_client::web_server_tls_enable_reader());
            // `load_client_config` only parses, so without this `verify` printed
            // "is valid" (rc 0) for a config `frpc run` refuses during service
            // construction (an oidc config in a build without the `oidc`
            // feature). The helper is the same one the service construction
            // uses, and is a no-op in an oidc build, so nothing changes there.
            if let Err(e) =
                frp_client::service::refuse_oidc_method_without_feature(cfg.auth.as_ref())
            {
                // Same stream as the parse refusal below and as Go's
                // `fmt.Println(err)` (`cmd/frpc/sub/verify.go`).
                println!("Config file {} is invalid: {}", config_path, e);
                // Go v0.71.0 `frpc verify -c <bad>` exits 1 (`cmd/frpc/sub/verify.go`).
                process::exit(EXIT_RUNTIME);
            }
            // `run` filters disabled proxies before injecting the automatic
            // SOCKS5 UDP companion; do the same here so `verify` cannot reject
            // a config that `run` accepts.
            cfg.proxies.retain(|p| p.enabled);
            // `run` refuses a socks5 UDP proxy that asks for the automatic
            // companion but has a malformed explicit advertise address; verify
            // must agree, and must count the synthetic proxy it will register.
            // The same `InitErrorKind::Other` exit code as `run` keeps the two
            // commands consistent for this class of construction failure.
            if let Err(e) = cfg.inject_socks5_udp_companions() {
                println!("Config file {} is invalid: {}", config_path, e);
                process::exit(EXIT_BIND);
            }
            // Go v0.71.0 `cmd/frpc/sub/verify.go:52` prints exactly
            // `frpc: the configuration file <path> syntax is ok` — the same
            // sentence shape `frps verify` already prints (`frps/src/main.rs`).
            // Measured against the Go v0.71.0 binary: stdout
            // `frpc: the configuration file good.toml syntax is ok`, stderr 0 B.
            // The three summary lines below are a frp-rs addition Go does not
            // print; they are kept deliberately because
            // `frpc/tests/legacy_ini_fixture.rs` observes the 43-proxy/2-visitor
            // legacy fixture through the `Proxies:`/`Visitors:` counts.
            println!("frpc: the configuration file {} syntax is ok", config_path);
            println!("  Server: {}:{}", cfg.server_addr, cfg.server_port);
            println!("  Proxies: {}", cfg.proxies.len());
            println!("  Visitors: {}", cfg.visitors.len());
        }
        Err(e) => {
            // Go frp v0.71.0 `frpc verify -c <bad>`: `fmt.Println(err);
            // os.Exit(1)` (`cmd/frpc/sub/verify.go`) — the refusal goes to
            // **stdout**, not stderr. Measured against the Go binary with the
            // two streams captured separately (Go: stdout 38 bytes, stderr 0);
            // pinned by `frpc/tests/cli_exit_codes.rs`. The `--allow-unsafe`
            // gate's refusal arrives on this same arm, through the loader.
            println!("Config file {} is invalid: {}", config_path, e);
            // Go v0.71.0 `frpc verify -c <bad>` exits 1; measured against the Go
            // binary and pinned by `frpc/tests/cli_exit_codes.rs`.
            process::exit(EXIT_RUNTIME);
        }
    }
}

async fn run_reload(args: ReloadArgs) {
    // Exhaustive on purpose: every field `frpc_admin_flag_specs` generates is
    // named here, so a row added to that list fails to compile here (`E0027`)
    // instead of being parsed and then read by nobody. The compiler asks for a
    // decision, not a correct one — `api_timeout: _` compiles — so the
    // bindings below are what the request is built from.
    let ReloadArgs {
        config,
        strict_config,
        admin_addr,
        admin_port,
        admin_user,
        admin_pwd,
        api_timeout,
    } = args;
    let conn = match resolve_admin_connection(
        AdminCli {
            addr: admin_addr.as_deref(),
            port: admin_port,
            user: admin_user.as_deref(),
            pwd: admin_pwd.as_deref(),
        },
        config.as_deref(),
        strict_config,
    ) {
        Ok(conn) => conn,
        Err(e) => {
            // Go prints both refusal messages with `fmt.Println` (stdout) and
            // exits 1 before contacting anything (cmd/frpc/sub/admin.go:56-71).
            // The connection-error path below stays on stderr — a pre-existing
            // stream divergence, deliberately not changed here.
            println!("{e}");
            process::exit(EXIT_RUNTIME);
        }
    };
    let body = format!(r#"{{"strictConfig":{}}}"#, strict_config);
    match admin_post_json(&conn, "/api/reload", &body, api_timeout).await {
        Ok(summary) => println!("reload success: {summary}"),
        Err(e) => {
            eprintln!("reload failed: {e}");
            std::process::exit(frp_core::EXIT_RUNTIME);
        }
    }
}

async fn run_status(args: StatusArgs) {
    // Exhaustive on purpose, for the reason `run_reload` records: a row added
    // to `frpc_admin_flag_specs` fails to compile here rather than being parsed
    // and never read. `json` is not one of those five rows — it is
    // `StatusArgs`' own field (`FRPC_ADMIN_STATUS_ONLY_ROW`).
    let StatusArgs {
        config,
        strict_config,
        json,
        admin_addr,
        admin_port,
        admin_user,
        admin_pwd,
        api_timeout,
    } = args;
    let conn = match resolve_admin_connection(
        AdminCli {
            addr: admin_addr.as_deref(),
            port: admin_port,
            user: admin_user.as_deref(),
            pwd: admin_pwd.as_deref(),
        },
        config.as_deref(),
        strict_config,
    ) {
        Ok(conn) => conn,
        Err(e) => {
            // Same as run_reload: Go's refusal messages go to stdout, exit 1,
            // and no connection is attempted.
            println!("{e}");
            process::exit(EXIT_RUNTIME);
        }
    };
    let body = match admin_get(&conn, "/api/status", api_timeout).await {
        Ok(b) => b,
        Err(e) => {
            eprintln!("status query failed: {e}");
            std::process::exit(frp_core::EXIT_RUNTIME);
        }
    };

    if json {
        println!("{body}");
        return;
    }

    print_status_table(&body);
}

async fn run_stop(args: StopArgs) {
    // Exhaustive on purpose, for the reason `run_reload` records: a row added
    // to `frpc_admin_flag_specs` fails to compile here rather than being parsed
    // and never read.
    let StopArgs {
        config,
        strict_config,
        admin_addr,
        admin_port,
        admin_user,
        admin_pwd,
        api_timeout,
    } = args;
    let conn = match resolve_admin_connection(
        AdminCli {
            addr: admin_addr.as_deref(),
            port: admin_port,
            user: admin_user.as_deref(),
            pwd: admin_pwd.as_deref(),
        },
        config.as_deref(),
        strict_config,
    ) {
        Ok(conn) => conn,
        Err(e) => {
            // Same as run_reload/run_status: Go's refusal messages go to
            // stdout, exit 1, and no connection is attempted.
            println!("{e}");
            process::exit(EXIT_RUNTIME);
        }
    };
    // Go's StopHandler sends no body and prints its own `stop success`,
    // discarding the response body (`cmd/frpc/sub/admin.go:115-125`, tag
    // v0.71.0). Method, path, `Content-Length: 0` and an empty body match the
    // measured Go request (`POST /api/stop HTTP/1.1`, `Content-Length: 0`);
    // the remaining headers differ: Go sends `User-Agent: Go-http-client/1.1`
    // and `Accept-Encoding: gzip`, frp-rs sends `Content-Type:
    // application/json` and `Connection: close`.
    match admin_post_json(&conn, "/api/stop", "", api_timeout).await {
        Ok(_) => println!("stop success"),
        Err(e) => {
            eprintln!("stop failed: {e}");
            std::process::exit(frp_core::EXIT_RUNTIME);
        }
    }
}

fn print_status_table(body: &str) {
    let parsed: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => {
            println!("Unable to parse status response:\n{body}");
            return;
        }
    };

    let mut rows: Vec<(String, String, String, String, String, String)> = Vec::new();
    // parsed is {"tcp": [...], "http": [...], ...}
    if let Some(obj) = parsed.as_object() {
        for (_, entries) in obj {
            if let Some(arr) = entries.as_array() {
                for entry in arr {
                    let name = entry["name"].as_str().unwrap_or("").to_string();
                    let ptype = entry["type"].as_str().unwrap_or("").to_string();
                    let status = entry["status"].as_str().unwrap_or("").to_string();
                    let local = entry["local_addr"].as_str().unwrap_or("").to_string();
                    let remote = entry["remote_addr"].as_str().unwrap_or("").to_string();
                    let err = entry["err"].as_str().unwrap_or("").to_string();
                    rows.push((name, ptype, status, local, remote, err));
                }
            }
        }
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));

    // Compute column widths (minimum header width)
    let mut name_w = 4;
    let mut type_w = 4;
    let mut status_w = 6;
    let mut local_w = 10;
    let mut remote_w = 11;
    for (name, ptype, status, local, remote, _err) in &rows {
        name_w = name_w.max(name.len());
        type_w = type_w.max(ptype.len());
        status_w = status_w.max(status.len());
        local_w = local_w.max(local.len());
        remote_w = remote_w.max(remote.len());
    }

    println!(
        "{:name_w$}  {:type_w$}  {:status_w$}  {:local_w$}  {:remote_w$}  ERR",
        "NAME", "TYPE", "STATUS", "LOCAL ADDR", "REMOTE ADDR",
    );

    for (name, ptype, status, local, remote, err) in &rows {
        let truncated_err = if err.len() > 40 {
            format!("{}...", err.chars().take(37).collect::<String>())
        } else {
            err.clone()
        };
        println!(
            "{:name_w$}  {:type_w$}  {:status_w$}  {:local_w$}  {:remote_w$}  {truncated_err}",
            name, ptype, status, local, remote,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_basic_auth_header_empty_creds() {
        assert_eq!(basic_auth_header("", ""), "");
        assert_eq!(basic_auth_header("", "secret"), "");
    }

    #[test]
    fn test_basic_auth_header_encodes() {
        let header = basic_auth_header("admin", "admin");
        assert!(header.starts_with("Authorization: Basic "));
        assert!(header.ends_with("\r\n"));
        // "admin:admin" in base64 = "YWRtaW46YWRtaW4="
        assert!(header.contains("YWRtaW46YWRtaW4="));
    }

    /// `log_overrides_of` is the only place the five log rows become the five
    /// slots `init_logging` reads, and three of those slots are the same type
    /// (`Option<String>`): a literal that put `log_file`'s value in `level`
    /// compiles, lints clean and disables the console sink silently. This test
    /// names each row and asserts the slot it landed in.
    #[test]
    fn log_overrides_carry_each_row_to_its_own_slot() {
        let args = FrpcRunArgs {
            config: "c.toml".to_string(),
            config_dir: None,
            strict_config: true,
            allow_unsafe: Vec::new(),
            show_version: false,
            log_file: Some("row-file.log".to_string()),
            log_level: Some("row-level".to_string()),
            log_max_days: Some(7),
            log_format: Some("row-format".to_string()),
            disable_log_color: true,
        };
        let overrides = log_overrides_of(&args);
        assert_eq!(overrides.level.as_deref(), Some("row-level"));
        assert_eq!(overrides.file.as_deref(), Some("row-file.log"));
        assert_eq!(overrides.max_days, Some(7));
        assert_eq!(overrides.format.as_deref(), Some("row-format"));
        assert!(overrides.disable_color);
    }

    #[test]
    fn test_resolve_admin_connection_cli_priority() {
        let conn = resolve_admin_connection(
            AdminCli {
                addr: Some("10.0.0.1"),
                port: Some(1234),
                user: Some("u"),
                pwd: Some("p"),
            },
            None, // no config file
            true,
        )
        .unwrap();
        assert_eq!(conn.addr, "10.0.0.1:1234");
        assert_eq!(conn.user, "u");
        assert_eq!(conn.password, "p");
    }

    #[test]
    fn test_resolve_admin_connection_defaults() {
        let conn = resolve_admin_connection(
            AdminCli {
                addr: None,
                port: None,
                user: None,
                pwd: None,
            },
            None,
            true,
        )
        .unwrap();
        assert_eq!(conn.addr, "127.0.0.1:7400");
        assert_eq!(conn.user, "");
        assert_eq!(conn.password, "");
    }

    #[test]
    fn test_resolve_admin_connection_cli_addr_only_falls_through() {
        // addr without port is not enough — falls to defaults
        let conn = resolve_admin_connection(
            AdminCli {
                addr: Some("10.0.0.1"),
                port: None,
                user: Some("u"),
                pwd: Some("p"),
            },
            None,
            true,
        )
        .unwrap();
        assert_eq!(conn.addr, "127.0.0.1:7400");
    }

    #[test]
    fn test_resolve_admin_connection_cli_port_only_falls_through() {
        let conn = resolve_admin_connection(
            AdminCli {
                addr: None,
                port: Some(9999),
                user: None,
                pwd: None,
            },
            None,
            true,
        )
        .unwrap();
        assert_eq!(conn.addr, "127.0.0.1:7400");
    }

    #[test]
    fn test_resolve_admin_connection_explicit_port_zero_is_rejected() {
        // `--admin-port 0` is not "not supplied": it is refused with Go's
        // web-server message instead of silently falling back to the default.
        let err = resolve_admin_connection(
            AdminCli {
                addr: Some("127.0.0.1"),
                port: Some(0),
                user: None,
                pwd: None,
            },
            None,
            true,
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "web server port should be set if you want to use this feature"
        );
    }

    #[test]
    fn test_resolve_admin_connection_missing_config_is_an_error() {
        // A config path that cannot be loaded must not fall back to a default
        // address; the error text is the load error, printed verbatim.
        let err = resolve_admin_connection(
            AdminCli {
                addr: None,
                port: None,
                user: None,
                pwd: None,
            },
            Some("/nonexistent/frpc-does-not-exist.toml"),
            true,
        )
        .unwrap_err();
        match err {
            AdminResolveError::Config(msg) => {
                assert!(
                    msg.contains("frpc-does-not-exist.toml"),
                    "load error should name the file, got: {msg}"
                );
            }
            other => panic!("expected a config error, got {other:?}"),
        }
    }

    #[test]
    fn resolve_admin_connection_captures_webserver_tls_and_cli_override_clears_it() {
        let dir = std::env::temp_dir().join(format!(
            "frpc-admin-tls-resolve-{}-{}",
            std::process::id(),
            frp_core::new_uuid_v4()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let cfg_path = dir.join("frpc.toml");
        std::fs::write(
            &cfg_path,
            r#"
serverAddr = "127.0.0.1"
serverPort = 7000

[webServer]
addr = "::1"
port = 7443
user = "admin"
password = "secret"

[webServer.tls]
certFile = "/etc/frpc/admin.crt"
keyFile = "/etc/frpc/admin.key"
trustedCaFile = "/etc/frpc/ca.crt"
serverName = "admin.example.com"
"#,
        )
        .expect("write config");
        let cfg_str = cfg_path.display().to_string();

        let conn = resolve_admin_connection(
            AdminCli {
                addr: None,
                port: None,
                user: None,
                pwd: None,
            },
            Some(&cfg_str),
            true,
        )
        .expect("resolve config with webServer.tls");
        assert_eq!(conn.addr, "[::1]:7443");
        assert_eq!(conn.user, "admin");
        assert_eq!(conn.password, "secret");
        assert_eq!(
            conn.tls,
            Some(AdminTlsConfig {
                trusted_ca_file: "/etc/frpc/ca.crt".to_string(),
                server_name: "admin.example.com".to_string(),
            })
        );

        let overridden = resolve_admin_connection(
            AdminCli {
                addr: Some("127.0.0.1"),
                port: Some(8443),
                user: Some("cli-u"),
                pwd: Some("cli-p"),
            },
            Some(&cfg_str),
            true,
        )
        .expect("resolve config with CLI override");
        assert_eq!(overridden.addr, "127.0.0.1:8443");
        assert_eq!(overridden.user, "cli-u");
        assert_eq!(overridden.password, "cli-p");
        assert_eq!(overridden.tls, None);

        let partial_path = dir.join("partial.toml");
        std::fs::write(
            &partial_path,
            r#"
serverAddr = "127.0.0.1"
serverPort = 7000

[webServer]
addr = "127.0.0.1"
port = 7443

[webServer.tls]
certFile = "/etc/frpc/admin.crt"
"#,
        )
        .expect("write partial config");
        let partial = resolve_admin_connection(
            AdminCli {
                addr: None,
                port: None,
                user: None,
                pwd: None,
            },
            Some(&partial_path.display().to_string()),
            true,
        )
        .expect("resolve partial tls config");
        assert_eq!(partial.tls, None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_host_and_tls_server_name_handle_ipv4_ipv6_and_dns() {
        assert_eq!(extract_host("127.0.0.1:7400"), "127.0.0.1");
        assert_eq!(extract_host("admin.example.com:7400"), "admin.example.com");
        assert_eq!(extract_host("[::1]:7400"), "::1");
        assert_eq!(extract_host("[fe80::1%lo0]:7400"), "fe80::1%lo0");
        assert_eq!(extract_host("::1"), "::1");
        assert_eq!(tls_server_name_str("", "[::1]:7400"), "::1");
        assert_eq!(tls_server_name_str("", "127.0.0.1:7400"), "127.0.0.1");
        assert_eq!(tls_server_name_str("localhost", "[::1]:7400"), "localhost");
        assert_eq!(tls_server_name_str("[::1]", "127.0.0.1:7400"), "::1");
    }

    #[cfg(feature = "tls")]
    async fn spawn_tls_admin_server(
        bind_addr: &str,
        cert_file: &str,
        key_file: &str,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use std::sync::atomic::{AtomicU64, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct TempTlsDir(std::path::PathBuf);
        impl Drop for TempTlsDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        static NEXT_TLS_DIR_ID: AtomicU64 = AtomicU64::new(0);

        let (acceptor, temp_dir) = if cert_file.is_empty() && key_file.is_empty() {
            let id = NEXT_TLS_DIR_ID.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("frpc-admin-tls-test-{}-{id}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("create temp tls dir");
            let guard = TempTlsDir(dir);

            let key_pair = rcgen::KeyPair::generate().expect("generate test keypair");
            let params = rcgen::CertificateParams::new(vec!["localhost".to_string()])
                .expect("create test cert params");
            let cert = params.self_signed(&key_pair).expect("self-sign test cert");
            let wrap_pem = |label: &str, der: &[u8]| -> String {
                let b64 = frp_core::base64::encode(der);
                let mut out = format!("-----BEGIN {label}-----\n");
                for chunk in b64.as_bytes().chunks(64) {
                    out.push_str(std::str::from_utf8(chunk).expect("base64 utf8"));
                    out.push('\n');
                }
                out.push_str(&format!("-----END {label}-----\n"));
                out
            };
            let cert_path = guard.0.join("cert.pem");
            let key_path = guard.0.join("key.pem");
            std::fs::write(&cert_path, wrap_pem("CERTIFICATE", cert.der()))
                .expect("write test cert");
            std::fs::write(
                &key_path,
                wrap_pem("PRIVATE KEY", &key_pair.serialize_der()),
            )
            .expect("write test key");

            let acceptor = frp_core::transport::build_tls_acceptor(
                cert_path.to_str().expect("cert path utf8"),
                key_path.to_str().expect("key path utf8"),
                None,
            )
            .expect("build self-signed tls acceptor");
            (acceptor, Some(guard))
        } else {
            let acceptor = frp_core::transport::build_tls_acceptor(cert_file, key_file, None)
                .expect("build tls acceptor");
            (acceptor, None)
        };
        let listener = tokio::net::TcpListener::bind(bind_addr)
            .await
            .expect("bind tls listener");
        let local_addr = listener.local_addr().expect("local addr").to_string();

        let task = tokio::spawn(async move {
            let _keep_temp_dir = temp_dir;
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut req_buf = Vec::new();
                    let mut chunk = [0u8; 1024];
                    loop {
                        let Ok(n) = tls.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        req_buf.extend_from_slice(&chunk[..n]);
                        if let Some(hdr_end) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let body_start = hdr_end + 4;
                            let headers = String::from_utf8_lossy(&req_buf[..hdr_end]);
                            let content_len = headers
                                .lines()
                                .find_map(|line| {
                                    let (k, v) = line.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())?
                                })
                                .unwrap_or(0);
                            if req_buf.len() >= body_start + content_len {
                                break;
                            }
                        }
                    }
                    let req = String::from_utf8_lossy(&req_buf);
                    let request_line = req.lines().next().unwrap_or("");
                    let body = if request_line.starts_with("GET /api/status ") {
                        r#"{"tcp":[]}"#
                    } else if request_line.starts_with("POST /api/reload ") {
                        "reloaded"
                    } else if request_line.starts_with("POST /api/stop ") {
                        "stopped"
                    } else {
                        "unknown"
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.flush().await;
                    let _ = tls.shutdown().await;
                });
            }
        });

        (local_addr, task)
    }

    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn admin_http_over_tls_supports_skip_verify_ca_verify_wrong_ca_and_ipv6() {
        let cert_dir =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../frp-core/tests/certs");
        let ca_crt = cert_dir.join("ca.crt").display().to_string();
        let server_crt = cert_dir.join("server.crt").display().to_string();
        let server_key = cert_dir.join("server.key").display().to_string();
        let timeout = Duration::from_secs(5);

        // 1. Self-signed cert with empty trustedCaFile (insecure skip-verify).
        let (self_signed_addr, self_signed_task) =
            spawn_tls_admin_server("127.0.0.1:0", "", "").await;
        let skip_conn = AdminConnection {
            addr: self_signed_addr.clone(),
            user: String::new(),
            password: String::new(),
            tls: Some(AdminTlsConfig {
                trusted_ca_file: String::new(),
                server_name: String::new(),
            }),
        };
        assert_eq!(
            admin_get(&skip_conn, "/api/status", timeout).await.unwrap(),
            r#"{"tcp":[]}"#
        );
        assert_eq!(
            admin_post_json(
                &skip_conn,
                "/api/reload",
                r#"{"strictConfig":true}"#,
                timeout
            )
            .await
            .unwrap(),
            "reloaded"
        );
        assert_eq!(
            admin_post_json(&skip_conn, "/api/stop", "", timeout)
                .await
                .unwrap(),
            "stopped"
        );

        // 2. Wrong CA (server uses auto-generated self-signed cert, client trusts ca.crt).
        let wrong_ca_conn = AdminConnection {
            addr: self_signed_addr,
            user: String::new(),
            password: String::new(),
            tls: Some(AdminTlsConfig {
                trusted_ca_file: ca_crt.clone(),
                server_name: "localhost".to_string(),
            }),
        };
        assert!(
            admin_get(&wrong_ca_conn, "/api/status", timeout)
                .await
                .is_err(),
            "mismatched trustedCaFile must fail TLS verification"
        );
        self_signed_task.abort();

        // 3. Valid CA + explicit serverName.
        let (ca_addr, ca_task) =
            spawn_tls_admin_server("127.0.0.1:0", &server_crt, &server_key).await;
        let verified_name_conn = AdminConnection {
            addr: ca_addr.clone(),
            user: String::new(),
            password: String::new(),
            tls: Some(AdminTlsConfig {
                trusted_ca_file: ca_crt.clone(),
                server_name: "localhost".to_string(),
            }),
        };
        assert_eq!(
            admin_get(&verified_name_conn, "/api/status", timeout)
                .await
                .unwrap(),
            r#"{"tcp":[]}"#
        );
        assert_eq!(
            admin_post_json(&verified_name_conn, "/api/stop", "", timeout)
                .await
                .unwrap(),
            "stopped"
        );

        // 4. Valid CA + empty serverName falls back to IPv4 host ("127.0.0.1" SAN).
        let verified_ip_conn = AdminConnection {
            addr: ca_addr,
            user: String::new(),
            password: String::new(),
            tls: Some(AdminTlsConfig {
                trusted_ca_file: ca_crt,
                server_name: String::new(),
            }),
        };
        assert_eq!(
            admin_post_json(
                &verified_ip_conn,
                "/api/reload",
                r#"{"strictConfig":true}"#,
                timeout
            )
            .await
            .unwrap(),
            "reloaded"
        );
        ca_task.abort();

        // 5. Bracketed IPv6 literal "[::1]:port" with empty serverName must not fail InvalidDnsName.
        if let Ok(probe) = tokio::net::TcpListener::bind("[::1]:0").await {
            drop(probe);
            let (v6_addr, v6_task) = spawn_tls_admin_server("[::1]:0", "", "").await;
            let v6_conn = AdminConnection {
                addr: v6_addr,
                user: String::new(),
                password: String::new(),
                tls: Some(AdminTlsConfig {
                    trusted_ca_file: String::new(),
                    server_name: String::new(),
                }),
            };
            assert_eq!(
                admin_get(&v6_conn, "/api/status", timeout).await.unwrap(),
                r#"{"tcp":[]}"#
            );
            v6_task.abort();
        }
    }
}

#[cfg(test)]
mod worker_thread_tests {
    use super::*;

    /// A temp directory that removes itself, including when an assertion in the
    /// test panics — a bare `remove_dir_all` at the end of the body leaks a
    /// directory per failing run.
    struct TempDir(std::path::PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl std::ops::Deref for TempDir {
        type Target = std::path::Path;

        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }

    /// `worker_threads_from_args` reads the process environment, so a test that
    /// depends on it must not run beside the one that sets it.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Sets `TOKIO_WORKER_THREADS` and restores the previous value on drop,
    /// including when an assertion panics.
    struct ScopedEnv {
        saved: Option<std::ffi::OsString>,
    }

    impl ScopedEnv {
        fn set(value: &str) -> Self {
            let saved = std::env::var_os("TOKIO_WORKER_THREADS");
            std::env::set_var("TOKIO_WORKER_THREADS", value);
            Self { saved }
        }

        fn unset() -> Self {
            let saved = std::env::var_os("TOKIO_WORKER_THREADS");
            std::env::remove_var("TOKIO_WORKER_THREADS");
            Self { saved }
        }
    }

    impl Drop for ScopedEnv {
        fn drop(&mut self) {
            match self.saved.take() {
                Some(value) => std::env::set_var("TOKIO_WORKER_THREADS", value),
                None => std::env::remove_var("TOKIO_WORKER_THREADS"),
            }
        }
    }

    fn temp_dir(tag: &str) -> TempDir {
        let dir =
            std::env::temp_dir().join(format!("frp-worker-threads-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        TempDir(dir)
    }

    /// Precedence is config > `TOKIO_WORKER_THREADS` > default, and a zero that
    /// reached this function is clamped rather than handed to tokio.
    #[test]
    fn precedence_is_config_then_env_then_default() {
        assert_eq!(resolve_worker_threads(None, None, 1), 1);
        assert_eq!(resolve_worker_threads(None, Some(4), 1), 4);
        assert_eq!(resolve_worker_threads(Some(2), Some(4), 1), 2);
        assert_eq!(resolve_worker_threads(Some(0), None, 1), 1);
        assert_eq!(resolve_worker_threads(None, None, 8), 8);
    }

    /// `-c file`: the runtime is sized from the file the service will load.
    #[test]
    fn single_config_sets_the_count() {
        let _env = env_lock();
        let dir = temp_dir("single");
        let path = dir.join("frpc.toml");
        std::fs::write(
            &path,
            "serverAddr = \"127.0.0.1\"\nserverPort = 7000\nworkerThreads = 3\n",
        )
        .expect("write config");
        let config = path.display().to_string();
        assert_eq!(worker_threads_from_args(&config, None, true), 3);
    }

    /// The env var is the middle rung and it is read from the process
    /// environment, not just parsed: the previous shape derived its expectation
    /// from the code under test, so deleting env support still passed on a
    /// runner that does not export the variable.
    #[test]
    fn absent_key_falls_back_to_one_per_cpu() {
        let _env = env_lock();
        let dir = temp_dir("absent");
        let path = dir.join("frpc.toml");
        std::fs::write(&path, "serverAddr = \"127.0.0.1\"\n").expect("write config");
        let config = path.display().to_string();

        let scoped = ScopedEnv::set("6");
        assert_eq!(worker_threads_from_args(&config, None, true), 6);
        drop(scoped);

        let scoped = ScopedEnv::set("0");
        assert_eq!(
            worker_threads_from_args(&config, None, true),
            default_worker_threads(),
            "a zero is ignored rather than handed to tokio, so the default applies"
        );
        drop(scoped);

        let scoped = ScopedEnv::unset();
        assert_eq!(
            worker_threads_from_args(&config, None, true),
            default_worker_threads()
        );
        drop(scoped);
    }

    /// The default is a property of the machine, not a constant: a build that
    /// pinned it to one thread again would pass every other test in this module.
    #[test]
    fn the_default_is_one_worker_per_cpu() {
        let expected = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .max(1);
        assert_eq!(default_worker_threads(), expected);
    }

    /// The env-var parse itself: only a positive integer counts, and a zero or
    /// a non-number is ignored rather than handed to tokio (which panics on 0).
    #[test]
    fn env_var_parsing_accepts_only_a_positive_integer() {
        assert_eq!(parse_worker_threads_env(Some("3")), Some(3));
        assert_eq!(parse_worker_threads_env(Some(" 3 ")), Some(3));
        assert_eq!(parse_worker_threads_env(Some("0")), None);
        assert_eq!(parse_worker_threads_env(Some("junk")), None);
        assert_eq!(parse_worker_threads_env(Some("")), None);
        assert_eq!(parse_worker_threads_env(None), None);
    }

    /// The resolved count must reach the runtime: a resolution that is computed
    /// and then dropped was exactly the bug this key fixes.
    #[test]
    fn the_resolved_count_reaches_the_runtime() {
        for n in [1usize, 3] {
            let runtime = build_runtime(n).expect("build runtime");
            assert_eq!(runtime.metrics().num_workers(), n);
        }
    }

    /// `--config-dir`: one service starts per file, so the count must come from
    /// those files — the regression this test exists for was reading `frpc.toml`
    /// while the services ran `sites/*.toml`.
    #[test]
    fn config_dir_reads_the_files_the_services_start() {
        let _env = env_lock();
        let dir = temp_dir("dir");
        std::fs::write(
            dir.join("a.toml"),
            "serverAddr = \"127.0.0.1\"\nworkerThreads = 2\n",
        )
        .expect("write a");
        std::fs::write(
            dir.join("b.toml"),
            "serverAddr = \"127.0.0.1\"\nworker_threads = 2\n",
        )
        .expect("write b");
        assert_eq!(worker_threads_from_dir(&dir, true), Ok(Some(2)));
    }

    #[test]
    fn config_dir_without_the_key_leaves_the_default() {
        let _env = env_lock();
        let dir = temp_dir("dir-absent");
        std::fs::write(dir.join("a.toml"), "serverAddr = \"127.0.0.1\"\n").expect("write a");
        assert_eq!(worker_threads_from_dir(&dir, true), Ok(None));
    }

    /// One process-wide runtime cannot honour two counts: refuse rather than
    /// pick one silently.
    #[test]
    fn config_dir_refuses_disagreeing_counts() {
        let _env = env_lock();
        let dir = temp_dir("dir-conflict");
        std::fs::write(
            dir.join("a.toml"),
            "serverAddr = \"127.0.0.1\"\nworkerThreads = 2\n",
        )
        .expect("write a");
        std::fs::write(
            dir.join("b.toml"),
            "serverAddr = \"127.0.0.1\"\nworkerThreads = 5\n",
        )
        .expect("write b");
        let err = worker_threads_from_dir(&dir, true).expect_err("counts disagree");
        assert!(err.contains("conflicting transport.workerThreads"), "{err}");
    }

    /// A directory entry the probe cannot read as a regular file — a FIFO is
    /// the case that used to wedge startup before logging existed — is skipped,
    /// not opened.
    #[test]
    fn config_dir_skips_a_fifo_entry() {
        let _env = env_lock();
        let dir = temp_dir("dir-fifo");
        std::fs::write(
            dir.join("a.toml"),
            "serverAddr = \"127.0.0.1\"\nworkerThreads = 2\n",
        )
        .expect("write a");
        let fifo = dir.join("z.toml");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !made {
            return; // no mkfifo on this platform; the integration test covers it
        }
        assert_eq!(worker_threads_from_dir(&dir, true), Ok(Some(2)));
    }
}
