//! HTTP/2 (TLS ALPN `h2`) support for the `https2http` / `https2https` plugins.
//!
//! Go frp's `https2http` / `https2https` plugins accept HTTP/2 clients on the
//! TLS listener when `enableHTTP2` is not explicitly `false` (default `true`):
//! `net/http` negotiates h2 via ALPN and `httputil.ReverseProxy` forwards each
//! request to the backend as plain HTTP/1.1 (with `requestHeaders` injection
//! and `hostHeaderRewrite`). The byte-level plugin bridge cannot decode h2
//! frames, so this module implements the h2 path on top of the `h2` crate —
//! the same approach as the server-side h2c vhost path
//! (`frp-server/src/vhost_h2c.rs`): decode inbound h2 requests, forward to the
//! backend as HTTP/1.1, and re-encode the backend's HTTP/1.1 response
//! (including chunked decoding) as h2 frames.
//!
//! `http2http` / `http2https` are unaffected: Go defines no `enableHTTP2`
//! field on those options (plaintext inbound, HTTP/1.1 only).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use h2::server::SendResponse;
use h2::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tracing::debug;

use frp_core::transport::set_nodelay;

/// Per-stream HTTP/2 receive window (2 MiB), aligned with `http2connect.rs`.
const H2_STREAM_WINDOW_SIZE: u32 = 2 * 1024 * 1024;
/// Connection-wide HTTP/2 receive window (8 MiB) shared across all streams.
const H2_CONN_WINDOW_SIZE: u32 = 8 * 1024 * 1024;
/// Max HTTP/2 DATA frame payload (64 KiB, 4× fewer frames than RFC 9113's
/// 16 KiB minimum).
const H2_MAX_FRAME_SIZE: u32 = 64 * 1024;
/// Timeout for outbound TCP/TLS backend dials (matches `http2connect.rs`).
const BACKEND_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Threshold below which a bodyless request head is written inline instead of
/// spawning a separate `body_task` (keeps normal GET/HEAD requests zero-spawn
/// while preventing deadlock if an unusually huge header block exceeds the
/// socket send buffer).
const INLINE_HEAD_WRITE_CAP: usize = 16 * 1024;
/// Maximum idle backend HTTP/1.1 connections kept per plugin instance.
const POOL_MAX_IDLE: usize = 64;
/// Idle timeout for pooled backend HTTP/1.1 connections.
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Periodic background sweep interval for [`BackendPool`].
const POOL_REAPER_INTERVAL: Duration = Duration::from_secs(30);

/// Backend the h2 request is forwarded to. `https2http` uses plain TCP;
/// `https2https` wraps it in TLS (Go https2https.go connects with
/// `InsecureSkipVerify=true`, see the plugin's connector construction).
#[derive(Clone)]
pub(crate) enum Backend {
    Plain {
        host: String,
        port: u16,
    },
    Tls {
        connector: tokio_rustls::TlsConnector,
        host: String,
        port: u16,
    },
}

/// Unsplit HTTP/1.1 backend connection stored in the idle keep-alive pool.
enum BackendConn {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

enum BackendRead {
    Plain(tokio::net::tcp::OwnedReadHalf),
    Tls(tokio::io::ReadHalf<tokio_rustls::client::TlsStream<TcpStream>>),
}

enum BackendWrite {
    Plain(tokio::net::tcp::OwnedWriteHalf),
    Tls(tokio::io::WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl BackendConn {
    fn into_split(self) -> (BackendRead, BackendWrite) {
        match self {
            Self::Plain(s) => {
                let (r, w) = s.into_split();
                (BackendRead::Plain(r), BackendWrite::Plain(w))
            }
            Self::Tls(tls) => {
                let (r, w) = tokio::io::split(*tls);
                (BackendRead::Tls(r), BackendWrite::Tls(w))
            }
        }
    }

    fn reunite(r: BackendRead, w: BackendWrite) -> Option<Self> {
        match (r, w) {
            (BackendRead::Plain(r), BackendWrite::Plain(w)) => r.reunite(w).ok().map(Self::Plain),
            (BackendRead::Tls(r), BackendWrite::Tls(w)) => Some(Self::Tls(Box::new(r.unsplit(w)))),
            _ => None,
        }
    }

    /// Non-blocking readiness check before reusing a pooled backend connection:
    /// healthy idle connections report `Poll::Pending`; EOF, errors, or
    /// unexpected unread bytes evict the entry so the caller dials fresh.
    fn is_healthy(&mut self) -> bool {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut buf = [0u8; 1];
        let mut read_buf = tokio::io::ReadBuf::new(&mut buf);
        // Bypass Tokio's per-task coop budget so exhausted budgets cannot
        // return synthetic `Poll::Pending` and treat a closed/dirty socket
        // as healthy.
        let mut probe =
            tokio::task::coop::unconstrained(std::future::poll_fn(|poll_cx| match self {
                Self::Plain(s) => Pin::new(s).poll_read(poll_cx, &mut read_buf),
                Self::Tls(s) => Pin::new(&mut **s).poll_read(poll_cx, &mut read_buf),
            }));
        matches!(
            std::future::Future::poll(Pin::new(&mut probe), &mut cx),
            Poll::Pending
        )
    }
}

impl AsyncRead for BackendRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(r) => Pin::new(r).poll_read(cx, buf),
            Self::Tls(r) => Pin::new(r).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for BackendWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(w) => Pin::new(w).poll_write(cx, buf),
            Self::Tls(w) => Pin::new(w).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(w) => Pin::new(w).poll_flush(cx),
            Self::Tls(w) => Pin::new(w).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(w) => Pin::new(w).poll_shutdown(cx),
            Self::Tls(w) => Pin::new(w).poll_shutdown(cx),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(w) => Pin::new(w).poll_write_vectored(cx, bufs),
            Self::Tls(w) => Pin::new(w).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Plain(w) => w.is_write_vectored(),
            Self::Tls(w) => w.is_write_vectored(),
        }
    }
}

struct IdleConn {
    conn: BackendConn,
    idle_since: Instant,
}

/// Bounded LIFO keep-alive pool for backend HTTP/1.1 connections.
struct BackendPool {
    idle: Arc<Mutex<VecDeque<IdleConn>>>,
    reaper_abort: Option<tokio::task::AbortHandle>,
}

impl BackendPool {
    fn new() -> Self {
        let idle = Arc::new(Mutex::new(VecDeque::new()));
        let reaper_abort = tokio::runtime::Handle::try_current().ok().map(|handle| {
            let weak = Arc::downgrade(&idle);
            let join_handle = handle.spawn(async move {
                let mut tick = tokio::time::interval(POOL_REAPER_INTERVAL);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                tick.tick().await;
                loop {
                    tick.tick().await;
                    let Some(arc) = weak.upgrade() else {
                        break;
                    };
                    Self::evict_expired(&arc, Instant::now());
                }
            });
            join_handle.abort_handle()
        });
        Self { idle, reaper_abort }
    }

    fn evict_expired(idle: &Mutex<VecDeque<IdleConn>>, now: Instant) {
        let mut guard = idle.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain_mut(|entry| {
            now.duration_since(entry.idle_since) <= POOL_IDLE_TIMEOUT && entry.conn.is_healthy()
        });
    }

    fn take(&self) -> Option<BackendConn> {
        let now = Instant::now();
        let mut guard = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        while let Some(entry) = guard.pop_back() {
            if now.duration_since(entry.idle_since) > POOL_IDLE_TIMEOUT {
                continue;
            }
            let mut conn = entry.conn;
            if conn.is_healthy() {
                return Some(conn);
            }
        }
        None
    }

    fn put(&self, conn: BackendConn) {
        let now = Instant::now();
        let mut guard = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|entry| now.duration_since(entry.idle_since) <= POOL_IDLE_TIMEOUT);
        while guard.len() >= POOL_MAX_IDLE {
            guard.pop_front();
        }
        guard.push_back(IdleConn {
            conn,
            idle_since: now,
        });
    }
}

impl Drop for BackendPool {
    fn drop(&mut self) {
        if let Some(abort) = self.reaper_abort.take() {
            abort.abort();
        }
    }
}

struct H2ConnConfig {
    target: String,
    host_rewrite: String,
    override_names_lower: HashSet<String>,
    configured_xff: bool,
    injectable_headers: Vec<(String, Vec<u8>)>,
    backend: Backend,
}

impl H2ConnConfig {
    fn new(
        target: String,
        host_rewrite: String,
        request_headers: HashMap<String, String>,
        backend: Backend,
    ) -> Self {
        let override_names_lower: HashSet<String> = request_headers
            .keys()
            .map(|k| k.to_ascii_lowercase())
            .collect();
        let configured_xff = override_names_lower.contains("x-forwarded-for");
        let mut injectable_headers = Vec::with_capacity(request_headers.len());
        for (k, v) in request_headers {
            if k.eq_ignore_ascii_case("host") || is_hop_by_hop(&k) {
                continue;
            }
            let trimmed = trim_ascii_ws(v.as_bytes());
            if trimmed.iter().any(|&b| b == b'\r' || b == b'\n') {
                continue;
            }
            injectable_headers.push((k, trimmed.to_vec()));
        }
        Self {
            target,
            host_rewrite,
            override_names_lower,
            configured_xff,
            injectable_headers,
            backend,
        }
    }
}

/// Shared plugin state across all inbound HTTP/2 connections for one
/// `https2http` or `https2https` listener.
pub(crate) struct H2PluginShared {
    cfg: Arc<H2ConnConfig>,
    pool: BackendPool,
}

impl H2PluginShared {
    pub(crate) fn new(
        target: String,
        host_rewrite: String,
        request_headers: HashMap<String, String>,
        backend: Backend,
    ) -> Self {
        Self {
            cfg: Arc::new(H2ConnConfig::new(
                target,
                host_rewrite,
                request_headers,
                backend,
            )),
            pool: BackendPool::new(),
        }
    }
}

/// Serve one inbound TLS connection whose ALPN negotiated `h2` using a plugin's
/// shared configuration and keep-alive backend pool.
pub(crate) async fn serve_h2_connection_shared<S>(
    stream: S,
    shared: Arc<H2PluginShared>,
    real_peer: std::net::IpAddr,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut connection: h2::server::Connection<S, Bytes> = match tokio::time::timeout(
        super::PLUGIN_HANDSHAKE_TIMEOUT,
        h2::server::Builder::new()
            // Deliberate per-connection cap — NOT a Go default (Go's
            // http.Server allows 250 concurrent streams; 100 is this plugin's
            // own bound on per-connection memory, matching the server-side
            // vhost h2c path).
            .max_concurrent_streams(100)
            // Go parity: the https2http/https2https plugins serve with net/http
            // (x/net/http2 defaultMaxHeaderListSize = 16 MiB), so legitimately
            // large header lists — big Cookie jars, JWTs — must not be rejected.
            .max_header_list_size(16 * 1024 * 1024)
            .initial_window_size(H2_STREAM_WINDOW_SIZE)
            .initial_connection_window_size(H2_CONN_WINDOW_SIZE)
            .max_frame_size(H2_MAX_FRAME_SIZE)
            .handshake(stream),
    )
    .await
    {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            debug!(error = %e, "https plugin h2 handshake failed");
            return;
        }
        Err(_elapsed) => {
            debug!("https plugin h2 handshake timed out");
            return;
        }
    };

    // Per-stream handlers, collected so they cannot outlive this h2
    // connection. Poll `streams.join_next()` alongside `connection.accept()`
    // so finished streams are reaped even while the keep-alive connection idles.
    let mut streams: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
    loop {
        let accepted = tokio::select! {
            res = connection.accept() => res,
            Some(_) = streams.join_next(), if !streams.is_empty() => continue,
        };
        match accepted {
            Some(Ok((request, respond))) => {
                let shared = Arc::clone(&shared);
                streams.spawn(async move {
                    if let Err(e) = handle_stream(request, respond, &shared, real_peer).await {
                        debug!(error = %e, "https plugin h2 stream error");
                    }
                });
                while streams.try_join_next().is_some() {}
            }
            Some(Err(e)) => {
                debug!(error = %e, "https plugin h2 connection error");
                break;
            }
            None => break,
        }
    }
    // Streams cannot outlive the connection (Go http.Server.Close() closes
    // active streams too): abort any still-running stream task — a stall
    // against the backend must not linger detached past the connection.
    streams.abort_all();
    while streams.join_next().await.is_some() {}
}

/// Serve one inbound TLS connection whose ALPN negotiated `h2`.
#[allow(dead_code)]
pub(crate) async fn serve_h2_connection<S>(
    stream: S,
    target: String,
    host_rewrite: String,
    request_headers: HashMap<String, String>,
    backend: Backend,
    real_peer: std::net::IpAddr,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let shared = Arc::new(H2PluginShared::new(
        target,
        host_rewrite,
        request_headers,
        backend,
    ));
    serve_h2_connection_shared(stream, shared, real_peer).await;
}

fn is_idempotent_method(method: &http::Method) -> bool {
    matches!(
        *method,
        http::Method::GET
            | http::Method::HEAD
            | http::Method::OPTIONS
            | http::Method::TRACE
            | http::Method::PUT
            | http::Method::DELETE
    )
}

async fn write_head_and_read_response(
    remote_r: &mut BackendRead,
    remote_w: &mut BackendWrite,
    head: &[u8],
) -> Result<(Vec<u8>, ParsedHead, bool), ReadHeadError> {
    // Still read from `remote_r` on write error so early backend rejections
    // (431/400) reach the client instead of being masked as 502 (matching Go
    // ReverseProxy); never pool a connection whose write or flush failed.
    let write_ok = if let Err(e) = remote_w.write_all(head).await {
        debug!(error = %e, "https plugin h2 head write failed; reading backend response");
        false
    } else {
        remote_w.flush().await.is_ok()
    };
    let (resp_head, parsed) = read_final_response_head(remote_r).await?;
    Ok((resp_head, parsed, write_ok))
}

fn parse_request_content_length(headers: &http::HeaderMap) -> Result<Option<u64>, ()> {
    let mut parsed: Option<u64> = None;
    for value in headers.get_all(http::header::CONTENT_LENGTH) {
        let trimmed = trim_ascii_ws(value.as_bytes());
        if trimmed.is_empty() || !trimmed.iter().all(|b| b.is_ascii_digit()) {
            return Err(());
        }
        let n = std::str::from_utf8(trimmed)
            .ok()
            .and_then(|s| s.parse::<i64>().ok())
            .ok_or(())? as u64;
        if let Some(prev) = parsed {
            if prev != n {
                return Err(());
            }
        } else {
            parsed = Some(n);
        }
    }
    Ok(parsed)
}

/// Handle one HTTP/2 stream: forward to the backend as plain HTTP/1.1 and
/// re-encode the backend's response (with chunked decoding) as h2 frames.
async fn handle_stream(
    request: http::Request<RecvStream>,
    respond: SendResponse<Bytes>,
    shared: &H2PluginShared,
    real_peer: std::net::IpAddr,
) -> Result<(), h2::Error> {
    let is_head = request.method() == http::Method::HEAD;
    let Ok(declared_length) = parse_request_content_length(request.headers()) else {
        debug!(target = %shared.cfg.target, "https plugin h2 invalid request content-length");
        return send_h2_error(respond, 400, &[], Bytes::new()).await;
    };
    let has_content_length = declared_length.is_some();
    let allow_pool = !request_wants_close(request.headers());
    let idempotent = is_idempotent_method(request.method());
    let head = build_http1_request_head(
        &request,
        &shared.cfg,
        real_peer,
        request.body().is_end_stream(),
    );

    // A refused/unreachable/timed-out backend answers 502 (Go ReverseProxy ErrorHandler).
    let (conn, from_pool) = match acquire_backend(shared).await {
        Ok(acquired) => acquired,
        Err(e) => {
            debug!(target = %shared.cfg.target, error = %e, "https plugin h2 backend connect failed");
            return send_h2_error(respond, 502, &[], Bytes::new()).await;
        }
    };
    let (mut remote_r, mut remote_w) = conn.into_split();

    let mut body = request.into_body();
    let end_stream = body.is_end_stream();

    // Fast path for normal bodyless requests (GET/HEAD/DELETE with modest
    // headers): write the head inline without spawning a task, keeping `remote_w`
    // open for HTTP/1.1 keep-alive pooling. Retry once on a fresh backend
    // connection if a pooled socket closed cleanly with 0 response bytes.
    if end_stream && head.len() <= INLINE_HEAD_WRITE_CAP {
        let (resp_head, parsed, write_ok) =
            match write_head_and_read_response(&mut remote_r, &mut remote_w, &head).await {
                Ok(ok) => ok,
                Err(ReadHeadError::EmptyClose) if from_pool && idempotent => {
                    drop((remote_r, remote_w));
                    let fresh = match connect_backend(&shared.cfg.backend).await {
                        Ok(c) => c,
                        Err(e) => {
                            debug!(
                                target = %shared.cfg.target,
                                error = %e,
                                "https plugin h2 pooled retry connect failed"
                            );
                            return send_h2_error(respond, 502, &[], Bytes::new()).await;
                        }
                    };
                    (remote_r, remote_w) = fresh.into_split();
                    match write_head_and_read_response(&mut remote_r, &mut remote_w, &head).await {
                        Ok(ok) => ok,
                        Err(_) => return send_h2_error(respond, 502, &[], Bytes::new()).await,
                    }
                }
                Err(_) => return send_h2_error(respond, 502, &[], Bytes::new()).await,
            };
        return forward_h2_response(
            remote_r,
            WriterSource::Inline(remote_w),
            respond,
            is_head,
            allow_pool && write_ok,
            &shared.pool,
            resp_head,
            parsed,
        )
        .await;
    }

    // Requests carrying a body (or a very large header block) run the write
    // direction on a separate task so a slow upload cannot deadlock an early
    // backend response. Guarded by `BodyTaskGuard` so cancelling `handle_stream`
    // (e.g. via `streams.abort_all()`) aborts `body_task` and drops `remote_w`.
    let upload_eof_seen = Arc::new(std::sync::atomic::AtomicBool::new(end_stream));
    let upload_eof_seen_task = Arc::clone(&upload_eof_seen);
    let body_guard = BodyTaskGuard {
        handle: Some(tokio::spawn(async move {
            if remote_w.write_all(&head).await.is_err() {
                return None;
            }
            let mut remaining = declared_length;
            let mut surplus_dropped = false;
            let mut chunk_buf: Vec<u8> = Vec::new();
            while let Some(res) = body.data().await {
                let Ok(data) = res else {
                    // Client reset/aborted the stream mid-upload: shut down the
                    // write half immediately (WriteHalf on TLS has no Drop
                    // shutdown) WITHOUT emitting `0\r\n\r\n`, so the backend sees
                    // premature EOF instead of stalling or treating a truncated
                    // upload as complete.
                    let _ = remote_w.shutdown().await;
                    return None;
                };
                let len = data.len();
                if !data.is_empty() {
                    let (next_remaining, n) = cap_chunk(len, remaining);
                    if n < len {
                        surplus_dropped = true;
                    }
                    if remaining.is_none() {
                        use std::io::Write;
                        const SIZE_BUF_LEN: usize = 16;
                        let mut size_buf = [0u8; SIZE_BUF_LEN];
                        let mut sink: &mut [u8] = &mut size_buf;
                        let _ = write!(sink, "{:X}\r\n", len);
                        let size_len = SIZE_BUF_LEN - sink.len();
                        if len <= MAX_CHUNK_SIZE {
                            chunk_buf.clear();
                            chunk_buf.reserve_exact(size_len + len + 2);
                            chunk_buf.extend_from_slice(&size_buf[..size_len]);
                            chunk_buf.extend_from_slice(&data);
                            chunk_buf.extend_from_slice(b"\r\n");
                            if remote_w.write_all(&chunk_buf).await.is_err() {
                                return None;
                            }
                        } else if remote_w.write_all(&size_buf[..size_len]).await.is_err()
                            || remote_w.write_all(&data).await.is_err()
                            || remote_w.write_all(b"\r\n").await.is_err()
                        {
                            return None;
                        }
                    } else if n > 0 && remote_w.write_all(&data[..n]).await.is_err() {
                        return None;
                    }
                    remaining = next_remaining;
                }
                let _ = body.flow_control().release_capacity(len);
            }
            upload_eof_seen_task.store(true, std::sync::atomic::Ordering::Release);
            if matches!(remaining, Some(rem) if rem > 0) {
                // Client closed stream short of declared Content-Length: signal EOF
                // to backend and never return this socket to the pool.
                let _ = remote_w.shutdown().await;
                return None;
            }
            if !has_content_length && !end_stream && remote_w.write_all(b"0\r\n\r\n").await.is_err()
            {
                return None;
            }
            if let Err(e) = remote_w.flush().await {
                tracing::debug!(error = %e, "plugin relay error: {}", e);
                return None;
            }
            if surplus_dropped {
                None
            } else {
                Some(remote_w)
            }
        })),
        upload_eof_seen,
    };

    let (resp_head, parsed) = match read_final_response_head(&mut remote_r).await {
        Ok(ok) => ok,
        Err(_) => return send_h2_error(respond, 502, &[], Bytes::new()).await,
    };
    forward_h2_response(
        remote_r,
        WriterSource::Task(body_guard),
        respond,
        is_head,
        allow_pool,
        &shared.pool,
        resp_head,
        parsed,
    )
    .await
}

async fn acquire_backend(shared: &H2PluginShared) -> std::io::Result<(BackendConn, bool)> {
    if let Some(conn) = shared.pool.take() {
        return Ok((conn, true));
    }
    connect_backend(&shared.cfg.backend)
        .await
        .map(|conn| (conn, false))
}

async fn connect_backend(backend: &Backend) -> std::io::Result<BackendConn> {
    match backend {
        Backend::Plain { host, port } => {
            let s = tokio::time::timeout(
                BACKEND_CONNECT_TIMEOUT,
                TcpStream::connect((host.as_str(), *port)),
            )
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "backend TCP connect timed out",
                )
            })??;
            set_nodelay(&s);
            Ok(BackendConn::Plain(s))
        }
        Backend::Tls {
            connector,
            host,
            port,
        } => {
            let deadline = tokio::time::Instant::now() + BACKEND_CONNECT_TIMEOUT;
            let tcp = tokio::time::timeout_at(deadline, TcpStream::connect((host.as_str(), *port)))
                .await
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "backend TCP connect timed out",
                    )
                })??;
            set_nodelay(&tcp);
            let server_name =
                rustls::pki_types::ServerName::try_from(host.clone()).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad backend hostname")
                })?;
            let tls = tokio::time::timeout_at(deadline, connector.connect(server_name, tcp))
                .await
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "backend TLS handshake timed out",
                    )
                })??;
            Ok(BackendConn::Tls(Box::new(tls)))
        }
    }
}

/// Bytes of one request-body chunk to forward to the backend, given the
/// remaining declared Content-Length. Surplus beyond the declared length is
/// dropped — Go's `http.Transport` body reader stops at the declared length,
/// so the surplus must not reach the HTTP/1.1 connection as a pipelined
/// request. Returns `(new remaining budget, bytes to write)`.
///
/// `None` remaining means the request had no Content-Length: the whole chunk
/// is forwarded (the caller applies chunked framing) and `None` is returned.
fn cap_chunk(len: usize, remaining: Option<u64>) -> (Option<u64>, usize) {
    match remaining {
        None => (None, len),
        Some(rem) if rem >= len as u64 => (Some(rem - len as u64), len),
        Some(rem) => (Some(0), rem as usize),
    }
}

/// Hop-by-hop headers dropped when converting between HTTP/1.1 and HTTP/2
/// (RFC 7540 §8.1.2.2 forbids them; Go's net/http drops them too). This is
/// Go httputil.hopHeaders' full list — proxy-authenticate, proxy-
/// authorization, te, and trailer were missing, so a backend's
/// Proxy-Authenticate challenge would have been forwarded to the h2 client
/// as a connection-scoped header, and a client's Proxy-Authorization would
/// have leaked to the backend.
fn is_hop_by_hop(name: &str) -> bool {
    match name.len() {
        2 => name.eq_ignore_ascii_case("te"),
        7 => name.eq_ignore_ascii_case("trailer") || name.eq_ignore_ascii_case("upgrade"),
        10 => name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("keep-alive"),
        16 => name.eq_ignore_ascii_case("proxy-connection"),
        17 => name.eq_ignore_ascii_case("transfer-encoding"),
        18 => name.eq_ignore_ascii_case("proxy-authenticate"),
        19 => name.eq_ignore_ascii_case("proxy-authorization"),
        _ => false,
    }
}

#[inline]
fn has_configured_override(override_names_lower: &HashSet<String>, name: &str) -> bool {
    if override_names_lower.is_empty() {
        return false;
    }
    if name.bytes().all(|b| !b.is_ascii_uppercase()) {
        override_names_lower.contains(name)
    } else {
        override_names_lower.contains(&name.to_ascii_lowercase())
    }
}

/// Re-encode an h2 request as an HTTP/1.1 request head with the plugin's
/// `request_headers` injected (Go `Header.Set` semantics: an existing header
/// with the same name is replaced) and `host_header_rewrite` applied.
///
/// The egress framing and hygiene follow Go `http.Transport`
/// (`transferWriter` + `Header.WriteSubset`): every forwarded value is
/// trimmed of ASCII SP/HTAB on both ends; a body without Content-Length is
/// forwarded with `Transfer-Encoding: chunked`, and its declared trailer keys
/// are re-announced on a canonical `Trailer:` line right after it; a
/// body-less request emits `Content-Length: 0` unless the method is GET or
/// HEAD, which omit the line (shouldSendContentLength, transfer.go:254-276).
///
/// Generic over the body so tests can drive it with a body-less request
/// (h2's `RecvStream` has no public constructor); `body_end_stream` is the
/// h2 end-stream flag the caller reads off the real stream.
fn build_http1_request_head<B>(
    request: &http::Request<B>,
    cfg: &H2ConnConfig,
    real_peer: std::net::IpAddr,
    body_end_stream: bool,
) -> Vec<u8> {
    let mut head = Vec::with_capacity(512);
    head.extend_from_slice(request.method().as_str().as_bytes());
    head.push(b' ');
    let target = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    head.extend_from_slice(target.as_bytes());
    head.extend_from_slice(b" HTTP/1.1\r\n");

    let configured_xff = cfg.configured_xff;
    let declared_content_length = parse_request_content_length(request.headers())
        .ok()
        .flatten();
    let has_content_length = declared_content_length.is_some();
    for (name, value) in request.headers() {
        let n = name.as_str();
        if is_hop_by_hop(n)
            || n.eq_ignore_ascii_case("host")
            || n.eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        // Skip headers that request_headers will override (Go Header.Set).
        if has_configured_override(&cfg.override_names_lower, n) {
            continue;
        }
        // X-Forwarded-For is re-emitted canonically below with the tunnel
        // peer appended (Go SetXForwarded semantics).
        if !configured_xff && n.eq_ignore_ascii_case("x-forwarded-for") {
            continue;
        }
        // Go's http.Transport writes every forwarded value through
        // textproto.TrimString (Request.write → Header.WriteSubset), so a
        // padded inbound value reaches the backend trimmed
        // (`x-pad:  abc ` → `X-Pad: abc`). Copied verbatim pre-round-18.
        // Header NAMES are still forwarded verbatim — name canonicalization
        // is a separate divergence, deliberately not part of this change.
        let value = trim_ascii_ws(value.as_bytes());
        // Guard against HTTP header injection via h2 header values — Go's
        // http.Transport rejects CR/LF in header values. (Trimming only
        // ASCII SP/HTAB cannot introduce one.)
        if value.iter().any(|&b| b == b'\r' || b == b'\n') {
            continue;
        }
        head.extend_from_slice(n.as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value);
        head.extend_from_slice(b"\r\n");
    }
    // Host: host_header_rewrite wins; "host" in request_headers is skipped
    // (Go's Header.Set cannot set Host — it is controlled by
    // hostHeaderRewrite or the original request); else the `:authority`.
    let host_value = if !cfg.host_rewrite.is_empty() {
        Some(cfg.host_rewrite.as_bytes())
    } else {
        request.uri().authority().map(|a| a.as_str().as_bytes())
    };
    if let Some(h) = host_value {
        head.extend_from_slice(b"Host: ");
        head.extend_from_slice(h);
        head.extend_from_slice(b"\r\n");
    }
    // Inject precompiled, pre-trimmed request headers (Go
    // rewriteHTTPPluginRequest + Header.WriteSubset TrimString).
    for (k, v) in &cfg.injectable_headers {
        head.extend_from_slice(k.as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(v);
        head.extend_from_slice(b"\r\n");
    }
    // Append the real tunnel peer to the client's X-Forwarded-For chain (Go
    // SetXForwarded: `strings.Join(prior, ", ") + ", " + clientIP`, the
    // prior chain being the SLICE of inbound row values) directly into `head`
    // without allocating `Vec<String>` or an intermediate joined `String`.
    // Skipped when a configured x-forwarded-for replaced the chain above.
    //
    // An EMPTY-value inbound row is a real (empty) chain element —
    // `strings.Join(["", peer], ", ")` is ", <peer>" with the leading comma —
    // while only the NO-row case emits the bare peer. Outer ASCII SP/HTAB on
    // the synthesized chain is trimmed in place (Go Header.WriteSubset
    // textproto.TrimString parity) while inner spacing before `, ` survives.
    if !configured_xff {
        use std::io::Write;
        head.extend_from_slice(b"X-Forwarded-For: ");
        let val_start = head.len();
        for row in request
            .headers()
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
        {
            head.extend_from_slice(row.as_bytes());
            head.extend_from_slice(b", ");
        }
        let _ = write!(&mut head, "{real_peer}");
        let lead_ws = head[val_start..]
            .iter()
            .take_while(|&&b| b == b' ' || b == b'\t')
            .count();
        if lead_ws > 0 {
            let new_len = head.len() - lead_ws;
            head.copy_within(val_start + lead_ws.., val_start);
            head.truncate(new_len);
        }
        while head.len() > val_start && matches!(head.last(), Some(b' ' | b'\t')) {
            head.pop();
        }
        head.extend_from_slice(b"\r\n");
    }
    if let Some(cl) = declared_content_length {
        use std::io::Write;
        let _ = write!(&mut head, "Content-Length: {cl}\r\n");
    } else if !has_content_length {
        // Go http.Transport egress framing (transferWriter): an open stream of
        // unknown length is chunked-framed; a body-less request emits
        // `Content-Length: 0` — except for GET and HEAD, which omit the line
        // entirely (shouldSendContentLength, transfer.go:254-276: a zero
        // length with identity coding is announced for POST/PUT/PATCH and for
        // every other method, but NOT for GET/HEAD).
        if body_end_stream {
            let m = request.method();
            if m != http::Method::GET && m != http::Method::HEAD {
                head.extend_from_slice(b"Content-Length: 0\r\n");
            }
        } else {
            head.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
            // Go transferWriter re-announces the trailer keys on the chunked
            // leg, immediately after the Transfer-Encoding line
            // (transfer.go:310-332). The inbound hop-by-hop `trailer`
            // declaration row is still dropped by the header loop above — the
            // canonical line emitted here is its only egress form. The
            // announcement is NEVER backed by values on the wire: Go's
            // Request.Clone gives the outgoing request a nil-valued Trailer
            // map (request.go:395), so the body ends with an EMPTY trailer
            // block (`0\r\n\r\n`) — exact Go parity, not a bug.
            if let Some(keys) = frp_core::textproto::go_trailer_announcement(
                request
                    .headers()
                    .get_all("trailer")
                    .iter()
                    .filter_map(|v| v.to_str().ok()),
            ) {
                head.extend_from_slice(b"Trailer: ");
                head.extend_from_slice(keys.as_bytes());
                head.extend_from_slice(b"\r\n");
            }
        }
    }
    if request_wants_close(request.headers()) {
        head.extend_from_slice(b"Connection: close\r\n\r\n");
    } else {
        head.extend_from_slice(b"\r\n");
    }
    head
}

fn header_has_token(value: &[u8], token: &[u8]) -> bool {
    value
        .split(|&b| b == b',')
        .any(|part| trim_ascii_ws(part).eq_ignore_ascii_case(token))
}

fn request_wants_close(headers: &http::HeaderMap) -> bool {
    headers
        .get_all(http::header::CONNECTION)
        .iter()
        .any(|v| header_has_token(v.as_bytes(), b"close"))
}

/// Send a body-less (or single-chunk) HTTP/2 error response.
async fn send_h2_error(
    mut respond: SendResponse<Bytes>,
    status: u16,
    extra: &[(&str, &str)],
    body: Bytes,
) -> Result<(), h2::Error> {
    let mut resp = http::Response::builder()
        .status(status)
        .body(())
        .expect("h2 plugin status code (502) is a valid HTTP status");
    for &(k, v) in extra {
        let name = http::header::HeaderName::from_bytes(k.as_bytes())
            .expect("h2 plugin extra header name must be valid");
        resp.headers_mut().insert(
            name,
            http::HeaderValue::from_str(v).expect("h2 plugin extra header value must be valid"),
        );
    }
    if body.is_empty() {
        respond.send_response(resp, true)?;
        return Ok(());
    }
    resp.headers_mut()
        .insert("content-type", http::HeaderValue::from_static("text/html"));
    let mut send = respond.send_response(resp, false)?;
    send_h2_data(&mut send, body, true).await
}

/// Read bytes until the end of the HTTP/1.1 response head, returning head +
/// any body bytes that arrived with it.
///
/// Head end follows Go `textproto` semantics (the engine behind
/// `http.ReadResponse`): each line ends at the next `\n` with ONE trailing
/// `\r` stripped, and the first empty line ends the head — so LF-only and
/// mixed-EOL backends are legal, not just `\r\n\r\n`.
///
/// `buf` seeds the read: after swallowing an interim 1xx head, the bytes
/// past ITS terminator may already hold the final head (or its body) and
/// must replay — the loop scans the seeded buffer before touching the
/// stream (mirror of frp-server vhost_h2c's `read_until_head_from`).
enum ReadHeadError {
    EmptyClose,
    Failed,
}

async fn read_until_head(
    r: &mut (impl AsyncRead + Unpin),
    mut buf: Vec<u8>,
) -> Result<Vec<u8>, ReadHeadError> {
    let mut tmp = [0u8; 4096];
    // Round-18 finding C2: the per-iteration `head_end` full-buffer rescan
    // is O(n²) for a head that arrives in many small chunks (each read
    // re-scans every byte of every earlier chunk; a drip-fed giant head
    // cost ~n²/2 comparisons). The incremental scanner is byte-identical
    // for the feed-until-`Some` pattern (same first-blank-line semantics
    // as `head_end`, frp-core textproto). `buf` is monotonic within this
    // function (seeded once, only extended), so one scanner created at
    // entry — its first feed scans the seed — is safe across reads.
    let mut scanner = frp_core::textproto::HeadEndScanner::new();
    loop {
        // Terminator scan before the cap check (round-16 readLimit model;
        // round-18 L1 precision): the cap fires when buf.len() > 1 MiB at
        // a feed-check with no terminator found, and reads are
        // 4096-quantized — a terminated head up to ~1 MiB always serves;
        // up to ~1 MiB + 4096 serves when the terminator tail arrives in
        // the single read that crosses 1 MiB; only an unterminated head
        // errors TooLarge.
        if scanner.feed(&buf).is_some() {
            return Ok(buf);
        }
        // Guard against a malicious backend with unbounded headers.
        if buf.len() > 1024 * 1024 {
            return Err(ReadHeadError::Failed);
        }
        let n = match r.read(&mut tmp).await {
            Ok(n) => n,
            Err(_) => {
                return Err(if buf.is_empty() {
                    ReadHeadError::EmptyClose
                } else {
                    ReadHeadError::Failed
                });
            }
        };
        if n == 0 {
            return Err(if buf.is_empty() {
                ReadHeadError::EmptyClose
            } else {
                ReadHeadError::Failed
            });
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// Parsed HTTP/1.1 response head.
struct ParsedHead {
    status: u16,
    headers: Vec<(http::HeaderName, http::HeaderValue)>,
    /// Validated Content-Length value (Go `parseContentLength`), carried out
    /// of the head parse because the stored header keeps trailing SP/HTAB
    /// (TrimLeft storage) — re-parsing the raw row would reject the legal
    /// padded form "5 " that this value was trimmed from.
    content_length: Option<u64>,
    /// Go `parseTransferEncoding` verdict (net/http/transfer.go): true only
    /// for EXACTLY one Transfer-Encoding row whose trimmed value
    /// EqualFolds "chunked". Carried out of the head parse so the body leg
    /// never re-derives the framing from the raw row (round-18 FIX 2) — a
    /// head whose TE shape Go refuses never reaches the body leg at all.
    chunked: bool,
    /// Whether the backend connection may be pooled after this response.
    keep_alive: bool,
    /// Offset into the original head buffer where the body begins.
    body_offset: usize,
}

fn trim_ascii_ws(mut b: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = b.split_first() {
        if first == b' ' || first == b'\t' {
            b = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = b.split_last() {
        if last == b' ' || last == b'\t' {
            b = rest;
        } else {
            break;
        }
    }
    b
}

fn parse_response_head(head: &[u8]) -> Option<ParsedHead> {
    // Head end under Go textproto semantics (same helper as read_until_head),
    // so LF-only / mixed-EOL backends parse instead of falling through to the
    // caller's malformed-head 502.
    let head_end = frp_core::textproto::head_end(head)?;
    let head_bytes = &head[..head_end];
    // Status line = first line under the same textproto rule: up to the next
    // `\n`, ONE trailing `\r` stripped.
    let first_nl = head_bytes.iter().position(|&b| b == b'\n')?;
    let mut status_line = &head_bytes[..first_nl];
    if status_line.last() == Some(&b'\r') {
        status_line = &status_line[..status_line.len() - 1];
    }
    let status_line = std::str::from_utf8(status_line).ok()?;
    // Go http.ReadResponse splits the status line at the FIRST literal
    // space (strings.Cut, response.go) — a tab-separated
    // "HTTP/1.1\t200 OK" keeps the tab inside the version token and fails
    // ParseHTTPVersion below. split(' ') + empty-skip mirrors that
    // (multi-space between version and code stays legal, like Go's
    // TrimLeft).
    let mut parts = status_line.split(' ');
    // Go http.ReadResponse gates (net/http/response.go): the version token
    // must pass ParseHTTPVersion's LENIENT shape — exact rows HTTP/1.0/1.1,
    // else exactly-8-char `HTTP/X.Y` single-digit tokens (HTTP/9.9 200
    // parses and forwards; round-18 M1: the round-7 "exact-match set"
    // reading was a Go-source misreading) — and the code token exactly 3
    // digits BEFORE conversion, so "HTTP/1.1 0200 OK" / "FOO 200 OK" are
    // malformed → 502, never forwarded.
    let version = parts.next()?;
    if !frp_core::textproto::is_valid_http_version(version) {
        return None;
    }
    let code_token = parts.find(|p| !p.is_empty())?;
    if code_token.len() != 3 || !code_token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let status: u16 = code_token.parse().ok()?;

    let mut headers: Vec<(http::HeaderName, http::HeaderValue)> = Vec::new();
    // Go textproto ReadMIMEHeader semantics (net/textproto/reader.go, the
    // engine behind ReadResponse) — round-18 M4: ANY malformed record
    // fails the WHOLE head (502), never a forwarded response missing rows.
    // The old code silently skipped rows whose name/value failed to
    // convert and re-split obs-fold lines into orphan "invalid names";
    // Go does neither. Per record, in Go order:
    //   - the block's first line must not start with SP/HTAB (initial-line
    //     error);
    //   - a record's first line must contain a colon
    //     (mustHaveFieldNameColon);
    //   - a line whose RAW first byte is SP/HTAB continues the OPEN record
    //     (readContinuedLineSlice): its both-trimmed content joins the
    //     value as ' ' + content — an all-whitespace fold contributes a
    //     bare ' ' (round-17 R1); a fold with no open record (block start
    //     only) is the initial-line error above;
    //   - the name is the bytes before the record's first colon: empty or
    //     containing any non-token byte fails (canonicalMIMEHeaderKey).
    //     Go tolerates SPACE-in-name stored uncanonicalized (issue 34540)
    //     — http::HeaderName cannot represent it, so frp-rs fails the head
    //     here (fail-closed 502 vs Go forwarding a wire-invalid name for
    //     the h2 peer to reject);
    //   - every value line is CTL-checked (validHeaderValueByte:
    //     VCHAR/SP/HTAB/obs-text only; CTL incl. DEL fails the head) — the
    //     check runs on the SP/HTAB-trimmed span, which is equivalent to
    //     Go's raw-span check because the trim removes only legal bytes;
    //   - the record's first line is end-trimmed and each fold is
    //     both-trimmed (Go trims every physical line); the stored value is
    //     the merged value with leading SP/HTAB stripped (readMIMEHeader
    //     TrimLeft) — trailing spaces survive, so "X: a" + " " folds
    //     store "a ".
    let mut record: Option<(&[u8], Cow<'_, [u8]>)> = None; // (name, value)
    for line in head_bytes[first_nl + 1..head_end].split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue; // head terminator (already cut by head_end)
        }
        if line[0] == b' ' || line[0] == b'\t' {
            // Continuation of the open record.
            let Some((_, value)) = record.as_mut() else {
                return None; // leading-space first line: Go initial-line error
            };
            let piece = trim_ascii_ws(line);
            if value_bytes_have_ctl(piece) {
                return None; // CTL byte in a folded value line
            }
            let owned = value.to_mut();
            owned.push(b' ');
            owned.extend_from_slice(piece);
            continue;
        }
        // New record: flush the completed one before opening the next.
        if let Some((name, value)) = record.take() {
            let Some((n, v)) = header_row(name, &value) else {
                return None; // unreachable: the gates below already passed
            };
            headers.push((n, v));
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return None; // colonless line: mustHaveFieldNameColon fails
        };
        let name = &line[..colon];
        if name.is_empty() || !name.iter().all(|&b| name_byte_ok(b)) {
            return None; // empty or non-token name: canonicalMIMEHeaderKey
        }
        // Raw value bytes run to the physical line's end; the record-level
        // end-trim (Go trims the whole first line) drops trailing SP/HTAB
        // before the merge, and leading SP/HTAB are stripped only at
        // storage (TrimLeft) — so the merged value below starts trimmed.
        let raw_value = trim_ascii_ws(&line[colon + 1..]);
        if value_bytes_have_ctl(raw_value) {
            return None; // CTL byte in a value: validHeaderValueByte fails
        }
        record = Some((name, Cow::Borrowed(raw_value)));
    }
    if let Some((name, value)) = record.take() {
        let Some((n, v)) = header_row(name, &value) else {
            return None; // unreachable: the gates above already passed
        };
        headers.push((n, v));
    }
    // Go fixLength parity (net/http/transfer.go — round-18 M2):
    // readTransfer runs on EVERY head ReadResponse draws (interim 1xx and
    // final alike), and two+ Content-Length rows whose TrimString'ed
    // values differ make it fail — the WHOLE head is malformed (502),
    // never a response whose copied rows disagree with the body count
    // that framed it (smuggling-adjacent). Identical values dedupe to ONE
    // row (Go Issue 16490: fixLength deletes the duplicates and re-adds
    // the first trimmed value). Stored values keep trailing spaces
    // (TrimLeft storage), so rows compare like textproto.TrimString —
    // SP/HTAB trimmed at both ends.
    let mut cl_row: Option<usize> = None;
    let mut i = 0;
    while i < headers.len() {
        if headers[i].0.as_str().eq_ignore_ascii_case("content-length") {
            match cl_row {
                None => cl_row = Some(i),
                Some(first) => {
                    if trim_ascii_ws(headers[first].1.as_bytes())
                        != trim_ascii_ws(headers[i].1.as_bytes())
                    {
                        return None; // conflicting duplicate Content-Length
                    }
                    headers.remove(i); // identical: keep the first row only
                    continue;
                }
            }
        }
        i += 1;
    }
    // The surviving row's TrimString'ed value must then satisfy
    // parseContentLength (Go net/http/transfer.go, mirroring the server twin
    // vhost_h2c.rs): non-empty, all-ASCII-digits, within 63 bits — a garbage
    // ("Content-Length: abc"), empty ("Content-Length:"), or overflowing
    // value fails readTransfer → the WHOLE head is malformed (502), never a
    // response whose body is read to EOF past a declared length. Padded
    // values ("5 ") are legal; the digit gate rejects sign prefixes ("+5")
    // the way Go's ParseUint does. The validated value rides out on
    // `ParsedHead` so the body leg consumes what was TrimString'ed here.
    let mut content_length: Option<u64> = None;
    if let Some(idx) = cl_row {
        // h2 value hygiene (round-18 follow-up, mirroring the server twin
        // vhost_h2c.rs): the stored row KEEPS its trailing SP/HTAB (TrimLeft
        // storage; an all-whitespace obs-fold appends a bare ' ', so
        // "Content-Length: 5\r\n \r\n" stores "5 "), and a field value with
        // leading/trailing whitespace must not reach the h2 HEADERS frame
        // (RFC 9113 §8.2.1) — the h2 client resets the stream with
        // PROTOCOL_ERROR at the head, so the body leg below never runs.
        // Normalize the row to exactly the bytes this gate validated, at the
        // one place that both trims the value and knows the row is a
        // Content-Length; the parsed count still rides out on `ParsedHead`.
        let trimmed = trim_ascii_ws(headers[idx].1.as_bytes());
        let parsed = std::str::from_utf8(trimmed).ok().and_then(|s| {
            if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
                s.parse::<i64>().ok()
            } else {
                None
            }
        });
        let Some(n) = parsed else {
            return None; // parseContentLength failure (Go ParseUint bitSize 63)
        };
        if trimmed.len() != headers[idx].1.len() {
            headers[idx].1 = http::HeaderValue::from_bytes(trimmed).ok()?;
        }
        content_length = Some(n as u64);
    }
    // Go parseTransferEncoding parity (net/http/transfer.go, round-18 FIX
    // 2): a missing row is not chunked; EXACTLY one row whose trimmed value
    // EqualFolds "chunked" wins chunked framing; ANY other shape — a
    // different coding ("gzip"), a list ("chunked, gzip"), or two rows —
    // fails readTransfer, so the WHOLE head is malformed (the caller's 502)
    // rather than a body Go refuses being chunk-decoded or read to EOF. The
    // Content-Length gates above run FIRST for the same reason Go validates
    // CL before the TE framing decision (a garbage CL under chunked still
    // fails the head — round-8 F9 for the request faces).
    let mut chunked = false;
    let mut te_rows = headers
        .iter()
        .filter(|(n, _)| n.as_str().eq_ignore_ascii_case("transfer-encoding"));
    if let Some((_, value)) = te_rows.next() {
        if te_rows.next().is_none()
            && trim_ascii_ws(value.as_bytes()).eq_ignore_ascii_case(b"chunked")
        {
            chunked = true;
        } else {
            return None; // unsupported / duplicated Transfer-Encoding
        }
    }
    let mut has_close = false;
    let mut has_keep_alive = false;
    for (name, val) in &headers {
        let key = name.as_str();
        if key.eq_ignore_ascii_case("connection") || key.eq_ignore_ascii_case("proxy-connection") {
            if header_has_token(val.as_bytes(), b"close") {
                has_close = true;
            }
            if header_has_token(val.as_bytes(), b"keep-alive") {
                has_keep_alive = true;
            }
        }
    }
    let keep_alive = if has_close {
        false
    } else if version.eq_ignore_ascii_case("HTTP/1.1") {
        true
    } else if version.eq_ignore_ascii_case("HTTP/1.0") {
        has_keep_alive
    } else {
        false
    };
    Some(ParsedHead {
        status,
        headers,
        content_length,
        chunked,
        keep_alive,
        body_offset: head_end,
    })
}

/// Convert one validated header record into a row. The name/value gates in
/// [`parse_response_head`] run first, so both conversions are total; a
/// failure here still fails the whole head (fail-closed, never a silently
/// dropped row).
fn header_row(name: &[u8], value: &[u8]) -> Option<(http::HeaderName, http::HeaderValue)> {
    Some((
        http::HeaderName::from_bytes(name).ok()?,
        http::HeaderValue::from_bytes(value).ok()?,
    ))
}

/// RFC 7230 token byte (Go `validHeaderFieldByte`, net/textproto/reader.go)
/// — the only byte set a header NAME may use.
fn name_byte_ok(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Go `validHeaderValueByte` parity (net/textproto/reader.go): a field
/// value may hold VCHAR (0x21-0x7E), SP, HTAB and obs-text (0x80-0xFF);
/// CTL bytes — 0x00-0x08, 0x0A-0x1F and DEL (0x7F) — fail ReadMIMEHeader.
fn value_bytes_have_ctl(b: &[u8]) -> bool {
    b.iter().any(|&c| (c < 0x20 && c != b'\t') || c == 0x7f)
}

/// First row matching `name` (case-insensitive). The production paths carry
/// the values they need out of [`parse_response_head`] (Content-Length,
/// `chunked`) instead of re-reading the rows, so this helper serves the
/// head-parse tests only.
#[cfg(test)]
fn header_value<'a>(
    headers: &'a [(http::HeaderName, http::HeaderValue)],
    name: &str,
) -> Option<&'a http::HeaderValue> {
    headers
        .iter()
        .find(|(n, _)| n.as_str().eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

fn parse_hex(b: &[u8]) -> std::io::Result<usize> {
    let s = std::str::from_utf8(b)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad chunk size"))?;
    let s = s.trim();
    // Go parseHexUint (net/http/transfer.go) accepts ONLY 0-9a-fA-F — a
    // leading '+' is "invalid byte in chunk length". Rust's from_str_radix
    // accepts "+5" for any radix; reject the '+' explicitly ('-' already
    // fails from_str_radix for radix 16). Twin of frp-server vhost_h2c.rs.
    if s.starts_with('+') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "bad chunk size",
        ));
    }
    usize::from_str_radix(s, 16)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad chunk size"))
}

/// Per-slice cap for streaming chunked and Content-Length bodies (64 KiB,
/// aligned with `H2_MAX_FRAME_SIZE`).
const MAX_CHUNK_SIZE: usize = 64 * 1024;
/// Minimum spare capacity retained in `BodyReader`'s `BytesMut` slab before
/// reserving a fresh 64 KiB chunk.
const BODY_MIN_RESERVE: usize = 16 * 1024;
/// Minimum slice size eligible for zero-copy `BytesMut::split_to().freeze()`.
/// Smaller chunks are copied out via `Bytes::copy_from_slice` + `advance()` so
/// tiny chunked frames cannot promote `BytesMut` to `KIND_ARC` and pin 64 KiB
/// slabs inside `h2`'s send queue.
const ZERO_COPY_MIN_BYTES: usize = 4096;

/// RAII guard that aborts a spawned `body_task` when dropped, preventing a
/// detached upload task from leaking backend TCP/TLS sockets if `handle_stream`
/// is cancelled (e.g. via `streams.abort_all()`).
struct BodyTaskGuard {
    handle: Option<tokio::task::JoinHandle<Option<BackendWrite>>>,
    upload_eof_seen: Arc<std::sync::atomic::AtomicBool>,
}

impl BodyTaskGuard {
    async fn finish(mut self, allow_wait: bool) -> Option<BackendWrite> {
        if !allow_wait {
            if let Some(h) = self.handle.take() {
                h.abort();
            }
            return None;
        }
        if !self
            .upload_eof_seen
            .load(std::sync::atomic::Ordering::Acquire)
        {
            let finished = self.handle.as_ref().is_some_and(|h| h.is_finished());
            if !finished {
                tokio::task::yield_now().await;
            }
            let ready_now = self
                .upload_eof_seen
                .load(std::sync::atomic::Ordering::Acquire)
                || self.handle.as_ref().is_some_and(|h| h.is_finished());
            if !ready_now {
                if let Some(h) = self.handle.take() {
                    h.abort();
                }
                return None;
            }
        }
        // Keep `self.handle` in place across the `.await` so cancelling `finish`
        // (e.g., via `streams.abort_all()`) still runs `Drop::abort` on it.
        let res = {
            let handle = self.handle.as_mut()?;
            tokio::time::timeout(Duration::from_millis(50), handle).await
        };
        match res {
            Ok(Ok(w)) => {
                self.handle = None;
                w
            }
            Ok(Err(_)) => {
                self.handle = None;
                None
            }
            Err(_) => {
                if let Some(h) = self.handle.take() {
                    h.abort();
                }
                None
            }
        }
    }
}

impl Drop for BodyTaskGuard {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            h.abort();
        }
    }
}

enum WriterSource {
    Inline(BackendWrite),
    Task(BodyTaskGuard),
}

async fn finish_and_maybe_pool(
    remote_r: BackendRead,
    writer: WriterSource,
    pool: &BackendPool,
    can_reuse: bool,
) {
    let maybe_w = match writer {
        WriterSource::Inline(w) => can_reuse.then_some(w),
        WriterSource::Task(guard) => guard.finish(can_reuse).await,
    };
    if can_reuse {
        if let Some(remote_w) = maybe_w {
            if let Some(conn) = BackendConn::reunite(remote_r, remote_w) {
                pool.put(conn);
            }
        }
    }
}

/// Send `data` on an HTTP/2 `SendStream` respecting peer flow-control capacity
/// (`reserve_capacity` + `poll_capacity`). Prevents unbounded buffering in
/// `h2`'s internal send queue when a fast local backend streams to a slow or
/// stalled remote HTTP/2 client.
async fn send_h2_data(
    send: &mut SendStream<Bytes>,
    mut data: Bytes,
    end_stream: bool,
) -> Result<(), h2::Error> {
    if data.is_empty() {
        if end_stream {
            send.send_data(Bytes::new(), true)?;
        }
        return Ok(());
    }
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let cap = loop {
            let c = send.capacity();
            if c > 0 {
                break c;
            }
            match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(c)) if c > 0 => break c,
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(e),
                None => return Err(h2::Error::from(h2::Reason::CANCEL)),
            }
        };
        let n = cap.min(data.len());
        let is_last = n == data.len();
        let piece = if is_last {
            std::mem::take(&mut data)
        } else {
            data.split_to(n)
        };
        send.send_data(piece, end_stream && is_last)?;
    }
    Ok(())
}

/// Incremental zero-copy response-body reader backed by `BytesMut`, seeded
/// with any body bytes that arrived alongside the response head.
struct BodyReader<'a, R: AsyncRead + Unpin> {
    inner: &'a mut R,
    buf: BytesMut,
}

impl<'a, R: AsyncRead + Unpin> BodyReader<'a, R> {
    fn new(inner: &'a mut R, initial: &[u8], capacity_hint: Option<u64>) -> Self {
        let cap = capacity_hint
            .map_or(MAX_CHUNK_SIZE, |cl| cl.min(MAX_CHUNK_SIZE as u64) as usize)
            .max(initial.len());
        let mut buf = BytesMut::with_capacity(cap);
        buf.extend_from_slice(initial);
        Self { inner, buf }
    }

    /// Read more bytes directly into `self.buf` via `read_buf`. Returns
    /// `Ok(false)` on EOF.
    async fn read_more(&mut self) -> std::io::Result<bool> {
        if self.buf.capacity() - self.buf.len() < BODY_MIN_RESERVE {
            self.buf.reserve(MAX_CHUNK_SIZE);
        }
        let n = self.inner.read_buf(&mut self.buf).await?;
        Ok(n > 0)
    }

    fn take_bytes(&mut self, take: usize) -> Bytes {
        if take >= ZERO_COPY_MIN_BYTES {
            self.buf.split_to(take).freeze()
        } else {
            let out = Bytes::copy_from_slice(&self.buf[..take]);
            self.buf.advance(take);
            out
        }
    }

    /// Take up to `max_len` bytes (zero-copy when `>= ZERO_COPY_MIN_BYTES`,
    /// copied otherwise so small chunks never pin a 64 KiB slab), refilling
    /// once if empty. Errors with `UnexpectedEof` on clean EOF.
    async fn take_chunk(&mut self, max_len: usize) -> std::io::Result<Bytes> {
        if self.buf.is_empty() && !self.read_more().await? {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof in response body",
            ));
        }
        let take = max_len.min(self.buf.len());
        Ok(self.take_bytes(take))
    }

    /// Take up to `max_len` bytes for EOF-delimited bodies, returning
    /// `Ok(None)` on clean EOF.
    async fn take_chunk_or_eof(&mut self, max_len: usize) -> std::io::Result<Option<Bytes>> {
        if self.buf.is_empty() && !self.read_more().await? {
            return Ok(None);
        }
        let take = max_len.min(self.buf.len());
        Ok(Some(self.take_bytes(take)))
    }

    /// Fill `out` completely from the buffered reader, failing with
    /// `UnexpectedEof` when the stream ends early.
    async fn fill_exact(&mut self, out: &mut [u8]) -> std::io::Result<()> {
        let mut filled = 0;
        while filled < out.len() {
            if self.buf.is_empty() && !self.read_more().await? {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "eof in response body",
                ));
            }
            let take = (out.len() - filled).min(self.buf.len());
            out[filled..filled + take].copy_from_slice(&self.buf[..take]);
            self.buf.advance(take);
            filled += take;
        }
        Ok(())
    }

    /// Read one CRLF (or LF) terminated line including its terminator in a
    /// single O(n) pass. Returns an owned `Vec<u8>` + `advance()` rather than
    /// `split_to().freeze()` so framing metadata never promotes `self.buf` to
    /// a shared `KIND_ARC` slab.
    ///
    /// A line exceeding [`super::CHUNK_LINE_MAX`] errors before refilling
    /// beyond the limit.
    async fn read_line(&mut self) -> std::io::Result<Vec<u8>> {
        let mut scanned = 0usize;
        loop {
            if let Some(rel) = self.buf[scanned..].iter().position(|&b| b == b'\n') {
                let end = scanned + rel + 1;
                if end > super::CHUNK_LINE_MAX {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "chunk line too long",
                    ));
                }
                let line = self.buf[..end].to_vec();
                self.buf.advance(end);
                return Ok(line);
            }
            scanned = self.buf.len();
            if scanned >= super::CHUNK_LINE_MAX {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "chunk line too long",
                ));
            }
            if !self.read_more().await? {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "eof in chunk line",
                ));
            }
        }
    }
}

fn is_blank_line(b: &[u8]) -> bool {
    b.iter().all(|&c| matches!(c, b'\r' | b'\n' | b' ' | b'\t'))
}

async fn stream_chunked_body(
    reader: &mut BodyReader<'_, impl AsyncRead + Unpin>,
    send: &mut SendStream<Bytes>,
) -> Result<bool, h2::Error> {
    loop {
        let line = match reader.read_line().await {
            Ok(l) => l,
            Err(_) => return abort_stream(send).await,
        };
        let mut line = line.as_slice();
        if line.ends_with(b"\r\n") {
            line = &line[..line.len() - 2];
        } else if line.ends_with(b"\n") {
            line = &line[..line.len() - 1];
        }
        let line = trim_ascii_ws(line);
        if line.is_empty() {
            continue;
        }
        // Drop chunk extensions ("size;ext=val").
        let size_part = line.split(|&b| b == b';').next().unwrap_or(line);
        let size = match parse_hex(trim_ascii_ws(size_part)) {
            Ok(s) => s,
            Err(_) => return abort_stream(send).await,
        };
        if size == 0 {
            loop {
                match reader.read_line().await {
                    Ok(t) if !is_blank_line(&t) => continue,
                    Ok(_) => return Ok(false),
                    Err(_) => return abort_stream(send).await,
                }
            }
        }
        let mut remaining = size;
        while remaining > 0 {
            let n = remaining.min(MAX_CHUNK_SIZE);
            let chunk = match reader.take_chunk(n).await {
                Ok(c) => c,
                Err(_) => return abort_stream(send).await, // chunk cut short
            };
            remaining -= chunk.len();
            send_h2_data(send, chunk, false).await?;
        }
        let mut terminator = [0u8; 2];
        match reader.fill_exact(&mut terminator).await {
            Ok(()) if terminator == *b"\r\n" => {}
            _ => return abort_stream(send).await, // missing/malformed trailing CRLF
        }
    }
}

/// Abort the response stream with INTERNAL_ERROR. Go ReverseProxy parity
/// for a backend body that died mid-response (round-18 M3): copyResponse
/// panics http.ErrAbortHandler on any mid-body error
/// (httputil/reverseproxy.go:537-543) and the net/http h2 server answers
/// that panic with RST_STREAM + ErrCodeInternal (h2_bundle.go
/// handlerPanicRST → WriteRSTStream). The abort makes the truncation
/// visible to the client as a stream error instead of a clean END_STREAM
/// that reads like a complete response. Returns the `Ok(true)` marker so
/// it can plug into the body-stream callers' error positions.
///
/// The response head must be on the wire BEFORE the reset: h2's `send_reset`
/// drops every frame still queued on the stream
/// (proto/streams/send.rs `clear_queue`, and the server side of a stream is
/// never `is_pending_open`), so a reset issued in the same poll as
/// `send_response` would make RST_STREAM the client's FIRST frame — the
/// already-valid response head (status included) is lost and the h2 client
/// errors on the response future instead of yielding the head and failing
/// only the body. Go writes the HEADERS first and resets after the
/// handler-panic (h2_bundle.go handlerPanicRST), so yield once to let the
/// connection task flush the queued HEADERS before queueing the reset.
async fn abort_stream(send: &mut SendStream<Bytes>) -> Result<bool, h2::Error> {
    tokio::task::yield_now().await;
    send.send_reset(h2::Reason::INTERNAL_ERROR);
    Ok(true)
}

/// Read and parse the final non-1xx HTTP/1.1 response head from `r`.
/// Swallows interim 1xx heads up to `INTERIM_HEAD_BUDGET` and rejects 101.
async fn read_final_response_head<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<(Vec<u8>, ParsedHead), ReadHeadError> {
    let mut seed: Vec<u8> = Vec::new();
    let mut interim_bytes: usize = 0;
    // Go's own budget shape (transport.go:2274 + 2486-2490): one
    // maxHeaderResponseSize (10 MiB) readLimit per RoundTrip, covering 1xx
    // and final heads together when no trace hook is set. frp-rs splits the
    // same magnitude — interim heads accumulate against this 10 MiB
    // budget, and the final head is bounded separately by read_until_head's
    // 1 MiB per-head cap — so no backend can make this h2 stream read more
    // than ~11 MiB of heads (Go: 10 MiB).
    const INTERIM_HEAD_BUDGET: usize = 10 * 1024 * 1024;
    loop {
        let carried = seed.len();
        let head = match read_until_head(r, seed).await {
            Ok(h) => h,
            Err(err) => {
                debug!("https plugin backend closed before response head, sending 502");
                return Err(if interim_bytes == 0 {
                    err
                } else {
                    ReadHeadError::Failed
                });
            }
        };
        let Some(parsed) = parse_response_head(&head) else {
            debug!("https plugin backend sent a malformed response head, sending 502");
            return Err(ReadHeadError::Failed);
        };
        if (100..=199).contains(&parsed.status) {
            if parsed.status == 101 {
                debug!(
                    "https plugin backend sent 101 Switching Protocols, sending 502 \
                     (h2 cannot represent a raw 101 upgrade)"
                );
                return Err(ReadHeadError::Failed);
            }
            interim_bytes += head.len() - carried;
            if interim_bytes > INTERIM_HEAD_BUDGET {
                debug!(
                    interim_bytes,
                    "https plugin backend exceeded the 10 MiB interim-1xx head budget, \
                     sending 502"
                );
                return Err(ReadHeadError::Failed);
            }
            debug!(
                status = parsed.status,
                "https plugin backend sent an interim 1xx, reading on to the final head"
            );
            // Bytes past the interim head's terminator may already hold the
            // final head — replay them (the seed's head_end scan must not
            // lose them).
            seed = head[parsed.body_offset..].to_vec();
            continue;
        }
        return Ok((head, parsed));
    }
}

enum StreamEnd {
    Aborted,
    HeadNoBody {
        respond: SendResponse<Bytes>,
        resp: Box<http::Response<()>>,
        reuse: bool,
    },
    BodyDone {
        send: SendStream<Bytes>,
        last_chunk: Bytes,
        reuse: bool,
    },
}

/// Forward a parsed HTTP/1.1 response head and body frames onto the HTTP/2
/// stream, returning before emitting the final `END_STREAM` so callers can
/// release the borrow on `r` and return clean connections to the pool first.
async fn stream_h2_response_body<R: AsyncRead + Unpin>(
    r: &mut R,
    mut respond: SendResponse<Bytes>,
    is_head: bool,
    head: Vec<u8>,
    parsed: ParsedHead,
) -> Result<StreamEnd, h2::Error> {
    let ParsedHead {
        status,
        headers,
        content_length,
        chunked,
        keep_alive,
        body_offset,
    } = parsed;

    let mut resp = http::Response::builder()
        .status(status)
        .body(())
        .map_err(|e| {
            debug!(
                error = %e,
                backend_status = status,
                "https plugin backend sent an invalid HTTP status code"
            );
            h2::Error::from(h2::Reason::INTERNAL_ERROR)
        })?;
    for (n, v) in headers {
        if is_hop_by_hop(n.as_str()) {
            continue;
        }
        resp.headers_mut().append(n, v);
    }

    if is_head || status == 204 || status == 304 {
        if status == 204 || status == 304 {
            resp.headers_mut().remove("content-length");
        }
        return Ok(StreamEnd::HeadNoBody {
            respond,
            resp: Box::new(resp),
            reuse: keep_alive && status >= 200 && head.len() == body_offset,
        });
    }
    if chunked {
        resp.headers_mut().remove("content-length");
    } else if content_length == Some(0) {
        return Ok(StreamEnd::HeadNoBody {
            respond,
            resp: Box::new(resp),
            reuse: keep_alive && status >= 200 && head.len() == body_offset,
        });
    }

    let mut send = respond.send_response(resp, false)?;
    let mut reader = BodyReader::new(
        r,
        &head[body_offset..],
        if chunked { None } else { content_length },
    );

    if chunked {
        if stream_chunked_body(&mut reader, &mut send).await? {
            return Ok(StreamEnd::Aborted); // truncated: stream reset, no clean end
        }
        let reuse = keep_alive && status >= 200 && reader.buf.is_empty();
        return Ok(StreamEnd::BodyDone {
            send,
            last_chunk: Bytes::new(),
            reuse,
        });
    }
    if let Some(mut remaining) = content_length {
        let mut last_chunk: Option<Bytes> = None;
        while remaining > 0 {
            let n = remaining.min(MAX_CHUNK_SIZE as u64) as usize;
            let chunk = match reader.take_chunk(n).await {
                Ok(c) => c,
                Err(_) => {
                    debug!(
                        "https plugin backend truncated a Content-Length-bounded body, \
                         resetting the stream"
                    );
                    abort_stream(&mut send).await?;
                    return Ok(StreamEnd::Aborted);
                }
            };
            remaining -= chunk.len() as u64;
            if remaining == 0 {
                last_chunk = Some(chunk);
                break;
            }
            send_h2_data(&mut send, chunk, false).await?;
        }
        let reuse = keep_alive && status >= 200 && reader.buf.is_empty();
        return Ok(StreamEnd::BodyDone {
            send,
            last_chunk: last_chunk.unwrap_or_default(),
            reuse,
        });
    }

    loop {
        match reader.take_chunk_or_eof(MAX_CHUNK_SIZE).await {
            Ok(Some(chunk)) => {
                send_h2_data(&mut send, chunk, false).await?;
            }
            Ok(None) => break,
            Err(_) => {
                debug!("https plugin backend body read error, resetting the stream");
                abort_stream(&mut send).await?;
                return Ok(StreamEnd::Aborted);
            }
        }
    }
    Ok(StreamEnd::BodyDone {
        send,
        last_chunk: Bytes::new(),
        reuse: false,
    })
}

/// Forward a parsed HTTP/1.1 backend response head + body as HTTP/2 frames,
/// returning clean keep-alive connections to `pool` before sending the final
/// HTTP/2 `END_STREAM`.
#[allow(clippy::too_many_arguments)]
async fn forward_h2_response(
    mut remote_r: BackendRead,
    writer: WriterSource,
    respond: SendResponse<Bytes>,
    is_head: bool,
    allow_pool: bool,
    pool: &BackendPool,
    head: Vec<u8>,
    parsed: ParsedHead,
) -> Result<(), h2::Error> {
    match stream_h2_response_body(&mut remote_r, respond, is_head, head, parsed).await? {
        StreamEnd::Aborted => {
            drop(writer);
            Ok(())
        }
        StreamEnd::HeadNoBody {
            mut respond,
            resp,
            reuse,
        } => {
            finish_and_maybe_pool(remote_r, writer, pool, allow_pool && reuse).await;
            respond.send_response(*resp, true)?;
            Ok(())
        }
        StreamEnd::BodyDone {
            mut send,
            last_chunk,
            reuse,
        } => {
            finish_and_maybe_pool(remote_r, writer, pool, allow_pool && reuse).await;
            send_h2_data(&mut send, last_chunk, true).await
        }
    }
}

#[cfg(test)]
async fn stream_h2_response<R: AsyncRead + Unpin>(
    r: &mut R,
    respond: SendResponse<Bytes>,
    is_head: bool,
) -> Result<(), h2::Error> {
    let (head, parsed) = match read_final_response_head(r).await {
        Ok(ok) => ok,
        Err(_) => return send_h2_error(respond, 502, &[], Bytes::new()).await,
    };
    match stream_h2_response_body(r, respond, is_head, head, parsed).await? {
        StreamEnd::Aborted => Ok(()),
        StreamEnd::HeadNoBody {
            mut respond, resp, ..
        } => {
            respond.send_response(*resp, true)?;
            Ok(())
        }
        StreamEnd::BodyDone {
            mut send,
            last_chunk,
            ..
        } => send_h2_data(&mut send, last_chunk, true).await,
    }
}

#[cfg(test)]
mod tests;
