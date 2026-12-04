//! HTTP/2 cleartext (h2c) support for the HTTP vhost listener.
//!
//! Go frp v0.70.1 serves HTTP vhosts with `net/http` `http.Server` configured
//! with `Protocols: HTTP1 + UnencryptedHTTP2` — an HTTP/2 prior-knowledge
//! client (binary frames after the 24-byte preface
//! `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`) is accepted on the same vhost port as
//! HTTP/1.1. The Go `httputil.ReverseProxy` then forwards to the provider as
//! **plain HTTP/1.1** on the work connection (even for inbound h2c), and
//! re-encodes the backend's HTTP/1.1 response (including chunked bodies and
//! the 504/404 error responses) as HTTP/2 frames back to the client.
//!
//! The byte-level vhost bridge in [`vhost.rs`] scans for a text `Host:` header
//! and cannot decode HTTP/2 frames, so this module implements the h2c path on
//! top of the `h2` crate (tokio's official HTTP/2 implementation; Go uses
//! net/http's built-in h2c, Rust has no std HTTP/2):
//!
//! 1. [`serve_h2c_request`] detects the preface in `vhost.rs`, replays the
//!    pre-read bytes through a [`PreReadStream`] and drives the `h2` server
//!    accept loop.
//! 2. Each stream is routed through the shared `resolve_vhost_request`
//!    (domain/wildcard/path + httpUser lookup, Basic Auth, host_header_rewrite,
//!    X-Forwarded-For / requestHeaders injection) — identical to HTTP/1.1.
//! 3. The h2 request is re-encoded as an HTTP/1.1 request head and handed to
//!    the existing `InternalMsg::ProxyUserConn` machinery (work-conn pool,
//!    encryption, compression, group LB) via an in-memory `tokio::io::duplex`
//!    pair carried as `IoStream::SshChannel` (a type-erased byte stream) — so
//!    the existing byte-level bridge forwards the request body to the provider
//!    and streams the backend response back with zero control-path changes.
//! 4. The backend HTTP/1.1 response is parsed here (status line + headers +
//!    optional chunked decoding) and re-encoded as HTTP/2 frames, including
//!    `504 Gateway Timeout` on `vhost_http_timeout` (response-header timeout,
//!    Go `ReverseProxy.ResponseHeaderTimeout` semantics).

use std::borrow::Cow;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use bytes::{Buf, Bytes, BytesMut};
use h2::server::SendResponse;
use h2::{RecvStream, SendStream};

use super::{resolve_vhost_route, VhostResolveError};
use crate::service::{AppState, InternalMsg};

/// Per-stream HTTP/2 receive window (1 MiB) for the public h2c vhost surface.
/// RFC 9113's 64 KiB default caps a 50 ms RTT link at ~1.3 MB/s; 1 MiB keeps
/// WAN streams moving while the 4 MiB connection window below bounds total
/// inbound buffering across up to 100 concurrent streams.
const H2C_STREAM_WINDOW_SIZE: u32 = 1024 * 1024;
/// Connection-wide HTTP/2 receive window (4 MiB) shared across all streams.
const H2C_CONN_WINDOW_SIZE: u32 = 4 * 1024 * 1024;
/// Max HTTP/2 DATA frame payload (64 KiB), aligned with frp-rs bridge/yamux
/// chunks (4× fewer frames than RFC 9113's 16 KiB minimum).
const H2C_MAX_FRAME_SIZE: u32 = 64 * 1024;
/// Duplex buffer size per direction bridging each h2c stream to the internal
/// work-conn relay (64 KiB matches `H2C_MAX_FRAME_SIZE` and bounds 100
/// concurrent streams to 12.8 MiB total across both directions instead of
/// 25.6 MiB).
const H2C_DUPLEX_BUF_SIZE: usize = 64 * 1024;

/// RAII guard that aborts a spawned helper task when dropped, preventing a
/// detached `body_task` from leaking its duplex/write handle if the parent
/// stream handler is cancelled before its explicit cleanup runs.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// HTTP/2 prior-knowledge connection preface (RFC 7540 §3.5). These binary
/// bytes carry no text `Host:` header, so `vhost.rs` dispatches connections
/// starting with them to [`serve_h2c_request`] instead of the byte-level
/// bridge.
pub(crate) const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Hop-by-hop headers dropped when converting between HTTP/1.1 and HTTP/2
/// (RFC 7540 §8.1.2.2 forbids the connection-specific fields of RFC 7230
/// §6.1; Go's net/http drops them too). The entries are Go
/// `httputil.hopHeaders`' full list and mirror the client twin
/// (frp-client/src/plugin/h2.rs `is_hop_by_hop`) exactly: the server twin
/// carried only the first five until the round-18 review, so a client's
/// `proxy-authorization` (Go's ReverseProxy removes it from `outreq.Header`
/// before the RoundTrip — httputil/reverseproxy.go `removeHopByHopHeaders`)
/// plus `proxy-authenticate` / `te` / `trailer` reached the provider
/// backend on the forwarded HTTP/1.1 head.
fn is_hop_by_hop(name: &str) -> bool {
    const HOP: [&str; 9] = [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ];
    HOP.iter().any(|h| name.eq_ignore_ascii_case(h))
}

/// A stream that replays already-consumed bytes before reading the underlying
/// transport. The vhost listener reads up to 4096 bytes (preface + SETTINGS +
/// possibly the first HEADERS frame) to detect h2c; the h2 handshake needs
/// those bytes replayed in order.
struct PreReadStream<S> {
    pre_read: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PreReadStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.pre_read.len() {
            let n = (self.pre_read.len() - self.pos).min(buf.remaining());
            buf.put_slice(&self.pre_read[self.pos..self.pos + n]);
            self.pos += n;
            if self.pos == self.pre_read.len() {
                // Release the pre-read allocation once drained so it does not
                // linger for the lifetime of a keep-alive h2c connection.
                self.pre_read = Vec::new();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PreReadStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Serve an HTTP/2 cleartext connection on the vhost port.
///
/// `pre_read` holds the bytes already consumed by the vhost listener (the
/// 24-byte preface plus any frames that arrived with it). They are replayed
/// into the `h2` server handshake; every inbound stream is then handled by
/// [`handle_stream`].
///
/// The handshake and the first accept are bounded by a single absolute
/// `vhost_http_timeout` deadline — the exact parallel of the HTTP/1.1 head
/// read at frp-server/src/vhost.rs:212-222 (same `<= 0 → 60s` Go floor, same
/// `Instant::now() + from_secs` idiom). An unauthenticated client that sends
/// the 24-byte preface and then goes silent must not park a task, an fd, and
/// — when `max_connections` is configured — a `conn_semaphore` permit (held
/// by `let _permit = permit;` in the spawned task at frp-server/src/vhost/https.rs:73) forever.
/// Only the pre-first-stream phase is bounded: once the first stream is
/// established, later accepts are deliberately NOT deadlined, since a
/// legitimately idle keep-alive h2c connection between requests is normal
/// (the HTTP/1.1 path likewise stops clocking the client once the head is in).
pub(crate) async fn serve_h2c_request<S>(
    stream: S,
    pre_read: Vec<u8>,
    state: Arc<AppState>,
    peer: std::net::SocketAddr,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    // Same absolute-deadline idiom as the HTTP/1.1 head read (frp-server/src/vhost.rs:212-
    // 222): the whole handshake must complete within vhost_http_timeout, not
    // a per-read timeout a drip-feeding client could stretch indefinitely.
    // `<= 0` floors at 60s (Go parity, shared clamp in vhost.rs).
    let timeout_secs = super::clamp_vhost_timeout(state.vhost_http_timeout);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    let io = PreReadStream {
        pre_read,
        pos: 0,
        inner: stream,
    };
    let mut connection: h2::server::Connection<PreReadStream<S>, Bytes> =
        match tokio::time::timeout_at(
            deadline,
            h2::server::Builder::new()
                // Bound concurrent streams like Go's http.Server (default 250) to
                // cap per-connection memory.
                .max_concurrent_streams(100)
                // Cap the header block at the same 4096-byte bound the HTTP/1.1
                // head path enforces (frp-server/src/vhost.rs:361, :376). h2's 16 MiB default
                // × 100 concurrent streams would otherwise leave an
                // unauthenticated client a ~1.6 GiB per-connection memory ceiling
                // to park on.
                .max_header_list_size(4096)
                .initial_window_size(H2C_STREAM_WINDOW_SIZE)
                .initial_connection_window_size(H2C_CONN_WINDOW_SIZE)
                .max_frame_size(H2C_MAX_FRAME_SIZE)
                .handshake(io),
        )
        .await
        {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                tracing::debug!(peer = %peer, error = %e, "h2c handshake failed from {}", peer);
                return;
            }
            Err(_elapsed) => {
                tracing::debug!(peer = %peer, "h2c handshake from {} timed out after {}s", peer, timeout_secs);
                return;
            }
        };

    // The first accept is bounded by the same absolute deadline: a client
    // that completes the handshake but never opens a stream is the
    // post-preface variant of the same attack and must also be released.
    // Subsequent accepts are NOT deadlined — an established h2c connection
    // idling between requests is legitimate and must be allowed to sit.
    let mut first = true;
    loop {
        let accepted = if first {
            first = false;
            match tokio::time::timeout_at(deadline, connection.accept()).await {
                Err(_elapsed) => {
                    tracing::debug!(peer = %peer, "h2c first stream from {} timed out after {}s", peer, timeout_secs);
                    return;
                }
                Ok(a) => a,
            }
        } else {
            connection.accept().await
        };
        match accepted {
            Some(Ok((request, respond))) => {
                let state = state.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_stream(request, respond, state, peer).await {
                        tracing::debug!(peer = %peer, error = %e, "h2c stream error from {}", peer);
                    }
                });
            }
            Some(Err(e)) => {
                tracing::debug!(peer = %peer, error = %e, "h2c connection error from {}", peer);
                break;
            }
            None => break,
        }
    }
}

/// Handle one HTTP/2 stream: route like an HTTP/1.1 vhost request, forward to
/// the provider as plain HTTP/1.1 on a work connection, and re-encode the
/// backend's HTTP/1.1 response (with chunked decoding) as HTTP/2 frames.
async fn handle_stream(
    request: http::Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    state: Arc<AppState>,
    peer: std::net::SocketAddr,
) -> Result<(), h2::Error> {
    // Route key from the HTTP/2 request (RFC 7540 §8.1.2.3): `:authority` is
    // the Host equivalent, `:path` carries the request-target. Routing uses
    // the path WITHOUT the query — Go routes on `req.URL.Path` (the h2 layer
    // is Go's http.Request, same URL.Path semantics as HTTP/1.1); the query
    // is still forwarded to the provider (build_http1_request_head keeps the
    // full path_and_query).
    let authority = request.uri().authority().map(|a| a.as_str()).unwrap_or("");
    let host = host_from_authority(authority);
    let path = request.uri().path();

    // HTTP/2 has no pseudo-header for auth; Go reads the request FORM
    // exactly like HTTP/1.1. Go's h2 server builds req.URL per
    // h2_bundle.go:6362-6430: CONNECT gets URL{Host: :authority}
    // (absolute-form); every other request gets url.ParseRequestURI(":path")
    // — URL.Host == "" for path-form targets (the normal h2 case; the
    // :scheme/:authority pseudo-headers do NOT feed the URL) and a real
    // host only when ":path" itself begins with "scheme://authority". Go
    // frp gates on `req.URL.Host != ""` (pkg/util/vhost/http.go:195, 232):
    // absolute-form reads `Proxy-Authorization` (answers 407), origin-form
    // reads `Authorization` (answers 401) — exactly like HTTP/1.1
    // origin-form. NOTE: `request.uri().scheme()` is NOT the signal — h2
    // 0.4.18's server keeps :scheme in the Uri whenever :authority is
    // present (server.rs convert_poll_message), so every normal request
    // would look absolute-form.
    let is_absolute_form = h2_request_is_absolute_form(&request);
    let (http_auth, route_user) = h2_select_auth(request.headers(), is_absolute_form);
    // CONNECT (RFC 7540 §8.3, :method CONNECT) forwards raw — no host
    // rewrite, no forwarded-header injection. Modeled on the HTTP/1.1
    // connectHandler (Go http.go:282-285), but note: Go's h2 ResponseWriter
    // implements no http.Hijacker (h2_bundle.go:4684 — "no plan for
    // StateHijacked"), so Go's connectHandler CANNOT run over h2 at all and
    // Go frp answers such a request 500 — this raw-CONNECT leg is a
    // Rust-only extension of the H1 behavior, not a Go-parity path
    // (round-13 review comment correction). http::Method equality is the
    // byte-exact "CONNECT" gate (Go http.MethodConnect). Hoisted so the
    // ProxyUserConn below carries the same verdict to the bridge's
    // injector gate.
    let is_connect = request.method() == http::Method::CONNECT;
    // Captured BEFORE `into_body()` below: a HEAD request's response never
    // carries a body no matter what the backend head declares — the relay
    // must end the h2 stream with the response head itself (FIX 1).
    let is_head = request.method() == http::Method::HEAD;
    tracing::debug!(host = %host, path = %path, peer = %peer, "HTTP VHost (h2c) request for '{}' path '{}' from {}", host, path, peer);

    // Re-encode as an HTTP/1.1 request head. Go's reverse proxy forwards to
    // the provider as plain HTTP/1.1 even when the inbound request is h2c.
    // `content_length` is the DECLARED body length (RFC 7540 §8.1.2.6
    // enforcement — see the body task below); an unparseable header value
    // degrades to "unknown" (the h2 library has already rejected invalid CL
    // frames at receipt, so this is unreachable in practice). The chunked
    // framing decision follows header PRESENCE, as before.
    let content_length: Option<u64> = request
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok());
    let has_content_length = request.headers().contains_key("content-length");

    let resolved = match resolve_vhost_route(
        &state,
        host,
        path,
        http_auth.as_ref(),
        route_user.as_deref(),
        peer,
        "HTTP",
        // Go checkRouteAuthByRequest's `req.URL.Host != ""` gate — decides
        // the 407-vs-401 response shape on auth failure below.
        is_absolute_form,
    )
    .await
    {
        Ok(r) => r,
        Err(VhostResolveError::Unauthorized { proxy_form: true }) => {
            // Absolute-form → Go checkRouteAuthByRequest answers 407 +
            // Proxy-Authenticate (http.go:272-274). The render is Go's
            // `http.Error` (ServeHTTP sets Proxy-Authenticate, then
            // http.Error(rw, http.StatusText(407), 407)): Content-Type
            // text/plain; charset=utf-8 + X-Content-Type-Options: nosniff +
            // the status text with a trailing newline as body — the h2
            // mirror of the HTTP/1.1 write_http_error_auth_response shape
            // (vhost.rs). `send_h2_error` only defaults to text/html when
            // the caller set no Content-Type (FIX 3).
            return send_h2_error(
                &mut respond,
                407,
                &[
                    ("proxy-authenticate", "Basic realm=\"Restricted\""),
                    ("content-type", "text/plain; charset=utf-8"),
                    ("x-content-type-options", "nosniff"),
                ],
                Bytes::from_static(b"Proxy Authentication Required\n"),
            )
            .await;
        }
        Err(VhostResolveError::Unauthorized { proxy_form: false }) => {
            // Origin-form → Go answers 401 + WWW-Authenticate
            // (http.go:275-277), same http.Error render.
            return send_h2_error(
                &mut respond,
                401,
                &[
                    ("www-authenticate", "Basic realm=\"Restricted\""),
                    ("content-type", "text/plain; charset=utf-8"),
                    ("x-content-type-options", "nosniff"),
                ],
                Bytes::from_static(b"Unauthorized\n"),
            )
            .await;
        }
        Err(VhostResolveError::NotFound) => {
            return send_h2_404(&mut respond, &state.custom_404_page).await;
        }
    };

    // Locate the control handler for the target run_id before encoding the
    // HTTP/1.1 request head (rejected/unreachable requests allocate nothing).
    let internal_tx = state
        .run_id_to_ctl_tx
        .get(&resolved.run_id)
        .map(|v| v.tx.clone());
    let Some(ctl_tx) = internal_tx else {
        tracing::warn!(host = %host, path = %path, "HTTP VHost (h2c) route for '{}' path '{}' found but control handler gone", host, path);
        // FIX 2: the backend connection cannot be established — the Go
        // vhost's ErrorHandler class for non-timeout transport errors is
        // 404 + the not-found page (pkg/util/vhost/http.go:128-138), the
        // same answer the HTTP/1.1 surface gives a control-gone route
        // (Go connectHandler CreateConnection errors write NotFoundResponse,
        // not 502).
        return send_h2_404(&mut respond, &state.custom_404_page).await;
    };

    let request_head = if is_connect {
        build_http1_request_head(&request)
    } else {
        let rewrite_host = (!resolved.route.host_header_rewrite.is_empty())
            .then_some(resolved.route.host_header_rewrite_sanitized.as_ref());
        build_h2c_http1_request_head(
            &request,
            rewrite_host,
            peer,
            authority,
            &resolved.route.compiled_headers,
        )
    };

    // Bridge the h2 stream to the byte-level work-conn machinery through an
    // in-memory duplex pair: the h2 request body is written into the client
    // end and the existing bridge forwards it to the provider; the backend
    // HTTP/1.1 response comes back on the same pair for parsing and h2
    // re-encoding. `IoStream::SshChannel` is a type-erased byte stream —
    // exactly what the bridge expects.
    let (client, control) = tokio::io::duplex(H2C_DUPLEX_BUF_SIZE);
    // send().await: backpressure is correct — a full control channel must
    // not silently drop a user connection (the HTTP/1.1 path uses the same
    // pattern). Bounded (frp-server/src/vhost.rs:729-735 parity): a control handler that
    // stops draining must not pin this task + fd + permit forever; after
    // CTL_SEND_TIMEOUT the send is abandoned and the h2 stream answers the
    // backend-unreachable 404 (FIX 2, see the timeout arm below).
    match tokio::time::timeout(
        crate::state::CTL_SEND_TIMEOUT,
        ctl_tx.send(InternalMsg::ProxyUserConn {
            proxy_name: resolved.proxy_name,
            user_conn: frp_core::transport::IoStream::SshChannel(Box::new(control)),
            pre_read: request_head,
            user_conn_permit: None,
            // Local sender — no group selection was done.
            group_selected: false,
            // vhost CONNECT tunnels raw — the bridge's injector must skip
            // them (Go connectHandler joins raw, ModifyResponse never runs).
            request_is_connect: is_connect,
        }),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            // Channel closed: control handler died between lookup and
            // dispatch — the backend connection can no longer be
            // established, so the Go ErrorHandler 404 class (FIX 2).
            tracing::warn!(host = %host, path = %path, "h2c route for '{}' path '{}' found but control channel closed", host, path);
            return send_h2_404(&mut respond, &state.custom_404_page).await;
        }
        Err(_elapsed) => {
            // CTL_SEND_TIMEOUT fired: the control handler stopped draining.
            // A local dispatch bound, NOT Go's response-head deadline — Go's
            // net.Error timeout 504 gate (http.go:131-133) applies only to
            // the reverse-proxy response-head wait, so this arm is the
            // backend-unreachable 404 class, like the other dispatch
            // failures (FIX 2).
            tracing::warn!(host = %host, path = %path, "h2c route for '{}' path '{}' found but control channel send timed out; answering 404", host, path);
            return send_h2_404(&mut respond, &state.custom_404_page).await;
        }
    }

    let mut body = request.into_body();
    let head_timeout = Some(std::time::Duration::from_secs(super::clamp_vhost_timeout(
        state.vhost_http_timeout,
    )));

    // Bodyless fast path (GET/HEAD/DELETE with END_STREAM on HEADERS): skip
    // `tokio::io::split` (`Arc<BiLock>`), `Arc<Notify>`, and spawning a
    // body-forwarder task; half-close the write side of `DuplexStream` inline
    // and stream the response directly from its read side.
    if body.is_end_stream() {
        let mut client = client;
        let _ = client.shutdown().await;
        return stream_h2_response(
            &mut client,
            &mut respond,
            head_timeout,
            is_head,
            &state.custom_404_page,
        )
        .await;
    }

    let (mut client_r, mut client_w) = tokio::io::split(client);

    // RFC 7540 §8.1.2.6: the request body must not extend beyond the
    // declared Content-Length. The h2 crate (0.4.18) DOES parse and enforce
    // inbound Content-Length itself — `recv.rs:185-193` fails the HEADERS
    // frame when the value does not parse (RST_STREAM PROTOCOL_ERROR at
    // HEADERS) and `recv.rs:707` resets the stream once the received DATA
    // total overruns the declared length — so the app-level counter below is
    // DEFENSE IN DEPTH, not the primary defense.
    //
    // `Notify` is deliberate over `oneshot`: the signal must fire ONLY on an
    // actual violation (see prior round-18 rationale).
    let excess = Arc::new(tokio::sync::Notify::new());
    let excess_body = excess.clone();

    // Forward the h2 request body to the provider. When the head carried no
    // Content-Length it was emitted with `Transfer-Encoding: chunked` (Go
    // http.Transport behavior for unknown-length bodies), so body bytes are
    // framed accordingly. Releasing the h2 flow-control capacity after each
    // write keeps backpressure end-to-end. Guarded by `AbortOnDrop` so task
    // cancellation cannot leave a detached task holding `client_w`.
    let _body_guard = AbortOnDrop(tokio::spawn(async move {
        let mut remaining = content_length;
        let mut chunk_buf: Vec<u8> = Vec::new();
        while let Some(res) = body.data().await {
            let Ok(data) = res else {
                // Client reset/aborted the stream mid-upload: half-close the
                // duplex write side immediately (WriteHalf has no Drop
                // shutdown) WITHOUT emitting `0\r\n\r\n`, so the backend sees
                // premature EOF instead of stalling or treating a truncated
                // upload as complete.
                let _ = client_w.shutdown().await;
                return;
            };
            if !data.is_empty() {
                if let Some(rem) = remaining {
                    if data.len() as u64 > rem {
                        // Excess body bytes beyond the declared Content-Length
                        // (RFC 7540 §8.1.2.6). Never forward them — they would
                        // arrive at the provider as a pipelined request.
                        excess_body.notify_one();
                        return;
                    }
                    remaining = Some(rem - data.len() as u64);
                }
                if has_content_length {
                    if client_w.write_all(&data).await.is_err() {
                        return;
                    }
                } else {
                    use std::io::Write;
                    const SIZE_BUF_LEN: usize = 16;
                    let mut size_buf = [0u8; SIZE_BUF_LEN];
                    let mut sink: &mut [u8] = &mut size_buf;
                    let _ = write!(sink, "{:X}\r\n", data.len());
                    let size_len = SIZE_BUF_LEN - sink.len();
                    if data.len() <= MAX_CHUNK_SIZE {
                        chunk_buf.clear();
                        chunk_buf.reserve_exact(size_len + data.len() + 2);
                        chunk_buf.extend_from_slice(&size_buf[..size_len]);
                        chunk_buf.extend_from_slice(&data);
                        chunk_buf.extend_from_slice(b"\r\n");
                        if client_w.write_all(&chunk_buf).await.is_err() {
                            return;
                        }
                    } else if client_w.write_all(&size_buf[..size_len]).await.is_err()
                        || client_w.write_all(&data).await.is_err()
                        || client_w.write_all(b"\r\n").await.is_err()
                    {
                        return;
                    }
                }
            }
            let _ = body.flow_control().release_capacity(data.len());
        }
        if !has_content_length {
            // Stream had an open body: terminate the chunked framing.
            let _ = client_w.write_all(b"0\r\n\r\n").await;
        }
        let _ = client_w.flush().await;
        let _ = client_w.shutdown().await;
    }));

    // `biased;`: if the backend completes AND the body exceeds simultaneously,
    // the protocol error wins — a declared Content-Length is a hard contract.
    tokio::select! {
        biased;
        _ = excess.notified() => {
            // Go's h2 server answers RST_STREAM PROTOCOL_ERROR when a DATA
            // frame exceeds the declared Content-Length. `_body_guard` aborts
            // `body_task` on return.
            respond.send_reset(h2::Reason::PROTOCOL_ERROR);
            Ok(())
        }
        r = stream_h2_response(
            &mut client_r,
            &mut respond,
            head_timeout,
            is_head,
            &state.custom_404_page,
        ) => r,
    }
}

/// Canonicalize an h2 `:authority` (Host equivalent) for routing — Go
/// `CanonicalHost` semantics (pkg/util/http/http.go:54-66), the same
/// `host[:port]` → host split the HTTP/1.1 Host-header path performs in
/// head.rs (`canonicalize_authority`). Implemented here directly (not
/// delegated) so the h2c side is self-contained on the SplitHostPort
/// parity details; both implementations follow the same Go spec and agree
/// on every input.
///
/// The Go `hasPort` gate: the port is split only when the value has exactly
/// one colon or is a bracketed form with `]:`. The port itself is never
/// digit-validated ("example.com:abc" → "example.com" — the numeric gate
/// exists only on the CONNECT request line via url.ParseRequestURI's
/// validOptionalPort). An EMPTY port is legal (net/ipsock.go:216
/// `port = hostport[i+1:]` unconditional) — "example.com:" → "example.com".
/// "example.com:8080:90" has two colons and is NOT a bracketed form, so Go
/// leaves it untouched (unroutable → 404) while a naive first-colon split
/// would route it to "example.com" and shadow a legitimate route.
fn host_from_authority(authority: &str) -> &str {
    let colons = authority.bytes().filter(|b| *b == b':').count();
    let hostname = if authority.starts_with('[') && authority.contains("]:") {
        // Go SplitHostPort bracket branch (net/ipsock.go:190-209): the
        // FIRST ']' must sit immediately before the LAST ':' — otherwise
        // the address errors ("too many colons", "missing port") and
        // CanonicalHost returns "" (unroutable), NOT the bare literal
        // ("[::1]:80:90" must not route as "::1"). The post-split guards
        // (ipsock.go:210-213) also reject a '[' inside the bracket host or
        // a stray ']' after the closing bracket.
        let end = authority.find(']').unwrap_or(0);
        let inner = &authority[1..end];
        let clean = !inner.contains('[') && !authority[end + 1..].contains(']');
        match authority.rfind(':') {
            Some(i) if end + 1 == i && clean => inner,
            _ => "",
        }
    } else if colons == 1 {
        // SplitHostPort host:port — the port may be empty (ipsock.go:216).
        // A '[' or ']' anywhere in a non-bracketed value is Go's
        // "unexpected '['/']' in address" error → "".
        if authority.contains(['[', ']']) {
            ""
        } else {
            let (h, _port) = authority.rsplit_once(':').unwrap_or((authority, ""));
            h
        }
    } else {
        // Portless hostname, bracketed IPv6 without "]:", or unbracketed
        // multi-colon — Go hasPort is false, the value is used as-is.
        authority
    };
    // Strip exactly one trailing dot (Go TrimSuffix — "example.com.."
    // stays unroutable). Lowercase is NOT applied here: the route lookup is
    // case-insensitive (vhost.rs get_locked), matching Go's CanonicalHost
    // while keeping the borrowed `&str`.
    hostname.strip_suffix('.').unwrap_or(hostname)
}

/// Re-encode an h2 request as an HTTP/1.1 request head. `:authority` becomes
/// `Host`, connection-specific / pseudo headers are dropped. A body without
/// Content-Length is forwarded with `Transfer-Encoding: chunked` (Go
/// http.Transport behavior for unknown-length bodies).
fn build_http1_request_head(request: &http::Request<RecvStream>) -> Vec<u8> {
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

    let has_content_length = request.headers().contains_key("content-length");
    for (name, value) in request.headers() {
        let n = name.as_str();
        if is_hop_by_hop(n) || n.eq_ignore_ascii_case("host") {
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
    if let Some(auth) = request.uri().authority() {
        head.extend_from_slice(b"Host: ");
        head.extend_from_slice(auth.as_str().as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    if !has_content_length {
        // Align with Go's http.Transport egress (transfer.go transferWriter):
        // an open stream of unknown length is chunked-framed; a request with
        // no body (h2 stream ended) emits `Content-Length: 0` — except for
        // GET and HEAD, which omit the line entirely
        // (`shouldSendContentLength`, transfer.go:254-276: a zero length with
        // identity coding is announced for POST/PUT/PATCH and for every other
        // method, but NOT for GET/HEAD, whose empty body needs no
        // description).
        if request.body().is_end_stream() {
            let m = request.method();
            if m != http::Method::GET && m != http::Method::HEAD {
                head.extend_from_slice(b"Content-Length: 0\r\n");
            }
        } else {
            head.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
            // Go transferWriter re-announces the trailer keys on the chunked
            // leg, immediately after the Transfer-Encoding line
            // (transfer.go:310-332). The inbound hop-by-hop `trailer`
            // declaration row is still dropped by the header loop above —
            // this canonical line is its only egress form. The announcement
            // is NEVER backed by values on the wire: Go's Request.Clone gives
            // the outgoing request a nil-valued Trailer map (request.go:395),
            // so the body ends with an EMPTY trailer block (`0\r\n\r\n`) —
            // exact Go parity, not a bug.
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
    head.extend_from_slice(b"\r\n");
    head
}

/// Re-encode a non-CONNECT h2 request directly into the final transformed
/// HTTP/1.1 request head in a single allocation (`host_header_rewrite`,
/// hop-by-hop removal, `X-Forwarded-*` injection, and precompiled
/// `requestHeaders`). Byte-for-byte equivalent to
/// `transform_non_connect_vhost_head(build_http1_request_head(request), ...)`.
fn build_h2c_http1_request_head(
    request: &http::Request<RecvStream>,
    rewrite_host: Option<&str>,
    peer: std::net::SocketAddr,
    x_forwarded_host: &str,
    compiled: &super::PrecompiledRequestHeaders,
) -> Vec<u8> {
    use std::io::Write;

    let mut head = Vec::with_capacity(
        512 + compiled.wire_block.len() + rewrite_host.map_or(0, str::len) + x_forwarded_host.len(),
    );
    head.extend_from_slice(request.method().as_str().as_bytes());
    head.push(b' ');
    let target = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    head.extend_from_slice(target.as_bytes());
    head.extend_from_slice(b" HTTP/1.1\r\n");

    let has_content_length = request.headers().contains_key("content-length");
    let mut existing_xff: Vec<u8> = Vec::new();
    for (name, value) in request.headers() {
        let n = name.as_str();
        if is_hop_by_hop(n) || n.eq_ignore_ascii_case("host") {
            continue;
        }
        let value = trim_ascii_ws(value.as_bytes());
        if value.iter().any(|&b| b == b'\r' || b == b'\n') {
            continue;
        }
        if compiled.matches_override_name(n) {
            continue;
        }
        if n.eq_ignore_ascii_case("x-forwarded-for") {
            existing_xff.extend_from_slice(value);
            existing_xff.extend_from_slice(b", ");
            continue;
        }
        if n.eq_ignore_ascii_case("x-forwarded-host")
            || n.eq_ignore_ascii_case("x-forwarded-proto")
            || n.eq_ignore_ascii_case("forwarded")
        {
            continue;
        }
        head.extend_from_slice(n.as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value);
        head.extend_from_slice(b"\r\n");
    }
    if let Some(auth) = request.uri().authority() {
        if !compiled.matches_override_name("host") {
            head.extend_from_slice(b"Host: ");
            head.extend_from_slice(rewrite_host.unwrap_or(auth.as_str()).as_bytes());
            head.extend_from_slice(b"\r\n");
        }
    }
    if !has_content_length {
        if request.body().is_end_stream() {
            let m = request.method();
            if m != http::Method::GET
                && m != http::Method::HEAD
                && !compiled.matches_override_name("content-length")
            {
                head.extend_from_slice(b"Content-Length: 0\r\n");
            }
        } else {
            if let Some(keys) = frp_core::textproto::go_trailer_announcement(
                request
                    .headers()
                    .get_all("trailer")
                    .iter()
                    .filter_map(|v| v.to_str().ok()),
            ) {
                if !compiled.matches_override_name("trailer") {
                    head.extend_from_slice(b"Trailer: ");
                    head.extend_from_slice(keys.as_bytes());
                    head.extend_from_slice(b"\r\n");
                }
            }
            if !compiled.matches_override_name("transfer-encoding") {
                head.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
            }
        }
    }
    if !compiled.overrides_xff {
        head.extend_from_slice(b"X-Forwarded-For: ");
        head.extend_from_slice(&existing_xff);
        let _ = write!(head, "{}\r\n", peer.ip());
    }
    if !compiled.overrides_xfh {
        head.extend_from_slice(b"X-Forwarded-Host: ");
        head.extend_from_slice(x_forwarded_host.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    if !compiled.overrides_xfp {
        head.extend_from_slice(b"X-Forwarded-Proto: http\r\n");
    }
    head.extend_from_slice(&compiled.wire_block);
    head.extend_from_slice(b"\r\n");
    head
}

/// Extract Basic Auth credentials from a named header of an h2 request
/// (HTTP/2 has no pseudo-header for auth). Go `checkRouteAuthByRequest`
/// reads `Proxy-Authorization` for absolute-form requests and
/// `Authorization` for origin-form; Go `getRequestRouteUser` additionally
/// falls back to `Authorization` for ROUTING when Proxy-Authorization is
/// absent. Both readers share this one parser, which mirrors Go
/// `httppkg.ParseBasicAuth` (pkg/util/http/http.go:81-97): the "Basic "
/// prefix is matched case-insensitively (`strings.EqualFold`) and the
/// base64 payload is NOT trimmed — Go's StdEncoding rejects any whitespace
/// in the payload (a trailing space is a decode error, not padding).
fn extract_basic_auth_header(
    headers: &http::HeaderMap,
    name: &'static str,
) -> Option<(String, String)> {
    let value = headers.get(name)?.to_str().ok()?;
    // Case-insensitive "Basic " prefix — strip_prefix is case-sensitive,
    // so "basic dXNl…" was wrongly rejected (Go EqualFold accepts it).
    // `get(..n)` not `value[..n]`: h2 field values may legally carry
    // obs-text bytes (RFC 7230 §3.2 — 0x80-0xFF), so to_str() can yield a
    // multibyte char straddling the fixed 6-byte cut → the slice would
    // panic (process abort under panic=abort) on ANY request carrying such
    // a header. get() returns None at a non-boundary cut (no match).
    const PREFIX: &str = "Basic ";
    if !value
        .get(..PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(PREFIX))
    {
        return None;
    }
    // Safe: the get(..6) match above guarantees byte 6 is a char boundary.
    let encoded = &value[PREFIX.len()..];
    // Deliberately NO trim: Go decodes the payload verbatim and its
    // StdEncoding rejects whitespace ("Basic  dXNl…" and "…c3Nz " fail in
    // Go; the old trim accepted both).
    let decoded = frp_core::base64::decode(encoded).ok()?;
    let creds = String::from_utf8(decoded).ok()?;
    let (user, pwd) = creds.split_once(':')?;
    Some((user.to_string(), pwd.to_string()))
}

/// Extract Basic Auth credentials from the `proxy-authorization` header.
fn extract_basic_auth_headers(headers: &http::HeaderMap) -> Option<(String, String)> {
    extract_basic_auth_header(headers, "proxy-authorization")
}

/// Go `checkRouteAuthByRequest` + `getRequestRouteUser`
/// (pkg/util/vhost/http.go:187-246) for h2 streams. Returns (credentials
/// for validation, routing-only username).
///
/// Absolute-form (`req.URL.Host != ""`): credentials come from
/// `Proxy-Authorization` ONLY (never `authorization`). Origin-form:
/// credentials come from `Authorization` (Basic) — exactly like HTTP/1.1
/// origin-form; `Proxy-Authorization` is entirely ignored.
///
/// Routing (Go getRequestRouteUser): on origin-form the Authorization
/// Basic username routes the request; on absolute-form a NON-EMPTY
/// Proxy-Authorization is parsed (malformed → "" empty user bucket, never
/// the Authorization username), while an ABSENT/empty one
/// (`Header.Get` == "" for both) falls back to the Authorization username
/// so the request still hits the matched per-user route and returns
/// 407 instead of 404. Auth validation deliberately does not share the
/// fallback — the returned credentials are the single validation source.
fn h2_select_auth(
    headers: &http::HeaderMap,
    is_absolute_form: bool,
) -> (Option<(String, String)>, Option<String>) {
    let http_auth = if is_absolute_form {
        extract_basic_auth_headers(headers)
    } else {
        extract_basic_auth_header(headers, "authorization")
    };
    let proxy_auth_present = headers
        .get("proxy-authorization")
        .is_some_and(|v| !v.is_empty());
    let route_user: Option<String> = if http_auth.is_none() {
        if is_absolute_form && proxy_auth_present {
            // Header present but unparseable — Go ParseBasicAuth fails →
            // empty user bucket (Some("") ≡ "", no Authorization fallback).
            Some(String::new())
        } else {
            // Go `req.BasicAuth()` user: origin-form always; absolute-form
            // only when Proxy-Authorization is absent/empty. A failed or
            // absent Authorization parse yields None ≡ Go's "" bucket.
            extract_basic_auth_header(headers, "authorization").map(|(u, _)| u)
        }
    } else {
        None
    };
    (http_auth, route_user)
}

/// Go-parity request-form gate for h2 streams: absolute-form ⟺
/// `req.URL.Host != ""` (pkg/util/vhost/http.go:195, 232), where Go's h2
/// server built the URL per h2_bundle.go:6362-6430 — CONNECT gets
/// URL{Host: :authority}, everything else gets url.ParseRequestURI(":path").
fn h2_request_is_absolute_form<B>(request: &http::Request<B>) -> bool {
    if request.method() == http::Method::CONNECT {
        // Go: URL{Host: :authority} — always absolute-form.
        return true;
    }
    // Non-CONNECT: the :scheme/:authority pseudo-headers do NOT feed the
    // URL (it is built from ":path" alone), so absolute-form requires
    // ":path" itself to parse as an absolute URI with a non-empty host.
    match request.uri().path_and_query() {
        Some(pq) => is_absolute_form_target(pq.as_str()),
        None => false,
    }
}

/// Go `url.ParseRequestURI(":path").Host != ""` — the non-CONNECT half of
/// the form gate. Host is set only when the target starts with
/// "scheme://authority" (a scheme parsed by getScheme — first char a
/// letter — then "://" before any path "/", then a NON-EMPTY authority;
/// "http:///x" has Host == ""). A "//host/path" network-path reference has
/// NO scheme and ParseRequestURI (viaRequest) leaves Host empty — it is
/// origin-form (go1.22 net/url/url.go: the authority branch requires a
/// scheme when viaRequest). Only the AUTH gate uses this — the routing
/// host always comes from `:authority`.
fn is_absolute_form_target(path_and_query: &str) -> bool {
    let Some(first) = path_and_query.as_bytes().first() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        // getScheme needs a letter first ("1a://x", "/foo:bar"). Go 400s
        // "1a://x" at ParseRequestURI; treating it as origin-form here
        // still routes on :authority with Authorization auth enforced, so
        // the outcome is a 401/404, never an auth bypass.
        return false;
    }
    let Some(colon) = path_and_query.find(':') else {
        return false;
    };
    let scheme = &path_and_query[..colon];
    if scheme.contains('/') || scheme.contains('?') {
        // The ':' sits after the first '/' or inside the query — a path.
        return false;
    }
    let after = &path_and_query[colon + 1..];
    if !after.starts_with("//") {
        // "http:opaque" → Go URL.Opaque, Host == "".
        return false;
    }
    // The authority must be non-empty ("http:///x" → Host == "").
    after[2..].split('/').next().is_some_and(|a| !a.is_empty())
}

/// Send a body-less (or single-chunk) HTTP/2 error response.
async fn send_h2_error(
    respond: &mut SendResponse<Bytes>,
    status: u16,
    extra: &[(&str, &str)],
    body: Bytes,
) -> Result<(), h2::Error> {
    let mut resp = match http::Response::builder().status(status).body(()) {
        Ok(resp) => resp,
        Err(_) => {
            // Callers pass internal constants, but an invalid status must not
            // panic the request-serving task; fall back to 500.
            tracing::warn!("invalid status code {status} for h2 error response, using 500");
            http::Response::builder()
                .status(http::StatusCode::INTERNAL_SERVER_ERROR)
                .body(())
                .expect("500 is a valid status code")
        }
    };
    for &(k, v) in extra {
        match (
            http::header::HeaderName::from_bytes(k.as_bytes()),
            http::HeaderValue::from_str(v),
        ) {
            (Ok(name), Ok(value)) => {
                resp.headers_mut().insert(name, value);
            }
            _ => {
                tracing::warn!("skipping invalid h2 error header {k:?}: {v:?}");
            }
        }
    }
    if body.is_empty() {
        respond.send_response(resp, true)?;
        return Ok(());
    }
    // FIX 3: default to text/html ONLY when the caller set no Content-Type.
    // The 404-page arms rely on this default (Go serves the not-found HTML
    // as text/html); the 401/407 arms pass Go's http.Error Content-Type
    // (text/plain; charset=utf-8) via `extra` and must not have it
    // overwritten. (Go's own default would sniff the page — the html
    // default keeps the byte shape deterministic.)
    if !resp.headers().contains_key("content-type") {
        resp.headers_mut()
            .insert("content-type", http::HeaderValue::from_static("text/html"));
    }
    let mut send = respond.send_response(resp, false)?;
    send_h2_data(&mut send, body, true).await
}

/// The 404 answer Go frp's vhost ErrorHandler gives every non-timeout
/// backend failure (pkg/util/vhost/http.go:128-138: `WriteHeader(404)` +
/// `Write(getNotFoundPageContent())`): the custom_404_page when configured,
/// else the builtin HTML — byte-for-byte the same body the HTTP/1.1
/// surface's `write_not_found_response` serves.
async fn send_h2_404(
    respond: &mut SendResponse<Bytes>,
    custom_404_page: &str,
) -> Result<(), h2::Error> {
    let body = h2c_not_found_body(custom_404_page);
    send_h2_error(respond, 404, &[], body).await
}

/// Body selection for the h2c 404 arms: `custom_404_page` when non-empty,
/// else the crate-wide builtin (frp-core's `GO_404_NOT_FOUND_BODY`, the
/// mirror of Go frp's builtin NotFound HTML). Empty-bodied 404s are a
/// divergence from the Go shape — every Go 404 carries the page.
fn h2c_not_found_body(custom_404_page: &str) -> Bytes {
    if custom_404_page.is_empty() {
        Bytes::from_static(frp_core::bridge::GO_404_NOT_FOUND_BODY.as_bytes())
    } else {
        Bytes::from(custom_404_page.to_owned())
    }
}

/// Read bytes until the end of the HTTP/1.1 response head, returning head +
/// any body bytes that arrived with it.
///
/// Head end follows Go `textproto` semantics (the engine behind
/// `http.ReadResponse`): each line ends at the next `\n` with ONE trailing
/// `\r` stripped, and the first empty line ends the head — so LF-only and
/// mixed-EOL backends are legal, not just `\r\n\r\n`.
/// Read until the end of an HTTP/1.1 response head, seeded with bytes
/// already read (a consumed interim 1xx head's leftover — the next head's
/// start, possibly already complete).
async fn read_until_head_from(
    r: &mut (impl AsyncRead + Unpin),
    mut buf: Vec<u8>,
) -> std::io::Result<Vec<u8>> {
    let mut tmp = [0u8; 4096];
    // Round-18 finding C2: the per-iteration `head_end` full-buffer rescan
    // is O(n²) for a head that arrives in many small chunks (each read
    // re-scans every byte of every earlier chunk). The incremental
    // scanner is byte-identical for the feed-until-`Some` pattern (same
    // first-blank-line semantics as `head_end`, frp-core textproto).
    // `buf` is monotonic within this function (seeded once, only
    // extended), so one scanner created at entry — its first feed scans
    // the seed — is safe across reads.
    let mut scanner = frp_core::textproto::HeadEndScanner::new();
    loop {
        // Terminator scan before the cap check (round-16 readLimit model;
        // round-18 L1 precision): the cap fires when buf.len() > 1 MiB at
        // a feed-check with no terminator found, and reads are
        // 4096-quantized — a terminated head up to ~1 MiB always serves;
        // up to ~1 MiB + 4096 serves when the terminator tail arrives in
        // the single read that crosses 1 MiB (chunk-quantized, not a hard
        // +4096 bound); a terminator beyond that errors TooLarge.
        if scanner.feed(&buf).is_some() {
            return Ok(buf);
        }
        // Guard against a malicious backend with unbounded headers.
        if buf.len() > 1024 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "response head exceeds 1 MiB",
            ));
        }
        let n = r.read(&mut tmp).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "connection closed before response head",
            ));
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
    /// padded form "5 " that this value was trimmed from, and an
    /// unparseable re-read degrades the body leg to read-to-EOF (which parks
    /// the stream on a backend that then holds the connection open). The
    /// client https2http twin carries the same value
    /// (frp-client/src/plugin/h2.rs `ParsedHead`).
    content_length: Option<u64>,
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
    // caller's malformed-head 404.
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
    // else exactly-8-char `HTTP/X.Y` single-digit tokens, so HTTP/9.9 200
    // parses and forwards (round-18 M1: the round-7 "exact-match set"
    // reading was a Go-source misreading) — and the code token exactly 3
    // digits BEFORE conversion, so "HTTP/1.1 0200 OK" / "FOO 200 OK" are
    // malformed → 404 (the ErrorHandler non-timeout class), never
    // forwarded.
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
    // engine behind ReadResponse) — round-18 M4 mirror of the client
    // https2http plugin fix (frp-client/src/plugin/h2.rs), applied to this
    // server h2c twin: ANY malformed record fails the WHOLE head (→ the
    // caller's 404 ErrorHandler arm), never a forwarded response missing
    // rows. The old code diverged in both directions: it trimmed every
    // line FIRST, so a legal obs-fold continuation (" two" under
    // "X-A: one") lost its leading space, read as a colonless new record,
    // and failed the whole head (404) where Go merges the fold and
    // forwards "one two"; and records whose name/value failed conversion
    // were silently dropped, forwarding the degraded head where Go fails
    // the whole read. Per record, in Go order:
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
    //     here (fail-closed 404 vs Go forwarding a wire-invalid name for
    //     the h2 peer to reject);
    //   - every value line is CTL-checked (validHeaderValueByte:
    //     VCHAR/SP/HTAB/obs-text only; CTL incl. DEL fails the head) — the
    //     check runs on the SP/HTAB-trimmed span, which is equivalent to
    //     Go's raw-span check because the trim removes only legal bytes;
    //     obs-text values are legal and now survive (the old from_str
    //     UTF-8 gate silently dropped those rows);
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
            let buf = value.to_mut();
            buf.push(b' ');
            buf.extend_from_slice(piece);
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
    // Go fixLength + parseContentLength parity (net/http/transfer.go —
    // round-18 M2 + deviation-3 mirrors of the client h2.rs fix):
    // readTransfer runs on EVERY head ReadResponse draws (interim 1xx and
    // final alike), and two+ Content-Length rows whose TrimString'ed
    // values differ make it fail — the WHOLE head is malformed (404),
    // never a response whose copied rows disagree with the body count
    // that framed it (smuggling-adjacent). Identical values dedupe to ONE
    // row (Go Issue 16490: fixLength deletes the duplicates and re-adds
    // the first trimmed value), so the h2 emission carries one row — the
    // copy loop below appends every parsed row verbatim, and two identical
    // CL rows would otherwise both reach the h2 client. Stored values keep
    // trailing spaces (TrimLeft storage), so rows compare like
    // textproto.TrimString — SP/HTAB trimmed at both ends. The surviving
    // row's TrimString'ed value must then satisfy parseContentLength:
    // non-empty, all-ASCII-digits, within 63 bits — a garbage
    // ("Content-Length: abc"), empty ("Content-Length:"), or overflowing
    // value fails readTransfer → the WHOLE head errors (the old code
    // forwarded the garbage row and read the body to EOF); padded values
    // ("5 ") are legal, and the validated count rides out on `ParsedHead`
    // so the body leg consumes what was TrimString'ed here — the stored row
    // keeps its trailing space (the all-whitespace obs-fold above appends a
    // bare ' '), so re-parsing the raw row in the body leg would reject a
    // value this gate just accepted (round-18 review fix, client twin
    // parity).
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
    let mut content_length: Option<u64> = None;
    if let Some(idx) = cl_row {
        // h2 value hygiene (round-18 follow-up): the stored row KEEPS its
        // trailing SP/HTAB (TrimLeft storage; an all-whitespace obs-fold
        // appends a bare ' ', so "Content-Length: 5\r\n \r\n" stores "5 "),
        // and a field value with leading/trailing whitespace must not reach
        // the h2 HEADERS frame (RFC 9113 §8.2.1) — the h2 client resets the
        // stream with PROTOCOL_ERROR at the head, so the body leg below never
        // runs. Normalize the row to exactly the bytes this gate validated,
        // at the one place that both trims the value and knows the row is a
        // Content-Length; the parsed count still rides out on `ParsedHead`.
        let raw = headers[idx].1.as_bytes();
        let trimmed = trim_ascii_ws(raw);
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
        if trimmed.len() != raw.len() {
            let normalized = http::HeaderValue::from_bytes(trimmed).ok()?;
            headers[idx].1 = normalized;
        }
        content_length = Some(n as u64);
    }
    Some(ParsedHead {
        status,
        headers,
        content_length,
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
    // fails from_str_radix for radix 16).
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
/// aligned with `H2C_MAX_FRAME_SIZE`).
const MAX_CHUNK_SIZE: usize = 64 * 1024;
/// Minimum spare capacity retained in `BodyReader`'s `BytesMut` slab before
/// reserving a fresh 64 KiB chunk.
const BODY_MIN_RESERVE: usize = 16 * 1024;
/// Minimum slice size eligible for zero-copy `BytesMut::split_to().freeze()`.
/// Smaller chunks are copied out via `Bytes::copy_from_slice` + `advance()` so
/// tiny chunked frames cannot promote `BytesMut` to `KIND_ARC` and pin 64 KiB
/// slabs inside `h2`'s send queue.
const ZERO_COPY_MIN_BYTES: usize = 4096;

/// Send `data` on an HTTP/2 `SendStream` respecting peer flow-control capacity
/// (`reserve_capacity` + `poll_capacity`). Without this, `h2::SendStream::send_data`
/// queues chunks unconditionally in memory even when the peer window is 0,
/// letting a fast backend OOM the server against a slow/stalled h2c client.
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
    /// once if the buffer is empty. Errors with `UnexpectedEof` on clean EOF.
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
    /// a shared `KIND_ARC` slab. A line longer than 64 KiB errors before
    /// refilling beyond the limit.
    async fn read_line(&mut self) -> std::io::Result<Vec<u8>> {
        let mut scanned = 0usize;
        loop {
            if let Some(rel) = self.buf[scanned..].iter().position(|&b| b == b'\n') {
                let end = scanned + rel + 1;
                if end > MAX_CHUNK_SIZE {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "chunk line exceeds 64 KiB",
                    ));
                }
                let line = self.buf[..end].to_vec();
                self.buf.advance(end);
                return Ok(line);
            }
            scanned = self.buf.len();
            if scanned >= MAX_CHUNK_SIZE {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "chunk line exceeds 64 KiB",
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

/// Abort the response stream with INTERNAL_ERROR — the server-side mirror
/// of the client plugin's `abort_stream` (frp-client/src/plugin/h2.rs,
/// round-18 M3): Go's ReverseProxy copyResponse panics http.ErrAbortHandler
/// on any mid-body error (httputil/reverseproxy.go) and the net/http h2
/// server answers that panic with RST_STREAM + ErrCodeInternal
/// (h2_bundle.go handlerPanicRST → WriteRSTStream). The abort makes a
/// backend body that died mid-response visible to the h2 client as a stream
/// error instead of a clean END_STREAM that reads like a complete response.
/// Returns `Ok(None)` — the caller treats None as "stream already reset, do
/// NOT write the clean END_STREAM".
///
/// The `yield_now` before the reset is load-bearing (round-18 follow-up;
/// Go orders the same way — HEADERS goes out before handlerPanicRST): the
/// response HEADERS frame is only QUEUED by `send_response`, and h2's
/// `send_reset` calls `clear_queue` unless the stream is locally
/// initiated and still `is_pending_open` — never true for this
/// server-side stream — so resetting in the same poll DROPS the queued
/// head and RST_STREAM becomes the client's first frame (the response head
/// never arrives, at all). One yield lets the connection task drain the
/// queue to the wire (it is woken by `queue_frame` and re-registered every
/// poll), then the reset follows the head.
async fn abort_stream(send: &mut SendStream<Bytes>) -> Result<Option<http::HeaderMap>, h2::Error> {
    tokio::task::yield_now().await;
    send.send_reset(h2::Reason::INTERNAL_ERROR);
    Ok(None)
}

/// Decode a chunked response body and stream it as HTTP/2 DATA frames,
/// returning the trailer section (RFC 7230 §4.1.2) the backend sent after
/// the terminating 0-chunk, if any.
///
/// `Ok(Some(trailers))` is a CLEAN end (empty map = no trailer section);
/// `Ok(None)` means the body was truncated and the stream was already reset
/// by [`abort_stream`] — the caller must not write END_STREAM. Every
/// mid-body error path aborts (round-18 M3 mirror): the old code returned an
/// empty trailer map on truncation and the caller ended the stream cleanly,
/// presenting a truncated body as complete — Go copyResponse aborts instead
/// (see [`abort_stream`]). That includes a MALFORMED chunk terminator, an
/// explicit framing error (Go chunkedReader: "malformed chunked encoding")
/// — the old code reset with CANCEL, which is the h2-layer fallback when a
/// SendResponse is dropped, not Go's handlerPanicRST code.
async fn stream_chunked_body(
    reader: &mut BodyReader<'_, impl AsyncRead + Unpin>,
    send: &mut SendStream<Bytes>,
) -> Result<Option<http::HeaderMap>, h2::Error> {
    loop {
        let line = match reader.read_line().await {
            Ok(l) => l,
            Err(_) => return abort_stream(send).await, // died mid-chunk-size-line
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
            Err(_) => return abort_stream(send).await, // malformed chunk size line
        };
        if size == 0 {
            // Trailer section: trailer fields run from after the terminating
            // 0-chunk to the final blank line (RFC 7230 §4.1.2). Audit
            // round 8 (G1): these used to be read and DISCARDED here while
            // the backend's `Trailer:` announce header was still forwarded
            // into the h2 response head (it is not hop-by-hop, so the head
            // loop keeps it) — the h2c client was PROMISED trailers that
            // never arrived and then got bare END_STREAM. Collect the
            // fields; the caller delivers them as h2 trailers before
            // END_STREAM. Go semantics (pkg/util/vhost/http.go —
            // httputil.ReverseProxy): what the chunked body carries is
            // delivered, announced or not; the `Trailer:` head field is the
            // pre-announce only.
            let mut trailers = http::HeaderMap::new();
            loop {
                let line = match reader.read_line().await {
                    Ok(l) if !is_blank_line(&l) => l,
                    Ok(_) => break, // blank line: trailer section done
                    Err(_) => return abort_stream(send).await, // died mid-trailer
                };
                let mut field = line.as_slice();
                if field.ends_with(b"\r\n") {
                    field = &field[..field.len() - 2];
                } else if field.ends_with(b"\n") {
                    field = &field[..field.len() - 1];
                }
                let field = trim_ascii_ws(field);
                let Some(colon) = field.iter().position(|&b| b == b':') else {
                    continue; // not a field line — ignored (tolerance as before)
                };
                // Same parse shape as parse_response_head (name and value
                // outer-trimmed; invalid names/values skipped so one hostile
                // field cannot kill delivery of the rest).
                let (Ok(name), Ok(value)) = (
                    http::HeaderName::from_bytes(trim_ascii_ws(&field[..colon])),
                    http::HeaderValue::from_bytes(trim_ascii_ws(&field[colon + 1..])),
                ) else {
                    continue;
                };
                if is_hop_by_hop(name.as_str()) {
                    // Connection-specific fields are forbidden in ANY h2
                    // HEADERS block (RFC 9113 §8.2.2 — the h2 encoder
                    // rejects them in trailers too).
                    continue;
                }
                // `append`, not `insert`: duplicate trailer names keep every
                // value, like the response-head forward loop.
                trailers.append(name, value);
            }
            return Ok(Some(trailers));
        }
        // Round 10 (MEDIUM): `size` comes from the backend's chunk-size
        // line — buffering it in one `read_exact(size)` allocates
        // attacker-influenced memory (a misbehaving backend or proxied
        // origin can emit an arbitrarily large chunk). Stream the chunk
        // in bounded slices via `BodyReader::take_chunk` (zero-copy `Bytes`
        // for slices >= `ZERO_COPY_MIN_BYTES`, copied for small slices so
        // tiny chunks cannot pin 64 KiB slabs).
        let mut remaining = size;
        while remaining > 0 {
            let n = remaining.min(MAX_CHUNK_SIZE);
            let chunk = match reader.take_chunk(n).await {
                Ok(c) => c,
                Err(_) => return abort_stream(send).await, // chunk data cut short
            };
            remaining -= chunk.len();
            send_h2_data(send, chunk, false).await?;
        }
        // Each chunk ends with CRLF (RFC 7230 §4.1); Go's chunkedReader
        // errors with "malformed chunked encoding" when the two bytes after
        // the chunk data are not CRLF. Verify instead of silently discarding
        // whatever two bytes arrived — mis-parsing the framing could let
        // garbage past as a chunk line, and a missing/malformed terminator
        // must not deliver a truncated 200. A missing terminator after
        // delivered chunk data is the same truncation as a mid-chunk EOF:
        // reset with INTERNAL_ERROR rather than deliver END_STREAM.
        let mut terminator = [0u8; 2];
        match reader.fill_exact(&mut terminator).await {
            Ok(()) if terminator == *b"\r\n" => {}
            _ => return abort_stream(send).await,
        }
    }
}

/// One response-head read bounded by an absolute deadline, continuing from
/// `seed` (bytes of a consumed interim head's leftover). Head-read failures
/// map to `HeadReadError`; the caller maps Closed → the Go ErrorHandler
/// non-timeout 404 and TimedOut → 504 (see `stream_h2_response` — the
/// ErrorHandler's net.Error Timeout gate, pkg/util/vhost/http.go:128-138).
enum HeadReadError {
    Closed,
    TimedOut,
}

async fn read_backend_head<R: AsyncRead + Unpin>(
    r: &mut R,
    seed: Vec<u8>,
    deadline: Option<tokio::time::Instant>,
) -> Result<Vec<u8>, HeadReadError> {
    match deadline {
        // timeout_at, not timeout: the caller arms ONE absolute deadline for
        // the whole response-head exchange, so each interim 1xx head consumed
        // along the way cannot restart the clock (round-13 review A3/C2).
        Some(deadline) => {
            match tokio::time::timeout_at(deadline, read_until_head_from(r, seed)).await {
                Ok(Ok(h)) => Ok(h),
                Ok(Err(_e)) => Err(HeadReadError::Closed),
                Err(_elapsed) => Err(HeadReadError::TimedOut),
            }
        }
        None => read_until_head_from(r, seed)
            .await
            .map_err(|_e| HeadReadError::Closed),
    }
}

/// Read the backend HTTP/1.1 response from `r`, send the HTTP/2 response head,
/// then stream the body (decoding chunked transfer-encoding) as HTTP/2 DATA
/// frames. When `head_timeout` is `Some`, the WHOLE response-head exchange is
/// bounded by one absolute deadline armed here at entry — interim 1xx heads
/// consumed before the final head (the loop below) do not restart the clock
/// (round-13 review A3/C2; without this, a backend answering `100` then
/// stalling parked the head read without bound, one fresh timeout per head).
/// On timeout a body-less `504 Gateway Timeout` is sent, mirroring the Go
/// vhost `ErrorHandler` mapping a `ResponseHeaderTimeout` to 504
/// (pkg/util/vhost/http.go:131-133, `net.Error` Timeout gate); every OTHER
/// backend failure — close before the head, malformed head, 101, invalid
/// status — answers `404` + the not-found page (FIX 2), the ErrorHandler's
/// non-timeout class, exactly as it does on Go frp's HTTP/1.1 vhost surface
/// (Go frp v0.71.0 serves h2c from the same net/http listener — module
/// doc above — and its ErrorHandler is transport-agnostic).
///
/// `is_head` marks a HEAD request: its response never carries a body, and
/// statuses 204/304 never do either (FIX 1 — see the tail of this fn).
/// `custom_404_page` is resolved lazily by [`send_h2_404`] only on error arms.
async fn stream_h2_response<R: AsyncRead + Unpin>(
    r: &mut R,
    respond: &mut SendResponse<Bytes>,
    head_timeout: Option<std::time::Duration>,
    is_head: bool,
    custom_404_page: &str,
) -> Result<(), h2::Error> {
    let deadline = head_timeout.map(|d| tokio::time::Instant::now() + d);
    let mut head = match read_backend_head(r, Vec::new(), deadline).await {
        Ok(h) => h,
        Err(HeadReadError::Closed) => {
            tracing::debug!("h2c backend closed before response head, sending 404");
            return send_h2_404(respond, custom_404_page).await;
        }
        Err(HeadReadError::TimedOut) => {
            tracing::debug!("h2c backend response-head timeout, sending 504");
            return send_h2_error(respond, 504, &[], Bytes::new()).await;
        }
    };
    let parsed = loop {
        let Some(parsed) = parse_response_head(&head) else {
            tracing::debug!("h2c backend sent a malformed response head, sending 404");
            return send_h2_404(respond, custom_404_page).await;
        };
        if (100..=199).contains(&parsed.status) {
            if parsed.status == 101 {
                tracing::debug!(
                    "h2c backend answered 101 Switching Protocols (unsupported over HTTP/2), sending 404"
                );
                return send_h2_404(respond, custom_404_page).await;
            }
            tracing::trace!("h2c consuming backend interim {} head", parsed.status);
            let seed = head[parsed.body_offset..].to_vec();
            head = match read_backend_head(r, seed, deadline).await {
                Ok(h) => h,
                Err(HeadReadError::Closed) => {
                    tracing::debug!("h2c backend closed between response heads, sending 404");
                    return send_h2_404(respond, custom_404_page).await;
                }
                Err(HeadReadError::TimedOut) => {
                    tracing::debug!("h2c backend response-head timeout, sending 504");
                    return send_h2_error(respond, 504, &[], Bytes::new()).await;
                }
            };
            continue;
        }
        break parsed;
    };
    let ParsedHead {
        status,
        headers,
        content_length,
        body_offset,
    } = parsed;

    let mut resp = match http::Response::builder().status(status).body(()) {
        Ok(resp) => resp,
        Err(_) => {
            tracing::debug!("h2c backend sent invalid status code {status}, sending 404");
            return send_h2_404(respond, custom_404_page).await;
        }
    };
    let chunked = header_value(&headers, "transfer-encoding").is_some_and(|v| {
        v.as_bytes()
            .windows(7)
            .any(|w| w.eq_ignore_ascii_case(b"chunked"))
    });
    for (n, v) in headers {
        if is_hop_by_hop(n.as_str()) && !n.as_str().eq_ignore_ascii_case("trailer") {
            continue;
        }
        resp.headers_mut().append(n, v);
    }

    if is_head || status == 204 || status == 304 {
        if status == 204 || status == 304 {
            resp.headers_mut().remove("content-length");
        }
        respond.send_response(resp, true)?;
        return Ok(());
    }
    if !chunked && content_length == Some(0) {
        respond.send_response(resp, true)?;
        return Ok(());
    }

    let mut send = respond.send_response(resp, false)?;
    let mut reader = BodyReader::new(
        r,
        &head[body_offset..],
        if chunked { None } else { content_length },
    );

    if chunked {
        match stream_chunked_body(&mut reader, &mut send).await? {
            None => return Ok(()),
            Some(trailers) => {
                if trailers.is_empty() {
                    send.send_data(Bytes::new(), true)?;
                } else {
                    send.send_trailers(trailers)?;
                }
            }
        }
        return Ok(());
    }
    if let Some(mut remaining) = content_length {
        while remaining > 0 {
            let n = remaining.min(MAX_CHUNK_SIZE as u64) as usize;
            let chunk = match reader.take_chunk(n).await {
                Ok(c) => c,
                Err(_) => {
                    tracing::debug!(
                        "h2c backend truncated a Content-Length-bounded body, resetting the stream"
                    );
                    return abort_stream(&mut send).await.map(|_| ());
                }
            };
            remaining -= chunk.len() as u64;
            send_h2_data(&mut send, chunk, remaining == 0).await?;
        }
        return Ok(());
    }
    loop {
        match reader.take_chunk_or_eof(MAX_CHUNK_SIZE).await {
            Ok(Some(chunk)) => {
                send_h2_data(&mut send, chunk, false).await?;
            }
            Ok(None) => break, // clean EOF: body complete
            Err(_) => {
                tracing::debug!("h2c backend body read error, resetting the stream");
                return abort_stream(&mut send).await.map(|_| ());
            }
        }
    }
    send.send_data(Bytes::new(), true)?;
    Ok(())
}

#[cfg(test)]
#[path = "vhost_h2c/tests.rs"]
mod tests;
