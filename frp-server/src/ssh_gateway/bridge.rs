//! Reverse-tunnel work-connection plumbing: the SSH-gateway background task
//! that turns `ReqWorkConn` signals into `forwarded-tcpip` channels, and the
//! pipe bridge that pumps data between the SSH channel and the control layer.
//!
//! Split out of `ssh_gateway.rs` as a pure text move; the parent re-imports
//! `handle_work_conn_requests` for its `auth_succeeded` arm.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use crate::service::AppState;

use super::session::ReverseChannels;

use super::WorkConnRequest;

/// Maximum bytes copied per `poll_write` / `poll_write_vectored` into one
/// outbound channel chunk (mirrors the legacy 64 KiB duplex capacity).
const SSH_REVERSE_MAX_WRITE: usize = 64 * 1024;

type ReserveFuture = Pin<
    Box<dyn Future<Output = Result<mpsc::OwnedPermit<Vec<u8>>, mpsc::error::SendError<()>>> + Send>,
>;

/// Channel-backed `AsyncRead + AsyncWrite` stream bridging a reverse-tunnel
/// work connection directly with a `russh` `forwarded-tcpip` channel without an
/// intermediate `tokio::io::duplex` copy task.
struct SshReverseStream {
    data_rx: mpsc::Receiver<Vec<u8>>,
    read_chunk: Vec<u8>,
    read_pos: usize,
    out_tx: Option<mpsc::Sender<Vec<u8>>>,
    reserve_fut: Option<ReserveFuture>,
    _drop_guard: tokio_util::sync::DropGuard,
}

impl SshReverseStream {
    fn new(
        data_rx: mpsc::Receiver<Vec<u8>>,
        out_tx: mpsc::Sender<Vec<u8>>,
        drop_guard: tokio_util::sync::DropGuard,
    ) -> Self {
        Self {
            data_rx,
            read_chunk: Vec::new(),
            read_pos: 0,
            out_tx: Some(out_tx),
            reserve_fut: None,
            _drop_guard: drop_guard,
        }
    }

    fn poll_permit(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<mpsc::OwnedPermit<Vec<u8>>>> {
        if self.reserve_fut.is_none() {
            let Some(ref tx) = self.out_tx else {
                return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
            };
            match tx.clone().try_reserve_owned() {
                Ok(permit) => return Poll::Ready(Ok(permit)),
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.reserve_fut = Some(Box::pin(tx.clone().reserve_owned()));
                }
            }
        }
        let fut = self
            .reserve_fut
            .as_mut()
            .expect("reserve_fut populated when Pending");
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(permit)) => {
                self.reserve_fut = None;
                Poll::Ready(Ok(permit))
            }
            Poll::Ready(Err(_)) => {
                self.reserve_fut = None;
                Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
            }
        }
    }
}

impl AsyncRead for SshReverseStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.read_pos >= self.read_chunk.len() {
            match std::task::ready!(self.data_rx.poll_recv(cx)) {
                None => return Poll::Ready(Ok(())),
                Some(chunk) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    self.read_chunk = chunk;
                    self.read_pos = 0;
                    break;
                }
            }
        }
        let avail = &self.read_chunk[self.read_pos..];
        let n = avail.len().min(buf.remaining());
        buf.put_slice(&avail[..n]);
        self.read_pos += n;
        if self.read_pos >= self.read_chunk.len() {
            self.read_pos = 0;
            if self.read_chunk.capacity() > SSH_REVERSE_MAX_WRITE {
                self.read_chunk = Vec::new();
            } else {
                self.read_chunk.clear();
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for SshReverseStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let permit = std::task::ready!(self.poll_permit(cx))?;
        let n = buf.len().min(SSH_REVERSE_MAX_WRITE);
        permit.send(buf[..n].to_vec());
        Poll::Ready(Ok(n))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let total: usize = bufs.iter().map(|b| b.len()).sum();
        if total == 0 {
            return Poll::Ready(Ok(0));
        }
        let permit = std::task::ready!(self.poll_permit(cx))?;
        let cap = total.min(SSH_REVERSE_MAX_WRITE);
        let mut chunk = Vec::with_capacity(cap);
        for slice in bufs {
            let rem = cap - chunk.len();
            if rem == 0 {
                break;
            }
            let take = slice.len().min(rem);
            chunk.extend_from_slice(&slice[..take]);
        }
        let written = chunk.len();
        permit.send(chunk);
        Poll::Ready(Ok(written))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.out_tx.is_none() {
            Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.reserve_fut = None;
        self.out_tx = None;
        Poll::Ready(Ok(()))
    }
}

/// Sink abstraction for outbound SSH channel writes so tests can drive the
/// exact `StartWorkConn`-stripping pump without a live `russh` handle.
trait SshChannelSink {
    fn channel_id(&self) -> &dyn std::fmt::Debug;
    fn send_data(&mut self, data: Vec<u8>) -> impl Future<Output = Result<(), ()>> + Send;
    fn send_eof(&mut self) -> impl Future<Output = ()> + Send;
}

impl SshChannelSink for (russh::server::Handle, russh::ChannelId) {
    fn channel_id(&self) -> &dyn std::fmt::Debug {
        &self.1
    }

    async fn send_data(&mut self, data: Vec<u8>) -> Result<(), ()> {
        self.0.data(self.1, data).await.map_err(|_| ())
    }

    async fn send_eof(&mut self) {
        let _ = self.0.eof(self.1).await;
    }
}

/// Background task: receives WorkConnRequest signals from VirtualControl
/// (which intercepted ReqWorkConn from the control handler). For each request,
/// opens a `forwarded-tcpip` channel back to the SSH client (Go frp's
/// virtual-client pipeConnector semantics), hands a direct channel-backed
/// stream to the control layer as a work conn, and pumps outbound chunks to
/// the SSH channel.
pub(super) async fn handle_work_conn_requests(
    mut work_rx: mpsc::Receiver<WorkConnRequest>,
    run_id: String,
    handle: russh::server::Handle,
    state: Arc<AppState>,
    reverse_forward: Arc<std::sync::Mutex<Option<(String, u32)>>>,
    reverse: ReverseChannels,
    control_exit: tokio_util::sync::CancellationToken,
) {
    loop {
        // Race the recv against the session's control-exit token: when the
        // virtual control handler exits, the session is being torn down —
        // stop accepting work-conn requests instead of silently dropping
        // them (no control handler remains to deliver them to).
        let req = tokio::select! {
            biased;
            _ = control_exit.cancelled() => {
                tracing::debug!(
                    run_id = %run_id,
                    "SSH session {} work-connection handler exiting on control exit",
                    run_id
                );
                break;
            }
            req = work_rx.recv() => req,
        };
        let Some(_req) = req else {
            break;
        };
        let Some((addr, port)) = reverse_forward
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        else {
            tracing::warn!(
                run_id = %run_id,
                "SSH work conn requested but no -R tcpip-forward registered; dropping"
            );
            continue;
        };

        // Open the forwarded-tcpip channel (server-initiated). The payload
        // carries the recorded -R address (Go server.go semantics). The peer
        // can end the channel as soon as it accepts it — before the id below
        // exists — so bracket the open: `ReverseChannels::end` remembers an
        // end that overtakes `register` instead of losing it.
        reverse.begin_open();
        let channel = match handle
            .channel_open_forwarded_tcpip(&addr, port, &addr, port)
            .await
        {
            Ok(ch) => ch,
            Err(e) => {
                reverse.finish_open();
                tracing::warn!(
                    run_id = %run_id,
                    error = %e,
                    "SSH: failed to open forwarded-tcpip channel for {}:{}: {}",
                    addr,
                    port,
                    e
                );
                continue;
            }
        };
        let channel_id = channel.id();

        // Register the data route (SSH client → SshReverseStream read half).
        // Bounded: backpressure via the SSH data callback above.
        let (data_tx, data_rx) = mpsc::channel::<Vec<u8>>(64);
        reverse.register(channel_id, data_tx);
        reverse.finish_open();

        let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(64);
        let stream_dropped = tokio_util::sync::CancellationToken::new();

        let ctl_tx = state.run_id_to_ctl_tx.get(&run_id).map(|c| c.tx.clone());
        let Some(tx) = ctl_tx else {
            tracing::warn!(run_id = %run_id, "SSH: control handler gone; dropping work conn");
            let _ = handle.close(channel_id).await;
            reverse.discard(channel_id);
            continue;
        };
        let work_io = frp_core::transport::IoStream::SshChannel(Box::new(SshReverseStream::new(
            data_rx,
            out_tx,
            stream_dropped.clone().drop_guard(),
        )));
        if tx
            .send(crate::service::InternalMsg::NewWorkConn(work_io))
            .await
            .is_err()
        {
            tracing::debug!(run_id = %run_id, "SSH: control gone while delivering work conn");
            let _ = handle.close(channel_id).await;
            reverse.discard(channel_id);
            continue;
        }

        let reg = reverse.clone();
        let handle2 = handle.clone();
        tokio::spawn(async move {
            let clean = pump_ssh_outbound(out_rx, handle2.clone(), channel_id).await;
            if clean {
                // Keep the SSH channel open until `SshReverseStream` drops (for
                // example when the bridge finishes draining inbound SSH data after
                // outbound half-close via `poll_shutdown`).
                stream_dropped.cancelled().await;
            }
            let _ = handle2.close(channel_id).await;
            reg.discard(channel_id);
        });
    }

    tracing::debug!(run_id = %run_id, "SSH session {} work-connection handler exiting", run_id);
}

/// Strip the initial V1 `StartWorkConn` frame and forward subsequent outbound
/// bytes to `handle.data(channel_id, ...)`. Returns `true` on clean EOF.
async fn pump_ssh_outbound(
    out_rx: mpsc::Receiver<Vec<u8>>,
    handle: russh::server::Handle,
    channel_id: russh::ChannelId,
) -> bool {
    pump_ssh_outbound_to(out_rx, (handle, channel_id)).await
}

async fn pump_ssh_outbound_to<S: SshChannelSink>(
    mut out_rx: mpsc::Receiver<Vec<u8>>,
    mut sink: S,
) -> bool {
    const HDR_LEN: usize = frp_core::protocol::V1_HEADER_LEN;
    let mut hdr = [0u8; HDR_LEN];
    let mut hdr_filled = 0usize;
    let mut payload_rem: Option<usize> = None;

    // Phase 1: consume the StartWorkConn V1 frame (9-byte header + payload).
    // Reads are bounded by POST_HANDSHAKE_READ_TIMEOUT (30s): an unauthenticated
    // virtual peer stalling before StartWorkConn completes must not pin the SSH
    // channel or session resources forever.
    loop {
        let chunk =
            match tokio::time::timeout(crate::handlers::POST_HANDSHAKE_READ_TIMEOUT, out_rx.recv())
                .await
            {
                Ok(Some(c)) => c,
                Ok(None) | Err(_) => return false,
            };
        let mut off = 0usize;
        if hdr_filled < HDR_LEN {
            let take = (HDR_LEN - hdr_filled).min(chunk.len());
            hdr[hdr_filled..hdr_filled + take].copy_from_slice(&chunk[..take]);
            hdr_filled += take;
            off += take;
            if hdr_filled == HDR_LEN {
                let len = u64::from_be_bytes(
                    hdr[1..9]
                        .try_into()
                        .expect("header is a fixed 9-byte array (V1_HEADER_LEN)"),
                );
                if len > frp_core::protocol::V1_MAX_MSG_LENGTH as u64 {
                    // An oversized frame (> 10 KiB V1 cap) from the control
                    // peer is not a legal StartWorkConn — drop without
                    // forwarding trailing bytes (round-13 audit finding).
                    tracing::warn!(
                        len,
                        channel = ?sink.channel_id(),
                        "SSH forwarded-tcpip bridge: work-conn header declares {} bytes (V1 cap {}), dropping",
                        len,
                        frp_core::protocol::V1_MAX_MSG_LENGTH
                    );
                    return false;
                }
                payload_rem = Some(len as usize);
            }
        }
        if let Some(rem) = payload_rem {
            let avail = chunk.len() - off;
            if avail < rem {
                payload_rem = Some(rem - avail);
                continue;
            }
            off += rem;
            if off < chunk.len() && sink.send_data(chunk[off..].to_vec()).await.is_err() {
                return false;
            }
            break;
        }
    }

    // Phase 2: forward outbound tunnel chunks directly to the SSH channel.
    while let Some(chunk) = out_rx.recv().await {
        if chunk.is_empty() {
            continue;
        }
        if sink.send_data(chunk).await.is_err() {
            return false;
        }
    }
    sink.send_eof().await;
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct MockSink {
        id: u32,
        sent: Vec<Vec<u8>>,
        eof_sent: bool,
    }

    impl SshChannelSink for &mut MockSink {
        fn channel_id(&self) -> &dyn std::fmt::Debug {
            &self.id
        }

        async fn send_data(&mut self, data: Vec<u8>) -> Result<(), ()> {
            self.sent.push(data);
            Ok(())
        }

        async fn send_eof(&mut self) {
            self.eof_sent = true;
        }
    }

    #[tokio::test]
    async fn ssh_reverse_stream_read_write_vectored_and_half_close() {
        let (data_tx, data_rx) = mpsc::channel(8);
        let (out_tx, mut out_rx) = mpsc::channel(8);
        let dropped = tokio_util::sync::CancellationToken::new();
        let mut stream = SshReverseStream::new(data_rx, out_tx, dropped.clone().drop_guard());

        data_tx.send(b"hello ".to_vec()).await.unwrap();
        data_tx.send(b"".to_vec()).await.unwrap();
        data_tx.send(b"world".to_vec()).await.unwrap();

        let mut buf = [0u8; 4];
        assert_eq!(stream.read(&mut buf).await.unwrap(), 4);
        assert_eq!(&buf, b"hell");
        let mut rest = [0u8; 8];
        assert_eq!(stream.read(&mut rest).await.unwrap(), 2);
        assert_eq!(&rest[..2], b"o ");
        assert_eq!(stream.read(&mut rest).await.unwrap(), 5);
        assert_eq!(&rest[..5], b"world");

        let iov = [std::io::IoSlice::new(b"ab"), std::io::IoSlice::new(b"cde")];
        let written = stream.write_vectored(&iov).await.unwrap();
        assert_eq!(written, 5);
        assert_eq!(out_rx.recv().await.unwrap(), b"abcde");

        // Half-close closes outbound channel while inbound remains readable.
        stream.shutdown().await.unwrap();
        assert!(out_rx.recv().await.is_none());
        data_tx.send(b"after-shutdown".to_vec()).await.unwrap();
        drop(data_tx);
        let mut tail = Vec::new();
        stream.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"after-shutdown");

        assert!(!dropped.is_cancelled());
        drop(stream);
        assert!(dropped.is_cancelled());
    }

    #[tokio::test]
    async fn pump_ssh_outbound_strips_split_start_work_conn_and_forwards_trailing() {
        let (out_tx, out_rx) = mpsc::channel(8);
        let payload = b"{\"proxy_name\":\"ssh\"}";
        let mut frame = vec![frp_core::msg::TYPE_START_WORK_CONN];
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        frame.extend_from_slice(payload);
        frame.extend_from_slice(b"first-payload");

        // Split header across chunks and leave trailing data in the chunk that
        // finishes the StartWorkConn payload.
        out_tx.send(frame[..4].to_vec()).await.unwrap();
        out_tx.send(frame[4..12].to_vec()).await.unwrap();
        out_tx.send(frame[12..].to_vec()).await.unwrap();
        out_tx.send(b"second-payload".to_vec()).await.unwrap();
        drop(out_tx);

        let mut sink = MockSink {
            id: 1,
            sent: Vec::new(),
            eof_sent: false,
        };
        assert!(pump_ssh_outbound_to(out_rx, &mut sink).await);
        assert_eq!(
            sink.sent,
            vec![b"first-payload".to_vec(), b"second-payload".to_vec()]
        );
        assert!(sink.eof_sent);
    }

    #[tokio::test]
    async fn pump_ssh_outbound_rejects_oversized_start_work_conn() {
        let (out_tx, out_rx) = mpsc::channel(8);
        let mut bad = vec![frp_core::msg::TYPE_START_WORK_CONN];
        bad.extend_from_slice(&((frp_core::protocol::V1_MAX_MSG_LENGTH as u64) + 1).to_be_bytes());
        bad.extend_from_slice(b"attacker-bytes");
        out_tx.send(bad).await.unwrap();
        drop(out_tx);

        let mut sink = MockSink {
            id: 2,
            sent: Vec::new(),
            eof_sent: false,
        };
        assert!(!pump_ssh_outbound_to(out_rx, &mut sink).await);
        assert!(sink.sent.is_empty());
        assert!(!sink.eof_sent);
    }
}
