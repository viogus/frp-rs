//! Hosting a KCP socket driver on its own single-threaded runtime.
//!
//! The driver task is the only task that touches the UDP socket, and on a
//! shared multi-worker runtime it is migrated between worker threads like any
//! other task. Measured on a 4-vCPU host (one session, 1024 MiB, `abbench`):
//! at four workers the process moved 20 % fewer bytes than at one worker while
//! burning ~60 % more CPU, and the penalty was a step at the second worker
//! (`2/1` was as slow as `4/4`) — the driver's working set (session table,
//! send queues, KCP window) is re-warmed on every migration. Parking the
//! driver on a private current-thread runtime keeps it on one OS thread for
//! its whole life, so the rest of the process can use as many workers as the
//! relay side wants. Measured effect of the change, medians of interleaved
//! pairs on that host: `4/1` (the shipped default) 93.8 → 121.4 MiB/s with
//! server CPU 1.42 → 0.94 cores, `4/4` 77.5 → 114.9, `1/1` unchanged at
//! 125.1/121.9 (no thread is created there). Go frp v0.72.0 moves 108-113 on
//! the same shape. The authoritative table lives in
//! `docs/archive/notes/2026-11-12-worker-thread-count.md` — cite it rather than
//! restating numbers here.
//!
//! The socket must be *bound inside* that runtime: a `tokio::net::UdpSocket`
//! registers with the reactor that was current when it was created, and a
//! driver polling a socket that belongs to another reactor only pays an extra
//! cross-reactor wakeup per burst (measured 30 % slower, not faster).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use tokio::net::UdpSocket;
use tokio::runtime::Builder;
use tokio::sync::{mpsc, oneshot};

use super::config::KcpConfig;
use super::socket::{tune_udp_buffers, KcpSocket, KcpSocketHandle};
use super::stream::KcpStream;

/// Whether this socket's driver should get its own thread.
///
/// Enabled whenever the ambient runtime has more than one worker, because that
/// is where the shared pool loses (see the module docs). A single-worker
/// runtime is left alone: the driver already owns the only thread there, and a
/// second thread was measured 2 % slower. `FRP_KCP_DRIVER_RUNTIME=1|0`
/// overrides the decision (for bisecting a KCP throughput regression).
pub(crate) fn driver_thread_wanted() -> bool {
    match std::env::var("FRP_KCP_DRIVER_RUNTIME").as_deref() {
        Ok("1") | Ok("true") => return true,
        Ok("0") | Ok("false") => return false,
        _ => {}
    }
    tokio::runtime::Handle::try_current()
        .map(|handle| handle.metrics().num_workers() > 1)
        .unwrap_or(false)
}

/// Owns the OS thread a driver runtime runs on; dropping it stops the runtime
/// (which drops the driver task, closing the socket).
pub(crate) struct DriverThread {
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for DriverThread {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        // Bounded by one `select!` wake of the driver: the runtime hosts only
        // the driver task, whose stop arm is always enabled. Do not spawn any
        // other task on that runtime — an unrelated task would make this join
        // unbounded, and it runs on whichever worker drops the listener.
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// What a listener needs back from its driver thread.
pub(crate) struct BoundDriver {
    pub(crate) local_addr: std::net::SocketAddr,
    pub(crate) handle: KcpSocketHandle,
    pub(crate) accept_rx: mpsc::Receiver<KcpStream>,
    pub(crate) guard: DriverThread,
}

fn build_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    Builder::new_current_thread().enable_all().build()
}

fn tune(socket: &UdpSocket) {
    tune_udp_buffers(socket);
}

/// Wait for the driver thread's bind handshake without parking a runtime
/// worker.
///
/// The thread resolves the bind address on its own runtime, so the wait is a
/// DNS lookup in the worst case; blocking a worker for that would be a new
/// class of stall (the old `UdpSocket::bind(addr).await` was async end to end).
async fn handshake<T: Send + 'static>(
    rx: std::sync::mpsc::Receiver<std::io::Result<T>>,
) -> std::io::Result<T> {
    let received = tokio::task::spawn_blocking(move || rx.recv())
        .await
        .map_err(|e| std::io::Error::other(format!("KCP driver handshake failed: {e}")))?;
    match received {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(std::io::Error::other(
            "KCP driver thread exited before binding",
        )),
    }
}

/// Bind `addr` on a private runtime and host its driver there.
pub(crate) async fn bind_driver(addr: &str, config: KcpConfig) -> std::io::Result<BoundDriver> {
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<
        std::io::Result<(
            std::net::SocketAddr,
            KcpSocketHandle,
            mpsc::Receiver<KcpStream>,
        )>,
    >(1);
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let bind_addr = addr.to_string();
    let thread = std::thread::Builder::new()
        .name("frp-kcp-driver".to_string())
        .spawn(move || {
            let rt = match build_runtime() {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                    return;
                }
            };
            rt.block_on(async move {
                let socket = match UdpSocket::bind(&bind_addr).await {
                    Ok(socket) => socket,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                let local_addr = match socket.local_addr() {
                    Ok(addr) => addr,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                tune(&socket);
                let (kcp_socket, handle, accept_rx) = KcpSocket::new(Arc::new(socket), config);
                if ready_tx.send(Ok((local_addr, handle, accept_rx))).is_err() {
                    return;
                }
                tokio::select! {
                    _ = kcp_socket.run() => {}
                    _ = stop_rx => {}
                }
            });
        })?;
    let (local_addr, handle, accept_rx) = handshake(ready_rx).await?;
    Ok(BoundDriver {
        local_addr,
        handle,
        accept_rx,
        guard: DriverThread {
            stop: Some(stop_tx),
            thread: Some(thread),
        },
    })
}

/// Max shared dial-driver worker threads (`min(available_parallelism, 4)`).
/// Keeping dial drivers in a small fixed pool avoids spawning one OS thread +
/// one Tokio runtime per outbound KCP dial when `tcpMux = false`.
const MAX_DIAL_WORKERS: usize = 4;

/// Bounded per-worker dial request queue capacity. When one worker's queue is
/// momentarily full under bursty `tcpMux = false` dials, `dispatch` spills over
/// to the remaining workers before failing fast with `WouldBlock`.
const DIAL_WORKER_QUEUE_CAP: usize = 512;

struct DialDriverRequest {
    bind_addr: String,
    config: KcpConfig,
    ready_tx: oneshot::Sender<std::io::Result<KcpSocketHandle>>,
    go_rx: oneshot::Receiver<()>,
    done_tx: oneshot::Sender<bool>,
}

struct DialDriverPool {
    workers: Vec<mpsc::Sender<DialDriverRequest>>,
    next: AtomicUsize,
}

static DIAL_POOL: OnceLock<DialDriverPool> = OnceLock::new();

impl DialDriverPool {
    fn get() -> &'static DialDriverPool {
        DIAL_POOL.get_or_init(|| {
            let count = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .clamp(1, MAX_DIAL_WORKERS);
            let mut workers = Vec::with_capacity(count);
            for _ in 0..count {
                if let Ok(tx) = spawn_dial_worker() {
                    workers.push(tx);
                }
            }
            DialDriverPool {
                workers,
                next: AtomicUsize::new(0),
            }
        })
    }

    #[cfg(test)]
    fn with_workers(workers: Vec<mpsc::Sender<DialDriverRequest>>) -> Self {
        Self {
            workers,
            next: AtomicUsize::new(0),
        }
    }

    fn dispatch(&self, req: DialDriverRequest) -> std::io::Result<()> {
        if self.workers.is_empty() {
            return Err(std::io::Error::other(
                "no KCP dial driver worker threads available",
            ));
        }
        let start = self.next.fetch_add(1, Ordering::Relaxed) % self.workers.len();
        let mut req = Some(req);
        let mut saw_full = false;
        for offset in 0..self.workers.len() {
            let idx = (start + offset) % self.workers.len();
            if let Some(pending) = req.take() {
                match self.workers[idx].try_send(pending) {
                    Ok(()) => return Ok(()),
                    Err(mpsc::error::TrySendError::Full(p)) => {
                        saw_full = true;
                        req = Some(p);
                    }
                    Err(mpsc::error::TrySendError::Closed(p)) => {
                        req = Some(p);
                    }
                }
            }
        }
        if saw_full {
            Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
        } else {
            Err(std::io::Error::other("all KCP dial driver workers exited"))
        }
    }
}

fn spawn_dial_worker() -> std::io::Result<mpsc::Sender<DialDriverRequest>> {
    let rt = build_runtime()?;
    let (tx, mut rx) = mpsc::channel::<DialDriverRequest>(DIAL_WORKER_QUEUE_CAP);
    let _thread = std::thread::Builder::new()
        .name("frp-kcp-dial-driver".to_string())
        .spawn(move || {
            rt.block_on(async move {
                while let Some(req) = rx.recv().await {
                    tokio::spawn(async move {
                        let socket = match UdpSocket::bind(&req.bind_addr).await {
                            Ok(socket) => socket,
                            Err(e) => {
                                let _ = req.ready_tx.send(Err(e));
                                return;
                            }
                        };
                        tune(&socket);
                        let (kcp_socket, handle, _accept_rx) =
                            KcpSocket::new(Arc::new(socket), req.config);
                        if req.ready_tx.send(Ok(handle)).is_err() {
                            return;
                        }
                        // The caller registers its session on `handle` before
                        // the driver processes a datagram (matching `dial`).
                        let _ = req.go_rx.await;
                        kcp_socket.run().await;
                        let _ = req.done_tx.send(true);
                    });
                }
            });
        })?;
    Ok(tx)
}

/// Bind a dial socket on a shared single-threaded dial-driver worker runtime,
/// hand its handle back to the caller (which registers the session first),
/// then run the driver task there for as long as it lives. The returned sender
/// must be used to release the driver — dropping it unblocks the task too. The
/// returned receiver resolves with `true` once `kcp_socket.run()` returns, so a
/// caller can observe the driver and prove it does not leak.
pub(crate) async fn dial_driver(
    bind_addr: &str,
    config: KcpConfig,
) -> std::io::Result<(
    KcpSocketHandle,
    oneshot::Sender<()>,
    oneshot::Receiver<bool>,
)> {
    let (ready_tx, ready_rx) = oneshot::channel::<std::io::Result<KcpSocketHandle>>();
    let (go_tx, go_rx) = oneshot::channel::<()>();
    let (done_tx, done_rx) = oneshot::channel::<bool>();
    DialDriverPool::get().dispatch(DialDriverRequest {
        bind_addr: bind_addr.to_string(),
        config,
        ready_tx,
        go_rx,
        done_tx,
    })?;
    let handle = ready_rx
        .await
        .map_err(|_| std::io::Error::other("KCP dial driver worker exited before binding"))??;
    Ok((handle, go_tx, done_rx))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_dial_req(tag: &str) -> DialDriverRequest {
        let (ready_tx, _ready_rx) = oneshot::channel();
        let (_go_tx, go_rx) = oneshot::channel();
        let (done_tx, _done_rx) = oneshot::channel();
        DialDriverRequest {
            bind_addr: tag.to_string(),
            config: KcpConfig::default(),
            ready_tx,
            go_rx,
            done_tx,
        }
    }

    #[test]
    fn dispatch_spills_over_full_worker_and_returns_would_block_when_all_full() {
        let (tx0, mut rx0) = mpsc::channel::<DialDriverRequest>(1);
        let (tx1, mut rx1) = mpsc::channel::<DialDriverRequest>(1);
        tx0.try_send(dummy_dial_req("prefill-0"))
            .expect("pre-fill worker 0");

        let pool = DialDriverPool::with_workers(vec![tx0, tx1]);

        pool.dispatch(dummy_dial_req("spill-1"))
            .expect("dispatch must spill over full worker 0 onto worker 1");

        let err = pool
            .dispatch(dummy_dial_req("all-full"))
            .expect_err("dispatch while all workers are full must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);

        assert_eq!(
            rx0.try_recv().expect("worker 0 item").bind_addr,
            "prefill-0"
        );
        assert_eq!(rx1.try_recv().expect("worker 1 item").bind_addr, "spill-1");

        drop(rx0);
        drop(rx1);
        let closed_err = pool
            .dispatch(dummy_dial_req("all-closed"))
            .expect_err("dispatch when all workers exited must fail");
        assert_eq!(closed_err.kind(), std::io::ErrorKind::Other);
    }
}
