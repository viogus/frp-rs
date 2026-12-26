//! Message-level SUDP bridge for mixed packet encodings.

use super::*;

const SUDP_TRAFFIC_REPORT_EVERY: u32 = 64;
const SUDP_TRAFFIC_FLUSH_BYTES: u64 = 1024 * 1024;

pub(super) struct SudpMetricAccumulator<'a> {
    metrics: &'a frp_core::metrics::ProxyMetrics,
    is_in: bool,
    pending_bytes: u64,
    pending_pkts: u32,
    last_flush_secs: u64,
    flush_deadline: Option<tokio::time::Instant>,
}

impl<'a> SudpMetricAccumulator<'a> {
    pub(super) fn new(metrics: &'a frp_core::metrics::ProxyMetrics, is_in: bool) -> Self {
        Self {
            metrics,
            is_in,
            pending_bytes: 0,
            pending_pkts: 0,
            last_flush_secs: frp_core::metrics::coarse_mono_secs(),
            flush_deadline: None,
        }
    }

    #[cfg(test)]
    pub(super) fn new_at(
        metrics: &'a frp_core::metrics::ProxyMetrics,
        is_in: bool,
        now_secs: u64,
    ) -> Self {
        Self {
            metrics,
            is_in,
            pending_bytes: 0,
            pending_pkts: 0,
            last_flush_secs: now_secs,
            flush_deadline: None,
        }
    }

    #[inline]
    pub(super) fn flush_deadline(&self) -> Option<tokio::time::Instant> {
        self.flush_deadline
    }

    #[inline]
    pub(super) fn record_packet(&mut self, bytes: u64) {
        if bytes == 0 {
            self.flush_if_due();
            return;
        }
        let was_empty = self.pending_bytes == 0;
        self.pending_bytes = self.pending_bytes.saturating_add(bytes);
        self.pending_pkts += 1;
        let now_secs = frp_core::metrics::coarse_mono_secs();
        if self.pending_pkts >= SUDP_TRAFFIC_REPORT_EVERY
            || self.pending_bytes >= SUDP_TRAFFIC_FLUSH_BYTES
            || now_secs.saturating_sub(self.last_flush_secs)
                >= frp_core::metrics::METRICS_FLUSH_INTERVAL_SECS
        {
            self.flush_at(now_secs);
        } else if was_empty {
            self.flush_deadline = Some(
                tokio::time::Instant::now()
                    + std::time::Duration::from_secs(
                        frp_core::metrics::METRICS_FLUSH_INTERVAL_SECS,
                    ),
            );
        }
    }

    #[cfg(test)]
    pub(super) fn record_packet_at(&mut self, bytes: u64, now_secs: u64) {
        if bytes == 0 {
            self.flush_if_due_at(now_secs);
            return;
        }
        let was_empty = self.pending_bytes == 0;
        self.pending_bytes = self.pending_bytes.saturating_add(bytes);
        self.pending_pkts += 1;
        if self.pending_pkts >= SUDP_TRAFFIC_REPORT_EVERY
            || self.pending_bytes >= SUDP_TRAFFIC_FLUSH_BYTES
            || now_secs.saturating_sub(self.last_flush_secs)
                >= frp_core::metrics::METRICS_FLUSH_INTERVAL_SECS
        {
            self.flush_at(now_secs);
        } else if was_empty {
            self.flush_deadline = Some(
                tokio::time::Instant::now()
                    + std::time::Duration::from_secs(
                        frp_core::metrics::METRICS_FLUSH_INTERVAL_SECS,
                    ),
            );
        }
    }

    #[inline]
    pub(super) fn flush_if_due(&mut self) {
        self.flush_if_due_at(frp_core::metrics::coarse_mono_secs());
    }

    #[inline]
    pub(super) fn flush_if_due_at(&mut self, now_secs: u64) {
        if self.pending_bytes == 0 {
            return;
        }
        if now_secs.saturating_sub(self.last_flush_secs)
            >= frp_core::metrics::METRICS_FLUSH_INTERVAL_SECS
        {
            self.flush_at(now_secs);
        }
    }

    #[inline]
    pub(super) fn flush(&mut self) {
        if self.pending_bytes == 0 {
            return;
        }
        self.flush_at(frp_core::metrics::coarse_mono_secs());
    }

    #[inline]
    fn flush_at(&mut self, now_secs: u64) {
        let delta = std::mem::take(&mut self.pending_bytes);
        self.pending_pkts = 0;
        self.last_flush_secs = now_secs;
        self.flush_deadline = None;
        if delta > 0 {
            if self.is_in {
                self.metrics.record_traffic(delta, 0);
            } else {
                self.metrics.record_traffic(0, delta);
            }
        }
    }
}

impl Drop for SudpMetricAccumulator<'_> {
    fn drop(&mut self) {
        let delta = std::mem::take(&mut self.pending_bytes);
        self.pending_pkts = 0;
        self.flush_deadline = None;
        if delta > 0 {
            if self.is_in {
                self.metrics.record_traffic(delta, 0);
            } else {
                self.metrics.record_traffic(0, delta);
            }
        }
    }
}

/// Message-level SUDP bridge (Go frp v0.71.0 `joinSUDPMessageBridge`).
///
/// Used when the visitor segment and the provider segment negotiate
/// different packet encodings (e.g. a V1/JSON visitor talking to a
/// V2/binary provider during an upgrade). A plain byte-stream relay would
/// make the provider misparse the visitor's frames as its own protocol
/// ("unexpected V2 frame type"), so every `UDPPacket` is decoded on the
/// source side and re-encoded on the destination side.
///
/// Direction semantics match Go:
/// - visitor → provider: `UDPPacket` forwarded, `Ping` dropped
///   (`bridgeSUDPVisitorToProxy`);
/// - provider → visitor: `UDPPacket` forwarded, `Ping` forwarded
///   (`bridgeSUDPProxyToVisitor`).
///
/// `Pong` is ignored on both sides (frp-rs UDP data planes treat
/// Ping/Pong as keepalive and never forward them); any other message type
/// is a protocol violation and closes the pair.
pub(super) async fn run_sudp_message_bridge(
    work_conn: IoStream,
    req: PendingRequest,
    proxy_info: Option<Arc<crate::proxy::ProxyInfo>>,
    encryption_key: [u8; 16],
    metrics: Arc<frp_core::metrics::ProxyMetrics>,
    provider_v2: bool,
    provider_codec: &str,
) {
    // Caller (`run_work_bridge`) already holds `ConnGuard` and `ActiveGuard`
    // for the full duration of this bridge; do not construct a second pair.
    let visitor_v2 = req.visitor_v2;
    let visitor_codec = req.visitor_udp_packet_codec.as_str();

    // Visitor-segment encryption/compression (Go 三段式第 1 段): identical
    // decision to the byte-stream bridge — sk-derived key when the visitor
    let visitor_enc_key = visitor_encryption_key(
        proxy_info.as_ref(),
        &req.proxy_name,
        req.visitor_use_encryption,
    );
    let Some((v_r, mut v_w)) =
        try_split_user_side(visitor_enc_key, req.visitor_use_compression, req.user_conn)
    else {
        return;
    };
    // Provider-segment encryption (token-derived key) wraps the work halves
    // before the message loop, matching the byte-stream bridge.
    let Some((w_r, w_w)) = try_split_work_halves(work_conn) else {
        return;
    };
    let w_r: frp_core::transport::BoxedReadHalf = if req.use_encryption {
        Box::new(CipherReader::new(w_r, encryption_key))
    } else {
        w_r
    };
    let mut w_w: frp_core::transport::BoxedWriteHalf = if req.use_encryption {
        // Audit B2: OS-RNG failure (IV generation) ends this bridge instead
        // of aborting the process.
        match CipherWriter::new(w_w, encryption_key) {
            Ok(w) => Box::new(w),
            Err(e) => {
                tracing::warn!(error = %e, "udp bridge: IV generation failed");
                return;
            }
        }
    } else {
        w_w
    };
    // Frame reads issue two read_exact calls per message; buffer them.
    let mut v_r = tokio::io::BufReader::with_capacity(16 * 1024, v_r);
    let mut w_r = tokio::io::BufReader::with_capacity(16 * 1024, w_r);

    let visitor_codec_opt = if visitor_codec.is_empty() {
        None
    } else {
        Some(visitor_codec)
    };
    let provider_codec_opt = if provider_codec.is_empty() {
        None
    } else {
        Some(provider_codec)
    };
    let proxy_name = req.proxy_name.clone();

    // Direction 1: visitor → provider. Ping is dropped (Go
    // bridgeSUDPVisitorToProxy). Traffic is accumulated locally and flushed
    // to metrics every 64 packets, >= 1 MiB, or >= 5s (coarse monotonic clock
    // on packets/pings + anchored 5s deadline timer when pending > 0), and
    // unconditionally via Drop on cancellation/teardown so live counters never
    // freeze at 0 and aborted tasks never lose relayed bytes.
    let visitor_to_provider = async {
        // Reusable payload buffer for the V2 UDP read path.
        let mut scratch: Vec<u8> = Vec::new();
        // Reusable binary-codec wire buffer (write side; `scratch` above is
        // the read side).
        let mut wire_scratch: Vec<u8> = Vec::new();
        let mut acc = SudpMetricAccumulator::new(&metrics, true);
        loop {
            let read = {
                let read_fut = async {
                    if visitor_v2 {
                        read_msg_v2_with_udp_codec(&mut v_r, visitor_codec_opt, &mut scratch).await
                    } else {
                        read_msg_v1(&mut v_r).await
                    }
                };
                if let Some(deadline) = acc.flush_deadline() {
                    tokio::pin!(read_fut);
                    tokio::select! {
                        biased;
                        () = tokio::time::sleep_until(deadline) => {
                            acc.flush();
                            read_fut.await
                        }
                        res = &mut read_fut => res,
                    }
                } else {
                    read_fut.await
                }
            };
            let msg = match read {
                Ok(m) => m,
                Err(e) => {
                    debug!(
                        proxy_name = %proxy_name,
                        error = %e,
                        "SUDP message bridge: visitor read closed: {}",
                        e
                    );
                    break;
                }
            };
            let pkt_len = match &msg {
                FrpMessage::UDPPacket(pkt) => pkt.content.len() as u64,
                FrpMessage::Ping(_) | FrpMessage::Pong(_) => {
                    // Go drops SUDP pings on the visitor→proxy leg; check
                    // whether the 5s coarse-clock flush window has elapsed so
                    // sub-5s ping-only periods still flush accumulated bytes.
                    acc.flush_if_due();
                    continue;
                }
                other => {
                    warn!(
                        proxy_name = %proxy_name,
                        type_byte = %other.v1_type_byte(),
                        "SUDP message bridge: unexpected visitor message 0x{:02x}",
                        other.v1_type_byte()
                    );
                    break;
                }
            };
            let write = if provider_v2 {
                write_msg_v2_with_udp_codec(
                    &mut w_w,
                    &msg,
                    provider_codec_opt,
                    false,
                    &mut wire_scratch,
                )
                .await
            } else {
                write_msg_v1(&mut w_w, &msg).await
            };
            if let Err(e) = write {
                debug!(
                    proxy_name = %proxy_name,
                    error = %e,
                    "SUDP message bridge: provider write failed: {}",
                    e
                );
                break;
            }
            acc.record_packet(pkt_len);
        }
        acc.flush();
    };

    // Direction 2: provider → visitor. Ping is forwarded (Go
    // bridgeSUDPProxyToVisitor). Traffic is accumulated locally and flushed
    // periodically + on Drop (see direction 1's rationale).
    let provider_to_visitor = async {
        // Reusable payload buffer for the V2 UDP read path (own buffer; the
        // two directions run concurrently via tokio::join!).
        let mut scratch: Vec<u8> = Vec::new();
        // Reusable binary-codec wire buffer (write side; `scratch` above is
        // the read side).
        let mut wire_scratch: Vec<u8> = Vec::new();
        let mut acc = SudpMetricAccumulator::new(&metrics, false);
        loop {
            let read = {
                let read_fut = async {
                    if provider_v2 {
                        read_msg_v2_with_udp_codec(&mut w_r, provider_codec_opt, &mut scratch).await
                    } else {
                        read_msg_v1(&mut w_r).await
                    }
                };
                if let Some(deadline) = acc.flush_deadline() {
                    tokio::pin!(read_fut);
                    tokio::select! {
                        biased;
                        () = tokio::time::sleep_until(deadline) => {
                            acc.flush();
                            read_fut.await
                        }
                        res = &mut read_fut => res,
                    }
                } else {
                    read_fut.await
                }
            };
            let msg = match read {
                Ok(m) => m,
                Err(e) => {
                    debug!(
                        proxy_name = %proxy_name,
                        error = %e,
                        "SUDP message bridge: provider read closed: {}",
                        e
                    );
                    break;
                }
            };
            let pkt_len = match &msg {
                FrpMessage::UDPPacket(pkt) => pkt.content.len() as u64,
                FrpMessage::Ping(_) => {
                    // Go forwards SUDP pings provider→visitor
                    // (bridgeSUDPProxyToVisitor); flush due traffic metrics on
                    // heartbeat frames when no payload bytes are recorded.
                    acc.flush_if_due();
                    0
                }
                FrpMessage::Pong(_) => {
                    // Pong is never forwarded (Go has no Pong in this
                    // direction; frp-rs data planes treat Ping/Pong as
                    // keepalive and ignore them).
                    acc.flush_if_due();
                    continue;
                }
                other => {
                    warn!(
                        proxy_name = %proxy_name,
                        type_byte = %other.v1_type_byte(),
                        "SUDP message bridge: unexpected provider message 0x{:02x}",
                        other.v1_type_byte()
                    );
                    break;
                }
            };
            let write = if visitor_v2 {
                write_msg_v2_with_udp_codec(
                    &mut v_w,
                    &msg,
                    visitor_codec_opt,
                    false,
                    &mut wire_scratch,
                )
                .await
            } else {
                write_msg_v1(&mut v_w, &msg).await
            };
            if let Err(e) = write {
                debug!(
                    proxy_name = %proxy_name,
                    error = %e,
                    "SUDP message bridge: visitor write failed: {}",
                    e
                );
                break;
            }
            acc.record_packet(pkt_len);
        }
        acc.flush();
    };

    tokio::join!(visitor_to_provider, provider_to_visitor);
    debug!(proxy_name = %proxy_name, "SUDP message bridge completed");
}
