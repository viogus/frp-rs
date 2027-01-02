//! Prometheus metrics — mirrors Go frp v0.69.1 metric names exactly.
//! Rendered from live AppState + ProxyMetricsRegistry data on each /metrics scrape.
//! Same data source as the dashboard API (single metrics system).

use prometheus::{Encoder, IntCounterVec, IntGauge, IntGaugeVec, Opts, Registry, TextEncoder};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock};

use crate::service::AppState;

/// Registry holding all 6 frp_server metrics.
static REGISTRY: LazyLock<Registry> = LazyLock::new(Registry::new);

// --- 6 metrics matching Go frp v0.69.1 ---

/// frp_server_client_counts — current number of connected clients.
static CLIENT_COUNTS: LazyLock<IntGauge> = LazyLock::new(|| {
    IntGauge::with_opts(Opts::new(
        "frp_server_client_counts",
        "current client counts",
    ))
    .expect("metric definition must be valid")
});

/// frp_server_proxy_counts — current proxy count, labeled by type.
static PROXY_COUNTS: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    IntGaugeVec::new(
        Opts::new("frp_server_proxy_counts", "current proxy counts"),
        &["type"],
    )
    .expect("metric definition must be valid")
});

/// frp_server_proxy_counts_detailed — current proxy count, labeled by type and name.
static PROXY_COUNTS_DETAILED: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    IntGaugeVec::new(
        Opts::new("frp_server_proxy_counts_detailed", "current proxy counts"),
        &["type", "name"],
    )
    .expect("metric definition must be valid")
});

/// frp_server_connection_counts — current connection count per proxy.
static CONNECTION_COUNTS: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    IntGaugeVec::new(
        Opts::new("frp_server_connection_counts", "current connection counts"),
        &["name", "type"],
    )
    .expect("metric definition must be valid")
});

/// frp_server_traffic_in — total inbound traffic bytes per proxy (counter).
static TRAFFIC_IN: LazyLock<IntCounterVec> = LazyLock::new(|| {
    IntCounterVec::new(
        Opts::new("frp_server_traffic_in", "total inbound traffic"),
        &["name", "type"],
    )
    .expect("metric definition must be valid")
});

/// frp_server_traffic_out — total outbound traffic bytes per proxy (counter).
static TRAFFIC_OUT: LazyLock<IntCounterVec> = LazyLock::new(|| {
    IntCounterVec::new(
        Opts::new("frp_server_traffic_out", "total outbound traffic"),
        &["name", "type"],
    )
    .expect("metric definition must be valid")
});

/// (bytes_in, bytes_out) cumulative pair.
type TrafficPair = (u64, u64);

/// Last-reported cumulative traffic keyed by proxy name -> `(proxy_type, pair)`.
/// Used to compute per-scrape deltas so Prometheus counters accumulate
/// monotonically (`rate()` in PromQL requires counters to never decrease).
///
/// Uses `std::sync::Mutex` (never held across an `.await`, so the future
/// stays `Send`) and is acquired per proxy inside `for_each_with_metrics`
/// strictly under `proxies` (read) -> `LAST_TRAFFIC`, matching
/// `on_entry_registered`'s lock order so supersession cannot race baseline
/// updates.
static LAST_TRAFFIC: LazyLock<std::sync::Mutex<HashMap<String, (String, TrafficPair)>>> =
    LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

/// Serializes concurrent `/metrics` scrapes so `reset() -> populate -> gather()`
/// across the global gauge vecs stays atomic across requests.
static SCRAPE_LOCK: LazyLock<tokio::sync::Mutex<()>> =
    LazyLock::new(|| tokio::sync::Mutex::new(()));

const MAX_DEAD_TRAFFIC_SERIES: usize = 10_000;

type DeadSeriesKey = (Arc<str>, Arc<str>);

#[derive(Default)]
struct DeadSeriesQueue {
    order: VecDeque<(Arc<str>, Arc<str>, u64)>,
    gens: HashMap<DeadSeriesKey, u64>,
    next_gen: u64,
}

static DEAD_TRAFFIC_SERIES: LazyLock<std::sync::Mutex<DeadSeriesQueue>> =
    LazyLock::new(|| std::sync::Mutex::new(DeadSeriesQueue::default()));

// --- Pool metrics (new in frp-rs, no Go frp equivalent) ---

/// frp_server_pool_hits_total — lifetime work connection pool hits.
static POOL_HITS: LazyLock<IntGauge> = LazyLock::new(|| {
    IntGauge::with_opts(Opts::new(
        "frp_server_pool_hits_total",
        "lifetime work conn pool hits",
    ))
    .expect("metric definition must be valid")
});

/// frp_server_pool_misses_total — lifetime pool misses (pool empty, ReqWorkConn sent).
static POOL_MISSES: LazyLock<IntGauge> = LazyLock::new(|| {
    IntGauge::with_opts(Opts::new(
        "frp_server_pool_misses_total",
        "lifetime pool misses",
    ))
    .expect("metric definition must be valid")
});

/// frp_server_pool_drops_total — lifetime pool drops (pool full, conn discarded).
static POOL_DROPS: LazyLock<IntGauge> = LazyLock::new(|| {
    IntGauge::with_opts(Opts::new(
        "frp_server_pool_drops_total",
        "lifetime pool drops",
    ))
    .expect("metric definition must be valid")
});

/// frp_server_pool_size — current number of idle work connections across all clients.
static POOL_SIZE: LazyLock<IntGauge> = LazyLock::new(|| {
    IntGauge::with_opts(Opts::new("frp_server_pool_size", "current idle work conns"))
        .expect("metric definition must be valid")
});

/// frp_server_pool_pending_requests — current pending requests waiting for work conns.
static POOL_PENDING: LazyLock<IntGauge> = LazyLock::new(|| {
    IntGauge::with_opts(Opts::new(
        "frp_server_pool_pending_requests",
        "current pending requests",
    ))
    .expect("metric definition must be valid")
});

/// Register all 11 metrics with the registry. Called once at startup.
/// Idempotent — safe to call multiple times (subsequent calls are no-ops).
pub fn register_all() {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        REGISTRY.register(Box::new(CLIENT_COUNTS.clone())).ok();
        REGISTRY.register(Box::new(PROXY_COUNTS.clone())).ok();
        REGISTRY
            .register(Box::new(PROXY_COUNTS_DETAILED.clone()))
            .ok();
        REGISTRY.register(Box::new(CONNECTION_COUNTS.clone())).ok();
        REGISTRY.register(Box::new(TRAFFIC_IN.clone())).ok();
        REGISTRY.register(Box::new(TRAFFIC_OUT.clone())).ok();
        REGISTRY.register(Box::new(POOL_HITS.clone())).ok();
        REGISTRY.register(Box::new(POOL_MISSES.clone())).ok();
        REGISTRY.register(Box::new(POOL_DROPS.clone())).ok();
        REGISTRY.register(Box::new(POOL_SIZE.clone())).ok();
        REGISTRY.register(Box::new(POOL_PENDING.clone())).ok();
    });
}

/// Sync prometheus gauges from live AppState data.
/// Called on each /metrics scrape to refresh gauge values from the
/// single source of truth (ProxyMetricsRegistry + proxy_manager).
pub async fn sync_from_state(state: &AppState) {
    use std::collections::HashMap;

    // Client counts — from active control connections
    let client_count = state.run_id_to_ctl_tx.len() as i64;
    CLIENT_COUNTS.set(client_count);

    // Reset gauge-based label metrics before rebuilding.
    // Traffic counters are NOT reset — we compute per-scrape deltas to
    // preserve Prometheus counter monotonicity (rate() requires it).
    PROXY_COUNTS.reset();
    PROXY_COUNTS_DETAILED.reset();
    CONNECTION_COUNTS.reset();

    let mut type_counts: HashMap<String, i64> = HashMap::new();
    let mut type_changed_dead: Vec<(String, String)> = Vec::new();
    let mut updates: Vec<(String, String, i64, u64, u64)> = Vec::new();

    // Pair each live ProxyInfo with its ProxyMetrics and update LAST_TRAFFIC
    // while holding the entry's `proxies` shard read lock (lock order:
    // proxies [R] -> proxy_metrics [R, released] -> LAST_TRAFFIC [W, released]),
    // matching `on_entry_registered`. This closes the forward race (new type
    // paired with old metrics), the reverse race (stale type reading new type's
    // metrics), and the post-snapshot race (stale type restoring a removed
    // LAST_TRAFFIC baseline after supersession).
    state
        .proxy_manager
        .for_each_with_metrics(&state.proxy_metrics, |p, metrics| {
            let snap = metrics.map(|m| m.snapshot()).unwrap_or_default();
            let pt = &p.proxy_type;
            let pn = &p.name;
            *type_counts.entry(pt.clone()).or_default() += 1;

            let mut last_traffic = LAST_TRAFFIC.lock().unwrap_or_else(|e| e.into_inner());
            // Delta-tracking: compute bytes since last scrape and inc_by(delta).
            // Updated in place when the proxy type matches (zero String clones).
            let (delta_in, delta_out) = match last_traffic.get_mut(pn.as_str()) {
                Some((stored_type, pair)) if stored_type == pt => {
                    let di = snap.bytes_in.saturating_sub(pair.0);
                    let do_ = snap.bytes_out.saturating_sub(pair.1);
                    if snap.bytes_in > 0 || snap.bytes_out > 0 {
                        *pair = (snap.bytes_in, snap.bytes_out);
                    } else {
                        last_traffic.remove(pn.as_str());
                    }
                    (di, do_)
                }
                Some((stored_type, _)) => {
                    type_changed_dead.push((pn.clone(), stored_type.clone()));
                    if snap.bytes_in > 0 || snap.bytes_out > 0 {
                        last_traffic
                            .insert(pn.clone(), (pt.clone(), (snap.bytes_in, snap.bytes_out)));
                    } else {
                        last_traffic.remove(pn.as_str());
                    }
                    (snap.bytes_in, snap.bytes_out)
                }
                None => {
                    if snap.bytes_in > 0 || snap.bytes_out > 0 {
                        last_traffic
                            .insert(pn.clone(), (pt.clone(), (snap.bytes_in, snap.bytes_out)));
                    }
                    (snap.bytes_in, snap.bytes_out)
                }
            };
            drop(last_traffic);

            updates.push((
                pn.clone(),
                pt.clone(),
                snap.current_conns,
                delta_in,
                delta_out,
            ));
        });

    for (pn, pt, current_conns, delta_in, delta_out) in &updates {
        PROXY_COUNTS_DETAILED.with_label_values(&[pt, pn]).set(1);
        CONNECTION_COUNTS
            .with_label_values(&[pn, pt])
            .set(*current_conns);
        if *delta_in > 0 {
            TRAFFIC_IN.with_label_values(&[pn, pt]).inc_by(*delta_in);
        }
        if *delta_out > 0 {
            TRAFFIC_OUT.with_label_values(&[pn, pt]).inc_by(*delta_out);
        }
    }
    for (old_name, old_pt) in type_changed_dead {
        let evicted = record_dead_series_with_cap(&old_name, &old_pt, MAX_DEAD_TRAFFIC_SERIES);
        evict_overflow_dead_series(&evicted);
    }
    // Proxies absent from this scrape leave no trace: their baselines were
    // dropped at the removal sites (prom::proxy_removed, called alongside
    // ProxyMetricsRegistry::remove), so a same-name re-register computes
    // deltas from zero instead of stalling against the pre-removal total.

    for (pt, count) in &type_counts {
        PROXY_COUNTS.with_label_values(&[pt.as_str()]).set(*count);
    }

    // Pool metrics — aggregate from AppState counters + per-client PoolStats
    POOL_HITS.set(i64::try_from(state.pool.hits.load(Ordering::Relaxed)).unwrap_or(i64::MAX));
    POOL_MISSES.set(i64::try_from(state.pool.misses.load(Ordering::Relaxed)).unwrap_or(i64::MAX));
    POOL_DROPS.set(i64::try_from(state.pool.drops.load(Ordering::Relaxed)).unwrap_or(i64::MAX));

    let total_pool_size: i64 = state
        .run_id_to_ctl_tx
        .iter()
        .map(|ctl| ctl.pool_stats.pool_size.load(Ordering::Relaxed))
        .sum();
    POOL_SIZE.set(total_pool_size);

    let total_pending: i64 = state
        .run_id_to_ctl_tx
        .iter()
        .map(|ctl| ctl.pool_stats.pending_requests.load(Ordering::Relaxed))
        .sum();
    POOL_PENDING.set(total_pending);
}

/// Sync global state and render Prometheus text format under `SCRAPE_LOCK` so
/// concurrent scrapes never observe mid-reset gauges.
pub async fn scrape_metrics_text(state: &AppState) -> String {
    let _guard = SCRAPE_LOCK.lock().await;
    sync_from_state(state).await;
    render_metrics_text()
}

/// Render Prometheus text format from the frp registry.
/// Used by the axum /metrics handler.
pub fn render_metrics_text() -> String {
    let mut buf = Vec::with_capacity(16 * 1024);
    let encoder = TextEncoder::new();
    let metric_families = REGISTRY.gather();
    match encoder.encode(&metric_families, &mut buf) {
        Ok(()) => match String::from_utf8(buf) {
            Ok(s) => s,
            Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
        },
        Err(e) => {
            tracing::error!(error = %e, "Prometheus text encoding failed");
            String::new()
        }
    }
}

/// Drop the per-scrape delta baseline(s) for a removed proxy. Called at the
/// proxy-removal sites alongside `ProxyMetricsRegistry::remove`.
///
/// E1 scope (verified against Go frp v0.71.0): the traffic COUNTER label
/// children are intentionally KEPT — Go never deletes label values
/// (`CloseProxy` only `Dec()`s the gauges, metrics/server.go RemoveProxy), so
/// a same-name re-register (the normal client-reconnect path) must CONTINUE
/// the cumulative counter rather than restart it at 0; deleting the child
/// here would drop the Prometheus series on every reconnect. The stale
/// `LAST_TRAFFIC` baseline is the actual defect: after a proxy is removed and
/// re-registered under the same name, the old baseline suppresses deltas
/// until the new registration's cumulative bytes overtake the pre-removal
/// total — undercounting every byte the new registration carries.
fn record_dead_series_with_cap(name: &str, pt: &str, cap: usize) -> Vec<DeadSeriesKey> {
    let mut dead = DEAD_TRAFFIC_SERIES
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    dead.next_gen = dead.next_gen.wrapping_add(1);
    let gen = dead.next_gen;
    let probe: DeadSeriesKey = (Arc::from(name), Arc::from(pt));
    let key: DeadSeriesKey = if let Some(existing_key) = dead
        .gens
        .get_key_value(&probe)
        .map(|(k, _)| (Arc::clone(&k.0), Arc::clone(&k.1)))
    {
        dead.gens.insert(
            (Arc::clone(&existing_key.0), Arc::clone(&existing_key.1)),
            gen,
        );
        existing_key
    } else {
        dead.gens
            .insert((Arc::clone(&probe.0), Arc::clone(&probe.1)), gen);
        probe
    };
    dead.order.push_back((key.0, key.1, gen));

    let mut evicted = Vec::new();
    while dead.gens.len() > cap {
        let Some((old_name, old_pt, old_gen)) = dead.order.pop_front() else {
            break;
        };
        let old_key = (old_name, old_pt);
        if dead.gens.get(&old_key) == Some(&old_gen) {
            dead.gens.remove(&old_key);
            evicted.push(old_key);
        }
    }
    if dead.order.len() > 2 * cap.max(1) {
        let DeadSeriesQueue { order, gens, .. } = &mut *dead;
        order.retain(|(n, t, g)| gens.get(&(Arc::clone(n), Arc::clone(t))) == Some(g));
    }
    evicted
}

fn evict_overflow_dead_series(evicted: &[DeadSeriesKey]) {
    if evicted.is_empty() {
        return;
    }
    let last = LAST_TRAFFIC.lock().unwrap_or_else(|e| e.into_inner());
    for (old_name, old_pt) in evicted {
        let active_same = last
            .get(old_name.as_ref())
            .is_some_and(|(t, _)| t == old_pt.as_ref());
        if !active_same {
            let _ = TRAFFIC_IN.remove_label_values(&[old_name.as_ref(), old_pt.as_ref()]);
            let _ = TRAFFIC_OUT.remove_label_values(&[old_name.as_ref(), old_pt.as_ref()]);
        }
    }
}

/// Remove a freshly registered proxy from `DEAD_TRAFFIC_SERIES` so eviction
/// never deletes its cumulative series before its first non-zero scrape, and
/// retire the prior `(name, old_pt)` label pair when supersession changes type.
pub fn proxy_registered(name: &str, pt: &str, replaced_pt: Option<&str>) {
    {
        let mut dead = DEAD_TRAFFIC_SERIES
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !dead.gens.is_empty() {
            dead.gens.remove(&(Arc::from(name), Arc::from(pt)));
        }
    }
    if let Some(old_pt) = replaced_pt.filter(|old| *old != pt) {
        {
            let mut last = LAST_TRAFFIC.lock().unwrap_or_else(|e| e.into_inner());
            if last.get(name).is_some_and(|(t, _)| t == old_pt) {
                last.remove(name);
            }
        }
        let evicted = record_dead_series_with_cap(name, old_pt, MAX_DEAD_TRAFFIC_SERIES);
        evict_overflow_dead_series(&evicted);
    }
}

async fn proxy_removed_with_cap(name: &str, cap: usize) {
    let _scrape_guard = SCRAPE_LOCK.lock().await;
    let removed = LAST_TRAFFIC
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(name);
    if let Some((pt, _)) = removed {
        let evicted = record_dead_series_with_cap(name, &pt, cap);
        evict_overflow_dead_series(&evicted);
    }
}

pub async fn proxy_removed(name: &str) {
    proxy_removed_with_cap(name, MAX_DEAD_TRAFFIC_SERIES).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The metric statics (REGISTRY / PROXY_COUNTS* / TRAFFIC* /
    /// LAST_TRAFFIC) are process-global, so tests that sync and render
    /// concurrently would reset or observe each other's label children
    /// (sync_from_state resets the gauge vecs on every scrape). Serialize
    /// every test in this module behind one lock.
    static PROM_TEST_LOCK: LazyLock<tokio::sync::Mutex<()>> =
        LazyLock::new(|| tokio::sync::Mutex::new(()));

    #[tokio::test]
    async fn test_all_metrics_registered() {
        let _guard = PROM_TEST_LOCK.lock().await;
        register_all();
        // Verify that register_all() is idempotent (doesn't panic on second call).
        register_all();
        // Verify at least the text render works.
        let text = render_metrics_text();
        assert!(!text.is_empty(), "metrics text should not be empty");
    }

    #[tokio::test]
    async fn test_render_text_format() {
        let _guard = PROM_TEST_LOCK.lock().await;
        register_all();
        // Touch a gauge label so it appears in render output
        PROXY_COUNTS.with_label_values(&["__fmt_test"]).set(1);
        PROXY_COUNTS_DETAILED
            .with_label_values(&["__fmt_test", "__fmt_proxy"])
            .set(1);
        TRAFFIC_IN
            .with_label_values(&["__fmt_proxy", "__fmt_test"])
            .inc_by(0);
        TRAFFIC_OUT
            .with_label_values(&["__fmt_proxy", "__fmt_test"])
            .inc_by(0);
        CONNECTION_COUNTS
            .with_label_values(&["__fmt_proxy", "__fmt_test"])
            .set(0);
        let text = render_metrics_text();
        // HEADER line present for gauge (always renders)
        assert!(text.contains("TYPE frp_server_client_counts gauge"));
        assert!(text.contains("TYPE frp_server_traffic_in counter"));
        // Pool metrics should appear even without touching them (they're plain IntGauges)
        assert!(text.contains("frp_server_pool_hits_total"));
        assert!(text.contains("frp_server_pool_misses_total"));
        assert!(text.contains("frp_server_pool_drops_total"));
        assert!(text.contains("frp_server_pool_size"));
        assert!(text.contains("frp_server_pool_pending_requests"));
        // Cleanup
        PROXY_COUNTS.reset();
        PROXY_COUNTS_DETAILED.reset();
        TRAFFIC_IN.reset();
        TRAFFIC_OUT.reset();
        CONNECTION_COUNTS.reset();
    }

    use crate::control::proxy_ops::unregister_generation_tests::{proxy_info, test_state};

    /// Fabricate an AppState with one registered `tcp` proxy carrying
    /// `in`/`out` cumulative bytes in its metrics registry entry.
    async fn state_with_proxy(
        name: &str,
        bytes_in: u64,
        bytes_out: u64,
    ) -> std::sync::Arc<AppState> {
        let state = test_state();
        state
            .proxy_manager
            .register("run-1".into(), proxy_info(name, "tcp", "run-1", None, 1))
            .await
            .expect("register proxy");
        let m = state.proxy_metrics.get_or_create(name);
        m.record_traffic(bytes_in, bytes_out);
        state
    }

    /// T6: the /metrics data path — sync_from_state over a real AppState
    /// (proxy_manager + ProxyMetricsRegistry) must populate the gauges and
    /// feed the traffic counters the per-scrape deltas (monotonic totals in
    /// the rendered text). None of the pre-existing prom tests exercised
    /// sync_from_state; the delta logic was only hand-replayed.
    #[tokio::test]
    async fn test_sync_from_state_delta_and_render() {
        let _guard = PROM_TEST_LOCK.lock().await;
        register_all();
        let state = test_state();
        // Empty state: gauges render zeroed.
        sync_from_state(&state).await;
        let text = render_metrics_text();
        assert!(
            text.contains("frp_server_client_counts 0"),
            "client gauge should render after an empty sync"
        );

        // Scrape 1: cumulative (100, 50) → deltas (100, 50).
        let pname = "t6-sync-p1";
        let state = state_with_proxy(pname, 100, 50).await;
        sync_from_state(&state).await;
        let text = render_metrics_text();
        assert!(
            text.contains(&format!(
                "frp_server_traffic_in{{name=\"{pname}\",type=\"tcp\"}} 100"
            )),
            "scrape 1 traffic_in missing from render:\n{text}"
        );
        assert!(
            text.contains(&format!(
                "frp_server_traffic_out{{name=\"{pname}\",type=\"tcp\"}} 50"
            )),
            "scrape 1 traffic_out missing from render:\n{text}"
        );
        // TextEncoder sorts label names alphabetically: {name=...,type=...}
        // even though the vec declares ["type", "name"].
        assert!(
            text.contains(&format!(
                "frp_server_proxy_counts_detailed{{name=\"{pname}\",type=\"tcp\"}} 1"
            )),
            "detailed gauge missing from render:\n{text}"
        );
        assert!(
            text.contains("frp_server_proxy_counts{type=\"tcp\"} 1"),
            "type gauge missing from render:\n{text}"
        );

        // Scrape 2: cumulative grows to (250, 120) → deltas (150, 70); the
        // rendered counters must be the cumulative totals (monotonic).
        state
            .proxy_metrics
            .get_or_create(pname)
            .record_traffic(150, 70);
        sync_from_state(&state).await;
        let text = render_metrics_text();
        assert!(
            text.contains(&format!(
                "frp_server_traffic_in{{name=\"{pname}\",type=\"tcp\"}} 250"
            )),
            "scrape 2 traffic_in must accumulate to the cumulative total:\n{text}"
        );
        assert!(
            text.contains(&format!(
                "frp_server_traffic_out{{name=\"{pname}\",type=\"tcp\"}} 120"
            )),
            "scrape 2 traffic_out must accumulate to the cumulative total:\n{text}"
        );

        // Cleanup this test's registry + baseline so parallel tests are not
        // affected by the shared statics.
        state.proxy_manager.remove(pname).await;
        state.proxy_metrics.remove(pname);
        proxy_removed(pname).await;
    }

    /// E1: after a proxy is removed and re-registered under the same name
    /// (the normal client-reconnect path), the traffic counters must
    /// CONTINUE accumulating — the delta machinery must not stall against
    /// the pre-removal baseline. The removal sites call `proxy_removed` to
    /// drop the stale baseline; the counter children themselves are kept
    /// (Go v0.71.0 never deletes label values — CloseProxy only Dec()s the
    /// gauges), so re-registration continues the same series.
    #[tokio::test]
    async fn test_sync_re_registered_proxy_continues_counter() {
        let _guard = PROM_TEST_LOCK.lock().await;
        register_all();
        let pname = "t6-e1-rereg";
        // Registration #1: cumulative 100 → rendered 100.
        let state = state_with_proxy(pname, 100, 0).await;
        sync_from_state(&state).await;
        let text = render_metrics_text();
        assert!(
            text.contains(&format!(
                "frp_server_traffic_in{{name=\"{pname}\",type=\"tcp\"}} 100"
            )),
            "registration #1 traffic must render:\n{text}"
        );

        // Proxy removed (mirrors the hook sequence at the CloseProxy /
        // control-sweep / dashboard-delete / prune removal sites).
        state.proxy_manager.remove(pname).await;
        state.proxy_metrics.remove(pname);
        proxy_removed(pname).await;

        // Registration #2 (same name, fresh registry entry): cumulative 40
        // from zero. With the stale baseline dropped, the delta is 40 and
        // the counter continues to 140 — without `proxy_removed` the stale
        // baseline (100) suppresses the delta and the counter stalls at 100.
        let state = state_with_proxy(pname, 40, 0).await;
        sync_from_state(&state).await;
        let text = render_metrics_text();
        assert!(
            text.contains(&format!(
                "frp_server_traffic_in{{name=\"{pname}\",type=\"tcp\"}} 140"
            )),
            "re-registered proxy must CONTINUE the cumulative counter (stale \
             baseline suppressed the delta?):\n{text}"
        );

        state.proxy_manager.remove(pname).await;
        state.proxy_metrics.remove(pname);
        proxy_removed(pname).await;
    }

    #[tokio::test]
    async fn test_delta_tracking_no_reset() {
        let _guard = PROM_TEST_LOCK.lock().await;
        register_all();

        // Simulate two sequential scrapes:
        // Scrape 1: cumulative in=100, out=50 → delta in=100, out=50
        // Scrape 2: cumulative in=250, out=120 → delta in=150, out=70
        // After both scrapes, counter should be 100+150=250 in, 50+70=120 out
        {
            let mut lt = LAST_TRAFFIC.lock().unwrap_or_else(|e| e.into_inner());
            // Scrape 1: first visit → no previous record, delta = cumulative
            let (prev_in, prev_out) = lt.remove("delta_test").map(|(_, p)| p).unwrap_or((0, 0));
            assert_eq!((prev_in, prev_out), (0, 0));
            let delta_in = 100u64.saturating_sub(prev_in);
            let delta_out = 50u64.saturating_sub(prev_out);
            assert_eq!((delta_in, delta_out), (100, 50));
            lt.insert("delta_test".to_string(), ("tcp".to_string(), (100, 50)));
        }
        // Scrape 2: cumulative increased
        {
            let mut lt = LAST_TRAFFIC.lock().unwrap_or_else(|e| e.into_inner());
            let (prev_in, prev_out) = lt.remove("delta_test").map(|(_, p)| p).unwrap_or((0, 0));
            assert_eq!((prev_in, prev_out), (100, 50));
            let delta_in = 250u64.saturating_sub(prev_in);
            let delta_out = 120u64.saturating_sub(prev_out);
            assert_eq!((delta_in, delta_out), (150, 70));
            lt.insert("delta_test".to_string(), ("tcp".to_string(), (250, 120)));
        }

        // Cleanup
        LAST_TRAFFIC
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    #[tokio::test]
    async fn test_scrape_metrics_text_serializes_cleanly_and_bounds_dead_series() {
        let _guard = PROM_TEST_LOCK.lock().await;
        register_all();

        let state = std::sync::Arc::new(state_with_proxy("t-scrape-1", 10, 20).await);
        let (r1, r2) = tokio::join!(scrape_metrics_text(&state), scrape_metrics_text(&state));
        assert!(r1.contains("frp_server_proxy_counts_detailed{name=\"t-scrape-1\",type=\"tcp\"} 1"));
        assert!(r2.contains("frp_server_proxy_counts_detailed{name=\"t-scrape-1\",type=\"tcp\"} 1"));

        state.proxy_manager.remove("t-scrape-1").await;
        state.proxy_metrics.remove("t-scrape-1");
        proxy_removed("t-scrape-1").await;

        // Dead series queue bounds at cap without duplicates and evicts oldest.
        {
            let mut dead = DEAD_TRAFFIC_SERIES
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            dead.order.clear();
            dead.gens.clear();
            dead.next_gen = 0;
        }
        assert!(record_dead_series_with_cap("p1", "tcp", 2).is_empty());
        assert!(record_dead_series_with_cap("p1", "tcp", 2).is_empty());
        assert!(record_dead_series_with_cap("p2", "tcp", 2).is_empty());
        let evicted = record_dead_series_with_cap("p3", "tcp", 2);
        assert_eq!(evicted, vec![(Arc::from("p1"), Arc::from("tcp"))]);
        {
            let mut dead = DEAD_TRAFFIC_SERIES
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            dead.order.clear();
            dead.gens.clear();
            dead.next_gen = 0;
        }
    }

    #[tokio::test]
    async fn test_dead_series_eviction_preserves_reregistered_zero_byte_proxy() {
        let _guard = PROM_TEST_LOCK.lock().await;
        register_all();
        {
            let mut dead = DEAD_TRAFFIC_SERIES
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            dead.order.clear();
            dead.gens.clear();
            dead.next_gen = 0;
        }

        let live = "t-live-zero-rereg";
        let state = state_with_proxy(live, 90, 0).await;
        sync_from_state(&state).await;
        state.proxy_manager.remove(live).await;
        state.proxy_metrics.remove(live);
        proxy_removed_with_cap(live, 2).await;

        // Re-register with 0 bytes: `proxy_registered` must clear `(live, tcp)`
        // from DEAD_TRAFFIC_SERIES so subsequent churn does not drop its series.
        state
            .proxy_manager
            .register("run-2".into(), proxy_info(live, "tcp", "run-2", None, 2))
            .await
            .unwrap();
        proxy_registered(live, "tcp", None);

        for churn in ["t-dead-1", "t-dead-2", "t-dead-3"] {
            let s = state_with_proxy(churn, 10, 0).await;
            sync_from_state(&s).await;
            s.proxy_manager.remove(churn).await;
            s.proxy_metrics.remove(churn);
            proxy_removed_with_cap(churn, 2).await;
        }

        let text = render_metrics_text();
        assert!(
            text.contains(&format!(
                "frp_server_traffic_in{{name=\"{live}\",type=\"tcp\"}} 90"
            )),
            "re-registered 0-byte proxy series must survive unrelated dead eviction:\n{text}"
        );

        state.proxy_manager.remove(live).await;
        proxy_removed(live).await;
        let _ = TRAFFIC_IN.remove_label_values(&[live, "tcp"]);
        let _ = TRAFFIC_OUT.remove_label_values(&[live, "tcp"]);
        for churn in ["t-dead-2", "t-dead-3"] {
            let _ = TRAFFIC_IN.remove_label_values(&[churn, "tcp"]);
            let _ = TRAFFIC_OUT.remove_label_values(&[churn, "tcp"]);
        }
        let mut dead = DEAD_TRAFFIC_SERIES
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        dead.order.clear();
        dead.gens.clear();
        dead.next_gen = 0;
    }

    /// #5788: superseding a proxy with a different type must atomically detach
    /// old `ProxyMetrics` and clear the old `LAST_TRAFFIC` watermark so the new
    /// type's Prometheus counter starts from 0 and advances only on new traffic,
    /// without marking `(name, new_type)` as a dead series.
    #[tokio::test]
    async fn test_type_changing_supersession_isolates_prom_counters() {
        let _guard = PROM_TEST_LOCK.lock().await;
        register_all();
        {
            let mut dead = DEAD_TRAFFIC_SERIES
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            dead.order.clear();
            dead.gens.clear();
            dead.next_gen = 0;
        }

        let pname = "t-type-chg-p1";
        let state = state_with_proxy(pname, 1024, 512).await;
        let old_m = state.proxy_metrics.get(pname).expect("old metrics");
        let old_guard = frp_core::metrics::ConnGuard::new(old_m.clone());
        sync_from_state(&state).await;
        let text = render_metrics_text();
        assert!(
            text.contains(&format!(
                "frp_server_traffic_in{{name=\"{pname}\",type=\"tcp\"}} 1024"
            )),
            "initial tcp traffic_in missing:\n{text}"
        );
        assert!(
            text.contains(&format!(
                "frp_server_connection_counts{{name=\"{pname}\",type=\"tcp\"}} 1"
            )),
            "initial tcp connection_counts missing:\n{text}"
        );

        // Supersede "tcp" -> "udp" atomically via register_or_replace_with_metrics.
        state
            .proxy_manager
            .register_or_replace_with_metrics(
                "run-1".into(),
                proxy_info(pname, "udp", "run-1", None, 2),
                &state.proxy_metrics,
            )
            .await
            .expect("type-changing supersession must succeed");
        assert!(state.proxy_metrics.get(pname).is_none());
        {
            let dead = DEAD_TRAFFIC_SERIES
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            assert!(
                dead.gens
                    .contains_key(&(Arc::from(pname), Arc::from("tcp"))),
                "old (name, tcp) series must be retired to DEAD_TRAFFIC_SERIES"
            );
            assert!(
                !dead
                    .gens
                    .contains_key(&(Arc::from(pname), Arc::from("udp"))),
                "new (name, udp) series must NOT be marked dead"
            );
        }

        // Immediate 0-byte scrape must not leak old bytes or active conn onto udp.
        sync_from_state(&state).await;
        let text = render_metrics_text();
        assert!(
            text.contains(&format!(
                "frp_server_connection_counts{{name=\"{pname}\",type=\"udp\"}} 0"
            )),
            "new udp connection_counts must start at 0:\n{text}"
        );
        assert!(
            !text.contains(&format!(
                "frp_server_traffic_in{{name=\"{pname}\",type=\"udp\"}}"
            )),
            "old tcp bytes must never leak onto udp traffic_in at 0 bytes:\n{text}"
        );
        assert!(
            !text.contains(&format!(
                "frp_server_traffic_out{{name=\"{pname}\",type=\"udp\"}}"
            )),
            "old tcp bytes must never leak onto udp traffic_out at 0 bytes:\n{text}"
        );

        // Dropping the old guard and writing to the old Arc must not affect udp;
        // recording 100/40 on the new udp proxy must advance udp counters to 100/40 only.
        drop(old_guard);
        old_m.record_traffic(500, 200);
        state
            .proxy_metrics
            .get_or_create(pname)
            .record_traffic(100, 40);
        sync_from_state(&state).await;
        let text = render_metrics_text();
        assert!(
            text.contains(&format!(
                "frp_server_traffic_in{{name=\"{pname}\",type=\"udp\"}} 100"
            )),
            "udp traffic_in must advance only to 100:\n{text}"
        );
        assert!(
            text.contains(&format!(
                "frp_server_traffic_out{{name=\"{pname}\",type=\"udp\"}} 40"
            )),
            "udp traffic_out must advance only to 40:\n{text}"
        );
        {
            let dead = DEAD_TRAFFIC_SERIES
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            assert!(
                !dead
                    .gens
                    .contains_key(&(Arc::from(pname), Arc::from("udp"))),
                "live (name, udp) series must NOT be in DEAD_TRAFFIC_SERIES"
            );
        }

        // Cleanup shared globals.
        state.proxy_manager.remove(pname).await;
        state.proxy_metrics.remove(pname);
        proxy_removed(pname).await;
        let _ = TRAFFIC_IN.remove_label_values(&[pname, "tcp"]);
        let _ = TRAFFIC_OUT.remove_label_values(&[pname, "tcp"]);
        let _ = TRAFFIC_IN.remove_label_values(&[pname, "udp"]);
        let _ = TRAFFIC_OUT.remove_label_values(&[pname, "udp"]);
        let mut dead = DEAD_TRAFFIC_SERIES
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        dead.order.clear();
        dead.gens.clear();
        dead.next_gen = 0;
    }

    #[tokio::test]
    async fn test_reverse_toctou_stale_type_cannot_read_new_type_metrics() {
        let _guard = PROM_TEST_LOCK.lock().await;
        register_all();
        {
            let mut dead = DEAD_TRAFFIC_SERIES
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            dead.order.clear();
            dead.gens.clear();
            dead.next_gen = 0;
        }

        let pname = "t-rev-toctou-p1";
        let state = state_with_proxy(pname, 50, 0).await;
        let stale_tcp_info = state.proxy_manager.get(pname).await.expect("tcp proxy");
        assert_eq!(stale_tcp_info.proxy_type, "tcp");

        // Baseline scrape records 50 bytes on tcp.
        sync_from_state(&state).await;
        let before = render_metrics_text();
        assert!(
            before.contains(&format!(
                "frp_server_traffic_in{{name=\"{pname}\",type=\"tcp\"}} 50"
            )),
            "baseline tcp traffic_in missing:\n{before}"
        );

        // Supersede tcp -> http after stale_tcp_info was snapshotted, then record 200 bytes on http.
        state
            .proxy_manager
            .register_or_replace_with_metrics(
                "run-1".into(),
                proxy_info(pname, "http", "run-1", None, 2),
                &state.proxy_metrics,
            )
            .await
            .expect("tcp -> http supersession must succeed");
        state
            .proxy_metrics
            .get_or_create(pname)
            .record_traffic(200, 0);

        // Stale tcp ProxyInfo must not read http's ProxyMetrics.
        assert!(
            state
                .proxy_manager
                .snapshot_metrics(pname, &stale_tcp_info.proxy_type, &state.proxy_metrics)
                .is_none(),
            "stale tcp ProxyInfo must not read http's ProxyMetrics"
        );
        assert!(
            state
                .proxy_manager
                .snapshot_metrics(pname, "http", &state.proxy_metrics)
                .is_some(),
            "live http ProxyInfo must read http's ProxyMetrics"
        );

        // Scrape credits the 200 bytes only to http, with 0 additional bytes on tcp.
        sync_from_state(&state).await;
        let after = render_metrics_text();
        assert!(
            after.contains(&format!(
                "frp_server_traffic_in{{name=\"{pname}\",type=\"tcp\"}} 50"
            )),
            "tcp traffic_in must stay at 50 (0 additional bytes):\n{after}"
        );
        assert!(
            after.contains(&format!(
                "frp_server_traffic_in{{name=\"{pname}\",type=\"http\"}} 200"
            )),
            "http traffic_in must receive exactly 200 bytes:\n{after}"
        );
        {
            let last = LAST_TRAFFIC.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(
                last.get(pname),
                Some(&("http".to_string(), (200, 0))),
                "LAST_TRAFFIC must record http baseline, never stale tcp"
            );
        }

        // Cleanup shared globals.
        state.proxy_manager.remove(pname).await;
        state.proxy_metrics.remove(pname);
        proxy_removed(pname).await;
        let _ = TRAFFIC_IN.remove_label_values(&[pname, "tcp"]);
        let _ = TRAFFIC_OUT.remove_label_values(&[pname, "tcp"]);
        let _ = TRAFFIC_IN.remove_label_values(&[pname, "http"]);
        let _ = TRAFFIC_OUT.remove_label_values(&[pname, "http"]);
        let mut dead = DEAD_TRAFFIC_SERIES
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        dead.order.clear();
        dead.gens.clear();
        dead.next_gen = 0;
    }

    #[tokio::test]
    async fn dead_traffic_series_compacts_stale_generations_and_preserves_reregistered() {
        let _guard = PROM_TEST_LOCK.lock().await;
        register_all();
        {
            let mut dead = DEAD_TRAFFIC_SERIES
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            dead.order.clear();
            dead.gens.clear();
            dead.next_gen = 0;
        }

        // 1) Churn stale generations past `2 * cap` (`cap = 3` => threshold `6`)
        //    via `proxy_registered` + repeated refreshes without exceeding `cap`
        //    distinct series, and verify `order` compacts stale nodes down to
        //    live `gens`.
        let cap = 3;
        assert!(record_dead_series_with_cap("c-p1", "tcp", cap).is_empty());
        assert!(record_dead_series_with_cap("c-p2", "tcp", cap).is_empty());
        proxy_registered("c-p1", "tcp", None);
        assert!(record_dead_series_with_cap("c-p1", "tcp", cap).is_empty());
        assert!(record_dead_series_with_cap("c-p2", "tcp", cap).is_empty());
        assert!(record_dead_series_with_cap("c-p2", "tcp", cap).is_empty());
        {
            let dead = DEAD_TRAFFIC_SERIES
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            assert_eq!(dead.gens.len(), 2);
            assert_eq!(
                dead.order.len(),
                5,
                "below 2 * cap, lazy generation nodes avoid O(N) removal"
            );
        }

        // Two more refreshes push `order.len()` to 7 (> 2 * 3 = 6), triggering
        // compaction of all stale generation nodes.
        assert!(record_dead_series_with_cap("c-p1", "tcp", cap).is_empty());
        assert!(record_dead_series_with_cap("c-p2", "tcp", cap).is_empty());
        {
            let dead = DEAD_TRAFFIC_SERIES
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            assert_eq!(dead.gens.len(), 2);
            assert_eq!(
                dead.order.len(),
                2,
                "crossing > 2 * cap must compact stale VecDeque entries"
            );
            for (n, t, g) in &dead.order {
                assert_eq!(
                    dead.gens
                        .get(&(std::sync::Arc::clone(n), std::sync::Arc::clone(t))),
                    Some(g),
                    "compacted queue must retain only current generation entries"
                );
            }
        }

        // 2) Overflow eviction must skip both refreshed and re-registered
        //    stale generations and never evict active/refreshed series.
        {
            let mut dead = DEAD_TRAFFIC_SERIES
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            dead.order.clear();
            dead.gens.clear();
            dead.next_gen = 0;
        }
        TRAFFIC_IN
            .with_label_values(&["c-rereg-b", "tcp"])
            .inc_by(77);
        TRAFFIC_IN
            .with_label_values(&["c-refresh-a", "tcp"])
            .inc_by(55);
        TRAFFIC_IN
            .with_label_values(&["c-victim-c", "tcp"])
            .inc_by(33);

        assert!(record_dead_series_with_cap("c-refresh-a", "tcp", cap).is_empty());
        assert!(record_dead_series_with_cap("c-rereg-b", "tcp", cap).is_empty());
        assert!(record_dead_series_with_cap("c-victim-c", "tcp", cap).is_empty());
        // Refresh `c-refresh-a` so its initial node at front is stale and
        // `c-victim-c` becomes the oldest live dead series once `c-rereg-b`
        // re-registers.
        assert!(record_dead_series_with_cap("c-refresh-a", "tcp", cap).is_empty());
        proxy_registered("c-rereg-b", "tcp", None);

        // Live dead series are `{c-victim-c, c-refresh-a}` (2 < cap=3), so
        // adding `c-fresh-d` brings live count to 3 without eviction.
        assert!(record_dead_series_with_cap("c-fresh-d", "tcp", cap).is_empty());
        // Adding `c-fresh-e` overflows cap=3 and must evict ONLY `c-victim-c`.
        let evicted = record_dead_series_with_cap("c-fresh-e", "tcp", cap);
        assert_eq!(evicted.len(), 1);
        assert_eq!(
            (evicted[0].0.as_ref(), evicted[0].1.as_ref()),
            ("c-victim-c", "tcp")
        );
        evict_overflow_dead_series(&evicted);

        let text = render_metrics_text();
        assert!(
            text.contains("frp_server_traffic_in{name=\"c-rereg-b\",type=\"tcp\"} 77"),
            "re-registered series must survive dead-series overflow:\n{text}"
        );
        assert!(
            text.contains("frp_server_traffic_in{name=\"c-refresh-a\",type=\"tcp\"} 55"),
            "refreshed dead series must not be evicted by its stale generation:\n{text}"
        );
        assert!(
            !text.contains("frp_server_traffic_in{name=\"c-victim-c\",type=\"tcp\"}"),
            "oldest live dead series must be evicted:\n{text}"
        );

        for name in [
            "c-rereg-b",
            "c-refresh-a",
            "c-victim-c",
            "c-fresh-d",
            "c-fresh-e",
        ] {
            let _ = TRAFFIC_IN.remove_label_values(&[name, "tcp"]);
            let _ = TRAFFIC_OUT.remove_label_values(&[name, "tcp"]);
        }
        let mut dead = DEAD_TRAFFIC_SERIES
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        dead.order.clear();
        dead.gens.clear();
        dead.next_gen = 0;
    }
}
