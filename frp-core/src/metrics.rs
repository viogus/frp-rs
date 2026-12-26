use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

/// Interval (in coarse monotonic seconds) at which streaming bridges flush
/// sub-1 MiB accumulated byte counters to [`ProxyMetrics`].
pub const METRICS_FLUSH_INTERVAL_SECS: u64 = 5;

static COARSE_MONO_SECS: AtomicU64 = AtomicU64::new(0);

enum CoarseClockState {
    Ticker,
    Fallback(std::time::Instant),
}

static COARSE_CLOCK: OnceLock<CoarseClockState> = OnceLock::new();

fn init_coarse_clock() -> CoarseClockState {
    let origin = std::time::Instant::now();
    match std::thread::Builder::new()
        .name("frp-coarse-clock".into())
        .spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(1));
            COARSE_MONO_SECS.store(origin.elapsed().as_secs(), Ordering::Relaxed);
        }) {
        Ok(_handle) => CoarseClockState::Ticker,
        Err(_) => CoarseClockState::Fallback(origin),
    }
}

/// Process-wide coarse monotonic clock in seconds.
///
/// Backed by a lazily spawned 1s background ticker thread updating an atomic
/// timestamp so hot read/write loops avoid per-chunk `Instant::now()` syscalls;
/// falls back to `Instant::elapsed()` only if OS thread creation fails.
#[inline]
pub fn coarse_mono_secs() -> u64 {
    #[cfg(test)]
    if let Some(secs) = TEST_COARSE_CLOCK_SECS.with(std::cell::Cell::get) {
        return secs;
    }
    match COARSE_CLOCK.get_or_init(init_coarse_clock) {
        CoarseClockState::Ticker => COARSE_MONO_SECS.load(Ordering::Relaxed),
        CoarseClockState::Fallback(origin) => origin.elapsed().as_secs(),
    }
}

#[cfg(test)]
std::thread_local! {
    static TEST_COARSE_CLOCK_SECS: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) struct TestCoarseClockGuard;

#[cfg(test)]
impl TestCoarseClockGuard {
    pub(crate) fn new(initial_secs: u64) -> Self {
        TEST_COARSE_CLOCK_SECS.with(|c| c.set(Some(initial_secs)));
        Self
    }

    pub(crate) fn advance(&self, delta_secs: u64) {
        TEST_COARSE_CLOCK_SECS.with(|c| {
            let cur = c.get().unwrap_or(0);
            c.set(Some(cur.saturating_add(delta_secs)));
        });
    }
}

#[cfg(test)]
impl Drop for TestCoarseClockGuard {
    fn drop(&mut self) {
        TEST_COARSE_CLOCK_SECS.with(|c| c.set(None));
    }
}

/// Cache-line-padded `AtomicU64` (`#[repr(align(128))]`) preventing false sharing
/// between hot directional traffic counters across concurrent tasks.
#[repr(align(128))]
#[derive(Default)]
pub struct CachePaddedAtomicU64(AtomicU64);

impl CachePaddedAtomicU64 {
    #[inline]
    pub const fn new(val: u64) -> Self {
        Self(AtomicU64::new(val))
    }

    #[inline]
    pub fn load(&self, order: Ordering) -> u64 {
        self.0.load(order)
    }

    #[inline]
    pub fn store(&self, val: u64, order: Ordering) {
        self.0.store(val, order);
    }

    #[inline]
    pub fn fetch_add(&self, val: u64, order: Ordering) -> u64 {
        self.0.fetch_add(val, order)
    }

    #[inline]
    pub fn fetch_sub(&self, val: u64, order: Ordering) -> u64 {
        self.0.fetch_sub(val, order)
    }
}

impl std::fmt::Debug for CachePaddedAtomicU64 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::ops::Deref for CachePaddedAtomicU64 {
    type Target = AtomicU64;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Per-proxy traffic counters using atomics for lock-free reads.
pub struct ProxyMetrics {
    pub name: String,
    pub bytes_in: CachePaddedAtomicU64,
    pub bytes_out: CachePaddedAtomicU64,
    pub current_conns: AtomicI64,
    pub total_conns: AtomicU64,
    /// Per-day rolling traffic history (index 0 = today, 6 = 6 days ago).
    pub daily: TrafficHistory,
}

impl std::fmt::Debug for ProxyMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyMetrics")
            .field("name", &self.name)
            .field("bytes_in", &self.bytes_in)
            .field("bytes_out", &self.bytes_out)
            .field("current_conns", &self.current_conns)
            .field("total_conns", &self.total_conns)
            .finish_non_exhaustive()
    }
}

impl ProxyMetrics {
    pub fn new(name: String) -> Self {
        Self {
            name,
            bytes_in: CachePaddedAtomicU64::new(0),
            bytes_out: CachePaddedAtomicU64::new(0),
            current_conns: AtomicI64::new(0),
            total_conns: AtomicU64::new(0),
            daily: TrafficHistory::new(),
        }
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
            current_conns: self.current_conns.load(Ordering::Relaxed),
            total_conns: self.total_conns.load(Ordering::Relaxed),
        }
    }

    #[inline]
    pub fn bytes_in(&self) -> u64 {
        self.bytes_in.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn bytes_out(&self) -> u64 {
        self.bytes_out.load(Ordering::Relaxed)
    }

    /// Record traffic delta. Updates atomic counters and per-day history.
    pub fn record_traffic(&self, delta_in: u64, delta_out: u64) {
        if delta_in > 0 {
            self.bytes_in.fetch_add(delta_in, Ordering::Relaxed);
        }
        if delta_out > 0 {
            self.bytes_out.fetch_add(delta_out, Ordering::Relaxed);
        }
        self.daily.record(delta_in, delta_out);
    }
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct MetricsSnapshot {
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub current_conns: i64,
    pub total_conns: u64,
}

// ── 7-day rolling traffic history ────────────────────────────────────

/// Per-day traffic ring buffer. Index 0 = today, 6 = 6 days ago.
/// Rotates automatically on day change. Go frp v0.70.0 compat.
///
/// **The day boundary is UTC, deliberately diverging from Go.** Go's
/// `DateCounter` rotates on the server's local calendar date
/// (`pkg/util/metric/date_counter.go`); this buffer uses UTC epoch days because
/// a portable local-date source would need a timezone database (or a
/// per-platform `localtime_r`, unavailable on every shipped target). Totals
/// agree; only traffic in the hours around local midnight lands in a different
/// bucket. Recorded in `docs/go-frp-compat-audit.md` § Deliberate divergences.
pub struct TrafficHistory {
    traffic_in: [AtomicU64; 7],
    traffic_out: [AtomicU64; 7],
    last_day: AtomicU32,
    rotate_lock: Mutex<()>,
}

impl Default for TrafficHistory {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficHistory {
    pub fn new() -> Self {
        Self::at_day(days_since_epoch())
    }

    /// Constructor pinned to an explicit `last_day` (tests stand in for a
    /// midnight rollover without clock injection; `new()` passes today).
    fn at_day(last_day: u32) -> Self {
        Self {
            traffic_in: std::array::from_fn(|_| AtomicU64::new(0)),
            traffic_out: std::array::from_fn(|_| AtomicU64::new(0)),
            last_day: AtomicU32::new(last_day),
            rotate_lock: Mutex::new(()),
        }
    }

    pub fn record(&self, delta_in: u64, delta_out: u64) {
        let today = days_since_epoch();
        if self.last_day.load(Ordering::Acquire) < today {
            self.rotate_slow();
        }
        if delta_in > 0 {
            self.traffic_in[0].fetch_add(delta_in, Ordering::Relaxed);
        }
        if delta_out > 0 {
            self.traffic_out[0].fetch_add(delta_out, Ordering::Relaxed);
        }
    }

    /// Roll the buffer forward when `today` has moved past `last_day`
    /// (shift the tail down, zero the vacated slots, update `last_day`).
    /// Mirrors Go `StandardDateCounter.rotate` (`pkg/util/metric/date_counter.go`):
    /// a jump of >= 7 days zeroes the whole buffer, while `today <= prev`
    /// (stale pre-midnight preempt or clock skew) is a non-destructive no-op.
    ///
    /// Slot 0 is drained atomically first (`swap(0, AcqRel)`) so any
    /// concurrent `record()` landing on slot 0 for the new day is preserved.
    #[cold]
    fn rotate_slow(&self) {
        let _guard = self.rotate_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.rotate_locked(days_since_epoch());
    }

    fn rotate_locked(&self, today: u32) {
        let prev = self.last_day.load(Ordering::Acquire);
        if today <= prev {
            return;
        }
        let shift = ((today - prev) as usize).min(7);
        let prev_in0 = self.traffic_in[0].swap(0, Ordering::AcqRel);
        let prev_out0 = self.traffic_out[0].swap(0, Ordering::AcqRel);
        for i in (shift..7).rev() {
            let src_in = if i == shift {
                prev_in0
            } else {
                self.traffic_in[i - shift].load(Ordering::Relaxed)
            };
            let src_out = if i == shift {
                prev_out0
            } else {
                self.traffic_out[i - shift].load(Ordering::Relaxed)
            };
            self.traffic_in[i].store(src_in, Ordering::Relaxed);
            self.traffic_out[i].store(src_out, Ordering::Relaxed);
        }
        for i in 1..shift {
            self.traffic_in[i].store(0, Ordering::Relaxed);
            self.traffic_out[i].store(0, Ordering::Relaxed);
        }
        self.last_day.store(today, Ordering::Release);
    }

    /// Return (traffic_in[7], traffic_out[7]) where index 0 = today.
    ///
    /// Rotates on read like Go `DateCounter.GetLastDaysCount` (it calls
    /// `c.rotate(now)` under the lock before copying): after a midnight
    /// rollover with no traffic, a read must shift the old "today" into
    /// index 1 and zero index 0 — otherwise the previous day's bytes stay
    /// labeled "today" until the next record (review-round finding).
    pub fn snapshot(&self) -> ([u64; 7], [u64; 7]) {
        let _guard = self.rotate_lock.lock().unwrap_or_else(|e| e.into_inner());
        let today = days_since_epoch();
        if self.last_day.load(Ordering::Acquire) < today {
            self.rotate_locked(today);
        }
        let tin = std::array::from_fn(|i| self.traffic_in[i].load(Ordering::Relaxed));
        let tout = std::array::from_fn(|i| self.traffic_out[i].load(Ordering::Relaxed));
        (tin, tout)
    }
}

/// UTC days since the Unix epoch — the bucket index for [`TrafficHistory`].
/// See the type docs for the deliberate UTC-vs-local-date divergence.
fn days_since_epoch() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (d.as_secs() / 86400) as u32)
        .unwrap_or(0)
}

// ── Registry ─────────────────────────────────────────────────────────

#[derive(Debug, Default)]
pub struct ProxyMetricsRegistry {
    metrics: RwLock<HashMap<String, Arc<ProxyMetrics>>>,
}

impl ProxyMetricsRegistry {
    pub fn new() -> Self {
        Self {
            metrics: RwLock::new(HashMap::new()),
        }
    }

    pub fn get_or_create(&self, name: &str) -> Arc<ProxyMetrics> {
        // Read-first: bridge setup calls this on every connection and the
        // entry almost always exists — avoid taking the write lock (which
        // excludes all other readers) on the hot path. The create path
        // re-checks under the write lock, so a concurrent insert between
        // the two looks up the existing entry (same semantics as entry()).
        if let Some(metrics) = self
            .metrics
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
        {
            return metrics.clone();
        }
        let mut map = self.metrics.write().unwrap_or_else(|e| e.into_inner());
        map.entry(name.to_string())
            .or_insert_with(|| Arc::new(ProxyMetrics::new(name.to_string())))
            .clone()
    }

    pub fn get(&self, name: &str) -> Option<Arc<ProxyMetrics>> {
        self.metrics
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .cloned()
    }

    pub fn remove(&self, name: &str) {
        self.metrics
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name);
    }
}

/// Connection guard: +1 current_conns + total_conns on creation,
/// -1 current_conns on drop.
pub struct ConnGuard {
    metrics: Arc<ProxyMetrics>,
}

impl ConnGuard {
    pub fn new(metrics: Arc<ProxyMetrics>) -> Self {
        metrics.current_conns.fetch_add(1, Ordering::Relaxed);
        metrics.total_conns.fetch_add(1, Ordering::Relaxed);
        Self { metrics }
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.metrics.current_conns.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_snapshot_counts() {
        let m = ProxyMetrics::new("t".into());
        m.record_traffic(100, 200);
        let s = m.snapshot();
        assert_eq!(s.bytes_in, 100);
        assert_eq!(s.bytes_out, 200);
    }

    #[test]
    fn test_registry_reuses_metrics() {
        let reg = ProxyMetricsRegistry::new();
        let m1 = reg.get_or_create("p1");
        m1.record_traffic(10, 0);
        let m2 = reg.get_or_create("p1");
        assert_eq!(m2.snapshot().bytes_in, 10);
    }

    #[test]
    fn test_registry_remove() {
        let reg = ProxyMetricsRegistry::new();
        reg.get_or_create("p1");
        assert!(reg.get("p1").is_some());
        reg.remove("p1");
        assert!(reg.get("p1").is_none());
    }

    #[test]
    fn test_conn_guard_lifecycle() {
        let m = Arc::new(ProxyMetrics::new("g".into()));
        assert_eq!(m.snapshot().current_conns, 0);
        {
            let _g = ConnGuard::new(m.clone());
            assert_eq!(m.snapshot().current_conns, 1);
            assert_eq!(m.snapshot().total_conns, 1);
        }
        assert_eq!(m.snapshot().current_conns, 0);
        assert_eq!(m.snapshot().total_conns, 1);
    }

    #[test]
    fn test_traffic_history_initial() {
        let h = TrafficHistory::new();
        let (tin, tout) = h.snapshot();
        assert_eq!(tin, [0; 7]);
        assert_eq!(tout, [0; 7]);
    }

    #[test]
    fn test_traffic_history_record_today() {
        let h = TrafficHistory::new();
        h.record(100, 200);
        let (tin, tout) = h.snapshot();
        assert_eq!(tin[0], 100);
        assert_eq!(tout[0], 200);
        assert_eq!(tin[1], 0);
    }

    #[test]
    fn test_traffic_history_accumulates() {
        let h = TrafficHistory::new();
        h.record(10, 20);
        h.record(30, 40);
        let (tin, tout) = h.snapshot();
        assert_eq!(tin[0], 40);
        assert_eq!(tout[0], 60);
    }

    /// Read-side midnight rollover (Go DateCounter parity): yesterday's
    /// bytes sit at index 0 (they were "today" when recorded), the clock
    /// crosses midnight, and a SNAPSHOT with no intervening record must
    /// shift them into index 1 and zero index 0 — the old code returned
    /// the unrotated buffer, labeling yesterday's bytes "today" until the
    /// next record().
    #[test]
    fn test_traffic_history_snapshot_rotates_after_midnight() {
        let today = days_since_epoch();
        let h = TrafficHistory::at_day(today - 1);
        h.traffic_in[0].store(100, Ordering::Relaxed);
        h.traffic_out[0].store(200, Ordering::Relaxed);
        let (tin, tout) = h.snapshot();
        assert_eq!(
            tin[0], 0,
            "today's slot must be zeroed on the read rotation"
        );
        assert_eq!(tin[1], 100, "yesterday's bytes shift to index 1");
        assert_eq!(tout[0], 0);
        assert_eq!(tout[1], 200);
        // Rotation is idempotent on the same day: a second read is stable.
        let (tin2, _) = h.snapshot();
        assert_eq!(tin2[0], 0);
        assert_eq!(tin2[1], 100);
    }

    #[test]
    fn test_traffic_history_rotate_ignores_stale_or_backward_day() {
        let today = days_since_epoch();
        let h = TrafficHistory::at_day(today);
        h.traffic_in[0].store(55, Ordering::Relaxed);
        h.traffic_in[1].store(66, Ordering::Relaxed);
        h.traffic_out[0].store(77, Ordering::Relaxed);

        {
            let _g = h.rotate_lock.lock().unwrap();
            h.rotate_locked(today - 1);
        }

        assert_eq!(h.last_day.load(Ordering::Acquire), today);
        let (tin, tout) = h.snapshot();
        assert_eq!(tin[0], 55);
        assert_eq!(tin[1], 66);
        assert_eq!(tout[0], 77);
    }

    #[test]
    fn test_traffic_history_multi_day_and_week_rollover() {
        let today = days_since_epoch();
        let h = TrafficHistory::at_day(today - 3);
        h.traffic_in[0].store(111, Ordering::Relaxed);
        h.traffic_out[1].store(222, Ordering::Relaxed);
        let (tin, tout) = h.snapshot();
        assert_eq!(tin, [0, 0, 0, 111, 0, 0, 0]);
        assert_eq!(tout, [0, 0, 0, 0, 222, 0, 0]);

        let h7 = TrafficHistory::at_day(today - 7);
        h7.traffic_in[0].store(999, Ordering::Relaxed);
        h7.traffic_out[3].store(888, Ordering::Relaxed);
        let (tin7, tout7) = h7.snapshot();
        assert_eq!(tin7, [0; 7]);
        assert_eq!(tout7, [0; 7]);
    }

    #[test]
    fn test_coarse_mono_secs_advances_monotonically() {
        let t0 = coarse_mono_secs();
        std::thread::sleep(std::time::Duration::from_millis(1150));
        let t1 = coarse_mono_secs();
        let t2 = coarse_mono_secs();
        assert!(
            t1 > t0,
            "coarse_mono_secs must advance by at least 1s after 1.15s sleep (t0={t0}, t1={t1})"
        );
        assert!(t2 >= t1, "coarse_mono_secs must never go backwards");
    }
}
