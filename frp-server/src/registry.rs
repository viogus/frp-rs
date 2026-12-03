//! Client registry — thread-safe tracking of connected frpc instances.
//!
//! Port of Go frp v0.69.1 `server/registry/registry.go`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::RwLock;
use std::time::{Duration, Instant};

use crate::lock::RwLockExt;

/// Default retention window for disconnected clients that supplied an explicit
/// `raw_client_id`: kept for 24 hours so dashboards still show recently
/// disconnected persistent clients without growing unboundedly.
pub(crate) const DEFAULT_OFFLINE_CLIENT_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Hard cap on retained offline persistent client records to absorb bursts of
/// distinct offline client IDs before the periodic reaper runs.
pub(crate) const MAX_OFFLINE_CLIENTS: usize = 4096;

/// Metadata about a connected frpc instance.
#[derive(Debug, Clone)]
pub struct ClientInfo {
    /// Composite key: `{user}.{clientID}` (runID fallback when raw_client_id is empty).
    pub key: String,
    /// Authenticated user (from auth).
    pub user: String,
    /// Explicit client ID from config, or empty string.
    pub raw_client_id: String,
    /// Unique run ID for this connection.
    pub run_id: String,
    /// Client hostname.
    pub hostname: String,
    /// Remote IP address.
    pub ip: String,
    /// frp version reported by client.
    pub version: String,
    /// Wire protocol in use ("v1" or "v2").
    pub wire_protocol: String,
    /// When this client first connected (across reconnects).
    pub first_connected_at: Instant,
    /// When this client last connected.
    pub last_connected_at: Instant,
    /// When this client disconnected (None if currently online).
    pub disconnected_at: Option<Instant>,
    /// Unix seconds of the first connection (Go dashboard compat).
    pub first_connected_at_unix: u64,
    /// Unix seconds of the last connection.
    pub last_connected_at_unix: u64,
    /// Unix seconds of the disconnection (None if online).
    pub disconnected_at_unix: Option<u64>,
    /// Whether this client is currently online.
    pub online: bool,
    /// Monotonically increasing control generation ID for distinguishing
    /// old vs new control connections with the same run_id.
    pub control_id: u64,
}

impl ClientInfo {
    /// Resolved client identifier: `raw_client_id` if set, otherwise `run_id`.
    pub fn client_id(&self) -> &str {
        if self.raw_client_id.is_empty() {
            &self.run_id
        } else {
            &self.raw_client_id
        }
    }
}

/// Thread-safe registry of connected frpc clients.
///
/// Keyed by `{user}.{clientID}` with a secondary `run_id → key` index
/// for efficient disconnect handling.
///
/// Entries without an explicit `raw_client_id` are removed on disconnect
/// to avoid accumulating stale offline records.
pub struct ClientRegistry {
    clients: RwLock<HashMap<String, ClientInfo>>,
    run_index: RwLock<HashMap<String, String>>,
    total_count: AtomicUsize,
    online_count: AtomicUsize,
}

impl ClientRegistry {
    /// Create a new empty registry.
    pub fn new() -> Self {
        Self {
            clients: RwLock::new(HashMap::new()),
            run_index: RwLock::new(HashMap::new()),
            total_count: AtomicUsize::new(0),
            online_count: AtomicUsize::new(0),
        }
    }

    /// Register or update client metadata.
    ///
    /// Returns `(key, conflict)` where `conflict=true` means an online client
    /// with the same key but different run_id already exists.
    #[allow(clippy::too_many_arguments)]
    pub fn register(
        &self,
        user: &str,
        raw_client_id: &str,
        run_id: &str,
        hostname: &str,
        version: &str,
        remote_addr: &str,
        wire_protocol: &str,
    ) -> (String, bool) {
        self.register_with_control_id(
            user,
            raw_client_id,
            run_id,
            hostname,
            version,
            remote_addr,
            wire_protocol,
            0,
        )
    }

    /// Generation-aware registration used by `ControlManager`.
    ///
    /// Like `register()` but stores the `control_id` for generation-aware
    /// offline marking. A `control_id` of 0 means "no generation tracking"
    /// (backward compat with `register()`).
    #[allow(clippy::too_many_arguments)]
    pub fn register_with_control_id(
        &self,
        user: &str,
        raw_client_id: &str,
        run_id: &str,
        hostname: &str,
        version: &str,
        remote_addr: &str,
        wire_protocol: &str,
        control_id: u64,
    ) -> (String, bool) {
        if run_id.is_empty() {
            return (String::new(), false);
        }

        let effective_id = if raw_client_id.is_empty() {
            run_id
        } else {
            raw_client_id
        };
        let key = compose_client_key(user, effective_id);
        let enforce_unique = !raw_client_id.is_empty();

        let now = Instant::now();

        // Canonical lock order: run_index before clients. The offline path
        // resolves the run_index first, so acquiring in this order avoids
        // deadlocking concurrent register/mark-offline calls.
        let mut run_index = self.run_index.write_ok();
        let mut clients = self.clients.write_ok();

        // Conflict check under write lock (atomic with registration, matching Go)
        if enforce_unique {
            if let Some(info) = clients.get(&key) {
                if info.online && !info.run_id.is_empty() && info.run_id != run_id {
                    return (key, true);
                }
            }
        }

        let mut is_new = false;
        let info = clients.entry(key.clone()).or_insert_with(|| {
            is_new = true;
            ClientInfo {
                key: key.clone(),
                user: user.to_string(),
                raw_client_id: String::new(),
                run_id: String::new(),
                hostname: String::new(),
                ip: String::new(),
                version: String::new(),
                wire_protocol: String::new(),
                first_connected_at: now,
                last_connected_at: now,
                disconnected_at: None,
                first_connected_at_unix: unix_now(),
                last_connected_at_unix: unix_now(),
                disconnected_at_unix: None,
                online: false,
                control_id: 0,
            }
        });
        let was_online = info.online;

        // If reconnecting with a new run_id, remove old run_index entry
        if !info.run_id.is_empty() && info.run_id != run_id {
            run_index.remove(&info.run_id);
        }

        // first_connected_at is set by or_insert_with for new entries;
        // keep the original value for reconnecting clients.
        info.raw_client_id = raw_client_id.to_string();
        info.run_id = run_id.to_string();
        info.control_id = control_id;
        info.hostname = hostname.to_string();
        info.ip = remote_addr.to_string();
        info.version = version.to_string();
        info.wire_protocol = wire_protocol.to_string();
        info.last_connected_at = now;
        info.disconnected_at = None;
        info.online = true;

        // Ordering invariant for lockless readers: increment total_count before
        // online_count so `online_count() <= count()` holds atomically.
        if is_new {
            self.total_count.fetch_add(1, Ordering::Release);
        }
        if !was_online {
            self.online_count.fetch_add(1, Ordering::Release);
        }

        run_index.insert(run_id.to_string(), key.clone());
        (key, false)
    }

    /// Mark a client as offline by its run_id.
    ///
    /// If the client has no `raw_client_id`, the entry is removed entirely.
    /// Otherwise, the entry persists with `online=false` and `disconnected_at` set.
    pub fn mark_offline_by_run_id(&self, run_id: &str) {
        self.mark_offline_by_run_id_and_control_id(run_id, 0);
    }

    /// Generation-aware offline marking used by `ControlManager`.
    ///
    /// Only marks the client offline if the registry entry's control_id
    /// matches. When `control_id` is 0, the check is skipped (backward
    /// compat with `mark_offline_by_run_id`).
    pub fn mark_offline_by_run_id_and_control_id(&self, run_id: &str, control_id: u64) {
        let mut run_index = self.run_index.write_ok();
        let key = match run_index.get(run_id) {
            Some(k) => k.clone(),
            None => return,
        };
        let mut clients = self.clients.write_ok();
        if let Some(info) = clients.get_mut(&key) {
            if info.run_id == run_id && (control_id == 0 || info.control_id == control_id) {
                if info.raw_client_id.is_empty() {
                    if let Some(removed) = clients.remove(&key) {
                        if removed.online {
                            self.online_count.fetch_sub(1, Ordering::Release);
                        }
                        self.total_count.fetch_sub(1, Ordering::Release);
                    }
                    run_index.remove(run_id);
                } else {
                    let was_online = info.online;
                    info.run_id = String::new();
                    info.control_id = 0;
                    info.online = false;
                    if was_online {
                        self.online_count.fetch_sub(1, Ordering::Release);
                    }
                    let now = Instant::now();
                    info.disconnected_at = Some(now);
                    info.disconnected_at_unix = Some(unix_now());
                    // The run_id → key row dies with the session even for a
                    // persistent (raw_client_id) client: the record survives
                    // under its key, but a stale index row would shadow the
                    // NEXT registration of the same run_id and accumulate
                    // one orphan per reconnect cycle.
                    run_index.remove(run_id);

                    // Bound offline persistent entries under churn spikes.
                    let offline_count = clients
                        .len()
                        .saturating_sub(self.online_count.load(Ordering::Acquire));
                    if offline_count > MAX_OFFLINE_CLIENTS {
                        let excess = offline_count - MAX_OFFLINE_CLIENTS;
                        if excess == 1 {
                            // Common single-disconnect eviction at cap: zero Vec allocs.
                            let victim_key = clients
                                .iter()
                                .filter(|(_, c)| !c.online)
                                .min_by_key(|(_, c)| {
                                    c.disconnected_at.unwrap_or(c.last_connected_at)
                                })
                                .map(|(k, _)| k.clone());
                            if let Some(evict_key) = victim_key {
                                if let Some(removed) = clients.remove(&evict_key) {
                                    if removed.online {
                                        self.online_count.fetch_sub(1, Ordering::Release);
                                    }
                                    self.total_count.fetch_sub(1, Ordering::Release);
                                    if !removed.run_id.is_empty() {
                                        run_index.remove(&removed.run_id);
                                    }
                                }
                            }
                        } else {
                            let mut offline: Vec<(String, Instant)> = clients
                                .iter()
                                .filter(|(_, c)| !c.online)
                                .map(|(k, c)| {
                                    (k.clone(), c.disconnected_at.unwrap_or(c.last_connected_at))
                                })
                                .collect();
                            let mid = excess - 1;
                            offline.select_nth_unstable_by_key(mid, |(_, t)| *t);
                            for (evict_key, _) in offline.into_iter().take(excess) {
                                if let Some(removed) = clients.remove(&evict_key) {
                                    if removed.online {
                                        self.online_count.fetch_sub(1, Ordering::Release);
                                    }
                                    self.total_count.fetch_sub(1, Ordering::Release);
                                    if !removed.run_id.is_empty() {
                                        run_index.remove(&removed.run_id);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// Prune offline client records whose `disconnected_at` is at least
    /// `max_age` in the past. Returns the number of records removed.
    pub fn prune_expired_offline(&self, max_age: Duration) -> usize {
        let now = Instant::now();
        let mut run_index = self.run_index.write_ok();
        let mut clients = self.clients.write_ok();
        let before = clients.len();
        clients.retain(|_, info| {
            let keep = info.online
                || info
                    .disconnected_at
                    .is_none_or(|t| now.saturating_duration_since(t) < max_age);
            if !keep && !info.run_id.is_empty() {
                run_index.remove(&info.run_id);
            }
            keep
        });
        let pruned = before.saturating_sub(clients.len());
        if pruned > 0 {
            self.total_count.fetch_sub(pruned, Ordering::Release);
        }
        pruned
    }

    /// O(1) total registered client count (online + offline).
    pub fn count(&self) -> usize {
        self.total_count.load(Ordering::Acquire)
    }

    /// O(1) currently online client count.
    pub fn online_count(&self) -> usize {
        self.online_count.load(Ordering::Acquire)
    }

    /// Return a filtered snapshot of matching clients without cloning excluded entries.
    pub fn list_filtered<F>(&self, mut predicate: F) -> Vec<ClientInfo>
    where
        F: FnMut(&ClientInfo) -> bool,
    {
        let clients = self.clients.read_ok();
        clients.values().filter(|c| predicate(c)).cloned().collect()
    }

    /// Accumulate per-user client counts without cloning full `ClientInfo` structs.
    pub fn count_by_user(&self, counts: &mut HashMap<String, usize>) {
        let clients = self.clients.read_ok();
        for info in clients.values() {
            if let Some(n) = counts.get_mut(&info.user) {
                *n += 1;
            } else {
                counts.insert(info.user.clone(), 1);
            }
        }
    }

    /// Return a snapshot of all known clients.
    pub fn list(&self) -> Vec<ClientInfo> {
        let clients = self.clients.read_ok();
        clients.values().cloned().collect()
    }

    /// Look up a client by its composite key.
    pub fn get_by_key(&self, key: &str) -> Option<ClientInfo> {
        let clients = self.clients.read_ok();
        clients.get(key).cloned()
    }

    /// Look up a client by its run_id (via the secondary run_id→key index).
    pub fn get_by_run_id(&self, run_id: &str) -> Option<ClientInfo> {
        let idx = self.run_index.read_ok();
        let key = idx.get(run_id)?;
        let clients = self.clients.read_ok();
        clients.get(key).cloned()
    }
}

impl Default for ClientRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Build a composite key from user and client identifier.
///
/// Returns `{user}.{id}` when both are non-empty, or whichever is non-empty.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn compose_client_key(user: &str, id: &str) -> String {
    match (user.is_empty(), id.is_empty()) {
        (true, _) => id.to_string(),
        (_, true) => user.to_string(),
        (false, false) => format!("{user}.{id}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_registry() -> ClientRegistry {
        ClientRegistry::new()
    }

    fn register_test_client(
        r: &ClientRegistry,
        user: &str,
        raw_id: &str,
        run_id: &str,
    ) -> (String, bool) {
        r.register(
            user,
            raw_id,
            run_id,
            "testhost",
            "0.69.1",
            "1.2.3.4:5678",
            "v1",
        )
    }

    #[test]
    fn test_register_new() {
        let r = mk_registry();
        let (key, conflict) = register_test_client(&r, "user1", "clientA", "run-001");
        assert!(!conflict);
        assert_eq!(key, "user1.clientA");

        let info = r.get_by_key("user1.clientA").unwrap();
        assert!(info.online);
        assert_eq!(info.run_id, "run-001");
        assert_eq!(info.client_id(), "clientA");
    }

    #[test]
    fn test_register_conflict() {
        let r = mk_registry();
        register_test_client(&r, "u", "c1", "run-1");
        let (_key, conflict) = register_test_client(&r, "u", "c1", "run-2");
        assert!(conflict);
    }

    #[test]
    fn test_register_no_conflict_after_offline() {
        let r = mk_registry();
        register_test_client(&r, "u", "c1", "run-1");
        r.mark_offline_by_run_id("run-1");
        let (_key, conflict) = register_test_client(&r, "u", "c1", "run-2");
        assert!(!conflict);
    }

    #[test]
    fn test_mark_offline_removes_no_raw_id() {
        let r = mk_registry();
        register_test_client(&r, "u", "", "run-x");
        r.mark_offline_by_run_id("run-x");
        assert!(r.get_by_key("u.run-x").is_none());
    }

    #[test]
    fn test_mark_offline_preserves_with_raw_id() {
        let r = mk_registry();
        register_test_client(&r, "u", "c1", "run-y");
        r.mark_offline_by_run_id("run-y");
        let info = r.get_by_key("u.c1").unwrap();
        assert!(!info.online);
        assert!(info.run_id.is_empty());
        assert!(info.disconnected_at.is_some());
    }

    /// F12 (audit round 8): mark_offline must drop the run_index entry in
    /// BOTH branches. Pre-fix the persist branch (raw_client_id set)
    /// cleared `info.run_id` but left `run_index[run_id] → key` behind, so a
    /// client reconnecting with a fresh run_id every session (frpc restart)
    /// accumulated one stale run_index row per reconnect cycle forever —
    /// the run_index and clients maps drifted apart.
    #[test]
    fn test_mark_offline_drops_run_index_for_persistent_clients() {
        let r = mk_registry();
        // N reconnect cycles: a fresh run_id per cycle (frpc restart), one
        // stable client id (persistent raw_client_id).
        for cycle in 0..50u64 {
            let run_id = format!("run-{cycle}");
            r.register_with_control_id(
                "u",
                "c1",
                &run_id,
                "testhost",
                "0.71.0",
                "1.2.3.4:5678",
                "v1",
                cycle,
            );
            r.mark_offline_by_run_id_and_control_id(&run_id, cycle);
            assert_eq!(
                r.run_index.read_ok().len(),
                0,
                "cycle {cycle}: run_index must be empty right after mark_offline"
            );
            assert_eq!(
                r.clients.read_ok().len(),
                1,
                "cycle {cycle}: the persistent client record must survive"
            );
        }
        // No accumulated stale rows after all 50 cycles.
        assert_eq!(r.run_index.read_ok().len(), 0);
        assert_eq!(r.clients.read_ok().len(), 1);
        let info = r.get_by_key("u.c1").unwrap();
        assert!(!info.online);
        assert!(info.run_id.is_empty());
    }

    #[test]
    fn test_list_snapshot() {
        let r = mk_registry();
        register_test_client(&r, "a", "x", "r1");
        register_test_client(&r, "b", "y", "r2");
        let snapshot = r.list();
        assert_eq!(snapshot.len(), 2);
    }

    #[test]
    fn test_get_by_key_missing() {
        let r = mk_registry();
        assert!(r.get_by_key("nonexistent").is_none());
    }

    #[test]
    fn test_compose_client_key() {
        assert_eq!(compose_client_key("user", "id"), "user.id");
        assert_eq!(compose_client_key("user", ""), "user");
        assert_eq!(compose_client_key("", "id"), "id");
        assert_eq!(compose_client_key("", ""), "");
    }

    #[test]
    fn test_client_id_fallback() {
        let info = ClientInfo {
            key: "k".into(),
            user: "u".into(),
            raw_client_id: "".into(),
            run_id: "run-123".into(),
            hostname: "h".into(),
            ip: "1.2.3.4".into(),
            version: "0.69.1".into(),
            wire_protocol: "v1".into(),
            first_connected_at: Instant::now(),
            last_connected_at: Instant::now(),
            first_connected_at_unix: 1,
            last_connected_at_unix: 2,
            disconnected_at_unix: None,
            disconnected_at: None,
            online: true,
            control_id: 0,
        };
        assert_eq!(info.client_id(), "run-123");
    }

    #[test]
    fn test_register_with_control_id() {
        let r = mk_registry();
        let (key, conflict) = r.register_with_control_id(
            "user1", "clientA", "run-001", "host1", "0.70.0", "1.2.3.4", "v2", 42,
        );
        assert!(!conflict);
        assert_eq!(key, "user1.clientA");
        let info = r.get_by_key("user1.clientA").unwrap();
        assert_eq!(info.control_id, 42);
    }

    #[test]
    fn test_mark_offline_control_id_match() {
        let r = mk_registry();
        r.register_with_control_id("u", "c1", "run-1", "h", "0.70.0", "1.2.3.4", "v1", 7);
        // Wrong control_id — should NOT mark offline
        r.mark_offline_by_run_id_and_control_id("run-1", 3);
        let info = r.get_by_key("u.c1").unwrap();
        assert!(info.online);
        // Correct control_id — should mark offline
        r.mark_offline_by_run_id_and_control_id("run-1", 7);
        let info = r.get_by_key("u.c1").unwrap();
        assert!(!info.online);
    }

    #[test]
    fn test_mark_offline_control_id_zero_matches_any() {
        let r = mk_registry();
        r.register_with_control_id("u", "c1", "run-1", "h", "0.70.0", "1.2.3.4", "v1", 7);
        // control_id=0 should skip the check and mark offline
        r.mark_offline_by_run_id_and_control_id("run-1", 0);
        let info = r.get_by_key("u.c1").unwrap();
        assert!(!info.online);
    }

    #[test]
    fn register_and_mark_offline_use_consistent_lock_order() {
        let r = mk_registry();
        register_test_client(&r, "u", "", "run-x");
        r.mark_offline_by_run_id("run-x");
        assert!(r.get_by_key("u.run-x").is_none());

        let (_, conflict) = register_test_client(&r, "u", "", "run-x");
        assert!(!conflict);
        assert!(r.get_by_key("u.run-x").is_some());
    }

    #[test]
    fn prune_expired_offline_evicts_expired_but_keeps_online_and_recent() {
        let r = mk_registry();
        register_test_client(&r, "u", "old-off", "r1");
        r.mark_offline_by_run_id("r1");
        std::thread::sleep(Duration::from_millis(20));

        register_test_client(&r, "u", "recent-off", "r2");
        register_test_client(&r, "u", "online-c", "r3");
        r.mark_offline_by_run_id("r2");

        let pruned = r.prune_expired_offline(Duration::from_millis(12));
        assert_eq!(pruned, 1);
        assert!(r.get_by_key("u.old-off").is_none());
        assert!(r.get_by_key("u.recent-off").is_some());
        assert!(r.get_by_key("u.online-c").is_some());
    }

    #[test]
    fn offline_cap_evicts_oldest_persistent_clients() {
        let r = mk_registry();
        let total = MAX_OFFLINE_CLIENTS + 10;
        for i in 0..total {
            let cid = format!("cid-{i:05}");
            let rid = format!("run-{i:05}");
            register_test_client(&r, "u", &cid, &rid);
            r.mark_offline_by_run_id(&rid);
        }
        assert_eq!(r.list().len(), MAX_OFFLINE_CLIENTS);
        assert_eq!(r.count(), MAX_OFFLINE_CLIENTS);
        assert_eq!(r.online_count(), 0);
    }

    #[test]
    fn counts_track_register_reconnect_offline_and_prune() {
        let r = mk_registry();
        assert_eq!((r.count(), r.online_count()), (0, 0));

        // Ephemeral client (no client_id) + persistent client.
        register_test_client(&r, "u1", "", "r-eph");
        register_test_client(&r, "u2", "cid-1", "r-p1");
        assert_eq!((r.count(), r.online_count()), (2, 2));

        // Different run_id while cid-1 is still online is rejected as a conflict.
        let (_, conflict) = register_test_client(&r, "u2", "cid-1", "r-p2");
        assert!(conflict);
        assert_eq!((r.count(), r.online_count()), (2, 2));

        // Mark cid-1 offline, then reconnect with a new run_id preserves total=2, online=2.
        r.mark_offline_by_run_id("r-p1");
        assert_eq!((r.count(), r.online_count()), (2, 1));
        let (_, conflict) = register_test_client(&r, "u2", "cid-1", "r-p2");
        assert!(!conflict);
        assert_eq!((r.count(), r.online_count()), (2, 2));

        // Mark ephemeral offline -> removed completely.
        r.mark_offline_by_run_id("r-eph");
        assert_eq!((r.count(), r.online_count()), (1, 1));

        // Mark persistent offline -> stays in total, drops online.
        r.mark_offline_by_run_id("r-p2");
        assert_eq!((r.count(), r.online_count()), (1, 0));

        // Filter & user aggregation helpers match full list.
        let mut by_user = HashMap::new();
        r.count_by_user(&mut by_user);
        assert_eq!(by_user.get("u2"), Some(&1));
        assert!(r.list_filtered(|c| c.online).is_empty());
        assert_eq!(r.list_filtered(|c| c.user == "u2").len(), 1);

        // Prune expired persistent offline record -> drops total to 0.
        std::thread::sleep(Duration::from_millis(15));
        assert_eq!(r.prune_expired_offline(Duration::from_millis(5)), 1);
        assert_eq!((r.count(), r.online_count()), (0, 0));
    }
}
