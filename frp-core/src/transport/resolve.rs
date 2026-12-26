//! Address resolution and dial ordering, modelled on Go's `net` package.
//!
//! frp-rs has to reproduce two different Go behaviours on the same dial path,
//! because they answer different questions:
//!
//! * **`net.Dial`** resolves *every* address and tries them in sequence
//!   (`net/dial.go`: `Dialer.dial` partitions by family at `:552-560`, and
//!   `dialParallel`/`dialSerial` at `:659-745` walk each group in order, with
//!   `dialSerial` returning "the error from the first address" as most
//!   relevant, `:734`/`:764-765`). So a name whose first address has no listener
//!   still connects on a later one — [`dial_order`] — and each attempt gets
//!   Go's `partialDeadline` share of the remaining budget rather than the whole
//!   of it ([`partial_deadline`]), which is what keeps the fallback reachable
//!   when the first address blackholes packets instead of refusing them.
//! * **`net.ResolveTCPAddr` / `net.ResolveUDPAddr`** return exactly *one*
//!   address, chosen by `addrList.forResolve` (`net/ipsock.go:79-96`): "IPv4 is
//!   preferred, unless addr contains an IPv6 literal", and `first` falls back
//!   to the list's first entry when no address has the preferred family
//!   (`net/ipsock.go:100-107`) — [`pick_for_resolve`].
//!
//! The split matters because UDP transports cannot report a dead address: a
//! datagram sent to an unreachable peer is silently dropped, so a KCP or QUIC
//! dial has no error to fall back on and must pick Go's address up front. The
//! stream transports (TCP, TLS, WS/WSS) can fail immediately and therefore try
//! the whole list.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_DNS_CACHE_ENTRIES: usize = 256;
const DNS_CACHE_TTL: Duration = Duration::from_secs(15);

static DNS_CACHE: Mutex<VecDeque<(String, Instant, Vec<SocketAddr>)>> = Mutex::new(VecDeque::new());

fn dns_cache_get(
    cache: &Mutex<VecDeque<(String, Instant, Vec<SocketAddr>)>>,
    key: &str,
    now: Instant,
    ttl: Duration,
) -> Option<Vec<SocketAddr>> {
    let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .iter()
        .rev()
        .find(|(k, ts, _)| k == key && now.saturating_duration_since(*ts) < ttl)
        .map(|(_, _, addrs)| addrs.clone())
}

fn dns_cache_insert(
    cache: &Mutex<VecDeque<(String, Instant, Vec<SocketAddr>)>>,
    key: String,
    now: Instant,
    addrs: Vec<SocketAddr>,
    max_entries: usize,
) {
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(pos) = guard.iter().position(|(k, _, _)| k == &key) {
        guard.remove(pos);
    } else if guard.len() >= max_entries {
        guard.pop_front();
    }
    guard.push_back((key, now, addrs));
}

/// Resolve `addr` (`host:port`, or a literal socket address) to every address,
/// in resolver order, without duplicates.
///
/// Positive DNS responses are memoized for 15s (bounded at 256 entries);
/// socket address literals bypass the cache and errors are never cached.
/// `ErrorKind::NotFound` means the resolver returned no records; any other kind
/// is the resolver's own failure.
pub(crate) async fn resolve_peers(addr: &str) -> std::io::Result<Vec<SocketAddr>> {
    if let Ok(peer) = addr.parse::<SocketAddr>() {
        return Ok(vec![peer]);
    }
    if let Some(cached) = dns_cache_get(&DNS_CACHE, addr, Instant::now(), DNS_CACHE_TTL) {
        return Ok(cached);
    }
    let mut peers: Vec<SocketAddr> = Vec::new();
    // Standard `<str as ToSocketAddrs>` passes `[fe80::1%lo0]` with brackets to
    // `getaddrinfo`, which rejects the brackets. Strip `[host]:port` when the
    // bracketed body contains `:` so scoped link-local IPv6 resolves cleanly.
    if let Some((bracketed_host, port_str)) = addr
        .strip_prefix('[')
        .and_then(|rest| rest.rsplit_once("]:"))
        .filter(|(h, _)| h.contains(':'))
    {
        if let Ok(port) = port_str.parse::<u16>() {
            for peer in tokio::net::lookup_host((bracketed_host, port)).await? {
                if !peers.contains(&peer) {
                    peers.push(peer);
                }
            }
        }
    }
    if peers.is_empty() {
        for peer in tokio::net::lookup_host(addr).await? {
            if !peers.contains(&peer) {
                peers.push(peer);
            }
        }
    }
    if peers.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no records found",
        ));
    }
    dns_cache_insert(
        &DNS_CACHE,
        addr.to_string(),
        Instant::now(),
        peers.clone(),
        MAX_DNS_CACHE_ENTRIES,
    );
    Ok(peers)
}

/// Go's `isIPv4` (`net/ipsock.go:70-73`) is `addr.IP.To4() != nil`, which is
/// also true for an IPv4-mapped IPv6 address (`::ffff:127.0.0.1`); Rust's
/// `SocketAddr::is_ipv4()` says false for that input. The mapping is not
/// reachable through `lookup_host`, but the ordering and selection rules claim
/// to be Go's, so they classify the same way Go does.
fn is_ipv4(peer: &SocketAddr) -> bool {
    match peer.ip() {
        std::net::IpAddr::V4(_) => true,
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some(),
    }
}

/// Go's `net.Dial` order: the group matching the family of the list's *first*
/// entry first (`addrList.partition`, `net/ipsock.go:115-127`), then the other
/// group, each in resolver order.
///
/// frp-rs walks the two groups sequentially instead of racing them: each
/// attempt gets its `partialDeadline` share ([`partial_deadline`]), so the
/// second group starts after the first group's share of the remaining budget
/// has been spent, where Go starts the fallback after `fallbackDelay` (300 ms)
/// or on the primary group's first error (`net/dial.go:698`, `:725-732`). The
/// set of addresses tried, and the order within each group, are identical.
///
/// # Panics
///
/// Panics in debug builds if `peers` is empty; every caller resolves first, and
/// [`resolve_peers`] never returns an empty list.
pub(crate) fn dial_order(peers: &[SocketAddr]) -> Vec<SocketAddr> {
    debug_assert!(!peers.is_empty(), "dial_order needs a resolved address");
    let primary_is_v4 = is_ipv4(&peers[0]);
    let mut ordered = Vec::with_capacity(peers.len());
    ordered.extend(
        peers
            .iter()
            .filter(|p| is_ipv4(p) == primary_is_v4)
            .copied(),
    );
    ordered.extend(
        peers
            .iter()
            .filter(|p| is_ipv4(p) != primary_is_v4)
            .copied(),
    );
    ordered
}

/// Go's `addrList.forResolve` (`net/ipsock.go:79-107`): the single address a
/// `ResolveTCPAddr`/`ResolveUDPAddr` call returns.
///
/// IPv4 is preferred; if the dialled string carries a bracketed IPv6 literal
/// (`bracketed_literal` — Go tests `strings.Count(addr, "[") > 0`) the first
/// non-IPv4 address is preferred instead; and when no address has the
/// preferred family the list's first entry is returned.
///
/// # Panics
///
/// Panics in debug builds if `peers` is empty; see [`dial_order`].
pub(crate) fn pick_for_resolve(peers: &[SocketAddr], bracketed_literal: bool) -> SocketAddr {
    debug_assert!(
        !peers.is_empty(),
        "pick_for_resolve needs a resolved address"
    );
    let wants = |peer: &SocketAddr| {
        if bracketed_literal {
            !is_ipv4(peer)
        } else {
            is_ipv4(peer)
        }
    };
    peers
        .iter()
        .find(|peer| wants(peer))
        .copied()
        .unwrap_or(peers[0])
}

/// Go's `partialDeadline` (`net/dial.go:273-293`): the sub-deadline for one
/// attempt out of `addrs_remaining`.
///
/// Go does **not** hand the first address the whole budget. It tentatively
/// allocates `timeRemaining / addrsRemaining` — "Tentatively allocate equal time
/// to each remaining address" — with a two-second floor that takes the whole
/// remainder when that is already below the floor. That subdivision is what
/// keeps the fallback reachable when the first address blackholes packets rather
/// than refusing them; a single shared deadline would let one silent address
/// consume the entire `dial_timeout_secs` and never try the rest.
///
/// `None` is Go's `errTimeout`: the budget is already spent.
pub(crate) fn partial_deadline(
    now: tokio::time::Instant,
    deadline: tokio::time::Instant,
    addrs_remaining: usize,
) -> Option<tokio::time::Instant> {
    debug_assert!(
        addrs_remaining > 0,
        "partial_deadline needs an address left"
    );
    let remaining = deadline.checked_duration_since(now)?;
    if remaining.is_zero() {
        return None;
    }
    let mut timeout = remaining / addrs_remaining as u32;
    const SANE_MINIMUM: Duration = Duration::from_secs(2);
    if timeout < SANE_MINIMUM {
        timeout = if remaining < SANE_MINIMUM {
            remaining
        } else {
            SANE_MINIMUM
        };
    }
    Some(now + timeout)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn v6(port: u16) -> SocketAddr {
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port))
    }

    /// `localhost` on macOS resolves to `[::1]` first — the shape that made the
    /// old `.next()` reach a dead address. `net.Dial` still tries the IPv4
    /// entry afterwards (`net/dial.go:552-560`), and that is what `dial_order`
    /// must reproduce: the first entry's family leads, the other follows.
    #[test]
    fn dial_order_tries_the_second_family_after_the_first() {
        assert_eq!(dial_order(&[v6(1), v4(1)]), vec![v6(1), v4(1)]);
        assert_eq!(dial_order(&[v4(1), v6(1)]), vec![v4(1), v6(1)]);
    }

    #[test]
    fn dial_order_keeps_resolver_order_inside_a_family_group() {
        assert_eq!(
            dial_order(&[v4(1), v6(1), v4(2), v6(2)]),
            vec![v4(1), v4(2), v6(1), v6(2)]
        );
        assert_eq!(
            dial_order(&[v6(1), v4(1), v6(2), v4(2)]),
            vec![v6(1), v6(2), v4(1), v4(2)]
        );
    }

    #[test]
    fn dial_order_is_a_permutation_of_its_input() {
        let peers = [v4(1), v6(1), v4(2)];
        let ordered = dial_order(&peers);
        assert_eq!(ordered.len(), peers.len());
        for peer in &peers {
            assert!(ordered.contains(peer));
        }
    }

    /// Go's measured behaviour for `localhost`: `LookupIP` answers `[::1]
    /// 127.0.0.1` but `ResolveUDPAddr`/`ResolveTCPAddr` answer `127.0.0.1`
    /// (`go1.27.3`, this host) — the IPv4 preference of `forResolve`.
    #[test]
    fn pick_for_resolve_prefers_ipv4_over_an_ipv6_first_resolver_entry() {
        assert_eq!(pick_for_resolve(&[v6(1), v4(1)], false), v4(1));
        assert_eq!(pick_for_resolve(&[v4(1), v6(1)], false), v4(1));
    }

    #[test]
    fn pick_for_resolve_keeps_the_ipv6_entry_of_a_bracketed_literal() {
        assert_eq!(pick_for_resolve(&[v6(1), v4(1)], true), v6(1));
        assert_eq!(pick_for_resolve(&[v4(1), v6(1)], true), v6(1));
    }

    /// `addrList.first` returns `addrs[0]` when no address matches the
    /// preference (`net/ipsock.go:100-107`), so an IPv6-only name is still
    /// dialable without brackets, and vice versa.
    #[test]
    fn pick_for_resolve_falls_back_to_the_first_entry() {
        assert_eq!(pick_for_resolve(&[v6(1)], false), v6(1));
        assert_eq!(pick_for_resolve(&[v4(1)], true), v4(1));
    }

    /// Go's arithmetic, case by case (`net/dial.go:277-292`): divide, then the
    /// two-second floor, then the whole remainder below the floor.
    #[test]
    fn partial_deadline_divides_the_remaining_budget() {
        use tokio::time::Instant;
        let now = Instant::now();
        let ten = now + Duration::from_secs(10);
        // 10 s over 2 addresses: 5 s each, not 10 s for the first.
        assert_eq!(
            partial_deadline(now, ten, 2),
            Some(now + Duration::from_secs(5))
        );
        // 10 s over 20 addresses: the 2 s floor applies.
        assert_eq!(
            partial_deadline(now, ten, 20),
            Some(now + Duration::from_secs(2))
        );
        // Below the floor the remainder is the budget.
        let half = now + Duration::from_millis(500);
        assert_eq!(partial_deadline(now, half, 20), Some(half));
        // An exhausted budget is Go's errTimeout.
        assert_eq!(partial_deadline(now, now, 2), None);
    }

    /// Go's `isIPv4` treats `::ffff:127.0.0.1` as IPv4 (`To4() != nil`).
    #[test]
    fn an_ipv4_mapped_address_is_classified_like_go() {
        let mapped: SocketAddr = SocketAddr::from(([0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001], 1));
        assert!(
            !mapped.is_ipv4(),
            "Rust's own classification is the opposite"
        );
        assert!(is_ipv4(&mapped));
        assert_eq!(dial_order(&[mapped, v6(1)]), vec![mapped, v6(1)]);
        assert_eq!(pick_for_resolve(&[mapped, v6(1)], false), mapped);
    }

    #[tokio::test]
    async fn resolve_peers_returns_a_literal_unchanged() {
        assert_eq!(resolve_peers("[::1]:7000").await.unwrap(), vec![v6(7000)]);
        assert_eq!(
            resolve_peers("127.0.0.1:7000").await.unwrap(),
            vec![v4(7000)]
        );
    }

    #[tokio::test]
    async fn resolve_peers_surfaces_a_resolver_failure() {
        // `.invalid` is reserved (RFC 2606) and never resolves.
        assert!(resolve_peers("frp-rs.invalid:7000").await.is_err());
        assert!(
            dns_cache_get(
                &DNS_CACHE,
                "frp-rs.invalid:7000",
                Instant::now(),
                DNS_CACHE_TTL
            )
            .is_none(),
            "resolver failures must not be cached"
        );
    }

    #[test]
    fn dns_cache_respects_ttl_and_capacity() {
        let cache = Mutex::new(VecDeque::new());
        let t0 = Instant::now();
        let addrs = vec![v4(7000)];
        dns_cache_insert(&cache, "example.com:7000".into(), t0, addrs.clone(), 256);

        assert_eq!(
            dns_cache_get(
                &cache,
                "example.com:7000",
                t0 + Duration::from_secs(14),
                DNS_CACHE_TTL
            ),
            Some(addrs)
        );
        assert_eq!(
            dns_cache_get(
                &cache,
                "example.com:7000",
                t0 + Duration::from_secs(16),
                DNS_CACHE_TTL
            ),
            None
        );

        for i in 0..MAX_DNS_CACHE_ENTRIES {
            dns_cache_insert(
                &cache,
                format!("h-{i}.example:7000"),
                t0,
                vec![v4(7000)],
                MAX_DNS_CACHE_ENTRIES,
            );
        }
        let guard = cache.lock().unwrap();
        assert_eq!(guard.len(), MAX_DNS_CACHE_ENTRIES);
        assert!(!guard.iter().any(|(k, _, _)| k == "example.com:7000"));
    }

    #[tokio::test]
    async fn resolve_peers_handles_bracketed_link_local_ipv6_with_interface_zone() {
        // Probe which loopback interface name the host OS recognizes for RFC 4007 zones.
        let mut usable_iface = None;
        for cand in ["lo0", "lo"] {
            if tokio::net::lookup_host((format!("fe80::1%{cand}").as_str(), 7000))
                .await
                .is_ok()
            {
                usable_iface = Some(cand);
                break;
            }
        }
        let Some(iface) = usable_iface else {
            return;
        };
        let bracketed = format!("[fe80::1%{iface}]:7000");
        let peers = resolve_peers(&bracketed)
            .await
            .expect("bracketed link-local IPv6 with interface zone must resolve cleanly");
        assert!(!peers.is_empty());
        match peers[0] {
            SocketAddr::V6(v6) => {
                assert_eq!(v6.port(), 7000);
                assert!(
                    v6.scope_id() != 0,
                    "resolved link-local IPv6 must preserve non-zero scope_id"
                );
            }
            other => panic!("expected SocketAddr::V6, got {other:?}"),
        }
    }
}
