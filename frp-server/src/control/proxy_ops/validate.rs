//! Proxy-registration validation over `msg::NewProxy` fields, split out of
//! `proxy_ops/mod.rs`. These checks have zero `AppState` coupling, so they
//! are self-contained and self-testing.
//!
//! `mod.rs` re-imports `validate_new_proxy` privately, so that path and its
//! private visibility are unchanged for every existing caller; `tcpmux.rs`
//! reaches `duplicate_domain` directly through `super::validate`. The test
//! module that covers them (`subdomain_conflict_tests`) is declared by
//! `proxy_ops/mod.rs` with a `#[path]` pointing into this directory, so its
//! `control::proxy_ops::subdomain_conflict_tests::*` test names are
//! unchanged by the move too.

use frp_core::msg;

use crate::tcpmux::normalize_vhost_domain;

pub(super) const SUBDOMAIN_NOT_SUPPORTED_ERR: &str =
    "subdomain is not supported because this feature is not enabled in server";

/// Build the raw domain list (`custom_domains` + `{subdomain}.{sub_domain_host}`)
/// mirroring Go `BaseProxy.buildDomains` (`server/proxy/proxy.go:218-229`).
///
/// Single trailing-dot + case normalization (`#5674`) is applied once by each
/// leaf consumer (`duplicate_domain`, `HttpGroupController`,
/// `TcpMuxGroupController`, `VhostManager::register`, `TcpMuxManager::register`)
/// rather than pre-stripping here, so multi-dot inputs like `"example.com.."`
/// are stripped at most once (`-> "example.com."`) across both `handle_new_proxy`
/// and direct manager calls.
pub(super) fn collect_domains(
    np: &msg::NewProxy,
    sub_domain_host: &str,
) -> Result<(Vec<String>, Option<String>), &'static str> {
    let mut domains: Vec<String> = np.custom_domains.clone().unwrap_or_default();
    let mut expanded_subdomain = None;
    if let Some(ref subdomain) = np.subdomain {
        if !subdomain.is_empty() {
            if sub_domain_host.is_empty() {
                return Err(SUBDOMAIN_NOT_SUPPORTED_ERR);
            }
            let full_domain = format!("{subdomain}.{sub_domain_host}");
            domains.push(full_domain.clone());
            expanded_subdomain = Some(full_domain);
        }
    }
    Ok((domains, expanded_subdomain))
}

/// First duplicated domain in a list, compared after Go `#5674`
/// `normalizeDomain` (lowercased, at most one trailing `.` stripped). Returns
/// the normalized duplicate, or None when every entry is distinct.
pub(super) fn duplicate_domain(domains: &[String]) -> Option<String> {
    let mut seen = std::collections::HashSet::with_capacity(domains.len());
    for d in domains {
        let lowered = normalize_vhost_domain(d);
        if !seen.insert(lowered.clone()) {
            return Some(lowered);
        }
    }
    None
}

/// Pure validation of NewProxy fields. Returns Ok(()) or an error message.
/// Checks port range, proxy_name length/control chars, custom_domains length,
/// and subdomain length. Extracted from the async state machine to reduce
/// the number of `.await` points in `handle_new_proxy`.
/// `sub_domain_host` is the server's configured subDomainHost ("" = disabled);
/// it is needed for the case-insensitive custom_domains conflict check
/// (Go frp v0.71.0 `validateDomainConfigForServer`).
#[inline(never)]
pub(super) fn validate_new_proxy(np: &msg::NewProxy, sub_domain_host: &str) -> Result<(), String> {
    let raw_port = np.remote_port.unwrap_or(0);
    if raw_port < 0 || raw_port > u16::MAX as i32 {
        return Err(format!(
            "remote_port {} out of valid range (0-65535)",
            raw_port
        ));
    }
    if np.proxy_name.len() > 255 {
        return Err("proxy_name exceeds 255 characters".into());
    }
    // Reject ALL control characters (including CR/LF, which previously slipped
    // through) — proxy_name flows into vhost keys, sk_index, logs, dashboard
    // events and wire messages.
    if np.proxy_name.contains(|c: char| c.is_control()) {
        return Err("proxy_name contains invalid control characters".into());
    }
    if let Some(ref domains) = np.custom_domains {
        for domain in domains {
            // Go frp validateDomainConfigForServer performs NO character or
            // structure validation on customDomains (any string registers as
            // a vhost key; only routing decides reachability). frp-rs keeps
            // exactly the rejections that are unsafe in the vhost key space:
            // control characters (CR/LF header injection — Go's http router
            // rejects these at request time, frp-rs rejects at register time)
            // and empty entries.
            if domain.is_empty()
                || normalize_vhost_domain(domain).is_empty()
                || domain.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(format!(
                    "custom_domain '{}' is empty or contains control/whitespace characters",
                    domain
                ));
            }
        }
    }
    if let Some(ref subdomain) = np.subdomain {
        // Go frp validateDomainConfigForServer rejects a subdomain only when
        // it contains '.' (label separator — a subdomain must be a single
        // label under the vhost root) or '*' (wildcard). Underscores, length,
        // and leading/trailing '-' are accepted (Go parity, not RFC 1123).
        if subdomain.contains('.') || subdomain.contains('*') {
            return Err(format!(
                "invalid subdomain '{}' (Go frp parity: '.' and '*' are the only rejected characters)",
                subdomain
            ));
        }
    }
    // Case-insensitive + single-trailing-dot custom_domains vs subDomainHost
    // conflict check (Go frp v0.71.0 + #5674 `validateDomainConfigForServer`):
    // both `subDomainHost` and each custom domain are lowercased and stripped
    // of at most one trailing `.` before comparing label count and suffix.
    if !sub_domain_host.is_empty() {
        let sub_host_lower = normalize_vhost_domain(sub_domain_host);
        if !sub_host_lower.is_empty() {
            let sub_host_labels = sub_host_lower.split('.').count();
            let suffix = format!(".{sub_host_lower}");
            if let Some(ref domains) = np.custom_domains {
                for domain in domains {
                    let canonical = normalize_vhost_domain(domain);
                    let domain_labels = canonical.split('.').count();
                    if domain_labels > sub_host_labels && canonical.ends_with(&suffix) {
                        return Err(format!(
                            "custom domain '{}' should not belong to subdomain host '{}'",
                            domain, sub_domain_host
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}
