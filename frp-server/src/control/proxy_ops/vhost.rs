//! HTTP/HTTPS vhost route registration for a newly registered proxy.
//!
//! Split out of the `proxy_ops` parent module. Both helpers were already
//! fully extracted from the `handle_new_proxy` state machine and no test
//! region references them. The parent re-imports both privately, so
//! `proxy_ops::register_http_vhost` / `proxy_ops::register_https_vhost`
//! keep their paths and private visibility for every caller.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tracing::{info, warn};

use frp_core::msg;

use crate::service::AppState;
use crate::tcpmux::normalize_vhost_domain;

use super::validate::collect_domains;
use super::{err_msg, reject_new_proxy, rollback_vhost_conflict};

/// Register HTTP vhost routes for an http proxy (domains + locations,
/// subdomain expansion, catch-all fallback). On route conflict, rolls back
/// the registration, rejects the proxy, and returns `false` — the caller
/// must abort. Extracted from `handle_new_proxy`'s state machine.
#[inline(never)]
pub(super) async fn register_http_vhost(
    state: &Arc<AppState>,
    np: &msg::NewProxy,
    run_id: &str,
    port: u16,
    writer: &mut (impl AsyncWriteExt + Unpin),
    v2: bool,
) -> bool {
    let (domains, expanded_subdomain) = match collect_domains(np, &state.sub_domain_host) {
        Ok(res) => res,
        Err(msg) => {
            // Go frp validateDomainConfigForServer rejects a subdomain when
            // SubDomainHost is unset (HTTP/HTTPS/tcpmux all route through it).
            rollback_vhost_conflict(state, run_id, port, false).await;
            reject_new_proxy(writer, &np.proxy_name, msg.into(), v2).await;
            state.proxy_manager.remove(&np.proxy_name).await;
            return false;
        }
    };
    if let Some(ref full_domain) = expanded_subdomain {
        info!(full_domain = %full_domain, proxy_name = %np.proxy_name, "Subdomain route: {} → {}", full_domain, np.proxy_name);
    }

    let locations: Vec<String> = np.locations.clone().unwrap_or_default();

    // Always register HTTP proxies with VHost manager. Round 6 (A8): an
    // HTTP proxy with BOTH empty customDomains and empty locations
    // registers NOTHING — Go's buildDomains yields an empty list and the
    // register loop (`for _, domain := range domains`) never runs, so the
    // proxy is unreachable. The old "" catch-all route (match any
    // host/path) was NOT Go parity: it hijacked every unmatched request.
    let mut locations = locations;
    let hhr = np.host_header_rewrite.as_deref().unwrap_or("");
    let http_user = np.http_user.as_deref().unwrap_or("");
    let http_pwd = np.http_pwd.as_deref().unwrap_or("");
    let rubu = np.route_by_http_user.as_deref().unwrap_or("");
    let headers: Vec<(String, String)> =
        np.headers.clone().unwrap_or_default().into_iter().collect();

    // HTTP group (Go frp v0.71.0 HTTPGroupController): members share one
    // vhost route (domain+location+routeByHTTPUser) with round-robin
    // dispatch. The first member creates the group and registers the shared
    // route; subsequent members join after group_key/params validation.
    let group_name = np.group.as_deref().unwrap_or("");
    if !group_name.is_empty() {
        // Go frp default: an empty location list means catch-all path "".
        // The group route requires exactly one (domain, location) pair.
        if locations.is_empty() {
            locations.push(String::new());
        }
        if domains.len() != 1 || locations.len() != 1 {
            rollback_vhost_conflict(state, run_id, port, false).await;
            state.proxy_manager.remove(&np.proxy_name).await;
            // Go HTTPGroup.Register runs once per (domain, location) pair
            // (proxy/http.go:76-91) against a group storing ONE pair, and
            // stops at the FIRST error — the text a Go client sees is
            // decided by the member's SECOND pair: an identical repeat
            // re-enters Register under the same proxy name and hits the
            // per-member duplicate check (`createFuncs[proxyName]`,
            // http.go:108-113) → ErrProxyRepeated "group proxy repeated";
            // a different pair fails the params comparison first
            // (http.go:100-103) → ErrGroupParamsInvalid. (customDomains
            // self-duplicates and a subdomain equal to a custom domain both
            // produce the repeat shape via buildDomains, proxy.go:218-229.)
            // frp-rs gates both shapes before any registration side effect
            // — same net rejection, with the matching wire text.
            let first_domain = domains
                .first()
                .map(|d| normalize_vhost_domain(d))
                .unwrap_or_default();
            let first_loc = locations.first().map(String::as_str).unwrap_or("");
            // Pair order is domain-major, location-minor; the second pair
            // is (domains[0], locations[1]) when locations repeat.
            let repeated = if domains.is_empty() {
                false
            } else if locations.len() > 1 {
                locations[1].as_str() == first_loc
            } else {
                normalize_vhost_domain(&domains[1]) == first_domain
            };
            reject_new_proxy(
                writer,
                &np.proxy_name,
                if repeated {
                    err_msg(
                        state.detailed_errors_to_client,
                        format!(
                            "http group proxy '{}' repeats the (custom_domain, location) pair \
                             ('{}', '{}') — the identical triple re-enters HTTPGroup.Register \
                             under the same proxy name (Go: ErrProxyRepeated)",
                            np.proxy_name, first_domain, first_loc
                        ),
                        "group proxy repeated",
                    )
                } else {
                    err_msg(
                        state.detailed_errors_to_client,
                        "http group proxies must configure exactly one custom_domain and one location (Go frp HTTPGroup semantics)".into(),
                        "group params invalid",
                    )
                },
                v2,
            )
            .await;
            return false;
        }
        let domain = &domains[0];
        let location = &locations[0];
        match state
            .http_group_ctl
            .register_member(
                group_name,
                np.group_key.as_deref().unwrap_or(""),
                domain,
                location,
                rubu,
                &np.proxy_name,
            )
            .await
        {
            Ok((_group, is_first)) => {
                // Only the first member registers the shared vhost route
                // (tagged with the group name); later members just joined
                // the group's member list.
                if is_first {
                    if let Err(conflict) = state
                        .vhost_manager
                        .register(
                            &np.proxy_name,
                            &domains,
                            "http",
                            &locations,
                            run_id,
                            hhr,
                            http_user,
                            http_pwd,
                            rubu,
                            &headers,
                            group_name,
                        )
                        .await
                    {
                        state
                            .http_group_ctl
                            .unregister_member(group_name, &np.proxy_name, false)
                            .await;
                        rollback_vhost_conflict(state, run_id, port, false).await;
                        state.proxy_manager.remove(&np.proxy_name).await;
                        reject_new_proxy(
                            writer,
                            &np.proxy_name,
                            err_msg(
                                state.detailed_errors_to_client,
                                conflict.to_string(),
                                "vhost route config conflict",
                            ),
                            v2,
                        )
                        .await;
                        return false;
                    }
                }
            }
            Err(e) => {
                rollback_vhost_conflict(state, run_id, port, false).await;
                state.proxy_manager.remove(&np.proxy_name).await;
                // register_member returns the Go constants verbatim
                // ("group params invalid" / "group auth failed" /
                // "group proxy repeated" — server/group/group.go:22-26), and
                // register_member's internal ordering already chose the
                // right one for the event. Send the constant as BOTH the
                // detailed text and the non-detailed summary (mirrors the
                // https arm): masking it under one fixed summary (the old
                // "group params invalid") hid "group auth failed" /
                // "group proxy repeated" from a non-detailed frp-rs client.
                // Go in non-detailed mode would send the generic
                // "new proxy [x] error" — see err_msg's divergence note.
                reject_new_proxy(
                    writer,
                    &np.proxy_name,
                    err_msg(state.detailed_errors_to_client, e.clone(), e.as_str()),
                    v2,
                )
                .await;
                return false;
            }
        }
        info!(proxy_name = %np.proxy_name, group = %group_name, domain = %domains[0], location = %locations[0], rubu = %rubu,
            "HTTP proxy '{}' registered in group '{}' (route {} {})", np.proxy_name, group_name, domains[0], locations[0]);
        return true;
    }

    if let Err(conflict) = state
        .vhost_manager
        .register(
            &np.proxy_name,
            &domains,
            "http",
            &locations,
            run_id,
            hhr,
            http_user,
            http_pwd,
            rubu,
            &headers,
            "",
        )
        .await
    {
        // Roll back previous registrations. http proxies never consume a
        // port (remote port 0), so the rollback is a no-op — kept for
        // symmetry with the general conflict path (audit finding 8).
        rollback_vhost_conflict(state, run_id, port, false).await;
        state.proxy_manager.remove(&np.proxy_name).await;
        reject_new_proxy(
            writer,
            &np.proxy_name,
            err_msg(
                state.detailed_errors_to_client,
                conflict.to_string(),
                "vhost route config conflict",
            ),
            v2,
        )
        .await;
        return false;
    }
    info!(proxy_name = %np.proxy_name, domains = ?domains, locations = ?locations, hhr = ?hhr, "VHost routes registered for '{}': domains={:?}, locations={:?}, rewrite={:?}",
        np.proxy_name, domains, locations, hhr);
    true
}

/// Register HTTPS vhost routes for an https proxy (SNI routing, subdomain
/// expansion) and enable the SNI-sniff gate in the accept loop. On route
/// conflict, rolls back the registration, rejects the proxy, and returns
/// `false` — the caller must abort. Extracted from `handle_new_proxy`'s
/// state machine.
#[inline(never)]
pub(super) async fn register_https_vhost(
    state: &Arc<AppState>,
    np: &msg::NewProxy,
    run_id: &str,
    port: u16,
    writer: &mut (impl AsyncWriteExt + Unpin),
    v2: bool,
) -> bool {
    let (domains, _expanded_subdomain) = match collect_domains(np, &state.sub_domain_host) {
        Ok(res) => res,
        Err(msg) => {
            // Go frp validateDomainConfigForServer rejects a subdomain when
            // SubDomainHost is unset — mirror the HTTP/tcpmux accept/reject
            // decision instead of silently dropping it.
            rollback_vhost_conflict(state, run_id, port, false).await;
            reject_new_proxy(writer, &np.proxy_name, msg.into(), v2).await;
            state.proxy_manager.remove(&np.proxy_name).await;
            return false;
        }
    };

    if domains.is_empty() {
        warn!(proxy_name = %np.proxy_name, "HTTPS proxy '{}' has no custom_domains — SNI routing won't work", np.proxy_name);
    }

    let hhr = np.host_header_rewrite.as_deref().unwrap_or("");
    let http_user = np.http_user.as_deref().unwrap_or("");
    let http_pwd = np.http_pwd.as_deref().unwrap_or("");
    let rubu = np.route_by_http_user.as_deref().unwrap_or("");
    let headers: Vec<(String, String)> =
        np.headers.clone().unwrap_or_default().into_iter().collect();

    // HTTPS group (Go frp v0.71.0 HTTPSGroup.Listen, server/group/https.go,
    // SNI routing — audit round-8 F5).
    let group_name = np.group.as_deref().unwrap_or("");
    if !group_name.is_empty() {
        // Go runs one listen per custom_domain entry: repeated IDENTICAL
        // domains register the same group member once, while a second
        // DIFFERENT domain is ErrGroupParamsInvalid. Collapse duplicates
        // (order-preserving) so the count check separates the two cases and
        // the first-member route registration is not handed duplicates.
        let mut group_domains: Vec<String> = domains.clone();
        let mut seen = std::collections::HashSet::new();
        group_domains.retain(|d| seen.insert(normalize_vhost_domain(d)));
        if group_domains.len() != 1 {
            rollback_vhost_conflict(state, run_id, port, false).await;
            state.proxy_manager.remove(&np.proxy_name).await;
            reject_new_proxy(
                writer,
                &np.proxy_name,
                err_msg(
                    state.detailed_errors_to_client,
                    "https group proxies must configure exactly one distinct custom_domain (Go frp HTTPSGroup semantics)".into(),
                    "group params invalid",
                ),
                v2,
            )
            .await;
            return false;
        }
        let domain = &group_domains[0];
        // HTTPS group membership compares ONLY group name + domain — location
        // and route_by_http_user never participate (Go listenForDomain builds
        // an empty RouteConfig; HTTPSProxyConfig cannot even express rubu).
        // The https-kind register rejects cross-kind joins and returns the Go
        // constants verbatim ("group params invalid" / "group auth failed").
        match state
            .http_group_ctl
            .register_https_member(
                group_name,
                np.group_key.as_deref().unwrap_or(""),
                domain,
                &np.proxy_name,
            )
            .await
        {
            Ok((_group, is_first)) => {
                if is_first {
                    if let Err(conflict) = state
                        .vhost_manager
                        .register(
                            &np.proxy_name,
                            &group_domains,
                            "https",
                            &[], // no locations for HTTPS SNI routing
                            run_id,
                            hhr,
                            http_user,
                            http_pwd,
                            // Go parity: HTTPSProxyConfig is ProxyBaseConfig +
                            // DomainConfig ONLY (pkg/config/v1/proxy.go) — Go's
                            // HTTPSProxy never sets RouteByHTTPUser (https.go
                            // listenForDomain builds an empty RouteConfig), so
                            // the SNI route is always keyed by "" and the SNI
                            // lookup (http_user "") can find it. Registering
                            // under rubu instead would make the proxy silently
                            // unreachable and let two HTTPS proxies on the same
                            // domain with different rubu pass the conflict
                            // check where Go rejects the second.
                            "",
                            &headers,
                            group_name,
                        )
                        .await
                    {
                        state
                            .http_group_ctl
                            .unregister_member(group_name, &np.proxy_name, true)
                            .await;
                        rollback_vhost_conflict(state, run_id, port, false).await;
                        state.proxy_manager.remove(&np.proxy_name).await;
                        reject_new_proxy(
                            writer,
                            &np.proxy_name,
                            err_msg(
                                state.detailed_errors_to_client,
                                conflict.to_string(),
                                "vhost route config conflict",
                            ),
                            v2,
                        )
                        .await;
                        return false;
                    }
                }
            }
            Err(e) => {
                rollback_vhost_conflict(state, run_id, port, false).await;
                state.proxy_manager.remove(&np.proxy_name).await;
                // register_https_member returns the Go constants verbatim
                // ("group params invalid" / "group auth failed",
                // server/group/group.go:22-26). The kind-keyed registry
                // means a cross-kind join is structurally impossible — no
                // non-Go text can reach this arm anymore.
                reject_new_proxy(
                    writer,
                    &np.proxy_name,
                    err_msg(state.detailed_errors_to_client, e.clone(), e.as_str()),
                    v2,
                )
                .await;
                return false;
            }
        }
        info!(proxy_name = %np.proxy_name, group = %group_name, domain = %domains[0], rubu = %rubu,
            "HTTPS proxy '{}' registered in group '{}' (SNI {})", np.proxy_name, group_name, domains[0]);
        return true;
    }

    if let Err(conflict) = state
        .vhost_manager
        .register(
            &np.proxy_name,
            &domains,
            "https",
            &[], // no locations for HTTPS SNI routing
            run_id,
            hhr,
            http_user,
            http_pwd,
            // Go parity: HTTPSProxyConfig is ProxyBaseConfig + DomainConfig
            // ONLY (pkg/config/v1/proxy.go) — Go's HTTPSProxy never sets
            // RouteByHTTPUser (https.go listenForDomain builds an empty
            // RouteConfig), so the SNI route is always keyed by "" and the
            // SNI lookup (http_user "") can find it. Registering under rubu
            // instead would make the proxy silently unreachable and let two
            // HTTPS proxies on the same domain with different rubu pass the
            // conflict check where Go rejects the second.
            "",
            &headers,
            "",
        )
        .await
    {
        // Roll back previous registrations. https proxies never consume a
        // port (remote port 0), so the rollback is a no-op — kept for
        // symmetry with the general conflict path (audit finding 8).
        rollback_vhost_conflict(state, run_id, port, false).await;
        state.proxy_manager.remove(&np.proxy_name).await;
        reject_new_proxy(
            writer,
            &np.proxy_name,
            err_msg(
                state.detailed_errors_to_client,
                conflict.to_string(),
                "vhost route config conflict",
            ),
            v2,
        )
        .await;
        return false;
    }
    // Account this non-group HTTPS proxy's SNI routes (group proxies return
    // above without incrementing — audit round 6d asymmetry, documented on
    // the field). Decremented on unregister/close (unregister_control,
    // handle_close_proxy, dashboard proxy delete).
    state.https_proxy_count.fetch_add(1, Ordering::Relaxed);
    info!(
        proxy_name = %np.proxy_name, domains = ?domains, "VHost SNI routes registered for HTTPS proxy '{}': domains={:?}",
        np.proxy_name, domains
    );
    true
}

#[cfg(test)]
mod proxy_ops_vhost_tests {
    use super::*;
    use frp_core::msg::FrpMessage;
    use frp_core::protocol::read_msg_v1;
    use std::collections::HashMap;
    use tokio::sync::mpsc;

    fn http_np(
        name: &str,
        domains: Vec<&str>,
        subdomain: Option<&str>,
        group: Option<&str>,
        group_key: Option<&str>,
    ) -> msg::NewProxy {
        msg::NewProxy {
            proxy_name: name.to_string(),
            proxy_type: "http".to_string(),
            use_encryption: None,
            use_compression: None,
            group: group.map(str::to_string),
            group_key: group_key.map(str::to_string),
            local_str: None,
            remote_port: None,
            sk: None,
            custom_domains: if domains.is_empty() {
                None
            } else {
                Some(domains.into_iter().map(str::to_string).collect())
            },
            subdomain: subdomain.map(str::to_string),
            locations: None,
            http_user: None,
            http_pwd: None,
            host_header_rewrite: None,
            headers: None,
            response_headers: None,
            route_by_http_user: None,
            allow_users: None,
            bandwidth_limit: None,
            bandwidth_limit_mode: None,
            annotations: None,
            metas: None,
            multiplexer: None,
            virtual_net: None,
            proxy_protocol_version: None,
            advertise_subnet: None,
            vnet_ip: None,
            vnet_netmask: None,
            vnet_mtu: None,
        }
    }

    async fn decode_resp_err(buf: &[u8]) -> Option<String> {
        let mut cursor = std::io::Cursor::new(buf);
        match read_msg_v1(&mut cursor).await.expect("NewProxyResp frame") {
            FrpMessage::NewProxyResp(r) => r.error,
            other => panic!("expected NewProxyResp, got type {}", other.v1_type_byte()),
        }
    }

    #[tokio::test]
    async fn http_group_trailing_dot_joins_same_group_and_rejects_key_mismatch_and_conflicts() {
        let mut state = crate::control::proxy_ops::unregister_generation_tests::test_state();
        Arc::get_mut(&mut state).unwrap().sub_domain_host = "sub.example.com".to_string();
        let (itx, _irx) = mpsc::channel(16);
        let mut handles = HashMap::new();
        let mut udp_sockets = HashMap::new();

        // 1. Two HTTP proxies in the SAME group + group_key registering
        // "g.example.com." and "g.example.com" succeed as same-group members.
        let mut w = Vec::new();
        assert!(
            crate::control::proxy_ops::handle_new_proxy(
                http_np("p1", vec!["g.example.com."], None, Some("lb"), Some("k1")),
                "run-1",
                1,
                &state,
                &mut w,
                &itx,
                &mut handles,
                &mut udp_sockets,
                false,
            )
            .await
        );
        assert_eq!(decode_resp_err(&w).await, None);

        w.clear();
        assert!(
            crate::control::proxy_ops::handle_new_proxy(
                http_np("p2", vec!["g.example.com"], None, Some("lb"), Some("k1")),
                "run-2",
                2,
                &state,
                &mut w,
                &itx,
                &mut handles,
                &mut udp_sockets,
                false,
            )
            .await
        );
        assert_eq!(decode_resp_err(&w).await, None);

        assert_eq!(
            state
                .http_group_ctl
                .choose_endpoint("lb", false)
                .await
                .as_deref(),
            Some("p1")
        );
        assert_eq!(
            state
                .http_group_ctl
                .choose_endpoint("lb", false)
                .await
                .as_deref(),
            Some("p2")
        );
        for host in ["g.example.com", "g.example.com."] {
            let route = state
                .vhost_manager
                .lookup_combined(host, "/", "", "http")
                .await
                .expect("shared group route must match both bare and trailing-dot host");
            assert_eq!(route.group.as_ref(), "lb");
        }

        // 2. Mismatched group_key on either normalized spelling is rejected.
        for bad_dom in ["g.example.com", "g.example.com."] {
            w.clear();
            assert!(
                !crate::control::proxy_ops::handle_new_proxy(
                    http_np("p-bad-key", vec![bad_dom], None, Some("lb"), Some("wrong")),
                    "run-3",
                    3,
                    &state,
                    &mut w,
                    &itx,
                    &mut handles,
                    &mut udp_sockets,
                    false,
                )
                .await
            );
            assert_eq!(
                decode_resp_err(&w).await.as_deref(),
                Some("group auth failed")
            );
        }

        // 3. Non-group HTTP proxy on "g.example.com" conflicts with the group's
        // normalized "g.example.com." route, and vice versa (group joining a
        // domain owned by a non-group trailing-dot proxy is rejected & rolled back).
        w.clear();
        assert!(
            !crate::control::proxy_ops::handle_new_proxy(
                http_np("non-grp-conflict", vec!["g.example.com"], None, None, None),
                "run-4",
                4,
                &state,
                &mut w,
                &itx,
                &mut handles,
                &mut udp_sockets,
                false,
            )
            .await
        );
        assert!(decode_resp_err(&w).await.is_some());

        w.clear();
        assert!(
            crate::control::proxy_ops::handle_new_proxy(
                http_np("solo-dot", vec!["solo.example.com."], None, None, None),
                "run-5",
                5,
                &state,
                &mut w,
                &itx,
                &mut handles,
                &mut udp_sockets,
                false,
            )
            .await
        );
        w.clear();
        assert!(
            !crate::control::proxy_ops::handle_new_proxy(
                http_np(
                    "grp-vs-solo",
                    vec!["solo.example.com"],
                    None,
                    Some("lb2"),
                    Some("k2"),
                ),
                "run-6",
                6,
                &state,
                &mut w,
                &itx,
                &mut handles,
                &mut udp_sockets,
                false,
            )
            .await
        );
        assert!(decode_resp_err(&w).await.is_some());
        assert_eq!(
            state.http_group_ctl.choose_endpoint("lb2", false).await,
            None,
            "conflicting first-member registration must roll back the empty HTTP group"
        );

        // 4. Repeat-domain within one HTTP group proxy ("rep.example.com." +
        // "rep.example.com") normalizes both to "rep.example.com" and rejects
        // with Go's repeated-pair diagnostic instead of generic params-invalid.
        w.clear();
        assert!(
            !register_http_vhost(
                &state,
                &http_np(
                    "repeat-pair",
                    vec!["rep.example.com.", "rep.example.com"],
                    None,
                    Some("lb3"),
                    Some("k3"),
                ),
                "run-7",
                0,
                &mut w,
                false,
            )
            .await
        );
        let err = decode_resp_err(&w).await.expect("repeat pair must reject");
        assert!(
            err.contains("repeats the (custom_domain, location) pair"),
            "expected repeated-pair error after trailing-dot normalization, got: {err}"
        );
    }

    #[tokio::test]
    async fn lone_dot_custom_domain_rejected_and_managers_never_insert_empty_route_key() {
        let state = crate::control::proxy_ops::unregister_generation_tests::test_state();
        let (itx, _irx) = mpsc::channel(16);
        let mut handles = HashMap::new();
        let mut udp_sockets = HashMap::new();

        // 1. validate_new_proxy rejects custom_domains = ["."] while keeping
        // sub_domain_host = "." with multi-dot custom_domains allowed.
        let err = crate::control::proxy_ops::validate::validate_new_proxy(
            &http_np("dot-http", vec!["."], None, None, None),
            "",
        )
        .expect_err("custom_domains = [\".\"] must be rejected by validate_new_proxy");
        assert!(err.contains("empty"), "unexpected error: {err}");
        assert!(
            crate::control::proxy_ops::validate::validate_new_proxy(
                &http_np("two-dots-ok", vec!["a.b.."], None, None, None),
                ".",
            )
            .is_ok(),
            "sub_domain_host = \".\" with multi-dot custom domain must stay allowed"
        );

        // Full handle_new_proxy pipeline rejects "." across http, https, and tcpmux.
        for proxy_type in ["http", "https", "tcpmux"] {
            let mut np = http_np(&format!("dot-{proxy_type}"), vec!["."], None, None, None);
            np.proxy_type = proxy_type.to_string();
            if proxy_type == "tcpmux" {
                np.multiplexer = Some("httpconnect".to_string());
            }
            let mut w = Vec::new();
            assert!(
                !crate::control::proxy_ops::handle_new_proxy(
                    np,
                    "run-dot",
                    1,
                    &state,
                    &mut w,
                    &itx,
                    &mut handles,
                    &mut udp_sockets,
                    false,
                )
                .await,
                "handle_new_proxy must reject custom_domains=[\".\"] for {proxy_type}"
            );
            assert!(decode_resp_err(&w).await.is_some());
        }

        // 2. Direct VhostManager::register with ["."] skips the empty
        // post-normalization domain and structurally never matches lookup("", ...).
        let vhost = crate::vhost::VhostManager::new();
        vhost
            .register(
                "raw-http-dot",
                &[".".to_string()],
                "http",
                &["/".to_string()],
                "run-1",
                "",
                "",
                "",
                "",
                &[],
                "",
            )
            .await
            .expect("direct VhostManager::register skips empty normalized domain");
        vhost
            .register(
                "raw-https-dot",
                &[".".to_string()],
                "https",
                &[],
                "run-1",
                "",
                "",
                "",
                "",
                &[],
                "",
            )
            .await
            .expect("direct HTTPS VhostManager::register skips empty normalized domain");
        assert!(vhost.lookup("", "/", "", "http").await.is_none());
        assert!(vhost.lookup_combined("", "/", "", "http").await.is_none());
        assert!(vhost.lookup(".", "/", "", "http").await.is_none());
        assert!(vhost.lookup("", "", "", "https").await.is_none());
        assert!(vhost.lookup_combined("", "", "", "https").await.is_none());
        assert!(vhost.lookup(".", "", "", "https").await.is_none());

        // 3. Direct TcpMuxManager::register with ["."] skips the empty
        // post-normalization domain and structurally never matches lookup("", "").
        let tcpmux = crate::tcpmux::TcpMuxManager::new();
        tcpmux
            .register(
                "raw-tcpmux-dot",
                &[".".to_string()],
                "run-1",
                "",
                "",
                "",
                &[],
                "",
            )
            .await
            .expect("direct TcpMuxManager::register skips empty normalized domain");
        assert!(tcpmux.lookup("", "").await.is_none());
        assert!(tcpmux.lookup(".", "").await.is_none());

        // 4. Group controllers also reject empty post-normalization domains.
        for raw in ["", "."] {
            assert_eq!(
                state
                    .http_group_ctl
                    .register_member("g-http", "k", raw, "/", "", "p1")
                    .await
                    .err()
                    .as_deref(),
                Some("group params invalid")
            );
            assert_eq!(
                state
                    .http_group_ctl
                    .register_https_member("g-https", "k", raw, "p1")
                    .await
                    .err()
                    .as_deref(),
                Some("group params invalid")
            );
            assert_eq!(
                state
                    .tcpmux_group_ctl
                    .register_member("g-tcpmux", "k", raw, "", "", "", "p1")
                    .await
                    .err()
                    .as_deref(),
                Some("group params invalid")
            );
        }
    }
}
