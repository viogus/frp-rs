use std::sync::Arc;
use std::time::Duration;

use http::HeaderMap;
use http::HeaderValue;
use serde::Deserialize;
use serde::Serialize;

use frp_core::config::HttpPluginConfig;

use super::{NotifyError, UserInfo};

/// Go frp v0.70.1 compat: pkg/plugin/server API version.
const PLUGIN_API_VERSION: &str = "0.1.0";

/// Go #5696: 4 MiB response body cap for HTTP plugin `200 OK` responses.
const PLUGIN_MAX_RESPONSE_BODY_SIZE: usize = 4 * 1024 * 1024;

/// Go #5696: 4 KiB max error drain on non-200 HTTP plugin responses so normal
/// error payloads reach EOF and return keep-alive connections to the idle pool
/// without buffering oversized error bodies.
const PLUGIN_ERROR_BODY_DRAIN_BYTES: usize = 4096;

/// Go #5696: `MaxIdleConnsPerHost: 100`.
const PLUGIN_POOL_MAX_IDLE_PER_HOST: usize = 100;

fn plugin_http_client_builder() -> frp_core::http_client::HttpClientBuilder {
    frp_core::http_client::HttpClientBuilder::new()
        .timeout(Duration::ZERO)
        .pool_max_idle_per_host(PLUGIN_POOL_MAX_IDLE_PER_HOST)
        .max_response_body_size(PLUGIN_MAX_RESPONSE_BODY_SIZE)
        .strict_ok_with_error_drain(PLUGIN_ERROR_BODY_DRAIN_BYTES)
}

/// Map an op spelling to the Go wire name (pkg/plugin/server/manager.go).
/// Both the call-site snake_case ("login") and the config-file Go name
/// ("Login") normalize to the exact Go name; config ops are passed through
/// this at load time (HttpPluginManager::new) so the notify filter can
/// exact-compare. Unknown ops pass through unchanged (Go has a fixed op
/// set — an unknown config op never fires).
fn go_op_name(op: &str) -> String {
    match op {
        "login" | "Login" => "Login".to_string(),
        "new_proxy" | "NewProxy" => "NewProxy".to_string(),
        "close_proxy" | "CloseProxy" => "CloseProxy".to_string(),
        "ping" | "Ping" => "Ping".to_string(),
        "new_work_conn" | "NewWorkConn" => "NewWorkConn".to_string(),
        "new_user_conn" | "NewUserConn" => "NewUserConn".to_string(),
        // Unknown ops pass through unchanged (call sites use a fixed set).
        other => other.to_string(),
    }
}

/// Whether `cfg_ops` (already normalized to Go names at load) includes
/// `go_op`. Exact compare only — Go `IsSupport` is `slices.Contains`
/// against the Go op name (case-sensitive): a config op spelled "login" or
/// "new_proxy" fires because load-time normalization mapped it to the Go
/// name, never because the comparison is lenient.
fn ops_match(cfg_ops: &[String], go_op: &str) -> bool {
    cfg_ops.iter().any(|o| o == go_op)
}

/// JSON payload sent to plugin servers on lifecycle events (Go wire shape:
/// `{"version":"0.1.0","op":"Login","content":{...}}`).
#[derive(Serialize)]
struct PluginEvent {
    version: &'static str,
    op: String,
    content: serde_json::Value,
}

/// Expected JSON response from a plugin server (Go `Response`):
/// `{"reject":false,"unchange":true,"rejectReason":"","content":{...}}`.
#[derive(Deserialize, Default)]
struct PluginResponse {
    /// When true, reject the operation.
    #[serde(default)]
    reject: bool,
    /// Human-readable reason for rejection (Go: rejectReason).
    #[serde(default, alias = "rejectReason", alias = "reject_reason")]
    reject_reason: String,
    /// When false, the plugin replaced `content` (mutation).
    #[serde(default)]
    unchange: bool,
    /// Mutated content: None=omitted, Some(None)=null, Some(Some(v))=value.
    #[serde(default, deserialize_with = "deserialize_optional_nullable_value")]
    content: Option<Option<serde_json::Value>>,
}

/// Manages a collection of HTTP plugin servers.
///
/// On lifecycle events (login, new_proxy, close_proxy, ping,
/// new_work_conn, new_user_conn), notifies matching plugins via HTTP POST
/// and applies their reject/approve verdict — any transport error,
/// timeout, non-200 status, or malformed response fails the operation
/// closed (Go handleMutableContent parity: a plugin outage must not
/// silently pass operations through).
///
/// Timeout policy (Go `#5696` parity): every plugin call is bounded by
/// per-plugin `timeoutSeconds` (default `30s` when unset or `0`; `< 0`
/// is rejected at config load), falling back to legacy `timeout > 0`
/// when `timeoutSeconds` is unset or `0`; timed-out calls fail closed
/// instead of passing operations through.
fn has_http_scheme(s: &str) -> bool {
    s.get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
}

fn has_https_scheme(s: &str) -> bool {
    s.get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
}

fn has_http_or_https_scheme(s: &str) -> bool {
    has_http_scheme(s) || has_https_scheme(s)
}

/// Join an HTTP plugin addr + path into a base URL, forgiving style:
/// - trailing '/' on addr is trimmed after any `http://` or `https://` scheme;
/// - a path without a leading '/' gets one (so host:port + handler never
///   becomes host:porthandler or host:port//handler);
/// - a missing scheme defaults to http://.
fn join_plugin_base(addr: &str, path: &str) -> String {
    let scheme_len = if has_https_scheme(addr) {
        8
    } else if has_http_scheme(addr) {
        7
    } else {
        0
    };
    let rest = addr[scheme_len..].trim_end_matches('/');
    let addr = &addr[..scheme_len + rest.len()];
    let base = if path.is_empty() {
        addr.to_string()
    } else if path.starts_with('/') {
        format!("{addr}{path}")
    } else {
        format!("{addr}/{path}")
    };
    if has_http_or_https_scheme(&base) {
        base
    } else {
        format!("http://{base}")
    }
}

/// can approve or reject operations.
pub struct HttpPluginManager {
    plugins: Arc<Vec<PluginDef>>,
    /// Per-run_id client identity for the `user` object in plugin payloads
    /// (Go loginUserInfo). Populated at login from the (possibly
    /// plugin-mutated) Login, consulted by the NewProxy/CloseProxy/Ping/
    /// NewWorkConn/NewUserConn hooks, dropped at control unregister — the
    /// map is bounded by live controls.
    ///
    /// Values carry the recording control's generation (`control_id`):
    /// `remove_user` is remove-if-match, so a stale control's cleanup can
    /// only drop an entry still holding ITS control_id, never a superseding
    /// control's fresh record.
    users: std::sync::RwLock<std::collections::HashMap<String, (u64, UserInfo)>>,
}

struct PluginDef {
    cfg: HttpPluginConfig,
    /// HTTP client honoring the plugin's TLS verify setting
    /// (Go http.go: InsecureSkipVerify: !options.TLSVerify).
    /// Build failures are retained and cause every matching `notify` call to
    /// fail closed instead of bypassing plugin enforcement.
    client: Result<frp_core::http_client::HttpClient, String>,
}

fn deserialize_optional_nullable_value<'de, D>(
    deserializer: D,
) -> Result<Option<Option<serde_json::Value>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<serde_json::Value>::deserialize(deserializer).map(Some)
}

impl HttpPluginManager {
    /// Create a new manager from plugin configs.
    pub fn new(configs: Vec<HttpPluginConfig>) -> Self {
        let users = std::sync::RwLock::new(std::collections::HashMap::new());
        if configs.is_empty() {
            return Self {
                plugins: Arc::new(Vec::new()),
                users,
            };
        }
        // Per-plugin timeout is enforced by tokio::time::timeout below.
        // Client-level timeout is disabled (Duration::ZERO) so the tokio wrapper
        // covers connect + full request lifecycle and respects per-plugin
        // `timeoutSeconds` / `timeout` config (default 30s, Go #5696).
        let default_client = plugin_http_client_builder().build().map_err(|e| {
            tracing::error!(
                "Failed to build default HTTP plugin client: {e}. \
                 HTTP plugin notifications will fail closed."
            );
            e
        });
        let plugins = configs
            .into_iter()
            .map(|mut cfg| {
                // Go matches config ops EXACTLY against the Go op names
                // (slices.Contains) — a config op spelled "login" or
                // "new_proxy" never fires on Go. Normalize the Rust-style
                // spellings to the Go names at load so both styles fire;
                // the notify filter then exact-compares (unknown ops stay
                // as-is and never fire, matching Go's fixed op set).
                cfg.ops = cfg.ops.iter().map(|o| go_op_name(o)).collect();
                let base = join_plugin_base(&cfg.addr, &cfg.path);
                let client = if has_https_scheme(&base) && !cfg.tls_verify {
                    // Go compat: tlsVerify=false → InsecureSkipVerify.
                    plugin_http_client_builder()
                        .tls_skip_verify(true)
                        .build()
                        .map_err(|e| {
                            tracing::error!(
                                plugin_name = %cfg.name,
                                error = %e,
                                "Failed to build insecure HTTP plugin client; failing closed"
                            );
                            e
                        })
                } else {
                    default_client.clone()
                };
                PluginDef { cfg, client }
            })
            .collect();
        Self {
            plugins: Arc::new(plugins),
            users,
        }
    }

    /// True when no plugins are configured (the default). Hot paths (login,
    /// work conn, user conn) skip building the notify payload and the notify
    /// loop entirely when this is true.
    pub fn is_empty(&self) -> bool {
        self.plugins.is_empty()
    }

    /// True when at least one configured plugin subscribes to `op` (or has an
    /// empty `ops` list, meaning all operations).
    pub fn has_op(&self, op: &str) -> bool {
        if self.plugins.is_empty() {
            return false;
        }
        let go_op = go_op_name(op);
        self.plugins
            .iter()
            .any(|p| p.cfg.ops.is_empty() || ops_match(&p.cfg.ops, &go_op))
    }

    /// Record the (possibly plugin-mutated) login identity for later hooks'
    /// `user` object (Go `ctl.loginUserInfo()`). Called once per control at
    /// login, storing the control's own generation alongside the identity;
    /// the entry is removed by `remove_user` at control unregister.
    pub fn record_login_user(&self, run_id: &str, control_id: u64, user: &UserInfo) {
        self.users
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(run_id.to_string(), (control_id, user.clone()));
    }

    /// The recorded client identity for `run_id`, or default when unknown
    /// (no login recorded — e.g. legacy test setups).
    pub fn user_info(&self, run_id: &str) -> Option<UserInfo> {
        self.users
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(run_id)
            .map(|(_, user)| user.clone())
    }

    /// Drop the identity entry when a control unregisters, bounding the map
    /// to live controls. Generation-exact: the entry is removed only when it
    /// still belongs to `control_id`, so a stale control's cleanup can never
    /// delete a superseding control's fresh record — the caller's
    /// generation guard is now defense in depth, not the sole guard.
    pub fn remove_user(&self, run_id: &str, control_id: u64) {
        let mut users = self
            .users
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if users
            .get(run_id)
            .is_some_and(|(stored, _)| *stored == control_id)
        {
            users.remove(run_id);
        }
    }

    /// Notify all plugins about an event.
    ///
    /// Go frp v0.70.1 compat (`pkg/plugin/server/http.go` + `manager.go`):
    /// - POST `{url}?version=0.1.0&op=Login` with an `X-Frp-Reqid` header.
    /// - HTTP 200 is required; any transport/status error fails closed
    ///   (the operation is rejected, matching Go handleMutableContent).
    /// - `reject:true` rejects with `rejectReason`; `unchange:false` returns
    ///   the mutated content as `Ok(Some(value))`.
    /// - Mutations chain (Go manager.go:79-83): each plugin receives the
    ///   previous plugin's output, and `Ok(Some(..))` carries the last
    ///   mutator's content.
    ///
    /// Returns `Err(reason)` on rejection or plugin failure (fail-closed),
    /// `Ok(Some(mutated))` when a plugin mutated the content, else `Ok(None)`.
    pub async fn notify(
        &self,
        op: &str,
        content: serde_json::Value,
    ) -> Result<Option<serde_json::Value>, String> {
        let never_cancel = tokio_util::sync::CancellationToken::new();
        self.notify_cancellable(op, content, &never_cancel)
            .await
            .map_err(|err| match err {
                NotifyError::Rejected(reason) => reason,
                NotifyError::Cancelled => "operation cancelled".to_string(),
            })
    }

    /// Cancellation-aware plugin notification (Go `#5696` `ctx` propagation).
    pub async fn notify_cancellable(
        &self,
        op: &str,
        content: serde_json::Value,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> Result<Option<serde_json::Value>, NotifyError> {
        let go_op = go_op_name(op);
        // Go handleMutableContent (manager.go:79-83) reassigns `content`
        // after every unchange:false plugin, so plugin N receives plugin
        // N-1's output — NOT the original. `cur` is the content each
        // plugin sees; a mutation replaces it for the next plugin in the
        // list, and the final value is what the caller applies to the
        // typed message.
        let mut cur = content;
        let mut mutated: Option<serde_json::Value> = None;
        for plugin in self.plugins.iter() {
            // Filter by ops list if non-empty. Config ops were normalized
            // to the Go names at load (HttpPluginManager::new), so this is
            // an exact compare — Go parity: a config op Go would reject
            // (lowercase, snake_case, unknown) never fires here either.
            if !plugin.cfg.ops.is_empty() && !ops_match(&plugin.cfg.ops, &go_op) {
                continue;
            }
            if cancel.is_cancelled() {
                return Err(NotifyError::Cancelled);
            }

            let event = PluginEvent {
                version: PLUGIN_API_VERSION,
                op: go_op.clone(),
                content: cur.clone(),
            };
            let timeout = Duration::from_secs(plugin.cfg.effective_timeout_secs().max(1));

            let body = match serde_json::to_string(&event) {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!(plugin_name = %plugin.cfg.name, error = %e, "Server plugin '{}' JSON serialize error: {}", plugin.cfg.name, e);
                    return Err(NotifyError::Rejected(format!(
                        "send {op} request to plugin [{}] error: {e}",
                        plugin.cfg.name
                    )));
                }
            };

            // Go http.go do(): POST {url}?version=0.1.0&op=Login with X-Frp-Reqid.
            // Forgiving join (join_plugin_base): trims a trailing '/' from
            // addr (never the http:// scheme), adds a leading '/' to a bare
            // path, and defaults a missing scheme to http://.
            let reqid = frp_core::new_uuid_v4();
            let url = format!(
                "{}?version={}&op={}",
                join_plugin_base(&plugin.cfg.addr, &plugin.cfg.path),
                PLUGIN_API_VERSION,
                go_op
            );
            let mut headers = HeaderMap::new();
            headers.insert(
                "X-Frp-Reqid",
                HeaderValue::from_str(&reqid)
                    .map_err(|e| NotifyError::Rejected(format!("invalid reqid header: {e}")))?,
            );
            headers.insert("Content-Type", HeaderValue::from_static("application/json"));
            // Fail closed if the HTTP client failed to initialize: a broken
            // plugin must reject matching operations rather than pass them through.
            let client = match &plugin.client {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!(
                        plugin_name = %plugin.cfg.name,
                        op = %op,
                        error = %e,
                        "Server plugin '{}' HTTP client unavailable for op '{}': {}",
                        plugin.cfg.name,
                        op,
                        e
                    );
                    return Err(NotifyError::Rejected(format!(
                        "send {op} request to plugin [{}] client unavailable",
                        plugin.cfg.name
                    )));
                }
            };
            let req_fut =
                tokio::time::timeout(timeout, client.post_with_headers(&url, headers, body));
            let result = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    tracing::debug!(
                        plugin_name = %plugin.cfg.name,
                        op = %op,
                        "Server plugin '{}' request cancelled for op '{}'",
                        plugin.cfg.name,
                        op
                    );
                    return Err(NotifyError::Cancelled);
                }
                res = req_fut => res,
            };

            let resp = match result {
                Ok(Ok(resp)) => resp,
                Ok(Err(e)) => {
                    tracing::warn!(
                        plugin_name = %plugin.cfg.name, op = %op, error = %e,
                        "Server plugin '{}' HTTP error for op '{}': {}",
                        plugin.cfg.name, op, e
                    );
                    // Fail closed: plugin unreachable or body over 4 MiB cap ⇒ reject.
                    return Err(NotifyError::Rejected(format!(
                        "send {op} request to plugin [{}] error",
                        plugin.cfg.name
                    )));
                }
                Err(_) => {
                    tracing::warn!(
                        plugin_name = %plugin.cfg.name, op = %op,
                        "Server plugin '{}' timeout for op '{}'",
                        plugin.cfg.name, op
                    );
                    return Err(NotifyError::Rejected(format!(
                        "send {op} request to plugin [{}] timeout",
                        plugin.cfg.name
                    )));
                }
            };

            // Go http.go (#5696): strict HTTP 200 OK is required; any other
            // status (including 201/204) is a hard error (fail-closed).
            if resp.status() != http::StatusCode::OK {
                let status = resp.status();
                tracing::warn!(
                    plugin_name = %plugin.cfg.name, op = %op, status = %status,
                    "Server plugin '{}' returned HTTP {} for op '{}'",
                    plugin.cfg.name, status, op
                );
                return Err(NotifyError::Rejected(format!(
                    "send {op} request to plugin [{}] error code: {status}",
                    plugin.cfg.name
                )));
            }

            let resp_text = match resp.text().await {
                Ok(t) => t,
                Err(e) => {
                    tracing::warn!(plugin_name = %plugin.cfg.name, error = %e, "Server plugin '{}' read response error: {}", plugin.cfg.name, e);
                    return Err(NotifyError::Rejected(format!(
                        "send {op} request to plugin [{}] read response error",
                        plugin.cfg.name
                    )));
                }
            };
            // Fail closed on malformed plugin responses (Go handleMutableContent
            // treats a JSON decode error as a plugin failure). A non-JSON body
            // must not silently pass the operation through.
            let pr: PluginResponse = match serde_json::from_str(&resp_text) {
                Ok(pr) => pr,
                Err(e) => {
                    tracing::warn!(
                        plugin_name = %plugin.cfg.name,
                        op = %op,
                        error = %e,
                        "Server plugin '{}' returned invalid JSON for op '{}': {}",
                        plugin.cfg.name,
                        op,
                        e
                    );
                    return Err(NotifyError::Rejected(format!(
                        "send {op} request to plugin [{}] invalid response",
                        plugin.cfg.name
                    )));
                }
            };

            if pr.reject {
                let reason = if pr.reject_reason.is_empty() {
                    "rejected by plugin".to_string()
                } else {
                    pr.reject_reason.clone()
                };
                tracing::warn!(
                    plugin_name = %plugin.cfg.name, op = %op, reason = %reason,
                    "Server plugin '{}' rejected op '{}': {}",
                    plugin.cfg.name, op, reason
                );
                return Err(NotifyError::Rejected(reason));
            }
            if !pr.unchange {
                // Go #5792/#5802: `content` is 3-state:
                // - `None` (key omitted): mirror Go's `reflect.New(T)`
                //   zero-fill as an empty object `{}`.
                // - `Some(None)` (explicit `"content": null`): fail closed on
                //   all mutable ops (`go_op != "CloseProxy"`), and treat as
                //   unchanged on `CloseProxy`, which has no mutable content.
                // - `Some(Some(val))`: pass `val` forward as mutated content.
                let next_content = match pr.content {
                    Some(None) if go_op != "CloseProxy" => {
                        if go_op == "NewUserConn" {
                            tracing::info!(
                                plugin_name = %plugin.cfg.name,
                                op = %op,
                                "unchange is false but content is null"
                            );
                        } else {
                            tracing::warn!(
                                plugin_name = %plugin.cfg.name,
                                op = %op,
                                "unchange is false but content is null"
                            );
                        }
                        return Err(NotifyError::Rejected(format!(
                            "send {op} request to plugin [{}] error",
                            plugin.cfg.name
                        )));
                    }
                    Some(None) => continue,
                    None => serde_json::Value::Object(serde_json::Map::new()),
                    Some(Some(val)) => val,
                };
                cur = next_content;
                mutated = Some(cur.clone());
            }
        }
        Ok(mutated)
    }
}

#[cfg(test)]
mod tests {
    use super::{go_op_name, join_plugin_base, ops_match};
    use crate::plugin::HttpPluginManager;

    fn user(run_id: &str, name: &str) -> super::UserInfo {
        super::UserInfo {
            user: name.to_string(),
            metas: std::collections::HashMap::new(),
            run_id: run_id.to_string(),
        }
    }

    /// Generation-exact removal (audit-fix): `remove_user` must be a no-op
    /// when the entry belongs to a different control_id (a stale cleanup
    /// after a same-run_id re-login) and must remove only for the matching
    /// generation.
    #[test]
    fn remove_user_is_generation_exact() {
        let m = HttpPluginManager::new(vec![]);
        m.record_login_user("run-1", 7, &user("run-1", "fresh"));

        // A stale control's cleanup (generation 3) must not delete
        // generation 7's record.
        m.remove_user("run-1", 3);
        assert_eq!(
            m.user_info("run-1").map(|u| u.user),
            Some("fresh".to_string()),
            "stale remove_user must not delete a fresh control's record"
        );

        // The matching generation's cleanup removes it.
        m.remove_user("run-1", 7);
        assert!(
            m.user_info("run-1").is_none(),
            "matching remove_user must drop the record"
        );

        // A subsequent stale remove stays a no-op (no entry, no panic).
        m.remove_user("run-1", 3);
        assert!(m.user_info("run-1").is_none());
    }

    #[test]
    fn test_go_op_name_normalizes_both_styles() {
        // Call-site snake_case and config-file Go names both normalize to
        // the exact Go wire name.
        assert_eq!(go_op_name("login"), "Login");
        assert_eq!(go_op_name("Login"), "Login");
        assert_eq!(go_op_name("new_proxy"), "NewProxy");
        assert_eq!(go_op_name("NewProxy"), "NewProxy");
        assert_eq!(go_op_name("close_proxy"), "CloseProxy");
        assert_eq!(go_op_name("ping"), "Ping");
        assert_eq!(go_op_name("new_work_conn"), "NewWorkConn");
        assert_eq!(go_op_name("new_user_conn"), "NewUserConn");
        // Unknown ops pass through unchanged.
        assert_eq!(go_op_name("bogus"), "bogus");
    }

    #[test]
    fn test_ops_filter_is_exact_after_normalization() {
        // snake_case config ops are normalized at load and fire.
        let snake: Vec<String> = ["new_proxy", "login"].into_iter().map(go_op_name).collect();
        assert!(
            ops_match(&snake, "NewProxy"),
            "normalized snake_case must fire"
        );
        assert!(ops_match(&snake, "Login"), "normalized lowercase must fire");
        assert!(!ops_match(&snake, "Ping"), "unsubscribed op must not fire");

        // CamelCase (Go-style) config ops fire as-is.
        let camel: Vec<String> = ["NewProxy"].into_iter().map(go_op_name).collect();
        assert!(ops_match(&camel, "NewProxy"), "CamelCase op must fire");

        // An unknown config op is normalized to itself and exact-compares:
        // it can never match a fixed Go op name, so it silently never fires.
        let unknown: Vec<String> = ["bogus"].into_iter().map(go_op_name).collect();
        assert!(
            !ops_match(&unknown, "Login"),
            "unknown op must silently not fire"
        );

        // A raw lowercase op the loader never normalized must NOT match —
        // the filter is exact; load-time normalization is what makes
        // lowercase config ops fire (Go parity for everything else).
        let raw: Vec<String> = vec!["login".into()];
        assert!(!ops_match(&raw, "Login"), "unnormalized op must not match");
    }

    #[test]
    fn test_join_plugin_base_variants() {
        // Canonical Go form: addr + path with leading slash.
        assert_eq!(
            join_plugin_base("http://127.0.0.1:4000", "/handler"),
            "http://127.0.0.1:4000/handler"
        );
        // Trailing slash on addr must not double the separator.
        assert_eq!(
            join_plugin_base("http://127.0.0.1:4000/", "/handler"),
            "http://127.0.0.1:4000/handler"
        );
        // Bare path without leading slash gets one (no host:porthandler).
        assert_eq!(
            join_plugin_base("http://127.0.0.1:4000", "handler"),
            "http://127.0.0.1:4000/handler"
        );
        // addr trailing slash + bare path: single separator.
        assert_eq!(
            join_plugin_base("http://127.0.0.1:4000/", "handler"),
            "http://127.0.0.1:4000/handler"
        );
        // Missing scheme defaults to http://.
        assert_eq!(
            join_plugin_base("127.0.0.1:4000", ""),
            "http://127.0.0.1:4000"
        );
        // Empty path keeps addr as-is.
        assert_eq!(
            join_plugin_base("http://127.0.0.1:4000/handler", ""),
            "http://127.0.0.1:4000/handler"
        );
    }

    #[tokio::test]
    async fn unavailable_client_fails_notify_closed() {
        let manager = HttpPluginManager {
            plugins: super::Arc::new(vec![super::PluginDef {
                cfg: frp_core::config::HttpPluginConfig {
                    name: "broken-plugin".into(),
                    addr: "http://127.0.0.1:1".into(),
                    path: "/handler".into(),
                    ops: vec!["Login".into()],
                    timeout_seconds: None,
                    timeout: 5,
                    enable_control: true,
                    tls_verify: true,
                },
                client: Err("simulated client init failure".into()),
            }]),
            users: std::sync::RwLock::new(std::collections::HashMap::new()),
        };

        let err = manager
            .notify("login", serde_json::json!({}))
            .await
            .expect_err("unavailable plugin client must fail notify closed");
        assert!(
            err.contains("client unavailable"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn notify_cancellable_aborts_in_flight_request_and_honors_timeout_seconds() {
        use tokio::io::AsyncReadExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let entered = super::Arc::new(tokio::sync::Notify::new());
        let entered_srv = entered.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let entered_conn = entered_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    if sock.read(&mut buf).await.is_ok() {
                        entered_conn.notify_one();
                        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                    }
                });
            }
        });

        let manager = HttpPluginManager::new(vec![frp_core::config::HttpPluginConfig {
            name: "slow-hook".into(),
            addr: format!("http://127.0.0.1:{port}"),
            path: "/handler".into(),
            ops: vec!["Login".into()],
            timeout_seconds: Some(1),
            timeout: 30,
            enable_control: true,
            tls_verify: true,
        }]);
        assert!(manager.has_op("login"));
        assert!(!manager.has_op("ping"));

        // 1. CancellationToken aborts in-flight HTTP call immediately.
        let cancel = tokio_util::sync::CancellationToken::new();
        let cancel_trigger = cancel.clone();
        let wait_enter = entered.notified();
        let cancel_fut = async move {
            wait_enter.await;
            cancel_trigger.cancel();
        };
        let started = std::time::Instant::now();
        let (_, res) = tokio::join!(
            cancel_fut,
            manager.notify_cancellable("login", serde_json::json!({}), &cancel),
        );
        assert_eq!(res, Err(super::NotifyError::Cancelled));
        assert!(
            started.elapsed() < std::time::Duration::from_millis(800),
            "cancellation must abort immediately"
        );

        // 2. Uncancelled call honors `timeout_seconds = Some(1)` over legacy `timeout = 30`.
        let uncanceled = tokio_util::sync::CancellationToken::new();
        let started = std::time::Instant::now();
        let timeout_res = manager
            .notify_cancellable("login", serde_json::json!({}), &uncanceled)
            .await;
        assert!(
            matches!(timeout_res, Err(super::NotifyError::Rejected(ref s)) if s.contains("timeout")),
            "expected timeout rejection, got: {timeout_res:?}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(3),
            "timeoutSeconds = 1 must take precedence over legacy timeout = 30"
        );
    }

    async fn spawn_static_json_plugin(
        response_body: &'static str,
    ) -> (u16, super::Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let hits = super::Arc::new(AtomicUsize::new(0));
        let hits_srv = hits.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let hits_conn = hits_srv.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(1024);
                    let mut tmp = [0u8; 1024];
                    let header_end = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    };
                    let headers = String::from_utf8_lossy(&buf[..header_end]);
                    let content_len = headers
                        .lines()
                        .find_map(|line| {
                            let (name, val) = line.split_once(':')?;
                            name.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| val.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end + content_len {
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    }
                    hits_conn.fetch_add(1, Ordering::SeqCst);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        response_body.len(),
                        response_body
                    );
                    if sock.write_all(resp.as_bytes()).await.is_ok() {
                        let _ = sock.flush().await;
                    }
                });
            }
        });
        (port, hits)
    }

    fn test_plugin_cfg(name: &str, port: u16) -> frp_core::config::HttpPluginConfig {
        frp_core::config::HttpPluginConfig {
            name: name.into(),
            addr: format!("http://127.0.0.1:{port}"),
            path: "/handler".into(),
            ops: vec![],
            timeout_seconds: Some(2),
            timeout: 2,
            enable_control: true,
            tls_verify: true,
        }
    }

    #[tokio::test]
    async fn explicit_null_content_fails_closed_on_mutable_ops_and_aborts_chain() {
        use std::sync::atomic::Ordering;

        let (p1_port, p1_hits) =
            spawn_static_json_plugin(r#"{"reject":false,"unchange":false,"content":null}"#).await;
        let (p2_port, p2_hits) =
            spawn_static_json_plugin(r#"{"reject":false,"unchange":true}"#).await;

        let manager = HttpPluginManager::new(vec![
            test_plugin_cfg("null-plugin", p1_port),
            test_plugin_cfg("second-plugin", p2_port),
        ]);

        // Test both snake_case call-site spellings and CamelCase Go spellings.
        for op in [
            "login",
            "new_proxy",
            "ping",
            "new_work_conn",
            "new_user_conn",
            "Login",
            "NewUserConn",
        ] {
            let err = manager
                .notify(op, serde_json::json!({"proxy_name": "p1"}))
                .await
                .expect_err(&format!(
                    "explicit null content must fail closed for op={op}"
                ));
            assert_eq!(
                err,
                format!("send {op} request to plugin [null-plugin] error"),
                "unexpected error string for op={op}"
            );
        }
        assert_eq!(p1_hits.load(Ordering::SeqCst), 7);
        assert_eq!(
            p2_hits.load(Ordering::SeqCst),
            0,
            "explicit null content must abort the plugin chain before plugin #2"
        );
    }

    #[tokio::test]
    async fn explicit_null_content_is_allowed_on_close_proxy() {
        use std::sync::atomic::Ordering;

        let (p1_port, p1_hits) =
            spawn_static_json_plugin(r#"{"reject":false,"unchange":false,"content":null}"#).await;
        let (p2_port, p2_hits) =
            spawn_static_json_plugin(r#"{"reject":false,"unchange":true}"#).await;

        let manager = HttpPluginManager::new(vec![
            test_plugin_cfg("null-plugin", p1_port),
            test_plugin_cfg("second-plugin", p2_port),
        ]);

        for op in ["close_proxy", "CloseProxy"] {
            let res = manager
                .notify(op, serde_json::json!({"proxy_name": "p1"}))
                .await;
            assert_eq!(
                res,
                Ok(None),
                "explicit null content on {op} must be treated as unchanged"
            );
        }
        assert_eq!(p1_hits.load(Ordering::SeqCst), 2);
        assert_eq!(
            p2_hits.load(Ordering::SeqCst),
            2,
            "CloseProxy must continue calling plugin #2 after plugin #1 returns null content"
        );
    }

    #[tokio::test]
    async fn omitted_content_zero_fills_and_unchange_true_with_null_is_noop() {
        let (omitted_port, _) =
            spawn_static_json_plugin(r#"{"reject":false,"unchange":false}"#).await;
        let omitted_mgr = HttpPluginManager::new(vec![test_plugin_cfg("omitted", omitted_port)]);
        let omitted_res = omitted_mgr
            .notify("login", serde_json::json!({"user": "alice"}))
            .await;
        assert_eq!(
            omitted_res,
            Ok(Some(serde_json::json!({}))),
            "omitted content with unchange:false must still zero-fill to empty object"
        );

        let (unchange_port, _) =
            spawn_static_json_plugin(r#"{"reject":false,"unchange":true,"content":null}"#).await;
        let unchange_mgr = HttpPluginManager::new(vec![test_plugin_cfg("unchange", unchange_port)]);
        let unchange_res = unchange_mgr
            .notify("login", serde_json::json!({"user": "alice"}))
            .await;
        assert_eq!(
            unchange_res,
            Ok(None),
            "unchange:true with explicit null content must return Ok(None)"
        );
    }

    #[test]
    fn join_plugin_base_preserves_uppercase_http_and_https_schemes() {
        assert_eq!(
            join_plugin_base("HTTP://127.0.0.1:9000/", "/handler"),
            "HTTP://127.0.0.1:9000/handler"
        );
        assert_eq!(
            join_plugin_base("HTTPS://example.com:8443", "hook"),
            "HTTPS://example.com:8443/hook"
        );
        assert_eq!(
            join_plugin_base("Http://127.0.0.1:9000", "/handler"),
            "Http://127.0.0.1:9000/handler"
        );
        assert_eq!(
            join_plugin_base("Https://example.com:8443/", "hook"),
            "Https://example.com:8443/hook"
        );
        assert_eq!(join_plugin_base("HTTP://", ""), "HTTP://");
        assert_eq!(join_plugin_base("HTTPS:///", ""), "HTTPS://");
        assert_eq!(join_plugin_base("http://", ""), "http://");
    }

    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn uppercase_https_plugin_honors_tls_verify_false() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der()));

        let provider = std::sync::Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let server_cfg = tokio_rustls::rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_cfg));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut buf = Vec::with_capacity(1024);
            let mut tmp = [0u8; 1024];
            let header_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                match tls.read(&mut tmp).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            };
            let headers = String::from_utf8_lossy(&buf[..header_end]);
            let content_len = headers
                .lines()
                .find_map(|line| {
                    let (name, val) = line.split_once(':')?;
                    name.trim()
                        .eq_ignore_ascii_case("content-length")
                        .then(|| val.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            while buf.len() < header_end + content_len {
                match tls.read(&mut tmp).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            }
            let body = r#"{"reject":false,"unchange":true}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            tls.write_all(resp.as_bytes()).await.unwrap();
            tls.flush().await.unwrap();
            let _ = tls.shutdown().await;
        });

        let manager = HttpPluginManager::new(vec![frp_core::config::HttpPluginConfig {
            name: "upper-https-hook".into(),
            addr: format!("HTTPS://127.0.0.1:{port}"),
            path: "/handler".into(),
            ops: vec!["Login".into()],
            timeout_seconds: Some(5),
            timeout: 5,
            enable_control: true,
            tls_verify: false,
        }]);

        let res = manager
            .notify("login", serde_json::json!({"user": "alice"}))
            .await;
        assert_eq!(
            res,
            Ok(None),
            "HTTPS:// plugin with tls_verify=false must skip TLS cert verification and succeed"
        );
        srv.await.unwrap();
    }
}
