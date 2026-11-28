#!/usr/bin/env bash
# =============================================================================
# Remote frps lifecycle management for XTCP CI tests.
# Manages frps (Rust or Go) on a VPS with a public IP.
#
# Usage:
#   bash scripts/remote-frps.sh start       <impl> <host> <port> <token> <ssh-key> [shard]
#   bash scripts/remote-frps.sh stop        <host> <ssh-key> [shard]
#   bash scripts/remote-frps.sh status      <host> <ssh-key> [shard]
#   bash scripts/remote-frps.sh clean-cache <host> <ssh-key> [shard]
#
# <impl>: "rust" or "go"
# <shard>: optional numeric shard index for CI matrix isolation.
#          When set, uses /tmp/frp-xtcp-shard-{shard}/ instead of mktemp -d.
# VPS user from XTCP_VPS_USER env var (default: frp-test)
#
# Port conflict handling: start tries requested port, falls back to
# scanning port..port+99 (sharded) or port..port+100 (unsharded). Echoes actual port used.
# =============================================================================
set -euo pipefail

LOCAL_TMP_CONFIG=""
cleanup_on_exit() {
    local rc=$? line="${1:-0}"
    echo "TRACE: exit=$rc line=$line cmd=${BASH_COMMAND:-}" >&2
    if [[ -n "${LOCAL_TMP_CONFIG:-}" ]]; then
        rm -f "$LOCAL_TMP_CONFIG" 2>/dev/null || true
    fi
}

# Debug trap: log script exit point and reason (helps diagnose set -e failures)
trap 'cleanup_on_exit $LINENO' EXIT
if [[ "${BASH_VERSINFO[0]:-0}" -ge 4 ]]; then
    trap 'echo "TRACE: ERR at line=$LINENO cmd=$BASH_COMMAND" >&2' ERR
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
# The remote reap route (a pid file written where the server is started, read
# back by exact pid) lives in a unit of its own so the fixture test
# `scripts/tests/remote-frps-reap.sh` can drive the real fragments against
# synthetic servers; the contract and the `pkill -f`/`pgrep -f` hazard it
# replaces are documented there.
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/remote-frps-reap.sh
source "$SCRIPT_DIR/lib/remote-frps-reap.sh"
VPS_USER="${XTCP_VPS_USER:-frp-test}"
GO_FRP_VERSION="${GO_FRP_VERSION:-0.72.0}"
# VPS target is always linux/amd64
GO_FRP_ARCH="linux_amd64"
REMOTE_DIR="/tmp/frp-xtcp-test"
SSH_BIN="${REMOTE_FRPS_SSH_BIN:-ssh}"
SCP_BIN="${REMOTE_FRPS_SCP_BIN:-scp}"
REMOTE_TMP_ROOT="${REMOTE_FRPS_TMP_ROOT:-/tmp}"
SSH_OPTS="-o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=2 -o ConnectionAttempts=1 -o ControlMaster=auto -o ControlPath=/tmp/frp-ssh-ctl-%h-%r -o ControlPersist=120"
SSH_TIMEOUT=30  # hard timeout per SSH invocation (prevents ControlMaster hang)

# Wrap SSH with timeout to prevent hangs from broken ControlMaster
ssh_t() {
    timeout "$SSH_TIMEOUT" "$SSH_BIN" $SSH_OPTS "$@"
}

usage() {
    cat >&2 <<EOF
Usage:
  $0 start       <impl> <host> <port> <token> <ssh-key> [shard]
  $0 stop        <host> <ssh-key> [shard]
  $0 status      <host> <ssh-key> [shard]
  $0 clean-cache <host> <ssh-key> [shard]

<impl>: "rust" or "go"
<shard>: optional numeric shard index (0-3) for CI matrix isolation
VPS user: \$XTCP_VPS_USER (default: $VPS_USER)

Start echoes the actual port used as its final stdout line.
Port conflict: scans port..port+100 for first available port.
EOF
    exit 1
}

die() { echo "ERROR: $*" >&2; exit 1; }

validate_shard() {
    local shard="${1:-}"
    if [[ -n "$shard" ]] && [[ ! "$shard" =~ ^[0-9]+$ ]]; then
        die "invalid shard '$shard': must be a non-negative integer"
    fi
}

validate_port() {
    local port="${1:-}"
    if [[ ! "$port" =~ ^[0-9]+$ ]] || [[ $((10#$port)) -lt 1 ]] || [[ $((10#$port)) -gt 65535 ]]; then
        die "invalid port '$port': must be 1..65535"
    fi
}

file_sha256_16() {
    local path="$1" digest=""
    if command -v sha256sum >/dev/null 2>&1; then
        digest=$(sha256sum "$path" | awk '{print $1}')
    elif command -v shasum >/dev/null 2>&1; then
        digest=$(shasum -a 256 "$path" | awk '{print $1}')
    elif command -v openssl >/dev/null 2>&1; then
        digest=$(openssl dgst -sha256 "$path" | awk '{print $NF}')
    else
        die "no SHA-256 tool found (need sha256sum, shasum, or openssl)"
    fi
    if [[ ! "$digest" =~ ^[0-9a-fA-F]{64}$ ]]; then
        die "unexpected SHA-256 digest for $path: '$digest'"
    fi
    printf '%s\n' "${digest:0:16}" | tr '[:upper:]' '[:lower:]'
}

# Emit remote fragment to reap any process listening in [base_port, base_port+99]
# using SIGTERM, a brief grace period, then SIGKILL.
remote_reap_port_band_snippet() {
    local base_port="$1"
    local end_port=$((base_port + 99))
    printf 'base_band_start=%s\nbase_band_end=%s\n' "$base_port" "$end_port"
    cat <<'EOF'
ss_out=$(ss -tlnp 2>/dev/null || true)
band_pids=""
for p in $(seq "$base_band_start" "$base_band_end"); do
    for fpid in $(printf '%s\n' "$ss_out" | grep -E ":${p}"'([[:space:]]|$)' | grep -o 'pid=[0-9]*' | cut -d= -f2); do
        case " $band_pids " in
            *" $fpid "*) ;;
            *) band_pids="$band_pids $fpid" ;;
        esac
    done
done
if [ -n "$band_pids" ]; then
    for fpid in $band_pids; do
        if [ "$fpid" -gt 0 ] 2>/dev/null; then
            kill -0 "$fpid" 2>/dev/null && kill "$fpid" 2>/dev/null || true
        fi
    done
    sleep 0.3
    for fpid in $band_pids; do
        if [ "$fpid" -gt 0 ] 2>/dev/null; then
            kill -0 "$fpid" 2>/dev/null && kill -9 "$fpid" 2>/dev/null || true
        fi
    done
fi
EOF
}

# =============================================================================
# Port management (remote checks via SSH)
# =============================================================================

# Scan port..max on VPS, return first available port number.
# Default max is port+100 (unsharded); sharded callers pass port+99 so shards
# stay strictly within their 100-port reservation.
# NOTE: do NOT ignore SSH or missing-`ss` errors — if probing fails we must
# not incorrectly mark ports as free.
find_available_port() {
    local host="$1" port="$2" ssh_key="$3"
    local max="${4:-$((port + 100))}"
    if [[ $max -gt 65535 ]]; then
        max=65535
    fi

    local ss_out ssh_rc=0
    ss_out=$(ssh_t -i "$ssh_key" "${VPS_USER}@${host}" \
        "command -v ss >/dev/null 2>&1 || exit 2; ss -tlnp 2>/dev/null || true" 2>/dev/null) || ssh_rc=$?
    if [[ $ssh_rc -eq 2 ]]; then
        die "remote host $host is missing required 'ss' command"
    elif [[ $ssh_rc -ne 0 ]]; then
        die "SSH to $host failed while scanning ports $port-$max (exit=$ssh_rc)"
    fi

    local p
    for p in $(seq "$port" "$max"); do
        if ! grep -qE ":${p}([[:space:]]|$)" <<< "$ss_out"; then
            echo "$p"
            return 0
        fi
    done
    die "no available port in range $port-$max on $host"
}

# Wait for frps to be listening on the given port
wait_remote_port() {
    local host="$1" port="$2" ssh_key="$3" remote_dir="${4:-}"
    local max_attempts=30

    local i
    echo "DBG: wait_remote_port host=$host port=$port max_attempts=$max_attempts remote_dir=$remote_dir" >&2
    for i in $(seq 1 "$max_attempts"); do
        local listening ssh_rc=0
        listening=$(ssh_t -i "$ssh_key" "${VPS_USER}@${host}" \
            "ss -tlnp 2>/dev/null | grep -E ':${port}([[:space:]]|\$)' || true" 2>/dev/null) || ssh_rc=$?
        if [[ $ssh_rc -ne 0 ]]; then
            die "SSH to $host failed while waiting for port $port (exit=$ssh_rc)"
        fi
        if [[ -n "$listening" ]]; then
            return 0
        fi
        sleep 1
    done

    # Fetch frps log to help diagnose why it didn't start
    local frps_log="(unavailable)"
    if [[ -n "$remote_dir" ]]; then
        frps_log=$(ssh_t -i "$ssh_key" "${VPS_USER}@${host}" \
            "cat '$remote_dir/frps.log' 2>/dev/null || echo '(no log)'" 2>/dev/null) || true
    fi
    die "frps on $host:$port did not become ready within ${max_attempts}s. frps.log: $frps_log"
}

# =============================================================================
# Config generation
# =============================================================================

# Write frps config to a temp file, return path via stdout
write_frps_config() {
    local impl="$1" port="$2" token="$3"
    local out="/tmp/frps-remote-config-$$.toml"

    if [[ "$impl" == "go" ]]; then
        # Go frp uses camelCase TOML keys
        cat > "$out" <<TOML
bindAddr = "0.0.0.0"
bindPort = $port
auth.method = "token"
auth.token = "$token"
log.to = "./frps.log"
log.level = "debug"
transport.tcpMux = false
TOML
    else
        # Rust frp-rs uses snake_case TOML keys
        cat > "$out" <<TOML
bind_addr = "0.0.0.0"
bind_port = $port

[auth]
method = "token"
token = "$token"

[transport]
tcp_mux = false
TOML
    fi
    echo "$out"
}

# =============================================================================
# Commands
# =============================================================================

cmd_start() {
    local impl="$1" host="$2" port="$3" token="$4" ssh_key="$5" shard="${6:-}"

    # --- Validation ---
    if [[ "$impl" != "rust" && "$impl" != "go" ]]; then
        die "invalid impl '$impl': must be 'rust' or 'go'"
    fi
    if [[ ! -f "$ssh_key" ]]; then
        die "SSH key not found (check XTCP_VPS_SSH_KEY)"
    fi
    validate_shard "$shard"
    if [[ -n "$shard" ]]; then
        shard=$((10#$shard))
    fi
    validate_port "$port"
    port=$((10#$port))

    # --- Determine binary path and content hash early ---
    local binary_path
    if [[ "$impl" == "rust" ]]; then
        binary_path="$PROJECT_DIR/target/release/frps"
    else
        binary_path="${GO_FRP_DIR:-/tmp/frp_${GO_FRP_VERSION}_${GO_FRP_ARCH}}/frps"
    fi

    if [[ ! -f "$binary_path" ]]; then
        die "frps binary not found: $binary_path"
    fi

    local bin_hash
    bin_hash=$(file_sha256_16 "$binary_path")

    # --- Determine remote directory and clean up stale state ---
    local remote_dir max_scan_port
    if [[ -n "$shard" ]]; then
        # CI matrix isolation: deterministic per-shard directory.
        # The previous shard server is reaped by the pid its own start recorded
        # in `$remote_dir/frps.pid`; the port-band reap below is the fallback
        # (each shard owns a reserved 100-port band) and is the only route here
        # that does not name a pidfile.
        remote_dir="${REMOTE_TMP_ROOT}/frp-xtcp-shard-${shard}"
        max_scan_port=$((port + 99))
        ssh_t -i "$ssh_key" "${VPS_USER}@${host}" \
            "$(remote_reap_pidfile_snippet "$remote_dir/frps.pid")
             $(remote_reap_port_band_snippet $((17000 + shard * 100)))
             rm -rf '$remote_dir'
             mkdir -p '$remote_dir'" >/dev/null 2>&1 || true
    else
        # Backward compat (single runner): reap every leftover run directory by
        # the pid its own start recorded, then remove it. The old sweep here was
        # `pkill -f 'frps -c frps.toml'`, which reaped any process on the VPS
        # whose command line merely contained that text.
        max_scan_port=$((port + 100))
        ssh_t -i "$ssh_key" "${VPS_USER}@${host}" \
            "$(remote_reap_rundirs_snippet "$REMOTE_TMP_ROOT")
             rm -f '${REMOTE_TMP_ROOT}/.frp-xtcp-dir' 2>/dev/null" >/dev/null 2>&1 || true
    fi

    # --- Find available port (dies if none in range) ---
    local actual_port
    echo "DBG: find_available_port host=$host port=$port max=$max_scan_port" >&2
    # ||true prevents errexit on bash <4.4 if subshell exits non-zero
    actual_port=$(find_available_port "$host" "$port" "$ssh_key" "$max_scan_port") || true
    echo "DBG: found port=$actual_port" >&2
    if [[ -z "$actual_port" ]]; then
        die "find_available_port failed — no port returned (all busy or SSH error)"
    fi

    # --- Generate config ---
    local config_path
    config_path=$(write_frps_config "$impl" "$actual_port" "$token")
    LOCAL_TMP_CONFIG="$config_path"

    # --- Ensure remote directory exists ---
    if [[ -z "$shard" ]]; then
        # Backward compat: mktemp creates unique writable dir owned by frp-test.
        # Keep stderr separate from stdout so SSH warnings cannot taint $remote_dir.
        local mkdir_err_file="/tmp/frp-remote-mkdir-$$.err"
        local mkdir_rc=0
        remote_dir=$(ssh_t -i "$ssh_key" "${VPS_USER}@${host}" \
            "mktemp -d '${REMOTE_TMP_ROOT}/frp-xtcp-XXXXXX'" 2>"$mkdir_err_file" | tail -1) || mkdir_rc=$?
        local mkdir_err=""
        [[ -f "$mkdir_err_file" ]] && mkdir_err=$(cat "$mkdir_err_file" 2>/dev/null || true)
        rm -f "$mkdir_err_file"
        if [[ $mkdir_rc -ne 0 ]] || [[ "$remote_dir" != "${REMOTE_TMP_ROOT}/frp-xtcp-"* ]]; then
            die "failed to create remote directory on $host (rc=$mkdir_rc): ${remote_dir:-empty} ${mkdir_err:-}"
        fi
        # Store path for stop/status to find later
        ssh_t -i "$ssh_key" "${VPS_USER}@${host}" \
            "echo '$remote_dir' > '${REMOTE_TMP_ROOT}/.frp-xtcp-dir'" >/dev/null 2>&1 || true
    fi
    # (if shard is set, remote_dir was already set and dir was created in pre-flight)

    # --- Ensure cached frps binary exists on VPS, link it, and upload config ---
    # Cache dir name uses `-bincache-...` (>6 chars after `frp-xtcp-`) so it
    # never matches `remote_reap_rundirs_snippet`'s `frp-xtcp-??????` glob.
    local cache_scope="default"
    if [[ -n "$shard" ]]; then
        cache_scope="shard-${shard}"
    fi
    local cache_dir="${REMOTE_TMP_ROOT}/frp-xtcp-bincache-${cache_scope}"
    local cache_bin="${cache_dir}/frps-${impl}-${bin_hash}"

    local cache_status cache_probe_rc=0
    cache_status=$(ssh_t -i "$ssh_key" "${VPS_USER}@${host}" \
        "mkdir -p '$cache_dir' || exit 1
         for old in '$cache_dir'/frps-${impl}-*; do
             [ -e \"\$old\" ] || continue
             if [ \"\$old\" != '$cache_bin' ]; then
                 rm -f \"\$old\" 2>/dev/null || true
             fi
         done
         if [ -f '$cache_bin' ] && [ -x '$cache_bin' ] && [ -s '$cache_bin' ]; then
             echo HIT
         else
             echo MISS
         fi" 2>&1) || cache_probe_rc=$?
    if [[ $cache_probe_rc -ne 0 ]]; then
        die "failed to probe remote binary cache on $host: $cache_status"
    fi

    local scp_opts="-o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -o ControlPath=/tmp/frp-ssh-ctl-%h-%r"
    local scp_err="" scp_rc=0
    if [[ "${cache_status##*$'\n'}" != "HIT" ]]; then
        # Temp name starts with `tmp.` rather than `frps-${impl}-` so concurrent
        # non-shard starts will not prune an in-flight upload from another caller.
        local remote_tmp="${cache_dir}/tmp.${impl}.${bin_hash}.$$"
        local attempt=1 max_attempts=3 upload_ok=false
        while [[ $attempt -le $max_attempts ]]; do
            scp_rc=0
            echo "DBG: uploading frps binary (${binary_path##*/}, hash=${bin_hash}) to $host (attempt $attempt/$max_attempts)" >&2
            scp_err=$(timeout 90 "$SCP_BIN" $scp_opts -i "$ssh_key" "$binary_path" "${VPS_USER}@${host}:${remote_tmp}" 2>&1 1>/dev/null) || scp_rc=$?
            echo "DBG: binary upload attempt $attempt rc=$scp_rc" >&2
            if [[ $scp_rc -eq 0 ]]; then
                local finalize_err finalize_rc=0
                finalize_err=$(ssh_t -i "$ssh_key" "${VPS_USER}@${host}" \
                    "chmod +x '$remote_tmp' && mv -f '$remote_tmp' '$cache_bin'" 2>&1) || finalize_rc=$?
                if [[ $finalize_rc -eq 0 ]]; then
                    upload_ok=true
                    break
                fi
                scp_err="finalize failed (rc=$finalize_rc): $finalize_err"
                scp_rc=$finalize_rc
            fi
            ssh_t -i "$ssh_key" "${VPS_USER}@${host}" "rm -f '$remote_tmp'" >/dev/null 2>&1 || true
            if [[ $attempt -lt $max_attempts ]]; then
                sleep 1
            fi
            attempt=$((attempt + 1))
        done
        if ! $upload_ok; then
            local df_out
            df_out=$(ssh_t -i "$ssh_key" "${VPS_USER}@${host}" \
                "df -h '$REMOTE_TMP_ROOT' 2>/dev/null || true" 2>/dev/null) || df_out="(df unavailable)"
            die "failed to upload frps binary to $host after $max_attempts attempts: $scp_err | remote df: $df_out"
        fi
    else
        echo "DBG: binary cache HIT (${cache_bin##*/}) on $host" >&2
    fi

    local link_err link_rc=0
    link_err=$(ssh_t -i "$ssh_key" "${VPS_USER}@${host}" \
        "mkdir -p '$remote_dir' && ln -sf '$cache_bin' '$remote_dir/frps'" 2>&1) || link_rc=$?
    if [[ $link_rc -ne 0 ]]; then
        die "failed to link cached frps binary into $remote_dir on $host: $link_err"
    fi

    local cfg_attempt=1 cfg_ok=false
    while [[ $cfg_attempt -le 3 ]]; do
        scp_rc=0
        echo "DBG: uploading frps config to $host (attempt $cfg_attempt/3)" >&2
        scp_err=$(timeout 30 "$SCP_BIN" $scp_opts -i "$ssh_key" "$config_path" "${VPS_USER}@${host}:${remote_dir}/frps.toml" 2>&1 1>/dev/null) || scp_rc=$?
        echo "DBG: config upload done rc=$scp_rc" >&2
        if [[ $scp_rc -eq 0 ]]; then
            cfg_ok=true
            break
        fi
        if [[ $cfg_attempt -lt 3 ]]; then
            sleep 1
        fi
        cfg_attempt=$((cfg_attempt + 1))
    done
    if ! $cfg_ok; then
        die "failed to upload frps config to $host: $scp_err"
    fi

    # Clean up local config
    rm -f "$config_path"
    LOCAL_TMP_CONFIG=""

    # --- Start frps on VPS ---
    # Background SSH locally: frps may inherit file descriptors from sshd
    # session, keeping SSH connection open. We fire-and-forget the SSH
    # process and verify frps startup via port check instead of SSH exit code.
    echo "DBG: starting frps via background SSH on $host:$actual_port dir=$remote_dir" >&2
    # The start command writes the server's exact pid to `$remote_dir/frps.pid`
    # in the same remote command that starts it; every later reap and liveness
    # decision on this ssh path reads that pid back (see
    # `scripts/lib/remote-frps-reap.sh`).
    "$SSH_BIN" $SSH_OPTS -i "$ssh_key" "${VPS_USER}@${host}" \
        "$(remote_start_snippet "$remote_dir")" \
        >/dev/null 2>&1 &
    echo "DBG: frps start command sent (SSH backgrounded)" >&2

    # Quick liveness check: if frps exits immediately (config parse error, etc.),
    # we can fail fast with the log instead of waiting 30s for wait_remote_port.
    sleep 2
    echo "DBG: checking liveness of frps on $host:$actual_port dir=$remote_dir" >&2
    local alive_check
    alive_check=$(ssh_t -i "$ssh_key" "${VPS_USER}@${host}" \
        "ss -tlnp 2>/dev/null | grep -E ':${actual_port}([[:space:]]|\$)' || true" 2>/dev/null) || true
    if [[ -z "$alive_check" ]]; then
        # frps might still be starting — give it 3 more seconds
        sleep 3
        alive_check=$(ssh_t -i "$ssh_key" "${VPS_USER}@${host}" \
            "ss -tlnp 2>/dev/null | grep -E ':${actual_port}([[:space:]]|\$)' || true" 2>/dev/null) || true
        if [[ -z "$alive_check" ]]; then
            local early_log
            early_log=$(ssh_t -i "$ssh_key" "${VPS_USER}@${host}" \
                "cat '$remote_dir/frps.log' 2>/dev/null || echo '(no log)'" 2>/dev/null) || true
            die "frps on $host:$actual_port did not start listening. frps.log: $early_log"
        fi
    fi
    echo "DBG: liveness check passed (port $actual_port is listening)" >&2

    # --- Wait for frps to be ready ---
    wait_remote_port "$host" "$actual_port" "$ssh_key" "$remote_dir"
    echo "WAIT_OK: frps ready on port $actual_port" >&2

    # Echo actual port (MUST be last line of stdout for compat-test.sh integration)
    echo "$actual_port"
}

cmd_stop() {
    local host="$1" ssh_key="$2" shard="${3:-}"

    if [[ ! -f "$ssh_key" ]]; then
        die "SSH key not found (check XTCP_VPS_SSH_KEY)"
    fi
    validate_shard "$shard"
    if [[ -n "$shard" ]]; then
        shard=$((10#$shard))
    fi

    local result
    if [[ -n "$shard" ]]; then
        # CI matrix isolation: only kill this shard's frps, only clean its dir.
        # Exact pid from the pid file first; the port-band reap is the fallback
        # for a server left by a pre-pid-file helper version.
        local base_port=$((17000 + shard * 100))
        local remote_dir="${REMOTE_TMP_ROOT}/frp-xtcp-shard-${shard}"
        result=$(ssh_t -i "$ssh_key" "${VPS_USER}@${host}" \
            "$(remote_reap_pidfile_snippet "$remote_dir/frps.pid")
             $(remote_reap_port_band_snippet "$base_port")
             rm -rf '$remote_dir'
             echo ok" 2>&1) || {
            echo "WARNING: remote stop on $host failed: $result" >&2
            return 1
        }
    else
        # Backward compat: reap every run directory by the pid its start
        # recorded, then clean it. The old sweep here was
        # `pkill -f 'frps -c frps.toml'`.
        result=$(ssh_t -i "$ssh_key" "${VPS_USER}@${host}" \
            "$(remote_reap_rundirs_snippet "$REMOTE_TMP_ROOT")
             rm -f '${REMOTE_TMP_ROOT}/.frp-xtcp-dir' 2>/dev/null; \
             echo ok" 2>&1) || {
            echo "WARNING: remote stop on $host failed: $result" >&2
            return 1
        }
    fi
    echo "stopped"
}

cmd_status() {
    local host="$1" ssh_key="$2" shard="${3:-}"

    if [[ ! -f "$ssh_key" ]]; then
        die "SSH key not found (check XTCP_VPS_SSH_KEY)"
    fi
    validate_shard "$shard"
    if [[ -n "$shard" ]]; then
        shard=$((10#$shard))
    fi

    if [[ -n "$shard" ]]; then
        # CI matrix isolation: only check this shard's directory
        local remote_dir="${REMOTE_TMP_ROOT}/frp-xtcp-shard-${shard}"
        local running
        running=$(ssh_t -i "$ssh_key" "${VPS_USER}@${host}" \
            "if [ -f '$remote_dir/frps.pid' ]; then \
               pid=\$(cat '$remote_dir/frps.pid'); \
               if kill -0 \"\$pid\" 2>/dev/null; then \
                 echo 'running (pid='\$pid', dir=$remote_dir)'; \
               else \
                 echo 'stopped (stale pid='\$pid', dir=$remote_dir)'; \
               fi; \
             else \
               echo 'stopped (no pid file in $remote_dir)'; \
             fi" 2>/dev/null) || running="unknown (ssh failed)"
        echo "$running"
        return
    fi

    # Backward compat: census the pid files under the remote root. The old
    # fallback here was `pgrep -f "frps -c frps.toml"`, which answered
    # `running (no pid file)` for any process whose command line carried that
    # text; a live process this helper has no pid on record for is now reported
    # as `stopped` rather than named by a match.
    local running
    running=$(ssh_t -i "$ssh_key" "${VPS_USER}@${host}" "bash -s" 2>/dev/null <<REMOTE_SCRIPT
$(remote_status_scan_snippet "$REMOTE_TMP_ROOT")
REMOTE_SCRIPT
) || running="unknown (ssh failed)"

    echo "$running"
}

cmd_clean_cache() {
    local host="$1" ssh_key="$2" shard="${3:-}"

    if [[ ! -f "$ssh_key" ]]; then
        die "SSH key not found (check XTCP_VPS_SSH_KEY)"
    fi
    validate_shard "$shard"
    if [[ -n "$shard" ]]; then
        shard=$((10#$shard))
    fi

    local cache_scope="default"
    if [[ -n "$shard" ]]; then
        cache_scope="shard-${shard}"
    fi
    local cache_dir="${REMOTE_TMP_ROOT}/frp-xtcp-bincache-${cache_scope}"

    local result
    result=$(ssh_t -i "$ssh_key" "${VPS_USER}@${host}" \
        "rm -rf '$cache_dir'; echo ok" 2>&1) || {
        echo "WARNING: remote clean-cache on $host failed: $result" >&2
        return 1
    }
    echo "cache-cleaned"
}

# =============================================================================
# Main dispatch
# =============================================================================

case "${1:-}" in
    start)
        if [[ $# -lt 6 || $# -gt 7 ]]; then
            echo "ERROR: start requires 5-6 args: impl host port token ssh-key [shard]" >&2
            usage
        fi
        cmd_start "$2" "$3" "$4" "$5" "$6" "${7:-}"
        ;;
    stop)
        if [[ $# -lt 3 || $# -gt 4 ]]; then
            echo "ERROR: stop requires 2-3 args: host ssh-key [shard]" >&2
            usage
        fi
        cmd_stop "$2" "$3" "${4:-}"
        ;;
    status)
        if [[ $# -lt 3 || $# -gt 4 ]]; then
            echo "ERROR: status requires 2-3 args: host ssh-key [shard]" >&2
            usage
        fi
        cmd_status "$2" "$3" "${4:-}"
        ;;
    clean-cache)
        if [[ $# -lt 3 || $# -gt 4 ]]; then
            echo "ERROR: clean-cache requires 2-3 args: host ssh-key [shard]" >&2
            usage
        fi
        cmd_clean_cache "$2" "$3" "${4:-}"
        ;;
    *)
        usage
        ;;
esac
