#!/usr/bin/env bash
# =============================================================================
# Fixture: remote-frps.sh cache, upload retries, port-band reap & validation
# =============================================================================
#
# Drives `scripts/remote-frps.sh` end-to-end against mock `ssh` / `scp` / `ss`
# commands in a scratch directory under /tmp — no network, SSH daemon, or repo
# build artifacts required.
#
# Usage: bash scripts/tests/remote-frps-cache.sh
set -uo pipefail

self=${BASH_SOURCE[0]:-$0}
ROOT=$(cd -P -- "$(dirname -- "$self")/../.." && pwd)
HELPER="$ROOT/scripts/remote-frps.sh"

checks=0
fails=0
MIN_CHECKS=16

ok()  { checks=$((checks + 1)); printf '  ok    %s\n' "$1"; }
bad() { checks=$((checks + 1)); fails=$((fails + 1)); printf '  FAIL  %s\n' "$1"; }
hdr() { printf '\n%s\n' "$1"; }

WORK=$(mktemp -d /tmp/rfr-cache.XXXXXX) || {
    printf 'FAIL  cannot create scratch dir under /tmp\n'
    exit 1
}

EXTRA_PIDS=""

cleanup_all() {
    local rc=$? pid
    trap - EXIT
    for pf in "$WORK/remote"/frp-xtcp-shard-*/frps.pid "$WORK/remote"/frp-xtcp-??????/frps.pid; do
        [ -f "$pf" ] || continue
        pid=$(cat "$pf" 2>/dev/null || true)
        if [ "$pid" -gt 0 ] 2>/dev/null; then
            kill -9 "$pid" 2>/dev/null || true
        fi
    done
    for pid in $EXTRA_PIDS; do
        if [ "$pid" -gt 0 ] 2>/dev/null; then
            kill -9 "$pid" 2>/dev/null || true
        fi
    done
    rm -rf "$WORK"
    if [ "$checks" -lt "$MIN_CHECKS" ]; then
        bad "floor: only $checks of $MIN_CHECKS checks ran"
    fi
    printf '\nRESULT: %s check(s) hold\n' "$((checks - fails))"
    if [ "$fails" -ne 0 ]; then
        exit 1
    fi
    exit "$rc"
}
trap cleanup_all EXIT

mkdir -p "$WORK/bin" "$WORK/remote" "$WORK/go-bin" "$WORK/rust-proj/target/release" "$WORK/state"
DUMMY_KEY="$WORK/test-key"
printf '%s\n' "dummy-key" > "$DUMMY_KEY"
chmod 600 "$DUMMY_KEY"

printf '0\n' > "$WORK/state/bin_scp_count"
printf '0\n' > "$WORK/state/cfg_scp_count"
printf '0\n' > "$WORK/state/fail_next_scp"
printf '0\n' > "$WORK/state/partial_write_on_fail"
printf '0\n' > "$WORK/state/fail_cfg_scp"
printf '0\n' > "$WORK/state/hide_ss"
: > "$WORK/state/extra_ss_lines"
: > "$WORK/state/orphan_listeners"

# Synthetic Go & Rust frps executables: sleep long enough for liveness checks.
cat > "$WORK/go-bin/frps" <<'EOF'
#!/usr/bin/env bash
exec sleep 60
EOF
chmod +x "$WORK/go-bin/frps"
cp "$WORK/go-bin/frps" "$WORK/rust-proj/target/release/frps"
printf '# rust v1\n' >> "$WORK/rust-proj/target/release/frps"
chmod +x "$WORK/rust-proj/target/release/frps"

# Mock ss: reports listening sockets for active synthetic frps instances,
# registered pidfile-less band orphans, and extra test lines.
cat > "$WORK/bin/ss" <<'EOF'
#!/usr/bin/env bash
root="${RFR_TEST_REMOTE:?}"
state="${RFR_TEST_STATE:?}"
if [ -f "$state/extra_ss_lines" ] && [ -s "$state/extra_ss_lines" ]; then
    cat "$state/extra_ss_lines"
fi
if [ -f "$state/orphan_listeners" ]; then
    while read -r opid oport; do
        [ -n "$opid" ] && [ -n "$oport" ] || continue
        kill -0 "$opid" 2>/dev/null || continue
        printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* users:(("frps",pid=%s,fd=3))\n' "$oport" "$opid"
    done < "$state/orphan_listeners"
fi
for dir in "$root"/frp-xtcp-shard-* "$root"/frp-xtcp-??????; do
    [ -d "$dir" ] || continue
    [ -f "$dir/frps.pid" ] || continue
    [ -f "$dir/frps.toml" ] || continue
    pid=$(cat "$dir/frps.pid" 2>/dev/null || true)
    [ "$pid" -gt 0 ] 2>/dev/null || continue
    kill -0 "$pid" 2>/dev/null || continue
    port=$(awk -F= '/^(bindPort|bind_port)[[:space:]]*=/{gsub(/[^0-9]/, "", $2); print $2; exit}' "$dir/frps.toml")
    [ -n "$port" ] || continue
    printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* users:(("frps",pid=%s,fd=3))\n' "$port" "$pid"
done
EOF
chmod +x "$WORK/bin/ss"

# Mock ssh: executes remote shell string via POSIX /bin/sh -c (matching
# Debian/Ubuntu remote sh defaults), hiding mock ss when requested.
cat > "$WORK/bin/ssh" <<'EOF'
#!/usr/bin/env bash
while [ $# -gt 0 ]; do
    case "$1" in
        -i|-o|-l|-p|-F|-J|-W|-b|-c|-D|-E|-I|-L|-m|-O|-Q|-R|-S|-w)
            shift 2 ;;
        -*=*)
            shift ;;
        -*)
            shift ;;
        *)
            break ;;
    esac
done
shift || exit 1
cmd="$*"
state="${RFR_TEST_STATE:?}"
if [ "$(cat "$state/hide_ss" 2>/dev/null || echo 0)" = "1" ]; then
    # Provide standard system PATH except mock ss and real ss
    safe_bin="$state/no_ss_bin"
    mkdir -p "$safe_bin"
    exec env PATH="/usr/bin:/bin" /bin/sh -c "$cmd"
fi
PATH="${RFR_TEST_BIN:?}:$PATH" exec /bin/sh -c "$cmd"
EOF
chmod +x "$WORK/bin/ssh"

# Mock scp: counts binary vs config transfers and optionally injects failures
# (including partial destination writes to prove temp-file cleanup).
cat > "$WORK/bin/scp" <<'EOF'
#!/usr/bin/env bash
while [ $# -gt 0 ]; do
    case "$1" in
        -i|-o|-l|-P|-F|-J|-c|-S)
            shift 2 ;;
        -*=*)
            shift ;;
        -*)
            shift ;;
        *)
            break ;;
    esac
done
src="${1:?missing scp src}"
raw_dst="${2:?missing scp dst}"
dst="${raw_dst#*:}"
state_dir="${RFR_TEST_STATE:?}"

case "$dst" in
    *.toml)
        c=$(cat "$state_dir/cfg_scp_count")
        echo $((c + 1)) > "$state_dir/cfg_scp_count"
        fail_cfg=$(cat "$state_dir/fail_cfg_scp")
        if [ "${fail_cfg:-0}" -gt 0 ]; then
            echo $((fail_cfg - 1)) > "$state_dir/fail_cfg_scp"
            printf 'scp: config write error "%s": Failure\n' "$dst" >&2
            exit 1
        fi
        ;;
    *)
        c=$(cat "$state_dir/bin_scp_count")
        echo $((c + 1)) > "$state_dir/bin_scp_count"
        fail_left=$(cat "$state_dir/fail_next_scp")
        if [ "${fail_left:-0}" -gt 0 ]; then
            echo $((fail_left - 1)) > "$state_dir/fail_next_scp"
            if [ "$(cat "$state_dir/partial_write_on_fail")" = "1" ]; then
                printf 'partial-corrupt-bytes' > "$dst"
            fi
            printf 'scp: write remote "%s": Failure\n' "$dst" >&2
            exit 1
        fi
        ;;
esac

cp "$src" "$dst"
EOF
chmod +x "$WORK/bin/scp"

# Prepare symlinked copy of remote-frps.sh inside $WORK/rust-proj/scripts so
# PROJECT_DIR resolves to $WORK/rust-proj for impl=rust testing too.
mkdir -p "$WORK/rust-proj/scripts/lib"
cp "$HELPER" "$WORK/rust-proj/scripts/remote-frps.sh"
cp "$ROOT/scripts/lib/remote-frps-reap.sh" "$WORK/rust-proj/scripts/lib/remote-frps-reap.sh"

export GO_FRP_DIR="$WORK/go-bin"
export REMOTE_FRPS_SSH_BIN="$WORK/bin/ssh"
export REMOTE_FRPS_SCP_BIN="$WORK/bin/scp"
export REMOTE_FRPS_TMP_ROOT="$WORK/remote"
export RFR_TEST_BIN="$WORK/bin"
export RFR_TEST_REMOTE="$WORK/remote"
export RFR_TEST_STATE="$WORK/state"

run_helper() {
    bash "$WORK/rust-proj/scripts/remote-frps.sh" "$@"
}

# ------------------------------------------------------------------ Scenario 1
hdr 'scenario 1: first shard start misses cache, uploads binary once, links cleanly'
start_out=$(run_helper start go 127.0.0.1 17200 tok1 "$DUMMY_KEY" 2 2>"$WORK/s1.err")
rc=$?
if [ "$rc" -eq 0 ] && [ "$start_out" = "17200" ]; then
    ok 'start shard 2: echoed exact port 17200 cleanly on stdout'
else
    bad "start shard 2: rc=$rc out='$start_out' err=$(cat "$WORK/s1.err")"
fi

bin_count=$(cat "$WORK/state/bin_scp_count")
cfg_count=$(cat "$WORK/state/cfg_scp_count")
if [ "$bin_count" -eq 1 ] && [ "$cfg_count" -eq 1 ]; then
    ok 'first start: 1 binary scp and 1 config scp'
else
    bad "first start: expected bin=1 cfg=1, got bin=$bin_count cfg=$cfg_count"
fi

cache_dir="$WORK/remote/frp-xtcp-bincache-shard-2"
cached_bins=("$cache_dir"/frps-go-*)
if [ "${#cached_bins[@]}" -eq 1 ] && [ -x "${cached_bins[0]}" ] && [ -L "$WORK/remote/frp-xtcp-shard-2/frps" ]; then
    ok 'cache layout: 1 executable binary in bincache and symlink in shard dir'
else
    bad "cache layout: unexpected files in $cache_dir or missing symlink"
fi

# ------------------------------------------------------------------ Scenario 2
hdr 'scenario 2: stop keeps cache, second start hits cache with zero binary scp'
stop_out=$(run_helper stop 127.0.0.1 "$DUMMY_KEY" 2 2>"$WORK/s2-stop.err")
rc=$?
if [ "$rc" -eq 0 ] && [ "$stop_out" = "stopped" ] && [ -f "${cached_bins[0]}" ]; then
    ok 'stop shard 2: stopped server and preserved binary cache'
else
    bad "stop shard 2: rc=$rc out='$stop_out'"
fi

start2_out=$(run_helper start go 127.0.0.1 17200 tok2 "$DUMMY_KEY" 2 2>"$WORK/s2.err")
rc=$?
bin_count=$(cat "$WORK/state/bin_scp_count")
cfg_count=$(cat "$WORK/state/cfg_scp_count")
if [ "$rc" -eq 0 ] && [ "$start2_out" = "17200" ] && [ "$bin_count" -eq 1 ] && [ "$cfg_count" -eq 2 ]; then
    ok 'second start: cache HIT skipped binary scp (bin=1, cfg=2)'
else
    bad "second start: rc=$rc out='$start2_out' bin=$bin_count cfg=$cfg_count"
fi

# ------------------------------------------------------------------ Scenario 3
hdr 'scenario 3: binary update prunes old hash; rust binary coexists in same cache'
old_bin="${cached_bins[0]}"
printf '\n# v2\n' >> "$WORK/go-bin/frps"
start3_out=$(run_helper start go 127.0.0.1 17200 tok3 "$DUMMY_KEY" 2 2>"$WORK/s3.err")
rc=$?
new_go_bins=("$cache_dir"/frps-go-*)
bin_count=$(cat "$WORK/state/bin_scp_count")
if [ "$rc" -eq 0 ] && [ "$start3_out" = "17200" ] && [ "$bin_count" -eq 2 ] \
   && [ ! -e "$old_bin" ] && [ "${#new_go_bins[@]}" -eq 1 ] && [ "${new_go_bins[0]}" != "$old_bin" ]; then
    ok 'binary change: uploaded new go hash, pruned old go hash, kept 1 go binary'
else
    bad "binary change: rc=$rc bin=$bin_count count=${#new_go_bins[@]}"
fi

start3r_out=$(run_helper start rust 127.0.0.1 17200 tok3r "$DUMMY_KEY" 2 2>"$WORK/s3r.err")
rc=$?
rust_bins=("$cache_dir"/frps-rust-*)
if [ "$rc" -eq 0 ] && [ "$start3r_out" = "17200" ] && [ -f "${new_go_bins[0]}" ] && [ "${#rust_bins[@]}" -eq 1 ]; then
    ok 'rust + go coexistence: rust uploaded without pruning cached go binary'
else
    bad "rust + go coexistence: rc=$rc go_exists=$([ -f "${new_go_bins[0]}" ] && echo y || echo n) rust_count=${#rust_bins[@]}"
fi

# ------------------------------------------------------------------ Scenario 4
hdr 'scenario 4: partial-write upload failures retry, clean tmp/config files, and report df'
run_helper stop 127.0.0.1 "$DUMMY_KEY" 2 >/dev/null 2>&1 || true
run_helper clean-cache 127.0.0.1 "$DUMMY_KEY" 2 >/dev/null 2>&1 || true
before_bin_cnt=$(cat "$WORK/state/bin_scp_count")
before_cfg_cnt=$(cat "$WORK/state/cfg_scp_count")
printf '1\n' > "$WORK/state/partial_write_on_fail"
printf '1\n' > "$WORK/state/fail_next_scp"
printf '1\n' > "$WORK/state/fail_cfg_scp"
start4_out=$(run_helper start go 127.0.0.1 17200 tok4 "$DUMMY_KEY" 2 2>"$WORK/s4.err")
rc=$?
after_bin_cnt=$(cat "$WORK/state/bin_scp_count")
after_cfg_cnt=$(cat "$WORK/state/cfg_scp_count")
tmp_leftovers=$(find "$cache_dir" -name 'tmp.*' 2>/dev/null | wc -l | tr -d ' ')
if [ "$rc" -eq 0 ] && [ "$start4_out" = "17200" ] \
   && [ $((after_bin_cnt - before_bin_cnt)) -eq 2 ] \
   && [ $((after_cfg_cnt - before_cfg_cnt)) -eq 2 ] \
   && [ "$tmp_leftovers" -eq 0 ]; then
    ok 'transient partial-write scp + config failures: both retried twice and left 0 tmp.* files'
else
    bad "transient failure: rc=$rc out='$start4_out' dbin=$((after_bin_cnt - before_bin_cnt)) dcfg=$((after_cfg_cnt - before_cfg_cnt)) tmp=$tmp_leftovers"
fi

run_helper stop 127.0.0.1 "$DUMMY_KEY" 2 >/dev/null 2>&1 || true
run_helper clean-cache 127.0.0.1 "$DUMMY_KEY" 2 >/dev/null 2>&1 || true
printf '3\n' > "$WORK/state/fail_next_scp"
run_helper start go 127.0.0.1 17200 tok4b "$DUMMY_KEY" 2 >"$WORK/s4b.out" 2>"$WORK/s4b.err" &
child4b=$!
fail4b_rc=0
wait "$child4b" || fail4b_rc=$?
printf '0\n' > "$WORK/state/partial_write_on_fail"
tmp4b_leftovers=$(find "$cache_dir" -name 'tmp.*' 2>/dev/null | wc -l | tr -d ' ')
if [ "$fail4b_rc" -ne 0 ] && grep -q 'remote df:' "$WORK/s4b.err" \
   && [ "$tmp4b_leftovers" -eq 0 ] && [ ! -e "/tmp/frps-remote-config-${child4b}.toml" ]; then
    ok '3x persistent failure: aborted with remote df diagnostic and cleaned tmp.* + local config'
else
    bad "3x persistent failure: rc=$fail4b_rc tmp=$tmp4b_leftovers local_cfg=$([ -e "/tmp/frps-remote-config-${child4b}.toml" ] && echo exists || echo clean)"
fi

# ------------------------------------------------------------------ Scenario 5
hdr 'scenario 5: port-band reap kills pidfile-less shard listener and spares other shards'
sleep 60 &
orphan_shard2_pid=$!
sleep 60 &
control_shard3_pid=$!
EXTRA_PIDS="$EXTRA_PIDS $orphan_shard2_pid $control_shard3_pid"
printf '%s %s\n%s %s\n' "$orphan_shard2_pid" 17205 "$control_shard3_pid" 17305 > "$WORK/state/orphan_listeners"

# Ensure no pidfile exists for shard 2 before stop/start.
rm -rf "$WORK/remote/frp-xtcp-shard-2"
band_stop_out=$(run_helper stop 127.0.0.1 "$DUMMY_KEY" 2 2>"$WORK/s5.err")
rc=$?
wait_dead=0
if kill -0 "$orphan_shard2_pid" 2>/dev/null; then
    wait_dead=1
fi
if [ "$rc" -eq 0 ] && [ "$band_stop_out" = "stopped" ] && [ "$wait_dead" -eq 0 ] && kill -0 "$control_shard3_pid" 2>/dev/null; then
    ok 'port-band reap: killed pidfile-less listener on 17205 and spared shard 3 listener on 17305'
else
    bad "port-band reap: rc=$rc wait_dead=$wait_dead s3_alive=$(kill -0 "$control_shard3_pid" 2>/dev/null && echo y || echo n)"
fi
: > "$WORK/state/orphan_listeners"

# ------------------------------------------------------------------ Scenario 6
hdr 'scenario 6: shard band upper bound, IPv6 hex non-match, and missing ss guard'
# Fill every port in shard 0's reserved band [17000..17099], leaving 17100 (shard 1) free.
for p in $(seq 17000 17099); do
    printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* users:(("busy",pid=99999,fd=3))\n' "$p"
done > "$WORK/state/extra_ss_lines"
spill_rc=0
run_helper start go 127.0.0.1 17000 tok_spill "$DUMMY_KEY" 0 >"$WORK/s6a.out" 2>"$WORK/s6a.err" || spill_rc=$?
if [ "$spill_rc" -ne 0 ] && grep -q '17000-17099' "$WORK/s6a.err"; then
    ok 'shard bound: refused when 17000-17099 busy instead of spilling into shard 1 (17100)'
else
    bad "shard bound: rc=$spill_rc out='$(cat "$WORK/s6a.out")' err='$(cat "$WORK/s6a.err")'"
fi

# IPv6 hex segment containing :7000 must not block port 7000 (unsharded).
printf 'LISTEN 0 128 [2001:db8::7000]:22 [::]:* users:(("sshd",pid=99998,fd=3))\n' > "$WORK/state/extra_ss_lines"
ipv6_out=$(run_helper start go 127.0.0.1 7000 tok_v6 "$DUMMY_KEY" 2>"$WORK/s6b.err")
rc=$?
if [ "$rc" -eq 0 ] && [ "$ipv6_out" = "7000" ] && [ -d "$WORK/remote/frp-xtcp-bincache-default" ]; then
    ok 'IPv6 non-match + non-shard: bound 7000 cleanly and populated bincache-default'
else
    bad "IPv6 non-match: rc=$rc out='$ipv6_out' err=$(cat "$WORK/s6b.err")"
fi
: > "$WORK/state/extra_ss_lines"
run_helper stop 127.0.0.1 "$DUMMY_KEY" >/dev/null 2>&1 || true

# Missing `ss` must fail cleanly rather than assuming all ports are free.
printf '1\n' > "$WORK/state/hide_ss"
no_ss_rc=0
run_helper start go 127.0.0.1 17200 tok_noss "$DUMMY_KEY" 2 >"$WORK/s6c.out" 2>"$WORK/s6c.err" || no_ss_rc=$?
printf '0\n' > "$WORK/state/hide_ss"
if [ "$no_ss_rc" -ne 0 ]; then
    ok 'missing ss: aborted instead of treating all ports as available'
else
    bad 'missing ss: succeeded without ss'
fi

# ------------------------------------------------------------------ Scenario 7
hdr 'scenario 7: shard-isolated clean-cache and base-10/input validation'
mkdir -p "$WORK/remote/frp-xtcp-bincache-shard-2" "$WORK/remote/frp-xtcp-bincache-shard-3"
touch "$WORK/remote/frp-xtcp-bincache-shard-2/drop" "$WORK/remote/frp-xtcp-bincache-shard-3/keep"
clean_out=$(run_helper clean-cache 127.0.0.1 "$DUMMY_KEY" 02 2>"$WORK/s7.err")
rc=$?
if [ "$rc" -eq 0 ] && [ "$clean_out" = "cache-cleaned" ] \
   && [ ! -d "$WORK/remote/frp-xtcp-bincache-shard-2" ] \
   && [ -f "$WORK/remote/frp-xtcp-bincache-shard-3/keep" ]; then
    ok 'clean-cache: handled base-10 normalized shard 02 and left shard 3 intact'
else
    bad "clean-cache: rc=$rc out='$clean_out'"
fi

octal_rc=0
run_helper clean-cache 127.0.0.1 "$DUMMY_KEY" 08 >/dev/null 2>&1 || octal_rc=$?
if [ "$octal_rc" -eq 0 ]; then
    ok 'base-10 shard: 08 did not trigger bash octal arithmetic error'
else
    bad "base-10 shard: 08 failed rc=$octal_rc"
fi

bad_shard_rc=0
run_helper clean-cache 127.0.0.1 "$DUMMY_KEY" "bad-shard" >/dev/null 2>&1 || bad_shard_rc=$?
bad_port_rc=0
run_helper start go 127.0.0.1 70000 tok_badp "$DUMMY_KEY" 2 >/dev/null 2>&1 || bad_port_rc=$?
if [ "$bad_shard_rc" -ne 0 ] && [ "$bad_port_rc" -ne 0 ]; then
    ok 'input validation: rejected non-numeric shard and out-of-range port 70000'
else
    bad "input validation: bad_shard_rc=$bad_shard_rc bad_port_rc=$bad_port_rc"
fi
