# 8-core `1` vs `4` `frpc` worker fan-in close-out (2026-11-29)

## Question and close-out contract

[`TODO.md`](../../../TODO.md) (*One session's pipeline migrates between runtime workers*) required a re-run with these conditions before closing or reopening the plain-TCP fan-in item:

1. Host with **at least 8 cores**;
2. A **named load** recorded with the measurement;
3. **Kernel CPU figures per arm**;
4. A **raw-loopback row** on the same host and binary harness;
5. A **fixed `1` against `4` `frpc` worker** interleaved comparison (`frps` at its default pool).

Closure rule: if one worker's share on the plain row stays above `90%` with a two-sided 95% CI excluding `90%`, the item closes as **"no fan-in penalty on the plain row"**; if it drops below `90%`, the item reopens for attribution.

## Result in one paragraph

Measured on an 8-core Apple M2 host (`4P + 4E`, commit `2c681312`) across `16` interleaved, order-flipped pairs (`32` ten-second reps, `8` concurrent 64 KiB ping-pong streams), **explicit true plain TCP (`tcp_mux = false`, `tls_enable = false` on `frpc`)** has **no fan-in penalty**: `w=1` averages **`1993.89 MiB/s`** (`0.855` `frpc` cores, `0.443 CPU-s/GiB` per-rep mean) against **`2059.37 MiB/s`** at `w=4` (`1.404` `frpc` cores, `0.708 CPU-s/GiB` per-rep mean), paired difference `-65.49 MiB/s` (`95% CI [-161.81, +30.83]`), paired ratio **`0.9743` (`97.43%`)**, two-sided 95% Student-t CI **`[0.9304, 1.0182]` (`93.04%–101.82%`)**, strictly excluding `90%`. Meanwhile, a 4-pair diagnostic control with **`tls_enable` omitted** — inheriting `ClientConfig`'s `tls_enable = true` default (`frp-core/src/config/client.rs`), matching the omitted `tls_enable` in [`scripts/throughput-baseline.sh`](../../../scripts/throughput-baseline.sh) (`tls == "false"`) and [`scripts/worker-fan-in-probe.sh`](../../../scripts/worker-fan-in-probe.sh) — reproduces the earlier macOS `85.2%` deficit: **`1082.75` vs `1315.09 MiB/s` (`0.8213` / `82.13%`, `95% CI [0.7464, 0.8963]`)**, with `frpc` CPU/GiB nearly doubling (`0.443 → 0.832` at `w=1`; `0.708 → 1.333` at `w=4`). That explains both the earlier `85.2%` macOS gap and the ~`790–880 MiB/s` non-`splice(2)` Linux ceiling in [`2026-11-21-worker-fan-in-macos.md`](2026-11-21-worker-fan-in-macos.md): those runs were benchmarking multi-core **TLS 1.3** crypto scaling, not plain TCP bridging.

## Why legacy scripts enabled TLS on `"plain"`

In `frp-core/src/config/client.rs`, `ClientConfig::tls_enable` carries `#[serde(default = "default_true")]` and `ClientConfig::default()` sets `tls_enable: true`, whereas `ServerConfig::default()` in `frp-core/src/config/server.rs` sets `tls_enable: false` (`tls_only = false`, auto-accepting TLS connections with an ephemeral self-signed certificate unless TLS is disabled by the client). Specifically, [`scripts/throughput-baseline.sh`](../../../scripts/throughput-baseline.sh) only emits `tls_enable` inside `if [[ "$tls" == "true" ]]` — so all five `tls == "false"` matrix rows (`plain`, `encrypt`, `compress`, `encrypt_compress`, and `mux`) silently inherited `tls_enable = true` in `frpc.toml` — and [`scripts/worker-fan-in-probe.sh`](../../../scripts/worker-fan-in-probe.sh) (which accepts `[STREAMS] [REPS] [DUR]` with no `$tls` branch) never emits `tls_enable` in any config either. Existing committed baselines were recorded with `scripts/throughput-baseline.sh`, so those scripts were left untouched here and true plain TCP was tested directly with explicit `tls_enable = false`.

## Test environment and method

- **Commit:** `2c681312af468f4a18b2e466fbca60b794a2b57a` (`main`)
- **Host / OS:** `Darwin MacBook.lan 27.2.0` (`RELEASE_ARM64_T8112 arm64`), `Apple M2`, `hw.ncpu = 8` (`hw.perflevel0.logicalcpu = 4`, `hw.perflevel1.logicalcpu = 4`)
- **Binaries (`--release`, built in isolated `/tmp` target dirs then removed):**
  - `frps` sha256: `f4ca7abfa559ee8f685404bc72482d278a736a83c8849e3bb8ec4cd73e3b7e69`
  - `frpc` sha256: `df7bc4806f2d0c48385a41abe76c679990b0cf0b35600d749eb9de0d9346c043`
  - `frp-stress` sha256: `acabd3666387af9b02cd8d58ed1198dee806e7809e9ac16e5db2df87369a0407`
- **Harness:** `frp-stress --scenario echo` + `frp-stress --scenario throughput --duration 10 --no-floor` (`64 KiB` ping-pong, `NODELAY=1`). Throughput `MiB/s` and `GiB` reflect combined `sent + received` `total_bytes`, matching [`scripts/frp-stress/baselines/README.md`](../../../scripts/frp-stress/baselines/README.md). Each rep allocated fresh disjoint localhost ports (`28100+`), waited for `REMOTE_PORT` TCP readiness before starting load, asserted `failed_streams == 0`, and recorded kernel `ru_utime + ru_stime` via `os.wait4()` on `frpc`, `frps`, `echo`, and `frp-stress`. `RUST_LOG=warn`.
- **Pairing / adaptive rule:** Alternating `(1, 4)` and `(4, 1)` order per pair. Pre-registered `n = 8` pairs on 8-stream true plain TCP, expanding to `n = 16` pairs when the initial 95% CI straddled `0.90` (`0.9720`, `95% CI [0.8915, 1.0525]` at `n = 8` -> triggered expansion to `n = 16`). Two-sided Student-t 95% critical values: `t_{0.975, 15} = 2.131450`, `t_{0.975, 3} = 3.182446` (Bonferroni two-look check at `alpha = 0.025`: `t_{0.9875, 15} = 2.489880`).
- **Named host load (`os.getloadavg()` 1m / 5m / 15m):**
  - Run start (immediately post-release-build): `8.35 / 6.92 / 5.12`
  - Section 1 (Raw loopback): `8.35 / 6.92 / 5.12` -> `6.07 / 6.51 / 5.09`
  - Section 2 (Plain TCP `tls_enable = false`, `8` streams): `6.07 / 6.51 / 5.09` -> `7.81 / 7.90 / 6.28`
  - Section 3 (Plain TCP `tls_enable = false`, `1` stream): `7.81 / 7.90 / 6.28` -> `5.09 / 7.08 / 6.13`
  - Section 4 (Legacy omitted `tls_enable`, `8` streams): `5.09 / 7.08 / 6.13` -> `9.78 / 8.04 / 6.58`

## Section 1 — Raw loopback ceiling (`frp-stress` direct to `echo`, no proxy)

| Streams | Rep | MiB/s | `echo` CPU (cores) | `stress` CPU (cores) | Combined CPU-s/GiB |
|---:|---|---:|---:|---:|---:|
| 1 | `s1-1` | 2357.12 | 4.82s (0.48c) | 5.00s (0.50c) | 0.4267 |
| 1 | `s1-2` | 2341.28 | 4.80s (0.48c) | 4.99s (0.50c) | 0.4284 |
| 1 | `s1-3` | 2355.28 | 4.80s (0.48c) | 5.02s (0.50c) | 0.4267 |
| **1 (mean)** | `n=3` | **2351.22** | — | — | **0.4273** |
| 8 | `s8-1` | 8271.01 | 20.64s (2.06c) | 21.22s (2.12c) | 0.5183 |
| 8 | `s8-2` | 9490.15 | 22.46s (2.25c) | 22.98s (2.30c) | 0.4903 |
| 8 | `s8-3` | 9527.60 | 22.41s (2.24c) | 22.90s (2.29c) | 0.4870 |
| **8 (mean)** | `n=3` | **9096.25** | — | — | **0.4985** |

*(Both `2351.225` at `s=1` and `9096.254` at `s=8` establish that the M2 loopback stack sits 4.4× above the bridged 8-stream plain-TCP throughput below.)*

## Section 2 — Primary result: True plain TCP (`tcp_mux = false`, `tls_enable = false`), 8 streams

Configuration: `frps` with `tcp_mux = false`, `tls_enable = false`, default workers; `frpc` with `pool_count = 1`, `tcp_mux = false`, `tls_enable = false`, `[transport] worker_threads = 1` vs `4`.

| Pair | Order | `w=1` MiB/s | `w=1` `frpc` CPU | `w=1` `frps` CPU | `w=1` `frpc` s/GiB | `w=4` MiB/s | `w=4` `frpc` CPU | `w=4` `frps` CPU | `w=4` `frpc` s/GiB | Diff (`w1-w4`) | Ratio (`w1/w4`) |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | `(1,4)` | 2090.20 | 7.75s (0.77c) | 10.94s (1.09c) | 0.379 | 2427.14 | 13.39s (1.34c) | 13.67s (1.37c) | 0.565 | -336.94 | 0.8612 |
| 2 | `(4,1)` | 2324.47 | 8.82s (0.88c) | 13.03s (1.30c) | 0.389 | 2445.53 | 13.37s (1.34c) | 13.68s (1.37c) | 0.560 | -121.05 | 0.9505 |
| 3 | `(1,4)` | 2050.09 | 7.87s (0.79c) | 11.37s (1.14c) | 0.393 | 2532.53 | 15.20s (1.52c) | 15.59s (1.56c) | 0.614 | -482.44 | 0.8095 |
| 4 | `(4,1)` | 2326.19 | 8.80s (0.88c) | 13.98s (1.40c) | 0.387 | 2425.60 | 14.12s (1.41c) | 14.49s (1.45c) | 0.596 | -99.41 | 0.9590 |
| 5 | `(1,4)` | 2245.66 | 8.87s (0.89c) | 13.24s (1.32c) | 0.405 | 2201.93 | 14.97s (1.50c) | 15.33s (1.53c) | 0.696 | +43.74 | 1.0199 |
| 6 | `(4,1)` | 1950.84 | 8.50s (0.85c) | 12.34s (1.23c) | 0.446 | 1859.99 | 13.18s (1.32c) | 13.39s (1.34c) | 0.726 | +90.85 | 1.0488 |
| 7 | `(1,4)` | 1849.81 | 8.34s (0.83c) | 12.08s (1.21c) | 0.462 | 1711.59 | 13.27s (1.33c) | 13.49s (1.35c) | 0.794 | +138.22 | 1.0808 |
| 8 | `(4,1)` | 1918.20 | 8.48s (0.85c) | 12.26s (1.23c) | 0.453 | 1833.45 | 13.51s (1.35c) | 13.73s (1.37c) | 0.755 | +84.75 | 1.0462 |
| 9 | `(1,4)` | 1932.95 | 8.49s (0.85c) | 12.57s (1.26c) | 0.450 | 1938.31 | 14.10s (1.41c) | 14.41s (1.44c) | 0.745 | -5.36 | 0.9972 |
| 10 | `(4,1)` | 1646.08 | 8.49s (0.85c) | 12.28s (1.23c) | 0.528 | 1870.95 | 14.58s (1.46c) | 14.89s (1.49c) | 0.798 | -224.88 | 0.8798 |
| 11 | `(1,4)` | 2112.39 | 9.29s (0.93c) | 13.58s (1.36c) | 0.450 | 1889.22 | 13.54s (1.35c) | 13.77s (1.38c) | 0.734 | +223.16 | 1.1181 |
| 12 | `(4,1)` | 2019.62 | 9.12s (0.91c) | 13.16s (1.32c) | 0.462 | 2013.70 | 14.67s (1.47c) | 14.95s (1.49c) | 0.746 | +5.92 | 1.0029 |
| 13 | `(1,4)` | 1982.04 | 8.49s (0.85c) | 12.38s (1.24c) | 0.439 | 2154.99 | 14.92s (1.49c) | 15.12s (1.51c) | 0.709 | -172.95 | 0.9197 |
| 14 | `(4,1)` | 1978.53 | 8.46s (0.85c) | 12.32s (1.23c) | 0.438 | 2072.90 | 14.68s (1.47c) | 14.96s (1.50c) | 0.725 | -94.38 | 0.9545 |
| 15 | `(1,4)` | 1561.66 | 8.04s (0.80c) | 11.22s (1.12c) | 0.527 | 1671.40 | 13.27s (1.33c) | 13.47s (1.35c) | 0.813 | -109.74 | 0.9343 |
| 16 | `(4,1)` | 1913.47 | 8.99s (0.90c) | 12.73s (1.27c) | 0.481 | 1900.76 | 13.88s (1.39c) | 14.09s (1.41c) | 0.748 | +12.71 | 1.0067 |

Summary (`n = 16` pairs, Section 2 `loadavg` `6.07/6.51/5.09 -> 7.81/7.90/6.28`):

- `w=1`: **`1993.89 ± 209.27 MiB/s`** (`95% CI [1882.37, 2105.40]`), mean `frpc = 8.55s` (`0.855` cores, `0.443 CPU-s/GiB` per-rep mean / `0.4391` pooled), mean `frps = 12.47s` (`1.247` cores, `0.645 CPU-s/GiB` per-rep mean).
- `w=4`: **`2059.37 ± 275.76 MiB/s`** (`95% CI [1912.43, 2206.31]`), mean `frpc = 14.04s` (`1.404` cores, `0.708 CPU-s/GiB` per-rep mean / `0.6982` pooled), mean `frps = 14.31s` (`1.431` cores, `0.721 CPU-s/GiB` per-rep mean).
- Combined 4-process CPU across `echo + frps + frpc + frp-stress`: `3.37` mean cores (`3.72` max) on `w=1` vs `4.27` mean cores (`4.66` max) on `w=4`, exceeding the 4 P-cores on this `4P + 4E` host during `w=4` reps.
- Paired difference (`w1 - w4`): **`-65.49 MiB/s`** (`SD = 180.76`, `SE = 45.19`, `95% CI [-161.81, +30.83]` — indistinguishable from zero).
- Paired ratio (`w1 / w4`): **`0.9743` (`97.43%`)**, `SD = 0.0824`, `SE = 0.0206`, unadjusted two-sided 95% Student-t CI **`[0.9304, 1.0182]` (`93.04%–101.82%`)**.
- **Regime shift and adaptive-stopping robustness:** Pairs `1–4` ran cooler/faster overall and pulled `w=1` below `w=4` (`2197.74` vs `2457.70`, mean ratio `0.8950`, `CI [0.7802, 1.0099]`), after which Pairs `5–16` settled to thermal steady state at exact parity (`1925.94` vs `1926.60`, mean ratio `1.0008`, `CI [0.9568, 1.0447]`); keeping Pairs `1–4` therefore biases conservatively against closure. Accounting for the `n=8 -> n=16` adaptive look, both the independent post-expansion Pairs `9–16` subset (`n = 8`: mean ratio `0.9767`, `CI [0.9159, 1.0374]`) and a conservative Bonferroni two-look adjustment (`t_{0.9875, 15} = 2.489880` -> `CI [0.9230, 1.0256]`) still strictly exclude `0.90`.
- **CPU observation:** On true plain TCP, 4 workers spend **+60% more `frpc` CPU per GiB** (`0.708` vs `0.443 s/GiB` per-rep mean) for a throughput difference statistically indistinguishable from zero, confirming the close-out condition strictly (`0.9304 > 0.90`).

## Section 3 — Single-connection control: True plain TCP (`tls_enable = false`), 1 stream

| Pair | Order | `w=1` MiB/s | `w=1` `frpc` CPU | `w=1` `frps` CPU | `w=1` `frpc` s/GiB | `w=4` MiB/s | `w=4` `frpc` CPU | `w=4` `frps` CPU | `w=4` `frpc` s/GiB | Diff (`w1-w4`) | Ratio (`w1/w4`) |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | `(1,4)` | 749.46 | 3.37s (0.34c) | 3.30s (0.33c) | 0.461 | 592.17 | 2.93s (0.29c) | 2.86s (0.29c) | 0.506 | +157.29 | 1.2656 |
| 2 | `(4,1)` | 785.77 | 3.38s (0.34c) | 3.32s (0.33c) | 0.440 | 500.45 | 2.86s (0.29c) | 2.80s (0.28c) | 0.584 | +285.32 | 1.5701 |
| 3 | `(1,4)` | 739.31 | 3.12s (0.31c) | 3.06s (0.31c) | 0.432 | 750.00 | 3.11s (0.31c) | 3.07s (0.31c) | 0.425 | -10.69 | 0.9858 |
| 4 | `(4,1)` | 784.75 | 3.38s (0.34c) | 3.31s (0.33c) | 0.442 | 834.12 | 3.39s (0.34c) | 3.33s (0.33c) | 0.416 | -49.38 | 0.9408 |

Summary (`n = 4` pairs): `w=1` **`764.83 ± 23.96 MiB/s`** (`0.331c`, `0.444 s/GiB`) vs `w=4` **`669.19 ± 150.71 MiB/s`** (`0.307c`, `0.483 s/GiB`), paired diff `+95.64 MiB/s` (`95% CI [-151.07, +342.35]`), ratio `1.1906` (`95% CI [0.7275, 1.6536]`). Note that true plain TCP on 1 stream reaches **765 MiB/s** (`w=1`), more than 2× the ~365 MiB/s recorded under the `tls_enable`-omitted config in [`2026-11-21-worker-fan-in-macos.md`](2026-11-21-worker-fan-in-macos.md).

## Section 4 — Diagnostic attribution control: Legacy omitted `tls_enable` (`tls_enable = true` default), 8 streams

Configuration identical to Section 2 except omitting `tls_enable = false`, matching the omitted `tls_enable` in [`scripts/throughput-baseline.sh`](../../../scripts/throughput-baseline.sh) (`tls == "false"`) and [`scripts/worker-fan-in-probe.sh`](../../../scripts/worker-fan-in-probe.sh).

| Pair | Order | `w=1` MiB/s | `w=1` `frpc` CPU | `w=1` `frps` CPU | `w=1` `frpc` s/GiB | `w=4` MiB/s | `w=4` `frpc` CPU | `w=4` `frps` CPU | `w=4` `frpc` s/GiB | Diff (`w1-w4`) | Ratio (`w1/w4`) |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | `(1,4)` | 1210.10 | 9.35s (0.93c) | 11.55s (1.16c) | 0.791 | 1397.44 | 16.97s (1.70c) | 17.51s (1.75c) | 1.244 | -187.34 | 0.8659 |
| 2 | `(4,1)` | 1210.09 | 8.94s (0.89c) | 11.47s (1.15c) | 0.757 | 1422.58 | 16.59s (1.66c) | 17.26s (1.73c) | 1.194 | -212.49 | 0.8506 |
| 3 | `(1,4)` | 983.88 | 8.08s (0.81c) | 10.01s (1.00c) | 0.841 | 1292.47 | 17.92s (1.79c) | 18.58s (1.86c) | 1.420 | -308.60 | 0.7612 |
| 4 | `(4,1)` | 926.92 | 8.50s (0.85c) | 10.18s (1.02c) | 0.939 | 1147.88 | 16.52s (1.65c) | 17.06s (1.71c) | 1.474 | -220.95 | 0.8075 |

Summary (`n = 4` pairs): `w=1` **`1082.75 ± 148.87 MiB/s`** (`0.872c`, `0.832 CPU-s/GiB`) vs `w=4` **`1315.09 ± 124.91 MiB/s`** (`1.700c`, `1.333 CPU-s/GiB`), paired diff **`-232.34 MiB/s`** (`95% CI [-316.37, -148.32]`), ratio **`0.8213` (`82.13%`)**, 95% CI **`[0.7464, 0.8963]`**.

Comparing Section 2 (`tls_enable = false`) against Section 4 (`tls_enable` omitted -> `true`) on the exact same binaries and host shows:

1. Omitting `tls_enable = false` activates rustls TLS 1.3 and **doubles `frpc` CPU cost per GiB** (`0.443 → 0.832` on `w=1`, `0.708 → 1.333` on `w=4`), pinning the single worker at ~`0.87` cores while allowing `w=4` to spread AES-GCM work across `1.70` cores (`ratio = 0.8213`, matching the earlier macOS `85.2%` / `0.84×` deficit).
2. With `tls_enable = false` explicitly set, true plain TCP shows **no fan-in penalty** (`0.9743`, 95% CI `[0.9304, 1.0182]`) on an 8-core host.
