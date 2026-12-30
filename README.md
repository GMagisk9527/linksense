**English** | [简体中文](README.zh-CN.md)

# linksense

Zero-config, link-sensing AQM observer and shadow controller for OpenWrt (`aarch64_cortex-a53`, ImmortalWrt 25.12+), written in **pure Rust (`std` only, zero external crates)**.

`linksense` defaults to strictly **read-only (shadow) mode**. Starting with **V2.1 (`0.2.0`)**, it also supports opt-in **closed-loop Netlink shaping (`--shape`)** attaching `tbf + fq_codel` on WAN egress and `ifb0` ingress with zero `tc` CLI dependency, automatic cleanup on stop/exit, and HFO/bypass circuit breakers.

## Why

Traditional SQM (`fq_codel` / `CAKE`) asks the user to manually fill in static upload/download bandwidth limits because a router's physical WAN port (e.g., 1 Gbps / 2.5 Gbps) is usually far faster than the real ISP bottleneck. As a result, packets never queue on the router—bufferbloat happens invisibly upstream inside ISP buffers.

`linksense` explores a **zero-manual-bandwidth** closed-loop design combining two signals:

```mermaid
flowchart LR
    A["Multi-target OWD / RTT probe\n(V2: eBPF passive TCP RTT)"] --> C["Dual-signal state machine"]
    B["WAN byte deltas\n(/sys/class/net/wan/statistics)"] --> C
    D["Local qdisc stats\n(Netlink RTM_GETQDISC)"] --> C
    C -.->|"V1: shadow log only\nV2: tc/Netlink rate update"| E["fq_codel shaper\n(wan egress + IFB ingress)"]
```

- **External delay spikes + local queue empty** → bottleneck is upstream (ISP bloat) → capture/lower cap using achieved throughput.
- **Local `fq_codel` backlog/drops active + external delay calm** → bottleneck is already captured locally → hold, do not cut further.
- **Idle / low load** → never treat external jitter as a link cap.

## What V1 does

- **Zero external dependencies**: compiles to a single **429 KiB** static `aarch64-unknown-linux-musl` binary (`PT_INTERP=False`, `PT_DYNAMIC=False`).
- **Low footprint**: measured **`476–496 KiB` `VmRSS`** at 150 ms sampling on ImmortalWrt 25.12.2 (Linux 6.12).
- **Direct `/sys/class/net/<iface>/statistics/*` throughput reader** (no fork/exec).
- **Raw `NETLINK_ROUTE` `RTM_GETQDISC` reader**: inspects `fq_codel`, `cake`, `mq`, `noqueue` stats without requiring `tc` to be installed.
- **Offload conflict & bypass detection**:
  - Parses `/etc/config/firewall` (`flow_offloading`, `flow_offloading_hw`)
  - Parses `/etc/config/bridger` (`br-lan` L2 bridge scope)
  - Inspects `nft list flowtable inet fw4 ft` for `flags offload`
  - Runtime bypass detector comparing WAN byte deltas vs shaping qdisc byte deltas
- **Multi-target ICMP probe**:
  - Sends **ICMP Type 13 (Timestamp Request)** to split uplink/downlink `ΔOWD`
  - Automatically falls back to **ICMP Type 8 (Echo Request)** RTT per target if Type 13 is dropped
  - Tracks minimum `Δ` across healthy reflectors with fast-down / load-gated slow-up baseline tracking (freezes upward baseline drift under active load)
- **Shadow bottleneck-capture state machine (V1.2)**: uses a 4-sample active-rate window, gates directional delay attribution (no RTT cross-contamination during transient OWD misses or heavy asymmetric ACK traffic), ignores pure TCP ACK return traffic (`4.5%` peer floor), and tracks the observed bloat knee smoothly in read-only shadow mode instead of collapsing to `2.00 Mbps`. Logs auditable reasons to stdout/CSV and atomically writes optional `--status-file` JSON (~1 Hz) for LuCI.

## Offload compatibility

- **Software Flow Offloading (`flow_offloading='1'`)**: compatible when hooks live on `wan` `tc clsact` / `fq_codel` rather than `nftables forward/postrouting` marking.
- **Hardware Flow Offloading (`flow_offloading_hw='1'` / `flags offload`)**: bypasses CPU/`tc`/`eBPF`; detected at startup and flagged at runtime if active traffic skips the shaping qdisc.
- **`bridger`**: operates on `br-lan` L2 bridge forwarding and does not interfere with L3 WAN shaping.

## Build & test

```sh
# Unit tests
cargo test

# Static ARM64 musl binary (using bundled rust-lld, no Docker/WSL/GCC needed)
rustup target add aarch64-unknown-linux-musl
cargo build --release --target aarch64-unknown-linux-musl
```

Output: `target/aarch64-unknown-linux-musl/release/linksense`

## Install on OpenWrt 25.12+ (`.apk`)

Download the matching `.apk` (`aarch64_cortex-a53` or `x86_64`) from [GitHub Releases](https://github.com/GMagisk9527/linksense/releases) once a `v*` tag is published:

```sh
apk add --allow-untrusted linksense-0.2.3-aarch64_cortex-a53.apk luci-app-linksense-0.2.3-all.apk
# Optional for download (ingress) shaping via ifb0 in active mode (--shape):
apk add kmod-ifb
```

The service is disabled by default (`enabled '0'`). Enable it from **Services → LinkSense** (includes Simplified Chinese translation) or via UCI:

```sh
uci set linksense.main.enabled='1'
uci set linksense.main.csv_file='/tmp/linksense.csv'   # optional
uci commit linksense
/etc/init.d/linksense enable
/etc/init.d/linksense start
```

Packaging skeleton lives in `openwrt/` (`Makefile`, `files/linksense.config`, `files/linksense.init`), and `.github/workflows/release.yml` automatically builds static binaries and OpenWrt 25.12.2 `.apk` packages via the official OpenWrt SDK on `v*` tags or manual `workflow_dispatch`.

## Run standalone on OpenWrt (read-only)

```sh
scp -O target/aarch64-unknown-linux-musl/release/linksense root@<router-ip>:/tmp/linksense
ssh root@<router-ip> 'chmod +x /tmp/linksense && /tmp/linksense --iface wan --duration 15 --csv-file /tmp/linksense.csv'
```

### Options

| Flag | Description | Default |
|---|---|---|
| `--iface <NAME>` | WAN interface to observe | `wan` |
| `--ifb <NAME>` | Optional ingress IFB interface (e.g. `ifb0`) | none |
| `--targets <IP,...>` | Comma-separated IPv4 ICMP reflectors | `223.5.5.5,223.6.6.6,119.29.29.29` |
| `--interval-ms <MS>` | Sampling interval (min `50`) | `250` |
| `--probe-timeout-ms <MS>` | Per-tick ICMP wait timeout | `250` |
| `--duration <SEC>` | Stop after `SEC` seconds | run until interrupted |
| `--once` | Print startup checks + one sample and exit | off |
| `--csv` | Print CSV rows to stdout | off |
| `--csv-file <PATH>` | Write CSV rows to `PATH` | none |
| `--status-file <PATH>` | Atomically write live JSON status (~1 Hz) to `PATH` | none |
| `--log-file <PATH>` | Write rotating structured log to `PATH` (`.1` backup) | none |
| `--log-level <LEVEL>` | Log level: `error`, `warn`, `info`, `debug` | `info` |
| `--log-max-kb <KB>` | Rotate log file when exceeding `KB` | `128` |
| `--no-probe` | Disable ICMP probing | off |
| `--shape` | Enable opt-in closed-loop `tbf+fq_codel` shaping (auto-cleanup & HFO/bypass circuit breaker) | off |
| `--min-cap-mbps <MBPS>` | Safety floor for active shaping rate in Mbps | `5.0` |

## Experiment logs

- [2026-12-30 baseline stress test (sanitized)](docs/2026-12-30-baseline.md)

## Roadmap (V2)

1. Smooth throughput estimation (EWMA / 500 ms–1 s window) for initial bottleneck capture to avoid locking onto token-bucket start bursts.
2. Longer idle hold / soft `last_cap` retention to prevent repeated learning spikes on intermittent traffic (e.g. video segments).
3. Log per-reflector ICMP Type 13 capability and add **`aya-ebpf` passive TCP timestamp RTT (`ePPing`-style)** on `wan` `tc clsact`.
4. Opt-in active Netlink qdisc rate control + single `.apk` package with `procd` init script and auto-cleanup on stop.

## References

- Nichols & Jacobson, *Controlling Queue Delay* (CoDel), *ACM Queue*, 2012
- Høiland-Jørgensen, Täht & Morton, *Piece of CAKE: A Comprehensive Queue Management Solution for Home Gateways*, 2018
- Winstein, Sivaraman & Balakrishnan, *Stochastic Forecasts Achieve High Throughput and Low Delay over Cellular Networks* (Sprout), *USENIX NSDI*, 2013
- Sundberg et al., *Efficient Continuous Latency Monitoring with eBPF* (ePPing), *PAM*, 2023
- Sundberg et al., *Measuring Network Latency from a Wireless ISP: Variations Within and Across Subnets*, *ACM IMC*, 2024
- Albisser et al., *Dual Queue Coupled AQM: Deployable Very Low Queuing Delay for All*; RFC 9330 (L4S), RFC 9332 (DualQ Coupled AQM)
