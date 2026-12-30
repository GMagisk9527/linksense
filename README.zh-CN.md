[English](README.md) | **简体中文**

# linksense

面向 OpenWrt（`aarch64_cortex-a53`、ImmortalWrt 25.12+）的**免手填带宽、链路感知 AQM 观测器与影子控制器**，基于**纯 Rust（仅 `std`，零外部依赖）**编写。

`linksense` 默认严格运行在**只读（影子）模式**。从 **V2.1（`0.2.0`）** 起，新增默认关闭的**纯 Netlink 闭环主动塑形（`--shape`）**：不依赖 `tc` CLI，在 `wan` 出口与 `ifb0` 下行挂载 `tbf + fq_codel` 动态限速，停止/退出自动清理恢复原始队列，并内置 HFO / 绕过熔断保护。

## 为什么做这个

传统的 SQM（`fq_codel` / `CAKE`）要求用户手动填写上下行固定带宽上限，原因在于路由器的物理 WAN 口（如 `1 Gbps` / `2.5 Gbps`）通常远大于实际宽带瓶颈，导致路由器自身队列永远排不起来，真正的缓冲膨胀发生在路由器看不见的上游运营商缓存里。

`linksense` 尝试通过**双信号闭环**实现免手填带宽的链路感知：

```mermaid
flowchart LR
    A["多目标 OWD / RTT 探针\n(V2: eBPF 被动 TCP RTT)"] --> C["双信号状态机"]
    B["WAN 字节增量\n(/sys/class/net/wan/statistics)"] --> C
    D["本地 qdisc 统计\n(Netlink RTM_GETQDISC)"] --> C
    C -.->|"V1: 仅影子日志\nV2: tc/Netlink 动态调速"| E["fq_codel 塑形\n(wan 上行 + IFB 下行)"]
```

- **外部延迟飙升 + 本地队列为空** → 瓶颈跑到了上游（运营商缓冲膨胀）→ 按实测达成吞吐捕获/收紧上限。
- **本地 `fq_codel` 已有排队或丢包 + 外部延迟平稳** → 瓶颈已成功拉回路由器 → 保持，不再继续往下砍。
- **空闲 / 低负载** → 绝不把外部网络抖动误判为链路限速。

## V1 功能一览

- **零外部依赖**：编译产物为单个 **`429 KiB`** 静态 `aarch64-unknown-linux-musl` 二进制（`PT_INTERP=False`、`PT_DYNAMIC=False`）。
- **极低内存占用**：在 ImmortalWrt 25.12.2（Linux 6.12）上以 `150 ms` 周期采样时，实测 **`VmRSS` 仅 `476～496 KiB`**。
- **直读 `/sys/class/net/<iface>/statistics/*`** 计算吞吐量与丢包增量（无 fork/exec 开销）。
- **原生 `NETLINK_ROUTE` `RTM_GETQDISC` 读取**：无需安装 `tc` 即可获取 `fq_codel`、`cake`、`mq`、`noqueue` 等队列统计。
- **分载冲突与绕过自检**：
  - 读取 `/etc/config/firewall`（`flow_offloading`、`flow_offloading_hw`）
  - 读取 `/etc/config/bridger`（说明 `br-lan` 二层桥接范围）
  - 检查 `nft list flowtable inet fw4 ft` 是否带 `flags offload`
  - 运行时比对 WAN 字节增量与塑形 qdisc 字节增量，检测是否发生流量绕过
- **多目标 ICMP 探测**：
  - 优先发送 **ICMP Type 13（时间戳请求）** 拆分上下行 `ΔOWD`
  - 目标不响应 Type 13 时，自动按目标回退 **ICMP Type 8（Echo 请求）** 测 RTT
  - 取健康反射点中的最小 `Δ`，配合快降、有负载冻结上升的基线追踪抑制单点抖动与长期满载漂移
- **免手填影子状态机（V1.2）**：使用 4 拍活跃速率平滑窗口，支持单向延迟归因保护（OWD 瞬时丢包或强非对称下载时不会用 RTT 污染上行）、过滤纯 TCP ACK 回包（对向速率 `4.5%` 动态门槛），并在只读影子模式下平滑追踪拥塞拐点而非开环跌穿 `2.00 Mbps`；支持终端/CSV 审计日志与 `--status-file` 原子 JSON（约 `1 Hz`，供 LuCI 读取）。

## 分载兼容性

- **软件流量分载（`flow_offloading='1'`）**：只要挂钩点位于 `wan` 的 `tc clsact` / `fq_codel`，而不是依赖 `nftables forward/postrouting` 打标，就能与 SFO 和平共处。
- **硬件流量分载（`flow_offloading_hw='1'` / `flags offload`）**：会绕过 CPU、`tc` 和 `eBPF`；程序会在启动时预警，并在运行时持续监测实际流量是否被绕过。
- **`bridger`**：主要加速 `br-lan` 桥内二层转发，与三层 WAN 口流控互不冲突。

## 在 OpenWrt 25.12+ 上通过 `.apk` 安装

发布 `v*` tag 后，可在 [GitHub Releases](https://github.com/GMagisk9527/linksense/releases) 下载对应架构的 `.apk`（`aarch64_cortex-a53` 或 `x86_64`）：

```sh
apk add --allow-untrusted linksense-0.2.0-aarch64_cortex-a53.apk luci-app-linksense-0.2.0-all.apk
# 可选：开启主动塑形（--shape）进行下行（ingress）塑形时需要 ifb 内核模块：
apk add kmod-ifb
```

安装后默认关闭（`enabled '0'`），可在 LuCI 后台 **「服务 → LinkSense」**（内置简体中文翻译）或通过 UCI 启用：

```sh
uci set linksense.main.enabled='1'
uci set linksense.main.csv_file='/tmp/linksense.csv'   # 可选
uci commit linksense
/etc/init.d/linksense enable
/etc/init.d/linksense start
```

打包骨架位于 `openwrt/`（`Makefile`、`files/linksense.config`、`files/linksense.init`），`.github/workflows/release.yml` 会在推送 `v*` tag 或手动触发 `workflow_dispatch` 时，通过官方 OpenWrt 25.12.2 SDK 自动打包原生 `.apk`。

## 本地编译与测试

```sh
# 运行单元测试
cargo test

# 交叉编译静态 ARM64 musl 单文件（使用 Rust 内置 rust-lld，无需 Docker/WSL/交叉 GCC）
rustup target add aarch64-unknown-linux-musl
cargo build --release --target aarch64-unknown-linux-musl
```

产物路径：`target/aarch64-unknown-linux-musl/release/linksense`

## 独立只读运行

```sh
scp -O target/aarch64-unknown-linux-musl/release/linksense root@<路由器IP>:/tmp/linksense
ssh root@<路由器IP> 'chmod +x /tmp/linksense && /tmp/linksense --iface wan --duration 15 --csv-file /tmp/linksense.csv'
```

### 命令行参数

| 参数 | 说明 | 默认值 |
|---|---|---|
| `--iface <NAME>` | 要观测的 WAN 接口名 | `wan` |
| `--ifb <NAME>` | 可选的下行 IFB 接口名（如 `ifb0`） | 无 |
| `--targets <IP,...>` | 逗号分隔的 IPv4 ICMP 反射点 | `223.5.5.5,223.6.6.6,119.29.29.29` |
| `--interval-ms <MS>` | 采样间隔（毫秒，最小 `50`） | `250` |
| `--probe-timeout-ms <MS>` | 每拍 ICMP 等待超时（毫秒） | `250` |
| `--duration <SEC>` | 运行 `SEC` 秒后自动退出 | 持续运行 |
| `--once` | 打印启动检测与 1 拍样本后退出 | 关闭 |
| `--csv` | 向标准输出打印 CSV 行 | 关闭 |
| `--csv-file <PATH>` | 同时将 CSV 写入指定文件 | 无 |
| `--status-file <PATH>` | 原子写入实时状态 JSON（约 `1 Hz`） | 无 |
| `--log-file <PATH>` | 写入自动轮转的结构化日志（保留 `.1` 备份） | 无 |
| `--log-level <LEVEL>` | 日志级别：`error` / `warn` / `info` / `debug` | `info` |
| `--log-max-kb <KB>` | 单份日志文件达到 `KB` 后自动轮转 | `128` |
| `--no-probe` | 关闭 ICMP 探测 | 关闭 |
| `--shape` | 开启主动闭环 `tbf+fq_codel` 塑形（退出自动清理 + HFO/绕过熔断） | 关闭 |
| `--min-cap-mbps <MBPS>` | 主动塑形安全速率下限（Mbps） | `5.0` |

## 实验记录

- [2026-12-30 首次实机压测记录（已脱敏）](docs/2026-12-30-baseline.zh-CN.md)

## V2 路线图

1. 使用平滑吞吐窗口（如 `500 ms～1 s` EWMA 或连续高延迟拍低分位速率）做初始捕获，避免被运营商令牌桶起速突发抬高 `cap`。
2. 延长空闲保持时间并保留 `last_cap` 软参考上限，减少视频分片等间歇流量反复触发学习尖峰。
3. 打印每个反射点的 ICMP Type 13 支持情况，并在 `wan` `tc clsact` 上接入 **`aya-ebpf` 被动 TCP 时间戳 RTT（类 `ePPing`）**。
4. 增加显式开启的主动 Netlink `qdisc` 动态限速闭环，并完善 `.apk` 包内的停止自动清理逻辑。

## 参考资料

- Nichols & Jacobson, *Controlling Queue Delay* (CoDel), *ACM Queue*, 2012
- Høiland-Jørgensen, Täht & Morton, *Piece of CAKE: A Comprehensive Queue Management Solution for Home Gateways*, 2018
- Winstein, Sivaraman & Balakrishnan, *Stochastic Forecasts Achieve High Throughput and Low Delay over Cellular Networks* (Sprout), *USENIX NSDI*, 2013
- Sundberg et al., *Efficient Continuous Latency Monitoring with eBPF* (ePPing), *PAM*, 2023
- Sundberg et al., *Measuring Network Latency from a Wireless ISP: Variations Within and Across Subnets*, *ACM IMC*, 2024
- Albisser et al., *Dual Queue Coupled AQM: Deployable Very Low Queuing Delay for All*; RFC 9330 (L4S), RFC 9332 (DualQ Coupled AQM)
