mod config;
mod controller;
mod netlink;
mod offload;
mod probe;
mod stats;

use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::net::Ipv4Addr;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use config::parse_args;
use controller::{DirectionDecision, DirectionInput, ShadowController};
use netlink::linux::{get_ifindex, NetlinkQdiscClient};
use netlink::QdiscSnapshot;
use offload::{detect_offload, BypassDetector, BypassStatus, OffloadConfig};
use probe::platform::IcmpProber;
use probe::ProbeSample;
use stats::{read_iface_counters, read_rss_kb, NetRates};

const CSV_HEADER: &str = "ts_ms,rx_mbps,tx_mbps,rtt_ms,rtt_delta_ms,dl_owd_delta_ms,ul_owd_delta_ms,owd_ok,wan_qdisc,wan_qlen,wan_backlog,wan_drops_d,ifb_qdisc,ifb_backlog,bypass_tx,bypass_rx,dl_mode,dl_cap_mbps,dl_smooth_mbps,dl_reason,ul_mode,ul_cap_mbps,ul_smooth_mbps,ul_reason,rss_kb";

fn fmt_opt(v: Option<f64>) -> String {
    match v {
        Some(x) => format!("{x:.2}"),
        None => String::new(),
    }
}

fn fmt_json_opt(v: Option<f64>) -> String {
    match v {
        Some(x) if x.is_finite() => format!("{x:.2}"),
        _ => "null".to_string(),
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn now_epoch_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

struct StatusPayload<'a> {
    ts_ms: u128,
    uptime_secs: u64,
    iface: &'a str,
    ifb: Option<&'a str>,
    rss_kb: u64,
    offload: &'a OffloadConfig,
    wan_q: &'a QdiscSnapshot,
    wan_q_drops_d: u32,
    ifb_q: &'a QdiscSnapshot,
    ifb_q_drops_d: u32,
    rates: &'a NetRates,
    probe_enabled: bool,
    sample: &'a ProbeSample,
    targets: &'a [(Ipv4Addr, &'static str)],
    bypass_tx: BypassStatus,
    bypass_rx: BypassStatus,
    dl: &'a DirectionDecision,
    ul: &'a DirectionDecision,
}

fn format_status_json(p: &StatusPayload<'_>) -> String {
    let ifb_json = match p.ifb {
        Some(s) => format!("\"{}\"", json_escape(s)),
        None => "null".to_string(),
    };
    let wan_kind = if p.wan_q.present { p.wan_q.root_kind.as_str() } else { "none" };
    let ifb_kind = if p.ifb_q.present { p.ifb_q.root_kind.as_str() } else { "none" };
    let targets_json = p
        .targets
        .iter()
        .map(|(ip, mode)| format!("{{\"ip\":\"{ip}\",\"mode\":\"{mode}\"}}"))
        .collect::<Vec<_>>()
        .join(",");

    format!(
        concat!(
            "{{\"version\":\"{}\",\"ts_ms\":{},\"uptime_secs\":{},\"iface\":\"{}\",\"ifb\":{},\"rss_kb\":{},",
            "\"offload\":{{\"sfo\":{},\"hfo\":{},\"nft_hw_offload\":{},\"bridger\":{}}},",
            "\"wan_qdisc\":{{\"present\":{},\"kind\":\"{}\",\"shaping_capable\":{},\"qlen\":{},\"backlog\":{},\"drops_delta\":{}}},",
            "\"ifb_qdisc\":{{\"present\":{},\"kind\":\"{}\",\"shaping_capable\":{},\"qlen\":{},\"backlog\":{},\"drops_delta\":{}}},",
            "\"rates\":{{\"rx_mbps\":{:.3},\"tx_mbps\":{:.3},\"rx_pps\":{:.1},\"tx_pps\":{:.1}}},",
            "\"probe\":{{\"enabled\":{},\"rtt_ms\":{},\"rtt_delta_ms\":{},\"dl_owd_delta_ms\":{},\"ul_owd_delta_ms\":{},\"owd_replies\":{},\"rtt_replies\":{},\"targets\":[{}]}},",
            "\"bypass\":{{\"tx\":\"{}\",\"rx\":\"{}\"}},",
            "\"dl\":{{\"mode\":\"{}\",\"cap_mbps\":{},\"smooth_mbps\":{:.2},\"peak_mbps\":{:.2},\"last_cap_mbps\":{},\"reason\":\"{}\"}},",
            "\"ul\":{{\"mode\":\"{}\",\"cap_mbps\":{},\"smooth_mbps\":{:.2},\"peak_mbps\":{:.2},\"last_cap_mbps\":{},\"reason\":\"{}\"}}}}\n"
        ),
        env!("CARGO_PKG_VERSION"),
        p.ts_ms,
        p.uptime_secs,
        json_escape(p.iface),
        ifb_json,
        p.rss_kb,
        p.offload.sfo_enabled,
        p.offload.hfo_enabled,
        p.offload.nft_flowtable_hw_offload,
        p.offload.bridger_present,
        p.wan_q.present,
        json_escape(wan_kind),
        p.wan_q.is_shaping_capable(),
        p.wan_q.qlen,
        p.wan_q.backlog,
        p.wan_q_drops_d,
        p.ifb_q.present,
        json_escape(ifb_kind),
        p.ifb_q.is_shaping_capable(),
        p.ifb_q.qlen,
        p.ifb_q.backlog,
        p.ifb_q_drops_d,
        p.rates.rx_mbps,
        p.rates.tx_mbps,
        p.rates.rx_pps,
        p.rates.tx_pps,
        p.probe_enabled,
        fmt_json_opt(p.sample.rtt_ms),
        fmt_json_opt(p.sample.rtt_delta_ms),
        fmt_json_opt(p.sample.dl_owd_delta_ms),
        fmt_json_opt(p.sample.ul_owd_delta_ms),
        p.sample.owd_replies,
        p.sample.rtt_replies,
        targets_json,
        p.bypass_tx.as_str(),
        p.bypass_rx.as_str(),
        p.dl.mode.as_str(),
        fmt_json_opt(p.dl.cap_mbps),
        p.dl.smooth_mbps,
        p.dl.peak_mbps,
        fmt_json_opt(p.dl.last_cap_mbps),
        p.dl.reason,
        p.ul.mode.as_str(),
        fmt_json_opt(p.ul.cap_mbps),
        p.ul.smooth_mbps,
        p.ul.peak_mbps,
        fmt_json_opt(p.ul.last_cap_mbps),
        p.ul.reason,
    )
}

fn write_status_atomic(path: &str, json: &str) -> io::Result<()> {
    let target = Path::new(path);
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = format!("{path}.tmp");
    fs::write(&tmp, json.as_bytes())?;
    fs::rename(&tmp, target)?;
    Ok(())
}

fn main() {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            config::print_usage();
            std::process::exit(2);
        }
    };

    let mut offload_state = detect_offload();
    let wan_ifindex = match get_ifindex(&cfg.iface) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("error: cannot resolve interface '{}': {e}", cfg.iface);
            std::process::exit(1);
        }
    };
    let ifb_ifindex = cfg.ifb.as_deref().and_then(|name| match get_ifindex(name) {
        Ok(i) => Some(i),
        Err(e) => {
            eprintln!("warn: IFB interface '{name}' not found ({e}); continuing without IFB");
            None
        }
    });

    let mut nl = match NetlinkQdiscClient::open() {
        Ok(c) => Some(c),
        Err(e) => {
            eprintln!("warn: netlink qdisc reader unavailable ({e}); continuing without qdisc stats");
            None
        }
    };

    let mut prober = if cfg.no_probe {
        None
    } else {
        match IcmpProber::open(&cfg.targets, cfg.probe_timeout_ms) {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!("warn: ICMP prober unavailable ({e}); run as root on Linux for OWD/RTT");
                None
            }
        }
    };

    let mut prev_wan = match read_iface_counters(&cfg.iface) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: cannot read /sys/class/net/{}/statistics: {e}", cfg.iface);
            std::process::exit(1);
        }
    };
    let mut prev_wan_q = nl
        .as_mut()
        .and_then(|c| c.query_qdisc(wan_ifindex).ok())
        .unwrap_or_default();
    let mut prev_ifb_q = match (nl.as_mut(), ifb_ifindex) {
        (Some(c), Some(idx)) => c.query_qdisc(idx).ok().unwrap_or_default(),
        _ => Default::default(),
    };

    let mut csv_writer = match cfg.csv_file.as_deref() {
        Some(path) => {
            let f = File::create(path).unwrap_or_else(|e| {
                eprintln!("error: cannot create {path}: {e}");
                std::process::exit(1);
            });
            let mut w = BufWriter::new(f);
            let _ = writeln!(w, "{CSV_HEADER}");
            Some(w)
        }
        None => None,
    };

    if cfg.csv {
        println!("{CSV_HEADER}");
    } else {
        println!(
            "linksense {} (shadow/read-only) iface={} ifindex={} ifb={} targets={:?} interval={}ms",
            env!("CARGO_PKG_VERSION"),
            cfg.iface,
            wan_ifindex,
            cfg.ifb.as_deref().unwrap_or("-"),
            cfg.targets,
            cfg.interval_ms
        );
        println!(
            "offload: {} | wan_qdisc={} shaping_capable={} | rss={}KiB",
            offload_state.summary(),
            if prev_wan_q.present { &prev_wan_q.root_kind } else { "none" },
            prev_wan_q.is_shaping_capable(),
            read_rss_kb().unwrap_or(0)
        );
        if offload_state.hfo_enabled || offload_state.nft_flowtable_hw_offload {
            eprintln!("WARN: hardware flow offloading detected — traffic will bypass tc/eBPF!");
        } else if offload_state.sfo_enabled {
            println!("note: software flow offloading (SFO) is ON — compatible with tc clsact on WAN.");
        }
    }

    let mut dl_ctrl = ShadowController::default();
    let mut ul_ctrl = ShadowController::default();
    let mut bypass_tx = BypassDetector::default();
    let mut bypass_rx = BypassDetector::default();

    let interval = Duration::from_millis(cfg.interval_ms);
    let started = Instant::now();
    let mut last_tick = Instant::now();
    let mut last_status_write: Option<Instant> = None;
    let mut last_modes = (controller::LinkMode::Free, controller::LinkMode::Free);
    let mut last_bypass = (BypassStatus::NoShaper, BypassStatus::NoShaper);
    let mut tick: u64 = 0;

    loop {
        let loop_start = Instant::now();

        let sample = prober.as_mut().map(|p| p.probe_once()).unwrap_or_default();
        let remaining = interval.saturating_sub(loop_start.elapsed());
        if !remaining.is_zero() {
            thread::sleep(remaining);
        }

        let now = Instant::now();
        let dt = now.duration_since(last_tick).as_secs_f64();
        last_tick = now;
        tick += 1;

        let curr_wan = match read_iface_counters(&cfg.iface) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("warn: failed reading iface stats: {e}");
                continue;
            }
        };
        let rates = curr_wan.delta_rates(prev_wan, dt);
        prev_wan = curr_wan;

        let curr_wan_q = nl
            .as_mut()
            .and_then(|c| c.query_qdisc(wan_ifindex).ok())
            .unwrap_or_default();
        let wan_q_bytes_d = curr_wan_q.bytes.saturating_sub(prev_wan_q.bytes);
        let wan_q_drops_d = curr_wan_q.drops.saturating_sub(prev_wan_q.drops);
        prev_wan_q = curr_wan_q.clone();

        let curr_ifb_q = match (nl.as_mut(), ifb_ifindex) {
            (Some(c), Some(idx)) => c.query_qdisc(idx).ok().unwrap_or_default(),
            _ => Default::default(),
        };
        let ifb_q_bytes_d = curr_ifb_q.bytes.saturating_sub(prev_ifb_q.bytes);
        let ifb_q_drops_d = curr_ifb_q.drops.saturating_sub(prev_ifb_q.drops);
        prev_ifb_q = curr_ifb_q.clone();

        let dl_delay = sample.dl_owd_delta_ms.or(sample.rtt_delta_ms);
        let ul_delay = sample.ul_owd_delta_ms.or(sample.rtt_delta_ms);

        let b_tx = bypass_tx.evaluate(
            curr_wan_q.is_shaping_capable(),
            rates.tx_bytes_delta,
            wan_q_bytes_d,
            rates.tx_mbps,
        );
        let b_rx = bypass_rx.evaluate(
            curr_ifb_q.is_shaping_capable(),
            rates.rx_bytes_delta,
            ifb_q_bytes_d,
            rates.rx_mbps,
        );

        let dl_dec = dl_ctrl.step(DirectionInput {
            rate_mbps: rates.rx_mbps,
            delay_delta_ms: dl_delay,
            has_local_qdisc: curr_ifb_q.is_shaping_capable(),
            local_backlog_bytes: curr_ifb_q.backlog,
            local_drops_delta: ifb_q_drops_d,
        });
        let ul_dec = ul_ctrl.step(DirectionInput {
            rate_mbps: rates.tx_mbps,
            delay_delta_ms: ul_delay,
            has_local_qdisc: curr_wan_q.is_shaping_capable(),
            local_backlog_bytes: curr_wan_q.backlog,
            local_drops_delta: wan_q_drops_d,
        });

        if tick % cfg.offload_check_every == 0 {
            offload_state = detect_offload();
            if offload_state.hfo_enabled || offload_state.nft_flowtable_hw_offload {
                eprintln!("WARN: hardware flow offloading active ({})", offload_state.summary());
            }
        }

        let rss = read_rss_kb().unwrap_or(0);
        let ts_ms = now_epoch_ms();
        let csv_line = format!(
            "{},{:.3},{:.3},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{:.2},{},{},{},{:.2},{},{}",
            ts_ms,
            rates.rx_mbps,
            rates.tx_mbps,
            fmt_opt(sample.rtt_ms),
            fmt_opt(sample.rtt_delta_ms),
            fmt_opt(sample.dl_owd_delta_ms),
            fmt_opt(sample.ul_owd_delta_ms),
            sample.owd_replies,
            if curr_wan_q.present { &curr_wan_q.root_kind } else { "none" },
            curr_wan_q.qlen,
            curr_wan_q.backlog,
            wan_q_drops_d,
            if curr_ifb_q.present { &curr_ifb_q.root_kind } else { "none" },
            curr_ifb_q.backlog,
            b_tx.as_str(),
            b_rx.as_str(),
            dl_dec.mode.as_str(),
            fmt_opt(dl_dec.cap_mbps),
            dl_dec.smooth_mbps,
            dl_dec.reason,
            ul_dec.mode.as_str(),
            fmt_opt(ul_dec.cap_mbps),
            ul_dec.smooth_mbps,
            ul_dec.reason,
            rss
        );

        if let Some(status_path) = cfg.status_file.as_deref() {
            let state_changed =
                (dl_dec.mode, ul_dec.mode) != last_modes || (b_tx, b_rx) != last_bypass;
            let due = last_status_write
                .map(|t| now.duration_since(t) >= Duration::from_secs(1))
                .unwrap_or(true);
            if cfg.once || state_changed || due {
                let target_caps = prober
                    .as_ref()
                    .map(|p| p.target_capabilities())
                    .unwrap_or_default();
                let json = format_status_json(&StatusPayload {
                    ts_ms,
                    uptime_secs: started.elapsed().as_secs(),
                    iface: &cfg.iface,
                    ifb: cfg.ifb.as_deref(),
                    rss_kb: rss,
                    offload: &offload_state,
                    wan_q: &curr_wan_q,
                    wan_q_drops_d,
                    ifb_q: &curr_ifb_q,
                    ifb_q_drops_d,
                    rates: &rates,
                    probe_enabled: prober.is_some(),
                    sample: &sample,
                    targets: &target_caps,
                    bypass_tx: b_tx,
                    bypass_rx: b_rx,
                    dl: &dl_dec,
                    ul: &ul_dec,
                });
                if let Err(e) = write_status_atomic(status_path, &json) {
                    eprintln!("warn: failed writing status file {status_path}: {e}");
                }
                last_status_write = Some(now);
            }
        }
        last_modes = (dl_dec.mode, ul_dec.mode);
        last_bypass = (b_tx, b_rx);

        if let Some(w) = csv_writer.as_mut() {
            let _ = writeln!(w, "{csv_line}");
            if tick % 4 == 0 {
                let _ = w.flush();
            }
        }

        if cfg.csv {
            println!("{csv_line}");
            let _ = io::stdout().flush();
        } else {
            println!(
                "rx={:6.2}M tx={:6.2}M | rtt={}ms dRTT={} dDL={} dUL={} (owd={}/rtt={}) | q={}(bl={}B drp={}) | bypass={}/{} | DL={}({})[{}] UL={}({})[{}] | rss={}K",
                rates.rx_mbps,
                rates.tx_mbps,
                fmt_opt(sample.rtt_ms),
                fmt_opt(sample.rtt_delta_ms),
                fmt_opt(sample.dl_owd_delta_ms),
                fmt_opt(sample.ul_owd_delta_ms),
                sample.owd_replies,
                sample.rtt_replies,
                if curr_wan_q.present { &curr_wan_q.root_kind } else { "none" },
                curr_wan_q.backlog,
                wan_q_drops_d,
                b_tx.as_str(),
                b_rx.as_str(),
                dl_dec.mode.as_str(),
                fmt_opt(dl_dec.cap_mbps),
                dl_dec.reason,
                ul_dec.mode.as_str(),
                fmt_opt(ul_dec.cap_mbps),
                ul_dec.reason,
                rss
            );
        }

        if cfg.once {
            break;
        }
        if let Some(dur) = cfg.duration_secs {
            if started.elapsed().as_secs() >= dur {
                break;
            }
        }
    }

    if let Some(mut w) = csv_writer {
        let _ = w.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_valid_status_json_with_escaped_strings() {
        let offload = OffloadConfig {
            sfo_enabled: true,
            hfo_enabled: false,
            nft_flowtable_hw_offload: false,
            bridger_present: true,
            bridger_local_tx: true,
        };
        let q = QdiscSnapshot {
            present: true,
            root_kind: "mq(fq_codel)".to_string(),
            bytes: 100,
            packets: 2,
            qlen: 1,
            backlog: 512,
            drops: 0,
            overlimits: 0,
            has_stats: true,
        };
        let empty_q = QdiscSnapshot::default();
        let rates = NetRates {
            rx_mbps: 12.345,
            tx_mbps: 1.2,
            rx_pps: 1000.0,
            tx_pps: 200.0,
            ..Default::default()
        };
        let sample = ProbeSample {
            rtt_ms: Some(15.3),
            rtt_delta_ms: Some(0.2),
            dl_owd_delta_ms: Some(0.5),
            ul_owd_delta_ms: None,
            owd_replies: 1,
            rtt_replies: 2,
        };
        let targets = [(Ipv4Addr::new(223, 5, 5, 5), "ts")];
        let dl = DirectionDecision {
            mode: controller::LinkMode::Locked,
            cap_mbps: Some(69.8),
            smooth_mbps: 79.3,
            peak_mbps: 103.6,
            last_cap_mbps: Some(69.8),
            reason: "capture_isp_bloat",
        };
        let ul = DirectionDecision {
            mode: controller::LinkMode::Free,
            cap_mbps: None,
            smooth_mbps: 0.0,
            peak_mbps: 3.0,
            last_cap_mbps: None,
            reason: "idle",
        };
        let json = format_status_json(&StatusPayload {
            ts_ms: 123456,
            uptime_secs: 7,
            iface: "wan\"0",
            ifb: None,
            rss_kb: 480,
            offload: &offload,
            wan_q: &q,
            wan_q_drops_d: 0,
            ifb_q: &empty_q,
            ifb_q_drops_d: 0,
            rates: &rates,
            probe_enabled: true,
            sample: &sample,
            targets: &targets,
            bypass_tx: BypassStatus::Ok,
            bypass_rx: BypassStatus::NoShaper,
            dl: &dl,
            ul: &ul,
        });
        assert!(json.contains("\"iface\":\"wan\\\"0\""));
        assert!(json.contains("\"ifb\":null"));
        assert!(json.contains("\"ul_owd_delta_ms\":null"));
        assert!(json.contains("\"cap_mbps\":69.80"));
        assert!(json.contains("{\"ip\":\"223.5.5.5\",\"mode\":\"ts\"}"));
        assert!(json.ends_with('\n'));
    }
}
