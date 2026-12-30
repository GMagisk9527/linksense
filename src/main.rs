mod config;
mod controller;
mod netlink;
mod offload;
mod probe;
mod stats;

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use config::parse_args;
use controller::{DirectionInput, ShadowController};
use netlink::linux::{get_ifindex, NetlinkQdiscClient};
use offload::{detect_offload, BypassDetector};
use probe::platform::IcmpProber;
use stats::{read_iface_counters, read_rss_kb};

const CSV_HEADER: &str = "ts_ms,rx_mbps,tx_mbps,rtt_ms,rtt_delta_ms,dl_owd_delta_ms,ul_owd_delta_ms,owd_ok,wan_qdisc,wan_qlen,wan_backlog,wan_drops_d,ifb_qdisc,ifb_backlog,bypass_tx,bypass_rx,dl_mode,dl_cap_mbps,dl_reason,ul_mode,ul_cap_mbps,ul_reason,rss_kb";

fn fmt_opt(v: Option<f64>) -> String {
    match v {
        Some(x) => format!("{x:.2}"),
        None => String::new(),
    }
}

fn now_epoch_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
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

    let offload_init = detect_offload();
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
            offload_init.summary(),
            if prev_wan_q.present { &prev_wan_q.root_kind } else { "none" },
            prev_wan_q.is_shaping_capable(),
            read_rss_kb().unwrap_or(0)
        );
        if offload_init.hfo_enabled || offload_init.nft_flowtable_hw_offload {
            eprintln!("WARN: hardware flow offloading detected — traffic will bypass tc/eBPF!");
        } else if offload_init.sfo_enabled {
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

        let rss = read_rss_kb().unwrap_or(0);
        let csv_line = format!(
            "{},{:.3},{:.3},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            now_epoch_ms(),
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
            dl_dec.reason,
            ul_dec.mode.as_str(),
            fmt_opt(ul_dec.cap_mbps),
            ul_dec.reason,
            rss
        );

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

        if tick % cfg.offload_check_every == 0 {
            let oc = detect_offload();
            if oc.hfo_enabled || oc.nft_flowtable_hw_offload {
                eprintln!("WARN: hardware flow offloading active ({})", oc.summary());
            }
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
