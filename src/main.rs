mod config;
mod controller;
mod logger;
mod netlink;
mod offload;
mod probe;
mod shaper;
mod stats;

use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use config::parse_args;
use controller::{
    resolve_direction_delays, DirectionDecision, DirectionInput, LinkMode, ShadowController,
};
use logger::{LogLevel, Logger};
use netlink::linux::{get_ifindex, NetlinkQdiscClient};
use netlink::QdiscSnapshot;
use offload::{detect_offload, BypassDetector, BypassStatus, OffloadConfig};
use probe::platform::IcmpProber;
use probe::ProbeSample;
use shaper::linux::NetlinkShaper;
use shaper::FREE_PASS_THROUGH_MBPS;
use stats::{read_iface_counters, read_rss_kb, NetRates};

const CSV_HEADER: &str = "ts_ms,rx_mbps,tx_mbps,rtt_ms,rtt_delta_ms,dl_owd_delta_ms,ul_owd_delta_ms,owd_ok,wan_qdisc,wan_qlen,wan_backlog,wan_drops_d,ifb_qdisc,ifb_backlog,bypass_tx,bypass_rx,dl_mode,dl_cap_mbps,dl_smooth_mbps,dl_reason,ul_mode,ul_cap_mbps,ul_smooth_mbps,ul_reason,rss_kb";

static STOP_FLAG: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "linux")]
mod signals {
    use super::STOP_FLAG;
    use std::os::raw::c_int;
    use std::sync::atomic::Ordering;

    const SIGINT: c_int = 2;
    const SIGTERM: c_int = 15;

    extern "C" fn handle_signal(_sig: c_int) {
        STOP_FLAG.store(true, Ordering::Relaxed);
    }

    extern "C" {
        fn signal(sig: c_int, handler: extern "C" fn(c_int)) -> usize;
    }

    pub fn install() {
        unsafe {
            let _ = signal(SIGINT, handle_signal);
            let _ = signal(SIGTERM, handle_signal);
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod signals {
    pub fn install() {}
}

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
    log_file: Option<&'a str>,
    log_level: &'a str,
    shape_enabled: bool,
    shape_active: bool,
    dl_applied_mbps: Option<f64>,
    ul_applied_mbps: Option<f64>,
    ifb_created: bool,
    circuit_breaker: Option<&'a str>,
}

fn format_status_json(p: &StatusPayload<'_>) -> String {
    let ifb_json = match p.ifb {
        Some(s) => format!("\"{}\"", json_escape(s)),
        None => "null".to_string(),
    };
    let log_file_json = match p.log_file {
        Some(s) => format!("\"{}\"", json_escape(s)),
        None => "null".to_string(),
    };
    let wan_kind = if p.wan_q.present { p.wan_q.root_kind.as_str() } else { "none" };
    let ifb_kind = if p.ifb_q.present { p.ifb_q.root_kind.as_str() } else { "none" };
    let cb_json = match p.circuit_breaker {
        Some(s) => format!("\"{}\"", json_escape(s)),
        None => "null".to_string(),
    };
    let targets_json = p
        .targets
        .iter()
        .map(|(ip, mode)| format!("{{\"ip\":\"{ip}\",\"mode\":\"{mode}\"}}"))
        .collect::<Vec<_>>()
        .join(",");

    format!(
        concat!(
            "{{\"version\":\"{}\",\"ts_ms\":{},\"uptime_secs\":{},\"iface\":\"{}\",\"ifb\":{},\"rss_kb\":{},",
            "\"log\":{{\"level\":\"{}\",\"file\":{}}},",
            "\"offload\":{{\"sfo\":{},\"hfo\":{},\"nft_hw_offload\":{},\"bridger\":{}}},",
            "\"wan_qdisc\":{{\"present\":{},\"kind\":\"{}\",\"shaping_capable\":{},\"qlen\":{},\"backlog\":{},\"drops_delta\":{}}},",
            "\"ifb_qdisc\":{{\"present\":{},\"kind\":\"{}\",\"shaping_capable\":{},\"qlen\":{},\"backlog\":{},\"drops_delta\":{}}},",
            "\"rates\":{{\"rx_mbps\":{:.3},\"tx_mbps\":{:.3},\"rx_pps\":{:.1},\"tx_pps\":{:.1}}},",
            "\"probe\":{{\"enabled\":{},\"rtt_ms\":{},\"rtt_delta_ms\":{},\"dl_owd_delta_ms\":{},\"ul_owd_delta_ms\":{},\"owd_replies\":{},\"rtt_replies\":{},\"targets\":[{}]}},",
            "\"bypass\":{{\"tx\":\"{}\",\"rx\":\"{}\"}},",
            "\"shaping\":{{\"enabled\":{},\"active\":{},\"dl_applied_mbps\":{},\"ul_applied_mbps\":{},\"ifb_created\":{},\"circuit_breaker\":{}}},",
            "\"dl\":{{\"mode\":\"{}\",\"cap_mbps\":{},\"smooth_mbps\":{:.2},\"peak_mbps\":{:.2},\"last_cap_mbps\":{},\"reason\":\"{}\"}},",
            "\"ul\":{{\"mode\":\"{}\",\"cap_mbps\":{},\"smooth_mbps\":{:.2},\"peak_mbps\":{:.2},\"last_cap_mbps\":{},\"reason\":\"{}\"}}}}\n"
        ),
        env!("CARGO_PKG_VERSION"),
        p.ts_ms,
        p.uptime_secs,
        json_escape(p.iface),
        ifb_json,
        p.rss_kb,
        json_escape(p.log_level),
        log_file_json,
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
        p.shape_enabled,
        p.shape_active,
        fmt_json_opt(p.dl_applied_mbps),
        fmt_json_opt(p.ul_applied_mbps),
        p.ifb_created,
        cb_json,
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

fn should_log_transition(
    dec: &DirectionDecision,
    prev_mode: LinkMode,
    prev_logged_cap: Option<f64>,
    hold_log_counter: &mut u32,
) -> Option<LogLevel> {
    if dec.reason != "hold_local_queue" {
        *hold_log_counter = 0;
    }
    if dec.mode != prev_mode {
        return Some(LogLevel::Info);
    }
    match dec.reason {
        "capture_isp_bloat" | "cut_isp_bloat" | "relax_to_free" => Some(LogLevel::Info),
        "hold_local_queue" => {
            let emit = *hold_log_counter % 16 == 0;
            *hold_log_counter = hold_log_counter.saturating_add(1);
            if emit {
                Some(LogLevel::Info)
            } else {
                Some(LogLevel::Debug)
            }
        }
        "shadow_track_bloat" => {
            let moved = match (prev_logged_cap, dec.cap_mbps) {
                (Some(prev), Some(cur)) => (cur - prev).abs() >= 2.0,
                (None, Some(_)) => true,
                _ => false,
            };
            if moved {
                Some(LogLevel::Info)
            } else {
                Some(LogLevel::Debug)
            }
        }
        "ramp_clean_sat" | "relax_idle" => Some(LogLevel::Debug),
        _ => None,
    }
}

fn main() {
    signals::install();

    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            config::print_usage();
            std::process::exit(2);
        }
    };

    let mut log = match Logger::new(cfg.log_level, cfg.log_file.clone(), cfg.log_max_kb) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("warn: failed to open log file ({e}); logging to stderr only");
            Logger::new(cfg.log_level, None, cfg.log_max_kb).unwrap()
        }
    };

    let mut offload_state = detect_offload();
    let wan_ifindex = match get_ifindex(&cfg.iface) {
        Ok(i) => i,
        Err(e) => {
            log.error("main", &format!("cannot resolve interface '{}': {e}", cfg.iface));
            std::process::exit(1);
        }
    };
    let effective_ifb_name = cfg.ifb.clone().or_else(|| {
        if cfg.shape {
            Some("ifb0".to_string())
        } else {
            None
        }
    });
    let mut ifb_ifindex = effective_ifb_name.as_deref().and_then(|name| match get_ifindex(name) {
        Ok(i) => Some(i),
        Err(e) => {
            if !cfg.shape {
                log.warn("main", &format!("IFB interface '{name}' not found ({e}); continuing without IFB"));
            }
            None
        }
    });

    let mut nl = match NetlinkQdiscClient::open() {
        Ok(c) => Some(c),
        Err(e) => {
            log.warn("netlink", &format!("qdisc reader unavailable ({e}); continuing without qdisc stats"));
            None
        }
    };

    let mut prober = if cfg.no_probe {
        log.info("probe", "ICMP probing disabled via --no-probe");
        None
    } else {
        match IcmpProber::open(&cfg.targets, cfg.probe_timeout_ms) {
            Ok(p) => Some(p),
            Err(e) => {
                log.warn("probe", &format!("ICMP prober unavailable ({e}); run as root on Linux for OWD/RTT"));
                None
            }
        }
    };

    let mut shaper: Option<NetlinkShaper> = None;
    let mut circuit_breaker: Option<&'static str> = None;
    if cfg.shape {
        if offload_state.hfo_enabled || offload_state.nft_flowtable_hw_offload {
            circuit_breaker = Some("hfo_conflict");
            log.error("shape", "HFO/hardware flow offload active; refusing to attach shaper (falling back to shadow mode)");
        } else {
            let ifb_name = effective_ifb_name.as_deref().unwrap_or("ifb0");
            match NetlinkShaper::open(wan_ifindex, ifb_name) {
                Ok(mut s) => match s.attach() {
                    Ok((attached_ifb, warns)) => {
                        for w in warns {
                            log.warn("shape", &w);
                        }
                        if let Some(idx) = attached_ifb {
                            ifb_ifindex = Some(idx);
                        }
                        log.info(
                            "shape",
                            &format!(
                                "active shaping attached wan={} (tbf+fq_codel) ifb={} active={} created={} min_cap={:.1}M",
                                cfg.iface,
                                ifb_name,
                                s.ifb_active(),
                                s.ifb_created(),
                                cfg.min_cap_mbps
                            ),
                        );
                        shaper = Some(s);
                    }
                    Err(e) => {
                        circuit_breaker = Some("attach_failed");
                        log.error("shape", &format!("failed attaching shaper ({e}); continuing in shadow mode"));
                    }
                },
                Err(e) => {
                    circuit_breaker = Some("netlink_open_failed");
                    log.error("shape", &format!("failed opening shaping netlink socket ({e}); continuing in shadow mode"));
                }
            }
        }
    }

    let mut prev_wan = match read_iface_counters(&cfg.iface) {
        Ok(c) => c,
        Err(e) => {
            log.error("stats", &format!("cannot read /sys/class/net/{}/statistics: {e}", cfg.iface));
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
        Some(path) => match File::create(path) {
            Ok(f) => {
                let mut w = BufWriter::new(f);
                let _ = writeln!(w, "{CSV_HEADER}");
                Some(w)
            }
            Err(e) => {
                log.error("csv", &format!("cannot create {path}: {e}"));
                std::process::exit(1);
            }
        },
        None => None,
    };

    let run_mode = if shaper.is_some() {
        "active-shaping"
    } else {
        "shadow/read-only"
    };
    log.info(
        "main",
        &format!(
            "linksense {} ({}) starting iface={} ifindex={} ifb={} interval={}ms timeout={}ms log_level={} log_file={} log_max_kb={} status_file={}",
            env!("CARGO_PKG_VERSION"),
            run_mode,
            cfg.iface,
            wan_ifindex,
            effective_ifb_name.as_deref().unwrap_or("-"),
            cfg.interval_ms,
            cfg.probe_timeout_ms,
            cfg.log_level.config_name(),
            cfg.log_file.as_deref().unwrap_or("-"),
            cfg.log_max_kb,
            cfg.status_file.as_deref().unwrap_or("-"),
        ),
    );
    log.info(
        "offload",
        &format!(
            "{} wan_qdisc={} shaping_capable={} rss={}KiB",
            offload_state.summary(),
            if prev_wan_q.present { &prev_wan_q.root_kind } else { "none" },
            prev_wan_q.is_shaping_capable(),
            read_rss_kb().unwrap_or(0)
        ),
    );
    if offload_state.hfo_enabled || offload_state.nft_flowtable_hw_offload {
        log.warn("offload", "hardware flow offloading detected; traffic will bypass tc/eBPF");
    } else if offload_state.sfo_enabled {
        log.info("offload", "SFO is enabled; compatible with tc clsact on WAN");
    }

    if cfg.csv {
        println!("{CSV_HEADER}");
    }

    let min_cap = if cfg.shape { cfg.min_cap_mbps } else { 2.0 };
    let mut dl_ctrl = ShadowController::with_min_cap(min_cap);
    let mut ul_ctrl = ShadowController::with_min_cap(min_cap);
    let mut bypass_tx = BypassDetector::default();
    let mut bypass_rx = BypassDetector::default();

    let interval = Duration::from_millis(cfg.interval_ms);
    let started = Instant::now();
    let mut last_tick = Instant::now();
    let mut last_status_write: Option<Instant> = None;
    let mut last_modes = (LinkMode::Free, LinkMode::Free);
    let mut last_logged_caps: (Option<f64>, Option<f64>) = (None, None);
    let mut hold_log_counters: (u32, u32) = (0, 0);
    let mut last_bypass = (BypassStatus::NoShaper, BypassStatus::NoShaper);
    let mut last_offload = offload_state.clone();
    let mut tick: u64 = 0;
    let mut silent_probe_streak: u32 = 0;
    let mut owd_silent_ticks: u32 = 0;
    let mut last_loaded = (false, false);
    let mut last_err_log: Option<Instant> = None;
    let mut peak_rss_kb: u64 = read_rss_kb().unwrap_or(0);
    let mut max_rx_mbps: f64 = 0.0;
    let mut max_tx_mbps: f64 = 0.0;
    let exit_reason;

    loop {
        if STOP_FLAG.load(Ordering::Relaxed) {
            exit_reason = "signal";
            break;
        }
        let loop_start = Instant::now();

        let (sample, probe_events) = match prober.as_mut() {
            Some(p) => p.probe_once(last_loaded.0, last_loaded.1),
            None => (ProbeSample::default(), Vec::new()),
        };
        for (ip, lvl, msg) in probe_events {
            if lvl == "warn" {
                log.warn("probe", &format!("reflector={ip} {msg}"));
            } else {
                log.info("probe", &format!("reflector={ip} {msg}"));
            }
        }
        if prober.is_some() {
            if sample.rtt_replies == 0 {
                silent_probe_streak = silent_probe_streak.saturating_add(1);
                if silent_probe_streak == 12 {
                    log.warn("probe", "all ICMP reflectors silent for 12 consecutive ticks");
                }
            } else {
                if silent_probe_streak >= 12 {
                    log.info("probe", &format!("reflectors recovered after {silent_probe_streak} silent ticks; retrying ICMP Timestamp detection"));
                    if let Some(p) = prober.as_mut() {
                        p.reset_ts_detection();
                    }
                }
                silent_probe_streak = 0;
            }
        }

        let remaining = interval.saturating_sub(loop_start.elapsed());
        if !remaining.is_zero() {
            thread::sleep(remaining);
        }
        if STOP_FLAG.load(Ordering::Relaxed) {
            exit_reason = "signal";
            break;
        }

        let now = Instant::now();
        let dt = now.duration_since(last_tick).as_secs_f64();
        last_tick = now;
        tick += 1;

        let curr_wan = match read_iface_counters(&cfg.iface) {
            Ok(c) => c,
            Err(e) => {
                if last_err_log.map(|t| now.duration_since(t) >= Duration::from_secs(10)).unwrap_or(true) {
                    log.warn("stats", &format!("failed reading iface '{}' counters: {e}", cfg.iface));
                    last_err_log = Some(now);
                }
                continue;
            }
        };
        let rates = curr_wan.delta_rates(prev_wan, dt);
        prev_wan = curr_wan;
        last_loaded = (
            rates.rx_mbps >= 2.0_f64.max(rates.tx_mbps * 0.045),
            rates.tx_mbps >= 2.0_f64.max(rates.rx_mbps * 0.045),
        );
        if rates.rx_mbps > max_rx_mbps {
            max_rx_mbps = rates.rx_mbps;
        }
        if rates.tx_mbps > max_tx_mbps {
            max_tx_mbps = rates.tx_mbps;
        }

        let curr_wan_q = match nl.as_mut() {
            Some(c) => match c.query_qdisc(wan_ifindex) {
                Ok(q) => q,
                Err(e) => {
                    if last_err_log.map(|t| now.duration_since(t) >= Duration::from_secs(10)).unwrap_or(true) {
                        log.warn("netlink", &format!("query_qdisc({}) failed: {e}", cfg.iface));
                        last_err_log = Some(now);
                    }
                    QdiscSnapshot::default()
                }
            },
            None => QdiscSnapshot::default(),
        };
        let wan_q_bytes_d = curr_wan_q.bytes.saturating_sub(prev_wan_q.bytes);
        let wan_q_drops_d = curr_wan_q.drops.saturating_sub(prev_wan_q.drops);
        prev_wan_q = curr_wan_q.clone();

        let curr_ifb_q = match (nl.as_mut(), ifb_ifindex) {
            (Some(c), Some(idx)) => c.query_qdisc(idx).ok().unwrap_or_default(),
            _ => QdiscSnapshot::default(),
        };
        let ifb_q_bytes_d = curr_ifb_q.bytes.saturating_sub(prev_ifb_q.bytes);
        let ifb_q_drops_d = curr_ifb_q.drops.saturating_sub(prev_ifb_q.drops);
        prev_ifb_q = curr_ifb_q.clone();

        let has_owd_capable = prober
            .as_ref()
            .map(|p| p.target_capabilities().iter().any(|(_, m)| *m == "ts"))
            .unwrap_or(false);
        if sample.owd_replies > 0 {
            if owd_silent_ticks >= 12 {
                log.info("probe", &format!("OWD replies recovered after {owd_silent_ticks} missed ticks"));
            }
            owd_silent_ticks = 0;
        } else if has_owd_capable {
            owd_silent_ticks = owd_silent_ticks.saturating_add(1);
            if owd_silent_ticks == 12 {
                log.warn("probe", "OWD reflector silent for 12 ticks; enabling asymmetry-gated RTT fallback");
            }
        }
        let (dl_delay, ul_delay) = resolve_direction_delays(
            sample.dl_owd_delta_ms,
            sample.ul_owd_delta_ms,
            sample.rtt_delta_ms,
            rates.rx_mbps,
            rates.tx_mbps,
            has_owd_capable,
            owd_silent_ticks,
            12,
        );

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
        if b_tx != last_bypass.0 && (b_tx == BypassStatus::Suspected || last_bypass.0 == BypassStatus::Suspected) {
            log.warn(
                "offload",
                &format!(
                    "bypass tx {} -> {} (wan_d={}B qdisc_d={}B)",
                    last_bypass.0.as_str(),
                    b_tx.as_str(),
                    rates.tx_bytes_delta,
                    wan_q_bytes_d
                ),
            );
        }
        if b_rx != last_bypass.1 && (b_rx == BypassStatus::Suspected || last_bypass.1 == BypassStatus::Suspected) {
            log.warn(
                "offload",
                &format!(
                    "bypass rx {} -> {} (wan_d={}B ifb_qdisc_d={}B)",
                    last_bypass.1.as_str(),
                    b_rx.as_str(),
                    rates.rx_bytes_delta,
                    ifb_q_bytes_d
                ),
            );
        }
        if (b_tx == BypassStatus::Suspected || b_rx == BypassStatus::Suspected) && shaper.is_some() {
            log.error("shape", "traffic bypass suspected; tearing down shaper and falling back to shadow mode");
            if let Some(mut s) = shaper.take() {
                s.teardown();
            }
            circuit_breaker = Some("bypass_suspected");
        }

        let dl_dec = dl_ctrl.step(DirectionInput {
            rate_mbps: rates.rx_mbps,
            peer_rate_mbps: rates.tx_mbps,
            delay_delta_ms: dl_delay,
            has_local_qdisc: curr_ifb_q.is_shaping_capable(),
            local_backlog_bytes: curr_ifb_q.backlog,
            local_drops_delta: ifb_q_drops_d,
        });
        let ul_dec = ul_ctrl.step(DirectionInput {
            rate_mbps: rates.tx_mbps,
            peer_rate_mbps: rates.rx_mbps,
            delay_delta_ms: ul_delay,
            has_local_qdisc: curr_wan_q.is_shaping_capable(),
            local_backlog_bytes: curr_wan_q.backlog,
            local_drops_delta: wan_q_drops_d,
        });

        if let Some(lvl) = should_log_transition(
            &dl_dec,
            last_modes.0,
            last_logged_caps.0,
            &mut hold_log_counters.0,
        ) {
            log.log(
                lvl,
                "ctrl",
                &format!(
                    "DL {} -> {} cap={} smooth={:.2}M inst={:.2}M dDL={} reason={}",
                    last_modes.0.as_str(),
                    dl_dec.mode.as_str(),
                    fmt_opt(dl_dec.cap_mbps),
                    dl_dec.smooth_mbps,
                    rates.rx_mbps,
                    fmt_opt(dl_delay),
                    dl_dec.reason
                ),
            );
            if lvl == LogLevel::Info {
                last_logged_caps.0 = dl_dec.cap_mbps;
            }
        }
        if let Some(lvl) = should_log_transition(
            &ul_dec,
            last_modes.1,
            last_logged_caps.1,
            &mut hold_log_counters.1,
        ) {
            log.log(
                lvl,
                "ctrl",
                &format!(
                    "UL {} -> {} cap={} smooth={:.2}M inst={:.2}M dUL={} reason={}",
                    last_modes.1.as_str(),
                    ul_dec.mode.as_str(),
                    fmt_opt(ul_dec.cap_mbps),
                    ul_dec.smooth_mbps,
                    rates.tx_mbps,
                    fmt_opt(ul_delay),
                    ul_dec.reason
                ),
            );
            if lvl == LogLevel::Info {
                last_logged_caps.1 = ul_dec.cap_mbps;
            }
        }

        if tick % cfg.offload_check_every == 0 {
            offload_state = detect_offload();
            if offload_state != last_offload {
                log.info("offload", &format!("config changed: {}", offload_state.summary()));
                last_offload = offload_state.clone();
            }
            if offload_state.hfo_enabled || offload_state.nft_flowtable_hw_offload {
                log.warn("offload", &format!("hardware flow offloading active: {}", offload_state.summary()));
                if let Some(mut s) = shaper.take() {
                    s.teardown();
                    circuit_breaker = Some("hfo_conflict");
                    log.error("shape", "HFO enabled at runtime; tore down shaper and fell back to shadow mode");
                }
            }
        }

        if let Some(s) = shaper.as_mut() {
            let target_dl = match dl_dec.mode {
                LinkMode::Free => FREE_PASS_THROUGH_MBPS,
                LinkMode::Locked => dl_dec.cap_mbps.unwrap_or(FREE_PASS_THROUGH_MBPS),
            };
            let target_ul = match ul_dec.mode {
                LinkMode::Free => FREE_PASS_THROUGH_MBPS,
                LinkMode::Locked => ul_dec.cap_mbps.unwrap_or(FREE_PASS_THROUGH_MBPS),
            };
            match s.set_dl_rate(target_dl, dl_dec.mode != last_modes.0) {
                Ok(true) => {
                    let label = if dl_dec.mode == LinkMode::Free {
                        "unthrottled".to_string()
                    } else {
                        format!("{target_dl:.2}M")
                    };
                    let lvl = if dl_dec.reason == "relax_idle" {
                        LogLevel::Debug
                    } else {
                        LogLevel::Info
                    };
                    log.log(lvl, "shape", &format!("DL tbf rate -> {label} ({})", dl_dec.reason));
                }
                Ok(false) => {}
                Err(e) => {
                    log.warn("shape", &format!("DL rate update failed ({e})"));
                }
            }
            match s.set_ul_rate(target_ul, ul_dec.mode != last_modes.1) {
                Ok(true) => {
                    let label = if ul_dec.mode == LinkMode::Free {
                        "unthrottled".to_string()
                    } else {
                        format!("{target_ul:.2}M")
                    };
                    let lvl = if ul_dec.reason == "relax_idle" {
                        LogLevel::Debug
                    } else {
                        LogLevel::Info
                    };
                    log.log(lvl, "shape", &format!("UL tbf rate -> {label} ({})", ul_dec.reason));
                }
                Ok(false) => {}
                Err(e) => {
                    log.warn("shape", &format!("UL rate update failed ({e})"));
                }
            }
        }

        let rss = read_rss_kb().unwrap_or(0);
        if rss > peak_rss_kb {
            peak_rss_kb = rss;
        }
        let ts_ms = now_epoch_ms();

        log.debug(
            "tick",
            &format!(
                "rx={:.2}M tx={:.2}M rtt={} dDL={} dUL={} owd={}/{} q={}(bl={} drp={}) DL={}/{}[{}] UL={}/{}[{}] rss={}K",
                rates.rx_mbps,
                rates.tx_mbps,
                fmt_opt(sample.rtt_ms),
                fmt_opt(sample.dl_owd_delta_ms),
                fmt_opt(sample.ul_owd_delta_ms),
                sample.owd_replies,
                sample.rtt_replies,
                if curr_wan_q.present { &curr_wan_q.root_kind } else { "none" },
                curr_wan_q.backlog,
                wan_q_drops_d,
                dl_dec.mode.as_str(),
                fmt_opt(dl_dec.cap_mbps),
                dl_dec.reason,
                ul_dec.mode.as_str(),
                fmt_opt(ul_dec.cap_mbps),
                ul_dec.reason,
                rss
            ),
        );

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
                    ifb: effective_ifb_name.as_deref(),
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
                    log_file: cfg.log_file.as_deref(),
                    log_level: cfg.log_level.config_name(),
                    shape_enabled: cfg.shape,
                    shape_active: shaper.is_some(),
                    dl_applied_mbps: shaper.as_ref().and_then(|s| s.dl_applied_mbps()),
                    ul_applied_mbps: shaper.as_ref().and_then(|s| s.ul_applied_mbps()),
                    ifb_created: shaper.as_ref().map(|s| s.ifb_created()).unwrap_or(false),
                    circuit_breaker,
                });
                if let Err(e) = write_status_atomic(status_path, &json) {
                    if last_err_log.map(|t| now.duration_since(t) >= Duration::from_secs(10)).unwrap_or(true) {
                        log.warn("status", &format!("failed writing {status_path}: {e}"));
                        last_err_log = Some(now);
                    }
                }
                last_status_write = Some(now);
            }
        }
        last_modes = (dl_dec.mode, ul_dec.mode);
        last_bypass = (b_tx, b_rx);

        if let Some(w) = csv_writer.as_mut() {
            if let Err(e) = writeln!(w, "{csv_line}") {
                if last_err_log.map(|t| now.duration_since(t) >= Duration::from_secs(10)).unwrap_or(true) {
                    log.warn("csv", &format!("write failed: {e}"));
                    last_err_log = Some(now);
                }
            } else if tick % 4 == 0 {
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
            exit_reason = "once";
            break;
        }
        if let Some(dur) = cfg.duration_secs {
            if started.elapsed().as_secs() >= dur {
                exit_reason = "duration";
                break;
            }
        }
    }

    if let Some(mut s) = shaper.take() {
        s.teardown();
        log.info("shape", "shaper torn down cleanly; restored original WAN/IFB qdiscs");
    }
    if let Some(mut w) = csv_writer {
        let _ = w.flush();
    }
    log.info(
        "main",
        &format!(
            "shutting down reason={} ticks={} elapsed={}s peak_rx={:.2}M peak_tx={:.2}M peak_rss={}KiB",
            exit_reason,
            tick,
            started.elapsed().as_secs(),
            max_rx_mbps,
            max_tx_mbps,
            peak_rss_kb
        ),
    );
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
            mode: LinkMode::Locked,
            cap_mbps: Some(69.8),
            smooth_mbps: 79.3,
            peak_mbps: 103.6,
            last_cap_mbps: Some(69.8),
            reason: "capture_isp_bloat",
        };
        let ul = DirectionDecision {
            mode: LinkMode::Free,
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
            log_file: Some("/tmp/linksense.log"),
            log_level: "info",
            shape_enabled: true,
            shape_active: true,
            dl_applied_mbps: Some(91.2),
            ul_applied_mbps: Some(10_000.0),
            ifb_created: true,
            circuit_breaker: None,
        });
        assert!(json.contains("\"iface\":\"wan\\\"0\""));
        assert!(json.contains("\"ifb\":null"));
        assert!(json.contains("\"log\":{\"level\":\"info\",\"file\":\"/tmp/linksense.log\"}"));
        assert!(json.contains("\"shaping\":{\"enabled\":true,\"active\":true,\"dl_applied_mbps\":91.20,\"ul_applied_mbps\":10000.00,\"ifb_created\":true,\"circuit_breaker\":null}"));
        assert!(json.contains("\"ul_owd_delta_ms\":null"));
        assert!(json.contains("\"cap_mbps\":69.80"));
        assert!(json.contains("{\"ip\":\"223.5.5.5\",\"mode\":\"ts\"}"));
        assert!(json.ends_with('\n'));
    }
}
