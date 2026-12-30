use std::env;
use std::net::Ipv4Addr;

use crate::logger::LogLevel;

#[derive(Debug, Clone)]
pub struct Config {
    pub iface: String,
    pub ifb: Option<String>,
    pub targets: Vec<Ipv4Addr>,
    pub interval_ms: u64,
    pub probe_timeout_ms: u64,
    pub duration_secs: Option<u64>,
    pub once: bool,
    pub csv: bool,
    pub csv_file: Option<String>,
    pub status_file: Option<String>,
    pub log_file: Option<String>,
    pub log_level: LogLevel,
    pub log_max_kb: u64,
    pub no_probe: bool,
    pub shape: bool,
    pub min_cap_mbps: f64,
    pub offload_check_every: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            iface: "wan".to_string(),
            ifb: None,
            targets: vec![
                Ipv4Addr::new(223, 5, 5, 5),
                Ipv4Addr::new(223, 6, 6, 6),
                Ipv4Addr::new(119, 29, 29, 29),
            ],
            interval_ms: 250,
            probe_timeout_ms: 250,
            duration_secs: None,
            once: false,
            csv: false,
            csv_file: None,
            status_file: None,
            log_file: None,
            log_level: LogLevel::Info,
            log_max_kb: 128,
            no_probe: false,
            shape: false,
            min_cap_mbps: 5.0,
            offload_check_every: 40,
        }
    }
}

pub fn print_usage() {
    eprintln!(
        "\
linksense {} — Zero-config link-sensing AQM observer & opt-in shaper

USAGE:
  linksense [OPTIONS]

OPTIONS:
  --iface <NAME>          WAN interface to observe (default: wan)
  --ifb <NAME>            Optional ingress IFB interface (e.g. ifb0)
  --targets <IP,IP,...>   Comma-separated IPv4 reflectors (default: 223.5.5.5,223.6.6.6,119.29.29.29)
  --interval-ms <MS>      Sampling interval in ms (default: 250, min: 50)
  --probe-timeout-ms <MS> Per-tick ICMP wait timeout (default: 250)
  --duration <SEC>        Stop after SEC seconds (default: run until interrupted)
  --once                  Print startup checks + one sample (2 intervals) and exit
  --csv                   Output CSV rows to stdout
  --csv-file <PATH>       Also write CSV rows to PATH
  --status-file <PATH>    Atomically write live JSON status to PATH (~1 Hz)
  --log-file <PATH>       Write rotating structured log to PATH (e.g. /tmp/linksense.log)
  --log-level <LEVEL>     Log level: error|warn|info|debug (default: info)
  --log-max-kb <KB>       Max size per log file before rotating to .1 (default: 128)
  --no-probe              Skip ICMP probing (stats + qdisc + offload checks only)
  --shape                 Enable opt-in closed-loop tbf+fq_codel shaping (default: off / shadow)
  --min-cap-mbps <MBPS>   Safety floor for active shaping rate in Mbps (default: 5.0)
  -h, --help              Show this help message
",
        env!("CARGO_PKG_VERSION")
    );
}

pub fn parse_args() -> Result<Config, String> {
    let mut cfg = Config::default();
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--iface" => {
                cfg.iface = args.next().ok_or("missing value for --iface")?;
            }
            "--ifb" => {
                cfg.ifb = Some(args.next().ok_or("missing value for --ifb")?);
            }
            "--targets" => {
                let raw = args.next().ok_or("missing value for --targets")?;
                let mut list = Vec::new();
                for part in raw.split(',') {
                    let s = part.trim();
                    if s.is_empty() {
                        continue;
                    }
                    let ip: Ipv4Addr = s
                        .parse()
                        .map_err(|_| format!("invalid IPv4 target: {s}"))?;
                    list.push(ip);
                }
                if list.is_empty() {
                    return Err("--targets must contain at least one IPv4 address".to_string());
                }
                cfg.targets = list;
            }
            "--interval-ms" => {
                let raw = args.next().ok_or("missing value for --interval-ms")?;
                let v: u64 = raw
                    .parse()
                    .map_err(|_| format!("invalid --interval-ms: {raw}"))?;
                if v < 50 {
                    return Err("--interval-ms must be >= 50".to_string());
                }
                cfg.interval_ms = v;
            }
            "--probe-timeout-ms" => {
                let raw = args.next().ok_or("missing value for --probe-timeout-ms")?;
                let v: u64 = raw
                    .parse()
                    .map_err(|_| format!("invalid --probe-timeout-ms: {raw}"))?;
                if v == 0 || v > 2000 {
                    return Err("--probe-timeout-ms must be in 1..=2000".to_string());
                }
                cfg.probe_timeout_ms = v;
            }
            "--duration" => {
                let raw = args.next().ok_or("missing value for --duration")?;
                let v: u64 = raw
                    .parse()
                    .map_err(|_| format!("invalid --duration: {raw}"))?;
                cfg.duration_secs = Some(v);
            }
            "--csv-file" => {
                cfg.csv_file = Some(args.next().ok_or("missing value for --csv-file")?);
            }
            "--status-file" => {
                cfg.status_file = Some(args.next().ok_or("missing value for --status-file")?);
            }
            "--log-file" => {
                cfg.log_file = Some(args.next().ok_or("missing value for --log-file")?);
            }
            "--log-level" => {
                let raw = args.next().ok_or("missing value for --log-level")?;
                cfg.log_level = LogLevel::parse(&raw)?;
            }
            "--log-max-kb" => {
                let raw = args.next().ok_or("missing value for --log-max-kb")?;
                let v: u64 = raw
                    .parse()
                    .map_err(|_| format!("invalid --log-max-kb: {raw}"))?;
                if v < 16 {
                    return Err("--log-max-kb must be >= 16".to_string());
                }
                cfg.log_max_kb = v;
            }
            "--once" => cfg.once = true,
            "--csv" => cfg.csv = true,
            "--no-probe" => cfg.no_probe = true,
            "--shape" => cfg.shape = true,
            "--min-cap-mbps" => {
                let raw = args.next().ok_or("missing value for --min-cap-mbps")?;
                let v: f64 = raw
                    .parse()
                    .map_err(|_| format!("invalid --min-cap-mbps: {raw}"))?;
                if !v.is_finite() || v < 1.0 || v > 10_000.0 {
                    return Err("--min-cap-mbps must be in 1.0..=10000.0".to_string());
                }
                cfg.min_cap_mbps = v;
            }
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(cfg)
}
