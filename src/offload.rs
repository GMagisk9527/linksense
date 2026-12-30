use std::fs;
use std::process::Command;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OffloadConfig {
    pub sfo_enabled: bool,
    pub hfo_enabled: bool,
    pub nft_flowtable_hw_offload: bool,
    pub bridger_present: bool,
    pub bridger_local_tx: bool,
}

impl OffloadConfig {
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        parts.push(if self.sfo_enabled { "SFO=on" } else { "SFO=off" });
        parts.push(if self.hfo_enabled || self.nft_flowtable_hw_offload {
            "HFO=ON(CONFLICT!)"
        } else {
            "HFO=off"
        });
        parts.push(if self.bridger_present {
            "bridger=on(br-lan_L2)"
        } else {
            "bridger=off"
        });
        parts.join(" ")
    }
}

pub fn parse_uci_bool(content: &str, key: &str) -> bool {
    for raw in content.lines() {
        let line = raw.trim();
        if line.starts_with('#') || !line.starts_with("option ") {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() >= 3 && tokens[1] == key {
            let val = tokens[2].trim_matches('\'').trim_matches('"');
            return val == "1" || val.eq_ignore_ascii_case("true") || val.eq_ignore_ascii_case("yes");
        }
    }
    false
}

pub fn parse_flowtable_hw_offload(nft_output: &str) -> bool {
    for line in nft_output.lines() {
        let t = line.trim();
        if t.starts_with("flags ") && t.contains("offload") {
            return true;
        }
    }
    false
}

pub fn detect_offload() -> OffloadConfig {
    let mut cfg = OffloadConfig::default();

    if let Ok(fw) = fs::read_to_string("/etc/config/firewall") {
        cfg.sfo_enabled = parse_uci_bool(&fw, "flow_offloading");
        cfg.hfo_enabled = parse_uci_bool(&fw, "flow_offloading_hw");
    }

    if let Ok(bridger) = fs::read_to_string("/etc/config/bridger") {
        cfg.bridger_present = true;
        cfg.bridger_local_tx = parse_uci_bool(&bridger, "bridge_local_tx");
    }

    if let Ok(out) = Command::new("nft")
        .args(["list", "flowtable", "inet", "fw4", "ft"])
        .output()
    {
        if out.status.success() {
            let txt = String::from_utf8_lossy(&out.stdout);
            cfg.nft_flowtable_hw_offload = parse_flowtable_hw_offload(&txt);
        }
    }

    cfg
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BypassStatus {
    NoShaper,
    Idle,
    Ok,
    Suspected,
}

impl BypassStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            BypassStatus::NoShaper => "no_shaper",
            BypassStatus::Idle => "idle",
            BypassStatus::Ok => "ok",
            BypassStatus::Suspected => "BYPASS_SUSPECTED",
        }
    }
}

#[derive(Debug, Default)]
pub struct BypassDetector {
    streak: u32,
}

impl BypassDetector {
    /// Checks if active WAN traffic is bypassing the attached qdisc (typical of HFO).
    pub fn evaluate(
        &mut self,
        qdisc_capable: bool,
        wan_bytes_delta: u64,
        qdisc_bytes_delta: u64,
        wan_mbps: f64,
    ) -> BypassStatus {
        if !qdisc_capable {
            self.streak = 0;
            return BypassStatus::NoShaper;
        }
        // Only judge when there is meaningful traffic (>= 5 Mbps and >= 64 KiB in window).
        if wan_mbps < 5.0 || wan_bytes_delta < 65_536 {
            return BypassStatus::Idle;
        }
        let ratio = qdisc_bytes_delta as f64 / wan_bytes_delta as f64;
        if ratio < 0.15 {
            self.streak = self.streak.saturating_add(1);
            if self.streak >= 3 {
                return BypassStatus::Suspected;
            }
            return BypassStatus::Ok;
        }
        self.streak = 0;
        BypassStatus::Ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_firewall_uci_flags() {
        let sfo_only = "
config defaults
\toption fullcone '1'
\toption flow_offloading '1'
\t# option flow_offloading_hw '1'
";
        assert!(parse_uci_bool(sfo_only, "flow_offloading"));
        assert!(!parse_uci_bool(sfo_only, "flow_offloading_hw"));

        let hfo = "option flow_offloading_hw '1'\n";
        assert!(parse_uci_bool(hfo, "flow_offloading_hw"));
    }

    #[test]
    fn parses_nft_flowtable_offload_flag() {
        let sfo = "table inet fw4 {\n\tflowtable ft {\n\t\thook ingress priority filter\n\t\tdevices = { \"br-lan\", \"wan\" }\n\t}\n}\n";
        assert!(!parse_flowtable_hw_offload(sfo));

        let hfo = "table inet fw4 {\n\tflowtable ft {\n\t\thook ingress priority filter\n\t\tdevices = { \"br-lan\", \"wan\" }\n\t\tflags offload;\n\t}\n}\n";
        assert!(parse_flowtable_hw_offload(hfo));
    }

    #[test]
    fn bypass_detector_requires_consecutive_active_windows() {
        let mut d = BypassDetector::default();
        assert_eq!(d.evaluate(false, 500_000, 0, 20.0), BypassStatus::NoShaper);
        assert_eq!(d.evaluate(true, 10_000, 0, 0.3), BypassStatus::Idle);
        assert_eq!(d.evaluate(true, 500_000, 1_000, 20.0), BypassStatus::Ok);
        assert_eq!(d.evaluate(true, 500_000, 1_000, 20.0), BypassStatus::Ok);
        assert_eq!(d.evaluate(true, 500_000, 1_000, 20.0), BypassStatus::Suspected);
        assert_eq!(d.evaluate(true, 500_000, 480_000, 20.0), BypassStatus::Ok);
    }
}
