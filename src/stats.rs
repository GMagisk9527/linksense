use std::fs;
use std::io;
use std::path::Path;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetCounters {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct NetRates {
    pub rx_bytes_delta: u64,
    pub tx_bytes_delta: u64,
    pub rx_mbps: f64,
    pub tx_mbps: f64,
    pub rx_pps: f64,
    pub tx_pps: f64,
    pub rx_drops_delta: u64,
    pub tx_drops_delta: u64,
}

impl NetCounters {
    pub fn delta_rates(self, prev: Self, dt_secs: f64) -> NetRates {
        if dt_secs <= 0.0 {
            return NetRates::default();
        }
        let rx_b = self.rx_bytes.saturating_sub(prev.rx_bytes);
        let tx_b = self.tx_bytes.saturating_sub(prev.tx_bytes);
        let rx_p = self.rx_packets.saturating_sub(prev.rx_packets);
        let tx_p = self.tx_packets.saturating_sub(prev.tx_packets);
        NetRates {
            rx_bytes_delta: rx_b,
            tx_bytes_delta: tx_b,
            rx_mbps: (rx_b as f64 * 8.0) / (dt_secs * 1_000_000.0),
            tx_mbps: (tx_b as f64 * 8.0) / (dt_secs * 1_000_000.0),
            rx_pps: rx_p as f64 / dt_secs,
            tx_pps: tx_p as f64 / dt_secs,
            rx_drops_delta: self.rx_dropped.saturating_sub(prev.rx_dropped),
            tx_drops_delta: self.tx_dropped.saturating_sub(prev.tx_dropped),
        }
    }
}

fn read_u64_file(path: &Path) -> io::Result<u64> {
    let raw = fs::read_to_string(path)?;
    raw.trim()
        .parse::<u64>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub fn read_iface_counters(iface: &str) -> io::Result<NetCounters> {
    let base = format!("/sys/class/net/{iface}/statistics");
    let p = Path::new(&base);
    Ok(NetCounters {
        rx_bytes: read_u64_file(&p.join("rx_bytes"))?,
        tx_bytes: read_u64_file(&p.join("tx_bytes"))?,
        rx_packets: read_u64_file(&p.join("rx_packets"))?,
        tx_packets: read_u64_file(&p.join("tx_packets"))?,
        rx_dropped: read_u64_file(&p.join("rx_dropped")).unwrap_or(0),
        tx_dropped: read_u64_file(&p.join("tx_dropped")).unwrap_or(0),
    })
}

pub fn read_rss_kb() -> Option<u64> {
    let raw = fs::read_to_string("/proc/self/status").ok()?;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_mbps_and_handles_wrap_safely() {
        let prev = NetCounters {
            rx_bytes: 1_000,
            tx_bytes: 2_000,
            rx_packets: 10,
            tx_packets: 20,
            rx_dropped: 1,
            tx_dropped: 2,
        };
        let curr = NetCounters {
            rx_bytes: 1_000 + 250_000, // 2 Mbit in 0.25s = 8 Mbps
            tx_bytes: 100,             // counter reset -> saturating_sub = 0
            rx_packets: 210,
            tx_packets: 20,
            rx_dropped: 3,
            tx_dropped: 2,
        };
        let r = curr.delta_rates(prev, 0.25);
        assert!((r.rx_mbps - 8.0).abs() < 1e-6);
        assert_eq!(r.tx_mbps, 0.0);
        assert!((r.rx_pps - 800.0).abs() < 1e-6);
        assert_eq!(r.rx_drops_delta, 2);
        assert_eq!(r.tx_drops_delta, 0);
    }
}
