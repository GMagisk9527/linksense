use std::net::Ipv4Addr;

pub const MS_PER_DAY: i64 = 86_400_000;

/// RFC 1071 Internet checksum.
pub fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Computes signed difference (a - b) in ms modulo 24h for ICMP Timestamp fields.
pub fn ts_diff_ms(a: u32, b: u32) -> f64 {
    let mut d = (a as i64 - b as i64).rem_euclid(MS_PER_DAY);
    if d >= MS_PER_DAY / 2 {
        d -= MS_PER_DAY;
    }
    d as f64
}

pub fn build_timestamp_req(id: u16, seq: u16, orig_ts_ms: u32) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0] = 13; // ICMP Timestamp Request
    pkt[1] = 0;
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt[8..12].copy_from_slice(&orig_ts_ms.to_be_bytes());
    let csum = icmp_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

pub fn build_echo_req(id: u16, seq: u16) -> [u8; 16] {
    let mut pkt = [0u8; 16];
    pkt[0] = 8; // ICMP Echo Request
    pkt[1] = 0;
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt[8..16].copy_from_slice(b"LNKSENSE");
    let csum = icmp_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BaselineTracker {
    value: Option<f64>,
    alpha_down: f64,
    alpha_up: f64,
}

impl BaselineTracker {
    pub fn new(alpha_down: f64, alpha_up: f64) -> Self {
        Self {
            value: None,
            alpha_down,
            alpha_up,
        }
    }

    /// Updates baseline while optionally freezing upward drift during active load
    /// so prolonged standing bufferbloat cannot be absorbed into the baseline.
    pub fn update_gated(&mut self, sample: f64, allow_rise: bool) -> f64 {
        let base = match self.value {
            None => {
                self.value = Some(sample);
                sample
            }
            Some(prev) => {
                let delta = sample - prev;
                let next = if delta < 0.0 {
                    prev + self.alpha_down * delta
                } else if allow_rise {
                    prev + self.alpha_up * delta
                } else {
                    prev
                };
                self.value = Some(next);
                next
            }
        };
        sample - base
    }
}

/// Returns true only when it is valid to count a missing ICMP Timestamp reply
/// toward Echo RTT fallback (never while the entire link is offline at boot).
pub fn should_count_ts_miss(
    supports_ts: Option<bool>,
    got_reply: bool,
    any_reply_this_tick: bool,
) -> bool {
    any_reply_this_tick && !got_reply && supports_ts != Some(true)
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ProbeSample {
    pub ul_owd_delta_ms: Option<f64>,
    pub dl_owd_delta_ms: Option<f64>,
    pub rtt_ms: Option<f64>,
    pub rtt_delta_ms: Option<f64>,
    pub owd_replies: usize,
    pub rtt_replies: usize,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
struct TargetState {
    ip: Ipv4Addr,
    supports_ts: Option<bool>,
    ts_misses: u8,
    ul_base: BaselineTracker,
    dl_base: BaselineTracker,
    rtt_base: BaselineTracker,
}

#[cfg(target_os = "linux")]
impl TargetState {
    fn new(ip: Ipv4Addr) -> Self {
        Self {
            ip,
            supports_ts: None,
            ts_misses: 0,
            // Fast drop (0.5), very slow rise (0.005) to avoid absorbing standing bloat.
            ul_base: BaselineTracker::new(0.5, 0.005),
            dl_base: BaselineTracker::new(0.5, 0.005),
            rtt_base: BaselineTracker::new(0.5, 0.005),
        }
    }
}

#[cfg(target_os = "linux")]
pub mod platform {
    use super::*;
    use std::io;
    use std::mem;
    use std::os::raw::{c_int, c_void};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    const AF_INET: c_int = 2;
    const SOCK_RAW: c_int = 3;
    const IPPROTO_ICMP: c_int = 1;
    const SOL_SOCKET: c_int = 1;
    const SO_RCVTIMEO: c_int = 20;

    #[repr(C)]
    struct SockAddrIn {
        sin_family: u16,
        sin_port: u16,
        sin_addr: [u8; 4],
        sin_zero: [u8; 8],
    }

    #[repr(C)]
    struct TimeVal {
        tv_sec: i64,
        tv_usec: i64,
    }

    extern "C" {
        fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
        fn sendto(
            fd: c_int,
            buf: *const c_void,
            len: usize,
            flags: c_int,
            dest: *const c_void,
            addrlen: u32,
        ) -> isize;
        fn recvfrom(
            fd: c_int,
            buf: *mut c_void,
            len: usize,
            flags: c_int,
            src: *mut c_void,
            addrlen: *mut u32,
        ) -> isize;
        fn setsockopt(
            fd: c_int,
            level: c_int,
            optname: c_int,
            optval: *const c_void,
            optlen: u32,
        ) -> c_int;
        fn close(fd: c_int) -> c_int;
    }

    fn utc_ms_since_midnight() -> u32 {
        let dur = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let ms = (dur.as_secs() % 86_400) * 1000 + dur.subsec_millis() as u64;
        ms as u32
    }

    pub struct IcmpProber {
        fd: c_int,
        id: u16,
        seq: u16,
        targets: Vec<TargetState>,
        timeout: Duration,
    }

    impl IcmpProber {
        pub fn open(ips: &[Ipv4Addr], timeout_ms: u64) -> io::Result<Self> {
            let fd = unsafe { socket(AF_INET, SOCK_RAW, IPPROTO_ICMP) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let tv = TimeVal {
                tv_sec: 0,
                tv_usec: 20_000, // short polling slice inside tick deadline
            };
            let _ = unsafe {
                setsockopt(
                    fd,
                    SOL_SOCKET,
                    SO_RCVTIMEO,
                    &tv as *const _ as *const c_void,
                    mem::size_of::<TimeVal>() as u32,
                )
            };
            let id = (std::process::id() & 0xFFFF) as u16;
            Ok(Self {
                fd,
                id,
                seq: 1,
                targets: ips.iter().copied().map(TargetState::new).collect(),
                timeout: Duration::from_millis(timeout_ms),
            })
        }

        pub fn target_capabilities(&self) -> Vec<(Ipv4Addr, &'static str)> {
            self.targets
                .iter()
                .map(|t| {
                    let mode = match t.supports_ts {
                        Some(true) => "ts",
                        Some(false) => "echo",
                        None => "pending",
                    };
                    (t.ip, mode)
                })
                .collect()
        }

        pub fn reset_ts_detection(&mut self) {
            for t in &mut self.targets {
                if t.supports_ts == Some(false) {
                    t.supports_ts = None;
                    t.ts_misses = 0;
                }
            }
        }

        pub fn probe_once(
            &mut self,
            dl_loaded: bool,
            ul_loaded: bool,
        ) -> (ProbeSample, Vec<(Ipv4Addr, &'static str, String)>) {
            let mut sent_info = Vec::with_capacity(self.targets.len());
            let start = Instant::now();
            let orig_utc = utc_ms_since_midnight();

            for (idx, t) in self.targets.iter().enumerate() {
                let seq = self.seq;
                self.seq = self.seq.wrapping_add(1);
                let use_ts = t.supports_ts != Some(false);
                let dest = SockAddrIn {
                    sin_family: AF_INET as u16,
                    sin_port: 0,
                    sin_addr: t.ip.octets(),
                    sin_zero: [0; 8],
                };
                if use_ts {
                    let pkt = build_timestamp_req(self.id, seq, orig_utc);
                    let _ = unsafe {
                        sendto(
                            self.fd,
                            pkt.as_ptr() as *const c_void,
                            pkt.len(),
                            0,
                            &dest as *const _ as *const c_void,
                            mem::size_of::<SockAddrIn>() as u32,
                        )
                    };
                } else {
                    let pkt = build_echo_req(self.id, seq);
                    let _ = unsafe {
                        sendto(
                            self.fd,
                            pkt.as_ptr() as *const c_void,
                            pkt.len(),
                            0,
                            &dest as *const _ as *const c_void,
                            mem::size_of::<SockAddrIn>() as u32,
                        )
                    };
                }
                sent_info.push((idx, seq, use_ts, Instant::now(), false));
            }

            let mut buf = [0u8; 512];
            let mut ul_deltas = Vec::new();
            let mut dl_deltas = Vec::new();
            let mut rtts = Vec::new();
            let mut rtt_deltas = Vec::new();
            let mut events = Vec::new();

            while start.elapsed() < self.timeout && sent_info.iter().any(|x| !x.4) {
                let mut src = SockAddrIn {
                    sin_family: 0,
                    sin_port: 0,
                    sin_addr: [0; 4],
                    sin_zero: [0; 8],
                };
                let mut srclen = mem::size_of::<SockAddrIn>() as u32;
                let n = unsafe {
                    recvfrom(
                        self.fd,
                        buf.as_mut_ptr() as *mut c_void,
                        buf.len(),
                        0,
                        &mut src as *mut _ as *mut c_void,
                        &mut srclen,
                    )
                };
                if n < 28 {
                    continue;
                }
                let raw = &buf[..n as usize];
                let ihl = ((raw[0] & 0x0F) as usize) * 4;
                if raw.len() < ihl + 8 {
                    continue;
                }
                let src_ip = Ipv4Addr::from(src.sin_addr);
                let icmp = &raw[ihl..];
                let typ = icmp[0];
                let id = u16::from_be_bytes([icmp[4], icmp[5]]);
                let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
                if id != self.id {
                    continue;
                }
                let recv_utc = utc_ms_since_midnight();
                let now = Instant::now();

                for entry in &mut sent_info {
                    if entry.4 || entry.1 != seq {
                        continue;
                    }
                    let t = &mut self.targets[entry.0];
                    if t.ip != src_ip {
                        continue;
                    }
                    let rtt_ms = now.duration_since(entry.3).as_secs_f64() * 1000.0;
                    if typ == 14 && entry.2 && icmp.len() >= 20 {
                        let orig = u32::from_be_bytes([icmp[8], icmp[9], icmp[10], icmp[11]]);
                        let rx = u32::from_be_bytes([icmp[12], icmp[13], icmp[14], icmp[15]]);
                        let tx = u32::from_be_bytes([icmp[16], icmp[17], icmp[18], icmp[19]]);
                        let ul_raw = ts_diff_ms(rx, orig);
                        let dl_raw = ts_diff_ms(recv_utc, tx);
                        if t.supports_ts != Some(true) {
                            events.push((t.ip, "info", "confirmed ICMP Timestamp (OWD)".to_string()));
                        }
                        t.supports_ts = Some(true);
                        t.ts_misses = 0;
                        ul_deltas.push(t.ul_base.update_gated(ul_raw, !ul_loaded));
                        dl_deltas.push(t.dl_base.update_gated(dl_raw, !dl_loaded));
                        rtts.push(rtt_ms);
                        rtt_deltas.push(t.rtt_base.update_gated(rtt_ms, !(dl_loaded || ul_loaded)));
                        entry.4 = true;
                        break;
                    } else if typ == 0 && !entry.2 {
                        rtts.push(rtt_ms);
                        rtt_deltas.push(t.rtt_base.update_gated(rtt_ms, !(dl_loaded || ul_loaded)));
                        entry.4 = true;
                        break;
                    }
                }
            }

            // Fall back to Echo Request only when the network is reachable this tick,
            // so cold-boot offline windows never permanently lock Type-13 targets to Echo.
            let any_reply = !rtts.is_empty();
            for (idx, _, use_ts, _, got) in sent_info {
                if use_ts {
                    let t = &mut self.targets[idx];
                    if should_count_ts_miss(t.supports_ts, got, any_reply) {
                        t.ts_misses = t.ts_misses.saturating_add(1);
                        if t.ts_misses >= 3 {
                            events.push((t.ip, "warn", "ignored ICMP Timestamp (3 misses); falling back to Echo RTT".to_string()));
                            t.supports_ts = Some(false);
                        }
                    }
                }
            }

            let min_opt = |v: &[f64]| v.iter().copied().fold(None, |acc: Option<f64>, x| Some(acc.map_or(x, |m| m.min(x))));
            (
                ProbeSample {
                    ul_owd_delta_ms: min_opt(&ul_deltas),
                    dl_owd_delta_ms: min_opt(&dl_deltas),
                    rtt_ms: min_opt(&rtts),
                    rtt_delta_ms: min_opt(&rtt_deltas),
                    owd_replies: ul_deltas.len(),
                    rtt_replies: rtts.len(),
                },
                events,
            )
        }
    }

    impl Drop for IcmpProber {
        fn drop(&mut self) {
            unsafe {
                close(self.fd);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub mod platform {
    use super::*;
    use std::io;

    pub struct IcmpProber;

    impl IcmpProber {
        pub fn open(_ips: &[Ipv4Addr], _timeout_ms: u64) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "raw ICMP probing is only supported on Linux",
            ))
        }

        pub fn target_capabilities(&self) -> Vec<(Ipv4Addr, &'static str)> {
            Vec::new()
        }

        pub fn reset_ts_detection(&mut self) {}

        pub fn probe_once(
            &mut self,
            _dl_loaded: bool,
            _ul_loaded: bool,
        ) -> (ProbeSample, Vec<(Ipv4Addr, &'static str, String)>) {
            (ProbeSample::default(), Vec::new())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_verifies_to_zero() {
        let pkt = build_timestamp_req(0x1234, 7, 12_345_678);
        assert_eq!(icmp_checksum(&pkt), 0);
        let echo = build_echo_req(0xBEEF, 9);
        assert_eq!(icmp_checksum(&echo), 0);
    }

    #[test]
    fn timestamp_diff_handles_midnight_wrap() {
        assert!((ts_diff_ms(10, 86_399_990) - 20.0).abs() < 1e-6);
        assert!((ts_diff_ms(86_399_990, 10) + 20.0).abs() < 1e-6);
    }

    #[test]
    fn baseline_drops_fast_and_rises_slowly() {
        let mut b = BaselineTracker::new(0.5, 0.01);
        assert_eq!(b.update_gated(20.0, true), 0.0);
        let d1 = b.update_gated(60.0, true);
        assert!((d1 - 39.6).abs() < 1e-6); // base rose only 0.4ms to 20.4ms
        let d2 = b.update_gated(10.0, true);
        assert!((d2 - (-5.2)).abs() < 1e-6); // base dropped halfway to 15.2ms
    }

    #[test]
    fn baseline_freezes_upward_under_load_and_still_drops_fast() {
        let mut b = BaselineTracker::new(0.5, 0.005);
        assert_eq!(b.update_gated(14.6, false), 0.0);
        // Replay 400 ticks (~100s) of standing 139ms ISP bloat under load.
        let mut last = 0.0;
        for _ in 0..400 {
            last = b.update_gated(139.0, false);
        }
        assert!(
            (last - 124.4).abs() < 1e-6,
            "baseline drifted during loaded bloat: delta={last}"
        );
        // Genuine lower RTT still pulls baseline down immediately.
        let drop_delta = b.update_gated(12.0, false);
        assert!((drop_delta - (-1.3)).abs() < 1e-6);
        // Idle samples allow gentle recalibration for route/clock drift.
        let idle_delta = b.update_gated(30.0, true);
        assert!(idle_delta < 16.7 && idle_delta > 16.5);
    }

    #[test]
    fn skips_ts_miss_when_link_is_offline_at_boot() {
        assert!(!should_count_ts_miss(None, false, false));
        assert!(!should_count_ts_miss(Some(false), false, false));
        assert!(should_count_ts_miss(None, false, true));
        assert!(!should_count_ts_miss(Some(true), false, true));
        assert!(!should_count_ts_miss(None, true, true));
    }
}
