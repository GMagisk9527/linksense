//! Pure-Rust NETLINK_ROUTE active shaper (tbf + fq_codel on WAN egress and IFB ingress).
//! Zero external crates, zero `tc` CLI dependency. Strictly opt-in (`--shape`).

pub const FREE_PASS_THROUGH_MBPS: f64 = 10_000.0;
pub const QDISC_HANDLE_TBF: u32 = 0x0001_0000; // 1:
pub const QDISC_HANDLE_FQ_CODEL: u32 = 0x0010_0000; // 10:
pub const QDISC_HANDLE_INGRESS: u32 = 0xFFFF_0000; // ffff:
pub const TC_H_ROOT: u32 = 0xFFFF_FFFF;
pub const TC_H_CLSACT: u32 = 0xFFFF_FFF1;
pub const TC_H_CLSACT_INGRESS: u32 = 0xFFFF_FFF2;
pub const MIRRED_FILTER_PRIO: u16 = 50_000;

pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_NEWQDISC: u16 = 36;
pub const RTM_DELQDISC: u16 = 37;
pub const RTM_NEWTFILTER: u16 = 44;
pub const RTM_DELTFILTER: u16 = 45;

pub const NLM_F_REQUEST: u16 = 0x0001;
pub const NLM_F_ACK: u16 = 0x0004;
pub const NLM_F_REPLACE: u16 = 0x0100;
pub const NLM_F_EXCL: u16 = 0x0200;
pub const NLM_F_CREATE: u16 = 0x0400;
pub const NLA_F_NESTED: u16 = 0x8000;

pub const IFF_UP: u32 = 0x1;
pub const IFLA_IFNAME: u16 = 3;
pub const IFLA_LINKINFO: u16 = 18;
pub const IFLA_INFO_KIND: u16 = 1;

pub const TCA_KIND: u16 = 1;
pub const TCA_OPTIONS: u16 = 2;

pub const TCA_TBF_PARMS: u16 = 1;
pub const TCA_TBF_RATE64: u16 = 4;
pub const TCA_TBF_BURST: u16 = 6;
const TC_LINKLAYER_ETHERNET: u8 = 1;

pub const TCA_FQ_CODEL_TARGET: u16 = 1;
pub const TCA_FQ_CODEL_LIMIT: u16 = 2;
pub const TCA_FQ_CODEL_INTERVAL: u16 = 3;
pub const TCA_FQ_CODEL_ECN: u16 = 4;
pub const TCA_FQ_CODEL_QUANTUM: u16 = 6;

pub const TCA_MATCHALL_ACT: u16 = 2;
pub const TCA_ACT_KIND: u16 = 1;
pub const TCA_ACT_OPTIONS: u16 = 2;
pub const TCA_MIRRED_PARMS: u16 = 2;
pub const TCA_EGRESS_REDIR: i32 = 1;
pub const TC_ACT_STOLEN: i32 = 4;

fn pad4(buf: &mut Vec<u8>) {
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

fn push_nlmsg(msg_type: u16, flags: u16, seq: u32, payload_fn: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len placeholder
    buf.extend_from_slice(&msg_type.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
    payload_fn(&mut buf);
    pad4(&mut buf);
    let len = buf.len() as u32;
    buf[0..4].copy_from_slice(&len.to_ne_bytes());
    buf
}

fn push_nla(dst: &mut Vec<u8>, typ: u16, payload: &[u8]) {
    let len = (4 + payload.len()) as u16;
    dst.extend_from_slice(&len.to_ne_bytes());
    dst.extend_from_slice(&typ.to_ne_bytes());
    dst.extend_from_slice(payload);
    pad4(dst);
}

fn push_nested(dst: &mut Vec<u8>, typ: u16, f: impl FnOnce(&mut Vec<u8>)) {
    let start = dst.len();
    dst.extend_from_slice(&0u16.to_ne_bytes());
    dst.extend_from_slice(&(typ | NLA_F_NESTED).to_ne_bytes());
    f(dst);
    let len = (dst.len() - start) as u16;
    dst[start..start + 2].copy_from_slice(&len.to_ne_bytes());
    pad4(dst);
}

fn push_tcmsg(dst: &mut Vec<u8>, ifindex: i32, handle: u32, parent: u32, info: u32) {
    dst.extend_from_slice(&[0u8; 4]); // family + pad1 + pad2
    dst.extend_from_slice(&ifindex.to_ne_bytes());
    dst.extend_from_slice(&handle.to_ne_bytes());
    dst.extend_from_slice(&parent.to_ne_bytes());
    dst.extend_from_slice(&info.to_ne_bytes());
}

fn push_ifinfomsg(dst: &mut Vec<u8>, ifindex: i32, flags: u32, change: u32) {
    dst.extend_from_slice(&[0u8; 4]); // family + pad + type
    dst.extend_from_slice(&ifindex.to_ne_bytes());
    dst.extend_from_slice(&flags.to_ne_bytes());
    dst.extend_from_slice(&change.to_ne_bytes());
}

pub fn rate_mbps_to_bytes_per_sec(rate_mbps: f64) -> u64 {
    ((rate_mbps.max(0.5)) * 1_000_000.0 / 8.0) as u64
}

pub fn burst_bytes_for_rate(rate_bps: u64) -> u32 {
    // ~5 ms burst, clamped to [16 KiB, 128 KiB] for low-rate smoothness and GSO safety.
    ((rate_bps.saturating_mul(5)) / 1000).clamp(16_000, 131_072) as u32
}

pub fn build_new_ifb_msg(seq: u32, name: &str) -> Vec<u8> {
    let mut ifname = name.as_bytes().to_vec();
    ifname.push(0);
    push_nlmsg(
        RTM_NEWLINK,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        seq,
        |b| {
            push_ifinfomsg(b, 0, 0, 0);
            push_nla(b, IFLA_IFNAME, &ifname);
            push_nested(b, IFLA_LINKINFO, |li| {
                push_nla(li, IFLA_INFO_KIND, b"ifb\0");
            });
        },
    )
}

pub fn build_set_link_up_msg(seq: u32, ifindex: i32) -> Vec<u8> {
    push_nlmsg(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq, |b| {
        push_ifinfomsg(b, ifindex, IFF_UP, IFF_UP);
    })
}

pub fn build_del_link_msg(seq: u32, ifindex: i32) -> Vec<u8> {
    push_nlmsg(RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, seq, |b| {
        push_ifinfomsg(b, ifindex, 0, 0);
    })
}

pub fn build_tbf_qdisc_msg(seq: u32, ifindex: i32, rate_mbps: f64, replace_only: bool) -> Vec<u8> {
    let rate_bps = rate_mbps_to_bytes_per_sec(rate_mbps);
    let burst = burst_bytes_for_rate(rate_bps);
    let flags = if replace_only {
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_REPLACE
    } else {
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
    };

    // struct tc_tbf_qopt (36 bytes): rate(12) + peakrate(12) + limit(4) + buffer(4) + mtu(4)
    let mut qopt = [0u8; 36];
    qopt[1] = TC_LINKLAYER_ETHERNET;
    qopt[8..12].copy_from_slice(&(rate_bps.min(u32::MAX as u64) as u32).to_ne_bytes());
    qopt[24..28].copy_from_slice(&(100_000u32).to_ne_bytes()); // limit (overridden by fq_codel)
    qopt[32..36].copy_from_slice(&(1514u32).to_ne_bytes()); // mtu

    push_nlmsg(RTM_NEWQDISC, flags, seq, |b| {
        push_tcmsg(b, ifindex, QDISC_HANDLE_TBF, TC_H_ROOT, 0);
        push_nla(b, TCA_KIND, b"tbf\0");
        push_nested(b, TCA_OPTIONS, |opt| {
            push_nla(opt, TCA_TBF_PARMS, &qopt);
            push_nla(opt, TCA_TBF_RATE64, &rate_bps.to_ne_bytes());
            push_nla(opt, TCA_TBF_BURST, &burst.to_ne_bytes());
        });
    })
}

pub fn build_fq_codel_child_msg(seq: u32, ifindex: i32) -> Vec<u8> {
    push_nlmsg(
        RTM_NEWQDISC,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
        |b| {
            push_tcmsg(b, ifindex, QDISC_HANDLE_FQ_CODEL, QDISC_HANDLE_TBF, 0);
            push_nla(b, TCA_KIND, b"fq_codel\0");
            push_nested(b, TCA_OPTIONS, |opt| {
                push_nla(opt, TCA_FQ_CODEL_TARGET, &5_000u32.to_ne_bytes()); // 5 ms
                push_nla(opt, TCA_FQ_CODEL_LIMIT, &1_024u32.to_ne_bytes()); // packets
                push_nla(opt, TCA_FQ_CODEL_INTERVAL, &100_000u32.to_ne_bytes()); // 100 ms
                push_nla(opt, TCA_FQ_CODEL_ECN, &1u32.to_ne_bytes());
                push_nla(opt, TCA_FQ_CODEL_QUANTUM, &1_514u32.to_ne_bytes());
            });
        },
    )
}

pub fn build_clsact_qdisc_msg(seq: u32, ifindex: i32) -> Vec<u8> {
    push_nlmsg(
        RTM_NEWQDISC,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        seq,
        |b| {
            push_tcmsg(b, ifindex, QDISC_HANDLE_INGRESS, TC_H_CLSACT, 0);
            push_nla(b, TCA_KIND, b"clsact\0");
        },
    )
}

pub fn build_del_qdisc_msg(seq: u32, ifindex: i32, handle: u32, parent: u32) -> Vec<u8> {
    push_nlmsg(RTM_DELQDISC, NLM_F_REQUEST | NLM_F_ACK, seq, |b| {
        push_tcmsg(b, ifindex, handle, parent, 0);
    })
}

pub fn matchall_eth_all_info(prio: u16) -> u32 {
    ((prio as u32) << 16) | (0x0003u16.to_be() as u32)
}

pub fn build_mirred_redirect_filter_msg(seq: u32, wan_ifindex: i32, ifb_ifindex: i32) -> Vec<u8> {
    let mut mirred = [0u8; 28]; // tc_gen(20) + eaction(4) + ifindex(4)
    mirred[8..12].copy_from_slice(&TC_ACT_STOLEN.to_ne_bytes());
    mirred[20..24].copy_from_slice(&TCA_EGRESS_REDIR.to_ne_bytes());
    mirred[24..28].copy_from_slice(&(ifb_ifindex as u32).to_ne_bytes());

    push_nlmsg(
        RTM_NEWTFILTER,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        seq,
        |b| {
            push_tcmsg(
                b,
                wan_ifindex,
                1,
                TC_H_CLSACT_INGRESS,
                matchall_eth_all_info(MIRRED_FILTER_PRIO),
            );
            push_nla(b, TCA_KIND, b"matchall\0");
            push_nested(b, TCA_OPTIONS, |opt| {
                push_nested(opt, TCA_MATCHALL_ACT, |acts| {
                    push_nested(acts, 1, |act1| {
                        push_nla(act1, TCA_ACT_KIND, b"mirred\0");
                        push_nested(act1, TCA_ACT_OPTIONS, |mo| {
                            push_nla(mo, TCA_MIRRED_PARMS, &mirred);
                        });
                    });
                });
            });
        },
    )
}

pub fn build_del_ingress_filter_msg(seq: u32, wan_ifindex: i32) -> Vec<u8> {
    push_nlmsg(RTM_DELTFILTER, NLM_F_REQUEST | NLM_F_ACK, seq, |b| {
        push_tcmsg(
            b,
            wan_ifindex,
            1,
            TC_H_CLSACT_INGRESS,
            matchall_eth_all_info(MIRRED_FILTER_PRIO),
        );
        push_nla(b, TCA_KIND, b"matchall\0");
    })
}

pub fn should_apply_rate_update(current_mbps: Option<f64>, desired_mbps: f64, elapsed_ms: u128) -> bool {
    let Some(cur) = current_mbps else {
        return true;
    };
    if elapsed_ms < 500 {
        return false;
    }
    let diff = (desired_mbps - cur).abs();
    diff >= 2.0 || (cur > 0.0 && diff / cur >= 0.03)
}

#[cfg(target_os = "linux")]
pub mod linux {
    use super::*;
    use crate::netlink::linux::get_ifindex;
    use std::io;
    use std::mem;
    use std::os::raw::{c_int, c_void};
    use std::time::Instant;

    const AF_NETLINK: c_int = 16;
    const SOCK_RAW: c_int = 3;
    const NETLINK_ROUTE: c_int = 0;
    const SOL_SOCKET: c_int = 1;
    const SO_RCVTIMEO: c_int = 20;
    const SOL_NETLINK: c_int = 270;
    const NETLINK_EXT_ACK: c_int = 11;
    const NLMSG_ERROR: u16 = 2;
    const NLM_F_CAPPED: u16 = 0x0100;
    const NLM_F_ACK_TLVS: u16 = 0x0200;
    const NLMSGERR_ATTR_MSG: u16 = 1;

    #[repr(C)]
    struct SockAddrNl {
        nl_family: u16,
        nl_pad: u16,
        nl_pid: u32,
        nl_groups: u32,
    }

    #[repr(C)]
    struct TimeVal {
        tv_sec: i64,
        tv_usec: i64,
    }

    extern "C" {
        fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
        fn bind(fd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
        fn sendto(
            fd: c_int,
            buf: *const c_void,
            len: usize,
            flags: c_int,
            dest: *const c_void,
            addrlen: u32,
        ) -> isize;
        fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
        fn setsockopt(
            fd: c_int,
            level: c_int,
            optname: c_int,
            optval: *const c_void,
            optlen: u32,
        ) -> c_int;
        fn close(fd: c_int) -> c_int;
    }

    pub struct NetlinkShaper {
        fd: c_int,
        seq: u32,
        wan_ifindex: i32,
        ifb_name: String,
        ifb_ifindex: Option<i32>,
        ifb_created: bool,
        wan_tbf_attached: bool,
        ifb_tbf_attached: bool,
        ingress_attached: bool,
        filter_attached: bool,
        dl_applied_mbps: Option<f64>,
        ul_applied_mbps: Option<f64>,
        dl_last_update: Option<Instant>,
        ul_last_update: Option<Instant>,
    }

    impl NetlinkShaper {
        pub fn open(wan_ifindex: i32, ifb_name: &str) -> io::Result<Self> {
            let fd = unsafe { socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let local = SockAddrNl {
                nl_family: AF_NETLINK as u16,
                nl_pad: 0,
                nl_pid: 0,
                nl_groups: 0,
            };
            if unsafe { bind(fd, &local as *const _ as *const c_void, mem::size_of::<SockAddrNl>() as u32) } < 0 {
                let e = io::Error::last_os_error();
                unsafe { close(fd) };
                return Err(e);
            }
            let tv = TimeVal {
                tv_sec: 0,
                tv_usec: 500_000,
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
            let one: c_int = 1;
            let _ = unsafe {
                setsockopt(
                    fd,
                    SOL_NETLINK,
                    NETLINK_EXT_ACK,
                    &one as *const _ as *const c_void,
                    mem::size_of::<c_int>() as u32,
                )
            };
            Ok(Self {
                fd,
                seq: 100,
                wan_ifindex,
                ifb_name: ifb_name.to_string(),
                ifb_ifindex: None,
                ifb_created: false,
                wan_tbf_attached: false,
                ifb_tbf_attached: false,
                ingress_attached: false,
                filter_attached: false,
                dl_applied_mbps: None,
                ul_applied_mbps: None,
                dl_last_update: None,
                ul_last_update: None,
            })
        }

        fn next_seq(&mut self) -> u32 {
            let s = self.seq;
            self.seq = self.seq.wrapping_add(1);
            s
        }

        fn send_ack(&mut self, msg: &[u8]) -> io::Result<()> {
            let kernel = SockAddrNl {
                nl_family: AF_NETLINK as u16,
                nl_pad: 0,
                nl_pid: 0,
                nl_groups: 0,
            };
            let sent = unsafe {
                sendto(
                    self.fd,
                    msg.as_ptr() as *const c_void,
                    msg.len(),
                    0,
                    &kernel as *const _ as *const c_void,
                    mem::size_of::<SockAddrNl>() as u32,
                )
            };
            if sent < 0 {
                return Err(io::Error::last_os_error());
            }
            let expected_seq = u32::from_ne_bytes([msg[8], msg[9], msg[10], msg[11]]);
            let mut buf = [0u8; 4096];
            for _ in 0..8 {
                let n = unsafe { recv(self.fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0) };
                if n < 16 {
                    if n < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short netlink ack"));
                }
                let typ = u16::from_ne_bytes([buf[4], buf[5]]);
                let seq = u32::from_ne_bytes([buf[8], buf[9], buf[10], buf[11]]);
                if seq != expected_seq {
                    continue;
                }
                if typ == NLMSG_ERROR && n >= 20 {
                    let err = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
                    if err == 0 {
                        return Ok(());
                    }
                    let nlflags = u16::from_ne_bytes([buf[6], buf[7]]);
                    let nllen = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                    let mut ext_msg: Option<String> = None;
                    if (nlflags & NLM_F_ACK_TLVS) != 0 && nllen <= n as usize {
                        let mut off = 20 + 16; // errno(4) + echoed nlmsghdr(16)
                        if (nlflags & NLM_F_CAPPED) == 0 && n as usize >= 24 {
                            let orig_len = u32::from_ne_bytes([buf[20], buf[21], buf[22], buf[23]]) as usize;
                            off = 20 + ((orig_len + 3) & !3);
                        }
                        while off + 4 <= nllen {
                            let alen = u16::from_ne_bytes([buf[off], buf[off + 1]]) as usize;
                            let atyp = u16::from_ne_bytes([buf[off + 2], buf[off + 3]]) & 0x3FFF;
                            if alen < 4 || off + alen > nllen {
                                break;
                            }
                            if atyp == NLMSGERR_ATTR_MSG {
                                let raw = &buf[off + 4..off + alen];
                                let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                                ext_msg = Some(String::from_utf8_lossy(&raw[..nul]).to_string());
                                break;
                            }
                            off += (alen + 3) & !3;
                        }
                    }
                    let base = io::Error::from_raw_os_error(-err);
                    return match ext_msg {
                        Some(m) if !m.is_empty() => {
                            Err(io::Error::new(base.kind(), format!("{base}: {m}")))
                        }
                        _ => Err(base),
                    };
                }
            }
            Err(io::Error::new(io::ErrorKind::TimedOut, "missing netlink ack"))
        }

        /// Attaches WAN egress `tbf + fq_codel`, and optionally creates/attaches IFB ingress shaping.
        /// Returns `(ifb_ifindex_if_active, warnings)`.
        pub fn attach(&mut self) -> io::Result<(Option<i32>, Vec<String>)> {
            let mut warns = Vec::new();

            // 1. WAN egress: tbf(1:) + fq_codel(10:)
            let seq = self.next_seq();
            let msg = build_tbf_qdisc_msg(seq, self.wan_ifindex, FREE_PASS_THROUGH_MBPS, false);
            self.send_ack(&msg)?;
            self.wan_tbf_attached = true;

            let seq = self.next_seq();
            let msg = build_fq_codel_child_msg(seq, self.wan_ifindex);
            if let Err(e) = self.send_ack(&msg) {
                self.teardown();
                return Err(io::Error::new(e.kind(), format!("failed attaching fq_codel on WAN: {e}")));
            }
            self.ul_applied_mbps = Some(FREE_PASS_THROUGH_MBPS);
            self.ul_last_update = Some(Instant::now());

            // 2. WAN ingress (clsact) -> IFB egress: tbf(1:) + fq_codel(10:)
            match self.attach_ingress() {
                Ok(idx) => Ok((Some(idx), warns)),
                Err((step, e)) => {
                    if step == "create_ifb" {
                        warns.push(format!(
                            "ingress IFB '{}' unavailable at {step} ({e}); install kmod-ifb for download shaping. Continuing with egress shaping only.",
                            self.ifb_name
                        ));
                    } else {
                        warns.push(format!(
                            "ingress shaping on IFB '{}' failed at {step} ({e}). Continuing with egress shaping only.",
                            self.ifb_name
                        ));
                    }
                    self.cleanup_ingress();
                    Ok((None, warns))
                }
            }
        }

        fn attach_ingress(&mut self) -> Result<i32, (&'static str, io::Error)> {
            let ifb_idx = match get_ifindex(&self.ifb_name) {
                Ok(i) => {
                    self.ifb_created = false;
                    i
                }
                Err(_) => {
                    let seq = self.next_seq();
                    let name = self.ifb_name.clone();
                    let msg = build_new_ifb_msg(seq, &name);
                    self.send_ack(&msg).map_err(|e| ("create_ifb", e))?;
                    self.ifb_created = true;
                    get_ifindex(&name).map_err(|e| ("ifb_ifindex", e))?
                }
            };
            self.ifb_ifindex = Some(ifb_idx);

            let seq = self.next_seq();
            let msg = build_set_link_up_msg(seq, ifb_idx);
            self.send_ack(&msg).map_err(|e| ("set_ifb_up", e))?;

            let seq = self.next_seq();
            let msg = build_tbf_qdisc_msg(seq, ifb_idx, FREE_PASS_THROUGH_MBPS, false);
            self.send_ack(&msg).map_err(|e| ("ifb_tbf", e))?;
            self.ifb_tbf_attached = true;

            let seq = self.next_seq();
            let msg = build_fq_codel_child_msg(seq, ifb_idx);
            self.send_ack(&msg).map_err(|e| ("ifb_fq_codel", e))?;
            self.dl_applied_mbps = Some(FREE_PASS_THROUGH_MBPS);
            self.dl_last_update = Some(Instant::now());

            // Reuse existing clsact on WAN (e.g. bridger) so we never interfere with it.
            let seq = self.next_seq();
            let msg = build_clsact_qdisc_msg(seq, self.wan_ifindex);
            match self.send_ack(&msg) {
                Ok(()) => self.ingress_attached = true,
                Err(e) if e.raw_os_error() == Some(17) => self.ingress_attached = false, // EEXIST
                Err(e) => return Err(("wan_clsact", e)),
            }

            let seq = self.next_seq();
            let msg = build_mirred_redirect_filter_msg(seq, self.wan_ifindex, ifb_idx);
            self.send_ack(&msg).map_err(|e| ("wan_mirred_filter", e))?;
            self.filter_attached = true;

            Ok(ifb_idx)
        }

        pub fn set_dl_rate(&mut self, desired_mbps: f64, force: bool) -> io::Result<bool> {
            let Some(ifb_idx) = self.ifb_ifindex else {
                return Ok(false);
            };
            if !self.ifb_tbf_attached {
                return Ok(false);
            }
            let elapsed = self
                .dl_last_update
                .map(|t| t.elapsed().as_millis())
                .unwrap_or(u128::MAX);
            if !force && !should_apply_rate_update(self.dl_applied_mbps, desired_mbps, elapsed) {
                return Ok(false);
            }
            let seq = self.next_seq();
            let msg = build_tbf_qdisc_msg(seq, ifb_idx, desired_mbps, true);
            self.send_ack(&msg)?;
            self.dl_applied_mbps = Some(desired_mbps);
            self.dl_last_update = Some(Instant::now());
            Ok(true)
        }

        pub fn set_ul_rate(&mut self, desired_mbps: f64, force: bool) -> io::Result<bool> {
            if !self.wan_tbf_attached {
                return Ok(false);
            }
            let elapsed = self
                .ul_last_update
                .map(|t| t.elapsed().as_millis())
                .unwrap_or(u128::MAX);
            if !force && !should_apply_rate_update(self.ul_applied_mbps, desired_mbps, elapsed) {
                return Ok(false);
            }
            let seq = self.next_seq();
            let msg = build_tbf_qdisc_msg(seq, self.wan_ifindex, desired_mbps, true);
            self.send_ack(&msg)?;
            self.ul_applied_mbps = Some(desired_mbps);
            self.ul_last_update = Some(Instant::now());
            Ok(true)
        }

        pub fn dl_applied_mbps(&self) -> Option<f64> {
            self.dl_applied_mbps
        }

        pub fn ul_applied_mbps(&self) -> Option<f64> {
            self.ul_applied_mbps
        }

        pub fn ifb_created(&self) -> bool {
            self.ifb_created
        }

        pub fn ifb_active(&self) -> bool {
            self.ifb_tbf_attached && self.filter_attached
        }

        fn cleanup_ingress(&mut self) {
            if self.filter_attached {
                let seq = self.next_seq();
                let msg = build_del_ingress_filter_msg(seq, self.wan_ifindex);
                let _ = self.send_ack(&msg);
                self.filter_attached = false;
            }
            if self.ingress_attached {
                let seq = self.next_seq();
                let msg = build_del_qdisc_msg(seq, self.wan_ifindex, QDISC_HANDLE_INGRESS, TC_H_CLSACT);
                let _ = self.send_ack(&msg);
                self.ingress_attached = false;
            }
            if let Some(ifb_idx) = self.ifb_ifindex {
                if self.ifb_tbf_attached {
                    let seq = self.next_seq();
                    let msg = build_del_qdisc_msg(seq, ifb_idx, QDISC_HANDLE_TBF, TC_H_ROOT);
                    let _ = self.send_ack(&msg);
                    self.ifb_tbf_attached = false;
                }
                if self.ifb_created {
                    let seq = self.next_seq();
                    let msg = build_del_link_msg(seq, ifb_idx);
                    let _ = self.send_ack(&msg);
                    self.ifb_created = false;
                }
            }
            self.ifb_ifindex = None;
            self.dl_applied_mbps = None;
        }

        pub fn teardown(&mut self) {
            self.cleanup_ingress();
            if self.wan_tbf_attached {
                let seq = self.next_seq();
                let msg = build_del_qdisc_msg(seq, self.wan_ifindex, QDISC_HANDLE_TBF, TC_H_ROOT);
                let _ = self.send_ack(&msg);
                self.wan_tbf_attached = false;
            }
            self.ul_applied_mbps = None;
        }
    }

    impl Drop for NetlinkShaper {
        fn drop(&mut self) {
            self.teardown();
            unsafe {
                close(self.fd);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub mod linux {
    use std::io;

    pub struct NetlinkShaper;

    impl NetlinkShaper {
        pub fn open(_wan_ifindex: i32, _ifb_name: &str) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "active Netlink shaping is only supported on Linux",
            ))
        }
        pub fn attach(&mut self) -> io::Result<(Option<i32>, Vec<String>)> {
            Ok((None, Vec::new()))
        }
        pub fn set_dl_rate(&mut self, _desired_mbps: f64, _force: bool) -> io::Result<bool> {
            Ok(false)
        }
        pub fn set_ul_rate(&mut self, _desired_mbps: f64, _force: bool) -> io::Result<bool> {
            Ok(false)
        }
        pub fn dl_applied_mbps(&self) -> Option<f64> {
            None
        }
        pub fn ul_applied_mbps(&self) -> Option<f64> {
            None
        }
        pub fn ifb_created(&self) -> bool {
            false
        }
        pub fn ifb_active(&self) -> bool {
            false
        }
        pub fn teardown(&mut self) {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u16_ne(b: &[u8], off: usize) -> u16 {
        u16::from_ne_bytes([b[off], b[off + 1]])
    }
    fn u32_ne(b: &[u8], off: usize) -> u32 {
        u32::from_ne_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
    }
    fn u64_ne(b: &[u8], off: usize) -> u64 {
        u64::from_ne_bytes([
            b[off], b[off + 1], b[off + 2], b[off + 3],
            b[off + 4], b[off + 5], b[off + 6], b[off + 7],
        ])
    }

    #[test]
    fn builds_aligned_ifb_and_link_messages() {
        let m = build_new_ifb_msg(7, "ifb0");
        assert_eq!(u32_ne(&m, 0) as usize, m.len());
        assert_eq!(u16_ne(&m, 4), RTM_NEWLINK);
        assert_eq!(u16_ne(&m, 6), NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
        assert_eq!(u32_ne(&m, 8), 7);
        assert!(m.windows(4).any(|w| w == b"ifb0"));
        assert!(m.windows(4).any(|w| w == b"ifb\0"));

        let up = build_set_link_up_msg(8, 12);
        assert_eq!(u32_ne(&up, 20), 12);
        assert_eq!(u32_ne(&up, 24), IFF_UP);
        assert_eq!(u32_ne(&up, 28), IFF_UP);

        let del = build_del_link_msg(9, 12);
        assert_eq!(u16_ne(&del, 4), RTM_DELLINK);
        assert_eq!(u32_ne(&del, 20), 12);
    }

    #[test]
    fn builds_tbf_and_fq_codel_messages_with_rate64_and_burst() {
        let tbf = build_tbf_qdisc_msg(10, 3, 91.2, false);
        assert_eq!(u32_ne(&tbf, 0) as usize, tbf.len());
        assert_eq!(u16_ne(&tbf, 4), RTM_NEWQDISC);
        assert_eq!(u32_ne(&tbf, 20), 3); // ifindex
        assert_eq!(u32_ne(&tbf, 24), QDISC_HANDLE_TBF);
        assert_eq!(u32_ne(&tbf, 28), TC_H_ROOT);
        assert!(tbf.windows(4).any(|w| w == b"tbf\0"));

        let expected_bps = rate_mbps_to_bytes_per_sec(91.2);
        let expected_burst = burst_bytes_for_rate(expected_bps);
        assert_eq!(expected_bps, 11_400_000);
        assert_eq!(expected_burst, 57_000);
        assert!(tbf.windows(8).any(|w| u64_ne(w, 0) == expected_bps));
        assert!(tbf.windows(4).any(|w| u32_ne(w, 0) == expected_burst));

        let fq = build_fq_codel_child_msg(11, 3);
        assert_eq!(u32_ne(&fq, 0) as usize, fq.len());
        assert_eq!(u32_ne(&fq, 24), QDISC_HANDLE_FQ_CODEL);
        assert_eq!(u32_ne(&fq, 28), QDISC_HANDLE_TBF);
        assert!(fq.windows(9).any(|w| w == b"fq_codel\0"));
    }

    #[test]
    fn builds_matchall_mirred_redirect_filter() {
        let f = build_mirred_redirect_filter_msg(12, 3, 9);
        assert_eq!(u32_ne(&f, 0) as usize, f.len());
        assert_eq!(u16_ne(&f, 4), RTM_NEWTFILTER);
        assert_eq!(u32_ne(&f, 20), 3);
        assert_eq!(u32_ne(&f, 24), 1);
        assert_eq!(u32_ne(&f, 28), TC_H_CLSACT_INGRESS);
        assert_eq!(u32_ne(&f, 32), matchall_eth_all_info(MIRRED_FILTER_PRIO));
        assert!(f.windows(9).any(|w| w == b"matchall\0"));
        assert!(f.windows(7).any(|w| w == b"mirred\0"));
        let mut needle = [0u8; 8];
        needle[0..4].copy_from_slice(&TCA_EGRESS_REDIR.to_ne_bytes());
        needle[4..8].copy_from_slice(&9u32.to_ne_bytes());
        assert!(f.windows(8).any(|w| w == needle));

        let ca = build_clsact_qdisc_msg(13, 3);
        assert_eq!(u32_ne(&ca, 24), QDISC_HANDLE_INGRESS);
        assert_eq!(u32_ne(&ca, 28), TC_H_CLSACT);
        assert!(ca.windows(7).any(|w| w == b"clsact\0"));

        let df = build_del_ingress_filter_msg(14, 3);
        assert_eq!(u16_ne(&df, 4), RTM_DELTFILTER);
        assert_eq!(u32_ne(&df, 28), TC_H_CLSACT_INGRESS);

        let dq = build_del_qdisc_msg(15, 3, QDISC_HANDLE_TBF, TC_H_ROOT);
        assert_eq!(u16_ne(&dq, 4), RTM_DELQDISC);
        assert_eq!(u32_ne(&dq, 24), QDISC_HANDLE_TBF);
    }

    #[test]
    fn debounces_rate_updates() {
        assert!(should_apply_rate_update(None, 91.0, 0));
        assert!(!should_apply_rate_update(Some(91.0), 80.0, 200));
        assert!(!should_apply_rate_update(Some(91.0), 92.5, 1000)); // <2M and <3%
        assert!(should_apply_rate_update(Some(91.0), 94.0, 600)); // >=2M and >=3%
        assert!(should_apply_rate_update(Some(20.0), 21.0, 600)); // >=3%
    }
}
