//! Pure-Rust NETLINK_ROUTE RTM_GETQDISC reader and parser (zero external crates).

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QdiscEntry {
    pub ifindex: i32,
    pub handle: u32,
    pub parent: u32,
    pub kind: String,
    pub bytes: u64,
    pub packets: u32,
    pub qlen: u32,
    pub backlog: u32,
    pub drops: u32,
    pub requeues: u32,
    pub overlimits: u32,
    pub has_basic_stats: bool,
    pub has_queue_stats: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QdiscSnapshot {
    pub present: bool,
    pub root_kind: String,
    pub bytes: u64,
    pub packets: u64,
    pub qlen: u32,
    pub backlog: u32,
    pub drops: u32,
    pub overlimits: u32,
    pub has_stats: bool,
}

impl QdiscSnapshot {
    /// Returns true when the attached root qdisc actively queues/shapes packets.
    pub fn is_shaping_capable(&self) -> bool {
        self.present && !matches!(self.root_kind.as_str(), "" | "noqueue" | "clsact" | "ingress")
    }
}

pub const TC_H_ROOT: u32 = 0xFFFF_FFFF;
pub const TC_H_INGRESS: u32 = 0xFFFF_FFF1;
pub const NLMSG_DONE: u16 = 3;
pub const NLMSG_ERROR: u16 = 2;
pub const RTM_NEWQDISC: u16 = 36;
pub const TCA_KIND: u16 = 1;
pub const TCA_STATS2: u16 = 7;
pub const TCA_STATS_BASIC: u16 = 1;
pub const TCA_STATS_QUEUE: u16 = 3;

#[inline]
fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn read_u16(buf: &[u8], off: usize) -> Option<u16> {
    let b: [u8; 2] = buf.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_ne_bytes(b))
}

fn read_u32(buf: &[u8], off: usize) -> Option<u32> {
    let b: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_ne_bytes(b))
}

fn read_i32(buf: &[u8], off: usize) -> Option<i32> {
    let b: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(i32::from_ne_bytes(b))
}

fn read_u64(buf: &[u8], off: usize) -> Option<u64> {
    let b: [u8; 8] = buf.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_ne_bytes(b))
}

fn iter_nlattrs(mut data: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        if data.len() < 4 {
            return None;
        }
        let len = read_u16(data, 0)? as usize;
        let typ = read_u16(data, 2)? & 0x3FFF;
        if len < 4 || len > data.len() {
            return None;
        }
        let payload = &data[4..len];
        let step = align4(len).min(data.len());
        data = &data[step..];
        Some((typ, payload))
    })
}

fn parse_stats2(payload: &[u8], entry: &mut QdiscEntry) {
    for (typ, val) in iter_nlattrs(payload) {
        match typ {
            TCA_STATS_BASIC if val.len() >= 12 => {
                if let (Some(bytes), Some(packets)) = (read_u64(val, 0), read_u32(val, 8)) {
                    entry.bytes = bytes;
                    entry.packets = packets;
                    entry.has_basic_stats = true;
                }
            }
            TCA_STATS_QUEUE if val.len() >= 20 => {
                if let (Some(qlen), Some(backlog), Some(drops), Some(requeues), Some(overlimits)) = (
                    read_u32(val, 0),
                    read_u32(val, 4),
                    read_u32(val, 8),
                    read_u32(val, 12),
                    read_u32(val, 16),
                ) {
                    entry.qlen = qlen;
                    entry.backlog = backlog;
                    entry.drops = drops;
                    entry.requeues = requeues;
                    entry.overlimits = overlimits;
                    entry.has_queue_stats = true;
                }
            }
            _ => {}
        }
    }
}

/// Parses one netlink receive buffer into qdisc entries and whether NLMSG_DONE was seen.
pub fn parse_netlink_qdiscs(buf: &[u8]) -> Result<(Vec<QdiscEntry>, bool), String> {
    let mut out = Vec::new();
    let mut done = false;
    let mut off = 0usize;

    while off + 16 <= buf.len() {
        let nlmsg_len = read_u32(buf, off).unwrap() as usize;
        let nlmsg_type = read_u16(buf, off + 4).unwrap();
        if nlmsg_len < 16 || off + nlmsg_len > buf.len() {
            break;
        }
        let msg = &buf[off + 16..off + nlmsg_len];
        off += align4(nlmsg_len);

        match nlmsg_type {
            NLMSG_DONE => {
                done = true;
                break;
            }
            NLMSG_ERROR => {
                let err = read_i32(msg, 0).unwrap_or(-1);
                if err != 0 {
                    return Err(format!("netlink error: {err}"));
                }
            }
            RTM_NEWQDISC if msg.len() >= 20 => {
                let mut entry = QdiscEntry {
                    ifindex: read_i32(msg, 4).unwrap_or(0),
                    handle: read_u32(msg, 8).unwrap_or(0),
                    parent: read_u32(msg, 12).unwrap_or(0),
                    ..Default::default()
                };
                for (typ, val) in iter_nlattrs(&msg[20..]) {
                    match typ {
                        TCA_KIND => {
                            let nul = val.iter().position(|&b| b == 0).unwrap_or(val.len());
                            entry.kind = String::from_utf8_lossy(&val[..nul]).to_string();
                        }
                        TCA_STATS2 => parse_stats2(val, &mut entry),
                        _ => {}
                    }
                }
                out.push(entry);
            }
            _ => {}
        }
    }

    Ok((out, done))
}

/// Aggregates qdisc entries belonging to a single interface index.
/// Prefers the root qdisc directly; when root is `mq`, sums its direct leaf qdiscs.
pub fn summarize_for_ifindex(entries: &[QdiscEntry], ifindex: i32) -> QdiscSnapshot {
    let iface_entries: Vec<&QdiscEntry> = entries
        .iter()
        .filter(|e| e.ifindex == ifindex && e.parent != TC_H_INGRESS && e.kind != "clsact" && e.kind != "ingress")
        .collect();

    let Some(root) = iface_entries.iter().copied().find(|e| e.parent == TC_H_ROOT) else {
        return QdiscSnapshot::default();
    };

    if root.kind == "mq" {
        let children: Vec<&QdiscEntry> = iface_entries
            .iter()
            .copied()
            .filter(|e| e.parent != TC_H_ROOT && e.kind != "mq")
            .collect();
        if !children.is_empty() {
            let mut snap = QdiscSnapshot {
                present: true,
                root_kind: format!("mq({})", children[0].kind),
                ..Default::default()
            };
            for c in children {
                snap.bytes = snap.bytes.saturating_add(c.bytes);
                snap.packets = snap.packets.saturating_add(c.packets as u64);
                snap.qlen = snap.qlen.saturating_add(c.qlen);
                snap.backlog = snap.backlog.saturating_add(c.backlog);
                snap.drops = snap.drops.saturating_add(c.drops);
                snap.overlimits = snap.overlimits.saturating_add(c.overlimits);
                snap.has_stats |= c.has_basic_stats || c.has_queue_stats;
            }
            return snap;
        }
    }

    if root.kind == "tbf" {
        let children: Vec<&QdiscEntry> = iface_entries
            .iter()
            .copied()
            .filter(|e| e.parent == root.handle && e.kind != "tbf")
            .collect();
        let mut drops = root.drops;
        let mut backlog = root.backlog;
        let mut qlen = root.qlen;
        let mut overlimits = root.overlimits;
        let mut kind = root.kind.clone();
        if let Some(child) = children.first() {
            kind = format!("tbf({})", child.kind);
            drops = drops.max(child.drops);
            backlog = backlog.max(child.backlog);
            qlen = qlen.max(child.qlen);
            overlimits = overlimits.max(child.overlimits);
        }
        return QdiscSnapshot {
            present: true,
            root_kind: kind,
            bytes: root.bytes,
            packets: root.packets as u64,
            qlen,
            backlog,
            drops,
            overlimits,
            has_stats: root.has_basic_stats || root.has_queue_stats,
        };
    }

    QdiscSnapshot {
        present: true,
        root_kind: root.kind.clone(),
        bytes: root.bytes,
        packets: root.packets as u64,
        qlen: root.qlen,
        backlog: root.backlog,
        drops: root.drops,
        overlimits: root.overlimits,
        has_stats: root.has_basic_stats || root.has_queue_stats,
    }
}

#[cfg(target_os = "linux")]
pub mod linux {
    use super::*;
    use std::ffi::CString;
    use std::io;
    use std::mem;
    use std::os::raw::{c_char, c_int, c_uint, c_void};

    const AF_NETLINK: c_int = 16;
    const SOCK_RAW: c_int = 3;
    const NETLINK_ROUTE: c_int = 0;
    const RTM_GETQDISC: u16 = 38;
    const NLM_F_REQUEST: u16 = 0x01;
    const NLM_F_DUMP: u16 = 0x300;
    const SOL_SOCKET: c_int = 1;
    const SO_RCVTIMEO: c_int = 20;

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
        fn if_nametoindex(ifname: *const c_char) -> c_uint;
    }

    pub fn get_ifindex(iface: &str) -> io::Result<i32> {
        let c = CString::new(iface).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "nul in iface"))?;
        let idx = unsafe { if_nametoindex(c.as_ptr()) };
        if idx == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("interface not found: {iface}"),
            ));
        }
        Ok(idx as i32)
    }

    pub struct NetlinkQdiscClient {
        fd: c_int,
        seq: u32,
    }

    impl NetlinkQdiscClient {
        pub fn open() -> io::Result<Self> {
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
                let err = io::Error::last_os_error();
                unsafe { close(fd) };
                return Err(err);
            }
            let tv = TimeVal {
                tv_sec: 0,
                tv_usec: 250_000,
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
            Ok(Self { fd, seq: 1 })
        }

        pub fn query_qdisc(&mut self, ifindex: i32) -> io::Result<QdiscSnapshot> {
            let seq = self.seq;
            self.seq = self.seq.wrapping_add(1);

            let mut req = [0u8; 36]; // nlmsghdr(16) + tcmsg(20)
            req[0..4].copy_from_slice(&(36u32).to_ne_bytes());
            req[4..6].copy_from_slice(&RTM_GETQDISC.to_ne_bytes());
            req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
            req[8..12].copy_from_slice(&seq.to_ne_bytes());
            req[12..16].copy_from_slice(&0u32.to_ne_bytes());
            // tcmsg: tcm_ifindex at offset 16 + 4 = 20
            req[20..24].copy_from_slice(&ifindex.to_ne_bytes());

            let kernel = SockAddrNl {
                nl_family: AF_NETLINK as u16,
                nl_pad: 0,
                nl_pid: 0,
                nl_groups: 0,
            };
            let sent = unsafe {
                sendto(
                    self.fd,
                    req.as_ptr() as *const c_void,
                    req.len(),
                    0,
                    &kernel as *const _ as *const c_void,
                    mem::size_of::<SockAddrNl>() as u32,
                )
            };
            if sent < 0 {
                return Err(io::Error::last_os_error());
            }

            let mut all = Vec::new();
            let mut buf = [0u8; 16384];
            for _ in 0..16 {
                let n = unsafe { recv(self.fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0) };
                if n <= 0 {
                    if n < 0 {
                        let e = io::Error::last_os_error();
                        if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut {
                            break;
                        }
                        return Err(e);
                    }
                    break;
                }
                let (entries, done) = parse_netlink_qdiscs(&buf[..n as usize])
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                all.extend(entries);
                if done {
                    break;
                }
            }

            Ok(summarize_for_ifindex(&all, ifindex))
        }
    }

    impl Drop for NetlinkQdiscClient {
        fn drop(&mut self) {
            unsafe {
                close(self.fd);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub mod linux {
    use super::*;
    use std::io;

    pub fn get_ifindex(_iface: &str) -> io::Result<i32> {
        Ok(0)
    }

    pub struct NetlinkQdiscClient;

    impl NetlinkQdiscClient {
        pub fn open() -> io::Result<Self> {
            Ok(Self)
        }

        pub fn query_qdisc(&mut self, _ifindex: i32) -> io::Result<QdiscSnapshot> {
            Ok(QdiscSnapshot::default())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_nla(dst: &mut Vec<u8>, typ: u16, payload: &[u8]) {
        let len = (4 + payload.len()) as u16;
        dst.extend_from_slice(&len.to_ne_bytes());
        dst.extend_from_slice(&typ.to_ne_bytes());
        dst.extend_from_slice(payload);
        while dst.len() % 4 != 0 {
            dst.push(0);
        }
    }

    #[test]
    fn parses_rtm_newqdisc_with_fq_codel_stats() {
        let mut basic = Vec::new();
        basic.extend_from_slice(&123_456u64.to_ne_bytes());
        basic.extend_from_slice(&99u32.to_ne_bytes());

        let mut queue = Vec::new();
        queue.extend_from_slice(&4u32.to_ne_bytes()); // qlen
        queue.extend_from_slice(&6000u32.to_ne_bytes()); // backlog
        queue.extend_from_slice(&3u32.to_ne_bytes()); // drops
        queue.extend_from_slice(&1u32.to_ne_bytes()); // requeues
        queue.extend_from_slice(&7u32.to_ne_bytes()); // overlimits

        let mut stats2 = Vec::new();
        push_nla(&mut stats2, TCA_STATS_BASIC, &basic);
        push_nla(&mut stats2, TCA_STATS_QUEUE, &queue);

        let mut body = vec![0u8; 20]; // tcmsg
        body[4..8].copy_from_slice(&5i32.to_ne_bytes()); // ifindex=5
        body[12..16].copy_from_slice(&TC_H_ROOT.to_ne_bytes()); // root
        push_nla(&mut body, TCA_KIND, b"fq_codel\0");
        push_nla(&mut body, TCA_STATS2, &stats2);

        let mut msg = Vec::new();
        let total = (16 + body.len()) as u32;
        msg.extend_from_slice(&total.to_ne_bytes());
        msg.extend_from_slice(&RTM_NEWQDISC.to_ne_bytes());
        msg.extend_from_slice(&0u16.to_ne_bytes()); // flags
        msg.extend_from_slice(&1u32.to_ne_bytes()); // seq
        msg.extend_from_slice(&0u32.to_ne_bytes()); // pid
        msg.extend_from_slice(&body);

        // Append NLMSG_DONE
        msg.extend_from_slice(&16u32.to_ne_bytes());
        msg.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
        msg.extend_from_slice(&[0u8; 10]);

        let (entries, done) = parse_netlink_qdiscs(&msg).unwrap();
        assert!(done);
        assert_eq!(entries.len(), 1);
        let snap = summarize_for_ifindex(&entries, 5);
        assert!(snap.present);
        assert!(snap.is_shaping_capable());
        assert_eq!(snap.root_kind, "fq_codel");
        assert_eq!(snap.bytes, 123_456);
        assert_eq!(snap.packets, 99);
        assert_eq!(snap.qlen, 4);
        assert_eq!(snap.backlog, 6000);
        assert_eq!(snap.drops, 3);
        assert_eq!(snap.overlimits, 7);
    }

    #[test]
    fn sums_mq_children_and_ignores_clsact() {
        let entries = vec![
            QdiscEntry {
                ifindex: 2,
                parent: TC_H_ROOT,
                kind: "mq".to_string(),
                ..Default::default()
            },
            QdiscEntry {
                ifindex: 2,
                parent: 0x10001,
                kind: "fq_codel".to_string(),
                bytes: 1000,
                packets: 10,
                backlog: 500,
                drops: 1,
                has_basic_stats: true,
                ..Default::default()
            },
            QdiscEntry {
                ifindex: 2,
                parent: 0x10002,
                kind: "fq_codel".to_string(),
                bytes: 2000,
                packets: 20,
                backlog: 1500,
                drops: 2,
                has_basic_stats: true,
                ..Default::default()
            },
            QdiscEntry {
                ifindex: 2,
                parent: TC_H_INGRESS,
                kind: "clsact".to_string(),
                bytes: 99999,
                ..Default::default()
            },
        ];
        let snap = summarize_for_ifindex(&entries, 2);
        assert_eq!(snap.root_kind, "mq(fq_codel)");
        assert_eq!(snap.bytes, 3000);
        assert_eq!(snap.packets, 30);
        assert_eq!(snap.backlog, 2000);
        assert_eq!(snap.drops, 3);
    }

    #[test]
    fn formats_tbf_parent_with_fq_codel_child_drops() {
        let entries = vec![
            QdiscEntry {
                ifindex: 3,
                handle: 0x0001_0000,
                parent: TC_H_ROOT,
                kind: "tbf".to_string(),
                bytes: 5000,
                packets: 50,
                backlog: 1024,
                drops: 0,
                has_basic_stats: true,
                ..Default::default()
            },
            QdiscEntry {
                ifindex: 3,
                handle: 0x0010_0000,
                parent: 0x0001_0000,
                kind: "fq_codel".to_string(),
                bytes: 5000,
                packets: 50,
                qlen: 3,
                backlog: 4500,
                drops: 4,
                has_basic_stats: true,
                ..Default::default()
            },
        ];
        let snap = summarize_for_ifindex(&entries, 3);
        assert_eq!(snap.root_kind, "tbf(fq_codel)");
        assert!(snap.is_shaping_capable());
        assert_eq!(snap.qlen, 3);
        assert_eq!(snap.backlog, 4500);
        assert_eq!(snap.drops, 4);
    }
}
