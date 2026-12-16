use std::ffi::CString;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::Ipv4Addr;
use std::os::fd::RawFd;
use std::time::{Duration, Instant};

#[allow(dead_code)]
pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
#[allow(dead_code)]
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;
#[allow(dead_code)]
pub const TCP_URG: u8 = 0x20;

pub const SYN_OPTIONS: &[u8] = &[
    2, 4, 0x05, 0xb4, // MSS 1460
    4, 2, // SACK permitted
    1, 1, // NOP, NOP
];

#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub struct ParsedTcp {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub sport: u16,
    pub dport: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub ttl: u8,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub struct IcmpQuote {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub sport: u16,
    pub dport: u16,
    pub seq: u32,
    pub icmp_type: u8,
    pub icmp_code: u8,
}

#[derive(Debug, Clone, Copy)]
pub enum ParsedPacket {
    Tcp(ParsedTcp),
    Icmp(IcmpQuote),
}

pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[allow(clippy::too_many_arguments)]
pub fn build_tcp_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    ttl: u8,
    options: &[u8],
) -> Vec<u8> {
    let tcp_header_len = 20 + options.len();
    debug_assert_eq!(tcp_header_len % 4, 0);
    let total_len = 20 + tcp_header_len;
    let mut packet = vec![0u8; total_len];

    // IPv4 header
    packet[0] = 0x45;
    packet[1] = 0;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    let id = rand::random::<u16>();
    packet[4..6].copy_from_slice(&id.to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    packet[8] = ttl;
    packet[9] = 6; // TCP
    packet[12..16].copy_from_slice(&src.octets());
    packet[16..20].copy_from_slice(&dst.octets());
    let ip_checksum = checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    // TCP header
    let tcp = &mut packet[20..];
    tcp[0..2].copy_from_slice(&sport.to_be_bytes());
    tcp[2..4].copy_from_slice(&dport.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = ((tcp_header_len / 4) as u8) << 4;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&window.to_be_bytes());
    tcp[18..20].copy_from_slice(&0u16.to_be_bytes()); // urgent pointer
    tcp[20..20 + options.len()].copy_from_slice(options);

    // TCP checksum with IPv4 pseudo-header
    let mut pseudo = Vec::with_capacity(12 + tcp_header_len);
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(tcp_header_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&packet[20..]);
    let tcp_checksum = checksum(&pseudo);
    packet[20 + 16..20 + 18].copy_from_slice(&tcp_checksum.to_be_bytes());

    packet
}

fn ip_offset(frame: &[u8]) -> Option<usize> {
    if frame.len() >= 14 {
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        if ethertype == 0x0800 {
            return Some(14);
        }
        if ethertype == 0x8100 && frame.len() >= 18 {
            let inner = u16::from_be_bytes([frame[16], frame[17]]);
            if inner == 0x0800 {
                return Some(18);
            }
        }
        if frame[0] >> 4 == 4 {
            return Some(0);
        }
        return None;
    }
    if frame.first().is_some_and(|b| b >> 4 == 4) {
        Some(0)
    } else {
        None
    }
}

pub fn parse_packet(frame: &[u8]) -> Option<ParsedPacket> {
    let offset = ip_offset(frame)?;
    let ip = &frame[offset..];
    if ip.len() < 20 || ip[0] >> 4 != 4 {
        return None;
    }
    let ihl = (ip[0] & 0x0f) as usize * 4;
    if ihl < 20 || ip.len() < ihl {
        return None;
    }
    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    if total_len < ihl || ip.len() < total_len {
        return None;
    }

    match ip[9] {
        6 => parse_tcp(ip, ihl, total_len),
        1 => parse_icmp(ip, ihl, total_len),
        _ => None,
    }
}

fn parse_tcp(ip: &[u8], ihl: usize, total_len: usize) -> Option<ParsedPacket> {
    let tcp = &ip[ihl..total_len];
    if tcp.len() < 20 {
        return None;
    }
    let data_offset = (tcp[12] >> 4) as usize * 4;
    if data_offset < 20 || tcp.len() < data_offset {
        return None;
    }

    Some(ParsedPacket::Tcp(ParsedTcp {
        src: Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]),
        dst: Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]),
        sport: u16::from_be_bytes([tcp[0], tcp[1]]),
        dport: u16::from_be_bytes([tcp[2], tcp[3]]),
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        flags: tcp[13],
        ttl: ip[8],
    }))
}

fn parse_icmp(ip: &[u8], ihl: usize, total_len: usize) -> Option<ParsedPacket> {
    let icmp = &ip[ihl..total_len];
    if icmp.len() < 8 {
        return None;
    }
    let icmp_type = icmp[0];
    let icmp_code = icmp[1];
    if !matches!(icmp_type, 3 | 11 | 12) {
        return None;
    }

    // The quoted original datagram follows the 8-byte ICMP header.
    let inner = &ip[ihl + 8..total_len];
    if inner.len() < 20 || inner[0] >> 4 != 4 || inner[9] != 6 {
        return None;
    }
    let inner_ihl = (inner[0] & 0x0f) as usize * 4;
    if inner_ihl < 20 || inner.len() < inner_ihl + 8 {
        return None;
    }
    let tcp = &inner[inner_ihl..];

    Some(ParsedPacket::Icmp(IcmpQuote {
        src: Ipv4Addr::new(inner[12], inner[13], inner[14], inner[15]),
        dst: Ipv4Addr::new(inner[16], inner[17], inner[18], inner[19]),
        sport: u16::from_be_bytes([tcp[0], tcp[1]]),
        dport: u16::from_be_bytes([tcp[2], tcp[3]]),
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        icmp_type,
        icmp_code,
    }))
}

pub struct OwnedFd(pub RawFd);

impl Drop for OwnedFd {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.0);
        }
    }
}

fn cvt(ret: libc::c_int) -> io::Result<libc::c_int> {
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

fn set_int_sockopt(fd: RawFd, level: libc::c_int, name: libc::c_int, value: libc::c_int) {
    unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            &value as *const _ as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

pub fn open_raw_send() -> io::Result<OwnedFd> {
    let fd = cvt(unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_RAW) })?;
    let owned = OwnedFd(fd);
    let one: libc::c_int = 1;
    cvt(unsafe {
        libc::setsockopt(
            owned.0,
            libc::IPPROTO_IP,
            libc::IP_HDRINCL,
            &one as *const _ as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    })?;
    set_int_sockopt(owned.0, libc::SOL_SOCKET, libc::SO_SNDBUF, 4 * 1024 * 1024);
    Ok(owned)
}

pub fn open_packet_recv(ifindex: i32) -> io::Result<OwnedFd> {
    let protocol = (libc::ETH_P_IP as u16).to_be() as libc::c_int;
    let fd = cvt(unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, protocol) })?;
    let owned = OwnedFd(fd);

    if ifindex > 0 {
        let mut addr: libc::sockaddr_ll = unsafe { zeroed() };
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = (libc::ETH_P_IP as u16).to_be();
        addr.sll_ifindex = ifindex;
        cvt(unsafe {
            libc::bind(
                owned.0,
                &addr as *const _ as *const libc::sockaddr,
                size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        })?;
    }

    // Do not capture packets that we send ourselves (Linux 4.20+).
    const PACKET_IGNORE_OUTGOING: libc::c_int = 23;
    set_int_sockopt(owned.0, libc::SOL_PACKET, PACKET_IGNORE_OUTGOING, 1);
    set_int_sockopt(owned.0, libc::SOL_SOCKET, libc::SO_RCVBUF, 16 * 1024 * 1024);

    let flags = unsafe { libc::fcntl(owned.0, libc::F_GETFL) };
    if flags >= 0 {
        cvt(unsafe { libc::fcntl(owned.0, libc::F_SETFL, flags | libc::O_NONBLOCK) })?;
    }

    Ok(owned)
}

pub fn if_nametoindex(name: &str) -> io::Result<i32> {
    let cname = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name contains NUL"))?;
    let index = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if index == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(index as i32)
    }
}

pub fn source_ip_for(dst: Ipv4Addr) -> io::Result<Ipv4Addr> {
    let fd = cvt(unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) })?;
    let owned = OwnedFd(fd);

    let mut addr: libc::sockaddr_in = unsafe { zeroed() };
    addr.sin_family = libc::AF_INET as u16;
    addr.sin_port = 9u16.to_be();
    addr.sin_addr.s_addr = u32::from(dst).to_be();

    cvt(unsafe {
        libc::connect(
            owned.0,
            &addr as *const _ as *const libc::sockaddr,
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    })?;

    let mut local: libc::sockaddr_in = unsafe { zeroed() };
    let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    cvt(unsafe {
        libc::getsockname(
            owned.0,
            &mut local as *mut _ as *mut libc::sockaddr,
            &mut len,
        )
    })?;

    Ok(Ipv4Addr::from(u32::from_be(local.sin_addr.s_addr)))
}

pub fn send_raw(fd: RawFd, packet: &[u8], dst: Ipv4Addr) -> io::Result<usize> {
    let mut addr: libc::sockaddr_in = unsafe { zeroed() };
    addr.sin_family = libc::AF_INET as u16;
    addr.sin_port = 0;
    addr.sin_addr.s_addr = u32::from(dst).to_be();

    let sent = unsafe {
        libc::sendto(
            fd,
            packet.as_ptr() as *const libc::c_void,
            packet.len(),
            0,
            &addr as *const _ as *const libc::sockaddr,
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    cvt(sent as libc::c_int).map(|n| n as usize)
}

pub fn recv_raw(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    let n = unsafe {
        libc::recvfrom(
            fd,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    cvt(n as libc::c_int).map(|n| n as usize)
}

/// Send one ICMP echo request and wait for a matching echo reply.
/// Blocking; call from `spawn_blocking` when used from async code.
pub fn icmp_echo(dst: Ipv4Addr, timeout: Duration) -> io::Result<Option<Duration>> {
    let fd = cvt(unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP) })?;
    let owned = OwnedFd(fd);

    let flags = unsafe { libc::fcntl(owned.0, libc::F_GETFL) };
    if flags >= 0 {
        cvt(unsafe { libc::fcntl(owned.0, libc::F_SETFL, flags | libc::O_NONBLOCK) })?;
    }

    let ident = (std::process::id() as u16) ^ rand::random::<u16>();
    let seq = rand::random::<u16>();
    let mut packet = vec![0u8; 16];
    packet[0] = 8; // echo request
    packet[1] = 0;
    packet[4..6].copy_from_slice(&ident.to_be_bytes());
    packet[6..8].copy_from_slice(&seq.to_be_bytes());
    packet[8..16].copy_from_slice(b"rnmap123");
    let csum = checksum(&packet);
    packet[2..4].copy_from_slice(&csum.to_be_bytes());

    let mut addr: libc::sockaddr_in = unsafe { zeroed() };
    addr.sin_family = libc::AF_INET as u16;
    addr.sin_port = 0;
    addr.sin_addr.s_addr = u32::from(dst).to_be();

    let sent = unsafe {
        libc::sendto(
            owned.0,
            packet.as_ptr() as *const libc::c_void,
            packet.len(),
            0,
            &addr as *const _ as *const libc::sockaddr,
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    cvt(sent as libc::c_int)?;

    let started = Instant::now();
    let mut buf = [0u8; 2048];
    loop {
        let elapsed = started.elapsed();
        if elapsed >= timeout {
            return Ok(None);
        }
        let remaining_ms =
            (timeout - elapsed).as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
        let mut pollfd = libc::pollfd {
            fd: owned.0,
            events: libc::POLLIN,
            revents: 0,
        };
        let polled = unsafe { libc::poll(&mut pollfd, 1, remaining_ms) };
        if polled < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if polled == 0 {
            return Ok(None);
        }
        if (pollfd.revents & libc::POLLIN) == 0 {
            continue;
        }

        loop {
            let n = unsafe {
                libc::recvfrom(
                    owned.0,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    break;
                }
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            let n = n as usize;
            if n < 28 {
                continue;
            }
            let ip = &buf[..n];
            if ip[0] >> 4 != 4 || ip[9] != 1 {
                continue;
            }
            let ihl = (ip[0] & 0x0f) as usize * 4;
            if ihl < 20 || n < ihl + 8 {
                continue;
            }
            let src = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
            if src != dst {
                continue;
            }
            let icmp = &ip[ihl..];
            if icmp[0] != 0 || icmp[1] != 0 {
                continue;
            }
            let id = u16::from_be_bytes([icmp[4], icmp[5]]);
            let reply_seq = u16::from_be_bytes([icmp[6], icmp[7]]);
            if id == ident && reply_seq == seq {
                return Ok(Some(started.elapsed()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_and_parse_syn() {
        let src = Ipv4Addr::new(127, 0, 0, 1);
        let dst = Ipv4Addr::new(127, 0, 0, 1);
        let packet = build_tcp_packet(
            src,
            dst,
            40000,
            80,
            12345,
            0,
            TCP_SYN,
            1024,
            64,
            SYN_OPTIONS,
        );
        assert_eq!(packet.len(), 48);
        assert_eq!(packet[9], 6);
        match parse_packet(&packet).unwrap() {
            ParsedPacket::Tcp(tcp) => {
                assert_eq!(tcp.src, src);
                assert_eq!(tcp.dst, dst);
                assert_eq!(tcp.sport, 40000);
                assert_eq!(tcp.dport, 80);
                assert_eq!(tcp.seq, 12345);
                assert_eq!(tcp.flags, TCP_SYN);
            }
            _ => panic!("expected TCP"),
        }
    }

    #[test]
    fn checksum_is_stable() {
        let packet = build_tcp_packet(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            1234,
            80,
            1,
            0,
            TCP_SYN,
            1024,
            64,
            SYN_OPTIONS,
        );
        // Recompute the IPv4 checksum over the header with the field zeroed.
        let mut header = packet[..20].to_vec();
        header[10..12].fill(0);
        assert_eq!(
            checksum(&header),
            u16::from_be_bytes([packet[10], packet[11]])
        );
    }
}
