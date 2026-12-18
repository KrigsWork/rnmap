use crate::config::Config;
use crate::model::{PortResult, PortState, Protocol};
use crate::net::{self, ParsedPacket, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, TCP_URG};
use anyhow::{Context, Result};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::io;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

type Key = (Ipv4Addr, u16, u16);
type Timer = Reverse<(Instant, Key, u32)>;

/// TCP scan variants implemented with raw packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawScanKind {
    Syn,
    Fin,
    Null,
    Xmas,
    Ack,
}

impl RawScanKind {
    fn flags(self) -> u8 {
        match self {
            RawScanKind::Syn => TCP_SYN,
            RawScanKind::Fin => TCP_FIN,
            RawScanKind::Null => 0,
            RawScanKind::Xmas => TCP_FIN | TCP_PSH | TCP_URG,
            RawScanKind::Ack => TCP_ACK,
        }
    }

    fn is_syn(self) -> bool {
        matches!(self, RawScanKind::Syn)
    }

    fn label(self) -> &'static str {
        match self {
            RawScanKind::Syn => "-sS",
            RawScanKind::Fin => "-sF",
            RawScanKind::Null => "-sN",
            RawScanKind::Xmas => "-sX",
            RawScanKind::Ack => "-sA",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ProbeSpec {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
}

#[derive(Debug, Clone, Copy)]
struct Pending {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    deadline: Instant,
    retries: u32,
    generation: u32,
}

struct RateLimiter {
    rate: f64,
    tokens: f64,
    last: Instant,
    min_interval: Option<Duration>,
    last_send: Option<Instant>,
}

impl RateLimiter {
    fn new(config: &Config) -> Self {
        Self {
            rate: config.scan_rate.max(1) as f64,
            tokens: 1.0,
            last: Instant::now(),
            min_interval: if config.scan_delay.is_zero() {
                None
            } else {
                Some(config.scan_delay)
            },
            last_send: None,
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        if elapsed > 0.0 {
            let cap = self.rate.min(4096.0);
            self.tokens = (self.tokens + elapsed * self.rate).min(cap);
            self.last = now;
        }
    }

    fn try_acquire(&mut self, now: Instant) -> bool {
        if let Some(interval) = self.min_interval
            && let Some(last) = self.last_send
            && now.saturating_duration_since(last) < interval
        {
            return false;
        }
        self.refill(now);
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        self.last_send = Some(now);
        true
    }

    fn wait_time(&mut self, now: Instant) -> Duration {
        let mut wait = Duration::ZERO;
        if let Some(interval) = self.min_interval
            && let Some(last) = self.last_send
        {
            let elapsed = now.saturating_duration_since(last);
            if elapsed < interval {
                wait = interval - elapsed;
            }
        }
        self.refill(now);
        if self.tokens < 1.0 {
            let token_wait = Duration::from_secs_f64((1.0 - self.tokens) / self.rate);
            if token_wait > wait {
                wait = token_wait;
            }
        }
        wait
    }
}

fn retransmit_timeout(connect_timeout: Duration, retries: u32) -> Duration {
    let base_ms = (connect_timeout.as_millis() as u64 * 3 / 5).max(50);
    let ms = base_ms.saturating_mul(retries as u64 + 1).min(3000);
    Duration::from_millis(ms)
}

fn push_result(
    results: &mut HashMap<Ipv4Addr, Vec<PortResult>>,
    ip: Ipv4Addr,
    port: u16,
    state: PortState,
    reason: &str,
) {
    results.entry(ip).or_default().push(PortResult {
        port,
        protocol: Protocol::Tcp,
        state,
        reason: reason.to_string(),
        service: None,
    });
}

fn process_packet(
    kind: RawScanKind,
    buf: &[u8],
    pending: &mut HashMap<Key, Pending>,
    results: &mut HashMap<Ipv4Addr, Vec<PortResult>>,
) {
    match net::parse_packet(buf) {
        Some(ParsedPacket::Tcp(tcp)) => {
            // A reply to our probe has:
            //   src = target, sport = target port, dport = our source port.
            let key = (tcp.src, tcp.sport, tcp.dport);
            let Some(probe) = pending.get(&key) else {
                return;
            };

            if kind.is_syn() {
                if (tcp.flags & TCP_SYN) != 0 && (tcp.flags & TCP_ACK) != 0 {
                    if tcp.ack == probe.seq.wrapping_add(1) {
                        let probe = pending.remove(&key).expect("probe exists");
                        push_result(results, probe.dst, probe.dport, PortState::Open, "syn-ack");
                    }
                } else if (tcp.flags & TCP_RST) != 0
                    && (tcp.ack == probe.seq.wrapping_add(1) || tcp.ack == 0)
                {
                    let probe = pending.remove(&key).expect("probe exists");
                    push_result(results, probe.dst, probe.dport, PortState::Closed, "reset");
                }
            } else if (tcp.flags & TCP_RST) != 0 {
                // FIN/NULL/Xmas: RST means closed. ACK: RST means unfiltered.
                let probe = pending.remove(&key).expect("probe exists");
                let (state, reason) = if kind == RawScanKind::Ack {
                    (PortState::Unfiltered, "reset")
                } else {
                    (PortState::Closed, "reset")
                };
                push_result(results, probe.dst, probe.dport, state, reason);
            }
        }
        Some(ParsedPacket::Icmp(quote)) => {
            // The quoted packet is our outgoing SYN:
            //   dst = target, dport = target port, sport = our source port.
            let key = (quote.dst, quote.dport, quote.sport);
            if let Some(probe) = pending.get(&key)
                && probe.seq == quote.seq
            {
                let probe = pending.remove(&key).expect("probe exists");
                let reason = match (quote.icmp_type, quote.icmp_code) {
                    (3, 1) => "host-unreachable",
                    (3, 2) => "protocol-unreachable",
                    (3, 3) => "port-unreachable",
                    (3, 13) => "admin-prohibited",
                    (11, _) => "time-exceeded",
                    _ => "icmp-unreachable",
                };
                push_result(results, probe.dst, probe.dport, PortState::Filtered, reason);
            }
        }
        None => {}
    }
}

fn build_probe_packet(kind: RawScanKind, probe: &ProbeSpec) -> Vec<u8> {
    let (window, options) = if kind.is_syn() {
        (64240, net::SYN_OPTIONS)
    } else {
        (1024, &[][..])
    };
    net::build_tcp_packet(
        probe.src,
        probe.dst,
        probe.sport,
        probe.dport,
        probe.seq,
        probe.ack,
        kind.flags(),
        window,
        64,
        options,
    )
}

fn timeout_state(kind: RawScanKind) -> PortState {
    match kind {
        RawScanKind::Syn | RawScanKind::Ack => PortState::Filtered,
        RawScanKind::Fin | RawScanKind::Null | RawScanKind::Xmas => PortState::OpenFiltered,
    }
}

pub fn scan_hosts(
    kind: RawScanKind,
    hosts: &[Ipv4Addr],
    ports: &[u16],
    config: &Config,
) -> Result<HashMap<Ipv4Addr, Vec<PortResult>>> {
    if hosts.is_empty() || ports.is_empty() {
        return Ok(HashMap::new());
    }

    let send_fd = net::open_raw_send().with_context(|| {
        format!(
            "failed to open raw socket; root or CAP_NET_RAW is required for {}",
            kind.label()
        )
    })?;
    let ifindex = match config.iface.as_deref() {
        Some(name) => net::if_nametoindex(name)
            .with_context(|| format!("unknown network interface: {name}"))?,
        None => 0,
    };
    let recv_fd = net::open_packet_recv(ifindex)
        .context("failed to open AF_PACKET capture socket; root or CAP_NET_RAW is required")?;

    // Build the probe queue. Each probe gets a unique sequence number and a
    // source port that stays stable per (target, port index).
    let total = hosts.len().saturating_mul(ports.len());
    if total > 10_000_000 {
        eprintln!(
            "[!] {total} probes queued; this may use a lot of memory. \
             Consider splitting the scan or reducing the port range."
        );
    }
    let mut probes = Vec::with_capacity(total);
    for &dst in hosts {
        let src = net::source_ip_for(dst).with_context(|| format!("no route to {dst}"))?;
        for (index, &dport) in ports.iter().enumerate() {
            let sport = config
                .source_port
                .unwrap_or_else(|| 20000u16.wrapping_add((index as u16) % 40000));
            let seq = rand::random::<u32>();
            let ack = if kind == RawScanKind::Ack {
                rand::random::<u32>()
            } else {
                0
            };
            probes.push(ProbeSpec {
                src,
                dst,
                sport,
                dport,
                seq,
                ack,
            });
        }
    }

    let mut pending: HashMap<Key, Pending> = HashMap::new();
    let mut timers: BinaryHeap<Timer> = BinaryHeap::new();
    let mut results: HashMap<Ipv4Addr, Vec<PortResult>> = HashMap::new();
    let mut next_send = 0usize;
    let mut next_generation: u32 = 0;
    let mut limiter = RateLimiter::new(config);
    let started = Instant::now();
    let overall_timeout = config
        .host_timeout
        .unwrap_or_else(|| Duration::from_secs(1800));
    let connect_timeout = config.connect_timeout;
    let mut buf = vec![0u8; 65_536];
    let mut send_backoff: Option<Instant> = None;

    loop {
        let now = Instant::now();
        if now.saturating_duration_since(started) >= overall_timeout {
            let timeout_state = timeout_state(kind);
            for (_, probe) in pending.drain() {
                push_result(
                    &mut results,
                    probe.dst,
                    probe.dport,
                    timeout_state,
                    "timeout",
                );
            }
            timers.clear();
            for probe in &probes[next_send..] {
                push_result(
                    &mut results,
                    probe.dst,
                    probe.dport,
                    timeout_state,
                    "timeout",
                );
            }
            break;
        }

        // Retire or retransmit probes whose deadline has passed. Stale heap
        // entries (answered or superseded probes) are skipped by generation.
        while let Some(&Reverse((deadline, key, generation))) = timers.peek() {
            if deadline > now {
                break;
            }
            timers.pop();
            let Some(probe) = pending.get_mut(&key) else {
                continue;
            };
            if probe.generation != generation {
                continue;
            }
            if probe.retries >= config.max_retries {
                let probe = pending.remove(&key).expect("probe exists");
                push_result(
                    &mut results,
                    probe.dst,
                    probe.dport,
                    timeout_state(kind),
                    "no-response",
                );
            } else {
                let packet = build_probe_packet(
                    kind,
                    &ProbeSpec {
                        src: probe.src,
                        dst: probe.dst,
                        sport: probe.sport,
                        dport: probe.dport,
                        seq: probe.seq,
                        ack: probe.ack,
                    },
                );
                match net::send_raw(send_fd.0, &packet, probe.dst) {
                    Ok(_) => {
                        probe.retries += 1;
                        probe.generation = next_generation;
                        next_generation = next_generation.wrapping_add(1);
                        probe.deadline = now + retransmit_timeout(connect_timeout, probe.retries);
                        timers.push(Reverse((probe.deadline, key, probe.generation)));
                    }
                    Err(err)
                        if err.kind() == io::ErrorKind::WouldBlock
                            || err.raw_os_error() == Some(libc::ENOBUFS) =>
                    {
                        // Try again shortly without consuming a retry.
                        send_backoff = Some(now + Duration::from_millis(2));
                        probe.generation = next_generation;
                        next_generation = next_generation.wrapping_add(1);
                        probe.deadline = now + Duration::from_millis(2);
                        timers.push(Reverse((probe.deadline, key, probe.generation)));
                    }
                    Err(err) => {
                        return Err(err).with_context(|| format!("sendto {} failed", probe.dst));
                    }
                }
            }
        }

        // Send as many new probes as the rate limiter allows.
        if next_send < probes.len() && !send_backoff.is_some_and(|t| now < t) {
            while next_send < probes.len() {
                let send_now = Instant::now();
                if !limiter.try_acquire(send_now) {
                    break;
                }
                let probe = probes[next_send];
                let packet = build_probe_packet(kind, &probe);

                match net::send_raw(send_fd.0, &packet, probe.dst) {
                    Ok(_) => {
                        let key = (probe.dst, probe.dport, probe.sport);
                        let generation = next_generation;
                        next_generation = next_generation.wrapping_add(1);
                        let deadline = send_now + retransmit_timeout(connect_timeout, 0);
                        pending.insert(
                            key,
                            Pending {
                                src: probe.src,
                                dst: probe.dst,
                                sport: probe.sport,
                                dport: probe.dport,
                                seq: probe.seq,
                                ack: probe.ack,
                                deadline,
                                retries: 0,
                                generation,
                            },
                        );
                        timers.push(Reverse((deadline, key, generation)));
                        next_send += 1;
                    }
                    Err(err)
                        if err.kind() == io::ErrorKind::WouldBlock
                            || err.raw_os_error() == Some(libc::ENOBUFS) =>
                    {
                        send_backoff = Some(send_now + Duration::from_millis(2));
                        break;
                    }
                    Err(err) => {
                        return Err(err).with_context(|| format!("sendto {} failed", probe.dst));
                    }
                }
            }
        }

        // Compute how long we can sleep: next retransmit deadline, pacing
        // slot, or send backoff, capped at 100 ms so receives stay responsive.
        let mut wait = Duration::from_millis(100);
        if let Some(&Reverse((deadline, _, _))) = timers.peek() {
            wait = wait.min(deadline.saturating_duration_since(now));
        }
        if next_send < probes.len() {
            if let Some(backoff) = send_backoff {
                if backoff > now {
                    wait = wait.min(backoff - now);
                } else {
                    send_backoff = None;
                    wait = Duration::ZERO;
                }
            } else {
                wait = wait.min(limiter.wait_time(now));
            }
        }
        let timeout_ms = ((wait.as_micros()).div_ceil(1000)).min(100) as libc::c_int;

        let mut pollfd = libc::pollfd {
            fd: recv_fd.0,
            events: libc::POLLIN,
            revents: 0,
        };
        let polled = unsafe { libc::poll(&mut pollfd, 1, timeout_ms) };
        if polled < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err).context("poll failed");
            }
        } else if polled > 0 && (pollfd.revents & libc::POLLIN) != 0 {
            loop {
                match net::recv_raw(recv_fd.0, &mut buf) {
                    Ok(0) => break,
                    Ok(n) => process_packet(kind, &buf[..n], &mut pending, &mut results),
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err).context("recvfrom failed"),
                }
            }
        }

        if next_send >= probes.len() && pending.is_empty() {
            break;
        }
    }

    for ports in results.values_mut() {
        ports.sort_by_key(|p| p.port);
    }
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_scan_flag_sets() {
        assert_eq!(RawScanKind::Syn.flags(), TCP_SYN);
        assert_eq!(RawScanKind::Fin.flags(), TCP_FIN);
        assert_eq!(RawScanKind::Null.flags(), 0);
        assert_eq!(RawScanKind::Xmas.flags(), TCP_FIN | TCP_PSH | TCP_URG);
        assert_eq!(RawScanKind::Ack.flags(), TCP_ACK);
    }

    #[test]
    fn raw_scan_timeout_states() {
        assert_eq!(timeout_state(RawScanKind::Syn), PortState::Filtered);
        assert_eq!(timeout_state(RawScanKind::Ack), PortState::Filtered);
        for kind in [RawScanKind::Fin, RawScanKind::Null, RawScanKind::Xmas] {
            assert_eq!(timeout_state(kind), PortState::OpenFiltered);
        }
    }
}
