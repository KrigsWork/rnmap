use crate::config::Config;
use crate::net;
use crate::util::is_root;
use anyhow::Result;
use futures::stream::{FuturesUnordered, StreamExt};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

#[derive(Debug, Clone)]
pub struct DiscoveryResult {
    pub up: bool,
    pub latency: Option<Duration>,
    pub reason: String,
}

/// Host discovery using TCP connect probes to common ports.
///
/// A successful connection *or* a TCP RST both prove that the host is alive.
/// This works without raw sockets, which keeps the scanner usable by
/// unprivileged users. ICMP/ARP probing can be added as an additional
/// mechanism later.
pub async fn probe(ip: Ipv4Addr, config: &Config) -> DiscoveryResult {
    if config.skip_discovery {
        return DiscoveryResult {
            up: true,
            latency: None,
            reason: "user-set".to_string(),
        };
    }

    let mut timeout = config.connect_timeout.min(Duration::from_millis(500));
    if let Some(host_timeout) = config.host_timeout {
        timeout = timeout.min(host_timeout);
    }
    timeout = timeout.max(Duration::from_millis(50));

    // Explicit ICMP echo discovery (-PE).
    if config.icmp_ping && is_root() {
        let icmp = tokio::task::spawn_blocking(move || net::icmp_echo(ip, timeout)).await;
        if let Ok(Ok(Some(latency))) = icmp {
            return DiscoveryResult {
                up: true,
                latency: Some(latency),
                reason: "echo-reply".to_string(),
            };
        }
        return DiscoveryResult {
            up: false,
            latency: None,
            reason: "no-response".to_string(),
        };
    }

    let ports = [80u16, 443, 22, 3389, 8080];
    let mut futures = FuturesUnordered::new();

    for port in ports {
        let addr = SocketAddr::new(IpAddr::V4(ip), port);
        futures.push(async move {
            let start = Instant::now();
            match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
                Ok(Ok(_stream)) => Some((start.elapsed(), "syn-ack".to_string())),
                Ok(Err(err)) if err.kind() == ErrorKind::ConnectionRefused => {
                    Some((start.elapsed(), "conn-refused".to_string()))
                }
                _ => None,
            }
        });
    }

    while let Some(result) = futures.next().await {
        if let Some((latency, reason)) = result {
            return DiscoveryResult {
                up: true,
                latency: Some(latency),
                reason,
            };
        }
    }

    // TCP probes did not prove liveness. If we have raw-socket privileges,
    // fall back to ICMP echo.
    if is_root() {
        let icmp = tokio::task::spawn_blocking(move || net::icmp_echo(ip, timeout)).await;
        if let Ok(Ok(Some(latency))) = icmp {
            return DiscoveryResult {
                up: true,
                latency: Some(latency),
                reason: "echo-reply".to_string(),
            };
        }
    }

    DiscoveryResult {
        up: false,
        latency: None,
        reason: "no-response".to_string(),
    }
}

pub async fn discover_hosts(
    targets: &[Ipv4Addr],
    config: &Config,
) -> Result<Vec<(Ipv4Addr, DiscoveryResult)>> {
    // Local-subnet hosts are discovered with ARP first when raw sockets are
    // available. That is faster and more reliable than TCP probes because it
    // works even for hosts that filter every TCP port.
    let arp = if config.arp_discovery {
        let mut timeout = config.connect_timeout.min(Duration::from_millis(500));
        if let Some(host_timeout) = config.host_timeout {
            timeout = timeout.min(host_timeout);
        }
        timeout = timeout.max(Duration::from_millis(50));
        let ips = targets.to_vec();
        tokio::task::spawn_blocking(move || net::arp_resolve(&ips, timeout))
            .await
            .unwrap_or_default()
    } else {
        net::ArpResult::default()
    };

    let results = futures::stream::iter(targets.iter().copied())
        .map(|ip| {
            let arp = &arp;
            async move {
                if arp.attempted.contains(&ip) {
                    let result = match arp.responded.get(&ip) {
                        Some(latency) => DiscoveryResult {
                            up: true,
                            latency: Some(*latency),
                            reason: "arp-response".to_string(),
                        },
                        None => DiscoveryResult {
                            up: false,
                            latency: None,
                            reason: "no-response".to_string(),
                        },
                    };
                    return (ip, result);
                }
                (ip, probe(ip, config).await)
            }
        })
        .buffer_unordered(config.concurrency.max(1))
        .collect::<Vec<_>>()
        .await;
    Ok(results)
}
