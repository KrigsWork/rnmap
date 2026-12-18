pub mod connect;
pub mod syn;
pub mod udp;

use crate::config::{Config, ScanType};
use crate::discovery::{self, DiscoveryResult};
use crate::model::{
    HostResult, PortResult, PortState, Protocol, ScanInfo, ScanReport, ServiceInfo,
};
use crate::ports;
use crate::service;
use crate::target;
use crate::util;
use anyhow::{Result, bail};
use futures::stream::StreamExt;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant, SystemTime};

/// Simple async global pacer used by connect-based scanners for --scan-delay.
pub(crate) struct Pacer {
    next: tokio::sync::Mutex<Instant>,
    delay: Duration,
}

impl Pacer {
    pub(crate) fn new(delay: Duration) -> Self {
        Self {
            next: tokio::sync::Mutex::new(Instant::now()),
            delay,
        }
    }

    pub(crate) async fn wait(&self) {
        if self.delay.is_zero() {
            return;
        }
        let slot = {
            let mut next = self.next.lock().await;
            let now = Instant::now();
            let slot = if *next > now { *next } else { now };
            *next = slot + self.delay;
            slot
        };
        let wait = slot.saturating_duration_since(Instant::now());
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }
}

fn merge_port_maps(
    dest: &mut HashMap<Ipv4Addr, Vec<PortResult>>,
    src: HashMap<Ipv4Addr, Vec<PortResult>>,
) {
    for (ip, mut ports) in src {
        dest.entry(ip).or_default().append(&mut ports);
    }
}

pub async fn run(config: &Config) -> Result<ScanReport> {
    let started = SystemTime::now();
    let mut targets = target::resolve_targets(&config.targets, &config.exclude).await?;
    if config.randomize_hosts {
        util::shuffle(&mut targets);
    }
    let target_ips: Vec<Ipv4Addr> = targets.iter().map(|t| t.ip).collect();
    let hostname_map: HashMap<Ipv4Addr, Option<String>> =
        targets.iter().map(|t| (t.ip, t.hostname.clone())).collect();

    let ping_only = config.scan_types.iter().all(|t| *t == ScanType::Ping);
    let protocols: Vec<Protocol> = config.protocols();
    if !ping_only
        && protocols
            .iter()
            .all(|protocol| config.ports.ports_for(*protocol).is_empty())
    {
        bail!("no ports to scan for the selected scan type(s)");
    }

    // Host discovery -----------------------------------------------------
    let discovery_map: HashMap<Ipv4Addr, DiscoveryResult> = if ping_only || !config.skip_discovery {
        discovery::discover_hosts(&target_ips, config)
            .await?
            .into_iter()
            .collect()
    } else {
        target_ips
            .iter()
            .map(|ip| {
                (
                    *ip,
                    DiscoveryResult {
                        up: true,
                        latency: None,
                        reason: "user-set".to_string(),
                    },
                )
            })
            .collect()
    };

    let up_hosts: Vec<Ipv4Addr> = target_ips
        .iter()
        .copied()
        .filter(|ip| discovery_map.get(ip).is_some_and(|d| d.up))
        .collect();

    // Port scanning ------------------------------------------------------
    let mut port_map: HashMap<Ipv4Addr, Vec<PortResult>> = HashMap::new();

    if !ping_only && !up_hosts.is_empty() {
        for scan_type in &config.scan_types {
            let protocol = match scan_type.protocol() {
                Some(protocol) => protocol,
                None => continue,
            };
            let ports_list = config.ports.ports_for(protocol).to_vec();
            if ports_list.is_empty() {
                eprintln!(
                    "[!] no {} ports selected; skipping {} scan",
                    protocol.as_str(),
                    scan_type.as_str()
                );
                continue;
            }

            let partial = match scan_type {
                ScanType::Connect => connect::scan_hosts(&up_hosts, &ports_list, config).await?,
                ScanType::Udp => udp::scan_hosts(&up_hosts, &ports_list, config).await?,
                ScanType::Syn | ScanType::Fin | ScanType::Null | ScanType::Xmas | ScanType::Ack => {
                    let kind = match scan_type {
                        ScanType::Syn => syn::RawScanKind::Syn,
                        ScanType::Fin => syn::RawScanKind::Fin,
                        ScanType::Null => syn::RawScanKind::Null,
                        ScanType::Xmas => syn::RawScanKind::Xmas,
                        ScanType::Ack => syn::RawScanKind::Ack,
                        _ => unreachable!(),
                    };
                    let hosts = up_hosts.clone();
                    let ports = ports_list.clone();
                    let config = config.clone();
                    tokio::task::spawn_blocking(move || {
                        syn::scan_hosts(kind, &hosts, &ports, &config)
                    })
                    .await
                    .map_err(|e| anyhow::anyhow!("raw TCP scanner task failed: {e}"))??
                }
                ScanType::Ping => HashMap::new(),
            };
            merge_port_maps(&mut port_map, partial);
        }
    }

    // Service/version detection and built-in safe checks -----------------
    if config.version_intensity > 0 && !ping_only && !port_map.is_empty() {
        let mut open: Vec<(Ipv4Addr, u16, Option<String>)> = Vec::new();
        for (ip, ports) in &port_map {
            for port in ports {
                if port.state == PortState::Open && port.protocol == Protocol::Tcp {
                    open.push((*ip, port.port, hostname_map.get(ip).cloned().flatten()));
                }
            }
        }
        open.sort();

        let service_concurrency = (config.concurrency / 8).clamp(32, 256);
        let detections: Vec<(Ipv4Addr, u16, Option<ServiceInfo>)> = futures::stream::iter(open)
            .map(|(ip, port, hostname)| async move {
                (
                    ip,
                    port,
                    service::detect(ip, port, hostname.as_deref(), config).await,
                )
            })
            .buffer_unordered(service_concurrency)
            .collect()
            .await;

        let mut by_key: HashMap<(Ipv4Addr, u16), ServiceInfo> = HashMap::new();
        for (ip, port, info) in detections {
            if let Some(info) = info {
                by_key.insert((ip, port), info);
            }
        }

        for (ip, ports) in port_map.iter_mut() {
            for port in ports.iter_mut() {
                if port.state != PortState::Open || port.protocol != Protocol::Tcp {
                    continue;
                }
                if let Some(info) = by_key.remove(&(*ip, port.port)) {
                    port.service = Some(info);
                } else if port.service.is_none() {
                    port.service = default_service(port.port, port.protocol);
                }
            }
        }
    }

    // Fill table-based service names for every port (open and closed), just
    // like nmap does when --service is not used.
    for ports in port_map.values_mut() {
        for port in ports.iter_mut() {
            if port.service.is_none() {
                port.service = default_service(port.port, port.protocol);
            }
        }
        ports.sort_by_key(|p| {
            (
                p.port,
                match p.protocol {
                    Protocol::Tcp => 0u8,
                    Protocol::Udp => 1u8,
                },
            )
        });
    }

    // Assemble host results ---------------------------------------------
    let mut hosts = Vec::with_capacity(targets.len());
    for target in &targets {
        let ip = target.ip;
        let disc = discovery_map.get(&ip);
        let is_up = disc.is_some_and(|d| d.up);
        if !is_up {
            let mut host = HostResult::down(ip);
            host.hostname = target.hostname.clone();
            host.other_addresses = target.other_addresses.clone();
            hosts.push(host);
            continue;
        }
        let latency = disc.and_then(|d| d.latency);
        let reason = disc
            .map(|d| d.reason.clone())
            .unwrap_or_else(|| "user-set".to_string());
        let mut host = HostResult::up(ip, latency, reason);
        host.hostname = target.hostname.clone();
        host.other_addresses = target.other_addresses.clone();
        if !ping_only && let Some(ports) = port_map.remove(&ip) {
            host.ports = ports;
        }
        hosts.push(host);
    }

    let mut scans = Vec::new();
    for scan_type in &config.scan_types {
        let (protocol, ports_list): (Protocol, &[u16]) = match scan_type {
            ScanType::Ping => (Protocol::Tcp, &[]),
            ScanType::Udp => (Protocol::Udp, &config.ports.udp),
            _ => (Protocol::Tcp, &config.ports.tcp),
        };
        scans.push(ScanInfo {
            scan_type: scan_type.as_str().to_string(),
            protocol,
            ports_count: ports_list.len(),
            services: util::format_port_ranges(ports_list),
        });
    }

    let finished = SystemTime::now();
    Ok(ScanReport {
        args: config.args.clone(),
        started,
        finished,
        scans,
        hosts,
    })
}

fn default_service(port: u16, protocol: Protocol) -> Option<ServiceInfo> {
    let name = ports::service_name(port, protocol)?;
    Some(ServiceInfo {
        name,
        ..Default::default()
    })
}
