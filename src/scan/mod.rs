pub mod connect;
pub mod syn;
pub mod udp;

use crate::config::{Config, ScanType};
use crate::discovery::{self, DiscoveryResult};
use crate::model::{HostResult, PortResult, PortState, Protocol, ScanReport, ServiceInfo};
use crate::ports;
use crate::service;
use crate::target;
use crate::util;
use anyhow::{Result, bail};
use futures::stream::StreamExt;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::SystemTime;

pub async fn run(config: &Config) -> Result<ScanReport> {
    let started = SystemTime::now();
    let mut targets = target::resolve_targets(&config.targets, &config.exclude).await?;
    if config.randomize_hosts {
        util::shuffle(&mut targets);
    }
    let target_ips: Vec<Ipv4Addr> = targets.iter().map(|t| t.ip).collect();
    let hostname_map: HashMap<Ipv4Addr, Option<String>> =
        targets.iter().map(|t| (t.ip, t.hostname.clone())).collect();

    let protocol = match config.scan_type {
        ScanType::Udp => Protocol::Udp,
        _ => Protocol::Tcp,
    };
    let ports_list: Vec<u16> = if config.scan_type == ScanType::Ping {
        Vec::new()
    } else {
        config.ports.ports_for(protocol).to_vec()
    };
    if config.scan_type != ScanType::Ping && ports_list.is_empty() {
        bail!("no ports to scan");
    }

    // Host discovery -----------------------------------------------------
    let discovery_map: HashMap<Ipv4Addr, DiscoveryResult> =
        if config.scan_type == ScanType::Ping || !config.skip_discovery {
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

    if config.scan_type != ScanType::Ping && !up_hosts.is_empty() {
        match config.scan_type {
            ScanType::Connect => {
                port_map = connect::scan_hosts(&up_hosts, &ports_list, config).await?;
            }
            ScanType::Udp => {
                port_map = udp::scan_hosts(&up_hosts, &ports_list, config).await?;
            }
            ScanType::Syn | ScanType::Fin | ScanType::Null | ScanType::Xmas | ScanType::Ack => {
                let kind = match config.scan_type {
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
                port_map = tokio::task::spawn_blocking(move || {
                    syn::scan_hosts(kind, &hosts, &ports, &config)
                })
                .await
                .map_err(|e| anyhow::anyhow!("raw TCP scanner task failed: {e}"))??;
            }
            ScanType::Ping => {}
        }
    }

    // Service/version detection and built-in safe checks -----------------
    if config.version_intensity > 0 && config.scan_type != ScanType::Ping && !port_map.is_empty() {
        let mut open: Vec<(Ipv4Addr, u16, Option<String>)> = Vec::new();
        for (ip, ports) in &port_map {
            for port in ports {
                if port.state == PortState::Open && port.protocol == Protocol::Tcp {
                    open.push((*ip, port.port, hostname_map.get(ip).cloned().flatten()));
                }
            }
        }

        let detections: Vec<(Ipv4Addr, u16, Option<ServiceInfo>)> = futures::stream::iter(open)
            .map(|(ip, port, hostname)| async move {
                (
                    ip,
                    port,
                    service::detect(ip, port, hostname.as_deref(), config).await,
                )
            })
            .buffer_unordered(64)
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
                if port.state != PortState::Open {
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
        ports.sort_by_key(|p| p.port);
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
        if config.scan_type != ScanType::Ping
            && let Some(ports) = port_map.remove(&ip)
        {
            host.ports = ports;
        }
        hosts.push(host);
    }

    let finished = SystemTime::now();
    Ok(ScanReport {
        args: config.args.clone(),
        started,
        finished,
        scan_type: config.scan_type.as_str().to_string(),
        protocol,
        ports_count: ports_list.len(),
        services: util::format_port_ranges(&ports_list),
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
