use crate::config::Config;
use crate::model::{PortResult, PortState, Protocol};
use anyhow::Result;
use futures::stream::{self, StreamExt};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::net::UdpSocket;

use super::Pacer;

fn dns_query(name: &str, qtype: u16, qclass: u16) -> Vec<u8> {
    let mut packet = Vec::with_capacity(64);
    packet.extend_from_slice(&[
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    for label in name.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&qclass.to_be_bytes());
    packet
}

fn udp_payload(port: u16) -> Vec<u8> {
    match port {
        53 => dns_query("version.bind", 16, 3), // CH TXT
        123 => {
            let mut ntp = vec![0u8; 48];
            ntp[0] = 0x1b; // client mode, version 3
            ntp
        }
        1900 => b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n".to_vec(),
        5353 => dns_query("_services._dns-sd._udp.local", 12, 1), // PTR
        _ => Vec::new(),
    }
}

async fn scan_port(
    ip: Ipv4Addr,
    port: u16,
    config: &Config,
    pacer: &Pacer,
) -> (Ipv4Addr, PortResult) {
    pacer.wait().await;
    let bind = if ip.is_loopback() {
        "127.0.0.1:0"
    } else {
        "0.0.0.0:0"
    };

    let socket = match UdpSocket::bind(bind).await {
        Ok(socket) => socket,
        Err(_) => {
            return (
                ip,
                PortResult {
                    port,
                    protocol: Protocol::Udp,
                    state: PortState::Filtered,
                    reason: "local-error".to_string(),
                    service: None,
                },
            );
        }
    };

    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    if socket.connect(addr).await.is_err() {
        return (
            ip,
            PortResult {
                port,
                protocol: Protocol::Udp,
                state: PortState::Filtered,
                reason: "unreachable".to_string(),
                service: None,
            },
        );
    }

    let payload = udp_payload(port);
    if socket.send(&payload).await.is_err() {
        return (
            ip,
            PortResult {
                port,
                protocol: Protocol::Udp,
                state: PortState::Filtered,
                reason: "send-error".to_string(),
                service: None,
            },
        );
    }

    let mut buf = [0u8; 4096];
    let (state, reason) =
        match tokio::time::timeout(config.connect_timeout, socket.recv(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => (PortState::Open, "udp-response"),
            Ok(Ok(_)) => (PortState::Open, "udp-response"),
            Ok(Err(err)) if err.kind() == ErrorKind::ConnectionRefused => {
                (PortState::Closed, "port-unreachable")
            }
            Ok(Err(_)) => (PortState::Filtered, "filtered"),
            Err(_) => (PortState::OpenFiltered, "no-response"),
        };

    (
        ip,
        PortResult {
            port,
            protocol: Protocol::Udp,
            state,
            reason: reason.to_string(),
            service: None,
        },
    )
}

pub async fn scan_hosts(
    hosts: &[Ipv4Addr],
    ports: &[u16],
    config: &Config,
) -> Result<HashMap<Ipv4Addr, Vec<PortResult>>> {
    let pacer = Arc::new(Pacer::new(config.scan_delay));
    let pacer_ref = &pacer;
    let results: Vec<(Ipv4Addr, PortResult)> = stream::iter(hosts.iter().copied())
        .flat_map(move |ip| stream::iter(ports.iter().copied().map(move |port| (ip, port))))
        .map(move |(ip, port)| async move {
            let (ip, result) = scan_port(ip, port, config, pacer_ref).await;
            (ip, result)
        })
        .buffer_unordered(config.concurrency.max(1))
        .collect()
        .await;

    let mut map: HashMap<Ipv4Addr, Vec<PortResult>> = HashMap::new();
    for (ip, result) in results {
        map.entry(ip).or_default().push(result);
    }
    for ports in map.values_mut() {
        ports.sort_by_key(|p| p.port);
    }
    Ok(map)
}
