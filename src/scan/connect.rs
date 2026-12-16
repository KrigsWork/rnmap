use crate::config::Config;
use crate::model::{PortResult, PortState, Protocol};
use anyhow::Result;
use futures::stream::{self, StreamExt};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::net::TcpStream;

async fn scan_port(ip: Ipv4Addr, port: u16, config: &Config) -> (Ipv4Addr, PortResult) {
    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    let result = tokio::time::timeout(config.connect_timeout, TcpStream::connect(addr)).await;

    let (state, reason) = match result {
        Ok(Ok(stream)) => {
            // On loopback, a connect() to 127.0.0.1:P can succeed by connecting
            // to itself when the kernel picks source port P (TCP simultaneous
            // open). A real listener cannot share port P, so this is always a
            // false positive. Treat it as a closed port.
            let self_connect = stream
                .local_addr()
                .map(|local| local.ip() == IpAddr::V4(ip) && local.port() == port)
                .unwrap_or(false);
            drop(stream);
            if self_connect {
                (PortState::Closed, "self-connect")
            } else {
                (PortState::Open, "syn-ack")
            }
        }
        Ok(Err(err)) => match err.kind() {
            ErrorKind::ConnectionRefused => (PortState::Closed, "conn-refused"),
            ErrorKind::TimedOut => (PortState::Filtered, "no-response"),
            ErrorKind::PermissionDenied => (PortState::Filtered, "filtered"),
            ErrorKind::HostUnreachable => (PortState::Filtered, "host-unreachable"),
            ErrorKind::NetworkUnreachable => (PortState::Filtered, "net-unreachable"),
            ErrorKind::AddrNotAvailable => (PortState::Filtered, "filtered"),
            _ => (PortState::Filtered, "filtered"),
        },
        Err(_) => (PortState::Filtered, "no-response"),
    };

    if !config.scan_delay.is_zero() {
        tokio::time::sleep(config.scan_delay).await;
    }

    (
        ip,
        PortResult {
            port,
            protocol: Protocol::Tcp,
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
    let results: Vec<(Ipv4Addr, PortResult)> = stream::iter(hosts.iter().copied())
        .flat_map(move |ip| {
            let ports = ports.to_vec();
            stream::iter(ports).map(move |port| scan_port(ip, port, config))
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
