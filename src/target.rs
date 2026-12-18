use anyhow::{Context, Result, bail};
use futures::StreamExt;
use futures::stream;
use ipnet::Ipv4Net;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::str::FromStr;

/// Upper bound for a single invocation. Keeps accidental `/0` scans from
/// exhausting memory before the packet engine can stream them.
const MAX_TARGETS: u64 = 1_000_000;

fn count_to_end(start: u32, end: u32) -> Result<u64> {
    if start > end {
        bail!("invalid address range: start is greater than end");
    }
    let count = (end as u64) - (start as u64) + 1;
    if count > MAX_TARGETS {
        bail!(
            "target range expands to {count} addresses, which exceeds the current limit of {MAX_TARGETS}. \
             Split the scan into smaller ranges."
        );
    }
    Ok(count)
}

fn expand_cidr(spec: &str) -> Result<Vec<Ipv4Addr>> {
    let net = Ipv4Net::from_str(spec).with_context(|| format!("invalid CIDR: {spec}"))?;
    let network = u32::from(net.network());
    let broadcast = u32::from(net.broadcast());

    // For ordinary subnets, skip network and broadcast addresses.
    let (start, end) = if net.prefix_len() <= 30 {
        (network.saturating_add(1), broadcast.saturating_sub(1))
    } else {
        (network, broadcast)
    };

    count_to_end(start, end)?;
    Ok((start..=end).map(Ipv4Addr::from).collect())
}

fn expand_range(spec: &str) -> Result<Vec<Ipv4Addr>> {
    let (left, right) = spec
        .split_once('-')
        .ok_or_else(|| anyhow::anyhow!("invalid range: {spec}"))?;
    let left = left.trim();
    let right = right.trim();

    if right.contains('.') {
        let start =
            Ipv4Addr::from_str(left).with_context(|| format!("invalid range start: {left}"))?;
        let end =
            Ipv4Addr::from_str(right).with_context(|| format!("invalid range end: {right}"))?;
        let start_u = u32::from(start);
        let end_u = u32::from(end);
        count_to_end(start_u, end_u)?;
        return Ok((start_u..=end_u).map(Ipv4Addr::from).collect());
    }

    let base = Ipv4Addr::from_str(left).with_context(|| format!("invalid range start: {left}"))?;
    let octets = base.octets();
    let start: u16 = octets[3] as u16;
    let end: u16 = right
        .parse()
        .with_context(|| format!("invalid range end: {right}"))?;
    if end > 255 {
        bail!("last octet out of range in {spec}");
    }
    if start > end {
        bail!("invalid range: {spec}");
    }
    count_to_end(start as u32, end as u32)?;

    Ok((start..=end)
        .map(|last| Ipv4Addr::new(octets[0], octets[1], octets[2], last as u8))
        .collect())
}

/// Expand nmap's comma shorthand: `192.168.1.1,3,5-7`.
fn expand_comma_list(spec: &str) -> Result<Vec<Ipv4Addr>> {
    let mut parts = spec.split(',');
    let first = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("empty target list"))?
        .trim();
    let base = Ipv4Addr::from_str(first).with_context(|| {
        format!("comma-separated targets must start with an IPv4 address: {first}")
    })?;
    let octets = base.octets();
    let mut out = vec![base];

    for part in parts {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((start, end)) = part.split_once('-') {
            let start: u16 = start
                .parse()
                .with_context(|| format!("invalid last-octet range: {part}"))?;
            let end: u16 = end
                .parse()
                .with_context(|| format!("invalid last-octet range: {part}"))?;
            if start > end || end > 255 {
                bail!("invalid last-octet range: {part}");
            }
            for last in start..=end {
                out.push(Ipv4Addr::new(octets[0], octets[1], octets[2], last as u8));
            }
        } else {
            let last: u16 = part
                .parse()
                .with_context(|| format!("invalid last octet: {part}"))?;
            if last > 255 {
                bail!("last octet out of range: {part}");
            }
            out.push(Ipv4Addr::new(octets[0], octets[1], octets[2], last as u8));
        }
    }

    if out.len() as u64 > MAX_TARGETS {
        bail!("target list exceeds the current limit of {MAX_TARGETS} addresses");
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct Target {
    pub ip: Ipv4Addr,
    /// Hostname the user specified, if this target was resolved from a name.
    pub hostname: Option<String>,
    /// Other IPv4 addresses for the same hostname (not scanned by default,
    /// matching nmap's behavior).
    pub other_addresses: Vec<Ipv4Addr>,
}

impl Target {
    fn from_ip(ip: Ipv4Addr) -> Self {
        Self {
            ip,
            hostname: None,
            other_addresses: Vec::new(),
        }
    }
}

async fn expand_hostname_target(spec: &str) -> Result<Target> {
    let addrs = tokio::net::lookup_host((spec, 0))
        .await
        .with_context(|| format!("failed to resolve hostname: {spec}"))?;
    let mut ips: Vec<Ipv4Addr> = Vec::new();
    for addr in addrs {
        if let std::net::IpAddr::V4(v4) = addr.ip()
            && !ips.contains(&v4)
        {
            ips.push(v4);
        }
    }
    if ips.is_empty() {
        bail!("hostname {spec} did not resolve to an IPv4 address");
    }
    let ip = ips.remove(0);
    Ok(Target {
        ip,
        hostname: Some(spec.to_string()),
        other_addresses: ips,
    })
}

async fn resolve_input(spec: &str) -> Result<Vec<Target>> {
    let spec = spec.trim();
    if spec.is_empty() {
        bail!("empty target");
    }

    if spec.contains('/') {
        return Ok(expand_cidr(spec)?
            .into_iter()
            .map(Target::from_ip)
            .collect());
    }

    if spec.contains(',') {
        return Ok(expand_comma_list(spec)?
            .into_iter()
            .map(Target::from_ip)
            .collect());
    }

    if spec.contains('-') {
        // Try a range first; hostnames may legitimately contain '-'.
        if let Ok(ips) = expand_range(spec) {
            return Ok(ips.into_iter().map(Target::from_ip).collect());
        }
    }

    if let Ok(ip) = Ipv4Addr::from_str(spec) {
        return Ok(vec![Target::from_ip(ip)]);
    }

    Ok(vec![expand_hostname_target(spec).await?])
}

const DNS_LOOKUP_CONCURRENCY: usize = 32;

pub async fn resolve_targets(inputs: &[String], excludes: &[String]) -> Result<Vec<Target>> {
    let mut excluded = BTreeSet::new();
    let exclude_lists: Vec<Result<Vec<Target>>> = stream::iter(excludes.iter().cloned())
        .map(|spec| async move {
            resolve_input(&spec)
                .await
                .with_context(|| format!("invalid exclude target: {spec}"))
        })
        .buffered(DNS_LOOKUP_CONCURRENCY)
        .collect()
        .await;
    for result in exclude_lists {
        for target in result? {
            excluded.insert(target.ip);
            excluded.extend(target.other_addresses);
        }
    }

    let input_lists: Vec<Result<Vec<Target>>> = stream::iter(inputs.iter().cloned())
        .map(|spec| async move {
            resolve_input(&spec)
                .await
                .with_context(|| format!("invalid target: {spec}"))
        })
        .buffered(DNS_LOOKUP_CONCURRENCY)
        .collect()
        .await;

    let mut targets: Vec<Target> = Vec::new();
    let mut seen = BTreeSet::new();
    for result in input_lists {
        for mut target in result? {
            target.other_addresses.retain(|ip| !excluded.contains(ip));
            if excluded.contains(&target.ip) {
                continue;
            }
            if seen.insert(target.ip) {
                targets.push(target);
            }
        }
        if targets.len() as u64 > MAX_TARGETS {
            bail!("target list exceeds the current limit of {MAX_TARGETS} addresses");
        }
    }

    if targets.is_empty() {
        bail!("no targets left after applying --exclude");
    }

    Ok(targets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_slash_30() {
        let ips = expand_cidr("192.168.1.0/30").unwrap();
        assert_eq!(
            ips,
            vec![Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(192, 168, 1, 2)]
        );
    }

    #[test]
    fn cidr_slash_32() {
        let ips = expand_cidr("192.168.1.7/32").unwrap();
        assert_eq!(ips, vec![Ipv4Addr::new(192, 168, 1, 7)]);
    }

    #[test]
    fn short_range() {
        let ips = expand_range("192.168.1.10-12").unwrap();
        assert_eq!(
            ips,
            vec![
                Ipv4Addr::new(192, 168, 1, 10),
                Ipv4Addr::new(192, 168, 1, 11),
                Ipv4Addr::new(192, 168, 1, 12)
            ]
        );
    }

    #[test]
    fn full_range() {
        let ips = expand_range("10.0.0.1-10.0.0.3").unwrap();
        assert_eq!(ips.len(), 3);
    }

    #[test]
    fn comma_list() {
        let ips = expand_comma_list("192.168.1.1,3-4").unwrap();
        assert_eq!(
            ips,
            vec![
                Ipv4Addr::new(192, 168, 1, 1),
                Ipv4Addr::new(192, 168, 1, 3),
                Ipv4Addr::new(192, 168, 1, 4)
            ]
        );
    }
}
