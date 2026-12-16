use crate::config::ScanType;
use crate::model::Protocol;
use anyhow::{Context, Result, bail};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

#[derive(Debug, Clone, Default)]
pub struct PortSpec {
    pub tcp: Vec<u16>,
    pub udp: Vec<u16>,
}

impl PortSpec {
    pub fn is_empty(&self) -> bool {
        self.tcp.is_empty() && self.udp.is_empty()
    }

    pub fn ports_for(&self, protocol: Protocol) -> &[u16] {
        match protocol {
            Protocol::Tcp => &self.tcp,
            Protocol::Udp => &self.udp,
        }
    }
}

const TOP_TCP_100: &[u16] = &[
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143,
    144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646,
    873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000,
    2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190,
    5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443,
    8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157,
];

const TOP_UDP_100: &[u16] = &[
    7, 9, 13, 17, 19, 37, 53, 67, 68, 69, 80, 88, 111, 120, 123, 135, 136, 137, 138, 139, 158, 161,
    162, 177, 389, 407, 427, 443, 445, 464, 500, 514, 515, 517, 518, 520, 523, 524, 525, 526, 546,
    547, 554, 563, 623, 631, 636, 664, 674, 683, 684, 685, 686, 687, 688, 690, 694, 695, 698, 699,
    700, 701, 702, 706, 711, 712, 714, 720, 722, 726, 727, 728, 729, 731, 741, 742, 744, 747, 748,
    749, 750, 751, 752, 753, 754, 758, 759, 760, 761, 762, 763, 764, 765, 766, 767, 768, 769, 770,
    771, 772, 773, 774, 775,
];

fn services_path() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("RNMAP_SERVICES") {
        return Some(PathBuf::from(path));
    }
    for path in [
        "/usr/share/nmap/nmap-services",
        "/usr/local/share/nmap/nmap-services",
    ] {
        let p = PathBuf::from(path);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

fn parse_service_line(line: &str) -> Option<(String, u16, Protocol, f64)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut fields = line.split_whitespace();
    let name = fields.next()?.to_string();
    let port_proto = fields.next()?;
    let freq: f64 = fields.next().and_then(|v| v.parse().ok()).unwrap_or(0.0);
    let (port, proto) = port_proto.split_once('/')?;
    let port: u16 = port.parse().ok()?;
    let protocol = match proto {
        "tcp" => Protocol::Tcp,
        "udp" => Protocol::Udp,
        _ => return None,
    };
    Some((name, port, protocol, freq))
}

fn top_ports_from_services(protocol: Protocol, n: usize) -> Vec<u16> {
    let Some(path) = services_path() else {
        return Vec::new();
    };
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };

    let mut entries: Vec<(u16, f64)> = content
        .lines()
        .filter_map(parse_service_line)
        .filter(|(_, _, p, _)| *p == protocol)
        .map(|(_, port, _, freq)| (port, freq))
        .collect();
    entries.sort_by(|a, b| b.1.total_cmp(&a.1));
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(n);
    for (port, _) in entries {
        if seen.insert(port) {
            out.push(port);
            if out.len() >= n {
                break;
            }
        }
    }
    out
}

fn embedded_top_ports(protocol: Protocol, n: usize) -> Vec<u16> {
    let list = match protocol {
        Protocol::Tcp => TOP_TCP_100,
        Protocol::Udp => TOP_UDP_100,
    };
    list.iter().copied().take(n).collect()
}

pub fn top_ports(protocol: Protocol, n: usize) -> Vec<u16> {
    let mut ports = top_ports_from_services(protocol, n);
    if ports.is_empty() {
        ports = embedded_top_ports(protocol, n);
    }
    ports
}

fn parse_port_number(s: &str) -> Result<u16> {
    let port: u32 = s
        .parse()
        .with_context(|| format!("invalid port number: {s:?}"))?;
    if port == 0 || port > 65535 {
        bail!("port out of range: {port}");
    }
    Ok(port as u16)
}

fn add_range(
    token: &str,
    protocol: Protocol,
    tcp: &mut BTreeSet<u16>,
    udp: &mut BTreeSet<u16>,
) -> Result<()> {
    let token = token.trim();
    if token.is_empty() {
        return Ok(());
    }

    let ports: Vec<u16> = if token == "-" {
        (1..=65535).collect()
    } else if let Some((start, end)) = token.split_once('-') {
        let start = parse_port_number(start.trim())?;
        let end = parse_port_number(end.trim())?;
        if start > end {
            bail!("invalid port range: {token}");
        }
        (start..=end).collect()
    } else {
        vec![parse_port_number(token)?]
    };

    let target = match protocol {
        Protocol::Tcp => tcp,
        Protocol::Udp => udp,
    };
    target.extend(ports);
    Ok(())
}

pub fn parse_ports(input: &str, default_protocol: Protocol) -> Result<PortSpec> {
    let mut tcp = BTreeSet::new();
    let mut udp = BTreeSet::new();
    let mut current = default_protocol;

    for raw in input.split(',') {
        let mut token = raw.trim();
        if token.is_empty() {
            continue;
        }

        if let Some(rest) = token.strip_prefix("T:") {
            current = Protocol::Tcp;
            token = rest.trim();
        } else if let Some(rest) = token.strip_prefix("U:") {
            current = Protocol::Udp;
            token = rest.trim();
        } else if let Some(rest) = token.strip_prefix("S:") {
            bail!("SCTP port specification is not supported: {rest}");
        } else if let Some(rest) = token.strip_prefix("P:") {
            bail!("IP protocol scan is not supported: {rest}");
        }

        add_range(token, current, &mut tcp, &mut udp)?;
    }

    Ok(PortSpec {
        tcp: tcp.into_iter().collect(),
        udp: udp.into_iter().collect(),
    })
}

fn remove_ports(spec: &mut PortSpec, excluded: &PortSpec) {
    let tcp: BTreeSet<u16> = excluded.tcp.iter().copied().collect();
    let udp: BTreeSet<u16> = excluded.udp.iter().copied().collect();
    spec.tcp.retain(|p| !tcp.contains(p));
    spec.udp.retain(|p| !udp.contains(p));
}

pub fn resolve(
    input: Option<&str>,
    exclude: Option<&str>,
    scan_type: ScanType,
    fast: bool,
    top_n: Option<usize>,
) -> Result<PortSpec> {
    let default_protocol = match scan_type {
        ScanType::Udp => Protocol::Udp,
        _ => Protocol::Tcp,
    };

    let mut spec = if let Some(input) = input {
        parse_ports(input, default_protocol)?
    } else {
        let n = if fast { 100 } else { top_n.unwrap_or(1000) };
        if n == 0 {
            bail!("--top-ports must be greater than zero");
        }
        let ports = top_ports(default_protocol, n);
        match default_protocol {
            Protocol::Tcp => PortSpec {
                tcp: ports,
                udp: Vec::new(),
            },
            Protocol::Udp => PortSpec {
                tcp: Vec::new(),
                udp: ports,
            },
        }
    };

    if let Some(exclude) = exclude {
        let excluded = parse_ports(exclude, default_protocol)?;
        remove_ports(&mut spec, &excluded);
    }

    // A single scan type only consumes one protocol.
    match scan_type {
        ScanType::Udp => spec.tcp.clear(),
        ScanType::Syn
        | ScanType::Connect
        | ScanType::Fin
        | ScanType::Null
        | ScanType::Xmas
        | ScanType::Ack
        | ScanType::Ping => spec.udp.clear(),
    }

    spec.tcp.sort_unstable();
    spec.tcp.dedup();
    spec.udp.sort_unstable();
    spec.udp.dedup();
    Ok(spec)
}

pub fn service_name(port: u16, protocol: Protocol) -> Option<String> {
    static NAMES: OnceLock<HashMap<(u16, Protocol), String>> = OnceLock::new();
    let names = NAMES.get_or_init(|| {
        let mut map = HashMap::new();
        if let Some(path) = services_path()
            && let Ok(content) = fs::read_to_string(path)
        {
            for line in content.lines() {
                if let Some((name, p, proto, _)) = parse_service_line(line) {
                    map.entry((p, proto)).or_insert(name);
                }
            }
        }
        for (port, name) in [
            (21, "ftp"),
            (22, "ssh"),
            (23, "telnet"),
            (25, "smtp"),
            (53, "domain"),
            (80, "http"),
            (110, "pop3"),
            (111, "rpcbind"),
            (135, "msrpc"),
            (139, "netbios-ssn"),
            (143, "imap"),
            (443, "https"),
            (445, "microsoft-ds"),
            (993, "imaps"),
            (995, "pop3s"),
            (1433, "ms-sql-s"),
            (3306, "mysql"),
            (3389, "ms-wbt-server"),
            (5432, "postgresql"),
            (5900, "vnc"),
            (6379, "redis"),
            (8080, "http-proxy"),
            (8443, "https-alt"),
            (11211, "memcache"),
            (27017, "mongodb"),
        ] {
            map.entry((port, Protocol::Tcp))
                .or_insert_with(|| name.to_string());
        }
        map
    });
    names.get(&(port, protocol)).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_simple() {
        let spec = parse_ports("22,80,443", Protocol::Tcp).unwrap();
        assert_eq!(spec.tcp, vec![22, 80, 443]);
        assert!(spec.udp.is_empty());
    }

    #[test]
    fn parse_range_and_protocols() {
        let spec = parse_ports("T:22-24,U:53", Protocol::Tcp).unwrap();
        assert_eq!(spec.tcp, vec![22, 23, 24]);
        assert_eq!(spec.udp, vec![53]);
    }

    #[test]
    fn parse_all() {
        let spec = parse_ports("-", Protocol::Tcp).unwrap();
        assert_eq!(spec.tcp.len(), 65535);
    }

    #[test]
    fn parse_bad() {
        assert!(parse_ports("0", Protocol::Tcp).is_err());
        assert!(parse_ports("70000", Protocol::Tcp).is_err());
        assert!(parse_ports("5-3", Protocol::Tcp).is_err());
    }

    #[test]
    fn filters_by_scan_type() {
        let spec = resolve(Some("T:22,U:53"), None, ScanType::Connect, false, None).unwrap();
        assert_eq!(spec.tcp, vec![22]);
        assert!(spec.udp.is_empty());
    }

    #[test]
    fn excludes() {
        let spec = resolve(
            Some("22,80,443"),
            Some("80"),
            ScanType::Connect,
            false,
            None,
        )
        .unwrap();
        assert_eq!(spec.tcp, vec![22, 443]);
    }
}
