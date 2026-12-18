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
    7, 9, 17, 19, 49, 53, 67, 68, 69, 80, 88, 111, 120, 123, 135, 136, 137, 138, 139, 158, 161,
    162, 177, 427, 443, 445, 497, 500, 514, 515, 518, 520, 593, 623, 626, 631, 996, 997, 998, 999,
    1022, 1023, 1025, 1026, 1027, 1028, 1029, 1030, 1433, 1434, 1645, 1646, 1701, 1718, 1719, 1812,
    1813, 1900, 2000, 2048, 2049, 2222, 2223, 3283, 3456, 3703, 4444, 4500, 5000, 5060, 5353, 5632,
    9200, 10000, 17185, 20031, 30718, 31337, 32768, 32769, 32771, 32815, 33281, 49152, 49153,
    49154, 49156, 49181, 49182, 49186, 49188, 49190, 49191, 49192, 49193, 49194, 49200, 49201,
    49211, 65024,
];

const EMBEDDED_SERVICES: &[(u16, Protocol, &str)] = &[
    (21, Protocol::Tcp, "ftp"),
    (22, Protocol::Tcp, "ssh"),
    (23, Protocol::Tcp, "telnet"),
    (25, Protocol::Tcp, "smtp"),
    (53, Protocol::Tcp, "domain"),
    (53, Protocol::Udp, "domain"),
    (67, Protocol::Udp, "bootps"),
    (68, Protocol::Udp, "bootpc"),
    (69, Protocol::Udp, "tftp"),
    (80, Protocol::Tcp, "http"),
    (80, Protocol::Udp, "http"),
    (110, Protocol::Tcp, "pop3"),
    (111, Protocol::Tcp, "rpcbind"),
    (123, Protocol::Udp, "ntp"),
    (135, Protocol::Tcp, "msrpc"),
    (137, Protocol::Udp, "netbios-ns"),
    (138, Protocol::Udp, "netbios-dgm"),
    (139, Protocol::Tcp, "netbios-ssn"),
    (143, Protocol::Tcp, "imap"),
    (161, Protocol::Udp, "snmp"),
    (443, Protocol::Tcp, "https"),
    (443, Protocol::Udp, "https"),
    (445, Protocol::Tcp, "microsoft-ds"),
    (465, Protocol::Tcp, "smtps"),
    (514, Protocol::Udp, "syslog"),
    (587, Protocol::Tcp, "submission"),
    (631, Protocol::Tcp, "ipp"),
    (636, Protocol::Tcp, "ldapssl"),
    (993, Protocol::Tcp, "imaps"),
    (995, Protocol::Tcp, "pop3s"),
    (1433, Protocol::Tcp, "ms-sql-s"),
    (1900, Protocol::Udp, "upnp"),
    (3306, Protocol::Tcp, "mysql"),
    (3389, Protocol::Tcp, "ms-wbt-server"),
    (4500, Protocol::Udp, "ipsec-nat-t"),
    (5000, Protocol::Tcp, "upnp"),
    (5353, Protocol::Udp, "mdns"),
    (5432, Protocol::Tcp, "postgresql"),
    (5900, Protocol::Tcp, "vnc"),
    (6379, Protocol::Tcp, "redis"),
    (8080, Protocol::Tcp, "http-proxy"),
    (8443, Protocol::Tcp, "https-alt"),
    (11211, Protocol::Tcp, "memcache"),
    (27017, Protocol::Tcp, "mongodb"),
];

#[derive(Debug, Clone)]
struct ServiceEntry {
    name: String,
    port: u16,
    protocol: Protocol,
    freq: f64,
}

struct ServicesDb {
    entries: Vec<ServiceEntry>,
    has_system_db: bool,
    by_port: HashMap<(u16, Protocol), String>,
    by_name: HashMap<String, Vec<(u16, Protocol)>>,
}

impl ServicesDb {
    fn load() -> Self {
        let mut entries = Vec::new();
        if let Some(path) = services_path()
            && let Ok(content) = fs::read_to_string(path)
        {
            for line in content.lines() {
                if let Some((name, port, protocol, freq)) = parse_service_line(line) {
                    entries.push(ServiceEntry {
                        name,
                        port,
                        protocol,
                        freq,
                    });
                }
            }
        }
        let has_system_db = !entries.is_empty();

        let mut by_port = HashMap::new();
        let mut by_name: HashMap<String, Vec<(u16, Protocol)>> = HashMap::new();
        for entry in &entries {
            by_port
                .entry((entry.port, entry.protocol))
                .or_insert_with(|| entry.name.clone());
            by_name
                .entry(entry.name.to_ascii_lowercase())
                .or_default()
                .push((entry.port, entry.protocol));
        }

        // Always provide a small built-in vocabulary, even when nmap's data
        // file is installed. Existing nmap-services entries take precedence.
        let mut embedded_by_port: HashMap<(u16, Protocol), String> = HashMap::new();
        for &(port, protocol, name) in EMBEDDED_SERVICES {
            embedded_by_port
                .entry((port, protocol))
                .or_insert_with(|| name.to_string());
            by_port
                .entry((port, protocol))
                .or_insert_with(|| name.to_string());
            let known = by_name
                .get(name)
                .is_some_and(|ports| ports.contains(&(port, protocol)));
            if !known {
                by_name
                    .entry(name.to_string())
                    .or_default()
                    .push((port, protocol));
            }
        }

        Self {
            entries,
            has_system_db,
            by_port,
            by_name,
        }
    }

    fn top_ports(&self, protocol: Protocol, n: usize) -> Vec<u16> {
        if !self.has_system_db {
            return embedded_top_ports(protocol, n);
        }
        let mut entries: Vec<(u16, f64)> = self
            .entries
            .iter()
            .filter(|entry| entry.protocol == protocol)
            .map(|entry| (entry.port, entry.freq))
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

    fn name_for(&self, port: u16, protocol: Protocol) -> Option<String> {
        self.by_port.get(&(port, protocol)).cloned()
    }

    fn ports_for_name(&self, name: &str) -> Option<&[(u16, Protocol)]> {
        self.by_name
            .get(&name.to_ascii_lowercase())
            .map(Vec::as_slice)
    }
}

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

fn services_db() -> &'static ServicesDb {
    static DB: OnceLock<ServicesDb> = OnceLock::new();
    DB.get_or_init(ServicesDb::load)
}

fn embedded_top_ports(protocol: Protocol, n: usize) -> Vec<u16> {
    let list = match protocol {
        Protocol::Tcp => TOP_TCP_100,
        Protocol::Udp => TOP_UDP_100,
    };
    list.iter().copied().take(n).collect()
}

pub fn top_ports(protocol: Protocol, n: usize) -> Vec<u16> {
    services_db().top_ports(protocol, n)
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

fn add_port_range(
    start: u16,
    end: u16,
    protocols: &[Protocol],
    tcp: &mut BTreeSet<u16>,
    udp: &mut BTreeSet<u16>,
) {
    for protocol in protocols {
        match protocol {
            Protocol::Tcp => tcp.extend(start..=end),
            Protocol::Udp => udp.extend(start..=end),
        }
    }
}

fn add_token(
    token: &str,
    protocols: &[Protocol],
    tcp: &mut BTreeSet<u16>,
    udp: &mut BTreeSet<u16>,
) -> Result<()> {
    let token = token.trim();
    if token.is_empty() {
        return Ok(());
    }

    if token == "-" {
        add_port_range(1, 65535, protocols, tcp, udp);
        return Ok(());
    }

    if let Ok(port) = parse_port_number(token) {
        add_port_range(port, port, protocols, tcp, udp);
        return Ok(());
    }

    if let Some((start, end)) = token.split_once('-') {
        let start_trimmed = start.trim();
        let end_trimmed = end.trim();
        if start_trimmed.chars().all(|c| c.is_ascii_digit())
            && end_trimmed.chars().all(|c| c.is_ascii_digit())
            && !start_trimmed.is_empty()
            && !end_trimmed.is_empty()
        {
            let start = parse_port_number(start_trimmed)?;
            let end = parse_port_number(end_trimmed)?;
            if start > end {
                bail!("invalid port range: {token}");
            }
            add_port_range(start, end, protocols, tcp, udp);
            return Ok(());
        }
    }

    // Not numeric: resolve an nmap service name such as `http`, `https`,
    // `domain`, `ms-wbt-server`, etc.
    let Some(ports) = services_db().ports_for_name(token) else {
        bail!("invalid port or service name: {token}");
    };
    let mut matched = false;
    for &(port, protocol) in ports {
        if protocols.contains(&protocol) {
            matched = true;
            match protocol {
                Protocol::Tcp => {
                    tcp.insert(port);
                }
                Protocol::Udp => {
                    udp.insert(port);
                }
            }
        }
    }
    if !matched {
        bail!("service name {token} does not define a port for the selected protocol(s)");
    }
    Ok(())
}

fn parse_ports_for_protocols(input: &str, defaults: &[Protocol]) -> Result<PortSpec> {
    let mut tcp = BTreeSet::new();
    let mut udp = BTreeSet::new();
    let mut explicit_protocol: Option<Protocol> = None;

    for raw in input.split(',') {
        let mut token = raw.trim();
        if token.is_empty() {
            continue;
        }

        let mut selected: Option<Protocol> = None;
        if let Some(rest) = token.strip_prefix("T:") {
            explicit_protocol = Some(Protocol::Tcp);
            selected = Some(Protocol::Tcp);
            token = rest.trim();
        } else if let Some(rest) = token.strip_prefix("U:") {
            explicit_protocol = Some(Protocol::Udp);
            selected = Some(Protocol::Udp);
            token = rest.trim();
        } else if let Some(rest) = token.strip_prefix("S:") {
            bail!("SCTP port specification is not supported: {rest}");
        } else if let Some(rest) = token.strip_prefix("P:") {
            bail!("IP protocol scan is not supported: {rest}");
        }

        let protocols: Vec<Protocol> = if let Some(protocol) = selected.or(explicit_protocol) {
            vec![protocol]
        } else {
            defaults.to_vec()
        };
        add_token(token, &protocols, &mut tcp, &mut udp)?;
    }

    Ok(PortSpec {
        tcp: tcp.into_iter().collect(),
        udp: udp.into_iter().collect(),
    })
}

#[cfg(test)]
pub fn parse_ports(input: &str, default_protocol: Protocol) -> Result<PortSpec> {
    parse_ports_for_protocols(input, &[default_protocol])
}

fn remove_ports(spec: &mut PortSpec, excluded: &PortSpec) {
    let tcp: BTreeSet<u16> = excluded.tcp.iter().copied().collect();
    let udp: BTreeSet<u16> = excluded.udp.iter().copied().collect();
    spec.tcp.retain(|p| !tcp.contains(p));
    spec.udp.retain(|p| !udp.contains(p));
}

/// Resolve `-p`, `--top-ports` and `--exclude-ports` for one or more active
/// protocols. When both TCP and UDP are active, unqualified port numbers and
/// names apply to both, like nmap's combined `-sS -sU` mode.
pub fn resolve(
    input: Option<&str>,
    exclude: Option<&str>,
    protocols: &[Protocol],
    fast: bool,
    top_n: Option<usize>,
) -> Result<PortSpec> {
    let protocols: Vec<Protocol> = if protocols.is_empty() {
        vec![Protocol::Tcp]
    } else {
        protocols.to_vec()
    };

    let mut spec = if let Some(input) = input {
        parse_ports_for_protocols(input, &protocols)?
    } else {
        let n = if fast { 100 } else { top_n.unwrap_or(1000) };
        if n == 0 {
            bail!("--top-ports must be greater than zero");
        }
        let mut spec = PortSpec::default();
        for &protocol in &protocols {
            let ports = top_ports(protocol, n);
            match protocol {
                Protocol::Tcp => spec.tcp = ports,
                Protocol::Udp => spec.udp = ports,
            }
        }
        spec
    };

    if let Some(exclude) = exclude {
        let excluded = parse_ports_for_protocols(exclude, &protocols)?;
        remove_ports(&mut spec, &excluded);
    }

    if !protocols.contains(&Protocol::Tcp) {
        spec.tcp.clear();
    }
    if !protocols.contains(&Protocol::Udp) {
        spec.udp.clear();
    }

    spec.tcp.sort_unstable();
    spec.tcp.dedup();
    spec.udp.sort_unstable();
    spec.udp.dedup();
    Ok(spec)
}

pub fn service_name(port: u16, protocol: Protocol) -> Option<String> {
    services_db().name_for(port, protocol)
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
        assert!(parse_ports("no-such-service-name", Protocol::Tcp).is_err());
    }

    #[test]
    fn filters_by_scan_type() {
        let spec = resolve(Some("T:22,U:53"), None, &[Protocol::Tcp], false, None).unwrap();
        assert_eq!(spec.tcp, vec![22]);
        assert!(spec.udp.is_empty());
    }

    #[test]
    fn excludes() {
        let spec = resolve(Some("22,80,443"), Some("80"), &[Protocol::Tcp], false, None).unwrap();
        assert_eq!(spec.tcp, vec![22, 443]);
    }

    #[test]
    fn named_ports_and_combined_protocols() {
        let spec = resolve(
            Some("http,https,domain,T:22"),
            None,
            &[Protocol::Tcp, Protocol::Udp],
            false,
            None,
        )
        .unwrap();
        for port in [22, 53, 80, 443] {
            assert!(spec.tcp.contains(&port), "missing tcp port {port}");
        }
        for port in [53, 80, 443] {
            assert!(spec.udp.contains(&port), "missing udp port {port}");
        }
    }

    #[test]
    fn named_port_respects_protocol() {
        let spec = parse_ports("domain", Protocol::Udp).unwrap();
        assert!(spec.tcp.is_empty());
        assert_eq!(spec.udp, vec![53]);
        assert!(parse_ports("domain", Protocol::Tcp).unwrap().udp.is_empty());
    }

    #[test]
    fn combined_top_ports() {
        let spec = resolve(
            None,
            Some("1-1024"),
            &[Protocol::Tcp, Protocol::Udp],
            false,
            Some(100),
        )
        .unwrap();
        assert!(!spec.tcp.is_empty());
        assert!(!spec.udp.is_empty());
        assert!(spec.tcp.iter().all(|p| *p > 1024));
        assert!(spec.udp.iter().all(|p| *p > 1024));
    }
}
