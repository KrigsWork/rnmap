use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortState {
    Open,
    Closed,
    Filtered,
    OpenFiltered,
    Unfiltered,
}

impl PortState {
    pub fn as_str(self) -> &'static str {
        match self {
            PortState::Open => "open",
            PortState::Closed => "closed",
            PortState::Filtered => "filtered",
            PortState::OpenFiltered => "open|filtered",
            PortState::Unfiltered => "unfiltered",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SslInfo {
    /// Certificate subject in nmap-like form, e.g. `commonName=example.com`.
    pub subject: Option<String>,
    /// Subject Alternative Names, e.g. `DNS:example.com`, `IP Address:1.2.3.4`.
    pub san: Vec<String>,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    /// Negotiated ALPN protocol, e.g. `http/1.1`.
    pub alpn: Option<String>,
}

/// Raw response captured by one or more version-detection probes.
#[derive(Debug, Clone)]
pub struct Fingerprint {
    pub probes: Vec<String>,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ServiceInfo {
    pub name: String,
    pub product: Option<String>,
    pub version: Option<String>,
    pub info: Option<String>,
    pub hostname: Option<String>,
    pub banner: Option<String>,
    pub ssl: Option<SslInfo>,
    pub fingerprints: Vec<Fingerprint>,
    pub http_title: Option<String>,
    pub http_headers: Vec<String>,
    pub http_methods: Option<String>,
    pub http_server: Option<String>,
    pub http_security_headers: Vec<String>,
    pub cpe: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PortResult {
    pub port: u16,
    pub protocol: Protocol,
    pub state: PortState,
    pub reason: String,
    pub service: Option<ServiceInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostStatus {
    Up,
    Down,
}

#[derive(Debug, Clone)]
pub struct HostResult {
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
    /// Additional IPv4 addresses resolved for a hostname but not scanned
    /// (nmap scans the first resolved address by default).
    pub other_addresses: Vec<Ipv4Addr>,
    pub status: HostStatus,
    pub latency: Option<Duration>,
    pub reason: String,
    pub ports: Vec<PortResult>,
}

impl HostResult {
    pub fn down(ip: Ipv4Addr) -> Self {
        Self {
            ip,
            hostname: None,
            other_addresses: Vec::new(),
            status: HostStatus::Down,
            latency: None,
            reason: "no-response".to_string(),
            ports: Vec::new(),
        }
    }

    pub fn up(ip: Ipv4Addr, latency: Option<Duration>, reason: String) -> Self {
        Self {
            ip,
            hostname: None,
            other_addresses: Vec::new(),
            status: HostStatus::Up,
            latency,
            reason,
            ports: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanInfo {
    pub scan_type: String,
    pub protocol: Protocol,
    pub ports_count: usize,
    pub services: String,
}

#[derive(Debug, Clone)]
pub struct ScanReport {
    pub args: String,
    pub started: SystemTime,
    pub finished: SystemTime,
    pub scans: Vec<ScanInfo>,
    pub hosts: Vec<HostResult>,
}

impl ScanReport {
    pub fn is_ping_only(&self) -> bool {
        self.scans.iter().all(|scan| scan.scan_type == "ping")
    }
}
