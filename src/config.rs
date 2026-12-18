use crate::cli::Cli;
use crate::model::Protocol;
use crate::ports::{self, PortSpec};
use crate::util::{is_root, parse_duration, read_targets_file};
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanType {
    Syn,
    Connect,
    Fin,
    Null,
    Xmas,
    Ack,
    Udp,
    Ping,
}

impl ScanType {
    pub fn as_str(self) -> &'static str {
        match self {
            ScanType::Syn => "syn",
            ScanType::Connect => "connect",
            ScanType::Fin => "fin",
            ScanType::Null => "null",
            ScanType::Xmas => "xmas",
            ScanType::Ack => "ack",
            ScanType::Udp => "udp",
            ScanType::Ping => "ping",
        }
    }

    pub fn protocol(self) -> Option<Protocol> {
        match self {
            ScanType::Udp => Some(Protocol::Udp),
            ScanType::Ping => None,
            _ => Some(Protocol::Tcp),
        }
    }
}

pub const ALL_BUILTIN_SCRIPTS: &[&str] = &[
    "http-title",
    "http-headers",
    "http-methods",
    "http-server-header",
    "http-security-headers",
    "ssl-cert",
    "banner",
];

pub const DEFAULT_BUILTIN_SCRIPTS: &[&str] = &[
    "http-title",
    "http-headers",
    "http-methods",
    "http-server-header",
    "http-security-headers",
    "ssl-cert",
];

fn push_script(scripts: &mut Vec<String>, name: &str) {
    if !scripts.iter().any(|existing| existing == name) {
        scripts.push(name.to_string());
    }
}

fn script_matches(pattern: &str, name: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        name.starts_with(prefix)
    } else if let Some(suffix) = pattern.strip_prefix('*') {
        name.ends_with(suffix)
    } else {
        pattern == name
    }
}

fn resolve_scripts(default_scripts: bool, requested: &[String]) -> Vec<String> {
    let mut enabled: Vec<String> = Vec::new();
    let mut warned: Vec<String> = Vec::new();
    if default_scripts {
        for name in DEFAULT_BUILTIN_SCRIPTS {
            push_script(&mut enabled, name);
        }
    }

    for raw in requested {
        for token in raw.split(|c: char| c == ',' || c.is_whitespace()) {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            let lower = token.to_ascii_lowercase();
            match lower.as_str() {
                "default" | "safe" => {
                    for name in DEFAULT_BUILTIN_SCRIPTS {
                        push_script(&mut enabled, name);
                    }
                }
                "all" => {
                    for name in ALL_BUILTIN_SCRIPTS {
                        push_script(&mut enabled, name);
                    }
                }
                _ if lower.contains('*') => {
                    let mut matched = false;
                    for name in ALL_BUILTIN_SCRIPTS {
                        if script_matches(&lower, name) {
                            push_script(&mut enabled, name);
                            matched = true;
                        }
                    }
                    if !matched && !warned.contains(&lower) {
                        eprintln!("[!] --script: no built-in scripts match {token:?}; ignoring");
                        warned.push(lower);
                    }
                }
                _ => {
                    if let Some(name) = ALL_BUILTIN_SCRIPTS
                        .iter()
                        .find(|name| **name == lower.as_str())
                    {
                        push_script(&mut enabled, name);
                    } else if !warned.contains(&lower) {
                        eprintln!(
                            "[!] --script: {token:?} is not one of rnmap's built-in scripts; ignoring \
                             (NSE/Lua is not implemented)"
                        );
                        warned.push(lower);
                    }
                }
            }
        }
    }
    enabled
}

#[derive(Debug, Clone, Default)]
pub struct OutputConfig {
    pub normal: Option<PathBuf>,
    pub xml: Option<PathBuf>,
    pub grep: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub args: String,
    pub targets: Vec<String>,
    pub exclude: Vec<String>,
    pub ports: PortSpec,
    pub scan_types: Vec<ScanType>,
    pub skip_discovery: bool,
    pub open_only: bool,
    pub show_reason: bool,
    pub verbosity: u8,
    pub scan_rate: u64,
    pub max_retries: u32,
    pub connect_timeout: Duration,
    pub scan_delay: Duration,
    pub host_timeout: Option<Duration>,
    pub source_port: Option<u16>,
    pub iface: Option<String>,
    pub concurrency: usize,
    pub service_detection: bool,
    pub scripts: Vec<String>,
    pub version_intensity: u8,
    pub servicedb: Option<PathBuf>,
    pub randomize_hosts: bool,
    pub icmp_ping: bool,
    pub arp_discovery: bool,
    pub output: OutputConfig,
}

impl Config {
    pub fn has_script(&self, id: &str) -> bool {
        self.scripts.iter().any(|script| script == id)
    }

    pub fn protocols(&self) -> Vec<Protocol> {
        let mut protocols = Vec::new();
        for scan_type in &self.scan_types {
            if let Some(protocol) = scan_type.protocol()
                && !protocols.contains(&protocol)
            {
                protocols.push(protocol);
            }
        }
        protocols
    }

    pub fn from_cli(cli: Cli) -> Result<Self> {
        if cli.ipv6 {
            bail!("IPv6 scanning is not implemented yet; only IPv4 is supported");
        }

        let mut targets = cli.targets;
        if let Some(path) = &cli.input_file {
            let file_targets = read_targets_file(path)
                .with_context(|| format!("failed to read target list from {}", path.display()))?;
            targets.extend(file_targets);
        }
        if targets.is_empty() {
            bail!("at least one target is required (or use -iL <file>)");
        }

        let mut exclude = cli.exclude;
        if let Some(path) = &cli.exclude_file {
            let file_excludes = read_targets_file(path)
                .with_context(|| format!("failed to read exclude list from {}", path.display()))?;
            exclude.extend(file_excludes);
        }

        if let Some(path) = &cli.servicedb
            && !path.is_file()
        {
            bail!("service probe database not found: {}", path.display());
        }

        let timing = cli.timing.unwrap_or(3);
        if timing > 5 {
            bail!("--timing must be between 0 and 5");
        }

        let tcp_flags = [
            ("-sS", cli.scan_syn, ScanType::Syn, true),
            ("-sT", cli.scan_connect, ScanType::Connect, false),
            ("-sF", cli.scan_fin, ScanType::Fin, true),
            ("-sN", cli.scan_null, ScanType::Null, true),
            ("-sX", cli.scan_xmas, ScanType::Xmas, true),
            ("-sA", cli.scan_ack, ScanType::Ack, true),
        ];
        let selected_tcp: Vec<(&str, ScanType, bool)> = tcp_flags
            .iter()
            .filter(|(_, enabled, _, _)| *enabled)
            .map(|(flag, _, scan, raw)| (*flag, *scan, *raw))
            .collect();
        if selected_tcp.len() > 1 {
            bail!(
                "only one TCP scan type may be selected at a time; use one of \
                 -sS, -sT, -sF, -sN, -sX, -sA (optionally combined with -sU)"
            );
        }

        let root = is_root();
        let privileges_ok = root || cli.privileged;
        if let Some((flag, _, true)) = selected_tcp.first()
            && !privileges_ok
            && !cli.unprivileged
        {
            bail!(
                "{flag} scan requires root or CAP_NET_RAW. Use -sT for an unprivileged scan, \
                 or run with sudo. (In a user namespace, raw scans work.)"
            );
        }

        let mut scan_types: Vec<ScanType> = Vec::new();
        if cli.ping_only {
            scan_types.push(ScanType::Ping);
        } else {
            if let Some((_, scan, raw)) = selected_tcp.first() {
                if *raw && cli.unprivileged {
                    scan_types.push(ScanType::Connect);
                } else {
                    scan_types.push(*scan);
                }
            } else if !cli.scan_udp {
                if privileges_ok && !cli.unprivileged {
                    scan_types.push(ScanType::Syn);
                } else {
                    scan_types.push(ScanType::Connect);
                }
            }
            if cli.scan_udp {
                scan_types.push(ScanType::Udp);
            }
        }
        if scan_types.is_empty() {
            bail!("no scan type selected");
        }

        let (default_timeout, default_retries, default_concurrency, default_rate) = match timing {
            0 => (Duration::from_secs(5), 5, 8, 100),
            1 => (Duration::from_secs(3), 4, 32, 1_000),
            2 => (Duration::from_secs(2), 3, 128, 5_000),
            3 => (Duration::from_secs(1), 3, 512, 25_000),
            4 => (Duration::from_millis(500), 2, 2048, 100_000),
            _ => (Duration::from_millis(250), 1, 8192, 300_000),
        };

        let connect_timeout = if cli.connect_timeout == "1s" {
            default_timeout
        } else {
            parse_duration(&cli.connect_timeout).context("invalid --connect-timeout")?
        };
        if connect_timeout.is_zero() {
            bail!("--connect-timeout must be greater than zero");
        }

        let scan_delay = parse_duration(&cli.scan_delay).context("invalid --scan-delay")?;
        let host_timeout = cli
            .host_timeout
            .as_deref()
            .map(parse_duration)
            .transpose()
            .context("invalid --host-timeout")?;

        let max_retries = if cli.max_retries == 3 {
            default_retries
        } else {
            cli.max_retries
        };

        let concurrency = if cli.max_concurrency > 0 {
            cli.max_concurrency
        } else {
            default_concurrency
        };

        let min_rate = cli.min_rate.filter(|v| *v > 0);
        let max_rate = cli.max_rate.filter(|v| *v > 0);
        if let (Some(min), Some(max)) = (min_rate, max_rate)
            && min > max
        {
            bail!("--min-rate cannot be greater than --max-rate");
        }
        let scan_rate = max_rate.or(min_rate).unwrap_or(default_rate);

        if let Some(port) = cli.source_port
            && port == 0
        {
            bail!("--source-port must be between 1 and 65535");
        }

        let scripts = resolve_scripts(cli.default_scripts, &cli.scripts);
        let service_detection = cli.service;
        let version_intensity = if service_detection {
            let requested = cli.version_intensity.unwrap_or(7).min(9);
            if scripts.is_empty() {
                requested
            } else {
                requested.max(2)
            }
        } else if !scripts.is_empty() {
            // Light probes are enough to feed the built-in safe checks.
            cli.version_intensity.unwrap_or(2).clamp(2, 9)
        } else {
            0
        };

        let active_protocols: Vec<Protocol> = {
            let mut protocols = Vec::new();
            for scan_type in &scan_types {
                if let Some(protocol) = scan_type.protocol()
                    && !protocols.contains(&protocol)
                {
                    protocols.push(protocol);
                }
            }
            if protocols.is_empty() {
                protocols.push(Protocol::Tcp);
            }
            protocols
        };

        let ports = ports::resolve(
            cli.ports.as_deref(),
            cli.exclude_ports.as_deref(),
            &active_protocols,
            cli.fast,
            cli.top_ports,
        )?;
        if ports.is_empty() {
            bail!("no ports to scan after applying filters");
        }

        let mut output = OutputConfig::default();
        if let Some(base) = cli.output_all.as_deref() {
            output.normal = Some(with_suffix(base, ".nmap"));
            output.xml = Some(with_suffix(base, ".xml"));
            output.grep = Some(with_suffix(base, ".gnmap"));
        }
        if cli.output_normal.is_some() {
            output.normal = cli.output_normal.clone();
        }
        if cli.output_xml.is_some() {
            output.xml = cli.output_xml.clone();
        }
        if cli.output_grep.is_some() {
            output.grep = cli.output_grep.clone();
        }

        Ok(Self {
            args: std::env::args().collect::<Vec<_>>().join(" "),
            targets,
            exclude,
            ports,
            scan_types,
            skip_discovery: cli.no_discovery,
            open_only: cli.open,
            show_reason: cli.reason || cli.verbose >= 2,
            verbosity: cli.verbose,
            scan_rate,
            max_retries,
            connect_timeout,
            scan_delay,
            host_timeout,
            source_port: cli.source_port,
            iface: cli.iface,
            concurrency,
            service_detection,
            scripts,
            version_intensity,
            servicedb: cli.servicedb,
            randomize_hosts: cli.randomize_hosts,
            icmp_ping: cli.icmp_ping,
            arp_discovery: !cli.disable_arp_ping,
            output,
        })
    }
}

fn with_suffix(base: &Path, suffix: &str) -> PathBuf {
    let mut s = base.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}
