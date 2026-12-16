use crate::cli::Cli;
use crate::ports::{self, PortSpec};
use crate::util::{is_root, parse_duration};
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
    pub scan_type: ScanType,
    pub skip_discovery: bool,
    pub open_only: bool,
    pub show_reason: bool,
    pub verbosity: u8,
    pub min_rate: Option<u64>,
    pub max_rate: Option<u64>,
    pub max_retries: u32,
    pub connect_timeout: Duration,
    pub scan_delay: Duration,
    pub host_timeout: Option<Duration>,
    pub source_port: Option<u16>,
    pub iface: Option<String>,
    pub concurrency: usize,
    pub service_detection: bool,
    pub default_scripts: bool,
    pub version_intensity: u8,
    pub randomize_hosts: bool,
    pub icmp_ping: bool,
    pub output: OutputConfig,
}

fn with_suffix(base: &Path, suffix: &str) -> PathBuf {
    let mut s = base.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

impl Config {
    pub fn from_cli(cli: Cli) -> Result<Self> {
        if cli.ipv6 {
            bail!("IPv6 scanning is not implemented yet; only IPv4 is supported");
        }
        if cli.targets.is_empty() {
            bail!("at least one target is required");
        }

        let timing = cli.timing.unwrap_or(3);
        if timing > 5 {
            bail!("--timing must be between 0 and 5");
        }

        let explicit_scans = [
            cli.scan_syn,
            cli.scan_connect,
            cli.scan_fin,
            cli.scan_null,
            cli.scan_xmas,
            cli.scan_ack,
            cli.scan_udp,
        ]
        .iter()
        .filter(|v| **v)
        .count();
        if explicit_scans > 1 {
            bail!(
                "combined scan types are not implemented yet; use one of \
                 -sS, -sT, -sF, -sN, -sX, -sA, -sU"
            );
        }

        let root = is_root();
        let privileges_ok = root || cli.privileged;
        let raw_scan =
            cli.scan_syn || cli.scan_fin || cli.scan_null || cli.scan_xmas || cli.scan_ack;
        if raw_scan && !privileges_ok && !cli.unprivileged {
            let flag = if cli.scan_syn {
                "-sS"
            } else if cli.scan_fin {
                "-sF"
            } else if cli.scan_null {
                "-sN"
            } else if cli.scan_xmas {
                "-sX"
            } else {
                "-sA"
            };
            bail!(
                "{flag} scan requires root or CAP_NET_RAW. Use -sT for an unprivileged scan, \
                 or run with sudo. (In a user namespace, raw scans work.)"
            );
        }

        let scan_type = if cli.ping_only {
            ScanType::Ping
        } else if cli.scan_udp && !cli.unprivileged {
            ScanType::Udp
        } else if cli.scan_connect || cli.unprivileged {
            ScanType::Connect
        } else if cli.scan_fin {
            ScanType::Fin
        } else if cli.scan_null {
            ScanType::Null
        } else if cli.scan_xmas {
            ScanType::Xmas
        } else if cli.scan_ack {
            ScanType::Ack
        } else if cli.scan_syn || privileges_ok {
            ScanType::Syn
        } else {
            ScanType::Connect
        };

        let (default_timeout, default_retries, default_concurrency) = match timing {
            0 => (Duration::from_secs(5), 5, 8),
            1 => (Duration::from_secs(3), 4, 32),
            2 => (Duration::from_secs(2), 3, 128),
            3 => (Duration::from_secs(1), 3, 256),
            4 => (Duration::from_millis(500), 2, 1024),
            _ => (Duration::from_millis(250), 1, 4096),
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

        let ports = ports::resolve(
            cli.ports.as_deref(),
            cli.exclude_ports.as_deref(),
            scan_type,
            cli.fast,
            cli.top_ports,
        )?;
        if ports.is_empty() {
            bail!("no ports to scan after applying filters");
        }

        let min_rate = cli.min_rate.filter(|v| *v > 0);
        let max_rate = cli.max_rate.filter(|v| *v > 0);
        if let (Some(min), Some(max)) = (min_rate, max_rate)
            && min > max
        {
            bail!("--min-rate cannot be greater than --max-rate");
        }

        if let Some(port) = cli.source_port
            && port == 0
        {
            bail!("--source-port must be between 1 and 65535");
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

        let service_detection = cli.service;
        let default_scripts = cli.default_scripts;
        let version_intensity = if service_detection {
            cli.version_intensity.unwrap_or(7).min(9)
        } else if default_scripts {
            // Light probes are enough to feed the built-in safe checks.
            2
        } else {
            0
        };

        Ok(Self {
            args: std::env::args().collect::<Vec<_>>().join(" "),
            targets: cli.targets,
            exclude: cli.exclude,
            ports,
            scan_type,
            skip_discovery: cli.no_discovery,
            open_only: cli.open,
            show_reason: cli.reason || cli.verbose >= 2,
            verbosity: cli.verbose,
            min_rate,
            max_rate,
            max_retries,
            connect_timeout,
            scan_delay,
            host_timeout,
            source_port: cli.source_port,
            iface: cli.iface,
            concurrency,
            service_detection,
            default_scripts,
            version_intensity,
            randomize_hosts: cli.randomize_hosts,
            icmp_ping: cli.icmp_ping,
            output,
        })
    }
}
