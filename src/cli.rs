use anyhow::{Result, bail};
use clap::{ArgAction, Parser};
use std::ffi::OsString;
use std::path::PathBuf;

/// rnmap — a fast network mapper written in Rust.
///
/// Targets may be IP addresses, CIDR networks, IPv4 ranges, or hostnames.
#[derive(Debug, Parser)]
#[command(
    name = "rnmap",
    version,
    about = "Fast network mapper for Linux (nmap-compatible subset)",
    long_about = None,
    disable_help_subcommand = true,
    after_help = "Examples:\n  rnmap -sT -p 22,80,443 192.168.1.0/24\n  rnmap -sS -Pn -p- --min-rate 5000 10.0.0.5\n  rnmap -sn 192.168.1.0/24\n  rnmap -sV -p 1-1000 example.com"
)]
pub struct Cli {
    /// Targets: IP, CIDR, IPv4 range, or hostname
    #[arg(value_name = "TARGET")]
    pub targets: Vec<String>,

    /// Read targets from a file (whitespace separated, # comments allowed, '-' for stdin)
    #[arg(long = "input-file", value_name = "FILE")]
    pub input_file: Option<PathBuf>,

    /// Read excluded targets from a file
    #[arg(long = "excludefile", alias = "exclude-file", value_name = "FILE")]
    pub exclude_file: Option<PathBuf>,

    /// TCP SYN scan (raw sockets, requires root or CAP_NET_RAW)
    #[arg(long)]
    pub scan_syn: bool,

    /// TCP connect scan (no raw sockets required)
    #[arg(long)]
    pub scan_connect: bool,

    /// TCP FIN scan (raw sockets, requires privileges)
    #[arg(long)]
    pub scan_fin: bool,

    /// TCP NULL scan (raw sockets, requires privileges)
    #[arg(long)]
    pub scan_null: bool,

    /// TCP Xmas scan (raw sockets, requires privileges)
    #[arg(long)]
    pub scan_xmas: bool,

    /// TCP ACK scan to map firewall rules (raw sockets, requires privileges)
    #[arg(long)]
    pub scan_ack: bool,

    /// UDP scan
    #[arg(long)]
    pub scan_udp: bool,

    /// Host discovery only (ping scan)
    #[arg(long)]
    pub ping_only: bool,

    /// Probe open ports for service and version information
    #[arg(long)]
    pub service: bool,

    /// Run built-in safe checks (HTTP title, TLS certificate; like nmap -sC)
    #[arg(long)]
    pub default_scripts: bool,

    /// Skip host discovery, treat all targets as up
    #[arg(long)]
    pub no_discovery: bool,

    /// Scan the top 100 ports
    #[arg(long)]
    pub fast: bool,

    /// Increase verbosity (repeatable)
    #[arg(long, action = ArgAction::Count)]
    pub verbose: u8,

    /// Never do DNS resolution (accepted for compatibility)
    #[arg(long)]
    pub no_dns: bool,

    /// IPv6 scanning (not implemented yet)
    #[arg(long)]
    pub ipv6: bool,

    /// Only show open ports
    #[arg(long)]
    pub open: bool,

    /// Show the reason a port is in a given state
    #[arg(long)]
    pub reason: bool,

    /// Randomize target order
    #[arg(long)]
    pub randomize_hosts: bool,

    /// Run built-in safe scripts (comma separated: http-title, http-headers,
    /// http-methods, http-server-header, http-security-headers, ssl-cert, banner)
    #[arg(long = "script", value_name = "SCRIPTS")]
    pub scripts: Vec<String>,

    /// Service probe database to use for -sV (default: nmap-service-probes if installed)
    #[arg(long, value_name = "FILE")]
    pub servicedb: Option<PathBuf>,

    /// Disable ARP host discovery on local networks
    #[arg(long)]
    pub disable_arp_ping: bool,

    /// Port specification, e.g. 22,80,443 or 1-1024 or T:22,U:53
    #[arg(long)]
    pub ports: Option<String>,

    /// Ports to exclude from the scan
    #[arg(long)]
    pub exclude_ports: Option<String>,

    /// Scan the N most common ports
    #[arg(long)]
    pub top_ports: Option<usize>,

    /// Exclude targets (IP, CIDR, range, or hostname)
    #[arg(long)]
    pub exclude: Vec<String>,

    /// Write normal output to a file
    #[arg(long)]
    pub output_normal: Option<PathBuf>,

    /// Write XML output to a file
    #[arg(long)]
    pub output_xml: Option<PathBuf>,

    /// Write grepable output to a file
    #[arg(long)]
    pub output_grep: Option<PathBuf>,

    /// Write normal, XML and grepable output to basename.*
    #[arg(long)]
    pub output_all: Option<PathBuf>,

    /// Minimum packets per second
    #[arg(long)]
    pub min_rate: Option<u64>,

    /// Maximum packets per second
    #[arg(long)]
    pub max_rate: Option<u64>,

    /// Maximum number of retransmissions
    #[arg(long, default_value_t = 3)]
    pub max_retries: u32,

    /// Per-connection timeout, e.g. 1s or 500ms
    #[arg(long, default_value = "1s")]
    pub connect_timeout: String,

    /// Delay between probes, e.g. 10ms
    #[arg(long, default_value = "0")]
    pub scan_delay: String,

    /// Overall timeout for a scan phase
    #[arg(long)]
    pub host_timeout: Option<String>,

    /// Fixed TCP source port for SYN scans
    #[arg(long)]
    pub source_port: Option<u16>,

    /// Network interface to capture raw packets from
    #[arg(long)]
    pub iface: Option<String>,

    /// Maximum number of concurrent probes (0 = auto)
    #[arg(long, default_value_t = 0)]
    pub max_concurrency: usize,

    /// Service detection intensity, 0-9
    #[arg(long)]
    pub version_intensity: Option<u8>,

    /// Timing template, 0-5 (like nmap -T)
    #[arg(long)]
    pub timing: Option<u8>,

    /// Force privileged scan mode
    #[arg(long)]
    pub privileged: bool,

    /// Force unprivileged scan mode
    #[arg(long)]
    pub unprivileged: bool,

    /// Use ICMP echo for host discovery (like nmap -PE)
    #[arg(long)]
    pub icmp_ping: bool,
}

fn take_value(args: &[OsString], i: &mut usize, flag: &str) -> Result<OsString> {
    if *i + 1 >= args.len() {
        bail!("{flag} requires an argument");
    }
    *i += 1;
    Ok(args[*i].clone())
}

/// Translate nmap-style short flags into long flags understood by clap.
///
/// This exists because clap cannot parse combined flags such as `-sS` or `-Pn`
/// as a single option without treating `S`/`n` as a value.
pub fn normalize_args() -> Result<Vec<OsString>> {
    let args: Vec<OsString> = std::env::args_os().collect();
    if args.is_empty() {
        return Ok(args);
    }

    let mut out: Vec<OsString> = Vec::with_capacity(args.len());
    out.push(args[0].clone());

    let mut i = 1;
    while i < args.len() {
        let raw = &args[i];
        let s = raw.to_string_lossy();

        match s.as_ref() {
            "-sS" => out.push("--scan-syn".into()),
            "-sT" => out.push("--scan-connect".into()),
            "-sF" => out.push("--scan-fin".into()),
            "-sN" => out.push("--scan-null".into()),
            "-sX" => out.push("--scan-xmas".into()),
            "-sA" => out.push("--scan-ack".into()),
            "-sU" => out.push("--scan-udp".into()),
            "-sn" | "-sP" => out.push("--ping-only".into()),
            "-sV" => out.push("--service".into()),
            "-Pn" | "-P0" => out.push("--no-discovery".into()),
            "-F" => out.push("--fast".into()),
            "-n" => out.push("--no-dns".into()),
            "-6" => out.push("--ipv6".into()),
            "-A" => {
                eprintln!(
                    "[!] -A: OS detection and full NSE are not implemented yet; \
                     enabling -sV and built-in default checks"
                );
                out.push("--service".into());
                out.push("--default-scripts".into());
            }
            "-O" => eprintln!("[!] -O: OS detection is not implemented yet"),
            "-sC" => out.push("--default-scripts".into()),
            "-v" | "-d" => out.push("--verbose".into()),
            "-vv" => {
                out.push("--verbose".into());
                out.push("--verbose".into());
            }
            "-vvv" => {
                out.push("--verbose".into());
                out.push("--verbose".into());
                out.push("--verbose".into());
            }
            "-oN" | "-oX" | "-oG" | "-oA" => {
                let long = match s.as_ref() {
                    "-oN" => "--output-normal",
                    "-oX" => "--output-xml",
                    "-oG" => "--output-grep",
                    _ => "--output-all",
                };
                out.push(long.into());
                out.push(take_value(&args, &mut i, &s)?);
            }
            "-p" => {
                out.push("--ports".into());
                out.push(take_value(&args, &mut i, "-p")?);
            }
            "-e" => {
                out.push("--iface".into());
                out.push(take_value(&args, &mut i, "-e")?);
            }
            "-iL" => {
                out.push("--input-file".into());
                out.push(take_value(&args, &mut i, "-iL")?);
            }
            "-PR" => {
                // ARP discovery is enabled automatically for local targets when
                // raw sockets are available, which is what -PR requests.
            }
            "-g" => {
                out.push("--source-port".into());
                out.push(take_value(&args, &mut i, "-g")?);
            }
            "-T0" | "-T1" | "-T2" | "-T3" | "-T4" | "-T5" => {
                out.push("--timing".into());
                out.push(s[2..].into());
            }
            "-PE" => out.push("--icmp-ping".into()),
            "-PS" | "-PA" | "-PU" | "-PP" | "-PM" => {
                // Host discovery probe selection; defaults are fine for now.
            }
            "-f"
            | "--badsum"
            | "--send-eth"
            | "--send-ip"
            | "--packet-trace"
            | "--defeat-rst-ratelimit"
            | "--allports"
            | "--osscan-limit"
            | "--osscan-guess"
            | "--traceroute"
            | "--release-memory"
            | "--noninteractive" => {
                // Accepted but not implemented; do not abort the scan.
            }
            "--script-args"
            | "--stylesheet"
            | "--datadir"
            | "--versiondb"
            | "--dns-servers"
            | "--proxies"
            | "--spoof-mac"
            | "--data"
            | "--data-string"
            | "--data-length"
            | "--ip-options"
            | "--ttl"
            | "--max-os-tries"
            | "--min-rtt-timeout"
            | "--max-rtt-timeout"
            | "--initial-rtt-timeout"
            | "--max-scan-delay"
            | "--min-hostgroup"
            | "--max-hostgroup"
            | "--stats-every"
            | "--scanflags"
            | "--source-ip"
            | "--resume" => {
                // These options take a value. Consume it and warn once.
                let _ = take_value(&args, &mut i, &s)?;
                eprintln!("[!] {s}: option is accepted but not implemented yet");
            }
            "--version-light" => {
                out.push("--service".into());
                out.push("--version-intensity".into());
                out.push("2".into());
            }
            "--version-all" => {
                out.push("--service".into());
                out.push("--version-intensity".into());
                out.push("9".into());
            }
            "-S" | "-D" => {
                let _ = take_value(&args, &mut i, &s)?;
                eprintln!("[!] {s}: source spoofing/decoys are not implemented yet");
            }
            "-sI" => bail!("idle scan (-sI) is not implemented yet"),
            _ => {
                if let Some(rest) = s.strip_prefix("-p") {
                    if !rest.is_empty() {
                        out.push("--ports".into());
                        out.push(rest.into());
                    } else {
                        out.push(raw.clone());
                    }
                } else if s.starts_with("--script-args=") {
                    eprintln!("[!] --script-args: NSE script arguments are not implemented yet");
                } else if let Some(rest) = s.strip_prefix("--servicedb=") {
                    out.push("--servicedb".into());
                    out.push(rest.into());
                } else {
                    out.push(raw.clone());
                }
            }
        }
        i += 1;
    }

    Ok(out)
}
