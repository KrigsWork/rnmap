use crate::config::Config;
use crate::model::{HostStatus, PortResult, PortState, ScanReport, ServiceInfo};
use crate::util;
use anyhow::{Context, Result};
use std::fmt::Write as _;
use std::fs;
use std::time::Instant;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn visible_ports<'a>(config: &Config, ports: &'a [PortResult]) -> Vec<&'a PortResult> {
    ports
        .iter()
        .filter(|port| {
            if config.open_only {
                matches!(port.state, PortState::Open | PortState::OpenFiltered)
            } else if config.verbosity >= 2 {
                true
            } else {
                !matches!(port.state, PortState::Closed)
            }
        })
        .collect()
}

fn closed_count(config: &Config, ports: &[PortResult]) -> usize {
    if config.verbosity >= 2 {
        return 0;
    }
    ports
        .iter()
        .filter(|p| p.state == PortState::Closed)
        .count()
}

fn version_string(service: &ServiceInfo) -> String {
    let mut parts = Vec::new();
    if let Some(product) = &service.product {
        parts.push(product.clone());
    }
    if let Some(version) = &service.version {
        parts.push(version.clone());
    }
    if let Some(info) = &service.info {
        parts.push(format!("({info})"));
    }
    parts.join(" ")
}

fn host_label(host: &crate::model::HostResult) -> String {
    match &host.hostname {
        Some(name) => format!("{name} ({})", host.ip),
        None => host.ip.to_string(),
    }
}

fn write_service_details(out: &mut String, config: &Config, port: &PortResult) {
    let Some(service) = &port.service else {
        return;
    };

    // Nmap prints raw probe responses for services it could not recognize.
    if config.service_detection
        && service.product.is_none()
        && service.version.is_none()
        && !service.fingerprints.is_empty()
    {
        let _ = writeln!(out, "| fingerprint-strings: ");
        let mut lines: Vec<String> = Vec::new();
        for fp in &service.fingerprints {
            lines.push(format!("|   {}: ", fp.probes.join(", ")));
            for line in &fp.lines {
                lines.push(format!("|     {line}"));
            }
        }
        if let Some(last) = lines.last_mut()
            && let Some(rest) = last.strip_prefix("|     ")
        {
            *last = format!("|_    {rest}");
        }
        for line in lines {
            let _ = writeln!(out, "{line}");
        }
    }

    if config.default_scripts
        && let Some(title) = &service.http_title
    {
        let _ = writeln!(out, "|_http-title: {title}");
    }

    if let Some(ssl) = &service.ssl {
        if ssl.subject.is_some()
            || !ssl.san.is_empty()
            || ssl.not_before.is_some()
            || ssl.not_after.is_some()
        {
            match &ssl.subject {
                Some(subject) => {
                    let _ = writeln!(out, "| ssl-cert: Subject: {subject}");
                }
                None => {
                    let _ = writeln!(out, "| ssl-cert:");
                }
            }
            if !ssl.san.is_empty() {
                let _ = writeln!(out, "| Subject Alternative Name: {}", ssl.san.join(", "));
            }
            if let Some(not_before) = &ssl.not_before {
                let _ = writeln!(out, "| Not valid before: {not_before}");
            }
            if let Some(not_after) = &ssl.not_after {
                let _ = writeln!(out, "|_Not valid after:  {not_after}");
            }
        }
        if let Some(alpn) = &ssl.alpn {
            let _ = writeln!(out, "| tls-alpn: ");
            let _ = writeln!(out, "|_  {alpn}");
        }
    }
}

fn render_normal(config: &Config, report: &ScanReport, elapsed: std::time::Duration) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Starting rnmap {VERSION} at {}",
        util::format_time(report.started)
    );

    for host in &report.hosts {
        let _ = writeln!(out);
        let _ = writeln!(out, "Nmap scan report for {}", host_label(host));

        if host.status == HostStatus::Down {
            let _ = writeln!(out, "Host is down.");
            continue;
        }

        if let Some(latency) = host.latency {
            if config.show_reason {
                let _ = writeln!(
                    out,
                    "Host is up, received {} ({}s latency).",
                    host.reason,
                    util::format_latency(latency)
                );
            } else {
                let _ = writeln!(
                    out,
                    "Host is up ({}s latency).",
                    util::format_latency(latency)
                );
            }
        } else {
            let _ = writeln!(out, "Host is up.");
        }

        if let Some(name) = &host.hostname
            && !host.other_addresses.is_empty()
        {
            let others = host
                .other_addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" ");
            let _ = writeln!(out, "Other addresses for {name} (not scanned): {others}");
        }

        if report.scan_type == "ping" || host.ports.is_empty() {
            continue;
        }

        let visible = visible_ports(config, &host.ports);
        let closed = closed_count(config, &host.ports);

        if visible.is_empty() {
            let _ = writeln!(
                out,
                "All {} scanned ports on {} are in ignored states.",
                host.ports.len(),
                host.ip
            );
            if closed > 0 {
                let _ = writeln!(
                    out,
                    "Not shown: {closed} closed {} ports ({})",
                    report.protocol.as_str(),
                    closed_reason(report.protocol)
                );
            }
            continue;
        }

        let show_version = config.service_detection;

        let port_width = visible
            .iter()
            .map(|p| format!("{}/{}", p.port, p.protocol.as_str()).len())
            .max()
            .unwrap_or(4)
            .max(4);
        let state_width = visible
            .iter()
            .map(|p| p.state.as_str().len())
            .max()
            .unwrap_or(5)
            .max(5);
        let service_width = visible
            .iter()
            .map(|p| p.service.as_ref().map_or(7, |s| s.name.len()))
            .max()
            .unwrap_or(7)
            .max(7);
        let reason_width = visible
            .iter()
            .map(|p| p.reason.len())
            .max()
            .unwrap_or(6)
            .max(6);

        if show_version {
            if config.show_reason {
                let _ = writeln!(
                    out,
                    "{:<port_width$} {:<state_width$} {:<service_width$} {:<reason_width$} VERSION",
                    "PORT", "STATE", "SERVICE", "REASON"
                );
            } else {
                let _ = writeln!(
                    out,
                    "{:<port_width$} {:<state_width$} {:<service_width$} VERSION",
                    "PORT", "STATE", "SERVICE"
                );
            }
        } else if config.show_reason {
            let _ = writeln!(
                out,
                "{:<port_width$} {:<state_width$} {:<service_width$} REASON",
                "PORT", "STATE", "SERVICE"
            );
        } else {
            let _ = writeln!(
                out,
                "{:<port_width$} {:<state_width$} SERVICE",
                "PORT", "STATE"
            );
        }

        for port in &visible {
            let port_str = format!("{}/{}", port.port, port.protocol.as_str());
            let service_name = port
                .service
                .as_ref()
                .map(|s| s.name.as_str())
                .unwrap_or("unknown");
            let version = port
                .service
                .as_ref()
                .map(version_string)
                .unwrap_or_default();

            if show_version && config.show_reason {
                let _ = writeln!(
                    out,
                    "{:<port_width$} {:<state_width$} {:<service_width$} {:<reason_width$} {}",
                    port_str,
                    port.state.as_str(),
                    service_name,
                    port.reason,
                    version
                );
            } else if show_version {
                let _ = writeln!(
                    out,
                    "{:<port_width$} {:<state_width$} {:<service_width$} {}",
                    port_str,
                    port.state.as_str(),
                    service_name,
                    version
                );
            } else if config.show_reason {
                let _ = writeln!(
                    out,
                    "{:<port_width$} {:<state_width$} {:<service_width$} {}",
                    port_str,
                    port.state.as_str(),
                    service_name,
                    port.reason
                );
            } else {
                let _ = writeln!(
                    out,
                    "{:<port_width$} {:<state_width$} {}",
                    port_str,
                    port.state.as_str(),
                    service_name
                );
            }

            write_service_details(&mut out, config, port);
        }

        if closed > 0 {
            let _ = writeln!(
                out,
                "Not shown: {closed} closed {} ports ({})",
                report.protocol.as_str(),
                closed_reason(report.protocol)
            );
        }
    }

    let up = report
        .hosts
        .iter()
        .filter(|h| h.status == HostStatus::Up)
        .count();
    let total = report.hosts.len();
    let ip_word = if total == 1 { "address" } else { "addresses" };
    if config.service_detection {
        let _ = writeln!(out);
        let _ = writeln!(out, "Service detection performed.");
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "rnmap done: {total} IP {ip_word} ({up} host{} up) scanned in {:.2} seconds",
        if up == 1 { "" } else { "s" },
        elapsed.as_secs_f64()
    );

    out
}

fn closed_reason(protocol: crate::model::Protocol) -> &'static str {
    match protocol {
        crate::model::Protocol::Tcp => "reset",
        crate::model::Protocol::Udp => "port-unreach",
    }
}

fn render_xml(config: &Config, report: &ScanReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    let _ = writeln!(out, r#"<!DOCTYPE nmaprun>"#);
    let _ = writeln!(
        out,
        r#"<nmaprun scanner="rnmap" args="{}" start="{}" startstr="{}" version="{}" xmloutputversion="1.05">"#,
        util::xml_escape(&report.args),
        util::epoch_secs(report.started),
        util::xml_escape(&util::format_time(report.started)),
        VERSION
    );
    let _ = writeln!(
        out,
        r#"<scaninfo type="{}" protocol="{}" numservices="{}" services="{}"/>"#,
        report.scan_type,
        report.protocol.as_str(),
        report.ports_count,
        util::xml_escape(&report.services)
    );

    for host in &report.hosts {
        let state = match host.status {
            HostStatus::Up => "up",
            HostStatus::Down => "down",
        };
        let _ = writeln!(
            out,
            r#"<host starttime="{}" endtime="{}">"#,
            util::epoch_secs(report.started),
            util::epoch_secs(report.finished)
        );
        let _ = writeln!(
            out,
            r#"<status state="{}" reason="{}"/>"#,
            state,
            util::xml_escape(&host.reason)
        );
        let _ = writeln!(out, r#"<address addr="{}" addrtype="ipv4"/>"#, host.ip);
        if let Some(name) = &host.hostname {
            let _ = writeln!(
                out,
                r#"<hostnames><hostname name="{}" type="user"/></hostnames>"#,
                util::xml_escape(name)
            );
        }

        if host.status == HostStatus::Up && !host.ports.is_empty() {
            let _ = writeln!(out, "<ports>");
            for port in &host.ports {
                let _ = write!(
                    out,
                    r#"<port protocol="{}" portid="{}"><state state="{}" reason="{}"/>"#,
                    port.protocol.as_str(),
                    port.port,
                    port.state.as_str(),
                    util::xml_escape(&port.reason)
                );
                if let Some(service) = &port.service {
                    let _ = write!(
                        out,
                        r#"<service name="{}""#,
                        util::xml_escape(&service.name)
                    );
                    if let Some(product) = &service.product {
                        let _ = write!(out, r#" product="{}""#, util::xml_escape(product));
                    }
                    if let Some(version) = &service.version {
                        let _ = write!(out, r#" version="{}""#, util::xml_escape(version));
                    }
                    if let Some(info) = &service.info {
                        let _ = write!(out, r#" extrainfo="{}""#, util::xml_escape(info));
                    }
                    if let Some(banner) = &service.banner {
                        let _ = write!(out, r#" banner="{}""#, util::xml_escape(banner));
                    }
                    let _ = write!(out, "/>");
                    if config.default_scripts
                        && let Some(title) = &service.http_title
                    {
                        let _ = write!(
                            out,
                            r#"<script id="http-title" output="{}"/>"#,
                            util::xml_escape(&format!("{title}\n"))
                        );
                    }
                    if let Some(ssl) = &service.ssl {
                        let mut text = String::new();
                        if let Some(subject) = &ssl.subject {
                            let _ = writeln!(text, "Subject: {subject}");
                        }
                        if !ssl.san.is_empty() {
                            let _ =
                                writeln!(text, "Subject Alternative Name: {}", ssl.san.join(", "));
                        }
                        if let Some(nb) = &ssl.not_before {
                            let _ = writeln!(text, "Not valid before: {nb}");
                        }
                        if let Some(na) = &ssl.not_after {
                            let _ = writeln!(text, "Not valid after: {na}");
                        }
                        if let Some(alpn) = &ssl.alpn {
                            let _ = writeln!(text, "ALPN: {alpn}");
                        }
                        if !text.is_empty() {
                            let _ = write!(
                                out,
                                r#"<script id="ssl-cert" output="{}"/>"#,
                                util::xml_escape(&text)
                            );
                        }
                    }
                }
                let _ = writeln!(out, "</port>");
            }
            let _ = writeln!(out, "</ports>");
        }
        let _ = writeln!(out, "</host>");
    }

    let up = report
        .hosts
        .iter()
        .filter(|h| h.status == HostStatus::Up)
        .count();
    let down = report.hosts.len() - up;
    let _ = writeln!(
        out,
        r#"<runstats><finished time="{}" timestr="{}"/><hosts up="{}" down="{}" total="{}"/></runstats>"#,
        util::epoch_secs(report.finished),
        util::xml_escape(&util::format_time(report.finished)),
        up,
        down,
        report.hosts.len()
    );
    let _ = writeln!(out, "</nmaprun>");
    out
}

fn grep_escape(s: &str) -> String {
    s.replace(['\n', '\r'], " ").replace('/', "|")
}

fn render_grep(config: &Config, report: &ScanReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# rnmap {VERSION} scan initiated {} as: {}",
        util::format_time(report.started),
        report.args
    );

    for host in &report.hosts {
        let status = match host.status {
            HostStatus::Up => "Up",
            HostStatus::Down => "Down",
        };
        let _ = writeln!(
            out,
            "Host: {} ({})\tStatus: {status}",
            host.ip,
            host.hostname.clone().unwrap_or_default()
        );

        if host.status != HostStatus::Up || host.ports.is_empty() {
            continue;
        }

        let visible = visible_ports(config, &host.ports);
        if visible.is_empty() {
            continue;
        }

        let mut ports = String::new();
        for port in &visible {
            let service = port.service.as_ref();
            let name = service.map(|s| s.name.as_str()).unwrap_or("");
            let version = service.map(version_string).unwrap_or_default();
            let _ = write!(
                ports,
                "{}/{}/{}//{}//{}/, ",
                port.port,
                port.state.as_str(),
                port.protocol.as_str(),
                grep_escape(name),
                grep_escape(&version)
            );
        }
        let ports = ports.trim_end_matches(", ");
        let closed = closed_count(config, &host.ports);
        let _ = write!(
            out,
            "Host: {} ({})\tPorts: {ports}",
            host.ip,
            host.hostname.clone().unwrap_or_default()
        );
        if closed > 0 {
            let _ = write!(out, "\tIgnored State: closed ({closed})");
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(
        out,
        "# rnmap done at {}",
        util::format_time(report.finished)
    );
    out
}

pub fn print_results(config: &Config, report: &ScanReport, started: Instant) -> Result<()> {
    let elapsed = started.elapsed();
    let normal = render_normal(config, report, elapsed);
    print!("{normal}");

    if let Some(path) = &config.output.normal {
        fs::write(path, &normal)
            .with_context(|| format!("failed to write normal output to {}", path.display()))?;
    }
    if let Some(path) = &config.output.xml {
        let xml = render_xml(config, report);
        fs::write(path, xml)
            .with_context(|| format!("failed to write XML output to {}", path.display()))?;
    }
    if let Some(path) = &config.output.grep {
        let grep = render_grep(config, report);
        fs::write(path, grep)
            .with_context(|| format!("failed to write grepable output to {}", path.display()))?;
    }
    Ok(())
}
