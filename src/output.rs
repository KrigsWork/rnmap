use crate::config::Config;
use crate::model::{HostStatus, PortResult, PortState, Protocol, ScanReport, ServiceInfo};
use crate::util;
use anyhow::{Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::time::Instant;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone)]
struct IgnoredState {
    protocol: Protocol,
    state: PortState,
    count: usize,
    reasons: Vec<(String, usize)>,
}

struct PortDisplay<'a> {
    visible: Vec<&'a PortResult>,
    ignored: Vec<IgnoredState>,
    ignored_count: usize,
}

/// State ordering used by nmap when sorting summaries of ignored states.
fn state_rank(state: PortState) -> u8 {
    match state {
        PortState::Closed => 1,
        PortState::Open => 2,
        PortState::Filtered => 3,
        PortState::Unfiltered => 6,
        PortState::OpenFiltered => 7,
    }
}

/// Mirrors `PortList::isIgnoredState` from nmap: non-open states with more
/// than 25 ports (multiplied by verbosity+1) are consolidated into the
/// "Not shown:" summary. With `--open`, closed and filtered states are always
/// consolidated.
fn is_ignored_state(state: PortState, count: usize, open_only: bool, verbosity: u8) -> bool {
    if count == 0 || state == PortState::Open {
        return false;
    }
    if state == PortState::OpenFiltered && verbosity > 2 {
        return false;
    }
    if open_only && matches!(state, PortState::Closed | PortState::Filtered) {
        return true;
    }
    let max_per_state = 25usize * (usize::from(verbosity) + 1);
    count > max_per_state
}

const PROTOCOLS: [Protocol; 2] = [Protocol::Tcp, Protocol::Udp];
const STATES: [PortState; 5] = [
    PortState::Closed,
    PortState::Open,
    PortState::Filtered,
    PortState::Unfiltered,
    PortState::OpenFiltered,
];

fn state_index(state: PortState) -> usize {
    match state {
        PortState::Closed => 0,
        PortState::Open => 1,
        PortState::Filtered => 2,
        PortState::Unfiltered => 3,
        PortState::OpenFiltered => 4,
    }
}

fn protocol_index(protocol: Protocol) -> usize {
    match protocol {
        Protocol::Tcp => 0,
        Protocol::Udp => 1,
    }
}

fn protocol_rank(protocol: Protocol) -> u8 {
    match protocol {
        Protocol::Tcp => 0,
        Protocol::Udp => 1,
    }
}

fn analyze_ports(ports: &[PortResult], open_only: bool, verbosity: u8) -> PortDisplay<'_> {
    let slots = PROTOCOLS.len() * STATES.len();
    let mut counts = [0usize; 10];
    let mut reason_maps: [BTreeMap<String, usize>; 10] = std::array::from_fn(|_| BTreeMap::new());
    for port in ports {
        let idx = protocol_index(port.protocol) * STATES.len() + state_index(port.state);
        counts[idx] += 1;
        *reason_maps[idx].entry(port.reason.clone()).or_insert(0) += 1;
    }
    debug_assert_eq!(counts.len(), slots);

    let mut ignored: Vec<IgnoredState> = Vec::new();
    let mut ignored_keys: BTreeSet<(u8, u8)> = BTreeSet::new();
    let mut ignored_count = 0usize;
    for (p_idx, protocol) in PROTOCOLS.iter().enumerate() {
        for (s_idx, state) in STATES.iter().enumerate() {
            let idx = p_idx * STATES.len() + s_idx;
            let count = counts[idx];
            if !is_ignored_state(*state, count, open_only, verbosity) {
                continue;
            }
            ignored_count += count;
            ignored_keys.insert((p_idx as u8, s_idx as u8));
            let mut reasons: Vec<(String, usize)> = reason_maps[idx]
                .iter()
                .map(|(reason, reason_count)| (reason.clone(), *reason_count))
                .collect();
            reasons.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            ignored.push(IgnoredState {
                protocol: *protocol,
                state: *state,
                count,
                reasons,
            });
        }
    }
    ignored.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| state_rank(a.state).cmp(&state_rank(b.state)))
            .then_with(|| protocol_rank(a.protocol).cmp(&protocol_rank(b.protocol)))
    });

    let visible = ports
        .iter()
        .filter(|port| {
            let key = (
                protocol_index(port.protocol) as u8,
                state_index(port.state) as u8,
            );
            !ignored_keys.contains(&key)
        })
        .collect();

    PortDisplay {
        visible,
        ignored,
        ignored_count,
    }
}

fn has_open_candidate(ports: &[PortResult]) -> bool {
    ports.iter().any(|port| {
        matches!(
            port.state,
            PortState::Open | PortState::OpenFiltered | PortState::Unfiltered
        )
    })
}

fn format_ignored_summary(ignored: &[IgnoredState]) -> String {
    let mut parts = Vec::new();
    for entry in ignored {
        let plural = if entry.count == 1 { "" } else { "s" };
        for (reason, count) in &entry.reasons {
            parts.push(format!(
                "{count} {} {} port{plural} ({reason})",
                entry.state.as_str(),
                entry.protocol.as_str()
            ));
        }
    }
    parts.join(", ")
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

fn write_http_headers_xml(service: &ServiceInfo) -> Option<String> {
    if service.http_headers.is_empty() {
        return None;
    }
    let mut text = String::new();
    for header in &service.http_headers {
        let _ = writeln!(text, "{header}");
    }
    Some(text)
}

fn write_http_security_xml(service: &ServiceInfo) -> Option<String> {
    if service.http_headers.is_empty() {
        return None;
    }
    let mut text = String::new();
    if service.http_security_headers.is_empty() {
        let _ = writeln!(text, "No known security headers found");
    } else {
        for header in &service.http_security_headers {
            let _ = writeln!(text, "{header}");
        }
    }
    Some(text)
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

    if config.has_script("http-title")
        && let Some(title) = &service.http_title
    {
        let _ = writeln!(out, "|_http-title: {title}");
    }

    if config.has_script("http-headers") && !service.http_headers.is_empty() {
        let _ = writeln!(out, "| http-headers:");
        for header in &service.http_headers {
            let _ = writeln!(out, "|   {header}");
        }
        let _ = writeln!(out, "|_  (Request type: GET)");
    }

    if config.has_script("http-methods")
        && let Some(methods) = &service.http_methods
    {
        let _ = writeln!(out, "|_http-methods: {methods}");
    }

    if config.has_script("http-server-header")
        && let Some(server) = &service.http_server
    {
        let _ = writeln!(out, "|_http-server-header: {server}");
    }

    if config.has_script("http-security-headers") && !service.http_headers.is_empty() {
        if service.http_security_headers.is_empty() {
            let _ = writeln!(
                out,
                "|_http-security-headers: No known security headers found"
            );
        } else {
            let _ = writeln!(out, "| http-security-headers:");
            let total = service.http_security_headers.len();
            for (index, header) in service.http_security_headers.iter().enumerate() {
                if index + 1 == total {
                    let _ = writeln!(out, "|_  {header}");
                } else {
                    let _ = writeln!(out, "|   {header}");
                }
            }
        }
    }

    if config.has_script("banner")
        && let Some(banner) = &service.banner
    {
        let _ = writeln!(out, "|_banner: {banner}");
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

    let mut printed_host = false;
    for host in &report.hosts {
        // Like nmap, --open suppresses hosts with no open (or possibly open) ports.
        if config.open_only && !has_open_candidate(&host.ports) {
            continue;
        }

        if printed_host {
            let _ = writeln!(out);
        }
        printed_host = true;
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

        if report.is_ping_only() || host.ports.is_empty() {
            continue;
        }

        let display = analyze_ports(&host.ports, config.open_only, config.verbosity);

        if display.ignored_count > 0 {
            if display.ignored_count == host.ports.len() {
                let _ = writeln!(
                    out,
                    "All {} scanned ports on {} are in ignored states.",
                    host.ports.len(),
                    host_label(host)
                );
            }
            let _ = writeln!(
                out,
                "Not shown: {}",
                format_ignored_summary(&display.ignored)
            );
        }

        if display.visible.is_empty() {
            continue;
        }
        if display.ignored_count == 0 {
            // nmap separates the host header from the port table with a blank
            // line unless a "Not shown" summary was printed.
            let _ = writeln!(out);
        }
        let visible = &display.visible;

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

        for port in visible {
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
    for scan in &report.scans {
        let _ = writeln!(
            out,
            r#"<scaninfo type="{}" protocol="{}" numservices="{}" services="{}"/>"#,
            scan.scan_type,
            scan.protocol.as_str(),
            scan.ports_count,
            util::xml_escape(&scan.services)
        );
    }

    for host in &report.hosts {
        if config.open_only && !has_open_candidate(&host.ports) {
            continue;
        }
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
                    if let Some(service_hostname) = &service.hostname {
                        let _ =
                            write!(out, r#" hostname="{}""#, util::xml_escape(service_hostname));
                    }
                    if let Some(banner) = &service.banner {
                        let _ = write!(out, r#" banner="{}""#, util::xml_escape(banner));
                    }
                    if service.cpe.is_empty() {
                        let _ = writeln!(out, "/>");
                    } else {
                        let _ = writeln!(out, ">");
                        for cpe in &service.cpe {
                            let _ = writeln!(out, "<cpe>{}</cpe>", util::xml_escape(cpe));
                        }
                        let _ = writeln!(out, "</service>");
                    }
                    if config.has_script("http-title")
                        && let Some(title) = &service.http_title
                    {
                        let _ = writeln!(
                            out,
                            r#"<script id="http-title" output="{}"/>"#,
                            util::xml_escape(&format!("{title}\n"))
                        );
                    }
                    if config.has_script("http-headers")
                        && let Some(text) = write_http_headers_xml(service)
                    {
                        let _ = writeln!(
                            out,
                            r#"<script id="http-headers" output="{}"/>"#,
                            util::xml_escape(&text)
                        );
                    }
                    if config.has_script("http-methods")
                        && let Some(methods) = &service.http_methods
                    {
                        let _ = writeln!(
                            out,
                            r#"<script id="http-methods" output="{}"/>"#,
                            util::xml_escape(&format!("{methods}\n"))
                        );
                    }
                    if config.has_script("http-server-header")
                        && let Some(server) = &service.http_server
                    {
                        let _ = writeln!(
                            out,
                            r#"<script id="http-server-header" output="{}"/>"#,
                            util::xml_escape(&format!("{server}\n"))
                        );
                    }
                    if config.has_script("http-security-headers")
                        && let Some(text) = write_http_security_xml(service)
                    {
                        let _ = writeln!(
                            out,
                            r#"<script id="http-security-headers" output="{}"/>"#,
                            util::xml_escape(&text)
                        );
                    }
                    if config.has_script("banner")
                        && let Some(banner) = &service.banner
                    {
                        let _ = writeln!(
                            out,
                            r#"<script id="banner" output="{}"/>"#,
                            util::xml_escape(&format!("{banner}\n"))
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
        // Like nmap, --open suppresses hosts with no open (or possibly open) ports.
        if config.open_only && !has_open_candidate(&host.ports) {
            continue;
        }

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

        let display = analyze_ports(&host.ports, config.open_only, config.verbosity);
        let mut ports = String::new();
        for port in &display.visible {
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
        let _ = write!(
            out,
            "Host: {} ({})\tPorts: {ports}",
            host.ip,
            host.hostname.clone().unwrap_or_default()
        );
        if !display.ignored.is_empty() {
            let multi_protocol = report.scans.first().is_some_and(|first| {
                report
                    .scans
                    .iter()
                    .any(|scan| scan.protocol != first.protocol)
            });
            let parts: Vec<String> = display
                .ignored
                .iter()
                .map(|entry| {
                    if multi_protocol {
                        format!(
                            "{} {} ({})",
                            entry.state.as_str(),
                            entry.protocol.as_str(),
                            entry.count
                        )
                    } else {
                        format!("{} ({})", entry.state.as_str(), entry.count)
                    }
                })
                .collect();
            let _ = write!(out, "\tIgnored State: {}", parts.join(", "));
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

#[cfg(test)]
mod tests {
    use super::*;

    fn port(number: u16, state: PortState, reason: &str) -> PortResult {
        PortResult {
            port: number,
            protocol: Protocol::Tcp,
            state,
            reason: reason.to_string(),
            service: None,
        }
    }

    fn port_with_protocol(
        number: u16,
        protocol: Protocol,
        state: PortState,
        reason: &str,
    ) -> PortResult {
        PortResult {
            port: number,
            protocol,
            state,
            reason: reason.to_string(),
            service: None,
        }
    }

    #[test]
    fn nmap_style_ignored_filtered_ports() {
        let mut ports = Vec::new();
        for number in 1..=990 {
            ports.push(port(number, PortState::Filtered, "no-response"));
        }
        for number in 1000..1006 {
            ports.push(port(number, PortState::Open, "syn-ack"));
        }
        for number in 2000..2004 {
            ports.push(port(number, PortState::Closed, "conn-refused"));
        }
        let display = analyze_ports(&ports, false, 0);
        assert_eq!(display.visible.len(), 10);
        assert_eq!(display.ignored_count, 990);
        assert_eq!(display.ignored.len(), 1);
        assert_eq!(
            format_ignored_summary(&display.ignored),
            "990 filtered tcp ports (no-response)"
        );
    }

    #[test]
    fn closed_ports_are_shown_up_to_nmap_threshold() {
        let ports: Vec<PortResult> = (1..=30)
            .map(|number| port(number, PortState::Closed, "conn-refused"))
            .collect();

        let default = analyze_ports(&ports, false, 0);
        assert!(default.visible.is_empty());
        assert_eq!(default.ignored_count, 30);

        let verbose = analyze_ports(&ports, false, 1);
        assert_eq!(verbose.visible.len(), 30);
        assert!(verbose.ignored.is_empty());
    }

    #[test]
    fn open_only_consolidates_closed_and_filtered() {
        let ports = vec![
            port(22, PortState::Closed, "conn-refused"),
            port(80, PortState::Open, "syn-ack"),
            port(443, PortState::Filtered, "no-response"),
            port(444, PortState::OpenFiltered, "no-response"),
        ];
        let display = analyze_ports(&ports, true, 0);
        assert_eq!(
            display.visible.iter().map(|p| p.port).collect::<Vec<_>>(),
            vec![80, 444]
        );
        assert_eq!(
            format_ignored_summary(&display.ignored),
            "1 closed tcp port (conn-refused), 1 filtered tcp port (no-response)"
        );
    }

    #[test]
    fn mixed_protocol_ignored_summary() {
        let mut ports = Vec::new();
        for number in 1..=30 {
            ports.push(port(number, PortState::Closed, "conn-refused"));
        }
        for number in 1..=30 {
            ports.push(port_with_protocol(
                number,
                Protocol::Udp,
                PortState::Closed,
                "port-unreachable",
            ));
        }
        ports.push(port_with_protocol(
            53,
            Protocol::Udp,
            PortState::Open,
            "udp-response",
        ));
        let display = analyze_ports(&ports, false, 0);
        assert_eq!(display.visible.len(), 1);
        assert_eq!(
            format_ignored_summary(&display.ignored),
            "30 closed tcp ports (conn-refused), 30 closed udp ports (port-unreachable)"
        );
    }

    #[test]
    fn summary_lists_larger_states_first() {
        let mut ports = Vec::new();
        for number in 1..=30 {
            ports.push(port(number, PortState::Closed, "reset"));
        }
        for number in 100..=139 {
            ports.push(port(number, PortState::Filtered, "no-response"));
        }
        let display = analyze_ports(&ports, false, 0);
        assert_eq!(
            format_ignored_summary(&display.ignored),
            "40 filtered tcp ports (no-response), 30 closed tcp ports (reset)"
        );
    }
}
