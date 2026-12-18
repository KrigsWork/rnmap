use crate::config::Config;
use crate::model::{Fingerprint, Protocol, ServiceInfo, SslInfo};
use crate::ports;
use crate::probes;
use chrono::{DateTime, Utc};
use regex::Regex;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;

const HTTP_TIMEOUT: Duration = Duration::from_millis(1500);

fn tls_port(port: u16) -> bool {
    matches!(port, 443 | 465 | 636 | 853 | 993 | 995 | 8443 | 9443)
}

fn is_https_port(port: u16) -> bool {
    matches!(port, 443 | 8443 | 9443)
}

fn http_port(port: u16) -> bool {
    matches!(
        port,
        80 | 3000 | 5000 | 8000 | 8008 | 8080 | 8081 | 8888 | 9000
    )
}

// ---------------------------------------------------------------------------
// Minimal TLS client (certificate verification is intentionally disabled for
// scanning, just like nmap's SSL probes).
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &crypto_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &crypto_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn crypto_provider() -> &'static rustls::crypto::CryptoProvider {
    static PROVIDER: OnceLock<rustls::crypto::CryptoProvider> = OnceLock::new();
    PROVIDER.get_or_init(rustls::crypto::aws_lc_rs::default_provider)
}

fn tls_config() -> &'static Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG.get_or_init(|| {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("TLS protocol versions must be supported")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
            .with_no_client_auth();
        // Offer HTTP/1.1 so that ALPN negotiation leaves us with a protocol we
        // can actually speak when fingerprinting HTTPS.
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(config)
    })
}

fn server_name(host: &str) -> Option<ServerName<'static>> {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => Some(ServerName::IpAddress(rustls::pki_types::IpAddr::V4(
            v4.into(),
        ))),
        Ok(IpAddr::V6(v6)) => Some(ServerName::IpAddress(rustls::pki_types::IpAddr::V6(
            v6.into(),
        ))),
        Err(_) => ServerName::try_from(host.to_string()).ok(),
    }
}

async fn open_tls(
    ip: Ipv4Addr,
    port: u16,
    host: &str,
    timeout: Duration,
) -> Option<(TlsStream<TcpStream>, SslInfo)> {
    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    let tcp = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let name = server_name(host)?;
    let connector = TlsConnector::from(tls_config().clone());
    let stream = tokio::time::timeout(timeout, connector.connect(name, tcp))
        .await
        .ok()?
        .ok()?;
    let info = extract_ssl_info(stream.get_ref().1);
    Some((stream, info))
}

fn extract_ssl_info(conn: &rustls::ClientConnection) -> SslInfo {
    let mut info = SslInfo::default();
    if let Some(alpn) = conn.alpn_protocol() {
        info.alpn = Some(String::from_utf8_lossy(alpn).to_string());
    }
    let Some(certs) = conn.peer_certificates() else {
        return info;
    };
    let Some(cert) = certs.first() else {
        return info;
    };
    let Ok((_, parsed)) = parse_x509_certificate(cert.as_ref()) else {
        return info;
    };

    if let Some(cn) = parsed
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
    {
        info.subject = Some(format!("commonName={cn}"));
    }
    info.not_before = format_cert_time(parsed.validity().not_before.timestamp());
    info.not_after = format_cert_time(parsed.validity().not_after.timestamp());

    if let Ok(Some(san)) = parsed.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                GeneralName::DNSName(dns) => info.san.push(format!("DNS:{dns}")),
                GeneralName::IPAddress(bytes) if bytes.len() == 4 => {
                    info.san.push(format!(
                        "IP Address:{}.{}.{}.{}",
                        bytes[0], bytes[1], bytes[2], bytes[3]
                    ));
                }
                _ => {}
            }
        }
    }
    info
}

fn format_cert_time(ts: i64) -> Option<String> {
    DateTime::<Utc>::from_timestamp(ts, 0).map(|dt| dt.format("%Y-%m-%dT%H:%M:%S").to_string())
}

// ---------------------------------------------------------------------------
// HTTP probing and parsing
// ---------------------------------------------------------------------------

async fn read_some<S: AsyncRead + Unpin>(stream: &mut S, timeout: Duration, max: usize) -> Vec<u8> {
    let mut buf = vec![0u8; max];
    match tokio::time::timeout(timeout, stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            buf.truncate(n);
            buf
        }
        _ => Vec::new(),
    }
}

fn find_header_end(data: &[u8]) -> Option<usize> {
    data.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .or_else(|| data.windows(2).position(|w| w == b"\n\n").map(|p| p + 2))
}

fn header_content_length(headers: &[u8]) -> Option<usize> {
    let text = String::from_utf8_lossy(headers);
    for line in text.lines() {
        if let Some((key, value)) = line.split_once(':')
            && key.trim().eq_ignore_ascii_case("content-length")
        {
            return value.trim().parse::<usize>().ok();
        }
    }
    None
}

async fn read_http_response<S: AsyncRead + Unpin>(
    stream: &mut S,
    timeout: Duration,
    max: usize,
) -> Vec<u8> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() || data.len() >= max {
            break;
        }
        match tokio::time::timeout(remaining, stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                data.extend_from_slice(&buf[..n]);
                if let Some(end) = find_header_end(&data)
                    && let Some(len) = header_content_length(&data[..end])
                    && data.len() >= end.saturating_add(len)
                {
                    break;
                }
            }
            _ => break,
        }
    }
    data.truncate(max);
    data
}

fn build_http_request(method: &str, path: &str, host: &str) -> Vec<u8> {
    format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: rnmap/{}\r\n\
         Accept: */*\r\n\
         Connection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    )
    .into_bytes()
}

async fn http_exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    request: &[u8],
) -> Vec<u8> {
    if tokio::time::timeout(HTTP_TIMEOUT, stream.write_all(request))
        .await
        .is_err()
    {
        return Vec::new();
    }
    let _ = stream.flush().await;
    read_http_response(stream, HTTP_TIMEOUT, 16_384).await
}

async fn http_probe(
    ip: Ipv4Addr,
    port: u16,
    host: &str,
    use_tls: bool,
    method: &str,
    path: &str,
    connect_timeout: Duration,
) -> Option<(Vec<u8>, Option<SslInfo>)> {
    let request = build_http_request(method, path, host);
    if use_tls {
        let (mut stream, ssl) = open_tls(ip, port, host, connect_timeout).await?;
        let data = http_exchange(&mut stream, &request).await;
        Some((data, Some(ssl)))
    } else {
        let addr = SocketAddr::new(IpAddr::V4(ip), port);
        let mut stream = tokio::time::timeout(connect_timeout, TcpStream::connect(addr))
            .await
            .ok()?
            .ok()?;
        let data = http_exchange(&mut stream, &request).await;
        Some((data, None))
    }
}

#[derive(Debug, Default)]
struct HttpMeta {
    server: Option<String>,
    x_powered_by: Option<String>,
    location: Option<String>,
    content_type: Option<String>,
    allow: Option<String>,
    headers: Vec<String>,
    body: String,
    is_http: bool,
}

fn parse_http_response(data: &[u8]) -> HttpMeta {
    let text = String::from_utf8_lossy(data).replace("\r\n", "\n");
    let (head, body) = text.split_once("\n\n").unwrap_or((text.as_str(), ""));
    let mut lines = head.lines();
    let status_line = lines.next().map(|line| line.trim().to_string());
    let is_http = status_line
        .as_deref()
        .is_some_and(|line| line.starts_with("HTTP/"));
    let mut meta = HttpMeta {
        body: body.to_string(),
        is_http,
        ..Default::default()
    };
    for line in lines {
        let line = line.trim();
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let lower = key.trim().to_ascii_lowercase();
        let value = value.trim().to_string();
        if !is_http {
            continue;
        }
        if !line.is_empty() {
            meta.headers.push(line.to_string());
        }
        match lower.as_str() {
            "server" => meta.server = Some(value),
            "x-powered-by" => meta.x_powered_by = Some(value),
            "location" => meta.location = Some(value),
            "content-type" => meta.content_type = Some(value),
            "allow" => meta.allow = Some(value),
            _ => {}
        }
    }
    meta
}

fn is_security_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "strict-transport-security"
            | "content-security-policy"
            | "content-security-policy-report-only"
            | "x-content-type-options"
            | "x-frame-options"
            | "x-xss-protection"
            | "referrer-policy"
            | "permissions-policy"
            | "cross-origin-opener-policy"
            | "cross-origin-embedder-policy"
            | "cross-origin-resource-policy"
            | "expect-ct"
            | "public-key-pins"
    )
}

fn security_headers(headers: &[String]) -> Vec<String> {
    headers
        .iter()
        .filter(|line| {
            line.split_once(':')
                .is_some_and(|(name, _)| is_security_header(name.trim()))
        })
        .cloned()
        .collect()
}

fn extract_title(body: &str) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE
        .get_or_init(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").expect("valid title regex"));
    let raw = re.captures(body)?.get(1)?.as_str();
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let decoded = collapsed
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .trim()
        .to_string();
    if decoded.is_empty() {
        None
    } else {
        Some(decoded)
    }
}

fn site_title(meta: &HttpMeta) -> Option<String> {
    if let Some(title) = extract_title(&meta.body) {
        return Some(title);
    }
    match meta.content_type.as_deref().map(str::trim) {
        Some(ct) if !ct.is_empty() => Some(format!("Site doesn't have a title ({ct}).")),
        _ => Some("Site doesn't have a title.".to_string()),
    }
}

fn clean_fp_line(line: &str) -> String {
    let line = line.trim_end_matches('\r');
    let mut out = String::with_capacity(line.len());
    for c in line.chars() {
        if c == '\t' {
            out.push(' ');
        } else if c.is_control() {
            out.push('.');
        } else {
            out.push(c);
        }
    }
    if out.chars().count() > 220 {
        let mut truncated: String = out.chars().take(217).collect();
        truncated.push_str("...");
        truncated
    } else {
        out
    }
}

fn fingerprint_lines(data: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(data)
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let (head, body) = text.split_once("\n\n").unwrap_or((text.as_str(), ""));
    let mut lines: Vec<String> = head
        .lines()
        .take(16)
        .map(clean_fp_line)
        .filter(|line| !line.is_empty())
        .collect();
    let body = body.trim();
    if !body.is_empty()
        && !body.starts_with('<')
        && body.lines().count() <= 4
        && body.chars().count() <= 160
    {
        for line in body.lines().take(4) {
            lines.push(clean_fp_line(line));
        }
    }
    lines
}

fn build_fingerprints(responses: &[(String, Vec<u8>)]) -> Vec<Fingerprint> {
    let mut groups: Vec<Fingerprint> = Vec::new();
    for (probe, data) in responses {
        let lines = fingerprint_lines(data);
        if lines.is_empty() {
            continue;
        }
        if let Some(group) = groups.iter_mut().find(|group| group.lines == lines) {
            group.probes.push(probe.clone());
        } else {
            groups.push(Fingerprint {
                probes: vec![probe.clone()],
                lines,
            });
        }
    }
    groups
}

fn banner_fingerprint(data: &[u8]) -> Vec<Fingerprint> {
    let lines = fingerprint_lines(data);
    if lines.is_empty() {
        Vec::new()
    } else {
        vec![Fingerprint {
            probes: vec!["NULL".to_string()],
            lines,
        }]
    }
}

fn http_product(meta: &HttpMeta) -> (Option<String>, Option<String>) {
    for header in [&meta.server, &meta.x_powered_by].into_iter().flatten() {
        let token = header.split_whitespace().next().unwrap_or("");
        if token.is_empty() {
            continue;
        }
        let (product, version) = split_product_version(token);
        if product.is_some() {
            return (product, version);
        }
    }
    (None, None)
}

async fn detect_http(
    ip: Ipv4Addr,
    port: u16,
    host: &str,
    use_tls: bool,
    port_name: &str,
    connect_timeout: Duration,
    config: &Config,
) -> Option<ServiceInfo> {
    const PROBES: [(&str, &str, &str); 3] = [
        ("GetRequest", "GET", "/"),
        ("HTTPOptions", "OPTIONS", "/"),
        ("FourOhFourRequest", "GET", "/nmaplowercheck"),
    ];

    let mut responses: Vec<(String, Vec<u8>)> = Vec::new();
    let mut ssl: Option<SslInfo> = None;
    for (name, method, path) in PROBES {
        if let Some((data, info)) =
            http_probe(ip, port, host, use_tls, method, path, connect_timeout).await
        {
            if ssl.is_none() {
                ssl = info;
            }
            if !data.is_empty() {
                responses.push((name.to_string(), data));
            }
        }
    }

    let primary = responses
        .iter()
        .find(|(name, data)| name == "GetRequest" && parse_http_response(data).is_http)
        .or_else(|| {
            responses
                .iter()
                .find(|(_, data)| parse_http_response(data).is_http)
        });
    let Some((_, primary_data)) = primary else {
        return ssl.map(|ssl| ServiceInfo {
            name: if use_tls {
                format!("ssl/{port_name}")
            } else {
                port_name.to_string()
            },
            ssl: Some(ssl),
            ..Default::default()
        });
    };

    let meta = parse_http_response(primary_data);
    if !meta.is_http {
        return ssl.map(|ssl| ServiceInfo {
            name: if use_tls {
                format!("ssl/{port_name}")
            } else {
                port_name.to_string()
            },
            ssl: Some(ssl),
            ..Default::default()
        });
    }

    let (mut product, mut version) = http_product(&meta);
    let mut info = meta.location.as_ref().map(|l| format!("redirect: {l}"));
    let mut hostname = None;
    let mut cpe = Vec::new();
    if product.is_none()
        && let Some(matched) = probes::match_banner("GetRequest", primary_data, config)
    {
        product = matched.product;
        if version.is_none() {
            version = matched.version;
        }
        if info.is_none() {
            info = matched.info;
        }
        hostname = matched.hostname;
        cpe = matched.cpe;
    }
    let http_title = site_title(&meta);
    let fingerprints = build_fingerprints(&responses);
    let options_meta = responses
        .iter()
        .find(|(name, _)| name == "HTTPOptions")
        .map(|(_, data)| parse_http_response(data))
        .filter(|options| options.is_http);
    let allow = options_meta
        .as_ref()
        .and_then(|options| options.allow.clone())
        .or_else(|| meta.allow.clone());
    let http_methods = allow
        .map(|value| format!("Supported Methods: {value}"))
        .filter(|value| !value.trim().is_empty());
    let http_headers = meta.headers.clone();
    let http_security_headers = security_headers(&http_headers);
    let http_server = meta.server.clone();
    let name = if use_tls {
        let inner = match port_name {
            "unknown" | "http" | "http-proxy" | "https" => "https",
            other => other,
        };
        format!("ssl/{inner}")
    } else {
        "http".to_string()
    };

    Some(ServiceInfo {
        name,
        product,
        version,
        info,
        hostname,
        cpe,
        banner: first_line(primary_data),
        ssl,
        fingerprints,
        http_title,
        http_headers,
        http_methods,
        http_server,
        http_security_headers,
    })
}

// ---------------------------------------------------------------------------
// Banner / protocol parsers
// ---------------------------------------------------------------------------

fn first_line(data: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(data);
    text.lines()
        .next()
        .map(|line| line.trim().trim_end_matches('\r').to_string())
        .filter(|line| !line.is_empty())
}

fn canonical_product(product: &str) -> String {
    match product.to_ascii_lowercase().as_str() {
        "openssh" => "OpenSSH".to_string(),
        "nginx" => "nginx".to_string(),
        "simplehttp" => "SimpleHTTP".to_string(),
        "apache" | "httpd" => "Apache httpd".to_string(),
        "lighttpd" => "lighttpd".to_string(),
        "iis" | "microsoft-iis" => "Microsoft IIS".to_string(),
        "postfix" => "Postfix".to_string(),
        "exim" => "Exim".to_string(),
        "sendmail" => "Sendmail".to_string(),
        "vsftpd" => "vsftpd".to_string(),
        "proftpd" => "ProFTPD".to_string(),
        "pure-ftpd" => "Pure-FTPd".to_string(),
        "dropbear" => "Dropbear".to_string(),
        "redis" => "Redis".to_string(),
        "memcached" => "Memcached".to_string(),
        "mysql" => "MySQL".to_string(),
        "mariadb" => "MariaDB".to_string(),
        other => {
            let mut chars = other.chars();
            match chars.next() {
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                None => String::new(),
            }
        }
    }
}

fn split_product_version(token: &str) -> (Option<String>, Option<String>) {
    let token = token
        .trim()
        .trim_matches(|c: char| c == '(' || c == ')' || c == ',' || c == ';');
    if token.is_empty() {
        return (None, None);
    }
    if let Some((product, version)) = token.split_once('/') {
        let version = version
            .split_whitespace()
            .next()
            .map(|v| {
                v.trim_matches(|c: char| {
                    !c.is_ascii_alphanumeric() && c != '.' && c != '_' && c != '-'
                })
            })
            .filter(|v| !v.is_empty())
            .map(|v| v.to_string());
        return (Some(canonical_product(product)), version);
    }
    if let Some((product, version)) = token.split_once('_')
        && version.chars().next().is_some_and(|c| c.is_ascii_digit())
    {
        return (Some(canonical_product(product)), Some(version.to_string()));
    }
    if let Some((product, version)) = token.split_once(' ')
        && version.chars().next().is_some_and(|c| c.is_ascii_digit())
    {
        return (Some(canonical_product(product)), Some(version.to_string()));
    }
    (Some(canonical_product(token)), None)
}

fn parse_ssh(line: &str) -> ServiceInfo {
    // SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5
    let software = line.splitn(3, '-').nth(2).unwrap_or("").trim();
    let mut parts = software.splitn(2, ' ');
    let software = parts.next().unwrap_or("");
    let comment = parts
        .next()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let (product, version) = split_product_version(software);
    ServiceInfo {
        name: "ssh".to_string(),
        product,
        version,
        info: comment,
        banner: Some(line.to_string()),
        ..Default::default()
    }
}

fn parse_ftp_smtp(data: &[u8]) -> ServiceInfo {
    let line = first_line(data).unwrap_or_default();
    let lower = line.to_ascii_lowercase();

    if let Some(pos) = lower.find("vsftpd") {
        let rest = &line[pos..];
        let (product, version) =
            split_product_version(rest.split_whitespace().next().unwrap_or(rest));
        return ServiceInfo {
            name: "ftp".to_string(),
            product,
            version,
            banner: Some(line),
            ..Default::default()
        };
    }
    if lower.contains("proftpd") {
        let token = line
            .split_whitespace()
            .find(|t| t.to_ascii_lowercase().contains("proftpd"))
            .unwrap_or("ProFTPD");
        let (product, version) = split_product_version(token);
        return ServiceInfo {
            name: "ftp".to_string(),
            product,
            version,
            banner: Some(line),
            ..Default::default()
        };
    }
    if lower.contains("pure-ftpd") {
        let token = line
            .split_whitespace()
            .find(|t| t.to_ascii_lowercase().contains("pure-ftpd"))
            .unwrap_or("Pure-FTPd");
        let (product, version) = split_product_version(token);
        return ServiceInfo {
            name: "ftp".to_string(),
            product,
            version,
            banner: Some(line),
            ..Default::default()
        };
    }

    let smtp_products = ["postfix", "exim", "sendmail", "opensmtpd", "microsoft"];
    for product in smtp_products {
        if lower.contains(product) {
            let token = line
                .split_whitespace()
                .find(|t| t.to_ascii_lowercase().contains(product))
                .unwrap_or(product);
            let (p, v) = split_product_version(token);
            return ServiceInfo {
                name: "smtp".to_string(),
                product: p.or_else(|| Some(canonical_product(product))),
                version: v,
                banner: Some(line),
                ..Default::default()
            };
        }
    }

    ServiceInfo {
        name: if lower.starts_with("220") {
            "ftp".to_string()
        } else {
            "unknown".to_string()
        },
        banner: Some(line),
        ..Default::default()
    }
}

fn parse_mysql(data: &[u8]) -> Option<ServiceInfo> {
    if data.len() < 6 || data[4] != 0x0a {
        return None;
    }
    let version_bytes = &data[5..];
    let end = version_bytes.iter().position(|&b| b == 0)?;
    let version = String::from_utf8_lossy(&version_bytes[..end]).to_string();
    Some(ServiceInfo {
        name: "mysql".to_string(),
        product: Some("MySQL".to_string()),
        version: Some(version),
        banner: first_line(data),
        ..Default::default()
    })
}

fn parse_redis(data: &[u8]) -> ServiceInfo {
    let text = String::from_utf8_lossy(data);
    let version = text
        .lines()
        .find_map(|line| line.strip_prefix("redis_version:"))
        .map(|v| v.trim().to_string());
    ServiceInfo {
        name: "redis".to_string(),
        product: Some("Redis".to_string()),
        version,
        banner: first_line(data),
        ..Default::default()
    }
}

fn parse_memcached(data: &[u8]) -> ServiceInfo {
    let line = first_line(data).unwrap_or_default();
    let version = line.strip_prefix("VERSION ").map(|v| v.trim().to_string());
    ServiceInfo {
        name: "memcache".to_string(),
        product: Some("Memcached".to_string()),
        version,
        banner: Some(line),
        ..Default::default()
    }
}

fn product_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(openssh|nginx|apache|httpd|lighttpd|microsoft-iis|iis|postfix|exim|sendmail|vsftpd|proftpd|pure-ftpd|dropbear|redis|memcached|mysql|mariadb)[/ _-]?v?([0-9][a-z0-9._-]*)",
        )
        .expect("valid product regex")
    })
}

fn parse_generic(data: &[u8], port_name: &str) -> ServiceInfo {
    let text = String::from_utf8_lossy(data);
    let line = first_line(data).unwrap_or_default();

    if let Some(caps) = product_regex().captures(&text) {
        let product = caps.get(1).map(|m| canonical_product(m.as_str()));
        let version = caps.get(2).map(|m| m.as_str().to_string());
        return ServiceInfo {
            name: port_name.to_string(),
            product,
            version,
            banner: Some(line),
            ..Default::default()
        };
    }

    ServiceInfo {
        name: port_name.to_string(),
        banner: if line.is_empty() { None } else { Some(line) },
        fingerprints: banner_fingerprint(data),
        ..Default::default()
    }
}

pub async fn detect(
    ip: Ipv4Addr,
    port: u16,
    hostname: Option<&str>,
    config: &Config,
) -> Option<ServiceInfo> {
    if config.version_intensity == 0 {
        return None;
    }

    let port_name =
        ports::service_name(port, Protocol::Tcp).unwrap_or_else(|| "unknown".to_string());
    let host = hostname
        .map(str::to_string)
        .unwrap_or_else(|| ip.to_string());

    if config.version_intensity < 2 {
        return Some(ServiceInfo {
            name: port_name,
            ..Default::default()
        });
    }

    let connect_timeout = config.connect_timeout;

    // TLS services ------------------------------------------------------
    if tls_port(port) {
        if let Some((mut stream, ssl)) = open_tls(ip, port, &host, connect_timeout).await {
            if is_https_port(port)
                || matches!(
                    port_name.as_str(),
                    "https" | "https-alt" | "http" | "http-proxy"
                )
            {
                drop(stream);
                if let Some(info) =
                    detect_http(ip, port, &host, true, &port_name, connect_timeout, config).await
                {
                    return Some(info);
                }
                let name = match port_name.as_str() {
                    "https" | "http" | "http-proxy" | "unknown" => "ssl/https".to_string(),
                    other => format!("ssl/{other}"),
                };
                return Some(ServiceInfo {
                    name,
                    ssl: Some(ssl),
                    ..Default::default()
                });
            }

            // Non-HTTP TLS port (IMAP/SMTP/POP3 etc.): try to read a banner.
            let data = read_some(&mut stream, Duration::from_millis(800), 4096).await;
            if data.starts_with(b"HTTP/") {
                drop(stream);
                if let Some(info) =
                    detect_http(ip, port, &host, true, &port_name, connect_timeout, config).await
                {
                    return Some(info);
                }
            }
            return Some(ServiceInfo {
                name: format!("ssl/{port_name}"),
                ssl: Some(ssl),
                ..Default::default()
            });
        }

        // TLS failed: maybe plain HTTP is running on a TLS-looking port.
        if is_https_port(port)
            && let Some(info) =
                detect_http(ip, port, &host, false, &port_name, connect_timeout, config).await
        {
            return Some(info);
        }
        return Some(ServiceInfo {
            name: port_name,
            ..Default::default()
        });
    }

    // Plain HTTP --------------------------------------------------------
    if http_port(port)
        && let Some(info) =
            detect_http(ip, port, &host, false, &port_name, connect_timeout, config).await
    {
        return Some(info);
    }

    // Banner-grabbing and protocol-specific probes ----------------------
    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    let mut stream = tokio::time::timeout(connect_timeout, TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;

    let data = if port == 6379 {
        let _ = stream.write_all(b"INFO server\r\n").await;
        read_some(&mut stream, Duration::from_millis(1000), 8192).await
    } else if port == 11211 {
        let _ = stream.write_all(b"version\r\n").await;
        read_some(&mut stream, Duration::from_millis(1000), 4096).await
    } else if port == 5432 {
        // PostgreSQL SSLRequest: length 8, code 80877103.
        let _ = stream.write_all(&[0, 0, 0, 8, 4, 210, 22, 47]).await;
        read_some(&mut stream, Duration::from_millis(1000), 64).await
    } else {
        read_some(&mut stream, Duration::from_millis(800), 4096).await
    };

    if data.is_empty() {
        // Silent service: try HTTP, then TLS (with HTTP inside) on any port,
        // not just well-known ones. This mirrors nmap's probe-any-open-port
        // behavior for common protocols.
        if let Some((probe_data, _)) =
            http_probe(ip, port, &host, false, "GET", "/", connect_timeout).await
            && probe_data.starts_with(b"HTTP/")
            && let Some(info) =
                detect_http(ip, port, &host, false, &port_name, connect_timeout, config).await
        {
            return Some(info);
        }

        if let Some((mut tls_stream, ssl)) = open_tls(ip, port, &host, connect_timeout).await {
            let request = build_http_request("GET", "/", &host);
            let tls_data = http_exchange(&mut tls_stream, &request).await;
            if tls_data.starts_with(b"HTTP/") {
                drop(tls_stream);
                if let Some(info) =
                    detect_http(ip, port, &host, true, &port_name, connect_timeout, config).await
                {
                    return Some(info);
                }
            }
            let name = match port_name.as_str() {
                "unknown" | "http" | "http-proxy" | "https" => "ssl/https".to_string(),
                other => format!("ssl/{other}"),
            };
            return Some(ServiceInfo {
                name,
                ssl: Some(ssl),
                ..Default::default()
            });
        }

        return Some(ServiceInfo {
            name: port_name,
            ..Default::default()
        });
    }

    let text = String::from_utf8_lossy(&data);
    if text.starts_with("HTTP/") {
        drop(stream);
        if let Some(info) =
            detect_http(ip, port, &host, false, &port_name, connect_timeout, config).await
        {
            return Some(info);
        }
    }
    if text.starts_with("SSH-") {
        Some(parse_ssh(first_line(&data).unwrap_or_default().as_str()))
    } else if port == 3306 || data.get(4) == Some(&0x0a) {
        parse_mysql(&data).or_else(|| Some(parse_generic(&data, &port_name)))
    } else if text.starts_with("+PONG") || text.contains("redis_version:") {
        Some(parse_redis(&data))
    } else if text.starts_with("VERSION ") {
        Some(parse_memcached(&data))
    } else if port == 5432 {
        Some(ServiceInfo {
            name: "postgresql".to_string(),
            product: Some("PostgreSQL".to_string()),
            banner: first_line(&data),
            ..Default::default()
        })
    } else if text.starts_with("220") {
        Some(parse_ftp_smtp(&data))
    } else {
        let mut info = parse_generic(&data, &port_name);
        if info.product.is_none()
            && let Some(matched) = probes::match_banner("NULL", &data, config)
        {
            probes::enrich_service(&mut info, matched, false);
            if info.banner.is_none() {
                info.banner = first_line(&data);
            }
        }
        Some(info)
    }
}
