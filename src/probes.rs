use crate::config::Config;
use crate::model::ServiceInfo;
use regex::bytes::{Captures, Regex, RegexBuilder};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

/// Probe names used by rnmap's built-in version detection that we can also
/// evaluate against nmap-service-probes match rules.
const USED_PROBES: &[&str] = &["NULL", "GetRequest"];

#[derive(Debug, Clone)]
pub struct ProbeMatch {
    pub service: String,
    pub product: Option<String>,
    pub version: Option<String>,
    pub info: Option<String>,
    pub hostname: Option<String>,
    pub cpe: Vec<String>,
}

#[derive(Debug)]
enum Field {
    Product(Vec<u8>),
    Version(Vec<u8>),
    Info(Vec<u8>),
    Hostname(Vec<u8>),
    Cpe(Vec<u8>),
    Ignore,
}

#[derive(Debug)]
struct MatchRule {
    service: String,
    regex: Regex,
    fields: Vec<Field>,
}

#[derive(Debug, Default)]
struct ProbeDb {
    matches: HashMap<String, Vec<MatchRule>>,
    softmatches: HashMap<String, Vec<(String, Regex)>>,
    failed_regexes: usize,
}

impl ProbeDb {
    fn parse(content: &[u8]) -> Self {
        let mut db = Self::default();
        let mut probe: Option<String> = None;

        for raw_line in content.split(|&b| b == b'\n') {
            let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
            if line.is_empty() || line[0] == b'#' {
                continue;
            }
            if line.starts_with(b"Probe ") {
                probe = parse_probe_header(line);
                continue;
            }
            let Some(current) = probe.as_deref() else {
                continue;
            };
            if !USED_PROBES.contains(&current) {
                continue;
            }
            if let Some(rest) = line.strip_prefix(b"match ") {
                match parse_match_rule(rest, false) {
                    Ok(Some(rule)) => db
                        .matches
                        .entry(current.to_string())
                        .or_default()
                        .push(rule),
                    Ok(None) => {}
                    Err(()) => db.failed_regexes += 1,
                }
            } else if let Some(rest) = line.strip_prefix(b"softmatch ") {
                match parse_match_rule(rest, true) {
                    Ok(Some(rule)) => db
                        .softmatches
                        .entry(current.to_string())
                        .or_default()
                        .push((rule.service, rule.regex)),
                    Ok(None) => {}
                    Err(()) => db.failed_regexes += 1,
                }
            }
        }
        db
    }

    fn apply(&self, probe: &str, data: &[u8]) -> Option<ProbeMatch> {
        if let Some(rules) = self.matches.get(probe) {
            for rule in rules {
                let Some(caps) = rule.regex.captures(data) else {
                    continue;
                };
                let extracted = extract_fields(&rule.fields, &caps);
                return Some(ProbeMatch {
                    service: rule.service.clone(),
                    product: extracted.product,
                    version: extracted.version,
                    info: extracted.info,
                    hostname: extracted.hostname,
                    cpe: extracted.cpe,
                });
            }
        }
        if let Some(soft) = self.softmatches.get(probe) {
            for (service, regex) in soft {
                if regex.is_match(data) {
                    return Some(ProbeMatch {
                        service: service.clone(),
                        product: None,
                        version: None,
                        info: None,
                        hostname: None,
                        cpe: Vec::new(),
                    });
                }
            }
        }
        None
    }
}

fn parse_probe_header(line: &[u8]) -> Option<String> {
    let mut parts = line
        .split(|b| b.is_ascii_whitespace())
        .filter(|p| !p.is_empty());
    let keyword = parts.next()?;
    if keyword != b"Probe" {
        return None;
    }
    let protocol = parts.next()?;
    let name = parts.next()?;
    if protocol != b"TCP" {
        return None;
    }
    std::str::from_utf8(name).ok().map(str::to_string)
}

fn parse_match_rule(rest: &[u8], softmatch: bool) -> Result<Option<MatchRule>, ()> {
    // service name
    let mut pos = 0usize;
    while pos < rest.len() && !rest[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if pos == 0 {
        return Ok(None);
    }
    let service = String::from_utf8_lossy(&rest[..pos]).to_string();
    while pos < rest.len() && rest[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if rest.get(pos) != Some(&b'm') {
        return Ok(None);
    }
    pos += 1;
    let Some(&delimiter) = rest.get(pos) else {
        return Ok(None);
    };
    pos += 1;

    let mut pattern = Vec::new();
    loop {
        let Some(&byte) = rest.get(pos) else {
            return Ok(None);
        };
        pos += 1;
        if byte == b'\\' {
            pattern.push(byte);
            if let Some(&next) = rest.get(pos) {
                pattern.push(next);
                pos += 1;
            }
            continue;
        }
        if byte == delimiter {
            break;
        }
        pattern.push(byte);
    }

    // Optional regex flags directly after the closing delimiter.
    let flags_start = pos;
    while pos < rest.len() && !rest[pos].is_ascii_whitespace() {
        pos += 1;
    }
    let flags = &rest[flags_start..pos];
    if !flags.iter().all(|b| matches!(b, b'i' | b's' | b'm' | b'x')) {
        return Ok(None);
    }

    let pattern = translate_pattern(&pattern);
    let Ok(pattern_str) = String::from_utf8(pattern) else {
        return Err(());
    };
    let mut builder = RegexBuilder::new(&pattern_str);
    builder
        .unicode(false)
        .case_insensitive(flags.contains(&b'i'))
        .dot_matches_new_line(flags.contains(&b's'))
        .multi_line(flags.contains(&b'm'))
        .ignore_whitespace(flags.contains(&b'x'));
    let Ok(regex) = builder.build() else {
        return Err(());
    };

    if softmatch {
        return Ok(Some(MatchRule {
            service,
            regex,
            fields: Vec::new(),
        }));
    }

    let mut fields = Vec::new();
    while pos < rest.len() {
        while pos < rest.len() && rest[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= rest.len() {
            break;
        }
        if rest[pos..].starts_with(b"cpe:/") {
            pos += b"cpe:/".len();
            let value = read_delimited_value(rest, &mut pos, b'/');
            // Optional `a` marker after the closing slash is not part of CPE.
            if rest.get(pos) == Some(&b'a')
                && rest.get(pos + 1).is_none_or(|b| b.is_ascii_whitespace())
            {
                pos += 1;
            }
            fields.push(Field::Cpe(value));
            continue;
        }
        let kind = rest[pos];
        pos += 1;
        let Some(&field_delimiter) = rest.get(pos) else {
            break;
        };
        pos += 1;
        let value = read_delimited_value(rest, &mut pos, field_delimiter);
        let field = match kind {
            b'p' => Field::Product(value),
            b'v' => Field::Version(value),
            b'i' => Field::Info(value),
            b'h' => Field::Hostname(value),
            _ => Field::Ignore,
        };
        fields.push(field);
    }

    Ok(Some(MatchRule {
        service,
        regex,
        fields,
    }))
}

fn read_delimited_value(line: &[u8], pos: &mut usize, delimiter: u8) -> Vec<u8> {
    let mut value = Vec::new();
    while *pos < line.len() {
        let byte = line[*pos];
        *pos += 1;
        if byte == b'\\'
            && let Some(&next) = line.get(*pos)
        {
            *pos += 1;
            if next == delimiter || next == b'\\' {
                value.push(next);
            } else {
                value.push(byte);
                value.push(next);
            }
            continue;
        }
        if byte == delimiter {
            break;
        }
        value.push(byte);
    }
    value
}

/// Convert the small PCRE subset that differs from Rust's bytes regex syntax:
/// octal NUL escapes such as `\0` and `\012` are rewritten as `\xHH`.
fn translate_pattern(pattern: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(pattern.len());
    let mut i = 0;
    while i < pattern.len() {
        if pattern[i] == b'\\' && i + 1 < pattern.len() && pattern[i + 1] == b'0' {
            let mut value = 0u32;
            let mut j = i + 1;
            let mut digits = 0;
            while j < pattern.len() && digits < 3 && (b'0'..=b'7').contains(&pattern[j]) {
                value = value * 8 + (pattern[j] - b'0') as u32;
                j += 1;
                digits += 1;
            }
            out.extend_from_slice(format!("\\x{value:02x}").as_bytes());
            i = j;
            continue;
        }
        out.push(pattern[i]);
        i += 1;
    }
    out
}

fn capture_text(caps: &Captures<'_>, index: usize) -> String {
    caps.get(index)
        .map(|m| String::from_utf8_lossy(m.as_bytes()).to_string())
        .unwrap_or_default()
}

fn parse_call_args(body: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in body.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                args.push(current.trim().to_string());
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    args.push(current.trim().to_string());
    args
}

fn expand_value(raw: &[u8], caps: &Captures<'_>) -> String {
    let text = String::from_utf8_lossy(raw);
    let bytes = text.as_bytes();
    let mut out = String::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'$' {
            // Copy one UTF-8 character (or byte) at a time.
            let ch = text[i..].chars().next().unwrap_or('\u{fffd}');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() && bytes[i + 1] != b'0' {
            let mut j = i + 1;
            let mut index = 0usize;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                index = index * 10 + (bytes[j] - b'0') as usize;
                j += 1;
            }
            out.push_str(&capture_text(caps, index));
            i = j;
            continue;
        }
        let rest = &text[i..];
        if rest.starts_with("$SUBST(") || rest.starts_with("$P(") || rest.starts_with("$I(") {
            let open = rest.find('(').unwrap();
            let Some(close) = rest.find(')') else {
                out.push('$');
                i += 1;
                continue;
            };
            let name = &rest[1..open];
            let args = parse_call_args(&rest[open + 1..close]);
            let value = match name {
                "SUBST" if args.len() >= 3 => {
                    let index = args[0].parse::<usize>().unwrap_or(0);
                    let original = capture_text(caps, index);
                    original.replace(&args[1], &args[2])
                }
                "P" if !args.is_empty() => {
                    let index = args[0].parse::<usize>().unwrap_or(0);
                    capture_text(caps, index)
                        .chars()
                        .filter(|c| (' '..='~').contains(c))
                        .collect()
                }
                "I" if !args.is_empty() => {
                    let index = args[0].parse::<usize>().unwrap_or(0);
                    let big_endian = args.get(1).map(String::as_str) != Some("<");
                    let data: Vec<u8> = caps
                        .get(index)
                        .map(|m| m.as_bytes().to_vec())
                        .unwrap_or_default();
                    let mut value = 0u64;
                    for byte in data.iter().take(8) {
                        if big_endian {
                            value = (value << 8) | *byte as u64;
                        } else {
                            value = (value >> 8) | ((*byte as u64) << 56);
                        }
                    }
                    if !big_endian && data.len() < 8 {
                        value >>= 8 * (8 - data.len());
                    }
                    value.to_string()
                }
                _ => String::new(),
            };
            out.push_str(&value);
            i += close + 1;
            continue;
        }
        out.push('$');
        i += 1;
    }
    out
}

fn clean_text(value: String) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn clean_cpe(value: String) -> Option<String> {
    let value = value.trim().to_ascii_lowercase().replace(' ', "_");
    if value.is_empty() {
        None
    } else {
        Some(format!("cpe:/{value}"))
    }
}

struct ExtractedFields {
    product: Option<String>,
    version: Option<String>,
    info: Option<String>,
    hostname: Option<String>,
    cpe: Vec<String>,
}

fn extract_fields(fields: &[Field], caps: &Captures<'_>) -> ExtractedFields {
    let mut product = None;
    let mut version = None;
    let mut info = None;
    let mut hostname = None;
    let mut cpe = Vec::new();
    for field in fields {
        match field {
            Field::Product(raw) => {
                if product.is_none() {
                    product = clean_text(expand_value(raw, caps));
                }
            }
            Field::Version(raw) => {
                if version.is_none() {
                    version = clean_text(expand_value(raw, caps));
                }
            }
            Field::Info(raw) => {
                if info.is_none() {
                    info = clean_text(expand_value(raw, caps));
                }
            }
            Field::Hostname(raw) => {
                if hostname.is_none() {
                    hostname = clean_text(expand_value(raw, caps));
                }
            }
            Field::Cpe(raw) => {
                if let Some(cpe_value) = clean_cpe(expand_value(raw, caps)) {
                    cpe.push(cpe_value);
                }
            }
            Field::Ignore => {}
        }
    }
    ExtractedFields {
        product,
        version,
        info,
        hostname,
        cpe,
    }
}

fn default_servicedb() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("RNMAP_SERVICEDB") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
    }
    for candidate in [
        "/usr/share/nmap/nmap-service-probes",
        "/usr/local/share/nmap/nmap-service-probes",
    ] {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

fn load_db(path: &Path) -> Option<Arc<ProbeDb>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, Arc<ProbeDb>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cache.lock().ok()?;
    if let Some(db) = guard.get(path) {
        return Some(db.clone());
    }
    let content = fs::read(path).ok()?;
    let db = Arc::new(ProbeDb::parse(&content));
    guard.insert(path.to_path_buf(), db.clone());
    Some(db)
}

/// Apply nmap-service-probes match/softmatch rules for one of our known
/// probes (`NULL` or `GetRequest`) to a response buffer.
pub fn match_banner(probe: &str, data: &[u8], config: &Config) -> Option<ProbeMatch> {
    if data.is_empty() {
        return None;
    }
    let path = config.servicedb.clone().or_else(default_servicedb)?;
    let db = load_db(&path)?;
    db.apply(probe, data)
}

/// Merge fields from a probe merge into a service result. Existing
/// higher-quality built-in fields take precedence when both are present.
pub fn enrich_service(service: &mut ServiceInfo, matched: ProbeMatch, keep_name: bool) {
    if !keep_name && !matched.service.is_empty() && matched.service != "unknown" {
        service.name = matched.service;
    }
    if service.product.is_none() {
        service.product = matched.product;
    }
    if service.version.is_none() {
        service.version = matched.version;
    }
    if service.info.is_none() {
        service.info = matched.info;
    }
    if service.hostname.is_none() {
        service.hostname = matched.hostname;
    }
    if service.cpe.is_empty() {
        service.cpe = matched.cpe;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &[u8] = br#"
Probe TCP NULL q||
match ssh m|^SSH-([\d.]+)-OpenSSH[_-]([\w.]+)[^\r\n]*\r?\n| p/OpenSSH/ v/$2/ i/protocol $1/ cpe:/a:openbsd:openssh:$2/
softmatch ftp m|^220 [-.\w ]+ftp.*\r\n|i
Probe TCP GetRequest q|GET / HTTP/1.0\r\n\r\n|
match http m|^HTTP/1\.[01] \d+ .*\r\nServer: ([^\r\n]+)| p/$1/ o/Linux/ cpe:/o:linux:linux_kernel:6/a
Probe UDP DNSVersionBindReq q|\0\0|
match domain m|^\x00\x01| p/Test DNS/
"#;

    #[test]
    fn parses_matches_and_softmatches() {
        let db = ProbeDb::parse(SAMPLE);
        let ssh = db
            .apply("NULL", b"SSH-2.0-OpenSSH_9.6\r\n")
            .expect("ssh match");
        assert_eq!(ssh.service, "ssh");
        assert_eq!(ssh.product.as_deref(), Some("OpenSSH"));
        assert_eq!(ssh.version.as_deref(), Some("9.6"));
        assert_eq!(ssh.info.as_deref(), Some("protocol 2.0"));
        assert_eq!(ssh.cpe, vec!["cpe:/a:openbsd:openssh:9.6".to_string()]);

        let ftp = db
            .apply("NULL", b"220 Welcome to FTP server\r\n")
            .expect("softmatch");
        assert_eq!(ftp.service, "ftp");
        assert!(ftp.product.is_none());

        let http = db
            .apply(
                "GetRequest",
                b"HTTP/1.1 200 OK\r\nServer: TestServer\r\n\r\n",
            )
            .expect("http match");
        assert_eq!(http.product.as_deref(), Some("TestServer"));
        assert_eq!(http.cpe, vec!["cpe:/o:linux:linux_kernel:6".to_string()]);

        // UDP probes are ignored by the TCP matcher.
        assert!(db.apply("DNSVersionBindReq", b"\x00\x01").is_none());
    }

    #[test]
    fn helper_substitutions() {
        let db = ProbeDb::parse(
            b"Probe TCP NULL q||\nmatch test m|^A ([\\w ]+) (\\d+)$| p/App/ v/$SUBST(1,\"x\",\".\")/ i/$P(2)/\n",
        );
        let matched = db.apply("NULL", b"A axax 42").expect("match with helpers");
        assert_eq!(matched.version.as_deref(), Some("a.a."));
        assert_eq!(matched.info.as_deref(), Some("42"));
    }

    #[test]
    fn nonmatching_and_invalid_regex_are_ignored() {
        let db = ProbeDb::parse(
            b"Probe TCP NULL q||\nmatch bad m|(?=lookahead)| p/Bad/\nmatch good m|^hello| p/Greeter/\n",
        );
        assert_eq!(db.failed_regexes, 1);
        let matched = db.apply("NULL", b"hello world").expect("second rule");
        assert_eq!(matched.product.as_deref(), Some("Greeter"));
        assert!(db.apply("NULL", b"nothing").is_none());
    }
}
