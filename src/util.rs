use anyhow::{Context, Result, bail};
use chrono::{DateTime, Local};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// Parse durations such as `1s`, `500ms`, `2m`, `1h`.
pub fn parse_duration(input: &str) -> Result<Duration> {
    let s = input.trim();
    if s.is_empty() {
        bail!("empty duration");
    }

    let split = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    let (number, unit) = s.split_at(split);
    let value: f64 = number
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid duration: {input}"))?;
    if value < 0.0 || !value.is_finite() {
        bail!("invalid duration: {input}");
    }

    let seconds = match unit.trim() {
        "" | "s" | "sec" | "secs" => value,
        "ms" | "msec" => value / 1000.0,
        "m" | "min" | "mins" => value * 60.0,
        "h" | "hr" | "hrs" => value * 3600.0,
        _ => bail!("invalid duration unit in {input:?}; use ms, s, m, or h"),
    };

    Ok(Duration::from_secs_f64(seconds))
}

pub fn format_latency(d: Duration) -> String {
    format!("{:.6}", d.as_secs_f64())
}

pub fn format_time(t: SystemTime) -> String {
    let dt: DateTime<Local> = t.into();
    dt.format("%Y-%m-%d %H:%M:%S %Z").to_string()
}

pub fn epoch_secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

/// Compress a sorted list of ports into nmap-style ranges: 22,80,443,8000-8100.
pub fn format_port_ranges(ports: &[u16]) -> String {
    if ports.is_empty() {
        return String::new();
    }
    let mut sorted = ports.to_vec();
    sorted.sort_unstable();
    sorted.dedup();

    let mut parts = Vec::new();
    let mut start = sorted[0];
    let mut prev = sorted[0];
    for &port in &sorted[1..] {
        if port == prev.saturating_add(1) {
            prev = port;
            continue;
        }
        if start == prev {
            parts.push(start.to_string());
        } else {
            parts.push(format!("{start}-{prev}"));
        }
        start = port;
        prev = port;
    }
    if start == prev {
        parts.push(start.to_string());
    } else {
        parts.push(format!("{start}-{prev}"));
    }
    parts.join(",")
}

pub fn shuffle<T>(items: &mut [T]) {
    if items.len() < 2 {
        return;
    }
    for i in (1..items.len()).rev() {
        let j = (rand::random::<u64>() as usize) % (i + 1);
        items.swap(i, j);
    }
}

pub fn parse_target_list(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in content.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        out.extend(line.split_whitespace().map(str::to_string));
    }
    out
}

/// Read targets (or excludes) from a file like nmap's -iL/--excludefile.
/// A path of `-` reads from standard input.
pub fn read_targets_file(path: &Path) -> Result<Vec<String>> {
    let content = if path == Path::new("-") {
        let mut content = String::new();
        std::io::stdin()
            .read_to_string(&mut content)
            .context("failed to read targets from stdin")?;
        content
    } else {
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?
    };
    Ok(parse_target_list(&content))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("1s").unwrap(), Duration::from_secs(1));
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_duration("2m").unwrap(), Duration::from_secs(120));
        assert_eq!(parse_duration("1.5").unwrap(), Duration::from_millis(1500));
        assert!(parse_duration("1x").is_err());
    }

    #[test]
    fn port_ranges() {
        assert_eq!(format_port_ranges(&[80, 22, 23, 24, 443]), "22-24,80,443");
        assert_eq!(format_port_ranges(&[]), "");
    }

    #[test]
    fn escaping() {
        assert_eq!(xml_escape("a<b&c\"d"), "a&lt;b&amp;c&quot;d");
    }

    #[test]
    fn target_list_parsing() {
        assert_eq!(
            parse_target_list("# comment\n10.0.0.1 10.0.0.2 # inline\n\n host.example\n"),
            vec!["10.0.0.1", "10.0.0.2", "host.example"]
        );
    }
}
