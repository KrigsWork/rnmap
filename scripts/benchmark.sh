#!/usr/bin/env bash
# Compare rnmap connect-scan performance and open ports with nmap.
# Usage: scripts/benchmark.sh [target] [ports]
# Defaults: 127.0.0.1 and all 65535 TCP ports ("-").
# Set RNMAP=/path/to/rnmap or NMAP=/path/to/nmap to override binaries.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RNMAP="${RNMAP:-$ROOT/target/release/rnmap}"
NMAP="${NMAP:-nmap}"
TARGET="${1:-127.0.0.1}"
PORTS="${2:--}"

if [[ ! -x "$RNMAP" ]]; then
    echo "rnmap binary not found at $RNMAP; run: cargo build --release" >&2
    exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

now() { date +%s.%N; }
elapsed() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.3f", b - a }'; }

echo "Target: $TARGET, ports: $PORTS"
echo

start="$(now)"
"$RNMAP" -sT -Pn -p "$PORTS" "$TARGET" -oG "$TMP/rnmap.gnmap" >"$TMP/rnmap.out" 2>&1
end="$(now)"
rnmap_time="$(elapsed "$start" "$end")"
grep -oE '[0-9]+/open/tcp' "$TMP/rnmap.gnmap" 2>/dev/null | cut -d/ -f1 | sort -n -u >"$TMP/rnmap.open" || true
rnmap_open="$(wc -l <"$TMP/rnmap.open" | tr -d ' ')"
printf 'rnmap: %6s s  (%s open TCP ports)\n' "$rnmap_time" "$rnmap_open"

if command -v "$NMAP" >/dev/null 2>&1; then
    start="$(now)"
    "$NMAP" -sT -Pn -p "$PORTS" "$TARGET" -oG "$TMP/nmap.gnmap" >"$TMP/nmap.out" 2>&1
    end="$(now)"
    nmap_time="$(elapsed "$start" "$end")"
    grep -oE '[0-9]+/open/tcp' "$TMP/nmap.gnmap" 2>/dev/null | cut -d/ -f1 | sort -n -u >"$TMP/nmap.open" || true
    nmap_open="$(wc -l <"$TMP/nmap.open" | tr -d ' ')"
    printf 'nmap:  %6s s  (%s open TCP ports)\n' "$nmap_time" "$nmap_open"

    if cmp -s "$TMP/rnmap.open" "$TMP/nmap.open"; then
        echo "Open port sets: identical"
    else
        echo "Open port sets differ:"
        echo "  only in rnmap: $(comm -23 "$TMP/rnmap.open" "$TMP/nmap.open" | tr '\n' ' ')"
        echo "  only in nmap:  $(comm -13 "$TMP/rnmap.open" "$TMP/nmap.open" | tr '\n' ' ')"
    fi
else
    echo "nmap not found; skipping comparison"
fi
