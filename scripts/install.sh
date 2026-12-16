#!/usr/bin/env bash
# Build rnmap in release mode and install the binary.
# Usage:
#   scripts/install.sh            # install to ~/.local/bin/rnmap
#   scripts/install.sh --system   # install to /usr/local/bin/rnmap (uses sudo if needed)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"
USE_SUDO=0

usage() {
    cat <<'EOF'
Usage: scripts/install.sh [--system]

Options:
  --system     Install to /usr/local/bin (requires write access or sudo)
  -h, --help   Show this help

Environment:
  INSTALL_DIR  Custom installation directory (default: ~/.local/bin)
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --system)
            INSTALL_DIR="/usr/local/bin"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if ! command -v cargo >/dev/null 2>&1; then
    echo "error: cargo not found. Install Rust 1.85+ (see INSTALL.md)." >&2
    exit 1
fi

cd "$ROOT"
echo "Building rnmap (release)..."
cargo build --release --locked

TARGET="$ROOT/target/release/rnmap"
if [[ ! -x "$TARGET" ]]; then
    echo "error: build succeeded but $TARGET was not found" >&2
    exit 1
fi

if [[ -d "$INSTALL_DIR" && ! -w "$INSTALL_DIR" ]] || [[ ! -d "$INSTALL_DIR" && ! -w "$(dirname "$INSTALL_DIR")" ]]; then
    if [[ "$INSTALL_DIR" == /usr/local/bin || "$INSTALL_DIR" == /usr/bin || "$INSTALL_DIR" == /bin ]]; then
        USE_SUDO=1
    else
        echo "error: no write permission for $INSTALL_DIR (set INSTALL_DIR or use sudo)" >&2
        exit 1
    fi
fi

if [[ $USE_SUDO -eq 1 ]]; then
    sudo install -Dm755 "$TARGET" "$INSTALL_DIR/rnmap"
else
    install -Dm755 "$TARGET" "$INSTALL_DIR/rnmap"
fi

echo "Installed: $INSTALL_DIR/rnmap"
case ":$PATH:" in
    *":$INSTALL_DIR:"*) ;;
    *)
        echo
        echo "Note: $INSTALL_DIR is not in your PATH. Add it with:"
        echo "  echo 'export PATH=\"$INSTALL_DIR:\$PATH\"' >> ~/.bashrc && source ~/.bashrc"
        ;;
esac

"$INSTALL_DIR/rnmap" --version
