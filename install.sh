#!/bin/sh
# Clad installer — https://clad.sh
# Usage: curl -fsSL https://clad.sh/install.sh | sh
set -e

VERSION="0.3.2"
REPO="Grundlab/clad"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
BINARY="clad"

# Detect OS and architecture
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "$ARCH" in
  x86_64|amd64) ARCH="x86_64" ;;
  aarch64|arm64) ARCH="aarch64" ;;
  *) echo "Unsupported architecture: $ARCH"; exit 1 ;;
esac

case "$OS" in
  linux) TARGET="${ARCH}-unknown-linux-gnu" ;;
  darwin) TARGET="${ARCH}-apple-darwin" ;;
  *) echo "Unsupported OS: $OS"; exit 1 ;;
esac

echo "Installing clad v${VERSION} (${TARGET})..."

# Try GitHub releases first, fall back to cargo install
RELEASE_URL="https://github.com/${REPO}/releases/download/v${VERSION}/clad-${TARGET}"

if command -v curl >/dev/null 2>&1; then
  HTTP_CODE=$(curl -sL -o /dev/null -w "%{http_code}" "$RELEASE_URL" 2>/dev/null || echo "000")
elif command -v wget >/dev/null 2>&1; then
  HTTP_CODE=$(wget --spider -S "$RELEASE_URL" 2>&1 | grep "HTTP/" | tail -1 | awk '{print $2}' || echo "000")
else
  HTTP_CODE="000"
fi

if [ "$HTTP_CODE" = "200" ]; then
  # Download pre-built binary
  TMP="$(mktemp)"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$RELEASE_URL" -o "$TMP"
  else
    wget -qO "$TMP" "$RELEASE_URL"
  fi
  chmod +x "$TMP"

  # Install
  if [ -w "$INSTALL_DIR" ]; then
    mv "$TMP" "${INSTALL_DIR}/${BINARY}"
  else
    echo "Installing to ${INSTALL_DIR} (requires sudo)..."
    sudo mv "$TMP" "${INSTALL_DIR}/${BINARY}"
  fi

  echo "Installed clad v${VERSION} to ${INSTALL_DIR}/${BINARY}"
else
  # No pre-built binary available, fall back to cargo
  echo "No pre-built binary for ${TARGET}. Installing via cargo..."
  if ! command -v cargo >/dev/null 2>&1; then
    echo "cargo not found. Install Rust first: https://rustup.rs"
    exit 1
  fi
  cargo install clad --version "$VERSION"
  echo "Installed clad v${VERSION} via cargo"
fi

echo ""
echo "Run 'clad --help' to get started."
echo "Docs: https://clad.sh"
