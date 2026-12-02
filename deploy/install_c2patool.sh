#!/usr/bin/env bash
# Install the pinned official c2patool (contentauth/c2patool, Linux x86_64) and check its SHA-256.
# One place for the pin: Dockerfile and both setup scripts call this file.
# v0.29.0 (12 Nov 2026) publishes Linux binaries for x86_64 only: there is no arm64 Linux asset.
set -euo pipefail

C2PATOOL_VERSION="0.29.0"
C2PATOOL_SHA256="af5494722fc8c3f239980f36ceb3acf496d1481850d356a4bb34777b33b08043"
DEST="${DEST:-/usr/local/bin}"

case "$(uname -m)" in
  x86_64|amd64) ;;
  *) echo "c2patool v${C2PATOOL_VERSION} has no Linux $(uname -m) binary. Use an x86_64 host (Docker: --platform linux/amd64)." >&2; exit 1 ;;
esac

URL="https://github.com/contentauth/c2patool/releases/download/v${C2PATOOL_VERSION}/v${C2PATOOL_VERSION}-x86_64-unknown-linux-gnu.tar.gz"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
curl -fsSL -o "$TMP/c2patool.tgz" "$URL"
echo "${C2PATOOL_SHA256}  $TMP/c2patool.tgz" | sha256sum -c -
tar -xzf "$TMP/c2patool.tgz" -C "$TMP" c2patool/c2patool
install -m 0755 "$TMP/c2patool/c2patool" "$DEST/c2patool"
"$DEST/c2patool" --version
