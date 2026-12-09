#!/bin/sh
# Installs ssh-legacy-key-alert from the latest GitHub release (macOS or Linux).
#
#   curl -fsSL https://raw.githubusercontent.com/elliotmoso/ssh-legacy-key-alert/main/install.sh | sh
#
# Arguments after "sh -s --" are passed to "ssh-legacy-key-alert install",
# for example: | sh -s -- -standalone -legacy ~/.ssh/id_ed25519
set -eu

REPO="elliotmoso/ssh-legacy-key-alert"
NAME="ssh-legacy-key-alert"

fail() { echo "error: $*" >&2; exit 1; }

case "$(uname -s)" in
  Darwin) OS=darwin ;;
  Linux) OS=linux ;;
  *) fail "unsupported system: $(uname -s) (macOS and Linux only)" ;;
esac
case "$(uname -m)" in
  arm64 | aarch64) ARCH=arm64 ;;
  x86_64 | amd64) ARCH=amd64 ;;
  *) fail "unsupported architecture: $(uname -m)" ;;
esac

if command -v sha256sum >/dev/null 2>&1; then
  SHA256="sha256sum -c -"
elif command -v shasum >/dev/null 2>&1; then
  SHA256="shasum -a 256 -c -"
else
  fail "need sha256sum or shasum to check the download"
fi

ASSET="$NAME-$OS-$ARCH"
URL="https://github.com/$REPO/releases/latest/download"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

echo "Downloading $ASSET..."
curl -fsSL "$URL/$ASSET" -o "$TMP/$ASSET" || fail "download failed: $URL/$ASSET"
curl -fsSL "$URL/checksums.txt" -o "$TMP/checksums.txt" || fail "download failed: $URL/checksums.txt"

(cd "$TMP" && grep " $ASSET\$" checksums.txt | $SHA256 >/dev/null) \
  || fail "checksum mismatch for $ASSET"

chmod +x "$TMP/$ASSET"
"$TMP/$ASSET" install "$@"
