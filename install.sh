#!/bin/sh
# Installs ssh-legacy-key-alert from the latest GitHub release (macOS only).
#
#   curl -fsSL https://raw.githubusercontent.com/elliotmoso/ssh-legacy-key-alert/main/install.sh | sh
#
# Arguments after "sh -s --" are passed to "ssh-legacy-key-alert install",
# for example: | sh -s -- -new ~/.ssh/id_ecdsa_p384 -legacy ~/.ssh/id_ed25519
set -eu

REPO="elliotmoso/ssh-legacy-key-alert"
NAME="ssh-legacy-key-alert"

fail() { echo "error: $*" >&2; exit 1; }

[ "$(uname -s)" = "Darwin" ] || fail "$NAME only supports macOS"
case "$(uname -m)" in
  arm64) ARCH=arm64 ;;
  x86_64) ARCH=amd64 ;;
  *) fail "unsupported architecture: $(uname -m)" ;;
esac

ASSET="$NAME-darwin-$ARCH"
URL="https://github.com/$REPO/releases/latest/download"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

echo "Downloading $ASSET..."
curl -fsSL "$URL/$ASSET" -o "$TMP/$ASSET" || fail "download failed: $URL/$ASSET"
curl -fsSL "$URL/checksums.txt" -o "$TMP/checksums.txt" || fail "download failed: $URL/checksums.txt"

(cd "$TMP" && grep " $ASSET\$" checksums.txt | shasum -a 256 -c - >/dev/null) \
  || fail "checksum mismatch for $ASSET"

chmod +x "$TMP/$ASSET"
"$TMP/$ASSET" install "$@"
