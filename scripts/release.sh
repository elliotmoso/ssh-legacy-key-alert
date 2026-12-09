#!/bin/sh
# Builds the release binaries (macOS and Linux, arm64 and amd64) and their
# checksums into dist/.
#   scripts/release.sh v0.1.0
# Then: gh release create v0.1.0 dist/* --title v0.1.0 --notes "..."
set -eu
VERSION="${1:?usage: scripts/release.sh vX.Y.Z}"
cd "$(dirname "$0")/.."
go test -race ./...
rm -rf dist && mkdir dist
for os in darwin linux; do
  for arch in arm64 amd64; do
    GOOS="$os" GOARCH="$arch" CGO_ENABLED=0 \
      go build -trimpath -ldflags "-s -w -X github.com/elliotmoso/ssh-legacy-key-alert/internal/cli.Version=$VERSION" \
      -o "dist/ssh-legacy-key-alert-$os-$arch" ./cmd/ssh-legacy-key-alert
  done
done
(cd dist && shasum -a 256 ssh-legacy-key-alert-* > checksums.txt)
cat dist/checksums.txt
