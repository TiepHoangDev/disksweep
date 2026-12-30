#!/usr/bin/env bash
# Build Windows and Linux binaries into dist/.
set -euo pipefail
cd "$(dirname "$0")"
version=$(git describe --tags --always --dirty 2>/dev/null || echo dev)
commit=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
ldflags="-s -w -X main.version=$version -X main.commit=$commit"
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$ldflags" -o dist/disksweep.exe ./cmd/disksweep
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$ldflags" -o dist/disksweep-linux-amd64 ./cmd/disksweep
echo "dist/disksweep.exe dist/disksweep-linux-amd64 ($version)"
