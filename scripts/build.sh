#!/bin/sh
# Builds rdmcp release binaries locally (no CI): dist/<version>/rdmcp-<os>-<arch>[.exe]
# and SHA256SUMS. Usage: scripts/build.sh [version]   (default: git describe)
set -eu
cd "$(dirname "$0")/.."
version=${1:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
out="dist/$version"
rm -rf "$out"
mkdir -p "$out"
for target in windows/amd64 windows/arm64 linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
  os=${target%/*}
  arch=${target#*/}
  ext=""
  [ "$os" = windows ] && ext=".exe"
  echo "building $os/$arch"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath \
    -ldflags "-s -w -X main.Version=$version" \
    -o "$out/rdmcp-$os-$arch$ext" ./cmd/rdmcp
done
cp README.md CHANGELOG.md docs/rdmcp.example.yaml docs/04-admin-guide.md "$out/"
(cd "$out" && sha256sum rdmcp-* > SHA256SUMS)
echo "done: $out"
ls -l "$out"
