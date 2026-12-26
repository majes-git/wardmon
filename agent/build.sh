#!/bin/sh
# Übersetzt den Agenten für alle Systeme nach ../deploy/agent-dist/
set -eu
cd "$(dirname "$0")"
V=${1:-0.7}
OUT=../deploy/agent-dist
mkdir -p $OUT
for t in linux/amd64 linux/arm64 windows/amd64 darwin/amd64 darwin/arm64; do
  os=${t%/*} arch=${t#*/} ext=
  [ "$os" != windows ] || ext=.exe
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.version=$V" -o "$OUT/wardmon-agent-$os-$arch$ext" .
done
(cd $OUT && sha256sum wardmon-agent-* > SHA256SUMS)
