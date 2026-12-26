#!/bin/sh
# Installiert den Agenten auf Linux und macOS:
#   curl -fsS https://<Monitoring-Domain>/agent/install.sh | sudo sh -s -- <Token> [weitere Optionen]
set -eu
BASE=https://@DOMAIN@/agent
[ $# -ge 1 ] || { echo "Es fehlt das Token (auf der Master-VM: ./agent-token.sh)" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "Bitte als root ausführen" >&2; exit 1; }
TOKEN=$1; shift
OS=$(uname -s | tr 'A-Z' 'a-z')
case $(uname -m) in x86_64|amd64) ARCH=amd64 ;; aarch64|arm64) ARCH=arm64 ;; *) echo "Nicht unterstützt: $(uname -m)" >&2; exit 1 ;; esac
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT
curl -fsS -o "$D/wardmon-agent" "$BASE/wardmon-agent-$OS-$ARCH"
chmod 755 "$D/wardmon-agent"
"$D/wardmon-agent" install -token "$TOKEN" "$@"
echo "Der Agent läuft."
