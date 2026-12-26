#!/bin/sh
# Auf VM 1: ./waechter-paket.sh <öffentliche IP VM 1> <öffentliche IP VM 2>
# Erzeugt secrets/waechter-<domain>.tar für den Wächter im HQ (enthält Geheimnisse, danach löschen).
set -eu
umask 077
cd "$(dirname "$0")"
[ $# -eq 2 ] || { sed -n '2,3p' "$0" >&2; exit 2; }
. ./.env
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT
mkdir "$D/$UI_DOMAIN"
printf '{"domain": "%s", "nodes": {"%s": "%s", "%s": "%s"}}\n' "$UI_DOMAIN" "$NODE_NAME" "$1" "$PEER_NAME" "$2" > "$D/$UI_DOMAIN/instanz.json"
cp secrets/watch-token secrets/vapid.pem "$D/$UI_DOMAIN/"
tar -cf "secrets/waechter-$UI_DOMAIN.tar" -C "$D" "$UI_DOMAIN"
echo "Fertig: secrets/waechter-$UI_DOMAIN.tar"
