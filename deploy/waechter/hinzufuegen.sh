#!/bin/sh
# Im HQ: ./hinzufuegen.sh <paket.tar>   nimmt eine Instanz auf (Paket von waechter-paket.sh)
set -eu
umask 077
cd "$(dirname "$0")"
[ $# -eq 1 ] || { sed -n '2p' "$0" >&2; exit 2; }
mkdir -p instanzen state
tar -xf "$1" -C instanzen
[ -e mail.env ] || { cp ../mail.env.example mail.env; echo "Bitte mail.env ausfüllen. Der Mailserver darf nicht im RZ stehen."; }
chown -R 65534:65534 instanzen state
docker compose up -d --force-recreate
