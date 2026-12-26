#!/bin/sh
# Übernimmt alarme.conf, proxmox.conf und agenten.conf auf VM 1. Bei einem Fehler bleibt die bisherige Konfiguration aktiv.
set -eu
cd "$(dirname "$0")"
DIR=/data/etc/icinga2/zones.d/master
in_icinga() { docker compose exec -T icinga2 "$@"; }
in_icinga test -d $DIR || { echo "Bitte auf dem ersten Knoten ausführen." >&2; exit 1; }
FILES="$DIR/alarme.conf $DIR/alarmregeln.conf $DIR/proxmox.conf $DIR/proxmoxregeln.conf $DIR/agenten.conf $DIR/agentenregeln.conf"
in_icinga sh -c "mkdir -p /tmp/alt && rm -f /tmp/alt/*; for f in $FILES; do [ ! -e \$f ] || cp \$f /tmp/alt/; done"
# Icinga liest in alphabetischer Reihenfolge, die Einstellungen müssen vor den Regeln kommen.
for f in alarme:alarme alarm-regeln:alarmregeln proxmox:proxmox proxmox-regeln:proxmoxregeln agenten:agenten agenten-regeln:agentenregeln; do
  in_icinga sh -c "umask 027; cat > $DIR/${f#*:}.conf" < "${f%:*}.conf"
done
if ! OUT=$(in_icinga icinga2 daemon -C 2>&1); then
  in_icinga sh -c "rm -f $FILES; cp /tmp/alt/*.conf $DIR/ 2> /dev/null || true"
  echo "$OUT" | grep -A6 critical >&2
  echo "Nicht übernommen, die bisherige Konfiguration bleibt aktiv." >&2
  exit 1
fi
docker compose kill -s HUP icinga2 > /dev/null 2>&1
sleep 3
docker compose exec -T abgleich python -m app.proxmox
echo "Übernommen. Der zweite Knoten bekommt die Konfiguration automatisch."
