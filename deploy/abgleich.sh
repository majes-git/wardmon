#!/bin/sh
# Von Icinga als Check aufgerufen. Startet den Abgleich einer Proxmox-Quelle auf diesem Knoten.
OUT=$(printf %s "$PVE_TOKEN" | curl -sS --max-time 100 --connect-timeout 3 -H @/monitoring/notify-header \
  --data-urlencode "quelle=$PVE_QUELLE" --data-urlencode "server=$PVE_SERVER" --data-urlencode "token@-" \
  http://abgleich:8000/abgleich 2>&1)
CODE=$(printf '%s\n' "$OUT" | head -n 1)
case $CODE in
  [0-3]) printf '%s\n' "$OUT" | tail -n +2; exit "$CODE" ;;
  *) echo "Der Abgleich-Dienst antwortet nicht: $OUT"; exit 3 ;;
esac
