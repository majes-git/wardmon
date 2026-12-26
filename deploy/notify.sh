#!/bin/sh
# Von Icinga aufgerufen. Übergibt einen Alarm an die Web-UI dieses Knotens, ersatzweise an die des anderen.
set -u
post() {
  curl -sS --fail --max-time 25 "$@" -H @/monitoring/notify-header \
    --data-urlencode "user=${N_USER:-}" --data-urlencode "type=${N_TYPE:-}" --data-urlencode "host=${N_HOST:-}" \
    --data-urlencode "service=${N_SERVICE:-}" --data-urlencode "state=${N_STATE:-}" \
    --data-urlencode "output=${N_OUTPUT:-}" --data-urlencode "author=${N_AUTHOR:-}" \
    --data-urlencode "comment=${N_COMMENT:-}" > /dev/null
}
post --connect-timeout 3 http://ui:8000/internal/notify && exit 0
post --connect-timeout 5 --cacert /var/lib/icinga2/certs/ca.crt "https://$PEER_NAME:8443/internal/notify"
