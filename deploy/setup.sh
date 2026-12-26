#!/bin/sh
# Richtet einen der beiden Monitoring-Knoten ein.
#
# Auf VM 1:  ./setup.sh first mon1 mon2 <IP von mon2> monitoring.example.com
#            erzeugt secrets/join.tar, die Datei gehört auf VM 2 (enthält Geheimnisse, danach löschen)
# Auf VM 2:  ./setup.sh join mon2 mon1 <IP von mon1> monitoring.example.com join.tar
set -eu
umask 077
cd "$(dirname "$0")"
usage() { sed -n '2,6p' "$0" >&2; exit 2; }
[ $# -ge 5 ] || usage
MODE=$1 NODE=$2 PEER=$3 PEER_IP=$4 DOMAIN=$5
for v in "$NODE" "$PEER"; do case $v in *[!a-z0-9-]*|"") echo "Knotennamen: nur a-z, 0-9 und -" >&2; exit 2;; esac; done
[ ! -e .env ] || { echo "Dieser Knoten ist schon eingerichtet (.env existiert)." >&2; exit 1; }
in_icinga() { docker compose exec -T icinga2 "$@"; }

wait_icinga() {
  i=0
  until in_icinga sh -c "$1" > /dev/null 2>&1; do
    i=$((i + 1)); [ $i -lt 60 ] || { echo "Icinga startet nicht:" >&2; docker compose logs --tail 20 icinga2 >&2; exit 1; }
    sleep 1
  done
}

write_zones() {
  # Beide Master stehen in derselben Zone, Checks und Benachrichtigungen teilen sie sich.
  in_icinga sh -c 'cat > /data/etc/icinga2/zones.conf' <<EOF
object Endpoint "$NODE" { }
object Endpoint "$PEER" { host = "$PEER_IP" }
object Zone "master" { endpoints = [ "$NODE", "$PEER" ] }
object Zone "global-templates" { global = true }
EOF
}

mkdir -p secrets
case $MODE in
first)
  printf 'ICINGA_MASTER=1\nICINGA_CN=%s\nICINGA_DISABLE_CONFD=1\nICINGA_ACCEPT_CONFIG=1\nICINGA_ACCEPT_COMMANDS=1\n' "$NODE" > icinga.env
  openssl rand -hex 24 > secrets/api-password
  openssl rand -hex 24 > secrets/abgleich-password
  # CA für die Agenten, unabhängig von der Icinga-CA
  mkdir -p secrets/agent && chown 65534:65534 secrets/agent
  docker run --rm -e AGENT_CA_DIR=/ca -v "$PWD/secrets/agent:/ca" wardmon:0.7 python -m app.gateway ca
  openssl rand -hex 24 > secrets/agent/icinga-password
  openssl rand -hex 32 > secrets/session-secret
  openssl rand -hex 32 > secrets/notify-token
  openssl rand -hex 32 > secrets/watch-token
  openssl ecparam -genkey -name prime256v1 -noout | openssl pkcs8 -topk8 -nocrypt > secrets/vapid.pem
  [ -e secrets/users.json ] || echo '{}' > secrets/users.json
  ;;
join)
  [ $# -eq 6 ] || usage
  tar -xf "$6" -C secrets
  # Einzeilig, weil env_file keine mehrzeiligen Werte ohne Anführungszeichen kennt.
  { printf 'ICINGA_CN=%s\nICINGA_ZONE=%s\nICINGA_PARENT_ZONE=master\nICINGA_ENDPOINT=%s,%s,5665\nICINGA_ACCEPT_CONFIG=1\nICINGA_ACCEPT_COMMANDS=1\nICINGA_DISABLE_CONFD=1\n' "$NODE" "$NODE" "$PEER" "$PEER_IP"
    printf 'ICINGA_TICKET=%s\n' "$(cat secrets/ticket)"
    printf 'ICINGA_CACERT="%s"\n' "$(cat secrets/ca.crt)"; } > icinga.env
  ;;
*) usage ;;
esac
printf 'NODE_NAME=%s\nPEER_NAME=%s\nPEER_IP=%s\nUI_DOMAIN=%s\n' "$NODE" "$PEER" "$PEER_IP" "$DOMAIN" > .env

[ -e mail.env ] || cp mail.env.example mail.env
[ -e tls.conf ] || cp tls.conf.example tls.conf
[ -e proxmox.conf ] || (umask 077; cp proxmox.conf.example proxmox.conf)
[ -e agenten.conf ] || cp agenten.conf.example agenten.conf
[ -e alarme.conf ] || cp alarme.conf.example alarme.conf
chmod 644 tls.conf && chmod 755 notify.sh abgleich.sh
mkdir -p secrets-icinga certs
printf 'X-Notify-Token: %s\n' "$(cat secrets/notify-token)" > secrets-icinga/notify-header
chown -R 5665:5665 secrets-icinga

docker compose up -d icinga2
if [ "$MODE" = first ]; then
  wait_icinga 'test -s /data/var/lib/icinga2/certs/ca.crt && test -s /data/etc/icinga2/zones.conf'
  in_icinga sh -c 'mkdir -p /data/etc/icinga2/zones.d/master && cat > /data/etc/icinga2/zones.d/master/api-users.conf' <<EOF
object ApiUser "webui" {
  password = "$(cat secrets/api-password)"
  permissions = [ "objects/query/Host", "objects/query/Service", "objects/query/HostGroup", "objects/query/Dependency",
    "objects/query/Downtime", "objects/query/Comment", "status/query", "actions/acknowledge-problem",
    "actions/remove-acknowledgement", "actions/schedule-downtime", "actions/remove-downtime", "actions/reschedule-check",
    "objects/query/User", "objects/query/UserGroup", "objects/modify/User",
    { permission = "actions/process-check-result", filter = {{ host.name == "waechter" }} } ]
}
object ApiUser "abgleich" {
  password = "$(cat secrets/abgleich-password)"
  permissions = [ "objects/query/Host", "objects/query/Service", "objects/query/Dependency", "objects/create/Host",
    "objects/create/Service", "objects/create/Dependency",
    { permission = "objects/modify/Host", filter = {{ host.vars.pve_quelle || host.vars.agent_id }} },
    { permission = "objects/delete/Host", filter = {{ host.vars.pve_quelle }} },
    { permission = "objects/delete/Service", filter = {{ service.vars.pve_quelle }} },
    { permission = "objects/delete/Dependency", filter = {{ dependency.vars.pve_quelle }} },
    { permission = "actions/process-check-result", filter = {{ host.vars.pve_quelle || service.vars.pve_quelle }} } ]
}
object ApiUser "agenten" {
  password = "$(cat secrets/agent/icinga-password)"
  permissions = [ "objects/query/Host", "objects/query/Service", "objects/query/HostGroup", "objects/create/Host",
    "objects/create/Service", "objects/create/Dependency",
    { permission = "objects/modify/Host", filter = {{ host.vars.agent_id || host.vars.pve_quelle || host.vars.netz_standort }} },
    { permission = "objects/delete/Host", filter = {{ host.vars.netz_standort }} },
    { permission = "objects/delete/Service", filter = {{ service.vars.agent }} },
    { permission = "actions/process-check-result", filter = {{ host.vars.agent_id || host.vars.netz_standort }} } ]
}
EOF
  in_icinga cat /data/var/lib/icinga2/certs/ca.crt > secrets/ca.crt
  in_icinga icinga2 pki ticket --cn "$PEER" > secrets/ticket
  tar -cf secrets/join.tar -C secrets ca.crt ticket api-password abgleich-password session-secret users.json notify-token watch-token vapid.pem agent
else
  # Das Zertifikat fordert der Knoten beim ersten Kontakt mit dem anderen Master an.
  wait_icinga "test -s /data/var/lib/icinga2/certs/$NODE.crt && openssl verify -CAfile /data/var/lib/icinga2/certs/ca.crt /data/var/lib/icinga2/certs/$NODE.crt"
  # "node setup" schaltet Benachrichtigungen auf Knoten ab, die nicht die CA tragen. Ohne sie fehlt die Redundanz.
  in_icinga icinga2 feature enable notification > /dev/null
fi
write_zones
rm -f secrets/ticket
# Eigener Ordner, damit die Web-UI das Passwort des Abgleichs nicht lesen kann
mkdir -p secrets-abgleich
mv secrets/abgleich-password secrets-abgleich/
cp secrets/ca.crt secrets/notify-token secrets-abgleich/
# Die CA-Schlüssel sieht nur das Gateway, Caddy bekommt sein eigenes Zertifikat.
mv secrets/agent secrets-agent
mkdir -p agent-tls agent-dist
cp secrets-agent/ca.crt agent-tls/
mv secrets-agent/server.crt secrets-agent/server.key agent-tls/
cp secrets/ca.crt secrets-agent/icinga-ca.crt
cp secrets/notify-token secrets-agent/
sed "s/@DOMAIN@/$DOMAIN/" agent-install.sh > agent-dist/install.sh
chown -R 65534:65534 secrets secrets-abgleich secrets-agent
chmod -R go= secrets-agent agent-tls
docker compose restart icinga2
docker compose up -d
echo "Fertig. Weiter mit: mail.env ausfüllen und 'docker compose up -d'."
[ "$MODE" = join ] || echo "Benutzer: ./add-user.sh <name> <viewer|operator>. Alarmkette: alarme.conf anpassen, dann ./uebernehmen.sh"
