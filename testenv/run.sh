#!/bin/sh
# Startet beide HA-Knoten auf einem Rechner und lädt das Testnetz. Aufräumen: testenv/run.sh down
set -eu
cd "$(dirname "$0")/.."
DOMAIN=${DOMAIN:-localhost}  # mit TLS_CONF=<Datei> lässt sich auch die Zertifikatsvergabe testen
T=${TEST_DIR:-/tmp/wardmon-test}
export COMPOSE_FILE=compose.yml:compose.test.yml
if [ "${1:-}" = down ]; then
  for n in mon1 mon2; do [ ! -e "$T/$n/deploy/.env" ] || (cd "$T/$n/deploy" && COMPOSE_PROJECT_NAME=$n docker compose down -v); done
  docker rm -f montest-sink > /dev/null 2>&1 || true
  docker network rm montest 2> /dev/null || true
  rm -rf "$T"
  exit 0
fi
docker network create --subnet 172.30.0.0/24 montest
for i in 1 2; do
  mkdir -p "$T/mon$i"; cp -r deploy "$T/mon$i/"
  # Jeder Knoten bekommt eine eigene Adresse auf diesem Rechner, darauf liegen dieselben Ports wie auf den echten VMs.
  A=10.99.0.1$i; ip addr replace "$A/32" dev lo
  cat > "$T/mon$i/deploy/compose.test.yml" <<EOF
services:
  icinga2: {ports: !override ["$A:5665:5665"], networks: {default: {}, montest: {}}}
  ui: {environment: {PUSH_EXTRA_HOSTS: sink}, ports: ["127.0.0.1:800$i:8000"], networks: {default: {}, montest: {}}}
  caddy: {ports: !override ["$A:443:443", "$A:80:80", "$A:8443:8443", "$A:8444:8444", "127.0.0.1:844$i:443"]}
networks: {montest: {external: true}}
EOF
  printf 'SMTP_HOST=sink\nSMTP_PORT=2525\nSMTP_TLS=none\nSMTP_FROM=monitoring@example.com\n' > "$T/mon$i/deploy/mail.env"
  if [ -n "${TLS_CONF:-}" ]; then cp "$TLS_CONF" "$T/mon$i/deploy/tls.conf"; else echo "tls internal" > "$T/mon$i/deploy/tls.conf"; fi
done
# Nimmt Mails und Push-Nachrichten an, statt sie zu verschicken
docker run -d --name montest-sink --network montest --network-alias sink -p 127.0.0.1:9000:9000 \
  -v "$PWD/testenv/sink.py:/sink.py:ro" wardmon:0.7 python /sink.py
cp testenv/alarme.conf "$T/mon1/deploy/alarme.conf"
export COMPOSE_PROJECT_NAME=mon1; "$T/mon1/deploy/setup.sh" first mon1 mon2 10.99.0.12 "$DOMAIN"
(cd "$T/mon1/deploy"
 python3 "$OLDPWD/testenv/generate.py" "$@" | docker compose exec -T icinga2 sh -c 'cat > /data/etc/icinga2/zones.d/master/testnet.conf'
 ./uebernehmen.sh)
export COMPOSE_PROJECT_NAME=mon2; "$T/mon2/deploy/setup.sh" join mon2 mon1 10.99.0.11 "$DOMAIN" "$T/mon1/deploy/secrets/join.tar"
