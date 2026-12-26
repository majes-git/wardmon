#!/bin/sh
# Erzeugt ein Token, mit dem sich Agenten registrieren können. Geht auf beiden VMs.
#   ./agent-token.sh [Stunden]                  für beliebig viele neue Rechner, Standard 24 Stunden
#   ./agent-token.sh --ersetzen <Host> [Stunden]  für einen neu installierten Rechner, der schon registriert war
set -eu
cd "$(dirname "$0")"
HOST=
if [ "${1:-}" = --ersetzen ]; then HOST=$2; shift 2; fi
exec docker compose exec -T agent-gateway python -m app.gateway token "${1:-24}" "$HOST"
