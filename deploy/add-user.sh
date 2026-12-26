#!/bin/sh
# Legt einen Benutzer an oder ändert ihn. Danach secrets/users.json auf den zweiten Knoten kopieren.
set -eu
cd "$(dirname "$0")"
[ -t 0 ] && T=-it || T=-i
exec docker run --rm $T -e NEW_PASSWORD -v "$PWD/secrets:/s" wardmon:0.7 python -m app.auth /s/users.json "$@"
