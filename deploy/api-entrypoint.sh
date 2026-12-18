#!/bin/sh
set -eu
# Init generates 64 hex digits, safe as a PostgreSQL URL component.
pw="$(cat /run/secrets/db_password)"
case "$pw" in ''|*[!a-f0-9]*) echo "Invalid database secret format" >&2; exit 78;; esac
[ "${#pw}" = 64 ] || exit 78
export DATABASE_URL="postgresql://lab_app:$pw@postgres:5432/lab"
unset pw
exec /usr/local/bin/lab-resource-manager "$@"
