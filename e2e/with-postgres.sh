#!/bin/sh
# Disposable loopback-only SCRAM PostgreSQL with TimescaleDB 2.18+; same network namespace.
# Usage: PG_BIN=... PG_SHARE=... ./with-postgres.sh command ...
set -eu
[ "$#" -gt 0 ] || exit 64
root="$(CDPATH='' cd -- "$(dirname "$0")" && pwd)"
PG_BIN="${PG_BIN:-$root/.runtime/apt/pgroot/usr/lib/postgresql/17/bin}"
PG_SHARE="${PG_SHARE:-$root/.runtime/apt/pgroot/usr/share/postgresql/17}"
for x in postgres initdb pg_ctl pg_isready psql; do [ -x "$PG_BIN/$x" ] || { echo "TimescaleDB-capable PostgreSQL tools missing: $x" >&2; exit 69; }; done
umask 077
D="$(mktemp -d "${TMPDIR:-/tmp}/lab6-qa-pg.XXXXXXXX")"; port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
cleanup() { "$PG_BIN/pg_ctl" -D "$D/data" -m fast -w stop >/dev/null 2>&1 || true; python3 -c 'import pathlib,shutil,sys; p=pathlib.Path(sys.argv[1]); assert p.name.startswith("lab6-qa-pg.") and p.parent==pathlib.Path(sys.argv[2]); shutil.rmtree(p)' "$D" "${TMPDIR:-/tmp}"; }
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
openssl rand -hex 32 > "$D/admin-pw"
"$PG_BIN/initdb" -D "$D/data" -L "$PG_SHARE" -U lab_qa_admin -A scram-sha-256 --pwfile="$D/admin-pw" --locale=C.UTF-8 -E UTF8 > "$D/init.log"
"$PG_BIN/pg_ctl" -D "$D/data" -l "$D/server.log" -o "-p $port -h 127.0.0.1 -c unix_socket_directories='' -c shared_preload_libraries=timescaledb -c timescaledb.telemetry_level=off" -w start >/dev/null || { tail -15 "$D/server.log" >&2; exit 1; }
QA_APP_PASSWORD="$(openssl rand -hex 32)"
export QA_APP_PASSWORD PGPASSWORD="$(cat "$D/admin-pw")"
"$PG_BIN/psql" -X -q -U lab_qa_admin -h 127.0.0.1 -p "$port" postgres -v ON_ERROR_STOP=1 <<'SQL'
\getenv app_pw QA_APP_PASSWORD
CREATE ROLE lab_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'app_pw';
CREATE DATABASE lab_acceptance OWNER lab_app;
SQL
"$PG_BIN/psql" -X -q -U lab_qa_admin -h 127.0.0.1 -p "$port" lab_acceptance -v ON_ERROR_STOP=1 -c 'CREATE EXTENSION timescaledb'
test "$("$PG_BIN/psql" -X -qAt -U lab_qa_admin -h 127.0.0.1 -p "$port" lab_acceptance -v ON_ERROR_STOP=1 \
  -f "$root/../backend/src/timescale_required.sql")" = t || { echo "The fixture requires preloaded TimescaleDB 2.18+ (2.x)" >&2; exit 78; }
unset PGPASSWORD
export DATABASE_URL="postgresql://lab_app:$QA_APP_PASSWORD@127.0.0.1:$port/lab_acceptance"
export LAB_E2E_EPHEMERAL=1
unset QA_APP_PASSWORD
"$@"
