#!/bin/sh
set -eu
# Only executed on a new PostgreSQL volume. The app is not a DB superuser.
APP_DB_PASSWORD="$(cat /run/secrets/db_password)"
export APP_DB_PASSWORD
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
CREATE EXTENSION IF NOT EXISTS timescaledb;
\getenv app_pw APP_DB_PASSWORD
CREATE ROLE lab_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'app_pw';
REVOKE ALL ON DATABASE lab FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE lab TO lab_app;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO lab_app;
SQL
unset APP_DB_PASSWORD
