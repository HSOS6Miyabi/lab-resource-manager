#!/bin/sh
set -eu
# Init generates 64 hex digits, safe as a PostgreSQL URL component.
pw="$(cat /run/secrets/db_password)"
case "$pw" in ''|*[!a-f0-9]*) echo "Invalid database secret format" >&2; exit 78;; esac
[ "${#pw}" = 64 ] || exit 78
case "${LAB_PG_SOCKET:-}" in
  /run/postgresql)
    test -S /run/postgresql/.s.PGSQL.5432 || { echo "PostgreSQL socket unavailable" >&2; exit 78; }
    export DATABASE_URL="postgresql://lab_app:$pw@localhost/lab?host=/run/postgresql"
    ;;
  '') export DATABASE_URL="postgresql://lab_app:$pw@postgres:5432/lab";;
  *) echo "Unsupported PostgreSQL socket directory" >&2; exit 78;;
esac
unset pw
if [ "${LAB_PUBLISH_UI:-}" = true ]; then
  cd /srv/lab-ui
  umask 022
  release=$(mktemp -d release.XXXXXXXX)
  cp -R /usr/share/nginx/html/. "$release/"
  test -s "$release/index.html"
  test -d "$release/assets"
  chmod -R u=rwX,go=rX "$release"
  ln -s "$release" "$release.next"
  mv -Tf "$release.next" current
  cd /
fi
exec /usr/local/bin/lab-resource-manager "$@"
