#!/bin/sh
set -eu
cd "$(dirname "$0")"
umask 077
mkdir -p .secrets
# Refuse to overwrite a live secret, including if multiple admins run init.
names="pg-root-password db-password bootstrap-token master-key"
case "${1:-}" in "" ) ;; --directory ) names="$names identity-token";; *) echo "Usage: ./init.sh [--directory]" >&2; exit 64;; esac
for name in $names; do
  if [ ! -f ".secrets/$name" ]; then
    tmp="$(mktemp ".secrets/.$name.XXXXXX")"
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n' >"$tmp"
    [ "$(wc -c < "$tmp")" -eq 64 ] || { echo "Entropy generation failed" >&2; exit 1; }
    printf '\n' >> "$tmp"
    # Compose bind-mounts file secrets; app UID 10001 and postgres need
    # read access inside their own containers. Parent host directory stays 0700.
    chmod 0444 "$tmp"
    ln "$tmp" ".secrets/$name" 2>/dev/null || [ -s ".secrets/$name" ]
    unlink "$tmp"
  fi
done
printf '%s\n' 'Prepared. Start: docker compose up -d --pull always --no-build --wait' 'Open http://127.0.0.1:18080 and enter the token from .secrets/bootstrap-token.'
