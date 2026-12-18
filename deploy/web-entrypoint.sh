#!/bin/sh
set -eu
umask 077
p="$(mktemp /tmp/lab-web.XXXXXX)"
/usr/local/bin/lab-render-ingress > "$p"
exec nginx -c "$p" -g 'daemon off;'
