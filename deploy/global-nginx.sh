#!/bin/sh
set -eu
# Select one virtual host from the validated site configuration.
host=${1:?expected a configured hostname}
case "$host" in *[!a-zA-Z0-9.-]*) exit 64;; esac
export LAB_UI_ROOT=/home/wwwroot/lab-ui/current
export LAB_UI_UPSTREAM=unix:/run/nginx/lab-api/http.sock
config=$(/usr/local/bin/lab-render-ingress)
printf '%s\n' "$config" | awk -v name="$host" '
  $1 == "server_name" {active=($2 == "\""name"\";"); if(active) found=1; next}
  active && /^  }$/ {exit}
  active && /^    location / {started=1}
  active && started {
    if ($0 ~ /access_log .*lab_sensitive_summary/) next
    if ($0 ~ /location = .*return 308/) next
    if ($0 ~ /location \/ \{ return 404;/ && nested) next
    if ($0 ~ /location .*\/api\/v1\/host\/pam\// && $0 !~ /location \^~ \/api\//) nested=1
    if ($0 ~ /proxy_pass http:\/\/lab_api/) print "    access_log off;"
    print
  }
  END {if (!found || !started) exit 65}
'
