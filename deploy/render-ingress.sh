#!/bin/sh
# Exact virtual hosting at one shared backend. Validates all text before interpolation.
set -eu
die() { printf '%s\n' "lab web ingress: $*" >&2; exit 64; }
origin=${PUBLIC_ORIGIN:-http://127.0.0.1:18080}
base=${PUBLIC_BASE_PATH:-/}
sites=${PUBLIC_SITES:-[]}
upstream=${LAB_UI_UPSTREAM:-api:8080}
root=${LAB_UI_ROOT:-/usr/share/nginx/html}
mime=${LAB_UI_MIME_TYPES:-/etc/nginx/mime.types}
tmp=${LAB_UI_RUNTIME_DIR:-/tmp}
listen=${LAB_UI_LISTEN:-8080}
health_listen=${LAB_UI_HEALTH_LISTEN:-127.0.0.1:8081}
cert=${LAB_UI_TLS_CERT_FILE:-}
key=${LAB_UI_TLS_KEY_FILE:-}
valid_path() { printf '%s\n' "$1" | grep -Eq '^(/[A-Za-z0-9._-]+)+/?$'; }
address() { printf '%s\n' "$1" | grep -Eq '^(127\.0\.0\.1:)?[0-9]{1,5}$'; }
for path in "$root" "$mime" "$tmp"; do valid_path "$path" || die 'invalid static/runtime path'; done
endpoint() {
  case "$1" in
    unix:*) valid_path "${1#unix:}" ;;
    *) address "$1" ;;
  esac
}
endpoint "$listen" && endpoint "$health_listen" || die 'invalid ingress listen address'
case "$upstream" in
  unix:*)
    endpoint "$upstream" || die 'invalid upstream socket'
    pool="upstream lab_api { server $upstream; }"
    upstream=lab_api
    ;;
  *)
    printf '%s\n' "$upstream" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9.-]*:[0-9]{1,5}$' || die 'invalid private upstream'
    pool=''
    ;;
esac
if [ -n "$cert$key" ]; then
  valid_path "$cert" && valid_path "$key" || die 'certificate and key paths must both be absolute'
  tls=" ssl"
else tls=""; fi
profiles="$(jq -ncer --arg origin "$origin" --arg base "$base" --argjson more "$sites" '
def profile:
  if type!="object" or keys!=["base_path","origin"] or (.origin|type)!="string" or (.base_path|type)!="string" then error("site requires origin and base_path") else . end
  | ("^(?<scheme>https?)://(?<authority>(?<host>[a-z0-9][a-z0-9.-]*|\\[[0-9a-f:]+\\])(?::(?<port>[0-9]+))?)$") as $origin_pattern
  | ((.origin | select(test($origin_pattern)) | capture($origin_pattern)) // error("invalid origin")) as $o
  | if (($o.port // "80")|tonumber) < 1 or (($o.port // "80")|tonumber)>65535
      or ($o.port!=null and ($o.port|test("^0")))
      or ($o.scheme=="https" and $o.port=="443") or ($o.scheme=="http" and $o.port=="80")
    then error("site authority must use canonical port") else . end
  | (if .base_path=="/" then "" else .base_path end) as $p
  | if ($p | length)>160 or ($p!="" and (($p|test("^(/[A-Za-z0-9._-]+)+$")|not) or ($p|split("/") | any(.=="." or .==".."))))
    then error("invalid static base path") else {host:$o.host, authority:$o.authority, base:$p} end;
if ($more|type)!="array" or ($more|length)>15 then error("PUBLIC_SITES expects at most 15 profiles") else
  ([{origin:$origin,base_path:$base}]+$more | map(profile)) as $p
  | if ($p|length)!=($p|unique_by(.host)|length) then error("each site needs one distinct hostname") else $p end
end' 2>/dev/null)" || die 'invalid origin/site/base-path configuration; profiles need distinct exact hostnames'
proxy() (
  p=$1; h=$2; url=$3; read_timeout=${4:-35s}
  cat <<CTX
    proxy_pass http://$upstream$url;
    proxy_http_version 1.1;
    proxy_set_header Host "$h";
    proxy_set_header X-Lab-Public-Base-Path "$p";
    proxy_set_header Forwarded "";
    proxy_set_header X-Forwarded-Host "";
    proxy_set_header X-Forwarded-Prefix "";
    proxy_set_header X-Forwarded-Proto "";
    proxy_set_header X-Forwarded-For \$remote_addr;
    proxy_set_header X-Original-URI "";
    proxy_read_timeout $read_timeout;
    proxy_connect_timeout 5s;
CTX
)
ui_headers() {
  printf '%s\n' '    add_header Content-Security-Policy "default-src '\''self'\''; script-src '\''self'\'' '\''wasm-unsafe-eval'\''; worker-src '\''self'\''; style-src '\''self'\'' '\''unsafe-inline'\''; img-src '\''self'\'' blob: data:; connect-src '\''self'\''; frame-ancestors '\''none'\''; object-src '\''none'\''; base-uri '\''none'\''; form-action '\''self'\''" always;'
  printf '%s\n' '    add_header X-Content-Type-Options nosniff always;' '    add_header Referrer-Policy no-referrer always;' '    add_header X-Frame-Options DENY always;'
}
tls_config() {
  if [ -n "$tls" ]; then
    printf '    http2 on;\n    ssl_certificate "%s";\n    ssl_certificate_key "%s";\n    ssl_protocols TLSv1.2 TLSv1.3;\n' "$cert" "$key"
  fi
}
realip=''
if [ "${LAB_TRUSTED_PROXY_IP:-}" = unix: ]; then
  realip="set_real_ip_from unix:; real_ip_header X-Forwarded-For;"
elif [ -n "${LAB_TRUSTED_PROXY_IP:-}" ]; then
  case "$LAB_TRUSTED_PROXY_IP" in *[!0-9a-fA-F.:]*) die 'invalid trusted proxy IP';; esac
  realip="set_real_ip_from $LAB_TRUSTED_PROXY_IP; real_ip_header X-Forwarded-For;"
fi
cat <<HEAD
worker_processes 1;
pid "$tmp/lab-nginx.pid";
error_log stderr warn;
events { worker_connections 1024; }
http {
  $realip
  $pool
  include "$mime";
  default_type application/octet-stream;
  server_tokens off;
  access_log off;
  log_format lab_sensitive_summary '\$request_id \$status \$request_time';
  absolute_redirect off;
  client_max_body_size 32m;
  client_body_temp_path "$tmp/lab-client-body";
  proxy_temp_path "$tmp/lab-proxy";
  fastcgi_temp_path "$tmp/lab-fastcgi";
  uwsgi_temp_path "$tmp/lab-uwsgi";
  scgi_temp_path "$tmp/lab-scgi";
  server {
    listen $listen$tls default_server;
    server_name _;
HEAD
tls_config
cat <<HEAD
    return 421;
  }
  server {
    listen $health_listen;
    server_name _;
    location = /healthz { proxy_pass http://$upstream/healthz; }
    location / { return 404; }
  }
HEAD
printf '%s\n' "$profiles" | jq -cr '.[]' | while IFS= read -r site; do
  host="$(printf '%s\n' "$site" | jq -r .host)"
  auth="$(printf '%s\n' "$site" | jq -r .authority)"
  p="$(printf '%s\n' "$site" | jq -r .base)"
  strip="${p:-/}"
  cat <<SITE
  server {
    listen $listen$tls;
    server_name "$host";
SITE
  tls_config
  printf '    if ($http_host != "%s") { return 421; }\n' "$auth"
  printf '%s\n' '    add_header X-Content-Type-Options nosniff always;' '    add_header Referrer-Policy no-referrer always;' '    add_header X-Frame-Options DENY always;'
  if [ -n "$p" ]; then printf '    location = %s { return 308 %s/$is_args$args; }\n' "$p" "$p"; fi
  printf '    location ^~ %s/api/v1/host/pam/ {\n' "$p"
  printf '%s\n' '    client_max_body_size 8k;' '    client_body_buffer_size 8k;' '    gzip off;'
  proxy "$strip" "$auth" '/api/v1/host/pam/' 46s
  printf '%s\n' '    }'
  # Retain only per-request status and timing for the sensitive API endpoints.
  printf '    location = %s/api/v1/auth/oidc/callback {\n' "$p"
  printf '%s\n' '    error_log /dev/null crit;' '    access_log /dev/stdout lab_sensitive_summary;'
  proxy "$strip" "$auth" '/api/v1/auth/oidc/callback'
  printf '%s\n' '    }'
  # Allow backend S3 timeout/rollback to complete; normal API stays at 35s.
  # The admin probe performs PUT + GET + DELETE (45s budget each).
  for storage_route in storage_probe avatar download; do
    case "$storage_route" in
      storage_probe) location_type='='; storage_path=/api/v1/admin/settings/storage/test; budget=150s ;;
      avatar) location_type='='; storage_path=/api/v1/me/avatar; budget=105s ;;
      download) location_type='^~'; storage_path=/api/v1/attachments/; budget=60s ;;
    esac
    printf '    location %s %s%s {\n' "$location_type" "$p" "$storage_path"
    proxy "$strip" "$auth" "$storage_path" "$budget"
    printf '%s\n' '    }'
  done
  # Resource attachment upload can need PUT + rollback DELETE. Strip the
  # validated base path explicitly because a regex location cannot proxy_pass a URI.
  escaped_base="$(printf '%s' "$p" | sed 's/\./\\./g')"
  blob_uri='/api/v1/resources/[0-9]+/attachments'
  printf '    location ~ ^%s%s$ {\n' "$escaped_base" "$blob_uri"
  printf '    rewrite ^%s(%s)$ $1 break;\n' "$escaped_base" "$blob_uri"
  proxy "$strip" "$auth" '' 105s
  printf '%s\n' '    }'
  for route in api oauth oauth2 oidc saml .well-known; do
    if [ "$route" = api ]; then
      printf '    location %s/api/ {\n' "$p"
    else
      printf '    location ^~ %s/%s/ {\n' "$p" "$route"
    fi
    proxy "$strip" "$auth" "/$route/"
    printf '%s\n' '    }'
  done
  printf '    location = %s/healthz {\n' "$p"
  proxy "$strip" "$auth" '/healthz'
  printf '%s\n' '    }'
  cat <<SITE
    location = $p/site.json {
      default_type application/json;
      add_header Cache-Control "no-store";
      return 200 '{"primary":"$origin${base%/}/"}';
    }
SITE
  for entry in "$p/" "$p/index.html"; do
    printf '    location = %s {\n    root "%s";\n    rewrite ^ /index.html break;\n    default_type text/html;\n' "$entry" "$root"
    ui_headers
    printf '%s\n' '    add_header Cache-Control "no-store" always;' '    }'
  done
  printf '    location ^~ %s/assets/ {\n    alias "%s/assets/";\n    expires 1y;\n' "$p" "$root"
  ui_headers
  printf '%s\n' '    }'
  printf '    location ^~ %s/licenses/ { alias "%s/licenses/"; }\n' "$p" "$root"
  printf '%s\n' '    location / { return 404; }' '  }'
done
printf '%s\n' '}'
