#!/usr/bin/env bash
# Native test uses only a disposable project and its private certificate-checked LDAP.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_EVENT_NAME:-}" == pull_request ]]
root="$1"; expected="$2"; ldap_image="$3"
[[ "$ldap_image" =~ ^lab-ssh-fixture:lab-ssh-qa-[a-zA-Z0-9-]+$ ]]
export LAB_LOCK_TEST_LDAP_IMAGE="$ldap_image" LAB_LOCK_TEST_LDAP_PORT=1636
[[ "$expected" =~ ^sha256:[a-f0-9]{64}$ ]]
work="$(mktemp -d "${RUNNER_TEMP:-/tmp}/lab-dept-ldap-qa.XXXXXXXX")"
project="lab-dept-ldap-qa-${GITHUB_RUN_ID:?}-${GITHUB_RUN_ATTEMPT:?}-$$"
export LAB_HTTP_PORT=18097 PUBLIC_ORIGIN=http://127.0.0.1:18097 PUBLIC_BASE_PATH=/ PUBLIC_SITES='[]' LAB_COOKIE_SECURE=false
export LAB_LOCK_TEST_LIFECYCLE=disabled
compose=(docker compose --project-directory "$work" -p "$project" -f "$work/compose.yaml" -f "$work/compose.lock.yaml")
cleanup(){
  local rc=$?
  trap - EXIT
  if [[ -f "$work/compose.lock.yaml" ]]; then
    "${compose[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
  fi
  rm -rf -- "$work"
  exit "$rc"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
cp "$root"/deploy/{compose.yaml,init.sh,pg-init.sh} "$work/"
cp "$root/e2e/department_ldap_approval.py" "$work/"
sh "$work/init.sh" >/dev/null
(
  cd "$work/.secrets"
  umask 077
  openssl rand -hex 32 > identity-test
  chmod 0444 identity-test
  openssl req -x509 -newkey rsa:2048 -noenc -days 1 -subj '/CN=Synthetic LDAP wait CA' \
    -keyout lock-ca.key -out lock-ca.pem >/dev/null 2>&1
  openssl req -new -newkey rsa:2048 -noenc -subj '/CN=slow-ldap' \
    -keyout lock-server.key -out lock-server.csr >/dev/null 2>&1
  printf '%s\n' 'subjectAltName=DNS:slow-ldap' 'extendedKeyUsage=serverAuth' 'basicConstraints=CA:FALSE' >lock-ext
  openssl x509 -req -in lock-server.csr -CA lock-ca.pem -CAkey lock-ca.key -CAcreateserial \
    -days 1 -extfile lock-ext -out lock-server.pem >/dev/null 2>&1
  openssl rand -hex 24 >directory-editor
  chmod 0444 lock-ca.pem lock-server.key lock-server.pem directory-editor
)
cat > "$work/compose.lock.yaml" <<'YAML'
services:
  api:
    environment:
      LAB_DIRECTORY_USER_LIFECYCLE: ${LAB_LOCK_TEST_LIFECYCLE:?}
      LAB_IDENTITY_TARGET_URI: ldaps://slow-ldap:${LAB_LOCK_TEST_LDAP_PORT:?}
      LAB_IDENTITY_BASE: dc=fixture,dc=invalid
    volumes:
      - ./.secrets/lock-ca.pem:/run/directory-ca.pem:ro
      - ./.secrets/directory-editor:/run/secrets/directory_editor:ro
  slow-ldap:
    image: ${LAB_LOCK_TEST_LDAP_IMAGE:?}
    entrypoint: ["/usr/bin/python3", "-IB", "/qa/wait.py", "tls"]
    user: "10001:10001"
    read_only: true
    security_opt: ["no-new-privileges:true"]
    cap_drop: [ALL]
    tmpfs: ["/tmp:size=64m,mode=1777"]
    volumes:
      - ./department_ldap_approval.py:/qa/wait.py:ro
      - ./.secrets/lock-server.pem:/qa/server.pem:ro
      - ./.secrets/lock-server.key:/qa/server.key:ro
      - ./.secrets/lock-ca.pem:/qa/ca.pem:ro
      - ./.secrets/directory-editor:/qa/editor:ro
    networks: [data]
    healthcheck:
      test: ["CMD", "test", "-f", "/tmp/listening"]
      interval: 1s
      timeout: 1s
      retries: 15
YAML
test "$(docker image inspect --format '{{.Id}}' kenvix/lab-resource-manager:latest)" = "$expected"
"${compose[@]}" config --quiet
"${compose[@]}" up -d --no-build --pull never --wait --wait-timeout 120
for service in api web; do
  cid="$("${compose[@]}" ps -q "$service")"
  test "$(docker inspect --format '{{.Image}}' "$cid")" = "$expected"
done
python3 -I "$work/department_ldap_approval.py" "$work" "$project" "$expected" "$(docker image inspect --format '{{.Id}}' "$ldap_image")"
