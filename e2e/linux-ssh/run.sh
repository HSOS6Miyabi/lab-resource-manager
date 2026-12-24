#!/usr/bin/env bash
# Uses no production sites/keys or host SSH/PAM/NSS settings. CI tests its local image.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; root="$(cd "$here/../.." && pwd)"
work="$(mktemp -d "${RUNNER_TEMP:-/tmp}/lab-ssh-qa.XXXXXXXX")"
export LAB_HTTP_PORT=18091 PUBLIC_ORIGIN=https://127.0.0.1:18091 PUBLIC_BASE_PATH=/ PUBLIC_SITES='[{"origin":"https://web:8080","base_path":""}]' LAB_COOKIE_SECURE=true
project="lab-ssh-qa-${GITHUB_RUN_ID:-0}-${GITHUB_RUN_ATTEMPT:-0}-$$"
export LAB_SSH_QA_IMAGE="lab-ssh-fixture:$project"
compose=(docker compose --project-directory "$work" -p "$project" -f "$work/compose.yaml" -f "$work/compose.qa.yaml")
cleanup() {
    local rc=$?
    trap - EXIT
    if [[ -f "$work/compose.qa.yaml" ]]; then
        if ((rc)); then "${compose[@]}" ps --all || true; fi
        "${compose[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
    fi
    docker image rm "$LAB_SSH_QA_IMAGE" >/dev/null 2>&1 || true
    rm -rf -- "$work"; exit "$rc"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
cp "$root"/deploy/{compose.yaml,init.sh,pg-init.sh} "$work/"
cp "$here/compose.qa.yaml" "$work/"
sh "$work/init.sh" >/dev/null
mkdir -p "$work/build"
cp "$here"/{Dockerfile,host-setup.py} "$root/identity/host/pam.sshd.https.example" "$work/build/"
candidate_tag=kenvix/lab-resource-manager:latest
candidate_id="$(docker image inspect --format '{{.Id}}' "$candidate_tag")"
if [[ -n ${GITHUB_SHA:-} ]]; then
    candidate_revision="$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$candidate_id")"
    [[ "$candidate_revision" == "$GITHUB_SHA" ]]
fi
docker build --build-arg "QA_BASE=$candidate_tag" -t "$LAB_SSH_QA_IMAGE" "$work/build"
qa_image_id="$(docker image inspect --format '{{.Id}}' "$LAB_SSH_QA_IMAGE")"
python3 - "$qa_image_id" "$candidate_id" <<'PYVERIFY'
import json,subprocess,sys
def layers(img):
    return json.loads(subprocess.check_output(['docker','image','inspect','--format','{{json .RootFS.Layers}}',img],text=True))
candidate=layers(sys.argv[2])
assert candidate and layers(sys.argv[1])[:len(candidate)]==candidate, 'SSH fixture does not derive from candidate image'
PYVERIFY
(
    cd "$work/.secrets"
    umask 077
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=fixture-only QA CA' -keyout ca.key -out qa-ca >/dev/null 2>&1
    openssl req -new -newkey rsa:2048 -nodes -subj '/CN=api' -keyout qa-key -out api.csr >/dev/null 2>&1
    printf 'subjectAltName=DNS:web,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' > ext
    openssl x509 -req -in api.csr -CA qa-ca -CAkey ca.key -CAcreateserial -days 1 -extfile ext -out qa-cert >/dev/null 2>&1
    chmod 0444 qa-ca qa-cert qa-key  # Compose binds individual files into selected containers; parent dir 0700.
)
"${compose[@]}" config --quiet
"${compose[@]}" pull postgres
"${compose[@]}" up -d --no-build --pull never --wait --wait-timeout 180
python3 "$here/journey.py" "$work" "$project"

# Use a fresh container and only the exact checked-out fixture files. Do not
# mount Compose's credentials or network: slapd and its sidecar use loopback/UDS.
identity_fixture="$work/live-ldaps/identity"
install -d -m 0755 "$identity_fixture/tests" "$identity_fixture/fixtures"
install -m 0444 "$root/identity/tests/live_directory.py" "$identity_fixture/tests/live_directory.py"
install -m 0444 "$root/identity/fixtures/lab.example.ldif" "$identity_fixture/fixtures/lab.example.ldif"
install -d -m 0755 "$identity_fixture/tests/reference"
install -m 0444 "$root/identity/tests/reference/ldif_import.py" "$identity_fixture/tests/reference/ldif_import.py"
echo 'Verify isolated UID/GID provisioning over Unix socket and certificate-checked LDAPS'
docker run --rm --pull=never --network=none --user=10001:10001 --read-only \
    --cap-drop=ALL --security-opt=no-new-privileges \
    --tmpfs /tmp:rw,nosuid,nodev,mode=1777,size=128m --env HOME=/tmp --env TMPDIR=/tmp \
    --mount "type=bind,src=$identity_fixture,dst=/qa/identity,readonly" \
    --entrypoint /usr/bin/python3 "$qa_image_id" \
    -I /qa/identity/tests/live_directory.py --package-root / --sidecar /usr/local/bin/lab-identity \
    > "$work/live-ldaps.json"
python3 -I - "$work/live-ldaps.json" <<'PYLDAPS'
import json, sys

with open(sys.argv[1], encoding="utf-8") as report:
    result = json.load(report)
required = {
    "distinctPrivateUIDGID",
    "privateGroupOwnershipAndExternalGroupConflict",
    "separateIDRetryNoPasswordReset",
    "privateIDBounds",
}
if not (
    result.get("ok") is True
    and result.get("slapd") == "real-loopback-LDAPS"
    and result.get("credential_transport") == "UDS end-to-end"
    and required.issubset(result.get("passed", []))
):
    raise SystemExit("Missing isolated UDS/LDAPS private UID/GID regression evidence")
print("LDAPS regression passed: " + ", ".join(sorted(required)))
PYLDAPS

# Run the actual portal/PG/LDAPS concurrency journey only in isolated PR validation.
if [[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_EVENT_NAME:-}" == pull_request ]]; then
    bash "$root/e2e/department_ldap_approval.sh" "$root" "$candidate_id" "$LAB_SSH_QA_IMAGE"
    echo 'Verify directory-authoritative password policy with real isolated LDAPS; not a portal LDAP adapter test'
    docker run --rm --pull=never --network=none --user=10001:10001 --read-only \
      --cap-drop=ALL --security-opt=no-new-privileges \
      --tmpfs /tmp:rw,nosuid,nodev,mode=1777,size=128m --env HOME=/tmp --env TMPDIR=/tmp \
      --mount "type=bind,src=$root/identity/tests/password_policy_authority_fixture.py,dst=/qa/policy.py,readonly" \
      --entrypoint /usr/bin/python3 "$qa_image_id" -I /qa/policy.py
fi
