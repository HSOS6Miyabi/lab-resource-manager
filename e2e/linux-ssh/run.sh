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
docker build --build-arg "QA_BASE=kenvix/lab-resource-manager:latest" -t "$LAB_SSH_QA_IMAGE" "$work/build"
python3 - "$LAB_SSH_QA_IMAGE" <<'PYVERIFY'
import json,subprocess,sys
def layers(img):
    return json.loads(subprocess.check_output(['docker','image','inspect','--format','{{json .RootFS.Layers}}',img],text=True))
candidate=layers('kenvix/lab-resource-manager:latest')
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
