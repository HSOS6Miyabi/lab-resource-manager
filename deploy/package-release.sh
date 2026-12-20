#!/usr/bin/env bash
# Package only public-facing executables from the exact image already tested by CI.
set -euo pipefail
export LC_ALL=C
command -v readelf >/dev/null
image="${1:?tested local image ID required}"
out="${2:?output directory required}"
revision="${3:?source revision required}"
[[ "$image" =~ ^sha256:[0-9a-f]{64}$ && "$revision" =~ ^[0-9a-f]{40}$ ]]
test "$(docker image inspect --format '{{.Os}}/{{.Architecture}} {{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")" = "linux/amd64 $revision"
mkdir -p -- "$out"
out="$(realpath -- "$out")"
tmp="$(mktemp -d)"
cid=
cleanup() {
  if [[ -n "$cid" ]]; then docker rm "$cid" >/dev/null; fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
cid="$(docker create --pull=never --network=none "$image")"
server=lab-resource-manager-linux-amd64
host=lab-resource-manager-linux-host-amd64
mkdir -p "$tmp/$server/bin" "$tmp/$host/bin" "$tmp/$host/lib"
take() {
  local source="$1" target="$2" mode="$3"
  docker cp "$cid:$source" "$target"
  [[ -f "$target" && ! -L "$target" && -s "$target" ]]
  chmod "$mode" "$target"
  readelf --file-header "$target" | grep -E 'Machine:.*(X86-64|x86-64)' >/dev/null
}
for name in lab-resource-manager lab-identity lab-ldif-preflight lab-ldap-ha; do
  take "/usr/local/bin/$name" "$tmp/$server/bin/$name" 0755
done
take /usr/local/bin/lab-login-forwarder "$tmp/$host/bin/lab-login-forwarder" 0755
take /usr/local/share/lab/lab-host-policy "$tmp/$host/bin/lab-host-policy" 0755
take /usr/local/share/lab/pam_lab_https.so "$tmp/$host/lib/pam_lab_https.so" 0644
take /usr/local/share/lab/libnss_lab.so.2 "$tmp/$host/lib/libnss_lab.so.2" 0644
cmp "$tmp/$host/lib/pam_lab_https.so" "$tmp/$host/lib/libnss_lab.so.2"
readelf --dyn-syms --wide "$tmp/$host/lib/pam_lab_https.so" | grep -E ' pam_sm_authenticate$' >/dev/null
readelf --dyn-syms --wide "$tmp/$host/lib/libnss_lab.so.2" | grep -E ' _nss_lab_getpwnam_r$' >/dev/null
for file in moepam-tty.sh lab-login-forwarder.service; do
  docker cp "$cid:/usr/local/share/lab/$file" "$tmp/$host/$file"
  [[ -f "$tmp/$host/$file" && ! -L "$tmp/$host/$file" && -s "$tmp/$host/$file" ]]
  chmod 0644 "$tmp/$host/$file"
done
for kind in "$server" "$host"; do
  {
    printf 'Lab Resource Manager\nSource: %s\nPlatform: Linux amd64 / Debian 13 (glibc/OpenSSL)\n' "$revision"
    if [[ "$kind" = "$server" ]]; then
      printf '%s\n' 'Server/tool executables only. This is not a standalone web deployment.' \
        'For the complete portal and sidecars use the Docker Compose deployment.'
    else
      printf '%s\n' 'Linux host client: PAM/NSS modules, host policy and login forwarding.' \
        'Follow the repository’s deployment guide before changing PAM/NSS on a host.'
    fi
    printf 'Docs: https://github.com/HSOS6Miyabi/lab-resource-manager/blob/%s/deploy/README.zh-CN.md\n' "$revision"
  } > "$tmp/$kind/README.txt"
  archive="$out/$kind.tar.gz"
  tar -C "$tmp" --sort=name --mtime='UTC 1970-01-01' --owner=0 --group=0 --numeric-owner \
    -cf - "$kind" | gzip -n > "$archive"
  mkdir -p "$tmp/check-$kind"
  tar -xzf "$archive" -C "$tmp/check-$kind"
  diff -r "$tmp/$kind" "$tmp/check-$kind/$kind"
done
(
  cd "$out"
  sha256sum "$server.tar.gz" "$host.tar.gz" > SHA256SUMS
  sha256sum --strict -c SHA256SUMS
)
