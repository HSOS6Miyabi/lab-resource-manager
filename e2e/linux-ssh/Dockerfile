# Test-only derivative of the exact application image CI just built, never pushed.
ARG QA_BASE=kenvix/lab-resource-manager:latest
FROM ${QA_BASE}
USER root
# The LDAPS fixture needs only the official Debian Samba schema, not a Samba daemon.
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server openssh-client sshpass python3 python3-ldap \
 && schema_tmp="$(mktemp -d)" \
 && chown _apt "$schema_tmp" \
 && (cd "$schema_tmp" && apt-get download samba \
     && set -- ./samba_*.deb && test "$#" -eq 1 && test -f "$1" \
     && dpkg-deb --fsys-tarfile "$1" | tar -xOf - ./usr/share/doc/samba/examples/LDAP/samba.schema > samba.schema \
     && test -s samba.schema \
     && install -D -m 0644 samba.schema /usr/share/doc/samba/examples/LDAP/samba.schema) \
 && rm -rf "$schema_tmp" /var/lib/apt/lists/* /etc/ssh/ssh_host_* \
 && groupadd -g 10992 lab-policy && useradd -u 10992 -g lab-policy -M -s /usr/sbin/nologin lab-policy \
 && install -m 0644 /usr/local/share/lab/moepam-tty.sh /etc/profile.d/moepam-tty.sh \
 && install -d /usr/libexec \
 && install -m 0755 /usr/local/share/lab/lab-host-policy /usr/libexec/lab-host-policy \
 && libdir="$(dirname "$(find /usr/lib -name libc.so.6 -print -quit)")" && test -f "$libdir/libc.so.6" \
 && install -m 0644 /usr/local/share/lab/libnss_lab.so.2 "$libdir/libnss_lab.so.2" \
 && pamdir="$(dirname "$(find /usr/lib -name pam_unix.so -print -quit)")" && test -f "$pamdir/pam_mkhomedir.so" \
 && install -m 0644 /usr/local/share/lab/pam_lab_https.so "$pamdir/pam_lab_https.so" \
 && sed -Ei 's/^(passwd|group):.*/\1: files lab/' /etc/nsswitch.conf
COPY pam.sshd.https.example /tmp/lab-pam.example
RUN sed -e 's/^# session optional pam_lab_https.so$/session optional pam_lab_https.so/' /tmp/lab-pam.example > /etc/pam.d/sshd \
 && grep -qx 'session optional pam_lab_https.so' /etc/pam.d/sshd
COPY host-setup.py /opt/qa/host-setup.py
ENTRYPOINT ["/bin/sleep","infinity"]
