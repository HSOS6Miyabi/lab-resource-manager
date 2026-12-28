FROM node:22-bookworm-slim AS frontend
WORKDIR /src
COPY frontend/package*.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM node:24-trixie-slim AS provider
WORKDIR /opt/provider
COPY sso/provider/package*.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY sso/provider/*.js ./
COPY sso/provider/provider.sql ./provider.sql
COPY backend/src/timescale_required.sql ./timescale_required.sql
RUN node --test *.test.js

FROM rust:1.100.1-trixie AS toolchain
FROM ubuntu:18.04 AS pam
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends build-essential ca-certificates pkg-config libssl-dev
COPY --from=toolchain /usr/local/rustup /usr/local/rustup
COPY --from=toolchain /usr/local/cargo/bin /usr/local/cargo/bin
ENV RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo PATH=/usr/local/cargo/bin:$PATH CARGO_TARGET_DIR=/out
WORKDIR /src
COPY identity ./identity
RUN cargo test --manifest-path identity/Cargo.toml --release --locked --bin lab-login-forwarder -- --test-threads=1
RUN cargo build --manifest-path identity/Cargo.toml --release --locked --lib --bin lab-login-forwarder

FROM toolchain AS native
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev \
 && rm -rf /var/lib/apt/lists/*
COPY backend ./backend
COPY services ./services
COPY sso ./sso
COPY identity ./identity
COPY ldap-ha ./ldap-ha
ENV CARGO_TARGET_DIR=/out
RUN rustc --edition=2021 -O --test backend/src/traffic_limit.rs -o /tmp/lab-traffic-limit-check \
 && /tmp/lab-traffic-limit-check --test-threads=1 --nocapture \
 && rm /tmp/lab-traffic-limit-check
RUN rustc --edition=2021 -O --test backend/src/diagnostics.rs -o /tmp/lab-diagnostic-check \
 && /tmp/lab-diagnostic-check --test-threads=1 \
 && rm /tmp/lab-diagnostic-check
RUN cargo build --manifest-path backend/Cargo.toml --release --locked --bin lab-resource-manager \
 && cargo test --manifest-path identity/Cargo.toml --release --locked --bin lab-directory-editor \
 && cargo build --manifest-path identity/Cargo.toml --release --locked --bin lab-identity --bin lab-directory-editor --bin lab-host-policy --bin lab-ldif-preflight \
 && cargo build --manifest-path ldap-ha/Cargo.toml --release --locked --bin lab-ldap-ha

FROM debian:trixie-slim AS runtime
# One release artifact, separate non-root processes selected by Compose.
# API/Web do not start the optional directory bridge or standby.
RUN echo 'slapd slapd/no_configuration boolean true' | debconf-set-selections \
 && apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl xmlsec1 ffmpeg jq ldap-utils libssl3t64 nginx slapd slapd-contrib \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 10001 lab \
 && useradd -u 10001 -g lab -M -s /usr/sbin/nologin lab \
 && install -d -m 0750 -o 10001 -g 10001 /var/lib/lab/attachments /run/lab-identity-ipc /run/lab-identity/staged \
 && install -d -m 0700 -o 10001 -g 10001 /var/lib/ldap-ha /run/ldap-ha /run/lab-ldapi
COPY --from=native /out/release/lab-resource-manager /out/release/lab-identity /out/release/lab-directory-editor /out/release/lab-ldif-preflight /out/release/lab-ldap-ha /usr/local/bin/
COPY --from=native /out/release/lab-host-policy /usr/local/share/lab/lab-host-policy
COPY --from=pam /out/release/lab-login-forwarder /usr/local/bin/
COPY --from=pam /out/release/libpam_lab_https.so /usr/local/share/lab/pam_lab_https.so
COPY --from=pam /out/release/libpam_lab_https.so /usr/local/share/lab/libnss_lab.so.2
COPY --from=provider /opt/provider/provider.sql /opt/provider/provider.sql
COPY --from=frontend /src/dist/ /usr/share/nginx/html/
RUN ! command -v python3 && ! command -v python && test -x /usr/local/bin/lab-directory-editor \
 && test -r /usr/lib/ldap/smbk5pwd.so && test -r /usr/lib/ldap/argon2.so
COPY --chmod=0755 deploy/global-nginx.sh /usr/local/bin/lab-global-nginx
COPY --chmod=0755 deploy/api-entrypoint.sh /usr/local/bin/lab-entrypoint
COPY --chmod=0755 deploy/render-ingress.sh /usr/local/bin/lab-render-ingress
COPY --chmod=0755 deploy/web-entrypoint.sh /usr/local/bin/lab-web-entrypoint
COPY identity/host/moepam-tty.sh /usr/local/share/lab/moepam-tty.sh
COPY identity/host/lab-login-forwarder.service /usr/local/share/lab/lab-login-forwarder.service

FROM debian:trixie-slim AS runtime-files
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN --mount=type=bind,from=runtime,target=/runtime \
    mkdir /rootfs \
 && tar -C /runtime --exclude='*.py' --exclude='*.pyc' --exclude='*.pyo' --exclude='__pycache__' -cf - . \
    | tar -C /rootfs -xpf -

FROM scratch
COPY --from=runtime-files /rootfs/ /
RUN test -z "$(find / -xdev \( -name '*.py' -o -name '*.pyc' -o -name '*.pyo' -o -name 'libpython*.so*' -o -name '__pycache__' \) -print -quit)" \
 && test -x /usr/local/bin/lab-directory-editor && ! command -v python && ! command -v python3
EXPOSE 8080
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/lab-entrypoint"]
