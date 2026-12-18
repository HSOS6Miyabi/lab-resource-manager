FROM rust:1.100.1-trixie AS builder
WORKDIR /src
RUN apt-get update && apt-get install --no-install-recommends -y pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked --bin lab-identity --bin lab-host-policy --bin lab-ldif-preflight --bin lab-login-forwarder --lib

FROM debian:trixie-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates libssl3t64 && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 lab && useradd -u 10001 -g lab -M -s /usr/sbin/nologin lab \
    && install -d -o 10001 -g 10001 -m 0750 /run/lab-identity-ipc /run/lab-identity/staged
COPY --from=builder /src/target/release/lab-identity /usr/local/bin/lab-identity
COPY --from=builder /src/target/release/lab-ldif-preflight /usr/local/bin/lab-ldif-preflight
COPY --from=builder /src/target/release/lab-login-forwarder /usr/local/bin/lab-login-forwarder
COPY --from=builder /src/target/release/lab-host-policy /usr/local/share/lab/lab-host-policy
COPY --from=builder /src/target/release/libpam_lab_https.so /usr/local/share/lab/pam_lab_https.so
COPY --from=builder /src/target/release/libpam_lab_https.so /usr/local/share/lab/libnss_lab.so.2
COPY host/moepam-tty.sh /usr/local/share/lab/moepam-tty.sh
COPY host/lab-login-forwarder.service /usr/local/share/lab/lab-login-forwarder.service
USER 10001:10001
ENV LAB_IDENTITY_SOCKET=/run/lab-identity-ipc/auth.sock LAB_IDENTITY_BIND=127.0.0.1:39172
ENTRYPOINT ["/usr/local/bin/lab-identity"]
