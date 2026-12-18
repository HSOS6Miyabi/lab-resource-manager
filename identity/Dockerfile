FROM rust:1.100.1-trixie AS builder
WORKDIR /src
RUN apt-get update && apt-get install --no-install-recommends -y pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked --bin lab-identity --bin lab-host-policy

FROM debian:trixie-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates libssl3t64 ldap-utils python3-minimal && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 lab && useradd -u 10001 -g lab -M -s /usr/sbin/nologin lab \
    && install -d -o 10001 -g 10001 -m 0750 /run/lab-identity-ipc /run/lab-identity/staged /app/identity
COPY --from=builder /src/target/release/lab-identity /usr/local/bin/lab-identity
COPY --from=builder /src/target/release/lab-host-policy /usr/local/share/lab/lab-host-policy
COPY ldif_import.py /app/identity/ldif_import.py
USER 10001:10001
ENV LAB_IDENTITY_SOCKET=/run/lab-identity-ipc/auth.sock LAB_IDENTITY_BIND=127.0.0.1:39172
ENTRYPOINT ["/usr/local/bin/lab-identity"]
