FROM rust:1.100.1-trixie AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY templates templates
RUN cargo build --locked --release && strip target/release/lab-ldap-ha
FROM debian:trixie-slim
RUN echo 'slapd slapd/no_configuration boolean true' | debconf-set-selections \
 && apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends slapd ldap-utils ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && install -d -m 0700 -o 10001 -g 10001 /var/lib/ldap-ha /run/ldap-ha
COPY --from=build /build/target/release/lab-ldap-ha /usr/local/bin/
USER 10001:10001
EXPOSE 1636
ENTRYPOINT ["/usr/local/bin/lab-ldap-ha"]
CMD ["serve"]
