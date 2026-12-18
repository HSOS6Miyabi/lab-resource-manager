FROM rust:1.100.1-bookworm AS build
WORKDIR /src
COPY backend ./backend
COPY services ./services
COPY sso ./sso
WORKDIR /src/backend
RUN cargo build --release --locked --bin lab-resource-manager
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl ffmpeg libssl3 && rm -rf /var/lib/apt/lists/* && useradd --uid 10001 --create-home --shell /usr/sbin/nologin lab && install -d -o 10001 -g 10001 -m 0750 /var/lib/lab/attachments /run/lab-identity-ipc
COPY --from=build /src/backend/target/release/lab-resource-manager /usr/local/bin/
COPY --chmod=0755 deploy/api-entrypoint.sh /usr/local/bin/lab-entrypoint
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/lab-entrypoint"]
