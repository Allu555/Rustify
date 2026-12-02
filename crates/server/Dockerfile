FROM rust:1.80-bookworm AS builder
WORKDIR /app
COPY . .
RUN cargo build --release --bin remotedesk-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/remotedesk-server /usr/local/bin/remotedesk-server
EXPOSE 21116/udp 21117/udp
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/remotedesk-server", "/data/server.toml"]
