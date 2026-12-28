FROM rust:1.90-bookworm AS builder
WORKDIR /app
COPY . .
RUN cargo build --release -p backend

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /usr/sbin/nologin sentinel
WORKDIR /app
COPY --from=builder /app/target/release/backend ./backend
COPY --from=builder /app/backend/migrations ./migrations
USER sentinel
EXPOSE 3000
CMD ["./backend"]
