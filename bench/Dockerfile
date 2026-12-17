# Linux build of the proxy, used only by bench/overhead.ps1. Not a production image.
#
#     docker build -f bench/Dockerfile -t pqv-bench .
FROM rust:1.90-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked

FROM debian:bookworm-slim
COPY --from=build /src/target/release/pq-vault /usr/local/bin/pq-vault
ENTRYPOINT ["pq-vault"]
