# 在仓库根目录构建：docker build -f deploy/Dockerfile -t plymesh-relay .
FROM rust:1-trixie AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p plymesh-relay

FROM gcr.io/distroless/cc-debian13
LABEL org.opencontainers.image.source=https://github.com/plymesh/plymesh
LABEL org.opencontainers.image.description="Relay for Plymesh nodes"
LABEL org.opencontainers.image.licenses=MIT
COPY --from=build /src/target/release/plymesh-relay /usr/local/bin/
COPY --from=build /src/LICENSE /usr/share/doc/plymesh-relay/
VOLUME /var/lib/plymesh-relay
ENTRYPOINT ["/usr/local/bin/plymesh-relay"]
CMD ["run", "/etc/plymesh-relay.toml"]
