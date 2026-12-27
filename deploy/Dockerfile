# 在仓库根目录构建：
#   docker build -f deploy/Dockerfile --target relay -t plymesh-relay .
#   docker build -f deploy/Dockerfile --target client -t plymesh-client .
#   docker build -f deploy/Dockerfile --target control -t plymesh-control .
FROM rust:1-trixie AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p plymesh-relay -p plymesh-client -p plymesh-control && mkdir /empty

FROM gcr.io/distroless/cc-debian13 AS client
LABEL org.opencontainers.image.source=https://github.com/plymesh/plymesh
LABEL org.opencontainers.image.description="Connects computers and their local networks"
LABEL org.opencontainers.image.licenses=MIT
COPY --from=build /src/target/release/plymesh-client /usr/local/bin/
COPY --from=build /src/LICENSE /usr/share/doc/plymesh-client/
# 所有功能都不需要特权，除了虚拟网卡。
COPY --from=build --chown=nonroot:nonroot /empty /var/lib/plymesh
USER nonroot
ENV PLYMESH_DIR=/var/lib/plymesh
VOLUME /var/lib/plymesh
ENTRYPOINT ["/usr/local/bin/plymesh-client"]
CMD ["run"]

FROM gcr.io/distroless/cc-debian13 AS control
LABEL org.opencontainers.image.source=https://github.com/plymesh/plymesh
LABEL org.opencontainers.image.description="Manages networks of Plymesh nodes"
LABEL org.opencontainers.image.licenses=MIT
COPY --from=build /src/target/release/plymesh-control /usr/local/bin/
COPY --from=build /src/LICENSE /usr/share/doc/plymesh-control/
COPY --from=build --chown=nonroot:nonroot /empty /var/lib/plymesh-control
USER nonroot
ENV PLYMESH_DIR=/var/lib/plymesh-control
VOLUME /var/lib/plymesh-control
ENTRYPOINT ["/usr/local/bin/plymesh-control"]
CMD ["run"]

# 放在最后，没有 --target 时构建它。
FROM gcr.io/distroless/cc-debian13 AS relay
LABEL org.opencontainers.image.source=https://github.com/plymesh/plymesh
LABEL org.opencontainers.image.description="Relay for Plymesh nodes"
LABEL org.opencontainers.image.licenses=MIT
COPY --from=build /src/target/release/plymesh-relay /usr/local/bin/
COPY --from=build /src/LICENSE /usr/share/doc/plymesh-relay/
VOLUME /var/lib/plymesh-relay
ENTRYPOINT ["/usr/local/bin/plymesh-relay"]
CMD ["run", "/etc/plymesh-relay.toml"]
