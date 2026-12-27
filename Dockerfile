FROM rust:1.96.0-bookworm AS build
WORKDIR /build
ENV CARGO_NET_GIT_FETCH_WITH_CLI=true
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --locked --release

FROM debian:bookworm-slim
LABEL org.opencontainers.image.source=https://github.com/brainded/kumo
LABEL org.opencontainers.image.licenses=Apache-2.0
COPY LICENSE /usr/share/doc/kumo/LICENSE
COPY src/visitor/FONTS-LICENSE.txt /usr/share/doc/kumo/FONTS-LICENSE.txt
COPY --from=build /build/target/release/kumo /usr/local/bin/kumo
USER 65532:65532
EXPOSE 8443/tcp
ENTRYPOINT ["/usr/local/bin/kumo"]
CMD ["serve", "--config", "/etc/kumo/kumo.toml"]
