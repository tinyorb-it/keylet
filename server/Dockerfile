# Tuck Sync server image. Build from the repo root or this folder:
#   docker build -t tuck-sync server
FROM rust:1.99.0-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked \
    && mkdir /data

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/tuck-sync-server /usr/local/bin/tuck-sync-server
# The data directory belongs to the unprivileged user (uid 65532) so a fresh volume is writable.
COPY --from=build --chown=65532:65532 /data /data
ENV TUCK_DB=/data/tuck-sync.db \
    TUCK_LISTEN=0.0.0.0:8787
VOLUME /data
EXPOSE 8787
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/tuck-sync-server", "--healthcheck"]
ENTRYPOINT ["/usr/local/bin/tuck-sync-server"]
