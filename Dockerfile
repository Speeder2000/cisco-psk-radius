# SPDX-License-Identifier: MIT
#
# All-in-one image: RADIUS (auth + accounting), web UI, replica sync and an
# embedded SQLite database. Everything persistent lives in /data; every
# setting is an EASYPSK_* environment variable. No compose file needed.
ARG RUST_IMAGE=rust:1-trixie
ARG RUNTIME_IMAGE=debian:trixie-slim

FROM ${RUST_IMAGE} AS builder
WORKDIR /src
# Build dependencies first so source edits do not rebuild them.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && touch src/ui.html \
    && cargo build --release --locked \
    && rm -rf src
COPY src ./src
RUN touch src/main.rs && cargo build --release --locked \
    && ./target/release/easypsk --help >/dev/null

FROM ${RUNTIME_IMAGE}
# tini reaps processes and forwards signals; setpriv (util-linux) drops to PUID/PGID.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tini \
    && rm -rf /var/lib/apt/lists/* \
    && command -v setpriv
COPY --from=builder /src/target/release/easypsk /usr/local/bin/easypsk
COPY docker/entrypoint.sh /usr/local/bin/easypsk-entrypoint

ENV EASYPSK_DATA_DIR=/data \
    PUID=99 \
    PGID=100

VOLUME ["/data"]
EXPOSE 1812/udp 1813/udp 8443/tcp

HEALTHCHECK --interval=30s --timeout=6s --start-period=20s --retries=3 \
    CMD ["/usr/local/bin/easypsk", "healthcheck"]

LABEL org.opencontainers.image.title="easypsk-radius" \
      org.opencontainers.image.description="RADIUS server for Cisco Catalyst EasyPSK with a web UI and primary/replica redundancy" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/Speeder2000/easypsk-radius"

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/easypsk-entrypoint"]
CMD ["serve"]
