# SPDX-License-Identifier: MIT
#
# All-in-one image: RADIUS (auth + accounting), web UI, replica sync and an
# embedded SQLite database. Everything persistent lives in /data; every
# setting is an CISCO_PSK_* environment variable. No compose file needed.
ARG RUST_IMAGE=rust:1-trixie
ARG RUNTIME_IMAGE=debian:trixie-slim

FROM ${RUST_IMAGE} AS builder
WORKDIR /src
# MAC vendor names (Wireshark's manuf list of IEEE registry data), reduced to
# "XXXXXX<TAB>Name". Before COPY src so it is cached between builds. Optional: if the download fails the image just shows no vendors.
RUN mkdir -p /out && { curl -fsSL --retry 3 https://www.wireshark.org/download/automated/data/manuf \
      | awk -F'\t' '$1 ~ /^[0-9A-F][0-9A-F]:[0-9A-F][0-9A-F]:[0-9A-F][0-9A-F] *$/ { gsub(/[: ]/,"",$1); gsub(/ +$/,"",$2); print $1"\t"$2 }' \
      > /out/oui.txt && test "$(wc -l < /out/oui.txt)" -gt 10000 \
      || { echo "warning: MAC vendor list unavailable" >&2; : > /out/oui.txt; }; }
# Build dependencies first so source edits do not rebuild them.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && touch src/ui.html \
    && cargo build --release --locked \
    && rm -rf src
COPY src ./src
RUN touch src/main.rs && cargo build --release --locked \
    && ./target/release/cisco-psk-radius --help >/dev/null

FROM ${RUNTIME_IMAGE}
# tini reaps processes and forwards signals; setpriv (util-linux) drops to PUID/PGID.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tini \
    && rm -rf /var/lib/apt/lists/* \
    && command -v setpriv
COPY --from=builder /src/target/release/cisco-psk-radius /usr/local/bin/cisco-psk-radius
COPY --from=builder /out/oui.txt /usr/share/cisco-psk-radius/oui.txt
COPY docker/entrypoint.sh /usr/local/bin/cisco-psk-radius-entrypoint

ENV CISCO_PSK_DATA_DIR=/data \
    PUID=99 \
    PGID=100

VOLUME ["/data"]
EXPOSE 1812/udp 1813/udp 8443/tcp

HEALTHCHECK --interval=30s --timeout=6s --start-period=20s --retries=3 \
    CMD ["/usr/local/bin/cisco-psk-radius", "healthcheck"]

LABEL org.opencontainers.image.title="cisco-psk-radius" \
      org.opencontainers.image.description="RADIUS server for Cisco Catalyst iPSK and EasyPSK with a web UI and primary/replica redundancy" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/Speeder2000/cisco-psk-radius"

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/cisco-psk-radius-entrypoint"]
CMD ["serve"]
