#!/bin/sh
# SPDX-License-Identifier: MIT
#
# Makes /data writable for PUID:PGID (Unraid: 99:100 = nobody:users), then runs
# cisco-psk-radius as that user with no capabilities. RADIUS (1812/1813) and the web UI
# (8443) are above 1024, so no privileges are needed.
set -eu

data="${CISCO_PSK_DATA_DIR:-/data}"
puid="${PUID:-99}"
pgid="${PGID:-100}"

if [ "$(id -u)" = "0" ]; then
    mkdir -p "$data"
    # Only touch ownership when it is wrong, so restarts stay fast.
    if [ -n "$(find "$data" \( ! -user "$puid" -o ! -group "$pgid" \) -print -quit)" ]; then
        chown -R "$puid:$pgid" "$data"
    fi
    chmod 0700 "$data"
    umask 077
    exec setpriv --reuid="$puid" --regid="$pgid" --clear-groups \
        --inh-caps=-all --bounding-set=-all --no-new-privs \
        /usr/local/bin/cisco-psk-radius "$@"
fi

umask 077
exec /usr/local/bin/cisco-psk-radius "$@"
