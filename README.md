# easypsk-radius

A RADIUS server for **Cisco Catalyst EasyPSK**. It runs many WPA2-Personal passphrases on one SSID, and each passphrase can land its clients in its own VLAN or UDN. It ships as one container, with a web UI and **primary/replica redundancy**, built to run on Unraid and on Proxmox.

It is based on Intility's write-up, ["We built a RADIUS service for Cisco EasyPSK"](https://engineering.intility.com/article/we-built-a-radius-service-for-cisco-easypsk). It cross-checks wire details against [ohminty/cisco-easypsk](https://github.com/ohminty/cisco-easypsk) but contains none of its code.

## How it works

With EasyPSK the client never sends its passphrase. Instead, the controller forwards what it saw of the WPA2 4-way handshake in Cisco vendor attributes:

| Attribute | Content |
|---|---|
| `cisco-wlan-ssid` | the SSID |
| `cisco-bssid` | the AP radio MAC for that SSID |
| `cisco-anonce` | the controller's nonce, 32 raw bytes |
| `cisco-8021x-data` | handshake message 2 (an EAPOL-Key frame), possibly split across several attributes |
| User-Password | the client MAC (MAC filtering) |

The server recomputes the client's MIC for each PSK configured on that SSID:

```text
PMK = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096 iterations)
PTK = PRF(PMK, MACs and nonces, each pair in sorted order)
MIC = HMAC(first 16 bytes of the PTK, frame with the MIC field zeroed)
```

If a PSK reproduces the MIC, that is the client's passphrase. The server answers Access-Accept with:
- `psk-mode=ascii` and `psk=<passphrase>`
- the segment: the standard Tunnel attributes for a VLAN, or `udn:private-group-id=<id>` for a UDN

Otherwise it answers Access-Reject with `cisco-easy-psk-error-cause` (2 = password mismatch, 5 = bad frame, 6 = missing attribute, 3 = server busy).

Differences from a direct implementation of the article:

- **The PMK is cached.** It depends only on the passphrase and SSID, so it is derived once per PSK, when the PSK is loaded. A request then costs about two HMACs per candidate (microseconds), not 4096 PBKDF2 rounds. Thousands of PSKs on one SSID are not a problem.
- **It fails closed.** A missing or malformed field means reject. A PSK only matches on its own SSID, and only inside its valid-from/expiry window.
- **It protects against BlastRADIUS.** Message-Authenticator is required on requests and added to every reply. Packets from addresses not in the allowed list are dropped silently.
- **Passphrases and controller secrets are encrypted at rest** with AES-256-GCM, under a key derived from the master key.
- **No secrets in the container settings.** The web admin is created with a one-time setup code from the log (argon2id password hash in the database). Controllers and their RADIUS secrets are managed in the UI and synced to replicas. A new replica asks for the primary's master key in its own web UI and checks it against the primary before saving it. `docker inspect` shows no password or key.

## Redundancy

```text
                 ┌────────────── WLC ──────────────┐
                 │ RADIUS server group: A, then B  │
                 └───────┬─────────────────┬───────┘
                         │ 1812/udp        │ 1812/udp
              ┌──────────▼────────┐  ┌─────▼──────────────┐
              │ A: Unraid         │  │ B: Proxmox         │
              │ role = primary    │◄─┤ role = replica     │
              │ web UI (edits)    │  │ read-only UI       │
              │ /data/easypsk.db  │  │ /data/easypsk.db   │
              └───────────────────┘  └────────────────────┘
                          signed snapshot pull every 10 s (HTTPS 8443)
```

- **Both nodes answer RADIUS.** Each one holds a full copy of the data in its own SQLite file.
- **You edit on the primary.** The replica polls it and applies only snapshots that are signed with the shared master key and less than 5 minutes old. A changed or revoked PSK reaches the replica within one poll interval.
- **The primary can go down.** The replica keeps serving its last good copy, including across restarts.
- **Failover is one setting.** Set `EASYPSK_ROLE=primary` on the replica and restart it. When the old primary returns, start it as a replica pointing at the new primary. See [docs/INSTALL.md](docs/INSTALL.md#failover).

## Install

See **[docs/INSTALL.md](docs/INSTALL.md)**. It covers Unraid (template, no compose), Proxmox (`docker run`), controller configuration and testing.

Settings are environment variables; none of them is a secret. Everything persistent lives in the folder mapped to `/data`:

| File in `/data` | What |
|---|---|
| `easypsk.db` (+ `-wal`, `-shm`) | SQLite database: SSIDs, PSKs and controllers (secrets encrypted), admin accounts (argon2id hashes) |
| `master.key` | master key: generated on the primary, entered once on a replica. Keep an offline copy. |
| `tls/cert.pem`, `tls/key.pem` | web certificate (self-signed on first start; replace with your own) |

| Variable | Default | |
|---|---|---|
| `EASYPSK_ROLE` | `primary` | `primary` or `replica` |
| `EASYPSK_PRIMARY_URL` | | replica only: e.g. `https://10.0.20.10:8443` |
| `EASYPSK_NODE_NAME` | container hostname | shown in the UI |
| `EASYPSK_SYNC_INTERVAL` | `10` | replica poll interval, seconds |
| `EASYPSK_SYNC_MAX_SKEW` | `300` | maximum snapshot age / clock difference, seconds |
| `EASYPSK_REQUIRE_MESSAGE_AUTHENTICATOR` | `true` | drop Access-Requests without it |
| `EASYPSK_RADIUS_AUTH_PORT` / `_ACCT_PORT` | `1812` / `1813` | `ACCT_PORT=0` disables accounting |
| `EASYPSK_RADIUS_BIND` / `EASYPSK_WEB_BIND` | `0.0.0.0` | listen addresses |
| `EASYPSK_WEB_PORT` | `8443` | web UI and sync |
| `EASYPSK_WEB_TLS` | `true` | `false` = plain HTTP (behind your own proxy) |
| `EASYPSK_WEB_TLS_NAMES` | | extra names/IPs for the generated certificate |
| `EASYPSK_MAX_IN_FLIGHT` | `256` | concurrent requests before answering "server busy" |
| `EASYPSK_LOG` | `info` | log filter (`debug`, `warn`, …) |
| `EASYPSK_DATA_DIR` | `/data` | data folder |
| `PUID` / `PGID` | `99` / `100` | owner of `/data` (Unraid `nobody:users`) |

The container runs as `PUID:PGID` with no capabilities. All of its ports are above 1024.

**Upgrading from 0.1 (secrets in variables).** On its first start a primary imports `EASYPSK_RADIUS_CLIENTS`/`EASYPSK_RADIUS_SECRET` into the database, creates the admin from `EASYPSK_ADMIN_USER`/`EASYPSK_ADMIN_PASSWORD`, and writes `EASYPSK_MASTER_KEY` to `master.key`, each only if not already present. The log then asks you to remove the variables. Replicas ignore them. Scripts can still use HTTP Basic with the admin account against the API.

## Not yet verified against a real controller

Everything was tested with a controller simulator (`easypsk simulate`), whose handshake math is checked against IEEE 802.11i and hashcat test vectors. These details come from the article and traffic captures, not from Cisco documentation. Check them on your first deployment:

- The reject reason is sent as Cisco-AVPair `cisco-easy-psk-error-cause=<n>`. The article confirms the attribute name and values, but not this exact encoding.
- UDN segments use `udn:private-group-id=<id>`, the attribute ISE uses for UDN.
- `cisco-bssid` is parsed as a MAC address in any common notation (or as 6 raw bytes). `cisco-anonce` is accepted as 32 raw bytes or as 64 hex characters.

`EASYPSK_LOG=debug` logs the reason for every reject.

## Development

```sh
cargo test                         # unit tests, including the IEEE and hashcat vectors
docker build -t easypsk-radius:dev .
scripts/test-image.sh              # two-node end-to-end test: sync, revocation, primary loss, promotion
```

License: MIT.
