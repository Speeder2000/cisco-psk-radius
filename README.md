# cisco-psk-radius

A RADIUS server for per-client WPA2-Personal keys on **Cisco Catalyst** WLCs. It runs many passphrases on one SSID, each landing its clients in its own VLAN or UDN. It supports both Cisco methods, chosen per SSID:

- **iPSK (identity PSK)**: the PSK is picked by the client's MAC address before it connects. Works with **FlexConnect local switching**. Listed devices get their own PSK and VLAN; everything else gets the SSID's default PSK.
- **EasyPSK**: the server finds the PSK from the client's handshake, so no MAC list is needed. Central switching only (the 9800 refuses Easy-PSK on locally switched FlexConnect APs).

It ships as one container, with a web UI and **primary/replica redundancy**, built to run on Unraid and on Proxmox.

This is an independent project, not affiliated with or endorsed by Cisco. Cisco and Catalyst are trademarks of Cisco Systems, Inc.

It is based on Intility's write-up, ["We built a RADIUS service for Cisco EasyPSK"](https://engineering.intility.com/article/we-built-a-radius-service-for-cisco-easypsk). It cross-checks wire details against [ohminty/cisco-easypsk](https://github.com/ohminty/cisco-easypsk) but contains none of its code.

## How iPSK works

When a client associates, the controller sends a MAC-filtering Access-Request: User-Name and User-Password are the client MAC, Called-Station-Id is `<ap-mac>:<ssid>`. The server looks the MAC up:

1. a **device** entry for that MAC: blocked → Access-Reject; its PSK, if it is enabled, inside its validity window and on this SSID → that PSK
2. otherwise the **SSID's default PSK** (none set → Access-Reject)

Access-Accept carries `psk-mode=ascii`, `psk=<passphrase>`, the PSK's segment (VLAN Tunnel attributes or UDN) and any **extra Cisco-AVPairs** you set on the PSK (for example `private-group-id=iot-local`). Several PSKs on an iPSK SSID may share a passphrase: they differ by VLAN and AVPairs.

Moving a device to another PSK takes effect when it reconnects. Tick *Reconnect it now* (or click *Reconnect*) and the server sends the controller an RFC 5176 **Disconnect-Request**. It goes to the controller the client last authenticated through on this node, otherwise to every controller listed by a single address.

To make clients easy to recognise, *Recent authentications* shows each one's MAC vendor (or *random MAC*), AP, and, from the WLC's accounting with RADIUS profiling, its hostname, IP address and DHCP vendor class, plus first/last seen and every attribute the WLC sent. Replicas report their authentications to the primary, so you can add a device from the primary wherever it connected.

Because the decision is made from the MAC alone, a guest with a *different* passphrase cannot be told apart from an IoT device: unlisted clients all get the default PSK. Give guests their own SSID, or the default PSK.

## How EasyPSK works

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
              │ /data/cisco-psk.db  │  │ /data/cisco-psk.db   │
              └───────────────────┘  └────────────────────┘
                          signed snapshot pull every 10 s (HTTPS 8443)
```

- **Both nodes answer RADIUS.** Each one holds a full copy of the data in its own SQLite file.
- **Replicas report back.** With each poll a replica posts its recent authentications and client details (signed with the same key), so the primary's UI shows every node's activity.
- **You edit on the primary.** The replica polls it and applies only snapshots that are signed with the shared master key and less than 5 minutes old. A changed or revoked PSK reaches the replica within one poll interval.
- **The primary can go down.** The replica keeps serving its last good copy, including across restarts.
- **Failover is one setting.** Set `CISCO_PSK_ROLE=primary` on the replica and restart it. When the old primary returns, start it as a replica pointing at the new primary. See [docs/INSTALL.md](docs/INSTALL.md#failover).

## Install

See **[docs/INSTALL.md](docs/INSTALL.md)**. It covers Unraid (template, no compose), Proxmox (a Docker VM with a [compose file](deploy/compose/compose.yaml), or `docker run`), controller configuration, bulk device import and testing.

Settings are environment variables; none of them is a secret. Everything persistent lives in the folder mapped to `/data`:

| File in `/data` | What |
|---|---|
| `cisco-psk.db` (+ `-wal`, `-shm`) | SQLite database: SSIDs, PSKs and controllers (secrets encrypted), iPSK devices (MAC, name, PSK), admin accounts (argon2id hashes) |
| `master.key` | master key: generated on the primary, entered once on a replica. Keep an offline copy. |
| (in `cisco-psk.db`) `clients_seen` | per-node client details: first/last seen, hostname, IP, AP. Not synced to replicas; replicas report theirs to the primary |
| `tls/cert.pem`, `tls/key.pem` | web certificate (self-signed on first start; replace with your own) |

| Variable | Default | |
|---|---|---|
| `CISCO_PSK_ROLE` | `primary` | `primary` or `replica` |
| `CISCO_PSK_PRIMARY_URL` | | replica only: e.g. `https://10.0.20.10:8443` |
| `CISCO_PSK_NODE_NAME` | container hostname | shown in the UI |
| `CISCO_PSK_SYNC_INTERVAL` | `10` | replica poll interval, seconds |
| `CISCO_PSK_SYNC_MAX_SKEW` | `300` | maximum snapshot age / clock difference, seconds |
| `CISCO_PSK_REQUIRE_MESSAGE_AUTHENTICATOR` | `true` | drop Access-Requests without it |
| `CISCO_PSK_RADIUS_AUTH_PORT` / `_ACCT_PORT` | `1812` / `1813` | `ACCT_PORT=0` disables accounting |
| `CISCO_PSK_COA_PORT` | `3799` | controller port for Disconnect-Requests (outgoing) |
| `CISCO_PSK_LOG_ATTRIBUTES` | `false` | log every attribute of every RADIUS packet received and sent; passwords, PSKs and Message-Authenticator are masked |
| `CISCO_PSK_RADIUS_BIND` / `CISCO_PSK_WEB_BIND` | `0.0.0.0` | listen addresses |
| `CISCO_PSK_WEB_PORT` | `8443` | web UI and sync |
| `CISCO_PSK_WEB_TLS` | `true` | `false` = plain HTTP (behind your own proxy) |
| `CISCO_PSK_WEB_TLS_NAMES` | | extra names/IPs for the generated certificate |
| `CISCO_PSK_MAX_IN_FLIGHT` | `256` | concurrent requests before answering "server busy" |
| `CISCO_PSK_LOG` | `info` | log filter (`debug`, `warn`, …) |
| `CISCO_PSK_DATA_DIR` | `/data` | data folder |
| `CISCO_PSK_OUI_FILE` | `/usr/share/cisco-psk-radius/oui.txt` | MAC vendor list (`XXXXXX<TAB>Name` per line; the image ships Wireshark's) |
| `PUID` / `PGID` | `99` / `100` | owner of `/data` (Unraid `nobody:users`) |

The container runs as `PUID:PGID` with no capabilities. All of its ports are above 1024.

**Upgrading from easypsk-radius 0.2.** The project, image, command and settings were renamed (`EASYPSK_*` → `CISCO_PSK_*`, `easypsk.db` → `cisco-psk.db`), and the key derivation labels changed with them, so an old database and `master.key` cannot be carried over: set the nodes up again. On a fresh primary you can still pass `CISCO_PSK_RADIUS_CLIENTS`/`CISCO_PSK_RADIUS_SECRET` and `CISCO_PSK_ADMIN_USER`/`CISCO_PSK_ADMIN_PASSWORD` once to import controllers and the first admin; the log then asks you to remove them.

## Not yet verified against a real controller

Everything was tested with a controller simulator (`cisco-psk-radius simulate`), whose handshake math is checked against IEEE 802.11i and hashcat test vectors, and against a fake WLC for Disconnect-Requests. Set `CISCO_PSK_LOG_ATTRIBUTES=true` on your first deployment to see exactly what the WLC sends, and check:

iPSK:
- Whether your release sends Message-Authenticator in MAC-filtering requests. If the log says packets are dropped for lacking it, upgrade IOS XE or set `CISCO_PSK_REQUIRE_MESSAGE_AUTHENTICATOR=false`.
- The AVPair for peer-to-peer groups (`private-group-id=…` is what you would put in *extra AVPairs*) and whether peer-to-peer blocking applies across APs in FlexConnect local switching.
- The accounting format of `dhcp-option` / `http-tlv` (read as 2-byte type, 2-byte length, value) and the device-classifier AVPair names (`dc-profile-name`, `dc-device-name`, `dc-device-class-tag`). *Details* shows the raw attributes if a field stays empty.
- The Calling-Station-Id format the WLC accepts in a Disconnect-Request. The server repeats the format the WLC sent; before the client was seen it uses `aa-bb-cc-dd-ee-ff`.

EasyPSK:

- The reject reason is sent as Cisco-AVPair `cisco-easy-psk-error-cause=<n>`. The article confirms the attribute name and values, but not this exact encoding.
- UDN segments use `udn:private-group-id=<id>`, the attribute ISE uses for UDN.
- `cisco-bssid` is parsed as a MAC address in any common notation (or as 6 raw bytes). `cisco-anonce` is accepted as 32 raw bytes or as 64 hex characters.

Every reject is logged with its reason, and shown under *Recent authentications*.

## Development

```sh
cargo test                         # unit tests, including the IEEE and hashcat vectors
docker build -t cisco-psk-radius:dev .
scripts/test-image.sh              # two-node end-to-end test: iPSK, EasyPSK, CoA, sync, revocation, primary loss, promotion
```

License: MIT.
