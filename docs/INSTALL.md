# Installing cisco-psk-radius

You need two hosts, for example Unraid and Proxmox, that the WLC can reach on UDP 1812/1813 and that can reach each other on TCP 8443. For iPSK reconnects, the hosts send to the WLC on UDP 3799. Keep both clocks in sync with NTP: a replica refuses snapshots that are more than 5 minutes off.

The image is `ghcr.io/speeder2000/cisco-psk-radius:latest` (amd64 and arm64), published by this repository's GitHub Actions. To build it yourself instead, run `docker build -t cisco-psk-radius .` in a checkout and use that name.

## 1. Primary on Unraid (no compose)

1. Copy [`deploy/unraid/cisco-psk-radius.xml`](../deploy/unraid/cisco-psk-radius.xml) to `/boot/config/plugins/dockerMan/templates-user/my-cisco-psk-radius.xml` on the flash drive.
2. In **Docker → Add Container**, choose **cisco-psk-radius** under *Template*, set **Role** to `primary` and **Apply**. The template has no password or key fields: secrets are kept in the database (encrypted) and in `master.key`, never in the container settings.
3. Open the container's log (Docker tab → container icon → **Logs**) and copy the setup code from the line `no web admin yet: open the web UI and enter setup code XXXX-XXXX-XXXX-XXXX`.
4. Open the web UI from the container's menu: `https://<unraid-ip>:8443/`. The certificate is self-signed, so expect one browser warning. Enter the setup code and choose the admin user name and password. The code works once.
5. Under **Controllers**, add your WLC's IP (a subnet works too) and a shared secret (the ⟳ button generates one). You enter the same secret on the WLC. RADIUS requests from anything not listed are dropped.

The master key is generated on first start in `/mnt/user/appdata/cisco-psk-radius/master.key`. It decrypts the stored PSKs and controller secrets: keep an offline copy with your backups.

**Networking.** The default `bridge` mode works, and the WLC's real source IP still reaches the container. Disconnect-Requests to the WLC leave from the Unraid host's IP, so that is the address to list under `dynamic-author` on the WLC. If you prefer the container on its own LAN address, choose *Network type: Custom: br0*, give it a fixed IP, and use that IP on the WLC.

**Backup.** Back up the appdata folder. The database is in WAL mode, so stop the container first or back up `cisco-psk.db`, `cisco-psk.db-wal` and `cisco-psk.db-shm` together.

## 2. Replica on Proxmox

The simplest host is a Docker VM. On the Proxmox host, the [community-scripts](https://community-scripts.org/scripts/docker-vm) *Docker VM* script builds one (Debian 13, Docker from get.docker.com). Inside the VM, its [Arcane addon](https://community-scripts.org/docs/tools/addon/arcane) adds a web UI for stacks at `http://<vm-ip>:3552`. Review a script before you run it as root. Notes:

- **Telemetry**: the VM script sends anonymous install statistics only if `/usr/local/community-scripts/diagnostics` on the Proxmox host says `DIAGNOSTICS=yes` (the LXC scripts ask once and write that file). Set it to `DIAGNOSTICS=no` to opt out.
- **Login**: without Cloud-Init, root logs in on the console without a password. Set one with `passwd` and add your SSH key after the first boot.
- **Disk**: the default 10 GB is tight for Docker; choose *Advanced* and give it 20–32 GB.
- **IP**: give the VM a fixed address (a DHCP reservation for its MAC). The WLC talks to it by IP.

Then deploy [deploy/compose/compose.yaml](../deploy/compose/compose.yaml) as a stack: in Arcane, create a project, paste the file, and put [deploy/compose/.env.example](../deploy/compose/.env.example) in its `.env` with `CISCO_PSK_PRIMARY_URL` and `CISCO_PSK_NODE_NAME` filled in (the other settings are commented out at their defaults). It needs no secrets. Data lives in `/opt/cisco-psk-radius` on the VM. To update, pull and redeploy the stack.

Without compose, the same in one command (also fine in a Debian/Ubuntu LXC with *Options → Features: nesting=1, keyctl=1*):

```sh
mkdir -p /opt/cisco-psk-radius
docker run -d --name cisco-psk-radius --restart unless-stopped \
  --network host \
  -v /opt/cisco-psk-radius:/data \
  -e CISCO_PSK_ROLE=replica \
  -e CISCO_PSK_NODE_NAME=proxmox \
  -e CISCO_PSK_PRIMARY_URL=https://<unraid-ip>:8443 \
  -e PUID=1000 -e PGID=1000 \
  ghcr.io/speeder2000/cisco-psk-radius:latest
```

`--network host` makes the container listen directly on the host's 1812/udp, 1813/udp and 8443/tcp. To use port mapping instead, replace it with `-p 1812:1812/udp -p 1813:1813/udp -p 8443:8443`.

On first start the replica has no master key, so it waits and serves a single page at `https://<proxmox-ip>:8443/`:

1. In the **primary's** web UI, under *Status*, enter your password and click **Show master key**. Copy the key.
2. Paste it into the replica's page and click **Save key**. The replica checks the key against the primary (a wrong key is refused), saves it to `/opt/cisco-psk-radius/master.key` and starts normally. Reload the page and log in with the primary's admin account: accounts and controllers are synced from the primary.

Plan b, without the web UI: copy `master.key` from the primary's appdata folder to `/opt/cisco-psk-radius/master.key` (readable by `PUID`, mode 600). The waiting replica picks it up within a few seconds. `docker exec cisco-psk-radius cisco-psk-radius show-key` on the primary prints the key too.

Check the replica:
- Its web UI shows *Read-only replica* and the time of its last sync.
- The primary's *Status* card lists it as **in sync**.

`docker logs cisco-psk-radius` explains any sync error, such as a wrong master key, an unreachable primary or clock skew.

You can run the replica on Unraid and the primary on Proxmox instead. The image and settings are the same; only `CISCO_PSK_ROLE` and `CISCO_PSK_PRIMARY_URL` differ.

## 3. Controller (Catalyst 9800)

### 3a. iPSK (works with FlexConnect local switching)

```text
radius server IPSK-A
 address ipv4 <unraid-ip> auth-port 1812 acct-port 1813
 key 0 <shared secret>
 automate-tester username ipsk-probe probe-on
radius server IPSK-B
 address ipv4 <proxmox-ip> auth-port 1812 acct-port 1813
 key 0 <shared secret>
 automate-tester username ipsk-probe probe-on
!
aaa group server radius IPSK
 server name IPSK-A
 server name IPSK-B
 deadtime 1
!
radius-server dead-criteria time 5 tries 3
aaa authorization network IPSK-AUTHZ group IPSK
aaa accounting network IPSK-ACCT start-stop group IPSK
!
! lets the server disconnect a client so it reconnects with a new PSK/VLAN
aaa server radius dynamic-author
 client <unraid-ip> server-key 0 <shared secret>
 client <proxmox-ip> server-key 0 <shared secret>
 port 3799   ! IOS-XE listens on 1700 without this line
!
wlan IoT 10 <SSID>
 shutdown
 mac-filtering IPSK-AUTHZ
 no security wpa akm dot1x
 no security wpa akm sae
 security wpa akm psk
 security wpa psk set-key ascii 0 <any passphrase: the server's answer replaces it>
 no security ft
 no shutdown
!
wireless profile policy IoT-POLICY
 shutdown
 aaa-override
 no central switching
 central authentication
 vlan <default VLAN>
 ! optional: send hostname, DHCP vendor class, IP and user agent in accounting,
 ! shown next to each client in the web UI
 accounting-list IPSK-ACCT
 dhcp-tlv-caching
 http-tlv-caching
 radius-profiling
 no shutdown
!
! FlexConnect: every VLAN a PSK can assign must be in the flex profile
wireless profile flex <flex-profile>
 vlan-name vlan111
  vlan-id 111
 vlan-name vlan112
  vlan-id 112
```

To show the AP's name instead of its MAC next to each client, add `radius-server attribute wireless authentication call-station-id ap-name-ssid` (and the same for `accounting`).

Use WPA2 only (no SAE/WPA3 transition): iPSK with SAE depends on the release, and many IoT radios fail in transition mode. The AP switch ports must trunk every VLAN.

### 3b. EasyPSK (central switching, IOS XE 17.5+)

Add both servers to one RADIUS group, in the order primary, then replica. Turn on dead-server detection so the WLC fails over quickly. The probe user does not exist, so the probe is rejected, but any answer proves the server is alive.

```text
radius server EASYPSK-A
 address ipv4 <unraid-ip> auth-port 1812 acct-port 1813
 key 0 <shared secret>
 automate-tester username psk-probe probe-on
radius server EASYPSK-B
 address ipv4 <proxmox-ip> auth-port 1812 acct-port 1813
 key 0 <shared secret>
 automate-tester username psk-probe probe-on
!
aaa group server radius EASYPSK
 server name EASYPSK-A
 server name EASYPSK-B
 deadtime 1
!
radius-server dead-criteria time 5 tries 3
aaa authorization network EASYPSK-AUTHZ group EASYPSK
aaa accounting network EASYPSK-ACCT start-stop group EASYPSK
```

Configure the WLAN:
1. Go to *Configuration → Tags & Profiles → WLANs → (your WLAN) → Security*.
2. Under **Layer2**:
   - Set WPA2 with the **PSK** AKM.
   - Enable **Easy-PSK**.
   - Turn **FT off**.
   - Set **PMF disabled**. With PMF on, the client uses AES-CMAC, which EasyPSK does not carry. The server rejects it as a bad frame (cause 5).
   - Turn **MAC Filtering** on with authorization list `EASYPSK-AUTHZ`.
3. Under **AAA**, set the accounting list `EASYPSK-ACCT` (optional).
4. To assign VLANs per PSK, enable **AAA Override** in the WLAN's policy profile. The VLANs must exist on the WLC and the switch trunks.

CLI keywords for Easy-PSK differ between releases. Check the *Easy PSK* chapter of the configuration guide for your version.

## 4. Add SSIDs, PSKs and devices

In the primary's web UI:

1. Add the SSID exactly as it is broadcast (case-sensitive), with mode **iPSK** or **EasyPSK** to match the WLAN.
2. Add one PSK per tenant or device group. Each PSK has:
   - a label
   - a passphrase (the ⟳ button generates one)
   - a segment: none, a VLAN ID or name, or a UDN private group ID
   - an optional start and expiry time

For **iPSK**, also:

3. Pick the SSID's **default PSK** in the SSIDs table and click *Save*. Unlisted clients get it; with none, they are rejected.
4. Add **devices**: a MAC, a name and the PSK it should get. The easiest way is to let the device try to connect, then click *Add* next to it under *Recent authentications* (the name is prefilled with its hostname, if known). Keep *Reconnect it now* ticked to move it immediately. Untick *Allowed* to block a device. Clients not yet listed are highlighted and tagged **new**, and listed ones **listed**. To see only the clients still to sort out, choose *Not listed (new)* with *Latest per client*. Click a column heading in the Devices table to sort by it.

*Recent authentications* shows, for each client, what helps identify it:
- the **vendor** from the MAC prefix, or *random MAC* for a phone or laptop using a private address
- the **AP** it joined
- once the WLC sends accounting with RADIUS profiling (section 3a): **hostname**, **IP address**, **DHCP vendor class** (e.g. `udhcp` on ESP-based devices) and the WLC's **device type**
- **first and last seen** (kept in this node's database across restarts)
- **Details**: every attribute the WLC sent in the request and in its last accounting packet, secrets hidden

**Many devices at once**: [scripts/import-devices.py](../scripts/import-devices.py) adds devices from a CSV (`mac,name,group[,note][,enabled]`, where `group` is the PSK label and empty means the default). Run it against the primary from any machine with Python 3; it asks for the admin password:

```sh
./import-devices.py --url https://<primary-ip>:8443 --insecure --dry-run devices.csv   # check
./import-devices.py --url https://<primary-ip>:8443 --insecure devices.csv             # add
```

MACs from `show wireless client summary` (`aaaa.bbbb.cccc`) work as they are. Devices already listed are skipped, so it's safe to run again. Phones and laptops use a different private MAC per SSID: list the one they use on this SSID.

Replicas send their authentications and client details to the primary on every sync, so the primary's list covers every node, and you add devices there wherever the client connected.

Example matching a local/cloud IoT split: PSKs `iot-cloud` (VLAN 112) and `iot-local` (VLAN 111, extra AVPair `private-group-id=iot-local`) with the same passphrase, `iot-cloud` as the default, and each local-control device listed with `iot-local`.

On an iPSK SSID each PSK works as a **group**: the PSK table marks it *iPSK group* and shows whether it is the default, how many devices it has and which groups share its passphrase. To change a shared passphrase, click **Rotate** on any of them and choose to change all groups that share it. They change in one step, so a replica never serves a mix. Devices already connected stay connected; each one needs the new passphrase before it next joins.

On an **EasyPSK** SSID two PSKs can't share a passphrase, because the server couldn't tell them apart. Changes reach the replica within the sync interval (10 s by default). Every successful or rejected authentication appears under *Recent authentications* on the node that handled it.

## 5. Test without a client

From any host listed under **Controllers** (add your test machine's IP temporarily), send a request built exactly like a controller's:

```sh
docker run --rm --network host --entrypoint cisco-psk-radius ghcr.io/speeder2000/cisco-psk-radius:latest \
  simulate --server <node-ip> --secret '<shared secret>' --ssid 'Tenants' --passphrase '<a PSK>'
```

The output is `Access-Accept`, followed by the segment the controller would receive. A wrong passphrase gives `Access-Reject` with `cisco-easy-psk-error-cause=2`. Run it against both nodes.

For an iPSK SSID, give a MAC instead of a passphrase: `--ssid 'IoT' --mac 24:6f:28:aa:bb:cc`. The output shows the PSK length, the VLAN and any extra AVPairs that MAC would get.

To see exactly what your WLC sends and what the server answers, set `CISCO_PSK_LOG_ATTRIBUTES=true` and restart; every packet is logged with its attributes (passwords and PSKs masked). Turn it off again afterwards: it is verbose.

## Failover

| Situation | What to do |
|---|---|
| Primary down for a while | Nothing. The WLC uses the replica; PSKs work, but you can't edit them until the primary returns. |
| Primary lost; you need to edit | On the replica, set `CISCO_PSK_ROLE=primary` and remove `CISCO_PSK_PRIMARY_URL`, then restart. It keeps all data and accepts edits. |
| Old primary comes back | Start it as `replica`, with `CISCO_PSK_PRIMARY_URL` pointing at the new primary. It keeps its `master.key`, which is the same key. It replaces its copy with the new primary's on the first sync. |
| Switch back later | Same steps in reverse. |

Never run two primaries at the same time. Each would accept edits that the other never sees.

## Troubleshooting

| Symptom | Cause |
|---|---|
| No reply at all (WLC marks the server dead) | The WLC's source IP is not listed under **Controllers**, the secret is wrong, or Message-Authenticator is missing. Each case is logged as a warning. |
| Reject, cause 2 | The passphrase is not configured on that SSID, the SSID name differs (case, spaces), or the PSK is disabled, expired or not yet valid. |
| Reject, cause 5 | PMF or FT is enabled on the WLAN. |
| Reject, cause 6 | The WLAN is not set to Easy-PSK. A request without `cisco-8021x-data` is a plain MAC-filtering request: if the WLAN is meant to be iPSK, set the SSID's mode to iPSK. |
| iPSK: "device not listed and the SSID has no default PSK" | Set a default PSK on the SSID, or add the device. |
| iPSK: client accepted but cannot connect | Its passphrase differs from the PSK the server chose for its MAC (check *Recent authentications*), or the VLAN is missing from the flex profile or the AP trunk. Phones use a random MAC per network: list the MAC the phone shows for this network. |
| iPSK: client connects but gets an address from the WLAN's default VLAN, not its PSK's | FlexConnect local switching: the PSK's VLAN is missing from the flex profile (`wireless profile flex` → `vlan-name`), so the AP silently keeps the policy VLAN. Add it, and make sure the AP's switch port trunks it. `show wireless client mac-address <mac> detail` shows the VLAN the server sent under *Server Policies*. |
| Reconnect: "no reply" | Under `aaa server radius dynamic-author` the WLC is missing `port 3799` (IOS-XE listens on 1700 by default; alternatively set `CISCO_PSK_COA_PORT=1700`), has no `client` entry for this host's IP (the Unraid host IP in bridge mode), or UDP 3799 is blocked. |
| Reconnect: "client not connected" | The client is not associated right now; it gets the new PSK when it next connects. |
| Replica: "bad sync token" or "signature does not verify" | The replica's `master.key` differs from the primary's. Stop it, delete its `master.key` and `cisco-psk.db`, and set it up again. |
| Replica: "generated … away from this node's clock" | NTP is not running on one of the hosts. |
| PSK listed as *undecryptable* | The database was copied without its master key. |
