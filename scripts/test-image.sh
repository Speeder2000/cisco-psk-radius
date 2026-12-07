#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# End-to-end test of the image with two nodes on a private Docker network:
#   1. the primary starts with no secrets in its settings; the admin account is
#      created with the setup code from the log, the controller through the API
#   2. an SSID and two PSKs (VLAN and UDN) are created through the primary's API
#   3. the replica starts without a key and waits; a wrong key is refused, the
#      key revealed by the primary's UI is accepted
#   4. the replica syncs; simulated controller requests are accepted by both
#      nodes, a wrong passphrase is rejected, the replica refuses writes
#   5. the primary stops; the replica keeps answering, also after a restart
#   6. the replica is promoted to primary and accepts writes
#   7. a second replica gets its key by copying master.key (plan b)
#   iPSK: an iPSK SSID with a default PSK and listed devices (shared passphrase,
#   per-device VLAN and AVPairs, blocking), CoA disconnect against a fake WLC,
#   attribute logging without secrets, client details from accounting (hostname,
#   vendor, first/last seen kept across a restart), device sync to the replica,
#   and the replica's authentications reported to the primary
#
# Usage: scripts/test-image.sh [image]   (default cisco-psk-radius:dev)
set -Eeuo pipefail

image="${1:-cisco-psk-radius:dev}"
id="cpsk-test-$$"
net="$id-net"
subnet="172.31.253.0/24"
primary_ip="172.31.253.10"
replica_ip="172.31.253.11"
secret="test-radius-secret"
admin="test-admin-password"
replica2_ip="172.31.253.12"
wlc_ip="172.31.253.20"
work="$(mktemp -d)"
here="$(cd "$(dirname "$0")" && pwd)"

cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        echo "---- primary log"; docker logs "$id-primary" 2>&1 | tail -40 || true
        echo "---- replica log"; docker logs "$id-replica" 2>&1 | tail -40 || true
    fi
    docker rm -f "$id-primary" "$id-replica" "$id-replica2" "$id-wlc" >/dev/null 2>&1 || true
    docker network rm "$net" >/dev/null 2>&1 || true
    docker run --rm -v "$work:/w" --entrypoint /bin/rm "$image" -rf /w/primary /w/replica /w/replica2 >/dev/null 2>&1 || true
    rm -rf "$work"
    exit "$status"
}
trap cleanup EXIT

pass() { printf '  \033[32mok\033[0m %s\n' "$*"; }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$*"; exit 1; }

common=(
    --network "$net"
    -e CISCO_PSK_SYNC_INTERVAL=2
)

# Runs a command in a throwaway container on the test network.
on_net() { docker run --rm --network "$net" --entrypoint "$1" "$image" "${@:2}"; }

curl_net() { docker run --rm --network "$net" curlimages/curl:latest "$@"; }

api() { # api NODE_IP METHOD PATH [JSON]   (HTTP Basic as admin; body in $work/body)
    local args=(-sk -u "admin:$admin" -X "$2" -o /dev/stderr -w '%{http_code}' "https://$1:8443$3")
    [ $# -ge 4 ] && args+=(-H 'Content-Type: application/json' -d "$4")
    curl_net "${args[@]}" 2>"$work/body"
}

anon() { # anon NODE_IP METHOD PATH [JSON]   (no credentials)
    local args=(-sk -X "$2" -o /dev/stderr -w '%{http_code}' "https://$1:8443$3")
    [ $# -ge 4 ] && args+=(-H 'Content-Type: application/json' -d "$4")
    curl_net "${args[@]}" 2>"$work/body"
}

json() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$work/body" "$1"; }

simulate() { # simulate NODE_IP SSID PASSPHRASE -> prints the server's answer
    on_net /usr/local/bin/cisco-psk-radius simulate --server "$1" --secret "$secret" --ssid "$2" --passphrase "$3" || true
}

simulate_mac() { # simulate_mac NODE_IP SSID MAC [NETWORK]   (NETWORK: e.g. container:NAME)
    docker run --rm --network "${4:-$net}" --entrypoint /usr/local/bin/cisco-psk-radius "$image" \
        simulate --server "$1" --secret "$secret" --ssid "$2" --mac "$3" || true
}

simulate_acct() { # simulate_acct NODE_IP SSID MAC HOSTNAME IP   (auth, then accounting with DHCP details)
    docker run --rm --network "$net" --entrypoint /usr/local/bin/cisco-psk-radius "$image" \
        simulate --server "$1" --secret "$secret" --ssid "$2" --mac "$3" --hostname "$4" --ip "$5" || true
}

# Prints the field of the newest event for a MAC: event_field NODE_IP MAC PYTHON_EXPR(e)
event_field() {
    api "$1" GET /api/events >/dev/null
    python3 -c 'import json,sys
ev=[e for e in json.load(open(sys.argv[1])) if e["client_mac"]==sys.argv[2]]
e=ev[0] if ev else {}
c=e.get("client",{})
print(eval(sys.argv[3]))' "$work/body" "$2" "$3"
}

wait_healthy() {
    for _ in $(seq 1 40); do
        [ "$(docker inspect -f '{{.State.Health.Status}}' "$1" 2>/dev/null)" = healthy ] && return 0
        docker exec "$1" /usr/local/bin/cisco-psk-radius healthcheck >/dev/null 2>&1 && return 0
        sleep 1
    done
    fail "$1 did not become healthy"
}

echo "== start primary"
docker network create --subnet "$subnet" "$net" >/dev/null
mkdir -p "$work/primary" "$work/replica" "$work/replica2"
docker run -d --name "$id-primary" --ip "$primary_ip" "${common[@]}" \
    -e CISCO_PSK_ROLE=primary -e CISCO_PSK_NODE_NAME=unraid -e CISCO_PSK_LOG_ATTRIBUTES=true \
    -v "$work/primary:/data" "$image" >/dev/null
wait_healthy "$id-primary"
pass "primary healthy"
[ -s "$work/primary/master.key" ] || docker exec "$id-primary" test -s /data/master.key || fail "no master key generated"
[ -s "$work/primary/cisco-psk.db" ] || docker exec "$id-primary" test -s /data/cisco-psk.db || fail "database not in /data"
pass "database and master key are in the mapped /data folder"

echo "== first-time setup on the primary"
code="$(docker logs "$id-primary" 2>&1 | sed -n 's/.*enter setup code \([0-9A-Z-]*\).*/\1/p' | tail -1)"
[ -n "$code" ] || fail "no setup code in the log"
[ "$(anon "$primary_ip" GET /api/status)" = 401 ] || fail "API open before setup"
[ "$(anon "$primary_ip" POST /api/setup '{"setup_code":"AAAA-AAAA-AAAA-AAAA","username":"admin","password":"'"$admin"'"}')" = 403 ] || fail "wrong setup code accepted"
[ "$(anon "$primary_ip" POST /api/setup '{"setup_code":"'"$code"'","username":"admin","password":"'"$admin"'"}')" = 200 ] || fail "setup: $(cat "$work/body")"
[ "$(anon "$primary_ip" POST /api/setup '{"setup_code":"'"$code"'","username":"evil","password":"'"$admin"'"}')" = 409 ] || fail "setup ran twice"
pass "admin created with the setup code from the log; the code works once"
[ "$(api "$primary_ip" POST /api/clients '{"cidr":"'"$subnet"'","secret":"'"$secret"'","description":"test WLCs"}')" = 200 ] || fail "add controller: $(cat "$work/body")"
pass "controller added through the API"
env_dump="$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$id-primary")"
for needle in "$admin" "$secret" "$(docker exec "$id-primary" cat /data/master.key)"; do
    grep -qF -- "$needle" <<<"$env_dump" && fail "secret visible in docker inspect"
done
pass "no password, RADIUS secret or master key in the container settings"

echo "== configure through the primary's API"
[ "$(api "$primary_ip" GET /api/status)" = 200 ] || fail "API login"
[ "$(curl_net -sk -o /dev/null -w '%{http_code}' -u admin:wrong "https://$primary_ip:8443/api/status")" = 401 ] || fail "wrong password accepted"
pass "web UI requires the admin password"
[ "$(api "$primary_ip" POST /api/ssids '{"name":"Tenants","description":"test"}')" = 200 ] || fail "create SSID: $(cat "$work/body")"
ssid_id="$(json id)"
[ "$(api "$primary_ip" POST /api/psks "{\"ssid_id\":$ssid_id,\"label\":\"tenant-a\",\"passphrase\":\"tenant-a-passphrase\",\"seg_type\":\"vlan\",\"seg_value\":\"120\"}")" = 200 ] || fail "create PSK: $(cat "$work/body")"
[ "$(api "$primary_ip" POST /api/psks "{\"ssid_id\":$ssid_id,\"label\":\"tenant-b\",\"passphrase\":\"tenant-b-passphrase\",\"seg_type\":\"udn\",\"seg_value\":\"4242\"}")" = 200 ] || fail "create PSK b: $(cat "$work/body")"
[ "$(api "$primary_ip" POST /api/psks "{\"ssid_id\":$ssid_id,\"label\":\"dup\",\"passphrase\":\"tenant-a-passphrase\"}")" = 400 ] || fail "duplicate passphrase accepted"
pass "SSID and two PSKs created; duplicate passphrase refused"

echo "== RADIUS on the primary"
out="$(simulate "$primary_ip" Tenants tenant-a-passphrase)"; echo "$out" | sed 's/^/     /'
grep -q '^Access-Accept' <<<"$out" && grep -q 'Tunnel-Private-Group-Id 120' <<<"$out" || fail "tenant-a not accepted with VLAN 120"
out="$(simulate "$primary_ip" Tenants tenant-b-passphrase)"
grep -q 'udn:private-group-id=4242' <<<"$out" || fail "tenant-b not accepted with UDN 4242: $out"
out="$(simulate "$primary_ip" Tenants wrong-passphrase)"
grep -q '^Access-Reject' <<<"$out" && grep -q 'cisco-easy-psk-error-cause=2' <<<"$out" || fail "wrong passphrase not rejected with cause 2: $out"
out="$(simulate "$primary_ip" OtherSSID tenant-a-passphrase)"
grep -q '^Access-Reject' <<<"$out" || fail "PSK accepted on a different SSID: $out"
pass "accepts the right PSK with its segment; rejects wrong passphrase and wrong SSID"

echo "== iPSK on the primary"
[ "$(api "$primary_ip" POST /api/ssids '{"name":"IoT","mode":"ipsk"}')" = 200 ] || fail "create iPSK SSID: $(cat "$work/body")"
iot_id="$(json id)"
[ "$(api "$primary_ip" POST /api/psks "{\"ssid_id\":$iot_id,\"label\":\"iot-cloud\",\"passphrase\":\"iot-shared-passphrase\",\"seg_type\":\"vlan\",\"seg_value\":\"112\"}")" = 200 ] || fail "create iot-cloud: $(cat "$work/body")"
cloud_id="$(json id)"
[ "$(api "$primary_ip" POST /api/psks "{\"ssid_id\":$iot_id,\"label\":\"iot-local\",\"passphrase\":\"iot-shared-passphrase\",\"seg_type\":\"vlan\",\"seg_value\":\"111\",\"avpairs\":\"private-group-id=iot-local\"}")" = 200 ] || fail "same passphrase refused on iPSK: $(cat "$work/body")"
local_id="$(json id)"
pass "iPSK SSID with two PSKs sharing a passphrase"
out="$(simulate_mac "$primary_ip" IoT 02:00:00:00:00:99)"
grep -q '^Access-Reject' <<<"$out" || fail "unlisted client accepted without a default: $out"
[ "$(api "$primary_ip" PUT "/api/ssids/$iot_id" "{\"mode\":\"ipsk\",\"default_psk_id\":$cloud_id}")" = 204 ] || fail "set default: $(cat "$work/body")"
out="$(simulate_mac "$primary_ip" IoT 02:00:00:00:00:99)"; echo "$out" | sed 's/^/     /'
grep -q '^Access-Accept' <<<"$out" && grep -q 'Tunnel-Private-Group-Id 112' <<<"$out" && grep -q 'psk=<21 characters>' <<<"$out" || fail "unlisted client not on the default PSK: $out"
pass "unlisted clients: rejected without a default, default PSK (VLAN 112) with one"
[ "$(api "$primary_ip" POST /api/devices "{\"mac\":\"24-6F-28-00-00-01\",\"name\":\"plug\",\"psk_id\":$local_id}")" = 200 ] || fail "add device: $(cat "$work/body")"
[ "$(api "$primary_ip" POST /api/devices '{"mac":"24:6f:28:00:00:01"}')" = 400 ] || fail "duplicate device accepted"
[ "$(api "$primary_ip" POST /api/devices "{\"mac\":\"24:6f:28:00:00:02\",\"name\":\"bad\",\"enabled\":false}")" = 200 ] || fail "add blocked device"
[ "$(api "$primary_ip" POST /api/devices "{\"mac\":\"24:6f:28:00:00:03\",\"psk_id\":$(api "$primary_ip" GET /api/psks >/dev/null; python3 -c 'import json,sys; print(next(p["id"] for p in json.load(open(sys.argv[1])) if p["label"]=="tenant-a"))' "$work/body")}")" = 400 ] || fail "device given an EasyPSK PSK"
out="$(simulate_mac "$primary_ip" IoT 24:6f:28:00:00:01)"; echo "$out" | sed 's/^/     /'
grep -q 'Tunnel-Private-Group-Id 111' <<<"$out" && grep -q 'private-group-id=iot-local' <<<"$out" || fail "listed device not on iot-local: $out"
grep -q '^Access-Reject' <<<"$(simulate_mac "$primary_ip" IoT 24:6f:28:00:00:02)" || fail "blocked device accepted"
pass "listed device gets its PSK, VLAN 111 and AVPair; blocked device rejected"
[ "$(api "$primary_ip" PUT "/api/ssids/$iot_id" '{"mode":"easypsk"}')" = 400 ] || fail "switched to EasyPSK with a shared passphrase"
pass "cannot switch to EasyPSK while PSKs share a passphrase"
log="$(docker logs "$id-primary" 2>&1)"
grep -q 'Calling-Station-Id = "24-6f-28-00-00-01"' <<<"$log" || fail "attributes not logged"
grep -q 'psk=<hidden, 21 characters>' <<<"$log" || fail "reply attributes not logged"
grep -qF -e iot-shared-passphrase -e "$secret" <<<"$log" && fail "a secret appears in the attribute log"
pass "CISCO_PSK_LOG_ATTRIBUTES logs requests and replies without passphrases or secrets"
[ "$(api "$primary_ip" POST "/api/psks/$cloud_id/passphrase" '{"passphrase":"iot-rotated-passphrase-x","include_shared":true}')" = 200 ] || fail "rotate: $(cat "$work/body")"
python3 -c 'import json,sys; assert sorted(json.load(open(sys.argv[1]))["updated"])==["iot-cloud","iot-local"]' "$work/body" || fail "rotate did not cover both groups: $(cat "$work/body")"
api "$primary_ip" GET /api/psks >/dev/null
python3 -c 'import json,sys; ps={p["label"]:p["passphrase"] for p in json.load(open(sys.argv[1]))}; assert ps["iot-cloud"]==ps["iot-local"]=="iot-rotated-passphrase-x", ps' "$work/body" || fail "groups not rotated together"
grep -q 'psk=<24 characters>' <<<"$(simulate_mac "$primary_ip" IoT 24:6f:28:00:00:01)" || fail "new passphrase not served"
[ "$(api "$primary_ip" POST "/api/psks/$local_id/passphrase" '{"passphrase":"iot-local-only-pass"}')" = 200 ] || fail "rotate one: $(cat "$work/body")"
api "$primary_ip" GET /api/psks >/dev/null
python3 -c 'import json,sys; ps={p["label"]:p["passphrase"] for p in json.load(open(sys.argv[1]))}; assert ps["iot-cloud"]=="iot-rotated-passphrase-x" and ps["iot-local"]=="iot-local-only-pass", ps' "$work/body" || fail "rotating one group changed another"
tenant_a="$(python3 -c 'import json,sys; print(next(p["id"] for p in json.load(open(sys.argv[1])) if p["label"]=="tenant-a"))' "$work/body")"
[ "$(api "$primary_ip" POST "/api/psks/$tenant_a/passphrase" '{"passphrase":"tenant-b-passphrase"}')" = 400 ] || fail "EasyPSK rotate to a duplicate passphrase accepted"
[ "$(api "$primary_ip" POST "/api/psks/$tenant_a/passphrase" '{"passphrase":"short"}')" = 400 ] || fail "short passphrase accepted"
grep -qF -e iot-rotated-passphrase-x -e iot-local-only-pass <<<"$(docker logs "$id-primary" 2>&1)" && fail "a rotated passphrase appears in the log"
pass "rotate: groups sharing a passphrase change together, or one alone; EasyPSK duplicates refused"

echo "== client details"
out="$(simulate_acct "$primary_ip" IoT 24:6f:28:00:00:01 shellyplug-s-1A2B3C 10.10.11.23)"
grep -q '^Accounting-Response' <<<"$out" || fail "no accounting response: $out"
[ "$(event_field "$primary_ip" 24:6f:28:00:00:01 'c.get("hostname")')" = shellyplug-s-1A2B3C ] || fail "hostname from accounting not shown: $(cat "$work/body" | head -c 600)"
[ "$(event_field "$primary_ip" 24:6f:28:00:00:01 'c.get("ip")')" = 10.10.11.23 ] || fail "IP from accounting not shown"
[ "$(event_field "$primary_ip" 24:6f:28:00:00:01 'e.get("vendor")')" = Espressif ] || fail "vendor not shown (MAC vendor list missing from the image?)"
[ "$(event_field "$primary_ip" 02:00:00:00:00:99 'e.get("random_mac")')" = True ] || fail "random MAC not flagged"
[ "$(event_field "$primary_ip" 24:6f:28:00:00:01 '"Calling-Station-Id" in "\n".join(e.get("attrs",[]))')" = True ] || fail "request attributes not kept"
first="$(event_field "$primary_ip" 24:6f:28:00:00:01 'c.get("first_seen")')"
[ "${first:-0}" -gt 0 ] || fail "no first seen"
pass "events show vendor, random-MAC flag, hostname, IP, first seen and the request attributes"
docker restart "$id-primary" >/dev/null
wait_healthy "$id-primary"
api "$primary_ip" GET /api/devices >/dev/null
python3 -c 'import json,sys; d=[x for x in json.load(open(sys.argv[1])) if x["mac"]=="24:6f:28:00:00:01"][0]; c=d["client"]; assert c["first_seen"]==int(sys.argv[2]) and c["hostname"]=="shellyplug-s-1A2B3C", c' "$work/body" "$first" \
    || fail "client details lost on restart: $(cat "$work/body")"
pass "first seen and hostname survive a restart"

echo "== CoA disconnect against a fake WLC"
docker run -d --name "$id-wlc" --network "$net" --ip "$wlc_ip" -v "$here:/s:ro" python:3-alpine \
    python3 /s/fake-wlc-coa.py "$secret" >/dev/null
for _ in $(seq 1 30); do docker logs "$id-wlc" 2>&1 | grep -q listening && break; sleep 1; done
grep -q '^Access-Accept' <<<"$(simulate_mac "$primary_ip" IoT 24:6f:28:00:00:05 "container:$id-wlc")" || fail "client via fake WLC"
[ "$(api "$primary_ip" POST /api/devices "{\"mac\":\"24:6f:28:00:00:05\",\"psk_id\":$local_id,\"reconnect\":true}")" = 200 ] || fail "add device with reconnect: $(cat "$work/body")"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))["disconnect"]; assert d and d[0]["ok"], d' "$work/body" || fail "disconnect not acknowledged: $(cat "$work/body")"
docker logs "$id-wlc" 2>&1 | grep -q 'DISCONNECT valid 24-6f-28-00-00-05' || fail "fake WLC did not get a valid request: $(docker logs "$id-wlc" 2>&1)"
pass "adding a device sends a signed Disconnect-Request to the controller it used, which ACKs"

echo "== start replica without a key"
docker run -d --name "$id-replica" --ip "$replica_ip" "${common[@]}" \
    -e CISCO_PSK_ROLE=replica -e CISCO_PSK_NODE_NAME=proxmox \
    -e CISCO_PSK_PRIMARY_URL="https://$primary_ip:8443" -v "$work/replica:/data" "$image" >/dev/null
for _ in $(seq 1 30); do
    [ "$(anon "$replica_ip" GET /healthz)" = 503 ] && break
    sleep 1
done
grep -q 'waiting for master key' "$work/body" || fail "replica is not waiting for a key: $(cat "$work/body")"
pass "replica waits for a master key"
[ "$(anon "$replica_ip" POST /api/master-key '{"key":"'"$(on_net /usr/local/bin/cisco-psk-radius gen-key)"'"}')" = 403 ] || fail "replica accepted a wrong key: $(cat "$work/body")"
pass "replica refuses a key the primary does not accept"
[ "$(api "$primary_ip" POST /api/master-key/reveal '{"password":"wrong-password"}')" = 403 ] || fail "key revealed with a wrong password"
[ "$(api "$primary_ip" POST /api/master-key/reveal '{"password":"'"$admin"'"}')" = 200 ] || fail "reveal key: $(cat "$work/body")"
key="$(json key)"
[ "$(anon "$replica_ip" POST /api/master-key '{"key":"'"$key"'"}')" = 204 ] || fail "replica refused the primary's key: $(cat "$work/body")"
pass "key revealed on the primary (password required) and accepted by the replica"
sleep 2
wait_healthy "$id-replica"
pass "replica healthy"

echo "== replica sync"
for _ in $(seq 1 20); do
    out="$(simulate "$replica_ip" Tenants tenant-a-passphrase)"
    grep -q '^Access-Accept' <<<"$out" && break
    sleep 1
done
grep -q '^Access-Accept' <<<"$out" || fail "replica never accepted the PSK: $out"
pass "replica synced and accepts the PSK"
[ "$(api "$replica_ip" POST /api/ssids '{"name":"X"}')" = 409 ] || fail "replica accepted a write"
pass "replica refuses writes"
[ "$(api "$replica_ip" GET /api/clients)" = 200 ] && grep -qF "$secret" "$work/body" || fail "admin account or controllers not synced to the replica"
pass "admin account and controllers synced to the replica"
api "$primary_ip" GET /api/status >/dev/null
grep -q '"node":"proxmox"' "$work/body" || fail "primary does not list the replica"
pass "primary reports the replica"
out="$(simulate_mac "$replica_ip" IoT 24:6f:28:00:00:01)"
grep -q 'Tunnel-Private-Group-Id 111' <<<"$out" || fail "replica does not know the iPSK device: $out"
grep -q '^Access-Reject' <<<"$(simulate_mac "$replica_ip" IoT 24:6f:28:00:00:02)" || fail "replica accepts the blocked device"
pass "iPSK devices and defaults synced to the replica"
simulate_acct "$replica_ip" IoT 24:6f:28:00:00:09 esp-replica-client 10.10.12.9 >/dev/null
for _ in $(seq 1 20); do
    [ "$(event_field "$primary_ip" 24:6f:28:00:00:09 'e.get("node")')" = proxmox ] && break
    sleep 1
done
[ "$(event_field "$primary_ip" 24:6f:28:00:00:09 'e.get("node")')" = proxmox ] || fail "replica's authentication not shown on the primary"
for _ in $(seq 1 20); do
    [ "$(event_field "$primary_ip" 24:6f:28:00:00:09 'c.get("hostname")')" = esp-replica-client ] && break
    sleep 1
done
[ "$(event_field "$primary_ip" 24:6f:28:00:00:09 'c.get("hostname")')" = esp-replica-client ] || fail "replica's client details not on the primary"
pass "authentications and client details seen by the replica appear on the primary"

echo "== revocation reaches the replica"
api "$primary_ip" GET /api/psks >/dev/null
psk_b="$(python3 -c 'import json,sys; print(next(p["id"] for p in json.load(open(sys.argv[1])) if p["label"]=="tenant-b"))' "$work/body")"
[ -n "$psk_b" ] || fail "could not find tenant-b id"
[ "$(api "$primary_ip" DELETE "/api/psks/$psk_b")" = 204 ] || fail "delete PSK"
for _ in $(seq 1 20); do
    out="$(simulate "$replica_ip" Tenants tenant-b-passphrase)"
    grep -q '^Access-Reject' <<<"$out" && break
    sleep 1
done
grep -q '^Access-Reject' <<<"$out" || fail "replica still accepts a deleted PSK"
pass "deleted PSK is rejected by the replica"

echo "== primary down"
docker stop "$id-primary" >/dev/null
grep -q '^Access-Accept' <<<"$(simulate "$replica_ip" Tenants tenant-a-passphrase)" || fail "replica stopped answering"
docker restart "$id-replica" >/dev/null
wait_healthy "$id-replica"
grep -q '^Access-Accept' <<<"$(simulate "$replica_ip" Tenants tenant-a-passphrase)" || fail "replica lost its data on restart"
pass "replica keeps serving while the primary is down, including after a restart"

echo "== promote the replica"
docker rm -f "$id-replica" >/dev/null
docker run -d --name "$id-replica" --ip "$replica_ip" "${common[@]}" \
    -e CISCO_PSK_ROLE=primary -e CISCO_PSK_NODE_NAME=proxmox \
    -v "$work/replica:/data" "$image" >/dev/null
wait_healthy "$id-replica"
[ "$(api "$replica_ip" POST /api/psks "{\"ssid_id\":$ssid_id,\"label\":\"tenant-c\",\"passphrase\":\"tenant-c-passphrase\"}")" = 200 ] || fail "promoted node refused a write: $(cat "$work/body")"
grep -q '^Access-Accept' <<<"$(simulate "$replica_ip" Tenants tenant-c-passphrase)" || fail "promoted node does not accept new PSK"
grep -q '^Access-Accept' <<<"$(simulate "$replica_ip" Tenants tenant-a-passphrase)" || fail "promoted node lost old PSK"
pass "promoted replica accepts writes and keeps existing PSKs"

echo "== plan b: copy master.key into a new replica"
docker run -d --name "$id-replica2" --ip "$replica2_ip" "${common[@]}" \
    -e CISCO_PSK_ROLE=replica -e CISCO_PSK_NODE_NAME=replica2 \
    -e CISCO_PSK_PRIMARY_URL="https://$replica_ip:8443" -v "$work/replica2:/data" "$image" >/dev/null
sleep 3
docker exec -i -u 99:100 "$id-replica2" sh -c 'umask 077; cat > /data/master.key' <<<"$key"
wait_healthy "$id-replica2"
for _ in $(seq 1 20); do
    out="$(simulate "$replica2_ip" Tenants tenant-c-passphrase)"
    grep -q '^Access-Accept' <<<"$out" && break
    sleep 1
done
grep -q '^Access-Accept' <<<"$out" || fail "replica2 did not sync after copying master.key: $out"
pass "a copied master.key is picked up without a restart"

echo "all checks passed"
