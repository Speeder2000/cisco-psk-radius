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
#
# Usage: scripts/test-image.sh [image]   (default easypsk-radius:dev)
set -Eeuo pipefail

image="${1:-easypsk-radius:dev}"
id="easypsk-test-$$"
net="$id-net"
subnet="172.31.253.0/24"
primary_ip="172.31.253.10"
replica_ip="172.31.253.11"
secret="test-radius-secret"
admin="test-admin-password"
replica2_ip="172.31.253.12"
work="$(mktemp -d)"

cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        echo "---- primary log"; docker logs "$id-primary" 2>&1 | tail -40 || true
        echo "---- replica log"; docker logs "$id-replica" 2>&1 | tail -40 || true
    fi
    docker rm -f "$id-primary" "$id-replica" "$id-replica2" >/dev/null 2>&1 || true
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
    -e EASYPSK_SYNC_INTERVAL=2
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
    on_net /usr/local/bin/easypsk simulate --server "$1" --secret "$secret" --ssid "$2" --passphrase "$3" || true
}

wait_healthy() {
    for _ in $(seq 1 40); do
        [ "$(docker inspect -f '{{.State.Health.Status}}' "$1" 2>/dev/null)" = healthy ] && return 0
        docker exec "$1" /usr/local/bin/easypsk healthcheck >/dev/null 2>&1 && return 0
        sleep 1
    done
    fail "$1 did not become healthy"
}

echo "== start primary"
docker network create --subnet "$subnet" "$net" >/dev/null
mkdir -p "$work/primary" "$work/replica" "$work/replica2"
docker run -d --name "$id-primary" --ip "$primary_ip" "${common[@]}" \
    -e EASYPSK_ROLE=primary -e EASYPSK_NODE_NAME=unraid -v "$work/primary:/data" "$image" >/dev/null
wait_healthy "$id-primary"
pass "primary healthy"
[ -s "$work/primary/master.key" ] || docker exec "$id-primary" test -s /data/master.key || fail "no master key generated"
[ -s "$work/primary/easypsk.db" ] || docker exec "$id-primary" test -s /data/easypsk.db || fail "database not in /data"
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

echo "== start replica without a key"
docker run -d --name "$id-replica" --ip "$replica_ip" "${common[@]}" \
    -e EASYPSK_ROLE=replica -e EASYPSK_NODE_NAME=proxmox \
    -e EASYPSK_PRIMARY_URL="https://$primary_ip:8443" -v "$work/replica:/data" "$image" >/dev/null
for _ in $(seq 1 30); do
    [ "$(anon "$replica_ip" GET /healthz)" = 503 ] && break
    sleep 1
done
grep -q 'waiting for master key' "$work/body" || fail "replica is not waiting for a key: $(cat "$work/body")"
pass "replica waits for a master key"
[ "$(anon "$replica_ip" POST /api/master-key '{"key":"'"$(on_net /usr/local/bin/easypsk gen-key)"'"}')" = 403 ] || fail "replica accepted a wrong key: $(cat "$work/body")"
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
    -e EASYPSK_ROLE=primary -e EASYPSK_NODE_NAME=proxmox \
    -v "$work/replica:/data" "$image" >/dev/null
wait_healthy "$id-replica"
[ "$(api "$replica_ip" POST /api/psks "{\"ssid_id\":$ssid_id,\"label\":\"tenant-c\",\"passphrase\":\"tenant-c-passphrase\"}")" = 200 ] || fail "promoted node refused a write: $(cat "$work/body")"
grep -q '^Access-Accept' <<<"$(simulate "$replica_ip" Tenants tenant-c-passphrase)" || fail "promoted node does not accept new PSK"
grep -q '^Access-Accept' <<<"$(simulate "$replica_ip" Tenants tenant-a-passphrase)" || fail "promoted node lost old PSK"
pass "promoted replica accepts writes and keeps existing PSKs"

echo "== plan b: copy master.key into a new replica"
docker run -d --name "$id-replica2" --ip "$replica2_ip" "${common[@]}" \
    -e EASYPSK_ROLE=replica -e EASYPSK_NODE_NAME=replica2 \
    -e EASYPSK_PRIMARY_URL="https://$replica_ip:8443" -v "$work/replica2:/data" "$image" >/dev/null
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
