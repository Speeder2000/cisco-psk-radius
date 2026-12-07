#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Bulk-add devices to cisco-psk-radius from a CSV file.

CSV columns (header row required): mac,name,group[,note][,enabled]
  mac     any of aa:bb:cc:dd:ee:ff, aa-bb-..., aabb.ccdd.eeff, aabbccddeeff
  group   the label of a PSK on an iPSK SSID (e.g. iot-local);
          empty = the SSID's default PSK
  enabled "no"/"false"/"0" blocks the device; anything else (or empty) allows it

Run it against the PRIMARY. The admin password is read from the
CISCO_PSK_PASSWORD environment variable, or asked for; it is never taken on
the command line.

  ./import-devices.py --url https://192.0.2.10:8443 --insecure devices.csv
  ./import-devices.py ... --dry-run devices.csv     # check without adding
"""

import argparse
import base64
import csv
import getpass
import json
import os
import ssl
import sys
import urllib.error
import urllib.request


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("csv", help="CSV file (- for stdin)")
    ap.add_argument("--url", required=True, help="primary web UI, e.g. https://192.0.2.10:8443")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--ssid", help="iPSK SSID name (only needed if you have more than one)")
    ap.add_argument("--insecure", action="store_true", help="accept the self-signed certificate")
    ap.add_argument("--dry-run", action="store_true", help="validate the CSV, add nothing")
    a = ap.parse_args()

    password = os.environ.get("CISCO_PSK_PASSWORD") or getpass.getpass(f"password for {a.user}: ")
    auth = "Basic " + base64.b64encode(f"{a.user}:{password}".encode()).decode()
    ctx = ssl._create_unverified_context() if a.insecure else None
    base = a.url.rstrip("/")

    def call(method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(base + path, data=data, method=method)
        req.add_header("Authorization", auth)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=15) as r:
                raw = r.read()
                return r.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                msg = json.loads(raw).get("error", raw.decode(errors="replace"))
            except ValueError:
                msg = raw.decode(errors="replace")
            return e.code, msg

    status, ssids = call("GET", "/api/ssids")
    if status == 401:
        sys.exit("login failed (wrong user or password)")
    if status != 200:
        sys.exit(f"cannot read SSIDs ({status}): {ssids}")
    ipsk = [s for s in ssids if s.get("mode") == "ipsk" and (not a.ssid or s["name"] == a.ssid)]
    if len(ipsk) != 1:
        names = ", ".join(s["name"] for s in ssids if s.get("mode") == "ipsk") or "none"
        sys.exit(f"pick one iPSK SSID with --ssid (iPSK SSIDs: {names})")
    ssid = ipsk[0]

    _, psks = call("GET", "/api/psks")
    groups = {p["label"]: p["id"] for p in psks if p["ssid_id"] == ssid["id"]}
    _, devices = call("GET", "/api/devices")
    norm = lambda m: "".join(c for c in m.lower() if c in "0123456789abcdef")
    existing = {norm(d["mac"]) for d in devices}

    f = sys.stdin if a.csv == "-" else open(a.csv, newline="", encoding="utf-8-sig")
    rows = list(csv.DictReader(f))
    if rows and "mac" not in rows[0]:
        sys.exit("the CSV needs a header row: mac,name,group[,note][,enabled]")

    added = skipped = failed = 0
    for n, row in enumerate(rows, start=2):
        mac = (row.get("mac") or "").strip()
        if not mac:
            continue
        hexdigits = "".join(c for c in mac if c not in ":-.")
        if len(mac) > 17 or len(hexdigits) != 12 or norm(hexdigits) != hexdigits.lower():
            print(f"line {n}: {mac}: not a MAC address")
            failed += 1
            continue
        group = (row.get("group") or "").strip()
        if group and group not in groups:
            print(f"line {n}: {mac}: unknown group {group!r} (have: {', '.join(groups)})")
            failed += 1
            continue
        if norm(mac) in existing:
            print(f"line {n}: {mac}: already added, skipped")
            skipped += 1
            continue
        body = {
            "mac": mac,
            "name": (row.get("name") or "").strip(),
            "psk_id": groups[group] if group else None,
            "note": (row.get("note") or "").strip(),
            "enabled": (row.get("enabled") or "").strip().lower() not in ("no", "false", "0"),
        }
        if a.dry_run:
            print(f"line {n}: {mac}: ok -> {group or 'default'}")
            added += 1
            existing.add(norm(mac))
            continue
        status, resp = call("POST", "/api/devices", body)
        if status == 200:
            print(f"line {n}: {mac}: added -> {group or 'default'}")
            added += 1
            existing.add(norm(mac))
        else:
            print(f"line {n}: {mac}: failed ({status}): {resp}")
            failed += 1

    verb = "would add" if a.dry_run else "added"
    print(f"{verb} {added}, skipped {skipped}, failed {failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
