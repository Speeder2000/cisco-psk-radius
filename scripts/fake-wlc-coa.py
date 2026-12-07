# SPDX-License-Identifier: MIT
"""Answers RADIUS Disconnect-Requests like a WLC would (test helper).

Usage: python3 fake-wlc-coa.py SECRET   (listens on UDP 3799, ACKs valid requests)
"""
import hashlib
import socket
import sys

secret = sys.argv[1].encode()
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 3799))
print("listening", flush=True)
while True:
    data, peer = s.recvfrom(4096)
    code, ident, length = data[0], data[1], int.from_bytes(data[2:4], "big")
    zeroed = data[:4] + bytes(16) + data[20:length]
    ok = code == 40 and hashlib.md5(zeroed + secret).digest() == data[4:20]
    csid, off = b"", 20
    while off + 2 <= length:
        t, l = data[off], data[off + 1]
        if t == 31:
            csid = data[off + 2 : off + l]
        off += max(l, 2)
    print(f"DISCONNECT {'valid' if ok else 'INVALID'} {csid.decode(errors='replace')}", flush=True)
    rcode = 41 if ok else 42
    hdr = bytes([rcode, ident]) + (20).to_bytes(2, "big")
    s.sendto(hdr + hashlib.md5(hdr + data[4:20] + secret).digest(), peer)
