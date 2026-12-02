#!/usr/bin/env python3
"""Tiny RADIUS Disconnect (CoA) stub used by the container tests.

Listens on UDP 3799, prints every Disconnect-Request it receives and answers
with a valid Disconnect-ACK, so a kick from the portal can be verified without
a real MikroTik. Not part of the runtime image.

    python3 scripts/coa_stub.py --secret testing123 --seconds 60
"""

from __future__ import annotations

import argparse
import hashlib
import socket
import struct
import sys
import time

DISCONNECT_REQUEST = 40
DISCONNECT_ACK = 41


def parse(payload: bytes) -> list[tuple[int, bytes]]:
    out = []
    offset = 0
    while offset + 2 <= len(payload):
        kind, length = payload[offset], payload[offset + 1]
        if length < 2 or offset + length > len(payload):
            break
        out.append((kind, payload[offset + 2:offset + length]))
        offset += length
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=3799)
    parser.add_argument("--secret", default="testing123")
    parser.add_argument("--seconds", type=int, default=60)
    args = parser.parse_args()

    secret = args.secret.encode()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((args.host, args.port))
    sock.settimeout(1.0)
    deadline = time.time() + args.seconds
    print(f"coa stub listening on {args.host}:{args.port}", flush=True)

    while time.time() < deadline:
        try:
            packet, peer = sock.recvfrom(4096)
        except socket.timeout:
            continue
        if len(packet) < 20 or packet[0] != DISCONNECT_REQUEST:
            continue
        attrs = parse(packet[20:])
        names = {}
        for kind, value in attrs:
            if kind == 1:
                names["user"] = value.decode("utf-8", "replace")
            elif kind == 44:
                names["session"] = value.decode("utf-8", "replace")
        print("disconnect-request", names, flush=True)

        # Disconnect-ACK: code, id, length 20, MD5(header + request auth + secret)
        header = struct.pack("!BBH", DISCONNECT_ACK, packet[1], 20)
        auth = hashlib.md5(header + packet[4:20] + secret).digest()
        sock.sendto(header + auth, peer)
        print("disconnect-ack sent", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
