#!/usr/bin/env python3
"""Protocol-level smoke test for a running miniRadius container.

It speaks plain RADIUS over UDP (no libraries) and checks:

  * PAP and CHAP authentication for one subscriber,
  * a wrong password is rejected,
  * accounting start/interim/stop is acknowledged,
  * the Access-Accept carries the MikroTik quota and rate-limit attributes.

Run it against the published ports of a container, or from inside the image:

    python3 scripts/radius_smoke.py --host 127.0.0.1 --port 1812 \
        --secret testing123 --user student01 --password Student123

Exit code 0 only when every check passes.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import socket
import struct
import sys
import time

ACCESS_REQUEST = 1
ACCESS_ACCEPT = 2
ACCESS_REJECT = 3
ACCOUNTING_REQUEST = 4
ACCOUNTING_RESPONSE = 5

USER_NAME = 1
USER_PASSWORD = 2
CHAP_PASSWORD = 3
NAS_IP_ADDRESS = 4
NAS_PORT = 5
SERVICE_TYPE = 6
FRAMED_IP_ADDRESS = 8
ACCT_STATUS_TYPE = 40
ACCT_DELAY_TIME = 41
ACCT_INPUT_OCTETS = 42
ACCT_OUTPUT_OCTETS = 43
ACCT_SESSION_ID = 44
ACCT_AUTHENTIC = 45
ACCT_SESSION_TIME = 46
ACCT_TERMINATE_CAUSE = 49
ACCT_INPUT_GIGAWORDS = 52
ACCT_OUTPUT_GIGAWORDS = 53

STATUS_START, STATUS_STOP, STATUS_INTERIM = 1, 2, 3

MIKROTIK_RATE_LIMIT = 14988 * 1000 + 8
MIKROTIK_TOTAL_LIMIT = 14988 * 1000 + 17
MIKROTIK_TOTAL_LIMIT_GIGAWORDS = 14988 * 1000 + 18


def attribute(kind: int, value: bytes) -> bytes:
    if len(value) > 253:
        raise ValueError("attribute too long")
    return struct.pack("!BB", kind, len(value) + 2) + value


def vendor_attribute(vendor: int, kind: int, value: bytes) -> bytes:
    payload = struct.pack("!I", vendor) + struct.pack("!BB", kind, len(value) + 2) + value
    return struct.pack("!BB", 26, len(payload) + 2) + payload


def parse_attributes(payload: bytes) -> list[tuple[int, bytes]]:
    out: list[tuple[int, bytes]] = []
    offset = 0
    while offset + 2 <= len(payload):
        kind, length = payload[offset], payload[offset + 1]
        if length < 2 or offset + length > len(payload):
            break
        out.append((kind, payload[offset + 2:offset + length]))
        offset += length
    return out


def build(code: int, ident: int, authenticator: bytes, attrs: list[bytes]) -> bytes:
    body = b"".join(attrs)
    return struct.pack("!BBH", code, ident, 20 + len(body)) + authenticator + body


def response_authenticator_ok(packet: bytes, request_auth: bytes, secret: bytes) -> bool:
    if len(packet) < 20:
        return False
    expected = hashlib.md5(packet[:4] + request_auth + packet[20:] + secret).digest()
    return expected == packet[4:20]


class Radius:
    def __init__(self, host: str, port: int, secret: str, timeout: float = 4.0):
        self.address = (host, port)
        self.secret = secret.encode()
        self.timeout = timeout
        self.ident = int.from_bytes(os.urandom(1), "big")

    def send(self, code: int, attrs: list[bytes], auth: bytes | None = None):
        self.ident = (self.ident + 1) & 0xFF
        body = b"".join(attrs)
        if code == ACCOUNTING_REQUEST:
            # RFC 2866: the request authenticator is an MD5 over the packet
            # with a zeroed authenticator field, followed by the secret.
            header = struct.pack("!BBH", code, self.ident, 20 + len(body))
            request_auth = hashlib.md5(
                header + b"\x00" * 16 + body + self.secret).digest()
        else:
            request_auth = auth or os.urandom(16)
        packet = build(code, self.ident, request_auth, attrs)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(self.timeout)
        try:
            sock.sendto(packet, self.address)
            response, _ = sock.recvfrom(4096)
        finally:
            sock.close()
        if len(response) < 20:
            raise RuntimeError("short RADIUS response")
        return response, request_auth

    def access(self, username: str, password: str, mode: str = "pap"):
        attrs = [
            attribute(USER_NAME, username.encode()),
            attribute(NAS_IP_ADDRESS, socket.inet_aton("127.0.0.1")),
            attribute(NAS_PORT, struct.pack("!I", 1)),
            attribute(SERVICE_TYPE, struct.pack("!I", 2)),  # Framed
        ]
        request_auth = os.urandom(16)
        if mode == "pap":
            # User-Password is XORed with MD5(secret + request authenticator).
            digest = hashlib.md5(self.secret + request_auth).digest()
            padded = password.encode().ljust(16, b"\x00")
            attrs.append(attribute(USER_PASSWORD, bytes(a ^ b for a, b in zip(padded, digest))))
        elif mode == "chap":
            chap_id = 7
            response = hashlib.md5(bytes([chap_id]) + password.encode() + request_auth).digest()
            attrs.append(attribute(CHAP_PASSWORD, bytes([chap_id]) + response))
        else:
            raise ValueError(mode)
        return self.send(ACCESS_REQUEST, attrs, request_auth)


def parse_reply(packet: bytes) -> dict[int, bytes]:
    """Decode attributes; MikroTik vendor attributes use ``vendor * 1000 + id``."""
    reply: dict[int, bytes] = {}
    for kind, value in parse_attributes(packet[20:]):
        if kind == 26 and len(value) >= 6:
            vendor = struct.unpack("!I", value[:4])[0]
            vtype, vlength = value[4], value[5]
            if vlength >= 2:
                reply[vendor * 1000 + vtype] = value[6:6 + vlength - 2]
            continue
        reply[kind] = value
    return reply


def check(condition: bool, message: str) -> None:
    print(("PASS  " if condition else "FAIL  ") + message)
    if not condition:
        raise SystemExit(1)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=1812)
    parser.add_argument("--acct-port", type=int, default=1813)
    parser.add_argument("--secret", default=os.environ.get("RADIUS_SECRET", "testing123"))
    parser.add_argument("--user", default="student01")
    parser.add_argument("--password", default="Student123")
    args = parser.parse_args()

    radius = Radius(args.host, args.port, args.secret)

    response, auth = radius.access(args.user, args.password, "pap")
    check(response_authenticator_ok(response, auth, radius.secret), "PAP response authenticator")
    check(response[0] == ACCESS_ACCEPT, f"PAP accept for {args.user}")
    reply = parse_reply(response)
    check(MIKROTIK_RATE_LIMIT in reply, "Mikrotik-Rate-Limit in reply")
    check(MIKROTIK_TOTAL_LIMIT in reply, "Mikrotik-Total-Limit in reply")
    if MIKROTIK_TOTAL_LIMIT_GIGAWORDS in reply:
        low = struct.unpack("!I", reply[MIKROTIK_TOTAL_LIMIT])[0]
        high = struct.unpack("!I", reply[MIKROTIK_TOTAL_LIMIT_GIGAWORDS])[0]
        print(f"      remaining quota: {low + high * 2**32} bytes")

    response, auth = radius.access(args.user, args.password, "chap")
    check(response_authenticator_ok(response, auth, radius.secret), "CHAP response authenticator")
    check(response[0] == ACCESS_ACCEPT, f"CHAP accept for {args.user}")

    response, _ = radius.access(args.user, args.password + "x", "pap")
    check(response[0] == ACCESS_REJECT, "wrong PAP password rejected")

    acct = Radius(args.host, args.acct_port, args.secret)
    session_id = f"smoke-{int(time.time())}"

    def accounting(status: int, seconds: int, low: int, high: int = 0) -> bytes:
        attrs = [
            attribute(ACCT_STATUS_TYPE, struct.pack("!I", status)),
            attribute(ACCT_SESSION_ID, session_id.encode()),
            attribute(USER_NAME, args.user.encode()),
            attribute(NAS_IP_ADDRESS, socket.inet_aton("127.0.0.1")),
            attribute(ACCT_SESSION_TIME, struct.pack("!I", seconds)),
            attribute(ACCT_INPUT_OCTETS, struct.pack("!I", low)),
            attribute(ACCT_OUTPUT_OCTETS, struct.pack("!I", 0)),
            attribute(ACCT_INPUT_GIGAWORDS, struct.pack("!I", high)),
            attribute(ACCT_AUTHENTIC, struct.pack("!I", 1)),
            attribute(FRAMED_IP_ADDRESS, socket.inet_aton("10.10.10.10")),
            attribute(ACCT_TERMINATE_CAUSE, struct.pack("!I", 1)),
        ]
        return acct.send(ACCOUNTING_REQUEST, attrs)

    for status, seconds, low, high, label in (
            (STATUS_START, 0, 0, 0, "start"),
            (STATUS_INTERIM, 60, 1024, 1, "interim (1 GiB + 1 KiB)"),
            (STATUS_STOP, 120, 2048, 1, "stop")):
        response, auth = accounting(status, seconds, low, high)
        check(response[0] == ACCOUNTING_RESPONSE, f"accounting {label} acknowledged")
        check(response_authenticator_ok(response, auth, acct.secret),
              f"accounting {label} response authenticator")

    print("all RADIUS checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
