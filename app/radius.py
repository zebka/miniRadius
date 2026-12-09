"""RADIUS primitives shared by the portal and the tests.

No FreeRADIUS headers or extensions are needed: CHAP-MD5 is three lines of
hashlib, the MikroTik 64-bit counter split is arithmetic, NT-Password (for
MS-CHAPv2 on PPP/VPN services) is a small pure-Python MD4, and disconnects /
rate changes are sent by the stock ``radclient`` binary (same package as the
server), addressed to the NAS that owns the session.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import struct
import subprocess
from dataclasses import dataclass

GIGA = 4294967296


# --------------------------------------------------------------- 64-bit quota
def split_bytes(total: int) -> tuple[int, int]:
    """Split a byte count into (Mikrotik-Total-Limit, ...-Gigawords)."""
    total = max(0, int(total))
    return total % GIGA, total // GIGA


def join_bytes(low: int, high: int) -> int:
    return max(0, int(low)) + max(0, int(high)) * GIGA


# --------------------------------------------------------------------- CHAP
def chap_md5(password: str, challenge: bytes, ident: int) -> bytes:
    """RFC 1994 CHAP response: MD5(Id | password | challenge)."""
    return hashlib.md5(bytes([ident & 0xFF]) + password.encode("utf-8") + challenge).digest()


def verify_chap(password: str, challenge: bytes, response: bytes, ident: int) -> bool:
    if not password or not response:
        return False
    return hmac.compare_digest(chap_md5(password, challenge, ident), response)


# --------------------------------------------------------------- NT password
def _md4(data: bytes) -> bytes:
    """Pure-Python MD4 (RFC 1320). OpenSSL 3 dropped MD4 from the default
    provider, so hashlib.md4 is unavailable in the container."""
    def rol(x: int, n: int) -> int:
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    def f(x: int, y: int, z: int) -> int:
        return (x & y) | (~x & z)

    def g(x: int, y: int, z: int) -> int:
        return (x & y) | (x & z) | (y & z)

    def h(x: int, y: int, z: int) -> int:
        return x ^ y ^ z

    msg = bytearray(data)
    bit_len = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", bit_len)

    a0, b0, c0, d0 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for off in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[off:off + 64])
        a, b, c, d = a0, b0, c0, d0

        def step(a, b, c, d, k, s, func, const=0):
            return rol((a + x[k] + func(b, c, d) + const) & 0xFFFFFFFF, s)

        for i in range(16):
            s = (3, 7, 11, 19)[i % 4]
            if i % 4 == 0:
                a = step(a, b, c, d, i, s, f)
            elif i % 4 == 1:
                d = step(d, a, b, c, i, s, f)
            elif i % 4 == 2:
                c = step(c, d, a, b, i, s, f)
            else:
                b = step(b, c, d, a, i, s, f)
        order2 = (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)
        for j, k in enumerate(order2):
            s = (3, 5, 9, 13)[j % 4]
            if j % 4 == 0:
                a = step(a, b, c, d, k, s, g, 0x5A827999)
            elif j % 4 == 1:
                d = step(d, a, b, c, k, s, g, 0x5A827999)
            elif j % 4 == 2:
                c = step(c, d, a, b, k, s, g, 0x5A827999)
            else:
                b = step(b, c, d, a, k, s, g, 0x5A827999)
        order3 = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
        for j, k in enumerate(order3):
            s = (3, 9, 11, 15)[j % 4]
            if j % 4 == 0:
                a = step(a, b, c, d, k, s, h, 0x6ED9EBA1)
            elif j % 4 == 1:
                d = step(d, a, b, c, k, s, h, 0x6ED9EBA1)
            elif j % 4 == 2:
                c = step(c, d, a, b, k, s, h, 0x6ED9EBA1)
            else:
                b = step(b, c, d, a, k, s, h, 0x6ED9EBA1)
        a0 = (a0 + a) & 0xFFFFFFFF
        b0 = (b0 + b) & 0xFFFFFFFF
        c0 = (c0 + c) & 0xFFFFFFFF
        d0 = (d0 + d) & 0xFFFFFFFF
    return struct.pack("<4I", a0, b0, c0, d0)


def nt_password(password: str) -> str:
    """NT hash (MD4 of UTF-16LE) as 32 hex chars, for MS-CHAP/PPP/VPN."""
    return _md4(password.encode("utf-16-le")).hex()


# --------------------------------------------------------------- rate limits
_RATE_RE = re.compile(r"^\d+(k|K|m|M|g|G)?(/\d+(k|K|m|M|g|G)?)?$")


def valid_rate_limit(value: str) -> bool:
    value = value.strip()
    if not value:
        return True
    return all(_RATE_RE.match(part.strip()) for part in value.split())


# --------------------------------------------------------------- disconnects
@dataclass(slots=True)
class KickResult:
    ok: bool
    detail: str


def _pair_value(value: str) -> str:
    """Strip characters that would break radclient's line-based input."""
    return re.sub(r"[\r\n,]", "", str(value)).strip()


def _radclient(cfg, target_ip: str, packet_type: str, pairs: list[str],
               ack_token: str, timeout: int) -> KickResult:
    if not target_ip:
        return KickResult(False, "NAS target address is empty")
    if not os.path.exists(cfg.radclient_bin):
        return KickResult(False, f"radclient not found: {cfg.radclient_bin}")
    payload = ",".join(pairs) + "\n"
    cmd = [cfg.radclient_bin, "-t", str(timeout), "-r", "1",
           f"{target_ip}:{cfg.coa_port}", packet_type, cfg.radius_secret]
    try:
        proc = subprocess.run(cmd, input=payload.encode(), capture_output=True,
                              timeout=timeout + 3)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return KickResult(False, str(exc))
    output = (proc.stdout + proc.stderr).decode("utf-8", "replace").strip()
    if ack_token in output:
        return KickResult(True, output.splitlines()[-1] if output else ack_token)
    return KickResult(False, output[-300:] or f"exit {proc.returncode}")


def send_disconnect(cfg, username: str, acctsessionid: str = "", timeout: int = 4,
                    nas_ip: str | None = None) -> KickResult:
    """Ask the NAS to drop one session (CoA/Disconnect, UDP 3799).

    ``nas_ip`` overrides the configured CoA target: with several routers the
    session's own NAS (from radacct) is the only correct destination.
    Runs as a child process so the HTTP worker never blocks on the network.
    """
    pairs = [f"User-Name={_pair_value(username)}"]
    if acctsessionid:
        pairs.append(f"Acct-Session-Id={_pair_value(acctsessionid)}")
    return _radclient(cfg, nas_ip or cfg.nas_ip, "disconnect", pairs,
                      "Disconnect-ACK", timeout)


def send_coa_rate(cfg, username: str, acctsessionid: str, rate_limit: str,
                  timeout: int = 4, nas_ip: str | None = None) -> KickResult:
    """Push a new Mikrotik-Rate-Limit to a live session without dropping it
    (User Manager does the same on plan changes). The NAS must accept CoA
    (/radius incoming accept=yes); callers fall back to a disconnect when
    this is not ACKed."""
    rate = _pair_value(rate_limit)
    if not rate or not valid_rate_limit(rate):
        return KickResult(False, f"invalid rate limit: {rate_limit!r}")
    pairs = [f"User-Name={_pair_value(username)}"]
    if acctsessionid:
        pairs.append(f"Acct-Session-Id={_pair_value(acctsessionid)}")
    pairs.append(f"Mikrotik-Rate-Limit={rate}")
    return _radclient(cfg, nas_ip or cfg.nas_ip, "coa", pairs, "CoA-ACK", timeout)
