"""RADIUS primitives shared by the portal and the tests.

No FreeRADIUS headers or extensions are needed: CHAP-MD5 is three lines of
hashlib, the MikroTik 64-bit counter split is arithmetic, and disconnects are
sent by the stock ``radclient`` binary (same package as the server).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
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


# --------------------------------------------------------------- rate limits
_RATE_RE = re.compile(r"^\d+(k|K|m|M|g|G)?(/\d+(k|K|m|M|g|G)?)?$")


def valid_rate_limit(value: str) -> bool:
    value = value.strip()
    if not value:
        return True
    return all(_RATE_RE.match(part.strip()) for part in value.split())


# ------------------------------------------------------------------ disconnects
@dataclass(slots=True)
class KickResult:
    ok: bool
    detail: str


def send_disconnect(cfg, username: str, acctsessionid: str = "", timeout: int = 4) -> KickResult:
    """Ask the NAS to drop one session (CoA/Disconnect, UDP 3799).

    Runs as a child process so the HTTP worker never blocks on the network.
    """
    if not cfg.nas_ip:
        return KickResult(False, "MIKROTIK_IP is not configured")
    if not os.path.exists(cfg.radclient_bin):
        return KickResult(False, f"radclient not found: {cfg.radclient_bin}")

    pairs = [f"User-Name={username}"]
    if acctsessionid:
        pairs.append(f"Acct-Session-Id={acctsessionid}")
    payload = ",".join(pairs) + "\n"
    cmd = [cfg.radclient_bin, "-t", str(timeout), "-r", "1",
           f"{cfg.nas_ip}:{cfg.coa_port}", "disconnect", cfg.radius_secret]
    try:
        proc = subprocess.run(cmd, input=payload.encode(), capture_output=True,
                              timeout=timeout + 3)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return KickResult(False, str(exc))
    output = (proc.stdout + proc.stderr).decode("utf-8", "replace").strip()
    if "Disconnect-ACK" in output:
        return KickResult(True, output.splitlines()[-1] if output else "Disconnect-ACK")
    return KickResult(False, output[-300:] or f"exit {proc.returncode}")
