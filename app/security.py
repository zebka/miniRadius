"""Small, dependency-free security helpers.

Everything here is plain Python: no C extensions, no third-party packages.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import math
import re
import threading
import time
from typing import Any

# --------------------------------------------------------------------------
# Input normalisation
# --------------------------------------------------------------------------

_PERSIAN = "۰۱۲۳۴۵۶۷۸۹"
_ARABIC = "٠١٢٣٤٥٦٧٨٩"
_DIGIT_MAP = {ord(p): str(i) for i, p in enumerate(_PERSIAN)}
_DIGIT_MAP.update({ord(a): str(i) for i, a in enumerate(_ARABIC)})

# Zero-width and bidirectional control characters that users copy by accident.
_INVISIBLE = dict.fromkeys(
    [0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2066, 0x2067, 0x2068, 0x2069,
     0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0xFEFF, 0x00AD],
    None,
)

# Characters that are safe in usernames and voucher codes.
_USERNAME_ALLOWED = re.compile(r"[^0-9A-Za-z_.@\-]")


def normalize_text(value: Any) -> str:
    """Normalise digits, strip invisible characters and surrounding space.

    Persian/Arabic-Indic digits are converted to ASCII and any bidi/zero-width
    character is removed. Applied to *every* user supplied field.
    """
    if value is None:
        return ""
    text = str(value).translate(_DIGIT_MAP).translate(_INVISIBLE)
    return text.replace("\r", "").strip()


def normalize_username(value: Any) -> str:
    return normalize_text(value).lower()


def normalize_code(value: Any) -> str:
    """Voucher codes: case-insensitive, allow dashes/spaces for readability."""
    text = normalize_text(value).upper()
    return re.sub(r"[^0-9A-Z]", "", text)


def clean_username(value: Any) -> str:
    """Usernames stored in RADIUS must not contain SQL/shell metacharacters."""
    return _USERNAME_ALLOWED.sub("", normalize_username(value))[:64]


# --------------------------------------------------------------------------
# Password hashing (admin accounts)
# --------------------------------------------------------------------------

PBKDF2_ITERATIONS = 200_000


def hash_password(password: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    salt = binascii.hexlify(_rand(16)).decode()
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), iterations
    )
    return f"pbkdf2_sha256${iterations}${salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iterations, salt, expected = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt), int(iterations)
        )
        return hmac.compare_digest(digest.hex(), expected)
    except (ValueError, TypeError):
        return False


def _rand(n: int) -> bytes:
    import os

    return os.urandom(n)


def password_problem(password: str, username: str = "") -> str | None:
    """Return a human readable reason when a password is too weak."""
    if len(password) < 8:
        return "رمز عبور باید حداقل ۸ کاراکتر باشد."
    if password.isdigit():
        return "رمز عبور نباید فقط شامل عدد باشد."
    if username and password.lower() == username.lower():
        return "رمز عبور نباید با نام کاربری یکسان باشد."
    lowered = password.lower()
    if lowered in ("password", "12345678", "changeme", "qwerty123") or lowered.startswith(("password", "123456", "qwerty", "admin")):
        return "این رمز عبور بسیار رایج است."
    return None


# --------------------------------------------------------------------------
# Signed tokens (session + CSRF)
# --------------------------------------------------------------------------

def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def sign_payload(secret: bytes, payload: dict) -> str:
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    body = _b64e(raw)
    mac = hmac.new(secret, body.encode(), hashlib.sha256).hexdigest()
    return f"v1.{body}.{mac}"


def unsign_payload(secret: bytes, token: str | None, now: float | None = None) -> dict | None:
    """Verify a signed token. Returns None for anything suspicious or expired."""
    if not token or token.count(".") != 2:
        return None
    version, body, mac = token.split(".")
    if version != "v1":
        return None
    expected = hmac.new(secret, body.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, mac):
        return None
    try:
        payload = json.loads(_b64d(body))
    except (ValueError, binascii.Error):
        return None
    if not isinstance(payload, dict):
        return None
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or exp < (now if now is not None else time.time()):
        return None
    return payload


def csrf_token(secret: bytes, sid: str) -> str:
    return hmac.new(secret, f"csrf:{sid}".encode(), hashlib.sha256).hexdigest()


def csrf_ok(secret: bytes, sid: str, token: str | None) -> bool:
    if not sid or not token:
        return False
    return hmac.compare_digest(csrf_token(secret, sid), token.strip())


# --------------------------------------------------------------------------
# Rate limiting (in-process, single container)
# --------------------------------------------------------------------------

class RateLimiter:
    """Sliding-window limiter keyed by (bucket, key). Thread safe."""

    def __init__(self) -> None:
        self._hits: dict[tuple[str, str], list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, bucket: str, key: str, limit: int, window: int) -> bool:
        if limit <= 0:
            return True
        now = time.monotonic()
        cutoff = now - window
        with self._lock:
            hits = [t for t in self._hits.get((bucket, key), ()) if t > cutoff]
            if len(hits) >= limit:
                self._hits[(bucket, key)] = hits
                return False
            hits.append(now)
            self._hits[(bucket, key)] = hits
            # opportunistic cleanup so the dict cannot grow forever
            if len(self._hits) > 10_000:
                for k in [k for k, v in self._hits.items() if not v or v[-1] <= cutoff]:
                    self._hits.pop(k, None)
            return True

    def reset(self, bucket: str, key: str) -> None:
        with self._lock:
            self._hits.pop((bucket, key), None)

    def hit(self, bucket: str, key: str) -> None:
        """Record one event (for example a failed login) for the bucket."""
        with self._lock:
            self._hits.setdefault((bucket, key), []).append(time.monotonic())

    def count(self, bucket: str, key: str, window: int) -> int:
        """Events still inside the sliding window."""
        now = time.monotonic()
        cutoff = now - window
        with self._lock:
            hits = [t for t in self._hits.get((bucket, key), ()) if t > cutoff]
            self._hits[(bucket, key)] = hits
            return len(hits)

    def retry_after(self, bucket: str, key: str, limit: int, window: int) -> int:
        """Seconds until another event is allowed; 0 means allowed right now."""
        if limit <= 0:
            return 0
        now = time.monotonic()
        cutoff = now - window
        with self._lock:
            hits = [t for t in self._hits.get((bucket, key), ()) if t > cutoff]
            self._hits[(bucket, key)] = hits
            if len(hits) < limit:
                return 0
            return max(1, int(math.ceil(hits[0] + window - now)))

    def release(self, bucket: str, key: str) -> None:
        """Refund one reservation (the most recent hit) for a bucket."""
        with self._lock:
            hits = self._hits.get((bucket, key))
            if hits:
                hits.pop()

    def try_reserve(self, bucket_limits, window: int) -> int:
        """Atomically record one attempt in every bucket, unless one is full.

        ``bucket_limits`` is a list of ``(bucket, key, limit)``; a limit <= 0
        means unlimited (not recorded). Returns 0 when the attempt was
        recorded, else the seconds until the fullest bucket frees up (and
        nothing is recorded). Doing check+record in one lock acquisition
        closes the parallel-burst bypass of separate check-then-hit calls:
        concurrent attempts each consume a slot immediately, and callers
        refund successful logins explicitly.
        """
        now = time.monotonic()
        cutoff = now - window
        wait = 0
        with self._lock:
            staged = []
            for bucket, key, limit in bucket_limits:
                k = (bucket, key)
                hits = [t for t in self._hits.get(k, ()) if t > cutoff]
                self._hits[k] = hits
                if limit and limit > 0 and len(hits) >= limit:
                    wait = max(wait, int(math.ceil(hits[0] + window - now)))
                staged.append((hits, limit))
            if wait:
                return max(1, wait)
            for hits, limit in staged:
                if limit and limit > 0:
                    hits.append(now)
            if len(self._hits) > 4096:
                stale = now - max(window, 600)
                for k in [k for k, v in self._hits.items()
                          if not v or v[-1] <= stale]:
                    self._hits.pop(k, None)
            return 0


# --------------------------------------------------------------------------
# Proxy awareness
# --------------------------------------------------------------------------

def parse_ip(value: str | None) -> ipaddress._BaseAddress | None:
    if not value:
        return None
    try:
        return ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return None


def in_cidrs(ip: ipaddress._BaseAddress | None, cidrs: tuple) -> bool:
    if ip is None or not cidrs:
        return False
    for network in cidrs:
        try:
            if ip.version == network.version and ip in network:
                return True
        except TypeError:
            continue
    return False


def client_ip(peer: str, forwarded_for: str | None, trusted_proxies: tuple) -> tuple[str, bool]:
    """Resolve the client address.

    X-Forwarded-For is honoured only when the direct peer is a trusted proxy.
    The chain is walked right-to-left: starting at the direct peer, skip
    trusted hops from the right and take the first untrusted address. Taking
    the *first* entry instead (the old behaviour) lets a client smuggle a
    spoofed address through any proxy that appends to XFF rather than
    overwriting it. Returns (ip, behind_trusted_proxy).
    """
    peer_ip = parse_ip(peer)
    if peer_ip is None:
        return peer or "0.0.0.0", False
    if not in_cidrs(peer_ip, trusted_proxies):
        return str(peer_ip), False
    chain: list = []
    if forwarded_for:
        for candidate in forwarded_for.split(","):
            candidate_ip = parse_ip(candidate)
            if candidate_ip is not None:
                chain.append(candidate_ip)
    hops = chain + [peer_ip]
    for hop in reversed(hops):
        if not in_cidrs(hop, trusted_proxies):
            return str(hop), True
    # Every hop is trusted: the leftmost entry is the original client.
    return (str(chain[0]) if chain else str(peer_ip)), True


def effective_scheme(peer: str, forwarded_proto: str | None, trusted_proxies: tuple, fallback: str = "http") -> str:
    peer_ip = parse_ip(peer)
    if forwarded_proto and in_cidrs(peer_ip, trusted_proxies):
        proto = forwarded_proto.split(",")[0].strip().lower()
        if proto in ("http", "https"):
            return proto
    return fallback


def safe_next(target: str | None, default: str = "/") -> str:
    """Only allow same-origin relative redirects."""
    if not target or not target.startswith("/") or target.startswith("//"):
        return default
    if "\\" in target or "\n" in target or "\r" in target:
        return default
    return target
