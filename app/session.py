"""Student/admin sessions, CSRF checks and login throttling."""

from __future__ import annotations

import hashlib
import secrets
import time
from urllib.parse import quote

from . import security
from .web import HTTPError, Redirect, Request, Response

STUDENT_COOKIE = "mr_s"
ADMIN_COOKIE = "mr_a"


class LoginRequired(Redirect):
    def __init__(self, location: str, next_path: str = ""):
        if next_path and next_path not in ("/", "/login", "/admin", "/admin/login"):
            location += "?next=" + quote(next_path, safe="/")
        super().__init__(location, 303)


def fingerprint(secret_text: str) -> str:
    return hashlib.sha256(secret_text.encode("utf-8")).hexdigest()[:16]


def issue(cfg, req: Request, resp: Response, role: str, subject: str,
          authenticator: str, ttl: int) -> dict:
    sid = secrets.token_hex(12)
    payload = {
        "sub": subject,
        "role": role,
        "sid": sid,
        "exp": int(time.time()) + int(ttl),
        "pv": fingerprint(authenticator),
    }
    token = security.sign_payload(cfg.secret_key, payload)
    name = STUDENT_COOKIE if role == "student" else ADMIN_COOKIE
    resp.set_cookie(name, token, max_age=ttl, secure=req.secure,
                    httponly=True, samesite="Lax")
    return payload


def read(cfg, req: Request, role: str) -> dict | None:
    name = STUDENT_COOKIE if role == "student" else ADMIN_COOKIE
    payload = security.unsign_payload(cfg.secret_key, req.cookies.get(name))
    if payload is None or payload.get("role") != role or not payload.get("sid"):
        return None
    return payload


def clear(req: Request, resp: Response, role: str) -> None:
    name = STUDENT_COOKIE if role == "student" else ADMIN_COOKIE
    resp.set_cookie(name, "", max_age=0, secure=req.secure, httponly=True, samesite="Lax")


# --------------------------------------------------------------- student auth
def current_student(cfg, req, conn):
    payload = read(cfg, req, "student")
    if payload is None:
        return None, None
    from . import db

    sub = db.get_subscriber(conn, payload["sub"])
    if sub is None:
        return None, None
    stored = db.password_hash(conn, payload["sub"])
    if stored is None or payload.get("pv") != fingerprint(stored):
        return None, None
    return payload, sub


def require_student(cfg, req, conn):
    payload, sub = current_student(cfg, req, conn)
    if sub is None:
        raise LoginRequired("/login", req.path)
    # Forced password change is a gate, not an advisory banner: until the
    # password is changed, every student page except the change form (and
    # logout, so the user is never trapped) bounces to /password.
    if sub["must_change_password"] and req.path not in ("/password", "/logout"):
        raise Redirect("/password?m=" + quote(
            "ابتدا رمز عبور خود را تغییر دهید.", safe=""), 303)
    # A disabled account keeps only the payment surface: buying a package
    # re-enables it (see payments._credit), but tickets, history, redeeming
    # gifts and session control stay closed until an admin re-enables it.
    if not sub["enabled"] and req.path not in ("/buy", "/emergency",
                                               "/password", "/logout"):
        raise Redirect("/buy?m=" + quote(
            "حساب شما غیرفعال است؛ برای فعال‌سازی مجدد، بسته خریداری کنید.",
            safe=""), 303)
    return payload, sub


# ----------------------------------------------------------------- admin auth
def current_admin(cfg, req, conn):
    payload = read(cfg, req, "admin")
    if payload is None:
        return None, None
    from . import db

    admin = db.q1(conn, "SELECT * FROM admins WHERE username = ?", (payload["sub"],))
    if admin is None or payload.get("pv") != fingerprint(admin["password_hash"]):
        return None, None
    return payload, admin


def require_admin(cfg, req, conn):
    payload, admin = current_admin(cfg, req, conn)
    if admin is None:
        raise LoginRequired("/admin/login", req.path)
    return payload, admin


# ------------------------------------------------------------------ CSRF / misc
def csrf_for(cfg, payload) -> str:
    return security.csrf_token(cfg.secret_key, payload["sid"])


def check_csrf(cfg, req, payload) -> None:
    token = req.get("_csrf") or req.header("x-csrf-token")
    if not security.csrf_ok(cfg.secret_key, payload.get("sid", ""), token):
        raise HTTPError(403, "اعتبار درخواست منقضی شده است؛ صفحه را دوباره بارگذاری کنید.")


def throttle(cfg, limiter, bucket: str, key: str,
             limit: int | None = None, window: int | None = None) -> None:
    limit = limit or cfg.login_limit
    window = window or cfg.login_window
    wait = limiter.try_reserve([(bucket, key, limit)], window)
    if wait:
        raise HTTPError(429, f"درخواست‌های بیش از حد مجاز. {wait} ثانیه دیگر دوباره امتحان کنید.",
                        retry_after=wait)


# ----------------------------------------------------------- login throttling
# Only *failed* logins count towards the limit: a correct password always
# works, and a locked account answers with 429 instead of "wrong password" so
# the two situations can be told apart.
def login_wait(limiter, buckets, limit: int, window: int) -> int:
    return max((limiter.retry_after(b, k, limit, window) for b, k in buckets), default=0)


def login_left(limiter, buckets, limit: int, window: int) -> int:
    used = max((limiter.count(b, k, window) for b, k in buckets), default=0)
    return max(0, limit - used)


def login_failed(limiter, buckets) -> None:
    for bucket, key in buckets:
        limiter.hit(bucket, key)


def login_reserve(limiter, bucket_limits, window: int) -> int:
    """Atomically reserve one login attempt across all buckets (see
    ``RateLimiter.try_reserve``). Returns seconds to wait, 0 if reserved.
    A reservation counts immediately — parallel guesses cannot slip past
    the check — and the caller refunds it via ``login_ok`` on success."""
    return limiter.try_reserve(bucket_limits, window)


def login_left_limits(limiter, bucket_limits, window: int) -> int:
    """Attempts remaining before the tightest bucket locks."""
    remaining = []
    for bucket, key, limit in bucket_limits:
        if limit and limit > 0:
            remaining.append(max(0, limit - limiter.count(bucket, key, window)))
    return min(remaining) if remaining else 0


def login_release(limiter, buckets) -> None:
    """Refund one reservation per bucket (a successful attempt's own slot),
    without clearing other attempts' failure history on shared buckets."""
    for bucket, key in buckets:
        limiter.release(bucket, key)


def login_ok(limiter, buckets) -> None:
    for bucket, key in buckets:
        limiter.reset(bucket, key)


__all__ = ["LoginRequired", "issue", "read", "clear", "current_student",
           "require_student", "current_admin", "require_admin", "csrf_for",
           "check_csrf", "throttle", "fingerprint", "login_wait", "login_left",
           "login_failed", "login_ok", "login_reserve", "login_left_limits",
           "login_release"]
