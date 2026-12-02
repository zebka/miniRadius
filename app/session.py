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
    if not limiter.allow(bucket, key, limit or cfg.login_limit, window or cfg.login_window):
        raise HTTPError(429, "تلاش‌های بیش از حد. چند دقیقه بعد دوباره امتحان کنید.")


__all__ = ["LoginRequired", "issue", "read", "clear", "current_student",
           "require_student", "current_admin", "require_admin", "csrf_for",
           "check_csrf", "throttle", "fingerprint"]
