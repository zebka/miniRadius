"""Emergency Payment Pass: 5 minutes / 25 MB of paid-access-only connectivity.

A student with exhausted quota and `enabled = 1` may grant themselves one short
pass per day (limit configurable by an admin). The pass is authoritative on the
subscriber row; `emergency_passes` is the audit/history table. Active passes are
visible to FreeRADIUS through v_radius_check / v_radius_reply, and the 30s worker
sends a CoA Disconnect-Request the moment a pass expires.
"""

from __future__ import annotations

import logging
import time
from typing import Any

from . import db, jalali, radius

log = logging.getLogger("miniradius.emergency")

SETTING_KEYS = ("emergency_seconds", "emergency_bytes", "emergency_rate_limit",
                "emergency_daily_limit")


def settings_snapshot(conn, cfg) -> dict[str, Any]:
    """Admin-configurable settings from SQLite, falling back to env defaults."""
    fallback = {
        "emergency_seconds": getattr(cfg, "emergency_seconds", 300),
        "emergency_bytes": getattr(cfg, "emergency_bytes", 25 * 1024**2),
        "emergency_rate_limit": getattr(cfg, "emergency_rate_limit", "1M/1M"),
        "emergency_daily_limit": getattr(cfg, "emergency_daily_limit", 2),
    }
    values: dict[str, Any] = {}
    for key in SETTING_KEYS:
        raw = db.setting(conn, key, str(fallback[key]))
        try:
            values[key] = int(raw)
        except (TypeError, ValueError):
            values[key] = fallback[key]
    rate = db.setting(conn, "emergency_rate_limit", str(fallback["emergency_rate_limit"]))
    values["emergency_rate_limit"] = rate if radius.valid_rate_limit(rate) else "1M/1M"
    values["emergency_seconds"] = min(300, max(1, values["emergency_seconds"]))
    values["emergency_bytes"] = max(0, values["emergency_bytes"])
    values["emergency_daily_limit"] = max(0, values["emergency_daily_limit"])
    return values


def active(sub, now: int | None = None) -> bool:
    now = int(time.time()) if now is None else int(now)
    return bool(sub["enabled"] == 1
                and int(sub["emergency_until"] or 0) > now
                and int(sub["used_bytes"]) < int(sub["emergency_limit_used_bytes"] or 0))


def remaining_bytes(sub) -> int:
    if active(sub):
        return max(0, int(sub["emergency_limit_used_bytes"]) - int(sub["used_bytes"]))
    return max(0, int(sub["quota_bytes"]) - int(sub["used_bytes"]))


def seconds_left(sub, now: int | None = None) -> int:
    now = int(time.time()) if now is None else int(now)
    return max(0, int(sub["emergency_until"] or 0) - now)


def grant(conn, username: str, cfg, now: int | None = None) -> tuple[bool, str]:
    """Grant a pass. Atomic: all eligibility checks happen under BEGIN IMMEDIATE."""
    now = int(time.time()) if now is None else int(now)
    with db.transaction(conn):
        sub = db.get_subscriber(conn, username)
        if sub is None:
            return False, "حساب کاربری یافت نشد."
        if not sub["enabled"]:
            return False, "حساب شما غیرفعال است."
        if int(sub["remaining_bytes"]) > 0:
            return False, "شما هنوز حجم باقی\u200cمانده دارید."
        if active(sub, now):
            return False, "دسترسی موقت فعالی دارید."
        limits = settings_snapshot(conn, cfg)
        day = jalali.today_jalali()
        if sub["emergency_day_jalali"] == day:
            used_today = int(sub["emergency_count_today"] or 0)
        else:
            used_today = 0
        if used_today >= limits["emergency_daily_limit"]:
            return False, "سقف دسترسی موقت امروز پر شده است."
        until = now + limits["emergency_seconds"]
        ceiling = int(sub["used_bytes"]) + limits["emergency_bytes"]
        conn.execute(
            """UPDATE subscribers
                  SET emergency_until = ?, emergency_limit_used_bytes = ?,
                      emergency_day_jalali = ?, emergency_count_today = ?,
                      updated_at = datetime('now')
                WHERE username = ?""",
            (until, ceiling, day, used_today + 1, username))
        conn.execute(
            """INSERT INTO emergency_passes
               (username, until_epoch, limit_used_bytes, used_at_grant, day_jalali, reason)
               VALUES (?, ?, ?, ?, ?, 'quota-exhausted')""",
            (username, until, ceiling, int(sub["used_bytes"]), day))
        db.add_audit(conn, "student", "emergency.grant", username,
                     {"day_jalali": day, "seconds": limits["emergency_seconds"],
                      "bytes": limits["emergency_bytes"], "until_epoch": until})
    log.info("emergency pass granted: user=%s until=%s limit=%s", username, until, ceiling)
    return True, "دسترسی موقت پرداخت فعال شد."


def expire_due(conn, username: str | None = None, now: int | None = None,
               reason: str = "expired") -> int:
    """Clear passes whose time or byte budget is over. Caller owns the txn."""
    now = int(time.time()) if now is None else int(now)
    if username:
        rows = db.q(conn,
                    "SELECT * FROM subscribers WHERE username = ? AND emergency_until > 0",
                    (username,))
    else:
        rows = db.q(conn, "SELECT * FROM subscribers WHERE emergency_until > 0")
    expired = 0
    for sub in rows:
        if int(sub["emergency_until"]) <= now or int(sub["used_bytes"]) >= int(sub["emergency_limit_used_bytes"]):
            conn.execute(
                """UPDATE subscribers SET emergency_until = 0,
                          emergency_limit_used_bytes = 0, updated_at = datetime('now')
                    WHERE username = ?""", (sub["username"],))
            conn.execute(
                """UPDATE emergency_passes SET ended_at = datetime('now'), end_reason = ?
                    WHERE username = ? AND ended_at IS NULL""", (reason, sub["username"]))
            db.enqueue_kick(conn, sub["username"], reason="emergency-expired")
            expired += 1
    return expired


def settle_payment(conn, username: str, purchased_bytes: int,
                   cfg=None, now: int | None = None, reactivate: bool = True) -> int:
    """Clear an active pass and credit without eating into the new package.

    Emergency consumption that pushed `used_bytes` past the old quota is covered
    by the purchase, so the student reconnects with the full purchased volume.
    Must be called inside the payment transaction (no nested BEGIN).

    ``reactivate`` is the explicit policy switch for the account flag: only
    the payment path passes True (a disabled account may reach /buy through
    the portal gate precisely so that paying re-enables it); gift/admin-bonus
    credits leave ``enabled`` untouched.
    """
    now = int(time.time()) if now is None else int(now)
    sub = db.get_subscriber(conn, username)
    if sub is None:
        return 0
    overshoot = max(0, int(sub["used_bytes"]) - int(sub["quota_bytes"]))
    # Cover overshoot whenever a pass was granted (its ceiling is still on
    # the row), even if it expired seconds ago and the worker has not swept
    # it yet — not only while it is still technically active.
    pass_ceiling = int(sub["emergency_limit_used_bytes"] or 0)
    extra = pass_ceiling if pass_ceiling > 0 else 0
    credited = max(0, int(purchased_bytes)) + (overshoot if extra else 0)
    conn.execute(
        """UPDATE subscribers
              SET extra_quota_bytes = extra_quota_bytes + ?,
                  emergency_until = 0, emergency_limit_used_bytes = 0,
                  enabled = CASE WHEN ? THEN 1 ELSE enabled END,
                  updated_at = datetime('now')
            WHERE username = ?""",
        (credited, 1 if reactivate else 0, username))
    if extra:
        conn.execute(
            """UPDATE emergency_passes SET ended_at = datetime('now'),
                      end_reason = 'payment' WHERE username = ? AND ended_at IS NULL""",
            (username,))
    db.add_audit(conn, "system", "emergency.settled", username,
                 {"purchased_bytes": int(purchased_bytes), "overshoot": overshoot})
    return credited


__all__ = ["settings_snapshot", "active", "remaining_bytes", "seconds_left",
           "grant", "expire_due", "settle_payment"]
