"""User, group and bulk-import operations used by the admin portal."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Iterable

from . import db, emergency
from .radius import valid_rate_limit
from .security import clean_username, normalize_text

HEADER_ALIASES = {
    "username": "username", "user": "username", "name": "username",
    "نام کاربری": "username", "کاربر": "username",
    "password": "password", "pass": "password", "رمز": "password", "رمز عبور": "password",
    "group": "group", "گروه": "group",
    "base_gb": "base_gb", "base": "base_gb", "quota_gb": "base_gb", "حجم پایه": "base_gb",
    "extra_gb": "extra_gb", "extra": "extra_gb", "bonus_gb": "extra_gb", "حجم اضافه": "extra_gb",
    "enabled": "enabled", "active": "enabled", "فعال": "enabled",
    "must_change_password": "must_change", "must_change": "must_change",
    "action": "action", "عملیات": "action",
    "note": "note", "توضیح": "note",
}

ACTIONS = ("create", "update", "delete", "upsert")


@dataclass(slots=True)
class ImportSummary:
    created: int = 0
    updated: int = 0
    deleted: int = 0
    skipped: int = 0
    errors: list[str] = field(default_factory=list)

    def as_text(self) -> str:
        parts = [f"ایجاد: {self.created}", f"به‌روزرسانی: {self.updated}",
                 f"حذف: {self.deleted}", f"رد شده: {self.skipped}"]
        if self.errors:
            parts.append(f"خطا: {len(self.errors)}")
        return " | ".join(parts)


def gb_to_bytes(value: Any) -> int:
    try:
        number = float(str(value).replace(",", "").strip())
    except (TypeError, ValueError):
        return 0
    return max(0, int(number * 1024**3))


def bytes_to_gb(value: Any) -> float:
    try:
        return round(float(value) / 1024**3, 2)
    except (TypeError, ValueError):
        return 0.0


def truthy(value: Any, default: bool = True) -> bool:
    text = normalize_text(value).lower()
    if text == "":
        return default
    return text in ("1", "true", "yes", "on", "y", "فعال", "بله")


def list_users(conn, search: str = "", group: str = "", state: str = "",
               limit: int = 100, offset: int = 0):
    where = ["1=1"]
    args: list[Any] = []
    if search:
        where.append("(s.username LIKE ? OR s.note LIKE ?)")
        args.extend([f"%{search}%", f"%{search}%"])
    if group:
        where.append("g.name = ?")
        args.append(group)
    if state == "online":
        where.append("EXISTS (SELECT 1 FROM radacct a WHERE a.username = s.username AND a.acctstoptime IS NULL)")
    elif state == "exhausted":
        where.append("s.used_bytes >= s.base_quota_bytes + s.extra_quota_bytes")
    elif state == "disabled":
        where.append("s.enabled = 0")
    elif state == "enabled":
        where.append("s.enabled = 1")
    clause = " AND ".join(where)
    total = db.scalar(conn, f"SELECT COUNT(*) FROM subscribers s JOIN user_groups g ON g.id=s.group_id WHERE {clause}", args)
    rows = db.q(
        conn,
        f"""SELECT s.*, g.name AS group_name,
                   (s.base_quota_bytes + s.extra_quota_bytes) AS quota_bytes,
                   (s.base_quota_bytes + s.extra_quota_bytes - s.used_bytes) AS remaining_bytes,
                   EXISTS (SELECT 1 FROM radacct a WHERE a.username = s.username
                            AND a.acctstoptime IS NULL) AS online
              FROM subscribers s JOIN user_groups g ON g.id = s.group_id
             WHERE {clause}
             ORDER BY s.username LIMIT ? OFFSET ?""",
        [*args, limit, offset])
    return rows, int(total)


def update_user(conn, username: str, *, group: str | None = None,
                base_bytes: int | None = None, extra_bytes: int | None = None,
                enabled: bool | None = None, must_change: bool | None = None,
                note: str | None = None, password: str | None = None,
                reset_usage: bool = False) -> bool:
    sub = db.get_subscriber(conn, username)
    if sub is None:
        return False
    with db.transaction(conn):
        if group is not None:
            gid = db.group_id_for(conn, group)
            conn.execute("UPDATE subscribers SET group_id = ? WHERE username = ?", (gid, username))
            conn.execute("DELETE FROM radusergroup WHERE username = ?", (username,))
            conn.execute("INSERT INTO radusergroup (username, groupname, priority) VALUES (?, ?, 1)",
                         (username, group))
        if base_bytes is not None:
            conn.execute("UPDATE subscribers SET base_quota_bytes = ? WHERE username = ?",
                         (max(0, int(base_bytes)), username))
        if extra_bytes is not None:
            conn.execute("UPDATE subscribers SET extra_quota_bytes = ? WHERE username = ?",
                         (max(0, int(extra_bytes)), username))
        if enabled is not None:
            conn.execute("UPDATE subscribers SET enabled = ? WHERE username = ?",
                         (1 if enabled else 0, username))
            if not enabled:
                db.enqueue_kick(conn, username, reason="disabled")
        if must_change is not None:
            conn.execute("UPDATE subscribers SET must_change_password = ? WHERE username = ?",
                         (1 if must_change else 0, username))
        if note is not None:
            conn.execute("UPDATE subscribers SET note = ? WHERE username = ?", (note[:300], username))
        if password:
            db.set_password(conn, username, password)
            conn.execute("UPDATE subscribers SET must_change_password = 0 WHERE username = ?", (username,))
        if reset_usage:
            db.reset_usage(conn, username)
        conn.execute("UPDATE subscribers SET updated_at = datetime('now') WHERE username = ?", (username,))
        # quota/state may have changed while a session is open
        db.enqueue_kick(conn, username, reason="quota-credit")
    return True


def list_groups(conn):
    return db.q(conn, """SELECT g.*, (SELECT COUNT(*) FROM subscribers s WHERE s.group_id = g.id) AS users
                           FROM user_groups g ORDER BY g.name""")


def save_group(conn, name: str, *, default_gb: float, rate_limit: str,
               shared_users: int, rollover: bool, cycle_days: int,
               cycle_months: int = 1,
               group_id: int | None = None) -> None:
    name = normalize_text(name)[:40]
    if not name:
        raise ValueError("نام گروه لازم است.")
    if not valid_rate_limit(rate_limit):
        raise ValueError("محدودیت سرعت نامعتبر است (مثال: 5M/5M).")
    # cycle_months (Jalali) is authoritative for rollovers; billing_cycle_days
    # is kept only as the legacy fallback for rows without next_reset_jalali.
    values = (name, gb_to_bytes(default_gb), rate_limit.strip(),
              max(1, int(shared_users)), 1 if rollover else 0,
              max(1, int(cycle_days)), max(1, int(cycle_months)))
    with db.transaction(conn):
        if group_id:
            old = db.q1(conn, "SELECT name FROM user_groups WHERE id = ?", (group_id,))
            conn.execute(
                """UPDATE user_groups SET name=?, default_monthly_bytes=?, rate_limit=?,
                          shared_users=?, rollover_extra_quota=?, billing_cycle_days=?,
                          cycle_months=?
                    WHERE id=?""", (*values, group_id))
            # keep radusergroup in sync with a renamed group
            if old is not None and old["name"] != name:
                conn.execute("UPDATE radusergroup SET groupname=? WHERE groupname=?",
                             (name, old["name"]))
        else:
            conn.execute(
                """INSERT INTO user_groups
                   (name, default_monthly_bytes, rate_limit, shared_users,
                    rollover_extra_quota, billing_cycle_days, cycle_months)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""", values)


def delete_group(conn, group_id: int) -> bool:
    group = db.q1(conn, "SELECT * FROM user_groups WHERE id = ?", (group_id,))
    if not group:
        return False
    users = db.scalar(conn, "SELECT COUNT(*) FROM subscribers WHERE group_id = ?", (group_id,))
    if users:
        return False
    with db.transaction(conn):
        conn.execute("DELETE FROM user_groups WHERE id = ?", (group_id,))
    return True


def bulk_group(conn, usernames: Iterable[str], group: str) -> int:
    gid = db.group_id_for(conn, group)
    count = 0
    with db.transaction(conn):
        for username in usernames:
            count += conn.execute("UPDATE subscribers SET group_id = ? WHERE username = ?",
                                  (gid, username)).rowcount
            conn.execute("DELETE FROM radusergroup WHERE username = ?", (username,))
            conn.execute("INSERT INTO radusergroup (username, groupname, priority) VALUES (?, ?, 1)",
                         (username, group))
    return count


def bulk_bonus(conn, usernames: Iterable[str], group: str | None, bonus_bytes: int) -> int:
    count = 0
    with db.transaction(conn):
        if group:
            targets = [r["username"] for r in db.q(
                conn, "SELECT s.username FROM subscribers s JOIN user_groups g ON g.id=s.group_id WHERE g.name=?",
                (group,))]
        else:
            targets = list(usernames)
        for username in targets:
            if db.get_subscriber(conn, username) is None:
                continue
            # Settle like every other credit path (clears an active pass,
            # covers its overshoot) but never silently re-enable an account
            # an admin disabled: that is reserved for the payment path.
            emergency.settle_payment(conn, username, max(0, bonus_bytes), reactivate=False)
            db.enqueue_kick(conn, username, reason="quota-credit")
            count += 1
    return count


def run_cycle_rollovers(conn) -> int:
    """Reset usage when the pure-Python Jalali billing cycle has elapsed."""
    from . import jalali

    today = jalali.today_jalali()
    rows = db.q(
        conn,
        """SELECT s.username, s.cycle_start, s.cycle_start_jalali,
                  s.next_reset_jalali, g.billing_cycle_days, g.cycle_months
             FROM subscribers s JOIN user_groups g ON g.id = s.group_id""")
    count = 0
    for row in rows:
        anchor = row["cycle_start_jalali"]
        if not anchor and row["cycle_start"]:
            try:
                from datetime import datetime
                d = datetime.strptime(str(row["cycle_start"])[:10], "%Y-%m-%d")
                anchor = jalali.format_jalali(
                    jalali.gregorian_to_jalali(d.year, d.month, d.day))
            except ValueError:
                anchor = today
        anchor = anchor or today
        months = int(row["cycle_months"] or 1)
        next_reset = row["next_reset_jalali"] or jalali.add_jalali_months(anchor, months)
        # Legacy day-based groups still roll over even if the Jalali date is ahead.
        legacy = str(row["cycle_start"] or "") <= db.days_ago(int(row["billing_cycle_days"] or 30))
        if not (today >= next_reset or (not row["next_reset_jalali"] and legacy)):
            continue
        if row["next_reset_jalali"]:
            # Advance along the *scheduled* boundaries, not from today: a
            # worker outage spanning several cycles must not permanently
            # shift the subscriber's anniversary (and must reset only once).
            boundary = next_reset
            upcoming = next_reset
            for _ in range(1200):
                if upcoming > today:
                    break
                boundary = upcoming
                upcoming = jalali.add_jalali_months(upcoming, months)
            new_start, new_next = boundary, upcoming
        else:
            new_start = today
            new_next = jalali.add_jalali_months(today, months)
        # Reset, re-anchor and kick atomically: a crash between the steps
        # previously reset usage twice (wiping paid volume credited in
        # between) or lost the kick entirely.
        with db.transaction(conn):
            db.reset_usage(conn, row["username"], cycle_start=db.utc_now())
            conn.execute(
                "UPDATE subscribers SET cycle_start_jalali = ?, next_reset_jalali = ? "
                "WHERE username = ?",
                (new_start, new_next, row["username"]))
            db.enqueue_kick(conn, row["username"], reason="cycle-reset")
        count += 1
    return count


# ---------------------------------------------------------------------------
# Bulk import / export
# ---------------------------------------------------------------------------

def _normalize_headers(row: list[Any]) -> list[str]:
    out = []
    for cell in row:
        key = normalize_text(cell).lower()
        key = HEADER_ALIASES.get(key) or HEADER_ALIASES.get(key.replace(" ", "_")) or key.replace(" ", "_")
        out.append(key)
    return out


def import_users(conn, table: list[list[Any]], mode: str = "upsert") -> ImportSummary:
    """Import users from parsed rows (xlsx or csv).

    Row-level: an explicit ``action`` column wins; otherwise ``mode`` applies.
    Rows are applied one by one, so a bad row never aborts the whole file.
    """
    summary = ImportSummary()
    if not table:
        return summary
    headers = _normalize_headers(table[0])
    if "username" not in headers:
        raise ValueError("ستون username در فایل پیدا نشد.")
    if mode not in ACTIONS:
        mode = "upsert"

    for line_no, row in enumerate(table[1:], start=2):
        if not any(normalize_text(c) for c in row):
            continue
        record = {headers[i]: (row[i] if i < len(row) else "") for i in range(len(headers))}
        username = clean_username(record.get("username", ""))
        if not username:
            summary.skipped += 1
            summary.errors.append(f"سطر {line_no}: نام کاربری خالی است.")
            continue
        action = normalize_text(record.get("action", "")).lower() or mode
        if action not in ACTIONS:
            summary.skipped += 1
            summary.errors.append(f"سطر {line_no}: عملیات نامعتبر «{action}».")
            continue
        exists = db.get_subscriber(conn, username) is not None
        try:
            if action == "delete":
                if exists:
                    db.delete_user(conn, username)
                    summary.deleted += 1
                else:
                    summary.skipped += 1
                continue
            if action == "create" and exists:
                summary.skipped += 1
                summary.errors.append(f"سطر {line_no}: «{username}» از قبل وجود دارد.")
                continue
            if action == "update" and not exists:
                summary.skipped += 1
                summary.errors.append(f"سطر {line_no}: «{username}» وجود ندارد.")
                continue
            group = normalize_text(record.get("group", "")) or "default"
            if exists:
                update = {"group": group}
                if record.get("base_gb", "") != "":
                    update["base_bytes"] = gb_to_bytes(record["base_gb"])
                if record.get("extra_gb", "") != "":
                    update["extra_bytes"] = gb_to_bytes(record["extra_gb"])
                if record.get("enabled", "") != "":
                    update["enabled"] = truthy(record["enabled"])
                if record.get("note", "") != "":
                    update["note"] = normalize_text(record["note"])
                if record.get("password", ""):
                    update["password"] = str(record["password"])
                update_user(conn, username, **update)
                summary.updated += 1
            else:
                password = str(record.get("password") or "").strip() or None
                db.create_user(
                    conn, username, password or _random_password(),
                    group=group,
                    base_bytes=gb_to_bytes(record.get("base_gb", "")) if record.get("base_gb", "") != "" else None,
                    must_change=True,
                    note=normalize_text(record.get("note", ""))[:300],
                )
                if record.get("extra_gb", "") != "":
                    update_user(conn, username, extra_bytes=gb_to_bytes(record["extra_gb"]))
                if record.get("enabled", "") != "" and not truthy(record["enabled"]):
                    update_user(conn, username, enabled=False)
                summary.created += 1
        except Exception as exc:  # keep going, report the row
            summary.skipped += 1
            summary.errors.append(f"سطر {line_no}: {exc}")
    return summary


def _random_password(length: int = 8) -> str:
    import secrets

    alphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def export_users(conn) -> list[list]:
    rows = db.q(
        conn,
        """SELECT s.username, g.name AS group_name, s.base_quota_bytes, s.extra_quota_bytes,
                  s.used_bytes, s.enabled, s.must_change_password, s.cycle_start, s.note
             FROM subscribers s JOIN user_groups g ON g.id = s.group_id
            ORDER BY s.username""")
    data = [["username", "group", "base_gb", "extra_gb", "used_gb", "remaining_gb",
             "enabled", "must_change_password", "cycle_start", "note"]]
    for r in rows:
        remaining = max(0, r["base_quota_bytes"] + r["extra_quota_bytes"] - r["used_bytes"])
        data.append([r["username"], r["group_name"], bytes_to_gb(r["base_quota_bytes"]),
                     bytes_to_gb(r["extra_quota_bytes"]), bytes_to_gb(r["used_bytes"]),
                     bytes_to_gb(remaining), "yes" if r["enabled"] else "no",
                     "yes" if r["must_change_password"] else "no",
                     r["cycle_start"], r["note"]])
    return data


def export_accounting(conn, limit: int = 5000) -> list[list]:
    rows = db.q(
        conn,
        """SELECT username, acctsessionid, framedipaddress, callingstationid,
                  acctstarttime, acctstoptime, acctsessiontime,
                  acctinputoctets, acctoutputoctets, acctinputgigawords,
                  acctoutputgigawords, acctterminatecause
             FROM radacct ORDER BY radacctid DESC LIMIT ?""", (limit,))
    data = [["username", "session_id", "ip", "mac", "start", "stop", "seconds",
             "bytes_in", "bytes_out", "gw_in", "gw_out", "terminate_cause"]]
    for r in rows:
        total = math.floor((r["acctinputgigawords"] or 0) * 4294967296 + (r["acctinputoctets"] or 0)
                           + (r["acctoutputgigawords"] or 0) * 4294967296 + (r["acctoutputoctets"] or 0))
        data.append([r["username"], r["acctsessionid"], r["framedipaddress"] or "",
                     r["callingstationid"] or "", r["acctstarttime"] or "",
                     r["acctstoptime"] or "", r["acctsessiontime"] or 0, total, "",
                     r["acctinputgigawords"] or 0, r["acctoutputgigawords"] or 0,
                     r["acctterminatecause"] or ""])
    return data
