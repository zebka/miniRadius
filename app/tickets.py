"""Feedback / ticket box."""

from __future__ import annotations

import json
from dataclasses import dataclass

from . import db
from .security import normalize_text

CATEGORIES = {
    "connectivity": "اتصال و سرعت",
    "payment": "مشکل پرداخت",
    "suggestion": "پیشنهاد و انتقاد",
    "abuse": "سوءاستفاده از حساب",
}
STATUSES = {"open": "باز", "in_progress": "در حال بررسی", "closed": "بسته"}


@dataclass(slots=True)
class TicketResult:
    ok: bool
    message: str
    ticket_id: int = 0


def diagnostics(conn, username: str) -> dict:
    """Non-sensitive context attached to technical tickets."""
    sub = db.get_subscriber(conn, username)
    session = db.q1(
        conn,
        """SELECT framedipaddress, callingstationid, acctstarttime FROM radacct
            WHERE username = ? ORDER BY radacctid DESC LIMIT 1""", (username,))
    return {
        "username": username,
        "group": sub["group_name"] if sub else "",
        "used_bytes": int(sub["used_bytes"]) if sub else 0,
        "remaining_bytes": int(sub["remaining_bytes"]) if sub else 0,
        "last_ip": (session["framedipaddress"] or "") if session else "",
        "last_mac": (session["callingstationid"] or "") if session else "",
        "last_session": (session["acctstarttime"] or "") if session else "",
    }


def create(conn, username: str, category: str, subject: str, body: str,
           anonymous: bool = False) -> TicketResult:
    category = (category or "").strip()
    subject = normalize_text(subject)[:150]
    body = normalize_text(body)[:4000]
    if category not in CATEGORIES:
        return TicketResult(False, "دسته‌بندی نامعتبر است.")
    if len(subject) < 3 or len(body) < 5:
        return TicketResult(False, "موضوع و متن پیام را کامل کنید.")
    if category == "suggestion" and not body:
        return TicketResult(False, "متن پیام لازم است.")
    anon = bool(anonymous) and category == "suggestion"
    payload = {} if anon else json.dumps(diagnostics(conn, username), ensure_ascii=False)
    with db.transaction(conn):
        cur = conn.execute(
            """INSERT INTO tickets (username, category, subject, body, anonymous,
                                    status, diagnostics)
               VALUES (?, ?, ?, ?, ?, 'open', ?)""",
            (username, category, subject, body, 1 if anon else 0, payload))
        ticket_id = int(cur.lastrowid)
    return TicketResult(True, "پیام شما ثبت شد. پاسخ مدیریت در همین صفحه نمایش داده می‌شود.",
                        ticket_id)


def add_message(conn, ticket_id: int, author: str, body: str,
                status: str | None = None) -> None:
    body = normalize_text(body)[:4000]
    if not body:
        raise ValueError("متن پیام خالی است.")
    with db.transaction(conn):
        conn.execute("INSERT INTO ticket_messages (ticket_id, author, body) VALUES (?, ?, ?)",
                     (ticket_id, author, body))
        conn.execute("UPDATE tickets SET updated_at = datetime('now') WHERE id = ?", (ticket_id,))
        if status in STATUSES:
            conn.execute("UPDATE tickets SET status = ? WHERE id = ?", (status, ticket_id))


def set_status(conn, ticket_id: int, status: str) -> None:
    if status not in STATUSES:
        raise ValueError("status")
    with db.transaction(conn):
        conn.execute("UPDATE tickets SET status = ?, updated_at = datetime('now') WHERE id = ?",
                     (status, ticket_id))


def list_for_user(conn, username: str):
    return db.q(conn, "SELECT * FROM tickets WHERE username = ? ORDER BY id DESC LIMIT 100",
                (username,))


def list_tickets(conn, status: str = "", category: str = "", search: str = "",
                 limit: int = 100):
    where, args = ["1=1"], []
    if status in STATUSES:
        where.append("status = ?")
        args.append(status)
    if category in CATEGORIES:
        where.append("category = ?")
        args.append(category)
    if search:
        where.append("(subject LIKE ? OR username LIKE ? OR body LIKE ?)")
        args.extend([f"%{search}%"] * 3)
    clause = " AND ".join(where)
    rows = db.q(conn, f"SELECT * FROM tickets WHERE {clause} ORDER BY id DESC LIMIT ?",
                [*args, limit])
    counts = {r["status"]: r["n"] for r in db.q(
        conn, "SELECT status, COUNT(*) AS n FROM tickets GROUP BY status")}
    return rows, counts


def get(conn, ticket_id: int):
    ticket = db.q1(conn, "SELECT * FROM tickets WHERE id = ?", (ticket_id,))
    if ticket is None:
        return None, []
    messages = db.q(conn, "SELECT * FROM ticket_messages WHERE ticket_id = ? ORDER BY id",
                    (ticket_id,))
    return ticket, messages


def diagnostics_text(ticket) -> str:
    try:
        data = json.loads(ticket["diagnostics"] or "{}")
    except ValueError:
        return ""
    if not data:
        return ""
    labels = {"group": "گروه", "used_bytes": "مصرف", "remaining_bytes": "باقی‌مانده",
              "last_ip": "آخرین IP", "last_mac": "آخرین MAC", "last_session": "آخرین نشست"}
    return "، ".join(f"{label}: {data[key]}" for key, label in labels.items() if data.get(key))
