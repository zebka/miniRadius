"""Admin portal routes (``/admin``)."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, urlparse

from . import (db, emergency, fmt, jalali, pages, payments, radius, routeros,
               session, tickets, users, vouchers, web, worker)
from .render import Safe, esc, options, render, table
from .security import (normalize_code, normalize_text, parse_ip, password_problem,
                       safe_next, in_cidrs, verify_password)
from .xlsx import read_csv, read_xlsx, write_csv, write_xlsx

log = logging.getLogger("miniradius.admin")
PER_PAGE = 40
# Admin logins are stricter than student logins; only failures count.
ADMIN_LOGIN_LIMIT = 6
ADMIN_LOGIN_WINDOW = 300


def build_router() -> web.Router:
    router = web.Router()
    router.add("GET", r"/admin", dashboard)
    router.add("GET", r"/admin/login", login_form)
    router.add("POST", r"/admin/login", login_submit)
    router.add("POST", r"/admin/logout", logout)

    router.add("GET", r"/admin/users", user_list)
    router.add("GET", r"/admin/users/new", user_new_form)
    router.add("POST", r"/admin/users/new", user_new_submit)
    router.add("GET", r"/admin/users/export", user_export)
    router.add("GET", r"/admin/users/template", user_template)
    router.add("POST", r"/admin/users/import", user_import)
    router.add("POST", r"/admin/users/bulk", user_bulk)
    router.add("GET", r"/admin/users/(?P<username>[^/]+)", user_edit_form)
    router.add("POST", r"/admin/users/(?P<username>[^/]+)", user_edit_submit)
    router.add("POST", r"/admin/users/(?P<username>[^/]+)/kick", user_kick)
    router.add("POST", r"/admin/users/(?P<username>[^/]+)/delete", user_delete)

    router.add("GET", r"/admin/groups", groups_page)
    router.add("POST", r"/admin/groups", groups_submit)
    router.add("POST", r"/admin/groups/(?P<group_id>\d+)/delete", group_delete)

    router.add("GET", r"/admin/packages", packages_page)
    router.add("POST", r"/admin/packages", packages_submit)

    router.add("GET", r"/admin/vouchers", vouchers_page)
    router.add("POST", r"/admin/vouchers", vouchers_submit)
    router.add("GET", r"/admin/vouchers/export", vouchers_export)
    router.add("POST", r"/admin/vouchers/(?P<voucher_id>\d+)/toggle", voucher_toggle)

    router.add("GET", r"/admin/transactions", transactions_page)
    router.add("POST", r"/admin/transactions/(?P<tx_id>\d+)/reverify", transaction_reverify)

    router.add("GET", r"/admin/tickets", tickets_page)
    router.add("GET", r"/admin/tickets/(?P<ticket_id>\d+)", ticket_view)
    router.add("POST", r"/admin/tickets/(?P<ticket_id>\d+)", ticket_reply)

    router.add("GET", r"/admin/audit", audit_page)

    router.add("GET", r"/admin/backup", backup_page)
    router.add("POST", r"/admin/backup", backup_create)
    router.add("POST", r"/admin/backup/restore", backup_restore)
    router.add("GET", r"/admin/router", router_page)
    router.add("POST", r"/admin/router/script", router_script)
    router.add("POST", r"/admin/backup/reauth", backup_reauth)
    router.add("GET", r"/admin/backup/download/(?P<name>[A-Za-z0-9._-]+)", backup_download)

    router.add("GET", r"/admin/settings", settings_page)
    router.add("POST", r"/admin/settings", settings_submit)
    return router


# --------------------------------------------------------------------- helpers
def _page(req, app, title: str, content: str, active: str, payload, admin,
          status: int = 200, extra_flash: str = "") -> web.Response:
    nav = pages.admin_nav(admin, session.csrf_for(app.cfg, payload), active)
    return web.html(pages.layout(title, content, nav,
                                 pages.flash_from(req, app.cfg) + extra_flash), status)


def _login_page(req, error: str = "", username: str = "",
                status: int = 200, retry_after: int = 0) -> web.Response:
    body = render("login.html",
                  heading="ورود به پنل مدیریت",
                  intro="این بخش مخصوص مدیران است. رمز مدیر با رمز کاربران Hotspot متفاوت است.",
                  action="/admin/login",
                  next=esc(safe_next(req.query("next"), "/admin")),
                  hint="دسترسی به این صفحه در سطح پروکسی و فایروال محدود می‌شود.",
                  username=esc(username))
    flash = f'<div class="flash flash-err">{esc(error)}</div>' if error else ""
    resp = web.html(pages.layout("ورود مدیر", body, flash=flash), status)
    if retry_after:
        resp.headers.append(("Retry-After", str(int(retry_after))))
    return resp


def _tx_table(rows) -> Safe:
    data = []
    for t in rows:
        tone = {"paid": "ok", "failed": "err", "canceled": "err",
                "pending": "warn", "awaiting_payment": "warn", "duplicate": "warn"}.get(t["status"], "neutral")
        data.append([
            fmt.fa_date(t["created_at"]),
            esc(t["username"]),
            esc(t["package_name"]),
            fmt.human_bytes(t["bytes"]),
            Safe(f'<span class="num">{esc(fmt.money(t["amount_irr"]))}</span>'),
            Safe(f'<span class="badge badge-{tone}">{esc(fmt.status_fa(t["status"]))}</span>'),
            esc(t["ref_id"] or "-"),
        ])
    return table(["تاریخ", "کاربر", "بسته", "حجم", "مبلغ (ریال)", "وضعیت", "RefID"], data,
                 "تراکنشی ثبت نشده است.")


def _thread(messages) -> Safe:
    parts = []
    for m in messages:
        author = "مدیریت" if m["author"] == "admin" else "دانش‌آموز"
        cls = "admin" if m["author"] == "admin" else ""
        body = esc(m["body"]).replace(chr(10), "<br>")
        parts.append(f'<div class="message {cls}"><div class="meta">{author} · '
                     f'{fmt.fa_date(m["created_at"])}</div>{body}</div>')
    return Safe('<div class="messages">' + "".join(parts) + "</div>")


# ----------------------------------------------------------------------- login
def login_form(req, app):
    if session.current_admin(app.cfg, req, app.conn)[1] is not None:
        return web.redirect("/admin", 303)
    return _login_page(req)


def login_submit(req, app):
    conn = app.conn
    username = normalize_text(req.get("username"))[:64]
    password = normalize_text(req.get("password"))
    buckets = [("admin-ip", req.client_ip), ("admin-user", username)]
    bucket_limits = [(b, k, ADMIN_LOGIN_LIMIT) for b, k in buckets]
    wait = session.login_reserve(app.limiter, bucket_limits, ADMIN_LOGIN_WINDOW)
    if wait:
        log.warning("admin login locked user=%s ip=%s wait=%ss", username, req.client_ip, wait)
        return _login_page(
            req,
            "ورود موقتاً قفل شده است، چون تلاش‌های ناموفق بیش از حد مجاز بوده است. "
            f"{fmt.fa_digits(wait)} ثانیه دیگر دوباره امتحان کنید؛ تا آن زمان حتی رمز درست هم پذیرفته نمی‌شود.",
            username, status=429, retry_after=wait)
    admin = db.q1(conn, "SELECT * FROM admins WHERE username = ?", (username,))
    if admin is not None and verify_password(password, admin["password_hash"]):
        session.login_release(app.limiter, buckets[:1])
        session.login_ok(app.limiter, buckets[1:])
        resp = web.redirect(safe_next(req.get("next") or req.query("next"), "/admin"), 303)
        session.issue(app.cfg, req, resp, "admin", username,
                      admin["password_hash"], app.cfg.admin_session_ttl)
        with db.transaction(conn):
            conn.execute("UPDATE admins SET last_login_at = datetime('now') WHERE id = ?", (admin["id"],))
            db.add_audit(conn, username, "login", "", None, req.client_ip)
        log.info("admin login ok user=%s ip=%s", username, req.client_ip)
        return resp
    # The reservation itself is the recorded failure; nothing more to add.
    left = session.login_left_limits(app.limiter, bucket_limits, ADMIN_LOGIN_WINDOW)
    hint = f" {fmt.fa_digits(left)} تلاش دیگر باقی مانده است." if left <= 2 else ""
    log.warning("admin login failed user=%s ip=%s left=%s", username, req.client_ip, left)
    return _login_page(req, "نام کاربری یا رمز مدیر درست نیست." + hint, username)


def logout(req, app):
    payload = session.read(app.cfg, req, "admin")
    if payload is None:
        return web.redirect("/admin/login", 303)
    session.check_csrf(app.cfg, req, payload)
    resp = web.redirect("/admin/login", 303)
    session.clear(req, resp, "admin")
    return resp


# ------------------------------------------------------------------- dashboard
def dashboard(req, app):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    total_users = db.scalar(conn, "SELECT COUNT(*) FROM subscribers")
    online = db.scalar(conn, "SELECT COUNT(DISTINCT username) FROM radacct WHERE acctstoptime IS NULL")
    exhausted = db.scalar(conn, """SELECT COUNT(*) FROM subscribers
                                    WHERE used_bytes >= base_quota_bytes + extra_quota_bytes""")
    disabled = db.scalar(conn, "SELECT COUNT(*) FROM subscribers WHERE enabled = 0")
    traffic = lambda clause, arg=None: fmt.human_bytes(  # noqa: E731
        db.scalar(conn, f"""SELECT SUM(COALESCE(acctinputgigawords,0)*4294967296 + COALESCE(acctinputoctets,0)
                                  + COALESCE(acctoutputgigawords,0)*4294967296 + COALESCE(acctoutputoctets,0))
                              FROM radacct {clause}""", (arg,) if arg else ()))
    revenue = db.scalar(conn, """SELECT COALESCE(SUM(amount_irr),0) FROM transactions
                                  WHERE status='paid' AND paid_at >= date('now')""")
    open_tickets = db.scalar(conn, "SELECT COUNT(*) FROM tickets WHERE status != 'closed'")
    online_rows = db.q(conn, """SELECT username, framedipaddress, callingstationid, acctstarttime,
                                       (COALESCE(acctinputgigawords,0)*4294967296 + COALESCE(acctinputoctets,0)
                                        + COALESCE(acctoutputgigawords,0)*4294967296 + COALESCE(acctoutputoctets,0)) AS bytes
                                  FROM radacct WHERE acctstoptime IS NULL
                                 ORDER BY acctstarttime DESC LIMIT 15""")
    online_table = table(
        ["کاربر", "IP", "MAC", "شروع", "مصرف"],
        [[f'<a href="/admin/users/{quote(r["username"])}">{esc(r["username"])}</a>',
          r["framedipaddress"] or "-", r["callingstationid"] or "-",
          fmt.fa_date(r["acctstarttime"]), fmt.human_bytes(r["bytes"])] for r in online_rows],
        "در حال حاضر کاربر آنلاینی نیست.")
    recent_tx = _tx_table(db.q(conn, "SELECT * FROM transactions ORDER BY id DESC LIMIT 6"))
    recent_ticket_rows = db.q(conn, "SELECT * FROM tickets ORDER BY id DESC LIMIT 6")
    recent_tickets = table(
        ["#", "کاربر", "موضوع", "وضعیت", "تاریخ"],
        [[f'<a href="/admin/tickets/{t["id"]}">#{t["id"]}</a>', esc(t["username"]),
          esc(t["subject"]), esc(fmt.status_fa(t["status"])), fmt.fa_date(t["created_at"])]
         for t in recent_ticket_rows], "پیامی ثبت نشده است.")
    content = render("admin/dashboard.html",
                     total_users=fmt.fa_digits(total_users), online=fmt.fa_digits(online),
                     exhausted=fmt.fa_digits(exhausted), disabled=fmt.fa_digits(disabled),
                     traffic_today=traffic("WHERE acctstarttime >= date('now')"),
                     traffic_cycle=traffic("WHERE acctstarttime >= datetime('now','-30 days')"),
                     revenue_today=f'{fmt.money(revenue)} ریال',
                     open_tickets=fmt.fa_digits(open_tickets),
                     online_table=online_table, recent_tx=recent_tx,
                     recent_tickets=recent_tickets)
    return _page(req, app, "داشبورد", content, "home", payload, admin)


# ----------------------------------------------------------------------- users
def _groups_options(conn, selected: str = "", include_all: bool = False) -> Safe:
    items = [("", "همه گروه‌ها")] if include_all else []
    items += [(g["name"], g["name"]) for g in db.q(conn, "SELECT name FROM user_groups ORDER BY name")]
    return options(items, selected)


def _state_options(selected: str = "") -> Safe:
    return options([("", "همه وضعیت‌ها"), ("online", "آنلاین"), ("enabled", "فعال"),
                    ("disabled", "غیرفعال"), ("exhausted", "اتمام حجم")], selected)


def _users_page(req, app, payload, admin, import_errors: str = "", status: int = 200):
    conn = app.conn
    search = normalize_text(req.query("q"))[:80]
    group = normalize_text(req.query("group"))[:40]
    state = req.query("state")
    try:
        page_no = max(1, int(req.query("page", "1")))
    except ValueError:
        page_no = 1
    rows, total = users.list_users(conn, search, group, state, PER_PAGE, (page_no - 1) * PER_PAGE)
    csrf = session.csrf_for(app.cfg, payload)
    data = []
    for u in rows:
        tone = "ok" if u["enabled"] and int(u["remaining_bytes"]) > 0 else "err"
        online = Safe('<span class="badge badge-ok">آنلاین</span>') if u["online"] else Safe("")
        link = f'<a href="/admin/users/{quote(u["username"])}">{esc(u["username"])}</a>'
        data.append([
            link, esc(u["group_name"]), fmt.human_bytes(u["quota_bytes"]),
            fmt.human_bytes(u["used_bytes"]), fmt.human_bytes(max(0, u["remaining_bytes"])),
            Safe(f'<span class="badge badge-{tone}">{"فعال" if u["enabled"] else "غیرفعال"}</span>'),
            online,
        ])
    pages_nav = ""
    if total > PER_PAGE:
        last = (total + PER_PAGE - 1) // PER_PAGE
        q = f"q={quote(search)}&group={quote(group)}&state={quote(state)}"
        links = []
        if page_no > 1:
            links.append(f'<a class="btn btn-secondary btn-small" href="/admin/users?{q}&page={page_no - 1}">قبلی</a>')
        links.append(f'<span class="muted">صفحه {fmt.fa_digits(page_no)} از {fmt.fa_digits(last)}</span>')
        if page_no < last:
            links.append(f'<a class="btn btn-secondary btn-small" href="/admin/users?{q}&page={page_no + 1}">بعدی</a>')
        pages_nav = f'<div class="pagination">{"".join(links)}</div>'
    content = render("admin/users.html",
                     table=table(["کاربر", "گروه", "حجم کل", "مصرف", "باقی‌مانده", "وضعیت", ""], data,
                                 "کاربری پیدا نشد."),
                     pagination=pages_nav, total=fmt.fa_digits(total), search=esc(search),
                     groups=_groups_options(conn, group, include_all=True),
                     states=_state_options(state), csrf=csrf,
                     import_errors=import_errors)
    return _page(req, app, "کاربران", content, "users", payload, admin, status)


def user_list(req, app):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    return _users_page(req, app, payload, admin)


def user_new_form(req, app):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    content = render("admin/user_new.html", csrf=session.csrf_for(app.cfg, payload),
                     groups=_groups_options(conn))
    return _page(req, app, "کاربر جدید", content, "users", payload, admin)


def user_new_submit(req, app):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    username = normalize_text(req.get("username")).lower()
    if not re.fullmatch(r"[a-z0-9_.@-]{2,64}", username or ""):
        return _page(req, app, "کاربر جدید", render(
            "admin/user_new.html", csrf=session.csrf_for(app.cfg, payload),
            groups=_groups_options(conn)), "users", payload, admin, 400,
            '<div class="flash flash-err">نام کاربری نامعتبر است (حروف لاتین، عدد، نقطه، خط تیره).</div>')
    if db.get_subscriber(conn, username):
        return _page(req, app, "کاربر جدید", render(
            "admin/user_new.html", csrf=session.csrf_for(app.cfg, payload),
            groups=_groups_options(conn)), "users", payload, admin, 400,
            '<div class="flash flash-err">این نام کاربری از قبل وجود دارد.</div>')
    password = normalize_text(req.get("password"))
    if len(password) < 6:
        return _page(req, app, "کاربر جدید", render(
            "admin/user_new.html", csrf=session.csrf_for(app.cfg, payload),
            groups=_groups_options(conn)), "users", payload, admin, 400,
            '<div class="flash flash-err">رمز عبور حداقل ۶ کاراکتر باشد.</div>')
    group = normalize_text(req.get("group")) or app.cfg.default_group
    base = users.gb_to_bytes(req.get("base_gb")) if req.get("base_gb", "") != "" else None
    db.create_user(conn, username, password, group=group, base_bytes=base,
                   must_change=req.get("must_change") == "1")
    with db.transaction(conn):
        db.add_audit(conn, admin["username"], "user.create", username, {"group": group}, req.client_ip)
    return pages.redirect_with(f"/admin/users/{quote(username)}", "کاربر ایجاد شد.", cfg=app.cfg)


def user_edit_form(req, app, username: str):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    sub = db.get_subscriber(conn, username)
    if sub is None:
        return _page(req, app, "یافت نشد", render("error.html", status="404",
                                                  message="کاربر پیدا نشد."), "users", payload, admin, 404)
    csrf = session.csrf_for(app.cfg, payload)
    sessions = db.open_sessions(conn, username)
    tx = db.q(conn, "SELECT * FROM transactions WHERE username = ? ORDER BY id DESC LIMIT 20", (username,))
    content = render("admin/user_edit.html",
                     username=esc(username), csrf=csrf,
                     groups=_groups_options(conn, sub["group_name"]),
                     base_gb=f"{sub['base_quota_bytes'] / 1024**3:.2f}",
                     extra_gb=f"{sub['extra_quota_bytes'] / 1024**3:.2f}",
                     note=esc(sub["note"]),
                     enabled_checked="checked" if sub["enabled"] else "",
                     must_change_checked="checked" if sub["must_change_password"] else "",
                     quota=fmt.human_bytes(sub["quota_bytes"]),
                     used=fmt.human_bytes(sub["used_bytes"]),
                     remaining=fmt.human_bytes(max(0, sub["remaining_bytes"])),
                     cycle=fmt.fa_date(sub["cycle_start"], with_time=False),
                     online="بله" if sessions else "خیر",
                     sessions=pages.session_rows(sessions, csrf, f"/admin/users/{quote(username)}/kick"),
                     transactions=_tx_table(tx))
    return _page(req, app, f"کاربر {username}", content, "users", payload, admin)


def user_edit_submit(req, app, username: str):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    sub = db.get_subscriber(conn, username)
    if sub is None:
        return pages.redirect_with("/admin/users", "کاربر پیدا نشد.", ok=False, cfg=app.cfg)

    if req.get("action") == "password":
        password = normalize_text(req.get("password"))
        problem = password_problem(password, username)
        if problem:
            return pages.redirect_with(f"/admin/users/{quote(username)}", problem, ok=False, cfg=app.cfg)
        with db.transaction(conn):
            db.set_password(conn, username, password)
            conn.execute("UPDATE subscribers SET must_change_password = 0, updated_at = datetime('now') WHERE username = ?",
                         (username,))
            db.add_audit(conn, admin["username"], "user.password", username, None, req.client_ip)
        return pages.redirect_with(f"/admin/users/{quote(username)}", "رمز کاربر تغییر کرد.", cfg=app.cfg)

    group = normalize_text(req.get("group")) or sub["group_name"]
    base = users.gb_to_bytes(req.get("base_gb", ""))
    extra = users.gb_to_bytes(req.get("extra_gb", ""))
    note = normalize_text(req.get("note"))
    enabled = req.get("enabled") == "1"
    must_change = req.get("must_change") == "1"
    reset = req.get("reset_usage") == "1"

    users.update_user(conn, username, group=group, base_bytes=base, extra_bytes=extra,
                      enabled=enabled, must_change=must_change, note=note,
                      reset_usage=reset)
    with db.transaction(conn):
        db.add_audit(conn, admin["username"], "user.update", username,
                     {"group": group, "base_gb": base / 1024**3, "extra_gb": extra / 1024**3,
                      "enabled": enabled, "reset": reset}, req.client_ip)
    return pages.redirect_with(f"/admin/users/{quote(username)}", "تغییرات ذخیره شد.", cfg=app.cfg)


def user_kick(req, app, username: str):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    created = db.enqueue_kick(conn, username, reason="manual", acctsessionid=normalize_text(req.get("session")) or None)
    with db.transaction(conn):
        db.add_audit(conn, admin["username"], "user.kick", username, {"queued": created}, req.client_ip)
    if not created:
        return pages.redirect_with(f"/admin/users/{quote(username)}", "نشست فعالی برای قطع اتصال نبود.", ok=False, cfg=app.cfg)
    return pages.redirect_with(f"/admin/users/{quote(username)}", "درخواست قطع اتصال در صف قرار گرفت.", cfg=app.cfg)


def user_delete(req, app, username: str):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    db.delete_user(conn, username)
    with db.transaction(conn):
        db.add_audit(conn, admin["username"], "user.delete", username, None, req.client_ip)
    return pages.redirect_with("/admin/users", "کاربر حذف شد.", cfg=app.cfg)


# -------------------------------------------------------------------- exports
def user_export(req, app):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    kind = req.query("fmt", "xlsx")
    if kind == "acct":
        data = users.export_accounting(conn)
        return web.file_response(write_xlsx(data, "accounting"), "accounting.xlsx",
                                 "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    data = users.export_users(conn)
    if kind == "csv":
        return web.file_response(write_csv(data), "users.csv", "text/csv; charset=utf-8")
    return web.file_response(write_xlsx(data, "users"), "users.xlsx",
                             "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


def user_template(req, app):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    sample = [["username", "password", "group", "base_gb", "extra_gb", "enabled", "action", "note"],
              ["student01", "ChangeMe123", "default", "30", "0", "yes", "create", "نمونه"],
              ["student02", "", "default", "50", "5", "yes", "upsert", ""]]
    return web.file_response(write_xlsx(sample, "users"), "miniRadius-users-template.xlsx",
                             "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


def user_import(req, app):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    upload = req.file("file")
    if upload is None or not upload.data:
        return pages.redirect_with("/admin/users", "فایلی انتخاب نشد.", ok=False, cfg=app.cfg)
    name = (upload.filename or "").lower()
    try:
        if name.endswith(".xlsx") or upload.data[:2] == b"PK":
            table_rows = read_xlsx(upload.data, app.cfg, app.cfg.max_upload_bytes)
        elif name.endswith(".csv"):
            table_rows = read_csv(upload.data, app.cfg.max_upload_bytes)
        else:
            return pages.redirect_with("/admin/users", "فقط xlsx یا csv مجاز است.", ok=False, cfg=app.cfg)
        summary = users.import_users(conn, table_rows, req.get("mode", "upsert"))
    except ValueError as exc:
        return pages.redirect_with("/admin/users", str(exc), ok=False, cfg=app.cfg)
    with db.transaction(conn):
        db.add_audit(conn, admin["username"], "user.import", name or "upload",
                     {"created": summary.created, "updated": summary.updated,
                      "deleted": summary.deleted, "skipped": summary.skipped}, req.client_ip)
    shown = summary.errors[:8]
    errors = ""
    if shown:
        listed = "".join(f"<li>{esc(e)}</li>" for e in shown)
        more = "" if len(summary.errors) <= 8 else f"<li>و {len(summary.errors) - 8} خطای دیگر…</li>"
        errors = f'<div class="notice notice-warn"><ul style="margin:.3rem 0">{listed}{more}</ul></div>'
    return _users_page(req, app, payload, admin, import_errors=errors)


def user_bulk(req, app):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    names = [normalize_text(n) for n in re.split(r"[,\s]+", req.get("usernames", "")) if normalize_text(n)]
    if not names:
        return pages.redirect_with("/admin/users", "فهرست کاربران خالی است.", ok=False, cfg=app.cfg)
    op = req.get("op")
    value = normalize_text(req.get("value"))
    if op == "group":
        count = users.bulk_group(conn, names, value)
        detail = {"op": "group", "group": value}
    else:
        count = users.bulk_bonus(conn, names, None, users.gb_to_bytes(value))
        detail = {"op": "bonus", "gb": value}
    with db.transaction(conn):
        db.add_audit(conn, admin["username"], "user.bulk", f"{len(names)} users",
                     {**detail, "affected": count}, req.client_ip)
    return pages.redirect_with("/admin/users", f"{fmt.fa_digits(count)} کاربر به‌روزرسانی شد.", cfg=app.cfg)


# --------------------------------------------------------------------- groups
def groups_page(req, app):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    edit_id = req.query("edit")
    group = None
    if edit_id.isdigit():
        group = db.q1(conn, "SELECT * FROM user_groups WHERE id = ?", (int(edit_id),))
    rows = []
    for g in users.list_groups(conn):
        rows.append([
            esc(g["name"]), fmt.gb(g["default_monthly_bytes"]), esc(g["rate_limit"] or "-"),
            fmt.fa_digits(g["shared_users"]), fmt.fa_digits(g["cycle_months"] or 1),
            "فعال" if g["rollover_extra_quota"] else "خیر", fmt.fa_digits(g["users"]),
            Safe(f'<div class="row"><a class="btn btn-small btn-secondary" href="/admin/groups?edit={g["id"]}">ویرایش</a>'
                 f'<form method="post" action="/admin/groups/{g["id"]}/delete" class="inline">'
                 f'<input type="hidden" name="_csrf" value="{session.csrf_for(app.cfg, payload)}">'
                 f'<button class="btn btn-small btn-danger" type="submit" '
                 f'data-confirm="حذف گروه؟">حذف</button></form></div>'),
        ])
    content = render("admin/groups.html",
                     table=table(["گروه", "حجم پیش‌فرض", "سرعت", "دستگاه", "دوره (ماه)",
                                  "حفظ حجم خریداری‌شده", "کاربران", ""], rows, "گروهی تعریف نشده است."),
                     csrf=session.csrf_for(app.cfg, payload),
                     form_title="ویرایش گروه" if group else "گروه جدید",
                     edit_id=str(group["id"]) if group else "",
                     name=esc(group["name"]) if group else "",
                     default_gb=f"{group['default_monthly_bytes'] / 1024**3:.2f}" if group else "0",
                     rate=esc(group["rate_limit"]) if group else "",
                     shared=str(group["shared_users"]) if group else "1",
                     cycle=str(group["cycle_months"] or 1) if group else "1",
                     rollover_checked="checked" if group and group["rollover_extra_quota"] else "")
    return _page(req, app, "گروه‌ها", content, "groups", payload, admin)


def groups_submit(req, app):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    try:
        groups_id = int(req.get("id") or 0) or None
        cycle_months = max(1, int(normalize_text(req.get("cycle")) or 1))
        users.save_group(conn, req.get("name"),
                         default_gb=float(normalize_text(req.get("default_gb")) or 0),
                         rate_limit=req.get("rate"), shared_users=int(req.get("shared") or 1),
                         rollover=req.get("rollover") == "1",
                         cycle_days=cycle_months * 30, cycle_months=cycle_months,
                         group_id=groups_id)
    except (ValueError, TypeError) as exc:
        return pages.redirect_with("/admin/groups", str(exc), ok=False, cfg=app.cfg)
    with db.transaction(conn):
        db.add_audit(conn, admin["username"], "group.save", req.get("name"),
                     {"id": groups_id}, req.client_ip)
    return pages.redirect_with("/admin/groups", "گروه ذخیره شد.", cfg=app.cfg)


def group_delete(req, app, group_id: str):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    ok = users.delete_group(conn, int(group_id))
    with db.transaction(conn):
        db.add_audit(conn, admin["username"], "group.delete", group_id, None, req.client_ip)
    if not ok:
        return pages.redirect_with("/admin/groups", "گروه دارای کاربر است یا وجود ندارد.", ok=False, cfg=app.cfg)
    return pages.redirect_with("/admin/groups", "گروه حذف شد.", cfg=app.cfg)


# ------------------------------------------------------------------- packages
def packages_page(req, app):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    edit_id = req.query("edit")
    package = None
    if edit_id.isdigit():
        package = db.q1(conn, "SELECT * FROM packages WHERE id = ?", (int(edit_id),))
    rows = []
    for p in payments.list_packages(conn, enabled_only=False):
        rows.append([
            esc(p["name"]), fmt.human_bytes(p["bytes"]), fmt.money(p["price_irr"]),
            "فعال" if p["enabled"] else "غیرفعال",
            Safe(f'<a class="btn btn-small btn-secondary" href="/admin/packages?edit={p["id"]}">ویرایش</a>'),
        ])
    content = render("admin/packages.html",
                     table=table(["نام", "حجم", "قیمت (ریال)", "وضعیت", ""], rows, "بسته‌ای تعریف نشده است."),
                     csrf=session.csrf_for(app.cfg, payload),
                     form_title="ویرایش بسته" if package else "بسته جدید",
                     edit_id=str(package["id"]) if package else "",
                     name=esc(package["name"]) if package else "",
                     gb=f"{package['bytes'] / 1024**3:.2f}" if package else "",
                     price=str(package["price_irr"]) if package else "",
                     sort=str(package["sort_order"]) if package else "0",
                     enabled_checked="checked" if not package or package["enabled"] else "")
    return _page(req, app, "بسته‌ها", content, "packages", payload, admin)


def packages_submit(req, app):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    name = normalize_text(req.get("name"))[:80]
    volume = users.gb_to_bytes(req.get("gb"))
    try:
        price = int(normalize_text(req.get("price")) or 0)
        sort_order = int(normalize_text(req.get("sort")) or 0)
        package_id = int(req.get("id") or 0) or None
    except ValueError:
        return pages.redirect_with("/admin/packages", "مقادیر وارد شده نامعتبر است.", ok=False, cfg=app.cfg)
    if not name or volume <= 0 or price < 0:
        return pages.redirect_with("/admin/packages", "نام، حجم و قیمت را درست وارد کنید.", ok=False, cfg=app.cfg)
    with db.transaction(conn):
        if package_id:
            conn.execute("""UPDATE packages SET name=?, bytes=?, price_irr=?, enabled=?, sort_order=?
                             WHERE id=?""",
                         (name, volume, price, 1 if req.get("enabled") == "1" else 0,
                          sort_order, package_id))
        else:
            conn.execute("""INSERT INTO packages (name, bytes, price_irr, enabled, sort_order)
                            VALUES (?, ?, ?, ?, ?)""",
                         (name, volume, price, 1 if req.get("enabled") == "1" else 0, sort_order))
        db.add_audit(conn, admin["username"], "package.save", name, {"id": package_id}, req.client_ip)
    return pages.redirect_with("/admin/packages", "بسته ذخیره شد.", cfg=app.cfg)


# -------------------------------------------------------------------- vouchers
def vouchers_page(req, app, created: list[str] | None = None):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    rows = []
    for v in db.q(conn, "SELECT * FROM vouchers ORDER BY id DESC LIMIT 300"):
        if v["kind"] == "gift":
            value = fmt.human_bytes(v["gift_bytes"])
        elif v["discount_percent"]:
            value = f'{fmt.fa_digits(v["discount_percent"])}٪'
        else:
            value = f'{fmt.money(v["discount_amount_irr"])} ریال'
        rows.append([
            Safe(f'<span class="code-chip">{esc(vouchers.display_code(v["code"]))}</span>'),
            "هدیه" if v["kind"] == "gift" else "تخفیف", value,
            esc(jalali.fa_jalali(v["expires_jalali"]) if v["expires_jalali"] else "-"),
            f'{fmt.fa_digits(v["used_count"])} / {fmt.fa_digits(v["max_uses"]) if v["max_uses"] else "∞"}',
            "فعال" if v["enabled"] else "غیرفعال",
            Safe(f'<form method="post" action="/admin/vouchers/{v["id"]}/toggle" class="inline">'
                 f'<input type="hidden" name="_csrf" value="{session.csrf_for(app.cfg, payload)}">'
                 f'<button class="btn btn-small btn-secondary" type="submit">'
                 f'{"غیرفعال کن" if v["enabled"] else "فعال کن"}</button></form>'),
        ])
    created_html = ""
    if created:
        chips = "".join(
            f'<button class="code-chip" type="button" data-copy="{esc(c)}">{esc(vouchers.display_code(c))}</button>'
            for c in created)
        created_html = (f'<div class="notice" style="margin-top:.8rem"><strong>کدهای ساخته‌شده:</strong>'
                        f'<div class="tag-list" style="margin-top:.4rem">{chips}</div></div>')
    content = render("admin/vouchers.html",
                     table=table(["کد", "نوع", "مقدار", "انقضا", "استفاده", "وضعیت", ""], rows,
                                 "کدی ساخته نشده است."),
                     csrf=session.csrf_for(app.cfg, payload), created=created_html)
    return _page(req, app, "کدها", content, "vouchers", payload, admin)


def vouchers_submit(req, app):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    kind = req.get("kind")
    if kind not in ("gift", "discount"):
        return pages.redirect_with("/admin/vouchers", "نوع کد نامعتبر است.", ok=False, cfg=app.cfg)
    try:
        count = max(1, min(500, int(normalize_text(req.get("count")) or 1)))
        gift_bytes = users.gb_to_bytes(req.get("gift_gb"))
        percent = int(normalize_text(req.get("percent")) or 0)
        amount = int(normalize_text(req.get("amount")) or 0)
        max_uses = int(normalize_text(req.get("max_uses")) or 0)
        per_user = int(normalize_text(req.get("per_user")) or 1)
    except ValueError:
        return pages.redirect_with("/admin/vouchers", "مقادیر نامعتبر است.", ok=False, cfg=app.cfg)
    expires = normalize_text(req.get("expires"))
    expires_jalali = jalali.format_jalali(expires) if jalali.is_valid_jalali(expires) else ""
    expires_at = None
    if expires_jalali:
        from datetime import datetime as _dt
        expires_at = _dt.fromtimestamp(jalali.jalali_to_epoch_end(expires_jalali),
                                       timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    elif expires:
        return pages.redirect_with("/admin/vouchers",
                                   "تاریخ انقضا را به صورت شمسی (YYYY-MM-DD) وارد کنید.", ok=False, cfg=app.cfg)
    if kind == "gift" and gift_bytes <= 0:
        return pages.redirect_with("/admin/vouchers", "حجم هدیه باید بیشتر از صفر باشد.", ok=False, cfg=app.cfg)
    if kind == "discount" and percent <= 0 and amount <= 0:
        return pages.redirect_with("/admin/vouchers", "درصد یا مبلغ تخفیف را وارد کنید.", ok=False, cfg=app.cfg)
    codes = vouchers.create(conn, kind=kind, count=count,
                            gift_bytes=gift_bytes if kind == "gift" else 0,
                            discount_percent=percent if kind == "discount" else 0,
                            discount_amount_irr=amount if kind == "discount" else 0,
                            expires_at=expires_at, expires_jalali=expires_jalali or None,
                             max_uses=max_uses, per_user_uses=per_user,
                            note=req.get("note", ""))
    with db.transaction(conn):
        db.add_audit(conn, admin["username"], "voucher.create", f"{len(codes)} codes",
                     {"kind": kind, "count": len(codes)}, req.client_ip)
    response = vouchers_page(req, app, created=codes)
    return response


def voucher_toggle(req, app, voucher_id: str):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    voucher = db.q1(conn, "SELECT enabled FROM vouchers WHERE id = ?", (int(voucher_id),))
    if voucher is None:
        return pages.redirect_with("/admin/vouchers", "کد پیدا نشد.", ok=False, cfg=app.cfg)
    vouchers.set_enabled(conn, int(voucher_id), not voucher["enabled"])
    with db.transaction(conn):
        db.add_audit(conn, admin["username"], "voucher.toggle", voucher_id,
                     {"enabled": not voucher["enabled"]}, req.client_ip)
    return pages.redirect_with("/admin/vouchers", "وضعیت کد تغییر کرد.", cfg=app.cfg)


def vouchers_export(req, app):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    data = vouchers.export_rows(conn)
    if req.query("fmt") == "csv":
        return web.file_response(write_csv(data), "vouchers.csv", "text/csv; charset=utf-8")
    return web.file_response(write_xlsx(data, "vouchers"), "vouchers.xlsx",
                             "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


# ---------------------------------------------------------------- transactions
def transactions_page(req, app):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    status = req.query("status")
    search = normalize_text(req.query("q"))[:80]
    where, args = [], []
    if status:
        where.append("status = ?")
        args.append(status)
    if search:
        where.append("(username LIKE ? OR ref_id LIKE ? OR authority LIKE ?)")
        args.extend([f"%{search}%"] * 3)
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    rows = db.q(conn, f"SELECT * FROM transactions {clause} ORDER BY id DESC LIMIT 300", args)
    total_paid = db.scalar(conn, "SELECT COALESCE(SUM(amount_irr),0) FROM transactions WHERE status='paid'")
    csrf = session.csrf_for(app.cfg, payload)
    data = []
    for t in rows:
        actions = ""
        if t["status"] in ("pending", "awaiting_payment") and t["authority"]:
            actions = (f'<form method="post" action="/admin/transactions/{t["id"]}/reverify" class="inline">'
                       f'<input type="hidden" name="_csrf" value="{csrf}">'
                       f'<button class="btn btn-small btn-secondary" type="submit">بررسی مجدد</button></form>')
        tone = {"paid": "ok", "failed": "err", "canceled": "err",
                "pending": "warn", "awaiting_payment": "warn", "duplicate": "warn"}.get(t["status"], "neutral")
        data.append([
            fmt.fa_date(t["created_at"]), esc(t["username"]), esc(t["package_name"]),
            fmt.human_bytes(t["bytes"]), Safe(f'<span class="num">{esc(fmt.money(t["amount_irr"]))}</span>'),
            Safe(f'<span class="badge badge-{tone}">{esc(fmt.status_fa(t["status"]))}</span>'),
            esc(t["ref_id"] or "-"), Safe(actions),
        ])
    content = render("admin/transactions.html",
                     statuses=options([("", "همه وضعیت‌ها"), ("paid", "پرداخت شده"),
                                       ("pending", "در انتظار"), ("awaiting_payment", "در انتظار پرداخت"),
                                       ("failed", "ناموفق"), ("canceled", "لغو شده"),
                                       ("duplicate", "تکراری")], status),
                     search=esc(search), total_paid=f'{fmt.money(total_paid)} ریال',
                     table=table(["تاریخ", "کاربر", "بسته", "حجم", "مبلغ", "وضعیت", "RefID", ""],
                                 data, "تراکنشی پیدا نشد."))
    return _page(req, app, "تراکنش‌ها", content, "transactions", payload, admin)


def transaction_reverify(req, app, tx_id: str):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    outcome = payments.recheck_stuck(conn, app.gateway, int(tx_id))
    with db.transaction(conn):
        db.add_audit(conn, admin["username"], "transaction.reverify", tx_id,
                     {"kind": outcome.kind}, req.client_ip)
    ok = outcome.kind in ("paid", "already")
    return pages.redirect_with("/admin/transactions", outcome.message, ok=ok, cfg=app.cfg)


# --------------------------------------------------------------------- tickets
def tickets_page(req, app):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    status = req.query("status")
    category = req.query("category")
    search = normalize_text(req.query("q"))[:80]
    rows, counts = tickets.list_tickets(conn, status, category, search)
    data = []
    for t in rows:
        tone = {"open": "warn", "in_progress": "ok", "closed": "neutral"}.get(t["status"], "neutral")
        data.append([
            f'<a href="/admin/tickets/{t["id"]}">#{t["id"]}</a>',
            esc(t["username"]), esc(t["subject"]),
            esc(tickets.CATEGORIES.get(t["category"], t["category"])),
            Safe(f'<span class="badge badge-{tone}">{esc(fmt.status_fa(t["status"]))}</span>'),
            fmt.fa_date(t["updated_at"]),
        ])
    content = render("admin/tickets.html",
                     statuses=options([("", "همه وضعیت‌ها")] +
                                      [(k, v) for k, v in tickets.STATUSES.items()], status),
                     categories=options([("", "همه دسته‌ها")] +
                                        [(k, v) for k, v in tickets.CATEGORIES.items()], category),
                     search=esc(search),
                     table=table(["#", "کاربر", "موضوع", "دسته", "وضعیت", "آخرین تغییر"], data,
                                 "پیامی پیدا نشد."))
    return _page(req, app, "پیام‌ها", content, "tickets", payload, admin)


def ticket_view(req, app, ticket_id: str):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    ticket, messages = tickets.get(conn, int(ticket_id))
    if ticket is None:
        return _page(req, app, "یافت نشد", render("error.html", status="404",
                                                  message="پیام پیدا نشد."), "tickets", payload, admin, 404)
    diag = ticket["diagnostics"] or "{}"
    try:
        pretty = json.dumps(json.loads(diag), ensure_ascii=False, indent=2)
    except ValueError:
        pretty = diag
    diagnostics = f'<pre class="log">{esc(pretty)}</pre>' if pretty.strip() not in ("{}", "") else ""
    content = render("admin/ticket.html",
                     subject=esc(ticket["subject"]),
                     status=esc(fmt.status_fa(ticket["status"])),
                     category=esc(tickets.CATEGORIES.get(ticket["category"], ticket["category"])),
                     username=esc(ticket["username"]),
                     created=fmt.fa_date(ticket["created_at"]),
                     anonymous='<span class="badge">ناشناس</span>' if ticket["anonymous"] else "",
                     diagnostics=diagnostics, messages=_thread(messages),
                     ticket_id=ticket["id"], csrf=session.csrf_for(app.cfg, payload),
                     statuses=options([(k, v) for k, v in tickets.STATUSES.items()], ticket["status"]))
    return _page(req, app, f"پیام #{ticket['id']}", content, "tickets", payload, admin)


def ticket_reply(req, app, ticket_id: str):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    status = req.get("status")
    try:
        tickets.add_message(conn, int(ticket_id), "admin", req.get("body"),
                            status=status if status in tickets.STATUSES else None)
    except ValueError as exc:
        return pages.redirect_with(f"/admin/tickets/{ticket_id}", str(exc), ok=False, cfg=app.cfg)
    with db.transaction(conn):
        db.add_audit(conn, admin["username"], "ticket.reply", ticket_id,
                     {"status": status}, req.client_ip)
    return pages.redirect_with(f"/admin/tickets/{ticket_id}", "پاسخ ارسال شد.", cfg=app.cfg)


# ----------------------------------------------------------------------- audit
def audit_page(req, app):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    rows = db.q(conn, "SELECT * FROM audit_log ORDER BY id DESC LIMIT 300")
    data = [[fmt.fa_date(r["created_at"]), esc(r["admin"]), esc(r["action"]),
             esc(r["target"]), esc((r["detail"] or "")[:120]), esc(r["ip"])] for r in rows]
    content = render("admin/audit.html",
                     table=table(["تاریخ", "مدیر", "عملیات", "هدف", "جزئیات", "IP"], data,
                                 "گزارشی ثبت نشده است."))
    return _page(req, app, "گزارش", content, "audit", payload, admin)


# ---------------------------------------------------------------------- backup
def _backup_files(app, csrf: str) -> str:
    parts = ["<ul>"]
    files = sorted(app.cfg.backup_dir.glob("radius-*.db"),
                   key=lambda p: p.stat().st_mtime if p.exists() else 0, reverse=True)
    if not files:
        parts.append('<li class="muted">پشتیبانی ساخته نشده است.</li>')
    for path in files[:14]:
        size = fmt.human_bytes(path.stat().st_size)
        parts.append(
            '<li><form method="post" action="/admin/backup/reauth" class="inline">'
            f'<input type="hidden" name="_csrf" value="{esc(csrf)}">'
            f'<input type="hidden" name="name" value="{esc(path.name)}">'
            '<input type="password" name="password" placeholder="رمز ادمین" '
            'required size="12" aria-label="رمز ادمین برای تأیید دانلود">'
            '<button class="btn btn-small" type="submit">تأیید و دانلود</button></form>'
            f' <span class="mono">{esc(path.name)}</span>'
            f' <small class="muted">({size})</small></li>')
    parts.append("</ul>")
    return "".join(parts)


def backup_page(req, app):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    csrf = session.csrf_for(app.cfg, payload)
    content = render("admin/backup.html",
                     csrf=csrf,
                     backup_dir=esc(str(app.cfg.backup_dir)),
                     last_backup=fmt.fa_date(db.setting(conn, "last_backup"), with_time=True),
                     files=Safe(_backup_files(app, csrf)),
                     prune_days=fmt.fa_digits(app.cfg.prune_days),
                     archive_days=fmt.fa_digits(app.cfg.archive_days),
                     backup_hours=fmt.fa_digits(round(app.cfg.backup_interval / 3600, 1)))
    return _page(req, app, "پشتیبان", content, "backup", payload, admin)


def backup_create(req, app):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    path = worker.backup_now(app.cfg, conn, kind="manual", created_by=admin["username"])
    with db.transaction(conn):
        db.add_audit(conn, admin["username"], "backup.create", path.name, None, req.client_ip)
    return pages.redirect_with("/admin/backup", f"پشتیبان {path.name} ساخته شد.", cfg=app.cfg)


# Fresh-password confirmation (backup download + restore) is throttled like
# login: a reserved attempt counts immediately, success refunds it.
REAUTH_LIMIT = 5
REAUTH_WINDOW = 300


def _reauth_buckets(req, admin):
    return [("reauth-ip", req.client_ip),
            ("reauth-admin", f"{req.client_ip}:{admin['username']}")]


def _reauth_reserve(app, req, admin) -> int:
    limits = [(b, k, REAUTH_LIMIT) for b, k in _reauth_buckets(req, admin)]
    return session.login_reserve(app.limiter, limits, REAUTH_WINDOW)


def _reauth_refund(app, req, admin) -> None:
    session.login_ok(app.limiter, _reauth_buckets(req, admin))


def backup_reauth(req, app):
    """Fresh admin password confirmation for a one-time, 5-minute download token."""
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    name = normalize_text(req.get("name"))
    if not re.fullmatch(r"radius-\d{8}-\d{6}(?:-\d+)?\.db", name):
        return web.html("فایل نامعتبر است.", 400)
    if not (app.cfg.backup_dir / name).is_file():
        return web.html("فایل پیدا نشد.", 404)
    wait = _reauth_reserve(app, req, admin)
    if wait:
        with db.transaction(conn):
            db.add_audit(conn, admin["username"], "backup.reauth.denied", name,
                         {"reason": "locked"}, req.client_ip, result="denied")
        return pages.redirect_with(
            "/admin/backup",
            f"تأیید رمز موقتاً قفل شده است. {fmt.fa_digits(wait)} ثانیه دیگر دوباره تلاش کنید.",
            ok=False, cfg=app.cfg)
    password = normalize_text(req.get("password"))
    if not verify_password(password, admin["password_hash"]):
        with db.transaction(conn):
            db.add_audit(conn, admin["username"], "backup.reauth.denied", name,
                         None, req.client_ip, result="denied")
        return pages.redirect_with("/admin/backup", "رمز ادمین درست نیست.", ok=False, cfg=app.cfg)
    _reauth_refund(app, req, admin)
    token = secrets.token_urlsafe(32)
    expires = (datetime.now(timezone.utc) + timedelta(seconds=app.cfg.reauth_ttl)).strftime(
        "%Y-%m-%d %H:%M:%S")
    sid_hash = hashlib.sha256(payload["sid"].encode("utf-8")).hexdigest()
    with db.transaction(conn):
        conn.execute(
            """INSERT INTO admin_reauth_tokens
               (token_hash, admin_id, session_sid_hash, ip, expires_at)
               VALUES (?, ?, ?, ?, ?)""",
            (hashlib.sha256(token.encode("utf-8")).hexdigest(), admin["id"],
             sid_hash, req.client_ip, expires))
        db.add_audit(conn, admin["username"], "backup.reauth.ok", name, None, req.client_ip)
    return web.redirect(f"/admin/backup/download/{quote(name)}?token={quote(token)}", 303)


def backup_download(req, app, name: str):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    if not re.fullmatch(r"radius-\d{8}-\d{6}(?:-\d+)?\.db", name):
        return web.html("فایل نامعتبر است.", 400)
    path = app.cfg.backup_dir / name
    if not path.is_file():
        return web.html("فایل پیدا نشد.", 404)
    token = req.query("token", "")
    row = None
    if token:
        row = db.q1(conn, "SELECT * FROM admin_reauth_tokens WHERE token_hash = ?",
                    (hashlib.sha256(token.encode("utf-8")).hexdigest(),))
    sid_hash = hashlib.sha256(payload.get("sid", "").encode("utf-8")).hexdigest()
    valid = bool(row and row["used_at"] is None and row["expires_at"] > db.utc_now()
                 and row["admin_id"] == admin["id"]
                 and row["session_sid_hash"] == sid_hash)
    if not valid:
        with db.transaction(conn):
            db.add_audit(conn, admin["username"], "backup.download", name,
                         {"reason": "missing-or-invalid-reauth"}, req.client_ip,
                         result="denied")
        return web.html("برای دانلود باید رمز ادمین را دوباره تأیید کنید.", 403)
    with db.transaction(conn):
        conn.execute("UPDATE admin_reauth_tokens SET used_at = datetime('now') "
                     "WHERE token_hash = ?", (row["token_hash"],))
        db.add_audit(conn, admin["username"], "backup.download", name,
                     {"size": path.stat().st_size}, req.client_ip)
    return web.file_path_response(path, name, "application/x-sqlite3")


def backup_restore(req, app):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    upload = req.file("file")
    if upload is None or not upload.data:
        return pages.redirect_with("/admin/backup", "فایلی انتخاب نشد.", ok=False, cfg=app.cfg)
    if len(upload.data) > app.cfg.restore_max_upload_bytes:
        return pages.redirect_with("/admin/backup", "حجم فایل بیش از حد مجاز است.", ok=False, cfg=app.cfg)
    # Restore replaces the entire database, so it requires the same fresh
    # password confirmation as downloading a backup (a stolen admin session
    # alone must not be enough to plant a crafted database).
    wait = _reauth_reserve(app, req, admin)
    if wait:
        with db.transaction(conn):
            db.add_audit(conn, admin["username"], "backup.restore.denied", "",
                         {"reason": "locked"}, req.client_ip, result="denied")
        return pages.redirect_with(
            "/admin/backup",
            f"تأیید رمز موقتاً قفل شده است. {fmt.fa_digits(wait)} ثانیه دیگر دوباره تلاش کنید.",
            ok=False, cfg=app.cfg)
    if not verify_password(normalize_text(req.get("password")), admin["password_hash"]):
        with db.transaction(conn):
            db.add_audit(conn, admin["username"], "backup.restore.denied", "",
                         {"reason": "bad-password"}, req.client_ip, result="denied")
        return pages.redirect_with("/admin/backup", "رمز ادمین درست نیست؛ بازیابی انجام نشد.",
                                   ok=False, cfg=app.cfg)
    _reauth_refund(app, req, admin)
    with db.transaction(conn):
        db.add_audit(conn, admin["username"], "backup.restore.reauth.ok", "",
                     None, req.client_ip)
    problem = worker.restore_from_bytes(conn, upload.data, app.cfg,
                                        admin["username"], req.client_ip)
    if problem:
        return pages.redirect_with("/admin/backup", problem, ok=False, cfg=app.cfg)
    return pages.redirect_with("/admin/backup", "بازیابی انجام شد.", cfg=app.cfg)


def router_page(req, app):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    portal_host = urlparse(app.cfg.public_base_url).hostname or "-"
    content = render("admin/router.html",
                     csrf=session.csrf_for(app.cfg, payload),
                     nas_ip=esc(app.cfg.nas_ip),
                     coa_port=fmt.fa_digits(app.cfg.coa_port),
                     portal_host=esc(portal_host),
                     nas_cidr=esc(app.cfg.nas_client_cidr or "تنظیم نشده است"),
                     require_ma="بله" if app.cfg.require_ma else "خیر")
    return _page(req, app, "اتصال روتر", content, "router", payload, admin)


def router_script(req, app):
    """Download the generated RouterOS import script (fresh password required,
    because the script contains the RADIUS shared secret)."""
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    wait = _reauth_reserve(app, req, admin)
    if wait:
        with db.transaction(conn):
            db.add_audit(conn, admin["username"], "router.script.denied", "",
                         {"reason": "locked"}, req.client_ip, result="denied")
        return pages.redirect_with(
            "/admin/router",
            f"تأیید رمز موقتاً قفل شده است. {fmt.fa_digits(wait)} ثانیه دیگر دوباره تلاش کنید.",
            ok=False, cfg=app.cfg)
    if not verify_password(normalize_text(req.get("password")), admin["password_hash"]):
        with db.transaction(conn):
            db.add_audit(conn, admin["username"], "router.script.denied", "",
                         {"reason": "bad-password"}, req.client_ip, result="denied")
        return pages.redirect_with("/admin/router", "رمز ادمین درست نیست؛ اسکریپت دانلود نشد.",
                                   ok=False, cfg=app.cfg)
    _reauth_refund(app, req, admin)
    with db.transaction(conn):
        db.add_audit(conn, admin["username"], "router.script.download", "",
                     None, req.client_ip)
    script = routeros.build_routeros_script(app.cfg)
    return web.file_response(script.encode("utf-8"), "routeros-miniradius.rsc",
                             "text/plain; charset=utf-8")


# ------------------------------------------------------------------- settings
def settings_page(req, app):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    values = emergency.settings_snapshot(conn, app.cfg)
    content = render(
        "admin/settings.html",
        csrf=session.csrf_for(app.cfg, payload),
        seconds=fmt.fa_digits(values["emergency_seconds"]),
        megabytes=fmt.fa_digits(round(values["emergency_bytes"] / 1024**2)),
        rate=esc(values["emergency_rate_limit"]),
        daily=fmt.fa_digits(values["emergency_daily_limit"]),
        max_seconds=fmt.fa_digits(300),
        max_mb=fmt.fa_digits(1024),
        max_daily=fmt.fa_digits(10))
    return _page(req, app, "تنظیمات دسترسی موقت", content, "settings", payload, admin)


def settings_submit(req, app):
    conn = app.conn
    payload, admin = session.require_admin(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    try:
        seconds = max(1, min(300, int(normalize_text(req.get("seconds")))))
        megabytes = max(1, min(1024, int(normalize_text(req.get("megabytes")))))
        daily = max(0, min(10, int(normalize_text(req.get("daily")))))
    except ValueError:
        return pages.redirect_with("/admin/settings", "مقادیر عددی نامعتبر است.", ok=False, cfg=app.cfg)
    rate = normalize_text(req.get("rate"))
    if not radius.valid_rate_limit(rate):
        return pages.redirect_with("/admin/settings", "محدودیت سرعت نامعتبر است.", ok=False, cfg=app.cfg)
    with db.transaction(conn):
        for key, value in (("emergency_seconds", seconds),
                           ("emergency_bytes", megabytes * 1024**2),
                           ("emergency_rate_limit", rate),
                           ("emergency_daily_limit", daily)):
            db.set_setting(conn, key, str(value))
        db.add_audit(conn, admin["username"], "settings.emergency", "emergency",
                     {"seconds": seconds, "megabytes": megabytes,
                      "rate": rate, "daily": daily}, req.client_ip)
    return pages.redirect_with("/admin/settings", "تنظیمات ذخیره شد.", cfg=app.cfg)
