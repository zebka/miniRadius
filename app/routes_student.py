"""Student portal routes (``/``)."""

from __future__ import annotations

import hmac
import logging

from . import db, emergency, fmt, pages, payments, session, tickets, vouchers, web
from .render import Safe, esc, options, render, table
from .security import (normalize_code, normalize_text, password_problem,
                       safe_next)

log = logging.getLogger("miniradius.student")


def build_router() -> web.Router:
    router = web.Router()
    router.add("GET", r"/", dashboard)
    router.add("GET", r"/login", login_form)
    router.add("POST", r"/login", login_submit)
    router.add("POST", r"/logout", logout)
    router.add("GET", r"/history", history)
    router.add("GET", r"/buy", buy_form)
    router.add("POST", r"/buy", buy_submit)
    router.add("GET", r"/payment/callback", payment_callback)
    router.add("GET", r"/redeem", redeem_form)
    router.add("POST", r"/redeem", redeem_submit)
    router.add("GET", r"/password", password_form)
    router.add("POST", r"/password", password_submit)
    router.add("POST", r"/kick", kick)
    router.add("POST", r"/emergency", emergency_grant)
    router.add("GET", r"/tickets", ticket_list)
    router.add("GET", r"/tickets/new", ticket_new_form)
    router.add("POST", r"/tickets/new", ticket_new_submit)
    router.add("GET", r"/tickets/(?P<ticket_id>\d+)", ticket_view)
    router.add("POST", r"/tickets/(?P<ticket_id>\d+)", ticket_reply)
    router.add("GET", r"/healthz", healthz)
    return router


# --------------------------------------------------------------------- helpers
def _login_page(req, error: str = "", username: str = "",
                status: int = 200, retry_after: int = 0) -> web.Response:
    body = render("login.html",
                  heading="ورود به سامانه اینترنت",
                  intro="برای مشاهده حجم باقی‌مانده و مدیریت حساب، با نام کاربری و رمز Hotspot وارد شوید.",
                  action="/login",
                  next=esc(safe_next(req.query("next"), "/")),
                  hint="اعداد فارسی/عربی به‌طور خودکار به عدد لاتین تبدیل می‌شوند.",
                  username=esc(username))
    flash = f'<div class="flash flash-err">{esc(error)}</div>' if error else ""
    resp = web.html(pages.layout("ورود", body, flash=flash), status)
    if retry_after:
        resp.headers.append(("Retry-After", str(int(retry_after))))
    return resp


def _tx_table(rows) -> Safe:
    data = []
    for t in rows:
        tone = {"paid": "ok", "failed": "err", "canceled": "err",
                "pending": "warn", "awaiting_payment": "warn",
                "duplicate": "warn"}.get(t["status"], "neutral")
        data.append([
            fmt.fa_date(t["created_at"]),
            t["package_name"],
            fmt.human_bytes(t["bytes"]),
            Safe(f'<span class="num">{esc(fmt.money_label(t["amount_irr"]))}</span>'),
            Safe(f'<span class="badge badge-{tone}">{esc(fmt.status_fa(t["status"]))}</span>'),
            t["ref_id"] or "-",
        ])
    return table(["تاریخ", "بسته", "حجم", "مبلغ", "وضعیت", "کد پیگیری"], data,
                 "تراکنشی ثبت نشده است.")


def _session_history(conn, username: str, limit: int = 30) -> Safe:
    rows = db.q(
        conn,
        """SELECT acctsessionid, framedipaddress, callingstationid, acctstarttime,
                  acctstoptime, acctsessiontime,
                  (COALESCE(acctinputgigawords,0)*4294967296 + COALESCE(acctinputoctets,0)
                   + COALESCE(acctoutputgigawords,0)*4294967296 + COALESCE(acctoutputoctets,0)) AS bytes
             FROM radacct WHERE username = ?
            ORDER BY radacctid DESC LIMIT ?""", (username, limit))
    data = []
    for s in rows:
        data.append([
            fmt.fa_date(s["acctstarttime"]),
            fmt.fa_date(s["acctstoptime"]) if s["acctstoptime"] else Safe('<span class="badge badge-ok">فعال</span>'),
            s["framedipaddress"] or "-",
            fmt.human_bytes(s["bytes"]),
            fmt.fa_digits(f'{int(s["acctsessiontime"] or 0) // 60}') + " دقیقه",
        ])
    return table(["شروع", "پایان", "IP", "مصرف", "مدت"], data, "نشستی ثبت نشده است.")


# -------------------------------------------------------------------- dashboard
def dashboard(req, app):
    conn = app.conn
    payload, sub = session.require_student(app.cfg, req, conn)
    sessions = db.open_sessions(conn, sub["username"])
    recent = db.q(conn, "SELECT * FROM transactions WHERE username = ? ORDER BY id DESC LIMIT 5",
                  (sub["username"],))
    must_change = ""
    if sub["must_change_password"]:
        must_change = ('<div class="notice notice-warn">رمز شما هنوز تغییر نکرده است. '
                       '<a href="/password">همین حالا رمز را تغییر دهید</a>.</div>')
    emergency_panel = ""
    if sub["enabled"] and int(sub["remaining_bytes"]) <= 0:
        limits = emergency.settings_snapshot(conn, app.cfg)
        csrf = session.csrf_for(app.cfg, payload)
        seconds = fmt.fa_digits(emergency.seconds_left(sub))
        megabytes = fmt.fa_digits(round(limits["emergency_bytes"] / 1024**2))
        days = fmt.fa_digits(limits["emergency_daily_limit"])
        used_today = fmt.fa_digits(sub["emergency_count_today"] or 0)
        if emergency.active(sub):
            panel = (
                '<h2>دسترسی موقت پرداخت فعال</h2>'
                f'<p class="muted">{seconds} ثانیه و '
                f'{fmt.human_bytes(emergency.remaining_bytes(sub))} باقی مانده است. '
                'پس از پرداخت، اتصال شما با سرعت کامل و حجم خریداری‌شده راهاندازی میشود.</p>'
                '<div class="row"><a class="btn" href="/buy">پرداخت و خرید حجم</a>'
                '<a class="btn btn-secondary" href="/tickets/new">راهنمایی پرداخت</a></div>')
        else:
            panel = (
                '<h2>حجم شما تمام شده است</h2>'
                '<p class="muted">برای پرداخت میتوانید از گوشی و اینترنت همراه خود استفاده کنید، '
                f'یا {megabytes} مگابایت / {seconds} ثانیه دسترسی موقت به همین پورتال بگیرید '
                f'(تا {days} بار در روز شمسی؛ امروز {used_today} بار استفاده شده است).</p>'
                '<div class="row"><a class="btn" href="/buy">پرداخت با گوشی / داده همراه</a>'
                '<form method="post" action="/emergency" class="inline">'
                f'<input type="hidden" name="_csrf" value="{esc(csrf)}">'
                '<button class="btn btn-secondary" type="submit">'
                'دریافت دسترسی موقت پرداخت (۵ دقیقه / ۲۵ مگابایت)</button></form></div>')
        emergency_panel = render("student/emergency.html", panel=Safe(panel))
    content = render(
        "student/dashboard.html",
        usage=pages.usage_card(sub),
        must_change=must_change,
        emergency=Safe(emergency_panel),
        sessions=pages.session_rows(sessions, session.csrf_for(app.cfg, payload)),
        username=esc(sub["username"]),
        status_text=esc("فعال" if sub["enabled"] else "غیرفعال"),
        updated=fmt.fa_date(db.utc_now()),
        recent=_tx_table(recent),
    )
    return web.html(pages.layout("خانه", content,
                                 nav=pages.student_nav(sub, session.csrf_for(app.cfg, payload), "home"),
                                 flash=pages.flash_from(req, app.cfg)))


def healthz(req, app):
    """Liveness + readiness: DB readable, worker ticking, backup not stale.

    A plain ``SELECT 1`` stayed green while the enforcement worker was
    wedged (no CoA kicks, no payment reconciliation, no backups), so the
    container reported healthy while over-quota users stayed online. The
    worker stamps ``worker_status.last_tick`` every tick; twice the backup
    interval without a backup is likewise reported unhealthy.
    """
    conn = app.conn
    cfg = app.cfg
    checks: dict = {"service": "miniradius"}
    ok = True
    try:
        conn.execute("SELECT 1 FROM worker_status LIMIT 1").fetchone()
        checks["db"] = True
    except Exception:
        checks["db"] = False
        ok = False

    try:
        tick = db.q1(conn, "SELECT last_tick FROM worker_status WHERE name = 'kicker'")
        parsed = fmt.parse_dt(tick["last_tick"]) if tick is not None else None
        if parsed is None:
            checks["worker"] = "no-tick-yet"
            ok = False
        else:
            from datetime import datetime, timezone

            age = (datetime.now(timezone.utc) - parsed).total_seconds()
            checks["worker_age_seconds"] = int(age)
            if age > max(120, cfg.worker_interval * 4):
                checks["worker"] = "stale"
                ok = False
            else:
                checks["worker"] = "ok"
    except Exception:
        checks["worker"] = "error"
        ok = False

    try:
        last_backup = db.setting(conn, "last_backup", "")
        parsed_backup = fmt.parse_dt(last_backup) if last_backup else None
        if parsed_backup is not None and cfg.backup_interval > 0:
            from datetime import datetime, timezone

            age = (datetime.now(timezone.utc) - parsed_backup).total_seconds()
            checks["backup_age_seconds"] = int(age)
            if age > cfg.backup_interval * 2:
                checks["backup"] = "stale"
                ok = False
            else:
                checks["backup"] = "ok"
        else:
            checks["backup"] = "none-yet"
    except Exception:
        checks["backup"] = "error"
        ok = False

    checks["ok"] = ok
    return web.json_response(checks, 200 if ok else 503)


# ------------------------------------------------------------------------ login
def login_form(req, app):
    if session.current_student(app.cfg, req, app.conn)[1] is not None:
        return web.redirect("/", 303)
    return _login_page(req)


def login_submit(req, app):
    conn = app.conn
    username = normalize_text(req.get("username")).lower()
    password = normalize_text(req.get("password"))
    # Atomic reservation across buckets: per-IP, per-(IP,user), and a global
    # per-account cap (4x) so rotating IPs cannot guess one account forever.
    # On success only this attempt's own IP reservation is refunded (other
    # failures from a shared NAT egress keep counting); the per-user and
    # per-account buckets reset.
    uname_key = username[:64]
    buckets = [("login-ip", req.client_ip), ("login-user", f"{req.client_ip}:{uname_key}"),
               ("login-account", uname_key)]
    bucket_limits = [(b, k, app.cfg.login_limit) for b, k in buckets[:2]]
    bucket_limits.append((buckets[2][0], buckets[2][1], app.cfg.login_limit * 4))
    wait = session.login_reserve(app.limiter, bucket_limits, app.cfg.login_window)
    if wait:
        log.warning("student login locked user=%s ip=%s wait=%ss", username, req.client_ip, wait)
        return _login_page(
            req,
            "ورود موقتاً قفل شده است، چون تلاش‌های ناموفق بیش از حد مجاز بوده است. "
            f"{fmt.fa_digits(wait)} ثانیه دیگر دوباره امتحان کنید؛ تا آن زمان حتی رمز درست هم پذیرفته نمی‌شود.",
            username, status=429, retry_after=wait)
    sub = db.get_subscriber(conn, username)
    stored = db.password_hash(conn, username) if username else None
    if sub is not None and stored is not None and hmac.compare_digest(stored, password):
        session.login_release(app.limiter, buckets[:1])
        session.login_ok(app.limiter, buckets[1:])
        resp = web.redirect(safe_next(req.get("next") or req.query("next"), "/"), 303)
        session.issue(app.cfg, req, resp, "student", username, stored, app.cfg.session_ttl)
        log.info("student login ok user=%s ip=%s", username, req.client_ip)
        return resp
    # The reservation itself is the recorded failure; nothing more to add.
    left = session.login_left_limits(app.limiter, bucket_limits, app.cfg.login_window)
    hint = f" {fmt.fa_digits(left)} تلاش دیگر باقی مانده است." if left <= 2 else ""
    log.info("student login failed user=%s ip=%s left=%s", username, req.client_ip, left)
    return _login_page(req, "نام کاربری یا رمز عبور درست نیست." + hint, username)


def logout(req, app):
    payload = session.read(app.cfg, req, "student")
    if payload:
        session.check_csrf(app.cfg, req, payload)
    resp = web.redirect("/login", 303)
    session.clear(req, resp, "student")
    return resp


# ---------------------------------------------------------------------- history
def history(req, app):
    conn = app.conn
    payload, sub = session.require_student(app.cfg, req, conn)
    payments_rows = db.q(conn, "SELECT * FROM transactions WHERE username = ? ORDER BY id DESC LIMIT 100",
                         (sub["username"],))
    gift_rows = db.q(
        conn,
        """SELECT v.code, v.gift_bytes, r.created_at FROM voucher_redemptions r
             JOIN vouchers v ON v.id = r.voucher_id
            WHERE r.username = ? ORDER BY r.id DESC LIMIT 100""", (sub["username"],))
    gifts = []
    for g in gift_rows:
        gifts.append([fmt.fa_date(g["created_at"]), vouchers.display_code(g["code"]),
                      fmt.human_bytes(g["gift_bytes"])])
    content = render("student/history.html",
                     sessions=_session_history(conn, sub["username"]),
                     payments=_tx_table(payments_rows),
                     gifts=table(["تاریخ", "کد", "حجم"], gifts, "کد هدیه‌ای ثبت نشده است."))
    return web.html(pages.layout("تاریخچه", content,
                                 nav=pages.student_nav(sub, session.csrf_for(app.cfg, payload), "history"),
                                 flash=pages.flash_from(req, app.cfg)))


# -------------------------------------------------------------------------- buy
def _package_options(packages) -> Safe:
    if not packages:
        return Safe('<p class="empty">در حال حاضر بسته‌ای برای فروش فعال نیست.</p>')
    parts = []
    for p in packages:
        parts.append(
            f'<label class="package-option">'
            f'<input type="radio" name="package" value="{p["id"]}" required>'
            f'<span class="grow"><strong>{esc(p["name"])}</strong><br>'
            f'<small class="muted">{fmt.human_bytes(p["bytes"])}</small></span>'
            f'<span class="price">{esc(fmt.money_label(p["price_irr"]))}</span></label>')
    return Safe("".join(parts))


def buy_form(req, app, error: str = ""):
    conn = app.conn
    payload, sub = session.require_student(app.cfg, req, conn)
    packages = payments.list_packages(conn)
    note = ""
    if not sub["enabled"]:
        note = ('<div class="notice notice-warn">حساب شما غیرفعال است؛ '
                'پس از خرید، حساب دوباره فعال می‌شود.</div>')
    elif int(sub["remaining_bytes"]) <= 0:
        note = ('<div class="notice notice-warn">حجم شما تمام شده است. '
                'پس از پرداخت، حجم اضافه بلافاصله فعال می‌شود.</div>')
    content = render("student/buy.html", csrf=session.csrf_for(app.cfg, payload),
                     packages=_package_options(packages), balance_note=note)
    flash = pages.flash_from(req, app.cfg)
    if error:
        flash += f'<div class="flash flash-err">{esc(error)}</div>'
    return web.html(pages.layout("خرید حجم", content,
                                 nav=pages.student_nav(sub, session.csrf_for(app.cfg, payload), "buy"),
                                 flash=flash))


def buy_submit(req, app):
    conn = app.conn
    payload, sub = session.require_student(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    session.throttle(app.cfg, app.limiter, "checkout", sub["username"],
                     app.cfg.checkout_limit, app.cfg.checkout_window)
    try:
        package_id = int(req.get("package"))
    except ValueError:
        return buy_form(req, app, "بسته انتخابی نامعتبر است.")
    code = normalize_code(req.get("code"))

    checkout = payments.prepare_checkout(conn, sub["username"], package_id, code, req.client_ip)
    if not checkout.ok:
        return buy_form(req, app, checkout.message)
    if checkout.free:
        return pages.redirect_with("/", "حجم به حساب شما اضافه شد.", cfg=app.cfg)

    description = f"خرید {fmt.gb(checkout.bytes)}GB حجم اضافه - {sub['username']}"
    pr = app.gateway.request(checkout.amount_irr, description, app.cfg.gateway_callback())
    if not pr.ok or not pr.authority:
        payments.mark_failed(conn, checkout.transaction_id, pr.message or "gateway error")
        log.warning("gateway request failed for %s: %s", sub["username"], pr.message)
        return buy_form(req, app, "ارتباط با درگاه پرداخت برقرار نشد. لطفاً دوباره تلاش کنید.")
    if not payments.attach_authority(conn, checkout.transaction_id, pr.authority):
        log.error("could not attach authority for txn %s", checkout.transaction_id)
        return buy_form(req, app, "خطا در ثبت تراکنش پرداخت؛ لطفاً دوباره تلاش کنید.")
    return web.redirect(pr.url, 303)


# --------------------------------------------------------------------- callback
def payment_callback(req, app):
    conn = app.conn
    authority = normalize_text(req.query("Authority") or req.query("authority"))
    status = (req.query("Status") or req.query("status") or "OK").upper()
    if not authority:
        return pages.redirect_with("/buy", "بازگشت از درگاه نامعتبر بود.", ok=False, cfg=app.cfg)
    outcome = payments.verify_and_credit(conn, app.gateway, authority, status)
    log.info("payment callback authority=%s kind=%s", authority, outcome.kind)
    if outcome.kind == "paid":
        return pages.redirect_with("/history", "پرداخت تأیید شد و حجم اضافه فعال شد.", ok=True, cfg=app.cfg)
    if outcome.kind == "already":
        return pages.redirect_with("/history", "این پرداخت قبلاً تأیید شده است.", ok=True, cfg=app.cfg)
    if outcome.kind == "pending":
        return pages.redirect_with("/buy", outcome.message or "پرداخت هنوز تأیید نشده است.", ok=False, cfg=app.cfg)
    if outcome.kind == "duplicate":
        return pages.redirect_with("/history", outcome.message, ok=False, cfg=app.cfg)
    if outcome.kind == "canceled":
        return pages.redirect_with("/buy", "پرداخت لغو شد.", ok=False, cfg=app.cfg)
    if outcome.kind == "not_found":
        return pages.redirect_with("/buy", "تراکنش یافت نشد.", ok=False, cfg=app.cfg)
    return pages.redirect_with("/buy", outcome.message or "پرداخت ناموفق بود.", ok=False, cfg=app.cfg)


# ----------------------------------------------------------------------- redeem
def redeem_form(req, app, error: str = ""):
    conn = app.conn
    payload, sub = session.require_student(app.cfg, req, conn)
    rows = db.q(
        conn,
        """SELECT v.code, v.gift_bytes, r.created_at FROM voucher_redemptions r
             JOIN vouchers v ON v.id = r.voucher_id
            WHERE r.username = ? ORDER BY r.id DESC LIMIT 50""", (sub["username"],))
    data = [[fmt.fa_date(r["created_at"]), vouchers.display_code(r["code"]),
             fmt.human_bytes(r["gift_bytes"])] for r in rows]
    content = render("student/redeem.html", csrf=session.csrf_for(app.cfg, payload),
                     redeemed=table(["تاریخ", "کد", "حجم"], data, "هنوز کدی ثبت نکرده‌اید."))
    flash = pages.flash_from(req, app.cfg)
    if error:
        flash += f'<div class="flash flash-err">{esc(error)}</div>'
    return web.html(pages.layout("کد هدیه", content,
                                 nav=pages.student_nav(sub, session.csrf_for(app.cfg, payload), "redeem"),
                                 flash=flash))


def redeem_submit(req, app):
    conn = app.conn
    payload, sub = session.require_student(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    session.throttle(app.cfg, app.limiter, "redeem", sub["username"], 10, 600)
    result = vouchers.redeem_gift(conn, sub["username"], req.get("code"))
    if not result.ok:
        return redeem_form(req, app, result.message)
    return pages.redirect_with("/redeem", f"{result.message} ({fmt.human_bytes(result.bytes_added)})", cfg=app.cfg)


# --------------------------------------------------------------------- password
def password_form(req, app):
    conn = app.conn
    payload, sub = session.require_student(app.cfg, req, conn)
    notice = ""
    if sub["must_change_password"]:
        notice = '<div class="notice notice-warn">برای امنیت حساب، رمز خود را تغییر دهید.</div>'
    content = render("student/password.html", csrf=session.csrf_for(app.cfg, payload),
                     notice=notice)
    return web.html(pages.layout("تغییر رمز", content,
                                 nav=pages.student_nav(sub, session.csrf_for(app.cfg, payload), "password"),
                                 flash=pages.flash_from(req, app.cfg)))


def password_submit(req, app):
    conn = app.conn
    payload, sub = session.require_student(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    session.throttle(app.cfg, app.limiter, "password", sub["username"], 5, 900)
    current = normalize_text(req.get("current"))
    new = normalize_text(req.get("new"))
    repeat = normalize_text(req.get("repeat"))
    stored = db.password_hash(conn, sub["username"])
    error = ""
    if not stored or not hmac.compare_digest(stored, current):
        error = "رمز فعلی درست نیست."
    elif new != repeat:
        error = "رمز جدید و تکرار آن یکسان نیستند."
    elif new == current:
        error = "رمز جدید باید با رمز فعلی متفاوت باشد."
    else:
        error = password_problem(new, sub["username"]) or ""
    if error:
        content = render("student/password.html", csrf=session.csrf_for(app.cfg, payload),
                         notice=f'<div class="flash flash-err">{esc(error)}</div>')
        return web.html(pages.layout("تغییر رمز", content,
                                     nav=pages.student_nav(sub, session.csrf_for(app.cfg, payload), "password")), 400)
    with db.transaction(conn):
        db.set_password(conn, sub["username"], new)
        conn.execute("UPDATE subscribers SET must_change_password = 0, updated_at = datetime('now') WHERE username = ?",
                     (sub["username"],))
    log.info("password changed user=%s ip=%s", sub["username"], req.client_ip)
    resp = pages.redirect_with("/login", "رمز تغییر کرد. لطفاً با رمز جدید وارد شوید.", cfg=app.cfg)
    session.clear(req, resp, "student")
    return resp


# ------------------------------------------------------------------------- kick
def kick(req, app):
    conn = app.conn
    payload, sub = session.require_student(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    sid = normalize_text(req.get("session"))
    owned = {s["acctsessionid"] for s in db.open_sessions(conn, sub["username"])}
    if sid and sid in owned:
        db.enqueue_kick(conn, sub["username"], reason="user", acctsessionid=sid)
        return pages.redirect_with("/", "درخواست قطع اتصال ثبت شد.", cfg=app.cfg)
    return pages.redirect_with("/", "نشست فعال پیدا نشد.", ok=False, cfg=app.cfg)


# ------------------------------------------------------------------- emergency
def emergency_grant(req, app):
    conn = app.conn
    payload, sub = session.require_student(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    ok, message = emergency.grant(conn, sub["username"], app.cfg)
    return pages.redirect_with("/", message, ok=ok, cfg=app.cfg)


# ---------------------------------------------------------------------- tickets
def ticket_list(req, app):
    conn = app.conn
    payload, sub = session.require_student(app.cfg, req, conn)
    rows = tickets.list_for_user(conn, sub["username"])
    data = []
    for t in rows:
        tone = {"open": "warn", "in_progress": "ok", "closed": "neutral"}.get(t["status"], "neutral")
        data.append([
            f'<a href="/tickets/{t["id"]}">#{t["id"]}</a>',
            esc(t["subject"]),
            esc(tickets.CATEGORIES.get(t["category"], t["category"])),
            Safe(f'<span class="badge badge-{tone}">{esc(fmt.status_fa(t["status"]))}</span>'),
            fmt.fa_date(t["updated_at"]),
        ])
    content = render("student/tickets.html",
                     tickets=table(["#", "موضوع", "دسته", "وضعیت", "آخرین به‌روزرسانی"], data,
                                   "هنوز پیامی ارسال نکرده‌اید."))
    return web.html(pages.layout("پیام‌ها", content,
                                 nav=pages.student_nav(sub, session.csrf_for(app.cfg, payload), "tickets"),
                                 flash=pages.flash_from(req, app.cfg)))


def ticket_new_form(req, app):
    conn = app.conn
    payload, sub = session.require_student(app.cfg, req, conn)
    cat_options = options([(key, label) for key, label in tickets.CATEGORIES.items()])
    content = render("student/ticket_new.html", csrf=session.csrf_for(app.cfg, payload),
                     categories=cat_options)
    return web.html(pages.layout("پیام جدید", content,
                                 nav=pages.student_nav(sub, session.csrf_for(app.cfg, payload), "tickets")))


def ticket_new_submit(req, app):
    conn = app.conn
    payload, sub = session.require_student(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    session.throttle(app.cfg, app.limiter, "ticket", sub["username"], 5, 3600)
    result = tickets.create(conn, sub["username"], normalize_text(req.get("category")),
                            req.get("subject"), req.get("body"),
                            anonymous=req.get("anonymous") == "1")
    if not result.ok:
        return web.html(pages.layout("پیام جدید", render(
            "student/ticket_new.html", csrf=session.csrf_for(app.cfg, payload),
            categories=options([(k, v) for k, v in tickets.CATEGORIES.items()])),
            nav=pages.student_nav(sub, session.csrf_for(app.cfg, payload), "tickets"),
            flash=f'<div class="flash flash-err">{esc(result.message)}</div>'), 400)
    return pages.redirect_with(f"/tickets/{result.ticket_id}", "پیام شما ثبت شد.", cfg=app.cfg)


def _thread(messages) -> Safe:
    parts = []
    for m in messages:
        author = "مدیریت" if m["author"] == "admin" else "شما"
        cls = "admin" if m["author"] == "admin" else ""
        parts.append(f'<div class="message {cls}"><div class="meta">{author} · '
                     f'{fmt.fa_date(m["created_at"])}</div>{esc(m["body"]).replace(chr(10), "<br>")}</div>')
    return Safe('<div class="messages">' + "".join(parts) + "</div>")


def ticket_view(req, app, ticket_id: str):
    conn = app.conn
    payload, sub = session.require_student(app.cfg, req, conn)
    ticket, messages = tickets.get(conn, int(ticket_id))
    if ticket is None or ticket["username"] != sub["username"]:
        return web.html(pages.layout("یافت نشد", render(
            "error.html", status="404", message="این پیام برای شما وجود ندارد.")), 404)
    diag = tickets.diagnostics_text(ticket)
    reply = ""
    if ticket["status"] != "closed":
        reply = render("student/reply_form.html", csrf=session.csrf_for(app.cfg, payload),
                       action=f"/tickets/{ticket['id']}")
    content = render("student/ticket.html",
                     subject=esc(ticket["subject"]),
                     status=esc(fmt.status_fa(ticket["status"])),
                     category=esc(tickets.CATEGORIES.get(ticket["category"], ticket["category"])),
                     created=fmt.fa_date(ticket["created_at"]),
                     diagnostics=f'<p class="hint">{esc(diag)}</p>' if diag else "",
                     messages=_thread(messages),
                     reply_form=reply)
    return web.html(pages.layout(f"پیام #{ticket['id']}", content,
                                 nav=pages.student_nav(sub, session.csrf_for(app.cfg, payload), "tickets"),
                                 flash=pages.flash_from(req, app.cfg)))


def ticket_reply(req, app, ticket_id: str):
    conn = app.conn
    payload, sub = session.require_student(app.cfg, req, conn)
    session.check_csrf(app.cfg, req, payload)
    ticket, _ = tickets.get(conn, int(ticket_id))
    if ticket is None or ticket["username"] != sub["username"] or ticket["status"] == "closed":
        return pages.redirect_with("/tickets", "امکان ارسال پیام به این تیکت نیست.", ok=False, cfg=app.cfg)
    session.throttle(app.cfg, app.limiter, "ticket-msg", sub["username"], 10, 3600)
    try:
        tickets.add_message(conn, int(ticket_id), "student", req.get("body"),
                            status="open" if ticket["status"] == "closed" else None)
    except ValueError as exc:
        return pages.redirect_with(f"/tickets/{ticket_id}", str(exc), ok=False, cfg=app.cfg)
    return pages.redirect_with(f"/tickets/{ticket_id}", "پیام شما ثبت شد.", cfg=app.cfg)
