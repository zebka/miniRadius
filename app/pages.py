"""Shared page chrome: layout, navigation, cards and table fragments."""

from __future__ import annotations

import hashlib
import hmac
import time
from urllib.parse import quote

from . import fmt
from .render import Safe, esc, render
from .web import Redirect, redirect


def _flash_signature(secret: bytes, exp: int, tone: str, message: str) -> str:
    return hmac.new(secret, f"flash|{exp}|{tone}|{message}".encode("utf-8"),
                    hashlib.sha256).hexdigest()


def redirect_with(path: str, message: str = "", ok: bool = True, cfg=None) -> Redirect:
    """PRG redirect carrying a signed, short-lived flash message.

    The message used to travel as a bare ``?m=`` parameter, so anyone could
    link a logged-in victim to our own domain with arbitrary text rendered
    as a trusted system notice. With ``cfg`` the flash is HMAC-signed and
    expires after two minutes; ``flash_from`` drops anything else.
    """
    if message:
        sep = "&" if "?" in path else "?"
        tone = "ok" if ok else "err"
        path = f"{path}{sep}m={quote(message)}&t={tone}"
        if cfg is not None:
            exp = int(time.time()) + 120
            path += f"&exp={exp}&s={_flash_signature(cfg.secret_key, exp, tone, message)}"
    return redirect(path, 303)


def flash_from(req, cfg=None) -> str:
    message = req.query("m")
    if not message:
        return ""
    tone = "ok" if req.query("t", "ok") == "ok" else "err"
    if cfg is not None:
        sig = req.query("s")
        try:
            exp = int(req.query("exp"))
        except ValueError:
            return ""
        if not sig or exp < int(time.time()):
            return ""
        expected = _flash_signature(cfg.secret_key, exp, tone, message)
        if not hmac.compare_digest(expected.encode("utf-8"), sig.encode("utf-8")):
            return ""
    return f'<div class="flash flash-{tone}" role="status">{esc(message)}</div>'


def layout(title: str, content: str, nav: str = "", flash: str = "",
           body_id: str = "") -> str:
    return render("layout.html", title=esc(title), nav=nav, content=content,
                  flash=flash, body_id=esc(body_id))


def _logout_form(csrf: str, action: str) -> str:
    return (f'<form method="post" action="{action}" class="inline">'
            f'<input type="hidden" name="_csrf" value="{esc(csrf)}">'
            f'<button class="link" type="submit">خروج</button></form>')


def _nav_links(items, active: str) -> str:
    parts = []
    for href, label, key in items:
        cls = ' class="active"' if key == active else ""
        parts.append(f'<a href="{href}"{cls}>{esc(label)}</a>')
    return "".join(parts)


def student_nav(sub, csrf: str, active: str = "") -> str:
    items = [
        ("/", "خانه", "home"),
        ("/history", "تاریخچه", "history"),
        ("/buy", "خرید حجم", "buy"),
        ("/redeem", "کد هدیه", "redeem"),
        ("/tickets", "پیام‌ها", "tickets"),
        ("/password", "تغییر رمز", "password"),
    ]
    links = _nav_links(items, active)
    return (f'<nav class="nav"><div class="brand">miniRadius</div>'
            f'<div class="nav-links">{links}</div>'
            f'<div class="nav-user"><span>{esc(sub["username"])}</span>'
            f'{_logout_form(csrf, "/logout")}</div></nav>')


def admin_nav(admin, csrf: str, active: str = "") -> str:
    items = [
        ("/admin", "داشبورد", "home"),
        ("/admin/users", "کاربران", "users"),
        ("/admin/groups", "گروه‌ها", "groups"),
        ("/admin/packages", "بسته‌ها", "packages"),
        ("/admin/vouchers", "کدها", "vouchers"),
        ("/admin/transactions", "تراکنش‌ها", "transactions"),
        ("/admin/tickets", "پیام‌ها", "tickets"),
        ("/admin/audit", "گزارش", "audit"),
        ("/admin/backup", "پشتیبان", "backup"),
        ("/admin/settings", "تنظیمات", "settings"),
    ]
    links = _nav_links(items, active)
    return (f'<nav class="nav nav-admin"><div class="brand">miniRadius <span class="tag">مدیریت</span></div>'
            f'<div class="nav-links">{links}</div>'
            f'<div class="nav-user"><span>{esc(admin["username"])}</span>'
            f'{_logout_form(csrf, "/admin/logout")}</div></nav>')


def usage_card(sub) -> str:
    quota = int(sub["quota_bytes"])
    used = int(sub["used_bytes"])
    remaining = max(0, int(sub["remaining_bytes"]))
    percent = 0 if quota <= 0 else min(100, round(used * 100 / quota))
    status = "فعال" if sub["enabled"] else "غیرفعال"
    tone = "ok" if sub["enabled"] and remaining > 0 else "err"
    bought = int(sub["extra_quota_bytes"])
    return render(
        "partials/usage.html",
        used=fmt.human_bytes(used), remaining=fmt.human_bytes(remaining),
        total=fmt.human_bytes(quota), base=fmt.human_bytes(sub["base_quota_bytes"]),
        extra=fmt.human_bytes(bought), percent=str(percent),
        status=esc(status), tone=tone,
        rate=esc(sub["group_rate_limit"] or "بدون محدودیت"),
        group=esc(sub["group_name"]),
        cycle=fmt.fa_date(sub["cycle_start"], with_time=False),
        bar_width=str(percent),
    )


def session_rows(sessions, csrf: str, action: str = "/kick",
                 label: str = "قطع اتصال") -> Safe:
    if not sessions:
        return Safe('<p class="empty">در حال حاضر نشست فعالی ندارید.</p>')
    rows = []
    for s in sessions:
        rows.append(
            f'<tr><td dir="ltr">{esc(s["framedipaddress"] or "-")}</td>'
            f'<td dir="ltr">{esc(s["callingstationid"] or "-")}</td>'
            f'<td>{fmt.fa_date(s["acctstarttime"])}</td>'
            f'<td>{fmt.human_bytes(s["bytes"])}</td>'
            f'<td><form method="post" action="{esc(action)}" class="inline">'
            f'<input type="hidden" name="_csrf" value="{esc(csrf)}">'
            f'<input type="hidden" name="session" value="{esc(s["acctsessionid"])}">'
            f'<button class="btn btn-small btn-danger" type="submit">{esc(label)}</button>'
            f'</form></td></tr>')
    return Safe('<div class="table-wrap"><table><thead><tr><th>IP</th><th>MAC</th>'
                '<th>شروع</th><th>مصرف نشست</th><th></th></tr></thead><tbody>'
                + "".join(rows) + "</tbody></table></div>")
