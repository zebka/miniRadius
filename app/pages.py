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
    # Authenticated pages get the sidebar shell; bare pages (login, errors)
    # render in the plain centered layout without an empty sidebar column.
    template = "layout.html" if nav else "layout_plain.html"
    return render(template, title=esc(title), nav=nav, content=content,
                  flash=flash, body_id=esc(body_id))


def _svg(paths: str, cls: str = "ic") -> str:
    return (f'<svg class="{cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
            f'stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" '
            f'aria-hidden="true">{paths}</svg>')


# Inline SVG icons, drawn for each destination (no icon font, no emoji):
# percent for discount codes, exchange arrows for transactions, a database
# cylinder for backups. The logo mark (square with a diamond dot) echoes the
# geometric-dot identity of the Dastkhat typeface.
_ICONS = {
    "dash": ('<rect x="3.5" y="3.5" width="7" height="7" rx="1.6"/>'
             '<rect x="13.5" y="3.5" width="7" height="7" rx="1.6"/>'
             '<rect x="3.5" y="13.5" width="7" height="7" rx="1.6"/>'
             '<rect x="13.5" y="13.5" width="7" height="7" rx="1.6"/>'),
    "users": ('<circle cx="9" cy="8" r="3.2"/>'
              '<path d="M3.5 19c.6-3 2.8-4.5 5.5-4.5s4.9 1.5 5.5 4.5"/>'
              '<path d="M16 5.4a3.2 3.2 0 0 1 0 5.7M17.6 14.9c1.6.7 2.6 2 2.9 4.1"/>'),
    "groups": ('<path d="M12 3l9 4.5-9 4.5-9-4.5z"/>'
               '<path d="M3.5 12.3L12 16.5l8.5-4.2"/>'
               '<path d="M3.5 16.8L12 21l8.5-4.2"/>'),
    "box": ('<path d="M12 3l8 4v10l-8 4-8-4V7z"/><path d="M4 7l8 4 8-4"/>'
            '<path d="M12 11v10"/>'),
    "percent": ('<circle cx="9" cy="9" r="2.6"/><path d="M7.8 16.2L16.2 7.8"/>'
                '<circle cx="15" cy="15" r="2.6"/>'),
    "exchange": ('<path d="M4 7h13M14 4l3 3-3 3M20 17H7M10 14l-3 3 3 3"/>'),
    "chat": ('<path d="M4 5.5A1.5 1.5 0 0 1 5.5 4h13A1.5 1.5 0 0 1 20 5.5v8'
             'A1.5 1.5 0 0 1 18.5 15H9l-5 4z"/>'),
    "chart": '<path d="M5 20v-8M10 20V5M15 20v-5M20 20V8M3 20h18"/>',
    "db": ('<ellipse cx="12" cy="5.5" rx="7" ry="2.8"/>'
           '<path d="M5 5.5v13c0 1.5 3.1 2.8 7 2.8s7-1.3 7-2.8v-13"/>'
           '<path d="M5 12c0 1.5 3.1 2.8 7 2.8s7-1.3 7-2.8"/>'),
    "gear": ('<circle cx="12" cy="12" r="3.2"/>'
             '<path d="M12 3v3M12 18v3M3 12h3M18 12h3M5.6 5.6l2.1 2.1'
             'M16.3 16.3l2.1 2.1M18.4 5.6l-2.1 2.1M7.7 16.3l-2.1 2.1"/>'),
    "logout": ('<path d="M10 4H6.5A1.5 1.5 0 0 0 5 5.5v13A1.5 1.5 0 0 0 6.5 20H10"/>'
               '<path d="M15 8l4 4-4 4M19 12H9.5"/>'),
    "plug": ('<path d="M9 3v5M15 3v5M7 8h10v3.5a5 5 0 0 1-10 0z"/>'
             '<path d="M12 16.5V21"/>'),
    "moon": '<path d="M20 13.5A8.5 8.5 0 1 1 10.5 4a6.8 6.8 0 0 0 9.5 9.5z"/>',
    "sun": ('<circle cx="12" cy="12" r="3.4"/>'
            '<path d="M12 2.5v2.6M12 18.9v2.6M2.5 12h2.6M18.9 12h2.6'
            'M5 5l1.8 1.8M17.2 17.2L19 19M19 5l-1.8 1.8M6.8 17.2L5 19"/>'),
}


def _logo_svg() -> str:
    return ('<svg class="ic logo" viewBox="0 0 24 24" aria-hidden="true">'
            '<rect x="3" y="5" width="18" height="14" rx="3" fill="none" '
            'stroke="currentColor" stroke-width="1.7"/>'
            '<path d="M12 8.6l3.4 3.4-3.4 3.4L8.6 12z" fill="currentColor"/></svg>')


def _slink(href: str, icon: str, label: str, active: bool = False) -> str:
    cls = "slink on" if active else "slink"
    current = ' aria-current="page"' if active else ""
    return (f'<a class="{cls}" href="{esc(href)}" title="{esc(label)}"{current}>'
            f'{_svg(_ICONS[icon])}<span class="lbl">{esc(label)}</span></a>')


def _logout_form(csrf: str, action: str) -> str:
    return (f'<form method="post" action="{esc(action)}" class="inline">'
            f'<input type="hidden" name="_csrf" value="{esc(csrf)}">'
            f'<button type="submit" class="slink" title="خروج">'
            f'{_svg(_ICONS["logout"])}<span class="lbl">خروج</span></button></form>')


def _sidebar(tag: str, links: str, csrf: str, logout_action: str,
             username: str = "") -> str:
    user_line = (f'<div class="lbl muted" style="padding:.3rem .6rem;font-size:.82rem"'
                 f' dir="ltr">{esc(username)}</div>') if username else ""
    tag_html = f'<span class="tag">{esc(tag)}</span>' if tag else ""
    return ('<aside class="sb" id="sidebar" aria-label="ناوبری">'
            f'<div class="sidebrand">{_logo_svg()}'
            f'<span class="bt">miniRadius</span>{tag_html}</div>'
            f'<nav class="snav" aria-label="بخش‌های سامانه">{links}</nav>'
            '<div class="sidefoot">'
            f'{user_line}'
            '<button type="button" class="slink" id="themeBtn" aria-pressed="false" '
            'aria-label="حالت تیره"><span id="themeIcon">'
            + _svg(_ICONS["moon"])
            + '</span><span class="lbl" id="themeLbl">حالت تیره</span></button>'
            f'{_logout_form(csrf, logout_action)}'
            '<button type="button" class="colbtn" id="colBtn" aria-expanded="true" '
            'aria-controls="sidebar" aria-label="جمع کردن منو">'
            + _svg('<path d="M5 5l6 7-6 7M13 5l6 7-6 7"/>', "ic chev")
            + '<span class="lbl" id="colLbl">جمع‌کردن منو</span></button>'
            '</div></aside>')


def student_nav(sub, csrf: str, active: str = "") -> str:
    items = [
        ("/", "dash", "خانه", "home"),
        ("/history", "chart", "تاریخچه", "history"),
        ("/buy", "box", "خرید حجم", "buy"),
        ("/redeem", "percent", "کد هدیه", "redeem"),
        ("/tickets", "chat", "پیام‌ها", "tickets"),
        ("/password", "gear", "تغییر رمز", "password"),
    ]
    links = "".join(_slink(href, icon, label, key == active)
                    for href, icon, label, key in items)
    return _sidebar("", links, csrf, "/logout", sub["username"])


def admin_nav(admin, csrf: str, active: str = "") -> str:
    items = [
        ("/admin", "dash", "داشبورد", "home"),
        ("/admin/users", "users", "کاربران", "users"),
        ("/admin/groups", "groups", "گروه‌ها", "groups"),
        ("/admin/packages", "box", "بسته‌ها", "packages"),
        ("/admin/vouchers", "percent", "کدها", "vouchers"),
        ("/admin/transactions", "exchange", "تراکنش‌ها", "transactions"),
        ("/admin/tickets", "chat", "پیام‌ها", "tickets"),
        ("/admin/audit", "chart", "گزارش", "audit"),
        ("/admin/backup", "db", "پشتیبان", "backup"),
        ("/admin/router", "plug", "اتصال روتر", "router"),
        ("/admin/settings", "gear", "تنظیمات", "settings"),
    ]
    links = "".join(_slink(href, icon, label, key == active)
                    for href, icon, label, key in items)
    return _sidebar("مدیریت", links, csrf, "/admin/logout", admin["username"])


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
