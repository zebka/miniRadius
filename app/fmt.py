"""Formatting helpers for the Persian UI (digits, bytes, money, Jalali dates)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

try:  # tzdata is installed in the container; fall back to UTC+3:30 otherwise
    from zoneinfo import ZoneInfo

    LOCAL_TZ = ZoneInfo("Asia/Tehran")
except Exception:  # pragma: no cover - only on hosts without tzdata
    LOCAL_TZ = timezone(timedelta(hours=3, minutes=30))

_FA = "۰۱۲۳۴۵۶۷۸۹"


def fa_digits(value) -> str:
    return "".join(_FA[int(ch)] if ch.isdigit() else ch for ch in str(value))


def human_bytes(size) -> str:
    try:
        size = float(size)
    except (TypeError, ValueError):
        return "-"
    if size < 0:
        size = 0
    units = ("B", "KB", "MB", "GB", "TB")
    idx = 0
    while size >= 1024 and idx < len(units) - 1:
        size /= 1024.0
        idx += 1
    if idx == 0:
        return fa_digits(f"{int(size)} {units[idx]}")
    text = f"{size:.1f}".rstrip("0").rstrip(".")
    return fa_digits(f"{text} {units[idx]}")


def gb(bytes_value) -> str:
    return fa_digits(f"{float(bytes_value) / 1024**3:.2f}")


def money(irr) -> str:
    try:
        value = int(irr)
    except (TypeError, ValueError):
        return "-"
    return fa_digits(f"{value:,}")


def money_label(irr) -> str:
    """Explicit dual label: all stored amounts are Rials (IRR), 10 Rials = 1 Toman."""
    try:
        value = int(irr)
    except (TypeError, ValueError):
        return "-"
    return f"{money(value)} ریال ({money(value // 10)} تومان)"


def parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(str(value)[:19], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def gregorian_to_jalali(gy: int, gm: int, gd: int) -> tuple[int, int, int]:
    g_d_m = (0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334)
    gy2 = gy + 1 if gm > 2 else gy
    days = (355666 + 365 * gy + (gy2 + 3) // 4 - (gy2 + 99) // 100
            + (gy2 + 399) // 400 + gd + g_d_m[gm - 1])
    jy = -1595 + 33 * (days // 12053)
    days %= 12053
    jy += 4 * (days // 1461)
    days %= 1461
    if days > 365:
        jy += (days - 1) // 365
        days = (days - 1) % 365
    if days < 186:
        return jy, 1 + days // 31, 1 + days % 31
    return jy, 7 + (days - 186) // 30, 1 + (days - 186) % 30


def fa_date(value: str | None, with_time: bool = True) -> str:
    dt = parse_dt(value)
    if dt is None:
        return "-"
    local = dt.astimezone(LOCAL_TZ)
    jy, jm, jd = gregorian_to_jalali(local.year, local.month, local.day)
    text = f"{jy:04d}-{jm:02d}-{jd:02d}"
    if with_time:
        text += f" {local:%H:%M}"
    return fa_digits(text)


def status_fa(status: str) -> str:
    return {
        "pending": "در انتظار",
        "awaiting_payment": "در انتظار پرداخت",
        "paid": "پرداخت شده",
        "verified": "تأیید شده",
        "failed": "ناموفق",
        "canceled": "لغو شده",
        "duplicate": "تکراری",
        "open": "باز",
        "in_progress": "در حال بررسی",
        "closed": "بسته",
        "quota-exhausted": "اتمام حجم",
        "disabled": "غیرفعال",
        "manual": "دستی",
    }.get(status, status)


CATEGORY_FA = {
    "connectivity": "اتصال و سرعت",
    "payment": "مشکل پرداخت",
    "suggestion": "پیشنهاد و انتقاد",
    "abuse": "سوءاستفاده از حساب",
}
