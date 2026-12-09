"""Pure-Python Jalali (Shamsi) calendar — no third-party packages.

All billing cycles and coupon expiries are expressed in this calendar. SQLite
never does Persian calendar arithmetic; it only stores UTC timestamps and the
YYYY-MM-DD Jalali dates produced here.
"""

from __future__ import annotations

import re
from datetime import date, datetime, timedelta, timezone
from zoneinfo import ZoneInfo

try:
    TEHRAN = ZoneInfo("Asia/Tehran")
except Exception:  # pragma: no cover - hosts without tzdata
    TEHRAN = timezone(timedelta(hours=3, minutes=30))

_JALALI_RE = re.compile(r"^(\d{4})-(\d{1,2})-(\d{1,2})$")


def gregorian_to_jalali(gy: int, gm: int, gd: int) -> tuple[int, int, int]:
    """Convert a Gregorian date to (year, month, day) in the Solar Hijri calendar."""
    gy2 = gy + 1 if gm > 2 else gy
    days = (355666 + 365 * gy + (gy2 + 3) // 4 - (gy2 + 99) // 100
            + (gy2 + 399) // 400 + gd + (0, 31, 59, 90, 120, 151,
                                        181, 212, 243, 273, 304, 334)[gm - 1])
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


def jalali_to_gregorian(jy: int, jm: int, jd: int) -> tuple[int, int, int]:
    """Convert a Solar Hijri date to (year, month, day) in the Gregorian calendar.

    The inverse is derived from ``gregorian_to_jalali`` by searching a small
    window around the expected Nowruz date. This keeps the two functions exact
    inverses without another set of magic constants.
    """
    offset = ((jm - 1) * 31 if jm <= 7 else 186 + (jm - 7) * 30) + (jd - 1)
    try:
        base = date(jy + 621, 3, 21) + timedelta(days=offset)
    except ValueError as exc:
        raise ValueError("تاریخ شمسی نامعتبر است.") from exc
    target = (jy, jm, jd)
    for delta in range(-4, 5):
        day = base + timedelta(days=delta)
        if gregorian_to_jalali(day.year, day.month, day.day) == target:
            return day.year, day.month, day.day
    raise ValueError("تاریخ شمسی نامعتبر است.")

def is_leap(jy: int) -> bool:
    """True when the Jalali year has 366 days.

    Derived from the conversion functions themselves (Nowruz-to-Nowruz
    length) instead of a separate 2820-year formula: the two rules used to
    disagree from 1407 onward, so e.g. 1407-12-30 validated but crashed the
    converter, and real leap days were rejected as invalid.
    """
    try:
        start = date(*jalali_to_gregorian(jy, 1, 1))
        end = date(*jalali_to_gregorian(jy + 1, 1, 1))
    except ValueError:
        return ((jy - 474) % 2820 + 474 + 38) * 682 % 2806 < 682
    return (end - start).days == 366


def month_days(jy: int, jm: int) -> int:
    if jm <= 6:
        return 31
    if jm <= 11:
        return 30
    return 30 if is_leap(jy) else 29


def is_valid_jalali(value: str) -> bool:
    match = _JALALI_RE.match(str(value or "").strip())
    if not match:
        return False
    jy, jm, jd = (int(part) for part in match.groups())
    return 1 <= jy <= 9999 and 1 <= jm <= 12 and 1 <= jd <= month_days(jy, jm)


def today_jalali(now: datetime | None = None) -> str:
    """Current Jalali date in Asia/Tehran (YYYY-MM-DD)."""
    moment = now or datetime.now(TEHRAN)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=TEHRAN)
    local = moment.astimezone(TEHRAN)
    return format_jalali(gregorian_to_jalali(local.year, local.month, local.day))


def format_jalali(value: tuple[int, int, int] | str) -> str:
    if isinstance(value, str):
        match = _JALALI_RE.match(value.strip())
        if not match:
            return value
        jy, jm, jd = (int(part) for part in match.groups())
    else:
        jy, jm, jd = value
    return f"{jy:04d}-{jm:02d}-{jd:02d}"


def jalali_to_date(value: str) -> date:
    match = _JALALI_RE.match(str(value or "").strip())
    if not match or not is_valid_jalali(value):
        raise ValueError("تاریخ شمسی نامعتبر است.")
    gy, gm, gd = jalali_to_gregorian(*(int(part) for part in match.groups()))
    return date(gy, gm, gd)


def add_jalali_months(value: str, months: int) -> str:
    """Add N months to a Jalali date, clamping the day to the target month."""
    match = _JALALI_RE.match(str(value or "").strip())
    if not match:
        raise ValueError("تاریخ شمسی نامعتبر است.")
    jy, jm, jd = (int(part) for part in match.groups())
    total = (jy * 12 + jm - 1) + int(months)
    ny, nm0 = divmod(total, 12)
    nm = nm0 + 1
    return format_jalali((ny, nm, min(jd, month_days(ny, nm))))


def jalali_to_epoch_end(value: str) -> int:
    """Epoch seconds for 23:59:59 Asia/Tehran of a Jalali date."""
    g = jalali_to_date(value)
    local = datetime(g.year, g.month, g.day, 23, 59, 59, tzinfo=TEHRAN)
    return int(local.timestamp())


def fa_jalali(value: str) -> str:
    digits = "۰۱۲۳۴۵۶۷۸۹"
    return "".join(digits[int(ch)] if ch.isdigit() else ch for ch in format_jalali(value))


__all__ = ["TEHRAN", "gregorian_to_jalali", "jalali_to_gregorian", "is_leap",
           "month_days", "is_valid_jalali", "today_jalali", "format_jalali",
           "jalali_to_date", "add_jalali_months", "jalali_to_epoch_end",
           "fa_jalali"]
