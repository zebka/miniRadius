"""Gift vouchers and discount codes.

Both live in one ``vouchers`` table with a ``kind`` discriminator.  Redemption
is a single BEGIN IMMEDIATE transaction that re-checks every limit, so two
parallel requests can never consume one code twice.
"""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass

from . import db, emergency, jalali
from .security import normalize_code

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O/1/I


def new_code(length: int = 10) -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(length))


def display_code(code: str) -> str:
    return "-".join(code[i:i + 5] for i in range(0, len(code), 5))


@dataclass(slots=True)
class RedeemResult:
    ok: bool
    message: str
    bytes_added: int = 0


def find(conn, code: str):
    return db.q1(conn, "SELECT * FROM vouchers WHERE code = ?", (normalize_code(code),))


def expired(voucher) -> bool:
    """Check expiry in Asia/Tehran; Jalali is authoritative when present."""
    if voucher["expires_jalali"]:
        return jalali.jalali_to_epoch_end(voucher["expires_jalali"]) < int(time.time())
    return bool(voucher["expires_at"] and voucher["expires_at"] < db.utc_now())


def redeem_gift(conn, username: str, code: str) -> RedeemResult:
    normalized = normalize_code(code)
    if not normalized:
        return RedeemResult(False, "کد وارد نشده است.")
    conn.execute("BEGIN IMMEDIATE")
    try:
        voucher = db.q1(conn, "SELECT * FROM vouchers WHERE code = ?", (normalized,))
        if voucher is None:
            conn.execute("ROLLBACK")
            return RedeemResult(False, "کد هدیه پیدا نشد.")
        if voucher["kind"] != "gift":
            conn.execute("ROLLBACK")
            return RedeemResult(False, "این کد مخصوص تخفیف خرید است.")
        if not voucher["enabled"]:
            conn.execute("ROLLBACK")
            return RedeemResult(False, "این کد غیرفعال است.")
        if expired(voucher):
            conn.execute("ROLLBACK")
            return RedeemResult(False, "مهلت استفاده از این کد تمام شده است.")
        if voucher["max_uses"] and voucher["used_count"] >= voucher["max_uses"]:
            conn.execute("ROLLBACK")
            return RedeemResult(False, "ظرفیت این کد تکمیل شده است.")
        used = db.scalar(conn, "SELECT COUNT(*) FROM voucher_redemptions WHERE voucher_id = ? AND username = ?",
                         (voucher["id"], username))
        if used >= max(1, voucher["per_user_uses"]):
            conn.execute("ROLLBACK")
            return RedeemResult(False, "شما قبلاً از این کد استفاده کرده‌اید.")

        sub = db.get_subscriber(conn, username)
        if sub is None:
            conn.execute("ROLLBACK")
            return RedeemResult(False, "حساب کاربری یافت نشد.")

        updated = conn.execute(
            "UPDATE vouchers SET used_count = used_count + 1 WHERE id = ? "
            "AND (max_uses = 0 OR used_count < max_uses)",
            (voucher["id"],)).rowcount
        if updated != 1:
            conn.execute("ROLLBACK")
            return RedeemResult(False, "ظرفیت این کد تکمیل شده است.")

        grant = int(voucher["gift_bytes"])
        # All credit paths settle through the same function: an active
        # Emergency Pass is cleared and its overshoot covered, exactly as
        # on the payment path, instead of leaving the reply capped at the
        # emergency rate until the pass expires.
        emergency.settle_payment(conn, username, grant)
        conn.execute(
            "INSERT INTO voucher_redemptions (voucher_id, username) VALUES (?, ?)",
            (voucher["id"], username))
        db.enqueue_kick(conn, username, reason="quota-credit")
        conn.execute("COMMIT")
        return RedeemResult(True, "کد هدیه با موفقیت ثبت شد.", grant)
    except BaseException:
        conn.execute("ROLLBACK")
        raise


def create(conn, *, kind: str, count: int = 1, gift_bytes: int = 0,
           discount_percent: int = 0, discount_amount_irr: int = 0,
           expires_at: str | None = None, expires_jalali: str | None = None,
           max_uses: int = 0, per_user_uses: int = 1, note: str = "") -> list[str]:
    if kind not in ("gift", "discount"):
        raise ValueError("kind must be gift or discount")
    count = max(1, min(2000, int(count)))
    codes: list[str] = []
    with db.transaction(conn):
        for _ in range(count):
            for _attempt in range(8):
                code = new_code()
                if not db.q1(conn, "SELECT 1 FROM vouchers WHERE code = ?", (code,)):
                    break
            conn.execute(
                """INSERT INTO vouchers
                   (code, kind, gift_bytes, discount_percent, discount_amount_irr,
                    expires_at, expires_jalali, max_uses, per_user_uses, note)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (code, kind, max(0, gift_bytes), max(0, min(100, discount_percent)),
                 max(0, discount_amount_irr), expires_at or None, expires_jalali or None,
                 max(0, max_uses), max(1, per_user_uses), note[:200]),
            )
            codes.append(code)
    return codes


def set_enabled(conn, voucher_id: int, enabled: bool) -> None:
    with db.transaction(conn):
        conn.execute("UPDATE vouchers SET enabled = ? WHERE id = ?", (1 if enabled else 0, voucher_id))


def export_rows(conn, ids: list[int] | None = None) -> list[list]:
    rows = db.q(conn, "SELECT * FROM vouchers ORDER BY id DESC LIMIT 5000")
    if ids is not None:
        rows = [r for r in rows if r["id"] in set(ids)]
    data = [["code", "kind", "gift_gb", "discount_percent", "discount_irr",
             "expires_at", "max_uses", "per_user_uses", "used_count", "enabled"]]
    for v in rows:
        data.append([
            display_code(v["code"]), v["kind"],
            round(v["gift_bytes"] / 1024**3, 2) if v["gift_bytes"] else "",
            v["discount_percent"] or "", v["discount_amount_irr"] or "",
            v["expires_at"] or "", v["max_uses"] or "",
            v["per_user_uses"], v["used_count"], "yes" if v["enabled"] else "no",
        ])
    return data
