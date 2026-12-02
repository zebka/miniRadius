"""Payments: checkout, gateway callback, idempotent verification and crediting.

Security invariants enforced here:

* the price, the volume and the discount are read from SQLite, never from the
  request body;
* verification and crediting happen inside one ``BEGIN IMMEDIATE`` transaction;
* quota is credited only when the transaction row moves from a non-paid state
  to ``paid`` and exactly one row was updated;
* ZarinPal code 101 (already verified) never credits anything.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Any

from . import db

log = logging.getLogger("miniradius.payments")


@dataclass(slots=True)
class Checkout:
    ok: bool
    transaction_id: int = 0
    amount_irr: int = 0
    bytes: int = 0
    free: bool = False
    message: str = ""
    fields: dict[str, Any] = field(default_factory=dict)


def list_packages(conn, enabled_only: bool = True):
    where = "WHERE enabled = 1" if enabled_only else ""
    return db.q(conn, f"SELECT * FROM packages {where} ORDER BY sort_order, price_irr, id")


def _voucher_usable(conn, voucher, username: str, amount_irr: int) -> tuple[bool, str, int]:
    """Check a discount voucher. Returns (ok, reason, discount_irr)."""
    if voucher is None:
        return False, "کد تخفیف پیدا نشد.", 0
    if voucher["kind"] != "discount":
        return False, "این کد برای تخفیف خرید نیست.", 0
    if not voucher["enabled"]:
        return False, "این کد غیرفعال است.", 0
    if voucher["expires_at"] and voucher["expires_at"] < db.utc_now():
        return False, "این کد منقضی شده است.", 0
    if voucher["max_uses"] and voucher["used_count"] >= voucher["max_uses"]:
        return False, "ظرفیت استفاده از این کد تکمیل شده است.", 0
    used = db.scalar(
        conn,
        "SELECT COUNT(*) FROM voucher_redemptions WHERE voucher_id = ? AND username = ?",
        (voucher["id"], username))
    if used >= max(1, voucher["per_user_uses"]):
        return False, "شما قبلاً از این کد استفاده کرده‌اید.", 0
    discount = 0
    if voucher["discount_percent"]:
        discount = amount_irr * min(100, voucher["discount_percent"]) // 100
    elif voucher["discount_amount_irr"]:
        discount = min(amount_irr, voucher["discount_amount_irr"])
    return True, "", max(0, discount)


def prepare_checkout(conn, username: str, package_id: int, code: str = "",
                     ip: str = "") -> Checkout:
    """Create a pending transaction. No network calls here."""
    package = db.q1(conn, "SELECT * FROM packages WHERE id = ? AND enabled = 1", (package_id,))
    if package is None:
        return Checkout(False, message="بسته انتخابی موجود نیست.")
    if int(package["bytes"]) <= 0:
        return Checkout(False, message="حجم بسته نامعتبر است.")

    sub = db.get_subscriber(conn, username)
    if sub is None:
        return Checkout(False, message="حساب کاربری یافت نشد.")

    price = int(package["price_irr"])
    discount = 0
    voucher = None
    if code:
        voucher = db.q1(conn, "SELECT * FROM vouchers WHERE code = ?", (code,))
        ok, reason, discount = _voucher_usable(conn, voucher, username, price)
        if not ok:
            return Checkout(False, message=reason)

    amount = max(0, price - discount)
    free = amount < 1000  # below the PSP minimum -> treat as a free grant

    with db.transaction(conn):
        cur = conn.execute(
            """INSERT INTO transactions
               (username, package_id, package_name, bytes, amount_irr,
                discount_irr, voucher_id, status, ip, paid_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (username, package["id"], package["name"], int(package["bytes"]),
             amount, discount, voucher["id"] if voucher else None,
             "paid" if free else "pending", ip,
             db.utc_now() if free else None),
        )
        txn_id = int(cur.lastrowid)
        if free:
            _credit(conn, txn_id, username, int(package["bytes"]),
                    voucher["id"] if voucher else None)

    return Checkout(True, transaction_id=txn_id, amount_irr=amount,
                    bytes=int(package["bytes"]), free=free,
                    message="حجم به حساب شما اضافه شد." if free else "")


def attach_authority(conn, txn_id: int, authority: str) -> bool:
    updated = conn.execute(
        "UPDATE transactions SET authority = ?, status = 'awaiting_payment' "
        "WHERE id = ? AND status = 'pending'",
        (authority, txn_id)).rowcount
    return updated == 1


def mark_failed(conn, txn_id: int, reason: str) -> None:
    conn.execute(
        "UPDATE transactions SET status = 'failed', meta = ? WHERE id = ? AND status IN ('pending','awaiting_payment')",
        (json.dumps({"error": reason[:300]}, ensure_ascii=False), txn_id))


@dataclass(slots=True)
class VerifyOutcome:
    kind: str            # paid | duplicate | failed | canceled | not_found | already
    message: str
    transaction: Any = None
    credited: int = 0


def verify_and_credit(conn, gateway, authority: str, psp_status: str = "OK") -> VerifyOutcome:
    """Idempotent verification. The whole decision is one write transaction."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        txn = db.q1(conn, "SELECT * FROM transactions WHERE authority = ?", (authority,))
        if txn is None:
            conn.execute("ROLLBACK")
            return VerifyOutcome("not_found", "تراکنش پیدا نشد.")

        if txn["status"] == "paid":
            conn.execute("ROLLBACK")
            return VerifyOutcome("already", "این تراکنش قبلاً تأیید شده است.", txn, 0)

        if psp_status != "OK":
            conn.execute(
                "UPDATE transactions SET status='canceled' WHERE id=? AND status IN ('pending','awaiting_payment')",
                (txn["id"],))
            conn.execute("COMMIT")
            return VerifyOutcome("canceled", "پرداخت توسط کاربر لغو شد.", txn)

        result = gateway.verify(authority, int(txn["amount_irr"]))
        if not result.ok:
            conn.execute(
                "UPDATE transactions SET status='failed', meta=? WHERE id=? AND status IN ('pending','awaiting_payment')",
                (json.dumps({"verify": result.message[:300]}, ensure_ascii=False), txn["id"]))
            conn.execute("COMMIT")
            return VerifyOutcome("failed", result.message or "تأیید پرداخت ناموفق بود.", txn)

        if result.already_verified:
            # Code 101: the money was already credited by an earlier callback.
            conn.execute(
                "UPDATE transactions SET status='duplicate', ref_id=?, meta=? "
                "WHERE id=? AND status IN ('pending','awaiting_payment')",
                (result.ref_id,
                 json.dumps({"note": "zarinpal code 101"}, ensure_ascii=False), txn["id"]))
            conn.execute("COMMIT")
            return VerifyOutcome("duplicate", "این پرداخت قبلاً ثبت شده است؛ حجم دوباره اضافه نشد.", txn)

        updated = conn.execute(
            "UPDATE transactions SET status='paid', ref_id=?, paid_at=?, meta=? "
            "WHERE id=? AND status IN ('pending','awaiting_payment')",
            (result.ref_id, db.utc_now(),
             json.dumps({"card_pan": result.card_pan}, ensure_ascii=False), txn["id"])).rowcount
        if updated != 1:  # somebody else settled it between our SELECT and UPDATE
            conn.execute("ROLLBACK")
            return VerifyOutcome("already", "این تراکنش قبلاً تأیید شده است.", txn)

        credited = _credit(conn, txn["id"], txn["username"], int(txn["bytes"]),
                           txn["voucher_id"])
        conn.execute("COMMIT")
        return VerifyOutcome("paid", "پرداخت با موفقیت تأیید شد.", txn, credited)
    except BaseException:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise


def _credit(conn, txn_id: int, username: str, volume: int, voucher_id: int | None) -> int:
    """Add paid volume to extra_quota_bytes and wake the NAS. Caller owns txn."""
    updated = conn.execute(
        """UPDATE subscribers
              SET extra_quota_bytes = extra_quota_bytes + ?,
                  enabled = 1,
                  updated_at = datetime('now')
            WHERE username = ?""",
        (max(0, int(volume)), username)).rowcount
    if updated != 1:
        log.error("credit failed: no subscriber %s for txn %s", username, txn_id)
        return 0

    if voucher_id:
        conn.execute("UPDATE vouchers SET used_count = used_count + 1 WHERE id = ?", (voucher_id,))
        conn.execute(
            "INSERT INTO voucher_redemptions (voucher_id, username, transaction_id) VALUES (?, ?, ?)",
            (voucher_id, username, txn_id))

    # If the student still holds an open session (e.g. a bonus purchase while
    # online), kick it so the next Access-Request carries the new Total-Limit.
    db.enqueue_kick(conn, username, reason="quota-credit")
    return max(0, int(volume))


def recheck_stuck(conn, gateway, txn_id: int) -> VerifyOutcome:
    txn = db.q1(conn, "SELECT authority FROM transactions WHERE id = ?", (txn_id,))
    if not txn or not txn["authority"]:
        return VerifyOutcome("failed", "این تراکنش مرجع پرداخت ندارد.")
    return verify_and_credit(conn, gateway, txn["authority"], "OK")
