"""Payments: checkout, gateway callback, idempotent verification and crediting.

Security invariants enforced here:

* the price, the volume and the discount are read from SQLite, never from the
  request body;
* verification and crediting happen inside one ``BEGIN IMMEDIATE`` transaction;
* quota is credited only when the transaction row moves from a non-paid state
  to ``paid`` and exactly one row was updated;
* ZarinPal code 101 on a still-unpaid row credits exactly once through the
  same guarded transition; a paid row never reaches the PSP again.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Any

from . import db, emergency, vouchers

log = logging.getLogger("miniradius.payments")

# A pending (not yet paid) checkout reserves its discount voucher for this
# long. Without a reservation two parallel checkouts could both pass the
# usage check and spend a single-use code twice; with it, the second
# checkout is refused while the first is still payable at the PSP. After
# the window the reservation lapses so an abandoned checkout cannot lock
# the code forever.
VOUCHER_RESERVATION_MINUTES = 30


def _voucher_reservations(conn, voucher_id: int, username: str = "") -> int:
    sql = ("SELECT COUNT(*) FROM transactions WHERE voucher_id = ? "
           "AND status IN ('pending', 'awaiting_payment') "
           "AND created_at >= datetime('now', ?)")
    args: list = [voucher_id, f"-{VOUCHER_RESERVATION_MINUTES} minutes"]
    if username:
        sql += " AND username = ?"
        args.append(username)
    return int(db.scalar(conn, sql, tuple(args)))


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
    if vouchers.expired(voucher):
        return False, "این کد منقضی شده است.", 0
    if voucher["max_uses"] and voucher["used_count"] + _voucher_reservations(conn, voucher["id"]) >= voucher["max_uses"]:
        return False, "ظرفیت استفاده از این کد تکمیل شده است.", 0
    used = db.scalar(
        conn,
        "SELECT COUNT(*) FROM voucher_redemptions WHERE voucher_id = ? AND username = ?",
        (voucher["id"], username))
    if used + _voucher_reservations(conn, voucher["id"], username) >= max(1, voucher["per_user_uses"]):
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

    # The voucher check and the insert run inside one BEGIN IMMEDIATE so a
    # parallel checkout cannot slip between the usage check and the pending
    # transaction that reserves the code (see _voucher_reservations).
    price = int(package["price_irr"])
    conn.execute("BEGIN IMMEDIATE")
    try:
        discount = 0
        voucher = None
        if code:
            voucher = db.q1(conn, "SELECT * FROM vouchers WHERE code = ?", (code,))
            ok, reason, discount = _voucher_usable(conn, voucher, username, price)
            if not ok:
                conn.execute("ROLLBACK")
                return Checkout(False, message=reason)

        amount = max(0, price - discount)
        free = amount < 1000  # below the PSP minimum -> treat as a free grant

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
        conn.execute("COMMIT")
    except BaseException:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise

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
    """Idempotently verify with the PSP and credit exactly once.

    The PSP call happens *outside* any transaction: holding BEGIN IMMEDIATE
    across a network round-trip would block FreeRADIUS accounting and every
    other writer behind the 5 s busy timeout. Three outcomes leave the
    transaction untouched instead of poisoning it:

    * transport error — the PSP was never reached, nothing was decided;
    * PSP refusal / not-yet-paid — the user may still complete the payment
      (reconcile probes authorities from 120 s of age, often before the
      user has paid), so the row stays payable;
    * code 101 — "already verified" only reaches this branch while the row
      is still unpaid (a committed credit short-circuits above), so it is
      credited through the same guarded pending->paid transition. That is
      what rescues a payment whose first verify committed at the PSP but
      whose process died before COMMIT.
    """
    txn = db.q1(conn, "SELECT * FROM transactions WHERE authority = ?", (authority,))
    if txn is None:
        return VerifyOutcome("not_found", "تراکنش پیدا نشد.")
    if txn["status"] == "paid":
        return VerifyOutcome("already", "این تراکنش قبلاً تأیید شده است.", txn, 0)
    if txn["status"] == "canceled":
        return VerifyOutcome("canceled", "پرداخت توسط کاربر لغو شد.", txn)

    if psp_status != "OK":
        with db.transaction(conn):
            conn.execute(
                "UPDATE transactions SET status='canceled' "
                "WHERE id=? AND status IN ('pending','awaiting_payment')",
                (txn["id"],))
        return VerifyOutcome("canceled", "پرداخت توسط کاربر لغو شد.", txn)

    result = gateway.verify(authority, int(txn["amount_irr"]))
    if getattr(result, "transport_error", False):
        return VerifyOutcome("pending",
                             "ارتباط با درگاه پرداخت برقرار نشد؛ کمی بعد دوباره تلاش کنید.",
                             txn)
    if not result.ok:
        # Not paid (yet) or refused by the PSP. Never mark this failed: a
        # later callback after the user actually pays must still credit.
        return VerifyOutcome("pending",
                             result.message or "پرداخت هنوز تأیید نشده است.",
                             txn)

    conn.execute("BEGIN IMMEDIATE")
    try:
        fresh = db.q1(conn, "SELECT * FROM transactions WHERE id = ?", (txn["id"],))
        if fresh is None or fresh["status"] == "paid":
            conn.execute("ROLLBACK")
            return VerifyOutcome("already", "این تراکنش قبلاً تأیید شده است.", txn, 0)
        updated = conn.execute(
            "UPDATE transactions SET status='paid', ref_id=?, paid_at=?, meta=? "
            "WHERE id=? AND status IN ('pending','awaiting_payment','failed','duplicate')",
            (result.ref_id, db.utc_now(),
             json.dumps({"card_pan": result.card_pan,
                         "note": "code 101 credited" if result.already_verified else ""},
                        ensure_ascii=False), txn["id"])).rowcount
        if updated != 1:  # somebody else settled it between our read and UPDATE
            conn.execute("ROLLBACK")
            return VerifyOutcome("already", "این تراکنش قبلاً تأیید شده است.", txn, 0)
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
    """Add paid volume, clear any Emergency Pass and wake the NAS.

    Any MB consumed during an emergency pass that pushed usage past the old
    quota is covered by this purchase, so the new package is never reduced.
    Caller owns the write transaction.
    """
    credited = emergency.settle_payment(conn, username, volume)
    if not credited and db.get_subscriber(conn, username) is None:
        log.error("credit failed: no subscriber %s for txn %s", username, txn_id)
        return 0

    if voucher_id:
        conn.execute("UPDATE vouchers SET used_count = used_count + 1 WHERE id = ?", (voucher_id,))
        conn.execute(
            "INSERT INTO voucher_redemptions (voucher_id, username, transaction_id) VALUES (?, ?, ?)",
            (voucher_id, username, txn_id))

    # If the student still holds an open session (e.g. a bonus purchase while
    # online), kick it so the next Access-Request carries the new Total-Limit.
    db.enqueue_kick(conn, username, reason="payment-credit")
    return credited


def recheck_stuck(conn, gateway, txn_id: int) -> VerifyOutcome:
    txn = db.q1(conn, "SELECT authority FROM transactions WHERE id = ?", (txn_id,))
    if not txn or not txn["authority"]:
        return VerifyOutcome("failed", "این تراکنش مرجع پرداخت ندارد.")
    return verify_and_credit(conn, gateway, txn["authority"], "OK")


def reconcile_pending(conn, gateway, min_age: int = 120, max_age: int = 1200,
                      limit: int = 10) -> dict[str, int]:
    """Re-verify recent transactions whose callback never reached the portal.

    Uses exactly the same BEGIN IMMEDIATE + code==100 path as the callback, so a
    dropped connection cannot cause a double credit or a missed purchase.
    """
    stats = {"checked": 0, "paid": 0, "failed": 0, "pending": 0}
    if gateway is None:
        return stats
    rows = db.q(
        conn,
        """SELECT id, authority FROM transactions
            WHERE authority IS NOT NULL AND authority <> ''
              AND status IN ('pending','awaiting_payment')
              AND created_at <= datetime('now', ?)
              AND created_at >= datetime('now', ?)
            ORDER BY id LIMIT ?""",
        (f"-{int(min_age)} seconds", f"-{int(max_age)} seconds", int(limit)))
    for row in rows:
        stats["checked"] += 1
        try:
            outcome = verify_and_credit(conn, gateway, row["authority"], "OK")
        except Exception:  # pragma: no cover - gateway/network errors
            log.exception("reconcile failed for txn %s", row["id"])
            continue
        if outcome.kind == "paid":
            stats["paid"] += 1
        elif outcome.kind == "pending":
            # Unpaid yet, refused, or PSP unreachable: leave the row payable
            # for the real callback instead of poisoning it (see
            # verify_and_credit).
            stats["pending"] += 1
        elif outcome.kind in ("failed", "canceled"):
            stats["failed"] += 1
    return stats
