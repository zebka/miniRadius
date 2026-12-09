import unittest

from app import db, payments, vouchers
from tests.helpers import FakeGateway, make_cfg


class PaymentFlowTest(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg()
        self.conn = db.get_conn(str(self.cfg.db_path))
        db.create_user(self.conn, "ali", "Secret123", group="default", base_bytes=10 * 1024**3)
        with db.transaction(self.conn):
            cur = self.conn.execute(
                "INSERT INTO packages (name, bytes, price_irr) VALUES ('5GB', ?, 500000)",
                (5 * 1024**3,))
            self.package_id = cur.lastrowid

    def make_pending(self, gateway, code=""):
        checkout = payments.prepare_checkout(self.conn, "ali", self.package_id, code, "203.0.113.9")
        self.assertTrue(checkout.ok, checkout.message)
        if checkout.free:
            return checkout, ""
        self.assertTrue(payments.attach_authority(self.conn, checkout.transaction_id, gateway.authority))
        return checkout, gateway.authority

    def extra(self):
        return int(db.get_subscriber(self.conn, "ali")["extra_quota_bytes"])

    def test_price_and_volume_come_from_sqlite(self):
        gateway = FakeGateway()
        checkout, _ = self.make_pending(gateway)
        txn = db.q1(self.conn, "SELECT * FROM transactions WHERE id = ?", (checkout.transaction_id,))
        self.assertEqual(txn["amount_irr"], 500000)
        self.assertEqual(txn["bytes"], 5 * 1024**3)
        self.assertEqual(txn["status"], "awaiting_payment")

    def test_verify_credits_once(self):
        gateway = FakeGateway()
        checkout, authority = self.make_pending(gateway)
        first = payments.verify_and_credit(self.conn, gateway, authority, "OK")
        self.assertEqual(first.kind, "paid")
        self.assertEqual(self.extra(), 5 * 1024**3)
        second = payments.verify_and_credit(self.conn, gateway, authority, "OK")
        self.assertEqual(second.kind, "already")
        self.assertEqual(self.extra(), 5 * 1024**3)
        self.assertEqual(gateway.verified, 1)  # no second call to the PSP
        txn = db.q1(self.conn, "SELECT * FROM transactions WHERE id = ?", (checkout.transaction_id,))
        self.assertEqual(txn["status"], "paid")
        self.assertEqual(txn["ref_id"], "REF-1")

    def test_code_101_on_unpaid_row_credits_exactly_once(self):
        # Reached only while the row is still unpaid (a committed credit
        # short-circuits before the PSP call), so 101 must credit through the
        # guarded transition — this is the crash-between-verify-and-commit
        # rescue path. A second verify must not credit again.
        gateway = FakeGateway(verify_code=101)
        checkout, authority = self.make_pending(gateway)
        outcome = payments.verify_and_credit(self.conn, gateway, authority, "OK")
        self.assertEqual(outcome.kind, "paid")
        self.assertEqual(self.extra(), 5 * 1024**3)
        txn = db.q1(self.conn, "SELECT status FROM transactions WHERE id = ?", (checkout.transaction_id,))
        self.assertEqual(txn["status"], "paid")
        again = payments.verify_and_credit(self.conn, gateway, authority, "OK")
        self.assertEqual(again.kind, "already")
        self.assertEqual(self.extra(), 5 * 1024**3)
        self.assertEqual(gateway.verified, 1)

    def test_gateway_refusal_stays_pending_and_can_credit_later(self):
        gateway = FakeGateway(verify_code=500)
        checkout, authority = self.make_pending(gateway)
        outcome = payments.verify_and_credit(self.conn, gateway, authority, "OK")
        self.assertEqual(outcome.kind, "pending")
        self.assertEqual(self.extra(), 0)
        txn = db.q1(self.conn, "SELECT status FROM transactions WHERE id = ?", (checkout.transaction_id,))
        self.assertEqual(txn["status"], "awaiting_payment")
        # The user completes the payment afterwards: the same authority must
        # still be creditable (previously this row was poisoned to failed).
        gateway.verify_code = 100
        paid = payments.verify_and_credit(self.conn, gateway, authority, "OK")
        self.assertEqual(paid.kind, "paid")
        self.assertEqual(self.extra(), 5 * 1024**3)

    def test_canceled_by_user(self):
        gateway = FakeGateway()
        checkout, authority = self.make_pending(gateway)
        outcome = payments.verify_and_credit(self.conn, gateway, authority, "NOK")
        self.assertEqual(outcome.kind, "canceled")
        self.assertEqual(gateway.verified, 0)
        self.assertEqual(self.extra(), 0)

    def test_unknown_authority(self):
        outcome = payments.verify_and_credit(self.conn, FakeGateway(), "A-unknown", "OK")
        self.assertEqual(outcome.kind, "not_found")

    def test_discount_code_applied_server_side(self):
        code = vouchers.create(self.conn, kind="discount", discount_percent=20)[0]
        gateway = FakeGateway()
        checkout, _ = self.make_pending(gateway, code=code)
        txn = db.q1(self.conn, "SELECT * FROM transactions WHERE id = ?", (checkout.transaction_id,))
        self.assertEqual(txn["discount_irr"], 100000)
        self.assertEqual(txn["amount_irr"], 400000)
        self.assertEqual(txn["voucher_id"], payments.db.q1(
            self.conn, "SELECT id FROM vouchers WHERE code = ?", (code,))["id"])

    def test_full_discount_is_free_and_instant(self):
        code = vouchers.create(self.conn, kind="discount", discount_percent=100)[0]
        gateway = FakeGateway()
        checkout, authority = self.make_pending(gateway, code=code)
        self.assertTrue(checkout.free)
        self.assertEqual(authority, "")
        self.assertEqual(self.extra(), 5 * 1024**3)
        self.assertEqual(gateway.requested, 0)
        txn = db.q1(self.conn, "SELECT * FROM transactions WHERE id = ?", (checkout.transaction_id,))
        self.assertEqual(txn["status"], "paid")
        redeemed = db.scalar(self.conn, "SELECT COUNT(*) FROM voucher_redemptions WHERE username='ali'")
        self.assertEqual(redeemed, 1)

    def test_gift_voucher_cannot_be_used_as_discount(self):
        gift = vouchers.create(self.conn, kind="gift", gift_bytes=1024**3)[0]
        checkout = payments.prepare_checkout(self.conn, "ali", self.package_id, gift, "203.0.113.9")
        self.assertFalse(checkout.ok)

    def test_redeem_gift_once_per_user(self):
        code = vouchers.create(self.conn, kind="gift", gift_bytes=2 * 1024**3)[0]
        first = vouchers.redeem_gift(self.conn, "ali", code)
        self.assertTrue(first.ok)
        self.assertEqual(self.extra(), 2 * 1024**3)
        second = vouchers.redeem_gift(self.conn, "ali", code)
        self.assertFalse(second.ok)
        self.assertEqual(self.extra(), 2 * 1024**3)

    def test_voucher_usage_cap(self):
        code = vouchers.create(self.conn, kind="gift", gift_bytes=1024**3, max_uses=1,
                               per_user_uses=5)[0]
        db.create_user(self.conn, "bob", "Secret123")
        self.assertTrue(vouchers.redeem_gift(self.conn, "ali", code).ok)
        self.assertFalse(vouchers.redeem_gift(self.conn, "bob", code).ok)

    def test_gateway_request_failure_does_not_credit(self):
        gateway = FakeGateway(request_ok=False)
        pr = gateway.request(1000, "x", "https://example/cb")
        self.assertFalse(pr.ok)
        self.assertEqual(self.extra(), 0)

    def test_recheck_stuck_uses_stored_authority(self):
        gateway = FakeGateway()
        checkout, _ = self.make_pending(gateway)
        outcome = payments.recheck_stuck(self.conn, gateway, checkout.transaction_id)
        self.assertEqual(outcome.kind, "paid")
        self.assertEqual(self.extra(), 5 * 1024**3)


if __name__ == "__main__":
    unittest.main()
