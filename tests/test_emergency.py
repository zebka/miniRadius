import time
import unittest
from unittest import mock

from app import db, emergency, payments, radius, worker
from tests.helpers import FakeGateway, make_cfg


class EmergencyTest(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg(EMERGENCY_SECONDS="300", EMERGENCY_BYTES=str(25 * 1024**2),
                            EMERGENCY_DAILY_LIMIT="2")
        self.conn = db.get_conn(str(self.cfg.db_path))
        db.create_user(self.conn, "ali", "Secret123", group="default",
                       base_bytes=10 * 1024**3)

    def exhaust(self):
        self.conn.execute(
            "UPDATE subscribers SET used_bytes = base_quota_bytes + extra_quota_bytes "
            "WHERE username = 'ali'")

    def view_rows(self, view="v_radius_check"):
        return [(r["attribute"], r["value"]) for r in
                db.q(self.conn, f"SELECT * FROM {view} WHERE username='ali'")]

    def test_grant_requires_exhausted_enabled_user_and_no_active_pass(self):
        ok, _ = emergency.grant(self.conn, "ali", self.cfg)
        self.assertFalse(ok)  # still has quota
        self.exhaust()
        ok, message = emergency.grant(self.conn, "ali", self.cfg)
        self.assertTrue(ok, message)
        self.assertFalse(emergency.grant(self.conn, "ali", self.cfg)[0])  # already active
        self.conn.execute("UPDATE subscribers SET enabled = 0 WHERE username = 'ali'")
        self.conn.execute("UPDATE subscribers SET emergency_until = 0 WHERE username = 'ali'")
        self.assertFalse(emergency.grant(self.conn, "ali", self.cfg)[0])

    def test_radius_views_allow_login_and_return_limited_reply(self):
        self.exhaust()
        self.assertIn(("Auth-Type", "Reject"), self.view_rows())
        emergency.grant(self.conn, "ali", self.cfg)
        self.assertNotIn(("Auth-Type", "Reject"), self.view_rows())
        reply = dict(self.view_rows("v_radius_reply"))
        self.assertEqual(reply["Mikrotik-Rate-Limit"], "1M/1M")
        self.assertEqual(reply["Mikrotik-Total-Limit"], str(25 * 1024**2))
        self.assertEqual(reply["Mikrotik-Total-Limit-Gigawords"], "0")
        self.assertEqual(reply["Port-Limit"], "1")
        self.assertLessEqual(int(reply["Session-Timeout"]), 300)
        self.assertGreater(int(reply["Session-Timeout"]), 0)

    def test_unused_pass_does_not_bypass_reject(self):
        """Zero quota rejects even when the daily allowance is untouched."""
        self.exhaust()
        sub = db.get_subscriber(self.conn, "ali")
        self.assertEqual(sub["emergency_count_today"], 0)
        self.assertLess(sub["emergency_count_today"], int(self.cfg.emergency_daily_limit))
        self.assertIn(("Auth-Type", "Reject"), self.view_rows())

    def test_expired_or_disabled_pass_still_rejects(self):
        self.exhaust()
        self.assertTrue(emergency.grant(self.conn, "ali", self.cfg)[0])
        self.assertNotIn(("Auth-Type", "Reject"), self.view_rows())
        # Expired: RADIUS must fall back to Reject.
        self.conn.execute(
            "UPDATE subscribers SET emergency_until = 1 WHERE username = 'ali'")
        self.assertIn(("Auth-Type", "Reject"), self.view_rows())
        # Disabled accounts never use a pass, even a fresh one.
        self.conn.execute(
            "UPDATE subscribers SET enabled = 0, emergency_until = unixepoch() + 300, "
            "emergency_limit_used_bytes = used_bytes + ? WHERE username = 'ali'",
            (25 * 1024**2,))
        self.assertIn(("Auth-Type", "Reject"), self.view_rows())

    def test_total_limit_is_never_zero_on_accept(self):
        # At zero quota the request is rejected; the reply value is defensive
        # only, but it must not be the "unlimited" value 0.
        self.exhaust()
        self.assertIn(("Auth-Type", "Reject"), self.view_rows())
        reply = dict(self.view_rows("v_radius_reply"))
        self.assertNotEqual(reply["Mikrotik-Total-Limit"], "0")
        self.assertEqual(reply["Mikrotik-Total-Limit-Gigawords"], "0")

        # One byte left is still an accept, and it carries exactly 1 byte.
        self.conn.execute(
            "UPDATE subscribers SET used_bytes = base_quota_bytes - 1 "
            "WHERE username = 'ali'")
        reply = dict(self.view_rows("v_radius_reply"))
        self.assertEqual(reply["Mikrotik-Total-Limit"], "1")

        # An active pass reports strictly the pass remainder, never 0.
        self.exhaust()
        self.assertTrue(emergency.grant(self.conn, "ali", self.cfg)[0])
        sub = db.get_subscriber(self.conn, "ali")
        reply = dict(self.view_rows("v_radius_reply"))
        remaining = (int(reply["Mikrotik-Total-Limit"]) +
                     int(reply["Mikrotik-Total-Limit-Gigawords"]) * 2**32)
        self.assertGreater(remaining, 0)
        self.assertEqual(remaining, sub["emergency_limit_used_bytes"] - sub["used_bytes"])

    def test_daily_limit_resets_per_jalali_day(self):
        self.exhaust()
        self.assertTrue(emergency.grant(self.conn, "ali", self.cfg)[0])
        self.conn.execute("UPDATE subscribers SET emergency_until = 1, "
                          "emergency_limit_used_bytes = 0 WHERE username = 'ali'")
        self.assertTrue(emergency.grant(self.conn, "ali", self.cfg)[0])
        self.conn.execute("UPDATE subscribers SET emergency_until = 1, "
                          "emergency_limit_used_bytes = 0 WHERE username = 'ali'")
        self.assertFalse(emergency.grant(self.conn, "ali", self.cfg)[0])
        # A different Jalali day resets the counter.
        self.conn.execute("UPDATE subscribers SET emergency_day_jalali = '1400-01-01' "
                          "WHERE username = 'ali'")
        self.assertTrue(emergency.grant(self.conn, "ali", self.cfg)[0])

    def test_expiry_enqueues_kick_and_sends_disconnect(self):
        self.exhaust()
        emergency.grant(self.conn, "ali", self.cfg)
        self.conn.execute(
            """INSERT INTO radacct (acctsessionid, acctuniqueid, username, acctstarttime)
               VALUES ('s1', 's1-u', 'ali', datetime('now'))""")
        self.conn.execute("UPDATE subscribers SET emergency_until = 1 WHERE username = 'ali'")
        stats = worker.enforce(self.conn)
        self.assertEqual(stats["expired_passes"], 1)
        row = db.q1(self.conn, "SELECT * FROM kicks WHERE username = 'ali'")
        self.assertEqual(row["reason"], "emergency-expired")
        with mock.patch.object(radius, "send_disconnect",
                               return_value=radius.KickResult(True, "Disconnect-ACK")) as send:
            self.assertEqual(worker.process_kicks(self.cfg, self.conn), 1)
            send.assert_called_once()
        row = db.q1(self.conn, "SELECT * FROM kicks WHERE username = 'ali'")
        self.assertEqual(row["state"], "acked")
        self.assertEqual(row["done"], 1)

    def test_payment_covers_emergency_overshoot_and_is_idempotent(self):
        self.exhaust()
        emergency.grant(self.conn, "ali", self.cfg)
        # 10 MiB consumed during the emergency pass, beyond the old quota.
        self.conn.execute("UPDATE subscribers SET used_bytes = used_bytes + ? WHERE username = 'ali'",
                          (10 * 1024**2,))
        package_id = db.scalar(self.conn, "SELECT id FROM packages LIMIT 1", (), 0)
        if not package_id:
            self.conn.execute(
                "INSERT INTO packages (name, bytes, price_irr) VALUES ('test', ?, ?)",
                (1024**3, 10000))
            package_id = db.scalar(self.conn, "SELECT MAX(id) FROM packages")
        checkout = payments.prepare_checkout(self.conn, "ali", int(package_id))
        self.assertTrue(checkout.ok)
        gateway = FakeGateway(verify_code=100)
        self.assertTrue(payments.attach_authority(
            self.conn, checkout.transaction_id, gateway.authority))
        outcome = payments.verify_and_credit(self.conn, gateway, gateway.authority, "OK")
        self.assertEqual(outcome.kind, "paid")
        sub = db.get_subscriber(self.conn, "ali")
        self.assertEqual(sub["emergency_until"], 0)
        expected = int(checkout.bytes) + 10 * 1024**2
        self.assertEqual(sub["extra_quota_bytes"], expected)
        kick = db.q1(self.conn, "SELECT reason FROM kicks WHERE username = 'ali'")
        self.assertEqual(kick["reason"], "payment-credit")
        again = payments.verify_and_credit(self.conn, gateway, gateway.authority, "OK")
        self.assertEqual(again.kind, "already")
        self.assertEqual(db.get_subscriber(self.conn, "ali")["extra_quota_bytes"], expected)

    def test_code_101_on_unpaid_row_credits(self):
        package_id = db.scalar(self.conn, "SELECT id FROM packages LIMIT 1", (), 0)
        if not package_id:
            self.conn.execute(
                "INSERT INTO packages (name, bytes, price_irr) VALUES ('test', ?, ?)",
                (1024**3, 10000))
            package_id = db.scalar(self.conn, "SELECT MAX(id) FROM packages")
        checkout = payments.prepare_checkout(self.conn, "ali", int(package_id))
        gateway = FakeGateway(verify_code=101)
        self.assertTrue(payments.attach_authority(
            self.conn, checkout.transaction_id, gateway.authority))
        outcome = payments.verify_and_credit(self.conn, gateway, gateway.authority, "OK")
        self.assertEqual(outcome.kind, "paid")
        self.assertEqual(db.get_subscriber(self.conn, "ali")["extra_quota_bytes"], 1024**3)

    def test_active_pass_uses_fixed_epoch_not_wall_clock_at_grant(self):
        self.exhaust()
        before = int(time.time())
        emergency.grant(self.conn, "ali", self.cfg, now=before)
        sub = db.get_subscriber(self.conn, "ali")
        self.assertEqual(sub["emergency_until"], before + 300)
        self.assertTrue(emergency.active(sub, before + 10))
        self.assertFalse(emergency.active(sub, before + 301))


if __name__ == "__main__":
    unittest.main()
