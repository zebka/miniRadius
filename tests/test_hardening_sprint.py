"""Regression tests for the pre-production hardening sprint.

Covers: acctuniqueid dedupe/unique index, discount-voucher reservation at
checkout, PSP transport-error handling, fail-fast configuration, restore
upload cap, and readiness-aware /healthz.
"""

import sqlite3
import unittest
from pathlib import Path

from app import db, payments, vouchers, worker
from app.gateways.base import PaymentVerify
from tests.helpers import FakeGateway, make_app, make_cfg, make_request

ROOT = Path(__file__).resolve().parents[1]


class ConfigFailFastTest(unittest.TestCase):
    def test_known_placeholder_secret_rejected(self):
        with self.assertRaises(ValueError):
            make_cfg(RADIUS_SECRET="testing123")

    def test_short_secret_rejected(self):
        with self.assertRaises(ValueError):
            make_cfg(RADIUS_SECRET="shorty-123")

    def test_missing_secret_rejected(self):
        with self.assertRaises(ValueError):
            make_cfg(RADIUS_SECRET="")

    def test_invalid_admin_cidr_rejected_not_dropped(self):
        with self.assertRaises(ValueError):
            make_cfg(ADMIN_ALLOWED_CIDRS="203.0.113.0/33")

    def test_invalid_trusted_proxy_cidr_rejected(self):
        with self.assertRaises(ValueError):
            make_cfg(TRUSTED_PROXIES="not-a-cidr")

    def test_non_numeric_limit_rejected(self):
        with self.assertRaises(ValueError):
            make_cfg(LOGIN_RATE_LIMIT="abc")

    def test_zero_login_limit_rejected(self):
        with self.assertRaises(ValueError):
            make_cfg(LOGIN_RATE_LIMIT="0")

    def test_short_secret_key_rejected(self):
        with self.assertRaises(ValueError):
            make_cfg(SECRET_KEY="tooshort")

    def test_entrypoint_enforces_the_same_rules(self):
        entrypoint = (ROOT / "entrypoint.sh").read_text(encoding="utf-8")
        self.assertIn("at least 16 characters", entrypoint)
        self.assertIn("invalid NAS_CLIENT_CIDR", entrypoint)
        self.assertIn("testing123", entrypoint)


class RadacctDedupeTest(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg()
        self.conn = db.get_conn(str(self.cfg.db_path))
        db.create_user(self.conn, "ali", "Secret123")

    def _insert_session(self, unique_id, in_octets=1000, out_octets=2000):
        self.conn.execute(
            "INSERT INTO radacct (acctsessionid, acctuniqueid, username,"
            " acctinputoctets, acctoutputoctets) VALUES (?, ?, 'ali', ?, ?)",
            ("S1", unique_id, in_octets, out_octets))

    def _used(self):
        return int(db.get_subscriber(self.conn, "ali")["used_bytes"])

    def test_legacy_duplicates_are_deduped_and_usage_corrected(self):
        # Simulate a pre-fix database: drop the unique index, then insert the
        # same session twice (retransmitted Start after a radiusd restart).
        self.conn.execute("DROP INDEX idx_radacct_uniqueid")
        self._insert_session("U1")
        self._insert_session("U1")
        self.assertEqual(self._used(), 6000)  # double-counted, as before

        db.init_db(str(self.cfg.db_path), self.cfg.default_group,
                   self.cfg.default_monthly_bytes, self.cfg.default_rate_limit,
                   self.cfg.cycle_days)
        count = db.scalar(self.conn,
                          "SELECT COUNT(*) FROM radacct WHERE acctuniqueid = 'U1'")
        self.assertEqual(count, 1)
        self.assertEqual(self._used(), 3000)

    def test_unique_index_rejects_second_row_for_same_session(self):
        self._insert_session("U2", 0, 0)
        with self.assertRaises(sqlite3.IntegrityError):
            self._insert_session("U2", 0, 0)

    def test_on_conflict_start_syntax_is_accepted(self):
        # The exact conflict shape used by queries.conf's Start query.
        sql = ("INSERT INTO radacct (acctsessionid, acctuniqueid, username,"
               " acctinputoctets, acctoutputoctets, acctupdatetime)"
               " VALUES ('S1', 'U3', 'ali', 0, 0, datetime('now'))"
               " ON CONFLICT(acctuniqueid) WHERE acctuniqueid <> ''"
               " DO UPDATE SET acctupdatetime = datetime('now')")
        self.conn.execute(sql)
        self.conn.execute(sql)  # retransmitted Start: absorbed, not duplicated
        count = db.scalar(self.conn,
                          "SELECT COUNT(*) FROM radacct WHERE acctuniqueid = 'U3'")
        self.assertEqual(count, 1)


class _TransportGateway:
    name = "transport-fake"

    def verify(self, authority, amount_irr):
        return PaymentVerify(ok=False, code=0, message="timed out",
                             transport_error=True)


class VoucherReservationTest(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg()
        self.conn = db.get_conn(str(self.cfg.db_path))
        db.create_user(self.conn, "ali", "Secret123")
        db.create_user(self.conn, "bob", "Secret123")
        with db.transaction(self.conn):
            cur = self.conn.execute(
                "INSERT INTO packages (name, bytes, price_irr) VALUES ('5GB', ?, 500000)",
                (5 * 1024**3,))
            self.package_id = cur.lastrowid

    def test_pending_checkout_reserves_single_use_code(self):
        code = vouchers.create(self.conn, kind="discount", discount_percent=50,
                               max_uses=1, per_user_uses=5)[0]
        first = payments.prepare_checkout(self.conn, "ali", self.package_id, code)
        self.assertTrue(first.ok, first.message)
        self.assertFalse(first.free)
        # A second, parallel checkout must not spend the same code again,
        # even though nothing has been paid or redeemed yet.
        second = payments.prepare_checkout(self.conn, "bob", self.package_id, code)
        self.assertFalse(second.ok)
        # Nor may the same user open a second pending checkout with it.
        again = payments.prepare_checkout(self.conn, "ali", self.package_id, code)
        self.assertFalse(again.ok)

    def test_free_checkout_consumes_code_immediately(self):
        code = vouchers.create(self.conn, kind="discount", discount_percent=100,
                               per_user_uses=1)[0]
        first = payments.prepare_checkout(self.conn, "ali", self.package_id, code)
        self.assertTrue(first.ok, first.message)
        self.assertTrue(first.free)
        second = payments.prepare_checkout(self.conn, "ali", self.package_id, code)
        self.assertFalse(second.ok)

    def test_transport_error_leaves_transaction_payable(self):
        checkout = payments.prepare_checkout(self.conn, "ali", self.package_id)
        self.assertTrue(checkout.ok, checkout.message)
        gateway = FakeGateway()
        self.assertTrue(payments.attach_authority(
            self.conn, checkout.transaction_id, gateway.authority))

        outcome = payments.verify_and_credit(self.conn, _TransportGateway(),
                                             gateway.authority, "OK")
        self.assertEqual(outcome.kind, "pending")
        txn = db.q1(self.conn, "SELECT status FROM transactions WHERE id = ?",
                    (checkout.transaction_id,))
        self.assertEqual(txn["status"], "awaiting_payment")

        paid = payments.verify_and_credit(self.conn, gateway, gateway.authority, "OK")
        self.assertEqual(paid.kind, "paid")


class HealthzTest(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg()
        self.app = make_app(self.cfg, gateway=FakeGateway())
        self.conn = self.app.conn

    def test_fresh_worker_is_healthy(self):
        worker.heartbeat(self.conn)
        resp = self.app.dispatch(make_request("GET", "/healthz"))
        self.assertEqual(resp.status, 200)
        self.assertIn(b'"worker": "ok"', resp.body)

    def test_stale_worker_is_unhealthy(self):
        worker.heartbeat(self.conn)
        self.conn.execute(
            "UPDATE worker_status SET last_tick = datetime('now', '-2 hours')"
            " WHERE name = 'kicker'")
        resp = self.app.dispatch(make_request("GET", "/healthz"))
        self.assertEqual(resp.status, 503)
        self.assertIn(b"stale", resp.body)

    def test_stale_backup_is_unhealthy(self):
        worker.heartbeat(self.conn)
        with db.transaction(self.conn):
            db.set_setting(self.conn, "last_backup",
                           db.q1(self.conn,
                                 "SELECT datetime('now', '-3 days') AS t")["t"])
        resp = self.app.dispatch(make_request("GET", "/healthz"))
        self.assertEqual(resp.status, 503)
        self.assertIn(b'"backup": "stale"', resp.body)


class RestoreCapTest(unittest.TestCase):
    def test_restore_cap_is_separate_and_large_by_default(self):
        cfg = make_cfg()
        self.assertGreater(cfg.restore_max_upload_bytes, cfg.max_upload_bytes)
        self.assertEqual(cfg.restore_max_upload_bytes, 512 * 1024**2)

    def test_restore_cap_is_configurable(self):
        cfg = make_cfg(RESTORE_MAX_UPLOAD_MB="64")
        self.assertEqual(cfg.restore_max_upload_bytes, 64 * 1024**2)


if __name__ == "__main__":
    unittest.main()
