"""Regression tests for hardening sprint 3.

Covers: right-to-left X-Forwarded-For resolution, signed flash messages,
backup-restore re-authentication + throttling, atomic rate-limit
reservations, fail-closed RADIUS check view, unified credit settlement
(gift/bonus), cycle reset clearing passes, group rename/cycle_months
wiring, delete-user with multiple sessions, and archive retention.
"""

import unittest
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qs, quote, urlparse

from app import db, emergency, jalali, pages, routes_admin, security, users, vouchers, web, worker
from tests.helpers import FakeGateway, cookies_from, make_app, make_cfg, make_request

def _trusted():
    import ipaddress

    return (ipaddress.ip_network("10.0.0.0/8"),)


class ClientIpTest(unittest.TestCase):
    def test_appended_spoofed_first_entry_is_ignored(self):
        # Appending proxy: client smuggles "203.0.113.1", proxy appends the
        # real "198.51.100.7". Right-to-left walk must pick the real one.
        ip, behind = security.client_ip("10.1.2.3", "203.0.113.1, 198.51.100.7", _trusted())
        self.assertEqual((ip, behind), ("198.51.100.7", True))

    def test_trusted_middle_hop_is_skipped(self):
        ip, _ = security.client_ip("10.1.2.3", "198.51.100.7, 10.2.3.4", _trusted())
        self.assertEqual(ip, "198.51.100.7")

    def test_all_trusted_chain_falls_back_to_leftmost(self):
        ip, _ = security.client_ip("10.1.2.3", "10.9.9.9, 10.2.3.4", _trusted())
        self.assertEqual(ip, "10.9.9.9")


class FlashSigningTest(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg()

    def _req_with_query(self, query):
        req = make_request("GET", "/")
        req.raw_query = query
        return req

    def test_signed_flash_roundtrips(self):
        resp = pages.redirect_with("/buy", "پیام آزمایشی", cfg=self.cfg)
        location = resp.headers[0][1]
        query = urlparse(location).query
        flash = pages.flash_from(self._req_with_query(query), self.cfg)
        self.assertIn("پیام آزمایشی", flash)

    def test_unsigned_flash_is_dropped(self):
        req = self._req_with_query("m=" + quote("پیام جعلی") + "&t=err")
        self.assertEqual(pages.flash_from(req, self.cfg), "")

    def test_tampered_flash_is_dropped(self):
        resp = pages.redirect_with("/buy", "پیام واقعی", cfg=self.cfg)
        params = parse_qs(urlparse(resp.headers[0][1]).query)
        params["m"] = ["پیام دستکاری‌شده"]
        from urllib.parse import urlencode

        req = self._req_with_query(urlencode(params, doseq=True))
        self.assertEqual(pages.flash_from(req, self.cfg), "")


class DeleteUserTest(unittest.TestCase):
    def test_delete_with_two_open_sessions_does_not_crash(self):
        cfg = make_cfg()
        conn = db.get_conn(str(cfg.db_path))
        db.create_user(conn, "ali", "Secret123")
        for sid in ("s1", "s2"):
            conn.execute(
                "INSERT INTO radacct (acctsessionid, acctuniqueid, username)"
                " VALUES (?, ?, 'ali')", (sid, sid + "-u"))
        db.delete_user(conn, "ali")  # previously: UNIQUE constraint on kicks
        self.assertIsNone(db.get_subscriber(conn, "ali"))
        kicks = db.q(conn, "SELECT * FROM kicks WHERE username = 'ali'")
        self.assertEqual(len(kicks), 1)


class GroupWireTest(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg()
        self.conn = db.get_conn(str(self.cfg.db_path))

    def test_rename_syncs_radusergroup(self):
        users.save_group(self.conn, "alpha", default_gb=10, rate_limit="5M/5M",
                         shared_users=1, rollover=True, cycle_days=90, cycle_months=3)
        db.create_user(self.conn, "ali", "Secret123", group="alpha")
        gid = db.q1(self.conn, "SELECT id FROM user_groups WHERE name = 'alpha'")["id"]
        users.save_group(self.conn, "beta", default_gb=10, rate_limit="5M/5M",
                         shared_users=1, rollover=True, cycle_days=90, cycle_months=3,
                         group_id=gid)
        row = db.q1(self.conn, "SELECT groupname FROM radusergroup WHERE username = 'ali'")
        self.assertEqual(row["groupname"], "beta")
        sub = db.get_subscriber(self.conn, "ali")
        self.assertEqual(sub["group_name"], "beta")

    def test_cycle_months_drive_the_schedule(self):
        users.save_group(self.conn, "quarterly", default_gb=10, rate_limit="5M/5M",
                         shared_users=1, rollover=True, cycle_days=90, cycle_months=3)
        db.create_user(self.conn, "ali", "Secret123", group="quarterly")
        group = db.q1(self.conn, "SELECT * FROM user_groups WHERE name = 'quarterly'")
        self.assertEqual(group["cycle_months"], 3)
        sub = db.get_subscriber(self.conn, "ali")
        self.assertEqual(sub["next_reset_jalali"],
                         jalali.add_jalali_months(sub["cycle_start_jalali"], 3))


class FailClosedViewTest(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg()
        self.conn = db.get_conn(str(self.cfg.db_path))

    def test_orphan_radcheck_row_is_rejected(self):
        self.conn.execute(
            "INSERT INTO radcheck (username, attribute, op, value)"
            " VALUES ('ghost', 'Cleartext-Password', ':=', 'whatever')")
        rows = [(r["attribute"], r["value"]) for r in db.q(
            self.conn, "SELECT attribute, value FROM v_radius_check WHERE username = 'ghost'")]
        self.assertIn(("Auth-Type", "Reject"), rows)

    def test_subscriber_with_missing_group_is_rejected(self):
        db.create_user(self.conn, "carol", "Secret123")
        self.conn.execute("PRAGMA foreign_keys = OFF")
        self.conn.execute("UPDATE subscribers SET group_id = 99999 WHERE username = 'carol'")
        self.conn.execute("PRAGMA foreign_keys = ON")
        rows = [(r["attribute"], r["value"]) for r in db.q(
            self.conn, "SELECT attribute, value FROM v_radius_check WHERE username = 'carol'")]
        self.assertIn(("Auth-Type", "Reject"), rows)


class CreditSettlementTest(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg()
        self.conn = db.get_conn(str(self.cfg.db_path))
        db.create_user(self.conn, "ali", "Secret123", base_bytes=10 * 1024**3)

    def test_gift_credit_settles_active_pass_and_overshoot(self):
        self.conn.execute(
            "UPDATE subscribers SET used_bytes = base_quota_bytes WHERE username = 'ali'")
        ok, _ = emergency.grant(self.conn, "ali", self.cfg)
        self.assertTrue(ok)
        # Emergency usage pushes 5 MiB past the old quota.
        self.conn.execute(
            "UPDATE subscribers SET used_bytes = used_bytes + ? WHERE username = 'ali'",
            (5 * 1024**2,))
        code = vouchers.create(self.conn, kind="gift", gift_bytes=1024**3)[0]
        result = vouchers.redeem_gift(self.conn, "ali", code)
        self.assertTrue(result.ok)
        sub = db.get_subscriber(self.conn, "ali")
        self.assertEqual(sub["emergency_until"], 0)
        self.assertEqual(sub["extra_quota_bytes"], 1024**3 + 5 * 1024**2)

    def test_bulk_bonus_does_not_reenable_disabled_account(self):
        db.create_user(self.conn, "bob", "Secret123")
        self.conn.execute("UPDATE subscribers SET enabled = 0 WHERE username = 'bob'")
        self.assertEqual(users.bulk_bonus(self.conn, ["bob"], None, 1024**3), 1)
        sub = db.get_subscriber(self.conn, "bob")
        self.assertEqual(sub["enabled"], 0)
        self.assertEqual(sub["extra_quota_bytes"], 1024**3)

    def test_cycle_reset_clears_emergency_pass(self):
        self.conn.execute(
            "UPDATE subscribers SET used_bytes = base_quota_bytes WHERE username = 'ali'")
        ok, _ = emergency.grant(self.conn, "ali", self.cfg)
        self.assertTrue(ok)
        db.reset_usage(self.conn, "ali")
        sub = db.get_subscriber(self.conn, "ali")
        self.assertEqual(sub["emergency_until"], 0)
        self.assertEqual(sub["emergency_limit_used_bytes"], 0)


class LimiterReserveTest(unittest.TestCase):
    def test_reserve_is_atomic_under_parallel_burst(self):
        limiter = security.RateLimiter()
        with ThreadPoolExecutor(max_workers=20) as pool:
            results = list(pool.map(
                lambda _: limiter.try_reserve([("b", "k", 8)], 300), range(24)))
        self.assertEqual(results.count(0), 8)
        self.assertTrue(all(w > 0 for w in results if w != 0))


class RestoreReauthTest(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg()
        self.app = make_app(self.cfg, gateway=FakeGateway())
        self.conn = self.app.conn
        db.create_user(self.conn, "ali", "Secret123")
        resp = self.app.dispatch(make_request(
            "POST", "/admin/login",
            form={"username": "admin", "password": "AdminPass123"}))
        self.assertEqual(resp.status, 303)
        self.cookies = cookies_from(resp)
        payload = security.unsign_payload(self.cfg.secret_key, self.cookies["mr_a"])
        self.csrf = security.csrf_token(self.cfg.secret_key, payload["sid"])
        backup_path = worker.backup_now(self.cfg, self.conn)
        self.backup_data = backup_path.read_bytes()
        db.create_user(self.conn, "marker", "Secret123")

    def call_restore(self, password):
        req = make_request("POST", "/admin/backup/restore", cookies=self.cookies)
        req.client_ip = "203.0.113.5"
        req.form = {"_csrf": self.csrf, "password": password}
        req.files = {"file": web.Upload("radius-test.db", "application/x-sqlite3",
                                        self.backup_data)}
        return routes_admin.backup_restore(req, self.app)

    def test_wrong_password_blocks_restore_correct_password_allows(self):
        resp = self.call_restore("wrong-password")
        self.assertEqual(resp.status, 303)
        self.assertIsNotNone(db.get_subscriber(self.conn, "marker"))
        resp = self.call_restore("AdminPass123")
        self.assertEqual(resp.status, 303)
        self.assertIsNone(db.get_subscriber(self.conn, "marker"))

    def test_reauth_attempts_are_throttled(self):
        for _ in range(5):
            self.call_restore("wrong-password")
        resp = self.call_restore("AdminPass123")
        self.assertEqual(resp.status, 303)
        location = resp.headers[0][1]
        self.assertIn(quote("قفل"), location)
        self.assertIsNotNone(db.get_subscriber(self.conn, "marker"))


class ArchiveRetentionTest(unittest.TestCase):
    def test_archive_rows_older_than_twice_retention_are_deleted(self):
        cfg = make_cfg()
        conn = db.get_conn(str(cfg.db_path))
        conn.execute(
            "INSERT INTO radacct_archive (acctsessionid, username, acctstarttime, acctstoptime)"
            " VALUES ('old', 'ali', '2020-01-01 00:00:00', '2020-01-01 01:00:00')")
        conn.execute(
            "INSERT INTO radacct_archive (acctsessionid, username, acctstarttime, acctstoptime)"
            " VALUES ('recent', 'ali', datetime('now', '-10 days'), datetime('now', '-10 days'))")
        stats = worker.prune(conn, prune_days=30, archive_days=120)
        self.assertEqual(stats["archive_expired"], 1)
        sids = [r["acctsessionid"] for r in
                db.q(conn, "SELECT acctsessionid FROM radacct_archive")]
        self.assertEqual(sids, ["recent"])


class SidebarShellTest(unittest.TestCase):
    def test_admin_pages_use_sidebar_login_is_plain(self):
        cfg = make_cfg()
        app = make_app(cfg, gateway=FakeGateway())
        login_page = app.dispatch(make_request("GET", "/admin/login"))
        self.assertEqual(login_page.status, 200)
        self.assertNotIn(b'id="sidebar"', login_page.body)

        resp = app.dispatch(make_request(
            "POST", "/admin/login",
            form={"username": "admin", "password": "AdminPass123"}))
        self.assertEqual(resp.status, 303)
        page = app.dispatch(make_request(
            "GET", "/admin", cookies=cookies_from(resp)))
        self.assertEqual(page.status, 200)
        self.assertIn(b'id="sidebar"', page.body)
        self.assertIn(b'id="colBtn"', page.body)
        self.assertIn(b'id="themeBtn"', page.body)
        self.assertIn(b'class="ic chev"', page.body)
        self.assertIn(b'/admin/backup', page.body)

    def test_dastkhat_webfonts_are_served(self):
        app = make_app(make_cfg(), gateway=FakeGateway())
        css = app.dispatch(make_request("GET", "/static/app.css"))
        self.assertIn(b'[data-theme="dark"]', css.body)
        self.assertIn(b"prefers-color-scheme: dark", css.body)
        for name in ("Dastkhat-Variable.woff2", "DastkhatFaNum-Variable.woff2"):
            resp = app.dispatch(make_request("GET", f"/static/fonts/{name}"))
            self.assertEqual(resp.status, 200, name)
            self.assertEqual(resp.content_type, "font/woff2", name)
            self.assertGreater(len(resp.body), 100 * 1024, name)


if __name__ == "__main__":
    unittest.main()
