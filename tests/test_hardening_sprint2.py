"""Regression tests for hardening sprint 2 (short-term correctness).

Covers: Jalali leap-year single-sourcing, monotonic accounting (no quota
refunds from counter regressions), zombie-session closing, kick
revalidation, scheduled-boundary cycle rollovers, and portal gates for
forced password change / disabled accounts.
"""

import unittest
from datetime import date

from app import db, jalali, security, users, worker
from tests.helpers import FakeGateway, cookies_from, make_app, make_cfg, make_request


class JalaliConsistencyTest(unittest.TestCase):
    def test_leap_matches_conversion_for_1300_to_1500(self):
        for jy in range(1300, 1501):
            start = date(*jalali.jalali_to_gregorian(jy, 1, 1))
            end = date(*jalali.jalali_to_gregorian(jy + 1, 1, 1))
            expected_leap = (end - start).days == 366
            self.assertEqual(jalali.is_leap(jy), expected_leap, jy)
            self.assertEqual(jalali.month_days(jy, 12),
                             30 if expected_leap else 29, jy)

    def test_roundtrip_all_days_1404_to_1412(self):
        for jy in range(1404, 1413):
            for jm in range(1, 13):
                for jd in range(1, jalali.month_days(jy, jm) + 1):
                    gy, gm, gd = jalali.jalali_to_gregorian(jy, jm, jd)
                    self.assertEqual(jalali.gregorian_to_jalali(gy, gm, gd),
                                     (jy, jm, jd))
                    self.assertTrue(jalali.is_valid_jalali(
                        jalali.format_jalali((jy, jm, jd))))

    def test_previously_broken_dates_are_consistent(self):
        # 1407-12-30 used to validate but crash the converter; 1408-12-30
        # used to convert but fail validation.
        for value in ("1407-12-30", "1408-12-29", "1408-12-30", "1411-12-30"):
            valid = jalali.is_valid_jalali(value)
            try:
                jalali.jalali_to_date(value)
                converted = True
            except ValueError:
                converted = False
            self.assertEqual(valid, converted, value)


class CounterRegressionTest(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg()
        self.conn = db.get_conn(str(self.cfg.db_path))
        db.create_user(self.conn, "ali", "Secret123", base_bytes=10 * 1024**3)
        self.conn.execute(
            "INSERT INTO radacct (acctsessionid, acctuniqueid, username,"
            " acctinputoctets, acctoutputoctets) VALUES ('s1', 's1-u', 'ali', 10000, 0)")
        self.rid = db.scalar(self.conn, "SELECT radacctid FROM radacct")

    def used(self):
        return int(db.get_subscriber(self.conn, "ali")["used_bytes"])

    # Mirrors the monotonic UPDATE in queries.conf: MAX on the combined
    # 64-bit counter, then split back into gigawords/octets.
    MONOTONIC = (
        "UPDATE radacct SET"
        " acctinputoctets = MAX(acctinputgigawords * 4294967296 + acctinputoctets,"
        " ? * 4294967296 + ?) % 4294967296,"
        " acctinputgigawords = MAX(acctinputgigawords * 4294967296 + acctinputoctets,"
        " ? * 4294967296 + ?) / 4294967296"
        " WHERE radacctid = ?")

    def test_counter_regression_never_refunds_quota(self):
        self.assertEqual(self.used(), 10000)
        # Backstop: a direct regressing write is clamped by the trigger.
        self.conn.execute(
            "UPDATE radacct SET acctinputoctets = 200 WHERE radacctid = ?", (self.rid,))
        self.assertEqual(self.used(), 10000)

        # Production path on a fresh row: the combined-MAX interim keeps the
        # row monotonic, so later growth counts once from the high-water mark.
        self.conn.execute(
            "INSERT INTO radacct (acctsessionid, acctuniqueid, username,"
            " acctinputoctets, acctoutputoctets) VALUES ('s2', 's2-u', 'ali', 10000, 0)")
        rid2 = db.scalar(self.conn, "SELECT MAX(radacctid) FROM radacct")
        self.assertEqual(self.used(), 20000)
        self.conn.execute(self.MONOTONIC, (0, 12000, 0, 12000, rid2))
        self.assertEqual(self.used(), 22000)
        self.conn.execute(self.MONOTONIC, (0, 300, 0, 300, rid2))
        self.assertEqual(self.used(), 22000)

    def test_combined_max_survives_gigawords_wrap(self):
        # 4 GiB in + 100 low octets, then a wrap: gigawords 1, octets 50 is
        # *ahead* combined even though the low word decreased.
        self.conn.execute(
            "UPDATE radacct SET acctinputgigawords = 1, acctinputoctets = 100"
            " WHERE radacctid = ?", (self.rid,))
        after_wrap_setup = self.used()
        self.conn.execute(self.MONOTONIC, (1, 50, 1, 50, self.rid))
        self.assertEqual(self.used(), after_wrap_setup)


class ZombiePruneTest(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg()
        self.conn = db.get_conn(str(self.cfg.db_path))
        db.create_user(self.conn, "ali", "Secret123")

    def test_stale_open_session_is_closed_counters_preserved(self):
        self.conn.execute(
            "INSERT INTO radacct (acctsessionid, acctuniqueid, username,"
            " acctstarttime, acctupdatetime, acctinputoctets)"
            " VALUES ('old', 'old-u', 'ali', '2020-01-01 00:00:00',"
            " '2020-01-01 00:00:00', 5000)")
        stats = worker.prune(self.conn)
        self.assertEqual(stats["zombies"], 1)
        row = db.q1(self.conn, "SELECT * FROM radacct WHERE acctuniqueid = 'old-u'")
        self.assertTrue(row["acctstoptime"])
        self.assertEqual(row["acctterminatecause"], "Zombie-Timeout")
        used = int(db.get_subscriber(self.conn, "ali")["used_bytes"])
        self.assertEqual(used, 5000)

    def test_fresh_open_session_is_not_zombie(self):
        self.conn.execute(
            "INSERT INTO radacct (acctsessionid, acctuniqueid, username,"
            " acctstarttime, acctupdatetime)"
            " VALUES ('new', 'new-u', 'ali', datetime('now'), datetime('now'))")
        stats = worker.prune(self.conn)
        self.assertEqual(stats["zombies"], 0)
        row = db.q1(self.conn, "SELECT acctstoptime FROM radacct WHERE acctuniqueid = 'new-u'")
        self.assertIsNone(row["acctstoptime"])


class KickRevalidationTest(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg()
        self.conn = db.get_conn(str(self.cfg.db_path))
        db.create_user(self.conn, "ali", "Secret123", base_bytes=1024**3)
        self.conn.execute(
            "INSERT INTO radacct (acctsessionid, acctuniqueid, username)"
            " VALUES ('s1', 's1-u', 'ali')")

    def test_policy_kick_voided_after_recredit(self):
        self.assertEqual(db.enqueue_kick(self.conn, "ali", "quota-exhausted", "s1"), 1)
        # The user is credited before the worker reaches the kick.
        self.conn.execute(
            "UPDATE subscribers SET extra_quota_bytes = extra_quota_bytes + ?"
            " WHERE username = 'ali'", (1024**3,))
        worker.process_kicks(self.cfg, self.conn)
        kick = db.q1(self.conn, "SELECT * FROM kicks WHERE username = 'ali'")
        self.assertEqual(kick["state"], "void")
        self.assertEqual(kick["attempts"], 0)
        self.assertEqual(kick["done"], 1)

    def test_manual_kick_still_fires(self):
        db.enqueue_kick(self.conn, "ali", "manual", "s1")
        worker.process_kicks(self.cfg, self.conn)
        kick = db.q1(self.conn, "SELECT * FROM kicks WHERE username = 'ali'")
        # radclient is /nonexistent in tests: the attempt happened and failed.
        self.assertEqual(kick["attempts"], 1)
        self.assertEqual(kick["state"], "sent")

    def test_disabled_policy_kick_fires(self):
        db.create_user(self.conn, "bob", "Secret123")
        self.conn.execute(
            "INSERT INTO radacct (acctsessionid, acctuniqueid, username)"
            " VALUES ('s9', 's9-u', 'bob')")
        self.conn.execute("UPDATE subscribers SET enabled = 0 WHERE username = 'bob'")
        db.enqueue_kick(self.conn, "bob", "disabled", "s9")
        worker.process_kicks(self.cfg, self.conn)
        kick = db.q1(self.conn, "SELECT * FROM kicks WHERE username = 'bob'")
        self.assertEqual(kick["attempts"], 1)


class RolloverScheduleTest(unittest.TestCase):
    def test_missed_cycles_anchor_to_schedule_and_reset_once(self):
        cfg = make_cfg()
        conn = db.get_conn(str(cfg.db_path))
        db.create_user(conn, "ali", "Secret123")
        today = jalali.today_jalali()
        anchor = jalali.add_jalali_months(today, -3)
        conn.execute(
            "UPDATE subscribers SET used_bytes = 12345, cycle_start_jalali = ?,"
            " next_reset_jalali = ? WHERE username = 'ali'",
            (anchor, jalali.add_jalali_months(anchor, 1)))
        self.assertEqual(users.run_cycle_rollovers(conn), 1)
        sub = db.get_subscriber(conn, "ali")
        self.assertEqual(sub["used_bytes"], 0)
        self.assertGreater(sub["next_reset_jalali"], today)
        self.assertLessEqual(sub["cycle_start_jalali"], today)
        self.assertGreaterEqual(sub["cycle_start_jalali"],
                                jalali.add_jalali_months(anchor, 1))
        # Not reset again on the next tick.
        self.assertEqual(users.run_cycle_rollovers(conn), 0)


class PortalGateTest(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg()
        self.app = make_app(self.cfg, gateway=FakeGateway())
        self.conn = self.app.conn
        db.create_user(self.conn, "ali", "Secret123")

    def login_cookies(self, password="Secret123"):
        resp = self.app.dispatch(make_request(
            "POST", "/login", form={"username": "ali", "password": password}))
        self.assertEqual(resp.status, 303)
        return cookies_from(resp)

    def csrf(self, cookies):
        payload = security.unsign_payload(self.cfg.secret_key, cookies["mr_s"])
        return security.csrf_token(self.cfg.secret_key, payload["sid"])

    def test_must_change_password_gates_until_changed(self):
        cookies = self.login_cookies()
        self.assertEqual(self.app.dispatch(make_request(
            "GET", "/", cookies=cookies)).status, 200)

        self.conn.execute("UPDATE subscribers SET must_change_password = 1"
                          " WHERE username = 'ali'")
        resp = self.app.dispatch(make_request("GET", "/", cookies=cookies))
        self.assertEqual(resp.status, 303)
        location = resp.headers[0][1]
        self.assertTrue(location.startswith("/password?m="), location)
        ticket = self.app.dispatch(make_request("GET", "/tickets", cookies=cookies))
        self.assertEqual(ticket.status, 303)
        self.assertTrue(ticket.headers[0][1].startswith("/password?m="))

        # The change form itself stays reachable and clears the flag.
        page = self.app.dispatch(make_request("GET", "/password", cookies=cookies))
        self.assertEqual(page.status, 200)
        changed = self.app.dispatch(make_request(
            "POST", "/password",
            form={"current": "Secret123", "new": "NewSecret123",
                  "repeat": "NewSecret123", "_csrf": self.csrf(cookies)},
            cookies=cookies))
        self.assertEqual(changed.status, 303)
        sub = db.get_subscriber(self.conn, "ali")
        self.assertEqual(sub["must_change_password"], 0)

        cookies = self.login_cookies("NewSecret123")
        self.assertEqual(self.app.dispatch(make_request(
            "GET", "/", cookies=cookies)).status, 200)

    def test_disabled_account_keeps_only_payment_surface(self):
        cookies = self.login_cookies()
        self.conn.execute("UPDATE subscribers SET enabled = 0 WHERE username = 'ali'")
        resp = self.app.dispatch(make_request("GET", "/", cookies=cookies))
        self.assertEqual(resp.status, 303)
        self.assertTrue(resp.headers[0][1].startswith("/buy?m="), resp.headers[0][1])
        history = self.app.dispatch(make_request("GET", "/history", cookies=cookies))
        self.assertEqual(history.status, 303)
        self.assertTrue(history.headers[0][1].startswith("/buy?m="))
        buy = self.app.dispatch(make_request("GET", "/buy", cookies=cookies))
        self.assertEqual(buy.status, 200)


if __name__ == "__main__":
    unittest.main()
