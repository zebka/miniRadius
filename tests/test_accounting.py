import unittest

from app import db, users, worker
from tests.helpers import make_cfg


class AccountingTest(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg()
        self.conn = db.get_conn(str(self.cfg.db_path))
        db.create_user(self.conn, "ali", "Secret123", group="default", base_bytes=10 * 1024**3)

    def session(self, sid="s1", ino=0, outo=0, igw=0, ogw=0, stop=False,
                start="2026-01-01 10:00:00"):
        self.conn.execute(
            """INSERT INTO radacct (acctsessionid, acctuniqueid, username, nasipaddress,
                   acctstarttime, acctupdatetime, acctstoptime, acctinputoctets,
                   acctoutputoctets, acctinputgigawords, acctoutputgigawords,
                   framedipaddress, callingstationid)
               VALUES (?, ?, 'ali', '192.0.2.10', ?, ?, ?, ?, ?, ?, ?, '10.0.0.5',
                       'AA:BB:CC:DD:EE:FF')""",
            (sid, sid + "-u", start, start,
             "2026-01-01 11:00:00" if stop else None, ino, outo, igw, ogw))
        return self.conn.execute("SELECT * FROM radacct WHERE acctuniqueid = ?", (sid + "-u",)).fetchone()

    def interim(self, row, ino, outo, igw=0, ogw=0, stop=False):
        self.conn.execute(
            """UPDATE radacct SET acctupdatetime = '2026-01-01 10:30:00',
                      acctstoptime = ?, acctinputoctets = ?, acctoutputoctets = ?,
                      acctinputgigawords = ?, acctoutputgigawords = ?
                WHERE radacctid = ?""",
            ("2026-01-01 11:00:00" if stop else None, ino, outo, igw, ogw, row["radacctid"]))

    def used(self):
        return int(db.get_subscriber(self.conn, "ali")["used_bytes"])

    def test_insert_and_interim_are_incremental(self):
        row = self.session(ino=1000, outo=2000)
        self.assertEqual(self.used(), 3000)
        self.interim(row, 5000, 4000)
        self.assertEqual(self.used(), 9000)   # delta only, not 5000+4000
        self.interim(row, 5000, 4000)
        self.assertEqual(self.used(), 9000)   # duplicate interim adds nothing

    def test_gigawords_above_four_gib(self):
        row = self.session(ino=1000, outo=1000, igw=1)  # 1 gigaword = 4 GiB
        self.assertEqual(self.used(), 2**32 + 2000)
        self.interim(row, 1000, 1000, igw=2)
        self.assertEqual(self.used(), 2 * 2**32 + 2000)

    def test_exhaustion_is_enforced_by_worker_not_triggers(self):
        row = self.session(ino=0)
        self.interim(row, 0, 0, igw=11)  # 11 GiB > 10 GiB base
        # Accounting triggers must NOT call radclient or enqueue kicks.
        self.assertEqual(len(db.q(self.conn, "SELECT * FROM kicks WHERE username='ali'")), 0)
        worker.enforce(self.conn)  # the 30s scan, called directly in tests
        kicks = db.q(self.conn, "SELECT * FROM kicks WHERE username='ali' AND done=0")
        self.assertEqual(len(kicks), 1)
        self.assertEqual(kicks[0]["reason"], "quota-exhausted")
        self.assertEqual(kicks[0]["state"], "pending")
        # repeated scans must not duplicate the pending kick
        worker.enforce(self.conn)
        self.assertEqual(len(db.q(self.conn, "SELECT * FROM kicks WHERE done=0")), 1)

    def test_disabled_user_is_rejected_by_radius_view(self):
        db.create_user(self.conn, "bob", "Secret123", group="default")
        self.conn.execute("UPDATE subscribers SET enabled = 0 WHERE username = 'bob'")
        rows = db.q(self.conn, "SELECT attribute, value FROM v_radius_check WHERE username = 'bob'")
        self.assertIn(("Auth-Type", "Reject"), [(r["attribute"], r["value"]) for r in rows])
        db.create_user(self.conn, "carol", "Secret123", group="default")
        rows = db.q(self.conn, "SELECT attribute, value FROM v_radius_check WHERE username = 'carol'")
        values = [(r["attribute"], r["value"]) for r in rows]
        self.assertIn(("Cleartext-Password", "Secret123"), values)
        self.assertNotIn("Auth-Type", [v[0] for v in values])

    def test_reply_view_keeps_64bit_limit(self):
        # 10 GiB base, ~1 GiB used -> 9 GiB remaining = 2 * 2^32 + 1 GiB
        self.session(ino=0)
        self.conn.execute(
            "UPDATE subscribers SET used_bytes = ? WHERE username='ali'", (1024**3,))
        rows = {r["attribute"]: r["value"] for r in db.q(
            self.conn, "SELECT attribute, value FROM v_radius_reply WHERE username='ali'")}
        self.assertEqual(int(rows["Mikrotik-Total-Limit"]), 1024**3)
        self.assertEqual(int(rows["Mikrotik-Total-Limit-Gigawords"]), 2)
        self.assertEqual(int(rows["Port-Limit"]), 1)

    def test_cycle_reset_keeps_paid_volume_when_rollover(self):
        self.conn.execute("UPDATE subscribers SET extra_quota_bytes = 5*1024*1024*1024, used_bytes = 7*1024*1024*1024")
        db.reset_usage(self.conn, "ali")
        sub = db.get_subscriber(self.conn, "ali")
        self.assertEqual(sub["used_bytes"], 0)
        self.assertEqual(sub["extra_quota_bytes"], 5 * 1024**3)

    def test_cycle_reset_clears_paid_volume_without_rollover(self):
        self.conn.execute("UPDATE user_groups SET rollover_extra_quota = 0 WHERE name='default'")
        self.conn.execute("UPDATE subscribers SET extra_quota_bytes = 5*1024*1024*1024, used_bytes = 7*1024*1024*1024")
        db.reset_usage(self.conn, "ali")
        sub = db.get_subscriber(self.conn, "ali")
        self.assertEqual(sub["used_bytes"], 0)
        self.assertEqual(sub["extra_quota_bytes"], 0)

    def test_archiving_does_not_change_usage(self):
        # A recently closed session (36h old): archived by the 1-day rule but
        # still inside the archive retention cap (2x archive_days).
        self.conn.execute(
            """INSERT INTO radacct (acctsessionid, acctuniqueid, username,
                   acctstarttime, acctupdatetime, acctstoptime, acctinputoctets,
                   acctoutputoctets, acctinputgigawords, acctoutputgigawords)
               VALUES ('old', 'old-u', 'ali', datetime('now', '-36 hours'),
                       datetime('now', '-36 hours'), datetime('now', '-35 hours'),
                       5000, 0, 0, 0)""")
        used_before = self.used()
        stats = worker.prune(self.conn, prune_days=30, archive_days=1)
        self.assertEqual(stats["archived"], 1)
        self.assertEqual(self.used(), used_before)
        self.assertEqual(db.scalar(self.conn, "SELECT COUNT(*) FROM radacct_archive"), 1)

    def test_open_sessions_and_enqueue_dedupe(self):
        self.session(sid="s1")
        self.session(sid="s2")
        self.assertEqual(len(db.open_sessions(self.conn, "ali")), 2)
        # One live kick per user: two open sessions produce a single Disconnect
        # request that drops all of that user's sessions at the NAS.
        created = db.enqueue_kick(self.conn, "ali", reason="manual")
        self.assertEqual(created, 1)
        self.assertEqual(db.enqueue_kick(self.conn, "ali", reason="manual"), 0)
        self.assertEqual(db.scalar(self.conn, "SELECT COUNT(*) FROM kicks"), 1)


class ImportUnitTest(unittest.TestCase):
    def test_gb_helpers(self):
        self.assertEqual(users.gb_to_bytes("1.5"), int(1.5 * 1024**3))
        self.assertEqual(users.gb_to_bytes("bad"), 0)
        self.assertEqual(users.bytes_to_gb(2 * 1024**3), 2.0)
        self.assertTrue(users.truthy("yes"))
        self.assertFalse(users.truthy("no"))
        self.assertTrue(users.truthy("", default=True))


if __name__ == "__main__":
    unittest.main()
