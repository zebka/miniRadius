"""SQLite WAL + busy_timeout=5000 under simultaneous writers.

One thread family simulates radiusd accounting writes through the same triggers
FreeRADIUS uses; another simulates the portal writing/paying. Both open their
own connections to the same file, exactly as the two processes do in the image.
"""

import sqlite3
import threading
import unittest

from app import db
from tests.helpers import make_cfg


class WalConcurrencyTest(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg()
        self.conn = db.get_conn(str(self.cfg.db_path))
        for name in ("ali", "bob", "carol", "dave"):
            db.create_user(self.conn, name, "Secret123", group="default",
                           base_bytes=100 * 1024**3)

    def test_pragmas_on_every_connection(self):
        conn = db.connect(str(self.cfg.db_path))
        try:
            self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0], "wal")
            self.assertEqual(conn.execute("PRAGMA busy_timeout").fetchone()[0], 5000)
            self.assertEqual(conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)
        finally:
            conn.close()

    def test_simultaneous_radiusd_and_portal_writes(self):
        users = ["ali", "bob", "carol", "dave"]
        iterations = 40
        errors = []
        barrier = threading.Barrier(4)

        def writer(kind: str, index: int):
            try:
                conn = db.connect(str(self.cfg.db_path))
                barrier.wait(timeout=10)
                for i in range(iterations):
                    username = users[(index + i) % len(users)]
                    with db.transaction(conn):
                        if kind == "radius":
                            # rlm_sql accounting INSERT: 1 KiB + 1 KiB per user.
                            conn.execute(
                                """INSERT INTO radacct (acctsessionid, acctuniqueid, username,
                                       acctstarttime, acctinputoctets, acctoutputoctets)
                                   VALUES (?, ?, ?, datetime('now'), 1024, 1024)""",
                                (f"s-{index}-{i}", f"u-{index}-{i}", username))
                        else:
                            # Portal purchase / settings / kick queue write.
                            conn.execute(
                                "UPDATE subscribers SET extra_quota_bytes = "
                                "extra_quota_bytes + 4096 WHERE username = ?", (username,))
                            conn.execute(
                                "INSERT INTO kicks (username, reason) VALUES (?, 'manual') "
                                "ON CONFLICT DO NOTHING", (username,))
                conn.close()
            except sqlite3.Error as exc:
                errors.append(f"{kind}: {exc}")

        threads = [threading.Thread(target=writer, args=(kind, index))
                   for index, kind in enumerate(("radius", "portal", "radius", "portal"))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
            self.assertFalse(thread.is_alive(), "writer thread hung")
        self.assertEqual(errors, [])

        conn = db.get_conn(str(self.cfg.db_path))
        self.assertEqual(conn.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        radius_rows = db.scalar(conn, "SELECT COUNT(*) FROM radacct")
        self.assertEqual(radius_rows, 2 * iterations)  # two radius writers
        expected_used = (radius_rows // len(users)) * 2048
        for username in users:
            self.assertEqual(
                int(db.get_subscriber(conn, username)["used_bytes"]), expected_used)
        self.assertEqual(
            db.scalar(conn, "SELECT COUNT(*) FROM kicks"), 4)  # one live kick per user


if __name__ == "__main__":
    unittest.main()
