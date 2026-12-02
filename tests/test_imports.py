import unittest

from app import db, users
from app.xlsx import read_csv, read_xlsx, write_csv, write_xlsx
from tests.helpers import make_cfg


class XlsxRoundTripTest(unittest.TestCase):
    def test_roundtrip_and_persian(self):
        rows = [["username", "group", "note"],
                ["ali", "default", "کاربر آزمایشی"],
                ["sara", "vip", "۱۲۳۴"]]
        data = write_xlsx(rows, "users")
        self.assertTrue(data.startswith(b"PK"))
        parsed = read_xlsx(data)
        self.assertEqual(parsed[0][:2], ["username", "group"])
        self.assertEqual(parsed[1], ["ali", "default", "کاربر آزمایشی"])
        self.assertEqual(parsed[2][2], "۱۲۳۴")

    def test_numeric_cells(self):
        parsed = read_xlsx(write_xlsx([["gb"], [1.5], [3]]))
        self.assertEqual(parsed[1][0], "1.5")
        self.assertEqual(parsed[2][0], "3")

    def test_bad_file(self):
        with self.assertRaises(ValueError):
            read_xlsx(b"not a zip")

    def test_csv_bom(self):
        data = write_csv([["نام", "حجم"], ["علی", "۲"]])
        self.assertTrue(data.startswith("\ufeff".encode()))
        parsed = read_csv(data)
        self.assertEqual(parsed[0], ["نام", "حجم"])
        self.assertEqual(parsed[1][0], "علی")


class ImportTest(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg()
        self.conn = db.get_conn(str(self.cfg.db_path))

    def test_create_update_delete(self):
        table = [
            ["username", "password", "group", "base_gb", "extra_gb", "enabled", "action"],
            ["ali", "Pass1234", "default", "5", "1", "yes", "create"],
            ["sara", "", "default", "10", "0", "yes", "create"],
        ]
        summary = users.import_users(self.conn, table, mode="upsert")
        self.assertEqual(summary.created, 2, summary.errors)
        ali = db.get_subscriber(self.conn, "ali")
        self.assertEqual(ali["base_quota_bytes"], 5 * 1024**3)
        self.assertEqual(ali["extra_quota_bytes"], 1 * 1024**3)
        self.assertTrue(db.password_hash(self.conn, "ali"))

        # update only
        table = [["username", "base_gb", "action"],
                 ["ali", "8", "update"],
                 ["ghost", "1", "update"]]
        summary = users.import_users(self.conn, table, mode="update")
        self.assertEqual(summary.updated, 1)
        self.assertEqual(summary.skipped, 1)
        self.assertEqual(db.get_subscriber(self.conn, "ali")["base_quota_bytes"], 8 * 1024**3)

        # delete + create-only protection
        table = [["username", "action"], ["sara", "delete"], ["ali", "create"]]
        summary = users.import_users(self.conn, table, mode="upsert")
        self.assertEqual(summary.deleted, 1)
        self.assertEqual(summary.skipped, 1)
        self.assertIsNone(db.get_subscriber(self.conn, "sara"))

    def test_disabled_row(self):
        table = [["username", "enabled"], ["ali", "no"]]
        users.import_users(self.conn, table)
        self.assertEqual(db.get_subscriber(self.conn, "ali")["enabled"], 0)

    def test_missing_username_column(self):
        with self.assertRaises(ValueError):
            users.import_users(self.conn, [["foobar"], ["ali"]])

    def test_persian_headers_and_digits(self):
        table = [["نام کاربری", "رمز", "حجم پایه"],
                 ["reza", "Pass1234", "۲.۵"]]
        summary = users.import_users(self.conn, table)
        self.assertEqual(summary.created, 1, summary.errors)
        self.assertEqual(db.get_subscriber(self.conn, "reza")["base_quota_bytes"], int(2.5 * 1024**3))

    def test_export_shape(self):
        db.create_user(self.conn, "ali", "Pass1234", base_bytes=1024**3)
        rows = users.export_users(self.conn)
        self.assertEqual(rows[0][0], "username")
        self.assertEqual(rows[1][0], "ali")


if __name__ == "__main__":
    unittest.main()
