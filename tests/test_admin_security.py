import unittest
from urllib.parse import quote, urlparse, parse_qs

from app import db, security, web, worker
from tests.helpers import (cookies_from, make_app, make_cfg, make_request)


class AdminSecurityTest(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg()
        self.app = make_app(self.cfg)
        resp = self.app.dispatch(make_request("POST", "/admin/login", form={
            "username": "admin", "password": "AdminPass123"}))
        self.assertEqual(resp.status, 303)
        self.cookies = cookies_from(resp)
        payload = security.unsign_payload(self.cfg.secret_key, self.cookies["mr_a"])
        self.csrf = security.csrf_token(self.cfg.secret_key, payload["sid"])

    def request(self, method, path, form=None, raw_query=""):
        return web.Request(method=method, path=path, raw_query=raw_query,
                           headers={"host": "net.example.ir",
                                    "content-type": "application/x-www-form-urlencoded"},
                           body=b"", peer="203.0.113.5",
                           cookies=dict(self.cookies))

    def test_backup_download_requires_fresh_password_and_single_use_token(self):
        conn = self.app.conn
        db.create_user(conn, "ali", "Secret123")
        path = worker.backup_now(self.cfg, conn, kind="manual", created_by="admin")
        name = path.name

        bad = self.app.dispatch(make_request(
            "POST", "/admin/backup/reauth",
            form={"_csrf": self.csrf, "name": name, "password": "wrong"},
            cookies=self.cookies))
        self.assertEqual(bad.status, 303)
        self.assertGreater(db.scalar(conn,
            "SELECT COUNT(*) FROM audit_log WHERE action='backup.reauth.denied'"), 0)

        good = self.app.dispatch(make_request(
            "POST", "/admin/backup/reauth",
            form={"_csrf": self.csrf, "name": name, "password": "AdminPass123"},
            cookies=self.cookies))
        self.assertEqual(good.status, 303)
        location = next(value for key, value in good.headers if key.lower() == "location")
        token = parse_qs(urlparse(location).query)["token"][0]
        self.assertTrue(token)

        download = self.app.dispatch(self.request(
            "GET", f"/admin/backup/download/{name}", raw_query="token=" + quote(token)))
        self.assertEqual(download.status, 200)
        self.assertGreater(db.scalar(conn,
            "SELECT COUNT(*) FROM audit_log WHERE action='backup.download' "
            "AND result='ok'"), 0)

        reused = self.app.dispatch(self.request(
            "GET", f"/admin/backup/download/{name}", raw_query="token=" + quote(token)))
        self.assertEqual(reused.status, 403)
        self.assertGreater(db.scalar(conn,
            "SELECT COUNT(*) FROM audit_log WHERE action='backup.download' "
            "AND result='denied'"), 0)

    def test_restore_creates_pre_restore_backup_and_audit(self):
        conn = self.app.conn
        db.create_user(conn, "ali", "Secret123")
        original = worker.backup_now(self.cfg, conn, kind="manual",
                                     created_by="admin").read_bytes()
        db.delete_user(conn, "ali")
        self.assertIsNone(db.get_subscriber(conn, "ali"))
        problem = worker.restore_from_bytes(conn, original, self.cfg, "admin", "203.0.113.5")
        self.assertEqual(problem, "")
        self.assertIsNotNone(db.get_subscriber(conn, "ali"))
        self.assertGreater(db.scalar(conn,
            "SELECT COUNT(*) FROM backups WHERE kind='pre-restore'"), 0)
        self.assertEqual(db.scalar(conn,
            "SELECT status FROM restores ORDER BY id DESC LIMIT 1"), "completed")
        self.assertGreater(db.scalar(conn,
            "SELECT COUNT(*) FROM audit_log WHERE action='backup.restore' "
            "AND result='ok'"), 0)

    def test_admin_login_distinguishes_wrong_password_from_lockout(self):
        app = make_app(make_cfg())
        wrong = app.dispatch(make_request("POST", "/admin/login", form={
            "username": "admin", "password": "bad"}))
        self.assertEqual(wrong.status, 200)
        self.assertIn("رمز مدیر درست نیست".encode(), wrong.body)
        self.assertNotIn("قفل".encode(), wrong.body)

        for _ in range(5):
            app.dispatch(make_request("POST", "/admin/login", form={
                "username": "admin", "password": "bad"}))
        locked = app.dispatch(make_request("POST", "/admin/login", form={
            "username": "admin", "password": "AdminPass123"}))
        self.assertEqual(locked.status, 429)
        self.assertIn("قفل شده است".encode(), locked.body)
        self.assertTrue(any(key.lower() == "retry-after"
                            for key, _value in locked.headers))

    def test_admin_can_change_emergency_settings(self):
        resp = self.app.dispatch(make_request("POST", "/admin/settings", form={
            "_csrf": self.csrf, "seconds": "120", "megabytes": "10",
            "rate": "2M/2M", "daily": "3"}, cookies=self.cookies))
        self.assertEqual(resp.status, 303)
        conn = self.app.conn
        self.assertEqual(db.setting(conn, "emergency_seconds"), "120")
        self.assertEqual(db.setting(conn, "emergency_bytes"), str(10 * 1024**2))
        self.assertEqual(db.setting(conn, "emergency_daily_limit"), "3")
        self.assertGreater(db.scalar(conn,
            "SELECT COUNT(*) FROM audit_log WHERE action='settings.emergency'"), 0)


if __name__ == "__main__":
    unittest.main()
