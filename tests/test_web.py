import unittest

from app import db, security, worker
from tests.helpers import (FakeGateway, cookie_options, cookies_from, make_app,
                           make_cfg, make_request)


class BackupTest(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg()
        self.conn = db.get_conn(str(self.cfg.db_path))
        db.create_user(self.conn, "ali", "Secret123")

    def test_backup_and_restore(self):
        path = worker.backup_now(self.cfg, self.conn)
        self.assertTrue(path.is_file())
        self.assertTrue(db.setting(self.conn, "last_backup"))
        original = path.read_bytes()
        self.assertEqual(worker.validate_backup(original), "")

        db.delete_user(self.conn, "ali")
        self.assertIsNone(db.get_subscriber(self.conn, "ali"))
        problem = worker.restore_from_bytes(self.conn, original)
        self.assertEqual(problem, "")
        self.assertIsNotNone(db.get_subscriber(self.conn, "ali"))

    def test_restore_rejects_garbage_and_foreign_db(self):
        self.assertNotEqual(worker.validate_backup(b"garbage"), "")
        self.assertNotEqual(worker.validate_backup(b""), "")
        import sqlite3
        import tempfile
        import os

        with tempfile.NamedTemporaryFile(delete=False, suffix=".db") as tmp:
            other = sqlite3.connect(tmp.name)
            other.execute("CREATE TABLE unrelated (id INTEGER)")
            other.commit()
            other.close()
            path = tmp.name
        try:
            with open(path, "rb") as handle:
                data = handle.read()
            self.assertNotEqual(worker.validate_backup(data), "")
        finally:
            os.unlink(path)


class WebFlowTest(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg()
        self.app = make_app(self.cfg, gateway=FakeGateway())

    def login(self, username="ali", password="Secret123", env_public=None):
        resp = self.app.dispatch(make_request("POST", "/login",
                                              form={"username": username, "password": password}))
        return resp

    def test_healthz(self):
        # A fresh worker heartbeat is part of readiness now.
        from app import worker

        worker.heartbeat(self.app.conn)
        resp = self.app.dispatch(make_request("GET", "/healthz"))
        self.assertEqual(resp.status, 200)
        self.assertIn(b"miniradius", resp.body)

    def test_student_login_and_csrf(self):
        db.create_user(self.app.conn, "ali", "Secret123")
        resp = self.login()
        self.assertEqual(resp.status, 303)
        self.assertEqual(resp.headers[0][1], "/")
        cookies = cookies_from(resp)
        self.assertIn("mr_s", cookies)
        self.assertTrue(cookie_options(resp, "mr_s").get("secure"))  # PUBLIC_BASE_URL is https

        page = self.app.dispatch(make_request("GET", "/", cookies=cookies))
        self.assertEqual(page.status, 200)
        self.assertIn("خرید حجم اضافه".encode(), page.body)

        # POST without CSRF is rejected
        bad = self.app.dispatch(make_request("POST", "/redeem", form={"code": "ABC"},
                                             cookies=cookies))
        self.assertEqual(bad.status, 403)

        payload = security.unsign_payload(self.cfg.secret_key, cookies["mr_s"])
        csrf = security.csrf_token(self.cfg.secret_key, payload["sid"])
        good = self.app.dispatch(make_request("POST", "/redeem",
                                              form={"code": "ABC", "_csrf": csrf},
                                              cookies=cookies))
        self.assertEqual(good.status, 200)  # CSRF passed; unknown code re-renders the form
        self.assertIn("پیدا نشد".encode(), good.body)

    def test_login_rate_limit(self):
        db.create_user(self.app.conn, "ali", "Secret123")
        for _ in range(self.cfg.login_limit):
            self.app.dispatch(make_request("POST", "/login",
                                           form={"username": "ali", "password": "wrong"}))
        resp = self.app.dispatch(make_request("POST", "/login",
                                              form={"username": "ali", "password": "Secret123"}))
        self.assertEqual(resp.status, 429)

    def test_wrong_password_and_lockout_are_different(self):
        db.create_user(self.app.conn, "ali", "Secret123")
        wrong = self.app.dispatch(make_request("POST", "/login",
                                               form={"username": "ali", "password": "wrong"}))
        self.assertEqual(wrong.status, 200)
        self.assertIn("رمز عبور درست نیست".encode(), wrong.body)
        self.assertNotIn("قفل".encode(), wrong.body)

        for _ in range(self.cfg.login_limit - 1):
            self.app.dispatch(make_request("POST", "/login",
                                           form={"username": "ali", "password": "wrong"}))
        locked = self.app.dispatch(make_request("POST", "/login",
                                                form={"username": "ali", "password": "wrong"}))
        self.assertEqual(locked.status, 429)
        self.assertIn("قفل شده است".encode(), locked.body)
        self.assertIn("ثانیه".encode(), locked.body)
        retry = [value for key, value in locked.headers if key.lower() == "retry-after"]
        self.assertEqual(len(retry), 1)
        self.assertGreater(int(retry[0]), 0)

    def test_successful_logins_do_not_hit_the_limit(self):
        db.create_user(self.app.conn, "ali", "Secret123")
        for _ in range(self.cfg.login_limit + 2):
            resp = self.login()
            self.assertEqual(resp.status, 303)

    def test_login_with_persian_digits_normalised(self):
        db.create_user(self.app.conn, "ali", "Secret123")
        # Persian digits in the username and password fields are converted.
        resp = self.app.dispatch(make_request("POST", "/login",
                                              form={"username": "ali", "password": "Secret12۳"}))
        self.assertEqual(resp.status, 303)

    def test_cookie_secure_only_from_trusted_proxy(self):
        self.cfg.public_base_url = "http://net.example.ir"
        db.create_user(self.app.conn, "ali", "Secret123")
        resp = self.app.dispatch(make_request(
            "POST", "/login", form={"username": "ali", "password": "Secret123"},
            headers={"x-forwarded-proto": "https"}, peer="203.0.113.5"))
        self.assertFalse(cookie_options(resp, "mr_s").get("secure"))

        resp = self.app.dispatch(make_request(
            "POST", "/login", form={"username": "ali", "password": "Secret123"},
            headers={"x-forwarded-proto": "https"}, peer="10.1.2.3"))
        self.assertTrue(cookie_options(resp, "mr_s").get("secure"))

    def test_admin_cidr_uses_forwarded_for_from_trusted_proxy(self):
        cfg = make_cfg(ADMIN_ALLOWED_CIDRS="198.51.100.0/24")
        app = make_app(cfg, gateway=FakeGateway())
        # trusted proxy reports an allowed client -> reaches the admin login
        resp = app.dispatch(make_request("GET", "/admin", peer="10.1.2.3",
                                         headers={"x-forwarded-for": "198.51.100.7"}))
        self.assertEqual(resp.status, 303)
        # trusted proxy reports a client outside the CIDR -> 403
        resp = app.dispatch(make_request("GET", "/admin", peer="10.1.2.3",
                                         headers={"x-forwarded-for": "203.0.113.9"}))
        self.assertEqual(resp.status, 403)
        # untrusted peer cannot spoof X-Forwarded-For to enter
        resp = app.dispatch(make_request("GET", "/admin", peer="203.0.113.5",
                                         headers={"x-forwarded-for": "198.51.100.7"}))
        self.assertEqual(resp.status, 403)

    def test_admin_login_and_dashboard(self):
        resp = self.app.dispatch(make_request("POST", "/admin/login",
                                              form={"username": "admin",
                                                    "password": "AdminPass123"}))
        self.assertEqual(resp.status, 303)
        cookies = cookies_from(resp)
        self.assertIn("mr_a", cookies)
        page = self.app.dispatch(make_request("GET", "/admin", cookies=cookies))
        self.assertEqual(page.status, 200)
        self.assertIn("داشبورد".encode(), page.body)
        # student cookies do not open the admin area
        denied = self.app.dispatch(make_request("GET", "/admin", cookies={"mr_s": cookies["mr_a"]}))
        self.assertEqual(denied.status, 303)

    def test_static_and_404(self):
        css = self.app.dispatch(make_request("GET", "/static/app.css"))
        self.assertEqual(css.status, 200)
        self.assertIn(b"--brand", css.body)
        missing = self.app.dispatch(make_request("GET", "/nope"))
        self.assertEqual(missing.status, 404)


if __name__ == "__main__":
    unittest.main()
