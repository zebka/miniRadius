import time
import unittest

from app import security


class NormalizationTest(unittest.TestCase):
    def test_persian_and_arabic_digits(self):
        self.assertEqual(security.normalize_text("۱۲۳۴۵۶۷۸۹۰"), "1234567890")
        self.assertEqual(security.normalize_text("٠١٢٣٤٥٦٧٨٩"), "0123456789")
        self.assertEqual(security.normalize_username("  علی۱2 "), "علی12")

    def test_invisible_and_bidi_characters_removed(self):
        dirty = "ali\u200f\u200c\u202e.admin\ufeff"
        self.assertEqual(security.normalize_text(dirty), "ali.admin")

    def test_voucher_code_normalization(self):
        self.assertEqual(security.normalize_code(" abcd-efgh "), "ABCDEFGH")
        self.assertEqual(security.normalize_code("۱۲۳-۴۵۶"), "123456")

    def test_clean_username_strips_metacharacters(self):
        self.assertEqual(security.clean_username("A'li; DROP--"), "alidrop--")
        self.assertNotIn(" ", security.clean_username("a b c"))
        self.assertNotIn(";", security.clean_username("a;b"))


class PasswordTest(unittest.TestCase):
    def test_pbkdf2_roundtrip(self):
        stored = security.hash_password("S3cret-pass", iterations=1000)
        self.assertTrue(stored.startswith("pbkdf2_sha256$1000$"))
        self.assertTrue(security.verify_password("S3cret-pass", stored))
        self.assertFalse(security.verify_password("s3cret-pass", stored))
        self.assertFalse(security.verify_password("", stored))
        self.assertFalse(security.verify_password("x", "garbage"))

    def test_two_hashes_differ(self):
        self.assertNotEqual(security.hash_password("same", 1000),
                            security.hash_password("same", 1000))

    def test_password_problem(self):
        self.assertIsNotNone(security.password_problem("short"))
        self.assertIsNotNone(security.password_problem("12345678"))
        self.assertIsNotNone(security.password_problem("password1"))
        self.assertIsNotNone(security.password_problem("Student01", "student01"))
        self.assertIsNone(security.password_problem("GoodPass123", "student01"))


class TokenTest(unittest.TestCase):
    SECRET = b"x" * 32

    def test_sign_and_verify(self):
        token = security.sign_payload(self.SECRET, {"sub": "ali", "exp": time.time() + 60})
        payload = security.unsign_payload(self.SECRET, token)
        self.assertEqual(payload["sub"], "ali")

    def test_tampering_rejected(self):
        token = security.sign_payload(self.SECRET, {"sub": "ali", "exp": time.time() + 60})
        body, mac = token.rsplit(".", 1)
        forged = body + "." + ("0" * len(mac))
        self.assertIsNone(security.unsign_payload(self.SECRET, forged))
        self.assertIsNone(security.unsign_payload(b"y" * 32, token))

    def test_expiry_rejected(self):
        token = security.sign_payload(self.SECRET, {"sub": "ali", "exp": time.time() - 1})
        self.assertIsNone(security.unsign_payload(self.SECRET, token))

    def test_csrf(self):
        token = security.csrf_token(self.SECRET, "sid-1")
        self.assertTrue(security.csrf_ok(self.SECRET, "sid-1", token))
        self.assertFalse(security.csrf_ok(self.SECRET, "sid-2", token))
        self.assertFalse(security.csrf_ok(self.SECRET, "sid-1", None))


class RateLimitTest(unittest.TestCase):
    def test_window(self):
        limiter = security.RateLimiter()
        self.assertTrue(limiter.allow("login", "1.2.3.4", 2, 60))
        self.assertTrue(limiter.allow("login", "1.2.3.4", 2, 60))
        self.assertFalse(limiter.allow("login", "1.2.3.4", 2, 60))
        self.assertTrue(limiter.allow("login", "5.6.7.8", 2, 60))
        limiter.reset("login", "1.2.3.4")
        self.assertTrue(limiter.allow("login", "1.2.3.4", 2, 60))


class ProxyTest(unittest.TestCase):
    TRUSTED = (security.ipaddress.ip_network("10.0.0.0/8"),)

    def test_untrusted_peer_ignores_forwarded_headers(self):
        ip, behind = security.client_ip("203.0.113.5", "198.51.100.9", self.TRUSTED)
        self.assertEqual(ip, "203.0.113.5")
        self.assertFalse(behind)
        self.assertEqual(security.effective_scheme("203.0.113.5", "https", self.TRUSTED, "http"), "http")

    def test_trusted_peer_honours_forwarded_headers(self):
        ip, behind = security.client_ip("10.1.2.3", "198.51.100.9, 10.1.2.3", self.TRUSTED)
        self.assertEqual(ip, "198.51.100.9")
        self.assertTrue(behind)
        self.assertEqual(security.effective_scheme("10.1.2.3", "https", self.TRUSTED, "http"), "https")

    def test_invalid_forwarded_value_falls_back(self):
        ip, _ = security.client_ip("10.1.2.3", "not-an-ip", self.TRUSTED)
        self.assertEqual(ip, "10.1.2.3")

    def test_safe_next(self):
        self.assertEqual(security.safe_next("/history"), "/history")
        self.assertEqual(security.safe_next("//evil.example"), "/")
        self.assertEqual(security.safe_next("https://evil.example"), "/")
        self.assertEqual(security.safe_next(None), "/")


if __name__ == "__main__":
    unittest.main()
