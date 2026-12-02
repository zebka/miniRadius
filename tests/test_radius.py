import unittest

from app import radius


class GigawordsTest(unittest.TestCase):
    def test_small_values(self):
        self.assertEqual(radius.split_bytes(0), (0, 0))
        self.assertEqual(radius.split_bytes(1024), (1024, 0))

    def test_above_four_gib(self):
        five_gib = 5 * 1024**3
        low, high = radius.split_bytes(five_gib)
        self.assertEqual((low, high), (1024**3, 1))
        self.assertEqual(radius.join_bytes(low, high), five_gib)

    def test_boundary_and_negative(self):
        self.assertEqual(radius.split_bytes(2**32 - 1), (2**32 - 1, 0))
        self.assertEqual(radius.split_bytes(2**32), (0, 1))
        self.assertEqual(radius.split_bytes(-5), (0, 0))
        self.assertEqual(radius.split_bytes(2**33 + 7), (7, 2))

    def test_matches_sql_arithmetic(self):
        # The SQL view uses modulo/division; keep the two implementations aligned.
        for total in (0, 1, 2**32 - 1, 2**32, 5 * 1024**3, 10**13):
            low, high = radius.split_bytes(total)
            self.assertEqual(low + high * 2**32, max(0, total))


class ChapTest(unittest.TestCase):
    def test_known_vector(self):
        # MD5(id=7 | "Secret123" | "challenge-bytes")
        expected = bytes.fromhex("7443752cfe72aa11f58e24d1dfb0c8d7")
        self.assertEqual(radius.chap_md5("Secret123", b"challenge-bytes", 7), expected)
        self.assertTrue(radius.verify_chap("Secret123", b"challenge-bytes", expected, 7))

    def test_wrong_password_id_or_challenge(self):
        digest = radius.chap_md5("Secret123", b"abc", 3)
        self.assertFalse(radius.verify_chap("secret123", b"abc", digest, 3))
        self.assertFalse(radius.verify_chap("Secret123", b"abd", digest, 3))
        self.assertFalse(radius.verify_chap("Secret123", b"abc", digest, 4))
        self.assertFalse(radius.verify_chap("", b"abc", digest, 3))


class RateLimitValidationTest(unittest.TestCase):
    def test_valid(self):
        for value in ("", "5M/5M", "10M", "1G/1G", "512k/2M", "5M 512k/512k"):
            self.assertTrue(radius.valid_rate_limit(value), value)

    def test_invalid(self):
        for value in ("fast", "5M/", "/5M", "5 M/5M", "5Mbps"):
            self.assertFalse(radius.valid_rate_limit(value), value)


if __name__ == "__main__":
    unittest.main()
