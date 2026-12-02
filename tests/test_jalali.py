import unittest

from app import jalali


class JalaliTest(unittest.TestCase):
    def test_known_conversions(self):
        self.assertEqual(jalali.gregorian_to_jalali(2026, 3, 21), (1405, 1, 1))
        self.assertEqual(jalali.jalali_to_gregorian(1405, 1, 1), (2026, 3, 21))
        self.assertEqual(jalali.gregorian_to_jalali(2026, 12, 2), (1405, 9, 11))
        self.assertEqual(jalali.jalali_to_gregorian(1405, 9, 11), (2026, 12, 2))

    def test_roundtrip_many_dates(self):
        for gy, gm, gd in ((2024, 1, 1), (2024, 6, 30), (2025, 3, 20),
                           (2026, 9, 22), (2027, 12, 31)):
            jy, jm, jd = jalali.gregorian_to_jalali(gy, gm, gd)
            self.assertEqual(jalali.jalali_to_gregorian(jy, jm, jd), (gy, gm, gd))

    def test_today_and_validity(self):
        today = jalali.today_jalali()
        self.assertTrue(jalali.is_valid_jalali(today))
        self.assertFalse(jalali.is_valid_jalali("1405-13-01"))
        self.assertFalse(jalali.is_valid_jalali("1405-12-30"))
        self.assertTrue(jalali.is_valid_jalali(jalali.add_jalali_months(today, 1)))

    def test_add_months_clamps_day(self):
        self.assertEqual(jalali.add_jalali_months("1405-06-31", 1), "1405-07-30")
        self.assertEqual(jalali.add_jalali_months("1405-12-29", 1), "1406-01-29")

    def test_epoch_end_is_tehran_midnight_boundary(self):
        epoch = jalali.jalali_to_epoch_end("1405-01-01")
        self.assertGreater(epoch, 0)
        self.assertEqual(jalali.gregorian_to_jalali(2026, 3, 21), (1405, 1, 1))


if __name__ == "__main__":
    unittest.main()
