import os
import threading
import unittest
from pathlib import Path

from app import worker
from tests.helpers import make_cfg

ROOT = Path(__file__).resolve().parents[1]


class SupervisionTest(unittest.TestCase):
    def test_tini_is_pid1_and_entrypoint_forwards_signals(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("tini", dockerfile)
        self.assertIn('ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/entrypoint.sh"]',
                      dockerfile)
        entrypoint = (ROOT / "entrypoint.sh").read_text(encoding="utf-8")
        self.assertIn("trap shutdown INT TERM", entrypoint)
        self.assertIn("radiusd -f -l stdout", entrypoint)
        self.assertIn("su-exec radius:radius python3 -m app.main", entrypoint)
        self.assertIn("kill -TERM", entrypoint)

    def test_radius_require_ma_toggle_is_wired(self):
        clients = (ROOT / "freeradius" / "clients.conf").read_text(encoding="utf-8")
        self.assertIn("__RADIUS_REQUIRE_MA__", clients)
        entrypoint = (ROOT / "entrypoint.sh").read_text(encoding="utf-8")
        self.assertIn("RADIUS_REQUIRE_MA", entrypoint)

    def test_worker_stops_within_interval(self):
        cfg = make_cfg(WORKER_INTERVAL="30")
        self.assertEqual(cfg.worker_interval, 30)
        thread = worker.start(cfg)
        self.assertTrue(thread.is_alive())
        worker.stop()
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive())

    def test_worker_interval_is_clamped_to_30_60(self):
        cfg = make_cfg(WORKER_INTERVAL="1")
        self.assertEqual(cfg.worker_interval, 30)
        cfg = make_cfg(WORKER_INTERVAL="120")
        self.assertEqual(cfg.worker_interval, 60)


if __name__ == "__main__":
    unittest.main()
