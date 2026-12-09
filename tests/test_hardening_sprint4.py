"""Regression tests for hardening sprint 4 (User Manager-inspired NAS
integration): NT-Password/MS-CHAP storage, multi-NAS CoA targeting,
CoA rate push on credit, per-CIDR FreeRADIUS client rendering, and the
generated RouterOS import script.
"""

import unittest
from unittest import mock

from app import db, frclients, radius as radius_mod, routeros, security, worker
from tests.helpers import FakeGateway, cookies_from, make_app, make_cfg, make_request

CLIENTS_TEMPLATE = """client mikrotik {
\tipaddr = __NAS_CIDR__
\tsecret = __RADIUS_SECRET__
\tshortname = mikrotik
\trequire_message_authenticator = __RADIUS_REQUIRE_MA__
}
"""


class NtPasswordTest(unittest.TestCase):
    def test_md4_vectors(self):
        self.assertEqual(radius_mod._md4(b"").hex(),
                         "31d6cfe0d16ae931b73c59d7e0c089c0")
        self.assertEqual(radius_mod._md4(b"abc").hex(),
                         "a448017aaf21d8525fc10ae87aa6729d")
        self.assertEqual(radius_mod.nt_password("password"),
                         "8846f7eaee8fb117ad06bdd830b7586c")

    def test_set_password_stores_nt_row_and_view_exposes_it(self):
        cfg = make_cfg()
        conn = db.get_conn(str(cfg.db_path))
        db.create_user(conn, "ali", "Secret123")
        row = db.q1(conn, "SELECT value FROM radcheck WHERE username = 'ali'"
                          " AND attribute = 'NT-Password'")
        self.assertIsNotNone(row)
        self.assertEqual(row["value"], radius_mod.nt_password("Secret123"))
        view = {(r["attribute"], r["value"]) for r in db.q(
            conn, "SELECT attribute, value FROM v_radius_check WHERE username = 'ali'")}
        self.assertIn(("NT-Password", radius_mod.nt_password("Secret123")), view)
        self.assertIn(("Cleartext-Password", "Secret123"), view)

    def test_backfill_restores_missing_nt_row_on_init(self):
        cfg = make_cfg()
        conn = db.get_conn(str(cfg.db_path))
        db.create_user(conn, "ali", "Secret123")
        conn.execute("DELETE FROM radcheck WHERE username = 'ali'"
                     " AND attribute = 'NT-Password'")
        db.init_db(str(cfg.db_path), cfg.default_group, cfg.default_monthly_bytes,
                   cfg.default_rate_limit, cfg.cycle_days)
        row = db.q1(conn, "SELECT value FROM radcheck WHERE username = 'ali'"
                          " AND attribute = 'NT-Password'")
        self.assertIsNotNone(row)
        self.assertEqual(row["value"], radius_mod.nt_password("Secret123"))


class FrClientsRenderTest(unittest.TestCase):
    def test_single_cidr_renders_one_client(self):
        out = frclients.render_clients_config(
            CLIENTS_TEMPLATE, "s3cr3t-value-123456", ["192.0.2.1/32"], "no")
        self.assertEqual(out.count("client mikrotik"), 1)
        self.assertIn("ipaddr = 192.0.2.1/32", out)
        self.assertNotIn("__", out)

    def test_multiple_cidrs_render_one_client_each(self):
        out = frclients.render_clients_config(
            CLIENTS_TEMPLATE, "s3cr3t-value-123456",
            ["192.0.2.1/32", "192.0.2.2/32"], "yes")
        self.assertEqual(out.count("client mikrotik"), 2)
        self.assertIn("ipaddr = 192.0.2.1/32", out)
        self.assertIn("ipaddr = 192.0.2.2/32", out)
        self.assertIn("shortname = mikrotik-2", out)
        self.assertEqual(out.count("s3cr3t-value-123456"), 2)
        self.assertNotIn("__", out)


class KickTargetAndCoaTest(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg()
        self.conn = db.get_conn(str(self.cfg.db_path))
        db.create_user(self.conn, "ali", "Secret123", base_bytes=10 * 1024**3)
        self.conn.execute(
            "INSERT INTO radacct (acctsessionid, acctuniqueid, username, nasipaddress)"
            " VALUES ('s1', 's1-u', 'ali', '192.0.2.77')")

    def _kick_row(self):
        return db.q1(self.conn, "SELECT * FROM kicks WHERE username = 'ali' ORDER BY id DESC LIMIT 1")

    def test_target_ip_comes_from_session_row(self):
        db.enqueue_kick(self.conn, "ali", "payment-credit", "s1")
        self.assertEqual(worker._kick_target_ip(self.conn, self._kick_row(), self.cfg),
                         "192.0.2.77")

    def test_target_ip_falls_back_to_config(self):
        db.create_user(self.conn, "bob", "Secret123")
        db.enqueue_kick(self.conn, "bob", "manual")
        row = db.q1(self.conn, "SELECT * FROM kicks WHERE username = 'bob' ORDER BY id DESC LIMIT 1")
        self.assertEqual(worker._kick_target_ip(self.conn, row, self.cfg),
                         self.cfg.nas_ip)

    def test_soft_kick_pushes_new_rate_via_coa_without_disconnect(self):
        db.enqueue_kick(self.conn, "ali", "payment-credit", "s1")
        with mock.patch.object(worker.radius, "send_coa_rate",
                               return_value=radius_mod.KickResult(True, "CoA-ACK")) as coa, \
             mock.patch.object(worker.radius, "send_disconnect") as disc:
            handled = worker.process_kicks(self.cfg, self.conn)
        self.assertEqual(handled, 1)
        coa.assert_called_once()
        args, kwargs = coa.call_args
        self.assertEqual(kwargs.get("nas_ip"), "192.0.2.77")
        self.assertIn("5M/5M", str(args) + str(kwargs))
        disc.assert_not_called()
        kick = self._kick_row()
        self.assertEqual((kick["state"], kick["done"]), ("coa-rate", 1))
        sess = db.q1(self.conn, "SELECT acctstoptime FROM radacct WHERE acctuniqueid = 's1-u'")
        self.assertIsNone(sess["acctstoptime"])  # session stays up

    def test_soft_kick_falls_back_to_disconnect_when_coa_not_acked(self):
        db.enqueue_kick(self.conn, "ali", "payment-credit", "s1")
        with mock.patch.object(worker.radius, "send_coa_rate",
                               return_value=radius_mod.KickResult(False, "timeout")):
            worker.process_kicks(self.cfg, self.conn)
        kick = self._kick_row()
        # Disconnect also cannot be delivered in tests (no radclient binary):
        # the attempt is recorded and will be retried by the worker loop.
        self.assertEqual(kick["attempts"], 1)
        self.assertEqual(kick["state"], "sent")


class RouterScriptTest(unittest.TestCase):
    def test_script_covers_hotspot_and_ppp_with_resolved_portal(self):
        cfg = make_cfg(PUBLIC_BASE_URL="https://portal.example.ir",
                       MIKROTIK_IP="192.168.88.1")
        script = routeros.build_routeros_script(cfg)
        self.assertIn("service=hotspot", script)
        self.assertIn("service=ppp", script)
        self.assertIn("/ppp aaa set use-radius=yes interim-update=1m", script)
        self.assertIn("[/resolve portal.example.ir]", script)
        self.assertIn("dst-port=443", script)
        self.assertIn("dst-port=80", script)
        self.assertIn(cfg.radius_secret, script)
        self.assertIn("/radius incoming set accept=yes port=3799", script)

    def test_script_with_ip_portal_uses_literal(self):
        cfg = make_cfg(PUBLIC_BASE_URL="http://10.10.10.200", MIKROTIK_IP="10.10.10.1")
        script = routeros.build_routeros_script(cfg)
        self.assertIn("name=portal.local address=10.10.10.200", script)
        self.assertIn("dst-address=10.10.10.200", script)


class RouterScriptRouteTest(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg(PUBLIC_BASE_URL="https://portal.example.ir")
        self.app = make_app(self.cfg, gateway=FakeGateway())
        resp = self.app.dispatch(make_request(
            "POST", "/admin/login",
            form={"username": "admin", "password": "AdminPass123"}))
        self.assertEqual(resp.status, 303)
        self.cookies = cookies_from(resp)
        payload = security.unsign_payload(self.cfg.secret_key, self.cookies["mr_a"])
        self.csrf = security.csrf_token(self.cfg.secret_key, payload["sid"])

    def test_router_page_and_script_download_require_fresh_password(self):
        page = self.app.dispatch(make_request("GET", "/admin/router", cookies=self.cookies))
        self.assertEqual(page.status, 200)
        self.assertIn(b"/admin/router/script", page.body)
        self.assertIn(b'id="sidebar"', page.body)

        wrong = self.app.dispatch(make_request(
            "POST", "/admin/router/script",
            form={"_csrf": self.csrf, "password": "nope"}, cookies=self.cookies))
        self.assertEqual(wrong.status, 303)
        self.assertNotIn(b"/radius add", wrong.body)

        ok = self.app.dispatch(make_request(
            "POST", "/admin/router/script",
            form={"_csrf": self.csrf, "password": "AdminPass123"}, cookies=self.cookies))
        self.assertEqual(ok.status, 200)
        self.assertIn(b"/radius add", ok.body)
        self.assertIn(b"service=ppp", ok.body)
        disposition = [v for k, v in ok.headers if k.lower() == "content-disposition"]
        self.assertTrue(any("routeros-miniradius.rsc" in v for v in disposition), disposition)


class MschapWiringTest(unittest.TestCase):
    def test_site_and_dockerfile_enable_mschap(self):
        from pathlib import Path

        root = Path(__file__).resolve().parents[1]
        site = (root / "freeradius" / "sites-available" / "default").read_text(encoding="utf-8")
        self.assertIn("Auth-Type MS-CHAP", site)
        dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("mods-enabled/mschap", dockerfile)


if __name__ == "__main__":
    unittest.main()
