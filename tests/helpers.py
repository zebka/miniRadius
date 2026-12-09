"""Shared fixtures for the test-suite (stdlib unittest only)."""

from __future__ import annotations

import os
import tempfile
from unittest import mock
from urllib.parse import urlencode

from app import config, db, main, web


class FakeGateway:
    name = "fake"

    def __init__(self, request_ok: bool = True, verify_code: int = 100):
        self.request_ok = request_ok
        self.verify_code = verify_code
        self.requested = 0
        self.verified = 0
        self.authority = "A" + "1" * 35

    def request(self, amount_irr, description, callback_url, mobile=""):
        from app.gateways.base import PaymentRequest

        self.requested += 1
        if not self.request_ok:
            return PaymentRequest(False, message="boom")
        return PaymentRequest(True, authority=self.authority,
                              url=f"https://sandbox.example/pay/{self.authority}",
                              code=100, message="ok")

    def verify(self, authority, amount_irr):
        from app.gateways.base import PaymentVerify

        self.verified += 1
        code = self.verify_code
        return PaymentVerify(ok=code in (100, 101), code=code, ref_id="REF-1",
                             card_pan="6037****1234", message="ok",
                             already_verified=(code == 101))


def make_cfg(tmpdir: str | None = None, **env):
    tmpdir = tmpdir or tempfile.mkdtemp(prefix="miniradius-test-")
    values = {
        "DATA_DIR": tmpdir,
        "DB_PATH": os.path.join(tmpdir, "radius.db"),
        "BACKUP_DIR": os.path.join(tmpdir, "backups"),
        "PUBLIC_BASE_URL": "https://net.example.ir",
        "PORT": "8080",
        "TRUSTED_PROXIES": "10.0.0.0/8",
        "ADMIN_ALLOWED_CIDRS": "",
        "MIKROTIK_IP": "192.0.2.10",
        "RADIUS_SECRET": "radius-secret-for-tests-123",
        "ZARINPAL_MERCHANT": "merchant-1",
        "ZARINPAL_SANDBOX": "1",
        "ADMIN_BOOTSTRAP_PASSWORD": "AdminPass123",
        "RADCLIENT_BIN": "/nonexistent/radclient",
        "DEFAULT_MONTHLY_GB": "30",
        "DEFAULT_USER_PASSWORD": "changeme",
    }
    values.update(env)
    with mock.patch.dict(os.environ, values, clear=False):
        cfg = config.load()
    db.init_db(str(cfg.db_path), cfg.default_group, cfg.default_monthly_bytes,
               cfg.default_rate_limit, cfg.cycle_days)
    return cfg


def make_app(cfg, gateway=None):
    app = main.prepare(cfg)
    if gateway is not None:
        app.gateway = gateway
    return app


def make_request(method: str, path: str, form: dict | None = None,
                 headers: dict | None = None, cookies: dict | None = None,
                 peer: str = "203.0.113.5", form_type: str = "urlencoded") -> web.Request:
    body = b""
    hdrs = {"host": "net.example.ir"}
    if form is not None:
        body = urlencode(form).encode()
        hdrs["content-type"] = "application/x-www-form-urlencoded"
    if form_type == "multipart":
        hdrs["content-type"] = "multipart/form-data; boundary=x"
    hdrs.update({k.lower(): v for k, v in (headers or {}).items()})
    cookie_header = "; ".join(f"{k}={v}" for k, v in (cookies or {}).items()) if cookies else ""
    if cookie_header:
        hdrs["cookie"] = cookie_header
    return web.Request(method=method, path=path, raw_query="", headers=hdrs,
                       body=body, peer=peer, cookies=dict(cookies or {}))


def cookies_from(resp) -> dict:
    return {name: value for name, value, _opts in resp.cookies}


def cookie_options(resp, name: str) -> dict:
    for cookie_name, _value, opts in resp.cookies:
        if cookie_name == name:
            return opts
    return {}
