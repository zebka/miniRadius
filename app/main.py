"""Process entry point: initialise, bootstrap, start background jobs and serve."""

from __future__ import annotations

import logging
import os
import secrets
import signal
import sys
import threading

from . import config, db, routes_admin, routes_student, security, session, web, worker
from .render import esc

log = logging.getLogger("miniradius")


def bootstrap_admin(cfg, conn) -> None:
    """Create the first admin exactly once.

    Priority: ADMIN_BOOTSTRAP_PASSWORD, otherwise a random password printed to
    the container log (never a well-known default).
    """
    if db.scalar(conn, "SELECT COUNT(*) FROM admins"):
        return
    username = cfg.admin_bootstrap_user or "admin"
    password = cfg.admin_bootstrap_password
    generated = False
    if not password:
        password = secrets.token_urlsafe(12)
        generated = True
    if len(password) < 8:
        log.error("ADMIN_BOOTSTRAP_PASSWORD is shorter than 8 characters; admin NOT created")
        return
    with db.transaction(conn):
        conn.execute("INSERT INTO admins (username, password_hash) VALUES (?, ?)",
                     (username, security.hash_password(password)))
        db.add_audit(conn, "system", "admin.bootstrap", username)
    if generated:
        log.warning("=" * 64)
        log.warning("Initial admin created: %s / %s", username, password)
        log.warning("Change this password immediately after the first login.")
        log.warning("=" * 64)


def build_app(cfg, gateway=None) -> web.App:
    router = web.Router()
    router.include(routes_student.build_router())
    router.include(routes_admin.build_router())
    return web.App(cfg, router, gateway=gateway)


def prepare(cfg) -> web.App:
    db.init_db(str(cfg.db_path), cfg.default_group, cfg.default_monthly_bytes,
               cfg.default_rate_limit, cfg.cycle_days)
    conn = db.get_conn(str(cfg.db_path))
    bootstrap_admin(cfg, conn)
    return build_app(cfg)


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    cfg = config.load()
    app = prepare(cfg)
    worker_thread = worker.start(cfg, app.gateway)

    server = web.Server((cfg.bind, cfg.port), app)

    def stop(signum, frame):  # noqa: ARG001
        log.info("signal %s received, shutting down", signum)
        threading.Thread(target=server.shutdown, daemon=True).start()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, stop)
        except (ValueError, OSError):
            pass

    log.info("miniRadius ready: %s", cfg.public_base_url)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        worker.stop()
        worker_thread.join(timeout=15)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
