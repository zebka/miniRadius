"""Small operator CLI (``python -m app.cli ...``)."""

from __future__ import annotations

import argparse
import getpass
import sys

from . import config, db, security, users, worker


def _conn(cfg):
    db.init_db(str(cfg.db_path), cfg.default_group, cfg.default_monthly_bytes,
               cfg.default_rate_limit, cfg.cycle_days)
    return db.get_conn(str(cfg.db_path))


def cmd_init(cfg, args) -> int:
    from .main import bootstrap_admin

    conn = _conn(cfg)
    bootstrap_admin(cfg, conn)
    print(f"database ready: {cfg.db_path}")
    return 0


def cmd_create_admin(cfg, args) -> int:
    conn = _conn(cfg)
    username = args.username.strip()
    if db.q1(conn, "SELECT 1 FROM admins WHERE username = ?", (username,)):
        print(f"admin '{username}' already exists", file=sys.stderr)
        return 1
    password = args.password
    if not password:
        password = getpass.getpass("password: ")
        if password != getpass.getpass("repeat: "):
            print("passwords do not match", file=sys.stderr)
            return 1
    if len(password) < 8:
        print("password must be at least 8 characters", file=sys.stderr)
        return 1
    with db.transaction(conn):
        conn.execute("INSERT INTO admins (username, password_hash) VALUES (?, ?)",
                     (username, security.hash_password(password)))
        db.add_audit(conn, "cli", "admin.create", username)
    print(f"admin '{username}' created")
    return 0


def cmd_backup(cfg, args) -> int:
    conn = _conn(cfg)
    path = worker.backup_now(cfg, conn)
    print(path)
    return 0


def cmd_prune(cfg, args) -> int:
    conn = _conn(cfg)
    stats = worker.prune(conn, args.days, args.archive_days)
    print(stats)
    return 0


def cmd_kick(cfg, args) -> int:
    conn = _conn(cfg)
    queued = db.enqueue_kick(conn, args.username, reason="cli")
    processed = worker.process_kicks(cfg, conn)
    print(f"queued={queued} processed={processed}")
    return 0


def cmd_demo(cfg, args) -> int:
    """Seed a lab dataset: packages plus a couple of test users."""
    conn = _conn(cfg)
    with db.transaction(conn):
        if not db.scalar(conn, "SELECT COUNT(*) FROM packages"):
            for name, gb, price, order in (
                    ("بسته ۵ گیگابایت", 5, 250_000, 1),
                    ("بسته ۱۰ گیگابایت", 10, 450_000, 2),
                    ("بسته ۲۰ گیگابایت", 20, 800_000, 3)):
                conn.execute("INSERT INTO packages (name, bytes, price_irr, sort_order) VALUES (?, ?, ?, ?)",
                             (name, gb * 1024**3, price, order))
    if not db.get_subscriber(conn, "student01"):
        db.create_user(conn, "student01", "Student123", group=cfg.default_group,
                       must_change=False, note="demo user")
    if not db.get_subscriber(conn, "student02"):
        db.create_user(conn, "student02", "Student123", group=cfg.default_group,
                       must_change=True, note="demo user")
    print("demo data ready: student01 / student02 (password Student123)")
    return 0


def main(argv=None) -> int:
    cfg = config.load()
    parser = argparse.ArgumentParser(prog="miniradius")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="create the database and the first admin").set_defaults(func=cmd_init)

    p = sub.add_parser("create-admin", help="add an admin account")
    p.add_argument("--username", required=True)
    p.add_argument("--password", default="")
    p.set_defaults(func=cmd_create_admin)

    sub.add_parser("backup", help="write an online SQLite backup").set_defaults(func=cmd_backup)

    p = sub.add_parser("prune", help="prune radpostauth and archive old sessions")
    p.add_argument("--days", type=int, default=cfg.prune_days)
    p.add_argument("--archive-days", type=int, default=cfg.archive_days)
    p.set_defaults(func=cmd_prune)

    p = sub.add_parser("kick", help="disconnect a user now")
    p.add_argument("username")
    p.set_defaults(func=cmd_kick)

    sub.add_parser("demo", help="seed demo packages and users").set_defaults(func=cmd_demo)

    args = parser.parse_args(argv)
    return args.func(cfg, args)


if __name__ == "__main__":
    raise SystemExit(main())
