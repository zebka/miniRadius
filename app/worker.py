"""Background jobs: CoA kicks, pruning, archiving, cycle rollovers, backups.

Runs in a daemon thread inside the portal process, so FreeRADIUS worker threads
never block on a CoA request, a backup or a filesystem prune.
"""

from __future__ import annotations

import logging
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from . import db, radius, users

log = logging.getLogger("miniradius.worker")

KEEP_BACKUPS = 14
MAX_KICK_ATTEMPTS = 5


# ---------------------------------------------------------------------- kicks
def process_kicks(cfg, conn, limit: int = 20) -> int:
    rows = db.q(
        conn,
        "SELECT * FROM kicks WHERE done = 0 AND attempts < ? ORDER BY id LIMIT ?",
        (MAX_KICK_ATTEMPTS, limit))
    handled = 0
    for row in rows:
        result = radius.send_disconnect(cfg, row["username"], row["acctsessionid"] or "")
        done = 1 if result.ok else 0
        attempts = row["attempts"] + 1
        if not result.ok and attempts >= MAX_KICK_ATTEMPTS:
            done = 1
        conn.execute(
            """UPDATE kicks SET attempts = ?, done = ?, last_error = ?,
                      finished_at = CASE WHEN ? = 1 THEN datetime('now') ELSE finished_at END
                WHERE id = ?""",
            (attempts, done, result.detail[:300], done, row["id"]))
        handled += 1
        log.info("kick %s session=%s ok=%s (%s)", row["username"],
                 row["acctsessionid"], result.ok, result.detail[:80])
        if done:
            conn.execute(
                "UPDATE radacct SET acctstoptime = COALESCE(acctstoptime, datetime('now')), "
                "acctterminatecause = COALESCE(acctterminatecause, 'Admin-Reset') "
                "WHERE username = ? AND acctstoptime IS NULL AND acctsessionid = ?",
                (row["username"], row["acctsessionid"]))
    return handled


# ----------------------------------------------------------------- maintenance
def prune(conn, prune_days: int = 30, archive_days: int = 120) -> dict:
    authrows = conn.execute(
        "DELETE FROM radpostauth WHERE authdate < datetime('now', ?)",
        (f"-{int(prune_days)} days",)).rowcount
    moves = conn.execute(
        """INSERT OR IGNORE INTO radacct_archive
           SELECT * FROM radacct
            WHERE acctstoptime IS NOT NULL
              AND acctstoptime < datetime('now', ?)""",
        (f"-{int(archive_days)} days",)).rowcount
    removed = conn.execute(
        """DELETE FROM radacct
            WHERE acctstoptime IS NOT NULL
              AND acctstoptime < datetime('now', ?)""",
        (f"-{int(archive_days)} days",)).rowcount
    # Closed kick rows are only useful for a short audit window.
    conn.execute("DELETE FROM kicks WHERE done = 1 AND created_at < datetime('now', '-30 days')")
    if authrows or moves or removed:
        log.info("prune: postauth=%s archived=%s removed=%s", authrows, moves, removed)
    return {"postauth": authrows, "archived": moves, "removed": removed}


# ---------------------------------------------------------------------- backup
def backup_now(cfg, conn) -> Path:
    cfg.backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    target = cfg.backup_dir / f"radius-{stamp}.db"
    dst = sqlite3.connect(str(target))
    try:
        conn.backup(dst)
    finally:
        dst.close()
    backups = sorted(cfg.backup_dir.glob("radius-*.db"), key=lambda p: p.stat().st_mtime)
    for old in backups[:-KEEP_BACKUPS]:
        try:
            old.unlink()
        except OSError:
            pass
    db.set_setting(conn, "last_backup", db.utc_now())
    log.info("backup written: %s", target)
    return target


def maybe_backup(cfg, conn) -> Path | None:
    last = db.setting(conn, "last_backup", "")
    if last:
        from .fmt import parse_dt

        parsed = parse_dt(last)
        if parsed and (datetime.now(timezone.utc) - parsed).total_seconds() < cfg.backup_interval:
            return None
    return backup_now(cfg, conn)


def validate_backup(data: bytes) -> str:
    """Return an error message, or '' when the upload is a usable radius.db."""
    import tempfile

    with tempfile.NamedTemporaryFile(delete=False, suffix=".db") as tmp:
        tmp.write(data)
        path = tmp.name
    try:
        check = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            result = check.execute("PRAGMA integrity_check").fetchone()
            if not result or result[0] != "ok":
                return "فایل پشتیبان خراب است."
            tables = {r[0] for r in check.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            if not {"subscribers", "radcheck", "transactions"} <= tables:
                return "این فایل مربوط به miniRadius نیست."
        finally:
            check.close()
        return ""
    except sqlite3.DatabaseError:
        return "فایل پشتیبان معتبر نیست."
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def restore_from_bytes(conn, data: bytes) -> str:
    """Replace the live database content with a verified backup.

    Uses the SQLite backup API instead of swapping the file, so FreeRADIUS'
    open connection stays valid.
    """
    problem = validate_backup(data)
    if problem:
        return problem
    import tempfile

    with tempfile.NamedTemporaryFile(delete=False, suffix=".db") as tmp:
        tmp.write(data)
        path = tmp.name
    try:
        src = sqlite3.connect(path)
        try:
            src.backup(conn)
        finally:
            src.close()
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    # Older backups may miss newer tables/indexes.
    conn.executescript(db.SCHEMA)
    return ""


# ------------------------------------------------------------------ the loop
def run_once(cfg, conn) -> dict:
    stats = {"kicks": process_kicks(cfg, conn),
             "cycles": users.run_cycle_rollovers(conn)}
    stats.update(prune(conn, cfg.prune_days, cfg.archive_days))
    if maybe_backup(cfg, conn):
        stats["backup"] = 1
    return stats


def start(cfg) -> threading.Thread:
    def loop() -> None:
        time.sleep(2)
        while True:
            try:
                conn = db.get_conn(str(cfg.db_path))
                run_once(cfg, conn)
            except Exception:
                log.exception("worker iteration failed")
            time.sleep(max(2, cfg.worker_interval))

    thread = threading.Thread(target=loop, name="miniradius-worker", daemon=True)
    thread.start()
    return thread
