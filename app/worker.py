"""Background jobs: 30s enforcement, CoA kicks, payment reconciliation, backups.

Everything that touches the network (radclient, ZarinPal) runs in this thread,
never inside FreeRADIUS and never in an HTTP request worker.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import sqlite3
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from . import db, emergency, payments, radius, users

log = logging.getLogger("miniradius.worker")

KEEP_BACKUPS = 14
MAX_KICK_ATTEMPTS = 3
KICK_COOLDOWN_SECONDS = 60

REQUIRED_TABLES = {
    "user_groups", "subscribers", "radcheck", "radreply", "radgroupcheck", "radgroupreply",
    "radusergroup", "radacct", "radpostauth", "radacct_archive", "packages",
    "transactions", "vouchers", "voucher_redemptions", "tickets",
    "ticket_messages", "admins", "audit_log", "kicks", "settings",
    "emergency_passes", "admin_reauth_tokens", "backups", "restores",
    "schema_meta", "worker_status",
}
REQUIRED_VIEWS = {"v_radius_check", "v_radius_reply"}
# Children before parents when deleting; parents before children when copying.
COPY_TABLES = [
    "user_groups", "subscribers", "radcheck", "radreply", "radgroupcheck",
    "radgroupreply", "radusergroup", "packages", "vouchers",
    "voucher_redemptions", "transactions", "tickets", "ticket_messages",
    "radacct", "radacct_archive", "radpostauth", "kicks", "emergency_passes",
    "admins", "admin_reauth_tokens", "audit_log", "settings", "worker_status",
]
DELETE_ORDER = [
    "ticket_messages", "tickets", "voucher_redemptions", "transactions",
    "vouchers", "radpostauth", "radacct", "radacct_archive", "kicks",
    "emergency_passes", "admin_reauth_tokens", "radusergroup", "radcheck",
    "radreply", "radgroupcheck", "radgroupreply", "packages", "subscribers",
    "user_groups", "admins", "audit_log", "settings", "worker_status",
]

_stop: threading.Event | None = None


def heartbeat(conn, stats: dict | None = None) -> None:
    conn.execute(
        """INSERT INTO worker_status (name, last_tick, last_success, tick_count)
           VALUES ('kicker', datetime('now'), datetime('now'), 1)
           ON CONFLICT(name) DO UPDATE SET
               last_tick = datetime('now'), last_success = datetime('now'),
               tick_count = worker_status.tick_count + 1, last_error = ''""")


# -------------------------------------------------------------------- kicks
_POLICY_KICK_REASONS = {"disabled", "quota-exhausted", "emergency-expired"}
# Credit-driven kicks first try a CoA rate push (the session stays up with
# its new speed, like User Manager plan changes); only a NAK/timeout falls
# back to a full disconnect so the new limits still take effect.
_SOFT_KICK_REASONS = {"payment-credit", "quota-credit", "cycle-reset"}


def _kick_target_ip(conn, row, cfg) -> str:
    """The NAS that owns this session, from accounting; cfg fallback.

    With several routers a disconnect sent to the configured default NAS
    finds no such session and is ignored, so the session's own
    nasipaddress is the only correct CoA destination.
    """
    if row["acctsessionid"]:
        sess = db.q1(conn,
                     "SELECT nasipaddress FROM radacct"
                     " WHERE username = ? AND acctsessionid = ? AND acctstoptime IS NULL"
                     " ORDER BY radacctid DESC LIMIT 1",
                     (row["username"], row["acctsessionid"]))
        if sess is not None and sess["nasipaddress"]:
            return sess["nasipaddress"]
    sess = db.q1(conn,
                 "SELECT nasipaddress FROM radacct"
                 " WHERE username = ? AND acctstoptime IS NULL"
                 " ORDER BY radacctid DESC LIMIT 1",
                 (row["username"],))
    if sess is not None and sess["nasipaddress"]:
        return sess["nasipaddress"]
    return cfg.nas_ip


def _current_rate_limit(conn, username: str) -> str:
    row = db.q1(conn,
                "SELECT value FROM v_radius_reply"
                " WHERE username = ? AND attribute = 'Mikrotik-Rate-Limit'",
                (username,))
    return row["value"] if row is not None else ""


def _kick_still_needed(conn, row) -> bool:
    """Re-check policy kicks against current state right before sending.

    An admin may re-enable (or a payment may re-credit) a user between the
    kick being enqueued and the worker picking it up; disconnecting them
    anyway would drop a now-legitimate session. Manual/payment kicks are
    deliberate operator actions and always fire.
    """
    sub = db.get_subscriber(conn, row["username"])
    if sub is None:
        return True  # deleted user: still disconnect any orphan session
    if row["acctsessionid"]:
        sess = db.q1(conn,
                     "SELECT acctstoptime FROM radacct WHERE acctsessionid = ?"
                     " AND username = ? ORDER BY radacctid DESC LIMIT 1",
                     (row["acctsessionid"], row["username"]))
        if sess is not None and sess["acctstoptime"]:
            return False  # session already stopped
    if row["reason"] in _POLICY_KICK_REASONS:
        if not sub["enabled"]:
            return True
        if emergency.active(sub):
            return False
        return int(sub["used_bytes"]) >= int(sub["base_quota_bytes"]) + int(sub["extra_quota_bytes"])
    return True


def process_kicks(cfg, conn, limit: int = 20) -> int:
    """Send CoA Disconnect-Requests due to the kick state machine."""
    rows = db.q(
        conn,
        """SELECT * FROM kicks
            WHERE done = 0 AND attempts < ?
              AND (last_attempt_at IS NULL OR last_attempt_at < datetime('now', ?))
            ORDER BY id LIMIT ?""",
        (MAX_KICK_ATTEMPTS, f"-{KICK_COOLDOWN_SECONDS} seconds", limit))
    handled = 0
    for row in rows:
        if not _kick_still_needed(conn, row):
            conn.execute(
                "UPDATE kicks SET done = 1, state = 'void',"
                " finished_at = datetime('now'), last_attempt_at = datetime('now')"
                " WHERE id = ?",
                (row["id"],))
            handled += 1
            log.info("kick %s voided (no longer needed, reason=%s)",
                     row["username"], row["reason"])
            continue
        target_ip = _kick_target_ip(conn, row, cfg)
        if row["reason"] in _SOFT_KICK_REASONS:
            rate = _current_rate_limit(conn, row["username"])
            if rate:
                coa = radius.send_coa_rate(cfg, row["username"],
                                           row["acctsessionid"] or "", rate,
                                           nas_ip=target_ip)
                if coa.ok:
                    attempts = int(row["attempts"]) + 1
                    conn.execute(
                        """UPDATE kicks SET attempts = ?, done = 1, state = 'coa-rate',
                               last_error = ?, last_attempt_at = datetime('now'),
                               finished_at = datetime('now') WHERE id = ?""",
                        (attempts, coa.detail[:300], row["id"]))
                    handled += 1
                    log.info("kick %s coa-rate applied rate=%s target=%s (%s)",
                             row["username"], rate, target_ip, coa.detail[:80])
                    continue
                log.info("kick %s coa-rate to %s not acked (%s); falling back to disconnect",
                         row["username"], target_ip, coa.detail[:120])
        result = radius.send_disconnect(cfg, row["username"], row["acctsessionid"] or "",
                                        nas_ip=target_ip)
        attempts = int(row["attempts"]) + 1
        if result.ok:
            state, done = "acked", 1
        elif attempts >= MAX_KICK_ATTEMPTS:
            state, done = "failed", 1
        else:
            state, done = "sent", 0
        conn.execute(
            """UPDATE kicks SET attempts = ?, done = ?, state = ?, last_error = ?,
                      last_attempt_at = datetime('now'),
                      finished_at = CASE WHEN ? = 1 THEN datetime('now') ELSE finished_at END
                WHERE id = ?""",
            (attempts, done, state, result.detail[:300], done, row["id"]))
        handled += 1
        log.info("kick %s session=%s state=%s (%s)", row["username"],
                 row["acctsessionid"], state, result.detail[:80])
        if result.ok and row["acctsessionid"]:
            conn.execute(
                "UPDATE radacct SET acctstoptime = COALESCE(acctstoptime, datetime('now')), "
                "acctterminatecause = COALESCE(acctterminatecause, 'Admin-Reset') "
                "WHERE username = ? AND acctstoptime IS NULL AND acctsessionid = ?",
                (row["username"], row["acctsessionid"]))
    return handled


def enforce(conn) -> dict[str, int]:
    """Scan open sessions; enqueue one CoA kick per policy violation."""
    stats = {"expired_passes": 0, "kicks": 0}
    with db.transaction(conn):
        stats["expired_passes"] = emergency.expire_due(conn)
        rows = db.q(
            conn,
            """SELECT DISTINCT r.username, r.acctsessionid,
                      CASE WHEN s.enabled = 0 THEN 'disabled' ELSE 'quota-exhausted' END AS reason
                 FROM radacct r JOIN subscribers s ON s.username = r.username
                WHERE r.acctstoptime IS NULL
                  AND (s.enabled = 0 OR
                       (s.used_bytes >= s.base_quota_bytes + s.extra_quota_bytes
                        AND NOT (s.enabled = 1 AND s.emergency_until > unixepoch()
                                 AND s.used_bytes < s.emergency_limit_used_bytes)))""")
        for row in rows:
            stats["kicks"] += db.enqueue_kick(conn, row["username"], row["reason"],
                                              row["acctsessionid"])
    return stats


# --------------------------------------------------------------- maintenance
def prune(conn, prune_days: int = 30, archive_days: int = 120) -> dict:
    # Zombie sessions: a NAS that lost power (or a Stop packet we never got)
    # leaves rows that look online forever, are never archived and keep
    # getting re-kicked. Interim updates refresh acctupdatetime at least
    # every few minutes on any live session, so a day without an update is
    # conclusive. Counters do not change here, so usage stays exact.
    zombies = conn.execute(
        """UPDATE radacct SET acctstoptime = datetime('now'),
               acctterminatecause = COALESCE(acctterminatecause, 'Zombie-Timeout')
             WHERE acctstoptime IS NULL AND acctupdatetime IS NOT NULL
               AND acctupdatetime < datetime('now', '-1 day')""").rowcount
    if zombies:
        log.warning("prune: closed %s zombie session(s) with no interim update for a day",
                    zombies)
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
    conn.execute("DELETE FROM kicks WHERE done = 1 AND created_at < datetime('now', '-30 days')")
    # The archive itself is bounded-freely kept otherwise: cap it at twice
    # the live-retention age so years of sessions cannot grow the volume
    # (and every VACUUM INTO backup) without limit.
    archived_deleted = conn.execute(
        "DELETE FROM radacct_archive WHERE acctstoptime IS NOT NULL"
        " AND acctstoptime < datetime('now', ?)",
        (f"-{int(archive_days) * 2} days",)).rowcount
    if authrows or moves or removed or archived_deleted:
        log.info("prune: postauth=%s archived=%s removed=%s archive_expired=%s",
                 authrows, moves, removed, archived_deleted)
    return {"postauth": authrows, "archived": moves, "removed": removed,
            "zombies": zombies, "archive_expired": archived_deleted}


# -------------------------------------------------------------------- backup
def backup_now(cfg, conn, kind: str = "scheduled", created_by: str = "system") -> Path:
    """Online, consistent copy via VACUUM INTO (safe while radiusd is writing)."""
    cfg.backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    target = cfg.backup_dir / f"radius-{stamp}.db"
    suffix = 1
    while target.exists():
        target = cfg.backup_dir / f"radius-{stamp}-{suffix}.db"
        suffix += 1
    try:
        conn.execute("VACUUM INTO ?", (str(target),))
        digest_hash = hashlib.sha256()
        with open(target, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest_hash.update(chunk)
        digest = digest_hash.hexdigest()
    except BaseException:
        # Never leave a partial backup behind: retention counts files, and
        # a truncated .db evicting a good backup is worse than no backup.
        try:
            target.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    with db.transaction(conn):
        conn.execute(
            """INSERT INTO backups (name, path, size_bytes, sha256, kind, created_by)
               VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT(name) DO UPDATE SET sha256 = excluded.sha256""",
            (target.name, str(target), target.stat().st_size, digest, kind, created_by))
        db.set_setting(conn, "last_backup", db.utc_now())
    backups = sorted(cfg.backup_dir.glob("radius-*.db"),
                     key=lambda p: p.stat().st_mtime)
    evicted = [old.name for old in backups[:-KEEP_BACKUPS]]
    for old in backups[:-KEEP_BACKUPS]:
        try:
            old.unlink()
        except OSError:
            evicted.remove(old.name)
    if evicted:
        # Keep the backups table in sync with the files on disk (rows that
        # still back a restore record are kept).
        with db.transaction(conn):
            for name in evicted:
                conn.execute(
                    "DELETE FROM backups WHERE name = ? AND id NOT IN"
                    " (SELECT pre_restore_backup_id FROM restores"
                    " WHERE pre_restore_backup_id IS NOT NULL)", (name,))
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


def validate_backup(data: bytes, cfg=None) -> str:
    """Return an error message, or '' when the upload is a usable radius.db."""
    with tempfile.NamedTemporaryFile(delete=False, suffix=".db") as tmp:
        tmp.write(data)
        path = tmp.name
    try:
        check = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            if check.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                return "فایل پشتیبان خراب است."
            tables = {r[0] for r in check.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            views = {r[0] for r in check.execute(
                "SELECT name FROM sqlite_master WHERE type='view'")}
            if not REQUIRED_TABLES <= tables or not REQUIRED_VIEWS <= views:
                return "این فایل مربوط به نسخهٔ فعلی miniRadius نیست."
            for table, columns in (
                ("subscribers", {"username", "used_bytes", "emergency_until",
                                 "emergency_limit_used_bytes"}),
                ("kicks", {"username", "state", "done"}),
                ("transactions", {"amount_irr", "authority", "status"}),
            ):
                actual = {r[1] for r in check.execute(f"PRAGMA table_info({table})")}
                if not columns <= actual:
                    return f"ساختار جدول {table} با نسخهٔ فعلی سازگار نیست."
            version = check.execute(
                "SELECT MAX(version) FROM schema_meta").fetchone()[0]
            if version is None:
                return "نسخهٔ اسکیمای پشتیبان مشخص نیست."
            if int(version) > db.SCHEMA_VERSION:
                return "نسخهٔ این پشتیبان از برنامه جدیدتر است؛ اول برنامه را به‌روزرسانی کنید."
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


def restore_from_bytes(conn, data: bytes, cfg=None, admin: str = "system",
                       ip: str = "") -> str:
    """Validate in a temp file, take a pre-restore backup, then copy atomically."""
    problem = validate_backup(data, cfg)
    if problem:
        return problem
    with tempfile.NamedTemporaryFile(delete=False, suffix=".db") as tmp:
        tmp.write(data)
        path = tmp.name
    pre_backup_name = ""
    restore_id = 0
    attached = False
    try:
        if cfg is not None:
            target = backup_now(cfg, conn, kind="pre-restore", created_by=admin)
            pre_backup_name = target.name
        # ATTACH is not permitted inside a transaction; do it before BEGIN.
        conn.execute("ATTACH DATABASE ? AS restore_src", (path,))
        attached = True
        with db.transaction(conn):
            cur = conn.execute(
                """INSERT INTO restores (source_path, integrity_check, schema_check, status,
                                         created_by, ip)
                   VALUES (?, 'ok', 'ok', 'validated', ?, ?)""",
                (path, admin, ip))
            restore_id = int(cur.lastrowid)
            trigger_sql = [row[0] for row in conn.execute(
                "SELECT sql FROM sqlite_master WHERE type='trigger' AND name IN "
                "('trg_radacct_ai','trg_radacct_au') AND sql IS NOT NULL")]
            trigger_names = []
            for sql in trigger_sql:
                match = re.search(r'TRIGGER\s+(?:IF\s+NOT\s+EXISTS\s+)?([`"\[]?\w+[`"\]]?)', sql, re.I)
                if match:
                    trigger_names.append(match.group(1).strip('`"[]'))
            for name in trigger_names:
                conn.execute(f'DROP TRIGGER IF EXISTS "{name}"')
            for table in DELETE_ORDER:
                conn.execute(f"DELETE FROM {table}")
            for table in COPY_TABLES:
                conn.execute(f"INSERT INTO {table} SELECT * FROM restore_src.{table}")
            for sql in trigger_sql:
                conn.execute(sql)
            conn.execute("UPDATE restores SET status = 'completed', "
                         "pre_restore_backup_id = ? WHERE id = ?",
                         (db.scalar(conn, "SELECT id FROM backups WHERE name = ?",
                                    (pre_backup_name,), 0) or None, restore_id))
            db.add_audit(conn, admin, "backup.restore", pre_backup_name or "upload",
                         {"pre_restore_backup": pre_backup_name, "source": "upload"},
                         ip)
        conn.execute("DETACH DATABASE restore_src")
        attached = False
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        if cfg is not None:
            db.init_db(str(cfg.db_path))
        return ""
    except Exception as exc:
        log.exception("restore failed")
        if attached:
            try:
                conn.execute("DETACH DATABASE restore_src")
            except sqlite3.Error:
                pass
        with db.transaction(conn):
            conn.execute("UPDATE restores SET status = 'failed', error = ? WHERE id = ?",
                         (str(exc)[:500], restore_id))
        return f"بازیابی ناموفق بود: {str(exc)[:200]}"
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


# ------------------------------------------------------------------ the loop
def run_once(cfg, conn, gateway=None) -> dict:
    stats = {"enforce": enforce(conn)}
    stats["kicks"] = process_kicks(cfg, conn)
    stats["payments"] = payments.reconcile_pending(conn, gateway)
    stats["cycles"] = users.run_cycle_rollovers(conn)
    stats.update(prune(conn, cfg.prune_days, cfg.archive_days))
    if maybe_backup(cfg, conn):
        stats["backup"] = 1
    heartbeat(conn, stats)
    return stats


def stop() -> None:
    if _stop is not None:
        _stop.set()


def start(cfg, gateway=None) -> threading.Thread:
    """Non-daemon worker so the portal can join it on shutdown."""
    global _stop
    _stop = threading.Event()

    def loop() -> None:
        # Let DB init and radiusd finish before the first enforcement pass.
        if _stop.wait(2):
            return
        while not _stop.is_set():
            try:
                conn = db.get_conn(str(cfg.db_path))
                run_once(cfg, conn, gateway)
            except Exception as exc:
                log.exception("worker iteration failed")
                try:
                    err_conn = db.get_conn(str(cfg.db_path))
                    err_conn.execute(
                        "UPDATE worker_status SET last_error = ? WHERE name = 'kicker'",
                        (str(exc)[:300],))
                except Exception:
                    pass
            if _stop.wait(cfg.worker_interval):
                break

    thread = threading.Thread(target=loop, name="miniradius-worker", daemon=False)
    thread.start()
    return thread
