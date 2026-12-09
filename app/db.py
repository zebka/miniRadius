"""SQLite layer: schema, migrations, connection handling and small queries.

The database is shared between FreeRADIUS (accounting + authorize) and the
portal.  SQLite runs in WAL mode with a 5s busy timeout, which is enough for a
single-container deployment with a few hundred hotspot clients.
"""

from __future__ import annotations

import contextlib
import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Iterator, Sequence

GIGA = 4294967296  # 2**32

SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_meta (
    version    INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS worker_status (
    name         TEXT PRIMARY KEY,
    last_tick    TEXT,
    last_success TEXT,
    last_error   TEXT NOT NULL DEFAULT '',
    tick_count   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS user_groups (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    name                   TEXT    NOT NULL UNIQUE,
    default_monthly_bytes  INTEGER NOT NULL DEFAULT 0,
    rate_limit             TEXT    NOT NULL DEFAULT '',
    shared_users           INTEGER NOT NULL DEFAULT 1,
    rollover_extra_quota   INTEGER NOT NULL DEFAULT 1,
    -- Billing cycles are Jalali; cycle_days is kept for legacy imports.
    cycle_anchor_jalali    TEXT    NOT NULL DEFAULT '1405-01-01',
    cycle_months           INTEGER NOT NULL DEFAULT 1 CHECK (cycle_months > 0),
    billing_cycle_days     INTEGER NOT NULL DEFAULT 30,
    created_at             TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS subscribers (
    username             TEXT    PRIMARY KEY,
    group_id             INTEGER NOT NULL REFERENCES user_groups(id),
    base_quota_bytes     INTEGER NOT NULL DEFAULT 0,
    extra_quota_bytes    INTEGER NOT NULL DEFAULT 0,
    used_bytes           INTEGER NOT NULL DEFAULT 0,
    cycle_start          TEXT    NOT NULL DEFAULT (datetime('now')),
    cycle_start_jalali   TEXT,
    next_reset_jalali    TEXT,
    -- Emergency Payment Pass (seconds since epoch, 0 = no pass).
    emergency_until      INTEGER NOT NULL DEFAULT 0,
    emergency_limit_used_bytes INTEGER NOT NULL DEFAULT 0,
    emergency_day_jalali TEXT,
    emergency_count_today INTEGER NOT NULL DEFAULT 0,
    enabled              INTEGER NOT NULL DEFAULT 1,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    created_at           TEXT    NOT NULL DEFAULT (datetime('now')),
    updated_at           TEXT    NOT NULL DEFAULT (datetime('now')),
    note                 TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sub_group ON subscribers(group_id);

-- Full history of Emergency Payment Pass grants (authoritative live state is
-- on subscribers, so FreeRADIUS views stay simple and fast).
CREATE TABLE IF NOT EXISTS emergency_passes (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT    NOT NULL,
    granted_at      TEXT    NOT NULL DEFAULT (datetime('now')),
    until_epoch     INTEGER NOT NULL,
    limit_used_bytes INTEGER NOT NULL,
    used_at_grant   INTEGER NOT NULL DEFAULT 0,
    day_jalali      TEXT    NOT NULL,
    reason          TEXT    NOT NULL DEFAULT 'quota-exhausted',
    ended_at        TEXT,
    end_reason      TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_emergency_user ON emergency_passes(username, id);

-- ---------------------------------------------------------------- FreeRADIUS
CREATE TABLE IF NOT EXISTS radcheck (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    username  TEXT NOT NULL DEFAULT '',
    attribute TEXT NOT NULL DEFAULT '',
    op        TEXT NOT NULL DEFAULT '==',
    value     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_radcheck_user ON radcheck(username);

CREATE TABLE IF NOT EXISTS radreply (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    username  TEXT NOT NULL DEFAULT '',
    attribute TEXT NOT NULL DEFAULT '',
    op        TEXT NOT NULL DEFAULT '=',
    value     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_radreply_user ON radreply(username);

CREATE TABLE IF NOT EXISTS radgroupcheck (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    groupname TEXT NOT NULL DEFAULT '',
    attribute TEXT NOT NULL DEFAULT '',
    op        TEXT NOT NULL DEFAULT '==',
    value     TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS radgroupreply (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    groupname TEXT NOT NULL DEFAULT '',
    attribute TEXT NOT NULL DEFAULT '',
    op        TEXT NOT NULL DEFAULT '=',
    value     TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS radusergroup (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    username  TEXT NOT NULL DEFAULT '',
    groupname TEXT NOT NULL DEFAULT '',
    priority  INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_radusergroup_user ON radusergroup(username);

CREATE TABLE IF NOT EXISTS radacct (
    radacctid           INTEGER PRIMARY KEY AUTOINCREMENT,
    acctsessionid       TEXT    NOT NULL DEFAULT '',
    acctuniqueid        TEXT    NOT NULL DEFAULT '',
    username            TEXT    NOT NULL DEFAULT '',
    groupname           TEXT    NOT NULL DEFAULT '',
    realm               TEXT    NOT NULL DEFAULT '',
    nasipaddress        TEXT    NOT NULL DEFAULT '',
    nasportid           TEXT,
    nasporttype         TEXT,
    acctstarttime       TEXT,
    acctupdatetime      TEXT,
    acctstoptime        TEXT,
    acctsessiontime     INTEGER,
    acctauthentic       TEXT,
    connectinfo_start   TEXT,
    connectinfo_stop    TEXT,
    acctinputoctets     INTEGER NOT NULL DEFAULT 0,
    acctoutputoctets    INTEGER NOT NULL DEFAULT 0,
    acctinputgigawords  INTEGER NOT NULL DEFAULT 0,
    acctoutputgigawords INTEGER NOT NULL DEFAULT 0,
    calledstationid     TEXT,
    callingstationid    TEXT,
    acctterminatecause  TEXT,
    servicetype         TEXT,
    framedprotocol      TEXT,
    framedipaddress     TEXT
);
CREATE INDEX IF NOT EXISTS idx_radacct_user ON radacct(username);
CREATE INDEX IF NOT EXISTS idx_radacct_session ON radacct(acctuniqueid);
CREATE INDEX IF NOT EXISTS idx_radacct_open ON radacct(acctstoptime);

CREATE TABLE IF NOT EXISTS radpostauth (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL DEFAULT '',
    pass     TEXT NOT NULL DEFAULT '',
    reply    TEXT NOT NULL DEFAULT '',
    authdate TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_radpostauth_date ON radpostauth(authdate);

-- Closed sessions older than ARCHIVE_DAYS are moved here (not deleted), so
-- accounting history survives while the hot table stays small.
CREATE TABLE IF NOT EXISTS radacct_archive (
    radacctid           INTEGER PRIMARY KEY,
    acctsessionid       TEXT    NOT NULL DEFAULT '',
    acctuniqueid        TEXT    NOT NULL DEFAULT '',
    username            TEXT    NOT NULL DEFAULT '',
    groupname           TEXT    NOT NULL DEFAULT '',
    realm               TEXT    NOT NULL DEFAULT '',
    nasipaddress        TEXT    NOT NULL DEFAULT '',
    nasportid           TEXT,
    nasporttype         TEXT,
    acctstarttime       TEXT,
    acctupdatetime      TEXT,
    acctstoptime        TEXT,
    acctsessiontime     INTEGER,
    acctauthentic       TEXT,
    connectinfo_start   TEXT,
    connectinfo_stop    TEXT,
    acctinputoctets     INTEGER NOT NULL DEFAULT 0,
    acctoutputoctets    INTEGER NOT NULL DEFAULT 0,
    acctinputgigawords  INTEGER NOT NULL DEFAULT 0,
    acctoutputgigawords INTEGER NOT NULL DEFAULT 0,
    calledstationid     TEXT,
    callingstationid    TEXT,
    acctterminatecause  TEXT,
    servicetype         TEXT,
    framedprotocol      TEXT,
    framedipaddress     TEXT
);

-- ---------------------------------------------------------------- Portal
CREATE TABLE IF NOT EXISTS packages (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT    NOT NULL,
    bytes      INTEGER NOT NULL,
    price_irr  INTEGER NOT NULL,
    enabled    INTEGER NOT NULL DEFAULT 1,
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS transactions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL,
    package_id    INTEGER,
    package_name  TEXT    NOT NULL DEFAULT '',
    bytes         INTEGER NOT NULL DEFAULT 0,
    amount_irr    INTEGER NOT NULL DEFAULT 0,
    discount_irr  INTEGER NOT NULL DEFAULT 0,
    voucher_id    INTEGER,
    authority     TEXT,
    ref_id        TEXT,
    status        TEXT    NOT NULL DEFAULT 'pending',
    gateway       TEXT    NOT NULL DEFAULT 'zarinpal',
    ip            TEXT    NOT NULL DEFAULT '',
    meta          TEXT    NOT NULL DEFAULT '{}',
    created_at    TEXT    NOT NULL DEFAULT (datetime('now')),
    paid_at       TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_tx_authority ON transactions(authority);
CREATE INDEX IF NOT EXISTS idx_tx_user ON transactions(username);
CREATE INDEX IF NOT EXISTS idx_tx_status ON transactions(status);

CREATE TABLE IF NOT EXISTS vouchers (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    code                TEXT    NOT NULL UNIQUE,
    kind                TEXT    NOT NULL CHECK (kind IN ('gift', 'discount')),
    gift_bytes          INTEGER NOT NULL DEFAULT 0,
    discount_percent    INTEGER NOT NULL DEFAULT 0,
    discount_amount_irr INTEGER NOT NULL DEFAULT 0,
    expires_at          TEXT,                -- UTC equivalent, for fast comparison
    expires_jalali      TEXT,                -- authoritative Shamsi expiry
    max_uses            INTEGER NOT NULL DEFAULT 0,
    per_user_uses       INTEGER NOT NULL DEFAULT 1,
    used_count          INTEGER NOT NULL DEFAULT 0,
    enabled             INTEGER NOT NULL DEFAULT 1,
    note                TEXT    NOT NULL DEFAULT '',
    created_at          TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS voucher_redemptions (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    voucher_id     INTEGER NOT NULL REFERENCES vouchers(id),
    username       TEXT    NOT NULL,
    transaction_id INTEGER,
    created_at     TEXT    NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_vr_voucher ON voucher_redemptions(voucher_id, username);

CREATE TABLE IF NOT EXISTS tickets (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    username    TEXT    NOT NULL,
    category    TEXT    NOT NULL,
    subject     TEXT    NOT NULL,
    body        TEXT    NOT NULL,
    anonymous   INTEGER NOT NULL DEFAULT 0,
    status      TEXT    NOT NULL DEFAULT 'open',
    diagnostics TEXT    NOT NULL DEFAULT '{}',
    created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
    updated_at  TEXT    NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_tickets_status ON tickets(status);

CREATE TABLE IF NOT EXISTS ticket_messages (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id  INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
    author     TEXT    NOT NULL,
    body       TEXT    NOT NULL,
    created_at TEXT    NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_msgs_ticket ON ticket_messages(ticket_id);

CREATE TABLE IF NOT EXISTS admins (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    created_at    TEXT    NOT NULL DEFAULT (datetime('now')),
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    admin      TEXT    NOT NULL,
    action     TEXT    NOT NULL,
    target     TEXT    NOT NULL DEFAULT '',
    detail     TEXT    NOT NULL DEFAULT '',
    result     TEXT    NOT NULL DEFAULT 'ok' CHECK (result IN ('ok','denied')),
    ip         TEXT    NOT NULL DEFAULT '',
    created_at TEXT    NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_audit_date ON audit_log(created_at);

CREATE TABLE IF NOT EXISTS kicks (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL,
    acctsessionid TEXT    NOT NULL DEFAULT '',
    reason        TEXT    NOT NULL DEFAULT 'quota',
    -- state is the state machine; done is the open/closed flag used by the
    -- supervisor loop (1 == pending/sent/acked/failed/expired terminal).
    state         TEXT    NOT NULL DEFAULT 'pending'
                  CHECK (state IN ('pending','sent','acked','failed','expired','void','coa-rate')),
    done          INTEGER NOT NULL DEFAULT 0,
    attempts      INTEGER NOT NULL DEFAULT 0,
    last_error    TEXT    NOT NULL DEFAULT '',
    last_attempt_at TEXT,
    created_at    TEXT    NOT NULL DEFAULT (datetime('now')),
    finished_at   TEXT
);
CREATE INDEX IF NOT EXISTS idx_kicks_open ON kicks(done, id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_kicks_live ON kicks(username) WHERE done = 0;

CREATE TABLE IF NOT EXISTS admin_reauth_tokens (
    token_hash       TEXT PRIMARY KEY,
    admin_id         INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    session_sid_hash TEXT NOT NULL,
    ip               TEXT NOT NULL DEFAULT '',
    created_at       TEXT NOT NULL DEFAULT (datetime('now')),
    expires_at       TEXT NOT NULL,
    used_at          TEXT
);
CREATE INDEX IF NOT EXISTS idx_reauth_expiry ON admin_reauth_tokens(expires_at);

CREATE TABLE IF NOT EXISTS backups (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT    NOT NULL UNIQUE,
    path       TEXT    NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
    sha256     TEXT    NOT NULL DEFAULT '',
    kind       TEXT    NOT NULL DEFAULT 'scheduled'
               CHECK (kind IN ('scheduled','pre-restore','manual')),
    created_by TEXT    NOT NULL DEFAULT '',
    created_at TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS restores (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    source_path           TEXT    NOT NULL DEFAULT '',
    pre_restore_backup_id INTEGER REFERENCES backups(id),
    integrity_check       TEXT    NOT NULL DEFAULT '',
    schema_check          TEXT    NOT NULL DEFAULT '',
    status                TEXT    NOT NULL CHECK (status IN ('validated','completed','failed')),
    error                 TEXT    NOT NULL DEFAULT '',
    created_by            TEXT    NOT NULL DEFAULT '',
    ip                    TEXT    NOT NULL DEFAULT '',
    created_at            TEXT    NOT NULL DEFAULT (datetime('now'))
);

-- ---------------------------------------------------------------- Views used
-- by FreeRADIUS. rlm_sql expects (id, username, attribute, value, op).
-- An active Emergency Payment Pass is the ONLY way a zero-quota user may still
-- authenticate; it never applies to disabled accounts.
CREATE VIEW IF NOT EXISTS v_radius_check AS
SELECT ROW_NUMBER() OVER (ORDER BY username, attribute) AS id,
       username, attribute, value, op
FROM (
    SELECT username, 'Cleartext-Password' AS attribute, ':=' AS op, value
      FROM radcheck
     WHERE attribute = 'Cleartext-Password'
    UNION ALL
    -- NT-Password lets PPP/VPN services run MS-CHAPv2 (encrypted PPP);
    -- hotspot CHAP/PAP ignore it and keep using the cleartext row above.
    SELECT username, 'NT-Password' AS attribute, ':=' AS op, value
      FROM radcheck
     WHERE attribute = 'NT-Password'
    UNION ALL
    SELECT s.username, 'Auth-Type', ':=', 'Reject'
      FROM subscribers s
     WHERE ((s.enabled = 0
            OR s.used_bytes >= s.base_quota_bytes + s.extra_quota_bytes)
       AND NOT (s.enabled = 1
                AND s.emergency_until > CAST(unixepoch() AS INTEGER)
                AND s.used_bytes < s.emergency_limit_used_bytes))
        OR NOT EXISTS (SELECT 1 FROM user_groups g WHERE g.id = s.group_id)
    UNION ALL
    -- Orphan credentials (a radcheck row with no subscriber at all) must
    -- fail closed: password match alone must never authenticate without
    -- the quota/rate limits that only the reply view can supply.
    SELECT r.username, 'Auth-Type', ':=', 'Reject'
      FROM radcheck r
     WHERE r.attribute = 'Cleartext-Password'
       AND NOT EXISTS (SELECT 1 FROM subscribers s WHERE s.username = r.username)
);

CREATE VIEW IF NOT EXISTS v_radius_reply AS
WITH limits AS (
    SELECT s.username,
           g.shared_users,
           CASE WHEN s.enabled = 1
                     AND s.emergency_until > CAST(unixepoch() AS INTEGER)
                     AND s.used_bytes < s.emergency_limit_used_bytes
                THEN MAX(0, s.emergency_limit_used_bytes - s.used_bytes)
                -- RouterOS treats Mikrotik-Total-Limit=0 as unlimited. The
                -- check view already rejects a user with no quota and no live
                -- pass, but an accounting write can land between the two
                -- queries; clamp to 1 byte so an Access-Accept never carries 0.
                ELSE MAX(1, s.base_quota_bytes + s.extra_quota_bytes - s.used_bytes)
           END AS remaining,
           CASE WHEN s.enabled = 1
                     AND s.emergency_until > CAST(unixepoch() AS INTEGER)
                     AND s.used_bytes < s.emergency_limit_used_bytes
                THEN CAST(MIN(300, MAX(0, s.emergency_until - unixepoch())) AS TEXT)
           END AS session_timeout,
           CASE WHEN s.enabled = 1
                     AND s.emergency_until > CAST(unixepoch() AS INTEGER)
                     AND s.used_bytes < s.emergency_limit_used_bytes
                THEN COALESCE((SELECT value FROM settings WHERE key = 'emergency_rate_limit'), '1M/1M')
                ELSE g.rate_limit END AS rate_limit
      FROM subscribers s JOIN user_groups g ON g.id = s.group_id
)
SELECT ROW_NUMBER() OVER (ORDER BY username, attribute) AS id,
       username, attribute, value, op
FROM (
    SELECT username, 'Mikrotik-Rate-Limit' AS attribute, ':=' AS op, rate_limit AS value
      FROM limits WHERE rate_limit <> ''
    UNION ALL
    SELECT username, 'Port-Limit', ':=', CAST(shared_users AS TEXT)
      FROM limits
    UNION ALL
    SELECT username, 'Mikrotik-Total-Limit', ':=',
           CAST(remaining % 4294967296 AS TEXT) FROM limits
    UNION ALL
    SELECT username, 'Mikrotik-Total-Limit-Gigawords', ':=',
           CAST(remaining / 4294967296 AS TEXT) FROM limits
    UNION ALL
    SELECT username, 'Session-Timeout', ':=', session_timeout
      FROM limits WHERE session_timeout IS NOT NULL
);

-- Accounting is incremental: each interim update adds only the delta, so old
-- sessions can be archived without ever changing the subscriber's counter.
-- Enforcement is never done here: the 30s worker scans open sessions and
-- sends the CoA Disconnect-Request outside FreeRADIUS.
CREATE TRIGGER IF NOT EXISTS trg_radacct_ai AFTER INSERT ON radacct
WHEN NEW.username <> ''
BEGIN
    UPDATE subscribers
       SET used_bytes = used_bytes
           + COALESCE(NEW.acctinputgigawords, 0)  * 4294967296 + COALESCE(NEW.acctinputoctets, 0)
           + COALESCE(NEW.acctoutputgigawords, 0) * 4294967296 + COALESCE(NEW.acctoutputoctets, 0),
           updated_at = datetime('now')
     WHERE username = NEW.username;

END;

CREATE TRIGGER IF NOT EXISTS trg_radacct_au AFTER UPDATE ON radacct
WHEN NEW.username <> ''
BEGIN
    -- Each direction's delta is clamped at zero: a stale or out-of-order
    -- interim packet (or a NAS counter reset inside the same row) must
    -- never refund quota by moving the absolute counters backwards.
    UPDATE subscribers
       SET used_bytes = used_bytes
           + MAX(0, (COALESCE(NEW.acctinputgigawords, 0)  * 4294967296 + COALESCE(NEW.acctinputoctets, 0))
                  - (COALESCE(OLD.acctinputgigawords, 0)  * 4294967296 + COALESCE(OLD.acctinputoctets, 0)))
           + MAX(0, (COALESCE(NEW.acctoutputgigawords, 0) * 4294967296 + COALESCE(NEW.acctoutputoctets, 0))
                  - (COALESCE(OLD.acctoutputgigawords, 0) * 4294967296 + COALESCE(OLD.acctoutputoctets, 0))),
           updated_at = datetime('now')
     WHERE username = NEW.username;

END;
"""

_local = threading.local()


def connect(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=5.0, isolation_level=None,
                           check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA busy_timeout = 5000")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA synchronous = NORMAL")
    return conn


def get_conn(db_path: str) -> sqlite3.Connection:
    """One connection per thread, reconnecting if the database moved."""
    key = (str(db_path),)
    conn = getattr(_local, "conn", None)
    if conn is None or getattr(_local, "key", None) != key:
        conn = connect(db_path)
        _local.conn = conn
        _local.key = key
    return conn


def close_thread_conn() -> None:
    conn = getattr(_local, "conn", None)
    if conn is not None:
        conn.close()
    _local.conn = None
    _local.key = None


@contextlib.contextmanager
def transaction(conn: sqlite3.Connection, immediate: bool = True) -> Iterator[sqlite3.Connection]:
    """Explicit write transaction. BEGIN IMMEDIATE prevents lost updates."""
    conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
    try:
        yield conn
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    else:
        conn.execute("COMMIT")


def q(conn: sqlite3.Connection, sql: str, args: Sequence[Any] = ()) -> list[sqlite3.Row]:
    return conn.execute(sql, tuple(args)).fetchall()


def q1(conn: sqlite3.Connection, sql: str, args: Sequence[Any] = ()) -> sqlite3.Row | None:
    return conn.execute(sql, tuple(args)).fetchone()


def scalar(conn: sqlite3.Connection, sql: str, args: Sequence[Any] = (), default: Any = 0) -> Any:
    row = conn.execute(sql, tuple(args)).fetchone()
    if row is None or row[0] is None:
        return default
    return row[0]


def ex(conn: sqlite3.Connection, sql: str, args: Sequence[Any] = ()) -> int:
    return conn.execute(sql, tuple(args)).rowcount


SCHEMA_VERSION = 3

EMERGENCY_DEFAULTS = {
    "emergency_seconds": "300",
    "emergency_bytes": str(25 * 1024 * 1024),
    "emergency_rate_limit": "1M/1M",
    "emergency_daily_limit": "2",
}


def _dedupe_radacct(conn: sqlite3.Connection) -> None:
    """Collapse duplicate radacct rows that share one acctuniqueid.

    A retransmitted Accounting-Start after a radiusd restart used to insert a
    second row for the same session, and every later interim update then fired
    the accounting trigger once per row — double-counting the quota. Keep the
    earliest row, subtract each duplicate's counters from the subscriber (the
    trigger added exactly those bytes when the duplicate was updated), then
    let init_db install the unique index that prevents recurrence.
    """
    rows = conn.execute(
        """SELECT radacctid, username,
                  COALESCE(acctinputgigawords, 0) * 4294967296
                    + COALESCE(acctinputoctets, 0)
                    + COALESCE(acctoutputgigawords, 0) * 4294967296
                    + COALESCE(acctoutputoctets, 0) AS total_bytes
             FROM radacct
            WHERE acctuniqueid <> '' AND acctuniqueid IS NOT NULL
              AND radacctid NOT IN (
                    SELECT MIN(radacctid) FROM radacct
                     WHERE acctuniqueid <> '' AND acctuniqueid IS NOT NULL
                     GROUP BY acctuniqueid)"""
    ).fetchall()
    if not rows:
        return
    with transaction(conn):
        for row in rows:
            if row["username"]:
                conn.execute(
                    "UPDATE subscribers SET used_bytes = MAX(0, used_bytes - ?) "
                    "WHERE username = ?",
                    (int(row["total_bytes"]), row["username"]))
            conn.execute("DELETE FROM radacct WHERE radacctid = ?",
                         (row["radacctid"],))


def _backfill_nt_passwords(conn: sqlite3.Connection) -> None:
    """Give every existing cleartext credential its NT-Password row so
    MS-CHAPv2 (PPP/VPN) works for accounts created before NT storage."""
    from .radius import nt_password

    rows = conn.execute(
        "SELECT DISTINCT username, value FROM radcheck"
        " WHERE attribute = 'Cleartext-Password'").fetchall()
    missing = []
    for row in rows:
        exists = conn.execute(
            "SELECT 1 FROM radcheck WHERE username = ? AND attribute = 'NT-Password'",
            (row["username"],)).fetchone()
        if exists is None:
            missing.append((row["username"], nt_password(row["value"])))
    if not missing:
        return
    with transaction(conn):
        conn.executemany(
            "INSERT INTO radcheck (username, attribute, op, value)"
            " VALUES (?, 'NT-Password', ':=', ?)", missing)


def init_db(db_path: str, default_group: str = "default",
            default_monthly_bytes: int = 0, default_rate_limit: str = "5M/5M",
            cycle_days: int = 30) -> None:
    from pathlib import Path

    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        # Recreate derived objects: CREATE ... IF NOT EXISTS silently keeps old
        # definitions when upgrading an existing /data volume.
        for name in ("v_radius_check", "v_radius_reply"):
            conn.execute(f"DROP VIEW IF EXISTS {name}")
        for name in ("trg_radacct_ai", "trg_radacct_au"):
            conn.execute(f"DROP TRIGGER IF EXISTS {name}")
        conn.executescript(SCHEMA)

        # Forward migrations for databases created by older versions.
        sub_cols = {row[1] for row in conn.execute("PRAGMA table_info(subscribers)")}
        for column, ddl in (
            ("cycle_start_jalali", "TEXT"),
            ("next_reset_jalali", "TEXT"),
            ("emergency_until", "INTEGER NOT NULL DEFAULT 0"),
            ("emergency_limit_used_bytes", "INTEGER NOT NULL DEFAULT 0"),
            ("emergency_day_jalali", "TEXT"),
            ("emergency_count_today", "INTEGER NOT NULL DEFAULT 0"),
        ):
            if column not in sub_cols:
                conn.execute(f"ALTER TABLE subscribers ADD COLUMN {column} {ddl}")
        audit_cols = {row[1] for row in conn.execute("PRAGMA table_info(audit_log)")}
        if "result" not in audit_cols:
            conn.execute("ALTER TABLE audit_log ADD COLUMN result TEXT NOT NULL DEFAULT 'ok'")
        group_cols = {row[1] for row in conn.execute("PRAGMA table_info(user_groups)")}
        for column, ddl in (
            ("cycle_anchor_jalali", "TEXT NOT NULL DEFAULT '1405-01-01'"),
            ("cycle_months", "INTEGER NOT NULL DEFAULT 1"),
        ):
            if column not in group_cols:
                conn.execute(f"ALTER TABLE user_groups ADD COLUMN {column} {ddl}")
        voucher_cols = {row[1] for row in conn.execute("PRAGMA table_info(vouchers)")}
        if "expires_jalali" not in voucher_cols:
            conn.execute("ALTER TABLE vouchers ADD COLUMN expires_jalali TEXT")
            from . import jalali
            for row in conn.execute(
                    "SELECT id, expires_at FROM vouchers WHERE expires_jalali IS NULL "
                    "AND expires_at IS NOT NULL AND expires_at <> ''"):
                try:
                    gy, gm, gd = (int(part) for part in row["expires_at"][:10].split("-"))
                    day = jalali.format_jalali(jalali.gregorian_to_jalali(gy, gm, gd))
                except (ValueError, IndexError):
                    continue
                conn.execute("UPDATE vouchers SET expires_jalali = ? WHERE id = ?",
                             (day, row["id"]))
        kick_cols = {row[1] for row in conn.execute("PRAGMA table_info(kicks)")}
        if "state" not in kick_cols:
            conn.execute(
                "ALTER TABLE kicks ADD COLUMN state TEXT NOT NULL DEFAULT 'pending'"
            )
            conn.execute(
                "UPDATE kicks SET state = CASE WHEN done = 1 THEN 'acked' ELSE 'pending' END"
            )
        if "last_attempt_at" not in kick_cols:
            conn.execute("ALTER TABLE kicks ADD COLUMN last_attempt_at TEXT")

        # Snapshot dedupe must run before the unique index can be created on
        # databases written by older versions (which allowed duplicate
        # acctuniqueid rows and double-counted their traffic).
        _dedupe_radacct(conn)
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_radacct_uniqueid "
            "ON radacct(acctuniqueid) WHERE acctuniqueid <> ''")

        # kicks.state gained the 'void' terminal state (policy kick
        # revalidation). SQLite cannot ALTER a CHECK constraint, so rebuild
        # the small table once when an older definition is present.
        kicks_row = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'kicks'"
        ).fetchone()
        if kicks_row is not None and ("'void'" not in (kicks_row[0] or "")
                                      or "'coa-rate'" not in (kicks_row[0] or "")):
            conn.execute("ALTER TABLE kicks RENAME TO kicks_old")
            conn.execute(
                """CREATE TABLE kicks (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    username      TEXT    NOT NULL,
                    acctsessionid TEXT    NOT NULL DEFAULT '',
                    reason        TEXT    NOT NULL DEFAULT 'quota',
                    state         TEXT    NOT NULL DEFAULT 'pending'
                                  CHECK (state IN ('pending','sent','acked','failed','expired','void','coa-rate')),
                    done          INTEGER NOT NULL DEFAULT 0,
                    attempts      INTEGER NOT NULL DEFAULT 0,
                    last_error    TEXT    NOT NULL DEFAULT '',
                    last_attempt_at TEXT,
                    created_at    TEXT    NOT NULL DEFAULT (datetime('now')),
                    finished_at   TEXT
                )""")
            conn.execute(
                "INSERT INTO kicks (id, username, acctsessionid, reason, state,"
                " done, attempts, last_error, last_attempt_at, created_at, finished_at)"
                " SELECT id, username, acctsessionid, reason, state, done, attempts,"
                " last_error, last_attempt_at, created_at, finished_at FROM kicks_old")
            conn.execute("DROP TABLE kicks_old")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_kicks_open ON kicks(done, id)")
            conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_kicks_live "
                "ON kicks(username) WHERE done = 0")
        _backfill_nt_passwords(conn)

        with transaction(conn):
            conn.execute(
                """INSERT OR IGNORE INTO user_groups
                   (name, default_monthly_bytes, rate_limit, shared_users,
                    rollover_extra_quota, billing_cycle_days)
                   VALUES (?, ?, ?, 1, 1, ?)""",
                (default_group, default_monthly_bytes, default_rate_limit, cycle_days),
            )
            for key, value in EMERGENCY_DEFAULTS.items():
                conn.execute(
                    "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (key, value))
            conn.execute(
                "INSERT OR REPLACE INTO schema_meta (version, applied_at) VALUES (?, datetime('now'))",
                (SCHEMA_VERSION,))
            conn.execute(
                "INSERT OR IGNORE INTO worker_status (name) VALUES ('kicker')")
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Subscriber helpers
# ---------------------------------------------------------------------------

def group_id_for(conn: sqlite3.Connection, name: str) -> int:
    row = q1(conn, "SELECT id FROM user_groups WHERE name = ?", (name,))
    if row:
        return int(row["id"])
    # No explicit transaction: callers may already hold the write lock.
    conn.execute(
        """INSERT OR IGNORE INTO user_groups (name, default_monthly_bytes, rate_limit,
                                              shared_users, rollover_extra_quota,
                                              billing_cycle_days)
           VALUES (?, 0, '', 1, 1, 30)""",
        (name,),
    )
    row = q1(conn, "SELECT id FROM user_groups WHERE name = ?", (name,))
    return int(row["id"])


def get_subscriber(conn: sqlite3.Connection, username: str) -> sqlite3.Row | None:
    return q1(
        conn,
        """SELECT s.*, g.name AS group_name, g.rate_limit AS group_rate_limit,
                  g.shared_users AS group_shared_users,
                  g.rollover_extra_quota AS group_rollover,
                  g.billing_cycle_days AS group_cycle_days,
                  (s.base_quota_bytes + s.extra_quota_bytes) AS quota_bytes,
                  (s.base_quota_bytes + s.extra_quota_bytes - s.used_bytes) AS remaining_bytes
             FROM subscribers s JOIN user_groups g ON g.id = s.group_id
            WHERE s.username = ?""",
        (username,),
    )


def password_hash(conn: sqlite3.Connection, username: str) -> str | None:
    row = q1(conn, "SELECT value FROM radcheck WHERE username = ? AND attribute = 'Cleartext-Password' ORDER BY id DESC LIMIT 1", (username,))
    return row["value"] if row else None


def set_password(conn: sqlite3.Connection, username: str, password: str) -> None:
    from .radius import nt_password

    conn.execute("DELETE FROM radcheck WHERE username = ? AND attribute = 'Cleartext-Password'", (username,))
    conn.execute(
        "INSERT INTO radcheck (username, attribute, op, value) VALUES (?, 'Cleartext-Password', ':=', ?)",
        (username, password),
    )
    conn.execute("DELETE FROM radcheck WHERE username = ? AND attribute = 'NT-Password'", (username,))
    conn.execute(
        "INSERT INTO radcheck (username, attribute, op, value) VALUES (?, 'NT-Password', ':=', ?)",
        (username, nt_password(password)),
    )


def create_user(conn: sqlite3.Connection, username: str, password: str,
                group: str = "default", base_bytes: int | None = None,
                must_change: bool = False, note: str = "") -> None:
    from . import jalali

    gid = group_id_for(conn, group)
    grp = q1(conn, "SELECT default_monthly_bytes, cycle_months FROM user_groups WHERE id = ?", (gid,))
    quota = grp["default_monthly_bytes"] if base_bytes is None else base_bytes
    today = jalali.today_jalali()
    next_reset = jalali.add_jalali_months(today, int(grp["cycle_months"] or 1))
    with transaction(conn):
        conn.execute(
            """INSERT INTO subscribers (username, group_id, base_quota_bytes,
                                        extra_quota_bytes, used_bytes, cycle_start,
                                        cycle_start_jalali, next_reset_jalali,
                                        enabled, must_change_password, note)
               VALUES (?, ?, ?, 0, 0, datetime('now'), ?, ?, 1, ?, ?)
               ON CONFLICT(username) DO UPDATE SET
                   group_id = excluded.group_id,
                   base_quota_bytes = excluded.base_quota_bytes,
                   cycle_start_jalali = excluded.cycle_start_jalali,
                   next_reset_jalali = excluded.next_reset_jalali,
                   enabled = 1,
                   note = excluded.note""",
            (username, gid, int(quota), today, next_reset,
             1 if must_change else 0, note),
        )
        conn.execute("DELETE FROM radusergroup WHERE username = ?", (username,))
        conn.execute(
            "INSERT INTO radusergroup (username, groupname, priority) VALUES (?, ?, 1)",
            (username, group),
        )
        if password:
            set_password(conn, username, password)


def delete_user(conn: sqlite3.Connection, username: str) -> None:
    with transaction(conn):
        # enqueue_kick dedupes to one live kick per user; the previous bare
        # INSERT..SELECT created one row per open session and violated the
        # partial unique index whenever a user was online on 2+ devices.
        enqueue_kick(conn, username, reason="deleted")
        for table in ("subscribers", "radcheck", "radreply", "radusergroup"):
            conn.execute(f"DELETE FROM {table} WHERE username = ?", (username,))


def reset_usage(conn: sqlite3.Connection, username: str, cycle_start: str | None = None) -> None:
    """Start a new billing cycle: base usage goes to zero.

    Paid volume (extra_quota_bytes) survives only when the user's group has
    rollover_extra_quota enabled.
    """
    sub = get_subscriber(conn, username)
    if sub is None:
        return
    keep_extra = bool(sub["group_rollover"])
    # No explicit BEGIN here: callers such as update_user() already hold the
    # write lock, and a nested BEGIN would fail.
    if keep_extra:
        conn.execute(
            "UPDATE subscribers SET used_bytes = 0, cycle_start = COALESCE(?, datetime('now')),"
            " emergency_until = 0, emergency_limit_used_bytes = 0,"
            " updated_at = datetime('now') WHERE username = ?",
            (cycle_start, username),
        )
    else:
        conn.execute(
            """UPDATE subscribers SET used_bytes = 0, extra_quota_bytes = 0,
                      cycle_start = COALESCE(?, datetime('now')),
                      emergency_until = 0, emergency_limit_used_bytes = 0,
                      updated_at = datetime('now')
                WHERE username = ?""",
            (cycle_start, username),
        )


def enqueue_kick(conn: sqlite3.Connection, username: str, reason: str = "manual",
                 acctsessionid: str | None = None) -> int:
    if acctsessionid:
        sessions = [acctsessionid]
    else:
        sessions = [r["acctsessionid"] for r in q(
            conn, "SELECT acctsessionid FROM radacct WHERE username = ? AND acctstoptime IS NULL",
            (username,))]
        if not sessions:
            sessions = [""]
    created = 0
    for sid in sessions:
        created += conn.execute(
            """INSERT INTO kicks (username, acctsessionid, reason, state)
               SELECT ?, ?, ?, 'pending' WHERE NOT EXISTS (
                   SELECT 1 FROM kicks WHERE username = ? AND done = 0)""",
            (username, sid, reason, username),
        ).rowcount
    return created


def open_sessions(conn: sqlite3.Connection, username: str) -> list[sqlite3.Row]:
    return q(
        conn,
        """SELECT acctsessionid, framedipaddress, callingstationid, acctstarttime,
                  nasipaddress,
                  (COALESCE(acctinputgigawords,0)*4294967296 + COALESCE(acctinputoctets,0)
                   + COALESCE(acctoutputgigawords,0)*4294967296 + COALESCE(acctoutputoctets,0)) AS bytes
             FROM radacct WHERE username = ? AND acctstoptime IS NULL
            ORDER BY acctstarttime DESC""",
        (username,),
    )


def add_audit(conn: sqlite3.Connection, admin: str, action: str, target: str = "",
               detail: Any = None, ip: str = "", result: str = "ok") -> None:
    payload = json.dumps(detail, ensure_ascii=False) if detail is not None else ""
    conn.execute(
        "INSERT INTO audit_log (admin, action, target, detail, result, ip) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (admin, action, target, payload, result, ip),
    )


def setting(conn: sqlite3.Connection, key: str, default: str = "") -> str:
    row = q1(conn, "SELECT value FROM settings WHERE key = ?", (key,))
    return row["value"] if row else default


def set_setting(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def days_ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
