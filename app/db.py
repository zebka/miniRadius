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
CREATE TABLE IF NOT EXISTS user_groups (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    name                   TEXT    NOT NULL UNIQUE,
    default_monthly_bytes  INTEGER NOT NULL DEFAULT 0,
    rate_limit             TEXT    NOT NULL DEFAULT '',
    shared_users           INTEGER NOT NULL DEFAULT 1,
    rollover_extra_quota   INTEGER NOT NULL DEFAULT 1,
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
    enabled              INTEGER NOT NULL DEFAULT 1,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    created_at           TEXT    NOT NULL DEFAULT (datetime('now')),
    updated_at           TEXT    NOT NULL DEFAULT (datetime('now')),
    note                 TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sub_group ON subscribers(group_id);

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
    expires_at          TEXT,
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
    ip         TEXT    NOT NULL DEFAULT '',
    created_at TEXT    NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_audit_date ON audit_log(created_at);

CREATE TABLE IF NOT EXISTS kicks (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL,
    acctsessionid TEXT    NOT NULL DEFAULT '',
    reason        TEXT    NOT NULL DEFAULT 'quota',
    done          INTEGER NOT NULL DEFAULT 0,
    attempts      INTEGER NOT NULL DEFAULT 0,
    last_error    TEXT    NOT NULL DEFAULT '',
    created_at    TEXT    NOT NULL DEFAULT (datetime('now')),
    finished_at   TEXT
);
CREATE INDEX IF NOT EXISTS idx_kicks_open ON kicks(done, id);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT ''
);

-- ---------------------------------------------------------------- Views used
-- by FreeRADIUS. rlm_sql expects (id, username, attribute, value, op).
CREATE VIEW IF NOT EXISTS v_radius_check AS
SELECT ROW_NUMBER() OVER (ORDER BY username, attribute) AS id,
       username, attribute, value, op
FROM (
    SELECT username, 'Cleartext-Password' AS attribute, ':=' AS op, value
      FROM radcheck
     WHERE attribute = 'Cleartext-Password'
    UNION ALL
    SELECT username, 'Auth-Type', ':=', 'Reject'
      FROM subscribers
     WHERE enabled = 0
        OR used_bytes >= base_quota_bytes + extra_quota_bytes
);

CREATE VIEW IF NOT EXISTS v_radius_reply AS
SELECT ROW_NUMBER() OVER (ORDER BY username, attribute) AS id,
       username, attribute, value, op
FROM (
    SELECT s.username,
           'Mikrotik-Rate-Limit' AS attribute, ':=' AS op,
           g.rate_limit AS value
      FROM subscribers s JOIN user_groups g ON g.id = s.group_id
     WHERE g.rate_limit <> ''
    UNION ALL
    SELECT s.username, 'Port-Limit', ':=', CAST(g.shared_users AS TEXT)
      FROM subscribers s JOIN user_groups g ON g.id = s.group_id
    UNION ALL
    SELECT s.username, 'Mikrotik-Total-Limit', ':=',
           CAST(MAX(0, s.base_quota_bytes + s.extra_quota_bytes - s.used_bytes) % 4294967296 AS TEXT)
      FROM subscribers s
    UNION ALL
    SELECT s.username, 'Mikrotik-Total-Limit-Gigawords', ':=',
           CAST(MAX(0, s.base_quota_bytes + s.extra_quota_bytes - s.used_bytes) / 4294967296 AS TEXT)
      FROM subscribers s
);

-- Accounting is incremental: each interim update adds only the delta, so old
-- sessions can be archived without ever changing the subscriber's counter.
CREATE TRIGGER IF NOT EXISTS trg_radacct_ai AFTER INSERT ON radacct
WHEN NEW.username <> ''
BEGIN
    UPDATE subscribers
       SET used_bytes = used_bytes
           + COALESCE(NEW.acctinputgigawords, 0)  * 4294967296 + COALESCE(NEW.acctinputoctets, 0)
           + COALESCE(NEW.acctoutputgigawords, 0) * 4294967296 + COALESCE(NEW.acctoutputoctets, 0),
           updated_at = datetime('now')
     WHERE username = NEW.username;

    INSERT INTO kicks (username, acctsessionid, reason)
    SELECT s.username, NEW.acctsessionid,
           CASE WHEN s.enabled = 0 THEN 'disabled' ELSE 'quota-exhausted' END
      FROM subscribers s
     WHERE s.username = NEW.username
       AND (s.enabled = 0 OR s.used_bytes >= s.base_quota_bytes + s.extra_quota_bytes)
       AND NOT EXISTS (SELECT 1 FROM kicks k WHERE k.username = s.username AND k.done = 0);
END;

CREATE TRIGGER IF NOT EXISTS trg_radacct_au AFTER UPDATE ON radacct
WHEN NEW.username <> ''
BEGIN
    UPDATE subscribers
       SET used_bytes = used_bytes
           + (COALESCE(NEW.acctinputgigawords, 0)  * 4294967296 + COALESCE(NEW.acctinputoctets, 0))
           - (COALESCE(OLD.acctinputgigawords, 0)  * 4294967296 + COALESCE(OLD.acctinputoctets, 0))
           + (COALESCE(NEW.acctoutputgigawords, 0) * 4294967296 + COALESCE(NEW.acctoutputoctets, 0))
           - (COALESCE(OLD.acctoutputgigawords, 0) * 4294967296 + COALESCE(OLD.acctoutputoctets, 0)),
           updated_at = datetime('now')
     WHERE username = NEW.username;

    INSERT INTO kicks (username, acctsessionid, reason)
    SELECT s.username, NEW.acctsessionid,
           CASE WHEN s.enabled = 0 THEN 'disabled' ELSE 'quota-exhausted' END
      FROM subscribers s
     WHERE NEW.acctstoptime IS NULL
       AND s.username = NEW.username
       AND (s.enabled = 0 OR s.used_bytes >= s.base_quota_bytes + s.extra_quota_bytes)
       AND NOT EXISTS (SELECT 1 FROM kicks k WHERE k.username = s.username AND k.done = 0);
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


def init_db(db_path: str, default_group: str = "default",
            default_monthly_bytes: int = 0, default_rate_limit: str = "5M/5M",
            cycle_days: int = 30) -> None:
    from pathlib import Path

    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA)
        with transaction(conn):
            conn.execute(
                """INSERT OR IGNORE INTO user_groups
                   (name, default_monthly_bytes, rate_limit, shared_users,
                    rollover_extra_quota, billing_cycle_days)
                   VALUES (?, ?, ?, 1, 1, ?)""",
                (default_group, default_monthly_bytes, default_rate_limit, cycle_days),
            )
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
    conn.execute("DELETE FROM radcheck WHERE username = ? AND attribute = 'Cleartext-Password'", (username,))
    conn.execute(
        "INSERT INTO radcheck (username, attribute, op, value) VALUES (?, 'Cleartext-Password', ':=', ?)",
        (username, password),
    )


def create_user(conn: sqlite3.Connection, username: str, password: str,
                group: str = "default", base_bytes: int | None = None,
                must_change: bool = False, note: str = "") -> None:
    gid = group_id_for(conn, group)
    grp = q1(conn, "SELECT default_monthly_bytes, billing_cycle_days FROM user_groups WHERE id = ?", (gid,))
    quota = grp["default_monthly_bytes"] if base_bytes is None else base_bytes
    with transaction(conn):
        conn.execute(
            """INSERT INTO subscribers (username, group_id, base_quota_bytes,
                                        extra_quota_bytes, used_bytes, cycle_start,
                                        enabled, must_change_password, note)
               VALUES (?, ?, ?, 0, 0, datetime('now'), 1, ?, ?)
               ON CONFLICT(username) DO UPDATE SET
                   group_id = excluded.group_id,
                   base_quota_bytes = excluded.base_quota_bytes,
                   enabled = 1,
                   note = excluded.note""",
            (username, gid, int(quota), 1 if must_change else 0, note),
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
        for table in ("subscribers", "radcheck", "radreply", "radusergroup"):
            conn.execute(f"DELETE FROM {table} WHERE username = ?", (username,))
        conn.execute(
            "INSERT INTO kicks (username, acctsessionid, reason) SELECT ?, acctsessionid, 'deleted' "
            "FROM radacct WHERE username = ? AND acctstoptime IS NULL",
            (username, username),
        )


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
            "UPDATE subscribers SET used_bytes = 0, cycle_start = COALESCE(?, datetime('now')), updated_at = datetime('now') WHERE username = ?",
            (cycle_start, username),
        )
    else:
        conn.execute(
            """UPDATE subscribers SET used_bytes = 0, extra_quota_bytes = 0,
                      cycle_start = COALESCE(?, datetime('now')), updated_at = datetime('now')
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
            """INSERT INTO kicks (username, acctsessionid, reason)
               SELECT ?, ?, ? WHERE NOT EXISTS (
                   SELECT 1 FROM kicks WHERE username = ? AND acctsessionid = ? AND done = 0)""",
            (username, sid, reason, username, sid),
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
              detail: Any = None, ip: str = "") -> None:
    payload = json.dumps(detail, ensure_ascii=False) if detail is not None else ""
    conn.execute(
        "INSERT INTO audit_log (admin, action, target, detail, ip) VALUES (?, ?, ?, ?, ?)",
        (admin, action, target, payload, ip),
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
