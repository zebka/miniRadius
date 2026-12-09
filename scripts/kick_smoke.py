#!/usr/bin/env python3
"""End-to-end auto-kick check for a running container.

The portal enqueues a kick when a subscriber passes their quota, and its
background worker sends a RADIUS Disconnect through ``radclient``. This script
sets a small quota, pushes one interim accounting update that blows it, and
waits for the kick row to be completed by the worker.

Run it inside the container (it needs the database file and radclient):

    docker exec mr-test python3 /tmp/kick_smoke.py --db /data/radius.db

Pair it with ``scripts/coa_stub.py`` running on 127.0.0.1:3799 to also accept
the disconnect; without the stub the attempts fail and the kick is marked
failed after three tries (60 s apart), which still proves the queue and
worker ran.
"""

from __future__ import annotations

import argparse
import os
import sqlite3
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from radius_smoke import (  # noqa: E402
    ACCOUNTING_REQUEST, ACCT_AUTHENTIC, ACCT_INPUT_GIGAWORDS, ACCT_INPUT_OCTETS,
    ACCT_SESSION_ID, ACCT_SESSION_TIME, ACCT_STATUS_TYPE, NAS_IP_ADDRESS,
    STATUS_INTERIM, USER_NAME, Radius, attribute,
)

MIB = 1024 * 1024


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default="/data/radius.db")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--acct-port", type=int, default=1813)
    parser.add_argument("--secret", default=os.environ.get("RADIUS_SECRET", "testing123"))
    parser.add_argument("--user", default="student02")
    parser.add_argument("--password", default="Student123")
    parser.add_argument("--timeout", type=float, default=30.0)
    args = parser.parse_args()

    conn = sqlite3.connect(args.db)
    conn.row_factory = sqlite3.Row
    conn.execute("UPDATE subscribers SET used_bytes = 0, base_quota_bytes = ?, "
                 "enabled = 1 WHERE username = ?", (MIB, args.user))
    conn.execute("DELETE FROM kicks WHERE username = ?", (args.user,))
    conn.commit()

    session_id = f"kick-{int(time.time())}"
    acct = Radius(args.host, args.acct_port, args.secret)
    attrs = [
        attribute(ACCT_STATUS_TYPE, struct.pack("!I", STATUS_INTERIM)),
        attribute(ACCT_SESSION_ID, session_id.encode()),
        attribute(USER_NAME, args.user.encode()),
        attribute(NAS_IP_ADDRESS, struct.pack("!I", 0x7F000001)),
        attribute(ACCT_SESSION_TIME, struct.pack("!I", 10)),
        attribute(ACCT_INPUT_OCTETS, struct.pack("!I", 2 * MIB)),
        attribute(ACCT_INPUT_GIGAWORDS, struct.pack("!I", 0)),
        attribute(ACCT_AUTHENTIC, struct.pack("!I", 1)),
    ]
    response, _ = acct.send(ACCOUNTING_REQUEST, attrs)
    if response[0] != 5:
        print("FAIL  accounting not acknowledged")
        return 1
    used = conn.execute("SELECT used_bytes FROM subscribers WHERE username = ?",
                        (args.user,)).fetchone()[0]
    print(f"      used_bytes after interim: {used}")
    if used < MIB:
        print("FAIL  usage was not recorded")
        return 1

    deadline = time.time() + args.timeout
    last = None
    while time.time() < deadline:
        row = conn.execute(
            "SELECT reason, done, attempts, last_error FROM kicks "
            "WHERE username = ? ORDER BY id DESC LIMIT 1", (args.user,)).fetchone()
        if row is not None and row["done"] == 1:
            print(f"PASS  kick completed: reason={row['reason']} attempts={row['attempts']}")
            print(f"      detail: {row['last_error'][:160]}")
            return 0
        if row is not None and row["attempts"]:
            last = dict(row)
        time.sleep(1)

    print(f"FAIL  no completed kick within {args.timeout}s (last={last})")
    return 1


if __name__ == "__main__":
    sys.exit(main())
