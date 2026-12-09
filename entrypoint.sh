#!/bin/sh
# miniRadius container entrypoint.
#
# 1. prepare /data and its permissions,
# 2. fill the two FreeRADIUS templates with the runtime secret/database path,
# 3. create the schema and the first admin (idempotent),
# 4. start radiusd and the Python portal as the unprivileged "radius" user.
set -eu

APP_DIR=/opt/miniradius
DATA_DIR="${DATA_DIR:-/data}"
DB_PATH="${DB_PATH:-$DATA_DIR/radius.db}"
BACKUP_DIR="${BACKUP_DIR:-$DATA_DIR/backups}"
RADIUS_SECRET="${RADIUS_SECRET:-}"
NAS_CLIENT_CIDR="${NAS_CLIENT_CIDR:-0.0.0.0/0}"
RADIUS_REQUIRE_MA="${RADIUS_REQUIRE_MA:-no}"

case "$RADIUS_REQUIRE_MA" in
	yes|no) ;;
	*) echo "miniRadius: RADIUS_REQUIRE_MA must be yes or no" >&2; exit 1 ;;
esac

if [ -z "$RADIUS_SECRET" ]; then
	echo "miniRadius: RADIUS_SECRET is empty; refusing to start" >&2
	exit 1
fi

# Refuse well-known placeholder secrets and anything under 16 characters:
# the shared secret is the only thing authenticating RADIUS packets.
case "$RADIUS_SECRET" in
	testing123|change-me-to-a-long-random-string|changeme|secret|password|12345678)
		echo "miniRadius: RADIUS_SECRET is a known placeholder; refusing to start" >&2
		exit 1
		;;
esac
if [ "${#RADIUS_SECRET}" -lt 16 ]; then
	echo "miniRadius: RADIUS_SECRET must be at least 16 characters; refusing to start" >&2
	exit 1
fi

# Fail fast on a malformed NAS_CLIENT_CIDR instead of crash-looping inside
# radiusd with an opaque config error. One entry per router is enforced by
# the config itself; every comma-separated entry must at least parse.
NAS_CLIENT_CIDR="$NAS_CLIENT_CIDR" python3 - <<'PY'
import ipaddress
import os
import sys

for chunk in os.environ["NAS_CLIENT_CIDR"].split(","):
    chunk = chunk.strip()
    if not chunk:
        sys.exit("miniRadius: empty entry in NAS_CLIENT_CIDR")
    try:
        ipaddress.ip_network(chunk, strict=False)
    except ValueError:
        sys.exit(f"miniRadius: invalid NAS_CLIENT_CIDR entry: {chunk}")
PY

# A wide-open NAS rule accepts RADIUS packets from anywhere the UDP ports
# are reachable. Refuse it unless the operator explicitly opted in for a
# physically private network (lab setups): set the router's /32 instead.
case "$NAS_CLIENT_CIDR" in
	*0.0.0.0/0*|*::/0*)
		if [ "${ALLOW_ANY_NAS:-}" != "1" ]; then
			echo "miniRadius: NAS_CLIENT_CIDR is wide open (0.0.0.0/0); set the MikroTik /32, or ALLOW_ANY_NAS=1 on a private network only" >&2
			exit 1
		fi
		;;
esac

mkdir -p "$DATA_DIR" "$BACKUP_DIR"
chown -R radius:radius "$DATA_DIR"
chmod 750 "$DATA_DIR"
chmod 700 "$BACKUP_DIR"

# --- render the FreeRADIUS templates -------------------------------------
# One client block per NAS_CLIENT_CIDR entry (several routers, one secret).
DB_PATH="$DB_PATH" RADIUS_SECRET="$RADIUS_SECRET" NAS_CLIENT_CIDR="$NAS_CLIENT_CIDR" \
RADIUS_REQUIRE_MA="$RADIUS_REQUIRE_MA" \
python3 - <<'PY'
import os
import pathlib
import sys

sys.path.insert(0, "/opt/miniradius")
from app.frclients import render_clients_config, render_sql_config

raddb = pathlib.Path("/etc/raddb")
cidrs = [c.strip() for c in os.environ["NAS_CLIENT_CIDR"].split(",") if c.strip()]
clients_path = raddb / "clients.conf"
clients_path.write_text(
    render_clients_config(clients_path.read_text(encoding="utf-8"),
                          os.environ["RADIUS_SECRET"], cidrs,
                          os.environ["RADIUS_REQUIRE_MA"]),
    encoding="utf-8")
sql_path = raddb / "mods-available/sql"
sql_path.write_text(
    render_sql_config(sql_path.read_text(encoding="utf-8"),
                      os.environ["DB_PATH"], os.environ["RADIUS_SECRET"]),
    encoding="utf-8")
PY

chown root:radius /etc/raddb/clients.conf /etc/raddb/mods-available/sql
chmod 640 /etc/raddb/clients.conf /etc/raddb/mods-available/sql

cd "$APP_DIR"

# Schema + first admin. Both operations are idempotent.
su-exec radius:radius python3 -m app.cli init

if [ "${SEED_DEMO:-0}" = "1" ]; then
	su-exec radius:radius python3 -m app.cli demo || true
fi

# --- run both daemons -----------------------------------------------------
# Validate the rendered FreeRADIUS config (secret, NAS CIDR, MA toggle) with
# the runtime values before starting anything: a bad render must fail here
# with the radiusd error visible, not as an opaque crash-loop.
if ! su-exec radius:radius radiusd -XC -d /etc/raddb > /tmp/radiusd-check.log 2>&1; then
	echo "miniRadius: rendered radiusd config is invalid:" >&2
	cat /tmp/radiusd-check.log >&2
	exit 1
fi

su-exec radius:radius radiusd -f -l stdout &
RADIUS_PID=$!

su-exec radius:radius python3 -m app.main &
APP_PID=$!

shutdown() {
	kill -TERM "$RADIUS_PID" "$APP_PID" 2>/dev/null || true
	# Give the portal time to join its worker thread and radiusd time to flush
	# accounting; escalate if either child ignores SIGTERM.
	i=0
	while [ "$i" -lt 50 ] && { kill -0 "$RADIUS_PID" 2>/dev/null || kill -0 "$APP_PID" 2>/dev/null; }; do
		sleep 0.1
		i=$((i + 1))
	done
	kill -KILL "$RADIUS_PID" "$APP_PID" 2>/dev/null || true
}
trap shutdown INT TERM

# If either process dies, stop the other one and exit. Docker's restart policy
# (unless-stopped) decides whether to bring the container back.
STATUS=0
while kill -0 "$RADIUS_PID" 2>/dev/null && kill -0 "$APP_PID" 2>/dev/null; do
	sleep 2
done

if ! kill -0 "$APP_PID" 2>/dev/null; then
	echo "miniRadius: portal process exited; stopping" >&2
	STATUS=1
elif ! kill -0 "$RADIUS_PID" 2>/dev/null; then
	echo "miniRadius: radiusd exited; stopping" >&2
	STATUS=1
fi

shutdown
wait "$RADIUS_PID" 2>/dev/null || true
wait "$APP_PID" 2>/dev/null || true
exit "$STATUS"
