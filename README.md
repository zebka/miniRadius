# miniRadius

A small, self-hosted RADIUS server and Persian Hotspot billing portal in one
container. FreeRADIUS 3 + SQLite on Alpine, an arm64-first image, and a Python
standard-library web app that gives your users a real portal instead of a
spreadsheet.

Built for MikroTik RouterOS v7 hotspots: CHAP/PAP login, 64-bit volume quotas,
rate limits, simultaneous-session limits, automatic disconnect when a user runs
out, online payments through ZarinPal, gift and discount vouchers, tickets and
an admin panel — all in a **68 MB** image (~15 MB compressed to pull; see
[Image size](#image-size)).

> The panel is **not** a TLS terminator. Run it behind the bundled Caddy (or
> your own nginx) container, which is included in `docker-compose.yml`.

## Contents

- [Features](#features)
- [Architecture](#architecture)
- [Quick start (lab)](#quick-start-lab)
- [Production checklist](#production-checklist)
- [Configuration](#configuration)
- [Building and exporting](#building-and-exporting)
- [Image size](#image-size)
- [Tests](#tests)
- [Project layout](#project-layout)
- [Security notes](#security-notes)
- [Documentation](#documentation)
- [License](#license)

## Features

**RADIUS**

- Hotspot `http-chap` (CHAP-MD5, plaintext `Cleartext-Password` in `radcheck`)
  and `http-pap` login — no EAP, no inner-tunnel, no certificates.
- `Mikrotik-Rate-Limit`, `Mikrotik-Total-Limit` plus
  `Mikrotik-Total-Limit-Gigawords` (exact 64-bit quota above 4 GiB) and
  `Port-Limit` in every Access-Accept.
- Incremental accounting: usage is added as interim updates arrive, so old
  sessions can be archived without changing anyone's counter.
- Automatic kick: when a subscriber reaches their quota (or is disabled), a
  queue row is written by a SQLite trigger and a background worker sends a
  RADIUS Disconnect through `radclient`. FreeRADIUS never blocks on it.
- `radpostauth` audit row for every accept and reject, without storing the
  password.

**Student portal** (`/`, Persian, RTL, no external CDN)

- Login with the same Hotspot credentials, live quota bar, open sessions,
  session history, "disconnect my session" button.
- Buy volume from admin-defined packages; strict server-side pricing; ZarinPal
  API v4 (sandbox switch); idempotent verification — a replayed or
  `code 101` callback never credits twice.
- Redeem gift codes (extra volume) and discount codes (one-time percentage or
  fixed amount at checkout).
- Change password, open a ticket with optional connection diagnostics, reply.

**Admin panel** (`/admin`, separate password, separate session)

- Dashboard: users, traffic, revenue, open tickets, over-quota accounts.
- Users: create/edit/delete, group, quota, bonus volume, enable/disable,
  forced password change, per-user kick, reset usage.
- Bulk import/export: real `.xlsx` (written by a small pure-Python writer) and
  CSV with BOM; per-row `action` (`create` / `update` / `upsert` / `delete`);
  a bad row is reported and skipped, never aborting the file.
- Groups with default monthly GB, rate limit, shared users, rollover policy and
  billing cycle length.
- Packages, voucher generator (gift/discount, expiry, max uses, per-user uses),
  voucher CSV export.
- Transactions: filter, re-verify a stuck payment against the gateway.
- Tickets, audit log, online backup, upload-and-restore, backup download.

**Ops**

- SQLite in WAL mode (`busy_timeout=5000`, `foreign_keys=ON`, `synchronous=NORMAL`).
- Nightly online backup, pruning of `radpostauth`, archiving of closed sessions.
- Health endpoint `/healthz`, container healthcheck, non-root service user.
- Structured, quiet logs; one process supervises `radiusd` + portal.

## Architecture

```
          UDP 1812/1813                       HTTP 8080
MikroTik ───────────────►┌──────────────────┐◄──────────── Caddy :443
  (NAS)                  │  FreeRADIUS 3    │               (TLS, HSTS)
     ▲                   │  rlm_sql_sqlite  │
     │  UDP 3799 (CoA)   │        │         │
     └───────────────────│  portal (Python) │
                         │  worker thread   │
                         └────────┬─────────┘
                                  │
                            /data/radius.db (WAL)
                            /data/backups/*.db
```

- `v_radius_check` and `v_radius_reply` are the only views FreeRADIUS reads, so
  password checks, group reply attributes and the over-quota `Auth-Type := Reject`
  all come from the same SQLite file the portal writes.
- Two triggers on `radacct` keep `subscribers.used_bytes` exact and enqueue a
  kick exactly once per exhausted user.
- The kick worker is a daemon thread in the portal process; it invokes the stock
  `radclient` binary, so no Python RADIUS library is needed.

## Quick start (lab)

Requirements: Docker with the Compose plugin, `openssl`.

```bash
git clone https://github.com/zebka/miniRadius.git
cd miniRadius
cp .env.example .env

# fill in the mandatory values
sed -i "s|^RADIUS_SECRET=.*|RADIUS_SECRET=$(openssl rand -hex 24)|" .env
sed -i "s|^PUBLIC_BASE_URL=.*|PUBLIC_BASE_URL=https://localhost|" .env
sed -i "s|^SITE_ADDRESS=.*|SITE_ADDRESS=localhost|" .env

docker compose up -d --build
docker compose logs -f miniradius
```

On first boot the entrypoint creates the schema and the first admin. If
`ADMIN_BOOTSTRAP_PASSWORD` is empty, a random password is printed **once** in
the log:

```
WARNING miniradius: Initial admin created: admin / 3Yq...
```

Open `https://localhost/admin` (Caddy's local CA — accept the warning) and
change the password. Add a package, create a user, then point a test MikroTik
at the host; see [docs/routeros.md](docs/routeros.md).

For a throwaway demo dataset:

```bash
SEED_DEMO=1 docker compose up -d --build   # student01/student02, password Student123
```

## Production checklist

1. `PUBLIC_BASE_URL` and `SITE_ADDRESS` are the real DNS name; ports 80/443 are
   reachable from the internet (for the ACME challenge and the portal).
2. `RADIUS_SECRET` is long and random, and identical in RouterOS.
3. `NAS_CLIENT_CIDR` is the router's source address (for example
   `192.168.88.1/32`), not `0.0.0.0/0`.
4. `TRUSTED_PROXIES` is exactly the proxy network (`RADIUS_NET_SUBNET`). The app
   trusts `X-Forwarded-For` only from these peers and uses its first value.
5. `ADMIN_ALLOWED_CIDRS` restricts `/admin` to your management networks.
6. The RADIUS UDP ports are published on the LAN interface only, never on the
   public internet. `docker-compose.yml` publishes 1812/1813 on all interfaces
   by default — firewall them at the host, or change the mapping to
   `"192.168.88.2:1812:1812/udp"`.
7. ZarinPal: set `ZARINPAL_MERCHANT`, set `ZARINPAL_SANDBOX=0`, and confirm the
   callback URL `https://<your-domain>/payment/callback` in the panel.
8. Backups: the volume is the only state. Copy `/data/backups` off the host, or
   use the admin backup page.
9. Keep the host clock synchronised; RADIUS `Event-Timestamp` and payment
   verification depend on it.

## Configuration

All settings are environment variables. `.env.example` documents the common
ones; the table lists every variable the app reads.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PUBLIC_BASE_URL` | `http://localhost:8080` | Public URL, no trailing slash. `https://` makes session cookies `Secure`. |
| `SITE_ADDRESS` | `localhost` | Host Caddy serves (compose only). |
| `RADIUS_SECRET` | `testing123` | Shared secret; **required**, container refuses to start when empty. |
| `NAS_CLIENT_CIDR` | `0.0.0.0/0` | Source CIDR allowed to send RADIUS packets. |
| `MIKROTIK_IP` | `127.0.0.1` | Router address for Disconnect (CoA). |
| `COA_PORT` | `3799` | Router's CoA port. |
| `TRUSTED_PROXIES` | empty | CIDRs whose `X-Forwarded-For` is believed. |
| `ADMIN_ALLOWED_CIDRS` | empty | If set, `/admin` is refused from other addresses. |
| `DATA_DIR` | `/data` | Data directory (volume). |
| `DB_PATH` | `/data/radius.db` | SQLite file. |
| `BACKUP_DIR` | `/data/backups` | Backup directory. |
| `SECRET_KEY` | auto | Signing key. Generated at `/data/secret.key` when unset. |
| `BIND` / `PORT` | `0.0.0.0` / `8080` | Portal listen address. |
| `SESSION_TTL` | `28800` | Student session lifetime, seconds. |
| `ADMIN_SESSION_TTL` | `7200` | Admin session lifetime, seconds. |
| `LOGIN_RATE_LIMIT` / `LOGIN_RATE_WINDOW` | `8` / `300` | Login attempts per window. |
| `CHECKOUT_RATE_LIMIT` / `CHECKOUT_RATE_WINDOW` | `10` / `600` | Checkout attempts per window. |
| `ADMIN_BOOTSTRAP_USER` / `..._PASSWORD` | `admin` / empty | First admin; random password printed when empty. |
| `DEFAULT_GROUP` | `default` | Group created on first boot. |
| `DEFAULT_MONTHLY_GB` | `30` | Default group quota. |
| `DEFAULT_RATE_LIMIT` | `5M/5M` | Default MikroTik rate limit. |
| `DEFAULT_CYCLE_DAYS` | `30` | Billing cycle length. |
| `DEFAULT_USER_PASSWORD` | `changeme` | Fallback for created users (unused by import when a password column exists). |
| `ZARINPAL_MERCHANT` | empty | Merchant ID. Payments are disabled while empty. |
| `ZARINPAL_SANDBOX` | `1` | Use the sandbox gateway. |
| `BACKUP_INTERVAL` | `86400` | Seconds between automatic backups. |
| `PRUNE_DAYS` / `ARCHIVE_DAYS` | `30` / `120` | `radpostauth` retention; closed-session archive age. |
| `WORKER_INTERVAL` | `10` | Background loop interval, seconds. |
| `MAX_UPLOAD_MB` | `16` | Import/restore upload limit. |
| `RADCLIENT_BIN` | auto | Path to `radclient` (found on `PATH`). |
| `SEED_DEMO` | `0` | Seed packages and two demo users at boot. |

## Building and exporting

The image targets **linux/arm64** by default. `PLATFORMS` selects what buildx
produces; it is also recorded in an OCI label.

```bash
# arm64, loaded into the local docker (works on an arm64 host)
PLATFORMS=linux/arm64 ./scripts/build.sh

# multi-arch, pushed to a registry
docker login
PLATFORMS=linux/arm64,linux/arm/v7 PUSH=1 TAG=1.0.0 ./scripts/build.sh

# offline tar for a device
PLATFORMS=linux/arm64 ./scripts/export-image.sh
# on the target:
docker load -i dist/miniradius-arm64.tar
```

Plain `docker buildx build --platform linux/arm64 -t miniradius .` works too;
the `PLATFORMS` build arg only fills the image label.

## Image size

Measured with Docker 29 on an amd64 build host, after a clean build from the
same Dockerfile:

| Platform | On disk (`DISK USAGE`) | Compressed (`CONTENT SIZE`) |
| --- | --- | --- |
| **linux/arm64** (primary target) | **68.1 MB** | 14.8 MB |
| linux/amd64 | 59.9 MB | 14.1 MB |

`docker image ls --tree` reports both numbers: *disk usage* is the unpacked
image on the device (what `docker image ls` traditionally showed), and
*content size* is the compressed layer bytes a registry pull or an OCI export
transfers. So a deployment pulls about 15 MB and occupies about 68 MB on an
arm64 box.

The original target was ~70 MB. The primary arm64 image is 68.1 MB, under the
target but not by much. On disk the main contributors are Alpine itself,
Python 3.12 (~15 MB of standard library plus a 5.8 MB `libpython`), FreeRADIUS
modules and configuration (~4 MB), timezone data (1.5 MB), and
OpenSSL/SQLite. The Python standard library was pruned of `test`, `ensurepip`,
`idlelib`, `lib2to3`, `turtledemo`, `tkinter`, `pydoc_data`, `asyncio` and
every `__pycache__`.

It is not a 20 MB `FROM scratch` image: FreeRADIUS needs its modules,
dictionaries and OpenSSL, and the Python standard library is the web backend.
Removing Python would mean a different stack, not a smaller version of this
one.

## Tests

Unit tests use only the standard library and a temporary database:

```bash
python -m unittest discover -s tests -t .
```

They cover CHAP, 64-bit Gigawords and SQL arithmetic, incremental accounting,
single-kick enqueueing, quota reset/rollover, archiving, xlsx/csv round-trips
and BOM, import actions, payment idempotency (including `code 101`), discount
math, voucher limits, CSRF/rate limits/forwarded-header trust, backup/restore
validation, health and the main web flows.

Protocol-level checks against a **running** container (no third-party
libraries; speak RADIUS over UDP):

```bash
# auth + accounting, run inside the container
docker cp scripts/radius_smoke.py mr-test:/tmp/
docker exec mr-test python3 /tmp/radius_smoke.py \
    --host 127.0.0.1 --secret "$RADIUS_SECRET" --user student01 --password Student123

# auto-kick end to end: a tiny fake NAS acknowledges the Disconnect
docker cp scripts/coa_stub.py scripts/kick_smoke.py scripts/radius_smoke.py mr-test:/tmp/
docker exec -d mr-test python3 /tmp/coa_stub.py --secret "$RADIUS_SECRET" --seconds 90
docker exec mr-test python3 /tmp/kick_smoke.py --db /data/radius.db
```

`radius_smoke.py` checks PAP, CHAP, a wrong password, the MikroTik reply
attributes and accounting start/interim/stop (1 GiB + 1 KiB, to exercise the
Gigawords path). `kick_smoke.py` sets a 1 MiB quota, sends a 2 MiB interim
update and waits for the worker to complete the queued disconnect.

## Project layout

```
app/                 Python backend (stdlib only)
  db.py              schema, views, accounting triggers
  radius.py          CHAP, 64-bit split, radclient disconnect
  web.py, session.py HTTP router, signed cookies, CSRF
  routes_student.py  "/" portal
  routes_admin.py    "/admin" panel
  worker.py          kicks, prune/archive, backups, cycle rollover
  gateways/          payment adapters (ZarinPal v4)
  templates/         Persian RTL pages
  static/            one CSS file and a tiny JS file
freeradius/          clients.conf, sql module, custom queries, default site
proxy/               Caddyfile and nginx.conf samples
scripts/             build/export + protocol smoke tests
tests/               unittest suite
docs/                RouterOS, walled garden, deployment
```

## Security notes

- Student passwords are compared as plaintext because CHAP needs the cleartext;
  they are never written to `radpostauth`. Admin passwords are PBKDF2-SHA256.
- Every state-changing request carries a CSRF token bound to the session.
- Prices and package volume are read from SQLite on the server; the client only
  sends a package id. Discounts are recomputed server-side.
- Payment verification runs inside `BEGIN IMMEDIATE`, checks the gateway answer,
  and credits exactly once. `code 101` (already verified) is treated as
  "no new credit", never as a second payment.
- The portal binds `0.0.0.0:8080`; publish it on loopback only, behind the proxy.
- `docker-compose.yml` sets `no-new-privileges`; services run as the `radius`
  user via `su-exec`.
- FreeRADIUS accepts packets without `Message-Authenticator` because RouterOS
  before 7.13 does not send one. If every router is 7.13+, set
  `require_message_authenticator = yes` in `freeradius/clients.conf` and rebuild.

## Documentation

- [docs/routeros.md](docs/routeros.md) — RouterOS v7 hotspot, RADIUS client,
  attributes, CoA, firewall rules.
- [docs/walled-garden.md](docs/walled-garden.md) — letting unauthenticated
  clients reach the portal and the payment gateway, with a discovery procedure
  and a manual test checklist.
- [docs/deployment.md](docs/deployment.md) — TLS proxy, first login, backups,
  upgrades, troubleshooting and an operations checklist.

## License

MIT — see [LICENSE](LICENSE).
