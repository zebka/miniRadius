# Deployment

This is the operations guide: bring the stack up, put TLS in front of it, get
the first admin in, back it up, upgrade it, and fix the things that usually go
wrong.

## 1. Host requirements

- Docker Engine 24+ with the Compose plugin (v2.24+ for the optional `env_file`
  syntax used by `docker-compose.yml`).
- 1 vCPU and 512 MB RAM are enough for a few hundred hotspot clients. SQLite is
  the limiting factor, not the CPU.
- A DNS name for the portal, with ports 80 and 443 reachable if you want
  Let's Encrypt. A lab can use `localhost` and Caddy's internal CA.
- UDP 1812/1813 reachable **from the MikroTik only**.
- The host clock kept in sync (NTP). Payment verification and RADIUS
  `Event-Timestamp` both care.
- For an arm64 image on an amd64 workstation: `docker buildx` with QEMU
  (`docker run --privileged --rm tonistiigi/binfmt --install all`), or build on
  the target.

## 2. Layout and state

```
docker-compose.yml        app + Caddy (the default stack)
docker-compose.nginx.yml  app + nginx (alternative, needs proxy/certs/)
proxy/Caddyfile           TLS + reverse proxy for Caddy
proxy/nginx.conf          TLS + reverse proxy for nginx
.env                      your settings (never committed)
radius-data volume        /data: radius.db, backups/, secret.key
caddy-data/caddy-config   Caddy certificates and state
```

Everything that matters is in the `radius-data` volume. There is no external
database and no cache to rebuild.

## 3. First deployment

```bash
git clone https://github.com/zebka/miniRadius.git
cd miniRadius

cp .env.example .env
# 1. a real secret, shared with the router
sed -i "s|^RADIUS_SECRET=.*|RADIUS_SECRET=$(openssl rand -hex 24)|" .env
# 2. your public name (must match the DNS record)
sed -i "s|^PUBLIC_BASE_URL=.*|PUBLIC_BASE_URL=https://portal.example.ir|" .env
sed -i "s|^SITE_ADDRESS=.*|SITE_ADDRESS=portal.example.ir|" .env
# 3. the router and the source it will use
sed -i "s|^MIKROTIK_IP=.*|MIKROTIK_IP=192.168.88.1|" .env
sed -i "s|^NAS_CLIENT_CIDR=.*|NAS_CLIENT_CIDR=192.168.88.1/32|" .env

docker compose up -d --build
docker compose logs -f miniradius
```

The first boot does five things:

1. creates `/data/radius.db` and the schema (idempotent),
2. renders the FreeRADIUS secret/database path and `RADIUS_REQUIRE_MA` into
   `/etc/raddb`,
3. creates the first admin (if there is none),
4. starts `radiusd` and the portal as the unprivileged `radius` user,
5. starts the enforcement thread inside the portal (`WORKER_INTERVAL`, 30–60 s).

`tini` is PID 1. On `docker stop` it forwards SIGTERM, the entrypoint stops both
daemons, asks the worker to finish, and escalates to SIGKILL after 5 seconds, so
the SQLite WAL gets a chance to checkpoint.

If `ADMIN_BOOTSTRAP_PASSWORD` is empty, look for this block **once**:

```
WARNING miniradius: ================================================================
WARNING miniradius: Initial admin created: admin / 3Yq...
WARNING miniradius: Change this password immediately after the first login.
WARNING miniradius: ================================================================
```

If the password is missing from the log, an admin already exists. Create
another one:

```bash
docker compose exec miniradius python3 -m app.cli create-admin --username ops
```

The command prompts for the password (it is not echoed and not stored in shell
history).

Then:

1. open `https://portal.example.ir/admin`, log in, change the password,
2. create a **group** (quota, rate limit, shared users, cycle),
3. create a **package** (name, GB, price in IRR),
4. create a user (or import a file) and log in to the portal with it,
5. point the MikroTik at the host — [routeros.md](routeros.md),
6. add the portal to the walled garden — [walled-garden.md](walled-garden.md),
7. run the checklist in [walled-garden.md §6](walled-garden.md#6-manual-test-checklist).

`SEED_DEMO=1` creates three packages and `student01`/`student02` (password
`Student123`). Never leave demo users on a production system.

## 4. TLS and the reverse proxy

The app speaks plain HTTP on 8080 and **must not** be exposed directly. Two
supported setups:

### Caddy (default)

`docker-compose.yml` starts Caddy with `proxy/Caddyfile`. With a real DNS name
and ports 80/443 open, Caddy obtains a Let's Encrypt certificate on first
request. With `SITE_ADDRESS=localhost` it creates a local CA; browsers warn
until you trust `caddy-data/caddy/localroot.crt`.

Caddy sets HSTS, `X-Content-Type-Options`, `X-Frame-Options`,
`Referrer-Policy` and `Permissions-Policy`, and forwards:

```
X-Forwarded-For:   <peer address>     # overwritten, not appended
X-Forwarded-Proto: https
```

### nginx (alternative)

`docker-compose.nginx.yml` is a **separate** stack, because both proxies want
ports 80/443. Put `fullchain.pem` and `privkey.pem` in `proxy/certs/` and:

```bash
docker compose -f docker-compose.nginx.yml up -d
```

Edit `server_name` in `proxy/nginx.conf` to match `PUBLIC_BASE_URL`. The sample
already overwrites `X-Forwarded-For` with `$remote_addr`; do not change it to
`$proxy_add_x_forwarded_for`, or a client can choose its own address. It also
resolves the upstream per request (`resolver 127.0.0.11`), so recreating only
the app container does not strand nginx on a dead IP. Create the certs
directory first if it is missing: `mkdir -p proxy/certs` (the repo ships an
empty `.gitkeep` there), then place `fullchain.pem` and `privkey.pem` inside.

> The nginx stack is a separate Compose project (`miniradius-nginx`), so its
> data volume is `miniradius-nginx_radius-data` — switching stacks starts with
> an empty database unless you copy/rename the volume:
> `docker volume ls` to see both, then copy `/data` between them while both
> stacks are stopped (or just restore a backup on the new stack).

### An existing reverse proxy

If you already run Traefik/HAProxy/nginx on the host, publish the app on
loopback only:

```yaml
ports:
  - "127.0.0.1:8080:8080"
```

and proxy to `127.0.0.1:8080`. Then:

- set `TRUSTED_PROXIES=127.0.0.1/32` (or the Docker bridge the proxy uses),
- make the proxy **overwrite** `X-Forwarded-For`, not append,
- set `X-Forwarded-Proto: https`,
- keep `PUBLIC_BASE_URL` on `https://`.

### Why the trust settings matter

- `TRUSTED_PROXIES`: `X-Forwarded-For` is believed only from these peers. The
  app uses the **first** value in the header (the original client) for rate
  limits and `ADMIN_ALLOWED_CIDRS`.
- `PUBLIC_BASE_URL`: cookies are `Secure` only when this starts with `https://`
  or the request arrived through a trusted proxy with
  `X-Forwarded-Proto: https`. If you access `http://<ip>:8080` directly with an
  `https://` public URL, login will appear to succeed and then bounce — that is
  the Secure cookie being refused, not a session bug.
- `ADMIN_ALLOWED_CIDRS`: checked against the resolved client IP. An empty value
  disables the check (the admin password and CSRF are still required).

## 5. Volumes and backups

The app writes an online SQLite backup every `BACKUP_INTERVAL` seconds (default
24 h) to `/data/backups/radius-YYYYMMDD-HHMMSS.db` and keeps the last 14. It
uses `VACUUM INTO`, so FreeRADIUS keeps working during the copy and the file is
a complete, defragmented database. Each run is recorded in the `backups` table.

Because a backup contains cleartext Hotspot passwords, **downloading one from
the admin panel requires re-entering the admin password**. The app issues a
single-use token for `ADMIN_REAUTH_TTL` seconds (default 300), bound to the
admin session, and writes an audit entry for the download.

Manual backup / verify:

```bash
docker compose exec miniradius python3 -m app.cli backup
docker compose exec miniradius ls -lh /data/backups
```

Copy backups off the host regularly:

```bash
docker run --rm -v miniradius_radius-data:/data -v "$PWD":/out alpine \
    cp /data/backups/*.db /out/
```

Restore:

- **Admin UI**: `/admin/backup` → upload a `.db` → the app writes it to a
  temporary file, verifies the SQLite header, runs `PRAGMA integrity_check`,
  checks the schema version and required tables, takes an automatic
  pre-restore backup, then copies the tables in foreign-key order and
  checkpoints WAL. A rejected file changes nothing.
- **CLI** (container stopped is safest):

  ```bash
  docker compose stop miniradius
  docker run --rm -v miniradius_radius-data:/data -v "$PWD":/in alpine \
      sh -c 'cp /in/radius-20260101-000000.db /data/radius.db && rm -f /data/radius.db-wal /data/radius.db-shm'
  docker compose start miniradius
  ```

A backup contains password hashes, cleartext Hotspot passwords (CHAP requires
them), payment records and the admin hashes. Treat it like a secret.

## 6. Upgrades

```bash
git pull
docker compose build
docker compose up -d
```

- The schema is created with `IF NOT EXISTS` on every boot; the current release
  has no destructive migrations.
- `docker compose down` keeps the volume. `docker compose down -v` **deletes
  all users, sessions and payments**.
- Roll back by checking out the previous tag and rebuilding; restore the
  matching backup if a schema change ever requires it.
- Take a backup before upgrading anyway (`/admin/backup` → create).

## 7. Monitoring

| What | Where |
| --- | --- |
| Liveness | `GET /healthz` (checks the database and returns `ok`) |
| Container health | `docker compose ps` (`healthy`) |
| App/RADIUS logs | `docker compose logs -f miniradius` |
| RADIUS accepts/rejects | `radpostauth` table, admin audit page |
| Worker heartbeat | `select * from worker_status` (updated every `WORKER_INTERVAL`) |
| Kicks | log lines `kick <user> session=... ok=...`; states in `kicks` |
| Queue depth | `select state, count(*) from kicks group by state` |
| Emergency passes | admin → Users, `emergency_passes` history, audit log |
| Disk | `/data` volume; WAL can grow during heavy accounting |

RADIUS writes are small but frequent. With `radius-interim-update=5m`, one
online user produces ~12 accounting writes per hour. A few hundred users is
well within SQLite's comfort zone; thousands of simultaneous sessions need a
real SQL server.

Logs go to stdout/stderr and are capped by the compose logging options
(`10m`, 3 files). Set `LOG_LEVEL=DEBUG` only while debugging: RADIUS logs are
verbose.

## 8. Troubleshooting

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| Container restarts immediately | `RADIUS_SECRET` empty | Set it in `.env`; the entrypoint refuses to start without it. |
| `radiusd` exits at boot | Bad config after an edit | `docker compose run --rm --entrypoint radiusd miniradius -XC -d /etc/raddb` |
| Client cannot authenticate | Secret mismatch or `NAS_CLIENT_CIDR` too narrow | Check the client's source address; widen `NAS_CLIENT_CIDR` with care. |
| Login works, all pages redirect to `/login` | Secure cookie over plain HTTP | Use `https://` or the proxy; check `PUBLIC_BASE_URL` and `TRUSTED_PROXIES`. |
| Admin page returns 403 | `ADMIN_ALLOWED_CIDRS` does not include you | Add your management CIDR, or empty it to disable. |
| Rate limit reports your proxy's IP | Proxy not in `TRUSTED_PROXIES` | Add the proxy network. |
| Login page says the login is temporarily locked (HTTP 429, `Retry-After`) | Too many *failed* logins for that IP/account in `LOGIN_RATE_WINDOW` | Wait for the shown seconds. A correct password is never counted, and the message differs from "wrong username or password". |
| Login page says the username or password is wrong | Bad credentials only | Nothing is locked; the last two attempts show how many tries are left before the lockout. |
| Payments return `-9` / `-10` | Merchant ID or sandbox mismatch | Check `ZARINPAL_MERCHANT`, `ZARINPAL_SANDBOX`, and the callback URL in ZarinPal. |
| "already verified" on every callback | Expected for replays | The first callback credits; later ones must not. |
| Kick log `ok=False` | `MIKROTIK_IP` wrong, 3799 blocked, or source address does not match `/radius` | Test with `radclient`, check `/radius incoming` and the firewall. |
| `database is locked` | Two app containers on one DB, or a long external query | Run one instance per database; keep `busy_timeout=5000`. |
| BlastRADIUS `Error:` lines | `RADIUS_REQUIRE_MA=yes` while the router does not sign requests | Keep `no` for RouterOS before 7.13; upgrade and test, then switch it on and restart. |
| User at zero quota is rejected instead of getting the Emergency Pass | Pass disabled, daily limit reached, or an earlier pass still running | Check `/admin/settings` and the user's `emergency_passes` rows; the limit is per Jalali day in `Asia/Tehran`. |
| Emergency pass expires but the client stays online | CoA not reaching the router | Same checks as a failed kick; the worker retries, and the next Access-Request is rejected at the deadline. |
| `Permission denied "/etc/raddb/clients.conf"` | File mode/owner lost after a manual edit | The entrypoint re-applies `root:radius 640`; rebuild the image if the file was replaced. |
| Caddy cannot get a certificate | Port 80 blocked or DNS wrong | Check `SITE_ADDRESS`, DNS, and `docker compose logs caddy`. |
| Wrong local time | Host clock/NTP | Fix NTP on the host; the container follows the host. |

Useful one-liners:

```bash
docker compose exec miniradius radiusd -XC -d /etc/raddb        # config check
docker compose exec miniradius python3 -c "import sqlite3; print(sqlite3.connect('/data/radius.db').execute(\"SELECT name FROM sqlite_master WHERE type='table' ORDER BY name\").fetchall())"
docker compose exec miniradius python3 -m app.cli kick student01
docker compose logs --tail=200 miniradius
```

## 9. Security checklist

- [ ] `RADIUS_SECRET` is random and matches the router.
- [ ] 1812/1813 are not reachable from the WAN.
- [ ] `NAS_CLIENT_CIDR` is the router, not `0.0.0.0/0`.
- [ ] `PUBLIC_BASE_URL` is `https://` and the proxy redirects HTTP → HTTPS.
- [ ] `TRUSTED_PROXIES` is the proxy network only.
- [ ] `ADMIN_ALLOWED_CIDRS` is set, and the proxy does not append
      `X-Forwarded-For`.
- [ ] The admin password is changed from the bootstrap value.
- [ ] `SEED_DEMO` is not set.
- [ ] Backups leave the host and are protected.
- [ ] `ZARINPAL_SANDBOX=0` and a production merchant are configured.
- [ ] The host and router clocks are synchronised.
- [ ] `RADIUS_REQUIRE_MA=yes` once every router sends `Message-Authenticator`.
- [ ] Emergency Pass values and the daily limit fit your business (or the pass
      is disabled at `/admin/settings`).
- [ ] The image is rebuilt after editing files under `freeradius/`.

## 10. Command cheat sheet

```bash
docker compose up -d --build              # build and start
docker compose ps                         # health
docker compose logs -f miniradius         # follow logs
docker compose exec miniradius sh         # shell in the app
docker compose restart miniradius         # restart the app + radiusd
docker compose down                       # stop, keep data
docker compose down -v                    # stop, DELETE DATA

PLATFORMS=linux/arm64 ./scripts/build.sh  # image for the primary target
./scripts/export-image.sh                 # offline tar in dist/

python -m unittest discover -s tests -t .              # unit tests
docker exec ... python3 /tmp/radius_smoke.py           # protocol smoke test
```
