# RouterOS v7 setup

Everything here is for **RouterOS v7**. The examples use:

| Placeholder | Meaning |
| --- | --- |
| `192.168.88.2` | Docker host / LAN address that publishes the miniRadius UDP ports |
| `portal.example.ir` | `PUBLIC_BASE_URL` host, served by Caddy |
| `bridge-guest` | the bridge the hotspot serves |
| `10.5.50.0/24` | the guest subnet |

Replace them with your own. The router is a **NAS**, not a proxy: it sends
Access-Request and Accounting-Request packets to the container and receives
Access-Accept/Reject and Accounting-Response.

> Do not copy these commands into a production router before reading them.
> `safe-mode` (`Ctrl+X` in a RouterOS 7 terminal) makes the changes roll back
> unless you press `Ctrl+X` again after confirming connectivity.

## 1. RADIUS client

```routeros
/radius
add service=hotspot \
    address=192.168.88.2 \
    secret="PASTE_RADIUS_SECRET" \
    authentication-port=1812 \
    accounting-port=1813 \
    timeout=3s \
    comment="miniRadius"
```

- `address` is where the router sends packets **and** the address the router
  expects a Disconnect-Request from. If the container is behind NAT, CoA will
  not match this entry — give the container its own address on the router's
  network, or put it on a macvlan/bridge.
- `secret` must be byte-for-byte the `RADIUS_SECRET` in `.env`. No trailing
  spaces, no quotes inside the secret.
- Do **not** create local `/ip hotspot user` entries for these accounts: a local
  user takes precedence and never reaches RADIUS.
- **BlastRADIUS / Message-Authenticator:** the image ships FreeRADIUS 3.0.27 with
  `require_message_authenticator = no` by default (the `RADIUS_REQUIRE_MA`
  setting). RouterOS 7.25.2 and later sign Access-Requests correctly; after
  verifying a login against such a router, set `RADIUS_REQUIRE_MA=yes` and
  restart the container. Older RouterOS versions do not, so keep `no` there.

Accept Disconnect/CoA requests:

```routeros
/radius incoming
set accept=yes port=3799
```

RouterOS only accepts a Disconnect-Request whose source address matches a
`/radius` entry and whose secret matches it.

## 2. Guest network

```routeros
/interface bridge
add name=bridge-guest

/ip pool
add name=hs-pool ranges=10.5.50.10-10.5.50.254

/ip address
add address=10.5.50.1/24 interface=bridge-guest

/ip dns
set allow-remote-requests=yes servers=1.1.1.1,9.9.9.9
```

If the guests arrive over a VLAN, add the VLAN interface to `bridge-guest`
instead of a physical port.

## 3. Hotspot profile

```routeros
/ip hotspot profile
add name=miniradius-hs \
    hotspot-address=10.5.50.1 \
    dns-name=portal.local \
    login-by=cookie,http-chap \
    use-radius=yes \
    radius-accounting=yes \
    radius-interim-update=5m \
    nas-port-type=ethernet \
    http-cookie-lifetime=1d
```

Why these values:

| Setting | Why |
| --- | --- |
| `login-by=cookie,http-chap` | The portal's `radcheck` stores `Cleartext-Password`, so CHAP-MD5 works; `cookie` lets an already-authenticated client skip the login page. Plain `http-pap` is dropped: it puts the password in an HTTP form post and adds nothing CHAP does not already cover. |
| `use-radius=yes` | Authentication and reply attributes come from miniRadius. |
| `radius-accounting=yes` | Start/interim/stop reach the `radacct` table and drive quota usage. |
| `radius-interim-update=5m` | A good compromise: usage is at most 5 minutes stale, and SQLite sees ~12 writes per hour per online user. `received` (NAS default) is also fine. |
| `nas-port-type=ethernet` | Fills `NAS-Port-Type`; not used by the app but useful in history. |
| `http-cookie-lifetime=1d` | Standard hotspot cookie behaviour. |

The hotspot's own login page is what actually authenticates the client to get
internet access. The miniRadius portal (`/`) is a **separate** login with the
same username/password, used to see quota, buy volume, redeem codes, change the
password and open tickets. Put the portal in the walled garden so a client can
reach it **before** hotspot login — see
[walled-garden.md](walled-garden.md).

## 4. Hotspot server

```routeros
/ip hotspot
add name=hs-guest \
    interface=bridge-guest \
    address-pool=hs-pool \
    profile=miniradius-hs \
    disabled=no
```

Make sure the guest subnet is not in the router's ` hotspot` network exceptions
(`/ip hotspot` `addresses-per-mac`, `address-pool` and the interface list are
the usual culprits when clients get no address).

## 5. Reply attributes the app sends

| Attribute | Where it comes from | Effect on RouterOS |
| --- | --- | --- |
| `Mikrotik-Rate-Limit` | `user_groups.rate_limit` | `5M/5M` = 5 Mbit up/down; empty means no limit. |
| `Mikrotik-Total-Limit` | remaining bytes, low 32 bits | RouterOS counts bytes and disconnects at the limit. |
| `Mikrotik-Total-Limit-Gigawords` | remaining bytes, high 32 bits | Makes limits above 4 GiB exact. |
| `Port-Limit` | `user_groups.shared_users` | Maximum simultaneous sessions for the account. |
| `Session-Timeout` | active Emergency Pass | Present only while a pass is running; `<= 300` seconds. |
| `Auth-Type := Reject` | user disabled, or fully exhausted with no live pass | Access-Reject before the password is checked. A zero-quota user is **not** accepted just because an unused pass remains for today; they must open the portal (allowed through the Walled Garden) and activate it first. |

At exactly zero quota there is **no residual speed**. The check view rejects the
request unless an Emergency Pass is currently live *and* has bytes left; then the
reply carries `Mikrotik-Rate-Limit = 1M/1M` and a strictly positive
`Mikrotik-Total-Limit` equal to `emergency_limit_used_bytes - used_bytes` (plus
`Session-Timeout`). `Mikrotik-Total-Limit = 0` is never sent on an
Access-Accept, because RouterOS treats 0 as "unlimited"; the app clamps the
normal-quota reply to at least 1 byte to close the race between the two queries.

`Mikrotik-Total-Limit` is a **remaining** quota, not a total: the app subtracts
`used_bytes` on every Access-Accept, so a new session starts with what is left.

`Mikrotik-Rate-Limit` must be MikroTik syntax (`5M/5M`, `2M/512k`, `10M`), not
`5mbps`. The admin panel validates it.

## 6. Accounting and the auto-kick

With accounting enabled, RouterOS sends:

- `Start` when a client logs in,
- `Interim-Update` every 5 minutes (per the profile) with running counters,
- `Stop` on logout or reboot.

`Mikrotik-Total-Limit` alone is enough for most users, but the server also
enforces the quota: accounting rows only update `subscribers.used_bytes` (low
32 bits plus Gigawords). FreeRADIUS never calls `radclient` and never blocks on
the network. A background worker wakes every `WORKER_INTERVAL` seconds
(clamped to 30–60) and does three jobs:

1. Finds open sessions of users who are disabled, over quota, or whose
   Emergency Pass just expired, and enqueues **one** CoA `Disconnect-Request`:

   ```
   User-Name = student01
   Acct-Session-Id = 8a1f...
   ```

   to `MIKROTIK_IP:3799`. RouterOS drops the session and sends an
   Accounting-Stop. The portal treats a `Disconnect-ACK` as success; a failed
   attempt waits 60 seconds and is retried, at most three times, before the
   kick is marked failed. Repeat violations for the same user reuse the live
   kick instead of stacking new ones.
2. Expires Emergency Passes whose time is up, so the next Access-Request is
   rejected or limited again.
3. Re-checks ZarinPal transactions that are still `pending` 2–20 minutes after
   checkout, with the same idempotent code-100 logic as the callback.

Delivered-ness: after a successful payment the worker also sends a CoA
Disconnect so the client reconnects with the new quota and full rate instead of
staying on the 1M/1M emergency profile.

Check that this path works after deployment:

```bash
docker exec -it miniradius sh -c \
  'radclient -t 4 -r 1 192.168.88.1:3799 disconnect "$RADIUS_SECRET" <<EOF
User-Name=student01
EOF'
```

The portal logs `kick ... ok=True` and the router logs the disconnect under
`/log print where topics~"radius"`.

## 7. Firewall and NAT

The router needs:

1. **Guest → internet** after hotspot login (the hotspot's dynamic rules do
   this; do not add a blanket `accept` for the guest subnet that bypasses the
   hotspot).
2. **Router → container**: UDP 1812, 1813.
3. **Container → router**: UDP 3799 for CoA.
4. **Guests → DNS/DHCP** before login (the hotspot handles it).

Example rules (adjust addresses to your layout):

```routeros
/ip firewall filter
# RADIUS requests leave the router, so this is the output chain. RouterOS does
# not filter output by default; add this only if you drop output traffic.
add chain=output action=accept protocol=udp \
    dst-address=192.168.88.2 dst-port=1812,1813 \
    comment="miniRadius: RADIUS to the container"

# CoA Disconnect-Requests arrive from the container, so this is input.
add chain=input action=accept protocol=udp \
    src-address=192.168.88.2 dst-port=3799 \
    comment="miniRadius: CoA from the container"
```

- Do **not** open `dst-port=1812,1813` in `chain=input` on the router: the
  router is the RADIUS client and never listens on those ports. An input accept
  for them only exposes the ports for no reason.
- UDP 3799 is the one listener: the container is the CoA client and the router
  is the server. The same rule covers both "container on the LAN" and "container
  in the guest subnet"; the earlier duplicate is gone.
- If you filter `chain=input`, keep `connection-state=established,related` (or
  equivalent) so RADIUS replies that are tracked return normally.
- Guests need DNS/DHCP before login; the hotspot handles that and the walled
  garden must allow only the targeted DNS rule described in
  [walled-garden.md §3](walled-garden.md#3-dns).

Do **not** expose 1812/1813 to the internet. On the Docker host, publish them
on the LAN address only:

```yaml
ports:
  - "192.168.88.2:1812:1812/udp"
  - "192.168.88.2:1813:1813/udp"
```

and keep `NAS_CLIENT_CIDR=192.168.88.1/32`.

## 8. Time

RADIUS `Event-Timestamp` and payment verification need a correct clock. On the
router:

```routeros
/system ntp client
set enabled=yes servers=pool.ntp.org
```

On the Docker host, enable NTP/`systemd-timesyncd`. Inside the container
`TZ=Asia/Tehran` only affects display; timestamps are stored in UTC.

## 9. Verification

From the router, after adding a test user in the admin panel:

```routeros
/ip hotspot active print
/log print where topics~"radius"
```

Expected: the client appears in `/ip hotspot active`, and the container log
shows an Access-Accept in `radpostauth` (admin → Transactions/Audit, or
`python3 -c "import sqlite3; print(sqlite3.connect('/data/radius.db').execute(\"SELECT username, reply FROM radpostauth ORDER BY id DESC LIMIT 5\").fetchall())"` inside the container).

If the client never gets an address, the problem is DHCP/hotspot, not RADIUS.
If the client gets an address but no login page, the hotspot server or the
walled garden is wrong. If the login page appears but rejects every password,
check the RADIUS secret and `NAS_CLIENT_CIDR` first.

## 10. Multiple routers

Each router needs its own `/radius` entry and its own `NAS_CLIENT_CIDR` entry.
`NAS_CLIENT_CIDR` accepts a comma-separated list, for example
`192.168.88.1/32,192.168.89.1/32`. All routers share one secret; if you need
per-router secrets, add additional `client` blocks to
`freeradius/clients.conf` and rebuild the image.

`MIKROTIK_IP` is the fallback CoA destination. For disconnects and CoA
rate changes the worker first looks up the session's own `nasipaddress` in
`radacct`, so with several routers each request goes to the NAS that owns
the session; the configured address is used only when no open session row
is found. `NAS_CLIENT_CIDR` accepts a comma-separated list: the entrypoint
expands it into one FreeRADIUS `client` block per entry (same secret), so
each router's source address is accepted. If you need per-router secrets,
add additional `client` blocks to `freeradius/clients.conf` and rebuild.

## 11. PPP and VPN services

The same users, quotas and speed limits work for PPP-based services
(PPTP, L2TP, SSTP, OpenVPN with username/password, PPPoE): add a second
`/radius` entry `service=ppp` on the NAS (same address and secret), set
`/ppp aaa set use-radius=yes interim-update=1m`, and give your PPP/VPN
servers a profile with `use-radius=yes`. The admin panel's اتصال روتر
(router connection) page generates all of this as one importable script,
hotspot and PPP sections included.

Authentication: PAP and CHAP work as on the hotspot; MS-CHAPv2 (required
for encrypted PPTP/L2TP/SSTP) works because every user also stores an
`NT-Password`, and the `mschap` module is enabled in the server site.
Reply handling is shared: `Mikrotik-Rate-Limit` becomes a dynamic queue
on the NAS, `Mikrotik-Total-Limit` caps volume, and the worker enforces
exhaustion from accounting. When a payment, gift or cycle reset changes
a connected user's limits, the worker first pushes the new rate with a
CoA request (no disconnect); only if the NAS does not ACK it does the
session get disconnected so the next login picks up the new limits.

EAP-based services (IKEv2 EAP, WPA2-Enterprise/802.1X, OpenVPN with
certificate auth) are **not** supported: miniRadius enables no EAP
methods. Use those only behind a separate RADIUS server.
