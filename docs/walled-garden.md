# Walled Garden: portal-only access with an Emergency Payment Pass

`miniRadius` deliberately avoids depending on Shaparak/bank CDN hostnames.
Those domains change, differ by PSP and merchant, and are easy to get wrong.
Instead the RouterOS HotSpot Walled Garden allows **only the Student Portal
address** (`PUBLIC_BASE_URL`). A student whose quota is exhausted gets a full
cutoff, then either pays from a phone using mobile data, or activates a short,
tightly limited pass that reconnects the hotspot for 5 minutes / 25 MB so the
PSP page can be opened directly from the same device.

## 1. The minimum: the portal itself

Three things are needed: guests must resolve the portal name, that name must
point at the machine serving TLS, and TCP 443 to that address must pass through
the garden **before** login. In the examples `<PROXY_LAN_IP>` is the LAN address
of the reverse proxy/portal (`192.168.88.2` in [routeros.md](routeros.md)).

```routeros
/ip dns static
add name=portal.example.ir address=192.168.88.2 comment="miniRadius portal"

/ip hotspot walled-garden ip
add action=accept dst-address=192.168.88.2 protocol=tcp dst-port=443 \
    comment="miniRadius portal HTTPS"
```

- Use `/ip hotspot walled-garden ip` with `dst-address` + `dst-port` for HTTPS.
  The plain `/ip hotspot walled-garden` `dst-host=` matcher reads the HTTP Host
  header (port 80) and cannot see the hostname inside a TLS handshake, so a
  `dst-host` rule alone does not open the HTTPS portal.
- Never add `action=accept` without a destination and port. A bare accept entry
  matches every packet and turns the garden into "allow everything", silently
  disabling hotspot authentication for all traffic.
- If the proxy redirects port 80 to 443, the hotspot's own HTTP redirect still
  sends the unauthenticated client to the login page; the portal itself is then
  reached over 443.

The portal is deliberately the only destination in the garden. The payment
request is made by the Python backend inside the container (normal egress), not
by the guest browser, so no PSP/bank/Shaparak domain belongs here.

The guest browser uses the garden to log in, see the remaining quota, and press
**«دریافت دسترسی موقت پرداخت»**. Once the 5-minute / 25 MB pass is active the
student logs into the hotspot (the same username/password is accepted because
the pass is live) and has **full temporary internet** for that budget — which is
what lets Chrome/Safari open ZarinPal/Shaparak directly and the bank's redirect
come back to the portal. Nothing is proxied through the portal during payment;
the pass is a real, rate-limited hotspot session, not a special route.

## 2. Hard cutoff and the Emergency Payment Pass

When `used_bytes >= base_quota_bytes + extra_quota_bytes` and no Emergency Pass
is live, the `v_radius_check` view returns `Auth-Type := Reject`: there is
**no** residual 0.5 Mbps access. Having an unused pass left for today does
**not** by itself allow hotspot login — the student reaches the portal through
the garden, presses the button, and only then does RADIUS accept the session.
The 30 s background worker also sends a CoA `Disconnect-Request` for any open
session that is over quota or disabled.

The student portal shows a button when `remaining_bytes <= 0` and the account
is enabled:

> دریافت دسترسی موقت پرداخت (۵ دقیقه / ۲۵ مگابایت)

Grant rules (all inside one `BEGIN IMMEDIATE` transaction):

1. `enabled = 1`, no active pass, `remaining_bytes <= 0`;
2. `emergency_count_today < emergency_daily_limit`;
3. the counter is keyed by the **Jalali day in Asia/Tehran**;
4. `emergency_until = now + EMERGENCY_SECONDS` (max 300);
5. `emergency_limit_used_bytes = used_bytes + EMERGENCY_BYTES` (default 25 MiB).

While the pass is active, FreeRADIUS receives `Session-Timeout` (≤300 s),
`Mikrotik-Total-Limit` (+ Gigawords) of `emergency_limit_used_bytes -
used_bytes`, `Mikrotik-Rate-Limit = EMERGENCY_RATE_LIMIT` (default `1M/1M`)
and `Port-Limit = shared_users`. When time or bytes run out, the worker
disconnects the session and the user returns to full cutoff.

When a payment verifies with ZarinPal code `100`, the portal clears the pass,
covers any emergency overshoot out of the purchased package so the new volume
is not reduced, and disconnects the session so the student reconnects at full
speed with the full quota. Code `101` never credits again.

Admin-configurable values live in `settings` (page `/admin/settings`):
`emergency_seconds`, `emergency_bytes`, `emergency_rate_limit`,
`emergency_daily_limit`. Environment variables `EMERGENCY_SECONDS`,
`EMERGENCY_BYTES`, `EMERGENCY_RATE_LIMIT`, `EMERGENCY_DAILY_LIMIT` are the
initial defaults.

## 3. DNS

Before login the guest only needs to resolve the portal hostname, and the usual
resolver is the router's DNS proxy. Allow UDP/53 **to the router only**:

```routeros
/ip dns
set allow-remote-requests=yes

/ip hotspot walled-garden ip
add action=accept dst-address=10.5.50.1 protocol=udp dst-port=53 \
    comment="DNS to the hotspot router only"
```

`10.5.50.1` is the hotspot gateway from [routeros.md](routeros.md); replace it
with the address your guests actually use as DNS. The `dst-address` and
`dst-port` are not optional: without them the rule accepts DNS to *any* resolver
— and if the port/address are missing too, it accepts everything and bypasses
hotspot authentication entirely.

The `/ip dns static` entry from §1 answers `portal.example.ir` with the proxy's
LAN address locally. Keep its TTL short if that address can change.

## 4. Discovery procedure

If you must verify which hosts a browser actually tries during payment:

```routeros
/ip hotspot host print where authenticated=no
/tool sniffer quick ip-protocol=tcp port=443
/ip dns cache print
```

Record the destination hostnames, but treat them as **diagnostics only** — the
supported configuration never requires adding them to the garden.

## 5. Egress rules for the container, not the guests

The backend needs outbound HTTPS to ZarinPal v4. This is container egress, not
the guest Walled Garden:

```routeros
/ip firewall address-list
add list=miniradius-servers address=10.0.0.2 comment="miniRadius container"
/ip firewall filter
add chain=forward src-address-list=miniradius-servers \
    dst-port=443 protocol=tcp action=accept comment="ZarinPal v4"
add chain=forward src-address-list=miniradius-servers action=drop \
    comment="default deny for the container"
```

RADIUS (UDP 1812/1813) and CoA Disconnect (UDP 3799) must be reachable from the
container to the router's hotspot interface. Do not expose them publicly.

## 6. Manual test checklist

1. Fresh user with zero quota tries to browse → no page loads; no slow 0.5 Mbps fallback.
2. User reaches `https://portal.example/login` through the garden → login works.
3. Dashboard shows the Emergency Payment Pass button with 5 minutes / 25 MB.
4. Grant twice on the same Jalali day → third attempt is refused.
5. Portal reply attributes checked with `radclient` or a packet capture:
   `Session-Timeout <= 300`, `Mikrotik-Total-Limit = 26214400`,
   `Mikrotik-Rate-Limit = 1M/1M`, `Port-Limit = 1`.
6. Wait 5 minutes (or consume 25 MB) → session is disconnected without any
   action in the portal.
7. Buy a package; verify with ZarinPal sandbox code `100` → pass is cleared,
   purchased volume is fully credited (emergency MB are covered), session is
   disconnected and reconnects at normal rate.
8. Replay the same callback → code `101`, no second credit.
9. Admin backup download → wrong password is denied and audited; correct
   password gives a single-use 5-minute token; replay is denied.
10. Restore a backup containing a deliberately corrupted page → upload is
    rejected before any pre-restore backup or data change.
11. Import a `.xlsx` with a formula cell `=1+1`, a Zip bomb and a DTD → all
    rejected; a normal export opens with the apostrophe-safe values.

## 7. Common mistakes

- Adding bank/PSP domains to the garden. The Emergency Pass already grants
  full, rate-limited internet long enough to finish payment, so the garden can
  stay portal-only; every extra domain weakens it.
- Leaving a residual low-speed profile active after quota exhaustion — the
  policy is a full cutoff.
- Letting clients spoof `X-Forwarded-For`: only the reverse proxy's address may
  be in `TRUSTED_PROXIES`, and it must overwrite the header.
- Exposing UDP 3799 to the Internet: Disconnect-Request must be limited to the
  router's management address.
