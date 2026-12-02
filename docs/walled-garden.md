# Walled Garden: portal-only access with an Emergency Payment Pass

`miniRadius` deliberately avoids depending on Shaparak/bank CDN hostnames.
Those domains change, differ by PSP and merchant, and are easy to get wrong.
Instead the RouterOS HotSpot Walled Garden allows **only the Student Portal
hostname** (`PUBLIC_BASE_URL`). A student whose quota is exhausted gets a full
cutoff, then either pays from a phone using mobile data, or grants themselves a
short, tightly limited pass that reaches only the portal to complete payment.

## 1. The minimum: the portal itself

```routeros
/ip hotspot walled-garden
add action=accept dst-host=net.example.ir comment="miniRadius student portal"
add action=accept dst-host=net.example.ir dst-port=53 protocol=udp comment="portal DNS"
add action=accept dst-host=net.example.ir dst-port=443 protocol=tcp comment="portal HTTPS"
```

If the portal has a TLS proxy on the same hostname, allow that hostname only.
Do **not** add `*.zarinpal.com`, `*.shaparak.ir` or bank domains: the payment
request is made by the Python backend inside the container (which has normal
egress), not by the guest browser.

The guest browser only needs to reach the portal to:
- log in and see its remaining quota,
- request the Emergency Payment Pass,
- enter the PSP page **after** the pass is active (from mobile data, or, if the
  browser can still reach the PSP through the portal's reverse proxy, via that
  hostname). If the PSP domain is not reachable from Wi-Fi, the student uses
  mobile data for the actual payment — the pass exists so they can get back to
  the portal and confirm/redeem without waiting for full quota.

## 2. Hard cutoff and the Emergency Payment Pass

When `used_bytes >= base_quota_bytes + extra_quota_bytes`, the
`v_radius_check` view returns `Auth-Type := Reject`: there is **no** residual
0.5 Mbps access. Also, the 30 s background worker sends a CoA
`Disconnect-Request` for any open session that is over quota or disabled.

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

Allow DNS for guests, but do not rely on resolving PSP hostnames through the
garden:

```routeros
/ip hotspot walled-garden ip
add action=accept comment="DNS to resolver"
```

Use a resolver you control, or the router's own DNS proxy
(`/ip dns` with `allow-remote-requests=yes`). Keep a short TTL for the portal
hostname so certificate renewals and IP changes propagate quickly.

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

- Adding bank/Shaparak domains to the garden instead of using mobile data for
  the PSP step.
- Leaving a residual low-speed profile active after quota exhaustion — the
  policy is a full cutoff.
- Letting clients spoof `X-Forwarded-For`: only the reverse proxy's address may
  be in `TRUSTED_PROXIES`, and it must overwrite the header.
- Exposing UDP 3799 to the Internet: Disconnect-Request must be limited to the
  router's management address.
