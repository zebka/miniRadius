# Walled garden: the portal before login

A hotspot client that has not logged in yet can reach **nothing** — that is the
point of the hotspot. But a user with an expired quota is exactly the person who
needs to open the portal, see the remaining volume and pay for more. The
**walled garden** is the small set of destinations RouterOS lets an
unauthenticated client reach.

This document answers three questions:

1. What must be reachable before login?
2. How do I find the addresses of the payment gateway in *my* network?
3. How do I prove that it works, without opening the whole internet?

> The hotspot's `dst-host` matching is based on the HTTP `Host` header and the
> TLS SNI, not on the URL path. You cannot allow only `/pg/StartPay/...`; you
> allow the whole hostname.

## 1. The minimum: the portal itself

The portal must load for a client with no hotspot session:

- `https://portal.example.ir/` — login page, dashboard, buy/redeem pages,
- the same host for `/static/app.css` and `/static/app.js` (the UI has **no**
  external CDN, so nothing else is needed for the UI).

If `PUBLIC_BASE_URL` is `https://portal.example.ir`, that is the only hostname
required for the portal. The hotspot's own login page (`portal.local` or the
address in `dns-name`) is served locally and needs no garden entry.

On RouterOS v7:

```routeros
/ip hotspot walled-garden
add action=allow dst-host=portal.example.ir comment="miniRadius portal"
add action=allow dst-host=www.portal.example.ir comment="portal alias"
```

If clients reach the portal by IP (no DNS), add the address as well:

```routeros
/ip hotspot walled-garden ip
add action=accept dst-address=203.0.113.10 comment="miniRadius portal IP"
```

Prefer the hostname form: the IP can change when you move hosting.

## 2. Payments: pick one of three models

**A. Pay over mobile data (recommended, simplest).**
The user opens the portal over the hotspot (allowed by the garden above), taps
"buy", and the payment link opens `zarinpal.com` — which is blocked. ZarinPal's
redirect can be completed on the phone's cellular connection: the portal's
callback URL is public (`https://portal.example.ir/payment/callback`), so the
browser returns to the portal when the payment finishes, regardless of which
network carried the bank page. No bank domains in the garden.

**B. Allow ZarinPal (and the banks) in the garden.**
Convenient for users who only have the hotspot connection, but bank gateways
change domains and IPs often. At minimum:

```routeros
/ip hotspot walled-garden
add action=allow dst-host=zarinpal.com           comment="ZarinPal"
add action=allow dst-host=*.zarinpal.com        comment="ZarinPal subdomains"
add action=allow dst-host=*.shaparak.ir         comment="Shaparak"
add action=allow dst-host=*.asanpardakht.ir     comment="PSP example"
```

Then add the specific bank/PSP domains your acquirer uses, discovered with the
procedure in section 4. Every domain you add is a hole in the hotspot for every
unauthenticated client, so keep the list short and review it.

**C. Allow all HTTPS egress before login.** Do not. It defeats the hotspot and
lets anyone use your uplink.

ZarinPal API v4 hosts used by the app:

| Purpose | Host |
| --- | --- |
| Create/verify payment (production) | `payment.zarinpal.com` |
| Start page (production) | `www.zarinpal.com`, `zarinpal.com` |
| Sandbox API and start page | `sandbox.zarinpal.com` |

`payment.zarinpal.com` is called **by the container**, not by the client, so it
does **not** belong in the walled garden. Only the hosts the *browser* opens
(the StartPay page and the bank) matter.

## 3. DNS

RouterOS resolves `dst-host` through its own DNS, so the router needs working
DNS even when the guest is not logged in:

```routeros
/ip dns
set allow-remote-requests=yes servers=1.1.1.1,9.9.9.9

/ip dns static
# optional, makes the garden independent of upstream DNS
add name=portal.example.ir address=203.0.113.10 ttl=1d
```

If you use `/ip dns static`, keep the TTL short enough to survive an IP change,
or update the entry when you move the portal.

## 4. Discovery procedure

Do this on a phone or laptop connected to the guest SSID **without** logging
in. Keep `safe-mode` on while changing router rules.

### 4.1 What the browser is trying to reach

1. Open the portal. It should load; if not, the portal host is missing from the
   garden (check `/ip hotspot walled-garden print` and the hotspot log).
2. Start a purchase and continue to the bank. Note every host that fails to
   load. On a phone, the error page usually names it; on a laptop use:

   ```bash
   curl -vI https://portal.example.ir/           # should be 200/302
   curl -vI https://www.zarinpal.com/            # should connect
   curl -vI https://example.com/                 # should be redirected/blocked
   ```

   `curl -v` prints `Trying 1.2.3.4:443` and the TLS SNI (`subjectAltName`,
   `CONNECTED(...)`), which is exactly what the garden matches.

3. On the laptop, `tcpdump`/Wireshark shows the TLS ClientHello with the SNI:
   `tshark -i <iface> -Y "tls.handshake.extensions_server_name" -T fields -e tls.handshake.extensions_server_name`.

### 4.2 What the router actually sees

```routeros
# live connections from guest clients that are not authenticated
/ip firewall connection print where src-address~"10.5.50."

# top talkers on the guest interface (Ctrl+C to stop)
/tool torch interface=bridge-guest src-address=10.5.50.0/24

# DNS answers the router gave to guests
/ip dns cache print where name~"zarinpal"
```

`/ip firewall connection` shows the **destination IP and port**, which is what
`walled-garden ip` needs. Use it when a hostname uses many anycast addresses
and `dst-host` matching is unreliable.

### 4.3 Turn the findings into rules

For a stable hostname:

```routeros
/ip hotspot walled-garden
add action=allow dst-host=payment.example-bank.ir
```

For a host that only works by IP, or when SNI matching fails:

```routeros
/ip hotspot walled-garden ip
add action=accept dst-address=198.51.100.20 dst-port=443 protocol=tcp \
    comment="bank gateway"
```

For a whole range (last resort — this is a large hole):

```routeros
/ip hotspot walled-garden ip
add action=accept dst-address=198.51.100.0/24 dst-port=443 protocol=tcp
```

### 4.4 Keep it maintainable

- Put every entry in a script (`/system script`) or a `.rsc` file in version
  control, with the date and the reason in the comment.
- Review the list quarterly; gateways retire hosts without notice.
- Prefer model A (pay over mobile data) for banks you cannot pin down.

## 5. Egress rules for the container, not the guests

The walled garden only affects hotspot clients. The container also needs
outbound access, and the router needs to reach the container:

| Direction | Port | Why |
| --- | --- | --- |
| MikroTik → container | UDP 1812, 1813 | RADIUS auth and accounting |
| container → MikroTik | UDP 3799 | Disconnect/CoA |
| container → `payment.zarinpal.com` | TCP 443 | Create and verify payments |
| container → internet | TCP 443 (or 80) | ACME certificate for Caddy |
| internet → proxy | TCP 80, 443 | Portal and certificate challenge |
| anyone → container | UDP 1812/1813 | **deny** on the WAN |

On the Docker host, bind the RADIUS ports to the LAN address (see
[routeros.md](routeros.md#7-firewall-and-nat)) and let the compose network
handle the rest. Inside RouterOS, a typical rule set:

```routeros
/ip firewall filter
add chain=forward action=accept protocol=udp dst-port=1812,1813 \
    src-address=192.168.88.2 comment="container replies to RADIUS"
add chain=input action=accept protocol=udp dst-port=3799 \
    src-address=192.168.88.2 comment="CoA from container"
add chain=input action=drop in-interface=ether1 protocol=udp dst-port=1812,1813 \
    comment="never expose RADIUS on the WAN"
```

(`ether1` is your WAN interface; adjust.)

## 6. Manual test checklist

Run this after every change to the garden. A phone with the guest Wi-Fi and
mobile data **off** is the best client.

| # | Step | Expected |
| --- | --- | --- |
| 1 | Connect to the guest SSID, do not log in | Client gets a DHCP address |
| 2 | Open `http://portal.example.ir` | Hotspot login page or redirect to the portal; no certificate error if the CA is trusted |
| 3 | Open `https://portal.example.ir/login` | Portal login page renders, Persian and RTL |
| 4 | Check the browser network panel for `app.css` / `app.js` | Both return 200 from the portal host (no CDN request) |
| 5 | Log in to the portal with a valid account | Dashboard shows quota and sessions |
| 6 | Open `https://example.com` **before** hotspot login | Blocked / redirected to the hotspot; not the real page |
| 7 | Open `https://www.zarinpal.com` (only if model B) | ZarinPal page loads |
| 8 | Start a purchase, finish on the sandbox | Return to `/payment/callback`; volume credited once |
| 9 | Replay the callback URL | "already verified" page; **no** second credit |
| 10 | Log in to the hotspot with a valid account | Full internet access |
| 11 | Open the portal again | Same session; quota bar matches the dashboard |
| 12 | Set the quota to 10 MB, download a large file | Session is disconnected when the quota is reached (`/ip hotspot active` loses the row) |
| 13 | Log out of the hotspot | Accounting-Stop; session disappears from the portal |
| 14 | Disable the user in the admin panel, then try to log in | Access-Reject; hotspot shows "invalid username or password" |
| 15 | From outside the management network, open `/admin` (with `ADMIN_ALLOWED_CIDRS` set) | 403, even with valid admin credentials |

Step 8 needs `ZARINPAL_SANDBOX=1` and a sandbox merchant ID. Test with a
sandbox account before switching to production.

## 7. Common mistakes

- **Garden on the wrong hotspot.** RouterOS walled-garden entries are matched
  for every hotspot server; if you run several, check which server the client
  is on (`/ip hotspot active print`).
- **HTTPS without SNI.** Very old clients and some captive-portal detectors do
  not send SNI; only the IP form helps there.
- **CNAME chains.** `dst-host` matches the name the client asked for, not the
  CNAME target. Add the final host too if the browser follows a redirect.
- **Allow-list the API host but not the StartPay host.** The container reaches
  `payment.zarinpal.com`; the browser reaches `www.zarinpal.com`. They are
  different hosts and different directions.
- **Forgetting the callback is public.** The bank returns the user to
  `PUBLIC_BASE_URL/payment/callback`; this must be reachable over the internet,
  not only from the hotspot LAN.
