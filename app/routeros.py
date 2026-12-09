"""Generate a ready-to-import RouterOS script for connecting a MikroTik
NAS (hotspot and/or PPP/VPN) to this miniRadius server.

The script is rendered from the live configuration (NAS address, CoA port,
shared secret, public portal URL, Message-Authenticator requirement) so the
operator never hand-assembles matching /radius entries on both sides.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlparse


def _q(value: str) -> str:
    """Quote a value for RouterOS CLI."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def build_routeros_script(cfg) -> str:
    secret = _q(cfg.radius_secret)
    nas = cfg.nas_ip
    coa = int(cfg.coa_port)
    parsed = urlparse(cfg.public_base_url)
    scheme = parsed.scheme or "http"
    host = parsed.hostname or "portal.local"
    https = scheme == "https"

    lines = [
        "# miniRadius RouterOS configuration (generated in the admin panel)",
        "# Import with:  /import file-name=routeros-miniradius.rsc",
        "# Before importing: set the hotspot interface (ether2 below) to your",
        "# LAN interface, and keep this file secret - it contains the RADIUS",
        "# shared secret.",
        "",
        "# --- 1. RADIUS clients: this miniRadius server, for hotspot + PPP/VPN ---",
        f'/radius add address={nas} secret={secret} service=hotspot comment="miniRadius portal"',
        f'/radius add address={nas} secret={secret} service=ppp comment="miniRadius PPP/VPN"',
        f"/radius incoming set accept=yes port={coa}",
        "",
        "# --- 2. DNS ---",
        "/ip dns set allow-remote-requests=yes servers=1.1.1.1,9.9.9.9",
    ]
    if _is_ip(host):
        lines += [
            f'/ip dns static add name=portal.local address={host} comment="miniRadius portal"',
            f":local portalIP {host}",
        ]
        portal_ref = host
    else:
        lines += [
            f":local portalIP [/resolve {host}]",
            f'/ip dns static add name={host} address=$portalIP comment="miniRadius portal"',
        ]
        portal_ref = "$portalIP"
    lines += [
        "",
        "# --- 3. Hotspot (portal login page served by miniRadius) ---",
        "# dns-name is deliberately NOT the portal name: it names the router's",
        "# own login page. The portal keeps its own name above.",
        f"/ip hotspot profile add name=miniradius-hs hotspot-address={nas} \\",
        "    dns-name=login.local login-by=cookie,http-chap use-radius=yes \\",
        "    radius-accounting=yes radius-interim-update=5m nas-port-type=ethernet \\",
        "    http-cookie-lifetime=1d",
        "# EDIT: replace ether2 with your guest-LAN interface.",
        "/ip hotspot add name=hs-guest interface=ether2 profile=miniradius-hs",
        "",
        "# --- 4. Walled garden: portal + DNS reachable before login ---",
        f"/ip hotspot walled-garden ip add server=hs-guest action=accept dst-address={portal_ref} protocol=tcp dst-port=80",
    ]
    if https:
        lines.append(
            f"/ip hotspot walled-garden ip add server=hs-guest action=accept dst-address={portal_ref} protocol=tcp dst-port=443")
    lines += [
        f"/ip hotspot walled-garden ip add server=hs-guest action=accept dst-address={nas} protocol=udp dst-port=53",
        ":local zpIP [/resolve payment.zarinpal.com]",
        "/ip hotspot walled-garden ip add server=hs-guest action=accept dst-address=$zpIP protocol=tcp dst-port=443",
        ":local zpSbIP [/resolve sandbox.zarinpal.com]",
        "/ip hotspot walled-garden ip add server=hs-guest action=accept dst-address=$zpSbIP protocol=tcp dst-port=443",
        "",
        "# --- 5. PPP / VPN services (PPTP, L2TP, OVPN, SSTP, PPPoE) ---",
        "# Same users, same quotas and speed limits as the hotspot. MS-CHAPv2",
        "# is enabled server-side, so encrypted PPP/VPN logins work too.",
        "/ppp aaa set use-radius=yes interim-update=1m",
        '/ppp profile add name=miniradius-ppp use-radius=yes comment="miniRadius"',
        "# Assign the profile to your servers (uncomment and adapt):",
        "# /interface pptp-server server set default-profile=miniradius-ppp",
        "# /interface l2tp-server server set default-profile=miniradius-ppp",
        "# /interface ovpn-server server set default-profile=miniradius-ppp",
        "# /interface sstp-server server set default-profile=miniradius-ppp",
        "# /interface pppoe-server server add service-name=guest disabled=no default-profile=miniradius-ppp",
        "",
        "# --- 6. Firewall: accept CoA from miniRadius ---",
        f'/ip firewall filter add chain=input action=accept protocol=udp dst-port={coa} src-address={portal_ref} comment="miniRadius CoA"',
        '# If you have a defconf drop-all rule, move the rule above it:',
        '# /ip firewall filter move [find comment="miniRadius CoA"] place-before=[find comment="defconf: drop all not coming from LAN"]',
        "",
    ]
    if cfg.require_ma:
        lines += [
            "# Message-Authenticator is REQUIRED by the server (RADIUS_REQUIRE_MA=yes):",
            "# RouterOS 7.13+ signs requests correctly, older versions will fail auth.",
        ]
    else:
        lines += [
            "# Tip: after verifying logins work, set RADIUS_REQUIRE_MA=yes on",
            "# miniRadius (RouterOS 7.13+ signs Message-Authenticator correctly).",
        ]
    lines.append("")
    return "\n".join(lines)
