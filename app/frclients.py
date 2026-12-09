"""Render FreeRADIUS client configuration from NAS_CLIENT_CIDR entries.

FreeRADIUS accepts one ``ipaddr`` per ``client`` block, so a comma-separated
NAS_CLIENT_CIDR list (several MikroTik routers behind one miniRadius) is
expanded into one client block per entry, all sharing the secret. The
entrypoint calls this with the shipped clients.conf template.
"""

from __future__ import annotations

import re

_BLOCK_RE = re.compile(r"client mikrotik \{.*?\n\}", re.S)
_TOKENS = ("__NAS_CIDR__", "__RADIUS_SECRET__", "__RADIUS_REQUIRE_MA__", "__DB_PATH__")


def render_clients_config(template: str, secret: str, cidrs: list[str],
                          require_ma: str) -> str:
    if not cidrs:
        raise ValueError("NAS_CLIENT_CIDR has no entries")
    match = _BLOCK_RE.search(template)
    if match is None:
        raise ValueError("clients.conf template has no 'client mikrotik' block")
    block_tpl = match.group(0)
    blocks = []
    for i, cidr in enumerate(cidrs):
        block = (block_tpl
                 .replace("__NAS_CIDR__", cidr)
                 .replace("__RADIUS_SECRET__", secret)
                 .replace("__RADIUS_REQUIRE_MA__", require_ma))
        if i:
            block = block.replace("shortname = mikrotik",
                                  f"shortname = mikrotik-{i + 1}", 1)
        blocks.append(block)
    rendered = template[:match.start()] + "\n\n".join(blocks) + template[match.end():]
    leftovers = [t for t in _TOKENS if t in rendered]
    if leftovers:
        raise ValueError(f"unrendered placeholder(s) left in clients.conf: {leftovers}")
    return rendered


def render_sql_config(template: str, db_path: str, secret: str) -> str:
    rendered = template.replace("__DB_PATH__", db_path).replace("__RADIUS_SECRET__", secret)
    leftovers = [t for t in _TOKENS if t in rendered]
    if leftovers:
        raise ValueError(f"unrendered placeholder(s) left in sql config: {leftovers}")
    return rendered
