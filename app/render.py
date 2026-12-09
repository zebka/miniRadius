"""A deliberately tiny HTML template engine and page fragments.

Templates live in app/templates and use ``{{name}}`` slots.  Values are inserted
verbatim, so callers pass already escaped text (`esc()`); fragments built by helper
functions are marked `Safe` and inserted as-is.  There is no expression language
and no third-party dependency.
"""

from __future__ import annotations

import html
import re
from pathlib import Path
from typing import Any

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
_SLOT = re.compile(r"\{\{(\w+)\}\}")
_cache: dict[str, str] = {}


class Safe(str):
    """Marker for trusted HTML fragments."""


def esc(value: Any) -> str:
    if isinstance(value, Safe):
        return str(value)
    return html.escape("" if value is None else str(value), quote=True)


def render(name: str, **context: Any) -> str:
    template = _cache.get(name)
    if template is None:
        path = TEMPLATE_DIR / name
        template = path.read_text(encoding="utf-8")
        _cache[name] = template
    return _SLOT.sub(lambda m: str(context.get(m.group(1), "")), template)


def options(items: list[tuple[str, str]], selected: str = "") -> Safe:
    parts = []
    for value, label in items:
        sel = " selected" if str(value) == str(selected) else ""
        parts.append(f'<option value="{esc(value)}"{sel}>{esc(label)}</option>')
    return Safe("".join(parts))


def badge(text: str, tone: str = "neutral") -> Safe:
    return Safe(f'<span class="badge badge-{esc(tone)}">{esc(text)}</span>')


def table(headers: list[str], rows: list[list[Any]], empty: str = "موردی وجود ندارد.") -> Safe:
    if not rows:
        return Safe(f'<p class="empty">{esc(empty)}</p>')
    head = "".join(f"<th>{esc(h)}</th>" for h in headers)
    body = []
    for row in rows:
        cells = "".join(
            f'<td data-label="{esc(headers[i] if i < len(headers) else "")}">'
            f"{v if isinstance(v, Safe) else esc(v)}</td>"
            for i, v in enumerate(row))
        body.append(f"<tr>{cells}</tr>")
    return Safe(f'<div class="table-wrap"><table><thead><tr>{head}</tr></thead>'
                f'<tbody>{"".join(body)}</tbody></table></div>')


def flash(kind: str, message: str) -> Safe:
    return Safe(f'<div class="flash flash-{esc(kind)}" role="status">{esc(message)}</div>')
