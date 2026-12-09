"""Minimal HTTP plumbing on top of the standard library.

* ``ThreadingHTTPServer`` with one thread-local SQLite connection per worker.
* A regex router, multipart/urlencoded form parsing, cookies and JSON helpers.
* Security headers and the trusted-proxy aware client IP resolution.
"""

from __future__ import annotations

import json
import logging
import mimetypes
import os
import re
import shutil
import traceback
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

from . import security
from .render import esc

log = logging.getLogger("miniradius.web")
STATIC_DIR = Path(__file__).resolve().parent / "static"


class HTTPError(Exception):
    def __init__(self, status: int, message: str = "", retry_after: int = 0):
        super().__init__(message)
        self.status = status
        self.message = message
        self.retry_after = retry_after


class Redirect(Exception):
    def __init__(self, location: str, status: int = 303):
        super().__init__(location)
        self.location = location
        self.status = status


@dataclass(slots=True)
class Upload:
    filename: str
    content_type: str
    data: bytes


@dataclass(slots=True)
class Request:
    method: str
    path: str
    raw_query: str
    headers: dict[str, str]
    body: bytes
    peer: str
    params: dict[str, str] = field(default_factory=dict)
    form: dict[str, str] = field(default_factory=dict)
    files: dict[str, Upload] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    client_ip: str = ""
    secure: bool = False
    behind_proxy: bool = False

    def query(self, name: str, default: str = "") -> str:
        values = parse_qs(self.raw_query, keep_blank_values=True).get(name)
        return values[0] if values else default

    def get(self, name: str, default: str = "") -> str:
        return self.form.get(name, default)

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    @property
    def is_htmx(self) -> bool:
        return self.header("hx-request") == "true"

    def file(self, name: str) -> Upload | None:
        return self.files.get(name)


@dataclass(slots=True)
class Response:
    status: int = 200
    body: bytes = b""
    content_type: str = "text/html; charset=utf-8"
    headers: list[tuple[str, str]] = field(default_factory=list)
    cookies: list[tuple[str, str, dict]] = field(default_factory=list)
    # When set, the body is streamed from this file instead of `body`
    # (backup downloads can be far larger than RAM-safe in-memory bytes).
    stream_path: Path | None = None

    def set_cookie(self, name: str, value: str, **kwargs: Any) -> "Response":
        self.cookies.append((name, value, kwargs))
        return self


def html(body: str, status: int = 200) -> Response:
    return Response(status=status, body=body.encode("utf-8"),
                    content_type="text/html; charset=utf-8")


def text(body: str, status: int = 200) -> Response:
    return Response(status=status, body=body.encode("utf-8"),
                    content_type="text/plain; charset=utf-8")


def json_response(payload: Any, status: int = 200) -> Response:
    return Response(status=status,
                    body=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                    content_type="application/json; charset=utf-8")


def redirect(location: str, status: int = 303) -> Response:
    return Response(status=status, body=b"", headers=[("Location", location)])


def file_response(data: bytes, filename: str, content_type: str | None = None) -> Response:
    ctype = content_type or mimetypes.guess_type(filename)[0] or "application/octet-stream"
    safe_name = filename.replace('"', "")
    header = f'attachment; filename="{safe_name}"; filename*=UTF-8\'\'{safe_name}'
    return Response(body=data, content_type=ctype,
                    headers=[("Content-Disposition", header),
                             ("Cache-Control", "private, no-store")])


def file_path_response(path: Path, filename: str, content_type: str | None = None) -> Response:
    """Stream a file from disk instead of loading it into memory."""
    ctype = content_type or mimetypes.guess_type(filename)[0] or "application/octet-stream"
    safe_name = filename.replace('"', "")
    header = f'attachment; filename="{safe_name}"; filename*=UTF-8\'\'{safe_name}'
    return Response(body=b"", content_type=ctype,
                    headers=[("Content-Disposition", header),
                             ("Cache-Control", "private, no-store")],
                    stream_path=Path(path))


def parse_cookies(header: str) -> dict[str, str]:
    if not header:
        return {}
    jar = SimpleCookie()
    try:
        jar.load(header)
    except Exception:
        return {}
    return {k: morsel.value for k, morsel in jar.items()}


# --------------------------------------------------------------------------
# Form / multipart parsing
# --------------------------------------------------------------------------

def parse_form(req: Request, max_bytes: int) -> None:
    ctype = req.header("content-type")
    if not ctype:
        return
    if ctype.startswith("application/x-www-form-urlencoded"):
        data = req.body.decode("utf-8", "replace")
        for key, values in parse_qs(data, keep_blank_values=True).items():
            req.form[key] = values[0]
        return
    if not ctype.startswith("multipart/form-data"):
        return
    boundary_token = [p.strip() for p in ctype.split(";") if p.strip().startswith("boundary=")]
    if not boundary_token:
        raise HTTPError(400, "multipart boundary missing")
    boundary = boundary_token[0].split("=", 1)[1].strip().strip('"')
    parsed = parse_multipart(req.body, boundary, max_bytes)
    req.form.update(parsed[0])
    req.files.update(parsed[1])


def parse_multipart(body: bytes, boundary: str, max_bytes: int) -> tuple[dict[str, str], dict[str, Upload]]:
    if len(body) > max_bytes:
        raise HTTPError(413, "حجم فایل بیش از حد مجاز است.")
    marker = b"--" + boundary.encode("latin-1")
    form: dict[str, str] = {}
    files: dict[str, Upload] = {}
    for chunk in body.split(marker):
        chunk = chunk.strip(b"\r\n")
        if not chunk or chunk == b"--" or chunk.startswith(b"--"):
            continue
        head, _, content = chunk.partition(b"\r\n\r\n")
        if not _:
            continue
        headers: dict[str, str] = {}
        for line in head.split(b"\r\n"):
            if b":" in line:
                key, value = line.split(b":", 1)
                headers[key.decode("latin-1").strip().lower()] = value.decode("utf-8", "replace").strip()
        disposition = headers.get("content-disposition", "")
        name_match = re.search(r'name="([^"]*)"', disposition)
        if not name_match:
            continue
        name = name_match.group(1)
        filename_match = re.search(r'filename="([^"]*)"', disposition)
        if filename_match:
            files[name] = Upload(filename_match.group(1), headers.get("content-type", ""), content)
        else:
            form[name] = content.decode("utf-8", "replace")
    return form, files


# --------------------------------------------------------------------------
# Router + app
# --------------------------------------------------------------------------

Handler = Callable[[Request, "App"], Response]


class Router:
    def __init__(self) -> None:
        self._routes: list[tuple[str, re.Pattern, Handler]] = []

    def add(self, method: str, pattern: str, handler: Handler) -> None:
        self._routes.append((method.upper(), re.compile(f"^{pattern}$"), handler))

    def include(self, other: "Router") -> None:
        self._routes.extend(other._routes)

    def match(self, method: str, path: str) -> tuple[Handler, dict[str, str]] | None:
        allowed = False
        for route_method, regex, handler in self._routes:
            m = regex.match(path)
            if m:
                if route_method == method:
                    return handler, m.groupdict()
                allowed = True
        if allowed:
            raise HTTPError(405, "Method Not Allowed")
        return None


class App:
    """Holds configuration, the router and the rate limiter for one process."""

    def __init__(self, cfg, router: Router, gateway=None) -> None:
        from .gateways import build as build_gateway

        self.cfg = cfg
        self.router = router
        self.limiter = security.RateLimiter()
        self.db_path = str(cfg.db_path)
        self.gateway = gateway or build_gateway(cfg)

    @property
    def conn(self):
        from . import db

        return db.get_conn(self.db_path)

    # --------------------------------------------------------------- dispatch
    def dispatch(self, req: Request) -> Response:
        try:
            # Backup restore uploads a whole database; every other POST keeps
            # the small import/form cap.
            if req.path == "/admin/backup/restore":
                parse_form(req, max(self.cfg.max_upload_bytes,
                                    self.cfg.restore_max_upload_bytes))
            else:
                parse_form(req, self.cfg.max_upload_bytes)
            cfg = self.cfg
            req.client_ip, req.behind_proxy = security.client_ip(
                req.peer, req.header("x-forwarded-for"), cfg.trusted_proxies)
            fallback = cfg.public_base_url.split("://", 1)[0] or "http"
            req.secure = security.effective_scheme(
                req.peer, req.header("x-forwarded-proto"), cfg.trusted_proxies, fallback) == "https"

            if req.path.startswith("/static/"):
                return self._static(req.path)
            if req.path.startswith("/admin") and cfg.admin_allowed_cidrs:
                peer_ip = security.parse_ip(req.client_ip)
                if not security.in_cidrs(peer_ip, cfg.admin_allowed_cidrs):
                    log.warning("admin access denied for %s", req.client_ip)
                    return html(render_error(403, "دسترسی به پنل مدیریت از این شبکه مجاز نیست."), 403)

            match = self.router.match(req.method, req.path)
            if match is None:
                return html(render_error(404, "صفحه مورد نظر یافت نشد."), 404)
            handler, params = match
            req.params = params
            return handler(req, self, **params)
        except HTTPError as exc:
            resp = html(render_error(exc.status, exc.message or default_message(exc.status)), exc.status)
            if exc.retry_after:
                resp.headers.append(("Retry-After", str(int(exc.retry_after))))
            return resp
        except Redirect as exc:
            return redirect(exc.location, exc.status)
        except Exception:  # pragma: no cover - defensive
            log.error("unhandled error on %s %s\n%s", req.method, req.path, traceback.format_exc())
            return html(render_error(500, "خطای داخلی سرور. لطفاً دوباره تلاش کنید."), 500)

    def _static(self, path: str) -> Response:
        rel = path[len("/static/"):]
        target = (STATIC_DIR / rel).resolve()
        try:
            target.relative_to(STATIC_DIR.resolve())
        except ValueError:
            raise HTTPError(403, "forbidden")
        if not target.is_file():
            raise HTTPError(404, "not found")
        ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        if target.name.endswith(".woff2"):
            ctype = "font/woff2"
        elif target.name.endswith(".woff"):
            ctype = "font/woff"
        elif target.name.endswith(".ttf"):
            ctype = "font/ttf"
        return Response(body=target.read_bytes(), content_type=f"{ctype}; charset=utf-8" if ctype.startswith("text/") or ctype.endswith("javascript") or ctype == "image/svg+xml" else ctype,
                        headers=[("Cache-Control", "public, max-age=3600")])


def default_message(status: int) -> str:
    return {400: "درخواست نامعتبر است.", 403: "دسترسی مجاز نیست.",
            404: "یافت نشد.", 413: "حجم درخواست بیش از حد مجاز است.",
            429: "درخواست‌های بیش از حد. کمی بعد تلاش کنید."}.get(status, "")


def render_error(status: int, message: str) -> str:
    from .render import render

    return render("error.html", status=str(status), message=esc(message))


# --------------------------------------------------------------------------
# HTTP server
# --------------------------------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    server_version = "miniRadius"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:  # quieter access log
        log.info("%s - %s", self.address_string(), fmt % args)

    def _run(self) -> None:
        app: App = self.server.app  # type: ignore[attr-defined]
        length = 0
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._fail(400, "bad length")
            return
        if length < 0:
            self._fail(400, "bad length")
            return
        parsed_path = urlparse(self.path).path
        limit = app.cfg.max_upload_bytes
        if parsed_path == "/admin/backup/restore":
            limit = max(limit, app.cfg.restore_max_upload_bytes)
        if length > limit:
            self._fail(413, "request too large")
            return
        body = self.rfile.read(length) if length else b""
        parsed = urlparse(self.path)
        req = Request(
            method=self.command,
            path=parsed.path or "/",
            raw_query=parsed.query,
            headers={k.lower(): v for k, v in self.headers.items()},
            body=body,
            peer=self.client_address[0],
            cookies=parse_cookies(self.headers.get("Cookie", "")),
        )
        try:
            resp = app.dispatch(req)
        except Exception:
            log.error(traceback.format_exc())
            resp = html(render_error(500, "خطای داخلی سرور."), 500)
        self._send(resp)

    def _fail(self, status: int, message: str) -> None:
        self._send(html(render_error(status, message), status))

    def _send(self, resp: Response) -> None:
        stream = resp.stream_path
        body = b"" if self.command == "HEAD" else resp.body
        try:
            length = stream.stat().st_size if stream is not None else len(body)
            self.send_response(resp.status)
            self.send_header("Content-Type", resp.content_type)
            self.send_header("Content-Length", str(length))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "same-origin")
            self.send_header("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                "script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'",
            )
            if resp.content_type.startswith("text/html"):
                self.send_header("Cache-Control", "no-store")
            for key, value in resp.headers:
                self.send_header(key, value)
            for name, value, opts in resp.cookies:
                self.send_header("Set-Cookie", _cookie(name, value, opts))
            self.end_headers()
            if stream is not None and self.command != "HEAD":
                with open(stream, "rb") as fh:
                    shutil.copyfileobj(fh, self.wfile, 1024 * 1024)
            elif body:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    do_GET = _run
    do_POST = _run
    do_PUT = _run
    do_DELETE = _run
    do_HEAD = _run


def _cookie(name: str, value: str, opts: dict) -> str:
    parts = [f"{name}={value}", f"Path={opts.get('path', '/')}"]
    if opts.get("max_age") is not None:
        parts.append(f"Max-Age={int(opts['max_age'])}")
    if opts.get("expires"):
        parts.append(f"Expires={opts['expires']}")
    if opts.get("httponly", True):
        parts.append("HttpOnly")
    if opts.get("secure"):
        parts.append("Secure")
    parts.append(f"SameSite={opts.get('samesite', 'Lax')}")
    return "; ".join(parts)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], app: App):
        super().__init__(address, _Handler)
        self.app = app


def serve(app: App) -> None:
    server = Server((app.cfg.bind, app.cfg.port), app)
    log.info("miniRadius listening on %s:%s", app.cfg.bind, app.cfg.port)
    try:
        server.serve_forever()
    finally:
        server.server_close()
