"""Runtime configuration for miniRadius, loaded from environment variables.

Every value has a safe default so the container can boot with an almost empty
environment (useful for smoke tests), while production deployments override the
important ones through .env or docker-compose.yml.
"""

from __future__ import annotations

import ipaddress
import os
import secrets
import shutil
from dataclasses import dataclass, field
from pathlib import Path


def _raw(name: str, default: str = "") -> str:
    return (os.environ.get(name) or default).strip()


def _flag(name: str, default: bool = False) -> bool:
    value = _raw(name)
    if not value:
        return default
    return value.lower() in ("1", "true", "yes", "on")


def _number(name: str, default: int) -> int:
    raw = _raw(name, str(default))
    try:
        return int(raw)
    except ValueError:
        # Fail fast: a typo silently falling back to the default hid
        # misconfiguration (and for ADMIN_ALLOWED_CIDRS-style settings a
        # silent fallback can disable a security control entirely).
        raise ValueError(f"{name} must be an integer, got {raw!r}") from None


def _cidrs(name: str) -> tuple[ipaddress._BaseNetwork, ...]:
    value = _raw(name)
    if not value:
        return ()
    parsed = []
    for chunk in value.replace(";", ",").split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        try:
            parsed.append(ipaddress.ip_network(chunk, strict=False))
        except ValueError:
            raise ValueError(f"{name} has an invalid CIDR entry: {chunk!r}") from None
    return tuple(parsed)


@dataclass(slots=True)
class Config:
    data_dir: Path
    db_path: Path
    backup_dir: Path
    secret_key: bytes
    bind: str
    port: int
    public_base_url: str
    trusted_proxies: tuple
    admin_allowed_cidrs: tuple
    session_ttl: int
    admin_session_ttl: int
    login_limit: int
    login_window: int
    checkout_limit: int
    checkout_window: int
    radius_secret: str
    nas_client_cidr: str
    require_ma: bool
    nas_ip: str
    coa_port: int
    radclient_bin: str
    default_group: str
    default_rate_limit: str
    default_monthly_bytes: int
    cycle_days: int
    zarinpal_merchant: str
    zarinpal_sandbox: bool
    admin_bootstrap_user: str
    admin_bootstrap_password: str
    backup_interval: int
    prune_days: int
    archive_days: int
    worker_interval: int
    max_upload_bytes: int
    restore_max_upload_bytes: int
    xlsx_max_entries: int
    xlsx_max_decompressed: int
    xlsx_compression_ratio: int
    xlsx_max_rows: int
    xlsx_max_cols: int
    xlsx_max_cell_chars: int
    reauth_ttl: int
    emergency_seconds: int
    emergency_bytes: int
    emergency_rate_limit: str
    emergency_daily_limit: int
    default_password: str
    extras: dict = field(default_factory=dict)

    # ------------------------------------------------------------------ utils
    @property
    def db_url(self) -> str:
        return str(self.db_path)

    def public_host(self) -> str:
        return self.public_base_url.split("://", 1)[-1].split("/", 1)[0]

    def gateway_callback(self) -> str:
        return f"{self.public_base_url}/payment/callback"


def _load_secret(data_dir: Path) -> bytes:
    """Return a stable 32-byte key, creating it once with 0600 permissions."""
    env = _raw("SECRET_KEY")
    if env:
        key = env.encode("utf-8")
        if len(key) < 32:
            raise ValueError("SECRET_KEY must be at least 32 bytes")
        return key
    data_dir.mkdir(parents=True, exist_ok=True)
    key_file = data_dir / "secret.key"
    if key_file.exists():
        key = key_file.read_bytes().strip()
        if len(key) >= 32:
            return key
    key = secrets.token_hex(32).encode("ascii")
    key_file.write_bytes(key + b"\n")
    try:
        os.chmod(key_file, 0o600)
    except OSError:
        pass
    return key


# RADIUS_SECRET values that must never boot a server: well-known placeholders
# shipped in examples, plus anything below the minimum length. The entrypoint
# enforces the same rule for deployments that render FreeRADIUS config.
KNOWN_RADIUS_SECRETS = {
    "testing123", "change-me-to-a-long-random-string", "changeme",
    "secret", "password", "12345678",
}
RADIUS_SECRET_MIN_LENGTH = 16


def _radius_secret() -> str:
    secret = _raw("RADIUS_SECRET", "")
    if not secret:
        raise ValueError("RADIUS_SECRET is required (generate one: openssl rand -hex 24)")
    if secret in KNOWN_RADIUS_SECRETS or len(secret) < RADIUS_SECRET_MIN_LENGTH:
        raise ValueError(
            f"RADIUS_SECRET is a known placeholder or shorter than "
            f"{RADIUS_SECRET_MIN_LENGTH} characters; refusing to start")
    return secret


def _positive(name: str, value: int) -> int:
    if value <= 0:
        raise ValueError(f"{name} must be positive, got {value}")
    return value


def load() -> Config:
    data_dir = Path(_raw("DATA_DIR", "/data"))
    db_path = Path(_raw("DB_PATH", str(data_dir / "radius.db")))
    public = _raw("PUBLIC_BASE_URL", "http://localhost:8080").rstrip("/")

    radclient = _raw("RADCLIENT_BIN")
    if not radclient:
        radclient = shutil.which("radclient") or "/usr/bin/radclient"

    return Config(
        data_dir=data_dir,
        db_path=db_path,
        backup_dir=Path(_raw("BACKUP_DIR", str(data_dir / "backups"))),
        secret_key=_load_secret(data_dir),
        bind=_raw("BIND", "0.0.0.0"),
        port=_number("PORT", 8080),
        public_base_url=public,
        trusted_proxies=_cidrs("TRUSTED_PROXIES"),
        admin_allowed_cidrs=_cidrs("ADMIN_ALLOWED_CIDRS"),
        session_ttl=_number("SESSION_TTL", 8 * 3600),
        admin_session_ttl=_number("ADMIN_SESSION_TTL", 2 * 3600),
        login_limit=_positive("LOGIN_RATE_LIMIT", _number("LOGIN_RATE_LIMIT", 8)),
        login_window=_positive("LOGIN_RATE_WINDOW", _number("LOGIN_RATE_WINDOW", 300)),
        checkout_limit=_positive("CHECKOUT_RATE_LIMIT", _number("CHECKOUT_RATE_LIMIT", 10)),
        checkout_window=_positive("CHECKOUT_RATE_WINDOW", _number("CHECKOUT_RATE_WINDOW", 600)),
        radius_secret=_radius_secret(),
        nas_client_cidr=_raw("NAS_CLIENT_CIDR", ""),
        require_ma=_flag("RADIUS_REQUIRE_MA", False),
        nas_ip=_raw("MIKROTIK_IP", "127.0.0.1"),
        coa_port=_number("COA_PORT", 3799),
        radclient_bin=radclient,
        default_group=_raw("DEFAULT_GROUP", "default"),
        default_rate_limit=_raw("DEFAULT_RATE_LIMIT", "5M/5M"),
        default_monthly_bytes=_number("DEFAULT_MONTHLY_GB", 30) * 1024**3,
        cycle_days=_number("DEFAULT_CYCLE_DAYS", 30),
        zarinpal_merchant=_raw("ZARINPAL_MERCHANT", ""),
        zarinpal_sandbox=_flag("ZARINPAL_SANDBOX", True),
        admin_bootstrap_user=_raw("ADMIN_BOOTSTRAP_USER", "admin"),
        admin_bootstrap_password=_raw("ADMIN_BOOTSTRAP_PASSWORD", ""),
        backup_interval=_number("BACKUP_INTERVAL", 24 * 3600),
        prune_days=_number("PRUNE_DAYS", 30),
        archive_days=_number("ARCHIVE_DAYS", 120),
        # Enforcement cadence is deliberately bounded to 30-60 seconds.
        worker_interval=min(60, max(30, _number("WORKER_INTERVAL", 30))),
        max_upload_bytes=_number("MAX_UPLOAD_MB", 2) * 1024**2,
        # Backup restore gets its own, much larger cap: a real radius.db
        # outgrows the 2 MB import limit within weeks, and restore must work
        # exactly when an operator needs it most.
        restore_max_upload_bytes=max(1024**2, _number("RESTORE_MAX_UPLOAD_MB", 512) * 1024**2),
        xlsx_max_entries=_number("XLSX_MAX_ENTRIES", 200),
        xlsx_max_decompressed=_number("XLSX_MAX_DECOMPRESSED_MB", 32) * 1024**2,
        xlsx_compression_ratio=_number("XLSX_MAX_COMPRESSION_RATIO", 100),
        xlsx_max_rows=_number("XLSX_MAX_ROWS", 5000),
        xlsx_max_cols=_number("XLSX_MAX_COLS", 30),
        xlsx_max_cell_chars=_number("XLSX_MAX_CELL_CHARS", 200),
        reauth_ttl=_number("ADMIN_REAUTH_TTL", 300),
        emergency_seconds=min(300, max(1, _number("EMERGENCY_SECONDS", 300))),
        emergency_bytes=max(0, _number("EMERGENCY_BYTES", 25 * 1024**2)),
        emergency_rate_limit=_raw("EMERGENCY_RATE_LIMIT", "1M/1M"),
        emergency_daily_limit=max(0, _number("EMERGENCY_DAILY_LIMIT", 2)),
        default_password=_raw("DEFAULT_USER_PASSWORD", ""),
    )
