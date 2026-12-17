"""Runtime configuration.

Everything comes from environment variables so that no secret or deployment
detail is ever hardcoded. See ``.env.example`` for the full list.
"""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int, minimum: int, maximum: int) -> int:
    """Read an int env var and clamp it so a typo cannot disable a safeguard."""
    try:
        value = int(os.environ.get(name, default))
    except ValueError:
        value = default
    return max(minimum, min(maximum, value))


@dataclass
class Config:
    # If no key is supplied we generate a random one per process. Sessions then
    # reset on restart, which is acceptable for a local tool and avoids ever
    # shipping a default key.
    secret_key: str = field(default_factory=lambda: os.environ.get("PHISHGUARD_SECRET_KEY") or secrets.token_hex(32))
    host: str = field(default_factory=lambda: os.environ.get("PHISHGUARD_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: _int("PHISHGUARD_PORT", 5000, 1, 65535))
    debug: bool = field(default_factory=lambda: _bool("PHISHGUARD_DEBUG", False))
    db_path: Path = field(
        default_factory=lambda: Path(os.environ.get("PHISHGUARD_DB_PATH", str(PROJECT_ROOT / "instance" / "phishguard.db")))
    )
    samples_path: Path = field(
        default_factory=lambda: Path(os.environ.get("PHISHGUARD_SAMPLES_PATH", str(PROJECT_ROOT / "data" / "samples" / "samples.json")))
    )
    web_dir: Path = field(
        default_factory=lambda: Path(os.environ.get("PHISHGUARD_WEB_DIR", str(PROJECT_ROOT / "web")))
    )
    max_history: int = field(default_factory=lambda: _int("PHISHGUARD_MAX_HISTORY", 200, 10, 5000))
    rate_limit_per_minute: int = field(default_factory=lambda: _int("PHISHGUARD_RATE_LIMIT", 60, 1, 10000))
    store_email_subject: bool = field(default_factory=lambda: _bool("PHISHGUARD_STORE_SUBJECT", True))
    secure_cookies: bool = field(default_factory=lambda: _bool("PHISHGUARD_SECURE_COOKIES", False))
    log_level: str = field(default_factory=lambda: os.environ.get("PHISHGUARD_LOG_LEVEL", "INFO").upper())
    # Number of trusted reverse-proxy hops in front of this app.
    # When > 0, the real client IP is read from X-Forwarded-For (rightmost N entries
    # are stripped as proxy hops; the entry before them is taken as the client IP).
    # Leave at 0 (the default) for direct / local deployments; set to 1 behind a
    # single nginx/Caddy/load-balancer that you control.  Never set higher than the
    # actual number of trusted proxies you operate.
    trusted_proxy_count: int = field(default_factory=lambda: _int("PHISHGUARD_TRUSTED_PROXIES", 0, 0, 10))
