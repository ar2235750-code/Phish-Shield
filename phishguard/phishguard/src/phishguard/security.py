"""Input validation, output defanging, CSRF and rate limiting helpers."""
from __future__ import annotations

import hmac
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from typing import Any

# Control characters other than tab, newline and carriage return.
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class ValidationError(ValueError):
    """Raised for any invalid user input. The message is safe to show to users."""


def clean_text(value: Any, field_name: str, max_len: int, *, required: bool = True) -> str:
    """Validate a user-supplied string.

    We reject (not silently fix) wrong types and oversized input so that the
    caller always knows what was analysed. Control characters are stripped
    because they are never legitimate in these fields and are a common trick to
    smuggle content past filters or break logs.
    """
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValidationError(f"'{field_name}' must be text.")
    value = _CONTROL_CHARS.sub("", value).strip()
    if required and not value:
        raise ValidationError(f"'{field_name}' is required.")
    if len(value) > max_len:
        raise ValidationError(f"'{field_name}' is too long (maximum {max_len} characters).")
    return value


def defang(url: str, max_len: int = 120) -> str:
    """Make a URL non-clickable so it is safe to display or log."""
    out = re.sub(r"^http", "hxxp", url, flags=re.IGNORECASE)
    out = out.replace(".", "[.]")
    return out if len(out) <= max_len else out[: max_len - 1] + "…"


# ---------------------------------------------------------------- CSRF
def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def csrf_valid(expected: str | None, supplied: str | None) -> bool:
    """Constant-time comparison so token guessing cannot use timing."""
    if not expected or not supplied:
        return False
    return hmac.compare_digest(expected.encode(), supplied.encode())


# ---------------------------------------------------------------- Rate limit
class RateLimiter:
    """Small in-memory sliding-window limiter (per client key).

    Good enough for a single-process local tool. For multiple workers, move
    this to a shared store such as Redis.
    """

    def __init__(self, limit_per_minute: int, window_seconds: int = 60) -> None:
        self.limit = limit_per_minute
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            # Evict timestamps that have aged out of the window.
            while hits and now - hits[0] > self.window:
                hits.popleft()
            # Once the deque is empty the key is dead weight; remove it so the
            # dict does not grow without bound when many unique IPs are seen.
            if not hits and key in self._hits:
                del self._hits[key]
                hits = self._hits[key]  # re-create via defaultdict for the append below
            if len(hits) >= self.limit:
                return False, max(1, int(self.window - (now - hits[0])) + 1)
            hits.append(now)
            return True, 0
