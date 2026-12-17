"""Vercel serverless entry point for PhishGuard.

Vercel invokes this module and expects a WSGI callable named ``app``.

Path notes
----------
On Vercel the working tree is mounted at /var/task/.  __file__ is
/var/task/api/index.py, so the project root is one directory up.

Database
--------
Vercel's filesystem is read-only except for /tmp.  We redirect the
SQLite history file there via PHISHGUARD_DB_PATH.  History therefore
resets whenever the serverless function cold-starts (typically every
few minutes of inactivity), which is acceptable for a stateless
analysis tool.  Set PHISHGUARD_DB_PATH to a persistent external store
(e.g. a mounted volume or Vercel KV) if you need durable history.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

# ------------------------------------------------------------------ paths
# /var/task/api/index.py  →  parents[0] = api/  →  parents[1] = /var/task/
_HERE = Path(__file__).resolve()
_ROOT = _HERE.parent.parent          # project root: contains src/, web/, data/
_SRC  = _ROOT / "src"

# Put the src/ layout on the path so `import phishguard` works without
# a full `pip install -e .` (Vercel does `pip install .` via pyproject.toml,
# but this guard makes local testing with `vercel dev` work too).
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

# ------------------------------------------------------------------ env defaults
# Redirect writable paths to /tmp (the only writable location on Vercel).
# These are only set when the env var is absent so a developer can override
# them locally without touching this file.
os.environ.setdefault("PHISHGUARD_DB_PATH",      "/tmp/phishguard.db")
os.environ.setdefault("PHISHGUARD_SAMPLES_PATH", str(_ROOT / "data" / "samples" / "samples.json"))
os.environ.setdefault("PHISHGUARD_WEB_DIR",      str(_ROOT / "web"))

# HTTPS is always true on Vercel (all traffic is TLS-terminated).
os.environ.setdefault("PHISHGUARD_SECURE_COOKIES", "true")

# Trust exactly one proxy hop (Vercel's edge network) so the rate limiter
# keys on the real visitor IP from X-Forwarded-For.
os.environ.setdefault("PHISHGUARD_TRUSTED_PROXIES", "1")

# ------------------------------------------------------------------ app
from phishguard.app import create_app      # noqa: E402
from phishguard.config import Config       # noqa: E402

app = create_app(Config())
