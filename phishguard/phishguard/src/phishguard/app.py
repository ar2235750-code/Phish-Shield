"""Flask application factory: routes, security middleware and error handling."""
from __future__ import annotations

import json
import logging
import sys
import time
import uuid
from typing import Any

from flask import Flask, g, jsonify, render_template, request, session

from . import __version__
from .config import Config
from .database import ScanRepository
from .email_detector import MAX_BODY, MAX_SUBJECT, analyze_email
from .security import RateLimiter, ValidationError, clean_text, csrf_valid, new_csrf_token
from .url_detector import MAX_URL_LENGTH, InvalidURLError, analyze_url

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}


class JsonFormatter(logging.Formatter):
    """One JSON object per line: easy to ship to a SIEM or grep."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {"ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"), "level": record.levelname,
                   "event": record.getMessage()}
        payload.update(getattr(record, "fields", {}))
        return json.dumps(payload)


def _make_logger(level: str) -> logging.Logger:
    logger = logging.getLogger("phishguard")
    logger.setLevel(level)
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(JsonFormatter())
        logger.addHandler(handler)
    logger.propagate = False
    return logger


def _error(code: str, message: str, status: int, **headers: str):
    response = jsonify({"error": {"code": code, "message": message}})
    response.status_code = status
    for key, value in headers.items():
        response.headers[key.replace("_", "-")] = value
    return response


def _client_ip(trusted_proxies: int) -> str:
    """Return the best-guess real client IP.

    When *trusted_proxies* > 0, trust the rightmost N entries in
    X-Forwarded-For (added by our own proxies) and return the entry just
    before them.  With the default of 0, return ``request.remote_addr``
    directly — safe for direct and local deployments.
    """
    if trusted_proxies <= 0:
        return request.remote_addr or "unknown"
    xff = request.headers.get("X-Forwarded-For", "")
    addrs = [a.strip() for a in xff.split(",") if a.strip()]
    # Drop the rightmost N entries (our proxy hops); the one before them is
    # the client.  Fall back to remote_addr if the header is absent/short.
    idx = len(addrs) - trusted_proxies - 1
    if idx >= 0:
        return addrs[idx]
    return request.remote_addr or "unknown"


def create_app(config: Config | None = None) -> Flask:
    cfg = config or Config()
    app = Flask(__name__, template_folder=str(cfg.web_dir / "templates"),
                static_folder=str(cfg.web_dir / "static"), static_url_path="/static")
    app.config.update(
        SECRET_KEY=cfg.secret_key,
        MAX_CONTENT_LENGTH=64 * 1024,           # reject oversized bodies before parsing
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",       # second layer of CSRF defence
        SESSION_COOKIE_SECURE=cfg.secure_cookies,
        # JSON_SORT_KEYS was removed in Flask 3.x; key ordering is controlled
        # via the JSON provider.  The option is intentionally omitted here.
    )
    log = _make_logger(cfg.log_level)
    repo = ScanRepository(cfg.db_path, cfg.max_history)
    repo.init_db()
    limiter = RateLimiter(cfg.rate_limit_per_minute)

    def event(name: str, **fields: Any) -> None:
        log.info(name, extra={"fields": {"request_id": getattr(g, "request_id", "-"), **fields}})

    # ------------------------------------------------------------ middleware
    @app.before_request
    def guard() -> Any:
        g.request_id = uuid.uuid4().hex[:12]
        g.started = time.perf_counter()
        if not request.path.startswith("/api/"):
            return None
        if request.method in STATE_CHANGING:
            if not csrf_valid(session.get("csrf"), request.headers.get("X-CSRF-Token")):
                event("csrf_rejected", path=request.path)
                return _error("csrf_failed", "Missing or invalid CSRF token. Reload the page and try again.", 403)
        if request.method == "POST" and request.path.startswith("/api/scan/"):
            allowed, retry = limiter.check(_client_ip(cfg.trusted_proxy_count))
            if not allowed:
                event("rate_limited", path=request.path)
                return _error("rate_limited", "Too many scans. Wait a moment and try again.", 429, Retry_After=str(retry))
        return None

    @app.after_request
    def secure_headers(response):
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.path.startswith("/api/") or request.path == "/":
            response.headers["Cache-Control"] = "no-store"
        # Emit HSTS only when the operator has explicitly declared HTTPS by
        # setting PHISHGUARD_SECURE_COOKIES=true.  Sending HSTS over plain HTTP
        # would break direct localhost usage.
        if cfg.secure_cookies:
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        return response

    # ------------------------------------------------------------ helpers
    def json_body() -> dict[str, Any]:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise ValidationError("Send a JSON object with Content-Type: application/json.")
        return data

    def token() -> str:
        if "csrf" not in session:
            session["csrf"] = new_csrf_token()
        return session["csrf"]

    def stored_target(scan_type: str, result: dict[str, Any]) -> str:
        if scan_type == "email":
            if cfg.store_email_subject:
                return f"Email: {result['target']}"
            return "Email scan (subject not stored)"
        return result["target"]

    # ------------------------------------------------------------ pages / meta
    @app.get("/")
    def index():
        return render_template("index.html", csrf_token=token(), version=__version__,
                               max_url=MAX_URL_LENGTH, max_subject=MAX_SUBJECT, max_body=MAX_BODY)

    @app.get("/api/health")
    def health():
        return jsonify({"status": "ok", "version": __version__})

    @app.get("/api/csrf")
    def csrf():
        return jsonify({"csrf_token": token()})

    @app.get("/api/samples")
    def samples():
        try:
            return jsonify(json.loads(cfg.samples_path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            return jsonify({"urls": [], "emails": []})

    # ------------------------------------------------------------ scanning
    @app.post("/api/scan/url")
    def scan_url():
        data = json_body()
        url = clean_text(data.get("url"), "url", MAX_URL_LENGTH)
        result = analyze_url(url)
        result["scan_id"] = repo.add_scan("url", stored_target("url", result), result["risk_score"],
                                          result["risk_level"], result["indicators"])
        event("scan_completed", scan_type="url", score=result["risk_score"], level=result["risk_level"])
        return jsonify(result)

    @app.post("/api/scan/email")
    def scan_email():
        data = json_body()
        subject = clean_text(data.get("subject"), "subject", MAX_SUBJECT, required=False)
        body = clean_text(data.get("body"), "body", MAX_BODY, required=False)
        if not subject and not body:
            raise ValidationError("Enter an email subject, a body, or both.")
        result = analyze_email(subject, body)
        result["scan_id"] = repo.add_scan("email", stored_target("email", result), result["risk_score"],
                                          result["risk_level"], result["indicators"])
        event("scan_completed", scan_type="email", score=result["risk_score"], level=result["risk_level"],
              links=len(result["links"]))
        return jsonify(result)

    # ------------------------------------------------------------ history
    @app.get("/api/history")
    def history():
        raw = request.args.get("limit", "50")
        try:
            limit = int(raw)
        except ValueError:
            raise ValidationError("'limit' must be an integer.") from None
        if not (1 <= limit <= cfg.max_history):
            raise ValidationError(f"'limit' must be between 1 and {cfg.max_history}.")
        return jsonify({"scans": repo.list_scans(limit), "stats": repo.stats()})

    @app.delete("/api/history")
    def clear_history():
        deleted = repo.clear()
        event("history_cleared", deleted=deleted)
        return jsonify({"deleted": deleted})

    # ------------------------------------------------------------ errors
    @app.errorhandler(ValidationError)
    @app.errorhandler(InvalidURLError)
    def bad_input(exc):
        return _error("validation_error", str(exc), 400)

    @app.errorhandler(404)
    def not_found(_):
        return _error("not_found", "Resource not found.", 404)

    @app.errorhandler(405)
    def bad_method(_):
        return _error("method_not_allowed", "Method not allowed.", 405)

    @app.errorhandler(413)
    def too_large(_):
        return _error("payload_too_large", "Request is too large (limit 64 KB).", 413)

    @app.errorhandler(Exception)
    def unexpected(exc):
        # Log details server-side only; never leak stack traces to the client.
        log.exception("unhandled_error", extra={"fields": {"request_id": getattr(g, "request_id", "-")}})
        return _error("internal_error", "Something went wrong. Please try again.", 500)

    return app
