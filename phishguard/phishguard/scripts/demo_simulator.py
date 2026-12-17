#!/usr/bin/env python3
"""Replay the synthetic sample dataset against a running PhishGuard server.

Usage:
    python scripts/demo_simulator.py                 # replay everything, 2s apart
    python scripts/demo_simulator.py --only high     # only high-risk samples
    python scripts/demo_simulator.py --reset         # clear history first
    python scripts/demo_simulator.py --delay 0.5 --base-url http://127.0.0.1:5000

Keep the dashboard open on the History tab: each scan appears as it is made.
Uses only the standard library and only talks to the PhishGuard server you name.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.parse import urlsplit

SAMPLES = Path(__file__).resolve().parents[1] / "data" / "samples" / "samples.json"
COLORS = {"low": "\033[32m", "medium": "\033[33m", "high": "\033[31m", "end": "\033[0m"}


class Client:
    def __init__(self, base_url: str) -> None:
        if urlsplit(base_url).scheme not in ("http", "https"):
            raise SystemExit("--base-url must start with http:// or https://")
        self.base = base_url.rstrip("/")
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))
        self.token = self.call("GET", "/api/csrf")["csrf_token"]

    def call(self, method: str, path: str, payload: dict | None = None) -> dict:
        headers = {"Content-Type": "application/json"}
        if getattr(self, "token", None):
            headers["X-CSRF-Token"] = self.token
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)  # noqa: S310
        try:
            with self.opener.open(req, timeout=10) as resp:  # noqa: S310
                return json.load(resp)
        except urllib.error.HTTPError as exc:
            raise SystemExit(f"Server returned {exc.code}: {exc.read().decode()[:200]}") from exc
        except urllib.error.URLError as exc:
            raise SystemExit(f"Cannot reach {self.base}. Is the server running? ({exc.reason})") from exc


def show(kind: str, label: str, result: dict) -> None:
    level = result["risk_level"]
    top = ", ".join(i["title"] for i in result["indicators"] if i["points"] > 0)[:90]
    print(f"{COLORS[level]}[{result['risk_label']:<11} {result['risk_score']:>3}]{COLORS['end']} {kind:<5} {label}\n"
          f"      {top or 'no indicators'}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base-url", default="http://127.0.0.1:5000")
    ap.add_argument("--delay", type=float, default=2.0, help="seconds between scans")
    ap.add_argument("--only", choices=["low", "medium", "high"], help="replay only samples expected at this level")
    ap.add_argument("--reset", action="store_true", help="clear scan history first")
    args = ap.parse_args()

    data = json.loads(SAMPLES.read_text(encoding="utf-8"))
    client = Client(args.base_url)
    if args.reset:
        print(f"Cleared {client.call('DELETE', '/api/history')['deleted']} previous scan(s).\n")

    jobs = [("url", s["label"], "/api/scan/url", {"url": s["url"]}, s["expected"]) for s in data["urls"]]
    jobs += [("email", s["label"], "/api/scan/email", {"subject": s["subject"], "body": s["body"]}, s["expected"])
             for s in data["emails"]]
    if args.only:
        jobs = [j for j in jobs if j[4] == args.only]

    mismatches = 0
    for i, (kind, label, path, payload, expected) in enumerate(jobs):
        result = client.call("POST", path, payload)
        show(kind, label, result)
        mismatches += result["risk_level"] != expected
        if i < len(jobs) - 1:
            time.sleep(max(0.0, args.delay))
    print(f"\nReplayed {len(jobs)} scan(s); {mismatches} differed from the expected level.")
    sys.exit(1 if mismatches else 0)


if __name__ == "__main__":
    main()
