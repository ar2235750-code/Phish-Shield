#!/usr/bin/env python3
"""Development-time AI code review using a local Ollama model (IBM Granite).

This tool is OPTIONAL and is never imported by the application. The phishing
engine works without Ollama. Source code is sent only to the Ollama server you
name, which must be on this machine unless you pass --allow-remote.

Usage:
    ollama pull granite4.2            # confirm the exact tag with: ollama list
    python scripts/ai_review.py
    python scripts/ai_review.py --model granite4:tiny-h --files src/phishguard/security.py

Output: docs/AI_REVIEW_REPORT.md (appends a dated section per run).
"""
from __future__ import annotations

import argparse
import json
import os
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "docs" / "AI_REVIEW_REPORT.md"
DEFAULT_FILES = ["url_detector.py", "email_detector.py", "scoring.py", "security.py", "database.py", "app.py"]
MAX_CHARS = 12000
PROMPT = """You are a senior application security reviewer. Review this Python module from a phishing detector.
Return a short Markdown list with these headings: Security issues, Bugs or edge cases, Code quality.
Quote the line or function for each finding, rank by severity, and say 'none found' if a heading has nothing.
Do not invent problems. File: {name}

```python
{code}
```"""


def is_local(url: str) -> bool:
    return (urlsplit(url).hostname or "") in {"localhost", "127.0.0.1", "::1"}


def ask(host: str, model: str, prompt: str) -> str:
    body = json.dumps({"model": model, "prompt": prompt, "stream": False, "options": {"temperature": 0.1}}).encode()
    req = urllib.request.Request(host.rstrip("/") + "/api/generate", data=body,  # noqa: S310
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=300) as resp:  # noqa: S310
        return json.load(resp).get("response", "").strip()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", default=os.environ.get("OLLAMA_MODEL", "granite4.2"))
    ap.add_argument("--host", default=os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434"))
    ap.add_argument("--files", nargs="*", help="paths to review (default: core modules)")
    ap.add_argument("--allow-remote", action="store_true", help="permit a non-local Ollama host")
    args = ap.parse_args()

    if not is_local(args.host) and not args.allow_remote:
        raise SystemExit("Refusing to send source code to a non-local host. Use --allow-remote if you really mean it.")

    paths = [Path(f) for f in args.files] if args.files else [ROOT / "src" / "phishguard" / f for f in DEFAULT_FILES]
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    sections = [f"\n## Review run: {stamp} (model `{args.model}`)\n",
                "> AI output is advisory. A human must verify each finding before changing code.\n"]
    for path in paths:
        try:
            code = path.read_text(encoding="utf-8")[:MAX_CHARS]
            answer = ask(args.host, args.model, PROMPT.format(name=path.name, code=code))
        except (OSError, urllib.error.URLError, TimeoutError) as exc:
            raise SystemExit(f"Could not review {path}: {exc}\nIs Ollama running ('ollama serve') and the model pulled?") from exc
        print(f"Reviewed {path.name}")
        sections.append(f"\n### {path.name}\n\n{answer}\n\n**Human triage:** _pending_\n")

    REPORT.parent.mkdir(exist_ok=True)
    with REPORT.open("a", encoding="utf-8") as fh:
        fh.write("".join(sections))
    print(f"Report appended to {REPORT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
