"""Regression suite over the demo dataset, plus a check that the engine is independent of Ollama."""
import json
from pathlib import Path

import pytest

from phishguard.email_detector import analyze_email
from phishguard.url_detector import analyze_url

ROOT = Path(__file__).resolve().parents[1]
DATA = json.loads((ROOT / "data" / "samples" / "samples.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("s", DATA["urls"], ids=lambda s: s["id"])
def test_url_samples_match_expected_level(s):
    assert analyze_url(s["url"])["risk_level"] == s["expected"]


@pytest.mark.parametrize("s", DATA["emails"], ids=lambda s: s["id"])
def test_email_samples_match_expected_level(s):
    assert analyze_email(s["subject"], s["body"])["risk_level"] == s["expected"]


def test_detection_engine_does_not_depend_on_ollama_or_network_clients():
    banned = ("ollama", "import requests", "urllib.request", "http.client", "import socket", "httpx")
    for path in (ROOT / "src" / "phishguard").glob("*.py"):
        text = path.read_text(encoding="utf-8").lower()
        for word in banned:
            assert word not in text, f"{path.name} must not use {word}"
