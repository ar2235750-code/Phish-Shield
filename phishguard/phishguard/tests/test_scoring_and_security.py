import time
from collections import deque

import pytest

from phishguard.scoring import Indicator, build_result, classify
from phishguard.security import RateLimiter, ValidationError, clean_text, csrf_valid, defang


@pytest.mark.parametrize("score,level", [(0, "low"), (29, "low"), (30, "medium"), (59, "medium"), (60, "high"), (100, "high")])
def test_classification_boundaries(score, level):
    assert classify(score) == level


def test_score_capped_at_100():
    r = build_result("url", [Indicator("a", "A", "d", "high", 80), Indicator("b", "B", "d", "high", 80)])
    assert r["risk_score"] == 100 and "capped" in r["summary"]


def test_empty_indicators_is_zero():
    r = build_result("email", [])
    assert r["risk_score"] == 0 and r["risk_level"] == "low"


def test_indicators_sorted_by_points():
    r = build_result("url", [Indicator("a", "A", "d", "low", 5), Indicator("b", "B", "d", "high", 30)])
    assert r["indicators"][0]["id"] == "b"


def test_clean_text_rules():
    assert clean_text("  hi\x00 ", "f", 10) == "hi"
    with pytest.raises(ValidationError):
        clean_text(123, "f", 10)
    with pytest.raises(ValidationError):
        clean_text("x" * 11, "f", 10)
    with pytest.raises(ValidationError):
        clean_text("  ", "f", 10)
    assert clean_text(None, "f", 10, required=False) == ""


def test_defang():
    assert defang("http://evil.com/a") == "hxxp://evil[.]com/a"


def test_csrf_compare():
    assert csrf_valid("abc", "abc")
    assert not csrf_valid("abc", "abd") and not csrf_valid(None, "abc") and not csrf_valid("abc", None)


def test_rate_limiter_blocks_after_limit():
    rl = RateLimiter(2)
    assert rl.check("ip")[0] and rl.check("ip")[0]
    allowed, retry = rl.check("ip")
    assert not allowed and retry >= 1
    assert rl.check("other")[0]


def test_rate_limiter_evicts_stale_keys():
    """Expired entries must be pruned from the dict, not just from the deque."""
    rl = RateLimiter(limit_per_minute=100, window_seconds=1)
    rl.check("old-ip")
    # Replace the deque with timestamps that are already expired (2 s ago).
    with rl._lock:
        stale = time.monotonic() - 2
        rl._hits["old-ip"] = deque([stale])
    # Next check drains the deque and should evict the key from the dict.
    rl.check("old-ip")
    assert "old-ip" not in rl._hits
