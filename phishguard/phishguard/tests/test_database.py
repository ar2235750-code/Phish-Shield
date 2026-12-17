import pytest
import sqlite3

from phishguard.database import ScanRepository

IND = [{"title": "T", "detail": "D", "severity": "high", "points": 10, "id": "x"}]


def make(tmp_path, **kw):
    repo = ScanRepository(tmp_path / "t.db", **kw)
    repo.init_db()
    return repo


def test_add_list_get_clear(tmp_path):
    repo = make(tmp_path)
    sid = repo.add_scan("url", "hxxp://a[.]com", 10, "low", IND)
    assert repo.get_scan(sid)["explanations"][0]["title"] == "T"
    assert len(repo.list_scans()) == 1
    assert repo.stats()["low"] == 1 and repo.stats()["total"] == 1
    assert repo.clear() == 1 and repo.list_scans() == []


def test_retention_limit(tmp_path):
    repo = make(tmp_path, max_rows=10)
    for i in range(15):
        repo.add_scan("url", f"t{i}", 1, "low", IND)
    assert len(repo.list_scans(100)) == 10


def test_sql_injection_payload_stored_as_plain_text(tmp_path):
    repo = make(tmp_path)
    evil = "x'); DROP TABLE scans;--"
    repo.add_scan("url", evil, 1, "low", IND)
    assert repo.list_scans()[0]["target"] == evil
    assert sqlite3.connect(repo.db_path).execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 1


def test_check_constraints_reject_bad_values(tmp_path):
    repo = make(tmp_path)
    try:
        repo.add_scan("url", "t", 500, "low", IND)
    except sqlite3.IntegrityError:
        return
    raise AssertionError("score out of range should be rejected")


def test_add_scan_validates_scan_type_and_level(tmp_path):
    """Python-layer guards fire before hitting the DB, giving a clear ValueError."""
    repo = make(tmp_path)
    with pytest.raises(ValueError, match="scan_type"):
        repo.add_scan("unknown_type", "t", 1, "low", IND)
    with pytest.raises(ValueError, match="risk level"):
        repo.add_scan("url", "t", 1, "critical", IND)


def test_stats_uses_consistent_connection(tmp_path):
    """stats() must see rows written in the same process."""
    repo = make(tmp_path)
    repo.add_scan("url", "t1", 10, "low", IND)
    repo.add_scan("url", "t2", 50, "medium", IND)
    s = repo.stats()
    assert s["low"] == 1 and s["medium"] == 1 and s["total"] == 2
