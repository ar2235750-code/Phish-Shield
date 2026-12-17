from phishguard.app import create_app
from phishguard.config import Config


def test_health(client):
    assert client.get("/api/health").get_json()["status"] == "ok"


def test_index_renders_with_security_headers(client):
    r = client.get("/")
    assert r.status_code == 200 and b"PhishGuard" in r.data
    assert "script-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"


def test_url_scan_end_to_end_and_history(post, client):
    r = post("/api/scan/url", {"url": "http://192.168.1.5/login"})
    assert r.status_code == 200
    body = r.get_json()
    assert body["risk_level"] == "high" and body["scan_id"] >= 1
    hist = client.get("/api/history").get_json()
    assert hist["stats"]["high"] == 1 and hist["scans"][0]["target"].startswith("hxxp://")


def test_email_scan_end_to_end_and_body_not_stored(post, client):
    secret = "my-very-secret-body-text-12345"
    r = post("/api/scan/email", {"subject": "Hello", "body": f"Please enter your password. {secret}"})
    assert r.status_code == 200 and r.get_json()["type"] == "email"
    dump = str(client.get("/api/history").get_json())
    assert secret not in dump and "Please enter your password" not in dump


def test_subject_storage_can_be_disabled(tmp_path):
    cfg = Config(secret_key="k", db_path=tmp_path / "x.db", store_email_subject=False, rate_limit_per_minute=100)
    c = create_app(cfg).test_client()
    t = c.get("/api/csrf").get_json()["csrf_token"]
    c.post("/api/scan/email", json={"subject": "Private subject", "body": "hi"}, headers={"X-CSRF-Token": t})
    assert "Private subject" not in str(c.get("/api/history").get_json())


def test_csrf_required_for_post_and_delete(client):
    assert client.post("/api/scan/url", json={"url": "https://a.com"}).status_code == 403
    client.get("/api/csrf")
    assert client.post("/api/scan/url", json={"url": "https://a.com"}, headers={"X-CSRF-Token": "wrong"}).status_code == 403
    assert client.delete("/api/history").status_code == 403


def test_clear_history(post, client, token):
    post("/api/scan/url", {"url": "https://example.com"})
    r = client.delete("/api/history", headers={"X-CSRF-Token": token})
    assert r.status_code == 200 and r.get_json()["deleted"] == 1
    assert client.get("/api/history").get_json()["scans"] == []


def test_validation_errors_return_400_json(post):
    for payload in ({}, {"url": ""}, {"url": "javascript:alert(1)"}, {"url": 5}, {"url": "example.com"}):
        r = post("/api/scan/url", payload)
        assert r.status_code == 400 and r.get_json()["error"]["code"] == "validation_error"
    assert post("/api/scan/email", {"subject": "", "body": ""}).status_code == 400
    assert post("/api/scan/email", {"body": "x" * 20001}).status_code == 400


def test_non_json_and_oversized_bodies(client, token):
    h = {"X-CSRF-Token": token}
    assert client.post("/api/scan/url", data="url=https://a.com", headers=h).status_code == 400
    assert client.post("/api/scan/url", data="x" * 70000, headers={**h, "Content-Type": "application/json"}).status_code == 413


def test_unknown_route_and_method(client):
    assert client.get("/api/nope").status_code == 404
    assert client.put("/api/scan/url").status_code in (403, 405)


def test_xss_payload_is_returned_as_data_not_markup(post):
    r = post("/api/scan/email", {"subject": "<img src=x onerror=alert(1)>", "body": "<script>alert(1)</script>"})
    assert r.status_code == 200 and r.mimetype == "application/json"


def test_rate_limit_returns_429(tmp_path):
    cfg = Config(secret_key="k", db_path=tmp_path / "r.db", rate_limit_per_minute=2)
    c = create_app(cfg).test_client()
    t = c.get("/api/csrf").get_json()["csrf_token"]
    codes = [c.post("/api/scan/url", json={"url": "https://a.com"}, headers={"X-CSRF-Token": t}).status_code for _ in range(4)]
    assert codes[:2] == [200, 200] and codes[2] == 429


def test_internal_errors_do_not_leak_details(app, post, monkeypatch):
    import phishguard.app as module
    monkeypatch.setattr(module, "analyze_url", lambda u: (_ for _ in ()).throw(RuntimeError("secret internals")))
    r = post("/api/scan/url", {"url": "https://a.com"})
    assert r.status_code == 500 and "secret internals" not in r.get_data(as_text=True)


def test_history_limit_validation(client):
    """Out-of-range and non-numeric limit values must return 400."""
    assert client.get("/api/history?limit=abc").status_code == 400
    assert client.get("/api/history?limit=0").status_code == 400
    assert client.get("/api/history?limit=-1").status_code == 400
    assert client.get("/api/history?limit=99999").status_code == 400
    assert client.get("/api/history?limit=10").status_code == 200


def test_hsts_header_only_when_secure_cookies(tmp_path):
    """HSTS must be present iff secure_cookies=True."""
    # Without secure_cookies: no HSTS
    cfg_plain = Config(secret_key="k", db_path=tmp_path / "plain.db", secure_cookies=False)
    r_plain = create_app(cfg_plain).test_client().get("/")
    assert "Strict-Transport-Security" not in r_plain.headers

    # With secure_cookies: HSTS must be emitted
    cfg_tls = Config(secret_key="k", db_path=tmp_path / "tls.db", secure_cookies=True)
    r_tls = create_app(cfg_tls).test_client().get("/")
    assert "Strict-Transport-Security" in r_tls.headers
    assert "max-age=63072000" in r_tls.headers["Strict-Transport-Security"]


def test_rate_limit_uses_forwarded_for_when_proxy_configured(tmp_path):
    """With trusted_proxy_count=1 the rate limiter must key on X-Forwarded-For."""
    cfg = Config(secret_key="k", db_path=tmp_path / "p.db", rate_limit_per_minute=2,
                 trusted_proxy_count=1)
    c = create_app(cfg).test_client()
    t = c.get("/api/csrf").get_json()["csrf_token"]
    headers_client_a = {"X-CSRF-Token": t, "X-Forwarded-For": "10.0.0.1, 172.16.0.1"}
    headers_client_b = {"X-CSRF-Token": t, "X-Forwarded-For": "10.0.0.2, 172.16.0.1"}
    # Client A exhausts the limit
    for _ in range(2):
        c.post("/api/scan/url", json={"url": "https://a.com"}, headers=headers_client_a)
    assert c.post("/api/scan/url", json={"url": "https://a.com"}, headers=headers_client_a).status_code == 429
    # Client B (different real IP) must NOT be blocked
    assert c.post("/api/scan/url", json={"url": "https://a.com"}, headers=headers_client_b).status_code == 200
