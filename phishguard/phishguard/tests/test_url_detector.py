import pytest

from phishguard.url_detector import InvalidURLError, analyze_url


def ids(result):
    return {i["id"] for i in result["indicators"]}


def test_clean_https_url_is_low():
    r = analyze_url("https://docs.python.org/3/library/urllib.html")
    assert r["risk_level"] == "low" and r["risk_score"] == 0


def test_known_brand_login_is_not_penalised():
    r = analyze_url("https://accounts.google.com/signin")
    assert r["risk_score"] == 0 and "keywords" not in ids(r)


@pytest.mark.parametrize("host", ["192.168.1.5", "0x7f000001", "2130706433", "0300.0250.0.1"])
def test_ip_forms_detected(host):
    assert "ip_host" in ids(analyze_url(f"http://{host}/x"))


def test_ip_login_is_high():
    assert analyze_url("http://192.168.1.5/login")["risk_level"] == "high"


def test_http_flagged_https_not():
    assert "no_https" in ids(analyze_url("http://example.com"))
    assert "no_https" not in ids(analyze_url("https://example.com"))


def test_userinfo_at_trick():
    r = analyze_url("http://www.hdfcbank.com@update-kyc-bank.top/verify")
    assert "userinfo" in ids(r) and r["risk_level"] == "high"


def test_homoglyph_brand():
    assert "lookalike" in ids(analyze_url("https://paypa1.com"))


def test_brand_on_unrelated_domain():
    assert "brand_in_url" in ids(analyze_url("https://secure-paypal-login.example.top/"))


def test_short_brand_word_inside_other_word_is_not_flagged():
    assert "brand_in_url" not in ids(analyze_url("https://pineapple.com/"))
    assert "lookalike" not in ids(analyze_url("https://maple.com/"))


def test_punycode():
    assert "idn_homograph" in ids(analyze_url("https://xn--pypal-4ve.com"))


def test_excessive_subdomains():
    assert "many_subdomains" in ids(analyze_url("https://a.b.c.d.example.com"))


def test_long_url_and_encoding():
    long_url = "https://example.com/" + "a" * 130
    assert "long_url" in ids(analyze_url(long_url))
    assert "heavy_encoding" in ids(analyze_url("https://example.com/%41%42%43%44%45"))


def test_embedded_redirect_and_executable():
    r = analyze_url("https://example.com/go?next=http://evil.top/payload.exe")
    assert "embedded_url" in ids(r)
    assert "executable" in ids(analyze_url("https://example.com/files/setup.exe"))


def test_shortener_and_odd_port():
    assert "shortener" in ids(analyze_url("https://bit.ly/abc"))
    assert "odd_port" in ids(analyze_url("https://example.com:8443/"))


def test_url_is_defanged_in_output():
    assert analyze_url("https://example.com/a")["target"].startswith("hxxps://")


def test_score_equals_sum_of_points_and_is_bounded():
    r = analyze_url("http://paypa1-secure-login.verify-account.xyz/signin?redirect=http://evil.top/a.exe")
    assert r["risk_score"] == min(100, sum(i["points"] for i in r["indicators"]))
    assert 0 <= r["risk_score"] <= 100


@pytest.mark.parametrize("bad", [
    "", "   ", "example.com", "javascript:alert(1)", "data:text/html,<script>1</script>",
    "file:///etc/passwd", "ftp://example.com", "http://", "https://exa mple.com",
    "http://[::1", "http://example.com:99999", "https://" + "a" * 300 + ".com/" + "b" * 2100,
])
def test_invalid_urls_rejected(bad):
    with pytest.raises(InvalidURLError):
        analyze_url(bad)
