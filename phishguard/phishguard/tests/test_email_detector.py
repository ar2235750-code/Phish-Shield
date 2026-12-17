from phishguard.email_detector import analyze_email


def ids(r):
    return {i["id"] for i in r["indicators"]}


def test_benign_email_is_low():
    r = analyze_email("Lunch tomorrow?", "Hi Priya, shall we meet at 1pm? Notes: https://docs.python.org/3/")
    assert r["risk_level"] == "low"


def test_credential_request_detected():
    r = analyze_email("Verify", "Please enter your password and OTP to continue.")
    assert "credential_request" in ids(r)


def test_negated_warning_is_not_a_request():
    r = analyze_email("Security tip", "Never share your OTP or password with anyone.")
    assert "credential_request" not in ids(r)
    assert r["risk_level"] == "low"


def test_urgency_and_threat_language():
    r = analyze_email("URGENT", "Act now. Your account will be suspended within 24 hours.")
    assert {"urgency", "threats"} <= ids(r)


def test_links_extracted_and_scored():
    r = analyze_email("Hi", "Click http://192.168.1.5/login now")
    assert r["links"] and r["links"][0]["risk_level"] == "high"
    assert "risky_link" in ids(r)


def test_html_anchor_mismatch():
    body = '<a href="http://evil-site.top/x">https://www.paypal.com/verify</a>'
    assert "link_mismatch" in ids(analyze_email("Hello", body))


def test_matching_anchor_not_flagged():
    body = '<a href="https://www.paypal.com/help">www.paypal.com</a>'
    assert "link_mismatch" not in ids(analyze_email("Hello", body))


def test_script_link_flagged():
    assert "script_link" in ids(analyze_email("Hi", '<a href="javascript:alert(1)">click</a>'))


def test_full_phishing_email_is_high():
    r = analyze_email("URGENT: Your account will be suspended!!!",
                      "Dear customer, enter your password and OTP at http://paypa1-secure.xyz/login immediately.")
    assert r["risk_level"] == "high" and r["risk_score"] <= 100


def test_link_cap_and_garbage_links_tolerated():
    body = " ".join(f"http://example{i}.com/" for i in range(40)) + " mailto:a@b.com tel:123"
    r = analyze_email("Many", body)
    assert len(r["links"]) <= 20 and "links_truncated" in ids(r)


def test_malformed_html_does_not_crash():
    r = analyze_email("x", "<div><a href='http://[bad'>oops</b></span><<<>>>")
    assert 0 <= r["risk_score"] <= 100


def test_script_tag_text_is_never_executed_just_analysed():
    r = analyze_email("<script>alert(1)</script>", "<script>alert(1)</script>")
    assert isinstance(r["summary"], str)


def test_bracket_wrapped_links_are_analysed_not_dropped():
    """A URL inside [square brackets] must be extracted and checked, not silently skipped."""
    # http://192.168.1.5/login is a high-risk URL; wrap it in Markdown-style brackets.
    r = analyze_email("Test", "See [http://192.168.1.5/login] for more.")
    # The link must appear in the links list (not silently dropped due to bracket capture).
    assert len(r["links"]) >= 1
    assert any("192.168.1.5" in lk["target"] for lk in r["links"])


def test_recursion_error_on_pathological_html_does_not_crash():
    """Deeply nested HTML must not raise RecursionError; analysis must still return."""
    # Build a string that would cause html.parser to recurse deeply.
    deep = "<div>" * 2000 + "Enter your password" + "</div>" * 2000
    r = analyze_email("Test", deep)
    assert 0 <= r["risk_score"] <= 100
    # Credential request keyword must still be found (via plain-text fallback).
    assert "credential_request" in {i["id"] for i in r["indicators"]}
