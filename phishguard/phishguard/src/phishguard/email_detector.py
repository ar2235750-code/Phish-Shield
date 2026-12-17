"""Rule-based phishing email analysis (subject + body, no headers needed)."""
from __future__ import annotations

import re
import warnings
from typing import Any
from urllib.parse import urlsplit

from bs4 import BeautifulSoup, MarkupResemblesLocatorWarning

from .knowledge import (
    ATTACHMENT_LURES,
    CREDENTIAL_TERMS,
    FINANCIAL_LURE_PHRASES,
    GENERIC_GREETINGS,
    THREAT_PHRASES,
    URGENCY_PHRASES,
)
from .scoring import Indicator, build_result
from .security import defang
from .url_detector import InvalidURLError, analyze_url, registered_domain

warnings.filterwarnings("ignore", category=MarkupResemblesLocatorWarning)

MAX_SUBJECT = 300
MAX_BODY = 20000
MAX_LINKS = 20

_URL_IN_TEXT = re.compile(r"(?:https?://|www\.)[^\s<>\"'\]\)]+", re.IGNORECASE)
_SHOWN_DOMAIN = re.compile(r"(?:https?://)?(?:www\.)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)", re.IGNORECASE)
_REQUEST_VERBS = r"(?:enter|provide|send|share|confirm|verify|update|submit|reveal|reply with|give us|type in|re-?enter)"
_NEGATION = re.compile(r"(?:never|not|don't|dont|do not|won't|cannot|can't)\s+(?:\w+\s+){0,2}$", re.IGNORECASE)


def _phrase_regex(phrase: str) -> re.Pattern[str]:
    return re.compile(r"(?<!\w)" + re.escape(phrase) + r"(?!\w)", re.IGNORECASE)


def _matches(phrases: list[str], text: str) -> list[str]:
    return [p for p in phrases if _phrase_regex(p).search(text)]


def _credential_hits(text: str) -> tuple[list[str], list[str]]:
    """Split credential terms into *requested* and merely *mentioned*.

    "Enter your password" is a request. "Never share your OTP" is a warning that
    real banks send, so a negation just before the verb cancels the request.
    """
    requested: list[str] = []
    mentioned: list[str] = []
    for term in CREDENTIAL_TERMS:
        term_re = re.escape(term)
        if not _phrase_regex(term).search(text):
            continue
        is_request = False
        for m in re.finditer(rf"(?<!\w){_REQUEST_VERBS}\b[^.\n]{{0,40}}?(?<!\w){term_re}(?!\w)", text, re.IGNORECASE):
            if not _NEGATION.search(text[max(0, m.start() - 25):m.start()]):
                is_request = True
                break
        (requested if is_request else mentioned).append(term)
    return requested, mentioned


def _extract_links(soup: BeautifulSoup, text: str) -> tuple[list[str], list[dict[str, str]]]:
    """Return (unique_urls, anchors) from HTML anchors and plain text."""
    urls: list[str] = []
    anchors: list[dict[str, str]] = []
    for a in soup.find_all("a", href=True):
        href = str(a["href"]).strip()
        anchors.append({"href": href, "shown": a.get_text(" ", strip=True)})
        urls.append(href)
    for m in _URL_IN_TEXT.finditer(text):
        # Strip common trailing punctuation *and* unbalanced closing brackets so
        # that URLs inside [brackets] or (parentheses) are correctly captured
        # rather than silently dropped by validate_url.
        found = m.group(0).rstrip(".,;:!?])")
        urls.append(found if found.lower().startswith("http") else "http://" + found)
    seen: set[str] = set()
    unique = [u for u in urls if not (u in seen or seen.add(u))]
    return unique, anchors


def analyze_email(subject: str, body: str) -> dict[str, Any]:
    """Analyse an email's subject and body. Inputs must already be validated."""
    try:
        soup = BeautifulSoup(body, "html.parser")
        body_text = re.sub(r"\s+", " ", soup.get_text(" "))
    except RecursionError:
        # Pathologically nested HTML (e.g. 10 000 nested <div>s) can exhaust
        # Python's call stack inside html.parser.  Fall back to treating the
        # body as plain text so analysis still runs.
        soup = BeautifulSoup("", "html.parser")
        body_text = re.sub(r"<[^>]*>", " ", body)
        body_text = re.sub(r"\s+", " ", body_text)
    text = f"{subject} {body_text}"
    inds: list[Indicator] = []

    def add(id_: str, title: str, detail: str, severity: str, points: int) -> None:
        inds.append(Indicator(id_, title, detail, severity, points))

    requested, mentioned = _credential_hits(text)
    if requested:
        add("credential_request", "Asks for sensitive information",
            f"The message asks you to provide: {', '.join(requested[:5])}. Genuine organisations do not ask for these by email.",
            "high", min(40, 15 * len(requested)))
    if mentioned:
        add("credential_mention", "Mentions sensitive information",
            f"Mentions: {', '.join(mentioned[:5])}. On its own this is weak evidence.", "low", min(8, 4 * len(mentioned)))

    urgency = _matches(URGENCY_PHRASES, text)
    if urgency:
        add("urgency", "Pressure and urgency",
            f"Urgent wording found: {', '.join(urgency[:5])}. Attackers rush you so you act before thinking.",
            "medium", min(15, 5 * len(urgency)))
    threats = _matches(THREAT_PHRASES, text)
    if threats:
        add("threats", "Threatening language",
            f"Threats found: {', '.join(threats[:4])}. Fear is used to override caution.", "medium", min(18, 6 * len(threats)))
    lures = _matches(FINANCIAL_LURE_PHRASES, text)
    if lures:
        add("financial_lure", "Money or prize lure",
            f"Lure wording found: {', '.join(lures[:4])}.", "medium", min(15, 5 * len(lures)))
    greet = _matches(GENERIC_GREETINGS, text)
    if greet:
        add("generic_greeting", "Generic greeting",
            f"Uses '{greet[0]}' instead of your name. Mass phishing rarely knows who you are.", "low", 5)
    attach = _matches(ATTACHMENT_LURES, text)
    if attach:
        add("attachment_lure", "Pushes you to open an attachment",
            f"Wording found: {', '.join(attach[:3])}. Attachments are a common malware route.", "medium", 8)

    letters = [c for c in subject if c.isalpha()]
    if len(letters) >= 8 and sum(c.isupper() for c in letters) / len(letters) >= 0.6:
        add("shouting_subject", "Subject is mostly capital letters", "Shouting subjects are a pressure tactic.", "low", 4)
    if subject.count("!") >= 3:
        add("exclaim_subject", "Many exclamation marks in the subject", "Excessive emphasis is common in scams.", "low", 3)

    # ---- links
    urls, anchors = _extract_links(soup, body_text)
    truncated = len(urls) > MAX_LINKS
    urls = urls[:MAX_LINKS]

    mismatches = []
    for a in anchors:
        m = _SHOWN_DOMAIN.search(a["shown"]) if len(a["shown"]) < 100 else None
        if not m:
            continue
        try:
            real_host = urlsplit(a["href"]).hostname
        except ValueError:
            continue
        shown_dom, real_dom = registered_domain(m.group(1).lower()), registered_domain(real_host)
        if real_dom and shown_dom != real_dom:
            mismatches.append((shown_dom, real_dom))
    if mismatches:
        shown_dom, real_dom = mismatches[0]
        add("link_mismatch", "Link text does not match its destination",
            f"A link displays '{shown_dom}' but actually goes to '{real_dom}'. This is a deliberate disguise.", "high", 25)

    if any(re.match(r"\s*(javascript|data|vbscript):", a["href"], re.IGNORECASE) for a in anchors):
        add("script_link", "Link runs script instead of opening a page",
            "javascript: and data: links can execute code in your browser.", "high", 20)

    link_results: list[dict[str, Any]] = []
    for u in urls:
        try:
            r = analyze_url(u)
            link_results.append({
                "target": r["target"], "risk_score": r["risk_score"], "risk_level": r["risk_level"],
                "reasons": [i["title"] for i in r["indicators"] if i["points"] > 0][:3],
            })
        except InvalidURLError:
            continue  # mailto:, tel:, anchors and similar are not web links

    if link_results:
        worst = max(link_results, key=lambda r: r["risk_score"])
        weighted = round(0.7 * worst["risk_score"])
        if weighted > 0:
            add("risky_link", f"Contains a {worst['risk_level']}-risk link",
                f"The riskiest of {len(link_results)} link(s) is {worst['target']} (score {worst['risk_score']}). "
                f"It contributes 70% of its score here.",
                worst["risk_level"], weighted)
        else:
            add("links_clean", f"{len(link_results)} link(s) checked", "No suspicious URL patterns found in the links.", "info", 0)
    else:
        add("no_links", "No web links found", "Without links the check relies on wording only.", "info", 0)
    if truncated:
        add("links_truncated", "Many links", f"Only the first {MAX_LINKS} links were analysed.", "info", 0)

    safe_subject = defang(subject, 80) if subject.lower().startswith("http") else subject
    return build_result("email", inds, {
        "target": safe_subject[:80],
        "links": link_results,
        "meta": {"subject_length": len(subject), "body_length": len(body), "links_found": len(link_results)},
    })
