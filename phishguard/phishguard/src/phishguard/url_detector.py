"""Rule-based phishing URL analysis.

The analysis is purely *static*: the URL is parsed as text and is never fetched,
resolved or opened, so analysing a malicious link cannot harm the analyst.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import tldextract

from .knowledge import (
    BRANDS,
    EXECUTABLE_EXTENSIONS,
    RISKY_TLDS,
    SHORTENERS,
    SUSPICIOUS_WORDS,
)
from .scoring import Indicator, build_result
from .security import defang

MAX_URL_LENGTH = 2048
ALLOWED_SCHEMES = {"http", "https"}

# suffix_list_urls=() keeps tldextract fully offline (it uses its bundled list),
# which matches the "never call external services" privacy goal.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

_LEET = str.maketrans({"0": "o", "3": "e", "5": "s", "$": "s", "@": "a", "4": "a", "7": "t"})


class InvalidURLError(ValueError):
    """The text is not a URL we are willing to analyse. Message is user-safe."""


# ------------------------------------------------------------------ helpers
def split_domain(host: str) -> tuple[str, str, str]:
    """Return (subdomain, label, registered_domain) for a hostname."""
    ext = _EXTRACT(host)
    if not ext.suffix:  # unknown or missing public suffix (e.g. "localhost")
        return "", host, host
    return ext.subdomain, ext.domain, f"{ext.domain}.{ext.suffix}"


def registered_domain(host: str | None) -> str:
    return split_domain(host)[2] if host else ""


def _ip_form(host: str) -> str | None:
    """Detect an IP address, including obfuscated decimal/hex/octal forms."""
    try:
        ipaddress.ip_address(host)
        return "standard"
    except ValueError:
        pass
    if re.fullmatch(r"\d{1,10}", host) and int(host) <= 0xFFFFFFFF:
        return "decimal-encoded"
    if re.fullmatch(r"0x[0-9a-f]{1,8}", host):
        return "hex-encoded"
    if re.fullmatch(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){3}", host):
        return "obfuscated"
    return None


def _variants(text: str) -> set[str]:
    """Undo common character swaps (paypa1 -> paypal, rn -> m)."""
    base = text.translate(_LEET)
    return {base, base.replace("1", "l"), base.replace("1", "i"),
            base.replace("rn", "m").replace("1", "l"), base.replace("vv", "w")}


def _edit_distance(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def validate_url(raw: str) -> tuple[str, Any]:
    """Return (clean_url, SplitResult) or raise InvalidURLError."""
    url = raw.strip()
    if not url:
        raise InvalidURLError("Enter a URL to analyse.")
    if len(url) > MAX_URL_LENGTH:
        raise InvalidURLError(f"URL is too long (maximum {MAX_URL_LENGTH} characters).")
    if any(ord(c) <= 32 or ord(c) == 127 for c in url):
        raise InvalidURLError("URL must not contain spaces or control characters.")
    try:
        parts = urlsplit(url)
        _ = parts.port  # raises ValueError for an invalid port
    except ValueError:
        raise InvalidURLError("That does not look like a valid URL.") from None
    if parts.scheme.lower() not in ALLOWED_SCHEMES:
        raise InvalidURLError("Only http:// and https:// URLs are supported. Include the protocol, e.g. https://example.com.")
    host = (parts.hostname or "").strip(".")
    if not host:
        raise InvalidURLError("The URL has no hostname.")
    if len(host) > 253:
        raise InvalidURLError("The hostname is too long.")
    return url, parts


# ------------------------------------------------------------------ main
def analyze_url(raw_url: str) -> dict[str, Any]:
    """Analyse a URL and return the standard result dictionary."""
    url, parts = validate_url(raw_url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").strip(".").lower()
    path = parts.path or ""
    query = parts.query or ""
    subdomain, label, registered = split_domain(host)
    inds: list[Indicator] = []

    def add(id_: str, title: str, detail: str, severity: str, points: int) -> None:
        inds.append(Indicator(id_, title, detail, severity, points))

    ip_form = _ip_form(host)
    if ip_form:
        add("ip_host", "IP address used instead of a domain name",
            f"The host '{host}' is a {ip_form} IP address. Legitimate services almost always use a named domain.",
            "high", 40)

    if scheme == "http":
        add("no_https", "Connection is not encrypted (HTTP)",
            "The link uses plain HTTP, so anything typed on the page can be read or altered in transit.",
            "medium", 10)
    else:
        add("https_ok", "Uses HTTPS",
            "HTTPS encrypts traffic but does not prove a site is trustworthy: many phishing sites use it too.",
            "info", 0)

    if parts.username is not None:
        add("userinfo", "Contains '@' user information before the host",
            "Text before '@' is ignored by browsers, so attackers put a trusted-looking name there to hide the real host.",
            "high", 25)

    if parts.username and re.search(r"[a-z0-9-]+\.[a-z]{2,}", parts.username, re.IGNORECASE):
        add("userinfo_domain", "A trusted-looking domain is placed before the '@'",
            f"'{parts.username}' is only decoration; the browser actually connects to '{host}'.", "high", 15)

    if parts.port not in (None, 80, 443):
        add("odd_port", "Non-standard port",
            f"The URL connects to port {parts.port}. Phishing kits and temporary servers often use unusual ports.",
            "medium", 8)

    # --- internationalised / encoded hostnames
    if any(ord(c) > 127 for c in host) or any(l.startswith("xn--") for l in host.split(".")):
        shown = host
        try:
            shown = host.encode("ascii").decode("idna")
        except (UnicodeError, ValueError):
            pass
        add("idn_homograph", "Internationalised or punycode domain",
            f"The domain uses non-ASCII characters ({shown}). Look-alike letters from other alphabets can imitate real brands.",
            "high", 30)

    if "%" in (parts.netloc or ""):
        add("encoded_host", "Percent-encoding inside the hostname",
            "Hostnames are never encoded in genuine links; this is used to disguise the real domain.", "high", 15)
    elif len(re.findall(r"%[0-9a-fA-F]{2}", url)) >= 4:
        add("heavy_encoding", "Heavy percent-encoding",
            "Many encoded characters can hide keywords or redirect targets from simple filters.", "medium", 8)

    # --- domain structure
    if not ip_form:
        sub_labels = [s for s in subdomain.split(".") if s]
        if len(sub_labels) >= 4:
            add("many_subdomains", "Excessive number of subdomains",
                f"{len(sub_labels)} subdomain levels in '{host}'. Attackers stack labels so a trusted name appears first.",
                "medium", 14)
        elif len(sub_labels) == 3:
            add("some_subdomains", "Several subdomain levels",
                f"{len(sub_labels)} subdomain levels in '{host}' is more than typical.", "low", 6)

        tld = host.rsplit(".", 1)[-1]
        if tld in RISKY_TLDS:
            add("risky_tld", f"Domain ends in '.{tld}'",
                "This ending is cheap or free and is heavily abused for throwaway phishing sites. Many legitimate sites use other endings.",
                "low", 10)

        if host.replace("xn--", "").count("-") >= 3:
            add("many_hyphens", "Many hyphens in the domain",
                "Hyphen-stuffed names like 'secure-login-update-account' are typical of fake sites.", "low", 8)

        if registered in SHORTENERS:
            add("shortener", "URL shortener hides the real destination",
                "You cannot see where this link goes until it is opened. Expand it with a safe preview service first.",
                "medium", 10)

    # --- brand impersonation
    trusted_brand = next((b for b, doms in BRANDS.items() if registered in doms), None)
    brand_flag = False
    if trusted_brand:
        add("known_brand", f"Domain belongs to {trusted_brand.title()}",
            "The registered domain matches a known brand. This is not a guarantee: always check the full address.",
            "info", 0)
    elif not ip_form:
        for brand in BRANDS:
            if label != brand and (brand in _variants(label) or
                                   (len(brand) >= 6 and _edit_distance(label, brand) == 1)):
                add("lookalike", f"Domain imitates {brand.title()}",
                    f"'{registered}' is one character swap away from the genuine {brand.title()} name.",
                    "high", 30)
                brand_flag = True
                break
        if not brand_flag:
            text = f"{subdomain}.{label}/{path}".lower()
            tokens = {t for v in _variants(text) for t in re.split(r"[^a-z0-9]+", v) if t}
            for brand in BRANDS:
                if any(t == brand or (len(brand) >= 6 and brand in t) for t in tokens):
                    add("brand_in_url", f"{brand.title()} name used on an unrelated domain",
                        f"'{registered}' is not a {brand.title()} domain, yet the URL mentions the brand to look official.",
                        "high", 25)
                    brand_flag = True
                    break

    # --- wording and shape (skipped for known-brand domains to cut false positives)
    kw_hit = False
    if not trusted_brand:
        haystack = f"{host}{path}".lower()
        found = [w for w in SUSPICIOUS_WORDS if w in haystack]
        if found:
            kw_hit = True
            pts = min(16, 4 * len(found))
            add("keywords", "Sensitive or urgent wording in the address",
                f"Found: {', '.join(found[:6])}. Phishing links often use words that suggest a login or verification step.",
                "medium" if len(found) >= 3 else "low", pts)

        if len(url) > 120:
            add("long_url", "Very long URL", f"{len(url)} characters. Long URLs can bury the real domain or hide payloads.", "medium", 12)
        elif len(url) > 75:
            add("long_url", "Long URL", f"{len(url)} characters is longer than most genuine links.", "low", 6)

    if kw_hit and (ip_form or brand_flag):
        add("combo", "Sensitive wording on an untrusted domain",
            "Login or verification words combined with a fake brand or a bare IP address is the classic phishing pattern.",
            "high", 10)

    # --- redirects and payloads
    redirect_param = any(v.lower().startswith(("http://", "https://", "//")) for _, v in parse_qsl(query))
    if redirect_param or "//" in path.lstrip("/"):
        add("embedded_url", "Contains another URL (possible redirect)",
            "A second address inside the link is a common open-redirect trick used to launder a malicious destination.",
            "medium", 8)

    if path.lower().endswith(EXECUTABLE_EXTENSIONS):
        add("executable", "Links directly to a program file",
            "The path ends in an executable or script extension. Phishing links are often used to deliver malware.",
            "medium", 12)

    result = build_result("url", inds, {
        "target": defang(url),
        "meta": {"host": host, "registered_domain": registered, "scheme": scheme, "length": len(url)},
    })
    return result
