"""Static knowledge used by the detectors.

Keeping the lists here (instead of inside the detector functions) means a
beginner can tune detection by editing data, not logic.
"""
from __future__ import annotations

# Brand key -> registrable domains that legitimately belong to the brand.
BRANDS: dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypal.me"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "microsoftonline.com", "outlook.com"},
    "google": {"google.com", "gmail.com", "youtube.com", "goo.gl", "google.co.in"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com"},
    "facebook": {"facebook.com", "fb.com", "meta.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net"},
    "netflix": {"netflix.com"},
    "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "fedex": {"fedex.com"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "hdfcbank": {"hdfcbank.com"},
    "icicibank": {"icicibank.com"},
    "paytm": {"paytm.com"},
    "onlinesbi": {"onlinesbi.sbi", "sbi.co.in"},
}

SUSPICIOUS_WORDS = [
    "login", "signin", "sign-in", "verify", "verification", "secure", "security", "account",
    "update", "confirm", "banking", "password", "wallet", "otp", "billing", "invoice",
    "suspend", "unlock", "recover", "authenticate", "webscr", "support",
]

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy",
}

RISKY_TLDS = {
    "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "link", "work",
    "support", "country", "loan", "review", "stream", "download", "win", "bid", "icu", "cyou", "buzz",
}

EXECUTABLE_EXTENSIONS = (".exe", ".scr", ".bat", ".msi", ".apk", ".js", ".vbs", ".jar", ".ps1", ".cmd")

# ---- Email phrase lexicons (lower case, matched on word boundaries) ----
URGENCY_PHRASES = [
    "urgent", "immediately", "act now", "right away", "within 24 hours", "within 48 hours",
    "final notice", "last warning", "expires today", "expire soon", "as soon as possible",
    "time sensitive", "limited time",
]
THREAT_PHRASES = [
    "account will be suspended", "account has been suspended", "account will be closed",
    "will be locked", "has been locked", "legal action", "permanently deleted", "unauthorized",
    "unusual activity", "suspicious activity", "security alert", "terminated", "penalty",
]
CREDENTIAL_TERMS = [
    "password", "passcode", "otp", "one-time password", "one time password", "verification code",
    "pin", "cvv", "card number", "credit card", "debit card", "bank account", "account number",
    "ssn", "social security", "login credentials", "verify your identity", "confirm your identity",
    "routing number", "net banking", "internet banking", "aadhaar", "pan card",
]
FINANCIAL_LURE_PHRASES = [
    "you have won", "winner", "lottery", "prize", "claim your", "refund", "gift card",
    "wire transfer", "bitcoin", "crypto", "inheritance", "free gift", "cash reward",
]
GENERIC_GREETINGS = [
    "dear customer", "dear user", "dear account holder", "dear member", "valued customer", "dear sir/madam",
]
ATTACHMENT_LURES = [
    "open the attachment", "see attached", "enable macros", "enable content",
    "download the attached", "attached invoice",
]
