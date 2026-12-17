"""Risk scoring and classification shared by the URL and email detectors.

Design rule: the final score is *exactly* the sum of the points of the listed
indicators (capped at 100). That makes every result auditable: a user can add up
the reasons and arrive at the number.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1, "info": 0}

LOW_MAX = 29       # 0-29   Low Risk
MEDIUM_MAX = 59    # 30-59  Medium Risk, 60-100 High Risk

LEVEL_LABEL = {"low": "Low Risk", "medium": "Medium Risk", "high": "High Risk"}


@dataclass(frozen=True)
class Indicator:
    """One piece of evidence found by a detector."""

    id: str
    title: str
    detail: str
    severity: str  # high | medium | low | info
    points: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


RECOMMENDATIONS: dict[str, dict[str, list[str]]] = {
    "url": {
        "low": [
            "No strong phishing signs were found, but low risk is not a guarantee of safety.",
            "Type the address yourself or use a bookmark when entering a password or payment details.",
            "Check that the padlock appears and the domain is exactly what you expect.",
        ],
        "medium": [
            "Do not enter passwords, OTPs or card details until you confirm the site is genuine.",
            "Open the organisation's official website by typing its address yourself instead of using this link.",
            "If the link came in a message, verify with the sender through a different channel.",
        ],
        "high": [
            "Do not open this link and never enter credentials, OTPs or banking details on it.",
            "Report it: forward it to your IT or security team, or to the impersonated brand's abuse address.",
            "If you already entered a password, change it right away and enable multi-factor authentication.",
        ],
    },
    "email": {
        "low": [
            "No strong phishing signs were found, but stay alert for unexpected requests.",
            "Hover over links to confirm where they lead before clicking.",
            "When in doubt, contact the sender using details from their official website.",
        ],
        "medium": [
            "Treat this email with caution and do not click links or open attachments yet.",
            "Never reply with passwords, OTPs, PINs or card details.",
            "Confirm the request with the sender through a separate, trusted channel.",
        ],
        "high": [
            "Do not click any links, open attachments or reply to this email.",
            "Report it as phishing in your mail client and tell your IT or security team.",
            "If you already shared credentials, change your password immediately and contact your bank if money is involved.",
        ],
    },
}


def clamp_score(points: int) -> int:
    return max(0, min(100, int(points)))


def classify(score: int) -> str:
    if score <= LOW_MAX:
        return "low"
    if score <= MEDIUM_MAX:
        return "medium"
    return "high"


def build_result(kind: str, indicators: list[Indicator], extra: dict[str, Any] | None = None) -> dict[str, Any]:
    """Turn a list of indicators into the public result structure."""
    ordered = sorted(indicators, key=lambda i: (-i.points, -SEVERITY_ORDER[i.severity], i.id))
    raw_total = sum(i.points for i in ordered)
    score = clamp_score(raw_total)
    level = classify(score)
    scoring = [i for i in ordered if i.points > 0]

    if scoring:
        top = ", ".join(f"{i.title} (+{i.points})" for i in scoring[:3])
        summary = f"Scored {score}/100 ({LEVEL_LABEL[level]}). Biggest factors: {top}."
        if raw_total > 100:
            summary += " Points above 100 are capped."
    else:
        summary = "No phishing indicators were found. Scored 0/100."

    result: dict[str, Any] = {
        "type": kind,
        "risk_score": score,
        "risk_level": level,
        "risk_label": LEVEL_LABEL[level],
        "summary": summary,
        "indicators": [i.to_dict() for i in ordered],
        "recommendations": RECOMMENDATIONS[kind][level],
    }
    if extra:
        result.update(extra)
    return result
