# Architecture, threat model and analysis

## 1. Scope

**MVP (v1):** URL and email analysis, 0-100 score, explanations, recommendations, dashboard, SQLite history, security controls, tests, CI.
**Out of scope:** fetching pages, sandboxing, header/SPF/DKIM analysis, ML, threat-intel feeds, multi-user accounts.
**Users:** students, security beginners, SOC trainees, anyone checking a suspicious message.

## 2. Data flow (ASCII)

```
 Browser UI / demo_simulator.py
        |  JSON + X-CSRF-Token (same-origin, SameSite=Strict cookie)
        v
 +--------------------------- Flask app (app.py) ---------------------------+
 |  before_request: CSRF check -> rate limit -> request id                    |
 |  clean_text(): type, length, control-char validation                       |
 +-----------------+----------------------------------+--------------------+
                   v                                  v
        url_detector.analyze_url()        email_detector.analyze_email()
        (parse text only, no network)     (BeautifulSoup text + link extraction)
                   ^                                  |
                   +------ every extracted link ------+
                   v
        scoring.build_result()  -> score = sum(points), class, recommendations
                   v
        database.ScanRepository (parameterised SQL; verdict + reasons only)
                   v
        JSON response -> UI renders with textContent only
```

## 3. Mermaid diagrams

```mermaid
sequenceDiagram
    participant A as Analyst
    participant UI as Browser UI
    participant API as Flask API
    participant E as Email detector
    participant U as URL detector
    participant DB as SQLite
    A->>UI: Paste subject and body, click Analyse
    UI->>API: POST /api/scan/email (X-CSRF-Token)
    API->>API: CSRF, rate limit, validate lengths
    API->>E: analyze_email(subject, body)
    E->>E: Strip HTML, match wording rules
    loop each link (max 20)
        E->>U: analyze_url(link)
        U-->>E: score and indicators
    end
    E-->>API: indicators, links, score
    API->>DB: INSERT verdict and reasons (no body)
    API-->>UI: JSON result
    UI-->>A: Gauge, reasons, recommendations
```

## 4. Tech stack rationale

Flask keeps the code beginner-friendly. tldextract (with its bundled suffix list, offline) avoids naive "split on dots" errors for domains like `example.co.uk`. BeautifulSoup extracts text and anchors without executing anything. SQLite needs no server. Plain JavaScript with no CDN means a strict CSP and no supply-chain exposure, and the demo works offline.

## 5. Threat model (STRIDE)

**Assets:** scan history, the integrity of verdicts, host availability, user trust. **Trust boundary:** browser to Flask API. **Entry points:** `/api/scan/*`, `/api/history`, the static UI. **Actors:** malicious submitter, attacker-controlled webpage targeting the local user, curious local user.

| STRIDE | Threat | Control |
|---|---|---|
| Spoofing | Cross-site page triggers actions on localhost | SameSite=Strict cookie, CSRF token on every state-changing call, no CORS |
| Tampering | SQL injection through URL or subject | Parameterised queries, CHECK constraints, tests with injection payloads |
| Repudiation | No trace of actions | Structured JSON logs with request IDs (no content) |
| Information disclosure | Email body leaked from history; stack traces | Body never stored, subject storage optional, generic 500 errors, DB file mode 600 |
| Denial of service | Huge inputs, scan floods, regex abuse | 64 KB body cap, field limits, 20-link cap, rate limiter, bounded patterns |
| Elevation / XSS | Malicious content rendered as HTML | `textContent` only, Jinja autoescape, CSP `script-src 'self'`, URLs defanged |

SSRF is avoided by design: no code path fetches a submitted URL (a test bans network libraries in the engine).

## 6. Framework mapping

| Capability | MITRE ATT&CK | Other |
|---|---|---|
| Malicious link analysis | T1566.002 Spearphishing Link | NIST CSF 2.0 DE.AE, CIS Control 9 |
| Credential-request wording | T1566 Phishing | CIS Control 14 (security awareness) |
| Attachment lure wording | T1566.001 Spearphishing Attachment | CIS Control 9 |
| Look-alike domains | T1583.001 Acquire Infrastructure: Domains | |
| Application hardening | | OWASP A03 Injection, A05 Misconfiguration; CWE-79, CWE-89, CWE-352, CWE-209 |

## 7. UX rationale

Triage needs fast judgement with low reading effort: the **gauge** gives the verdict at a glance, colour plus a text label (never colour alone) carries severity, indicators are sorted by points so the biggest reason is first, and every row explains itself in plain language. Monospace is used only for URLs and pasted text. Inputs, results and history are separate views so a beginner is never shown everything at once. Keyboard-operable tabs, visible focus, reduced-motion support and a mobile layout are built in. Fonts use a local stack, so there is no external request.

## 8. Assumptions, limitations, false positives and negatives

- **False negatives:** a convincing email with no trigger words, or a compromised legitimate domain, scores low. Attacks hosted on trusted platforms are not caught. Image-only emails are invisible to text rules. New brands are not in the brand list.
- **False positives:** legitimate marketing with urgency and a cheap-ending link; documentation URLs that mention a brand in the path (for example `github.com/paypal/...`); real internationalised domains.
- **Noise reduction in place:** known-brand domains skip keyword rules; "never share your OTP" warnings are not counted as requests; short brand names need exact token matches; weak evidence carries few points.
- **Not covered:** sender authenticity (SPF/DKIM/DMARC), page content, reputation data, attachments.
- **Tuning:** weights sit next to each rule in `url_detector.py` and `email_detector.py`; word lists live in `knowledge.py`.
