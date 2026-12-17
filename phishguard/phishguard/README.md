# PhishGuard

**Check a link or an email before you trust it.** An explainable, local-first phishing URL and email detector with a security-dashboard web UI.

![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![Flask](https://img.shields.io/badge/flask-3.x-lightgrey) ![Tests](https://img.shields.io/badge/tests-pytest-green) ![License](https://img.shields.io/badge/license-MIT-informational)

## The problem

Phishing is still the most common way attackers steal passwords, OTPs and bank details. PhishGuard analyses a URL, or an email's subject and body, using transparent rules. It returns a **0 to 100 risk score**, a **Low / Medium / High** class, the **exact reasons** behind the score, and **what to do next**. Links are never opened and email bodies are never stored.

## Features

- **URL analysis:** format and protocol validation, IP hosts (including hex/decimal forms), `@` tricks, punycode look-alikes, brand impersonation and typosquatting, excessive subdomains, risky endings, shorteners, long or heavily encoded URLs, redirect parameters, executable links, HTTP vs HTTPS.
- **Email analysis:** urgency and threat language, requests for passwords/OTPs/card data (warnings like "never share your OTP" are correctly ignored), prize lures, generic greetings, attachment lures, link extraction, and **link text that hides its real destination**. Every link is scored by the URL engine.
- **Explainable scoring:** the score is exactly the sum of the listed indicator points (capped at 100).
- **Dashboard:** URL scanner, email scanner, filterable history with detail view, one-click sample data, clear-history control. Responsive, keyboard accessible, dark navy theme with green / amber / red risk colours.
- **Security and privacy:** CSRF tokens, strict CSP, parameterised SQL, safe DOM rendering (no `innerHTML`), input limits, rate limiting, JSON error handling, structured logs, no external calls.
- **AI-assisted development (optional):** `scripts/ai_review.py` asks a local IBM Granite model (via Ollama) to review the code. The detection engine never depends on it.

## Architecture

```mermaid
flowchart LR
    U[Browser UI] -->|JSON + CSRF token| API[Flask API]
    CLI[demo_simulator.py] -->|JSON + CSRF token| API
    API --> V[Validation and sanitising]
    V --> UD[URL detector]
    V --> ED[Email detector]
    ED -->|each link| UD
    UD --> SC[Scoring and classification]
    ED --> SC
    SC --> DB[(SQLite history)]
    SC --> API
    API --> U
    AI[ai_review.py + Ollama] -. development only .-> SRC[(Source code)]
```

More diagrams, the threat model and framework mapping are in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Tech stack

| Layer | Choice | Why |
|---|---|---|
| Backend | Python 3.10+, Flask | Small, readable, easy to demo |
| Detection | urllib, tldextract (offline), BeautifulSoup | Correct URL parsing and public-suffix handling, safe HTML text extraction |
| Storage | SQLite | Zero setup, local, private |
| Frontend | HTML5, CSS3, vanilla JavaScript | No build step, strict CSP, no third-party code |
| Testing / CI | pytest, ruff, bandit, pip-audit, GitHub Actions | Quality and security gates |
| Dev AI | IBM Granite via Ollama | Local review, no code leaves the machine |

## Quickstart

```bash
git clone <your-repo-url> phishguard && cd phishguard
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python run.py                                           # open http://127.0.0.1:5000
```

Docker:

```bash
cp .env.example .env     # set PHISHGUARD_SECRET_KEY to a long random value
docker compose up --build
```

## Usage

**Web UI:** open the URL Scanner or Email Scanner, paste input or click a sample chip, then read the gauge, the indicator list and the recommendations. The History tab keeps recent verdicts.

**Live demo replay:** `python scripts/demo_simulator.py --reset --delay 2` replays all sample scans while the History tab is open.

**API:**

```bash
curl -c jar -s http://127.0.0.1:5000/api/csrf            # returns {"csrf_token": "..."}
curl -b jar -s -X POST http://127.0.0.1:5000/api/scan/url \
  -H "Content-Type: application/json" -H "X-CSRF-Token: <token>" \
  -d '{"url": "http://192.168.1.5/login"}'
```

Endpoints are listed in [`docs/API.md`](docs/API.md).

## Testing

```bash
pip install -r requirements-dev.txt
pytest                     # 86 tests
ruff check src tests scripts run.py
bandit -q -r src
```

## Screenshots to capture

Save in `docs/screenshots/`: `01-url-high-risk.png` (IP login sample), `02-email-high-risk.png` (account suspension sample), `03-email-low-risk-otp-warning.png`, `04-history-detail.png`, `05-mobile-view.png` (browser at 390 px width). For a GIF, record the History tab while running the simulator.

## Roadmap

- **v1.1:** email header and sender analysis (SPF/DKIM/DMARC results), exportable reports, configurable rule weights.
- **v2.0:** ML classifier alongside the rules, Chrome extension, optional threat-intelligence lookups (opt-in), real-time alerts.

## Limitations

Rule-based detection can miss novel or well-crafted attacks and can flag unusual but legitimate links. Treat the result as decision support, not a verdict. See `docs/ARCHITECTURE.md` for the false positive / negative analysis.

## Ethical use and legal disclaimer

PhishGuard is for education and defensive use. Sample data is synthetic: do not visit the sample domains. Do not use this project to build or improve phishing campaigns. No warranty is provided (see `LICENSE`).
