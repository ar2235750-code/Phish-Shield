# Live demo kit (8 to 10 minutes)

## Pre-demo checklist (10 minutes before)

- [ ] Server running (`python run.py`) and `curl http://127.0.0.1:5000/api/health` returns ok. Set `PHISHGUARD_SECRET_KEY` so a restart does not invalidate the session.
- [ ] Run `python scripts/demo_simulator.py --reset --delay 0` once to confirm "0 differed", then clear history in the UI so the demo starts empty.
- [ ] Browser zoom 110-125%, one tab on the URL scanner, a terminal window ready for the simulator.
- [ ] Offline backup: screenshots in `docs/screenshots/` and this file open locally. No internet is required.
- [ ] `pytest` shows 86 passed.

## Script

| Time | Show | Do | Say | Expect |
|---|---|---|---|---|
| 0:00 | Title slide | none | "Phishing tricks people into giving away passwords and OTPs. PhishGuard explains why a link or email looks dangerous." | Problem framed |
| 1:00 | Architecture diagram (README) | point along the flow | "Flask API, two rule engines, one scoring module, SQLite. Nothing is fetched and the email body is never stored." | Modules understood |
| 2:00 | URL scanner | Click sample **Genuine Google sign-in** | "Login word, but a known brand domain, so no penalty." | 0, Low |
| 2:45 | URL scanner | Click **Fake PayPal with redirect** | "Brand on the wrong domain, risky ending, HTTP, a redirect. Each reason has points that add up." | 93, High |
| 3:45 | URL scanner | Click **IP address login page**, then type `https://example.com` | "A raw IP plus login wording is the classic pattern." | 68 High, then 0 Low |
| 4:30 | Email scanner | Click **Account suspension with fake link** | "Urgency, threats, a request for the password and OTP, and a link whose text says paypal.com but goes elsewhere." | 100, High, links list |
| 5:45 | Email scanner | Click **Bank warning (never share OTP)** | "Real banks say never share your OTP. The engine understands the negation, so this stays Low." | 8, Low |
| 6:30 | History tab | Open a row, use filter and search | "Only verdicts and reasons are stored, not email bodies." | Detail dialog |
| 7:15 | Terminal | `python scripts/demo_simulator.py --reset --delay 2`, then switch to History | "Live replay: scans appear as they are made." | Rows arrive |
| 8:00 | Terminal | `curl -i -X POST http://127.0.0.1:5000/api/scan/url` | "No CSRF token, so it is rejected. We also set CSP and parameterise SQL." | 403 csrf_failed |
| 9:00 | Roadmap slide | none | "Next: header analysis, ML, a browser extension." | Close |

## Backup plan

- Server crashed: restart `python run.py`; reload the page if the UI reports a CSRF error.
- Browser problem: run `python scripts/demo_simulator.py --delay 1`; the terminal shows the same verdicts.
- Everything fails: walk through screenshots and the `pytest` output.

## Evaluator Q&A

1. **How accurate is it?** It is a transparent heuristic, not a measured classifier. A labelled sample set runs as a regression test. The roadmap adds an ML model evaluated on a public dataset.
2. **False positives?** Yes: urgent marketing, brand names in documentation paths. Mitigations: known-brand allow-list for keyword rules, negation handling, small weights for weak signals.
3. **How could an attacker evade it?** Use a clean compromised domain, image-only emails, or avoid trigger words. Rules are a first filter; add reputation data and header checks.
4. **Why not ML now?** Explainability and no training-data dependency. Every point is auditable, which suits teaching and SOC triage. ML is a v2 addition.
5. **How does it scale?** Analysis is stateless and fast; add workers and move the rate limiter and history to Redis/Postgres. SQLite is a local-use choice.
6. **Enterprise integration?** The JSON API can sit behind a mail gateway or SOAR playbook once authentication and a queue are added.
7. **Privacy and compliance?** No external calls, no body storage, optional subject storage, retention cap, owner-only database file, in line with data-minimisation principles.
8. **Why not open the URL to check it?** Opening a malicious link is the risk. Static analysis is safe and also avoids SSRF.
9. **Security of the app itself?** CSRF tokens, SameSite cookies, CSP, textContent rendering, parameterised SQL, size limits, generic errors, bandit and pip-audit in CI.
10. **UX choices?** Gauge for instant verdict, colour plus text, reasons sorted by impact, plain language, keyboard and mobile support.

## Slide outline

1. **PhishGuard:** tagline, your name, one-line goal.
2. **The problem:** phishing statistics (cite a source), credential theft, why people fall for it.
3. **Solution:** URL scanner, email scanner, score, reasons, advice.
4. **Architecture:** diagram, modules, local-only design.
5. **Detection rules:** URL signals, email signals, link-text mismatch.
6. **Scoring:** points add up, thresholds 30 and 60, one worked example.
7. **Security and privacy:** CSRF, CSP, SQL safety, no body storage, no URL fetching.
8. **Testing and CI:** 86 tests, ruff, bandit, pip-audit, GitHub Actions; AI-assisted review with Granite.
9. **Limitations and roadmap:** false negatives, ML, extension, headers.
10. **Demo and Q&A.**
