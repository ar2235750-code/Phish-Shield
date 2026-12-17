# GitHub publishing checklist

```bash
git init -b main
git add .
git status            # confirm .env and instance/ are NOT listed
git commit -m "feat: initial PhishGuard release"
git remote add origin https://github.com/<you>/phishguard.git
git push -u origin main
```

**Commit style:** Conventional Commits (`feat:`, `fix:`, `test:`, `docs:`, `chore:`, `security:`), one idea per commit.

**Repo description:** Explainable phishing URL and email detector with a security dashboard. Flask, SQLite, pytest, GitHub Actions.

**Topics:** `phishing`, `cybersecurity`, `appsec`, `email-security`, `flask`, `python`, `threat-detection`, `security-tools`, `sqlite`, `pytest`.

After pushing: enable Dependabot, require CI on `main`, add screenshots to `docs/screenshots/`, and run the AI review script once so the report holds real output.

## Resume bullets

- Built PhishGuard, a Flask and SQLite phishing detector that scores URLs and emails 0 to 100 with explainable indicators (IP hosts, look-alike domains, link-text mismatches, credential-request language).
- Hardened the app with CSRF tokens, a strict Content-Security-Policy, parameterised SQL, input limits and rate limiting; verified with 86 pytest cases, bandit, pip-audit and GitHub Actions.
- Used a local IBM Granite model through Ollama for development-time code review while keeping the detection engine independent and fully offline.

## LinkedIn draft

I just published PhishGuard, a small phishing detector I built to learn how real detection works. Paste a link or an email and it gives a 0 to 100 risk score and, more importantly, tells you why: fake brand names, raw IP addresses, links that say one thing and go somewhere else, requests for OTPs. Nothing is opened and email bodies are never saved. Built with Flask, SQLite and plain JavaScript, with 86 automated tests and CI. Code and demo steps: <link>. Feedback welcome. #cybersecurity #phishing #python
