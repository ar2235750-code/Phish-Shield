# Contributing

1. Fork the repository and create a branch: `git checkout -b feat/short-description`.
2. Set up: `python -m venv .venv && source .venv/bin/activate && pip install -r requirements-dev.txt`.
3. Make a focused change. New detection rules need a points value with a reason, a test for the rule, and a test that a benign case is not flagged.
4. Run `ruff check src tests scripts run.py`, `pytest` and `bandit -q -r src`. All must pass.
5. Commit with Conventional Commits and open a pull request describing what changed and why.

Never add code that fetches submitted URLs or sends email content to external services.
