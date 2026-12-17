# AI-assisted review report

This file is appended to by `python scripts/ai_review.py`, which sends each core module to a **local**
IBM Granite model running in Ollama and records the suggestions.

**Status: no review has been run yet.** Run the script on your machine, then triage each finding by hand
(mark it _accepted_, _rejected_ or _already handled_ and link the commit). AI output is advisory only, and
the detection engine never depends on it.
