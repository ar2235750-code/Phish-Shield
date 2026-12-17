# Setup and verification guide

## Option A: local virtual environment

**Linux / macOS**
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python run.py
```

**Windows (PowerShell)**
```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
py run.py
```
If activation is blocked: `Set-ExecutionPolicy -Scope Process RemoteSigned`.

Open http://127.0.0.1:5000. Settings come from real environment variables (see `.env.example`); the app does not read `.env` itself. Example: `PHISHGUARD_SECRET_KEY=... python run.py` on Linux/macOS, or `$env:PHISHGUARD_SECRET_KEY="..."` in PowerShell. Docker Compose does read `.env`.

## Option B: Docker

```bash
cp .env.example .env      # Windows: copy .env.example .env
# edit .env: set PHISHGUARD_SECRET_KEY to a long random value
docker compose up --build
```
Open http://127.0.0.1:5000. Data persists in the `phishguard-data` volume.

## Verify

```bash
curl http://127.0.0.1:5000/api/health          # {"status":"ok",...}
pip install -r requirements-dev.txt && pytest   # 86 passed
python scripts/demo_simulator.py --delay 0      # "0 differed from the expected level"
```

## Optional: AI review with Ollama and IBM Granite

```bash
ollama list                    # find the exact Granite tag you have or want
ollama pull granite4.2         # replace with the tag shown in the Ollama library
python scripts/ai_review.py    # appends to docs/AI_REVIEW_REPORT.md
```
Use `--model` or `OLLAMA_MODEL` if your tag differs.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `ModuleNotFoundError: phishguard` | Run from the project root with `python run.py`, or `pytest` (pytest.ini sets the path) |
| Port 5000 busy (macOS AirPlay) | `PHISHGUARD_PORT=5001 python run.py` |
| UI says "Missing or invalid CSRF token" | Reload the page; the server restarted with a new random key |
| Simulator: "Cannot reach" | Start the server first; check `--base-url` |
| `403` from curl | Use `-c jar` / `-b jar` so cookie and token match |
| Docker: "Set PHISHGUARD_SECRET_KEY" | Add it to `.env` |
