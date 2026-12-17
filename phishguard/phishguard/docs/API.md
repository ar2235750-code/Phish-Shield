# API reference

All responses are JSON. State-changing requests (`POST`, `DELETE`) need the header `X-CSRF-Token` with the value from `GET /api/csrf`, sent with the same session cookie.

| Method | Path | Body | Success | Errors |
|---|---|---|---|---|
| GET | `/api/health` | none | `200 {"status":"ok","version":"1.0.0"}` | |
| GET | `/api/csrf` | none | `200 {"csrf_token": "..."}` | |
| GET | `/api/samples` | none | `200 {"urls":[...],"emails":[...]}` | |
| POST | `/api/scan/url` | `{"url": "https://..."}` | `200` result | 400, 403, 413, 429 |
| POST | `/api/scan/email` | `{"subject": "...", "body": "..."}` | `200` result | 400, 403, 413, 429 |
| GET | `/api/history?limit=50` | none | `200 {"scans":[...],"stats":{...}}` | 400 |
| DELETE | `/api/history` | none | `200 {"deleted": n}` | 403 |

Result fields: `type`, `risk_score` (0-100), `risk_level` (`low|medium|high`), `risk_label`, `summary`, `indicators[]` (`id,title,detail,severity,points`), `recommendations[]`, `target` (defanged), `meta`, `scan_id`, and `links[]` for emails.

Errors: `{"error": {"code": "validation_error", "message": "..."}}`.
Limits: URL 2048 chars, subject 300, body 20,000, request 64 KB, 20 links per email.
