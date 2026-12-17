# Security policy

## Supported versions
Only the latest release on `main` receives fixes.

## Reporting a vulnerability
Please do not open a public issue. Use GitHub's "Report a vulnerability" (private advisory) on this repository, or contact the maintainer through the email on their GitHub profile. Include reproduction steps and the affected version. Expect an acknowledgement within 7 days.

## Built-in hardening
- CSRF token on every state-changing API call; `SameSite=Strict` and `HttpOnly` session cookie
- Strict Content-Security-Policy, `X-Frame-Options`, `nosniff`, `no-referrer`
- Parameterised SQL, CHECK constraints, owner-only database file, history retention cap
- Input type, length and control-character validation; 64 KB request limit; per-client rate limiting
- UI renders server data with `textContent` only; URLs are defanged in output
- No outbound requests from the detection engine (enforced by a test); submitted URLs are never visited
- Generic error responses; structured logs contain no email content
- Secrets only from environment variables; random secret key if none is set
- Container runs as non-root with a read-only filesystem and all capabilities dropped

## Known limits
No authentication (intended for local single-user use); the in-memory rate limiter is per process. Do not expose the app to the internet without adding authentication and TLS.
