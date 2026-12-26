# Backend Engineering Challenge — Security Assessment Engine

A Flask-based, local-only web application security assessment engine for the supplied synthetic SecOps lab.

## Requirements
- Python 3.10 or newer
- The supplied `SecOps-Assessment-Lab.zip`, extracted locally
- Dependencies in `requirements.txt`

## Install
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Start the supplied lab
In one terminal, from the extracted lab directory:
```bash
python3 lab.py
```
The default lab should listen at `http://127.0.0.1:8081`.

Optional secure comparison instance, in another terminal:
```bash
python3 lab.py --variant secure --port 8082
```

## Start this application
From this project directory:
```bash
python run.py
```
Open http://127.0.0.1:5000.

The application binds to `127.0.0.1`. The scanner accepts only HTTP loopback target origins (`127.0.0.1`, `localhost`, `::1`) and checks every redirect against the same origin. It does not scan third-party hosts.

## API
Start a public scan:
```bash
curl -sS -X POST http://127.0.0.1:5000/api/scans \
  -H 'Content-Type: application/json' \
  -d '{"target_origin":"http://127.0.0.1:8081","mode":"public"}'
```

Start a full scan:
```bash
curl -sS -X POST http://127.0.0.1:5000/api/scans \
  -H 'Content-Type: application/json' \
  -d '{
    "target_origin":"http://127.0.0.1:8081",
    "mode":"full",
    "login":{
      "path":"/login",
      "username_field":"username",
      "password_field":"password",
      "username":"analyst",
      "password":"analyst-lab",
      "admin_username":"admin",
      "admin_password":"admin-lab",
      "session_cookie":"lab_session",
      "verification_path":"/whoami"
    },
    "resources":{
      "catalog":"/catalog",
      "profile":"/private/profile",
      "admin":"/admin",
      "diagnostics":"/diagnostics",
      "whoami":"/whoami"
    }
  }'
```

Retrieve a scan:
```bash
curl http://127.0.0.1:5000/api/scans/SCAN_ID
```

Reports:
- `http://127.0.0.1:5000/reports/SCAN_ID.html`
- `http://127.0.0.1:5000/reports/SCAN_ID.csv`

The API returns `completed`, `partial` or `failed` as the overall scan status. Individual checks use `pass`, `fail`, `inconclusive`, `error` or `not_applicable` where applicable. A completed scan can still contain failed security checks.

## Checks
- WEB-001: Framing protection
- WEB-002: MIME sniffing protection
- WEB-003: Session cookie HttpOnly
- WEB-004: Session cookie SameSite
- WEB-005: Authentication enforcement
- WEB-006: Role enforcement
- WEB-007: Sensitive response caching
- WEB-008: Diagnostic disclosure

Public mode runs WEB-001, WEB-002, WEB-005 and WEB-008. Full mode also runs the authenticated checks.

## Tests
```bash
pytest -q
```

## Engineering decision tested
**Expectation:** an assessment engine should reject arbitrary hosts and should not follow a redirect to another origin.
**Implementation:** target origins are restricted to loopback HTTP origins; each request and redirect is checked against the original origin.
**Rerun:** `pytest -q tests/test_engine.py`.
**Decision:** prefer a strict local-only allowlist for this candidate challenge rather than accepting arbitrary URLs. This matches the assessment's explicit requirement to test only the supplied loopback lab.

## Limitations and next steps
- Scan execution is synchronous and results are stored in process memory. Restarting the app loses scan history. For concurrent or long-running scans, use a task queue such as Celery/RQ, a bounded worker pool, persistent storage, per-scan state transitions and cancellation.
- Cookie attributes are read from the login response's `Set-Cookie` header. A production-grade implementation should robustly handle multiple `Set-Cookie` headers and cookie rotation.
- The checks are evidence-based HTTP checks, not a complete security audit. Framing header parsing and endpoint behavior can vary by application.
- Login form fields, cookie name and resource paths are configurable through the JSON API. The basic browser form exposes the common lab configuration.
- The scanner deliberately does not implement MFA or SSO, consistent with the brief.

## Confidentiality
Use only the supplied local synthetic lab. Do not scan public targets, company systems or third-party websites. Keep this brief, lab, source and reports confidential. Do not publish this project publicly.
