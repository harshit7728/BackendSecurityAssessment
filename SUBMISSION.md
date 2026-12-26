# Submission instructions

## Contents
This ZIP contains:
- Flask source code
- Eight required security check implementations
- Browser-based scan interface
- JSON API
- HTML and CSV report generation
- Automated tests
- README with setup, API and engineering notes

## Fresh setup
1. Install Python 3.10 or newer.
2. Extract the supplied SecOps lab separately.
3. Create and activate a virtual environment:
   `python3 -m venv .venv && source .venv/bin/activate`
4. Install dependencies: `pip install -r requirements.txt`
5. Start the lab locally: `python3 lab.py`
6. Start this app: `python run.py`
7. Open `http://127.0.0.1:5000`.
8. Run tests: `pytest -q`.
9. Run a public or full assessment against `http://127.0.0.1:8081`.
10. Retrieve JSON at `/api/scans/{scan_id}` and reports at `/reports/{scan_id}.html` and `/reports/{scan_id}.csv`.

Python version: 3.10+.

Known limitations: synchronous scans, in-memory result storage, no MFA/SSO, and cookie-attribute parsing is designed for the supplied lab. See README.md.

Before submission, run the tests and perform a real assessment against the supplied lab. Include example HTML and CSV reports generated from that run. Do not submit fabricated scan evidence.
