# IoT Security Scanner — Project Context

## What This Is
A network-based IoT security scanning tool that discovers devices on a local network,
fingerprints them, checks for vulnerabilities (default creds, open ports, weak services),
and reports findings with plain-English AI summaries. Target user: non-technical home lab
owners and small business owners. Goal: deployed, publicly accessible, production-quality.

## Stack (actual, verified)
- **Language:** Python 3.11+
- **Web framework:** Flask (not FastAPI)
- **Frontend:** Flask templates with plain JavaScript and HTMX, styled with Tailwind CSS (not React).
  Nothing is loaded from a CDN: htmx, the fonts and the built stylesheet are in `src/frontend/static/`
- **Scanning:** pure Python, TCP connects with the stdlib `socket` module plus the system's ARP
  table; no external scanner program. argparse CLI (not Click)
- **Database:** SQLite via sqlite3, the only supported database
- **Containerization:** Docker + docker-compose
- **Production server:** Gunicorn (in the Docker image); Nginx in front is still to come.
  `cli.py --web` and `dev_run.py` use the Flask dev server, the exe werkzeug's (`launcher.py`)
- **AI summary:** not built yet (Phase 2; planned with the Anthropic API)
- **CVE lookup:** NVD API 2.0 (https://nvd.nist.gov/developers/vulnerabilities)
- **Auth:** Flask-Session + bcrypt (to be added in Phase 2)
- **Deployment target:** AWS EC2 t3.micro, Ubuntu 22.04, DuckDNS subdomain, Let's Encrypt SSL

## Project Structure (actual)
```
iot-security-scanner/
├── src/
│   ├── scanner/
│   │   ├── network_discovery.py       # TCP ping sweep, plus the ARP table
│   │   ├── arp_table.py               # MAC addresses and vendor names (mac_vendors.txt.gz)
│   │   ├── tcp_probe.py               # The only TCP connect / banner read
│   │   ├── port_scanner.py
│   │   ├── service_signatures.py      # Banner -> product and version
│   │   ├── device_fingerprinting.py   # Device type; signatures.py holds the rules
│   │   ├── device_http.py             # Every HTTP request to a device goes through here
│   │   ├── vulnerability_checker.py   # Password check, port findings, risk score
│   │   ├── cve_lookup.py, cve_cache.py, cpe_map.py, cve_status.py
│   │   └── models.py                  # dataclasses, DeviceType enum, "not assessed"
│   ├── database/
│   │   └── db_manager.py
│   ├── api/
│   │   ├── app.py                     # Flask app, all routes
│   │   ├── host_guard.py              # Host header allowlist
│   │   ├── network_range.py           # Private ranges only
│   │   ├── presentation.py            # Wording and order on the pages
│   │   └── config.py                  # Saved settings
│   ├── frontend/
│   │   ├── templates/
│   │   ├── static/                    # app.js, built app.css, fonts, htmx
│   │   └── styles/app.css             # Stylesheet source (Tailwind)
│   ├── launcher.py                    # No arguments: opens the dashboard
│   ├── app_paths.py                   # Data folder; password-test lock
│   ├── file_lock.py
│   └── cli.py                         # argparse CLI entry point
├── tests/                             # pytest; no real network (see conftest.py)
├── scripts/                           # Release and smoke-test scripts
├── docs/
├── dev_run.py                         # Seeds demo data, starts dev server
├── iot-scanner.spec                   # PyInstaller: the standalone Windows exe
├── Dockerfile, docker-compose.yml
├── pyproject.toml, requirements*.txt     # runtime, -dev (tests), -build (exe)
└── .github/workflows/                 # ci.yml (tests, Docker), build-exe.yml
```

## Build & Run Commands
```bash
# Install dependencies, then the project itself (tests import it as a package)
pip install -r requirements-dev.txt
pip install -e .

# Run with demo data (dev)
python dev_run.py

# Run tests
pytest tests/

# Docker (dev)
docker compose up --build

# Docker (prod) — after Phase 2
docker compose -f docker-compose.prod.yml up -d
```

## Known Issues — Do Not Reintroduce
- The dashboard has no login (Phase 2), so it listens on 127.0.0.1 and refuses unknown Host headers.
- A failed or skipped check must never read as a safe device: use "not assessed" (`models.py`).
- Do not loosen the password check's limits: attempts, delay, lockout, failed logins per device.
  Every scan that tests passwords holds `app_paths.password_lock()`, so that two never add up.
- The dashboard only scans private ranges that the user has confirmed; the server checks both.
- Settings that cannot be read are never overwritten with defaults (`api/config.py`).
- The `Tailwind` build is not automatic: after editing templates or `styles/app.css`, rebuild `app.css`
  (see README.md).

## Coding Rules
- Always write tests before implementing a feature (TDD). Run pytest after every change.
- Use parameterized queries for all DB operations — never string-format SQL.
- Type hints required on all function signatures.
- Never use sys.path.insert hacks — the project will be made installable via pyproject.toml.
- One feature per session. Do not refactor unrelated code while implementing a feature.
- After any change, run: `pytest tests/ && flake8 src/ tests/`
- Do not add dependencies without updating requirements.txt.

## Phase Roadmap
- **Phase 0 (done):** Git cleanup, README accuracy, risk scoring fix, settings wiring
- **Phase 1 (done, except Nginx):** CI/CD, pyproject.toml, Gunicorn/Nginx, scan state in DB, taxonomy fix
- **Phase 2 (started):** NVD CVE integration and real-time SSE are done; still to do: auth (bcrypt + Flask-Session), AI summary, PDF export
- **Phase 3:** EC2 deployment, DuckDNS + SSL, monitoring

## Environment Variables (add to .env, never commit)
```
ANTHROPIC_API_KEY=
NVD_API_KEY=           # optional, raises rate limit from 5/30s to 50/30s
SCANNER_PASSWORD=      # bcrypt-hashed admin password (Phase 2)
FLASK_SECRET_KEY=      # for Flask-Session
```

## Interview Talking Points (know these cold)
- Custom Telnet IAC negotiation handler in vulnerability_checker.py — wrote it because
  telnetlib was removed in Python 3.13
- Context-aware severity downgrading: SSH on a router is expected, Telnet on a camera is not
- WAL mode + parameterized queries + transactions with rollback in db_manager.py
- Non-root Docker user on slim image
- Rate limiting, lockout threshold and a per-device cap in vuln checker to avoid bricking devices

## Agent skills

### Issue tracker

Issues live in GitHub Issues on pminhas24/iot-security-scanner (via the `gh` CLI). See `docs/agents/issue-tracker.md`.

### Triage labels

Default label vocabulary — the five canonical roles used as-is. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `CONTEXT.md` + `docs/adr/` at the repo root. See `docs/agents/domain.md`.
