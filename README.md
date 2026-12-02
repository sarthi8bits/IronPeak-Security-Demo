# IronPeak Fitness – Member App (Group 6)

**Training application, ITM Secure Application Development course.**
You'll work on this app for the whole subject. Treat it as your company's real product.

## About IronPeak Fitness
IronPeak Fitness runs 3 gyms in Thane and Dombivli with about 2,000 members and 18 personal trainers.
Members use the app to see their plan, read the workout plan their trainer writes, record their goals and any injuries, and book personal training sessions.
Trainers see their assigned members, read their goals and health notes, and update workout plans.
If a member forgets their password, the app sends a one-time password (OTP) by SMS.
A JSON API (`/api/v1/...`) serves the upcoming mobile app.

The app stores phone numbers and health notes (injuries, conditions), which are sensitive personal data under the DPDP Act 2023.

## Run it (5 minutes)
**Mac / Linux (AWS lab):**
```bash
cd G6_IronPeak_Gym
python3 -m venv venv
source venv/bin/activate
python3 -m pip install -r requirements.txt
export SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export COOKIE_SECURE=0   # local http only; leave unset behind HTTPS
export IRONPEAK_DEMO_DATA=1   # first run only: create the demo accounts below
python3 app.py
```

**Windows (PowerShell):**
```powershell
cd G6_IronPeak_Gym
python -m venv venv
venv\Scripts\activate
python -m pip install -r requirements.txt
$env:SECRET_KEY = python -c "import secrets; print(secrets.token_hex(32))"
$env:COOKIE_SECURE = "0"
$env:IRONPEAK_DEMO_DATA = "1"
python app.py
```
Open **http://127.0.0.1:5050** in your browser.
To reset all data, stop the app (Ctrl+C), delete `gym.db` and start it again (with `IRONPEAK_DEMO_DATA=1`).
`gym.db` is not in Git: it holds password hashes and health data and is created on first run.
If port 5050 is busy, choose another: `PORT=5051 python3 app.py` (Mac/Linux) or `$env:PORT=5051; python app.py` (Windows).

> Always use `python -m pip …` rather than plain `pip` – it also works on machines where security policies block `pip.exe`.
> The app only listens on your own machine. Never host it on a public server.

## Test accounts
| Role | Username | Password | Trainer |
|---|---|---|---|
| Member | rahul | Rahul@123 | coach.vikas |
| Member | sneha | Sneha@123 | coach.anjali |
| Member | tejas | Tejas@123 | coach.vikas |
| Trainer | coach.vikas | Trainer@123 | – |
| Trainer | coach.anjali | Trainer@123 | – |

These demo accounts are only created when `IRONPEAK_DEMO_DATA=1` is set on the first run, so a production install has no default accounts.

You can also register new member accounts (passwords: 12+ characters, not on the blocklist in `common-passwords.txt`).

## Authentication & sessions (Day 4)
- Passwords are hashed with **Argon2id**. Older scrypt/MD5 hashes are upgraded automatically the next time that user signs in.
- 5 failed logins for a username (or 20 from one IP) within 15 minutes → login blocked for 15 minutes. Every failure is written to `audit_logs`.
- Sessions live on the server (`sessions` table); the cookie holds only a random id. Idle timeout 15 min, absolute 8 h. Logout is a POST and deletes the session.
- **Trainers must use TOTP MFA.** On first sign-in a trainer is shown a QR code: scan it with Google/Microsoft Authenticator or Authy and enter the 6-digit code. The JSON API takes it as `"totp": "123456"`.
- Re-run the Day 4 proofs: `python3 scripts/day4_proofs.py`. For every finding, use `python3 scripts/security_proofs.py` (see below).

## Forgot password
1. Click **Forgot password?** on the sign-in page and enter a username.
2. The app "sends" a 6-digit OTP by SMS (valid 10 minutes, 3 attempts, one SMS per minute). In this training copy there is no real SMS: the message is printed in the terminal window where `app.py` is running.
3. Enter the OTP and a new password.

## Map of the app
| URL | What it does |
|---|---|
| `/login`, `/register`, `POST /logout` | Sign in, member sign-up, sign out |
| `/mfa` | Trainer TOTP enrolment (QR) and verification |
| `/account`, `POST /account/password`, `POST /account/sessions/revoke` | Change password, see and end my other sessions |
| `/forgot`, `POST /reset` | Forgot password: request an OTP, then set a new password |
| `/member` | My plan, workout plan, goals and health notes, book a session |
| `POST /goals` | Save my goals and health notes |
| `POST /book` | Book a personal training session |
| `/trainer` | My members, their goals and health notes, sessions |
| `POST /trainer/plan` | Save a member's workout plan |
| `POST /api/v1/login` | JSON login: `{"username": "...", "password": "...", "totp": "..."}` (totp for trainers) |
| `GET /api/v1/members/<id>` | One member profile (JSON) |

## Repository structure

```
IronPeak_Fitness/
├── app.py                     the application (Flask)
├── templates/                 HTML pages (Jinja2)
├── static/app.css             all CSS (no inline styles, so the CSP needs no 'unsafe-inline')
├── common-passwords.txt       password blocklist (5,048 entries)
├── requirements.in / .txt     runtime dependencies (pinned, with hashes)
├── dev-requirements.in / .txt Bandit, pip-audit, pre-commit, pip-tools, pytest, requests
├── sast-requirements.in / .txt Semgrep (own venv: .venv-sast)
├── Dockerfile                 Day 2 audit target (intentionally insecure)
├── Dockerfile.fixed           hardened image definition
├── SECURITY.md                security policy: auth, sessions, authorisation, data, logging
├── tests/                     Day 6 pytest API security suite (pytest -v)
├── scripts/
│   ├── security_proofs.py     re-runs all 28 findings (python3 scripts/security_proofs.py)
│   ├── day4_proofs.py         Day 4 auth/session proofs
│   ├── dast_scan.py           Day 8 ZAP automation (baseline + logged-in active scans)
│   └── report_parser.py       Day 9 Bandit + Semgrep + ZAP → plan.csv + summary.md
├── tools/secret_scanner.py   Day 10 secret scanner (exit 1 on secrets) - called by the Day 11 pipeline
├── semgrep-rules/             Day 7 custom Semgrep rules + rule unit tests
├── days/                      deliverables per course day (reports, slides, evidence)
│   ├── day01-threat-model/
│   ├── day02-pipeline-audit/
│   ├── day03-code-review-fixes/
│   ├── day04-auth-sessions-mfa/
│   ├── day05-break-project-hardening/
│   ├── day06-api-security-tests/
│   ├── day07-sast/
│   ├── day08-dast/
│   ├── day09-report-parser/
│   ├── day10-secret-scanner/
│   ├── day11-security-pipeline/
│   ├── day12-detect-and-defend-ai/
│   └── day13-zero-trust/
├── kiranalink-orders-service/ Day 2 exercise (separate nested repository)
├── .github/workflows/security.yml  Day 11 pipeline: SAST, pip-audit, gitleaks, secrets, tests, ZAP, parser gate
├── .pre-commit-config.yaml    gitleaks + Bandit + Semgrep custom rules on every commit
└── gym.db, logs/              created on first run (not in Git)
```

## Course work by day

| Day | Task | Deliverables |
|---|---|---|
| 1 | Threat model (STRIDE, DFD) | [days/day01-threat-model](days/day01-threat-model/) |
| 2 | CI/CD pipeline audit | [days/day02-pipeline-audit](days/day02-pipeline-audit/) |
| 3 | Code review, breach scenarios and fixes | [days/day03-code-review-fixes](days/day03-code-review-fixes/) |
| 4 | Fix authentication & sessions, add TOTP MFA | [days/day04-auth-sessions-mfa](days/day04-auth-sessions-mfa/) |
| 5 | Break project: harden the app, ASVS 5.0 checklist | [days/day05-break-project-hardening](days/day05-break-project-hardening/) |
| 6 | API security tests (pytest), OWASP API Top 10 | [days/day06-api-security-tests](days/day06-api-security-tests/) + [tests/](tests/) |
| 7 | SAST: Bandit + Semgrep, triage, custom rules | [days/day07-sast](days/day07-sast/) + [semgrep-rules/](semgrep-rules/) |
| 8 | DAST with OWASP ZAP (logged in), SAST vs DAST vs tests | [days/day08-dast](days/day08-dast/) |
| 9 | Report parser: Bandit + Semgrep + ZAP → prioritised plan, CVSS | [days/day09-report-parser](days/day09-report-parser/) |
| 10 | Our pipeline tool: secret scanner | [days/day10-secret-scanner](days/day10-secret-scanner/) + [tools/](tools/) |
| 11 | Security pipeline (GitHub Actions) with real gates, trend.csv | [days/day11-security-pipeline](days/day11-security-pipeline/) + [.github/workflows/security.yml](.github/workflows/security.yml) |
| 12 | Anomaly detector + mock AI assistant with 5 guardrails | [days/day12-detect-and-defend-ai](days/day12-detect-and-defend-ai/) + [addons/](addons/) |
| 13 | Zero Trust scorecard (CISA ZTMM v2.0), NIST 800-207 tenet map, ZT control: central policy + step-up | [days/day13-zero-trust](days/day13-zero-trust/) |

Each day folder has its own `README.md` with the task, the deliverables and how to reproduce the results.

## Security changes
Break project (6–15 Nov). Everything below is on branch `break-hardening`. Compare with `git diff break-before..break-after`.

| Area | Change | Details |
|---|---|---|
| **Findings** | Every Day 2/3 and Day 4 finding fixed, plus 15 new ones | [SECURITY_FINDINGS.md](days/day05-break-project-hardening/SECURITY_FINDINGS.md). `python3 scripts/security_proofs.py` → **28/28 fixed** (original v1.0: 0/28, before this project: 18/28) |
| **Debug off** | `app.run(debug=False)` always | Werkzeug debugger (remote code execution) can never be enabled |
| **Security headers** | Strict CSP (`script-src 'none'`, `frame-ancestors 'none'`, `form-action 'self'`, `base-uri 'none'`), `X-Frame-Options`, `nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, COOP/CORP, `Cache-Control: no-store`, HSTS behind HTTPS, `Clear-Site-Data` on logout | `Server` header no longer shows Werkzeug/Python versions |
| **Request limits** | 64 KB body, 32 KB form fields, 50 form parts (→ 413 + log); length/format limits on every field; booking date/time allow-list | |
| **Least privilege** | `umask 077`, DB `0600`, log dir `0700`; queries select only needed columns; demo accounts opt-in; Docker image copies only app files and runs as non-root | |
| **Removed unused code** | `SMS_API_KEY` default, plain-text `reset_otp` column, MD5 verification, broken Selenium draft, fake-hash requirement files | |
| **Accounts** | Users can change their password (current password required) and see / end their other sessions on `/account` | |
| **Reset OTP** | Stored as HMAC keyed with `SECRET_KEY`; one SMS per user per minute | |
| **Dependencies** | `requirements.txt` pinned with hashes via pip-tools; dev tools in `dev-requirements.txt`; `pip-audit`: 0 known vulnerabilities | [pip-audit.txt](days/day05-break-project-hardening/reports/pip-audit.txt) |
| **Logging** | Every authentication and access-denied event goes to `logs/security.log` (JSON lines, UTC) and the append-only `audit_logs` table; no secrets in logs; log-injection safe; unexpected errors to `logs/error.log` | [SECURITY.md §5](SECURITY.md) |
| **Pre-commit hook** | gitleaks (secrets) + Bandit (Python SAST) on every commit | [gitleaks.txt](days/day05-break-project-hardening/reports/gitleaks.txt), [bandit.txt](days/day05-break-project-hardening/reports/bandit.txt) |
| **Git hygiene** | `gym.db` / `gym.db.bak` removed from Git; training SMS key redacted from docs and rotated | |
| **ASVS 5.0** | V6, V7, V8, V13, V14, V16: 130 requirements, 87 pass, every L1 met | [ASVS_CHECKLIST.md](days/day05-break-project-hardening/ASVS_CHECKLIST.md) |

### Day 6: API security tests
`pytest -v` starts the app on 127.0.0.1 and runs 54 API attack tests (role × endpoint matrix + 19 named tests,
mapped to the OWASP API Security Top 10 2023). Original app: 40 failed, hardened: 54 passed.
See [tests/README.md](tests/README.md); saved outputs in `days/day06-api-security-tests/results/`.

### Day 7: SAST (Bandit + Semgrep)
Original app: Bandit 5, Semgrep 4 (+11 from our custom rules). Hardened `app.py`: 0 / 0 / 0. Every finding in the
test code is triaged with a written reason. Two custom Semgrep rules come from our own bugs (session-cookie trust, BOLA).
See [SAST_TRIAGE.md](days/day07-sast/SAST_TRIAGE.md), raw JSON in `days/day07-sast/results/`, rules in `semgrep-rules/`.

Developer setup for the hooks:
```bash
python3 -m pip install -r dev-requirements.txt
pre-commit install
pre-commit run --all-files
```

## Ground rules
1. Test only your own copy running on `127.0.0.1`.
2. Keep every change in Git so you can show "before vs after".
3. You may use AI tools, but every team member must be able to explain any line you changed.
