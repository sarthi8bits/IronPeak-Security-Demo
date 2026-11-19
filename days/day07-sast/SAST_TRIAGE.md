# Day 7: SAST Triage (Bandit + Semgrep)

Static analysis of the **original** app (first commit `9973483`, v1.0) and the **hardened** app (branch `day7-sast`).
Raw JSON is kept in [`results/`](results/) (`original/` and `hardened/`) for Day 9.

| Tool | Version | Rules |
|---|---|---|
| Bandit | 1.9.4 | all built-in tests |
| Semgrep | 1.186.0 | `p/python` + `p/flask` (151 community rules), plus our own [`semgrep-rules/ironpeak.yml`](../../semgrep-rules/ironpeak.yml) |

**Scope.** Every Python file in each version: v1.0 has only `app.py`. Hardened has `app.py` plus the proof scripts and `tests/`.
Semgrep's default ignore list silently skips `tests/`, so we added a [`.semgrepignore`](../../.semgrepignore) that scans them too.
The p/python and p/flask rules do not analyse the Jinja `.html` templates (`paths.scanned` in the JSON lists only `.py` files).

```bash
# Semgrep has its own venv: it pins click~=8.4.2, which conflicts with Flask's locked click 8.5.1
python3 -m venv .venv-sast && .venv-sast/bin/python -m pip install --require-hashes -r sast-requirements.txt
export PATH="$PWD/.venv-sast/bin:$PATH"     # semgrep on PATH; bandit comes from dev-requirements.txt

# hardened (this checkout)
bandit -r . -f json -o days/day07-sast/results/hardened/bandit.json                    # raw, no config
bandit -c pyproject.toml -r . -f json -o days/day07-sast/results/hardened/bandit_triaged.json
semgrep scan --config p/python --config p/flask --json -o days/day07-sast/results/hardened/semgrep.json .
semgrep scan --config semgrep-rules/ironpeak.yml app.py                # our rules
# original
git worktree add ../original 9973483 && cd ../original
bandit -r app.py -f json -o bandit.json
semgrep scan --config p/python --config p/flask --json -o semgrep.json app.py
```

## 1. Findings count: original vs hardened

| | Bandit | Semgrep p/python + p/flask | Semgrep custom rules | JSON |
|---|---|---|---|---|
| **Original (v1.0)** | **5** (2 high, 1 medium, 2 low) | **4** (1 error, 3 warning) | **11** | `results/original/` |
| **Hardened, raw scan** | **51** (all low; **0 in app.py**) | **0** | **0** | `results/hardened/bandit.json`, `semgrep.json`, `semgrep_custom.json` |
| **Hardened, after triage** | **0** (14 reasoned `nosec`, 37 test asserts skipped by config) | **0** | **0** | `results/hardened/bandit_triaged.json` |

All 51 hardened Bandit findings are in the test and proof code. The application itself (`app.py`) is clean with both tools.

## 2. Triage table

**TP** true positive · **FP** false positive (suppressed with a written reason) · **AR** accepted risk.

### 2a. Original app (v1.0): 9 tool findings, all true positives

| # | Tool / rule | Line | Code | Verdict | Reason | Fixed in hardened |
|---|---|---|---|---|---|---|
| O1 | Bandit **B201** flask_debug_true (high) | 277 | `app.run(..., debug=True)` | **TP** | Werkzeug debugger lets anyone run Python on the server | `debug=False` (Break) |
| O2 | Semgrep `debug-enabled` | 277 | same line | **TP** | same as O1 (found by both tools) | ✓ |
| O3 | Bandit **B324** hashlib md5 (high) | 45 | `hashlib.md5(password.encode())` | **TP** | Unsalted MD5 password hashes crack instantly | Argon2id (Day 2/4) |
| O4 | Semgrep `insecure-hash-algorithm-md5` | 45 | same line | **TP** | same as O3 | ✓ |
| O5 | Semgrep `md5-used-as-password` | 45 | same line | **TP** | same as O3, and it knows the hash is used for a password | ✓ |
| O6 | Bandit **B608** SQL string building (medium, *low confidence*) | 133 | `"... username = '" + username + "' ..."` | **TP** | Login bypass `' OR 1=1 --` (T01, T16) | parameterised queries (Day 2) |
| O7 | Semgrep `tainted-sql-string` (error) | 133 | same line | **TP** | same as O6; Semgrep **traces** `request.form` into the query, so it is confident | ✓ |
| O8 | Bandit **B105** hardcoded password (low) | 23 | `app.secret_key = "ironpeak"` | **TP** | Anyone can forge session cookies (T02, T15) | env-only `SECRET_KEY` (Day 4) |
| O9 | Bandit **B311** random (low) | 178 | `random.randint(1000, 9999)` | **TP** | Predictable 4-digit reset OTP (T03) | `secrets.randbelow`, 6 digits (Day 2) |
| O10 | Custom `ironpeak-identity-read-from-session-cookie` ×10 | 101, 206–239 | `session["role"]`, `session["user_id"]` | **TP** | identity/role trusted from the cookie (T15) | `load_session()` from DB (Day 4) |
| O11 | Custom `ironpeak-object-by-url-id-without-owner-check` | 269 | `execute("... WHERE id=?", (member_id,))` | **TP** | any member reads any profile (T09) | ownership check (Day 2/Break) |

Duplicates: three issues were reported by both tools (O1/O2, O3–O5, O6/O7), so the 9 tool findings are **6 distinct problems**.

### 2b. Hardened app: 51 raw Bandit findings, 0 Semgrep

| # | Rule | Location | Verdict | Reason (also written next to the code) |
|---|---|---|---|---|
| H1 | **B101** assert_used ×37 | `tests/test_api_security.py` (35), `tests/conftest.py` (1), `tests/test_access_matrix.py` (1) | **FP** | In pytest, `assert` is the test mechanism, and tests never run with `python -O`. Skipped for `*/tests/*.py` only, in `pyproject.toml` `[tool.bandit.assert_used]` |
| H2 | B105 | `scripts/security_proofs.py:31` `STRONG_PASSWORD = "Correct-Horse-Battery-77"` | **FP** | test input, not a credential of any real account |
| H3 | B107 | `scripts/security_proofs.py:100` `password="Trainer@123"` default | **FP** | documented demo-account password (README) |
| H4 | B105 | `scripts/security_proofs.py:248` `"password1234"` | **FP** | deliberately weak password the test expects to be **rejected** |
| H5 | B105 | `scripts/security_proofs.py:292` `"Rahul@123"` | **FP** | demo account (README) |
| H6 | B105 | `scripts/security_proofs.py:372` `"not-my-password"` | **FP** | deliberately wrong password |
| H7 | B105 | `scripts/security_proofs.py:375` `"Rahul@123"` | **FP** | demo account |
| H8 | B105 | `scripts/day4_proofs.py:103` `"password1234"` | **FP** | weak password the test expects to be rejected |
| H9 | B105 | `scripts/day4_proofs.py:182` `"Rahul@123"` | **FP** | demo account |
| H10 | B105 | `tests/test_api_security.py:82` `secret_key = "ironpeak"` | **FP** | the *attacker's* guess of the v1.0 key, used to forge a cookie. Not our key |
| H11 | B106 | `tests/test_api_security.py:120` `password="wrong-password"` | **FP** | deliberately wrong password |
| H12 | B106 | `tests/test_api_security.py:121` | **FP** | same |
| H13 | B105 | `tests/test_api_security.py:159` `"password": "x"` | **FP** | dummy value in a 200 KB oversized-request test |
| H14 | **B404** import subprocess | `tests/conftest.py:18` | **AR** | the harness must start the app under test |
| H15 | **B603** subprocess without shell | `tests/conftest.py:62` | **AR** | fixed argv `[sys.executable, "app.py"]`, no shell, no user input, test-only |

Suppression format, on the same line: `# nosec B105 # test input: documented demo-account password (README), not a secret`.
We also **removed three stale suppressions**: `# nosec B608` on the `ALTER TABLE` migrations in `app.py`. Bandit reported that those
suppressions suppressed nothing, and keeping them would hide a future real finding.

## 3. What SAST missed (false negatives)

Our Day 3 threat list (T01–T16) plus the Day 4–6 findings, compared with what any tool reported on the original app.

| Finding | Bandit | Semgrep | Why it was missed |
|---|---|---|---|
| T01/T16 SQL injection in login | ✅ B608 | ✅ tainted-sql-string | – (found) |
| T02 secret key `"ironpeak"` | ✅ B105 (low) | ❌ | Semgrep's Flask rule looks for `app.config['SECRET_KEY'] = "…"`, not the attribute `app.secret_key = "…"` |
| T03 4-digit OTP, no limit / expiry | ⚠️ B311 (weak RNG only) | ❌ | Tools see `random`, but a missing attempt counter, expiry or rate limit is an **absence** of code |
| MD5 passwords | ✅ B324 | ✅ ×2 | – (found) |
| Debug mode | ✅ B201 | ✅ | – (found) |
| **T04** trainer edits any member's plan (BOLA) | ❌ | ❌ | Correct SQL; whether *this* user may touch *that* row is business logic the tool cannot know |
| **T09** API returns any member + password hash | ❌ | ❌ | `jsonify(dict(m))` is valid code; the tool knows neither who owns the row nor which columns are secret (**caught by our custom rule**) |
| **T05** no CSRF tokens | ❌ | ❌ | Missing control. Rules only flag code that *disables* Flask-WTF CSRF, and v1.0 never used it |
| **T12** stored XSS via `{{ m.goals\|safe }}` | ❌ | ❌ | The bug is in a Jinja `.html` template; these rulesets scan only Python |
| **T11** SQL error + query echoed to the user | ❌ | ❌ | String concatenation into a template message isn't a known sink pattern |
| **T10** SMS API key in source | ❌ | ❌ | Bandit's B105 only matches names like *password/token/secret*; `SMS_API_KEY` doesn't match. **gitleaks** (secret scanner, Break) did find it |
| **T15** role trusted from the cookie | ❌ | ❌ | Reading `session["role"]` is normal Flask code (**caught by our custom rule**) |
| T06 DB file permissions | ❌ | ❌ | OS/default-umask behaviour, not a code pattern |
| T07/T08 no audit trail (repudiation) | ❌ | ❌ | Missing feature |
| T13 SMS flooding, T14 lock DoS | ❌ | ❌ | Missing rate limits / resource controls |
| Day 4: no lockout, no MFA, no idle timeout, logout via GET, cookie without `Secure` | ❌ | ❌ | Missing controls / configuration defaults |
| Day 6: TOTP guessing after a correct password reset the counter | ❌ | ❌ | A logic bug in the **order** of correct-looking statements. Only a runtime test (pytest) found it |

**Score on the original:** the tools found **5 of our ~25 known problems** (SQLi, hardcoded key, weak OTP RNG,
MD5, debug), and found none of the access-control, session or business-logic flaws, which were the most serious ones.
SAST is good at **dangerous function calls**. It is blind to **missing controls** and **authorisation logic**,
which is why we keep the proof scripts (runtime) and the pytest API tests next to it.

## 4. Custom Semgrep rules (from our own bugs)

[`semgrep-rules/ironpeak.yml`](../../semgrep-rules/ironpeak.yml), with unit tests in [`semgrep-rules/ironpeak.py`](../../semgrep-rules/ironpeak.py) (`semgrep --test semgrep-rules/` → **2/2 passed**).

| Rule | From bug | Detects | Original | Hardened |
|---|---|---|---|---|
| `ironpeak-identity-read-from-session-cookie` | T15 forged `{role: trainer}` cookie | Reading `role` / `user_id` / `name` / `is_admin` from `flask.session`. Writing them at login is not flagged | **10 findings** | **0** |
| `ironpeak-object-by-url-id-without-owner-check` | T09 API IDOR | A route with `<id>` in the URL that passes the id to `db.execute(...)` without any `if` that involves the id | **1 finding** (`api_member`, line 269) | **0** |

**Run it live:**
```bash
semgrep --config semgrep-rules/ironpeak.yml app.py          # hardened: 0 findings
cd ../original && semgrep --config ../IronPeak_Fitness/semgrep-rules/ironpeak.yml app.py   # 11 findings
```
**Known limits.** The BOLA rule accepts *any* `if` that mentions the id as an ownership check, and it only sees ids
from the URL (the `member_id` form field in T04 is not covered). It's a guard-rail, not proof of correct authorisation.

## 5. Tool dependencies (pip-audit)

Semgrep 1.186.0 pins its own dependencies exactly, and pip-audit reports **6 CVEs** in them:
`mcp==1.29.0` (4, MCP HTTP transports) and `opentelemetry-api 1.37.0` (2, ReDoS in trace-header parsing).
They cannot be upgraded without breaking Semgrep's pins (we tried `mcp>=1.30.0`: resolution impossible).
**Accepted risk:** Semgrep is a developer-only command-line tool, in its own venv / pre-commit environment. It is never deployed,
never runs `semgrep mcp` and never receives inbound HTTP. Re-check on each Semgrep release.
Details: [day05 reports/pip-audit.txt](../day05-break-project-hardening/reports/pip-audit.txt). The app's own dependencies still have **0** known vulnerabilities.

## 6. Pre-commit (from Day 5)

`.pre-commit-config.yaml` now runs, on every commit:
- **gitleaks**: secrets.
- **Bandit**: every rule on every Python file. The only exceptions are the reasoned inline `nosec` comments and the test-only B101 skip, so the per-file rule skips used on Day 5 are gone.
- **Semgrep with our custom rules**: a staged file that reads `session["role"]` is blocked (verified with a probe file).
