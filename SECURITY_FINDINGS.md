# IronPeak Fitness: Findings Table (with Fixed column)

Every finding from the Day 2/3 review (STRIDE threats T01–T16), the Day 4 authentication and session work,
and the new findings from the break project. Each one is re-tested by `security_proofs.py`, or backed by the evidence listed.

**Re-run the proofs:**
```bash
python3 security_proofs.py                                    # current code   -> 28/28 fixed
python3 security_proofs.py ../G6_IronPeak_Gym_older_version   # original v1.0 -> 0/28 fixed
```

| Version | Git ref | Proof result | Saved output |
|---|---|---|---|
| Original app (v1.0) | `9973483` / `G6_IronPeak_Gym_older_version` | **0 / 28** fixed | [security-reports/proofs_v1.0_original.txt](security-reports/proofs_v1.0_original.txt) |
| Before the break project (after Day 2 + Day 4) | tag `break-before` (`42e1e29`) | **18 / 28** fixed | [security-reports/proofs_break-before.txt](security-reports/proofs_break-before.txt) |
| After the break project | branch `break-hardening`, tag `break-after` | **28 / 28** fixed | [security-reports/proofs_after.txt](security-reports/proofs_after.txt) |

Severity: **C** critical · **H** high · **M** medium · **L** low.

## A. Findings with an automated proof

| ID | Finding | Origin | Sev | v1.0 | break-before | Fixed | How it was fixed |
|---|---|---|---|---|---|---|---|
| F01 | SQL injection login bypass `' OR 1=1 --` | T01, T16 | C | ❌ logged in as trainer | ✅ | ✅ Day 2 | Parameterised queries everywhere |
| F02 | Secret key `"ironpeak"` hardcoded in source | T02 | C | ❌ | ✅ | ✅ Day 2 → Day 4 | `SECRET_KEY` from env only; app refuses to start without a 32+ char key |
| F03 | Reset OTP brute force (4 digits, no limit) | T03 | H | ❌ right code accepted after misses | ✅ | ✅ Day 2 + Break | 6-digit `secrets` OTP, 10-min expiry, 3 attempts; **Break:** stored as HMAC (keyed), not plain SHA-256 |
| F04 | Trainer edits another trainer's member (BOLA) | T04 | H | ❌ plan overwritten | ✅ | ✅ Day 2 | Ownership check `trainer_id = me AND role='member'` → 403 + log |
| F05 | CSRF on all POST forms | T05 | M | ❌ goals changed | ✅ | ✅ Day 2 | Synchroniser token on every form; `SameSite=Lax` |
| F06 | API IDOR returns any member incl. password hash | T09 | C | ❌ 200 + hash | ✅ | ✅ Day 2 + Break | Ownership check + DTO (masked phone, no secrets); **Break:** same 403 for missing ids, explicit columns |
| F07 | SQL error + query shown to user | T11 | M | ❌ | ✅ | ✅ Day 2 + Break | Generic messages; **Break:** global 4xx/5xx and last-resort handlers |
| F08 | Stored XSS via `goals\|safe` | T12 | H | ❌ script runs on trainer page | ✅ | ✅ Day 2 + Break | Removed `\|safe` (auto-escaping); **Break:** CSP `script-src 'none'` |
| F09 | Passwords as unsalted MD5 | R03 | H | ❌ | ✅ | ✅ Day 2 → Day 4 + Break | Argon2id with rehash-on-login; **Break:** MD5 no longer accepted at all |
| F10 | Live SMS API key in source | T10 | H | ❌ | ✅ | ✅ Day 4 + Break | Env var, no default; key rotated; docs redacted; gitleaks hook |
| F11 | No brute-force protection on login | Day 3 | H | ❌ | ✅ | ✅ Day 4 | 5 fails/username, 20/IP per 15 min → 15-min block, all logged |
| F12 | Weak passwords accepted (`password1234`, `abc`) | Day 3 | M | ❌ | ✅ | ✅ Day 4 + Break | 12–128 chars + blocklist; **Break:** blocklist grown from 50 to 5,048 (ASVS 6.2.4) |
| F13 | Copied cookie works after logout | Day 3 | M | ❌ | ✅ | ✅ Day 4 | Server-side sessions; `POST /logout` deletes the row |
| F14 | No idle timeout | Day 3 | M | ❌ | ✅ | ✅ Day 4 | 15-min idle / 8-h absolute, server-enforced |
| F15 | Role/user read from cookie (forged `role: trainer`) | T15 | C | ❌ trainer dashboard | ✅ | ✅ Day 4 | `load_session()` loads id + role from DB every request |
| F16 | Cookie missing `Secure` / `SameSite` | Day 3 | M | ❌ | ✅ | ✅ Day 4 | `HttpOnly`, `Secure` (default), `SameSite=Lax` |
| F17 | Trainer (health data) protected by password only | Day 4 task | H | ❌ | ✅ | ✅ Day 4 | TOTP MFA with QR enrolment for trainers |
| F18 | TOTP code reusable | Day 4 | M | ❌ (no MFA) | ✅ | ✅ Day 4 | Last-used time step stored; replays rejected |
| F19 | Debug mode on (Werkzeug debugger = code execution) | **Break** | H | ❌ | ❌ | ✅ Break | `debug=False`, always |
| F20 | Weak security headers (no `frame-ancestors`, `script-src`, `Permissions-Policy`, `no-store`) | **Break** | M | ❌ | ❌ | ✅ Break | Strict CSP, Permissions-Policy, COOP/CORP, `Cache-Control: no-store`, HSTS behind HTTPS |
| F21 | No request size limit (100 KB accepted) | **Break** | L | ❌ | ❌ | ✅ Break | `MAX_CONTENT_LENGTH` 64 KB, form memory 32 KB, 50 parts → 413 + log |
| F22 | No field length / format validation | **Break** | L | ❌ | ❌ | ✅ Break | Limits on name, username, phone, goals, notes, plan; booking date/time allow-list |
| F23 | Users cannot change their password | **Break** (ASVS 6.2.2) | M | ❌ | ❌ | ✅ Break | `/account`: change with current password, ends all other sessions |
| F24 | Auth / access-denied events not in a security log | **Break** | M | ❌ | ❌ | ✅ Break | JSON-lines `logs/security.log` + append-only `audit_logs`; no secrets logged |
| F25 | Log injection (newline in username) | **Break** | L | ❌ | ❌ | ✅ Break | `clean_for_log()` strips CR/LF/control chars; JSON encoding |
| F26 | `gym.db` readable by every OS user | T06 | M | ❌ `0644` | ❌ | ✅ Break | `umask 077`, `chmod 600` DB, `0700` log dir |
| F27 | SMS flooding (one SMS per request) | T13 | M | ❌ 3 SMS | ❌ | ✅ Break | 1 SMS per user per minute + 5 requests/IP/15 min |
| F28 | Bookings not attributable (repudiation) | T08 | L | ❌ | ❌ | ✅ Break | `created_at`, `created_ip` on bookings + `SESSION_BOOKED` event |

## B. Findings verified by evidence (no runtime proof possible)

| ID | Finding | Origin | Sev | Fixed | Fix | Evidence |
|---|---|---|---|---|---|---|
| N01 | `gym.db` **and** `gym.db.bak` committed to Git (password hashes, TOTP seeds, health notes) | **Break** | H | ✅ Break | Removed from tracking, `.gitignore`d; DB is created on first run. History still holds them, so the trainers' TOTP must be re-enrolled. Demo passwords are public anyway | `git ls-files \| grep gym` → nothing |
| N02 | Training SMS key + MD5 hash in Git history and docs | T10 | M | ✅ Break (accepted for history) | Docs redacted; key rotated; 8 historical fingerprints reviewed in `.gitleaksignore`; history not rewritten (shared repo) | [security-reports/gitleaks.txt](security-reports/gitleaks.txt) |
| N03 | No secret scanning / SAST before commit | **Break** | M | ✅ Break | pre-commit: gitleaks v8.30.0 + Bandit 1.9.4 | `.pre-commit-config.yaml`; a test commit with a fake `ghp_` token was blocked by both hooks |
| N04 | Unpinned dependencies; fake placeholder hashes in `requirements.fixed.txt` / `dev-requirements.txt` | Day 2 | M | ✅ Break | `requirements.in` → `requirements.txt` with real hashes (pip-tools); dev tools split out; fake files removed | [security-reports/pip-audit.txt](security-reports/pip-audit.txt): **0 known vulnerabilities** |
| N05 | `Server: Werkzeug/3.1.9 Python/3.14` version disclosure | **Break** | L | ✅ Break | `Server: IronPeak` | `curl -I http://127.0.0.1:5050/login` |
| N06 | Unused / dead code | **Break** | L | ✅ Break | Removed `SMS_API_KEY` default, plain-text `reset_otp` column (dropped on migration), MD5 verification path, broken `day4_selenium_demo.py`, fake-hash `requirements.fixed.txt` | `git diff break-before..break-after` |
| N07 | Pages ran `SELECT *` (hashes / TOTP seeds loaded into templates) | **Break** | M | ✅ Break | Explicit column lists on every page and the API | `app.py` `member_home`, `trainer_home`, `api_member` |
| N08 | API: 404 for missing ids vs 403 for others' ids (enumeration) | **Break** | L | ✅ Break | Same 403 for both | `app.py` `api_member` |
| N09 | Health-note changes not attributable | T07 | M | ✅ Break | `notes_history` (who / when / IP / new values) + `HEALTH_NOTES_UPDATED` event | `app.py` `update_goals` |
| N10 | SQLite write-lock flooding | T14 | L | ⚠️ Partial | 5-s busy timeout instead of immediate failure; SQLite remains single-writer (move to PostgreSQL for production) | `app.py` `get_db` |
| N11 | Demo accounts with published passwords created on every install | **Break** (ASVS 6.3.2) | M | ✅ Break | Created only with `IRONPEAK_DEMO_DATA=1` | `app.py` `init_db` |
| N12 | No way to see or end other active sessions | **Break** (ASVS 7.5.2) | L | ✅ Break | `/account` session list + "Sign out other sessions" (password required) | `templates/account.html` |
| N13 | `Dockerfile.fixed` would crash (blocklist not copied; `/health` route missing); no `.dockerignore` | **Break** | L | ✅ Break | Copies `common-passwords.txt`, health check on `/login`, `.dockerignore` excludes `.git`, DB, logs, docs | `Dockerfile.fixed`, `.dockerignore` |
| N14 | Logout did not clear browser-side data | **Break** (ASVS 14.3.1) | L | ✅ Break | `Clear-Site-Data` on logout | `app.py` `logout` |
| N15 | Day 2 `ci.yml` (intentionally vulnerable) could run if pushed | Day 2 | M | ✅ Accepted | `.github/` kept local (git-ignored), so the vulnerable workflow never reaches GitHub Actions | `.gitignore` |

## D. Found by the Day 6 API tests (pytest, `tests/`)

| ID | Finding | Sev | Fixed | Fix | Test |
|---|---|---|---|---|---|
| N16 | Unlimited TOTP guessing: a correct password reset the failure counter, so password + 5 codes could be repeated forever | H | ✅ Day 6 | Counter cleared only after full authentication; TOTP failures count towards the lockout | `test_api4_totp_guessing_is_rate_limited` |
| N17 | Half-authenticated (TOTP pending) session got an HTML 302 from the API instead of JSON 401 | M | ✅ Day 6 | `login_required` answers JSON 401 on `/api/` | `test_api2_pending_mfa_session_cannot_use_api` + 5 matrix cells |
| N18 | API lockout answered 401 instead of 429 | L | ✅ Day 6 | `429` + `Retry-After` | `test_api4_login_is_rate_limited` |

## C. Accepted risks / out of scope (documented, not fixed)

| Item | Why accepted | ASVS |
|---|---|---|
| Members are single-factor | MFA mandatory for the privileged role only; offering member TOTP is the next step | 6.3.3 |
| No self-service recovery for a lost authenticator | Operator reset after identity check | 6.4.4 |
| SQLite not encrypted at rest | Training app on 127.0.0.1; production would use an encrypted DB volume | 14.2.4 |
| Logs not shipped to a central server | Single-host training deployment | 16.4.3 |
| Secrets in env vars, not a vault | No vault in the lab environment | 13.3.1 |
| Reset OTP printed to the console | Stand-in for the SMS gateway in the training copy; phone masked, never written to logs | — |
