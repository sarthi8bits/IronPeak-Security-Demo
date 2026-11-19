# IronPeak Fitness: Security Documentation

The security rules the app enforces, written down so they can be reviewed and tested.
Each section names the ASVS 5.0 requirement it documents. Status per requirement: [ASVS_CHECKLIST.md](days/day05-break-project-hardening/ASVS_CHECKLIST.md).
Every finding and its proof: [SECURITY_FINDINGS.md](days/day05-break-project-hardening/SECURITY_FINDINGS.md).

---

## 1. Authentication (ASVS 6.1.1, 6.1.2, 6.1.3, 6.3.4)

### 1.1 Authentication pathways
| Pathway | Who | Factors | Controls |
|---|---|---|---|
| `POST /login` (web) | members | password | throttling + lockout, generic errors, timing-equalised |
| `POST /login` → `/mfa` (web) | trainers | password + TOTP (RFC 6238) | as above, plus TOTP: 5 wrong codes end the session; codes are single-use |
| `POST /api/v1/login` (JSON, mobile app) | members / trainers | password (+ `"totp"` for trainers) | same `authenticate()` function and limits as the web login |
| `/forgot` → `POST /reset` | everyone | SMS OTP (6 digits) → new password | 10-min lifetime, 3 attempts, 1 SMS per user per minute, 5 requests per IP per 15 min. **Does not bypass MFA**: trainers still need TOTP at the next login |
| `POST /account/password` | signed-in users | current password | counts towards the lockout |

There are no other ways to sign in (no remember-me, no API keys, no SSO).

### 1.2 Anti-automation (credential stuffing / brute force)
| Control | Limit |
|---|---|
| Failed logins per username | 5 in 15 min → that username is blocked for 15 min (also for unknown usernames, so it reveals nothing) |
| Failed logins per IP | 20 in 15 min → IP blocked (password spraying) |
| Wrong TOTP codes | count towards the same 5-per-username budget; 5 in one session → session destroyed. The counter is cleared only after **full** authentication (password + TOTP) |
| API answer when blocked | `429 Too Many Requests` + `Retry-After: 900` |
| Reset OTP | 3 wrong codes → code revoked; 1 SMS per user per minute; 5 requests per IP per 15 min |
| Request size | 64 KB body, 32 KB form fields, 50 form parts |

### 1.3 Password policy (ASVS 6.2)
- 12–128 characters, any characters, **no composition rules**, no forced rotation.
- Rejected if on the blocklist `common-passwords.txt`: 5,048 entries. These are context words plus the first 5,000 passwords of 12+ characters from the SecLists xato-net top-1M breach corpus.
- **Context-specific words** (also rejected anywhere inside a password): `ironpeak`, `password`, `qwerty`, `123456`, `letmein`, `welcome`, plus the user's own username.
- Stored with **Argon2id** (argon2-cffi defaults: t=3, m=64 MiB, p=4, random salt). Older scrypt hashes are re-hashed on the next successful login. Unsalted MD5 hashes from v1.0 are no longer accepted.

---

## 2. Sessions (ASVS 7.1.1, 7.1.2)

| Rule | Value |
|---|---|
| Token | random 256-bit id (`secrets.token_urlsafe(32)`), stored server-side as SHA-256 in the `sessions` table; the cookie carries nothing else but the CSRF token |
| Cookie | `ironpeak_session`, `HttpOnly`, `SameSite=Lax`, `Secure` (default; `COOKIE_SECURE=0` only for local http) |
| Inactivity timeout | **15 minutes** |
| Absolute lifetime | **8 hours**, then the user must sign in again |
| New id issued | at every login, after the TOTP step, and after a password change |
| Logout | `POST /logout` with CSRF token, deletes the server-side row, sends `Clear-Site-Data` |
| Concurrent sessions | allowed (phone + laptop). Users see them on **/account** and can sign out all others after re-entering their password |
| Password change / reset | terminates **all** sessions of that user |

---

## 3. Authorisation rules (ASVS 8.1.1, 8.1.2)

Decisions are made on the server from the `users` table on every request. Nothing in the cookie is trusted.

| Resource / action | Member | Trainer | Not signed in |
|---|---|---|---|
| `/member`: own plan, bookings, goals, health notes | own record only | ✗ 403 | → login |
| `POST /goals`: write **goals, health_notes** | own record only | ✗ | ✗ |
| `POST /book` | own bookings, own trainer | ✗ | ✗ |
| `/trainer`: assigned members incl. phone + health notes | ✗ 403 | members with `trainer_id = self` | ✗ |
| `POST /trainer/plan`: write **workout_plan** | ✗ | assigned members only (else 403 + log) | ✗ |
| `GET /api/v1/members/<id>` | own id only | assigned members only | 401 |
| `/account`: password, own sessions | own | own | ✗ |

**Field-level rules:** members can never write `workout_plan`, and trainers can never write `goals`/`health_notes`.
The API never returns `password`, OTP or TOTP fields, and the phone number is masked to its last 4 digits.
A missing record and a forbidden record get the same 403, so ids cannot be enumerated.

---

## 4. Data classification (ASVS 14.1.1, 14.1.2)

| Data | Class | Protection |
|---|---|---|
| Health notes, goals | **Sensitive personal data** (DPDP Act 2023) | member + assigned trainer only; change history in `notes_history`; never logged; `Cache-Control: no-store` |
| Phone number | Personal data | shown to the member's trainer; masked in API and console; never logged |
| Password hashes, TOTP seeds, reset-OTP digests | **Secret** | never leave the server; not selected by any page query; DB file `0600` |
| Session ids, CSRF tokens | **Secret** | cookie only (`HttpOnly`); DB stores SHA-256 of the id |
| Audit / security logs | Internal | `0600` files, append-only table; contain user id, IP and username, no secrets |
| Plans, bookings | Internal | owner / assigned trainer only |

Known gap: SQLite is not encrypted at rest (see ASVS 14.2.4 in the checklist).

---

## 5. Logging inventory (ASVS 16.1.1, 16.2.x)

| Destination | What | Format | Protection |
|---|---|---|---|
| `logs/security.log` | every security event (below) | one JSON object per line, UTC ISO-8601 time | dir `0700`, file `0600`, control characters stripped (log injection) |
| `audit_logs` table (gym.db) | same events | row per event | append-only (UPDATE/DELETE triggers abort) |
| `logs/error.log` | unexpected exceptions with stack trace | text | `0600`; users only see a generic message |
| console (stdout) | **mock** SMS with the reset OTP (training stand-in for the SMS gateway) | text | phone masked; never written to the logs |

Fields per event: `ts`, `event`, `outcome`, `user_id`, `ip`, `method`, `path`, `user_agent`, `details`.
**Never logged:** passwords, OTP/TOTP codes, session ids, CSRF tokens, health notes.

Events: `LOGIN_SUCCESS`, `LOGIN_FAILED`, `LOGIN_THROTTLED`, `LOGIN_PASSWORD_OK`, `API_LOGIN_*`, `MFA_ENROLLED`,
`MFA_FAILED`, `MFA_LOCKED`, `LOGOUT`, `SESSION_EXPIRED`, `PASSWORD_REHASHED`, `PASSWORD_CHANGED`,
`PASSWORD_RESET_SUCCESS`, `SESSIONS_REVOKED`, `REAUTH_LOGIN_FAILED`, `OTP_*`, `USER_REGISTERED`,
**access denied:** `ACCESS_DENIED_UNAUTHENTICATED`, `UNAUTHORIZED_ROLE_ACCESS`, `BOLA_ATTEMPT_BLOCKED`, `API_IDOR_BLOCKED`,
**control failures:** `CSRF_VERIFICATION_FAILED`, `INPUT_VALIDATION_FAILED`, `REQUEST_TOO_LARGE`, `UNHANDLED_ERROR`,
**data changes:** `HEALTH_NOTES_UPDATED`, `PLAN_UPDATED`, `SESSION_BOOKED`.

Known gap: logs stay on the same host (no central log server / SIEM).

---

## 6. Configuration, secrets and communication (ASVS 13.1.1, 13.1.4, 13.3)

| Secret | Where | Rotation |
|---|---|---|
| `SECRET_KEY` (signs cookies, keys the OTP HMAC) | environment variable only; app refuses to start if missing or < 32 chars | every 90 days and immediately on suspected leak (signs everyone out) |
| `SMS_API_KEY` (future real SMS gateway) | environment variable only; no default in code | on provider schedule / on leak. The old training key in Git history is treated as compromised |
| TOTP seeds | `users.totp_secret` | re-enrol on device loss (`UPDATE users SET totp_secret=NULL ...` by an operator) |

**Communication:** the app talks only to its local SQLite file (`gym.db`, `0600`, 5-second lock timeout) and,
in production, an SMS gateway. It makes no other outbound requests. The browser may load resources only from the app itself (CSP `default-src 'self'`).

**Deployment rules:** debug mode is always off. Run behind HTTPS with `COOKIE_SECURE` unset. Only `app.py`,
`common-passwords.txt`, `templates/` and `requirements.txt` go into the image (`.dockerignore`, `Dockerfile.fixed`, non-root user).
The `Server` header does not reveal versions.

---

## 7. Developer workflow

```bash
python3 -m pip install -r dev-requirements.txt
pre-commit install                    # gitleaks + Bandit on every commit
pre-commit run --all-files
pip-audit -r requirements.txt --require-hashes
python3 scripts/security_proofs.py    # re-run every finding's proof (expects 28/28 fixed)
```
Dependencies are pinned with hashes: edit `requirements.in`, then
`pip-compile --generate-hashes --strip-extras -o requirements.txt requirements.in`.
