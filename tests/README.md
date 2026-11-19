# API Security Tests (Day 6)

pytest + requests tests that attack the IronPeak API over HTTP. The tests start the app themselves on
`127.0.0.1` (random free port) with a fresh demo database, so every run starts from the same state.

```bash
python3 -m pip install -r dev-requirements.txt      # includes pytest + requests

pytest -v                                            # hardened app (this checkout)

git worktree add ../original 9973483                 # first commit = original app
APP_DIR=../original pytest -v                        # most tests FAIL here
git worktree remove ../original
```

| Run | Result | Output |
|---|---|---|
| Original app (first commit `9973483`) | **40 failed, 14 passed** | [original.txt](../days/day06-api-security-tests/results/original.txt) |
| Hardened app before the Day 6 fixes (tag `day6-before`) | **8 failed, 46 passed** | [hardened_before_fix.txt](../days/day06-api-security-tests/results/hardened_before_fix.txt) |
| Hardened app after the Day 6 fixes | **54 passed** | [hardened.txt](../days/day06-api-security-tests/results/hardened.txt) |

## 1. API endpoints

| Endpoint | Purpose | Auth |
|---|---|---|
| `POST /api/v1/login` | JSON login for the mobile app: `{"username", "password", "totp"}` (`totp` for trainers) | none → sets session cookie |
| `GET /api/v1/members/<id>` | One member profile (masked phone, no secrets) | session cookie |

The mobile app shares its session with the web app, so the matrix also covers the two role pages
(`/member`, `/trainer`) and the trainer function `POST /trainer/plan` (function-level authorisation).

## 2. Role × endpoint matrix (expected status)

Users: rahul (id 3, member of coach.vikas) · sneha (4, member of coach.anjali) · tejas (5, member of coach.vikas) ·
coach.vikas (1, trainer) · coach.anjali (2, trainer, used **after the password step only**).

| Endpoint | Anonymous | Bad token | Member (rahul) | Trainer (vikas) | Trainer, MFA pending |
|---|---|---|---|---|---|
| `GET /api/v1/members/3` (self / assigned) | 401 | 401 | **200** | **200** | 401 |
| `GET /api/v1/members/4` (other trainer's member) | 401 | 401 | 403 | 403 | 401 |
| `GET /api/v1/members/5` (vikas's other member) | 401 | 401 | 403 | **200** | 401 |
| `GET /api/v1/members/1` (a trainer record) | 401 | 401 | 403 | 403 | 401 |
| `GET /api/v1/members/999` (does not exist) | 401 | 401 | 403 | 403 | 401 |
| `GET /member` | 302 → login | 302 → login | **200** | 403 | 302 → /mfa |
| `GET /trainer` | 302 → login | 302 → login | 403 | **200** | 302 → /mfa |
| `POST /trainer/plan` (member 5) | 403 (no CSRF) | 403 (no CSRF) | 403 | **302** (saved) | 302 → /mfa |
| `POST /api/v1/login` | 200 member / **401** trainer without `totp` / **429** after 5 failures / **413** body > 64 KB | | | | |

All 35 cells of the first seven rows are executed by `test_access_matrix.py` (one test per cell).

## 3. Tests and OWASP API Security Top 10 (2023)

| # | Test | OWASP API 2023 | Original | Hardened |
|---|---|---|---|---|
| 1 | `test_access_matrix` (35 cells) | API1, API2, API5 | 11 / 35 pass | 35 / 35 |
| 2 | `test_api1_member_cannot_read_another_member` | **API1** BOLA | ❌ 200 | ✅ 403 |
| 3 | `test_api1_trainer_cannot_read_unassigned_member` | **API1** BOLA | ❌ 200 | ✅ 403 |
| 4 | `test_api1_unknown_id_looks_like_forbidden_id` | **API1** BOLA (enumeration) | ❌ 404 vs 200 | ✅ |
| 5 | `test_api3_profile_returns_only_allowlisted_fields` | **API3** property level | ❌ `password`, `reset_otp` | ✅ |
| 6 | `test_api3_profile_never_exposes_credentials` | **API3** property level | ❌ | ✅ masked phone |
| 7 | `test_api3_mass_assignment_cannot_change_role` | **API3** property level (write) | ✅ | ✅ |
| 8 | `test_api5_member_cannot_call_trainer_function` | **API5** function level | ✅ | ✅ |
| 9 | `test_api5_forged_role_cookie_gets_no_trainer_function` | **API5** function level | ❌ trainer access | ✅ |
| 10 | `test_api2_no_token_is_401_json` | **API2** authentication | ❌ 302 HTML | ✅ 401 JSON |
| 11 | `test_api2_bad_token_is_401` | **API2** authentication | ❌ 302 | ✅ |
| 12 | `test_api2_token_is_dead_after_logout` | **API2** authentication | ❌ 200 | ✅ |
| 13 | `test_api2_login_errors_do_not_reveal_usernames` | **API2** authentication | ✅ | ✅ |
| 14 | `test_api2_trainer_api_login_requires_totp` | **API2** authentication | ❌ 200 | ✅ |
| 15 | `test_api2_pending_mfa_session_cannot_use_api` | **API2** authentication | ❌ 200 | ✅ (bug fixed Day 6) |
| 16 | `test_api8_security_headers_on_api_responses` | **API8** misconfiguration | ❌ | ✅ |
| 17 | `test_api8_api_errors_are_generic_json` | **API8** misconfiguration | ❌ HTML 405 | ✅ |
| 18 | `test_api4_oversized_request_body_rejected` | **API4** resource consumption | ❌ 401 | ✅ 413 |
| 19 | `test_api4_login_is_rate_limited` | **API4** + API2 | ❌ 200 | ✅ 429 (fixed Day 6) |
| 20 | `test_api4_totp_guessing_is_rate_limited` | **API4** + API2 | ❌ 200 | ✅ 429 (**bug fixed Day 6**) |

Not applicable to this app: API6 (no sensitive business flows such as purchases), API7 (no server-side
URL fetching), API9 (single documented API version), API10 (no third-party APIs consumed).

## 4. Bugs the tests found in the hardened app (we had missed them)

**1. Unlimited TOTP guessing (API2/API4, high).** `authenticate()` cleared the failed-login counter as soon as
the **password** was correct. An attacker who knows a trainer's password could log in, try 5 TOTP codes, log in
again (counter reset), and repeat forever. The security proofs never tried this, because they always used the right code.
*Fix:* failures are cleared only after **full** authentication (`clear_login_failures()` after TOTP),
and wrong TOTP codes count towards the same 5-per-15-minutes lockout.

**2. Half-logged-in session on the API (API2, medium).** After the password step, a trainer's
session got an HTML `302 → /mfa` from the API instead of a JSON `401`. No data leaked, but the mobile client could
not handle the response. *Fix:* `login_required` returns JSON 401 for `/api/` paths while TOTP is pending.

**3. Lockout reported as 401 (API4, low).** Clients could not tell "wrong password" from "slow down".
*Fix:* `/api/v1/login` returns **429 Too Many Requests** with `Retry-After: 900`.
