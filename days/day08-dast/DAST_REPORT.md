# Day 8: DAST with OWASP ZAP

The original app (first commit `9973483`) and the hardened app, scanned with **OWASP ZAP 2.17.0**, logged in, on 127.0.0.1 only.

## 1. How we scanned

| Step | What | Per version |
|---|---|---|
| Baseline (passive) | Public pages explored through the ZAP proxy + spider; passive rules only | `baseline` |
| Logged-in explore + active scan, role **member** | rahul logs in through ZAP (web + API), edits goals, books a session, opens the API; then spider + **active scan** with that session | `active-member` |
| Logged-in explore + active scan, role **trainer** | coach.vikas logs in (incl. **TOTP** on the hardened app), saves a plan, reads members; spider + active scan | `active-trainer` |

- **Automation:** [`scripts/dast_scan.py`](../../scripts/dast_scan.py) drives ZAP through its API. The "manual explore" is a scripted browser-style session sent through the ZAP proxy, so the scans are repeatable.
- **Session:** the logged-in cookie is added to every scanner request with a ZAP *Replacer* rule. `/logout` is excluded so the scanner cannot end its own session.
- **Fresh database:** every scan starts the app on a fresh copy with a new database. That's the "reset the .db after every active scan" step.
- **Coverage check:** the hardened trainer scan sent **8,545 requests**. Logged-in pages answered `200` (`/trainer`, `/account`, `/api/v1/members/3`) and the forbidden member `403`, so the session really was authenticated.
- **Reports:** saved as HTML and JSON (ZAP traditional reports) in [`reports/`](reports/). The JSON files are needed on Day 9.

```bash
# ZAP daemon (Java 17+; ZAP 2.17.0 cross-platform package, SHA-256 verified)
zap.sh -daemon -silent -host 127.0.0.1 -port 8090 -config api.key=$ZAP_API_KEY \
       -config api.addrs.addr.name=127.0.0.1 -config api.addrs.addr.regex=false
git worktree add ../original 9973483
ZAP_API_KEY=... python3 scripts/dast_scan.py original days/day08-dast/reports/original --app-dir ../original
ZAP_API_KEY=... python3 scripts/dast_scan.py hardened days/day08-dast/reports/hardened
```

## 2. Alert counts by risk (distinct alert types)

| Scan | High | Medium | Low | Info |
|---|---|---|---|---|
| **Original**, baseline | 0 | 3 | 2 | 2 |
| **Original**, member, active | **1** | 3 | 3 | 5 |
| **Original**, trainer, active | **1** | 3 | 3 | 5 |
| **Hardened**, baseline | 0 | 1 | 0 | 3 |
| **Hardened**, member, active | 0 | 1 | 0 | 5 |
| **Hardened**, trainer, active | 0 | 1 | 0 | 5 |
| **Hardened after Day 8 fix**, baseline | 0 | **0** | 0 | 3 |
| **Hardened after Day 8 fix**, member, active | 0 | **0** | 0 | 5 |
| **Hardened after Day 8 fix**, trainer, active | 0 | **0** | 0 | 5 |

**Original alerts:**
- **High:** SQL Injection (`POST /login`).
- **Medium:** Absence of Anti-CSRF Tokens · CSP Header Not Set · Missing Anti-clickjacking Header.
- **Low:** Cookie without SameSite · Server Leaks Version · X-Content-Type-Options Missing.

**Hardened alerts:**
- **Medium:** *CSP: style-src unsafe-inline* (fixed today).
- **Informational only** after the fix: Authentication Request Identified, Session Management Response Identified, User Agent Fuzzer, GET for POST, User Controllable HTML Element Attribute.

## 3. Top alerts verified by hand

Each one was re-tested with `curl` against fresh copies of both apps. The full transcript is in [verification.txt](verification.txt).

| # | Alert (risk) | Version | How we checked | Verdict |
|---|---|---|---|---|
| V1 | **SQL Injection** (High) | original | `username=' OR 1=1 --` → `302 Location: /`, then `/trainer` shows *Vikas Shetty*'s dashboard with *Rahul Mhatre*'s data | ✅ **Real**. Hardened: "Invalid username or password" |
| V2 | **Absence of Anti-CSRF Tokens** (Medium) | original | Forms have no token; a POST to `/goals` carrying only rahul's cookie and `Origin: http://evil.example` → `302`, and *CSRF-WAS-HERE* appears in his goals | ✅ **Real**. Hardened: `403` |
| V3 | **CSP Header Not Set** (Medium) | original | `curl -I /login`: no `Content-Security-Policy` | ✅ **Real** |
| V4 | **Missing Anti-clickjacking Header** (Medium) | original | No `X-Frame-Options` / `frame-ancestors`, so the page can be framed | ✅ **Real**. Also `Server: Werkzeug/3.1.9 Python/3.14.7` (version leak) |
| V5 | **CSP: style-src unsafe-inline** (Medium) | hardened | Header has `style-src 'self' 'unsafe-inline'`; `/login` alone had 5 inline `style=""` attributes | ✅ **Real** (weak config, not directly exploitable without an injection). **Fixed** |
| V6 | User Controllable HTML Element Attribute (Info) | hardened | `POST /forgot username="><script>alert(1)</script>` → `value="&#34;&gt;&lt;script&gt;…"` | ❌ **False positive**: Jinja escapes it |
| V7 | GET for POST (Info) | hardened | `GET /forgot?username=rahul` → `200`, **0 SMS sent** (GET only shows the form) | ❌ **False positive** |

## 4. Fix of the new DAST finding and re-scan

**Only DAST found this:** `style-src 'unsafe-inline'` in the hardened app.
SAST doesn't evaluate response headers, our Day 6 test only checked that the CSP *contains* `frame-ancestors`,
and our own review had accepted `'unsafe-inline'` because the templates used inline styles.

**Fix:**
- The `<style>` block in `base.html` moved to [`static/app.css`](../../static/app.css).
- All 42 inline `style="…"` attributes were replaced by named classes with the same declarations.
- The CSP is now `style-src 'self'`.

**Visual check:** 8 pages (login, register, forgot, error, member, account, mfa, trainer) were rendered with the old and new templates and pixel-diffed in headless Chrome.
- 4 pages are identical.
- The other 4 differ only in a 346×44 px strip at the autofocused input. Rendering the *same* old page twice differs in exactly that strip, so it's the blinking text cursor, not a styling change.

**Regression:** pytest 54/54, security proofs 28/28, Day 4 proofs 11/11.

**Re-scan** (`reports/hardened-after-fix/`): **0 High · 0 Medium · 0 Low** in all three scans.

## 5. SAST vs DAST vs tests: every flaw from our Day 3 list (and Days 4–6)

✅ found · ⚠️ partly · ❌ not found. "Nobody" means none of SAST, DAST or the Day 6 tests found it.
The last column shows who *did* find it: our own review / proof scripts (`scripts/security_proofs.py`) or gitleaks.

| Flaw | SAST (Day 7) | DAST (Day 8) | Day 6 tests | Nobody? | Also found by |
|---|---|---|---|---|---|
| T01/T16 SQL injection (login) | ✅ B608, tainted-sql | ✅ **High**, SQL Injection | ❌ | | proofs F01 |
| T02 hardcoded secret key | ✅ B105 | ❌ not visible at runtime | ✅ forged-cookie test with `ironpeak` | | proofs F02 |
| T03 OTP brute force (4 digits, no limit) | ⚠️ B311 weak RNG only | ❌ ZAP does not test attempt limits | ❌ | | proofs F03 |
| T04 trainer edits another trainer's member | ❌ | ❌ needs two users' data | ❌ | **Nobody** | proofs F04 |
| T05 no CSRF tokens | ❌ | ✅ **Absence of Anti-CSRF Tokens** | ❌ | | proofs F05 |
| T06 DB file permissions | ❌ | ❌ | ❌ | **Nobody** | proofs F26 |
| T07/T08 no audit trail | ❌ | ❌ | ❌ | **Nobody** | review, proofs F28 |
| T09 API IDOR + password hash in JSON | ✅ *custom rule only* | ❌ no notion of "someone else's" record | ✅ API1 + API3 tests | | proofs F06 |
| T10 SMS API key in source | ❌ | ❌ | ❌ | **Nobody** | **gitleaks** |
| T11 SQL error + query shown to user | ❌ | ❌ (no Application Error alert) | ❌ | **Nobody** | proofs F07 |
| T12 stored XSS via `goals\|safe` | ❌ template not scanned | ❌ payload stored by member, rendered for trainer: crosses roles/sessions | ❌ | **Nobody** | proofs F08 |
| T13 SMS flooding | ❌ | ❌ | ❌ | **Nobody** | proofs F27 |
| T14 SQLite lock DoS | ❌ | ❌ | ❌ | **Nobody** | review |
| T15 role trusted from cookie | ✅ *custom rule only* | ❌ needs the secret key | ✅ forged-role test | | proofs F15 |
| MD5 password hashing | ✅ B324 + 2 Semgrep | ❌ hashes never leave the server | ❌ | | proofs F09 |
| Debug mode | ✅ B201 + Semgrep | ❌ no unhandled error triggered | ❌ | | proofs F19 |
| Missing CSP / clickjacking / nosniff / version leak | ❌ | ✅ 4 alerts | ✅ API8 headers test | | proofs F20 |
| Cookie without SameSite / Secure | ❌ | ✅ SameSite (Secure only reported on HTTPS) | ❌ | | proofs F16 |
| No login lockout | ❌ | ❌ | ✅ API4 rate limit | | proofs F11 |
| No MFA for trainers | ❌ | ❌ | ✅ trainer-needs-TOTP | | proofs F17 |
| Copied cookie works after logout | ❌ | ❌ (logout excluded from scan) | ✅ token dead after logout | | proofs F13 |
| No idle timeout | ❌ | ❌ | ❌ | **Nobody** | proofs F14 |
| Day 6: unlimited TOTP guessing | ❌ | ❌ | ✅ **found it** | | – |
| Hardened: `style-src 'unsafe-inline'` | ❌ | ✅ **only DAST** | ❌ | | – (fixed Day 8) |

**Summary:**
- **SAST** finds dangerous *calls* (SQL strings, MD5, debug, hardcoded key).
- **DAST** finds what the *running app* sends back: injection that actually works, missing headers, cookie flags, missing CSRF tokens. It's blind to anything that needs knowledge of *who owns what*.
- **Our Day 6 tests** find authentication/authorisation logic because we wrote them with that knowledge.
- **9 flaws** were found by none of the three. They were caught only by manual review and our proof scripts, which is why we keep all of them.

## 6. Limits of this scan

- **ZAP's automated crawl and active rules:** they found **no** BOLA/IDOR, stored XSS across roles, rate-limit or business-logic flaws (see the table).
- **HTTP only:** the scans ran over plain `http://127.0.0.1`. `Secure`-cookie and HSTS checks only apply on HTTPS.
- **Active scan strength:** default scan policy, at most 20 minutes per scan. The small app finished each active scan in about 40 seconds, at around 8,500 requests.
