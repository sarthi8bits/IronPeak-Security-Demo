# IronPeak Fitness: Zero Trust scorecard (CISA ZTMM v2.0)

*Group 6. Section for the Day 15 posture report. Rated honestly against our own code on 2 Dec 2026, after the Day 13 control.*

Stages: **Traditional → Initial → Advanced → Optimal**. A pillar gets the stage that **all** of its evidence supports, not its best function.

## 1. Scorecard: 5 pillars + 3 cross-cutting capabilities

| Pillar / capability | Stage | Evidence (file:line in `app.py` unless named) | Biggest gap | Next step |
|---|---|---|---|---|
| **Identity** | **Initial** | Argon2id hashes `:113`; lockout 5 per user / 20 per IP `:73`; TOTP MFA for trainers `:95` `:508`; server-side sessions with 15 min idle / 8 h absolute timeout `:68` `:410`; **Day 13:** step-up re-auth for health data `:101` `:705` | Members have **no MFA**; TOTP is phishable; no central IdP / SSO; identity is checked at login, not continuously | Passkeys (WebAuthn) for trainers, TOTP for members, Day 12 alerts as an identity-risk input |
| **Devices** *(design only)* | **Traditional** | Nothing checks the device. The session only stores the User-Agent `:382`, which Day 13 uses as a "session moved" signal `:656`. That string is attacker-controlled, so it isn't posture | Any laptop with the password + TOTP gets health data | **Design:** trainer laptops enrolled in MDM; device certificate (mTLS) or WebAuthn attestation; `authorize()` refuses health data from an unmanaged or unpatched device |
| **Networks** *(design only)* | **Traditional** | App binds to `127.0.0.1` only `:1258`; HSTS + Secure cookie when behind HTTPS `:575` `:60`. TLS, a proxy and segmentation are **not in the repo** | Flat network, no TLS designed in the code; the app serves plain HTTP itself | **Design:** TLS 1.3 reverse proxy as the only path to the app (mTLS proxy→app); app + DB in a private subnet; deny-all egress except the SMS gateway |
| **Applications & Workloads** | **Initial → Advanced** ✅ *(moved today)* | **Day 13:** one policy decision point `authorize()` `:686` decides every member-record access from context (role, ownership, data sensitivity, auth age, IP/device change) `:662`, default deny, every decision logged; used by the API `:1209`, the trainer page `:1135` and plan updates `:1155`. Before: CSP / CSRF / headers `:543` `:558`; Day 11 CI gates (SAST, DAST, SCA, secrets, tests) on every PR | Policy lives inside `app.py` (not a separate engine); container base image not pinned by digest (`Dockerfile.fixed`) | Move the policy to a reviewed policy file (policy-as-code); pin the image digest; sign images |
| **Data** | **Initial** | Data minimisation: masked phone in API DTO `:1232`, least-privilege SELECTs `:1068`; DB file `0600` `:369` with `umask 077` `:36`; `Cache-Control: no-store`; **Day 13:** health data tagged *sensitive* in `POLICY_ACTIONS` `:649` | Health notes **and TOTP seeds are stored in plain text** in `gym.db`; no encryption at rest, no retention rule | Encrypt `health_notes` and `totp_secret` (AES-GCM, key from a secret manager); a classification label on every column; retention + deletion job |
| *Visibility & Analytics* | **Initial** | JSON security log `:214`, append-only `audit_logs` (DB triggers) `:254`, `logs/activity.log` (Day 12 add-on); Day 12 detector with 5 rules, nightly in CI (`security.yml:28`); **Day 13:** every policy decision is logged | Logs stay on the app host; the detector runs **once a night**, not in real time; no SIEM, no alerting | Ship logs to a SIEM; run the detector continuously; alert on `POLICY_STEP_UP_REQUIRED` bursts |
| *Automation & Orchestration* | **Initial** | Day 11 pipeline blocks a merge on P1 / failed tests / secrets (`.github/workflows/security.yml`); automatic lockout `:482`; all sessions revoked on password change / reset `:915` `:1054` | Detector alerts don't change anything automatically: an attacker flagged at 02:00 still has access | Risk-based response: a detector alert puts the user / IP on a list that `authorize()` reads → step-up or block |
| *Governance* | **Initial** | Threat model (Day 1), ASVS checklist + findings (Day 5), `SECURITY.md`, reviewed allowlists with mandatory reasons (`.secretscan-allow`), this scorecard | The access policy is code, reviewed only through PRs; no periodic review of trainer↔member assignments | Policy file with an owner + review date; quarterly access review of trainer assignments |

## 2. NIST SP 800-207: the 7 tenets

| # | Tenet (short) | Verdict | Why |
|---|---|---|---|
| 1 | All data sources and services are resources | **Partly** | Every page and API route is access-controlled, and today we removed the assistant add-on's fallback that trusted a value in the cookie (`addons/assistant.py:161`). The DB file and logs are protected only by file permissions. |
| 2 | All communication is secured regardless of network location | **Partly** | Secure + HttpOnly + SameSite cookies and HSTS when behind HTTPS. But the app itself speaks plain HTTP, and TLS is only a design (Networks pillar). |
| 3 | Access is granted per session, per resource | **Meet** *(Day 13)* | Each request is authorised on its own; health data needs a proof of identity ≤ 5 min old; a step-up issues a **new** session id; ownership is checked per record. |
| 4 | Access is decided by dynamic policy | **Partly** *(Day 13)* | `authorize()` uses identity, role, ownership, data sensitivity, auth age and IP/device change. **Missing:** device posture and behaviour (Day 12 alerts). |
| 5 | Integrity and posture of all assets are monitored | **Miss** | No device posture at all. Only our own code is measured (SAST / SCA / DAST in CI), not the machines that use it. |
| 6 | Authentication and authorisation are dynamic and strictly enforced before access | **Partly** | Enforced server-side on every request (`load_session` `:410`), MFA for trainers, step-up for health data. But **members have no MFA**. |
| 7 | Collect information and use it to improve posture | **Partly** | We collect a lot (security log, audit table, activity log, nightly detector), but nothing flows back into access decisions yet. |

**Score: 1 met, 5 partly met, 1 missed.**

## 3. The Day 13 control: one central policy function with step-up

**What changed:**
- **Before:** a trainer's session, once created, could read assigned members' health notes for up to 8 hours, from any device the cookie was copied to.
- **Now:** every access to a member record goes through `authorize(action, member)` (`app.py:686`). It returns:
  - **allow** when the record is your own, or you are the assigned trainer with a fresh proof of identity;
  - **step-up** when the trainer's last proof of identity is more than 5 minutes old, or the session moved to a new IP / device;
  - **deny** when the record isn't yours, the action isn't in the policy, or the record doesn't exist.

**Every decision is logged:** `POLICY_ALLOW`, `POLICY_STEP_UP_REQUIRED` or `POLICY_DENIED`, with the reason, in `logs/security.log` and the `audit_logs` table.

**Step-up:**
- Trainers enter a **new** TOTP code; users without MFA enter their password again.
- Web: `/step-up` (`:939`). API: `POST /api/v1/step-up` (`:956`).
- Failures share the login lockout budget.
- Success issues a new session id with `auth_time = now`.

**Proof:**
- [evidence/before.txt](evidence/before.txt) vs [evidence/after.txt](evidence/after.txt): the same request returns `200` + health notes before, and `401 step-up required` after, with the decision logged.
- `tests/test_zero_trust.py`: 9 tests.

## 4. Weakest pillar: Devices

**Devices is the weakest pillar, at Traditional.** The app has **no idea what device** is asking for a member's health notes:
- A trainer's password + TOTP on an unpatched home laptop (or on a cafe PC with a keylogger) gets exactly the same access as on a managed gym laptop.
- Day 13's "session moved" check only compares the User-Agent string, which the client chooses itself. So it catches a careless cookie theft, not a deliberate one.

Of the pillars we can fix in code, **Data** is weakest: health notes and TOTP seeds sit unencrypted in `gym.db`. Anyone who copies that file reads every medical note and can clone every trainer's authenticator.
