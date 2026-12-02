# Day 13: Zero Trust scorecard + one ZT control

- **Scorecard and NIST SP 800-207 tenet map:** [scorecard.md](scorecard.md). This is the section for the Day 15 posture report.
- **Presentation:** [day13.pptx](day13.pptx) (9 slides, speaker notes per member).

## The control: one central policy function with step-up re-authentication

**Pillar moved:** Applications & Workloads, **Initial → Advanced** (access decided per request from context, not from a static role).

**Every read of a member's record (with health notes) and every workout-plan update now goes through `authorize()` in `app.py`:**

| Who / situation | Decision | What the user sees |
|---|---|---|
| A member reading their own record | **allow** | data |
| The assigned trainer, proof of identity ≤ 5 min old, same IP + device | **allow** | data |
| The assigned trainer, last proof > 5 min ago | **step-up** | web: "Health notes locked → Verify now"; API: `401 step-up required` |
| The same session cookie used from another IP / device | **step-up** | same as above |
| Not your record / not your member / unknown id / action not in policy | **deny** | `403` |

**Logging:** every decision is written to `logs/security.log` and the append-only `audit_logs` table, as `POLICY_ALLOW`, `POLICY_STEP_UP_REQUIRED` or `POLICY_DENIED`, with the action, the member id and the reason.

**Step-up:**
- A **new** TOTP code for trainers, or the password for users without MFA.
- Web page: `/step-up`. API: `POST /api/v1/step-up`.
- Failures count towards the normal login lockout.
- Success issues a **new session id** with a fresh `auth_time`.

**Setting:** `IRONPEAK_STEP_UP_SECONDS` (default `300`).

## Proof

| | |
|---|---|
| Before vs after, same request | [evidence/before.txt](evidence/before.txt) (commit `b369178`: still `200` + health notes after the window, nothing logged) vs [evidence/after.txt](evidence/after.txt) (`401 step-up required`, step-up, `200` again, a copied cookie gets `401`, all decisions logged) |
| Screenshots | [fresh login](evidence/1_trainer_fresh.png) · [notes locked](evidence/2_trainer_locked.png) · [step-up page](evidence/3_step_up.png) |
| Tests | `tests/test_zero_trust.py`: 9 tests. Full suite: **80 passed** |
| Pipeline gates | Bandit, Semgrep (registry + our rules), secret scanner: all clean. Our BOLA rule now also accepts "record handed to `authorize()`", with new rule tests |

To regenerate the before/after evidence:
```bash
venv/bin/python days/day13-zero-trust/prove_zt_control.py                                  # after
git worktree add /tmp/ip-before b369178
venv/bin/python days/day13-zero-trust/prove_zt_control.py --app-dir /tmp/ip-before         # before
git worktree remove /tmp/ip-before
```

## Live demo (Day 14, about 3 minutes)

Use a 60-second window so the class doesn't wait 5 minutes:

```bash
export SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export COOKIE_SECURE=0 IRONPEAK_STEP_UP_SECONDS=60
venv/bin/python app.py                                  # http://127.0.0.1:5050
tail -f logs/security.log | grep --line-buffered -E 'POLICY_|STEP_UP_'   # second terminal
```

1. Log in as `coach.vikas` / `Trainer@123` with the authenticator code. Rahul's health note ("Mild asthma") is visible, and the log shows `POLICY_ALLOW`.
2. Wait 60 s and reload `/trainer`. The note is replaced by **"Health notes locked"**, and the log shows `POLICY_STEP_UP_REQUIRED ... last proof of identity 61s ago`.
3. Click **Verify now**, enter a **new** code, and the note is back. The log shows `STEP_UP_SUCCESS` and then `POLICY_ALLOW`.
4. *(Optional)* Run `venv/bin/python days/day13-zero-trust/prove_zt_control.py` to show the API version and the copied-cookie case.

## Fixed along the way

- **`addons/assistant.py` and `addons/activity_log.py`** (Day 12) fell back to `session["user_id"]` from the cookie as the identity. That skipped the server-side session checks (idle timeout, MFA pending, revocation), and our own Semgrep rule flagged it. They now use only the server-side session.
- **`Dockerfile.fixed`** did not copy `addons/`, so the container would crash on start after Day 12. Fixed.
- **`.secretscan-allow`:** a reviewed entry for the Day 12 attack runner (a deliberately wrong password and a dummy `SECRET_KEY`). Without it, the Day 11 secrets gate failed on `main`.
