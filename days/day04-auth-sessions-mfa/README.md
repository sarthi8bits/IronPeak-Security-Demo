# Day 4: Fix Authentication & Sessions, Add MFA

Argon2id with rehash-on-login, password policy, lockout, server-side sessions (rotation, timeouts, real logout),
authorisation from the database, and TOTP MFA with QR enrolment for trainers.

| File | What |
|---|---|
| [Day4_Auth_Sessions_MFA.pptx](Day4_Auth_Sessions_MFA.pptx) | Presentation (12 slides, MCQs in the notes) |
| [demo-steps.md](demo-steps.md) | How to test and demo every fix (terminal + curl) |
| [browser-demo.md](browser-demo.md) | Browser demo: old app (v1.0) vs fixed app side by side |
| [`/scripts/day4_proofs.py`](../../scripts/day4_proofs.py) | 11 automated before/after proofs |

```bash
python3 scripts/day4_proofs.py                       # fixed app   -> 11/11 attacks blocked
python3 scripts/day4_proofs.py <checkout of day4-before>   # before -> 1/11
```
Git: tag `day4-before` → commit `f8a5ef4`.
