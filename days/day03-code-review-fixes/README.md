# Day 3: Code Review, Breach Scenarios and Fixes

Eight attacks against v1.0, each reproduced and then fixed.

| File | What |
|---|---|
| [BREACH_SCENARIOS_AND_FIXES.md](BREACH_SCENARIOS_AND_FIXES.md) | Each scenario: vulnerability, root cause, proof of concept, fix, verification |
| [HANDS_ON_LAB_GUIDE.md](HANDS_ON_LAB_GUIDE.md) | Step-by-step runbook to perform and verify all 8 attacks |

Scenarios: SQL injection login bypass · stored XSS · API IDOR · trainer BOLA · OTP brute force · CSRF ·
verbose error leakage · hardcoded secrets / MD5. All are re-tested today by
[`scripts/security_proofs.py`](../../scripts/security_proofs.py) (F01–F10).
