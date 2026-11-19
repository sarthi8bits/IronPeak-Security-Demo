# Day 5: Break Project, Harden Your App (presented 16 Nov)

Every earlier finding fixed and re-proven; debug off, security headers, request limits, least privilege;
pinned and audited dependencies; security logging; gitleaks + Bandit pre-commit; ASVS 5.0 checklist.

| File | What |
|---|---|
| [Break_Project_Hardening.pptx](Break_Project_Hardening.pptx) | Presentation (9 slides) |
| [SECURITY_FINDINGS.md](SECURITY_FINDINGS.md) | Findings table with the **Fixed** column (43 findings) |
| [ASVS_CHECKLIST.md](ASVS_CHECKLIST.md) | ASVS 5.0 V6, V7, V8, V13, V14, V16: 130 requirements with status and evidence |
| [reports/](reports/) | Evidence: proof runs (v1.0 0/28, before 18/28, after 28/28), pip-audit, Bandit, gitleaks |
| [`/SECURITY.md`](../../SECURITY.md) | Security policy documentation (kept at the root, where GitHub looks for it) |

```bash
python3 scripts/security_proofs.py                                   # -> 28/28 findings fixed
python3 scripts/security_proofs.py ../G6_IronPeak_Gym_older_version  # -> 0/28
```
Git: `git log break-before..break-after`.
