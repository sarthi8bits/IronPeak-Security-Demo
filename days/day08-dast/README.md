# Day 8: DAST with OWASP ZAP

Baseline (passive) + logged-in active scans as **member** and **trainer** of the original and the hardened app,
top alerts verified by hand, SAST vs DAST vs tests comparison, the one new DAST finding fixed and re-scanned.

| File | What |
|---|---|
| [day8.pptx](day8.pptx) | Presentation (9 slides, speaker notes per member) |
| [DAST_REPORT.md](DAST_REPORT.md) | Method, alert counts by risk, verified alerts, fix + re-scan, SAST vs DAST vs tests table |
| [verification.txt](verification.txt) | Raw curl transcript of the hand verification (V1–V7) |
| [reports/original/](reports/original/) | `baseline`, `active-member`, `active-trainer` as `.html` + `.json` (1 High, 3 Medium, 3 Low) |
| [reports/hardened/](reports/hardened/) | Same three scans before the fix (1 Medium: `CSP: style-src unsafe-inline`) |
| [reports/hardened-after-fix/](reports/hardened-after-fix/) | Re-scan after the fix: **0 High / 0 Medium / 0 Low** |
| [zap-plans/](zap-plans/) | **Run it yourself in the ZAP app**: Automation Framework plans (`ironpeak-hardened.yaml`, `ironpeak-original.yaml`) + step-by-step manual |
| [`/scripts/dast_scan.py`](../../scripts/dast_scan.py) | The automation: fresh DB per scan, logged-in explore through ZAP, spider, active scan, reports |

Only DAST found `style-src 'unsafe-inline'`. It was fixed by moving all CSS into [`/static/app.css`](../../static/app.css).
The JSON reports are kept for Day 9.
