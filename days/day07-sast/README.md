# Day 7: SAST on Your App

Bandit and Semgrep (p/python, p/flask) on the original and hardened app, every finding triaged,
false negatives explained, two custom Semgrep rules from our own bugs, Bandit + Semgrep in pre-commit.

| File | What |
|---|---|
| [day7.pptx](day7.pptx) | Presentation (9 slides) |
| [SAST_TRIAGE.md](SAST_TRIAGE.md) | Findings count, triage table (TP / FP / AR), what SAST missed, custom rules |
| [results/original/](results/original/) | `bandit.json` (5), `semgrep.json` (4), `semgrep_custom.json` (11) |
| [results/hardened/](results/hardened/) | `bandit.json` (51 raw, test code only), `bandit_triaged.json` (0), `semgrep.json` (0), `semgrep_custom.json` (0) |
| [`/semgrep-rules/`](../../semgrep-rules/) | Custom rules `ironpeak.yml` and their unit tests |

```bash
python3 -m venv .venv-sast && .venv-sast/bin/python -m pip install --require-hashes -r sast-requirements.txt
.venv-sast/bin/semgrep --config semgrep-rules/ironpeak.yml app.py     # hardened -> 0 findings
.venv-sast/bin/semgrep --test semgrep-rules/                          # rule tests -> 2/2
```
The JSON files are kept for Day 9.
