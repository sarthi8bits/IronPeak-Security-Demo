# Day 12: Detect, Then Defend the AI

Day 12 adds runtime activity logging (`logs/activity.log`), a Python anomaly detector (`detect.py`), and a mock AI assistant (`/assistant` via `addons/assistant.py`) hardened with 5 guardrails.

> **Important:** The AI assistant uses a deterministic mock (`mock_llm()`). No real LLM, external model, or API key is connected.

## Folder Contents

| File | Purpose |
|---|---|
| [`detect.py`](detect.py) | Part A anomaly detector (4 baseline rules + 1 custom `authz_probe` rule, stdlib only) |
| [`run_live_attacks.py`](run_live_attacks.py) | Reproducible live attack & proof runner for Part A (`logs/activity.log`) and Part B (`/assistant`) |
| [`content.md`](content.md) | Complete Day 12 engineering dump, OWASP LLM Top 10 & MITRE ATLAS mapping, and 9-slide Day 13 PPT content |
| [`evidence/sample_alerts.json`](evidence/sample_alerts.json) | Detector JSON output on `logs/sample_activity.log` (4/4 attacks found, 0 false alarms) |
| [`evidence/before_attacks.txt`](evidence/before_attacks.txt) | Proof of all 5 AI attacks succeeding before guardrails + live `activity.log` detection |
| [`evidence/after_attacks.txt`](evidence/after_attacks.txt) | Proof of all 5 AI attacks failing after guardrails |
| [`AddOns_Day12/`](AddOns_Day12/) | Original unmodified course add-on package |

## Quick Run

```bash
# 1. Generate 2 weeks of sample logs (643 events)
venv/bin/python addons/make_sample_logs.py

# 2. Run detector on sample logs
venv/bin/python days/day12-detect-and-defend-ai/detect.py logs/sample_activity.log

# 3. Run full test suite (Day 6 + Day 12 = 71 tests)
venv/bin/python -m pytest -q
```
