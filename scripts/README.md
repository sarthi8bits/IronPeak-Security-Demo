# scripts/

| Script | What | Run |
|---|---|---|
| `security_proofs.py` | Re-runs all 28 findings (Days 2–5) against a throw-away copy of any app version | `python3 scripts/security_proofs.py [app-dir] [--markdown]` |
| `day4_proofs.py` | Day 4 authentication / session proofs (11) | `python3 scripts/day4_proofs.py [app-dir]` |
| `report_parser.py` | Day 9: Bandit + Semgrep + ZAP JSON → de-duplicated, scored plan (`plan.csv`, `summary.md`); stdlib only | `python3 scripts/report_parser.py --out DIR --scan LABEL FILE... [--scan LABEL FILE...]` |
| `trend.py` | Day 11: one `trend.csv` line per pipeline run (`add`), combine runs (`merge`) | `python3 scripts/trend.py add --reports DIR --label L --csv trend.csv` |
| `run_pipeline_local.sh` | Day 11: the GitHub pipeline, step for step, on your machine (exit 1 = gate failed) | `scripts/run_pipeline_local.sh <git-ref> <label> [--trend FILE]` |
| `dast_scan.py` | Day 8: drives a local ZAP daemon. Baseline + logged-in active scans as member and trainer, HTML + JSON reports | `ZAP_API_KEY=… python3 scripts/dast_scan.py {original,hardened} <out-dir> [--app-dir DIR]` |

Without an argument both test this repository's app. Pass another folder (e.g. a `git worktree` of an old commit,
or `../G6_IronPeak_Gym_older_version`) to test that version. The real `gym.db` is never modified.
