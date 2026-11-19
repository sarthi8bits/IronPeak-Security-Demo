# scripts/

| Script | What | Run |
|---|---|---|
| `security_proofs.py` | Re-runs all 28 findings (Days 2–5) against a throw-away copy of any app version | `python3 scripts/security_proofs.py [app-dir] [--markdown]` |
| `day4_proofs.py` | Day 4 authentication / session proofs (11) | `python3 scripts/day4_proofs.py [app-dir]` |

Without an argument both test this repository's app. Pass another folder (e.g. a `git worktree` of an old commit,
or `../G6_IronPeak_Gym_older_version`) to test that version. The real `gym.db` is never modified.
