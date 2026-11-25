# Day 11: Security Pipeline with Real Gates

[`.github/workflows/security.yml`](../../.github/workflows/security.yml) runs on **every PR and every push to `main`**,
and manually for any commit (`Actions → security → Run workflow → target_ref`).

Presentation: [day11.pptx](day11.pptx) (9 slides, speaker notes per member).

## What it runs

| # | Step | Tool | Gate? |
|---|---|---|---|
| 1 | SAST | Bandit · Semgrep `p/python` + `p/flask` · **our Semgrep rules** (incl. new `ironpeak-jinja-safe-filter`) | via parser |
| 2 | Dependencies | pip-audit on the app's `requirements.txt` | **yes** |
| 3 | Secrets in history | gitleaks 8.30.0 (SHA-256 checked) | **yes** |
| 4 | Our Day 10 tool | `tools/secret_scanner.py` | **yes** |
| 5 | Day 6 tests | pytest API security suite (+ new stored-XSS test) | **yes** |
| 6 | DAST | app started on **127.0.0.1:5050** in the runner → **ZAP baseline** (`ghcr.io/zaproxy/zaproxy:2.17.0`, pinned by digest) | via parser |
| 7 | Gate | Day 9 parser **`--fail-on P1`** over Bandit + Semgrep + our rules + ZAP | **yes** |
| 8 | Trend | `scripts/trend.py add` → one `trend.csv` line per run | – |
| 9 | Artifacts | **every report** uploaded (`security-reports-<label>-<run>`), even when the gate fails | – |

**How the gate works:**
- Every scanner step runs with `continue-on-error`, so all reports are always produced.
- The final **Security gate** step fails the job if any gating step failed.
- It also writes a table to the job summary.

**Hardening of the pipeline itself:**
- Actions are pinned to commit SHAs.
- `permissions: contents: read`.
- `persist-credentials: false`.
- Workflow inputs are passed through `env:` (no script injection).
- Tools are installed from hash-locked requirement files.
- **No secret in the repo:** `SECRET_KEY` comes from the GitHub Secret `CI_SECRET_KEY` if you set it (`gh secret set CI_SECRET_KEY`), otherwise from a random per-run value.

**Two checkouts:** the pipeline (tools, tests, rules) is always this commit, and the app under test (`target/`) can be any commit.
That is how the same gates run on the original v1.0 (`9973483`).

## Results: same pipeline, four app versions

[`trend.csv`](trend.csv):

| Run | Commit | Gate | Why |
|---|---|---|---|
| `original` | `9973483` | ❌ **FAIL** | 4 × P1 (SQLi, BOLA, cookie trust, …), 41 of 64 tests fail, 8 gitleaks leaks, 2 secrets, ZAP 3 Medium / 2 Low |
| `hardened` | `9f68dda` | ✅ **PASS** | 0 P1, 64 / 64 tests, 0 leaks, 0 secrets, ZAP informational only |
| `pr-reintroduce-safe` | `dae2908` | ❌ **FAIL** | `{{ m.goals\|safe }}` caught **twice**: Semgrep `ironpeak-jinja-safe-filter` → P1 (8.4, CWE-79) **and** `test_xss_member_goals_are_escaped_on_trainer_page` fails |
| `pr-revert` | `4d9181f` | ✅ **PASS** | back to 0 P1, 64 / 64 tests |

These four lines came from **local runs of the same steps** ([`scripts/run_pipeline_local.sh`](../../scripts/run_pipeline_local.sh), output in
[local-pipeline-runs.txt](local-pipeline-runs.txt)), because **GitHub Actions does not start any workflow in this repository yet**.

> ⚠️ **GitHub status, 25 Nov:** every run, including a one-line `echo` test workflow, ends in `startup_failure` before any step.
> That points to the account (private-repo Actions minutes / spending limit / payment), not the workflow.
> `actionlint` reports no problems. Once Actions starts, do the live runs below.

## Live runs on GitHub (once Actions starts)

```bash
# 1. PR #1 (this pipeline): push an empty commit to re-trigger, wait for green, merge it
git commit --allow-empty -m "ci: re-run" && git push

# 2. Trend runs on main (workflow_dispatch needs the workflow on the default branch)
gh workflow run security.yml -f target_ref=9973483 -f label=original
gh workflow run security.yml -f target_ref=main    -f label=hardened

# 3. Failing PR: re-introduce |safe -> red, then revert -> green
git switch -c demo/reintroduce-safe-live main
sed -i '' "s/{{ m.goals or 'No goals specified' }}/{{ m.goals|safe }}/" templates/trainer.html
git commit -am "DEMO: re-introduce |safe" && git push -u origin HEAD
gh pr create --fill --base main            # -> security gate FAILS
git revert --no-edit HEAD && git push      # -> security gate PASSES

# 4. Download the artifacts and add the CI lines to trend.csv
gh run download <run-id> -D artifacts/
python3 scripts/trend.py merge --csv days/day11-security-pipeline/trend.csv artifacts/*/trend.csv
```

## Run the same pipeline locally

```bash
export ZAP_API_KEY=...        # ZAP daemon on 127.0.0.1:8090 (see days/day08-dast/zap-plans/README.md)
scripts/run_pipeline_local.sh 9973483 original --trend days/day11-security-pipeline/trend.csv   # exit 1
scripts/run_pipeline_local.sh HEAD hardened    --trend days/day11-security-pipeline/trend.csv   # exit 0
```
