# Day 11 demo: a fresh GitHub repo, all four stages live

This guide pushes this repo (same files, same history) to a **new GitHub repository**, then shows the security pipeline doing four things:

| Stage | What runs | Expected |
|---|---|---|
| 1 | Pipeline on the **original** app (`9973483`) | ❌ FAIL |
| 2 | Pipeline on the **hardened** app (`main`) | ✅ PASS |
| 3 | A PR that **re-introduces `\|safe`** | ❌ FAIL, and the merge is blocked |
| 4 | The **revert** pushed to the same PR | ✅ PASS, and the merge is allowed |

Run every command from the repo root:

```bash
cd ~/main/Personal/college/IronPeak_Fitness
git switch main && git status        # must say "working tree clean"
gh auth status                       # must say "Logged in"
```

> **Time:** one pipeline run takes about 5–8 minutes (ZAP is the slow part).
> Do **Part A** before the presentation. In class, show the finished runs and do Stages 3 and 4 live, or show those runs too if time is short.

---

## Part A: preparation (before the presentation)

### A1. Create the new repository

```bash
gh repo create IronPeak-Security-Demo --public --description "ITM Secure App Dev, Group 6: IronPeak security pipeline"
```

- **Why public:** GitHub Actions is free and unlimited on public repos. The old private repo never started a run because of the billing limit.
- **Public means anyone can see it.** It contains only our coursework and the retired training key from v1.0 (already documented in Day 5).
- If your course requires a private repo, use `--private` instead. Then you must first fix the Actions billing / spending limit at github.com/settings/billing.

### A2. Push everything (full history)

```bash
OWNER=$(gh api user -q .login)
REPO="$OWNER/IronPeak-Security-Demo"
git remote add demo "https://github.com/$REPO.git"
git push demo main
gh repo set-default "$REPO"          # so every gh command below targets the new repo
```

- We push the **full history**. Stage 1 scans the first commit `9973483`, and gitleaks scans the git history.
- The vulnerable Day 2 `ci.yml` files are git-ignored, so they are **not** pushed. Only `.github/workflows/security.yml` goes up.
- This push already starts the first pipeline run (hardened `main`).

### A3. Add the GitHub Secret (no secret in the repo)

```bash
python3 -c "import secrets; print(secrets.token_hex(32))" | gh secret set CI_SECRET_KEY
gh secret list                      # shows CI_SECRET_KEY (value is never shown)
```

### A4. Protect `main` so a failing PR cannot be merged

In the browser, go to **github.com → IronPeak-Security-Demo → Settings → Branches → Add branch protection rule** (or **Add classic branch protection rule**):

1. Branch name pattern: `main`
2. ✅ **Require a pull request before merging**. Untick "Require approvals" so you can merge your own PR.
3. ✅ **Require status checks to pass before merging**. Search for **`security gates`** and select it.
   It only appears after the first run from A2 has finished.
4. Click **Create**.

### A5. Run Stage 1 and Stage 2 (manual runs)

```bash
gh workflow run security.yml -f target_ref=9973483 -f label=original
gh workflow run security.yml -f target_ref=main    -f label=hardened
gh run list --limit 5               # wait until both are "completed"
```

- Expect: **original → ❌ failure**, **hardened → ✅ success**.
- To watch one run live: `gh run watch` (pick it from the list).

---

## Part B: the demo, step by step

### Step 1: Show the pipeline file
Open `.github/workflows/security.yml` on GitHub (Code tab). Say:

- It runs on every PR and every push to `main`.
- **Tools:** Bandit, Semgrep plus our own rules, pip-audit, gitleaks, our Day 10 secret scanner and the Day 6 tests.
- **DAST:** it starts the app on 127.0.0.1:5050 and runs a ZAP baseline scan against it.
- **Gate:** the Day 9 parser with `--fail-on P1`.
- **Pipeline hardening:** actions are pinned to SHAs, the token is read-only, and there are no secrets in the repo (Settings → Secrets → `CI_SECRET_KEY`).

### Step 2: Stage 1, the original app FAILS
1. Open the **Actions** tab and click the run labelled **original** (red ❌).
2. Scroll the run page to the **job summary** table. It shows which gates failed: parser (P1), tests, secrets, gitleaks.
3. Click the **security gates** job and expand the **Security gate** step to show the failure lines.
4. At the bottom of the run page, under **Artifacts**, download `security-reports-original-…` to show every report is kept.

### Step 3: Stage 2, the hardened app PASSES
1. Open the run labelled **hardened** (green ✅).
2. Show the summary table: every gate is green, 64/64 tests pass, ZAP finds informational alerts only.
3. The point: *same pipeline, same gates, the code changed*.

### Step 4: Stage 3, a PR that re-introduces `|safe` FAILS (do this live)

```bash
git switch -c demo/reintroduce-safe main
sed -i '' "s/{{ m.goals or 'No goals specified' }}/{{ m.goals|safe }}/" templates/trainer.html
git diff                               # show the one-line change
git commit -am "DEMO: re-introduce |safe on the trainer page"
git push -u demo demo/reintroduce-safe
gh pr create --base main --title "DEMO: re-introduce |safe" --body "This PR must be blocked by the security gate."
```

1. Open the PR in the browser (`gh pr view --web`). Wait for the check, or show it already finished.
2. Result: **❌ security gates: failing**, and the **Merge** button is blocked (that comes from step A4).
3. Open the run and show that it was caught **twice**:
   - Semgrep rule `ironpeak-jinja-safe-filter` → P1 (CWE-79)
   - test `test_xss_member_goals_are_escaped_on_trainer_page` fails

### Step 5: Stage 4, the revert PASSES

```bash
git revert --no-edit HEAD
git push
```

1. The same PR reruns automatically → **✅ security gates: passing**, and the Merge button is green.
2. Merge it (or close it, since the PR now changes nothing).

### Step 6: Show the trend (before → after)

```bash
gh run list --limit 6                                  # copy the run IDs
gh run download <run-id> -D artifacts/<label>          # once per run you want
python3 scripts/trend.py merge --csv days/day11-security-pipeline/trend.csv artifacts/*/*/trend.csv
cat days/day11-security-pipeline/trend.csv
```

Show the lines: original FAIL → hardened PASS → |safe FAIL → revert PASS.

---

## Cleanup after the demo

```bash
git switch main
git branch -D demo/reintroduce-safe
rm -rf artifacts/
git remote remove demo                 # keeps the GitHub repo, removes only the local link
```

If you later want to delete the GitHub repo: `gh repo delete IronPeak-Security-Demo`. This is permanent.

## If something goes wrong

| Problem | Fix |
|---|---|
| Run shows **startup_failure** | Actions billing / limit problem: use a **public** repo, or fix github.com/settings/billing |
| `gh workflow run` says *workflow not found* | The workflow must be on `main` of the new repo: `git push demo main` |
| `security gates` not offered in branch protection | Wait for one run to finish first, then search again |
| PR shows only one run (green) | You pushed the `\|safe` commit and the revert together. Push them separately |
| `gh` commands hit the old repo | `gh repo set-default <owner>/IronPeak-Security-Demo` |
