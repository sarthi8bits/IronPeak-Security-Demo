#!/usr/bin/env bash
# Day 11 - GitHub demo: push this repo to a NEW public GitHub repo and show the four pipeline stages.
#
#   scripts/demo.sh setup     create the public repo, push main (full history), add the secret, protect main
#   scripts/demo.sh stage1    pipeline on the ORIGINAL app (9973483)            -> must FAIL
#   scripts/demo.sh stage2    pipeline on the HARDENED app (main)               -> must PASS
#   scripts/demo.sh stage3    PR that re-introduces {{ m.goals|safe }}          -> must FAIL, merge blocked
#   scripts/demo.sh stage4    revert pushed to the same PR                      -> must PASS, merge allowed
#   scripts/demo.sh trend     download the reports of all runs, build the before/after trend.csv
#   scripts/demo.sh status    list the latest runs
#   scripts/demo.sh cleanup   close the demo PR, delete the demo branch, back to main
#   scripts/demo.sh all       setup + stage1..4 + trend, pausing before each stage
#
# Repo name: IronPeak-Security-Demo by default. For a different (new) one:
#   REPO_NAME=IronPeak-Security-Demo-2 scripts/demo.sh setup
# Use the SAME REPO_NAME for every later command.
#
# The app is only ever scanned inside the GitHub runner on 127.0.0.1:5050. No secret is stored in the repo:
# CI_SECRET_KEY is a random value stored only as a GitHub Secret.
set -uo pipefail

REPO_NAME=${REPO_NAME:-IronPeak-Security-Demo}
REMOTE=demo
BRANCH=demo/reintroduce-safe-live
ORIGINAL_COMMIT=9973483
TEMPLATE=templates/trainer.html
SAFE_OLD="{{ m.goals or 'No goals specified' }}"
SAFE_NEW="{{ m.goals|safe }}"

ROOT=$(git rev-parse --show-toplevel 2>/dev/null) || { echo "Run this inside the IronPeak_Fitness repo."; exit 2; }
cd "$ROOT" || exit 2
[ -f .github/workflows/security.yml ] || { echo "Not the IronPeak repo (no .github/workflows/security.yml)."; exit 2; }
STATE="$ROOT/reports/demo"            # git-ignored: run ids + downloaded reports
mkdir -p "$STATE"

bold() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32m✔ %s\033[0m\n' "$*"; }
bad()  { printf '  \033[31m✘ %s\033[0m\n' "$*"; }
die()  { bad "$*"; exit 1; }
pause() { [ "${NO_PAUSE:-}" = 1 ] || read -r -p "  Press Enter to continue... " _; }

need() { command -v "$1" >/dev/null || die "$1 is not installed"; }
need gh; need git; need python3
gh auth status >/dev/null 2>&1 || die "gh is not logged in: run  gh auth login"
OWNER=$(gh api user -q .login) || die "cannot read your GitHub user"
REPO="$OWNER/$REPO_NAME"
URL="https://github.com/$REPO"

# ---------------------------------------------------------------- helpers
save_run() { echo "$1 $2" >> "$STATE/runs.txt"; }          # label run-id

# wait for a run, print the result, detect "job never started" (billing / account lock)
wait_run() {
  local id=$1 expect=$2 conclusion steps note gate
  echo "  run: $URL/actions/runs/$id"
  echo "  waiting for the pipeline (about 5-8 minutes)..."
  gh run watch "$id" -R "$REPO" --interval 15 >/dev/null 2>&1 || true
  conclusion=$(gh run view "$id" -R "$REPO" --json conclusion -q .conclusion)
  steps=$(gh api "repos/$REPO/actions/runs/$id/jobs" -q '[.jobs[].steps | length] | add // 0')
  if [ "${steps:-0}" = 0 ]; then
    note=$(gh run view "$id" -R "$REPO" 2>/dev/null | grep -i -A1 "annotations" | tail -1)
    bad "The job never started: ${note:-no steps ran}"
    echo "  -> GitHub did not run the pipeline at all. Fix github.com/settings/billing (or use another account),"
    echo "     then run this stage again."
    exit 1
  fi
  # a red run only counts if the gates actually ran (not a broken checkout / install)
  gate=$(gh api "repos/$REPO/actions/runs/$id/jobs" \
          -q '[.jobs[].steps[] | select(.name | startswith("Day 9 parser")) | .conclusion][0] // "missing"')
  if [ "$gate" != success ] && [ "$gate" != failure ]; then
    bad "The pipeline broke before the security gates ran (parser step: $gate) - this is NOT a gate result."
    gh run view "$id" -R "$REPO" --log-failed 2>/dev/null | grep -E '##\[error\]' | head -5
    exit 1
  fi
  if [ "$conclusion" = "$expect" ]; then ok "result: $conclusion (expected $expect)"
  else bad "result: $conclusion (expected $expect)"; fi
  gh run view "$id" -R "$REPO" | sed -n '1,25p'
}

dispatch() {   # label target_ref -> run id
  local label=$1 ref=$2 out id=""
  out=$(gh workflow run security.yml -R "$REPO" -f target_ref="$ref" -f label="$label" 2>&1) || die "$out"
  id=$(printf '%s' "$out" | grep -o 'runs/[0-9]*' | head -1 | cut -d/ -f2)
  if [ -z "$id" ]; then                       # older gh: look the run up
    sleep 5
    id=$(gh run list -R "$REPO" -w security.yml -e workflow_dispatch -L 1 --json databaseId -q '.[0].databaseId')
  fi
  echo "$id"
}

pr_run_for_head() {   # wait until the pull_request run for the current HEAD exists, print its id
  local sha id="" i
  sha=$(git rev-parse HEAD)
  for i in $(seq 1 40); do
    id=$(gh run list -R "$REPO" -b "$BRANCH" -e pull_request -L 5 --json databaseId,headSha \
          -q ".[] | select(.headSha == \"$sha\") | .databaseId" | head -1)
    [ -n "$id" ] && break
    sleep 5
  done
  [ -n "$id" ] || die "no pipeline run appeared for $sha"
  echo "$id"
}

# ---------------------------------------------------------------- stages
setup() {
  bold "SETUP: public repo $REPO"
  if gh repo view "$REPO" >/dev/null 2>&1; then
    ok "repo already exists, reusing it: $URL"
  else
    gh repo create "$REPO_NAME" --public \
      --description "ITM Secure App Dev, Group 6: IronPeak security pipeline (Day 11)" >/dev/null || die "repo create failed"
    ok "created $URL"
  fi

  if git remote get-url "$REMOTE" >/dev/null 2>&1; then git remote set-url "$REMOTE" "$URL.git"
  else git remote add "$REMOTE" "$URL.git"; fi
  ok "git remote '$REMOTE' -> $URL.git"

  git merge-base --is-ancestor "$ORIGINAL_COMMIT" main || die "main does not contain $ORIGINAL_COMMIT"
  # main is protected after the first setup; lift it for this push, set it again below
  gh api -X DELETE "repos/$REPO/branches/main/protection" >/dev/null 2>&1 || true
  git push "$REMOTE" main || die "push failed"
  ok "pushed main with the full history (includes the original commit $ORIGINAL_COMMIT)"
  echo "  (untracked files such as NewUpdate.txt, venv/, gym.db, reports/ are NOT pushed)"

  python3 -c "import secrets; print(secrets.token_hex(32))" | gh secret set CI_SECRET_KEY -R "$REPO" \
    || die "could not set the secret"
  ok "GitHub Secret CI_SECRET_KEY set (random, never in the repo)"

  gh api -X PUT "repos/$REPO/branches/main/protection" --input - >/dev/null <<'JSON' \
    && ok "main protected: the 'security gates' check must pass before a PR can merge" \
    || bad "could not protect main (set it in Settings -> Branches -> require 'security gates')"
{"required_status_checks": {"strict": false, "contexts": ["security gates"]},
 "enforce_admins": true, "required_pull_request_reviews": null, "restrictions": null}
JSON
  : > "$STATE/runs.txt"
  echo "  Pushing main also started one automatic run (Actions tab)."
}

stage1() {
  bold "STAGE 1: original app ($ORIGINAL_COMMIT) -> must FAIL"
  local id; id=$(dispatch original "$ORIGINAL_COMMIT"); [ -n "$id" ] || die "could not start the run"; save_run original "$id"
  wait_run "$id" failure
}

stage2() {
  bold "STAGE 2: hardened app (main) -> must PASS"
  local id; id=$(dispatch hardened main); [ -n "$id" ] || die "could not start the run"; save_run hardened "$id"
  wait_run "$id" success
}

stage3() {
  bold "STAGE 3: PR re-introducing {{ m.goals|safe }} -> must FAIL"
  git diff --quiet -- "$TEMPLATE" || die "$TEMPLATE has local changes; commit or restore them first"
  git fetch -q "$REMOTE" main
  git branch -D "$BRANCH" >/dev/null 2>&1 || true
  git switch -q -c "$BRANCH" "$REMOTE/main" || die "cannot create $BRANCH"
  SAFE_OLD="$SAFE_OLD" SAFE_NEW="$SAFE_NEW" python3 - "$TEMPLATE" <<'PY'
import os, sys
p = sys.argv[1]; s = open(p).read()
old, new = os.environ["SAFE_OLD"], os.environ["SAFE_NEW"]
assert old in s, "pattern not found in template"
open(p, "w").write(s.replace(old, new, 1))
PY
  [ $? = 0 ] || die "could not edit $TEMPLATE"
  git --no-pager diff -- "$TEMPLATE"
  echo "  Layer 1 - the local pre-commit hook (our Semgrep rule) refuses this commit:"
  if git commit -q -am "DEMO: re-introduce {{ m.goals|safe }} on the trainer page (must FAIL)" >"$STATE/precommit.log" 2>&1; then
    bad "pre-commit did not block it (hooks not installed? run: pre-commit install)"
  else
    grep -E "semgrep|ironpeak-jinja-safe-filter|Failed" "$STATE/precommit.log" | head -4 | sed 's/^/    /'
    ok "blocked locally. A developer can skip hooks with --no-verify, so CI is the gate that cannot be skipped:"
    git commit -q --no-verify -am "DEMO: re-introduce {{ m.goals|safe }} on the trainer page (must FAIL)" \
      || die "commit failed"
  fi
  git push -q -u "$REMOTE" "$BRANCH" --force || die "push failed"
  gh pr create -R "$REPO" --base main --head "$BRANCH" --title "DEMO: re-introduce |safe" \
    --body "Re-introduces the stored-XSS bug from v1.0. The security gate must block this PR." >/dev/null \
    || die "could not open the PR"
  ok "PR: $(gh pr view "$BRANCH" -R "$REPO" --json url -q .url)"
  local id; id=$(pr_run_for_head); [ -n "$id" ] || die "no run for the PR"; save_run pr-reintroduce-safe "$id"
  wait_run "$id" failure
  echo "  Merge state: $(gh pr view "$BRANCH" -R "$REPO" --json mergeStateStatus -q .mergeStateStatus) (BLOCKED = merge button disabled)"
  echo "  Caught by: Semgrep rule ironpeak-jinja-safe-filter (P1, CWE-79) + test_xss_member_goals_are_escaped_on_trainer_page"
}

stage4() {
  bold "STAGE 4: revert pushed to the same PR -> must PASS"
  [ "$(git branch --show-current)" = "$BRANCH" ] || git switch -q "$BRANCH" || die "run stage3 first"
  git revert --no-edit HEAD >/dev/null || die "revert failed"   # hooks pass: |safe is gone again
  git --no-pager show --stat --oneline HEAD | head -5
  git push -q "$REMOTE" "$BRANCH" || die "push failed"
  local id; id=$(pr_run_for_head); [ -n "$id" ] || die "no run for the PR"; save_run pr-revert "$id"
  wait_run "$id" success
  sleep 5
  echo "  Merge state: $(gh pr view "$BRANCH" -R "$REPO" --json mergeStateStatus -q .mergeStateStatus) (CLEAN = merge allowed)"
  git switch -q main
}

trend() {
  bold "TREND: before/after from the GitHub runs"
  [ -s "$STATE/runs.txt" ] || die "no runs recorded yet (run stage1..stage4 first)"
  rm -rf "$STATE/artifacts"; mkdir -p "$STATE/artifacts"
  local label id files=""
  while read -r label id; do
    [ -n "$id" ] || continue
    gh run download "$id" -R "$REPO" -D "$STATE/artifacts/$label" >/dev/null 2>&1 \
      && ok "downloaded reports of $label (run $id)" || bad "no artifact for $label (run $id)"
  done < "$STATE/runs.txt"
  files=$(find "$STATE/artifacts" -name trend.csv | sort)
  [ -n "$files" ] || die "no trend.csv in the artifacts"
  rm -f "$STATE/trend.csv"
  # shellcheck disable=SC2086
  python3 scripts/trend.py merge --csv "$STATE/trend.csv" $files >/dev/null
  echo "  -> reports/demo/trend.csv  (all reports: reports/demo/artifacts/)"
  python3 - "$STATE/trend.csv" <<'PY'
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1])))
cols = ["label", "gate", "plan_p1", "tests_passed", "tests_failed", "gitleaks_leaks", "secret_scanner_findings", "zap_medium"]
print("  " + " | ".join(f"{c:>12}" for c in cols))
for r in rows:
    print("  " + " | ".join(f"{r.get(c, ''):>12}" for c in cols))
PY
}

status() { bold "Latest runs on $REPO"; gh run list -R "$REPO" -L 8; }

cleanup() {
  bold "CLEANUP"
  gh pr close "$BRANCH" -R "$REPO" --delete-branch >/dev/null 2>&1 && ok "closed the demo PR and its branch" || true
  git switch -q main 2>/dev/null
  git branch -D "$BRANCH" >/dev/null 2>&1 && ok "deleted local $BRANCH" || true
  echo "  The repo $URL is kept. To delete it for good: gh repo delete $REPO"
}

case "${1:-}" in
  setup|stage1|stage2|stage3|stage4|trend|status|cleanup) "$1" ;;
  all) setup; pause; stage1; pause; stage2; pause; stage3; pause; stage4; pause; trend ;;
  *) sed -n '2,17p' "$0"; exit 2 ;;
esac
