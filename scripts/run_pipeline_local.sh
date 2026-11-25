#!/usr/bin/env bash
# Day 11 - run the security pipeline (.github/workflows/security.yml) locally, step for step.
#
#   scripts/run_pipeline_local.sh <git-ref> <label> [--trend days/day11-security-pipeline/trend.csv]
#   scripts/run_pipeline_local.sh 9973483 original      # original v1.0 -> gate FAIL (exit 1)
#   scripts/run_pipeline_local.sh HEAD hardened         # this commit   -> gate PASS (exit 0)
#
# Needs: venv/ (requirements + dev-requirements), .venv-sast/ (sast-requirements), gitleaks on PATH or in the
# pre-commit cache, and a ZAP daemon on 127.0.0.1:8090 with ZAP_API_KEY set (days/day08-dast/zap-plans/README.md).
# Without ZAP_API_KEY the ZAP step is skipped (the parser then gates on SAST only).
# Reports go to reports/<label>/ (git-ignored). Only ever scans 127.0.0.1.
set -uo pipefail
REF=${1:?usage: run_pipeline_local.sh <git-ref> <label> [--trend FILE]}
LABEL=${2:?usage: run_pipeline_local.sh <git-ref> <label> [--trend FILE]}
TREND=""
[ "${3:-}" = "--trend" ] && TREND=${4:?--trend needs a file}

ROOT=$(git rev-parse --show-toplevel); cd "$ROOT" || exit 2
GITLEAKS=$(command -v gitleaks || find ~/.cache/pre-commit -type f -name gitleaks -perm -u+x 2>/dev/null | head -1)
OUT="$ROOT/reports/$LABEL"; TARGET="$OUT/target"
rm -rf "$OUT"; mkdir -p "$OUT/plan"
git worktree add -q --detach "$TARGET" "$REF" || exit 2
trap 'git -C "$ROOT" worktree remove --force "$TARGET"' EXIT

step() {   # run one pipeline step quietly, remember its exit code in RC_<name> (bash 3.2 compatible)
  local name=$1; shift; "$@" >"$OUT/$name.log" 2>&1; printf -v "RC_$name" '%s' "$?"
  eval "printf '  %-16s exit %s\\n' \"$name\" \"\$RC_$name\""
}

echo "== security pipeline: $LABEL ($(git -C "$TARGET" rev-parse --short HEAD))"
step bandit         venv/bin/bandit -c pyproject.toml -r "$TARGET" -f json -o "$OUT/bandit.json"
step semgrep        bash -c "cd '$TARGET' && '$ROOT/.venv-sast/bin/semgrep' scan --config p/python --config p/flask --metrics=off --exclude semgrep-rules --json -o '$OUT/semgrep.json' --error ."
step semgrep_custom bash -c "cd '$TARGET' && '$ROOT/.venv-sast/bin/semgrep' scan --config '$ROOT/semgrep-rules/ironpeak.yml' --metrics=off --exclude semgrep-rules --json -o '$OUT/semgrep_custom.json' --error ."
step pipaudit       venv/bin/pip-audit -r "$TARGET/requirements.txt" -f json -o "$OUT/pip-audit.json" --progress-spinner off
step gitleaks       bash -c "cd '$TARGET' && '$GITLEAKS' git --redact --no-banner --report-format json --report-path '$OUT/gitleaks.json' ."
step secrets        python3 tools/secret_scanner.py "$TARGET" --json "$OUT/secret-scan.json"
step tests          env APP_DIR="$TARGET" venv/bin/python -m pytest tests -p no:cacheprovider --junitxml="$OUT/pytest.xml"
ZAPFILE=""
if [ -n "${ZAP_API_KEY:-}" ]; then
  zl=hardened; [ "$LABEL" = original ] && zl=original
  step zap venv/bin/python scripts/dast_scan.py "$zl" "$OUT/zap" --app-dir "$TARGET" --roles ""
  cp "$OUT/zap/baseline.json" "$OUT/zap-baseline.json" 2>/dev/null && ZAPFILE="$OUT/zap-baseline.json"
else
  echo "  zap              skipped (no ZAP_API_KEY)"
fi
step parser         python3 scripts/report_parser.py --out "$OUT/plan" --fail-on P1 --scan "$LABEL" \
                    "$OUT/bandit.json" "$OUT/semgrep.json" "$OUT/semgrep_custom.json" $ZAPFILE
python3 scripts/trend.py add --reports "$OUT" --label "$LABEL" --commit "$(git -C "$TARGET" rev-parse HEAD)" \
        --run local --csv "$OUT/trend.csv" >/dev/null
[ -n "$TREND" ] && python3 scripts/trend.py merge --csv "$TREND" "$OUT/trend.csv"

fail=0
for g in parser tests secrets gitleaks pipaudit; do eval "[ \"\$RC_$g\" = 0 ]" || fail=1; done
grep -h "^GATE" "$OUT/parser.log" | tail -n 4
echo "== GATE $([ $fail = 0 ] && echo PASSED || echo FAILED) for $LABEL  (reports: reports/$LABEL/)"
exit $fail
