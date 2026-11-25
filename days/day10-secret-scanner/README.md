# Day 10: Our Tool, a Secret Scanner

Group 6 (IronPeak) brief: *walk the repo (skip venv), find keys / passwords / tokens with regex, print file:line with the value masked.*

Presentation: [day10.pptx](day10.pptx) (9 slides, speaker notes per member).

The tool is [`tools/secret_scanner.py`](../../tools/secret_scanner.py) and its documentation is [`tools/README.md`](../../tools/README.md)
(what it checks, how to run it, what it cannot detect). Day 11's pipeline calls it from `tools/`.

| Seven-habit requirement | How the tool meets it |
|---|---|
| argparse inputs | `path`, `--json`, `--allowlist`, `--exclude-dir`, `--max-bytes`, `--max-time`, `--quiet` |
| Scope guard / read-only | Files only opened for reading; symlinks out of the folder not followed; venvs, `.git` and nested repos skipped; no network |
| Timeouts | `--max-time` (default 60 s) stops the walk with exit 2; `--max-bytes` skips huge files |
| Human summary + JSON | `file:line [SEVERITY] rule masked-value` lines and a `RESULT:` line; JSON with findings, suppressed, skipped, counts |
| Exit codes | **0** clean · **1** secrets found · **2** usage / allowlist / time-limit error |

## Proof

```bash
git worktree add ../original 9973483
python3 tools/secret_scanner.py ../original --json original.json   # FAIL, exit 1
python3 tools/secret_scanner.py .           --json hardened.json   # PASS, exit 0
pytest tests/test_secret_scanner.py                                # 9 passed
```

| Target | Result | Saved output |
|---|---|---|
| Original (first commit) | **FAIL (exit 1)**, 2 real findings | [evidence/original.txt](evidence/original.txt), [original.json](evidence/original.json) |
| Hardened repo | **PASS (exit 0)**, 0 findings; 42 reviewed exceptions in docs / tests / scripts | [evidence/hardened.txt](evidence/hardened.txt), [hardened.json](evidence/hardened.json) |

**A real finding it made (original app):**
```
app.py:23  [HIGH] flask-secret-key  i******k                      <- app.secret_key = "ironpeak": anyone can forge a session cookie
app.py:26  [HIGH] live-api-key      sm**********************e7    <- live SMS provider key committed to the repo
```
Both were fixed in the hardened app: the key comes from the `SECRET_KEY` environment variable, and the SMS key was removed and rotated.

**Hardened:**
- The application code (`app.py`, `templates/`, `static/`, config) has **no** findings and no exceptions.
- The 42 suppressed hits are in course write-ups that quote the retired v1.0 key, ZAP plans and proofs using the published demo accounts, and tests that send deliberately wrong passwords.
- Each group has a written reason in [`/.secretscan-allow`](../../.secretscan-allow). An entry without a reason makes the tool exit 2.
