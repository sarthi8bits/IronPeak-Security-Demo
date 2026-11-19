# Day 6: API Test Scripts

pytest + requests tests that attack the API: a 35-cell role × endpoint matrix plus 19 named tests,
mapped to the OWASP API Security Top 10 (2023). The tests found 3 bugs in the hardened app, which were fixed.

| File | What |
|---|---|
| [day6.pptx](day6.pptx) | Presentation (9 slides) |
| [results/original.txt](results/original.txt) | Original app (first commit): **40 failed, 14 passed** |
| [results/hardened_before_fix.txt](results/hardened_before_fix.txt) | Hardened app before the fixes: **8 failed** |
| [results/hardened.txt](results/hardened.txt) | Hardened app after the fixes: **54 passed** |
| [`/tests/`](../../tests/) | The test code and its [README](../../tests/README.md): endpoints, matrix, OWASP mapping, bugs found |

```bash
pytest -v                                   # hardened app
git worktree add ../original 9973483
APP_DIR=../original pytest -v               # original app
```
Git: `git log day6-before..day6-after`.
