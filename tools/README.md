# tools/: security tools for the pipeline

## secret_scanner.py: find hard-coded keys, passwords and tokens

**Group 6 (IronPeak), Day 10 tool.** It walks a source tree, matches regex rules and prints every hit as
**`file:line` with the secret value masked**. It also writes a JSON report.
Standard library only, so it runs on any Python 3.9+ with nothing to install.

### What it checks

| Rule | Severity | Matches |
|---|---|---|
| `private-key` | critical | `-----BEGIN … PRIVATE KEY-----` blocks |
| `aws-access-key` | critical | `AKIA…` / `ASIA…` access key ids |
| `github-token` | critical | `ghp_` / `gho_` / `ghs_` … and `github_pat_` tokens |
| `slack-token` | high | `xoxb-` / `xoxp-` … |
| `google-api-key` | high | `AIza…` |
| `live-api-key` | high | `sk_live_` / `sms_live_` / `rk_live_` / `pk_live_` / `api_live_` keys |
| `url-credentials` | high | `scheme://user:<password>@host` |
| `flask-secret-key` | high | `secret_key = "…"` / `app.config["SECRET_KEY"] = "…"` |
| `jwt` | medium | three-part `eyJ….eyJ….…` tokens |
| `generic-secret` | medium | a name containing *password / passwd / pwd / secret / token / api_key / access_key / private_key* assigned a literal of 6+ characters (`=` or `:`, Python / JSON / YAML / .env) |

**Not reported:** placeholders and references such as `<your-password>`, `${VAR}`, `$VAR`, `{name}`, `xxxx`, `***`, `…redacted…`,
`changeme` and `example…`, plus values read from the environment (`os.environ.get(...)`).

**Masking:** at most 2 characters are shown at each end, and never more than a third of the value
(`ironpeak` → `i******k`). The raw value is never printed or written to the JSON. A SHA-256 *fingerprint* identifies a finding instead.

### How to run it

```bash
python3 tools/secret_scanner.py .                                  # scan the repo -> human summary + secret-scan.json
python3 tools/secret_scanner.py . --json reports/secrets.json      # choose the JSON path
python3 tools/secret_scanner.py ../original --allowlist /dev/null  # another tree, no suppressions
python3 tools/secret_scanner.py --help
```

| Option | Default | Meaning |
|---|---|---|
| `path` | `.` | folder to scan |
| `--json` | `secret-scan.json` | JSON report (findings, suppressed, skipped, counts) |
| `--allowlist` | `<path>/.secretscan-allow` | reviewed exceptions, each with a reason |
| `--exclude-dir` | – | extra directory name to skip (repeatable) |
| `--max-bytes` | 1,000,000 | skip larger files |
| `--max-time` | 60 s | stop with exit 2 if the scan takes longer |
| `--quiet` | off | print only the result line |

**Exit codes (Day 11 pipeline):** **0** = no unsuppressed secrets · **1** = secrets found · **2** = bad path, allowlist entry without a reason, or time limit.

**Safety:**
- **Read-only:** files are only opened for reading, and the tool writes nothing except its JSON report. It never scans that report.
- **Scope guard:** it doesn't follow symlinks out of the scanned folder.
- **Skipped automatically:** `.git`, `venv` / `.venv` / `.venv-sast`, `node_modules`, `__pycache__`, generated `reports/` and **nested repositories** (any folder with its own `.git`, e.g. `kiranalink-orders-service/`).
- **No network access at all.**

**Suppressing a finding:** add a line to `.secretscan-allow` in the scanned folder.
An entry **without a reason is rejected** (exit 2), so every exception is documented:
```
tests/*.py generic-secret   # pytest sends deliberately wrong passwords
fingerprint:3fa2c0d19be4a771  # one exact finding, fingerprint taken from the JSON report
```
For a single line, the inline marker `secret-scan: ignore` works too.

### Proof (Day 10)

| Target | Result | Evidence |
|---|---|---|
| **Original app** (first commit `9973483`) | **FAIL, exit 1**: `app.py:23` flask-secret-key `i******k` · `app.py:26` live-api-key `sm**********************e7` | [`days/day10-secret-scanner/evidence/original.txt`](../days/day10-secret-scanner/evidence/original.txt) / `.json` |
| **Hardened repo** (this branch) | **PASS, exit 0**: 0 findings. 42 hits in docs/tests/scripts are reviewed in `.secretscan-allow`. **The application code itself needs no exception** | [`evidence/hardened.txt`](../days/day10-secret-scanner/evidence/hardened.txt) / `.json` |
| Unit tests | `pytest tests/test_secret_scanner.py`: 9 passed (masking, every rule, placeholders, venv / nested-repo / symlink skipping, allowlist reason, exit codes) | `tests/test_secret_scanner.py` |

### What it CANNOT detect

- **Git history.** It scans the files on disk only. A key that was committed and later deleted (our v1.0 SMS key, Day 5) is invisible to it. Use `gitleaks git` for history.
- **Secrets without a telltale shape or name.** A random value in `x = "Zq8…"` or `config["db"] = "…"` matches no rule. Regexes need a known prefix (`AKIA`, `ghp_`, `sk_live_`) or a suspicious name.
- **Encoded or split secrets.** Base64, hex, `"sms_live_" + "ABC…"`, values built at runtime, or read from a file. Our own unit tests rely on this to plant fake keys.
- **Binary and large files.** `.pptx`, `.db`, images, archives and files over `--max-bytes` are skipped. A key inside `gym.db` or a slide deck would be missed.
- **Nested repositories and skipped folders.** `kiranalink-orders-service/` and any folder with its own `.git` (including a stray one in `days/day07-sast/results/hardened/`) are not scanned. Scan them separately.
- **Whether a secret is live.** It never checks a key against its provider, so a revoked key still fails the scan, and a placeholder that looks real (e.g. AWS's documented example key) is reported.
- **Weak secrets that are not hard-coded.** A short `SECRET_KEY` set in the environment, or a guessable demo password stored in the database, can't be seen by a file scanner.
- **False positives.** Documentation that quotes a retired key, or tests that send wrong passwords, *will* match. That's what the reviewed allowlist is for.
