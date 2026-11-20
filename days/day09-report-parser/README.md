# Day 9: Report Parser → Prioritised Remediation Plan

[`scripts/report_parser.py`](../../scripts/report_parser.py) reads our **Bandit, Semgrep (incl. custom rules) and ZAP JSON**
(Days 7–8), normalises them into one list, groups duplicates by root cause, scores each group and writes
[`output/plan.csv`](output/plan.csv) and [`output/summary.md`](output/summary.md).
It uses the **standard library only** (`json`, `csv`, `sys`, `collections`).

## Run it (live, both versions)

```bash
python3 scripts/report_parser.py --out days/day09-report-parser/output \
  --scan original days/day07-sast/results/original/*.json days/day08-dast/reports/original/*.json \
  --scan hardened days/day07-sast/results/hardened/*.json days/day08-dast/reports/hardened-after-fix/*.json
```
```
original: 138 raw findings ({'bandit': 5, 'semgrep': 15, 'zap': 118}) -> 18 grouped rows  P1=6 P2=3 P3=9
hardened: 105 raw findings ({'bandit': 51, 'semgrep': 0, 'zap': 54}) -> 12 grouped rows  P1=0 P2=0 P3=12
```
The format of each file is detected from its content. Shell globs can pass whole folders, and non-report JSON (`summary.json`) is skipped.

## 1. One normalised list

| Tool | Severity → | Confidence → | CWE from | Location |
|---|---|---|---|---|
| Bandit | `issue_severity` | `issue_confidence` | `issue_cwe.id` | file:line |
| Semgrep | `ERROR/WARNING/INFO` → high/medium/low | `metadata.confidence` | `metadata.cwe` | file:line |
| ZAP | `riskcode` 3/2/1/0 → high/medium/low/info | `confidence` 1/2/3/4 → low/medium/high/confirmed | `cweid` | method + URL path, **one finding per instance** |

## 2. De-duplication (same root cause → one row)

1. **SAST:** same canonical CWE **and** same file.
2. **ZAP:** same alert (plugin id), across baseline + member + trainer scans and all URLs.
3. **SAST + DAST:** a ZAP group joins the SAST group with the same CWE in `app.py`, the single file that serves every route.

Tools label the same bug differently, so a small **CWE normalisation table** comes first:
- Semgrep's `tainted-sql-string` says CWE-704 → treated as CWE-89.
- Bandit's B201 says CWE-94 for `debug=True` → treated as CWE-489, like Semgrep.

**Effect on the original:**
- **SQL injection:** 1 Bandit + 1 Semgrep + 4 ZAP instances → **1 row** (tools `bandit+semgrep+zap`).
- **MD5:** 1 Bandit + 2 Semgrep → 1 row.
- **Cookie trust:** 10 custom-rule hits → 1 row.
- **ZAP:** 118 alert instances → 12 alert types. 11 stay as their own rows; SQL injection joins the SAST row.
- **Total:** 138 findings → **18 rows**.

## 3. Scoring: weights and why

`score = severity × confidence × corroboration × business category × exposure × sensitive route`

| Factor | Values | Why |
|---|---|---|
| Severity | critical 10 · high 7 · medium 4 · low 1.5 · info 0.2 | The tool's own rating, the strongest single signal. The low/info gap is large so informational alerts never reach P2 |
| Confidence | high/confirmed 1.0 · medium 0.8 · low 0.6 | Low-confidence findings are more often false positives (Day 8: 2 of 7 were) |
| Corroboration | ×1.25 when 2+ different tools agree | Agreement between SAST and DAST is strong evidence the bug is real |
| Business category | injection ×1.5 · access control/session ×1.4 · secrets ×1.4 · crypto/randomness ×1.2 · other ×1.0 | IronPeak stores **health data (DPDP Act)** behind a login. Anything that bypasses auth or reads the DB is worst |
| Exposure | deployed code / live URL ×1.0 · tests & scripts ×0.1 | Tests and helper scripts never ship (`Dockerfile.fixed` copies only `app.py`, templates, static) |
| Sensitive route | ×1.2 for ZAP alerts on `/login`, `/api/`, `/reset`, `/trainer`, `/member`, … | These pages handle credentials or health data |
| Severity floor | hard-coded secret in deployed code → at least **high** | Bandit rates B105 *low*, but our key `"ironpeak"` lets anyone forge a trainer session |

**Priorities:** **P1** ≥ 7 (fix before the next release) · **P2** ≥ 3 (fix this sprint) · **P3** < 3 or informational (backlog / accept).

## 4. Results

| Version | Raw | Rows | P1 | P2 | P3 |
|---|---|---|---|---|---|
| Original | 138 | 18 | **6** | 3 | 9 |
| Hardened | 105 | 12 | **0** | **0** | 12 (test code ×0.1, or informational) |

- **Original P1s:** SQL injection 12.6 · MD5 10.5 · debug mode 8.75 · hard-coded secret 7.84 · BOLA (custom rule) 7.84 · role trusted from cookie (custom rule) 7.84.
- **Original P2s:** missing CSP, missing CSRF tokens, clickjacking.

## 5. Top 3: script order vs hand-scored CVSS v3.1

| Script rank | Finding | Script | CVSS v3.1 vector (hand-scored) | CVSS |
|---|---|---|---|---|
| 1 | SQL injection | 12.6 | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | **9.1** Critical |
| 2 | MD5 password hashing | 10.5 | `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N` | **5.9** Medium |
| 3 | Debug mode (Werkzeug debugger) | 8.75 | `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` | **8.1** High |
| *4* | *Hard-coded secret key* | *7.84* | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | ***9.1** Critical* |

**CVSS order:** SQL injection (9.1) = hard-coded key (9.1) > debug (8.1) > MD5 (5.9). The script's order is SQLi > MD5 > debug > key.

- **Agree:** SQL injection is #1 in both. It's the only finding confirmed by three tools *and* unauthenticated.
- **Script over-ranks MD5.** Three findings from two tools gave it the ×1.25 corroboration boost. CVSS sees that weak hashes only matter *after* another bug leaks them (AC:H), so its standalone impact is lower. Lesson: corroboration measures *certainty*, not *impact*.
- **Script under-ranks the hard-coded key.** Bandit says *low*; our severity floor lifts it to P1, but only to rank 4. CVSS rates it Critical, because anyone with the public repo can sign a trainer cookie.
- **What we'd change next:** a separate impact factor (does it lead to account takeover?), so that "certain but indirect" (MD5) and "uncertain but direct" (key) swap places.

The CVSS numbers come from a small CVSS v3.1 base-score function in the parser, checked against six reference vectors
(9.8, 6.1, 6.5, 7.8, 10.0, 5.9). The vectors themselves are our own hand scoring, with reasons in `output/summary.md`.

## Files

| File | What |
|---|---|
| [day9.pptx](day9.pptx) | Presentation (9 slides, speaker notes per member) |
| [`/scripts/report_parser.py`](../../scripts/report_parser.py) | The parser (normalise → group → score → CSV + Markdown, CVSS helper) |
| [output/plan.csv](output/plan.csv) | Every grouped finding for both versions: rank, priority, score, CWE, tools, locations, score breakdown, fix |
| [output/summary.md](output/summary.md) | Counts by priority, per-version tables, top 3 with CVSS |
