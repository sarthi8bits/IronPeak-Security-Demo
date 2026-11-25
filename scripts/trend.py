"""
Day 11 - trend.py: one CSV line per pipeline run, so security can be followed over time.

    # in the pipeline, after all reports are written:
    python3 scripts/trend.py add --reports reports --label hardened --commit $GITHUB_SHA --csv reports/trend.csv
    # combine the trend.csv files of several runs (e.g. downloaded artifacts):
    python3 scripts/trend.py merge --csv days/day11-security-pipeline/trend.csv run-a/trend.csv run-b/trend.csv

Standard library only. Missing reports are recorded as empty cells, never as 0.
"""
import argparse
import csv
import json
import os
import sys
import xml.etree.ElementTree as ET  # nosec B405 # only parses pytest.xml written by our own pytest in the same job (stdlib-only tool)
from datetime import datetime, timezone

COLUMNS = ["date", "label", "commit", "run",
           "bandit_high", "bandit_medium", "bandit_low", "semgrep_registry", "semgrep_custom",
           "pip_audit_vulns", "gitleaks_leaks", "secret_scanner_findings",
           "tests_passed", "tests_failed", "zap_high", "zap_medium", "zap_low", "zap_info",
           "plan_p1", "plan_p2", "plan_p3", "gate"]


def _load(path):
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as fh:
        text = fh.read().strip()
    return json.loads(text) if text else []


def bandit(d):
    sev = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for r in d.get("results", []):
        sev[r["issue_severity"]] = sev.get(r["issue_severity"], 0) + 1
    return sev["HIGH"], sev["MEDIUM"], sev["LOW"]


def zap(d):
    risk = {"3": 0, "2": 0, "1": 0, "0": 0}
    for site in d.get("site", []):
        for a in site.get("alerts", []):
            risk[str(a.get("riskcode", "0"))] += 1
    return risk["3"], risk["2"], risk["1"], risk["0"]


def pytest_xml(path):
    if not os.path.isfile(path):
        return "", ""
    # trusted: our own pytest output, never user-supplied XML (stdlib-only tool, so no defusedxml)
    root = ET.parse(path).getroot()  # nosec B314  # nosemgrep: python.lang.security.use-defused-xml-parse.use-defused-xml-parse
    suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
    total = sum(int(s.get("tests", 0)) for s in suites)
    failed = sum(int(s.get("failures", 0)) + int(s.get("errors", 0)) for s in suites)
    skipped = sum(int(s.get("skipped", 0)) for s in suites)
    return total - failed - skipped, failed


def plan_counts(path):
    if not os.path.isfile(path):
        return "", "", ""
    with open(path, newline="", encoding="utf-8") as fh:
        prios = [r["priority"] for r in csv.DictReader(fh)]
    return prios.count("P1"), prios.count("P2"), prios.count("P3")


def build_row(reports, label, commit, run):
    j = lambda name: _load(os.path.join(reports, name))       # noqa: E731
    row = dict.fromkeys(COLUMNS, "")
    row.update(date=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M"), label=label, commit=commit[:12], run=run)
    if (b := j("bandit.json")) is not None:
        row["bandit_high"], row["bandit_medium"], row["bandit_low"] = bandit(b)
    if (s := j("semgrep.json")) is not None:
        row["semgrep_registry"] = len(s.get("results", []))
    if (s := j("semgrep_custom.json")) is not None:
        row["semgrep_custom"] = len(s.get("results", []))
    if (p := j("pip-audit.json")) is not None:
        row["pip_audit_vulns"] = sum(len(d.get("vulns", [])) for d in p.get("dependencies", []))
    if (g := j("gitleaks.json")) is not None:
        row["gitleaks_leaks"] = len(g)
    if (s := j("secret-scan.json")) is not None:
        row["secret_scanner_findings"] = s.get("summary", {}).get("findings", "")
    row["tests_passed"], row["tests_failed"] = pytest_xml(os.path.join(reports, "pytest.xml"))
    if (z := j("zap-baseline.json")) is not None:
        row["zap_high"], row["zap_medium"], row["zap_low"], row["zap_info"] = zap(z)
    row["plan_p1"], row["plan_p2"], row["plan_p3"] = plan_counts(os.path.join(reports, "plan", "plan.csv"))
    blockers = [row[k] for k in ("plan_p1", "tests_failed", "secret_scanner_findings", "gitleaks_leaks", "pip_audit_vulns")]
    row["gate"] = "FAIL" if any(isinstance(v, int) and v > 0 for v in blockers) else "PASS"
    return row


def append(csv_path, rows):
    new = not os.path.isfile(csv_path) or os.path.getsize(csv_path) == 0
    with open(csv_path, "a", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNS)
        if new:
            w.writeheader()
        for r in rows:
            w.writerow(r)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="trend.py", description="Append pipeline results to trend.csv")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("add", help="add one line from a reports folder")
    a.add_argument("--reports", required=True)
    a.add_argument("--label", required=True, help="e.g. original / hardened / pr-12")
    a.add_argument("--commit", default="")
    a.add_argument("--run", default="", help="CI run id")
    a.add_argument("--csv", required=True)
    m = sub.add_parser("merge", help="append the lines of other trend.csv files (skips duplicates)")
    m.add_argument("--csv", required=True)
    m.add_argument("inputs", nargs="+")
    args = ap.parse_args(argv)

    if args.cmd == "add":
        row = build_row(args.reports, args.label, args.commit, args.run)
        append(args.csv, [row])
        print(" ".join(f"{k}={row[k]}" for k in COLUMNS if row[k] != ""))
        return 0
    seen = set()
    if os.path.isfile(args.csv):
        with open(args.csv, newline="", encoding="utf-8") as fh:
            seen = {(r["label"], r["commit"], r["run"]) for r in csv.DictReader(fh)}
    added = []
    for path in args.inputs:
        with open(path, newline="", encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                key = (r["label"], r["commit"], r["run"])
                if key not in seen:
                    seen.add(key)
                    added.append({c: r.get(c, "") for c in COLUMNS})
    append(args.csv, added)
    print(f"merged {len(added)} new line(s) into {args.csv}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
