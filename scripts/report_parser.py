"""
Day 9 - Report parser: Bandit + Semgrep + ZAP JSON -> one de-duplicated, prioritised remediation plan.

Standard library only (json, csv, sys, collections). Report formats are detected from their content,
so a shell glob can pass whole folders (non-report JSON such as summary.json is skipped):

    python3 scripts/report_parser.py --out days/day09-report-parser/output \
        --scan original days/day07-sast/results/original/*.json days/day08-dast/reports/original/*.json \
        --scan hardened days/day07-sast/results/hardened/*.json days/day08-dast/reports/hardened-after-fix/*.json

Writes <out>/plan.csv (every grouped finding, all versions) and <out>/summary.md.
Pipeline gate (Day 11):  --fail-on P1  -> exit 1 when any scan has a finding at P1 (P2 / P3: that level or worse).
"""
import csv
import json
import sys
from collections import Counter, OrderedDict, defaultdict

# ---------------------------------------------------------------- 1. normalisation tables
SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CONF_RANK = {"low": 1, "medium": 2, "high": 3, "confirmed": 4}

# Same root cause, different CWE label per tool -> one canonical CWE (keeps duplicates together)
CWE_ALIASES = {
    704: 89,     # Semgrep tainted-sql-string labels SQL injection "incorrect type conversion"
    94: 489,     # Bandit B201 (Flask debug=True) says code injection; Semgrep says active debug code
    328: 327,    # weak hash
    798: 259,    # hard-coded credentials
}
# A few rules carry no / too generic CWE
RULE_CWE = {
    "B105": 259, "B106": 259, "B107": 259,
    "ironpeak-identity-read-from-session-cookie": 565,
    "ironpeak-object-by-url-id-without-owner-check": 639,
}
CWE_NAMES = {
    89: "SQL injection", 489: "Active debug code", 327: "Broken / risky crypto (MD5)", 259: "Hard-coded secret / password",
    330: "Insufficiently random values", 565: "Trusting identity data stored in the cookie", 639: "Object access by user-controlled id (BOLA)",
    352: "Cross-site request forgery", 693: "Missing protection header", 1021: "Clickjacking (no frame protection)",
    1275: "Cookie without SameSite", 497: "Version information exposed", 703: "assert used (removed with -O)",
    78: "OS command execution (subprocess)", 20: "Reflected input in HTML attribute", 16: "Configuration",
}

# ---------------------------------------------------------------- 2. scoring weights (documented in summary.md)
SEVERITY_POINTS = {"critical": 10, "high": 7, "medium": 4, "low": 1.5, "info": 0.2}
CONFIDENCE_FACTOR = {"confirmed": 1.0, "high": 1.0, "medium": 0.8, "low": 0.6}
CORROBORATION = 1.25            # found by 2+ different tools
# IronPeak business context: health data (DPDP Act) behind a login, trainers are the privileged role
CATEGORY = [                    # (name, CWEs, factor)
    ("injection", {89, 78, 79, 22, 94}, 1.5),
    ("access control / session", {284, 285, 287, 306, 352, 384, 565, 613, 639, 862, 863, 1275}, 1.4),
    ("secrets", {259, 321, 798}, 1.4),
    ("crypto / randomness", {327, 328, 330, 338}, 1.2),
]
SENSITIVE_ROUTES = ("/login", "/api/", "/reset", "/forgot", "/trainer", "/member", "/goals", "/account", "/mfa")
SENSITIVE_FACTOR = 1.2          # DAST alert on a route that handles credentials or health data
NOT_DEPLOYED_FACTOR = 0.1       # tests / helper scripts never ship in the image (Dockerfile.fixed)
DEPLOYED_FILES = ("app.py", "templates/", "static/")
SEVERITY_FLOOR = {259: "high"}  # a hard-coded secret in deployed code is serious whatever the tool says
P1, P2 = 7.0, 3.0               # score >= 7 -> P1, >= 3 -> P2, else P3

FIX_HINTS = {
    89: "Parameterised queries everywhere; never build SQL from strings.",
    489: "Never run with debug=True; no Werkzeug debugger outside development.",
    327: "Hash passwords with Argon2id (salted, memory-hard); re-hash on next login.",
    259: "Load secrets from the environment / a vault; rotate the exposed value.",
    330: "Use the secrets module for OTPs and tokens.",
    565: "Keep only a random session id in the cookie; load user and role from the DB per request.",
    639: "Check that the logged-in user owns (or is assigned to) the object before returning it.",
    352: "Synchroniser CSRF token on every state-changing form + SameSite cookie.",
    693: "Send CSP / X-Content-Type-Options / Permissions-Policy on every response.",
    1021: "X-Frame-Options: DENY and CSP frame-ancestors 'none'.",
    1275: "Set SameSite=Lax (or Strict) on the session cookie.",
    497: "Do not reveal framework / language versions in the Server header.",
    703: "Test-only code; acceptable in pytest (documented skip).",
    78: "Fixed argv, no shell, no user input (test harness only).",
}


def category_of(cwe):
    for name, cwes, factor in CATEGORY:
        if cwe in cwes:
            return name, factor
    return "configuration / other", 1.0


def norm_path(p):
    p = p.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def is_deployed(path):
    return path == "app.py" or path.startswith(DEPLOYED_FILES)


def cwe_int(value):
    """'CWE-327: ...' / ['CWE-327: ...'] / 327 / '89' -> 327 (int) or 0."""
    if isinstance(value, list):
        value = value[0] if value else ""
    s = str(value).strip()
    if s.upper().startswith("CWE-"):
        s = s[4:]
    digits = ""
    for ch in s:
        if not ch.isdigit():
            break
        digits += ch
    return int(digits) if digits else 0


def canonical_cwe(cwe, rule):
    cwe = RULE_CWE.get(rule, cwe)
    return CWE_ALIASES.get(cwe, cwe)


# ---------------------------------------------------------------- 3. readers -> normalised findings
def read_bandit(data, src):
    out = []
    for r in data.get("results", []):
        rule = r["test_id"]
        path = norm_path(r["filename"])
        out.append({
            "tool": "bandit", "rule": rule, "title": r["issue_text"],
            "cwe": canonical_cwe(int(r.get("issue_cwe", {}).get("id", 0) or 0), rule),
            "severity": r["issue_severity"].lower(), "confidence": r["issue_confidence"].lower(),
            "file": path, "line": r["line_number"], "url": "", "method": "", "source": src,
        })
    return out


def read_semgrep(data, src):
    out = []
    sev_map = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
    for r in data.get("results", []):
        rule = r["check_id"].split(".")[-1]
        meta = r["extra"].get("metadata", {})
        out.append({
            "tool": "semgrep", "rule": rule, "title": r["extra"].get("message", "").split(". ")[0][:160],
            "cwe": canonical_cwe(cwe_int(meta.get("cwe", 0)), rule),
            "severity": sev_map.get(r["extra"].get("severity", "INFO"), "low"),
            "confidence": str(meta.get("confidence", "medium")).lower(),
            "file": norm_path(r["path"]), "line": r["start"]["line"], "url": "", "method": "", "source": src,
        })
    return out


def read_zap(data, src):
    out = []
    risk = {"0": "info", "1": "low", "2": "medium", "3": "high"}
    conf = {"0": "low", "1": "low", "2": "medium", "3": "high", "4": "confirmed"}   # 0 = false positive
    for site in data.get("site", []):
        host = site.get("@name", "")
        for a in site.get("alerts", []):
            for inst in a.get("instances", []) or [{}]:
                uri = inst.get("uri", "")
                out.append({
                    "tool": "zap", "rule": "zap-" + str(a["pluginid"]), "title": a["name"],
                    "cwe": canonical_cwe(cwe_int(a.get("cweid", 0)), ""),
                    "severity": risk.get(str(a["riskcode"]), "info"), "confidence": conf.get(str(a["confidence"]), "low"),
                    "file": "", "line": "", "url": uri[len(host):] if uri.startswith(host) else uri,
                    "method": inst.get("method", ""), "source": src,
                })
    return out


def load(path):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        return None, []
    if "site" in data and ("@programName" in data or "@version" in data):   # ZAP (also zap-baseline.py -J)
        return "zap", read_zap(data, path)
    results = data.get("results")
    if isinstance(results, list) and "metrics" in data and ("generated_at" in data or "errors" in data):
        return "bandit", read_bandit(data, path)
    if isinstance(results, list) and "paths" in data:
        return "semgrep", read_semgrep(data, path)
    return None, []


# ---------------------------------------------------------------- 4. de-duplication
def group(findings, dast_source_file="app.py"):
    """Same root cause -> one row.
    SAST: same canonical CWE + same file.  ZAP: same alert (plugin id), across all scans and URLs.
    Then a ZAP group joins the SAST group with the same CWE in the file that serves the routes
    (single-file Flask app: every route lives in app.py) -> confirmed by SAST *and* DAST."""
    groups = OrderedDict()
    for f in findings:
        key = ("zap", f["rule"]) if f["tool"] == "zap" else ("sast", f["cwe"], f["file"])
        groups.setdefault(key, []).append(f)
    for key in [k for k in groups if k[0] == "zap"]:
        cwe = groups[key][0]["cwe"]
        sast_key = ("sast", cwe, dast_source_file)
        if cwe and sast_key in groups:
            groups[sast_key].extend(groups.pop(key))
    return list(groups.values())


# ---------------------------------------------------------------- 5. scoring
def score(rows):
    tools = sorted({f["tool"] for f in rows})
    cwe = rows[0]["cwe"]
    sev = max((f["severity"] for f in rows), key=SEV_RANK.get)
    conf = max((f["confidence"] for f in rows), key=lambda c: CONF_RANK.get(c, 1))
    files = sorted({f["file"] for f in rows if f["file"]})
    urls = sorted({f["url"].split("?")[0] for f in rows if f["url"]})
    deployed = bool(urls) or any(is_deployed(p) for p in files)
    if deployed and cwe in SEVERITY_FLOOR and SEV_RANK[sev] < SEV_RANK[SEVERITY_FLOOR[cwe]]:
        sev = SEVERITY_FLOOR[cwe]
    cat, cat_f = category_of(cwe)
    corr = CORROBORATION if len(tools) > 1 else 1.0
    exposure = 1.0 if deployed else NOT_DEPLOYED_FACTOR
    sensitive = SENSITIVE_FACTOR if any(u.startswith(SENSITIVE_ROUTES) for u in urls) else 1.0
    s = SEVERITY_POINTS[sev] * CONFIDENCE_FACTOR.get(conf, 0.6) * corr * cat_f * exposure * sensitive
    if sev == "info":
        prio = "P3"
    else:
        prio = "P1" if s >= P1 else "P2" if s >= P2 else "P3"
    why = (f"{sev} {SEVERITY_POINTS[sev]} x conf {conf} {CONFIDENCE_FACTOR.get(conf, 0.6)}"
           f"{' x 2+ tools 1.25' if corr > 1 else ''} x {cat} {cat_f}"
           f"{' x sensitive route 1.2' if sensitive > 1 else ''}{' x not deployed 0.1' if not deployed else ''}")
    locs = [f"{p}:{','.join(str(x) for x in sorted({f['line'] for f in rows if f['file'] == p}))}" for p in files]
    locs += [f"{m} {u}" for m, u in sorted({(f['method'], f['url'].split('?')[0]) for f in rows if f['url']})]
    title = next((f["title"] for f in rows if f["tool"] == "zap"), None) or CWE_NAMES.get(cwe) or rows[0]["title"]
    return {
        "score": round(s, 2), "priority": prio, "title": title, "cwe": f"CWE-{cwe}" if cwe else "",
        "category": cat, "tools": "+".join(tools), "rules": " ".join(sorted({f["rule"] for f in rows})),
        "severity": sev, "confidence": conf, "deployed": "yes" if deployed else "no (test/script)",
        "occurrences": len(rows), "locations": " | ".join(locs[:6]) + (f" | +{len(locs) - 6} more" if len(locs) > 6 else ""),
        "why": why, "fix": FIX_HINTS.get(cwe, "See tool guidance."),
    }


# ---------------------------------------------------------------- 6. CVSS v3.1 (for the hand-scored top 3)
CVSS_W = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44},
          "UI": {"N": .85, "R": .62}, "CIA": {"H": .56, "L": .22, "N": 0}}


def _roundup(x):
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (i // 10000 + 1) / 10.0


def cvss31(vector):
    m = dict(p.split(":") for p in vector.replace("CVSS:3.1/", "").split("/"))
    changed = m["S"] == "C"
    pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[m["PR"]]
    iss = 1 - (1 - CVSS_W["CIA"][m["C"]]) * (1 - CVSS_W["CIA"][m["I"]]) * (1 - CVSS_W["CIA"][m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    expl = 8.22 * CVSS_W["AV"][m["AV"]] * CVSS_W["AC"][m["AC"]] * pr * CVSS_W["UI"][m["UI"]]
    if impact <= 0:
        return 0.0
    return _roundup(min(1.08 * (impact + expl) if changed else impact + expl, 10))


def cvss_rating(s):
    return "Critical" if s >= 9 else "High" if s >= 7 else "Medium" if s >= 4 else "Low" if s > 0 else "None"


# Hand-scored by the team (reasoning in summary.md), keyed by canonical CWE
CVSS_HAND = OrderedDict([
    (89, ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
          "Unauthenticated login bypass; UNION queries read the whole DB (health notes) and act as a trainer.")),
    (327, ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
           "Unsalted MD5 only hurts once an attacker already has the hashes (needs another bug, e.g. SQLi/IDOR): AC:H.")),
    (489, ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
           "Werkzeug debugger = code execution, but it needs an unhandled error and the console PIN: AC:H.")),
    (259, ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
           "Key 'ironpeak' is in the public repo: anyone signs a cookie as any trainer.")),
    (565, ("CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N",
           "Role read from the cookie: exploitable only with the signing key (AC:H).")),
    (639, ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
           "Any logged-in member reads every member's health notes and password hash.")),
])


# ---------------------------------------------------------------- 7. main
def parse_args(argv):
    out, scans, current, fail_on = "", OrderedDict(), None, None
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--out":
            out = argv[i + 1]
            i += 2
            continue
        if a == "--fail-on":
            fail_on = argv[i + 1].upper()
            if fail_on not in ("P1", "P2", "P3"):
                sys.exit("--fail-on must be P1, P2 or P3")
            i += 2
            continue
        if a == "--scan":
            current = argv[i + 1]
            scans[current] = []
            i += 2
            continue
        if current is None:
            sys.exit(USAGE)
        scans[current].append(a)
        i += 1
    if not out or not scans:
        sys.exit(USAGE)
    return out.rstrip("/"), scans, fail_on


USAGE = "usage: report_parser.py --out DIR [--fail-on P1|P2|P3] --scan LABEL FILE... [--scan LABEL FILE...]"


def main():
    out, scans, fail_on = parse_args(sys.argv[1:])
    plan, stats = OrderedDict(), OrderedDict()
    for label, files in scans.items():
        findings, per_tool, skipped = [], Counter(), []
        for path in files:
            kind, rows = load(path)
            if kind is None:
                skipped.append(path)
                continue
            per_tool[kind] += len(rows)
            findings.extend(rows)
        grouped = [score(g) for g in group(findings)]
        grouped.sort(key=lambda r: (-r["score"], r["priority"], r["title"]))
        for rank, r in enumerate(grouped, 1):
            r["rank"] = rank
        plan[label] = grouped
        stats[label] = {"raw": len(findings), "per_tool": per_tool, "rows": len(grouped), "skipped": skipped,
                        "files": len(files) - len(skipped),
                        "prio": Counter(r["priority"] for r in grouped)}
        print(f"{label}: {len(findings)} raw findings ({dict(per_tool)}) -> {len(grouped)} grouped rows  "
              f"P1={stats[label]['prio']['P1']} P2={stats[label]['prio']['P2']} P3={stats[label]['prio']['P3']}")

    cols = ["version", "rank", "priority", "score", "title", "cwe", "category", "tools", "rules", "severity",
            "confidence", "deployed", "occurrences", "locations", "why", "fix"]
    with open(out + "/plan.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for label, rows in plan.items():
            for r in rows:
                w.writerow(dict(r, version=label))

    md = ["# Remediation plan: summary", "",
          "Generated by `scripts/report_parser.py` from Bandit, Semgrep (incl. our custom rules) and ZAP JSON.", "",
          "## Counts by priority", "",
          "| Version | Report files | Raw findings | → Grouped rows | P1 | P2 | P3 |", "|---|---|---|---|---|---|---|"]
    for label, s in stats.items():
        tools = ", ".join(f"{k} {v}" for k, v in s["per_tool"].items())
        md.append(f"| **{label}** | {s['files']} | {s['raw']} ({tools}) | {s['rows']} | **{s['prio']['P1']}** | "
                  f"{s['prio']['P2']} | {s['prio']['P3']} |")
    for label, rows in plan.items():
        md += ["", f"## {label}: findings by priority", "",
               "| # | P | Score | Finding | CWE | Tools | Seen | Where |", "|---|---|---|---|---|---|---|---|"]
        for r in rows:
            where = r["locations"].replace("|", "·")
            md.append(f"| {r['rank']} | {r['priority']} | {r['score']} | {r['title']} | {r['cwe']} | {r['tools']} | "
                      f"{r['occurrences']} | {where[:110]} |")

    first = next(iter(plan))
    top = plan[first][:3]
    md += ["", f"## Top 3 ({first}): script order vs hand-scored CVSS v3.1", "",
           "| Script rank | Finding | Script score | CVSS v3.1 vector (hand-scored) | CVSS | Rating |", "|---|---|---|---|---|---|"]
    cvss_rows = []
    for r in top:
        cwe = int(r["cwe"][4:]) if r["cwe"] else 0
        vec, reason = CVSS_HAND.get(cwe, ("", "not hand-scored"))
        sc = cvss31(vec) if vec else 0.0
        cvss_rows.append((r, vec, sc, reason))
        md.append(f"| {r['rank']} | {r['title']} | {r['score']} | `{vec}` | **{sc}** | {cvss_rating(sc)} |")
    md += ["", "Why each vector:", ""] + [f"- **{r['title']}**: {reason}" for r, _, _, reason in cvss_rows]
    md += ["", "Other hand-scored findings, for comparison:", "",
           "| Finding | CVSS v3.1 vector | CVSS | Script rank |", "|---|---|---|---|"]
    by_cwe = {r["cwe"]: r for r in plan[first]}
    for cwe, (vec, reason) in CVSS_HAND.items():
        r = by_cwe.get(f"CWE-{cwe}")
        if r and r not in top:
            md.append(f"| {r['title']} | `{vec}` | **{cvss31(vec)}** | {r['rank']} ({r['priority']}) |")
    with open(out + "/summary.md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(md) + "\n")
    print(f"wrote {out}/plan.csv and {out}/summary.md")

    if fail_on:                                     # Day 11 pipeline gate
        level = int(fail_on[1])
        blocking = [(label, r) for label, rows in plan.items() for r in rows if int(r["priority"][1]) <= level]
        for label, r in blocking:
            print(f"GATE: {label} #{r['rank']} {r['priority']} {r['score']} {r['title']} ({r['cwe']}, {r['tools']})")
        print(f"GATE {'FAILED' if blocking else 'PASSED'}: {len(blocking)} finding(s) at {fail_on} or worse")
        return 1 if blocking else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
