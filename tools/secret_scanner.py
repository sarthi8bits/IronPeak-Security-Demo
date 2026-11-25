#!/usr/bin/env python3
"""
secret_scanner - find keys, passwords and tokens in a source tree (Day 10 tool, Group 6 IronPeak).

Walks a folder (skipping virtualenvs, .git, nested repositories and binary files), applies regex rules
and prints every hit as file:line with the secret value MASKED. Writes a JSON report too.

    python3 tools/secret_scanner.py .                       # scan the repo
    python3 tools/secret_scanner.py ../original --json out.json

Exit codes: 0 = no unsuppressed secrets   1 = secrets found   2 = usage / allowlist / time-limit error
Read-only: files are only opened for reading and never followed outside the scanned folder.
Standard library only.
"""
import argparse
import fnmatch
import hashlib
import json
import os
import re
import sys
import time
from datetime import datetime, timezone

VERSION = "1.0.0"
DEFAULT_EXCLUDE_DIRS = {".git", "venv", ".venv", ".venv-sast", "env", "node_modules", "__pycache__",
                        ".pytest_cache", ".mypy_cache", ".tox", "dist", "build",
                        "reports"}          # generated scan output (git-ignored), e.g. scripts/run_pipeline_local.sh
BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".tar", ".pptx", ".docx", ".xlsx",
              ".db", ".sqlite", ".pyc", ".so", ".dylib", ".jar", ".woff", ".woff2", ".ttf", ".dmg", ".mp4"}
ALLOWLIST_NAME = ".secretscan-allow"

# (id, severity, description, regex). The secret value is named group "v".
RULES = [
    ("private-key", "critical", "Private key block",
     re.compile(r"(?P<v>-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----)")),
    ("aws-access-key", "critical", "AWS access key id", re.compile(r"\b(?P<v>(?:AKIA|ASIA)[0-9A-Z]{16})\b")),
    ("github-token", "critical", "GitHub token",
     re.compile(r"\b(?P<v>(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("slack-token", "high", "Slack token", re.compile(r"\b(?P<v>xox[abprs]-[A-Za-z0-9-]{10,})\b")),
    ("google-api-key", "high", "Google API key", re.compile(r"\b(?P<v>AIza[0-9A-Za-z_\-]{35})\b")),
    ("live-api-key", "high", "Live API key (sk_live_ / sms_live_ ...)",
     re.compile(r"\b(?P<v>(?:sk|rk|pk|sms|api)_live_[A-Za-z0-9_]{6,})(?![A-Za-z0-9_])")),
    ("jwt", "medium", "JSON Web Token",
     re.compile(r"\b(?P<v>eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})")),
    ("url-credentials", "high", "Credentials inside a URL",
     re.compile(r"[a-z][a-z0-9+.\-]*://[^/\s:@'\"]+:(?P<v>[^/\s:@'\"]{3,})@")),
    ("flask-secret-key", "high", "Hard-coded Flask secret key",
     re.compile(r"""(?:\bsecret_key\b|\[\s*["']SECRET_KEY["']\s*\])\s*=\s*["'](?P<v>[^"']{3,})["']""")),
    ("generic-secret", "medium", "Password / token / key assigned a literal",
     re.compile(r"""(?i)["']?\b[\w.\-]*(?:password|passwd|pwd|secret|token|api[_\-]?key|apikey|access[_\-]?key|private[_\-]?key)[\w.\-]*\b["']?\s*[:=]\s*["'](?P<v>[^"'\s]{6,})["']""")),
]
# values that are clearly not secrets (placeholders, env references, redactions)
PLACEHOLDER = re.compile(r"""(?ix)^(
    <[^>]*> | \$\{[^}]*\} | \$\w+ | %\(.*\)s | \{.*\} | x{4,} | \*{3,} | \.{3,} |
    .*redacted.* | changeme | your[_\-]?.* | example.* | dummy | placeholder | none | null | true | false
)$""")


def mask(value):
    """Keep at most 2 chars on each side; never reveal more than a third of the value."""
    n = len(value)
    keep = min(2, n // 6)
    if keep == 0:
        return "*" * max(n, 4)
    return value[:keep] + "*" * max(n - 2 * keep, 4) + value[-keep:]


def fingerprint(rule, path, value):
    return hashlib.sha256(f"{rule}|{path}|{value}".encode()).hexdigest()[:16]


# ---------------------------------------------------------------- allowlist (every entry needs a reason)
def load_allowlist(path):
    """Lines: '<path-glob> <rule-id|*> # reason'  or  'fingerprint:<16 hex> # reason'."""
    entries = []
    if not path or not os.path.isfile(path):
        return entries
    with open(path, encoding="utf-8") as fh:
        for n, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            rule_part, _, reason = line.partition("#")
            if not reason.strip():
                raise ValueError(f"{path}:{n}: allowlist entry has no '# reason'")
            fields = rule_part.split()
            if len(fields) == 1 and fields[0].startswith("fingerprint:"):
                entries.append({"fingerprint": fields[0][12:], "reason": reason.strip()})
            elif len(fields) == 2:
                entries.append({"glob": fields[0], "rule": fields[1], "reason": reason.strip()})
            else:
                raise ValueError(f"{path}:{n}: expected '<path-glob> <rule-id|*> # reason'")
    return entries


def allowed(finding, entries):
    for e in entries:
        if "fingerprint" in e and e["fingerprint"] == finding["fingerprint"]:
            return e["reason"]
        if "glob" in e and fnmatch.fnmatch(finding["file"], e["glob"]) and e["rule"] in ("*", finding["rule"]):
            return e["reason"]
    return None


# ---------------------------------------------------------------- walking (read-only, scope-guarded)
def iter_files(root, exclude_dirs, max_bytes, skipped):
    root_real = os.path.realpath(root)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        keep = []
        for d in sorted(dirnames):
            full = os.path.join(dirpath, d)
            if d in exclude_dirs:
                continue
            if os.path.exists(os.path.join(full, ".git")):     # nested repository - not part of this repo
                skipped.append({"path": os.path.relpath(full, root), "reason": "nested git repository"})
                continue
            keep.append(d)
        dirnames[:] = keep
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            real = os.path.realpath(full)
            if not real.startswith(root_real + os.sep):            # symlink escaping the scanned folder
                skipped.append({"path": rel, "reason": "points outside the scanned folder"})
                continue
            if os.path.splitext(name)[1].lower() in BINARY_EXT:
                continue
            try:
                if os.path.getsize(full) > max_bytes:
                    skipped.append({"path": rel, "reason": f"larger than {max_bytes} bytes"})
                    continue
            except OSError:
                continue
            yield full, rel


def scan_file(full, rel):
    try:
        with open(full, "rb") as fh:                   # read-only
            data = fh.read()
    except OSError:
        return []
    if b"\x00" in data[:4096]:                          # binary
        return []
    text = data.decode("utf-8", "replace")
    hits, seen = [], set()
    for lineno, line in enumerate(text.splitlines(), 1):
        if "secret-scan: ignore" in line:              # inline opt-out (must sit on the line itself)
            continue
        for rule, sev, desc, rx in RULES:
            for m in rx.finditer(line):
                value = m.group("v")
                if PLACEHOLDER.match(value) or (lineno, value) in seen:
                    continue
                if rule == "live-api-key" and value.endswith("_"):    # redacted prefix such as sms_live_ABC_<redacted>
                    continue
                seen.add((lineno, value))
                hits.append({"file": rel, "line": lineno, "rule": rule, "severity": sev, "description": desc,
                             "masked": mask(value), "length": len(value), "fingerprint": fingerprint(rule, rel, value)})
    return hits


# ---------------------------------------------------------------- main
def parse_args(argv=None):
    p = argparse.ArgumentParser(prog="secret_scanner", description="Find hard-coded keys, passwords and tokens (values masked).")
    p.add_argument("path", nargs="?", default=".", help="folder to scan (default: current folder)")
    p.add_argument("--json", dest="json_out", default="secret-scan.json", help="JSON report path (default secret-scan.json)")
    p.add_argument("--allowlist", default=None, help=f"allowlist file (default: <path>/{ALLOWLIST_NAME} if present)")
    p.add_argument("--exclude-dir", action="append", default=[], help="extra directory name to skip (repeatable)")
    p.add_argument("--max-bytes", type=int, default=1_000_000, help="skip files larger than this (default 1 MB)")
    p.add_argument("--max-time", type=float, default=60.0, help="give up after this many seconds (default 60)")
    p.add_argument("--quiet", action="store_true", help="only print the result line")
    return p.parse_args(argv)


def main(argv=None):
    a = parse_args(argv)
    root = a.path
    if not os.path.isdir(root):
        print(f"secret_scanner: '{root}' is not a folder", file=sys.stderr)
        return 2
    try:
        allow = load_allowlist(a.allowlist or os.path.join(root, ALLOWLIST_NAME))
    except ValueError as e:
        print(f"secret_scanner: {e}", file=sys.stderr)
        return 2
    out_real = os.path.realpath(a.json_out)
    exclude = DEFAULT_EXCLUDE_DIRS | set(a.exclude_dir)
    t0, deadline = time.monotonic(), time.monotonic() + a.max_time
    findings, suppressed, skipped, files = [], [], [], 0
    for full, rel in iter_files(root, exclude, a.max_bytes, skipped):
        if time.monotonic() > deadline:
            print(f"secret_scanner: time limit of {a.max_time}s reached after {files} files", file=sys.stderr)
            return 2
        if os.path.realpath(full) == out_real:          # never scan our own report
            continue
        files += 1
        for hit in scan_file(full, rel):
            reason = allowed(hit, allow)
            if reason:
                hit["suppressed_reason"] = reason
                suppressed.append(hit)
            else:
                findings.append(hit)

    order = ["critical", "high", "medium", "low"]
    findings.sort(key=lambda h: (order.index(h["severity"]), h["file"], h["line"]))
    exit_code = 1 if findings else 0
    report = {
        "tool": "secret_scanner", "version": VERSION, "path": os.path.abspath(root),
        "scanned_at": datetime.now(timezone.utc).isoformat(), "duration_s": round(time.monotonic() - t0, 2),
        "files_scanned": files, "exit_code": exit_code,
        "summary": {"findings": len(findings), "suppressed": len(suppressed),
                    "by_severity": {s: sum(1 for h in findings if h["severity"] == s) for s in order}},
        "findings": findings, "suppressed": suppressed, "skipped": skipped,
    }
    with open(a.json_out, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    if not a.quiet:
        print(f"secret_scanner {VERSION}  path={os.path.abspath(root)}  files={files}  ({report['duration_s']}s)")
        for s in skipped:
            print(f"  skipped {s['path']}  ({s['reason']})")
        if findings:
            print("\nSecrets found (value masked):")
            for h in findings:
                print(f"  {h['file']}:{h['line']}  [{h['severity'].upper()}] {h['rule']}  {h['masked']}")
        if suppressed:
            print(f"\nSuppressed by {ALLOWLIST_NAME} ({len(suppressed)}):")
            for h in suppressed:
                print(f"  {h['file']}:{h['line']}  {h['rule']}  {h['masked']}  - {h['suppressed_reason']}")
    sev = ", ".join(f"{k}={v}" for k, v in report["summary"]["by_severity"].items() if v)
    print(f"\nRESULT: {'FAIL' if findings else 'PASS'}  findings={len(findings)}{f' ({sev})' if sev else ''}"
          f"  suppressed={len(suppressed)}  json={a.json_out}  exit={exit_code}")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
