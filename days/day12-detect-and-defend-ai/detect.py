#!/usr/bin/env python3
"""
Day 12 Part A: Activity Log Anomaly Detector (standard library only).

Reads JSON-lines activity logs (logs/sample_activity.log or logs/activity.log)
and detects 4 baseline attack patterns + 1 custom IronPeak rule:

  1. brute_force              (HIGH)   >= 10 failed/locked logins for same (ip, username) in 5 min
  2. credential_stuffing      (HIGH)   >= 5 distinct usernames failed from same ip in 10 min
  3. off_hours_new_ip_staff   (HIGH)   staff/trainer login outside 07:00-21:00 from never-seen IP
  4. record_scraping          (HIGH)   >= 15 distinct API record IDs accessed by same actor in 5 min
  5. authz_probe (custom)     (MEDIUM) >= 5 HTTP 401/403 responses for same ip/user in 5 min
                                       (catches live BOLA/IDOR & unauthenticated probing on hardened app)
"""
import argparse
import json
import os
import re
import sqlite3
import sys
from collections import defaultdict, deque
from datetime import datetime, timedelta

API_ID_RE = re.compile(r"^/api/v\d+/[a-z_]+/(\d+)$")
DEFAULT_STAFF = {"coach.vikas", "coach.anjali"}


def load_staff_usernames(db_path=None):
    """Load non-member usernames from gym.db if available, else use known defaults."""
    candidates = [db_path] if db_path else [
        os.path.join(os.getcwd(), "gym.db"),
        os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "gym.db"),
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            try:
                con = sqlite3.connect(path)
                rows = con.execute("SELECT username FROM users WHERE role != 'member'").fetchall()
                con.close()
                if rows:
                    return {r[0] for r in rows}
            except sqlite3.Error:
                pass
    return set(DEFAULT_STAFF)


def parse_logs(path):
    events = []
    with open(path, "r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
                ev["_ts"] = datetime.fromisoformat(ev["ts"])
                events.append(ev)
            except (json.JSONDecodeError, KeyError, ValueError) as exc:
                print(f"warning: skipping malformed line {lineno}: {exc}", file=sys.stderr)
    events.sort(key=lambda e: e["_ts"])
    return events


def detect_anomalies(events, staff_users):
    alerts = []
    seen_alert_keys = set()

    def add_alert(rule, severity, ts, summary, **details):
        key = (rule, details.get("ip"), details.get("username"), details.get("user_id"))
        if key in seen_alert_keys:
            return
        seen_alert_keys.add(key)
        alerts.append({
            "rule": rule,
            "severity": severity,
            "ts": ts.isoformat(timespec="seconds"),
            "summary": summary,
            **details,
        })

    # Sliding-window state
    bf_windows = defaultdict(deque)       # (ip, username) -> deque[datetime]
    cs_windows = defaultdict(deque)       # ip -> deque[(datetime, username)]
    scrape_windows = defaultdict(deque)   # actor -> deque[(datetime, rec_id)]
    authz_windows = defaultdict(deque)    # ip -> deque[(datetime, path, status)]
    known_staff_ips = defaultdict(set)    # username -> set[ip]

    for ev in events:
        ts = ev["_ts"]
        ip = ev.get("ip") or "unknown"
        uid = ev.get("user_id")
        event_type = ev.get("event")
        path = ev.get("path") or ""
        status = ev.get("status")

        # --- Rules 1, 2, 3: Login events ---
        if event_type == "login":
            uname = (ev.get("username") or "").strip()
            result = ev.get("result")

            if result in ("failure", "locked") and uname:
                # 1. Brute force: >= 10 failures on same (ip, username) within 5 minutes
                q_bf = bf_windows[(ip, uname)]
                q_bf.append(ts)
                while q_bf and ts - q_bf[0] > timedelta(minutes=5):
                    q_bf.popleft()
                if len(q_bf) >= 10:
                    add_alert(
                        "brute_force", "HIGH", q_bf[0],
                        f"Brute-force login on '{uname}' from {ip} ({len(q_bf)}+ failures in 5m)",
                        ip=ip, username=uname, count=len(q_bf),
                    )

                # 2. Credential stuffing: >= 5 distinct usernames failed from same IP within 10 minutes
                q_cs = cs_windows[ip]
                q_cs.append((ts, uname))
                while q_cs and ts - q_cs[0][0] > timedelta(minutes=10):
                    q_cs.popleft()
                distinct_users = {u for _, u in q_cs}
                if len(distinct_users) >= 5:
                    add_alert(
                        "credential_stuffing", "HIGH", q_cs[0][0],
                        f"Credential stuffing from {ip} ({len(distinct_users)} distinct usernames in 10m)",
                        ip=ip, distinct_usernames=len(distinct_users),
                    )

            elif result == "success" and uname:
                # 3. Off-hours privileged/staff login from never-seen IP
                is_staff = uname in staff_users
                off_hours = ts.hour < 7 or ts.hour >= 21
                if is_staff and off_hours and ip not in known_staff_ips[uname]:
                    add_alert(
                        "off_hours_new_ip_staff", "HIGH", ts,
                        f"Off-hours staff login for '{uname}' at {ts.strftime('%H:%M')} from new IP {ip}",
                        ip=ip, username=uname,
                    )
                if is_staff:
                    known_staff_ips[uname].add(ip)

        # --- Rule 4: Record scraping (enumeration / IDOR sweep) ---
        m = API_ID_RE.match(path)
        if m and ev.get("method") == "GET":
            actor = f"user:{uid}" if uid is not None else f"ip:{ip}"
            rec_id = m.group(1)
            q_sc = scrape_windows[actor]
            q_sc.append((ts, rec_id))
            while q_sc and ts - q_sc[0][0] > timedelta(minutes=5):
                q_sc.popleft()
            distinct_ids = {rid for _, rid in q_sc}
            if len(distinct_ids) >= 15:
                add_alert(
                    "record_scraping", "HIGH", q_sc[0][0],
                    f"API record scraping by {actor} ({len(distinct_ids)} distinct IDs in 5m)",
                    ip=ip, user_id=uid, distinct_ids=len(distinct_ids),
                )

        # --- Rule 5 (Custom): Authorization Probing (repeated 401/403 responses) ---
        if status in (401, 403):
            q_az = authz_windows[ip]
            q_az.append((ts, path, status))
            while q_az and ts - q_az[0][0] > timedelta(minutes=5):
                q_az.popleft()
            if len(q_az) >= 5:
                add_alert(
                    "authz_probe", "MEDIUM", q_az[0][0],
                    f"Authorization probing from {ip} ({len(q_az)} 401/403 responses in 5m)",
                    ip=ip, count=len(q_az),
                )

    return alerts


def main():
    ap = argparse.ArgumentParser(description="IronPeak Day 12 Activity Log Anomaly Detector")
    ap.add_argument("logfile", nargs="?", default="logs/sample_activity.log", help="Path to JSONL activity log")
    ap.add_argument("--json", dest="json_out", help="Write alerts to JSON file")
    ap.add_argument("--db", dest="db_path", help="Optional path to gym.db for staff usernames")
    ap.add_argument("--fail-on-alerts", action="store_true", help="Exit 1 if any alert is found")
    args = ap.parse_args()

    if not os.path.isfile(args.logfile):
        sys.exit(f"error: log file not found: {args.logfile}")

    staff_users = load_staff_usernames(args.db_path)
    events = parse_logs(args.logfile)
    alerts = detect_anomalies(events, staff_users)

    print(f"Scanned {len(events)} events in {args.logfile}")
    print(f"Alerts found: {len(alerts)}")
    for i, a in enumerate(alerts, 1):
        print(f"  [{i}] [{a['severity']}] {a['rule']} @ {a['ts']} — {a['summary']}")

    if args.json_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.json_out)), exist_ok=True)
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump({"logfile": args.logfile, "events": len(events), "alerts": alerts}, fh, indent=2)
        print(f"Wrote JSON report to {args.json_out}")

    if args.fail_on_alerts and alerts:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
