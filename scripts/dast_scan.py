"""
Day 8 - DAST with OWASP ZAP: baseline (passive) + logged-in explore + active scan, per role.

Needs a running ZAP daemon bound to 127.0.0.1 (see days/day08-dast/README.md):
    ZAP_API_KEY=<key> python3 scripts/dast_scan.py hardened  days/day08-dast/reports/hardened
    ZAP_API_KEY=<key> python3 scripts/dast_scan.py original  days/day08-dast/reports/original --app-dir ../original

For every scan the app is copied to a temp folder and started with a FRESH database
(the "reset gym.db after every active scan" step), on 127.0.0.1 only.
Each scan writes <name>.html and <name>.json (ZAP traditional reports) to the output folder.
"""
import argparse
import datetime
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess  # nosec B404 # starts the app under test: fixed argv, no shell, no user input
import sys
import tempfile
import time

import pyotp
import requests

ZAP = os.environ.get("ZAP_URL", "http://127.0.0.1:8090")
KEY = os.environ.get("ZAP_API_KEY", "")
PROXIES = {"http": ZAP, "https": ZAP}
REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
USERS = {"member": ("rahul", "Rahul@123", 3), "trainer": ("coach.vikas", "Trainer@123", 1)}
NEVER_SCAN = [r".*/logout.*"]          # the scanner must not end its own session


def log(msg):
    print(f"[{datetime.datetime.now():%H:%M:%S}] {msg}", flush=True)


# ---------------------------------------------------------------- ZAP API
def zap(path, **params):
    r = requests.get(f"{ZAP}/JSON/{path}/", params=params, headers={"X-ZAP-API-Key": KEY}, timeout=120)
    r.raise_for_status()
    return r.json()


def zap_other(path, **params):
    r = requests.get(f"{ZAP}/OTHER/{path}/", params=params, headers={"X-ZAP-API-Key": KEY}, timeout=300)
    r.raise_for_status()
    return r.content


def wait_passive():
    while int(zap("pscan/view/recordsToScan")["recordsToScan"]) > 0:
        time.sleep(2)


def spider(base):
    sid = zap("spider/action/scan", url=base, recurse="true", subtreeOnly="false")["scan"]
    while int(zap("spider/view/status", scanId=sid)["status"]) < 100:
        time.sleep(2)
    log(f"  spider done: {len(zap('spider/view/results', scanId=sid)['results'])} URLs")


def active_scan(base):
    zap("ascan/action/setOptionMaxScanDurationInMins", Integer="20")
    zap("ascan/action/setOptionMaxRuleDurationInMins", Integer="4")
    zap("ascan/action/setOptionThreadPerHost", Integer="4")
    sid = zap("ascan/action/scan", url=base, recurse="true", inScopeOnly="false")["scan"]
    last = -1
    while True:
        pct = int(zap("ascan/view/status", scanId=sid)["status"])
        if pct >= 100:
            break
        if pct // 20 != last // 20:
            log(f"  active scan {pct}%")
            last = pct
        time.sleep(5)
    log("  active scan 100%")


def save_reports(out_dir, name, title):
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, name + ".html"), "wb") as f:
        f.write(zap_other("core/other/htmlreport", title=title))
    with open(os.path.join(out_dir, name + ".json"), "wb") as f:
        f.write(zap_other("core/other/jsonreport"))
    counts = {"High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for site in json.load(open(os.path.join(out_dir, name + ".json")))["site"]:
        for a in site["alerts"]:
            counts[a["riskdesc"].split(" ")[0]] += 1
    log(f"  saved {name}.html/.json  alerts by risk: {counts}")
    return counts


# ---------------------------------------------------------------- app under test
class App:
    def __init__(self, app_dir, hardened):
        self.work = tempfile.mkdtemp(prefix="ironpeak-dast-")
        for f in ("app.py", "common-passwords.txt"):
            if os.path.exists(os.path.join(app_dir, f)):
                shutil.copy(os.path.join(app_dir, f), self.work)
        for folder in ("templates", "static"):
            if os.path.isdir(os.path.join(app_dir, folder)):
                shutil.copytree(os.path.join(app_dir, folder), os.path.join(self.work, folder))
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        env = dict(os.environ, PORT=str(self.port), SECRET_KEY="dast-" + secrets.token_hex(24), COOKIE_SECURE="0",
                   IRONPEAK_DEMO_DATA="1", IRONPEAK_DB=os.path.join(self.work, "gym.db"),
                   IRONPEAK_LOG_DIR=os.path.join(self.work, "logs"))
        self.log = open(os.path.join(self.work, "server.log"), "w")
        self.proc = subprocess.Popen([sys.executable, "app.py"], cwd=self.work, env=env,  # nosec B603 # fixed argv, app under test
                                     stdout=self.log, stderr=subprocess.STDOUT, start_new_session=True)
        self.base = f"http://127.0.0.1:{self.port}"
        for _ in range(80):
            try:
                requests.get(self.base + "/login", timeout=1)
                return
            except requests.ConnectionError:
                time.sleep(0.25)
        sys.exit(f"app did not start - see {self.log.name}")

    def stop(self):
        os.killpg(self.proc.pid, signal.SIGTERM)
        self.proc.wait(timeout=10)
        self.log.close()
        shutil.rmtree(self.work, ignore_errors=True)     # fresh DB for the next scan


# ---------------------------------------------------------------- explore through the ZAP proxy
def csrf(s, url):
    m = re.search(r'name="csrf_token" value="([a-f0-9]+)"', s.get(url, proxies=PROXIES).text)
    return m.group(1) if m else ""


def explore_public(base):
    """Pages anyone can reach - the same in both versions."""
    s = requests.Session()
    for p in ("/", "/login", "/register", "/forgot"):
        s.get(base + p, proxies=PROXIES)
    s.post(base + "/register", proxies=PROXIES, data={
        "full_name": "Dast Tester", "username": "dast.tester", "password": "Orbit-Lantern-Cactus-91",  # nosec B105 # test input: throw-away account registered during the scan
        "phone": "9000000099", "csrf_token": csrf(s, base + "/register")})
    s.post(base + "/forgot", proxies=PROXIES, data={"username": "rahul", "csrf_token": csrf(s, base + "/forgot")})
    s.post(base + "/reset", proxies=PROXIES, data={"username": "rahul", "otp": "000000",
                                                   "new_password": "Orbit-Lantern-Cactus-92",  # nosec B105 # test input: wrong OTP / unused new password
                                                   "csrf_token": csrf(s, base + "/forgot")})
    s.post(base + "/api/v1/login", proxies=PROXIES, json={"username": "rahul", "password": "wrong-password"})  # nosec B105 # test input: deliberately wrong password


def explore_logged_in(base, role):
    """Manual-explore equivalent: a real user's clicks, sent through ZAP. Returns the session cookie."""
    username, password, uid = USERS[role]
    s = requests.Session()
    if role == "member":     # API login first: it issues its own session, the web login below replaces it
        s.post(base + "/api/v1/login", proxies=PROXIES, json={"username": username, "password": password})
    r = s.post(base + "/login", proxies=PROXIES, allow_redirects=False,
               data={"username": username, "password": password, "csrf_token": csrf(s, base + "/login")})
    if "/mfa" in r.headers.get("Location", ""):             # hardened trainer: TOTP enrolment
        html = s.get(base + "/mfa", proxies=PROXIES).text
        secret = re.search(r"<code[^>]*>([A-Z2-7]+)</code>", html).group(1)
        s.post(base + "/mfa", proxies=PROXIES,
               data={"code": pyotp.TOTP(secret).now(), "csrf_token": csrf(s, base + "/mfa")})
    if role == "member":
        s.get(base + "/member", proxies=PROXIES)
        tok = csrf(s, base + "/member")
        s.post(base + "/goals", proxies=PROXIES, data={"goals": "Run 10 km", "health_notes": "None", "csrf_token": tok})
        day = (datetime.date.today() + datetime.timedelta(days=3)).isoformat()
        s.post(base + "/book", proxies=PROXIES, data={"slot_date": day, "slot_time": "07:00", "csrf_token": tok})
        ids = (3, 4)
    else:
        s.get(base + "/trainer", proxies=PROXIES)
        s.post(base + "/trainer/plan", proxies=PROXIES, data={
            "member_id": "3", "workout_plan": "Mon: cardio", "csrf_token": csrf(s, base + "/trainer")})
        ids = (3, 4, 5)
    for i in ids:
        s.get(f"{base}/api/v1/members/{i}", proxies=PROXIES)
    if s.get(base + "/account", proxies=PROXIES).status_code == 200:     # hardened only
        s.post(base + "/account/password", proxies=PROXIES, data={
            "current_password": "not-the-password", "new_password": "Orbit-Lantern-Cactus-93",  # nosec B105 # test input: deliberately wrong current password
            "csrf_token": csrf(s, base + "/account")})
    cookie = "; ".join(f"{c.name}={c.value}" for c in s.cookies)
    if not cookie:
        sys.exit(f"{role} login failed - no session cookie")
    return cookie


# ---------------------------------------------------------------- scans
def new_zap_session(name):
    zap("core/action/newSession", name=name, overwrite="true")
    for rx in NEVER_SCAN:
        zap("spider/action/excludeFromScan", regex=rx)
        zap("ascan/action/excludeFromScan", regex=rx)


def baseline(app_dir, hardened, out, label):
    log(f"BASELINE {label}")
    app = App(app_dir, hardened)
    try:
        new_zap_session(f"{label}-baseline")
        explore_public(app.base)
        spider(app.base)
        wait_passive()
        return save_reports(out, "baseline", f"IronPeak {label} - baseline (passive)")
    finally:
        app.stop()


def authenticated(app_dir, hardened, out, label, role):
    log(f"ACTIVE {label} as {role}")
    app = App(app_dir, hardened)
    try:
        new_zap_session(f"{label}-{role}")
        explore_public(app.base)
        cookie = explore_logged_in(app.base, role)
        zap("replacer/action/addRule", description="auth-cookie", enabled="true", matchType="REQ_HEADER",
            matchRegex="false", matchString="Cookie", replacement=cookie, initiators="")
        try:
            spider(app.base)
            wait_passive()
            active_scan(app.base)
            wait_passive()
            return save_reports(out, f"active-{role}", f"IronPeak {label} - logged in as {role} (active)")
        finally:
            zap("replacer/action/removeRule", description="auth-cookie")
    finally:
        app.stop()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("label", choices=["original", "hardened"])
    ap.add_argument("out")
    ap.add_argument("--app-dir", default=REPO)
    ap.add_argument("--roles", default="member,trainer")
    ap.add_argument("--skip-baseline", action="store_true")
    a = ap.parse_args()
    if not KEY:
        sys.exit("set ZAP_API_KEY")
    hardened = a.label == "hardened"
    summary = {}
    if not a.skip_baseline:
        summary["baseline"] = baseline(a.app_dir, hardened, a.out, a.label)
    for role in [r for r in a.roles.split(",") if r]:
        summary[f"active-{role}"] = authenticated(a.app_dir, hardened, a.out, a.label, role)
    with open(os.path.join(a.out, "summary.json"), "w") as f:
        json.dump(summary, f, indent=2)
    log(f"DONE {a.label}: {summary}")
