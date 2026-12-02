#!/usr/bin/env python3
"""
Day 13 proof: the Zero Trust control (central policy function + step-up re-authentication).

Starts a throw-away copy of the app on 127.0.0.1 only, logs in as the trainer coach.vikas
(password + TOTP), and replays the SAME request - read assigned member rahul's record with
health notes (GET /api/v1/members/3) - in four situations:

  A. right after login                         -> allowed
  B. after the freshness window has passed     -> BEFORE Day 13: 200 + health notes
                                                  AFTER  Day 13: 401 "step-up required"
  C. after a step-up with a new TOTP code      -> allowed again
  D. the cookie copied to another device       -> AFTER Day 13: 401 "step-up required"

Then it prints the policy decisions from that copy's logs/security.log.

    venv/bin/python days/day13-zero-trust/prove_zt_control.py                      # this checkout (after)
    git worktree add /tmp/ip-before b369178                                         # last commit before Day 13
    venv/bin/python days/day13-zero-trust/prove_zt_control.py --app-dir /tmp/ip-before   # before
"""
import argparse
import json
import os
import re
import shutil
import signal
import socket
import subprocess  # nosec B404 # starts the app under test: fixed argv, no shell, no user input
import sys
import tempfile
import time

import pyotp
import requests

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
HOST = "127.0.0.1"   # never anything else


def start_app(app_dir, window):
    work = tempfile.mkdtemp(prefix="ironpeak-zt-")
    for name in ("app.py", "common-passwords.txt"):
        shutil.copy(os.path.join(app_dir, name), work)
    for folder in ("templates", "static", "addons"):
        if os.path.isdir(os.path.join(app_dir, folder)):
            shutil.copytree(os.path.join(app_dir, folder), os.path.join(work, folder))
    with socket.socket() as s:
        s.bind((HOST, 0))
        port = s.getsockname()[1]
    env = dict(os.environ, PORT=str(port), SECRET_KEY="zt-proof-" + "k" * 40, COOKIE_SECURE="0",
               IRONPEAK_DEMO_DATA="1", IRONPEAK_DB=os.path.join(work, "gym.db"),
               IRONPEAK_LOG_DIR=os.path.join(work, "logs"), IRONPEAK_STEP_UP_SECONDS=str(window))
    log = open(os.path.join(work, "server.log"), "w")
    proc = subprocess.Popen([sys.executable, "app.py"], cwd=work, env=env, stdout=log,  # nosec B603 # fixed argv, no shell
                            stderr=subprocess.STDOUT, start_new_session=True)
    url = f"http://{HOST}:{port}"
    for _ in range(80):
        try:
            requests.get(url + "/login", timeout=1)
            return url, work, proc, log
        except requests.ConnectionError:
            time.sleep(0.25)
    sys.exit("app did not start")


def csrf(s, url):
    m = re.search(r'name="csrf_token" value="([a-f0-9]+)"', s.get(url).text)
    return m.group(1) if m else ""


class Totp:
    """Hands out codes for distinct 30-s steps (the app rejects a replayed code)."""
    def __init__(self, secret):
        self.totp, self.last = pyotp.TOTP(secret), -1

    def code(self):
        step = max(int(time.time() // 30), self.last + 1)
        while step > int(time.time() // 30) + 1:      # the app accepts +/- one step only
            time.sleep(1)
        self.last = step
        return self.totp.at(step * 30)


def show(label, r):
    body = r.json() if r.headers.get("Content-Type", "").startswith("application/json") else {}
    if r.status_code == 200:
        verdict = f"200 ALLOWED   health_notes = {body.get('health_notes')!r}"
    else:
        verdict = f"{r.status_code} {'ASKS FOR PROOF' if r.status_code == 401 else 'DENIED'}   {json.dumps(body)}"
    print(f"  {label:<44} GET /api/v1/members/3 -> {verdict}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--app-dir", default=ROOT, help="app version to test (default: this checkout)")
    ap.add_argument("--window", type=int, default=5, help="freshness window in seconds for the proof (default 5)")
    args = ap.parse_args()

    url, work, proc, log = start_app(os.path.abspath(args.app_dir), args.window)
    try:
        print(f"App under test: {args.app_dir} -> {url}   (freshness window for this proof: {args.window}s)")
        s = requests.Session()
        r = s.post(url + "/login", allow_redirects=False,
                   data={"username": "coach.vikas", "password": "Trainer@123",  # nosec B105 # test input: documented demo-account password (README), not a secret
                         "csrf_token": csrf(s, url + "/login")})
        totp = None
        if "/mfa" in r.headers.get("Location", ""):
            secret = re.search(r"<code[^>]*>([A-Z2-7]+)</code>", s.get(url + "/mfa").text).group(1)
            totp = Totp(secret)
            s.post(url + "/mfa", data={"code": totp.code(), "csrf_token": csrf(s, url + "/mfa")})
        print("  logged in as coach.vikas (trainer of rahul, id 3)" + (" with password + TOTP" if totp else ""))

        show("A. right after login", s.get(url + "/api/v1/members/3"))
        time.sleep(args.window + 1)
        r = s.get(url + "/api/v1/members/3")
        show(f"B. {args.window + 1}s later, same session", r)

        if r.status_code == 401 and totp:
            ok = s.post(url + "/api/v1/step-up", json={"totp": totp.code()})
            print(f"  step-up with a new TOTP code                 POST /api/v1/step-up -> {ok.status_code} {ok.json()}")
            show("C. after step-up", s.get(url + "/api/v1/members/3"))
            other = requests.Session()
            other.cookies.update(s.cookies)
            show("D. same cookie on another device",
                 other.get(url + "/api/v1/members/3", headers={"User-Agent": "Mozilla/5.0 (another laptop)"}))

        print("\nDecisions logged in logs/security.log:")
        path = os.path.join(work, "logs", "security.log")
        shown = 0
        with open(path) as fh:
            for line in fh:
                e = json.loads(line)
                if e["event"].startswith(("POLICY_", "STEP_UP_")):
                    print(f"  {e['ts'][11:19]}  {e['event']:<24} user={e['user_id']}  {e['details']}")
                    shown += 1
        if not shown:
            print("  (none - this version has no policy decision point, nothing about these reads is logged)")
    finally:
        os.killpg(proc.pid, signal.SIGTERM)
        proc.wait(timeout=10)
        log.close()


if __name__ == "__main__":
    main()
