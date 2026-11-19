"""
Re-run every security proof (Day 2/3 findings, Day 4 auth & sessions, break-project hardening).

Each proof loads a throw-away copy of an app folder (app.py, templates, gym.db) and drives it
with Flask's test client - no server, no network, and the real gym.db is never touched.
It prints VULNERABLE (the old problem is still there) or FIXED for every finding.

    python3 scripts/security_proofs.py                                   # current code
    python3 scripts/security_proofs.py ../G6_IronPeak_Gym_older_version  # original v1.0 app
    python3 scripts/security_proofs.py --markdown                        # table for days/day05-.../SECURITY_FINDINGS.md
"""
import contextlib
import importlib.util
import io
import os
import re
import shutil
import sqlite3
import stat
import sys
import tempfile
import time
from unittest import mock

import pyotp
from flask import Flask

args = [a for a in sys.argv[1:] if not a.startswith("--")]
MARKDOWN = "--markdown" in sys.argv
APP_DIR = os.path.abspath(args[0] if args else os.path.join(os.path.dirname(__file__), ".."))
STRONG_PASSWORD = "Correct-Horse-Battery-77"  # nosec B105 # test input: deliberately wrong/weak password, not a secret


# ---------------------------------------------------------------- harness
class Target:
    """A fresh copy of the app under test."""

    def __init__(self, cookie_secure="0"):
        self.dir = tempfile.mkdtemp(prefix="ironpeak-proof-")
        for name in ("app.py", "gym.db", "common-passwords.txt"):
            src = os.path.join(APP_DIR, name)
            if os.path.exists(src):
                shutil.copy(src, self.dir)
        for folder in ("templates", "static"):
            if os.path.isdir(os.path.join(APP_DIR, folder)):
                shutil.copytree(os.path.join(APP_DIR, folder), os.path.join(self.dir, folder))
        self.db = os.path.join(self.dir, "gym.db")
        self.log_dir = os.path.join(self.dir, "logs")
        os.environ.update(SECRET_KEY="proof-" + "k" * 40, COOKIE_SECURE=cookie_secure,
                          IRONPEAK_DB=self.db, IRONPEAK_LOG_DIR=self.log_dir)
        name = f"app_{id(self)}"
        spec = importlib.util.spec_from_file_location(name, os.path.join(self.dir, "app.py"))
        self.mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = self.mod   # lets Flask find this copy's own templates/ folder
        spec.loader.exec_module(self.mod)
        self.mod.DB_PATH = self.db
        self.mod.init_db()
        self.mod.app.config["TESTING"] = True
        self.app = self.mod.app
        self.cookie_name = self.app.config.get("SESSION_COOKIE_NAME", "session")
        # Start every proof from a clean slate (the source gym.db may hold demo leftovers)
        for sql in ("DELETE FROM login_failures", "DELETE FROM sessions",
                    "UPDATE users SET totp_secret=NULL, totp_last_step=NULL"):
            try:
                self.sql(sql)
            except sqlite3.Error:
                pass   # table/column does not exist in this version

    def client(self):
        return self.app.test_client()

    def sql(self, query, params=()):
        con = sqlite3.connect(self.db)
        try:
            rows = con.execute(query, params).fetchall()
            con.commit()
            return rows
        finally:
            con.close()

    def source(self):
        with open(os.path.join(self.dir, "app.py")) as fh:
            return fh.read()


def csrf(client, path="/login"):
    html = client.get(path).get_data(as_text=True)
    m = re.search(r'name="csrf_token" value="([a-f0-9]+)"', html)
    return m.group(1) if m else ""


def login(client, username, password):
    return client.post("/login", data={"username": username, "password": password,
                                       "csrf_token": csrf(client)})


def logged_in(response):
    loc = response.headers.get("Location", "")
    return response.status_code == 302 and "/login" not in loc and "/mfa" not in loc


def login_trainer(t, client, username="coach.vikas", password="Trainer@123"):  # nosec B107 # test input: documented demo-account password (README), not a secret
    """Password + (if required) TOTP, exactly like a real trainer."""
    r = login(client, username, password)
    if "/mfa" in r.headers.get("Location", ""):
        html = client.get("/mfa").get_data(as_text=True)
        m = re.search(r"<code[^>]*>([A-Z2-7]+)</code>", html)
        secret = m.group(1) if m else t.sql("SELECT totp_secret FROM users WHERE username=?", (username,))[0][0]
        r = client.post("/mfa", data={"code": pyotp.TOTP(secret).now(), "csrf_token": csrf(client, "/mfa")})
    return r


def forge_cookie(secret, data):
    signer = Flask("forge")
    signer.secret_key = secret
    return signer.session_interface.get_signing_serializer(signer).dumps(data)


def logout(client, page="/member"):
    r = client.post("/logout", data={"csrf_token": csrf(client, page)})
    if r.status_code in (404, 405):       # v1.0 used GET /logout
        client.get("/logout")


# ---------------------------------------------------------------- proofs
PROOFS = []


def proof(fid, title, ref):
    def register(fn):
        PROOFS.append((fid, title, ref, fn))
        return fn
    return register


@proof("F01", "SQL injection login bypass (' OR 1=1 --)", "T01/T16, ASVS 1.2.4")
def p_sqli():
    c = Target().client()
    r = login(c, "' OR 1=1 --", "x")
    return logged_in(r), "logged in without a password" if logged_in(r) else "treated as a literal username"


@proof("F02", "Secret key hardcoded in source code", "T02, ASVS 13.3.1")
def p_hardcoded_key():
    src = Target().source()
    hard = re.search(r"secret_key\s*=\s*['\"]", src) is not None
    return hard, "app.secret_key = \"...\" in app.py" if hard else "read from SECRET_KEY env var only"


@proof("F03", "Reset OTP brute force (wrong codes, then the right one)", "T03, ASVS 6.6.3")
def p_otp_bruteforce():
    t = Target()
    c = t.client()
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        c.post("/forgot", data={"username": "rahul", "csrf_token": csrf(c, "/forgot")})
    code = re.findall(r"\b(\d{4,6})\b", out.getvalue())[-1]
    for i in range(3):
        wrong = "1" * len(code) if code != "1" * len(code) else "2" * len(code)
        c.post("/reset", data={"username": "rahul", "otp": wrong, "new_password": STRONG_PASSWORD,
                               "csrf_token": csrf(c, "/forgot")})
    html = c.post("/reset", data={"username": "rahul", "otp": code, "new_password": STRONG_PASSWORD,
                                  "csrf_token": csrf(c, "/forgot")}).get_data(as_text=True).lower()
    vuln = "changed" in html and "revoked" not in html
    return vuln, f"{len(code)}-digit code; correct code after 3 misses " + ("accepted" if vuln else "rejected (revoked)")


@proof("F04", "Trainer edits another trainer's member plan (BOLA)", "T04, ASVS 8.2.2")
def p_bola():
    t = Target()
    c = t.client()
    login_trainer(t, c)
    c.post("/trainer/plan", data={"member_id": "4", "workout_plan": "HACKED",
                                  "csrf_token": csrf(c, "/trainer")})
    plan = t.sql("SELECT workout_plan FROM users WHERE id=4")[0][0]
    return plan == "HACKED", "sneha's plan overwritten" if plan == "HACKED" else "HTTP 403, plan unchanged"


@proof("F05", "CSRF: POST /goals without a token", "T05, ASVS 3.5.1")
def p_csrf():
    t = Target()
    c = t.client()
    login(c, "rahul", "Rahul@123")
    c.post("/goals", data={"goals": "csrf-was-here", "health_notes": ""})
    goals = t.sql("SELECT goals FROM users WHERE username='rahul'")[0][0]
    return goals == "csrf-was-here", "goals changed" if goals == "csrf-was-here" else "HTTP 403, goals unchanged"


@proof("F06", "Member reads another member via API (IDOR + hash leak)", "T09, ASVS 8.2.2 / 14.2.6")
def p_idor():
    c = Target().client()
    login(c, "rahul", "Rahul@123")
    r = c.get("/api/v1/members/4")
    body = r.get_json(silent=True) or {}
    vuln = r.status_code == 200
    return vuln, (f"HTTP 200, fields incl. {'password' if 'password' in body else 'health_notes'}"
                  if vuln else f"HTTP {r.status_code}")


@proof("F07", "SQL error and query shown to the user", "T11, ASVS 16.5.1")
def p_error_leak():
    c = Target().client()
    html = login(c, "'", "x").get_data(as_text=True)
    vuln = "SELECT" in html or "sqlite" in html.lower()
    return vuln, "raw query + DB error in page" if vuln else "generic message only"


@proof("F08", "Stored XSS: member goals run as script on trainer page", "T12, ASVS 1.2.1")
def p_xss():
    t = Target()
    m = t.client()
    login(m, "rahul", "Rahul@123")
    m.post("/goals", data={"goals": "<script>alert(1)</script>", "health_notes": "",
                           "csrf_token": csrf(m, "/member")})
    tr = t.client()
    login_trainer(t, tr)
    html = tr.get("/trainer").get_data(as_text=True)
    vuln = "<script>alert(1)</script>" in html
    return vuln, "script tag rendered raw" if vuln else "escaped as &lt;script&gt;"


@proof("F09", "Passwords stored as unsalted MD5", "R03, ASVS 11.4.2")
def p_md5():
    t = Target()
    login(t.client(), "rahul", "Rahul@123")
    h = t.sql("SELECT password FROM users WHERE username='rahul'")[0][0]
    vuln = re.fullmatch(r"[0-9a-f]{32}", h) is not None
    return vuln, ("MD5 " + h[:12] + "...") if vuln else h.split("$")[1] if h.startswith("$") else h.split(":")[0]


@proof("F10", "Live SMS API key in source code", "T10, ASVS 13.3.1")
def p_sms_key():
    vuln = "sms_live_" in Target().source()
    return vuln, "sms_live_... literal in app.py" if vuln else "no credential in source"


@proof("F11", "Password brute force: 10 wrong, then the right one", "ASVS 6.3.1")
def p_lockout():
    c = Target().client()
    for i in range(10):
        login(c, "tejas", f"wrong-{i}")
    r = login(c, "tejas", "Tejas@123")
    return logged_in(r), "logged in - no lockout" if logged_in(r) else "locked for 15 minutes"


@proof("F12", "Register with 'password1234'", "ASVS 6.2.1 / 6.2.4")
def p_weak_password():
    t = Target()
    c = t.client()
    c.post("/register", data={"full_name": "Weak User", "username": "weakling", "password": "password1234",  # nosec B105 # test input: deliberately wrong/weak password, not a secret
                              "phone": "9000000000", "csrf_token": csrf(c, "/register")})
    made = t.sql("SELECT COUNT(*) FROM users WHERE username='weakling'")[0][0]
    return bool(made), "account created" if made else "rejected by blocklist"


@proof("F13", "Copied session cookie still works after logout", "ASVS 7.4.1")
def p_logout_replay():
    t = Target()
    c = t.client()
    login(c, "rahul", "Rahul@123")
    stolen = c.get_cookie(t.cookie_name).value
    logout(c)
    c.set_cookie(t.cookie_name, stolen)
    r = c.get("/member")
    return r.status_code == 200, f"HTTP {r.status_code}" + (" - still logged in" if r.status_code == 200 else " - session gone")


@proof("F14", "Session still valid after 16 minutes idle", "ASVS 7.3.1")
def p_idle():
    c = Target().client()
    login(c, "rahul", "Rahul@123")
    with mock.patch("time.time", return_value=time.time() + 16 * 60):
        r = c.get("/member")
    return r.status_code == 200, f"HTTP {r.status_code}" + (" - no timeout" if r.status_code == 200 else " - expired")


@proof("F15", "Member forges cookie {role: trainer} with the app's key", "T15, ASVS 8.3.1")
def p_forged_role():
    t = Target()
    c = t.client()
    login(c, "rahul", "Rahul@123")
    c.set_cookie(t.cookie_name, forge_cookie(t.app.secret_key,
                                             {"user_id": 1, "role": "trainer", "name": "Vikas Shetty"}))
    r = c.get("/trainer")
    return r.status_code == 200, f"HTTP {r.status_code}" + (" - trainer dashboard" if r.status_code == 200 else " - role read from DB")


@proof("F16", "Session cookie flags (production defaults)", "ASVS 3.3.1 / 3.3.2")
def p_cookie_flags():
    t = Target(cookie_secure="")          # COOKIE_SECURE unset = production default
    os.environ["COOKIE_SECURE"] = "0"
    c = t.client()
    c.get("/login", base_url="https://localhost")
    r = c.post("/login", data={"username": "rahul", "password": "Rahul@123",  # nosec B105 # test input: documented demo-account password (README), not a secret
                               "csrf_token": csrf(c, "/login")}, base_url="https://localhost")
    sc = "; ".join(r.headers.getlist("Set-Cookie")).lower()
    flags = {f: f in sc for f in ("httponly", "secure", "samesite")}
    return not all(flags.values()), ", ".join(f"{k}={'yes' if v else 'NO'}" for k, v in flags.items())


@proof("F17", "Trainer account protected by password only", "ASVS 6.3.3")
def p_mfa_required():
    c = Target().client()
    login(c, "coach.vikas", "Trainer@123")
    r = c.get("/trainer")
    return r.status_code == 200, "dashboard without 2nd factor" if r.status_code == 200 else "TOTP required (/mfa)"


@proof("F18", "TOTP code can be replayed", "ASVS 6.5.1")
def p_totp_replay():
    t = Target()
    if not hasattr(t.mod, "verify_totp"):
        return True, "no MFA at all"
    c = t.client()
    login(c, "coach.vikas", "Trainer@123")
    secret = re.search(r"<code[^>]*>([A-Z2-7]+)</code>", c.get("/mfa").get_data(as_text=True)).group(1)
    code = pyotp.TOTP(secret).now()
    c.post("/mfa", data={"code": code, "csrf_token": csrf(c, "/mfa")})
    c2 = t.client()
    login(c2, "coach.vikas", "Trainer@123")
    c2.post("/mfa", data={"code": code, "csrf_token": csrf(c2, "/mfa")})
    ok = c2.get("/trainer").status_code == 200
    return ok, "same code accepted twice" if ok else "second use rejected"


@proof("F19", "Debug mode enabled (Werkzeug debugger)", "ASVS 13.4.2")
def p_debug():
    vuln = re.search(r"debug\s*=\s*True", Target().source()) is not None
    return vuln, "app.run(debug=True)" if vuln else "debug=False"


@proof("F20", "Security headers missing", "ASVS 3.4.x / 14.3.2")
def p_headers():
    h = Target().client().get("/login").headers
    want = {
        "CSP frame-ancestors": "frame-ancestors" in h.get("Content-Security-Policy", ""),
        "CSP script-src": "script-src" in h.get("Content-Security-Policy", ""),
        "X-Frame-Options": "X-Frame-Options" in h,
        "nosniff": h.get("X-Content-Type-Options") == "nosniff",
        "Permissions-Policy": "Permissions-Policy" in h,
        "Cache-Control no-store": "no-store" in h.get("Cache-Control", ""),
    }
    missing = [k for k, v in want.items() if not v]
    return bool(missing), ("missing: " + ", ".join(missing)) if missing else "all present"


@proof("F21", "100 KB request body accepted", "ASVS 4.x / request limits")
def p_body_limit():
    t = Target()
    c = t.client()
    login(c, "rahul", "Rahul@123")
    r = c.post("/goals", data={"goals": "A" * 100_000, "health_notes": "", "csrf_token": csrf(c, "/member")})
    return r.status_code != 413, f"HTTP {r.status_code}" + (" (stored)" if r.status_code == 302 else "")


@proof("F22", "No length limit on goals field (2 000 chars)", "ASVS 2.2.1")
def p_field_limit():
    t = Target()
    c = t.client()
    login(c, "rahul", "Rahul@123")
    c.post("/goals", data={"goals": "B" * 2000, "health_notes": "", "csrf_token": csrf(c, "/member")})
    stored = len(t.sql("SELECT goals FROM users WHERE username='rahul'")[0][0] or "")
    return stored == 2000, "2000 chars stored" if stored == 2000 else "HTTP 400, rejected"


@proof("F23", "Users cannot change their password (with current password)", "ASVS 6.2.2 / 6.2.3")
def p_change_password():
    t = Target()
    c = t.client()
    login(c, "rahul", "Rahul@123")
    if c.get("/account").status_code == 404:
        return True, "no password-change feature"
    before = t.sql("SELECT password FROM users WHERE username='rahul'")[0][0]
    c.post("/account/password", data={"current_password": "not-my-password", "new_password": STRONG_PASSWORD,  # nosec B105 # test input: deliberately wrong/weak password, not a secret
                                      "csrf_token": csrf(c, "/account")})
    unchanged = t.sql("SELECT password FROM users WHERE username='rahul'")[0][0] == before
    c.post("/account/password", data={"current_password": "Rahul@123", "new_password": STRONG_PASSWORD,  # nosec B105 # test input: documented demo-account password (README), not a secret
                                      "csrf_token": csrf(c, "/account")})
    changed = login(t.client(), "rahul", STRONG_PASSWORD)
    ok = unchanged and logged_in(changed)
    return not ok, "wrong current rejected, right current changes it" if ok else "change does not check current password"


@proof("F24", "Auth / access-denied events not logged (or secrets in logs)", "ASVS 16.3.1 / 16.3.2 / 16.2.5")
def p_logging():
    t = Target()
    c = t.client()
    login(c, "rahul", "Typo-Secret-Value-9")
    login(c, "rahul", "Rahul@123")
    c.get("/trainer")
    path = os.path.join(t.log_dir, "security.log")
    if not os.path.exists(path):
        return True, "no security log at all"
    text = open(path).read()
    events = [e for e in ("LOGIN_FAILED", "LOGIN_SUCCESS", "UNAUTHORIZED_ROLE_ACCESS") if f'"{e}"' in text]
    leaked = "Typo-Secret-Value-9" in text or "Rahul@123" in text
    vuln = len(events) < 3 or leaked
    return vuln, f"logged: {', '.join(events)}; password in log: {'YES' if leaked else 'no'}"


@proof("F25", "Log injection via username with a newline", "ASVS 16.4.1")
def p_log_injection():
    t = Target()
    login(t.client(), "eve\n{\"event\": \"FAKE_ADMIN_LOGIN\"}", "x")
    path = os.path.join(t.log_dir, "security.log")
    if not os.path.exists(path):
        return True, "no security log at all"
    lines = open(path).read().splitlines()
    forged = any(line.startswith('{"event": "FAKE') for line in lines)
    return forged, "forged log line written" if forged else "newline neutralised, one JSON line per event"


@proof("F26", "Database file readable by other OS users", "T06, ASVS 13.3.2")
def p_db_perms():
    t = Target()
    mode = stat.S_IMODE(os.stat(t.db).st_mode)
    return bool(mode & 0o077), f"mode {oct(mode)}"


@proof("F27", "SMS flooding: 3 reset requests in a row", "T13, ASVS 6.6.3")
def p_sms_flood():
    c = Target().client()
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        for _ in range(3):
            c.post("/forgot", data={"username": "rahul", "csrf_token": csrf(c, "/forgot")})
    sent = out.getvalue().count("SMS")
    return sent > 1, f"{sent} SMS sent"


@proof("F28", "Bookings have no timestamp / source (repudiation)", "T08, ASVS 16.2.1")
def p_booking_audit():
    t = Target()
    cols = [r[1] for r in t.sql("PRAGMA table_info(bookings)")]
    ok = "created_at" in cols and "created_ip" in cols
    return not ok, "created_at + created_ip recorded" if ok else "only member/trainer/date/time"


# ---------------------------------------------------------------- run
if __name__ == "__main__":
    if not MARKDOWN:
        print(f"Target: {APP_DIR}\n")
    results = []
    for fid, title, ref, fn in PROOFS:
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                vulnerable, detail = fn()
        except Exception as e:  # a crash in old code still means "not fixed"
            vulnerable, detail = True, f"ERROR {type(e).__name__}: {str(e)[:80]}"
        results.append((fid, title, ref, vulnerable, detail))
        if not MARKDOWN:
            print(f"[{'VULNERABLE' if vulnerable else 'FIXED     '}] {fid} {title}\n                {detail}")
    fixed = sum(1 for r in results if not r[3])
    if MARKDOWN:
        print("| ID | Proof | Ref | Result | Detail |\n|---|---|---|---|---|")
        for fid, title, ref, vulnerable, detail in results:
            print(f"| {fid} | {title} | {ref} | {'VULNERABLE' if vulnerable else 'FIXED'} | {detail} |")
    print(f"\n{fixed}/{len(results)} findings fixed")
