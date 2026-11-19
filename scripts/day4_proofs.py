"""
Day 4 - re-run the Day 3 authentication / session proofs.

Runs each attack against a throw-away copy of an app directory using Flask's
test client (no server, real gym.db is never touched) and prints whether the
attack still WORKS (vulnerable) or is BLOCKED.

    python3 scripts/day4_proofs.py                 # current working tree (after)
    python3 scripts/day4_proofs.py /path/to/old    # e.g. a `git worktree` of day4-before
"""
import importlib.util
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import time
from unittest import mock

APP_DIR = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), ".."))
os.environ["SECRET_KEY"] = "proof-" + "k" * 40
os.environ["COOKIE_SECURE"] = "0"

results = []


def load_app():
    """Fresh copy of the app + pristine gym.db for every proof."""
    tmp = tempfile.mkdtemp(prefix="ironpeak-proof-")
    for name in ("app.py", "gym.db", "common-passwords.txt"):
        if os.path.exists(os.path.join(APP_DIR, name)):
            shutil.copy(os.path.join(APP_DIR, name), tmp)
    for folder in ("templates", "static"):
        if os.path.isdir(os.path.join(APP_DIR, folder)):
            shutil.copytree(os.path.join(APP_DIR, folder), os.path.join(tmp, folder))
    os.environ["IRONPEAK_DB"] = os.path.join(tmp, "gym.db")
    os.environ["IRONPEAK_LOG_DIR"] = os.path.join(tmp, "logs")
    name = f"app_{id(tmp)}"
    spec = importlib.util.spec_from_file_location(name, os.path.join(tmp, "app.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod   # lets Flask find this copy's own templates/ folder
    spec.loader.exec_module(mod)
    mod.DB_PATH = os.path.join(tmp, "gym.db")
    mod.init_db()
    mod.app.config["TESTING"] = True
    con = sqlite3.connect(mod.DB_PATH)
    for q in ("DELETE FROM login_failures", "DELETE FROM sessions",
              "UPDATE users SET totp_secret=NULL, totp_last_step=NULL"):
        try:
            con.execute(q)
        except sqlite3.Error:
            pass   # table/column does not exist in this version
    con.commit()
    con.close()
    return mod, mod.app.test_client(), mod.DB_PATH


def csrf(client, path="/login"):
    html = client.get(path).get_data(as_text=True)
    m = re.search(r'name="csrf_token" value="([a-f0-9]+)"', html)
    return m.group(1) if m else ""


def login(client, username, password):
    return client.post("/login", data={"username": username, "password": password,
                                       "csrf_token": csrf(client)})


def session_cookie(mod, client):
    name = mod.app.config.get("SESSION_COOKIE_NAME", "session")
    c = client.get_cookie(name)
    return name, (c.value if c else None)


def record(name, vulnerable, detail):
    results.append((name, vulnerable, detail))


# ---------------------------------------------------------------- proofs
def proof_bruteforce():
    mod, c, _ = load_app()
    for i in range(10):
        login(c, "rahul", f"wrong-guess-{i}")
    r = login(c, "rahul", "Rahul@123")
    ok = r.status_code == 302 and "/login" not in r.headers.get("Location", "")
    record("1. Brute force: 10 wrong passwords, then the right one", ok,
           "logged in - no throttling/lockout" if ok else "account locked after 5 failures")


def proof_failures_logged_and_generic():
    mod, c, db = load_app()
    count = "SELECT COUNT(*) FROM audit_logs WHERE event_type LIKE '%LOGIN_FAILED'"
    start = sqlite3.connect(db).execute(count).fetchone()[0]
    a = login(c, "rahul", "nope").get_data(as_text=True)
    b = login(c, "no.such.user", "nope").get_data(as_text=True)
    same = re.search(r'err-box">\s*(.*?)\s*<', a).group(1) == re.search(r'err-box">\s*(.*?)\s*<', b).group(1)
    logged = sqlite3.connect(db).execute(count).fetchone()[0] - start
    record("2. Wrong password vs unknown user: same message? both failures logged?",
           not same or logged < 2, f"same message={same}, failures logged={logged}/2")


def proof_weak_password():
    mod, c, db = load_app()
    c.post("/register", data={"full_name": "Weak", "username": "weakling", "password": "password1234",  # nosec B105 # test input: deliberately wrong/weak password, not a secret
                              "phone": "9000000000", "csrf_token": csrf(c, "/register")})
    created = sqlite3.connect(db).execute("SELECT COUNT(*) FROM users WHERE username='weakling'").fetchone()[0]
    record("3. Register with blocklisted password 'password1234'", bool(created),
           "accepted" if created else "rejected by length/blocklist policy")


def proof_hash_algorithm():
    mod, c, db = load_app()
    con = sqlite3.connect(db)
    # Plant a legacy hash (werkzeug scrypt, as used before Day 4)
    from werkzeug.security import generate_password_hash
    con.execute("UPDATE users SET password=? WHERE username='tejas'",
                (generate_password_hash("Tejas@123", method="scrypt"),))
    con.commit()
    login(c, "tejas", "Tejas@123")
    h = con.execute("SELECT password FROM users WHERE username='tejas'").fetchone()[0]
    algo = h.split("$")[1] if h.startswith("$") else h.split(":")[0]
    record("4. Legacy scrypt user logs in -> hash upgraded to Argon2id?", not h.startswith("$argon2id$"),
           f"stored hash is now '{algo}'")


def proof_cookie_role_tamper():
    mod, c, _ = load_app()
    login(c, "rahul", "Rahul@123")
    # Attacker who knows/leaks SECRET_KEY re-signs the cookie with elevated claims
    with c.session_transaction() as s:
        s["user_id"] = 1
        s["role"] = "trainer"
        s["name"] = "Vikas Shetty"
    r = c.get("/trainer")
    record("5. Forged cookie {user_id:1, role:'trainer'} -> GET /trainer", r.status_code == 200,
           f"HTTP {r.status_code}" + (" - trainer dashboard served" if r.status_code == 200 else " - role read from DB"))


def proof_logout_replay():
    mod, c, _ = load_app()
    login(c, "rahul", "Rahul@123")
    name, stolen = session_cookie(mod, c)
    token = csrf(c, "/member")
    r = c.post("/logout", data={"csrf_token": token})
    if r.status_code == 405:          # v2 only had GET /logout
        c.get("/logout")
    c.set_cookie(name, stolen)        # replay the cookie captured before logout
    r = c.get("/member")
    record("6. Replay session cookie captured before logout", r.status_code == 200,
           f"HTTP {r.status_code}" + (" - still logged in" if r.status_code == 200 else " - session revoked server-side"))


def proof_idle_timeout():
    mod, c, _ = load_app()
    login(c, "rahul", "Rahul@123")
    later = time.time() + 16 * 60
    with mock.patch("time.time", return_value=later):
        r = c.get("/member")
    record("7. Same session after 16 minutes idle", r.status_code == 200,
           f"HTTP {r.status_code}" + (" - no idle timeout" if r.status_code == 200 else " - expired, back to /login"))


def proof_session_rotation():
    mod, c, _ = load_app()
    c.get("/login")
    name, before = session_cookie(mod, c)
    with c.session_transaction() as s:
        planted = dict(s)
    login(c, "rahul", "Rahul@123")
    with c.session_transaction() as s:
        after = dict(s)
    rotated = "sid" in after and after.get("sid") != planted.get("sid") and after.get("csrf_token") != planted.get("csrf_token")
    record("8. New session id + CSRF token issued at login", not rotated,
           "server-side session id rotated" if rotated else "no server-side session id (client-side cookie only)")


def proof_cookie_flags():
    os.environ["COOKIE_SECURE"] = "1"   # production default
    try:
        mod, c, _ = load_app()
    finally:
        os.environ["COOKIE_SECURE"] = "0"
    r = c.post("/login", data={"username": "rahul", "password": "Rahul@123", "csrf_token": csrf(c)},  # nosec B105 # test input: documented demo-account password (README), not a secret
               base_url="https://localhost")
    sc = "; ".join(r.headers.getlist("Set-Cookie")).lower()
    flags = {f: f in sc for f in ("httponly", "secure", "samesite")}
    record("9. Session cookie flags (production config)", not all(flags.values()),
           ", ".join(f"{k}={'yes' if v else 'NO'}" for k, v in flags.items()))


def proof_trainer_without_mfa():
    mod, c, _ = load_app()
    login(c, "coach.vikas", "Trainer@123")
    r = c.get("/trainer")
    record("10. Trainer signs in with password only -> GET /trainer", r.status_code == 200,
           f"HTTP {r.status_code}" + (" - no second factor" if r.status_code == 200
                                      else f" - redirected to {r.headers.get('Location')}"))


def proof_mfa_flow():
    mod, c, db = load_app()
    if not hasattr(mod, "verify_totp"):
        record("11. TOTP enrolment, login and replay check", True, "no MFA in this version")
        return
    import pyotp
    login(c, "coach.vikas", "Trainer@123")
    html = c.get("/mfa").get_data(as_text=True)
    secret = re.search(r"<code[^>]*>([A-Z2-7]+)</code>", html).group(1)
    has_qr = "data:image/svg+xml;base64," in html
    code = pyotp.TOTP(secret).now()
    c.post("/mfa", data={"code": code, "csrf_token": csrf(c, "/mfa")})
    enrolled = c.get("/trainer").status_code == 200
    # Fresh browser: password + the SAME code again (replay)
    c2 = mod.app.test_client()
    login(c2, "coach.vikas", "Trainer@123")
    c2.post("/mfa", data={"code": code, "csrf_token": csrf(c2, "/mfa")})
    replay_ok = c2.get("/trainer").status_code == 200
    record("11. TOTP enrolment, login and replay check", not (has_qr and enrolled and not replay_ok),
           f"QR shown={has_qr}, enrolled+logged in={enrolled}, replayed code accepted={replay_ok}")


if __name__ == "__main__":
    print(f"Target: {APP_DIR}\n")
    for proof in (proof_bruteforce, proof_failures_logged_and_generic, proof_weak_password,
                  proof_hash_algorithm, proof_cookie_role_tamper, proof_logout_replay,
                  proof_idle_timeout, proof_session_rotation, proof_cookie_flags,
                  proof_trainer_without_mfa, proof_mfa_flow):
        try:
            proof()
        except Exception as e:  # report rather than crash, so before/after both run fully
            record(proof.__name__, True, f"ERROR {type(e).__name__}: {e}")
    for name, vulnerable, detail in results:
        print(f"[{'VULNERABLE' if vulnerable else 'BLOCKED   '}] {name}\n               {detail}")
    blocked = sum(1 for _, v, _ in results if not v)
    print(f"\n{blocked}/{len(results)} attacks blocked")
