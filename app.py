"""
IronPeak Fitness - Member App (v3.0 Auth & Session Hardened)
------------------------------------------------------------
TRAINING APPLICATION - ITM Secure Application Development course.
Hardened implementation compliant with OWASP ASVS 5.0 and DPDP Act 2023.

Run:
    export SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
    export COOKIE_SECURE=0      # local http only - leave unset (secure) behind HTTPS
    python3 app.py              then open http://127.0.0.1:5050
"""
import base64
import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from datetime import date, datetime, timezone

import pyotp
import qrcode
import qrcode.image.svg
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from flask import (Flask, g, jsonify, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("IRONPEAK_DB") or os.path.join(BASE_DIR, "gym.db")

app = Flask(__name__)

# DAY 4 FIX: Secret key MUST come from the environment - no hardcoded value and no
# silent random fallback (a random key breaks sessions on restart / across workers).
app.secret_key = os.environ.get("SECRET_KEY")
if not app.secret_key or len(app.secret_key) < 32:
    raise RuntimeError(
        "SECRET_KEY environment variable is missing or shorter than 32 characters.\n"
        "Generate one with: python3 -c 'import secrets; print(secrets.token_hex(32))'"
    )

# DAY 4 FIX: Session cookie flags. Secure is ON by default; only a local http
# dev run may switch it off with COOKIE_SECURE=0.
app.config.update(
    SESSION_COOKIE_NAME="ironpeak_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "1") != "0",
)

# SECURITY FIX: Ingest external third-party API credentials securely from environment
SMS_API_KEY = os.environ.get("SMS_API_KEY")

# Session lifetime (enforced server-side in the sessions table)
SESSION_IDLE_TIMEOUT = 15 * 60          # 15 minutes of inactivity
SESSION_ABSOLUTE_TIMEOUT = 8 * 60 * 60  # 8 hours, even if active

# Login throttling
LOGIN_WINDOW = 15 * 60          # look-back window for failures
MAX_FAILS_PER_USERNAME = 5      # account lockout threshold
MAX_FAILS_PER_IP = 20           # password-spraying threshold

# Password policy (NIST SP 800-63B / ASVS V6.2)
PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128
with open(os.path.join(BASE_DIR, "common-passwords.txt")) as fh:
    PASSWORD_BLOCKLIST = {line.strip().lower() for line in fh
                          if line.strip() and not line.startswith("#")}
PASSWORD_BANNED_WORDS = ("ironpeak", "password", "qwerty", "123456", "letmein", "welcome")

# Roles that must use TOTP MFA (most privileged role: trainers read health data)
MFA_REQUIRED_ROLES = {"trainer"}
MFA_MAX_ATTEMPTS = 5
MFA_ISSUER = "IronPeak Fitness"

# Rate limiting storage for OTP requests: {ip_or_user: [timestamps]}
RATE_LIMIT_STORE = {}

# Argon2id with OWASP-recommended parameters (argon2-cffi defaults: t=3, m=64 MiB, p=4)
PH = PasswordHasher()
# Verified against when the username does not exist, so response time does not
# reveal which usernames are real.
DUMMY_HASH = PH.hash(secrets.token_hex(16))


# ---------------------------------------------------------------- database
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def hash_password(password):
    """DAY 4 FIX: Argon2id (memory-hard, salted, tunable)."""
    return PH.hash(password)


def verify_password(stored_hash, raw_password):
    """Verify against Argon2id, or a legacy hash (werkzeug scrypt/pbkdf2, MD5) during migration."""
    if not stored_hash:
        return False
    if stored_hash.startswith("$argon2"):
        try:
            return PH.verify(stored_hash, raw_password)
        except (VerificationError, InvalidHashError):
            return False
    if stored_hash.startswith(("scrypt:", "pbkdf2:")):
        return check_password_hash(stored_hash, raw_password)
    legacy_md5 = hashlib.md5(raw_password.encode()).hexdigest()
    return hmac.compare_digest(stored_hash, legacy_md5)


def password_needs_rehash(stored_hash):
    """True for any legacy hash, or an Argon2 hash made with weaker parameters than today's."""
    if not stored_hash.startswith("$argon2id$"):
        return True
    return PH.check_needs_rehash(stored_hash)


def password_policy_error(password, username=""):
    """Return an error message if the password is unacceptable, else None."""
    if len(password) < PASSWORD_MIN_LENGTH:
        return f"Password must be at least {PASSWORD_MIN_LENGTH} characters long."
    if len(password) > PASSWORD_MAX_LENGTH:
        return f"Password must be at most {PASSWORD_MAX_LENGTH} characters long."
    lowered = password.lower()
    if lowered in PASSWORD_BLOCKLIST or any(w in lowered for w in PASSWORD_BANNED_WORDS):
        return "This password is too common or easy to guess. Please choose another."
    if username and username.lower() in lowered:
        return "Password must not contain your username."
    return None


def log_audit(user_id, event_type, details):
    """Write security events to the immutable audit log table."""
    try:
        db = get_db()
        ip = request.remote_addr or "127.0.0.1"
        ts = datetime.now(timezone.utc).isoformat()
        db.execute(
            "INSERT INTO audit_logs (timestamp, user_id, event_type, details, ip_address) VALUES (?, ?, ?, ?, ?)",
            (ts, user_id, event_type, details, ip)
        )
        db.commit()
    except Exception as e:
        print("[AUDIT ERROR]", e)


def init_db():
    db = sqlite3.connect(DB_PATH)
    # Ensure audit_logs table exists
    db.execute("""
    CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        user_id INTEGER,
        event_type TEXT NOT NULL,
        details TEXT NOT NULL,
        ip_address TEXT NOT NULL
    );
    """)
    # DAY 4: server-side sessions (the cookie only carries a random session id)
    # and failed-login records used for throttling / lockout.
    db.executescript("""
    CREATE TABLE IF NOT EXISTS sessions (
        sid_hash TEXT PRIMARY KEY,         -- SHA-256 of the session id in the cookie
        user_id INTEGER NOT NULL,
        created REAL NOT NULL,
        last_seen REAL NOT NULL,
        mfa_ok INTEGER NOT NULL DEFAULT 0, -- 0 = password ok, TOTP still pending
        mfa_attempts INTEGER NOT NULL DEFAULT 0,
        pending_totp TEXT                  -- secret shown during enrolment, not yet confirmed
    );
    CREATE TABLE IF NOT EXISTS login_failures (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        ip_address TEXT NOT NULL,
        ts REAL NOT NULL
    );
    """)

    # Check if users table exists
    cursor = db.cursor()
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users'")
    users_exists = cursor.fetchone()

    if not users_exists:
        db.executescript("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL,            -- member | trainer
            phone TEXT,
            plan TEXT,                     -- Monthly | Quarterly | Annual
            plan_expiry TEXT,
            trainer_id INTEGER,
            goals TEXT,                    -- written by the member
            health_notes TEXT,             -- injuries / conditions the trainer must know
            workout_plan TEXT,             -- written by the trainer
            reset_otp TEXT,
            reset_otp_hash TEXT,
            reset_otp_expires REAL,
            reset_otp_attempts INTEGER DEFAULT 0,
            totp_secret TEXT,              -- base32 TOTP seed once MFA is enrolled
            totp_last_step INTEGER         -- last accepted 30-s time step (replay guard)
        );
        CREATE TABLE bookings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            member_id INTEGER NOT NULL,
            trainer_id INTEGER NOT NULL,
            slot_date TEXT NOT NULL,
            slot_time TEXT NOT NULL
        );
        """)
        users = [
            ("coach.vikas", "Trainer@123", "Vikas Shetty", "trainer", "9300000001", None, None, None, None, None, None),
            ("coach.anjali", "Trainer@123", "Anjali Kadam", "trainer", "9300000002", None, None, None, None, None, None),
            ("rahul", "Rahul@123", "Rahul Mhatre", "member", "9311111111", "Annual", "2027-03-31", 1,
             "Lose 8 kg before my wedding in February", "Mild asthma - carries inhaler",
             "Mon/Wed/Fri: 30 min cardio + circuit training\nTue/Thu: core and mobility"),
            ("sneha", "Sneha@123", "Sneha Pawar", "member", "9322222222", "Quarterly", "2026-12-15", 2,
             "Build strength for a half-marathon", "Old knee ligament injury (left)",
             "Mon/Thu: lower body (no deep squats)\nTue/Sat: running drills"),
            ("tejas", "Tejas@123", "Tejas Naik", "member", "9333333333", "Monthly", "2026-11-20", 1,
             "Gain muscle", None, "Push / pull / legs split, 5 days a week"),
        ]
        db.executemany("INSERT INTO users (username,password,full_name,role,phone,plan,plan_expiry,trainer_id,"
                       "goals,health_notes,workout_plan) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                       [(u[0], hash_password(u[1])) + u[2:] for u in users])
        db.executemany("INSERT INTO bookings (member_id,trainer_id,slot_date,slot_time) VALUES (?,?,?,?)",
                       [(3, 1, "2026-11-02", "07:00"), (4, 2, "2026-11-03", "18:00")])
        db.commit()
    else:
        # Check and migrate columns if missing in existing table
        cursor.execute("PRAGMA table_info(users)")
        cols = [row[1] for row in cursor.fetchall()]
        if "reset_otp_hash" not in cols:
            db.execute("ALTER TABLE users ADD COLUMN reset_otp_hash TEXT")
        if "reset_otp_expires" not in cols:
            db.execute("ALTER TABLE users ADD COLUMN reset_otp_expires REAL")
        if "reset_otp_attempts" not in cols:
            db.execute("ALTER TABLE users ADD COLUMN reset_otp_attempts INTEGER DEFAULT 0")
        if "totp_secret" not in cols:
            db.execute("ALTER TABLE users ADD COLUMN totp_secret TEXT")
        if "totp_last_step" not in cols:
            db.execute("ALTER TABLE users ADD COLUMN totp_last_step INTEGER")
        db.commit()

    db.close()


# ---------------------------------------------------------------- server-side sessions
def _sid_hash(sid):
    return hashlib.sha256(sid.encode()).hexdigest()


def start_session(user_id, mfa_ok):
    """DAY 4 FIX: brand-new session id at every login / privilege change (anti-fixation)."""
    old_sid = session.get("sid")
    if old_sid:
        get_db().execute("DELETE FROM sessions WHERE sid_hash=?", (_sid_hash(old_sid),))
    session.clear()
    sid = secrets.token_urlsafe(32)
    now = time.time()
    get_db().execute(
        "INSERT INTO sessions (sid_hash, user_id, created, last_seen, mfa_ok) VALUES (?, ?, ?, ?, ?)",
        (_sid_hash(sid), user_id, now, now, 1 if mfa_ok else 0)
    )
    get_db().commit()
    session["sid"] = sid
    get_csrf_token()  # fresh CSRF token for the new session


def end_session():
    sid = session.get("sid")
    if sid:
        get_db().execute("DELETE FROM sessions WHERE sid_hash=?", (_sid_hash(sid),))
        get_db().commit()
    session.clear()


@app.before_request
def load_session():
    """DAY 4 FIX: identity and role are looked up on the server for every request.

    The cookie carries only a random session id; nothing in it (role, user id, name)
    is trusted. Idle and absolute timeouts are enforced here.
    """
    g.user = None
    g.pending = None   # session row + user while TOTP is still outstanding
    sid = session.get("sid")
    if not sid:
        return None
    db = get_db()
    row = db.execute("SELECT * FROM sessions WHERE sid_hash=?", (_sid_hash(sid),)).fetchone()
    now = time.time()
    if not row:
        session.clear()
        return None
    if now - row["last_seen"] > SESSION_IDLE_TIMEOUT or now - row["created"] > SESSION_ABSOLUTE_TIMEOUT:
        db.execute("DELETE FROM sessions WHERE sid_hash=?", (row["sid_hash"],))
        db.commit()
        log_audit(row["user_id"], "SESSION_EXPIRED", "Session expired (idle or absolute timeout)")
        session.clear()
        return None
    user = db.execute("SELECT id, full_name, role, totp_secret FROM users WHERE id=?",
                      (row["user_id"],)).fetchone()
    if not user:
        end_session()
        return None
    db.execute("UPDATE sessions SET last_seen=? WHERE sid_hash=?", (now, row["sid_hash"]))
    db.commit()
    if row["mfa_ok"]:
        g.user = {"id": user["id"], "name": user["full_name"], "role": user["role"]}
    else:
        g.pending = {"session": row, "user": user}
    return None


# ---------------------------------------------------------------- login throttling
def login_blocked(username, ip):
    """True if this username or this IP has too many recent failures."""
    since = time.time() - LOGIN_WINDOW
    db = get_db()
    by_user = db.execute("SELECT COUNT(*) FROM login_failures WHERE username=? AND ts>?",
                         (username.lower(), since)).fetchone()[0]
    by_ip = db.execute("SELECT COUNT(*) FROM login_failures WHERE ip_address=? AND ts>?",
                       (ip, since)).fetchone()[0]
    return by_user >= MAX_FAILS_PER_USERNAME or by_ip >= MAX_FAILS_PER_IP


def record_login_failure(username, ip, user_id, channel):
    get_db().execute("INSERT INTO login_failures (username, ip_address, ts) VALUES (?, ?, ?)",
                     (username.lower(), ip, time.time()))
    get_db().commit()
    log_audit(user_id, f"{channel}LOGIN_FAILED", f"Failed login for username '{username}' from {ip}")


def authenticate(username, password, channel=""):
    """Shared web/API password check. Returns (user_row, error_message)."""
    ip = request.remote_addr or "127.0.0.1"
    if login_blocked(username, ip):
        log_audit(None, f"{channel}LOGIN_THROTTLED", f"Login blocked by throttling for '{username}' from {ip}")
        # Same message whether or not the account exists (no enumeration)
        return None, "Too many failed attempts. Please wait 15 minutes and try again."

    user = get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if not user:
        verify_password(DUMMY_HASH, password)   # equalise timing
        record_login_failure(username, ip, None, channel)
        return None, "Invalid username or password"
    if not verify_password(user["password"], password):
        record_login_failure(username, ip, user["id"], channel)
        return None, "Invalid username or password"

    # DAY 4 FIX: transparent re-hash of legacy MD5 / scrypt / pbkdf2 hashes to Argon2id
    if password_needs_rehash(user["password"]):
        get_db().execute("UPDATE users SET password=? WHERE id=?", (hash_password(password), user["id"]))
        get_db().commit()
        log_audit(user["id"], "PASSWORD_REHASHED", "Password hash upgraded to Argon2id on login")
    get_db().execute("DELETE FROM login_failures WHERE username=?", (username.lower(),))
    get_db().commit()
    return user, None


# ---------------------------------------------------------------- TOTP MFA
def verify_totp(user_id, secret, code, last_step):
    """Check a 6-digit TOTP code, allowing +/-1 step of clock drift, rejecting replays."""
    code = (code or "").strip().replace(" ", "")
    if not (code.isdigit() and len(code) == 6):
        return False
    totp = pyotp.TOTP(secret)
    now = time.time()
    for offset in (-1, 0, 1):
        step = int(now // 30) + offset
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(totp.at(step * 30), code):
            get_db().execute("UPDATE users SET totp_last_step=? WHERE id=?", (step, user_id))
            get_db().commit()
            return True
    return False


def qr_data_uri(uri):
    svg = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, box_size=8).to_string()
    return "data:image/svg+xml;base64," + base64.b64encode(svg).decode()


# ---------------------------------------------------------------- CSRF Protection
def get_csrf_token():
    """Generate or retrieve a cryptographically random session CSRF token."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


app.jinja_env.globals["csrf_token"] = get_csrf_token


@app.before_request
def csrf_protect():
    """Enforce CSRF synchronizer token verification on state-changing form POST requests."""
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        # Exempt REST API from form CSRF token (API clients use token-based auth / JSON bodies)
        if request.path.startswith("/api/"):
            return None
        sent_token = request.form.get("csrf_token")
        sess_token = session.get("csrf_token")
        if not sent_token or not sess_token or not hmac.compare_digest(sent_token, sess_token):
            log_audit(g.user["id"] if g.user else None, "CSRF_VERIFICATION_FAILED", f"Blocked CSRF attempt on {request.path}")
            return render_template("error.html", msg="Security verification failed: Invalid or missing CSRF token. Please refresh the page and try again."), 403


@app.after_request
def apply_security_headers(response):
    """Enforce defense-in-depth HTTP security headers."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self';"
    )
    if g.get("user") or g.get("pending"):
        response.headers["Cache-Control"] = "no-store"
    return response


# ---------------------------------------------------------------- helpers
def current_user():
    return g.get("user")


def login_required(role=None):
    def wrap(fn):
        def inner(*args, **kwargs):
            user = current_user()
            if not user:
                if g.get("pending"):
                    return redirect(url_for("mfa"))
                if request.path.startswith("/api/"):
                    return jsonify({"error": "authentication required"}), 401
                return redirect(url_for("login"))
            if role and user["role"] != role:
                log_audit(user["id"], "UNAUTHORIZED_ROLE_ACCESS", f"User {user['id']} with role {user['role']} attempted {request.path}")
                return render_template("error.html", msg="Access denied: Insufficient privileges for this role."), 403
            return fn(*args, **kwargs)
        inner.__name__ = fn.__name__
        return inner
    return wrap


# ---------------------------------------------------------------- web pages
@app.route("/")
def index():
    user = current_user()
    if not user:
        return redirect(url_for("mfa" if g.pending else "login"))
    return redirect(url_for(user["role"] + "_home"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        try:
            user, error = authenticate(username, password)
        except Exception:
            # SECURITY FIX: Generic error message to prevent schema leakage (ASVS V7.4)
            return render_template("error.html", msg="An internal service error occurred. Please try again later."), 500

        if user:
            needs_mfa = user["role"] in MFA_REQUIRED_ROLES
            start_session(user["id"], mfa_ok=not needs_mfa)
            if needs_mfa:
                log_audit(user["id"], "LOGIN_PASSWORD_OK", f"User '{username}' passed password step, TOTP pending")
                return redirect(url_for("mfa"))
            log_audit(user["id"], "LOGIN_SUCCESS", f"User '{username}' authenticated successfully")
            return redirect(url_for("index"))
    return render_template("login.html", error=error)


@app.route("/mfa", methods=["GET", "POST"])
def mfa():
    """Second login step for MFA roles: enrol (QR) on first use, otherwise verify a TOTP code."""
    pending = g.get("pending")
    if not pending:
        return redirect(url_for("index"))
    srow, user = pending["session"], pending["user"]
    db = get_db()
    enrolling = not user["totp_secret"]

    if enrolling:
        secret = srow["pending_totp"]
        if not secret:
            secret = pyotp.random_base32()
            db.execute("UPDATE sessions SET pending_totp=? WHERE sid_hash=?", (secret, srow["sid_hash"]))
            db.commit()
    else:
        secret = user["totp_secret"]

    error = None
    if request.method == "POST":
        last_step = None if enrolling else db.execute(
            "SELECT totp_last_step FROM users WHERE id=?", (user["id"],)).fetchone()[0]
        if verify_totp(user["id"], secret, request.form.get("code"), last_step):
            if enrolling:
                db.execute("UPDATE users SET totp_secret=? WHERE id=?", (secret, user["id"]))
                db.commit()
                log_audit(user["id"], "MFA_ENROLLED", "TOTP authenticator enrolled")
            start_session(user["id"], mfa_ok=True)   # privilege change -> new session id
            log_audit(user["id"], "LOGIN_SUCCESS", "User authenticated with password + TOTP")
            return redirect(url_for("index"))

        attempts = srow["mfa_attempts"] + 1
        log_audit(user["id"], "MFA_FAILED", f"Invalid TOTP code (attempt {attempts}/{MFA_MAX_ATTEMPTS})")
        if attempts >= MFA_MAX_ATTEMPTS:
            end_session()
            log_audit(user["id"], "MFA_LOCKED", "Too many invalid TOTP codes - session terminated")
            return render_template("login.html", error="Too many invalid codes. Please sign in again.")
        db.execute("UPDATE sessions SET mfa_attempts=? WHERE sid_hash=?", (attempts, srow["sid_hash"]))
        db.commit()
        error = "Invalid verification code."

    qr = None
    if enrolling:
        uri = pyotp.TOTP(secret).provisioning_uri(name=user["full_name"], issuer_name=MFA_ISSUER)
        qr = qr_data_uri(uri)
    return render_template("mfa.html", enrolling=enrolling, qr=qr,
                           secret=secret if enrolling else None, error=error)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        f = request.form
        full_name = f.get("full_name", "").strip()
        username = f.get("username", "").strip()
        password = f.get("password", "")
        phone = f.get("phone", "").strip()

        policy_error = password_policy_error(password, username)
        if policy_error:
            return render_template("register.html", error=policy_error)

        try:
            get_db().execute(
                "INSERT INTO users (username, password, full_name, role, phone, plan, plan_expiry, trainer_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (username, hash_password(password), full_name, "member", phone, "Monthly", "2027-12-31", 1)
            )
            get_db().commit()
            log_audit(None, "USER_REGISTERED", f"New member account created: {username}")
        except sqlite3.IntegrityError:
            return render_template("register.html", error="Username already taken. Please choose another.")

        return redirect(url_for("login"))
    return render_template("register.html", error=None)


@app.route("/logout", methods=["POST"])
def logout():
    """DAY 4 FIX: POST + CSRF token, and the session is deleted on the server
    so a copied cookie cannot be replayed after logout."""
    uid = g.user["id"] if g.user else (g.pending["user"]["id"] if g.pending else None)
    if uid:
        log_audit(uid, "LOGOUT", "User logged out")
    end_session()
    resp = redirect(url_for("login"))
    resp.delete_cookie(app.config["SESSION_COOKIE_NAME"])
    return resp


# ---------------------------------------------------------------- forgot password (OTP by SMS)
@app.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        client_ip = request.remote_addr or "127.0.0.1"
        now = time.time()

        # Rate limiting: max 5 requests per 15 minutes per IP
        timestamps = RATE_LIMIT_STORE.get(client_ip, [])
        timestamps = [t for t in timestamps if now - t < 900]
        if len(timestamps) >= 5:
            log_audit(None, "OTP_RATE_LIMIT_EXCEEDED", f"IP {client_ip} exceeded OTP request rate limit")
            return render_template("forgot.html", error="Too many requests. Please wait 15 minutes before retrying.", sent=False)
        timestamps.append(now)
        RATE_LIMIT_STORE[client_ip] = timestamps

        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()

        # SECURITY FIX: Cryptographically secure 6-digit OTP (secrets.randbelow)
        otp = str(secrets.randbelow(900000) + 100000)
        otp_hash = hashlib.sha256(otp.encode()).hexdigest()
        expires = now + 600  # Valid for 10 minutes

        if user:
            db.execute(
                "UPDATE users SET reset_otp_hash=?, reset_otp_expires=?, reset_otp_attempts=0 WHERE id=?",
                (otp_hash, expires, user["id"])
            )
            db.commit()
            # Mock secure outbound SMS dispatch
            print(f"[SECURE SMS to {user['phone']}] Your IronPeak 6-digit verification code is: {otp} (Valid for 10 minutes)")
            log_audit(user["id"], "OTP_DISPATCHED", f"Password reset OTP issued for user {username}")

        # SECURITY FIX: Generic user-facing confirmation prevents user enumeration (ASVS V2.2)
        info_msg = "If the account exists in our system, a 6-digit OTP has been dispatched to your registered mobile."
        return render_template("forgot.html", error=None, info=info_msg, sent=True, username=username)

    return render_template("forgot.html", error=None, sent=False)


@app.route("/reset", methods=["POST"])
def reset():
    f = request.form
    username = f.get("username", "").strip()
    submitted_otp = f.get("otp", "").strip()
    new_password = f.get("new_password", "")
    now = time.time()

    policy_error = password_policy_error(new_password, username)
    if policy_error:
        return render_template("forgot.html", error=policy_error, sent=True, username=username)

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()

    if not user or not user["reset_otp_hash"]:
        return render_template("forgot.html", error="Invalid or expired reset session. Please request a new OTP.", sent=False)

    # Check expiration
    if now > (user["reset_otp_expires"] or 0):
        db.execute("UPDATE users SET reset_otp_hash=NULL, reset_otp_expires=NULL WHERE id=?", (user["id"],))
        db.commit()
        log_audit(user["id"], "OTP_EXPIRED", "Expired OTP submission rejected")
        return render_template("forgot.html", error="Verification code has expired (10-minute limit). Please request a new OTP.", sent=False)

    # Check attempt limit (max 3 failed attempts)
    attempts = user["reset_otp_attempts"] or 0
    if attempts >= 3:
        db.execute("UPDATE users SET reset_otp_hash=NULL, reset_otp_expires=NULL, reset_otp_attempts=0 WHERE id=?", (user["id"],))
        db.commit()
        log_audit(user["id"], "OTP_BRUTE_FORCE_BLOCKED", "Exceeded maximum OTP attempt limit (3). Token revoked.")
        return render_template("forgot.html", error="Too many incorrect attempts. For security, your reset code was revoked.", sent=False)

    # Validate OTP hash using constant-time comparison
    submitted_hash = hashlib.sha256(submitted_otp.encode()).hexdigest()
    if not hmac.compare_digest(submitted_hash, user["reset_otp_hash"]):
        db.execute("UPDATE users SET reset_otp_attempts = reset_otp_attempts + 1 WHERE id=?", (user["id"],))
        db.commit()
        remaining = 2 - attempts
        log_audit(user["id"], "OTP_FAILED_ATTEMPT", f"Incorrect OTP entered. {remaining} attempt(s) remaining.")
        return render_template("forgot.html", error=f"Invalid verification code. {remaining} attempt(s) remaining before revocation.", sent=True, username=username)

    # Success: update password with modern hash, invalidate OTP and every existing session
    db.execute(
        "UPDATE users SET password=?, reset_otp_hash=NULL, reset_otp_expires=NULL, reset_otp_attempts=0 WHERE id=?",
        (hash_password(new_password), user["id"])
    )
    db.execute("DELETE FROM sessions WHERE user_id=?", (user["id"],))
    db.commit()
    log_audit(user["id"], "PASSWORD_RESET_SUCCESS", "Password successfully updated via OTP verification; all sessions revoked")

    return render_template("login.html", error=None, info="Password successfully changed! You may now sign in.")


# ---------------------------------------------------------------- member and trainer pages
@app.route("/member")
@login_required("member")
def member_home():
    db = get_db()
    me = db.execute(
        "SELECT u.*, t.full_name AS trainer FROM users u LEFT JOIN users t ON t.id=u.trainer_id WHERE u.id=?",
        (g.user["id"],)
    ).fetchone()
    bookings = db.execute(
        "SELECT * FROM bookings WHERE member_id=? ORDER BY slot_date",
        (g.user["id"],)
    ).fetchall()
    return render_template("member.html", user=current_user(), me=me, bookings=bookings,
                           today=date.today().isoformat())


@app.route("/goals", methods=["POST"])
@login_required("member")
def update_goals():
    db = get_db()
    goals = request.form.get("goals", "").strip()
    health_notes = request.form.get("health_notes", "").strip()

    db.execute(
        "UPDATE users SET goals=?, health_notes=? WHERE id=?",
        (goals, health_notes, g.user["id"])
    )
    db.commit()
    log_audit(g.user["id"], "HEALTH_NOTES_UPDATED", "Member updated fitness goals and health notes")
    return redirect(url_for("member_home"))


@app.route("/book", methods=["POST"])
@login_required("member")
def book():
    db = get_db()
    me = db.execute("SELECT trainer_id FROM users WHERE id=?", (g.user["id"],)).fetchone()
    slot_date = request.form.get("slot_date")
    slot_time = request.form.get("slot_time")

    if not slot_date or not slot_time:
        return redirect(url_for("member_home"))

    db.execute(
        "INSERT INTO bookings (member_id, trainer_id, slot_date, slot_time) VALUES (?, ?, ?, ?)",
        (g.user["id"], me["trainer_id"], slot_date, slot_time)
    )
    db.commit()
    log_audit(g.user["id"], "SESSION_BOOKED", f"Session booked with trainer {me['trainer_id']} on {slot_date} at {slot_time}")
    return redirect(url_for("member_home"))


@app.route("/trainer")
@login_required("trainer")
def trainer_home():
    db = get_db()
    members = db.execute(
        "SELECT * FROM users WHERE trainer_id=? ORDER BY full_name",
        (g.user["id"],)
    ).fetchall()
    bookings = db.execute(
        "SELECT b.*, u.full_name, u.phone FROM bookings b JOIN users u ON u.id=b.member_id "
        "WHERE b.trainer_id=? ORDER BY slot_date, slot_time",
        (g.user["id"],)
    ).fetchall()
    return render_template("trainer.html", user=current_user(), members=members, bookings=bookings)


@app.route("/trainer/plan", methods=["POST"])
@login_required("trainer")
def save_plan():
    db = get_db()
    member_id = request.form.get("member_id")
    workout_plan = request.form.get("workout_plan", "")

    # SECURITY FIX: BOLA / IDOR Verification (ASVS V4.1 / ISO A.8.2)
    # Ensure target member is assigned to this logged-in trainer
    assigned = db.execute(
        "SELECT id FROM users WHERE id=? AND trainer_id=?",
        (member_id, g.user["id"])
    ).fetchone()

    if not assigned:
        log_audit(g.user["id"], "BOLA_ATTEMPT_BLOCKED", f"Trainer attempted to modify plan for unassigned member {member_id}")
        return render_template("error.html", msg="Access denied: You are not authorized to modify workout plans for this member."), 403

    db.execute("UPDATE users SET workout_plan=? WHERE id=?", (workout_plan, member_id))
    db.commit()
    log_audit(g.user["id"], "PLAN_UPDATED", f"Updated workout plan for assigned member {member_id}")
    return redirect(url_for("trainer_home"))


# ---------------------------------------------------------------- JSON API (used by mobile app)
@app.route("/api/v1/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))

    user, error = authenticate(username, password, channel="API_")
    if not user:
        return jsonify({"ok": False, "error": error}), 401

    # MFA roles must send a valid TOTP code in the same request ("totp": "123456")
    if user["role"] in MFA_REQUIRED_ROLES:
        if not user["totp_secret"]:
            return jsonify({"ok": False, "error": "MFA enrolment required - sign in on the web first"}), 403
        if not verify_totp(user["id"], user["totp_secret"], str(data.get("totp", "")), user["totp_last_step"]):
            record_login_failure(username, request.remote_addr or "127.0.0.1", user["id"], "API_MFA_")
            return jsonify({"ok": False, "error": "invalid credentials"}), 401

    start_session(user["id"], mfa_ok=True)
    log_audit(user["id"], "API_LOGIN_SUCCESS", f"API user '{username}' authenticated")
    return jsonify({"ok": True, "user_id": user["id"], "role": user["role"]})


@app.route("/api/v1/members/<int:member_id>")
@login_required()
def api_member(member_id):
    caller_id = g.user["id"]
    caller_role = g.user["role"]

    db = get_db()
    m = db.execute("SELECT * FROM users WHERE id=?", (member_id,)).fetchone()
    if not m:
        return jsonify({"error": "not found"}), 404

    # SECURITY FIX: Enforce Object-Level Authorization (BOLA/IDOR Defense)
    # Member can only view themselves; trainer can only view assigned members
    if caller_role == "member" and caller_id != member_id:
        log_audit(caller_id, "API_IDOR_BLOCKED", f"Member {caller_id} attempted unauthorized access to member {member_id}")
        return jsonify({"error": "Access denied: Unauthorized object access"}), 403

    if caller_role == "trainer" and m["trainer_id"] != caller_id:
        log_audit(caller_id, "API_IDOR_BLOCKED", f"Trainer {caller_id} attempted unauthorized access to unassigned member {member_id}")
        return jsonify({"error": "Access denied: Member not assigned to this trainer"}), 403

    # SECURITY FIX: Data Minimization DTO (ASVS V8.3 & DPDP Act 2023)
    # Strictly exclude password hashes, reset tokens, and mask personal phone
    phone = m["phone"] or ""
    masked_phone = ("*" * (len(phone) - 4) + phone[-4:]) if len(phone) >= 4 else phone

    safe_payload = {
        "id": m["id"],
        "username": m["username"],
        "full_name": m["full_name"],
        "role": m["role"],
        "phone": masked_phone,
        "plan": m["plan"],
        "plan_expiry": m["plan_expiry"],
        "trainer_id": m["trainer_id"],
        "goals": m["goals"],
        "health_notes": m["health_notes"],
        "workout_plan": m["workout_plan"]
    }
    return jsonify(safe_payload)


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5050")), debug=True)
