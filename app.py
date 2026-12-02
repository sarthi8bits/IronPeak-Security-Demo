"""
IronPeak Fitness - Member App (v4.0 Hardened)
---------------------------------------------
TRAINING APPLICATION - ITM Secure Application Development course.
Hardened against OWASP ASVS 5.0 (V6, V7, V8, V13, V14, V16) and the DPDP Act 2023.
See SECURITY.md and days/day05-break-project-hardening/ (findings table, ASVS checklist).

Run:
    export SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
    export COOKIE_SECURE=0      # local http only - leave unset (secure) behind HTTPS
    python3 app.py              then open http://127.0.0.1:5050
"""
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import time
from datetime import date, datetime, timedelta, timezone

import pyotp
import qrcode
import qrcode.image.svg
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from flask import (Flask, g, jsonify, redirect, render_template, request,
                   session, url_for)
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash

# Least privilege: every file this process creates (database, logs) is owner-only.
os.umask(0o077)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("IRONPEAK_DB") or os.path.join(BASE_DIR, "gym.db")
LOG_DIR = os.environ.get("IRONPEAK_LOG_DIR") or os.path.join(BASE_DIR, "logs")

app = Flask(__name__)

# Secret key MUST come from the environment - no hardcoded value and no
# silent random fallback (a random key breaks sessions on restart / across workers).
app.secret_key = os.environ.get("SECRET_KEY")
if not app.secret_key or len(app.secret_key) < 32:
    raise RuntimeError(
        "SECRET_KEY environment variable is missing or shorter than 32 characters.\n"
        "Generate one with: python3 -c 'import secrets; print(secrets.token_hex(32))'"
    )

COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "1") != "0"
app.config.update(
    # Session cookie flags. Secure is ON by default; only a local http dev run
    # may switch it off with COOKIE_SECURE=0.
    SESSION_COOKIE_NAME="ironpeak_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=COOKIE_SECURE,
    # Request limits: the largest legitimate form (a workout plan) is ~4 KB.
    MAX_CONTENT_LENGTH=64 * 1024,
    MAX_FORM_MEMORY_SIZE=32 * 1024,
    MAX_FORM_PARTS=50,
)

# Session lifetime (enforced server-side in the sessions table)
SESSION_IDLE_TIMEOUT = 15 * 60          # 15 minutes of inactivity
SESSION_ABSOLUTE_TIMEOUT = 8 * 60 * 60  # 8 hours, even if active

# Login throttling
LOGIN_WINDOW = 15 * 60          # look-back window for failures
MAX_FAILS_PER_USERNAME = 5      # account lockout threshold
MAX_FAILS_PER_IP = 20           # password-spraying threshold

# Password policy (NIST SP 800-63B / ASVS 6.2)
PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128
with open(os.path.join(BASE_DIR, "common-passwords.txt")) as fh:
    PASSWORD_BLOCKLIST = {line.strip().lower() for line in fh
                          if line.strip() and not line.startswith("#")}
PASSWORD_BANNED_WORDS = ("ironpeak", "password", "qwerty", "123456", "letmein", "welcome")

# Input limits (ASVS 2.2 / request limits)
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
PHONE_RE = re.compile(r"^[0-9]{10}$")
MAX_NAME = 80
MAX_GOALS = 500
MAX_HEALTH_NOTES = 1000
MAX_WORKOUT_PLAN = 4000
SLOT_TIMES = ("06:00", "07:00", "08:00", "18:00", "19:00", "20:00")
BOOKING_HORIZON_DAYS = 90

# Roles that must use TOTP MFA (most privileged role: trainers read health data)
MFA_REQUIRED_ROLES = {"trainer"}
MFA_MAX_ATTEMPTS = 5
MFA_ISSUER = "IronPeak Fitness"

# Zero Trust (Day 13): a valid session is not enough to read someone else's health data.
# The last proof of identity (password + TOTP, or a step-up) must be at most this old.
STEP_UP_MAX_AGE = int(os.environ.get("IRONPEAK_STEP_UP_SECONDS", "300"))   # 5 minutes
STEP_UP_NEXT_PAGES = {"/trainer", "/member", "/account"}   # where /step-up may send the user back

# Password-reset OTP limits
OTP_LIFETIME = 600              # 10 minutes
OTP_RESEND_COOLDOWN = 60        # one SMS per user per minute
OTP_MAX_ATTEMPTS = 3

# Rate limiting storage for OTP requests: {ip: [timestamps]} (single-process only)
RATE_LIMIT_STORE = {}

# Argon2id with OWASP-recommended parameters (argon2-cffi defaults: t=3, m=64 MiB, p=4)
PH = PasswordHasher()
# Verified against when the username does not exist, so response time does not
# reveal which usernames are real.
DUMMY_HASH = PH.hash(secrets.token_hex(16))


# ---------------------------------------------------------------- security logging
# One JSON object per line (ASVS 16.2.4) in logs/security.log, plus the append-only
# audit_logs table. Never logged: passwords, OTP/TOTP codes, session ids, CSRF tokens.
os.makedirs(LOG_DIR, mode=0o700, exist_ok=True)


def _file_logger(name, filename, fmt, level):
    """Logger writing only to LOG_DIR/filename (replaces handlers from an earlier import)."""
    logger = logging.getLogger(name)
    logger.setLevel(level)
    logger.propagate = False
    for old_handler in list(logger.handlers):
        logger.removeHandler(old_handler)
        old_handler.close()
    handler = logging.FileHandler(os.path.join(LOG_DIR, filename), encoding="utf-8")
    handler.setFormatter(logging.Formatter(fmt))
    logger.addHandler(handler)
    return logger


security_log = _file_logger("ironpeak.security", "security.log", "%(message)s", logging.INFO)
error_log = _file_logger("ironpeak.errors", "error.log", "%(asctime)s %(levelname)s %(message)s", logging.ERROR)

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_FAILURE_WORDS = ("FAILED", "BLOCKED", "DENIED", "THROTTLED", "LOCKED", "EXPIRED", "EXCEEDED",
                  "UNAUTHORIZED", "TOO_LARGE", "INVALID", "ERROR", "STEP_UP_REQUIRED")


def clean_for_log(value, limit=200):
    """Neutralise log injection: strip CR/LF and other control characters, cap length."""
    text = _CONTROL_CHARS.sub("?", str(value))
    return text[:limit] + ("..." if len(text) > limit else "")


# ---------------------------------------------------------------- database
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, timeout=5)   # wait instead of failing on a write lock
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def hash_password(password):
    """Argon2id (memory-hard, salted, tunable)."""
    return PH.hash(password)


def verify_password(stored_hash, raw_password):
    """Verify against Argon2id, or a legacy werkzeug scrypt/pbkdf2 hash during migration."""
    if not stored_hash:
        return False
    if stored_hash.startswith("$argon2"):
        try:
            return PH.verify(stored_hash, raw_password)
        except (VerificationError, InvalidHashError):
            return False
    if stored_hash.startswith(("scrypt:", "pbkdf2:")):
        return check_password_hash(stored_hash, raw_password)
    return False   # unknown / unsalted formats (e.g. v1.0 MD5) are never accepted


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


def otp_digest(otp):
    """Keyed hash of a reset OTP: a stolen database alone cannot brute-force the 6 digits."""
    return hmac.new(app.secret_key.encode(), otp.encode(), hashlib.sha256).hexdigest()


def log_audit(user_id, event_type, details):
    """Record a security event in the append-only audit table and logs/security.log."""
    ip = request.remote_addr or "127.0.0.1"
    ts = datetime.now(timezone.utc).isoformat()
    details = clean_for_log(details, 300)
    entry = {
        "ts": ts,
        "event": event_type,
        "outcome": "failure" if any(w in event_type for w in _FAILURE_WORDS) else "success",
        "user_id": user_id,
        "ip": ip,
        "method": request.method,
        "path": clean_for_log(request.path, 100),
        "user_agent": clean_for_log(request.headers.get("User-Agent", "-"), 120),
        "details": details,
    }
    security_log.info(json.dumps(entry, ensure_ascii=True))
    try:
        db = get_db()
        db.execute(
            "INSERT INTO audit_logs (timestamp, user_id, event_type, details, ip_address) VALUES (?, ?, ?, ?, ?)",
            (ts, user_id, event_type, details, ip)
        )
        db.commit()
    except sqlite3.Error as e:
        error_log.error("audit_logs insert failed: %s", type(e).__name__)


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript("""
    CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        user_id INTEGER,
        event_type TEXT NOT NULL,
        details TEXT NOT NULL,
        ip_address TEXT NOT NULL
    );
    -- audit trail is append-only (ASVS 16.4.2): rows can be added, never changed or removed
    CREATE TRIGGER IF NOT EXISTS audit_logs_no_update BEFORE UPDATE ON audit_logs
    BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END;
    CREATE TRIGGER IF NOT EXISTS audit_logs_no_delete BEFORE DELETE ON audit_logs
    BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END;

    -- server-side sessions (the cookie only carries a random session id)
    CREATE TABLE IF NOT EXISTS sessions (
        sid_hash TEXT PRIMARY KEY,         -- SHA-256 of the session id in the cookie
        user_id INTEGER NOT NULL,
        created REAL NOT NULL,
        last_seen REAL NOT NULL,
        mfa_ok INTEGER NOT NULL DEFAULT 0, -- 0 = password ok, TOTP still pending
        mfa_attempts INTEGER NOT NULL DEFAULT 0,
        pending_totp TEXT,                 -- secret shown during enrolment, not yet confirmed
        ip_address TEXT,
        user_agent TEXT,
        auth_time REAL                     -- last full proof of identity (login or step-up)
    );
    CREATE TABLE IF NOT EXISTS login_failures (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        ip_address TEXT NOT NULL,
        ts REAL NOT NULL
    );
    -- who changed a member's goals / health notes, when and from where (T07)
    CREATE TABLE IF NOT EXISTS notes_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        member_id INTEGER NOT NULL,
        changed_by INTEGER NOT NULL,
        changed_at TEXT NOT NULL,
        ip_address TEXT NOT NULL,
        goals TEXT,
        health_notes TEXT
    );
    """)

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
            slot_time TEXT NOT NULL,
            created_at TEXT,               -- non-repudiation of bookings (T08)
            created_ip TEXT
        );
        """)
        # Demo accounts with published passwords (README) are only created on request,
        # so a production install has no default accounts (ASVS 6.3.2).
        if os.environ.get("IRONPEAK_DEMO_DATA") == "1":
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
        # Migrate an existing database in place
        cols = [row[1] for row in db.execute("PRAGMA table_info(users)")]
        for col, ddl in (("reset_otp_hash", "TEXT"), ("reset_otp_expires", "REAL"),
                         ("reset_otp_attempts", "INTEGER DEFAULT 0"), ("totp_secret", "TEXT"),
                         ("totp_last_step", "INTEGER")):
            if col not in cols:
                db.execute(f"ALTER TABLE users ADD COLUMN {col} {ddl}")
        if "reset_otp" in cols:
            # v1.0 stored reset codes in plain text - drop the column entirely
            db.execute("ALTER TABLE users DROP COLUMN reset_otp")
        bcols = [row[1] for row in db.execute("PRAGMA table_info(bookings)")]
        for col in ("created_at", "created_ip"):
            if col not in bcols:
                db.execute(f"ALTER TABLE bookings ADD COLUMN {col} TEXT")
        scols = [row[1] for row in db.execute("PRAGMA table_info(sessions)")]
        for col, ddl in (("ip_address", "TEXT"), ("user_agent", "TEXT"), ("auth_time", "REAL")):
            if col not in scols:
                db.execute(f"ALTER TABLE sessions ADD COLUMN {col} {ddl}")
        db.commit()

    db.close()
    # Least privilege on the data file (T06): owner read/write only
    os.chmod(DB_PATH, 0o600)


# ---------------------------------------------------------------- server-side sessions
def _sid_hash(sid):
    return hashlib.sha256(sid.encode()).hexdigest()


def _client_agent():
    """The User-Agent exactly as it is stored with the session (cleaned, capped)."""
    return clean_for_log(request.headers.get("User-Agent", "-"), 120)


def start_session(user_id, mfa_ok):
    """Brand-new session id at every login / privilege change (anti-fixation)."""
    old_sid = session.get("sid")
    if old_sid:
        get_db().execute("DELETE FROM sessions WHERE sid_hash=?", (_sid_hash(old_sid),))
    session.clear()
    sid = secrets.token_urlsafe(32)
    now = time.time()
    get_db().execute(
        "INSERT INTO sessions (sid_hash, user_id, created, last_seen, mfa_ok, ip_address, user_agent, auth_time) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (_sid_hash(sid), user_id, now, now, 1 if mfa_ok else 0, request.remote_addr,
         _client_agent(), now)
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
    """Identity and role are looked up on the server for every request.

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
    user = db.execute("SELECT id, username, full_name, role, totp_secret FROM users WHERE id=?",
                      (row["user_id"],)).fetchone()
    if not user:
        end_session()
        return None
    db.execute("UPDATE sessions SET last_seen=? WHERE sid_hash=?", (now, row["sid_hash"]))
    db.commit()
    if row["mfa_ok"]:
        g.user = {"id": user["id"], "username": user["username"], "name": user["full_name"],
                  "role": user["role"], "sid_hash": row["sid_hash"],
                  # context for the Zero Trust policy (authorize): how fresh the proof of
                  # identity is, and where the session was established
                  "auth_time": row["auth_time"] or row["created"],
                  "session_ip": row["ip_address"], "session_agent": row["user_agent"]}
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


def count_login_failure(username, ip):
    get_db().execute("INSERT INTO login_failures (username, ip_address, ts) VALUES (?, ?, ?)",
                     (username.lower(), ip, time.time()))
    get_db().commit()


def record_login_failure(username, ip, user_id, channel):
    count_login_failure(username, ip)
    log_audit(user_id, f"{channel}LOGIN_FAILED", f"Failed login for username '{username}'")


def clear_login_failures(username):
    """Only after FULL authentication (password + TOTP where required). Clearing after the
    password step alone let an attacker who knows a trainer's password guess TOTP codes forever."""
    get_db().execute("DELETE FROM login_failures WHERE username=?", (username.lower(),))
    get_db().commit()


def authenticate(username, password, channel=""):
    """Shared web/API password check. Returns (user_row, error_message)."""
    ip = request.remote_addr or "127.0.0.1"
    if login_blocked(username, ip):
        log_audit(None, f"{channel}LOGIN_THROTTLED", f"Login blocked by throttling for '{username}'")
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

    # Transparent re-hash of legacy scrypt / pbkdf2 hashes to Argon2id
    if password_needs_rehash(user["password"]):
        get_db().execute("UPDATE users SET password=? WHERE id=?", (hash_password(password), user["id"]))
        get_db().commit()
        log_audit(user["id"], "PASSWORD_REHASHED", "Password hash upgraded to Argon2id on login")
    return user, None


# ---------------------------------------------------------------- TOTP MFA
def verify_totp(user_id, secret, code, last_step):
    """Check a 6-digit TOTP code, allowing +/-1 step of clock drift, rejecting replays."""
    code = (code or "").strip().replace(" ", "")
    if not (code.isdigit() and len(code) == 6):
        return False
    totp = pyotp.TOTP(secret)
    now = time.time()   # server clock (NTP-synchronised host), never a client-supplied time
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
        # JSON API: cross-site pages cannot send application/json without a CORS preflight,
        # which this app never grants, and the session cookie is SameSite=Lax.
        if request.path.startswith("/api/"):
            return None
        sent_token = request.form.get("csrf_token")
        sess_token = session.get("csrf_token")
        if not sent_token or not sess_token or not hmac.compare_digest(sent_token, sess_token):
            log_audit(g.user["id"] if g.user else None, "CSRF_VERIFICATION_FAILED", f"Blocked CSRF attempt on {request.path}")
            return render_template("error.html", msg="Security verification failed: Invalid or missing CSRF token. Please refresh the page and try again."), 403


@app.after_request
def apply_security_headers(response):
    """Defense-in-depth HTTP security headers on every response."""
    h = response.headers
    h["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'none'; object-src 'none'; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'; img-src 'self' data:; "
        "style-src 'self'; font-src 'self'"
    )
    h["X-Content-Type-Options"] = "nosniff"
    h["X-Frame-Options"] = "DENY"
    h["Referrer-Policy"] = "no-referrer"
    h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
    h["Cross-Origin-Opener-Policy"] = "same-origin"
    h["Cross-Origin-Resource-Policy"] = "same-origin"
    # Every page carries personal / health data: never cache (ASVS 14.3.2)
    h["Cache-Control"] = "no-store"
    if COOKIE_SECURE:
        h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


# ---------------------------------------------------------------- error handling
@app.errorhandler(HTTPException)
def handle_http_error(e):
    """Generic error pages - no stack traces, framework names or versions."""
    if e.code == 413:
        log_audit(g.user["id"] if g.get("user") else None, "REQUEST_TOO_LARGE",
                  f"Rejected oversized request ({request.content_length} bytes)")
        msg = "The request was too large."
    elif e.code == 404:
        msg = "Page not found."
    elif e.code == 405:
        msg = "This action is not allowed here."
    else:
        msg = "The request could not be processed."
    if request.path.startswith("/api/"):
        return jsonify({"error": msg}), e.code
    return render_template("error.html", msg=msg), e.code


@app.errorhandler(Exception)
def handle_unexpected_error(e):
    """Last-resort handler (ASVS 16.5.4): log details server-side, show a generic message."""
    error_log.exception("Unhandled error on %s %s", request.method, clean_for_log(request.path, 100))
    log_audit(g.user["id"] if g.get("user") else None, "UNHANDLED_ERROR", type(e).__name__)
    if request.path.startswith("/api/"):
        return jsonify({"error": "internal error"}), 500
    return render_template("error.html", msg="An internal service error occurred. Please try again later."), 500


# ---------------------------------------------------------------- helpers
def current_user():
    return g.get("user")


def login_required(role=None):
    def wrap(fn):
        def inner(*args, **kwargs):
            user = current_user()
            if not user:
                if g.get("pending"):
                    if request.path.startswith("/api/"):
                        log_audit(g.pending["user"]["id"], "ACCESS_DENIED_MFA_PENDING",
                                  f"Half-authenticated session (TOTP pending) used {request.path}")
                        return jsonify({"error": "authentication required"}), 401
                    return redirect(url_for("mfa"))
                log_audit(None, "ACCESS_DENIED_UNAUTHENTICATED", f"No valid session for {request.path}")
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


def bad_request(msg):
    return render_template("error.html", msg=msg), 400


# ---------------------------------------------------------------- Zero Trust: one policy decision point
# Day 13 (CISA ZTMM "Applications & Workloads - access", NIST SP 800-207 tenets 3, 4 and 6).
# Every access to a member's record goes through authorize(). It decides per request from
# context - who is asking, which action, whose record, how sensitive the data is, how fresh the
# last proof of identity is, and whether the session moved to another IP / device - and EVERY
# decision (allow, step-up, deny) is written to logs/security.log and the audit_logs table.
# Anything not listed below is denied (default deny).
ALLOW, STEP_UP, DENY = "allow", "step_up", "deny"
POLICY_ACTIONS = {
    "member.read_health": "sensitive",   # goals + health notes (DPDP: health data)
    "member.update_plan": "normal",      # trainer writes a workout plan
}
_POLICY_EVENTS = {ALLOW: "POLICY_ALLOW", STEP_UP: "POLICY_STEP_UP_REQUIRED", DENY: "POLICY_DENIED"}


def _session_moved(user):
    """True if this request comes from a different IP or User-Agent than the session was created on."""
    return (user["session_ip"] not in (None, request.remote_addr)
            or user["session_agent"] not in (None, _client_agent()))


def _decide(user, action, member):
    if not user:
        return DENY, "not authenticated"
    if action not in POLICY_ACTIONS:
        return DENY, "action not in policy (default deny)"
    if member is None or member["role"] != "member":
        return DENY, "no such member"
    own = user["role"] == "member" and user["id"] == member["id"]
    assigned = user["role"] == "trainer" and member["trainer_id"] == user["id"]
    if action == "member.update_plan":
        return (ALLOW, "assigned trainer") if assigned else (DENY, "not the assigned trainer")
    if own:
        return ALLOW, "own record"
    if not assigned:
        return DENY, "not own record and not the assigned trainer"
    # Sensitive data of SOMEONE ELSE: the session alone is not trusted
    age = int(time.time() - user["auth_time"])
    if age > STEP_UP_MAX_AGE:
        return STEP_UP, f"last proof of identity {age}s ago (limit {STEP_UP_MAX_AGE}s)"
    if _session_moved(user):
        return STEP_UP, "session is being used from a new IP address or device"
    return ALLOW, f"assigned trainer, identity proven {age}s ago"


def authorize(action, member=None):
    """The single policy decision point. Returns (decision, reason) and logs the decision."""
    user = g.get("user")
    decision, reason = _decide(user, action, member)
    target = member["id"] if member is not None else "-"
    log_audit(user["id"] if user else None, _POLICY_EVENTS[decision],
              f"action={action} member={target} decision={decision} reason={reason}")
    return decision, reason


def _verify_step_up_proof(proof):
    """Step-up = a NEW proof of identity: a TOTP code if the user has MFA, else the password."""
    row = get_db().execute("SELECT password, totp_secret, totp_last_step FROM users WHERE id=?",
                           (g.user["id"],)).fetchone()
    if row["totp_secret"]:
        return verify_totp(g.user["id"], row["totp_secret"], proof, row["totp_last_step"])
    return verify_password(row["password"], proof)


def step_up(proof):
    """Check a step-up proof; on success a fresh session (new id, auth_time = now, current IP/device).

    Failures use the same lockout budget as the login, so step-up cannot be brute-forced.
    Returns None on success, else an error message.
    """
    ip = request.remote_addr or "127.0.0.1"
    if login_blocked(g.user["username"], ip):
        log_audit(g.user["id"], "STEP_UP_THROTTLED", "Step-up blocked by throttling")
        return "Too many failed attempts. Please wait 15 minutes and try again."
    if not _verify_step_up_proof(proof):
        record_login_failure(g.user["username"], ip, g.user["id"], "STEP_UP_")
        return "Verification failed."
    start_session(g.user["id"], mfa_ok=True)     # privilege change -> new session id (anti-fixation)
    log_audit(g.user["id"], "STEP_UP_SUCCESS", "Fresh proof of identity; session re-issued")
    return None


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
        username = request.form.get("username", "").strip()[:64]
        password = request.form.get("password", "")

        user, error = authenticate(username, password)
        if user:
            needs_mfa = user["role"] in MFA_REQUIRED_ROLES
            start_session(user["id"], mfa_ok=not needs_mfa)
            if needs_mfa:
                log_audit(user["id"], "LOGIN_PASSWORD_OK", f"User '{username}' passed password step, TOTP pending")
                return redirect(url_for("mfa"))
            clear_login_failures(username)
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
            clear_login_failures(user["username"])
            log_audit(user["id"], "LOGIN_SUCCESS", "User authenticated with password + TOTP")
            return redirect(url_for("index"))

        attempts = srow["mfa_attempts"] + 1
        count_login_failure(user["username"], request.remote_addr or "127.0.0.1")   # same lockout budget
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

        if not full_name or len(full_name) > MAX_NAME:
            return render_template("register.html", error=f"Full name is required (max {MAX_NAME} characters).")
        if not USERNAME_RE.match(username):
            return render_template("register.html", error="Username must be 3-32 letters, digits, dots, hyphens or underscores.")
        if not PHONE_RE.match(phone):
            return render_template("register.html", error="Please enter a valid 10-digit mobile number.")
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
    """POST + CSRF token, and the session is deleted on the server
    so a copied cookie cannot be replayed after logout."""
    uid = g.user["id"] if g.user else (g.pending["user"]["id"] if g.pending else None)
    if uid:
        log_audit(uid, "LOGOUT", "User logged out")
    end_session()
    resp = redirect(url_for("login"))
    resp.delete_cookie(app.config["SESSION_COOKIE_NAME"])
    resp.headers["Clear-Site-Data"] = '"cache", "cookies", "storage"'   # ASVS 14.3.1
    return resp


# ---------------------------------------------------------------- account: password change & sessions
# Messages are looked up by code so nothing from the URL is ever shown to the user
ACCOUNT_MESSAGES = {
    "bad_current": ("error", "Current password is incorrect."),
    "too_short": ("error", f"Password must be at least {PASSWORD_MIN_LENGTH} characters long."),
    "too_long": ("error", f"Password must be at most {PASSWORD_MAX_LENGTH} characters long."),
    "too_common": ("error", "This password is too common or easy to guess. Please choose another."),
    "has_username": ("error", "Password must not contain your username."),
    "changed": ("info", "Password changed. All other sessions were signed out."),
    "revoked": ("info", "All other sessions were signed out."),
}
POLICY_CODES = {
    "at least": "too_short", "at most": "too_long", "too common": "too_common", "username": "has_username",
}


@app.route("/account")
@login_required()
def account():
    sessions = get_db().execute(
        "SELECT sid_hash, created, last_seen, ip_address, user_agent FROM sessions "
        "WHERE user_id=? AND mfa_ok=1 ORDER BY last_seen DESC", (g.user["id"],)
    ).fetchall()
    rows = [{
        "current": s["sid_hash"] == g.user["sid_hash"],
        "created": datetime.fromtimestamp(s["created"], timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "last_seen": datetime.fromtimestamp(s["last_seen"], timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "ip": s["ip_address"] or "-",
        "agent": (s["user_agent"] or "-")[:60],
    } for s in sessions]
    kind, text = ACCOUNT_MESSAGES.get(request.args.get("m", ""), (None, None))
    return render_template("account.html", user=current_user(), sessions=rows,
                           error=text if kind == "error" else None, info=text if kind == "info" else None)


def _check_current_password(current):
    """Re-authentication for sensitive account changes; failures count towards lockout."""
    ip = request.remote_addr or "127.0.0.1"
    if login_blocked(g.user["username"], ip):
        log_audit(g.user["id"], "REAUTH_THROTTLED", "Re-authentication blocked by throttling")
        return False
    stored = get_db().execute("SELECT password FROM users WHERE id=?", (g.user["id"],)).fetchone()[0]
    if not verify_password(stored, current):
        record_login_failure(g.user["username"], ip, g.user["id"], "REAUTH_")
        return False
    return True


@app.route("/account/password", methods=["POST"])
@login_required()
def change_password():
    """ASVS 6.2.2 / 6.2.3: users can change their password with current + new password."""
    current = request.form.get("current_password", "")
    new = request.form.get("new_password", "")
    if not _check_current_password(current):
        return redirect(url_for("account", m="bad_current"))
    policy_error = password_policy_error(new, g.user["username"])
    if policy_error:
        code = next(c for k, c in POLICY_CODES.items() if k in policy_error)
        return redirect(url_for("account", m=code))
    db = get_db()
    db.execute("UPDATE users SET password=? WHERE id=?", (hash_password(new), g.user["id"]))
    # Credential changed: every other session of this user is terminated (ASVS 7.4.3)
    db.execute("DELETE FROM sessions WHERE user_id=?", (g.user["id"],))
    db.commit()
    log_audit(g.user["id"], "PASSWORD_CHANGED", "Password changed; all sessions terminated")
    start_session(g.user["id"], mfa_ok=True)
    return redirect(url_for("account", m="changed"))


@app.route("/account/sessions/revoke", methods=["POST"])
@login_required()
def revoke_sessions():
    """ASVS 7.5.2: after re-authenticating, sign out every other active session."""
    if not _check_current_password(request.form.get("current_password", "")):
        return redirect(url_for("account", m="bad_current"))
    db = get_db()
    removed = db.execute("DELETE FROM sessions WHERE user_id=? AND sid_hash<>?",
                         (g.user["id"], g.user["sid_hash"])).rowcount
    db.commit()
    log_audit(g.user["id"], "SESSIONS_REVOKED", f"User signed out {removed} other session(s)")
    return redirect(url_for("account", m="revoked"))


# ---------------------------------------------------------------- Zero Trust step-up (Day 13)
@app.route("/step-up", methods=["GET", "POST"])
@login_required()
def step_up_page():
    """Asked for by authorize() before sensitive data is shown: prove who you are again."""
    nxt = request.values.get("next", "")
    nxt = nxt if nxt in STEP_UP_NEXT_PAGES else "/"          # no open redirect
    uses_totp = bool(get_db().execute("SELECT totp_secret FROM users WHERE id=?",
                                      (g.user["id"],)).fetchone()[0])
    error = None
    if request.method == "POST":
        error = step_up(request.form.get("proof", ""))
        if error is None:
            return redirect(nxt)
    return render_template("step_up.html", user=current_user(), uses_totp=uses_totp,
                           next=nxt, error=error, max_minutes=max(1, STEP_UP_MAX_AGE // 60))


@app.route("/api/v1/step-up", methods=["POST"])
@login_required()
def api_step_up():
    """JSON step-up for the mobile app: {"totp": "123456"} (MFA users) or {"password": "..."}."""
    data = request.get_json(silent=True) or {}
    error = step_up(str(data.get("totp") or data.get("password") or ""))
    if error:
        return jsonify({"ok": False, "error": error}), 401
    return jsonify({"ok": True, "valid_for_seconds": STEP_UP_MAX_AGE})


# ---------------------------------------------------------------- forgot password (OTP by SMS)
@app.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:64]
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
        user = db.execute("SELECT id, phone, reset_otp_expires FROM users WHERE username=?", (username,)).fetchone()

        # One SMS per user per minute (SMS-cost DoS, T13); the response is identical either way
        recently_sent = user and user["reset_otp_expires"] and \
            user["reset_otp_expires"] - OTP_LIFETIME > now - OTP_RESEND_COOLDOWN
        if user and not recently_sent:
            # Cryptographically secure 6-digit OTP, stored only as a keyed hash
            otp = str(secrets.randbelow(900000) + 100000)
            db.execute(
                "UPDATE users SET reset_otp_hash=?, reset_otp_expires=?, reset_otp_attempts=0 WHERE id=?",
                (otp_digest(otp), now + OTP_LIFETIME, user["id"])
            )
            db.commit()
            # Training stand-in for the SMS gateway: the code goes to the console, never to the logs
            print(f"[MOCK SMS to ******{(user['phone'] or '')[-4:]}] Your IronPeak verification code is: {otp} (valid 10 minutes)")
            log_audit(user["id"], "OTP_DISPATCHED", f"Password reset OTP issued for user {username}")
        elif user:
            log_audit(user["id"], "OTP_RESEND_THROTTLED", "OTP requested again within the cooldown")

        # Generic user-facing confirmation prevents user enumeration (ASVS 6.3.8)
        info_msg = "If the account exists in our system, a 6-digit OTP has been dispatched to your registered mobile."
        return render_template("forgot.html", error=None, info=info_msg, sent=True, username=username)

    return render_template("forgot.html", error=None, sent=False)


@app.route("/reset", methods=["POST"])
def reset():
    f = request.form
    username = f.get("username", "").strip()[:64]
    submitted_otp = f.get("otp", "").strip()[:12]
    new_password = f.get("new_password", "")
    now = time.time()

    policy_error = password_policy_error(new_password, username)
    if policy_error:
        return render_template("forgot.html", error=policy_error, sent=True, username=username)

    db = get_db()
    user = db.execute("SELECT id, reset_otp_hash, reset_otp_expires, reset_otp_attempts FROM users WHERE username=?",
                      (username,)).fetchone()

    if not user or not user["reset_otp_hash"]:
        return render_template("forgot.html", error="Invalid or expired reset session. Please request a new OTP.", sent=False)

    if now > (user["reset_otp_expires"] or 0):
        db.execute("UPDATE users SET reset_otp_hash=NULL, reset_otp_expires=NULL WHERE id=?", (user["id"],))
        db.commit()
        log_audit(user["id"], "OTP_EXPIRED", "Expired OTP submission rejected")
        return render_template("forgot.html", error="Verification code has expired (10-minute limit). Please request a new OTP.", sent=False)

    attempts = user["reset_otp_attempts"] or 0
    if attempts >= OTP_MAX_ATTEMPTS:
        db.execute("UPDATE users SET reset_otp_hash=NULL, reset_otp_expires=NULL, reset_otp_attempts=0 WHERE id=?", (user["id"],))
        db.commit()
        log_audit(user["id"], "OTP_BRUTE_FORCE_BLOCKED", "Exceeded maximum OTP attempt limit (3). Token revoked.")
        return render_template("forgot.html", error="Too many incorrect attempts. For security, your reset code was revoked.", sent=False)

    if not hmac.compare_digest(otp_digest(submitted_otp), user["reset_otp_hash"]):
        db.execute("UPDATE users SET reset_otp_attempts = reset_otp_attempts + 1 WHERE id=?", (user["id"],))
        db.commit()
        remaining = OTP_MAX_ATTEMPTS - 1 - attempts
        log_audit(user["id"], "OTP_FAILED_ATTEMPT", f"Incorrect OTP entered. {remaining} attempt(s) remaining.")
        return render_template("forgot.html", error=f"Invalid verification code. {remaining} attempt(s) remaining before revocation.", sent=True, username=username)

    # Success: new password, OTP invalidated, every existing session revoked.
    # MFA is not bypassed: a trainer still needs the TOTP code at the next login (ASVS 6.4.3).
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
    # Least privilege: only the columns the page shows (never hashes, OTP or TOTP data)
    me = db.execute(
        "SELECT u.full_name, u.plan, u.plan_expiry, u.goals, u.health_notes, u.workout_plan, "
        "t.full_name AS trainer FROM users u LEFT JOIN users t ON t.id=u.trainer_id WHERE u.id=?",
        (g.user["id"],)
    ).fetchone()
    bookings = db.execute(
        "SELECT slot_date, slot_time FROM bookings WHERE member_id=? ORDER BY slot_date",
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
    if len(goals) > MAX_GOALS or len(health_notes) > MAX_HEALTH_NOTES:
        log_audit(g.user["id"], "INPUT_VALIDATION_FAILED", "Goals / health notes over the length limit")
        return bad_request(f"Goals are limited to {MAX_GOALS} and health notes to {MAX_HEALTH_NOTES} characters.")

    db.execute(
        "UPDATE users SET goals=?, health_notes=? WHERE id=?",
        (goals, health_notes, g.user["id"])
    )
    db.execute(
        "INSERT INTO notes_history (member_id, changed_by, changed_at, ip_address, goals, health_notes) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (g.user["id"], g.user["id"], datetime.now(timezone.utc).isoformat(), request.remote_addr, goals, health_notes)
    )
    db.commit()
    log_audit(g.user["id"], "HEALTH_NOTES_UPDATED", "Member updated fitness goals and health notes")
    return redirect(url_for("member_home"))


@app.route("/book", methods=["POST"])
@login_required("member")
def book():
    db = get_db()
    me = db.execute("SELECT trainer_id FROM users WHERE id=?", (g.user["id"],)).fetchone()
    slot_time = request.form.get("slot_time", "")
    try:
        slot_date = date.fromisoformat(request.form.get("slot_date", ""))
    except ValueError:
        slot_date = None
    today = date.today()
    if (slot_date is None or slot_time not in SLOT_TIMES
            or not today <= slot_date <= today + timedelta(days=BOOKING_HORIZON_DAYS)):
        log_audit(g.user["id"], "INPUT_VALIDATION_FAILED", "Invalid booking date or time")
        return bad_request(f"Please choose a listed time and a date within the next {BOOKING_HORIZON_DAYS} days.")
    if not me["trainer_id"]:
        return bad_request("You have no assigned trainer yet.")

    db.execute(
        "INSERT INTO bookings (member_id, trainer_id, slot_date, slot_time, created_at, created_ip) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (g.user["id"], me["trainer_id"], slot_date.isoformat(), slot_time,
         datetime.now(timezone.utc).isoformat(), request.remote_addr)
    )
    db.commit()
    log_audit(g.user["id"], "SESSION_BOOKED", f"Session booked with trainer {me['trainer_id']} on {slot_date} at {slot_time}")
    return redirect(url_for("member_home"))


@app.route("/trainer")
@login_required("trainer")
def trainer_home():
    db = get_db()
    members = db.execute(
        "SELECT id, role, trainer_id, full_name, plan, plan_expiry, phone, goals, health_notes, workout_plan "
        "FROM users WHERE trainer_id=? AND role='member' ORDER BY full_name",
        (g.user["id"],)
    ).fetchall()
    # Zero Trust: health notes are shown only if the policy allows it for THIS request
    health_visible = {m["id"]: authorize("member.read_health", m)[0] == ALLOW for m in members}
    bookings = db.execute(
        "SELECT b.slot_date, b.slot_time, u.full_name, u.phone FROM bookings b JOIN users u ON u.id=b.member_id "
        "WHERE b.trainer_id=? ORDER BY slot_date, slot_time",
        (g.user["id"],)
    ).fetchall()
    return render_template("trainer.html", user=current_user(), members=members, bookings=bookings,
                           health_visible=health_visible, step_up_minutes=max(1, STEP_UP_MAX_AGE // 60))


@app.route("/trainer/plan", methods=["POST"])
@login_required("trainer")
def save_plan():
    db = get_db()
    member_id = request.form.get("member_id", "")
    workout_plan = request.form.get("workout_plan", "")
    if not member_id.isdigit() or len(workout_plan) > MAX_WORKOUT_PLAN:
        log_audit(g.user["id"], "INPUT_VALIDATION_FAILED", "Invalid member id or workout plan too long")
        return bad_request(f"Workout plans are limited to {MAX_WORKOUT_PLAN} characters.")

    # BOLA / IDOR check, decided by the central Zero Trust policy
    target = db.execute("SELECT id, role, trainer_id FROM users WHERE id=?", (int(member_id),)).fetchone()
    if authorize("member.update_plan", target)[0] != ALLOW:
        log_audit(g.user["id"], "BOLA_ATTEMPT_BLOCKED", f"Trainer attempted to modify plan for unassigned member {member_id}")
        return render_template("error.html", msg="Access denied: You are not authorized to modify workout plans for this member."), 403

    db.execute("UPDATE users SET workout_plan=? WHERE id=?", (workout_plan, int(member_id)))
    db.commit()
    log_audit(g.user["id"], "PLAN_UPDATED", f"Updated workout plan for assigned member {member_id}")
    return redirect(url_for("trainer_home"))


# ---------------------------------------------------------------- JSON API (used by mobile app)
@app.route("/api/v1/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()[:64]
    password = str(data.get("password", ""))

    ip = request.remote_addr or "127.0.0.1"
    if login_blocked(username, ip):
        log_audit(None, "API_LOGIN_THROTTLED", f"Login blocked by throttling for '{username}'")
        resp = jsonify({"ok": False, "error": "Too many failed attempts. Try again later."})
        resp.headers["Retry-After"] = str(LOGIN_WINDOW)
        return resp, 429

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
    clear_login_failures(username)
    log_audit(user["id"], "API_LOGIN_SUCCESS", f"API user '{username}' authenticated")
    return jsonify({"ok": True, "user_id": user["id"], "role": user["role"]})


@app.route("/api/v1/members/<int:member_id>")
@login_required()
def api_member(member_id):
    caller_id = g.user["id"]
    caller_role = g.user["role"]

    db = get_db()
    m = db.execute(
        "SELECT id, username, full_name, role, phone, plan, plan_expiry, trainer_id, goals, health_notes, "
        "workout_plan FROM users WHERE id=?", (member_id,)
    ).fetchone()
    # The record contains health notes, so the central Zero Trust policy decides
    decision, reason = authorize("member.read_health", m)
    if decision == DENY:
        # Same 403 for "not yours" and "does not exist" so ids cannot be enumerated
        log_audit(caller_id, "API_IDOR_BLOCKED", f"User {caller_id} ({caller_role}) denied access to member {member_id}")
        return jsonify({"error": "Access denied"}), 403
    if decision == STEP_UP:
        resp = jsonify({"error": "step-up required", "reason": reason,
                        "step_up": "POST /api/v1/step-up with {\"totp\": \"123456\"}"})
        resp.headers["WWW-Authenticate"] = f'StepUp realm="ironpeak", max_age="{STEP_UP_MAX_AGE}"'
        return resp, 401

    # Data minimisation DTO (ASVS 14.2.6 & DPDP Act 2023): no secrets, masked phone
    phone = m["phone"] or ""
    masked_phone = ("*" * (len(phone) - 4) + phone[-4:]) if len(phone) >= 4 else phone
    return jsonify({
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
    })


from addons import init_addons
init_addons(app, DB_PATH)

if __name__ == "__main__":
    from werkzeug.serving import WSGIRequestHandler
    # Do not advertise framework / Python versions in the Server header (ASVS 13.4.6)
    WSGIRequestHandler.server_version = "IronPeak"
    WSGIRequestHandler.sys_version = ""
    init_db()
    # Debug mode is never enabled: the Werkzeug debugger allows code execution (ASVS 13.4.2)
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5050")), debug=False)
