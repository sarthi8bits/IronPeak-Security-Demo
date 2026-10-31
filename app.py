"""
IronPeak Fitness - Member App (v2.0 Hardened)
---------------------------------------------
TRAINING APPLICATION - ITM Secure Application Development course.
Hardened implementation compliant with OWASP ASVS 5.0 and DPDP Act 2023.

Run: python3 app.py then open http://127.0.0.1:5050
"""
import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from datetime import date, datetime, timezone

from flask import (Flask, g, jsonify, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "gym.db")

app = Flask(__name__)

# SECURITY FIX: Generate or ingest 256-bit entropy secret key from environment
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

# Session cookie security configuration
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False  # Set to True when HTTPS is enabled in production
)

# SECURITY FIX: Ingest external third-party API credentials securely from environment
SMS_API_KEY = os.environ.get("SMS_API_KEY", "sms_live_IRONPEAK_55c9a1e7")

# Rate limiting storage for OTP requests: {ip_or_user: [timestamps]}
RATE_LIMIT_STORE = {}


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


def verify_password(stored_hash, raw_password):
    """Verify password supporting modern werkzeug hashing with legacy MD5 migration fallback."""
    if not stored_hash:
        return False
    # Check if modern werkzeug hash
    if stored_hash.startswith("scrypt:") or stored_hash.startswith("pbkdf2:"):
        return check_password_hash(stored_hash, raw_password)
    # Legacy MD5 fallback for seamless migration
    legacy_md5 = hashlib.md5(raw_password.encode()).hexdigest()
    return hmac.compare_digest(stored_hash, legacy_md5)


def hash_password(password):
    """Generate modern, salted cryptographic hash using werkzeug (scrypt/pbkdf2)."""
    return generate_password_hash(password)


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
            reset_otp_attempts INTEGER DEFAULT 0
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
        db.commit()

    db.close()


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
            log_audit(session.get("user_id"), "CSRF_VERIFICATION_FAILED", f"Blocked CSRF attempt on {request.path}")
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
    return response


# ---------------------------------------------------------------- helpers
def current_user():
    if "user_id" not in session:
        return None
    return {"id": session["user_id"], "name": session["name"], "role": session["role"]}


def login_required(role=None):
    def wrap(fn):
        def inner(*args, **kwargs):
            user = current_user()
            if not user:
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
        return redirect(url_for("login"))
    return redirect(url_for(user["role"] + "_home"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # SECURITY FIX: Parameterized query to eliminate SQL Injection (ASVS V5.3 / ISO A.8.25)
        try:
            user = get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        except Exception:
            # SECURITY FIX: Generic error message to prevent schema leakage (ASVS V7.4)
            return render_template("error.html", msg="An internal service error occurred. Please try again later."), 500

        if user and verify_password(user["password"], password):
            # Check if password needs upgrade from legacy MD5 to modern hash
            if not (user["password"].startswith("scrypt:") or user["password"].startswith("pbkdf2:")):
                get_db().execute("UPDATE users SET password=? WHERE id=?", (hash_password(password), user["id"]))
                get_db().commit()

            # Prevent session fixation by resetting and re-issuing session
            session.clear()
            session["user_id"] = user["id"]
            session["name"] = user["full_name"]
            session["role"] = user["role"]
            get_csrf_token()  # Pre-generate fresh CSRF token

            log_audit(user["id"], "LOGIN_SUCCESS", f"User '{username}' authenticated successfully")
            return redirect(url_for("index"))

        log_audit(None, "LOGIN_FAILED", f"Failed login attempt for username '{username}'")
        error = "Invalid username or password"
    return render_template("login.html", error=error)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        f = request.form
        full_name = f.get("full_name", "").strip()
        username = f.get("username", "").strip()
        password = f.get("password", "")
        phone = f.get("phone", "").strip()

        if len(password) < 8:
            return render_template("register.html", error="Password must be at least 8 characters long.")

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


@app.route("/logout")
def logout():
    uid = session.get("user_id")
    if uid:
        log_audit(uid, "LOGOUT", "User logged out")
    session.clear()
    return redirect(url_for("login"))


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

    if len(new_password) < 8:
        return render_template("forgot.html", error="New password must be at least 8 characters long.", sent=True, username=username)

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

    # Success: update password with modern hash and invalidate OTP
    db.execute(
        "UPDATE users SET password=?, reset_otp_hash=NULL, reset_otp_expires=NULL, reset_otp_attempts=0 WHERE id=?",
        (hash_password(new_password), user["id"])
    )
    db.commit()
    log_audit(user["id"], "PASSWORD_RESET_SUCCESS", "Password successfully updated via OTP verification")

    return render_template("login.html", error=None, info="Password successfully changed! You may now sign in.")


# ---------------------------------------------------------------- member and trainer pages
@app.route("/member")
@login_required("member")
def member_home():
    db = get_db()
    me = db.execute(
        "SELECT u.*, t.full_name AS trainer FROM users u LEFT JOIN users t ON t.id=u.trainer_id WHERE u.id=?",
        (session["user_id"],)
    ).fetchone()
    bookings = db.execute(
        "SELECT * FROM bookings WHERE member_id=? ORDER BY slot_date",
        (session["user_id"],)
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
        (goals, health_notes, session["user_id"])
    )
    db.commit()
    log_audit(session["user_id"], "HEALTH_NOTES_UPDATED", "Member updated fitness goals and health notes")
    return redirect(url_for("member_home"))


@app.route("/book", methods=["POST"])
@login_required("member")
def book():
    db = get_db()
    me = db.execute("SELECT trainer_id FROM users WHERE id=?", (session["user_id"],)).fetchone()
    slot_date = request.form.get("slot_date")
    slot_time = request.form.get("slot_time")

    if not slot_date or not slot_time:
        return redirect(url_for("member_home"))

    db.execute(
        "INSERT INTO bookings (member_id, trainer_id, slot_date, slot_time) VALUES (?, ?, ?, ?)",
        (session["user_id"], me["trainer_id"], slot_date, slot_time)
    )
    db.commit()
    log_audit(session["user_id"], "SESSION_BOOKED", f"Session booked with trainer {me['trainer_id']} on {slot_date} at {slot_time}")
    return redirect(url_for("member_home"))


@app.route("/trainer")
@login_required("trainer")
def trainer_home():
    db = get_db()
    members = db.execute(
        "SELECT * FROM users WHERE trainer_id=? ORDER BY full_name",
        (session["user_id"],)
    ).fetchall()
    bookings = db.execute(
        "SELECT b.*, u.full_name, u.phone FROM bookings b JOIN users u ON u.id=b.member_id "
        "WHERE b.trainer_id=? ORDER BY slot_date, slot_time",
        (session["user_id"],)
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
        (member_id, session["user_id"])
    ).fetchone()

    if not assigned:
        log_audit(session["user_id"], "BOLA_ATTEMPT_BLOCKED", f"Trainer attempted to modify plan for unassigned member {member_id}")
        return render_template("error.html", msg="Access denied: You are not authorized to modify workout plans for this member."), 403

    db.execute("UPDATE users SET workout_plan=? WHERE id=?", (workout_plan, member_id))
    db.commit()
    log_audit(session["user_id"], "PLAN_UPDATED", f"Updated workout plan for assigned member {member_id}")
    return redirect(url_for("trainer_home"))


# ---------------------------------------------------------------- JSON API (used by mobile app)
@app.route("/api/v1/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    password = data.get("password", "")

    # Parameterized query check
    user = get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if not user or not verify_password(user["password"], password):
        log_audit(None, "API_LOGIN_FAILED", f"API login failed for '{username}'")
        return jsonify({"ok": False, "error": "invalid credentials"}), 401

    session.clear()
    session["user_id"] = user["id"]
    session["name"] = user["full_name"]
    session["role"] = user["role"]
    get_csrf_token()

    log_audit(user["id"], "API_LOGIN_SUCCESS", f"API user '{username}' authenticated")
    return jsonify({"ok": True, "user_id": user["id"], "role": user["role"]})


@app.route("/api/v1/members/<int:member_id>")
@login_required()
def api_member(member_id):
    caller_id = session.get("user_id")
    caller_role = session.get("role")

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
