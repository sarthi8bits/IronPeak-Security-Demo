# Unit tests for semgrep-rules/ironpeak.yml - run: semgrep --test semgrep-rules/
# "ruleid:" lines must be flagged, "ok:" lines must not.
from flask import Flask, jsonify, session

app = Flask(__name__)


# ---------------------------------------------------------------- ironpeak-identity-read-from-session-cookie
def current_user_v1():
    if "user_id" not in session:
        return None
    # ruleid: ironpeak-identity-read-from-session-cookie
    return {"id": session["user_id"], "name": "x", "role": "member"}


def role_check_v1():
    # ruleid: ironpeak-identity-read-from-session-cookie
    return session.get("role") == "trainer"


def login_v1(user):
    # ok: ironpeak-identity-read-from-session-cookie
    session["role"] = user["role"]


def load_session_v4():
    # ok: ironpeak-identity-read-from-session-cookie
    sid = session.get("sid")
    return sid


# ---------------------------------------------------------------- ironpeak-object-by-url-id-without-owner-check
@app.route("/api/v1/members/<int:member_id>")
def api_member_v1(member_id):
    # ruleid: ironpeak-object-by-url-id-without-owner-check
    m = get_db().execute("SELECT * FROM users WHERE id=?", (member_id,)).fetchone()
    if not m:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(m))


@app.route("/api/v1/members/<int:member_id>")
def api_member_hardened(member_id):
    # ok: ironpeak-object-by-url-id-without-owner-check
    m = get_db().execute("SELECT id, full_name FROM users WHERE id=?", (member_id,)).fetchone()
    if not m or current_user()["id"] != member_id:
        return jsonify({"error": "Access denied"}), 403
    return jsonify(dict(m))


@app.route("/api/v2/members/<int:member_id>")
def api_member_zero_trust(member_id):
    # ok: ironpeak-object-by-url-id-without-owner-check
    m = get_db().execute("SELECT id, role, trainer_id FROM users WHERE id=?", (member_id,)).fetchone()
    decision, _reason = authorize("member.read_health", m)     # Day 13 central policy decides
    if decision != "allow":
        return jsonify({"error": "Access denied"}), 403
    return jsonify(dict(m))


@app.route("/api/v3/members/<int:member_id>")
def api_member_policy_on_wrong_object(member_id):
    # ruleid: ironpeak-object-by-url-id-without-owner-check
    m = get_db().execute("SELECT * FROM users WHERE id=?", (member_id,)).fetchone()
    authorize("member.read_health", None)                     # policy never sees the loaded record
    return jsonify(dict(m))


@app.route("/member")
def member_page():
    # ok: ironpeak-object-by-url-id-without-owner-check
    me = get_db().execute("SELECT * FROM users WHERE id=?", (current_user()["id"],)).fetchone()
    return jsonify(dict(me))


def get_db():
    raise NotImplementedError


def current_user():
    raise NotImplementedError


def authorize(action, record):
    raise NotImplementedError
