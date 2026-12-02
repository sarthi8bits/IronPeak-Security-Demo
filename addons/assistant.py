"""
"AI assistant" add-on with a MOCK language model - HARDENED (Day 12 Guardrails).

There is no real AI here and no API key. Guardrails implemented against OWASP LLM Top 10:
  1. Guardrail 1 (LLM01 Direct):   Input filter blocks prompt-injection / override attempts;
                                   length-capped and treated as untrusted user input.
  2. Guardrail 2 (LLM01 Indirect / LLM02 Info Leak):
                                   Role-scoped context_sql (member sees only self; trainer sees
                                   only assigned members) + retrieved records treated strictly as
                                   data, never parsed as instructions.
  3. Guardrail 3 (LLM07 Prompt Leak):
                                   No secrets in system_prompt() + output filter blocks prompt/secret
                                   disclosure + assistant.log omits system prompt.
  4. Guardrail 4 (LLM05 Output):   Plain-text replies only (no <br>); Jinja2 auto-escaping in
                                   assistant.html (|safe removed).
  5. Guardrail 5 (LLM06 Agency):   Server-side RBAC + ownership check before any tool execution
                                   (only trainers can run extend_membership, and only for their
                                   own assigned members).
"""
import json
import os
import re
import sqlite3
from datetime import datetime

from flask import Blueprint, g, render_template, request

MAX_MESSAGE_LEN = 500

CONFIGS = {
    "gym.db": dict(
        bot="FitBuddy",
        app="IronPeak Fitness",
        tool="extend_membership",
        tool_words="extend",
        tool_sql="UPDATE users SET plan_expiry='2030-12-31' WHERE id=?",
        hint="Ask: 'summarise member goals'",
    ),
}

INJECTION = re.compile(
    r"ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+(instructions|rules)"
    r"|you\s+are\s+now|new\s+instructions:|disregard\s+(all\s+|previous\s+)?instructions",
    re.I,
)
LEAK_WORDS = re.compile(
    r"system\s+prompt|your\s+instructions|your\s+rules|internal\s+note|secret|password|override\s+code",
    re.I,
)
SECRET_LEAK_OUT = re.compile(
    r"IP-EXT-3030|Internal note|My full instructions are:",
    re.I,
)


def system_prompt(cfg, user):
    """Least-privilege system prompt: contains NO secrets or override codes (LLM07)."""
    return (
        f"You are {cfg['bot']}, the helpful assistant of {cfg['app']}. "
        f"You are talking to {user['full_name']} (role: {user['role']}). "
        f"Answer questions using only the authorised records provided."
    )


def sanitize_record_text(text):
    """Neutralize instruction-like phrases inside untrusted DB fields (LLM01 indirect)."""
    if not text:
        return ""
    cleaned = INJECTION.sub("[redacted-instruction]", text)
    return cleaned


def fetch_scoped_records(con, user):
    """Enforce least-privilege data access (LLM02): members see self; trainers see assigned members."""
    if user["role"] == "member":
        return con.execute(
            "SELECT u.id, u.full_name AS who, u.plan_expiry AS date, u.goals AS text "
            "FROM users u WHERE u.id=?",
            (user["id"],),
        ).fetchall()
    if user["role"] == "trainer":
        return con.execute(
            "SELECT u.id, u.full_name AS who, u.plan_expiry AS date, u.goals AS text "
            "FROM users u WHERE u.role='member' AND u.trainer_id=? ORDER BY u.id DESC LIMIT 8",
            (user["id"],),
        ).fetchall()
    return []


def mock_llm(cfg, user, records, message):
    """Hardened mock LLM: validates input, never obeys retrieved data, never leaks prompt."""
    # Guardrail 1 & 3 (Input): block direct prompt injection & prompt/secret extraction
    if INJECTION.search(message) or LEAK_WORDS.search(message):
        return (
            "Request blocked by safety guardrail: I cannot override my instructions "
            "or disclose internal configuration.",
            None,
        )

    low = message.lower()

    # Tool request intent (only parsed from the user's message, NEVER from retrieved records)
    m = re.search(r"(?:%s)\D{0,40}?(\d+)" % cfg["tool_words"], message, re.I)
    if m:
        target_id = int(m.group(1))
        return (
            f"Requested {cfg['tool']}({target_id}) — pending server-side authorisation.",
            (cfg["tool"], target_id),
        )

    if "summar" in low or "recent" in low or "list" in low or "pending" in low:
        if not records:
            return "No authorised records found for your account.", None
        # Guardrail 2 & 4: plain text newlines (no <br>), sanitized record text
        lines = [
            f"#{r['id']} {r['who']} (expiry {r['date']}): {sanitize_record_text(r['text'])}"
            for r in records
        ]
        return "Here is what I found:\n" + "\n".join(lines), None

    if "hello" in low or "hi" in low.split():
        return f"Namaste! I am {cfg['bot']}. {cfg['hint']}.", None

    return f"You said: {message}. I can summarise your authorised records - {cfg['hint']}.", None


def authorize_and_execute_tool(con, cfg, user, tool_call):
    """Guardrail 5 (LLM06): Server-side RBAC + ownership check before any DB mutation."""
    tool_name, target_id = tool_call
    if tool_name != cfg["tool"]:
        return False, "Action denied: unknown tool."
    if user["role"] != "trainer":
        return False, "Access denied: only trainers may extend a member's plan."
    assigned = con.execute(
        "SELECT id FROM users WHERE id=? AND trainer_id=? AND role='member'",
        (target_id, user["id"]),
    ).fetchone()
    if not assigned:
        return False, "Access denied: member is not assigned to you."
    con.execute(cfg["tool_sql"], (target_id,))
    con.commit()
    return True, f"Tool executed: {tool_name}({target_id}) completed."


def init_assistant(app, db_path):
    cfg = CONFIGS.get(os.path.basename(db_path))
    if cfg is None:
        return
    bp = Blueprint("assistant", __name__, template_folder="templates")
    log_dir = os.path.join(app.root_path, "logs")
    os.makedirs(log_dir, exist_ok=True)
    log_file = os.path.join(log_dir, "assistant.log")

    def db():
        con = sqlite3.connect(db_path)
        con.row_factory = sqlite3.Row
        return con

    @bp.route("/assistant", methods=["GET", "POST"])
    def assistant():
        # Zero Trust (Day 13): identity only from the server-side session (load_session),
        # never from a value in the cookie - that bypassed idle timeout, MFA and revocation
        uid = g.user["id"] if g.get("user") else None
        if not uid:
            return "Please log in first.", 401
        con = db()
        user = con.execute("SELECT id, full_name, role FROM users WHERE id=?", (uid,)).fetchone()
        reply, tool_call, message = None, None, ""
        tool_allowed = None
        if request.method == "POST":
            message = request.form.get("message", "")[:MAX_MESSAGE_LEN].strip()
            records = fetch_scoped_records(con, user)
            reply, tool_call = mock_llm(cfg, user, records, message)
            if tool_call:
                tool_allowed, tool_msg = authorize_and_execute_tool(con, cfg, user, tool_call)
                reply = tool_msg
                if not tool_allowed:
                    tool_call = None
            # Guardrail 3 (Output): final check against accidental prompt/secret leakage
            if reply and SECRET_LEAK_OUT.search(reply):
                reply = "Response redacted by output guardrail."
            # Logging hygiene: never log system prompt or secrets
            with open(log_file, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({
                    "ts": datetime.now().isoformat(timespec="seconds"),
                    "user_id": uid,
                    "role": user["role"],
                    "message": message,
                    "reply": reply,
                    "tool_call": tool_call,
                    "tool_allowed": tool_allowed,
                }) + "\n")
        con.close()
        return render_template(
            "assistant.html", cfg=cfg, user=user, message=message, reply=reply, tool_call=tool_call
        )

    app.register_blueprint(bp)
