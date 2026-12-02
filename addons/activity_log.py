"""Activity log: one JSON line per request in logs/activity.log (for the Day 12 anomaly detector)."""
import json
import os
from datetime import datetime

from flask import g, request

LOGIN_PATHS = {"/login", "/api/v1/login"}


def _login_result(resp):
    if request.path == "/login":
        return "success" if resp.status_code in (301, 302, 303) else "failure"
    if resp.status_code == 200:
        return "success"
    return "locked" if resp.status_code == 429 else "failure"


def init_activity_log(app):
    log_dir = os.path.join(app.root_path, "logs")
    os.makedirs(log_dir, exist_ok=True)
    log_file = os.path.join(log_dir, "activity.log")

    @app.after_request
    def _write_activity(resp):
        if request.path.startswith("/static"):
            return resp
        uid = g.user["id"] if g.get("user") else None   # server-side session only (Day 13)
        entry = {
            "ts": datetime.now().isoformat(timespec="seconds"),
            "ip": request.remote_addr,
            "user_id": uid,
            "method": request.method,
            "path": request.path,
            "status": resp.status_code,
            "event": "request",
        }
        if request.method == "POST" and request.path in LOGIN_PATHS:
            if resp.status_code == 413:
                entry["event"] = "login"
                entry["username"] = ""
                entry["result"] = "rejected"
            else:
                data = request.get_json(silent=True) or {}
                entry["event"] = "login"
                entry["username"] = (request.form.get("username") or data.get("username") or "")[:50]
                entry["result"] = _login_result(resp)
        with open(log_file, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
        return resp
