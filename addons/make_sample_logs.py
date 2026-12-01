"""
Generate two weeks of realistic activity in logs/sample_activity.log (same format as
logs/activity.log) so you have enough data for the Day 12 anomaly detector.

Run from your app folder:   python addons/make_sample_logs.py
It reads the usernames from your app's database. Several suspicious patterns are hidden
in the data - your detector has to find them.
"""
import glob
import json
import os
import random
import sqlite3
from datetime import datetime, timedelta

random.seed(1212)
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KNOWN_DBS = {"clinic.db", "fees.db", "orders.db", "leave.db", "library.db", "gym.db"}
db_file = [f for f in sorted(glob.glob(os.path.join(HERE, "*.db"))) if os.path.basename(f) in KNOWN_DBS][0]
con = sqlite3.connect(db_file)
users = con.execute("SELECT id, username, role FROM users").fetchall()
api_path = {"clinic.db": "/api/v1/patients/", "fees.db": "/api/v1/students/", "orders.db": "/api/v1/orders/",
            "leave.db": "/api/v1/employees/", "library.db": "/api/v1/members/", "gym.db": "/api/v1/members/"}[os.path.basename(db_file)]
home = {u[0]: "/" for u in users}
office_ips = ["10.20.1.%d" % i for i in range(10, 40)]
home_ips = {u[0]: "49.36.%d.%d" % (random.randint(1, 250), random.randint(1, 250)) for u in users}
start = datetime(2026, 11, 2, 0, 0, 0)
lines = []


def add(ts, ip, uid, method, path, status, **extra):
    e = {"ts": ts.isoformat(timespec="seconds"), "ip": ip, "user_id": uid, "method": method,
         "path": path, "status": status, "event": "request"}
    e.update(extra)
    lines.append(e)


# normal days: logins in working hours, a few typos, some page views
for day in range(14):
    d = start + timedelta(days=day)
    for uid, uname, role in users:
        if random.random() < 0.25:
            continue
        t = d + timedelta(hours=random.choice([9, 10, 11, 12, 14, 15, 16, 17, 18]), minutes=random.randint(0, 59))
        ip = random.choice([home_ips[uid], random.choice(office_ips)])
        if random.random() < 0.1:
            add(t, ip, None, "POST", "/login", 200, event="login", username=uname, result="failure")
            t += timedelta(seconds=random.randint(5, 40))
        add(t, ip, None, "POST", "/login", 302, event="login", username=uname, result="success")
        for _ in range(random.randint(3, 12)):
            t += timedelta(seconds=random.randint(5, 240))
            add(t, ip, uid, "GET", random.choice(["/", "/" + role, api_path + str(uid)]), 200)

victim = [u for u in users if u[2] not in ("admin",)][0]
staff = [u for u in users if u[2] not in ("patient", "student", "customer", "member", "employee")][-1]
# 1) brute force on one account from one IP
t = start + timedelta(days=5, hours=21, minutes=14)
for i in range(40):
    add(t + timedelta(seconds=i * 4), "185.220.101.47", None, "POST", "/login", 200,
        event="login", username=victim[1], result="failure")
# 2) credential stuffing: one IP, many usernames
t = start + timedelta(days=8, hours=2, minutes=3)
for i in range(30):
    add(t + timedelta(seconds=i * 6), "103.152.79.12", None, "POST", "/login", 200,
        event="login", username="user%02d" % i if i % 3 else random.choice(users)[1], result="failure")
# 3) staff login at 03:12 from a never-seen IP
t = start + timedelta(days=10, hours=3, minutes=12)
add(t, "196.51.17.83", None, "POST", "/login", 302, event="login", username=staff[1], result="success")
# 4) record scraping: one user walks through 150 IDs in two minutes
t = start + timedelta(days=12, hours=16, minutes=40)
scraper = users[-1]
for i in range(1, 151):
    add(t + timedelta(milliseconds=800 * i), home_ips[scraper[0]], scraper[0], "GET", api_path + str(i), 200 if i < 8 else 404)

lines.sort(key=lambda e: e["ts"])
os.makedirs(os.path.join(HERE, "logs"), exist_ok=True)
out = os.path.join(HERE, "logs", "sample_activity.log")
with open(out, "w", encoding="utf-8") as fh:
    for e in lines:
        fh.write(json.dumps(e) + "\n")
print("wrote", len(lines), "lines to", out)
