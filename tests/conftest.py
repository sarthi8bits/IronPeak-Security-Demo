"""
Shared fixtures for the API security tests.

The tests attack a REAL running copy of the app over HTTP (requests -> 127.0.0.1 only).
`APP_DIR` chooses which version to start; by default the current checkout is tested:

    pytest tests/                                   # hardened app (this checkout)
    APP_DIR=/path/to/original pytest tests/         # e.g. a `git worktree` of the first commit

The app is copied to a temp folder and started with a fresh database containing only the
course demo accounts, so every run starts from the same state and the real gym.db is untouched.
"""
import contextlib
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
import pytest
import requests

APP_DIR = os.path.abspath(os.environ.get("APP_DIR") or os.path.join(os.path.dirname(__file__), ".."))

# Course demo accounts (README). Ids: 1 coach.vikas, 2 coach.anjali, 3 rahul, 4 sneha, 5 tejas.
USERS = {
    "rahul": "Rahul@123",          # member, trainer = coach.vikas
    "sneha": "Sneha@123",          # member, trainer = coach.anjali
    "tejas": "Tejas@123",          # member, trainer = coach.vikas
    "coach.vikas": "Trainer@123",  # trainer of rahul (3) and tejas (5)
    "coach.anjali": "Trainer@123",  # trainer of sneha (4)
}
TOTP_SECRETS = {}    # filled when a trainer enrols during the test run
_LAST_STEP = {}      # last TOTP time step used per trainer (codes are single-use)


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def base_url():
    """Start the app under test on 127.0.0.1 with a fresh demo database."""
    with running_app() as (url, _work):
        print(f"\n[api-tests] app under test: {APP_DIR} -> {url}")
        yield url


@contextlib.contextmanager
def running_app(extra_env=None):
    """Start a fresh copy of the app on 127.0.0.1; yields (url, work_dir), stops it afterwards.

    extra_env overrides settings, e.g. {"IRONPEAK_STEP_UP_SECONDS": "2"} for the Day 13 tests.
    Logs of that copy are in work_dir/logs (security.log).
    """
    work = tempfile.mkdtemp(prefix="ironpeak-apitest-")
    for name in ("app.py", "common-passwords.txt"):
        if os.path.exists(os.path.join(APP_DIR, name)):
            shutil.copy(os.path.join(APP_DIR, name), work)
    for folder in ("templates", "static", "addons"):
        if os.path.isdir(os.path.join(APP_DIR, folder)):
            shutil.copytree(os.path.join(APP_DIR, folder), os.path.join(work, folder))
    port = _free_port()
    env = dict(os.environ, PORT=str(port), SECRET_KEY="apitest-" + "k" * 40, COOKIE_SECURE="0",
               IRONPEAK_DEMO_DATA="1", IRONPEAK_DB=os.path.join(work, "gym.db"),
               IRONPEAK_LOG_DIR=os.path.join(work, "logs"), **(extra_env or {}))
    log = open(os.path.join(work, "server.log"), "w")
    # The app's own entry point (python app.py), in its own process group so a
    # debug reloader child (original version) is stopped too.
    proc = subprocess.Popen([sys.executable, "app.py"], cwd=work, env=env, stdout=log,  # nosec B603 # starts the app under test: fixed argv, no shell, no user input
                            stderr=subprocess.STDOUT, start_new_session=True)
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(80):
            try:
                requests.get(url + "/login", timeout=1)
                break
            except requests.ConnectionError:
                if proc.poll() is not None:
                    pytest.exit(f"app failed to start, see {log.name}")
                time.sleep(0.25)
        yield url, work
    finally:
        os.killpg(proc.pid, signal.SIGTERM)
        proc.wait(timeout=10)
        log.close()


# ---------------------------------------------------------------- helpers
def csrf_token(session, url):
    m = re.search(r'name="csrf_token" value="([a-f0-9]+)"', session.get(url).text)
    return m.group(1) if m else ""


def next_totp(username):
    """A valid TOTP code that has not been used yet (the app rejects replays)."""
    totp = pyotp.TOTP(TOTP_SECRETS[username])
    now_step = int(time.time() // 30)
    for step in (now_step, now_step + 1):   # the app accepts +/- 1 step of drift
        if step > _LAST_STEP.get(username, -1):
            _LAST_STEP[username] = step
            return totp.at(step * 30)
    time.sleep(31)
    return next_totp(username)


def web_login(base_url, username, complete_mfa=True):
    """Browser-style login (form + CSRF). Trainers enrol / verify TOTP unless complete_mfa=False."""
    s = requests.Session()
    r = s.post(base_url + "/login", allow_redirects=False,
               data={"username": username, "password": USERS[username],
                     "csrf_token": csrf_token(s, base_url + "/login")})
    if complete_mfa and "/mfa" in r.headers.get("Location", ""):
        html = s.get(base_url + "/mfa").text
        m = re.search(r"<code[^>]*>([A-Z2-7]+)</code>", html)
        if m:                                   # first login: enrolment page shows the seed
            TOTP_SECRETS[username] = m.group(1)
        s.post(base_url + "/mfa", allow_redirects=False,
               data={"code": next_totp(username), "csrf_token": csrf_token(s, base_url + "/mfa")})
    return s


def api_login(base_url, username, password=None, totp=None):
    """JSON login used by the mobile app. Returns (session, response)."""
    s = requests.Session()
    body = {"username": username, "password": USERS.get(username, "") if password is None else password}
    if totp is not None:
        body["totp"] = totp
    return s, s.post(base_url + "/api/v1/login", json=body, allow_redirects=False)


def web_logout(base_url, session):
    """Hardened app: POST + CSRF. Original app: GET /logout."""
    r = session.post(base_url + "/logout", allow_redirects=False,
                     data={"csrf_token": csrf_token(session, base_url + "/account")
                           or csrf_token(session, base_url + "/member")})
    if r.status_code in (404, 405):
        session.get(base_url + "/logout", allow_redirects=False)


# ---------------------------------------------------------------- role fixtures (one login per run)
@pytest.fixture(scope="session")
def member(base_url):
    """rahul (id 3), logged in through the JSON API."""
    s, r = api_login(base_url, "rahul")
    assert r.status_code == 200, f"member login failed: {r.status_code}"
    return s


@pytest.fixture(scope="session")
def trainer(base_url):
    """coach.vikas (id 1), fully logged in (password + TOTP where the app requires it)."""
    return web_login(base_url, "coach.vikas")


@pytest.fixture(scope="session")
def trainer_pending_mfa(base_url):
    """coach.anjali (id 2) after the password step only - TOTP not entered."""
    return web_login(base_url, "coach.anjali", complete_mfa=False)


@pytest.fixture
def anonymous():
    return requests.Session()


@pytest.fixture
def bad_token():
    """A session cookie that was never issued by the server (both cookie names)."""
    s = requests.Session()
    for name in ("ironpeak_session", "session"):
        s.cookies.set(name, "eyJ1c2VyX2lkIjoxfQ.forged.not-a-real-signature", domain="127.0.0.1", path="/")
    return s
