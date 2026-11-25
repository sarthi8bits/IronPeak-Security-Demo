"""
API attack tests for IronPeak Fitness, each mapped to the OWASP API Security Top 10 (2023).

Order matters: the lockout tests at the bottom deliberately trip the brute-force protection,
so they run after the tests that need normal logins.
"""
import re

import requests
from flask import Flask

from conftest import TOTP_SECRETS, api_login, csrf_token, next_totp, web_login, web_logout

# What the mobile app is allowed to see about a member (data minimisation, DPDP Act 2023)
ALLOWED_FIELDS = {"id", "username", "full_name", "role", "phone", "plan", "plan_expiry",
                  "trainer_id", "goals", "health_notes", "workout_plan"}
SECRET_FIELDS = {"password", "reset_otp", "reset_otp_hash", "reset_otp_expires",
                 "reset_otp_attempts", "totp_secret", "totp_last_step"}


# ======================================================== API1:2023 Broken Object Level Authorization
def test_api1_member_cannot_read_another_member(base_url, member):
    """rahul (3) asks for sneha (4): health notes and phone of someone else."""
    r = member.get(base_url + "/api/v1/members/4")
    assert r.status_code == 403
    assert "health_notes" not in r.text


def test_api1_trainer_cannot_read_unassigned_member(base_url, trainer):
    """coach.vikas asks for sneha, who belongs to coach.anjali."""
    r = trainer.get(base_url + "/api/v1/members/4")
    assert r.status_code == 403


def test_api1_unknown_id_looks_like_forbidden_id(base_url, member):
    """Missing and forbidden ids must be indistinguishable, or ids can be enumerated."""
    missing = member.get(base_url + "/api/v1/members/999")
    forbidden = member.get(base_url + "/api/v1/members/4")
    assert (missing.status_code, missing.json()) == (forbidden.status_code, forbidden.json())


# ======================================================== API3:2023 Broken Object Property Level Authorization
def test_api3_profile_returns_only_allowlisted_fields(base_url, member):
    """Own profile: no extra properties beyond the documented DTO."""
    r = member.get(base_url + "/api/v1/members/3")
    assert r.status_code == 200
    assert set(r.json()) <= ALLOWED_FIELDS, f"extra fields: {set(r.json()) - ALLOWED_FIELDS}"


def test_api3_profile_never_exposes_credentials(base_url, trainer):
    """A trainer viewing an assigned member gets no hashes, OTP or TOTP data, and a masked phone."""
    r = trainer.get(base_url + "/api/v1/members/5")
    assert r.status_code == 200
    body = r.json()
    assert not SECRET_FIELDS & set(body), f"secret fields exposed: {SECRET_FIELDS & set(body)}"
    assert re.fullmatch(r"\*+\d{4}", body["phone"]), f"phone not masked: {body['phone']}"


def test_api3_mass_assignment_cannot_change_role(base_url):
    """Extra form fields (role, trainer_id) on a profile update must be ignored."""
    s = web_login(base_url, "tejas")
    s.post(base_url + "/goals", data={"goals": "get strong", "health_notes": "", "role": "trainer",
                                      "trainer_id": "2", "csrf_token": csrf_token(s, base_url + "/member")})
    me = s.get(base_url + "/api/v1/members/5").json()
    assert (me["role"], me["trainer_id"]) == ("member", 1)


# ======================================================== API5:2023 Broken Function Level Authorization
def test_api5_member_cannot_call_trainer_function(base_url, member, trainer):
    """rahul tries the trainer-only 'save workout plan' function on tejas (5)."""
    before = trainer.get(base_url + "/api/v1/members/5").json()["workout_plan"]
    r = member.post(base_url + "/trainer/plan", allow_redirects=False,
                    data={"member_id": "5", "workout_plan": "HACKED BY A MEMBER",
                          "csrf_token": csrf_token(member, base_url + "/member")})
    assert r.status_code == 403
    assert trainer.get(base_url + "/api/v1/members/5").json()["workout_plan"] == before


def test_api5_forged_role_cookie_gets_no_trainer_function(base_url):
    """Cookie re-signed with the key published in the original source ('ironpeak'), claiming role=trainer."""
    signer = Flask("forge")
    signer.secret_key = "ironpeak"  # nosec B105 # attacker's guess of the v1.0 key, used to forge a cookie - test input
    forged = signer.session_interface.get_signing_serializer(signer).dumps(
        {"user_id": 1, "role": "trainer", "name": "Vikas Shetty"})
    s = requests.Session()
    for name in ("ironpeak_session", "session"):
        s.cookies.set(name, forged, domain="127.0.0.1", path="/")
    assert s.get(base_url + "/trainer", allow_redirects=False).status_code != 200
    assert s.get(base_url + "/api/v1/members/4", allow_redirects=False).status_code == 401


# ======================================================== API2:2023 Broken Authentication
def test_api2_no_token_is_401_json(anonymous, base_url):
    """No session cookie: a JSON 401, not an HTML redirect the mobile app cannot handle."""
    r = anonymous.get(base_url + "/api/v1/members/3", allow_redirects=False)
    assert r.status_code == 401
    assert r.headers["Content-Type"].startswith("application/json")


def test_api2_bad_token_is_401(bad_token, base_url):
    """A cookie the server never issued is rejected."""
    r = bad_token.get(base_url + "/api/v1/members/3", allow_redirects=False)
    assert r.status_code == 401


def test_api2_token_is_dead_after_logout(base_url):
    """A copied session cookie must stop working once the user logs out."""
    s, r = api_login(base_url, "sneha")
    assert r.status_code == 200
    stolen = dict(s.cookies)
    web_logout(base_url, s)
    replay = requests.Session()
    for name, value in stolen.items():
        replay.cookies.set(name, value, domain="127.0.0.1", path="/")
    assert replay.get(base_url + "/api/v1/members/4", allow_redirects=False).status_code == 401


def test_api2_login_errors_do_not_reveal_usernames(base_url):
    """Wrong password for a real user and an unknown user give the same answer."""
    _, real = api_login(base_url, "sneha", password="wrong-password")  # nosec B106 # test input: deliberately wrong/weak password, not a secret
    _, ghost = api_login(base_url, "no.such.user", password="wrong-password")  # nosec B106 # test input: deliberately wrong/weak password, not a secret
    assert (real.status_code, real.json()) == (ghost.status_code, ghost.json()) and real.status_code == 401


def test_api2_trainer_api_login_requires_totp(base_url, trainer):
    """Password alone is not enough for the privileged role, also on the mobile API."""
    s, r = api_login(base_url, "coach.vikas")
    assert r.status_code == 401
    assert s.get(base_url + "/api/v1/members/3", allow_redirects=False).status_code == 401


def test_api2_pending_mfa_session_cannot_use_api(base_url, trainer_pending_mfa):
    """After the password step only, the half-logged-in session must get a JSON 401 on the API."""
    r = trainer_pending_mfa.get(base_url + "/api/v1/members/4", allow_redirects=False)
    assert r.status_code == 401
    assert r.headers["Content-Type"].startswith("application/json")


# ======================================================== Stored XSS (Day 3 T12) - gate added on Day 11
def test_xss_member_goals_are_escaped_on_trainer_page(base_url, member, trainer):
    """A member's goals are shown on the trainer's page: they must come back HTML-escaped."""
    payload = '<script>alert("xss-gate")</script>'
    member.post(base_url + "/goals", allow_redirects=False,
                data={"goals": payload, "health_notes": "", "csrf_token": csrf_token(member, base_url + "/member")})
    page = trainer.get(base_url + "/trainer").text
    assert payload not in page, "member input rendered raw on the trainer page (|safe?)"
    assert "&lt;script&gt;alert(" in page


# ======================================================== API8:2023 Security Misconfiguration
def test_api8_security_headers_on_api_responses(base_url, member):
    r = member.get(base_url + "/api/v1/members/3")
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert "no-store" in r.headers.get("Cache-Control", "")
    assert "frame-ancestors" in r.headers.get("Content-Security-Policy", "")
    assert "Werkzeug" not in r.headers.get("Server", "") and "Python" not in r.headers.get("Server", "")


def test_api8_api_errors_are_generic_json(base_url, member):
    """Unknown API routes / wrong methods answer in JSON without framework details."""
    r = member.get(base_url + "/api/v1/login", allow_redirects=False)       # GET on a POST-only route
    assert r.status_code == 405
    assert r.headers["Content-Type"].startswith("application/json")
    assert "werkzeug" not in r.text.lower()


# ======================================================== API4:2023 Unrestricted Resource Consumption
def test_api4_oversized_request_body_rejected(base_url):
    """A 200 KB JSON login body is refused before it is processed."""
    r = requests.post(base_url + "/api/v1/login", json={"username": "x" * 200_000, "password": "x"}, timeout=10)  # nosec B105 # test input: deliberately wrong/weak password, not a secret
    assert r.status_code == 413


def test_api4_login_is_rate_limited(base_url):
    """5 wrong passwords, then the right one: the API must answer 429 Too Many Requests."""
    for i in range(5):
        api_login(base_url, "tejas", password=f"guess-{i}")
    _, r = api_login(base_url, "tejas")
    assert r.status_code == 429, f"got {r.status_code}: account was not locked"
    assert "Retry-After" in r.headers


def test_api4_totp_guessing_is_rate_limited(base_url, trainer):
    """Attacker knows the trainer's password and guesses TOTP codes through the API.
    Every attempt has the right password, so failures must still add up to a lockout."""
    for _ in range(5):
        api_login(base_url, "coach.vikas", totp="000000")
    # the 6th attempt uses the CORRECT code (original app: no MFA, so any value)
    code = next_totp("coach.vikas") if "coach.vikas" in TOTP_SECRETS else "123456"
    _, r = api_login(base_url, "coach.vikas", totp=code)
    assert r.status_code == 429, f"got {r.status_code}: unlimited TOTP guesses are possible"
