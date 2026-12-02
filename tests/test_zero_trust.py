"""
Day 13: Zero Trust control - one central policy function (authorize) with step-up re-authentication.

Proof that a request which USED to succeed (a trainer reading an assigned member's health notes
with a valid session) now asks for a fresh proof of identity when that proof is too old or the
session moved to another device - and that every decision is logged.

A separate copy of the app runs with IRONPEAK_STEP_UP_SECONDS=2 so "too old" takes 2 s, not 5 min.
coach.anjali (id 2, trainer of sneha id 4) is used, so the TOTP codes don't collide with the
main suite's coach.vikas.
"""
import json
import os
import re
import time

import pytest
import requests

from conftest import USERS, csrf_token, next_totp, running_app, web_login

WINDOW = 2   # seconds a proof of identity stays fresh in this copy of the app


@pytest.fixture(scope="module")
def zt_app():
    with running_app({"IRONPEAK_STEP_UP_SECONDS": str(WINDOW)}) as (url, work):
        yield url, os.path.join(work, "logs", "security.log")


@pytest.fixture(scope="module")
def anjali(zt_app):
    """coach.anjali, fully logged in (password + TOTP) on the Day 13 copy."""
    return web_login(zt_app[0], "coach.anjali")


def policy_events(log_path, event):
    with open(log_path) as fh:
        return [e for e in map(json.loads, fh) if e["event"] == event]


def test_1_fresh_login_still_reads_health_notes(zt_app, anjali):
    url, log = zt_app
    r = anjali.get(url + "/api/v1/members/4")
    assert r.status_code == 200 and r.json()["health_notes"]
    allow = policy_events(log, "POLICY_ALLOW")[-1]
    assert "action=member.read_health member=4 decision=allow" in allow["details"]


def test_2_same_request_after_the_window_asks_for_step_up(zt_app, anjali):
    url, log = zt_app
    time.sleep(WINDOW + 1)
    r = anjali.get(url + "/api/v1/members/4")
    assert r.status_code == 401
    assert r.json()["error"] == "step-up required" and "health_notes" not in r.text
    assert r.headers["WWW-Authenticate"].startswith("StepUp")
    ev = policy_events(log, "POLICY_STEP_UP_REQUIRED")[-1]
    assert ev["outcome"] == "failure" and ev["user_id"] == 2
    assert "last proof of identity" in ev["details"]


def test_3_trainer_page_hides_health_notes_until_step_up(zt_app, anjali):
    url, _ = zt_app
    page = anjali.get(url + "/trainer").text
    assert "Health notes locked" in page and "/step-up?next=/trainer" in page
    assert "knee ligament" not in page                  # sneha's note is not sent at all
    assert "Build strength for a half-marathon" in page  # goals are still shown


def test_4_wrong_step_up_code_is_refused_and_logged(zt_app, anjali):
    url, log = zt_app
    r = anjali.post(url + "/api/v1/step-up", json={"totp": "000000"})
    assert r.status_code == 401
    assert policy_events(log, "STEP_UP_LOGIN_FAILED")
    assert anjali.get(url + "/api/v1/members/4").status_code == 401


def test_5_step_up_with_a_new_totp_code_opens_access_again(zt_app, anjali):
    url, log = zt_app
    r = anjali.post(url + "/step-up", allow_redirects=False,
                    data={"proof": next_totp("coach.anjali"), "next": "/trainer",
                          "csrf_token": csrf_token(anjali, url + "/step-up")})
    assert r.status_code == 302 and r.headers["Location"].endswith("/trainer")
    assert policy_events(log, "STEP_UP_SUCCESS")
    assert "knee ligament" in anjali.get(url + "/trainer").text
    assert anjali.get(url + "/api/v1/members/4").status_code == 200


def test_6_same_session_from_another_device_asks_for_step_up(zt_app, anjali):
    url, log = zt_app
    stolen = requests.Session()
    stolen.cookies.update(anjali.cookies)                # cookie copied to another browser
    r = stolen.get(url + "/api/v1/members/4", headers={"User-Agent": "Mozilla/5.0 (attacker laptop)"})
    assert r.status_code == 401 and "new IP address or device" in r.json()["reason"]
    assert "new IP address or device" in policy_events(log, "POLICY_STEP_UP_REQUIRED")[-1]["details"]


def test_7_unassigned_member_is_still_denied_and_logged(zt_app, anjali):
    url, log = zt_app
    assert anjali.get(url + "/api/v1/members/3").status_code == 403   # rahul belongs to coach.vikas
    assert "member=3 decision=deny" in policy_events(log, "POLICY_DENIED")[-1]["details"]


def test_8_member_reading_own_record_needs_no_step_up(zt_app):
    url, _ = zt_app
    s = requests.Session()
    assert s.post(url + "/api/v1/login", json={"username": "sneha", "password": USERS["sneha"]}).status_code == 200
    time.sleep(WINDOW + 1)
    assert s.get(url + "/api/v1/members/4").status_code == 200


def test_9_step_up_page_never_redirects_off_site(zt_app, anjali):
    url, _ = zt_app
    html = anjali.get(url + "/step-up?next=https://evil.example/").text
    assert re.search(r'name="next" value="/"', html)
