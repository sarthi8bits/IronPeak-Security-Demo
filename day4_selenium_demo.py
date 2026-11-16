"""
Day 4 - Selenium demo: the same attacks against the OLD app (v1.0) and the NEW app (Day 4).

Two Chrome windows side by side: OLD on the left, NEW on the right. Every attack runs on
both, a coloured banner on each page says VULNERABLE (red) or BLOCKED (green), and a
screenshot of every step is saved for the slides.

Both apps are started by this script on throw-away copies of their folders, so neither
real gym.db is modified.

Setup (once):
    source venv/bin/activate
    python3 -m pip install selenium

Run:
    python3 day4_selenium_demo.py                  # normal speed, visible browsers
    python3 day4_selenium_demo.py --delay 2.5      # slower, for presenting
    python3 day4_selenium_demo.py --only 5,9       # just some scenarios
    python3 day4_selenium_demo.py --headless       # no windows (quick check)
"""
import argparse
import html
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

import pyotp
from flask import Flask
from selenium import webdriver
from selenium.webdriver.common.by import By

NEW_DIR = os.path.dirname(os.path.abspath(__file__))
OLD_DIR = "/Users/s.d./main/Personal/college/G6_IronPeak_Gym_older_version"
SECRET_KEY = "demo-" + "k" * 59          # same key for both apps (simulates a leaked key on NEW)
OLD_HARDCODED_KEY = "ironpeak"           # app.secret_key in the old source code
SHOTS_DIR = os.path.join(NEW_DIR, "selenium_screenshots")

COLORS = {"info": "#334155", "vuln": "#b91c1c", "fixed": "#15803d"}


# ---------------------------------------------------------------- app servers
class AppServer:
    """Copy an app folder to a temp dir and run it there (no Flask reloader)."""

    def __init__(self, label, src_dir, python, port, cookie_secure="0"):
        self.label, self.port = label, port
        self.base = f"http://127.0.0.1:{port}"
        self.dir = tempfile.mkdtemp(prefix=f"ironpeak-{label.lower()}-")
        for name in ("app.py", "gym.db", "common-passwords.txt"):
            if os.path.exists(os.path.join(src_dir, name)):
                shutil.copy(os.path.join(src_dir, name), self.dir)
        shutil.copytree(os.path.join(src_dir, "templates"), os.path.join(self.dir, "templates"))
        self.db = os.path.join(self.dir, "gym.db")
        env = dict(os.environ, SECRET_KEY=SECRET_KEY, COOKIE_SECURE=cookie_secure,
                   IRONPEAK_DB=self.db, PORT=str(port))
        code = (f"import app; app.init_db(); "
                f"app.app.run(host='127.0.0.1', port={port}, debug=False, use_reloader=False)")
        self.log = open(os.path.join(self.dir, "server.log"), "w")
        self.proc = subprocess.Popen([python, "-c", code], cwd=self.dir, env=env,
                                     stdout=self.log, stderr=subprocess.STDOUT)
        for _ in range(60):
            try:
                urllib.request.urlopen(self.base + "/login", timeout=1)
                return
            except Exception:
                if self.proc.poll() is not None:
                    break
                time.sleep(0.25)
        self.stop()
        sys.exit(f"[{label}] app did not start on port {port}. Log: {self.log.name}\n"
                 f"(Is the port already in use? Try --old-port / --new-port.)")

    def sql(self, query, args=()):
        con = sqlite3.connect(self.db)
        try:
            rows = con.execute(query, args).fetchall()
            con.commit()
            return rows
        finally:
            con.close()

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        self.log.close()


# ---------------------------------------------------------------- browser helpers
class Side:
    """One Chrome window bound to one app version."""

    def __init__(self, name, server, cookie_name, args, x, width, height):
        self.name, self.server, self.cookie_name = name, server, cookie_name
        self.delay = args.delay
        opts = webdriver.ChromeOptions()
        if args.headless:
            opts.add_argument("--headless=new")
        opts.add_argument(f"--window-size={width},{height}")
        opts.add_argument(f"--window-position={x},0")
        opts.add_experimental_option("prefs", {
            "credentials_enable_service": False,
            "profile.password_manager_enabled": False,
            "profile.password_manager_leak_detection": False,
        })
        opts.add_experimental_option("excludeSwitches", ["enable-automation"])
        self.d = webdriver.Chrome(options=opts)

    @property
    def base(self):
        return self.server.base

    def pause(self, factor=1.0):
        time.sleep(self.delay * factor)

    def go(self, path):
        self.d.get(self.base + path)

    def path(self):
        return urllib.parse.urlparse(self.d.current_url).path

    def text(self):
        return self.d.find_element(By.TAG_NAME, "body").text

    def type(self, name, value):
        el = self.d.find_element(By.NAME, name)
        el.clear()
        el.send_keys(value)

    def submit(self):
        self.d.find_element(By.CSS_SELECTOR, "main form button, form[action='/login'] button, "
                                              "form[action='/register'] button, form[action='/mfa'] button").click()

    def login(self, username, password):
        self.go("/login")
        self.type("username", username)
        self.type("password", password)
        self.pause(0.4)
        self.submit()
        self.pause(0.5)

    def logout(self):
        buttons = self.d.find_elements(By.CSS_SELECTOR, "button.logout-link")
        if buttons:                      # NEW: POST form with CSRF token
            buttons[0].click()
        else:                            # OLD: plain GET link
            self.d.find_element(By.CSS_SELECTOR, "a[href='/logout']").click()
        self.pause(0.5)

    def logged_in(self):
        return self.path() in ("/member", "/trainer")

    def set_cookie(self, value):
        self.go("/login")
        self.d.delete_all