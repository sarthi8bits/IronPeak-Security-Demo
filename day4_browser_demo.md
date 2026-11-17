# Day 4: Browser Demo, Old Version vs Fixed Version

A step-by-step guide to showing each Day 4 fix in Chrome: first the problem in the
**old app (v1.0)**, then the same steps on the **fixed app**.

| | Folder | URL to use |
|---|---|---|
| **OLD (v1.0)** | `/Users/s.d./main/Personal/college/G6_IronPeak_Gym_older_version` | **http://localhost:5051** |
| **NEW (Day 4)** | `/Users/s.d./main/Personal/college/IronPeak_Fitness` | **http://127.0.0.1:5050** |

> **Why `localhost` for one and `127.0.0.1` for the other?** Browsers keep cookies per host name, not per port.
> Different host names keep the two apps' cookies completely separate in DevTools, so the demo stays clear.

Test accounts (both versions): `rahul / Rahul@123`, `sneha / Sneha@123`, `tejas / Tejas@123` (members),
`coach.vikas / Trainer@123`, `coach.anjali / Trainer@123` (trainers).

---

## Part A: Preparation (15 minutes, the day before)

### A1. Back up both databases
The demo changes data (new users, lockouts, MFA secrets). Back up first so you can reset:
```bash
cp /Users/s.d./main/Personal/college/G6_IronPeak_Gym_older_version/gym.db \
   /Users/s.d./main/Personal/college/G6_IronPeak_Gym_older_version/gym.db.bak
cp /Users/s.d./main/Personal/college/IronPeak_Fitness/gym.db \
   /Users/s.d./main/Personal/college/IronPeak_Fitness/gym.db.bak
```

### A2. Create one secret key for the new app
```bash
python3 -c 'import secrets; print(secrets.token_hex(32))'
```
Copy the printed value. You will paste it into the `export SECRET_KEY=` lines below.

### A3. Start the OLD app: Terminal 1
```bash
cd /Users/s.d./main/Personal/college/G6_IronPeak_Gym_older_version
source venv/bin/activate
python3 app.py
```
It listens on port **5051**. Leave this terminal running.

### A4. Start the NEW app: Terminal 2
```bash
cd /Users/s.d./main/Personal/college/IronPeak_Fitness
source venv/bin/activate
python3 -m pip install -r requirements.txt        # first time only
export SECRET_KEY=<paste-your-key>
export COOKIE_SECURE=0
python3 app.py
```
It listens on port **5050**. Leave this terminal running.

### A5. Terminal 3: helper terminal for small commands
```bash
cd /Users/s.d./main/Personal/college/IronPeak_Fitness
source venv/bin/activate
export SECRET_KEY=<paste-the-same-key>
OLD=/Users/s.d./main/Personal/college/G6_IronPeak_Gym_older_version
```

### A6. Arrange the screen
- Open **two Chrome windows** side by side: left = OLD (`http://localhost:5051`), right = NEW (`http://127.0.0.1:5050`).
- In each window open **DevTools** (`Cmd + Option + I`) → **Application** tab → left panel **Storage → Cookies** → click the site.
  You will use this panel a lot. Columns to point at: **Name, Value, Expires, HttpOnly, Secure, SameSite**.
- Zoom the page to 125% (`Cmd +`) so the class can read it.

### A7. Phone
Install **Google Authenticator** (or Microsoft Authenticator / Authy) on one member's phone for the MFA demo.

### A8. Rehearsal reset commands (keep these handy)
```bash
sqlite3 gym.db "DELETE FROM login_failures;"                                              # unlock accounts (NEW)
sqlite3 gym.db "UPDATE users SET totp_secret=NULL, totp_last_step=NULL WHERE username='coach.vikas';"   # redo MFA enrolment
cp gym.db.bak gym.db ; cp $OLD/gym.db.bak $OLD/gym.db                                     # full reset (stop apps first)
```

---

## Part B: The demo

Each fix follows the same pattern: **1) do it on OLD → show the problem, 2) do the same on NEW → show the fix, 3) say why.**

---

### Fix 3a: Secret key from the environment *(Member 3, 1 min, a good opener)*

**OLD: show the problem**
1. Open `G6_IronPeak_Gym_older_version/app.py` in VS Code and go to **line 23**:
   ```python
   app.secret_key = "ironpeak"
   ```
2. Say: *"This key signs every login cookie. It is in the source code, so anyone with the code (GitHub, a laptop, a zip file) can sign their own cookies."*

**NEW: show the fix**
1. Open a **new terminal tab** (no `export`) and run:
   ```bash
   cd /Users/s.d./main/Personal/college/IronPeak_Fitness && source venv/bin/activate && python3 app.py
   ```
2. It stops immediately:
   ```
   RuntimeError: SECRET_KEY environment variable is missing or shorter than 32 characters.
   ```
3. Show `app.py` lines 36–42: the key is read with `os.environ.get("SECRET_KEY")`, and there is no default value.
4. Say: *"The key now lives only in the server's environment, never in Git, and the app refuses to run with a missing or short key."*

---

### Fix 1: Passwords: Argon2id, re-hash on login, length + blocklist *(Member 1, 2–3 min)*

#### Step 1.1: How passwords are stored
**OLD**
1. Terminal 3:
   ```bash
   sqlite3 $OLD/gym.db "SELECT username, password FROM users;"
   ```
2. Output:
   ```
   coach.vikas|4b064b51defaa4545cabf2141aaffcf7
   coach.anjali|4b064b51defaa4545cabf2141aaffcf7
   rahul|7b7f71bf... (32 hex characters)
   ```
3. Point out:
   - These are **plain MD5**: 32 hex characters, no salt, and billions of guesses per second on a GPU.
   - **coach.vikas and coach.anjali have the identical hash**, because they have the same password. With no salt, equal passwords are visible at a glance.

**NEW**
1. Terminal 3:
   ```bash
   sqlite3 gym.db "SELECT username, substr(password,1,40) FROM users;"
   ```
   Users who haven't logged in since the fix still have the older `scrypt:` hash.
2. In the NEW browser window, log in as **sneha / Sneha@123**, then click **Logout**.
3. Run the query again. Sneha's row now starts with:
   ```
   sneha|$argon2id$v=19$m=65536,t=3,p=4$...
   ```
4. Show the audit entry:
   ```bash
   sqlite3 gym.db "SELECT timestamp, event_type, details FROM audit_logs WHERE event_type='PASSWORD_REHASHED' ORDER BY id DESC LIMIT 1;"
   ```
5. Say: *"Argon2id is memory-hard: every guess needs 64 MB of RAM, so GPU cracking becomes very expensive. The salt is random, so two equal passwords now get different hashes. We can't convert old hashes in bulk because we never know the plain password. The only moment we have it is when the user logs in, so that is when we re-hash."*

#### Step 1.2: Password policy on registration
**OLD**
1. Go to `http://localhost:5051/register`.
2. Fill in: Full name `Weak User`, Username `weak1`, Password **`abc`**, Mobile `9000000001`. Click **Join**.
3. You are sent to the login page, so the account was created with a 3-character password.
4. (Optional) Register `weak2` with password **`password1234`**. Also accepted.

**NEW**
1. Go to `http://127.0.0.1:5050/register`. Try each password below with Full name `Priya Sharma`, Username `priya.sharma`, Mobile `9000000002`:

   | Password typed | Message shown |
   |---|---|
   | `abc` | the browser blocks it (minimum 12 characters) |
   | `password1234` | **"This password is too common or easy to guess. Please choose another."** |
   | `ironpeak@gym2026` | **"This password is too common or easy to guess."** (contains a banned word) |
   | `priya.sharma99` | **"Password must not contain your username."** |
   | `Blue-Lantern-Rowing-42` | ✅ account created, sent to the login page |

2. Say: *"We follow NIST 800-63B: length matters more than symbols, so the minimum is 12 characters (maximum 128). Passwords from breach lists are blocked (`common-passwords.txt`), and so are passwords containing the username or 'ironpeak'. The check also runs on password reset. The browser check is just for convenience; the server enforces the rule."*

---

### Fix 2: Login: generic error, lockout, logging *(Member 2, 2 min)*

#### Step 2.1: Same message for every failure
On **both** apps try:
- `rahul` + `wrongpass` → *Invalid username or password*
- `nobody` + `wrongpass` → *Invalid username or password*

Say: *"Both versions already give the same message, so an attacker can't tell which usernames exist. The new version also takes the same time for both cases, by checking against a dummy hash when the user doesn't exist."*

#### Step 2.2: Lockout
**OLD**
1. At `http://localhost:5051/login`, enter `tejas` with a wrong password (`guess1`, `guess2` … `guess5`): **5 times**.
2. Now enter the correct password `Tejas@123`.
3. ❌ **Logged straight in** to the member dashboard. Nothing slowed the attacker down; a script could try thousands of passwords.

**NEW**
1. At `http://127.0.0.1:5050/login`, enter `tejas` with a wrong password **5 times**. Each time: *Invalid username or password*.
2. Now enter the correct password `Tejas@123`.
3. ✅ **"Too many failed attempts. Please wait 15 minutes and try again."** Even the right password is refused for 15 minutes.
4. Try the username `nobody` 6 times. It gets the same lockout message, so a locked account doesn't reveal that the username exists.

#### Step 2.3: Every failure is logged
**OLD**
```bash
sqlite3 $OLD/gym.db ".tables"
```
→ `bookings  users`. There is **no audit log at all**, so the attack left no trace.

**NEW**
```bash
sqlite3 -header -column gym.db "SELECT timestamp, event_type, details, ip_address FROM audit_logs ORDER BY id DESC LIMIT 8;"
```
→ five `LOGIN_FAILED` rows (username + IP), then `LOGIN_THROTTLED`.

Say: *"Lockout is per username (5 in 15 minutes) and per IP address (20 in 15 minutes), so attackers can't simply spray one password across all accounts."*

**Unlock tejas before continuing:** `sqlite3 gym.db "DELETE FROM login_failures;"`

---

### Fix 3b: Sessions: what is inside the cookie *(Member 3, 1 min)*

**OLD**
1. Log in on OLD as **rahul / Rahul@123**.
2. DevTools → Application → Cookies → `http://localhost:5051` → a cookie named **`session`**.
3. Click it and copy the **Value**. It looks like `eyJuYW1lIjoi...`.
4. Decode the first part in Terminal 3 (paste your value between the quotes):
   ```bash
   python3 -c "import base64,sys;p=sys.argv[1].split('.')[0];print(base64.urlsafe_b64decode(p+'='*(-len(p)%4)))" 'PASTE_VALUE'
   ```
   → `{"name":"Rahul Mhatre","role":"member","user_id":3}`
5. Say: *"The whole login lives inside the cookie: who you are and your role. The server trusts whatever is in it, as long as the signature is valid."*

**NEW**
1. Log in on NEW as **rahul / Rahul@123**.
2. DevTools → Cookies → `http://127.0.0.1:5050` → a cookie named **`ironpeak_session`**.
3. Decode it with the same command → `{"csrf_token":"…","sid":"kq3…"}`.
   There is **no user id and no role**, only a random session id.
4. Show the session on the server:
   ```bash
   sqlite3 -header -column gym.db "SELECT substr(sid_hash,1,16) AS sid_hash, user_id, mfa_ok, datetime(created,'unixepoch','localtime') AS created, datetime(last_seen,'unixepoch','localtime') AS last_seen FROM sessions;"
   ```
5. Say: *"The real session is stored on the server. The cookie is just a random 256-bit ticket, and even the database only stores a SHA-256 hash of it."*

---

### Fix 3c: New session at every login *(Member 3, 30 s)*
**NEW**
1. Stay logged in as rahul. Note the first characters of the `ironpeak_session` value in DevTools.
2. Click **Logout**. The cookie disappears from DevTools.
3. Log in again as rahul. The value is **completely different**.
4. Run the `sessions` query from 3b: there is one new row, and the old row is gone.
5. Say: *"Every login (and the MFA step) issues a brand-new id. An attacker who planted or saw an id before login (session fixation) gets nothing."*

---

### Fix 3d: Proper logout (the copied cookie dies) *(Member 3, 2 min, a strong visual demo)*

**OLD**
1. Log in on OLD as **rahul**. DevTools → Cookies → click `session` → **copy the Value** (paste it into Notes).
   *Say: "Imagine malware or someone on a shared computer copies this."*
2. Click **Logout** (top right). You are on the login page, and the `session` cookie is gone from DevTools.
3. Put the copied cookie back: in the Cookies table, **double-click the empty row** at the bottom → Name: `session` → Value: paste → press Enter.
4. Go to `http://localhost:5051/member`.
5. ❌ **Rahul's dashboard opens.** Logout only deleted the cookie in *this* browser; the copied cookie still works, forever.

**NEW**
1. Log in on NEW as **rahul**. Copy the `ironpeak_session` Value.
2. Click **Logout**.
3. Add the cookie back the same way (Name `ironpeak_session`, Value: paste).
4. Go to `http://127.0.0.1:5050/member`.
5. ✅ **You land on the Sign-in page.** Logout deleted the session on the server, so the copied ticket points to nothing.
6. Bonus: right-click **Logout → Inspect**. It is now a `<form method="post">` with a hidden `csrf_token`, so another website can't log you out with a hidden link.

---

### Fix 3e: Idle timeout *(Member 3, 1 min)*

**OLD**
1. Log in on OLD as rahul. In DevTools look at the **Expires** column of `session`: **"Session"**, and the server has no timer at all.
2. Say: *"If Rahul walks away from a gym computer, the session stays valid until the browser is closed, and the copied cookie (3d) stays valid forever."*

**NEW**
1. Log in on NEW as rahul.
2. We don't want to wait 15 minutes, so move the session's "last activity" back 16 minutes:
   ```bash
   sqlite3 gym.db "UPDATE sessions SET last_seen = last_seen - 16*60;"
   ```
3. Refresh the page (`Cmd + R`).
4. ✅ **Back on the Sign-in page.**
5. Show the log:
   ```bash
   sqlite3 gym.db "SELECT timestamp, event_type, details FROM audit_logs WHERE event_type='SESSION_EXPIRED' ORDER BY id DESC LIMIT 1;"
   ```
6. Say: *"15 minutes of inactivity ends the session, and 8 hours is the absolute maximum even if the user stays active. Both are checked on the server on every request."*

---

### Fix 3f: Cookie flags *(Member 3, 1 min)*

In DevTools → Cookies, compare the columns:

| Column | OLD `session` | NEW `ironpeak_session` |
|---|---|---|
| HttpOnly | ✓ | ✓ (JavaScript, including XSS, can't read it) |
| SameSite | *(empty)* | **Lax** (not sent on cross-site POSTs, which helps against CSRF) |
| Secure | ✗ | ✗ in our local run (`COOKIE_SECURE=0`); **✓ by default in production** |

Show the production setting: open a **new terminal tab**, start a third copy with Secure switched on:
```bash
cd /Users/s.d./main/Personal/college/IronPeak_Fitness && source venv/bin/activate
export SECRET_KEY=<same-key>
COOKIE_SECURE=1 PORT=5052 python3 app.py
```
Then in Terminal 3 look at its cookie header:
```bash
curl -si http://127.0.0.1:5052/login | grep -i set-cookie
```
→ `Set-Cookie: ironpeak_session=...; Secure; HttpOnly; Path=/; SameSite=Lax`

Stop that third copy with `Ctrl + C` in its tab.

Say: *"Secure means the cookie is only sent over HTTPS. We switch it off only for local http testing; the default is on."*

---

### Fix 4: Authorisation comes from the database, not the cookie *(Member 4, 2–3 min)*

This demo shows why the key in Fix 3a matters, and why the new app no longer trusts the cookie's contents.

**OLD**
1. Make a cookie that says "I am trainer #1". Sign it with the key from the old source code (`ironpeak`) in Terminal 3:
   ```bash
   python3 -c "from flask import Flask; a=Flask('x'); a.secret_key='ironpeak'; print(a.session_interface.get_signing_serializer(a).dumps({'user_id':1,'role':'trainer','name':'Vikas Shetty'}))"
   ```
   Copy the output.
2. In the OLD window, log in as **rahul** (an ordinary member).
3. DevTools → Cookies → double-click the **Value** of `session` → paste the new value → Enter.
4. Go to `http://localhost:5051/trainer`.
5. ❌ **Trainer dashboard as "Vikas Shetty (trainer)"**, with every assigned member's phone number and health notes.
   Say: *"The old code read the user id and role straight from the cookie, so whoever can sign a cookie can be anyone."*

**NEW**
1. Make the same cookie, this time with the new app's real key (we pretend it leaked):
   ```bash
   python3 -c "from flask import Flask; a=Flask('x'); a.secret_key='$SECRET_KEY'; print(a.session_interface.get_signing_serializer(a).dumps({'user_id':1,'role':'trainer','name':'Vikas Shetty'}))"
   ```
2. In the NEW window, log in as **rahul**.
3. DevTools → Cookies → replace the Value of `ironpeak_session` with the new value.
4. Go to `http://127.0.0.1:5050/trainer`.
5. ✅ **Sign-in page.** The cookie's `role` and `user_id` are ignored. It has no valid session id, so it is treated as not logged in.
6. Also show the normal case: log in as rahul again and type `http://127.0.0.1:5050/trainer` → **"Access denied: Insufficient privileges for this role."** (role read from the `users` table), then:
   ```bash
   sqlite3 gym.db "SELECT event_type, details FROM audit_logs WHERE event_type='UNAUTHORIZED_ROLE_ACCESS' ORDER BY id DESC LIMIT 1;"
   ```
7. Show `load_session()` in `app.py`: it looks up the session id, then loads `id, full_name, role` from `users` on **every** request.

---

### Fix 5: TOTP MFA for trainers *(Member 5, 3 min, the live phone demo)*

**OLD**
1. Log in on OLD as **coach.vikas / Trainer@123**.
2. ❌ Straight into the trainer dashboard with all member health notes, protected by **one password** (the same as coach.anjali's).

**NEW: enrolment (first login)**
1. In the NEW window, log in as **coach.vikas / Trainer@123**.
2. Instead of the dashboard: **"Set up two-factor authentication"** with a QR code and a manual key.
3. Show it can't be skipped: type `http://127.0.0.1:5050/trainer` in the address bar → you are sent back to `/mfa`.
4. Open Google Authenticator on the phone → **+** → **Scan a QR code** → scan the screen.
   The phone shows **IronPeak Fitness (Vikas Shetty)** with a 6-digit code that changes every 30 seconds.
5. Type the code → **Confirm and enable**.
6. ✅ Trainer dashboard opens. Show the log:
   ```bash
   sqlite3 gym.db "SELECT event_type, details FROM audit_logs WHERE user_id=1 ORDER BY id DESC LIMIT 4;"
   ```
   → `LOGIN_PASSWORD_OK`, `MFA_ENROLLED`, `LOGIN_SUCCESS`.

**NEW: normal login**
1. Click **Logout** and log in again as coach.vikas.
2. Now only **"Two-factor verification"** appears (no QR). Enter the current code from the phone → dashboard.

**NEW: things that fail**
1. **Reused code:** log out, log in, and type the **same code you just used** (within 30 s) → **"Invalid verification code."** A code can be used only once.
2. **Guessing:** enter `000000` five times → **"Too many invalid codes. Please sign in again."** The half-logged-in session is destroyed.
3. **Members are not affected:** log in as rahul → straight to the dashboard (MFA is required for the trainer role).

Say: *"Trainers are our most powerful role: they read health data of many members. A stolen trainer password alone is now useless without the phone. The code is checked on the server with pyotp and allows ±30 s of clock difference."*

**No phone?** Copy the manual key shown under the QR code and run:
```bash
python3 -c "import pyotp; print(pyotp.TOTP('PASTE_KEY').now())"
```

---

## Part C: Closing *(1 min)*

1. Show the code change:
   ```bash
   git diff --stat day4-before..main
   ```
2. Summary to say (or show the slide):

   | Attack | OLD (v1.0) | NEW (Day 4) |
   |---|---|---|
   | Password storage | MD5, no salt | Argon2id, re-hashed at login |
   | Weak password `abc` / `password1234` | accepted | rejected |
   | 5 wrong passwords, then right one | logged in | locked 15 min |
   | Audit trail of failures | none | every failure logged |
   | Copied cookie after logout | still works | dead |
   | Idle session | never expires | 15 min idle / 8 h max |
   | Forged `role: trainer` cookie | trainer access | ignored |
   | Trainer with password only | full access | needs TOTP code |

3. Run the 2 MCQs (last slides; answers in the speaker notes).

---

## Part D: After the demo

```bash
# stop both apps with Ctrl+C in Terminals 1 and 2, then:
cp /Users/s.d./main/Personal/college/IronPeak_Fitness/gym.db.bak /Users/s.d./main/Personal/college/IronPeak_Fitness/gym.db
cp /Users/s.d./main/Personal/college/G6_IronPeak_Gym_older_version/gym.db.bak /Users/s.d./main/Personal/college/G6_IronPeak_Gym_older_version/gym.db
```
Remove the authenticator entry from the phone.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| NEW app: `RuntimeError: SECRET_KEY ...` | Run `export SECRET_KEY=...` in that terminal before `python3 app.py` |
| NEW app: login form just reloads the login page | `COOKIE_SECURE=0` wasn't exported before starting the app |
| "Too many failed attempts" while rehearsing | `sqlite3 gym.db "DELETE FROM login_failures;"` (NEW folder) |
| MFA page shows no QR (already enrolled) | `sqlite3 gym.db "UPDATE users SET totp_secret=NULL, totp_last_step=NULL WHERE username='coach.vikas';"` |
| "Too many failed attempts" after wrong TOTP codes | Wrong codes count towards the 5-attempt lockout (Day 6 fix): `sqlite3 gym.db "DELETE FROM login_failures;"` |
| TOTP code always "Invalid" | Phone and laptop clocks must be on automatic time |
| "Security verification failed: Invalid or missing CSRF token" | You edited the cookie and then submitted an old form. Reload the page first |
| Cookie edit in DevTools doesn't stick | Make sure you edit the cookie under the right site (`localhost:5051` vs `127.0.0.1:5050`) and press Enter |
| `localhost:5051` doesn't load | Use `http://127.0.0.1:5051` for OLD instead, and open NEW in an Incognito window to keep cookies apart |
| `ModuleNotFoundError: argon2` / `pyotp` | `source venv/bin/activate` then `python3 -m pip install -r requirements.txt` |
