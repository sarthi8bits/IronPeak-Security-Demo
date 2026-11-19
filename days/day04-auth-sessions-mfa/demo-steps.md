# Day 4: How to Test and Demo the Auth, Session and MFA Fixes

Every command here was run against the app before this file was written.
Commands are for macOS/Linux (zsh/bash). Run everything from the project folder:

```bash
cd ~/main/Personal/college/IronPeak_Fitness
```

---

## 0. One-time setup (do this before class)

### 0.1 Install the new dependencies
```bash
source venv/bin/activate
python3 -m pip install -r requirements.txt     # adds argon2-cffi, pyotp, qrcode
```

### 0.2 Back up the database
The demo writes to `gym.db` (lockouts, sessions, MFA secrets). Back it up first so you can reset it:
```bash
cp gym.db gym.db.bak
```
To reset after a rehearsal: `cp gym.db.bak gym.db`.

### 0.3 Create ONE secret key and reuse it
Generate it once and copy the printed value:
```bash
python3 -c 'import secrets; print(secrets.token_hex(32))'
```
In **every** terminal you open for the demo, run:
```bash
source venv/bin/activate
export SECRET_KEY=<paste-the-value-here>
export COOKIE_SECURE=0          # we use plain http on 127.0.0.1
```
> Use the same value everywhere. The forged-cookie demo (step 5.5) needs it, and a new key at every start logs everyone out.

### 0.4 Make the "before" version runnable next to the "after" version
```bash
git worktree add ../IronPeak_before day4-before
```
This puts the Day 3 code in `../IronPeak_before` with its own copy of `gym.db`. Your real folder is not touched.

### 0.5 Install an authenticator app on one phone
Google Authenticator, Microsoft Authenticator or Authy. (No phone? See step 6.4.)

---

## 1. Start both apps (3 terminals)

**Terminal A: AFTER (fixed app), port 5050**
```bash
python3 app.py
```

**Terminal B: BEFORE (Day 3 app), port 5051**
```bash
cd ../IronPeak_before
PORT=5051 python3 app.py
```

**Terminal C: for curl / sqlite commands.** Do the 0.3 exports here too.

| | URL | Session cookie name |
|---|---|---|
| BEFORE | http://127.0.0.1:5051 | `session` |
| AFTER | http://127.0.0.1:5050 | `ironpeak_session` |

**Show first (Fix 3: secret key):** in a new terminal *without* the export, run `python3 app.py`. It refuses to start:
```
RuntimeError: SECRET_KEY environment variable is missing or shorter than 32 characters.
```

---

## 2. Fastest proof: re-run all Day 3 attacks (1 minute)

```bash
python3 scripts/day4_proofs.py ../IronPeak_before      # BEFORE -> "1/11 attacks blocked"
python3 scripts/day4_proofs.py                         # AFTER  -> "11/11 attacks blocked"
```
The script copies the app into a temp folder for each attack, so `gym.db` is never changed.
Put the two outputs side by side on screen. This is the "Re-running the Day 3 proofs" slide.

---

## 3. Fix 1: Passwords (Argon2id, rehash on login, length + blocklist)

### 3.1 Legacy hashes become Argon2id on the next login
In Terminal C, look at the stored hashes:
```bash
sqlite3 gym.db "SELECT username, substr(password,1,25) FROM users;"
```
Users who have not logged in since the fix still show `scrypt:32768:8:1$...`.

Log in as **sneha / Sneha@123** at http://127.0.0.1:5050, then run the query again:
```
sneha|$argon2id$v=19$m=65536,t=3
```
Show the audit entry:
```bash
sqlite3 gym.db "SELECT event_type, details FROM audit_logs WHERE event_type='PASSWORD_REHASHED' ORDER BY id DESC LIMIT 3;"
```
**Say:** "We never store the password, so the only time we can create the Argon2id hash is when the user types it, which is at login."

### 3.2 Password policy at registration
Go to http://127.0.0.1:5050/register and try:

| Password | Result |
|---|---|
| `Short@1` | "at least 12 characters" |
| `password1234` | "too common or easy to guess" (blocklist) |
| `ironpeak@gym2026` | "too common" (contains a banned word) |
| `priya.sharma99` with username `priya.sharma` | "must not contain your username" |
| `Blue-Lantern-Rowing-42` | accepted |

On the BEFORE app (port 5051), `password1234` is accepted.

---

## 4. Fix 2: Login (generic error, lockout, logging)

### 4.1 Generic message
At http://127.0.0.1:5050/login:
- `rahul` + wrong password → **Invalid username or password**
- `nobody` + wrong password → **Invalid username or password** (identical)

### 4.2 Lockout after 5 failures
1. Enter `tejas` with a wrong password **5 times**.
2. Now enter the **correct** password `Tejas@123`:
   → **"Too many failed attempts. Please wait 15 minutes and try again."**
3. Do the same on the BEFORE app (5051): the correct password still logs in. No lockout.

### 4.3 Every failure is logged
```bash
sqlite3 -header -column gym.db "SELECT timestamp, event_type, details, ip_address FROM audit_logs ORDER BY id DESC LIMIT 8;"
```
You will see `LOGIN_FAILED` ×5, then `LOGIN_THROTTLED`.

**Unlock tejas afterwards:**
```bash
sqlite3 gym.db "DELETE FROM login_failures;"
```

---

## 5. Fix 3 + Fix 4: Sessions and Authorisation

Paste this helper into Terminal C once. It reads the CSRF token from a page:
```bash
tok(){ curl -s -c $J -b $J $1 | grep -o 'csrf_token" value="[a-f0-9]*' | head -1 | cut -d'"' -f3; }
```

### 5.1 Cookie replay after logout (proper logout)
**AFTER (5050):**
```bash
B=http://127.0.0.1:5050; J=/tmp/jar.txt; rm -f $J
T=$(tok $B/login)
curl -s -c $J -b $J -o /dev/null -d "username=rahul&password=Rahul@123&csrf_token=$T" $B/login
cp $J /tmp/stolen.txt                                   # attacker copies the cookie
curl -s -b $J -o /dev/null -w "logged in: %{http_code}\n" $B/member          # 200
T=$(tok $B/member)
curl -s -c $J -b $J -o /dev/null -d "csrf_token=$T" $B/logout                # user logs out
curl -s -b /tmp/stolen.txt -o /dev/null -w "replay: %{http_code} %{redirect_url}\n" $B/member
```
→ `replay: 302 http://127.0.0.1:5050/login`, so the stolen cookie is dead.

**BEFORE (5051):** same steps, but logout was a GET:
```bash
B=http://127.0.0.1:5051; J=/tmp/jar_old.txt; rm -f $J
T=$(tok $B/login)
curl -s -c $J -b $J -o /dev/null -d "username=rahul&password=Rahul@123&csrf_token=$T" $B/login
cp $J /tmp/stolen_old.txt
curl -s -c $J -b $J -o /dev/null $B/logout
curl -s -b /tmp/stolen_old.txt -o /dev/null -w "replay: %{http_code}\n" $B/member
```
→ `replay: 200`, so the attacker is still logged in after logout.

*Browser version:* DevTools → Application → Cookies → copy the cookie value, click Logout, paste the value back, refresh.

### 5.2 Idle timeout (15 minutes)
Rather than waiting 15 minutes, move the session's "last seen" time back:
```bash
B=http://127.0.0.1:5050; J=/tmp/jar.txt; rm -f $J
T=$(tok $B/login)
curl -s -c $J -b $J -o /dev/null -d "username=rahul&password=Rahul@123&csrf_token=$T" $B/login
sqlite3 gym.db "UPDATE sessions SET last_seen = last_seen - 16*60;"
curl -s -b $J -o /dev/null -w "after 16 min idle: %{http_code} %{redirect_url}\n" $B/member
```
→ `302 .../login`, and a `SESSION_EXPIRED` row appears in `audit_logs`.
(In the browser: log in, run the `UPDATE`, refresh the page, and you are back on the login screen.)

### 5.3 Server-side sessions and a new id at every login
Log in as rahul in the browser, then run:
```bash
sqlite3 -header -column gym.db "SELECT substr(sid_hash,1,16) AS sid, user_id, mfa_ok, datetime(created,'unixepoch') AS created FROM sessions;"
```
Log out: the row is **deleted**. Log in again and re-run the query: a new row with a **different** id appears.
The cookie only holds this random id, and the server stores only its SHA-256 hash.

### 5.4 Cookie flags
```bash
curl -si http://127.0.0.1:5051/login | grep -i set-cookie     # BEFORE: HttpOnly; SameSite=Lax  (no Secure)
```
For the production setting, start a third copy **without** `COOKIE_SECURE=0`:
```bash
COOKIE_SECURE=1 PORT=5052 python3 app.py      # in another terminal
curl -si http://127.0.0.1:5052/login | grep -i set-cookie
# Set-Cookie: ironpeak_session=...; Secure; HttpOnly; Path=/; SameSite=Lax
```
(You can't log in on 5052 over http because the browser won't send a Secure cookie back. That is the point: in production the cookie only travels over HTTPS.)

### 5.5 Fix 4: Forged cookie with `role: trainer`
Sign a cookie with the **same SECRET_KEY** (simulating a leaked key) claiming to be trainer #1:
```bash
FORGED=$(python3 -c "from flask import Flask; a=Flask('x'); a.secret_key='$SECRET_KEY'; print(a.session_interface.get_signing_serializer(a).dumps({'user_id':1,'role':'trainer','name':'Vikas Shetty'}))")

curl -s -b "session=$FORGED"          -o /dev/null -w "BEFORE: %{http_code}\n" http://127.0.0.1:5051/trainer
curl -s -b "ironpeak_session=$FORGED" -o /dev/null -w "AFTER:  %{http_code} %{redirect_url}\n" http://127.0.0.1:5050/trainer
```
→ `BEFORE: 200` (trainer dashboard with every member's health notes)
→ `AFTER: 302 .../login`. The cookie has no valid session id, and role/user_id inside the cookie are ignored.

**Say:** "Now the server only trusts the session id. `load_session()` reads the user's id, name and role from the `users` table on every request."

---

## 6. Fix 5: TOTP MFA for trainers (live demo)

### 6.1 Enrolment with QR
1. Go to http://127.0.0.1:5050/login and log in as **coach.vikas / Trainer@123**.
2. Instead of the dashboard you get **"Set up two-factor authentication"** with a QR code.
3. Try opening http://127.0.0.1:5050/trainer directly. You are sent back to `/mfa`.
4. Scan the QR code with the phone app ("IronPeak Fitness").
5. Type the 6-digit code and click **Confirm and enable**. You land on the trainer dashboard.

### 6.2 Normal login
Log out, then log in again as coach.vikas. Now only **"Two-factor verification"** is shown (no QR). Enter the current code.

### 6.3 Attacks that fail
- **Replay:** log out, log in, and type the **same code you just used** (within 30 s) → "Invalid verification code".
- **Brute force:** enter a wrong code 5 times → "Too many invalid codes. Please sign in again." (session destroyed).
- **Mobile API without TOTP:**
  ```bash
  curl -s -X POST -H 'Content-Type: application/json' \
       -d '{"username":"coach.vikas","password":"Trainer@123"}' http://127.0.0.1:5050/api/v1/login
  # {"ok": false, "error": "invalid credentials"}
  ```
  Add `"totp":"123456"` (the current code) to log in successfully.
- Members (rahul) are not asked for a code.

Audit trail:
```bash
sqlite3 gym.db "SELECT event_type, details FROM audit_logs WHERE event_type LIKE 'MFA%' OR event_type LIKE 'LOGIN%' ORDER BY id DESC LIMIT 8;"
```

### 6.4 No phone? Generate the code on the laptop
The enrolment page shows a manual key under the QR code. Use it like this:
```bash
python3 -c "import pyotp; print(pyotp.TOTP('PASTE_THE_KEY').now())"
```
After enrolment, read the key from the database:
```bash
python3 -c "import pyotp,sqlite3; s=sqlite3.connect('gym.db').execute(\"select totp_secret from users where username='coach.vikas'\").fetchone()[0]; print(pyotp.TOTP(s).now())"
```

### 6.5 Reset a trainer's MFA (to repeat the enrolment demo)
```bash
sqlite3 gym.db "UPDATE users SET totp_secret=NULL, totp_last_step=NULL WHERE username='coach.vikas';"
```

---

## 7. Show the code diff (before vs after)

```bash
git log --oneline -3
git diff --stat day4-before..main
git diff day4-before..main -- app.py            # full code change
git diff day4-before..main -- templates/        # logout POST form, mfa.html
```
Functions to scroll to in `app.py`: `hash_password` / `verify_password` / `password_policy_error` (Fix 1),
`authenticate` / `login_blocked` (Fix 2), `start_session` / `end_session` / `logout` (Fix 3),
`load_session` (Fix 4), `mfa` / `verify_totp` (Fix 5).

> The `day4-before` tag exists only on your laptop. To show it on GitHub too: `git push origin day4-before`.

---

## 8. Suggested 12-minute running order

| Time | Who | What to show |
|---|---|---|
| 0:00 | Member 1 | Slides 1–2, then **step 2** (proof script before/after) |
| 1:30 | Member 1 | **Fix 1**: step 3.1 (hash → argon2id), step 3.2 (`password1234` rejected) |
| 3:30 | Member 2 | **Fix 2**: step 4.2 (lockout) + 4.3 (audit log) |
| 5:30 | Member 3 | **Fix 3**: SECRET_KEY refusal (step 1), 5.1 (cookie replay), 5.2 (idle timeout) |
| 7:30 | Member 4 | **Fix 4**: step 5.5 (forged trainer cookie: 200 vs 302) |
| 9:00 | Member 5 | **Fix 5**: step 6.1–6.3 live on a phone |
| 11:00 | All | Step 7 (git diff), then the 2 MCQs (answers are in the speaker notes) |

---

## 9. Clean up after the demo

```bash
cp gym.db.bak gym.db                    # restore the database
git worktree remove ../IronPeak_before  # remove the "before" copy
rm -f /tmp/jar*.txt /tmp/stolen*.txt
```

## Troubleshooting

| Problem | Fix |
|---|---|
| `RuntimeError: SECRET_KEY ...` | Run the `export SECRET_KEY=...` from step 0.3 in that terminal |
| Login seems to do nothing / always back to login page | `export COOKIE_SECURE=0` was missing when the app started |
| `ModuleNotFoundError: argon2` / `pyotp` | `source venv/bin/activate` then `python3 -m pip install -r requirements.txt` |
| "Too many failed attempts" during rehearsal | `sqlite3 gym.db "DELETE FROM login_failures;"` |
| TOTP code always invalid | Check the laptop and phone clocks (auto time on); the code changes every 30 s |
| Port already in use | `PORT=5055 python3 app.py` |
