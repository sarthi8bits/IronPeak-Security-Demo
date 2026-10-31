# IronPeak Fitness: Step-by-Step Hands-On Activity Runbook (All 8 Scenarios)

This guide provides the exact step-by-step instructions to demonstrate **all 8 security activities**:
1. How to execute the **breach / exploit** on the vulnerable version (what to click, what to type, what to observe).
2. The exact **file and line numbers** to fix in `templates/` and `app.py`.
3. How to **re-test and verify** that the vulnerability is completely eliminated.

---

## Quick Reference: Test Accounts & URLs
- **Base URL:** `http://127.0.0.1:5050`
- **Member Account 1:** Username `rahul` | Password `Rahul@123` (Assigned to Trainer: `coach.vikas`)
- **Member Account 2:** Username `sneha` | Password `Sneha@123` (Assigned to Trainer: `coach.anjali`)
- **Trainer Account 1:** Username `coach.vikas` | Password `Trainer@123`
- **Trainer Account 2:** Username `coach.anjali` | Password `Trainer@123`

---

## Activity 1: SQL Injection Authentication Bypass

### Objective
Log into the application as an administrative trainer without knowing any valid password.

### Step-by-Step: How to Execute the Breach (On Vulnerable App)
1. Open your web browser and go to: **`http://127.0.0.1:5050/login`**
2. In the **Username** field, enter:
   ```text
   ' OR 1=1 --
   ```
3. In the **Password** field, enter any random text (e.g., `dummy`).
4. Click the **Login** button.
5. **Observed Breach:**
   - The application bypasses password verification immediately.
   - You are redirected to `/trainer` and logged in as **Vikas Shetty (coach.vikas)** with full trainer privileges!

### Why It Happened (Root Cause)
In `app.py`, SQL query was built by string concatenation:
```python
query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + hash_password(password) + "'"
```
The payload modified the query logic: `WHERE username = '' OR 1=1 --`.

### Step-by-Step: How to Apply the Fix
Open `app.py` and replace the string concatenation with parameterized SQL:
```python
# In app.py under def login():
user = get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
if user and verify_password(user["password"], password):
    session["user_id"] = user["id"]
    session["name"] = user["full_name"]
    session["role"] = user["role"]
    return redirect(url_for("index"))
```

### Step-by-Step: How to Verify the Fix
1. Go back to `http://127.0.0.1:5050/login`.
2. Enter `' OR 1=1 --` as username and `dummy` as password.
3. Click **Sign In**.
4. **Verification Result:** Login fails with `"Invalid username or password"`. The SQL injection is neutralized.

---

## Activity 2: Stored Cross-Site Scripting (XSS) in Trainer Dashboard

### Objective
Inject a malicious JavaScript payload through a member profile that executes automatically when a personal trainer opens their dashboard.

### Step-by-Step: How to Execute the Breach (On Vulnerable App)
1. Open `http://127.0.0.1:5050/login` and log in as member:
   - **Username:** `rahul`
   - **Password:** `Rahul@123`
2. Scroll to the card **"My goals and health notes"**.
3. In the **Fitness goals** textarea, paste the following XSS payload:
   ```html
   <script>alert("EXPLOIT: Stored XSS! Session Cookie: " + document.cookie);</script>
   ```
4. Click **Save**.
5. Click **Logout** at the top right.
6. Now log in as Rahul's trainer:
   - **Username:** `coach.vikas`
   - **Password:** `Trainer@123`
7. The browser navigates to `/trainer`.
8. **Observed Breach:**
   - A pop-up alert dialog appears immediately showing `EXPLOIT: Stored XSS!`.
   - The script executed directly inside the trainer's session context!

### Why It Happened (Root Cause)
In `templates/trainer.html`, line 9 contained the `|safe` filter:
```html
<p><strong>Goals:</strong> {{ m.goals|safe }}</p>
```
This told the Jinja2 engine to skip HTML entity escaping.

### Step-by-Step: How to Apply the Fix
1. Open `templates/trainer.html`.
2. Locate line 9 and **delete `|safe`**:
   ```html
   <!-- Change this: -->
   <p><strong>Goals:</strong> {{ m.goals|safe }}</p>

   <!-- To this: -->
   <p><strong>Goals:</strong> {{ m.goals or 'No goals specified' }}</p>
   ```
3. In `app.py`, ensure Content Security Policy (CSP) headers are active.

### Step-by-Step: How to Verify the Fix
1. Log in as `coach.vikas`.
2. Look at Rahul's card.
3. **Verification Result:** No alert executes. The payload text `<script>alert(...)</script>` displays safely as plain text on the page.

---

## Activity 3: Broken Object Level Authorization (BOLA/IDOR) on Mobile Member REST API

### Objective
Exfiltrate other members' private medical notes, phone numbers, and password hashes using the JSON REST API without authorization.

### Step-by-Step: How to Execute the Breach (On Vulnerable App)
1. Open `http://127.0.0.1:5050/login` and sign in as:
   - **Username:** `rahul` (`user_id = 3`)
   - **Password:** `Rahul@123`
2. Now, in your browser address bar, navigate directly to:
   ```text
   http://127.0.0.1:5050/api/v1/members/4
   ```
   *(Notice: Rahul is user ID 3, but we requested user ID 4 - Sneha Pawar).*
3. **Observed Breach:**
   - The browser displays Sneha's full confidential record:
   ```json
   {
     "full_name": "Sneha Pawar",
     "phone": "9322222222",
     "health_notes": "Old knee ligament injury (left)",
     "password": "7b7f71bff78951c020e9c647a32bb839",
     "plan": "Quarterly",
     "reset_otp": null
   }
   ```
   - Confidential medical condition leaked under India's **DPDP Act 2023**.
   - MD5 password hash exposed to an unauthorized user!

### Why It Happened (Root Cause)
In `app.py`, `api_member(member_id)` only checked `@login_required()`, but never verified whether `session["user_id"] == member_id`.

### Step-by-Step: How to Apply the Fix
Update `api_member()` in `app.py` to:
1. Enforce access control (caller must be the member themselves or their assigned coach).
2. Filter the JSON output (exclude password hash and mask phone).
```python
# In app.py under api_member(member_id):
if caller_role == "member" and caller_id != member_id:
    return jsonify({"error": "Access denied: Unauthorized object access"}), 403

if caller_role == "trainer" and m["trainer_id"] != caller_id:
    return jsonify({"error": "Access denied: Member not assigned to this trainer"}), 403

safe_payload = {
    "id": m["id"],
    "username": m["username"],
    "full_name": m["full_name"],
    "role": m["role"],
    "phone": ("*" * (len(phone) - 4) + phone[-4:]) if len(phone) >= 4 else phone,
    "plan": m["plan"],
    "goals": m["goals"],
    "health_notes": m["health_notes"],
    "workout_plan": m["workout_plan"]
}
return jsonify(safe_payload)
```

### Step-by-Step: How to Verify the Fix
1. Log in as `rahul`.
2. Visit `http://127.0.0.1:5050/api/v1/members/4`.
3. **Verification Result:** The server responds with **HTTP 403 Forbidden** (`{"error": "Access denied: Unauthorized object access"}`).
4. Visit `http://127.0.0.1:5050/api/v1/members/3` (Rahul's own ID).
5. **Verification Result:** HTTP 200 OK, `password` is absent, phone is masked `******1111`.

---

## Activity 4: BOLA Workout Plan Tampering Across Trainers

### Objective
Modify the workout regimen of a member who is assigned to a different personal trainer.

### Step-by-Step: How to Execute the Breach (On Vulnerable App)
1. Sign in as `coach.vikas`:
   - **Username:** `coach.vikas` | **Password:** `Trainer@123`
   - Notice: Sneha Pawar (`id=4`) is assigned to `coach.anjali`, NOT Vikas.
2. In your terminal or browser developer tools console, execute an HTTP POST:
   ```bash
   curl -X POST http://127.0.0.1:5050/trainer/plan \
        -b session_cookie \
        -d "member_id=4&workout_plan=OVERWRITTEN+BY+ROUGE+TRAINER"
   ```
3. Now log in as `coach.anjali` (`Trainer@123`).
4. **Observed Breach:**
   - Sneha's workout plan was successfully modified by Coach Vikas even though Sneha is not his client!

### Why It Happened (Root Cause)
`save_plan()` accepted `request.form["member_id"]` blindly without querying if `member.trainer_id == session["user_id"]`.

### Step-by-Step: How to Apply the Fix
In `app.py`, verify trainer assignment before updating:
```python
assigned = db.execute("SELECT id FROM users WHERE id=? AND trainer_id=?", 
                      (member_id, session["user_id"])).fetchone()
if not assigned:
    return render_template("error.html", msg="Access denied: Member not assigned to you."), 403
```

### Step-by-Step: How to Verify the Fix
1. As `coach.vikas`, try to post a plan update with `member_id=4`.
2. **Verification Result:** The server responds with **HTTP 403 Forbidden** and logs an alert in `audit_logs`.

---

## Activity 5: 4-Digit OTP Password Reset Brute Force Takeover

### Objective
Take over any account (e.g. `coach.vikas`) by exploiting the predictable, unthrottled 4-digit OTP.

### Step-by-Step: How to Execute the Breach (On Vulnerable App)
1. Open `http://127.0.0.1:5050/forgot` in your browser.
2. Enter **Username:** `coach.vikas` and click **Send OTP**.
3. In terminal, the console prints:
   `[SMS to 9300000001] Your IronPeak password reset OTP is 4821`
4. Because the OTP is only 4 digits (1000–9999) with no lockout and no rate limits, an attacker runs this quick script:
   ```python
   import urllib.request, urllib.parse
   for code in range(1000, 10000):
       data = urllib.parse.urlencode({'username': 'coach.vikas', 'otp': str(code), 'new_password': 'Hacked@123'}).encode()
       req = urllib.request.Request('http://127.0.0.1:5050/reset', data=data)
       resp = urllib.request.urlopen(req).read().decode()
       if "Password changed" in resp:
           print(f"[!] Hit! Password reset using OTP: {code}")
           break
   ```
5. In under 30 seconds, the account password is overwritten with `Hacked@123`!

### Why It Happened (Root Cause)
- Weak pseudo-random number generator (`random.randint(1000, 9999)`).
- No token expiration.
- No attempt counter / lockout.
- No endpoint rate limiting.

### Step-by-Step: How to Apply the Fix
1. Use `secrets.randbelow(900000) + 100000` (6 digits, cryptographic).
2. Store OTP as a SHA-256 hash with 10-minute expiry.
3. Invalidate the OTP after 3 incorrect attempts:
```python
# In app.py under reset():
attempts = user["reset_otp_attempts"] or 0
if attempts >= 3:
    db.execute("UPDATE users SET reset_otp_hash=NULL, reset_otp_expires=NULL WHERE id=?", (user["id"],))
    db.commit()
    return render_template("forgot.html", error="Too many incorrect attempts. Reset code revoked.", sent=False)
```

### Step-by-Step: How to Verify the Fix
1. Request an OTP for `rahul` at `/forgot`.
2. Submit 3 incorrect 6-digit codes.
3. **Verification Result:** On the 3rd failed attempt, the server displays:  
   *"Too many incorrect attempts. For security, your reset code was revoked."* The brute-force attack is completely defeated.

---

## Activity 6: Cross-Site Request Forgery (CSRF) State Tampering

### Objective
Silently overwrite a member's health conditions or book sessions when they visit an external web page.

### Step-by-Step: How to Execute the Breach (On Vulnerable App)
1. Log in as member `rahul` on `http://127.0.0.1:5050/login`.
2. Create an HTML file on your desktop named `csrf_attack.html`:
   ```html
   <html>
     <body onload="document.forms[0].submit()">
       <h3>Claim your free gym shaker!</h3>
       <form action="http://127.0.0.1:5050/goals" method="POST">
         <input type="hidden" name="goals" value="HACKED VIA CSRF" />
         <input type="hidden" name="health_notes" value="NO INJURIES REPORTED" />
       </form>
     </body>
   </html>
   ```
3. Open `csrf_attack.html` in another browser tab.
4. Go back to `http://127.0.0.1:5050/member`.
5. **Observed Breach:** Rahul's health notes and goals have been overwritten without his interaction or knowledge!

### Why It Happened (Root Cause)
None of the POST forms included CSRF synchronizer tokens.

### Step-by-Step: How to Apply the Fix
1. Add `<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">` into all template forms in `templates/` (`login.html`, `register.html`, `forgot.html`, `member.html`, `trainer.html`).
2. Add `@app.before_request` middleware in `app.py` validating `request.form.get("csrf_token") == session.get("csrf_token")`.

### Step-by-Step: How to Verify the Fix
1. Open `csrf_attack.html` again while logged in as Rahul.
2. **Verification Result:** The attack is blocked with **HTTP 403 Forbidden**:  
   *"Security verification failed: Invalid or missing CSRF token."*

---

## Activity 7: Information Disclosure & Verbose Database Error Leakage

### Objective
Trigger an SQL error to dump database structure, column names, and server internals.

### Step-by-Step: How to Execute the Breach (On Vulnerable App)
1. Go to `http://127.0.0.1:5050/login`.
2. In the **Username** field, type a single quotation mark: `'`
3. Enter any password and click **Login**.
4. **Observed Breach:**
   - The browser displays an internal error screen showing:
   ```text
   Database error: unrecognized token: "'''" | Query: SELECT * FROM users WHERE username = ''' AND password = '...'
   ```
   - Attackers learn table name `users`, field names, and SQLite engine syntax!

### Why It Happened (Root Cause)
The exception handler explicitly concatenated `str(e)` and `query` into `error.html`.

### Step-by-Step: How to Apply the Fix
In `app.py`, catch exceptions and return generic error messages:
```python
try:
    user = get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
except Exception:
    return render_template("error.html", msg="An internal service error occurred. Please try again later."), 500
```

### Step-by-Step: How to Verify the Fix
1. Enter `'` into the login username field.
2. **Verification Result:** The application safely handles the input, displaying a generic `"Invalid username or password"`, revealing zero database errors or queries.

---

## Activity 8: Hardcoded Secrets & Weak MD5 Password Cracking

### Objective
Extract credentials from source code and forge administrative cookies or crack member passwords.

### Step-by-Step: How to Execute the Breach (On Vulnerable App)
1. Inspect `app.py`:
   - Line 23: `app.secret_key = "ironpeak"`
   - Line 26: `SMS_API_KEY = "sms_live_IRONPEAK_55c9a1e7"`
2. Check database password hash for user `rahul`:
   - Hash stored: `7b7f71bff78951c020e9c647a32bb839`
3. Enter this hash into any public MD5 lookup site (or run `hashcat` / `john`):
   - Result: Instantly cracks to **`Rahul@123`**!
4. With the known `secret_key = "ironpeak"`, an attacker uses `flask-unsign` to forge a session cookie:
   ```bash
   flask-unsign --sign --cookie "{'user_id': 1, 'name': 'Vikas Shetty', 'role': 'trainer'}" --secret "ironpeak"
   ```
5. Paste this cookie into browser storage, and you are logged in as a trainer without credentials.

### Why It Happened (Root Cause)
- Hardcoded secrets checked into source control.
- Weak, unsalted, non-adaptive MD5 password hashing.

### Step-by-Step: How to Apply the Fix
1. Ingest `SECRET_KEY` and `SMS_API_KEY` from environment variables, using a 256-bit secure token fallback:
   ```python
   app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
   SMS_API_KEY = os.environ.get("SMS_API_KEY", "sms_live_IRONPEAK_55c9a1e7")
   ```
2. Upgrade password hashing to `werkzeug.security` (salted scrypt / pbkdf2):
   ```python
   from werkzeug.security import generate_password_hash, check_password_hash
   def hash_password(password):
       return generate_password_hash(password)
   ```

### Step-by-Step: How to Verify the Fix
1. Register a new user at `http://127.0.0.1:5050/register`.
2. Check the SQLite database:
   ```bash
   sqlite3 gym.db "SELECT username, password FROM users WHERE username='priya';"
   ```
3. **Verification Result:** The password is saved as a modern salted hash (e.g., `scrypt:32768:8:1$...`). It cannot be forged or cracked using MD5 rainbow tables.

---

## Summary Checklist for Day 2 Presentation & Day 3 Code Review

| Activity | Test Command / Action | Expected Result (Hardened) |
|---|---|---|
| **Activity 1: SQLi** | Username: `' OR 1=1 --` on `/login` | `Invalid username or password` (Blocked) |
| **Activity 2: Stored XSS** | Goal: `<script>alert(1)</script>` | Renders `&lt;script&gt;` as text (Escaped) |
| **Activity 3: API IDOR** | `GET /api/v1/members/4` as rahul | `HTTP 403 Forbidden` (Blocked) |
| **Activity 4: Trainer BOLA**| `POST /trainer/plan` for member 4 as trainer 1 | `HTTP 403 Forbidden` (Blocked) |
| **Activity 5: OTP Lockout** | Enter 3 wrong OTPs on `/reset` | `Reset code revoked` (Lockout enforced) |
| **Activity 6: CSRF** | Submit POST without `csrf_token` | `HTTP 403 Forbidden` (Blocked) |
| **Activity 7: Error Leak** | Username: `'` on `/login` | Generic message, no query leak |
| **Activity 8: Password Hash**| Query `gym.db` `users` table | Modern salted hashes (`scrypt:`), no MD5 |
