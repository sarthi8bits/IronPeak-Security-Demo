# Running the Day 8 scans yourself in ZAP (Mac)

Two ready-made **ZAP Automation Framework plans**. Load one into the ZAP app and press Run:

| Plan | App | Logs in as | Writes reports to |
|---|---|---|---|
| [ironpeak-hardened.yaml](ironpeak-hardened.yaml) | hardened app on **http://127.0.0.1:5050** | member `rahul` | `days/day08-dast/reports/gui-hardened/` |
| [ironpeak-original.yaml](ironpeak-original.yaml) | original v1.0 on **http://127.0.0.1:5051** | member `rahul` **and** trainer `coach.vikas` | `days/day08-dast/reports/gui-original/` |

Each plan: browser login → spider (logged in) → passive scan → **active scan** (logged in) → HTML + JSON report.
`/logout` is excluded so the scanner never logs itself out.

> Only ever scan **127.0.0.1**.

> **Not yet tested end to end in the ZAP app.** Both plans parse and their users, contexts and jobs are consistent.
> The scripted scans in `../reports/` were produced by `scripts/dast_scan.py`.

---

## 0. Open ZAP the first time

ZAP 2.17.0 is installed at **/Applications/ZAP.app** (official Apple Silicon build, SHA-256 checked).

1. Open **Finder → Applications → ZAP**.
   - If macOS says *"ZAP can't be opened because Apple cannot check it"*: **right-click ZAP → Open → Open**.
     Or go to **System Settings → Privacy & Security**, scroll down and click **Open Anyway**. (ZAP isn't notarised by Apple.)
2. First start asks *"Do you want to persist the ZAP session?"* → choose **No, I do not want to persist this session at this moment** → **Start**.
3. If it offers add-on updates, **Update all** is fine (or skip).

---

## 1. Start the app you want to scan (Terminal)

Every active scan creates accounts, locks users and changes data, so **always start from a fresh database**.
The hardened app uses a throw-away DB file via `IRONPEAK_DB`, so your real `gym.db` is never touched.

**Hardened app → port 5050**
```bash
cd ~/main/Personal/college/IronPeak_Fitness
source venv/bin/activate
export SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export COOKIE_SECURE=0 IRONPEAK_DEMO_DATA=1 IRONPEAK_DB=/tmp/ironpeak-zap.db
rm -f /tmp/ironpeak-zap.db          # fresh DB = the "reset" step
python3 app.py                       # leave running -> http://127.0.0.1:5050
```

**Original app (v1.0) → port 5051** (it always uses `gym.db` next to `app.py`)
```bash
cd ~/main/Personal/college/IronPeak_Fitness
git worktree add ../original-v1 9973483        # once; a clean copy of the first commit
cd ../original-v1
rm -f gym.db                                    # fresh DB = the "reset" step
source ../IronPeak_Fitness/venv/bin/activate
PORT=5051 python3 app.py                        # leave running -> http://127.0.0.1:5051
```

Check it works: open the URL in your browser and log in as `rahul / Rahul@123`, then log out again.

---

## 2. Run a plan in the ZAP app

1. In ZAP's bottom panel, open the **Automation** tab.
   If you don't see it, click the small **+** at the end of the bottom tabs and choose **Automation**.
2. Click **Load Plan…** (folder icon) and pick
   `IronPeak_Fitness/days/day08-dast/zap-plans/ironpeak-hardened.yaml` (or `ironpeak-original.yaml`).
3. *(Optional)* Double-click the **env** row → **Variables** to check `REPORT_DIR`.
   Change it if your repo is in a different place.
4. Click **Run Plan** (▶). Follow progress in the **Output** tab and the job list. The status column turns green as each job finishes.
   - Logged-in check: in **Sites**, the scanner should reach `/member` (and `/trainer` for coach.vikas on the original) with status 200.
5. When all jobs are done, the HTML and JSON reports are in `REPORT_DIR`. Open the `.html` in your browser.
6. **Reset before the next active scan:** stop the app (**Ctrl + C**), delete the DB (`rm -f /tmp/ironpeak-zap.db` or `rm -f gym.db`), start it again.
   In ZAP: **File → New Session** (don't save).

**Same thing from Terminal (no GUI):**
```bash
/Applications/ZAP.app/Contents/MacOS/ZAP.sh -cmd -autorun \
  ~/main/Personal/college/IronPeak_Fitness/days/day08-dast/zap-plans/ironpeak-hardened.yaml
```

---

## 3. Optional: the fully manual way (Manual Explore → Active Scan)

This is how the task describes it, and it's useful to show live.

1. ZAP **Quick Start** tab → **Manual Explore** → URL `http://127.0.0.1:5050` → browser **Chrome** → **Launch Browser**.
2. In that browser: log in as **rahul**. Open *My Plan*, save goals, book a session, open **Account**.
   - For the **trainer** on the hardened app: log in as `coach.vikas`, scan the QR code with your phone, enter the code, then open the trainer page.
3. Back in ZAP → **Sites** tree → expand `http://127.0.0.1:5050` → right-click **logout** → **Exclude from → Scanner** and **Spider**.
4. Right-click `http://127.0.0.1:5050` → **Attack → Active Scan…** → **Start Scan**. Don't click Logout in the browser while it runs.
5. **Report → Generate Report…** → template **Traditional HTML Report**, then again with **Traditional JSON Report**. Choose the folder, then **Generate**.
6. Reset the DB (step 2.6) before the next active scan.

---

## 4. What to expect

| App | Expected main alerts |
|---|---|
| Original v1.0 | **High:** SQL Injection (`POST /login`) · **Medium:** Absence of Anti-CSRF Tokens, CSP Header Not Set, Missing Anti-clickjacking · **Low:** Cookie without SameSite, Server Leaks Version, X-Content-Type-Options Missing |
| Hardened | **No High / Medium / Low**, only informational notices (see `../DAST_REPORT.md`) |

## 5. Troubleshooting

| Problem | Fix |
|---|---|
| macOS won't open ZAP | Right-click → **Open**, or System Settings → Privacy & Security → **Open Anyway** |
| Plan fails at authentication / "browser" | Google Chrome must be installed. To *watch* the login, change `browserId: "chrome-headless"` to `"chrome"` in the plan |
| Hardened app: "Too many failed attempts" after a scan | Expected: the scanner fuzzes the login form and trips the lockout. Reset the DB (step 2.6) |
| "Address already in use" | Another app is on 5050/5051: `lsof -i :5050`, stop it, or use another port and edit the URLs in the plan |
| Reports not where expected | Edit `REPORT_DIR` in the plan's **env → Variables**, or the `vars:` block in the YAML |
