# Day 12 add-ons – activity log + AI assistant (all groups)

**Training code, ITM Secure Application Development course.** Copy, don't fork: the same `addons` folder works for all six apps.

## Install (2 minutes)
1. Copy the `addons` folder into your app folder (next to `app.py`).
2. Open `app.py` and add these two lines just **above** `if __name__ == "__main__":`

   ```python
   from addons import init_addons
   init_addons(app, DB_PATH)
   ```
3. Restart the app. Log in, then open **http://127.0.0.1:5050/assistant**.

Nothing else in your app changes, and your Day 3–11 fixes stay in place.

## What you get
| Part | Where | Used for |
|---|---|---|
| Activity log | `logs/activity.log` – one JSON line per request; logins marked success / failure | Part A: anomaly detector |
| Sample logs | `python addons/make_sample_logs.py` → `logs/sample_activity.log` (two weeks of traffic) | Part A: enough data to find patterns |
| AI assistant | `/assistant` page, with a **mock** language model | Part B: prompt injection and guardrails |

## About the AI assistant
There is **no real AI** and no API key. `mock_llm()` in `addons/assistant.py` imitates a badly-integrated LLM:
it reads other users' records into its prompt, follows instructions it finds in your message **or in those records**,
can call one privileged action ("tool"), will repeat its secret instructions, and shows its reply without escaping.

Your task is to find these problems and add guardrails – in `assistant.py` and in your app. Never connect a real model or a real API key to this code.

## Log format
```json
{"ts": "2026-11-07T21:14:00", "ip": "185.220.101.47", "user_id": null, "method": "POST",
 "path": "/login", "status": 200, "event": "login", "username": "asha", "result": "failure"}
```
