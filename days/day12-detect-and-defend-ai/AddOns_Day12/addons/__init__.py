"""
Day 12 add-ons - TRAINING CODE, ITM Secure Application Development course.

Adds two things to your app:
  1. an activity log  (logs/activity.log, one JSON line per request)
  2. an "AI assistant" page at /assistant, backed by a MOCK language model

Install: copy this 'addons' folder into your app folder, then add these two lines
to app.py just ABOVE   if __name__ == "__main__":

    from addons import init_addons
    init_addons(app, DB_PATH)
"""
from .activity_log import init_activity_log
from .assistant import init_assistant


def init_addons(app, db_path):
    init_activity_log(app)
    init_assistant(app, db_path)
