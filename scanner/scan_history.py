# scanner/scan_history.py
# In-memory scan history. Stores the last 20 scan records.
# Resets when the Flask server restarts (no persistence needed for demo).

from datetime import datetime

_history: list = []
_MAX = 20


def add_record(container: str, score: int, risk_level: str, findings: list):
    fail = sum(1 for f in findings if f.get("status") == "FAIL")
    warn = sum(1 for f in findings if f.get("status") == "WARNING")
    _history.insert(0, {
        "container":   container,
        "score":       score,
        "risk_level":  risk_level,
        "fail_count":  fail,
        "warn_count":  warn,
        "time":        datetime.now().strftime("%I:%M %p"),
        "timestamp":   datetime.now().strftime("%d %b %Y, %I:%M %p"),
    })
    if len(_history) > _MAX:
        _history.pop()


def get_history() -> list:
    return _history


def get_last_assessment_time() -> str:
    if _history:
        return _history[0]["timestamp"]
    return None
