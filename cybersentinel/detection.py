"""Milestone 1 baseline: five failed logins in a rolling 60-second window.

This is a deterministic rule, not machine learning. It will remain a baseline
when the Decision Tree and Random Forest models are introduced.
"""
from .storage import record
from .response import block_expiry, temporarily_block

THRESHOLD = 5
WINDOW_SECONDS = 60
BLOCK_SECONDS = 30


def evaluate_failures(db, source_ip, now, mode):
    # After a block expires, require fresh failures instead of reblocking on old evidence.
    since = max(now - WINDOW_SECONDS, block_expiry(db, source_ip))
    failures = db.execute(
        "SELECT COUNT(*) FROM events WHERE source_ip=? AND kind='login_failure' AND timestamp>=?",
        (source_ip, since),
    ).fetchone()[0]
    if failures < THRESHOLD:
        return

    last_alert = db.execute(
        "SELECT MAX(timestamp) FROM events WHERE source_ip=? AND kind='alert'",
        (source_ip,),
    ).fetchone()[0]
    if last_alert is None or now - last_alert >= WINDOW_SECONDS:
        record(db, now, "alert", source_ip, detector="rule", rule="repeated_login_failures",
               failure_count=failures, window_seconds=WINDOW_SECONDS, mode=mode)

    if mode == "protect":
        temporarily_block(db, source_ip, now, BLOCK_SECONDS, "repeated_login_failures")
