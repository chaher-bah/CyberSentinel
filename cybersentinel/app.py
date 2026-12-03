"""Local target application and read-only event APIs."""
import ipaddress
import math
import time
from pathlib import Path

from flask import Flask, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

from .detection import BLOCK_SECONDS, THRESHOLD, WINDOW_SECONDS, evaluate_failures
from .response import block_expiry
from .storage import connect, initialize, recent_events, record

LAB_USERNAME = "student"
LAB_PASSWORD = "PythonLab2026!"  # Public demonstration credential; never a real account.


def create_app(database=None, mode="protect", clock=time.time):
    if mode not in ("monitor", "protect"):
        raise ValueError("mode must be monitor or protect")
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 4096
    database = Path(database or Path(__file__).resolve().parents[1] / "data" / "events.sqlite3")
    initialize(database)
    password_hash = generate_password_hash(LAB_PASSWORD)

    @app.before_request
    def local_lab_only():
        # Do not trust X-Forwarded-For or user-provided identity headers.
        try:
            local = ipaddress.ip_address(request.remote_addr or "").is_loopback
        except ValueError:
            local = False
        if not local:
            return jsonify(error="This laboratory accepts loopback clients only."), 403
        if request.method == "POST" and request.headers.get("Origin"):
            # Browser cross-origin calls are unnecessary for the CLI laboratory.
            return jsonify(error="Use the local Python client for this laboratory."), 403

    @app.get("/")
    def index():
        return jsonify(project="CyberSentinel", milestone=1, mode=mode, detector="rule",
                       endpoints=["POST /login", "GET /api/events", "GET /api/status"])

    @app.post("/login")
    def login():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify(error="Send a JSON object with username and password."), 400
        username, password = data.get("username"), data.get("password")
        if not isinstance(username, str) or not isinstance(password, str) or not 1 <= len(username) <= 64 or len(password) > 256:
            return jsonify(error="Invalid username or password format."), 400
        now, source = clock(), request.remote_addr
        # Serialize check + event + response so concurrent attempts cannot bypass the threshold.
        with connect(database) as db:
            db.execute("BEGIN IMMEDIATE")
            expiry = block_expiry(db, source)
            if mode == "protect" and expiry > now:
                record(db, now, "request_blocked", source, username, blocked_until=expiry)
                return jsonify(error="Temporarily blocked", blocked_until=expiry), 429, {
                    "Retry-After": str(math.ceil(expiry - now))
                }
            password_ok = check_password_hash(password_hash, password)
            valid = username == LAB_USERNAME and password_ok
            record(db, now, "login_success" if valid else "login_failure", source, username)
            if not valid:
                evaluate_failures(db, source, now, mode)
                return jsonify(error="Invalid credentials"), 401
            return jsonify(message="Laboratory authentication successful", username=username)

    @app.get("/api/events")
    def events():
        with connect(database) as db:
            return jsonify(events=recent_events(db))

    @app.get("/api/status")
    def status():
        now = clock()
        with connect(database) as db:
            counts = {row[0]: row[1] for row in db.execute("SELECT kind,COUNT(*) FROM events GROUP BY kind")}
            blocks = [dict(row) for row in db.execute("SELECT * FROM blocks WHERE blocked_until>?", (now,))]
        return jsonify(project="CyberSentinel", mode=mode, detector="rule", counts=counts,
                       active_blocks=blocks if mode == "protect" else [],
                       policy=dict(threshold=THRESHOLD, window_seconds=WINDOW_SECONDS, block_seconds=BLOCK_SECONDS))

    return app
