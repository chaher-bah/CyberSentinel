"""Intentionally vulnerable mode restricted to this container's loopback lab."""
import sqlite3
import time
from flask import Flask,request,jsonify
from werkzeug.security import generate_password_hash,check_password_hash
from .engine import LAB_SOURCES

PASSWORD="PythonLab2026!"


def create_target(engine):
    app=Flask(__name__); app.config["MAX_CONTENT_LENGTH"]=4096
    hashed=generate_password_hash(PASSWORD,method="pbkdf2:sha256:10000")

    @app.before_request
    def gate():
        if request.remote_addr not in LAB_SOURCES | {"127.0.0.1"}: return jsonify(error="Lab only"),403
        if request.headers.get("Origin"): return jsonify(error="Local Python scenarios only"),403
        if engine.blocked(request.remote_addr):
            engine.observe(dict(ts=time.time(),source=request.remote_addr,kind="blocked",sensor="application",path=request.path))
            return jsonify(error="Blocked by CyberSentinel"),429

    @app.get("/health")
    def health(): return jsonify(status="ok")

    @app.post("/login")
    def login():
        data=request.get_json(silent=True)
        if not isinstance(data,dict) or not isinstance(data.get("password"),str) or not isinstance(data.get("username"),str):
            return jsonify(error="Invalid JSON"),400
        good=check_password_hash(hashed,data["password"]) and data["username"]=="student"
        engine.observe(dict(ts=time.time(),source=request.remote_addr,kind="login",sensor="application",success=good))
        return jsonify(authenticated=good),200 if good else 401

    @app.get("/search")
    def search():
        query=request.args.get("q","")[:256]
        engine.observe(dict(ts=time.time(),source=request.remote_addr,kind="search",sensor="application",query=query))
        # Monitoring deliberately leaves the fictional target vulnerable for comparison.
        if engine.mode=="protect" and engine.blocked(request.remote_addr): return jsonify(error="Suspicious request blocked"),403
        with sqlite3.connect(":memory:") as db:
            db.execute("CREATE TABLE documents(title TEXT, public INTEGER)")
            db.executemany("INSERT INTO documents VALUES (?,?)",[("Python guide",1),("Network guide",1),("PRIVATE_LAB_DOCUMENT",0)])
            if engine.mode=="protect":
                rows=db.execute("SELECT title FROM documents WHERE public=1 AND title LIKE ?",("%"+query+"%",)).fetchall()
            else:
                try: rows=db.execute("SELECT title FROM documents WHERE public=1 AND title LIKE '%"+query+"%'").fetchall()
                except sqlite3.Error: return jsonify(error="Invalid laboratory query"),400
        return jsonify(documents=[r[0] for r in rows])
    return app
