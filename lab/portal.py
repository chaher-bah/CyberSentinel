"""Single-user, local university library. Only the proxy can reach this server."""
import secrets
import time
from flask import Flask, abort, render_template, request, session
from werkzeug.security import generate_password_hash, check_password_hash

BOOKS = [
    ("Réseaux", "Comprendre TCP", "La connexion commence par trois messages, SYN, SYN-ACK et ACK. Suricata observe le premier pour compter les connexions."),
    ("Python", "Développer avec Flask", "Une route associe une adresse à une fonction Python. Flask reçoit la requête et renvoie la page générée avec Jinja."),
    ("Sécurité", "Protéger une base SQL", "Une requête paramétrée sépare les instructions SQL des valeurs saisies. Le portail utilise une recherche en mémoire."),
    ("IA", "Lire une matrice de confusion", "Un faux positif est un événement normal classé comme suspect. Un faux négatif est une attaque passée inaperçue."),
    ("Projet", "Préparer la soutenance", "Présentez une visite normale, puis comparez les résultats enregistrés avec et sans protection. Expliquez les limites des données synthétiques."),
    ("Accès réservé", "Notes du jury", "Document privé fictif.")
]
SOURCE = "127.0.0.7"


def create_portal(engine):
    app = Flask(__name__)
    app.config.update(SECRET_KEY=secrets.token_hex(32), SESSION_COOKIE_NAME="campusdocs",
                      SESSION_COOKIE_SAMESITE="Strict", MAX_CONTENT_LENGTH=4096)
    password = generate_password_hash("Campus20!")

    @app.after_request
    def headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"
        return response

    @app.route("/", methods=["GET", "POST"])
    def home():
        if request.host not in ("127.0.0.1:8502", "localhost:8502"):
            abort(400)
        token = session.setdefault("token", secrets.token_hex(24))
        def page(message="", status=200, query="", book=None):
            books = [(i, name, title) for i, (name, title, _) in enumerate(BOOKS)
                     if query.casefold() in (name+" "+title).casefold()]
            return render_template("campus.html", books=books, query=query, book=book,
                                   message=message, status=status, token=token), status

        if request.method == "GET":
            return page()
        if request.form.get("token") != token:
            abort(403)
        action = request.form.get("action")
        def record(kind, **extra):
            engine.observe(dict(ts=time.time(), source=SOURCE, sensor="application", kind=kind, **extra))
        if action == "logout":
            session.pop("student", None)
            record("logout")
            return page("Session fermée.")
        with engine.lock:
            if engine.blocked(SOURCE):
                record("blocked")
                return page("Accès temporairement suspendu. Réessayez dans 30 secondes.", 429)
            if SOURCE in engine.blocks:
                engine.start_stage("protect", "campusdocs")
            if action == "login":
                ok = (request.form.get("user") == "etudiant" and
                      check_password_hash(password, request.form.get("password", "")))
                record("login", success=ok)
                if not ok:
                    session.pop("student", None)
                    return page("Identifiants incorrects.", 401)
                session["student"] = True
                return page("Connexion réussie.")
            if not session.get("student"):
                return page("Connectez-vous pour consulter la bibliothèque.", 401)
            if action == "search":
                q = request.form.get("query", "")[:80].strip()
                record("search", query=q)
                if engine.blocked(SOURCE):
                    return page("Recherche refusée par CyberSentinel.", 403)
                return page(query=q)
            if action == "read":
                i = request.form.get("id", type=int)
                if i is None or not 0 <= i < len(BOOKS):
                    abort(404)
                allowed = i < len(BOOKS)-1
                record("document", success=allowed, title=BOOKS[i][1])
                if not allowed:
                    return page("Accès refusé. Ce document est réservé au jury.", 403)
                return page(book=BOOKS[i])
            abort(400)
    return app
