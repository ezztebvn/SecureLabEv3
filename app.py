"""SecureDev Tickets - versión corregida (Evaluación Parcial 3 - OCY1102).

Esta versión mitiga las vulnerabilidades del código base. Cada corrección está
marcada con un comentario [FIX #n] para facilitar la trazabilidad en el informe.
Ejecutar solo en el laboratorio local.
"""

import os
import sqlite3
import time
from pathlib import Path

from flask import Flask, abort, g, redirect, render_template, request, session, url_for
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from werkzeug.security import check_password_hash, generate_password_hash


HTTP_REQUESTS = Counter(
    "securedev_http_requests_total",
    "Solicitudes HTTP de la aplicación",
    ["endpoint", "method", "status"],
)
HTTP_DURATION = Histogram(
    "securedev_http_request_duration_seconds",
    "Duración de solicitudes HTTP",
    ["endpoint"],
)
LOGIN_FAILURES = Counter(
    "securedev_login_failures_total",
    "Intentos de acceso fallidos",
)

# Límite de peticiones (protección contra fuerza bruta). Se declara fuera del
# factory para poder enlazarlo con @limiter.limit en las rutas.
limiter = Limiter(key_func=get_remote_address, default_limits=[])
csrf = CSRFProtect()


def create_app(database_path=None):
    app = Flask(__name__)

    # [FIX #4] Clave secreta: se exige una clave robusta por variable de entorno.
    # Antes: valor por defecto hardcodeado "clave-insegura-solo-laboratorio",
    # que permitía falsificar cookies de sesión firmadas.
    secret = os.getenv("SECRET_KEY")
    if not secret or len(secret) < 32:
        raise RuntimeError(
            "SECRET_KEY no definida o demasiado corta. Defínela como variable de "
            "entorno con un valor aleatorio de al menos 32 caracteres "
            "(ej.: python -c \"import secrets; print(secrets.token_hex(32))\")."
        )
    app.config["SECRET_KEY"] = secret

    # [FIX #7] Endurecimiento de la cookie de sesión.
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,   # no accesible desde JavaScript
        SESSION_COOKIE_SAMESITE="Lax",  # mitiga CSRF entre sitios
        # Secure se activa en producción (HTTPS). En el lab local va por HTTP.
        SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0") == "1",
    )

    app.config["DATABASE_PATH"] = str(
        database_path or os.getenv("DATABASE_PATH", str(Path(__file__).with_name("securedev.db")))
    )

    # [FIX #5] Protección CSRF para todos los formularios POST.
    csrf.init_app(app)
    # [FIX #6] Límite de intentos (fuerza bruta) habilitado en la app.
    limiter.init_app(app)

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE_PATH"])
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close_db(_error):
        connection = g.pop("db", None)
        if connection is not None:
            connection.close()

    @app.before_request
    def start_request_timer():
        g.request_started_at = time.perf_counter()

    @app.after_request
    def record_request(response):
        # [FIX #9] Cabeceras de seguridad básicas en todas las respuestas.
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

        if request.endpoint != "metrics":
            endpoint = request.endpoint or "unknown"
            HTTP_REQUESTS.labels(endpoint, request.method, str(response.status_code)).inc()
            # El temporizador puede no haberse fijado si una comprobación previa
            # (p. ej. CSRF) cortó la petición antes; se observa solo si existe.
            started = getattr(g, "request_started_at", None)
            if started is not None:
                HTTP_DURATION.labels(endpoint).observe(time.perf_counter() - started)
        return response

    with app.app_context():
        Path(app.config["DATABASE_PATH"]).parent.mkdir(parents=True, exist_ok=True)
        connection = db()
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS tickets (
                id INTEGER PRIMARY KEY,
                owner_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                body TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS comments (
                id INTEGER PRIMARY KEY,
                ticket_id INTEGER NOT NULL,
                author_id INTEGER NOT NULL,
                body TEXT NOT NULL
            );
            """
        )
        if connection.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            connection.executemany(
                "INSERT INTO users (id, username, password_hash) VALUES (?, ?, ?)",
                [
                    (1, "ana", generate_password_hash("ana123")),
                    (2, "bruno", generate_password_hash("bruno123")),
                ],
            )
            connection.executemany(
                "INSERT INTO tickets (id, owner_id, title, body) VALUES (?, ?, ?, ?)",
                [
                    (1, 1, "Revisión de despliegue", "Preparar evidencias de CI/CD."),
                    (2, 2, "Acceso al panel", "Revisar registros de acceso."),
                ],
            )
        connection.commit()

    def current_user():
        return session.get("user_id")

    @app.route("/")
    def index():
        if not current_user():
            return redirect(url_for("login"))
        tickets = db().execute(
            "SELECT id, title FROM tickets WHERE owner_id = ? ORDER BY id", (current_user(),)
        ).fetchall()
        return render_template("index.html", tickets=tickets)

    @app.route("/login", methods=["GET", "POST"])
    @limiter.limit("10 per minute", methods=["POST"])  # [FIX #6] anti fuerza bruta
    def login():
        error = None
        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            user = db().execute(
                "SELECT id, username, password_hash FROM users WHERE username = ?", (username,)
            ).fetchone()
            if user and check_password_hash(user["password_hash"], password):
                session.clear()
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                return redirect(url_for("index"))
            LOGIN_FAILURES.inc()
            error = "Credenciales inválidas"
        return render_template("login.html", error=error)

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.get("/tickets/<int:ticket_id>")
    def ticket(ticket_id):
        if not current_user():
            return redirect(url_for("login"))
        # [FIX #3] Control de acceso a nivel de objeto (IDOR): el ticket debe
        # pertenecer al usuario autenticado. Antes se buscaba solo por id, por lo
        # que cualquier usuario podía leer tickets ajenos.
        item = db().execute(
            "SELECT id, owner_id, title, body FROM tickets WHERE id = ? AND owner_id = ?",
            (ticket_id, current_user()),
        ).fetchone()
        if item is None:
            abort(404)
        comments = db().execute(
            "SELECT body FROM comments WHERE ticket_id = ? ORDER BY id", (ticket_id,)
        ).fetchall()
        return render_template("ticket.html", ticket=item, comments=comments)

    @app.post("/tickets/<int:ticket_id>/comments")
    def add_comment(ticket_id):
        if not current_user():
            return redirect(url_for("login"))
        # [FIX #3] Solo se puede comentar en tickets propios.
        if db().execute(
            "SELECT id FROM tickets WHERE id = ? AND owner_id = ?", (ticket_id, current_user())
        ).fetchone() is None:
            abort(404)
        body = request.form.get("body", "")
        db().execute(
            "INSERT INTO comments (ticket_id, author_id, body) VALUES (?, ?, ?)",
            (ticket_id, current_user(), body),
        )
        db().commit()
        return redirect(url_for("ticket", ticket_id=ticket_id))

    @app.get("/search")
    def search():
        if not current_user():
            return redirect(url_for("login"))
        query = request.args.get("q", "")
        # [FIX #1] Inyección SQL corregida con consulta parametrizada.
        # Antes: f"...WHERE title LIKE '%{query}%'..." concatenaba la entrada.
        # [FIX #3] Además se acota a los tickets del propio usuario.
        sql = "SELECT id, title FROM tickets WHERE owner_id = ? AND title LIKE ? ORDER BY id"
        tickets = db().execute(sql, (current_user(), f"%{query}%")).fetchall()
        return render_template("search.html", tickets=tickets, query=query)

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/metrics")
    def metrics():
        return app.response_class(generate_latest(), mimetype=CONTENT_TYPE_LATEST)

    return app


if __name__ == "__main__":
    # Solo para pruebas locales rápidas. En contenedor/producción se usa gunicorn
    # (ver Dockerfile) en lugar del servidor de desarrollo de Flask.  [FIX #8]
    create_app().run(host="127.0.0.1", port=8000)
