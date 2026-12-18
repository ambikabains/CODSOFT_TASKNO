"""
Fixed version of the NoteApp from vulnerable_app/app.py.
Each fix is marked with  # FIX  and the finding it addresses.
"""
import hmac
import os
import re
import secrets
import sqlite3
import subprocess
from functools import wraps

from flask import (Flask, abort, redirect, render_template_string, request,
                   send_from_directory, session)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "app.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
ALLOWED_EXT = {"txt", "png", "jpg", "pdf"}  # FIX: upload allow-list
os.makedirs(UPLOAD_DIR, exist_ok=True)

app = Flask(__name__)
app.config.update(
    # FIX: secret comes from the environment, never from source code
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,   # FIX: cookie flags
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",  # set to 1 behind HTTPS
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,  # FIX: 2 MB upload limit
)


def db():
    return sqlite3.connect(DB_PATH)


def init_db():
    con = db()
    con.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT)")
    con.execute("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner TEXT, title TEXT, body TEXT)")
    if not con.execute("SELECT 1 FROM users").fetchone():
        # FIX: admin password from environment (or random, shown once); stored with salted hash
        pw = os.environ.get("ADMIN_PASSWORD") or secrets.token_urlsafe(12)
        if not os.environ.get("ADMIN_PASSWORD"):
            print("Generated admin password (shown once):", pw)
        con.execute("INSERT INTO users (username, password, role) VALUES ('admin', ?, 'admin')",
                    (generate_password_hash(pw),))
        con.execute("INSERT INTO notes (owner, title, body) VALUES ('admin', 'Server notes', 'private admin note')")
    con.commit()
    con.close()


init_db()


# ---------- helpers ----------
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def csrf_protect():  # FIX: CSRF protection on every POST
    if request.method == "POST":
        sent = request.form.get("csrf_token", "").encode()
        expected = session.get("csrf")
        if not expected or not hmac.compare_digest(sent, expected.encode()):  # FIX: missing token = reject
            abort(400)


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if "user" not in session:
            return redirect("/login")
        return view(*args, **kwargs)
    return wrapper


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapper(*args, **kwargs):
        if session.get("role") != "admin":  # FIX: role is read from the signed server-side session
            abort(403)
        return view(*args, **kwargs)
    return wrapper


MENU = ("<a href='/'>Home</a> | <a href='/register'>Register</a> | <a href='/login'>Login</a> | "
        "<a href='/search'>Search</a> | <a href='/upload'>Upload</a> | <a href='/logout'>Logout</a><hr>")


def page(body, **ctx):
    # FIX: Jinja2 auto-escapes every {{ variable }} -> no XSS
    return render_template_string(MENU + body, **ctx)


# ---------- routes ----------
@app.route("/")
def index():
    return page("<h1>NoteApp</h1><p>Hello {{ user }}</p>", user=session.get("user", "guest"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")
        if not re.fullmatch(r"[A-Za-z0-9_]{3,30}", u) or len(p) < 8:  # FIX: input validation + password rule
            return page("Username: 3-30 letters/digits/_ ; password: at least 8 characters."), 400
        con = db()
        try:
            # FIX: parameterized query + salted hash (scrypt/pbkdf2 via Werkzeug)
            con.execute("INSERT INTO users (username, password, role) VALUES (?, ?, 'user')",
                        (u, generate_password_hash(p)))
            con.commit()
        except sqlite3.IntegrityError:
            return page("Could not register with those details."), 400  # FIX: no detailed errors
        return redirect("/login")
    return page("<form method='post'><input type='hidden' name='csrf_token' value='{{ csrf_token() }}'>"
                "User: <input name='username'> Pass: <input name='password' type='password'> "
                "<button>Register</button></form>")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        row = db().execute("SELECT username, password, role FROM users WHERE username=?", (u,)).fetchone()  # FIX
        if row and check_password_hash(row[1], p):
            session.clear()  # FIX: new session on login (prevents fixation)
            session["user"], session["role"] = row[0], row[2]
            csrf_token()
            return redirect("/")
        return page("Invalid username or password."), 401  # FIX: same message for both cases
    return page("<form method='post'><input type='hidden' name='csrf_token' value='{{ csrf_token() }}'>"
                "User: <input name='username'> Pass: <input name='password' type='password'> "
                "<button>Login</button></form>")


@app.route("/logout")
def logout():
    session.clear()  # FIX: full session clear
    return redirect("/")


@app.route("/search")
@login_required
def search():
    q = request.args.get("q", "")
    rows = db().execute("SELECT id, title FROM notes WHERE owner=? AND title LIKE ?",
                        (session["user"], "%" + q + "%")).fetchall()  # FIX: parameterized
    return page("<form>Search: <input name='q'> <button>Go</button></form>"
                "<h2>Results for: {{ q }}</h2><ul>{% for r in rows %}"
                "<li><a href='/note/{{ r[0] }}'>{{ r[1] }}</a></li>{% endfor %}</ul>", q=q, rows=rows)


@app.route("/note/<int:note_id>")
@login_required
def note(note_id):
    row = db().execute("SELECT title, body FROM notes WHERE id=? AND owner=?",
                       (note_id, session["user"])).fetchone()  # FIX: ownership check (no IDOR)
    if not row:
        abort(404)
    return page("<h2>{{ t }}</h2><p>{{ b }}</p>", t=row[0], b=row[1])


@app.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    if request.method == "POST":
        f = request.files.get("file")
        name = secure_filename(f.filename) if f else ""  # FIX: strip path tricks
        if not name or name.rsplit(".", 1)[-1].lower() not in ALLOWED_EXT:  # FIX: extension allow-list
            return page("File type not allowed."), 400
        stored = secrets.token_hex(8) + "_" + name  # FIX: unique name, no overwrite
        f.save(os.path.join(UPLOAD_DIR, stored))
        return page("Uploaded as {{ n }}", n=stored)
    return page("<form method='post' enctype='multipart/form-data'>"
                "<input type='hidden' name='csrf_token' value='{{ csrf_token() }}'>"
                "<input type='file' name='file'> <button>Upload</button></form>")


@app.route("/download")
@login_required
def download():
    # FIX: send_from_directory refuses paths that escape UPLOAD_DIR (404)
    return send_from_directory(UPLOAD_DIR, request.args.get("name", ""))


@app.route("/ping")
@admin_required  # FIX: admin only
def ping():
    host = request.args.get("host", "127.0.0.1")
    if not re.fullmatch(r"[A-Za-z0-9.\-]{1,253}", host):  # FIX: strict validation
        abort(400)
    # FIX: argument list, no shell
    result = subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True, timeout=5, check=False)
    return page("<pre>{{ out }}</pre>", out=result.stdout)


@app.route("/admin")
@admin_required
def admin():
    users = db().execute("SELECT username, role FROM users").fetchall()
    return page("<h2>Admin panel</h2>{% for u in users %}{{ u[0] }} ({{ u[1] }})<br>{% endfor %}", users=users)


if __name__ == "__main__":
    # FIX: debug off, localhost only (use a real WSGI server + HTTPS in production)
    app.run(host="127.0.0.1", port=5000, debug=False)
