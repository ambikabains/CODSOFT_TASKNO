"""
INTENTIONALLY VULNERABLE demo app - for the CodSoft Secure Code Assessment ONLY.
Do NOT deploy it or expose it to a network.
"""
import os
import sqlite3
import hashlib
import subprocess

from flask import Flask, request, session, redirect, send_file

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "app.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

app = Flask(__name__)
app.secret_key = "supersecret123"  # VULN: hardcoded secret key


def db():
    return sqlite3.connect(DB_PATH)


def init_db():
    con = db()
    con.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT)")
    con.execute("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner TEXT, title TEXT, body TEXT)")
    if not con.execute("SELECT 1 FROM users").fetchone():
        # VULN: hardcoded credentials + unsalted MD5 hashes
        con.execute("INSERT INTO users (username, password, role) VALUES ('admin', ?, 'admin')",
                    (hashlib.md5(b"admin123").hexdigest(),))
        con.execute("INSERT INTO users (username, password, role) VALUES ('alice', ?, 'user')",
                    (hashlib.md5(b"password1").hexdigest(),))
        con.execute("INSERT INTO notes (owner, title, body) VALUES ('admin', 'Server credentials', 'db password is Sup3rS3cret!')")
        con.execute("INSERT INTO notes (owner, title, body) VALUES ('alice', 'Shopping list', 'milk, eggs')")
    con.commit()
    con.close()


init_db()

MENU = ("<a href='/'>Home</a> | <a href='/register'>Register</a> | <a href='/login'>Login</a> | "
        "<a href='/search'>Search</a> | <a href='/upload'>Upload</a> | <a href='/logout'>Logout</a><hr>")


@app.route("/")
def index():
    user = session.get("user", "guest")
    return MENU + "<h1>NoteApp</h1><p>Hello " + user + "</p>"  # VULN: XSS (unescaped username)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        u = request.form["username"]
        p = request.form["password"]
        con = db()
        # VULN: SQL injection + weak MD5 hash, no password rules
        con.execute("INSERT INTO users (username, password, role) VALUES ('%s', '%s', 'user')"
                    % (u, hashlib.md5(p.encode()).hexdigest()))
        con.commit()
        return redirect("/login")
    return MENU + ("<form method='post'>User: <input name='username'> "
                   "Pass: <input name='password' type='password'> <button>Register</button></form>")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form["username"]
        p = hashlib.md5(request.form["password"].encode()).hexdigest()
        # VULN: SQL injection (string concatenation) -> login bypass with  admin'--
        query = "SELECT username, role FROM users WHERE username='" + u + "' AND password='" + p + "'"
        row = db().execute(query).fetchone()
        if row:
            session["user"] = row[0]
            resp = redirect("/")
            resp.set_cookie("role", row[1])  # VULN: role kept in a client-side cookie, no HttpOnly/Secure
            return resp
        return MENU + "Login failed"
    return MENU + ("<form method='post'>User: <input name='username'> "
                   "Pass: <input name='password' type='password'> <button>Login</button></form>")


@app.route("/logout")
def logout():
    session.pop("user", None)  # VULN: session not fully cleared
    return redirect("/")


@app.route("/search")
def search():
    q = request.args.get("q", "")
    # VULN: SQL injection (UNION-based data theft possible)
    sql = ("SELECT id, title FROM notes WHERE owner='" + session.get("user", "") +
           "' AND title LIKE '%" + q + "%'")
    rows = db().execute(sql).fetchall()
    links = "".join("<li><a href='/note/%d'>%s</a></li>" % (r[0], r[1]) for r in rows)
    # VULN: reflected XSS (q echoed back unescaped)
    return (MENU + "<form>Search: <input name='q'> <button>Go</button></form>"
            "<h2>Results for: " + q + "</h2><ul>" + links + "</ul>")


@app.route("/note/<int:note_id>")
def note(note_id):
    # VULN: IDOR - no login or ownership check, any note can be read by ID
    row = db().execute("SELECT title, body FROM notes WHERE id=?", (note_id,)).fetchone()
    return MENU + ("<h2>%s</h2><p>%s</p>" % row if row else "Not found")


@app.route("/upload", methods=["GET", "POST"])
def upload():
    if request.method == "POST":
        f = request.files["file"]
        # VULN: no extension/type/size check; client filename used directly (path traversal, overwrite)
        f.save(os.path.join(UPLOAD_DIR, f.filename))
        return MENU + "Uploaded " + f.filename  # VULN: XSS via filename
    return MENU + "<form method='post' enctype='multipart/form-data'><input type='file' name='file'> <button>Upload</button></form>"


@app.route("/download")
def download():
    name = request.args.get("name", "")
    # VULN: path traversal -> /download?name=../app.py
    return send_file(os.path.join(UPLOAD_DIR, name))


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # VULN: OS command injection (shell=True + user input), unauthenticated
    out = subprocess.check_output("ping -c 1 " + host, shell=True)
    return "<pre>" + out.decode(errors="ignore") + "</pre>"


@app.route("/admin")
def admin():
    # VULN: broken access control - trusts a client-controlled cookie
    if request.cookies.get("role") == "admin":
        users = db().execute("SELECT username, role FROM users").fetchall()
        return MENU + "<h2>Admin panel</h2>" + "<br>".join("%s (%s)" % u for u in users)
    return "Forbidden", 403


if __name__ == "__main__":
    # VULN: debug mode (Werkzeug console = remote code execution) and bound to all interfaces
    app.run(host="0.0.0.0", port=5000, debug=True)
