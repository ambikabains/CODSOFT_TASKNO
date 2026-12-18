"""
Runs safe, local proof-of-concept checks against BOTH apps using Flask's test client
(no real network traffic). Shows each flaw working in vulnerable_app and blocked in fixed_app.
Usage:  python verify_fixes.py
"""
import importlib.util
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ["ADMIN_PASSWORD"] = "TestAdminPass123"
for d in ("vulnerable_app", "fixed_app"):
    for f in ("app.db",):
        p = os.path.join(HERE, d, f)
        if os.path.exists(p):
            os.remove(p)


def load(folder, name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, folder, "app.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.app.testing = False
    return mod.app


vuln, fixed = load("vulnerable_app", "vuln_app"), load("fixed_app", "fixed_app")
results = []


def record(name, vulnerable_ok, fixed_ok):
    results.append((name, "EXPLOITED" if vulnerable_ok else "not reproduced",
                    "BLOCKED" if fixed_ok else "STILL VULNERABLE"))


def token(client):
    client.get("/login")
    with client.session_transaction() as s:
        return s["csrf"]


def fixed_login(client, user, pw):
    return client.post("/login", data={"username": user, "password": pw, "csrf_token": token(client)})


def fixed_register_login(client, user):
    client.post("/register", data={"username": user, "password": "LongPassw0rd!", "csrf_token": token(client)})
    fixed_login(client, user, "LongPassw0rd!")


# 1. SQL injection login bypass
v = vuln.test_client()
v.post("/login", data={"username": "admin'--", "password": "wrong"})
with v.session_transaction() as s:
    v_ok = s.get("user") == "admin"
f = fixed.test_client()
fixed_login(f, "admin'--", "wrong")
with f.session_transaction() as s:
    f_ok = "user" not in s
record("SQL injection - login bypass (admin'--)", v_ok, f_ok)

# 2. Reflected XSS in search
payload = "<script>alert(1)</script>"
v = vuln.test_client()
v.post("/login", data={"username": "alice", "password": "password1"})
v_ok = payload in v.get("/search", query_string={"q": payload}).get_data(as_text=True)
f = fixed.test_client()
fixed_register_login(f, "bob")
body = f.get("/search", query_string={"q": payload}).get_data(as_text=True)
record("Reflected XSS in /search", v_ok, payload not in body and "&lt;script&gt;" in body)

# 3. IDOR - read another user's note
v_ok = "Sup3rS3cret!" in vuln.test_client().get("/note/1").get_data(as_text=True)
f_ok = f.get("/note/1").status_code == 404
record("IDOR - read admin's note (/note/1)", v_ok, f_ok)

# 4. Path traversal on download
v = vuln.test_client()
v_ok = "INTENTIONALLY VULNERABLE" in v.get("/download", query_string={"name": "../app.py"}).get_data(as_text=True)
f_ok = f.get("/download", query_string={"name": "../app.py"}).status_code == 404
record("Path traversal (/download?name=../app.py)", v_ok, f_ok)

# 5. Command injection in /ping
r = vuln.test_client().get("/ping", query_string={"host": "x; echo INJECTED_BY_ME"})
v_ok = "INJECTED_BY_ME" in r.get_data(as_text=True)
fa = fixed.test_client()
fixed_login(fa, "admin", "TestAdminPass123")
f_ok = fa.get("/ping", query_string={"host": "x; echo INJECTED_BY_ME"}).status_code == 400
record("OS command injection (/ping)", v_ok, f_ok)

# 6. Broken access control - forged role cookie
def forged(app):
    c = app.test_client()
    try:
        c.set_cookie("role", "admin")
    except TypeError:  # older Werkzeug
        c.set_cookie("localhost", "role", "admin")
    return c.get("/admin").status_code


v_ok = forged(vuln) == 200
f_ok = forged(fixed) in (302, 403)
record("Forged 'role=admin' cookie -> /admin", v_ok, f_ok)

# 7. Unrestricted file upload
import io
data = {"file": (io.BytesIO(b"<?php echo 1;?>"), "shell.php")}
v_ok = vuln.test_client().post("/upload", data=data, content_type="multipart/form-data").status_code == 200
data = {"file": (io.BytesIO(b"<?php echo 1;?>"), "shell.php"), "csrf_token": token(f)}
f_ok = f.post("/upload", data=data, content_type="multipart/form-data").status_code == 400
record("Unrestricted upload (shell.php)", v_ok, f_ok)

# 8. CSRF
f_ok = fixed.test_client().post("/register", data={"username": "evil", "password": "LongPassw0rd!"}).status_code == 400
v_ok = vuln.test_client().post("/register", data={"username": "evil", "password": "x"}).status_code in (200, 302)
record("CSRF - POST without token", v_ok, f_ok)

# 9. Password storage
import sqlite3
vh = sqlite3.connect(os.path.join(HERE, "vulnerable_app", "app.db")).execute(
    "SELECT password FROM users WHERE username='admin'").fetchone()[0]
fh = sqlite3.connect(os.path.join(HERE, "fixed_app", "app.db")).execute(
    "SELECT password FROM users WHERE username='admin'").fetchone()[0]
record("Password hashing (MD5 vs salted)", bool(re.fullmatch(r"[0-9a-f]{32}", vh)), not re.fullmatch(r"[0-9a-f]{32}", fh))

print(f"{'Check':45} {'Vulnerable app':16} Fixed app")
print("-" * 80)
for r in results:
    print(f"{r[0]:45} {r[1]:16} {r[2]}")
