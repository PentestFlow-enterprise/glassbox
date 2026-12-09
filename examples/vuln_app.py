"""Deliberately-vulnerable demo web app — an authorized local target for GlassBox.

Binds to 127.0.0.1 only. Everything here is intentionally insecure so the standard
tools (whatweb / nmap / gobuster / nikto / sqlmap) produce real, varied output that
GlassBox can interpret. Do NOT expose this to a network.

Run:  python3 vuln_app.py      (listens on 127.0.0.1:8000)
Needs Flask:  pip install flask
"""
from __future__ import annotations

from flask import Flask, request, Response

app = Flask(__name__)
FAKE_SERVER = "Apache/2.2.8 (Ubuntu) PHP/5.2.4-2ubuntu5"
USERS = {"admin": "s3cr3t", "guest": "guest"}


@app.after_request
def banner(resp: Response) -> Response:
    resp.headers["Server"] = FAKE_SERVER
    resp.headers["X-Powered-By"] = "PHP/5.2.4-2ubuntu5"
    return resp


@app.route("/")
def index():
    return ("<!doctype html><html><head><title>MegaCorp Intranet</title></head><body>"
            "<h1>MegaCorp Intranet Portal</h1><p>Please <a href='/login'>log in</a> or "
            "<a href='/search?q=hello'>search</a>.</p><!-- TODO: remove /admin and /backup --></body></html>")


@app.route("/robots.txt")
def robots():
    return Response("User-agent: *\nDisallow: /admin\nDisallow: /backup\nDisallow: /config.php.bak\n",
                    mimetype="text/plain")


@app.route("/search")
def search():
    q = request.args.get("q", "")  # reflected XSS: echoed unescaped
    return f"<html><body><h2>Results for: {q}</h2><p>No results found.</p></body></html>"


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = request.form.get("username", "")
        pw = request.form.get("password", "")
        query = f"SELECT * FROM users WHERE username='{user}' AND password='{pw}'"
        if "'" in user or "'" in pw:  # SQLi-vulnerable string concatenation
            if "or '1'='1" in (user + pw).lower() or "or 1=1" in (user + pw).lower():
                return "<html><body><h2>Welcome back, admin!</h2>Flag{sqli_auth_bypass}</body></html>"
            return Response(f"<html><body><h2>Database error</h2><pre>SQL syntax error near: {query}\n"
                            "You have an error in your SQL syntax; check the manual for MySQL server version</pre>"
                            "</body></html>", status=500)
        if USERS.get(user) == pw:
            return "<html><body><h2>Welcome back!</h2></body></html>"
        return Response("<html><body><h2>Invalid credentials</h2></body></html>", status=401)
    return ("<html><body><h2>Login</h2><form method=post action=/login>User:<input name=username><br>"
            "Pass:<input name=password type=password><br><button>Sign in</button></form></body></html>")


@app.route("/admin")
def admin():
    return ("<html><body><h2>Admin Panel</h2><ul><li><a href=/admin/users>Users</a></li>"
            "<li><a href=/backup/>Backups</a></li></ul></body></html>")


@app.route("/admin/users")
def admin_users():
    rows = "".join(f"<tr><td>{u}</td><td>{p}</td></tr>" for u, p in USERS.items())
    return f"<html><body><h2>Users</h2><table border=1>{rows}</table></body></html>"


@app.route("/backup/")
def backup():
    return "<html><body><h2>Index of /backup</h2><pre><a href=/config.php.bak>config.php.bak</a> 12K</pre></body></html>"


@app.route("/config.php.bak")
def config_bak():
    return Response("<?php\n$DB_HOST='localhost';\n$DB_USER='root';\n$DB_PASS='P@ssw0rd!';\n"
                    "$API_KEY='sk-live-demo-0xDEADBEEF';\n?>\n", mimetype="text/plain")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, threaded=True)
