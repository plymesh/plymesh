"""Lets people join a network after they have logged in on a web page.

plymesh-control asks this service about each computer, see docs/app/control.md. It answers with
the address of a page, which plymesh-client shows. After somebody has logged in there, the
computer is let in. It only needs Python.

    export SECRET=...                               # as in config.toml of plymesh-control
    export PUBLIC_URL=https://login.example.com     # where browsers find this service
    python3 service.py add ann                      # asks for a password
    python3 service.py

Without PUBLIC_URL, only browsers on the same computer can use the page. Otherwise, something in
front of this service has to provide HTTPS, for example Caddy or nginx.

    python3 service.py remove ann                   # the computers of ann leave the network, too

Optional: LISTEN (127.0.0.1:8080), DATABASE (users.db), and VALID_SECONDS (3600), how long
plymesh-control may rely on an answer, so also how long it takes until somebody has to leave.
"""

import getpass
import hashlib
import hmac
import html
import json
import os
import secrets
import sqlite3
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

HOST, PORT = os.environ.get("LISTEN", "127.0.0.1:8080").rsplit(":", 1)
PUBLIC_URL = os.environ.get("PUBLIC_URL", f"http://127.0.0.1:{PORT}").rstrip("/")
DATABASE = os.environ.get("DATABASE", "users.db")
VALID = int(os.environ.get("VALID_SECONDS", "3600"))
# For logging in, and then for plymesh-control to hear about it.
PATIENCE = 600
MAX_LOGINS = 1000
MAX_ATTEMPTS = 10
MAX_REQUEST = 65536

# By the secret part of the address. They are gone when this service stops, so people whose
# computers wait at that time see a new address.
logins = {}
lock = threading.Lock()


def execute(query, *values):
    database = sqlite3.connect(DATABASE)
    try:
        with database:
            return database.execute(query, values).fetchall()
    finally:
        database.close()


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)


def is_right(user, password):
    rows = execute("SELECT salt, hash FROM users WHERE name = ?", user)
    # This takes the same time for users that do not exist.
    salt, expected = rows[0] if rows else (b"nobody", b"")
    return hmac.compare_digest(hash_password(password, salt), expected)


def join(request):
    """A computer wants to join, and asks again every few seconds."""
    now = time.time()
    with lock:
        for token in [t for t, login in logins.items() if login["end"] < now]:
            del logins[token]
        for token, login in logins.items():
            if (login["node"], login["network"]) == (request["node"], request["network"]):
                break
        else:
            if len(logins) >= MAX_LOGINS:
                del logins[next(iter(logins))]
            token = secrets.token_urlsafe(24)
            login = {
                "node": request["node"],
                "network": request["network"],
                "computer": request["computer"],
                "end": now + PATIENCE,
                "attempts": 0,
                "user": None,
            }
            logins[token] = login
    if login["user"]:
        # It may ask once more if this answer does not arrive.
        return {"allow": True, "user": login["user"], "valid_seconds": VALID}
    return {"wait": True, "text": "log in to continue", "url": f"{PUBLIC_URL}/login/{token}"}


def renew(request):
    """Whether a member can stay."""
    if execute("SELECT 1 FROM users WHERE name = ?", request["user"]):
        return {"allow": True, "user": request["user"], "valid_seconds": VALID}
    return {"allow": False, "reason": "the account does not exist any more"}


# Others, such as `check`, and those of later versions need no answer.
EVENTS = {"join": join, "renew": renew}

PAGE = """<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>Join a network</title>
<style>
  body {{ font: 16px/1.5 system-ui; max-width: 24rem; margin: 4rem auto; padding: 0 1rem }}
  input, button {{ font: inherit; display: block; width: 100%; box-sizing: border-box;
    margin: 0 0 1rem; padding: .4rem }}
</style>
{}
</html>
"""
FORM = """<h1>Join {network}?</h1>
<p><b>{computer}</b> wants to join the network with your account. Only continue if you have
started this yourself, and if <code>plymesh-client address</code> starts with
<code>{node}</code> there.</p>
<p>{problem}</p>
<form method="post">
  <label>User <input name="user" autocomplete="username" required autofocus></label>
  <label>Password <input name="password" type="password" autocomplete="current-password"
    required></label>
  <button>Join</button>
</form>"""


class Handler(BaseHTTPRequestHandler):
    # Nobody can keep a connection open for long.
    timeout = 10

    def answer(self, status, kind, text):
        body = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", f"{kind}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        policy = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'"
        self.send_header("Content-Security-Policy", f"{policy}; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def show(self, text, status=200):
        self.answer(status, "text/html", PAGE.format(text))

    def find_login(self):
        """The one that the address is about, if somebody can still use it."""
        with lock:
            login = logins.get(self.path.removeprefix("/login/"))
        if not login or login["user"] or login["end"] < time.time():
            text = "<h1>This page has ended</h1><p>Join again to get a new address.</p>"
        elif login["attempts"] >= MAX_ATTEMPTS:
            text = "<h1>Too many attempts</h1><p>Try again in ten minutes.</p>"
        else:
            return login
        self.show(text, 404)
        return None

    def show_form(self, login, problem=""):
        texts = {
            "network": login["network"],
            "computer": login["computer"],
            "node": login["node"][:12],
            "problem": problem,
        }
        self.show(FORM.format(**{k: html.escape(v) for k, v in texts.items()}))

    def do_GET(self):
        if login := self.find_login():
            self.show_form(login)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        if not 0 < length <= MAX_REQUEST:
            return self.send_error(400)
        body = self.rfile.read(length)
        if self.path == "/plymesh":
            return self.on_question(body)
        login = self.find_login()
        if not login:
            return
        form = parse_qs(body.decode())
        user, password = (form.get(name, [""])[0] for name in ("user", "password"))
        with lock:
            login["attempts"] += 1
        if not is_right(user, password):
            return self.show_form(login, "The user or the password is wrong.")
        with lock:
            login["user"], login["end"] = user, time.time() + PATIENCE
        print(f"{user} has let {login['node']} in", flush=True)
        self.show("<h1>Done</h1><p>The computer joins now. You can close this page.</p>")

    def on_question(self, body):
        """From plymesh-control, which signs it."""
        timestamp = self.headers.get("Plymesh-Timestamp", "")
        expected = hmac.new(SECRET, timestamp.encode() + body, hashlib.sha256).hexdigest()
        signature = self.headers.get("Plymesh-Signature", "")
        if not hmac.compare_digest(signature.encode(), expected.encode()):
            return self.send_error(403)
        if abs(time.time() - int(timestamp)) > 60:
            return self.send_error(403)
        request = json.loads(body)
        # An error here ends the connection, and plymesh-control tries again later.
        answer = EVENTS.get(request["event"], lambda _: {})(request)
        self.answer(200, "application/json", json.dumps(answer))

    def log_message(self, *args):
        pass


def main():
    execute("CREATE TABLE IF NOT EXISTS users (name TEXT PRIMARY KEY, salt BLOB, hash BLOB)")
    command, *names = sys.argv[1:] or [""]
    if command == "add" and len(names) == 1:
        ask = getpass.getpass if sys.stdin.isatty() else input
        salt, password = secrets.token_bytes(16), ask("Password: ")
        query = "INSERT OR REPLACE INTO users VALUES (?, ?, ?)"
        execute(query, names[0], salt, hash_password(password, salt))
    elif command == "remove" and len(names) == 1:
        execute("DELETE FROM users WHERE name = ?", names[0])
    elif not command:
        global SECRET
        SECRET = os.environ["SECRET"].encode()
        server = ThreadingHTTPServer((HOST, int(PORT)), Handler)
        print(f"listening on {HOST}:{PORT}", flush=True)
        server.serve_forever()
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
