"""Lets people use a relay after they have logged in with OpenID Connect.

The relay asks this service about each node, see docs/app/relay.md. The credential of a node is
the ID token of a login whose `nonce` was the node's ID, so that nobody else can use it.

    pip install "pyjwt[crypto]"
    export SECRET=...                           # as in the configuration of the relay
    export ISSUER=https://login.example.com     # the OpenID provider
    export CLIENT_ID=...                        # of the application that nodes log in with
    python3 service.py

Optional: LISTEN (127.0.0.1:8080), DATABASE (sessions.db), SESSION_HOURS (12), and
GROUP_CLAIM, the field of the ID token that tells which nodes can reach each other.
"""

import hashlib
import hmac
import json
import os
import sqlite3
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

import jwt

SECRET = os.environ["SECRET"].encode()
ISSUER = os.environ["ISSUER"]
CLIENT_ID = os.environ["CLIENT_ID"]
SESSION = float(os.environ.get("SESSION_HOURS", "12")) * 3600
GROUP_CLAIM = os.environ.get("GROUP_CLAIM")
HOST, PORT = os.environ.get("LISTEN", "127.0.0.1:8080").rsplit(":", 1)
# How long the relay may rely on an answer, so also how long it takes to throw someone out.
VALID = 600
MAX_REQUEST = 65536

EXPIRED = {"allow": False, "reason": "expired"}


def find_keys():
    """The keys that the provider signs with. They are fetched again when they change."""
    url = ISSUER.rstrip("/") + "/.well-known/openid-configuration"
    with urllib.request.urlopen(url, timeout=10) as response:
        return jwt.PyJWKClient(json.load(response)["jwks_uri"], timeout=2)


def join(request):
    """Someone shows an ID token."""
    token = request["credential"]
    try:
        claims = jwt.decode(
            token,
            KEYS.get_signing_key_from_jwt(token).key,
            algorithms=["RS256", "ES256", "EdDSA"],
            audience=CLIENT_ID,
            issuer=ISSUER,
            options={"require": ["exp", "sub", "nonce"]},
        )
    except jwt.ExpiredSignatureError:
        # The session may still go on, for example after the relay was restarted.
        return renew(request)
    except jwt.PyJWKClientConnectionError:
        raise
    except jwt.PyJWTError as error:
        print(f"{request['node']}: {error}")
        return {"allow": False}
    if claims["nonce"] != request["node"]:
        return {"allow": False}
    group = claims.get(GROUP_CLAIM) if GROUP_CLAIM else "everyone"
    if not isinstance(group, str):
        return {"allow": False}
    # The same token does not start another session later.
    end = claims.get("iat", time.time()) + SESSION
    print(f"{request['node']} is {claims['sub']}")
    with DATABASE:
        DATABASE.execute(
            "INSERT OR REPLACE INTO sessions VALUES (?, ?, ?, ?)",
            (request["node"], claims["sub"], group, end),
        )
    return renew(request)


def renew(request):
    """Delete a row of the table to end that session."""
    query = "SELECT grp, end FROM sessions WHERE node = ?"
    row = DATABASE.execute(query, (request["node"],)).fetchone()
    left = int(row[1] - time.time()) if row else 0
    if left < 10:
        return EXPIRED
    return {"allow": True, "group": row[0], "valid_seconds": min(VALID, left)}


def leave(request):
    print(f"{request['node']} left after {request['sent_bytes']} bytes")
    return {}


# Later versions of the relay may tell more, which can be ignored.
EVENTS = {"join": join, "renew": renew, "leave": leave}


class Handler(BaseHTTPRequestHandler):
    # Nobody can keep the only connection open for long.
    timeout = 5

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        if not 0 < length <= MAX_REQUEST:
            return self.send_error(400)
        body = self.rfile.read(length)
        timestamp = self.headers.get("Plymesh-Timestamp", "")
        expected = hmac.new(SECRET, timestamp.encode() + body, hashlib.sha256).hexdigest()
        signature = self.headers.get("Plymesh-Signature", "")
        if not hmac.compare_digest(signature.encode(), expected.encode()):
            return self.send_error(403)
        if abs(time.time() - int(timestamp)) > 60:
            return self.send_error(403)
        request = json.loads(body)
        # An error here ends the connection, and the relay tries again later.
        answer = EVENTS.get(request["event"], lambda _: {})(request)
        answer = json.dumps(answer).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def log_message(self, *args):
        pass


KEYS = find_keys()
DATABASE = sqlite3.connect(os.environ.get("DATABASE", "sessions.db"))
DATABASE.execute(
    "CREATE TABLE IF NOT EXISTS sessions (node TEXT PRIMARY KEY, sub TEXT, grp TEXT, end REAL)"
)
if __name__ == "__main__":
    HTTPServer((HOST, int(PORT)), Handler).serve_forever()
