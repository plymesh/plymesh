"""Chat with another node: python3 chat.py <node>

Needs a running plymesh-client on both sides, and no libraries. See docs/app/local.md.
"""

import json
import os
import socket
import sys
import threading
from pathlib import Path

APP = "example.com/chat"
TOKEN = Path(os.environ.get("CHAT_TOKEN") or Path.home() / ".plymesh-chat-token")


def directory():
    if os.environ.get("PLYMESH_DIR"):
        return Path(os.environ["PLYMESH_DIR"])
    if sys.platform == "win32":
        return Path(os.environ["LOCALAPPDATA"], "Plymesh")
    if sys.platform == "darwin":
        return Path.home() / "Library/Application Support/Plymesh"
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config", "plymesh")


def connect():
    kind, address = entry["address"].split(":", 1)
    if kind == "unix":
        connection = socket.socket(socket.AF_UNIX)
        connection.connect(address)
    else:
        host, port = address.rsplit(":", 1)
        connection = socket.create_connection((host, int(port)))
    return connection.makefile("rwb")


def write(connection, **message):
    connection.write(json.dumps(message).encode() + b"\n")
    connection.flush()


def open_stream(ticket):
    stream = connect()
    write(stream, do="open", ticket=ticket)
    return stream if json.loads(stream.readline())["ok"] else None


def listen():
    """Handles answers and events. Each message has a stream of its own."""
    for line in control:
        message = json.loads(line)
        if message.get("event") == "stream":
            if stream := open_stream(message["ticket"]):
                with stream:
                    print(f"{names.get(message['node'])}: {stream.read().decode()}", flush=True)
        elif text := waiting.pop(message.get("id"), None):
            if not message["ok"]:
                print(f"not sent: {message['text']}", flush=True)
            elif stream := open_stream(message["ticket"]):
                with stream:
                    stream.write(text.encode())
    print("the client has stopped", flush=True)
    os._exit(1)


node = sys.argv[1]
entry = json.loads((directory() / "local.json").read_text())
control = connect()
token = TOKEN.read_text() if TOKEN.exists() else None
write(control, do="hello", secret=entry["secret"], app=APP, token=token)
while "ok" not in (answer := json.loads(control.readline())):
    print(f"please run: plymesh-client app approve {APP}", flush=True)
if not answer["ok"]:
    sys.exit(answer["text"])
if new := answer["welcome"].get("token"):
    TOKEN.touch(0o600)
    TOKEN.write_text(new)

write(control, id=0, do="peers")
names = {p["node"]: p["name"] for p in json.loads(control.readline())["peers"]}
write(control, id=1, do="accept", name="message")
waiting = {}
threading.Thread(target=listen, daemon=True).start()
print("ready", flush=True)
for number, text in enumerate(sys.stdin, 2):
    waiting[number] = text.strip()
    write(control, id=number, do="connect", node=node, name="message")
