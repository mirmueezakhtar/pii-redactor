"""Tiny HTTP API. POST /redact with {"text": "...", "mode": "mask"}."""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .detect import KINDS
from .redact import MODES, Vault, redact

MAX_BODY = 2_000_000


class Handler(BaseHTTPRequestHandler):
    salt = ""

    def reply(self, code, data):
        body = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            return self.reply(200, {"ok": True, "kinds": KINDS, "modes": MODES})
        self.reply(404, {"error": "use POST /redact, POST /restore or GET /health"})

    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length", 0))
            if size > MAX_BODY:
                return self.reply(413, {"error": f"body is larger than {MAX_BODY} bytes"})
            data = json.loads(self.rfile.read(size))
            text = data["text"]
            if not isinstance(text, str):
                raise TypeError("text must be a string")
            if self.path == "/redact":
                vault = Vault() if data.get("mode") == "token" else None
                clean, found = redact(text, data.get("mode", "mask"), data.get("kinds"), data.get("allow", ()), vault, self.salt)
                out = {"text": clean, "found": [{"kind": m.kind, "start": m.start, "end": m.end} for m in found]}
                if vault:  # the server keeps nothing, the caller holds the map
                    out["tokens"] = vault.by_token
                return self.reply(200, out)
            if self.path == "/restore":
                vault = Vault()
                for tok, value in data["tokens"].items():
                    vault.by_token[tok] = value
                    vault.by_value[(tok.strip("[]").rsplit("_", 1)[0], value)] = tok
                return self.reply(200, {"text": vault.restore(text)})
            self.reply(404, {"error": "unknown path"})
        except KeyError as e:
            self.reply(400, {"error": f"missing field {e}"})
        except (ValueError, TypeError, AttributeError) as e:
            self.reply(400, {"error": str(e)})

    def log_message(self, fmt, *args):
        pass  # request lines are fine but bodies must never end up in logs


def make_server(host="127.0.0.1", port=8080, salt=""):
    handler = type("H", (Handler,), {"salt": salt})
    return ThreadingHTTPServer((host, port), handler)
