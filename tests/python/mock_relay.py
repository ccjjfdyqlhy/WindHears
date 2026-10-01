"""进程内 Mock 中继：与 worker/src/index.js 相同的语义（用于 Python 端测试）。"""

from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ADDR_RE = re.compile(r"^/relay/([0-9a-f]{16})$")
ARMOR_HEADER = "-----BEGIN PGP MESSAGE-----"


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # 静默
        pass

    def _json(self, obj, status=200):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.send_header("X-KV-Consistent-After", str(int(time.time() * 1000)))
        self.end_headers()
        self.wfile.write(body)

    def _store(self) -> dict:
        return self.server.store

    def do_GET(self):
        if self.path == "/health":
            return self._json({"status": "ok", "kv_bound": True, "time": int(time.time() * 1000)})
        m = ADDR_RE.match(self.path.split("?")[0])
        if not m:
            return self._json({"error": "not found"}, 404)
        addr = m.group(1)
        from urllib.parse import parse_qs, urlparse

        qs = parse_qs(urlparse(self.path).query)
        since = int(qs.get("since", ["0"])[0])
        prefix = f"msg:{addr}:"
        msgs = []
        for key in sorted(self._store()):
            if not key.startswith(prefix):
                continue
            ts = int(key[len(prefix) :][:13])
            if ts > since:
                msgs.append({"key": key, "ts": ts, "envelope": self._store()[key]})
        return self._json({"messages": msgs, "has_more": False})

    def do_POST(self):
        m = ADDR_RE.match(self.path)
        if not m:
            return self._json({"error": "not found"}, 404)
        addr = m.group(1)
        length = int(self.headers.get("content-length", 0))
        try:
            body = json.loads(self.rfile.read(length))
        except json.JSONDecodeError:
            return self._json({"error": "invalid JSON"}, 400)
        envelope = body.get("envelope") if isinstance(body, dict) else None
        if not isinstance(envelope, str) or not envelope.startswith(ARMOR_HEADER):
            return self._json({"error": "missing or malformed envelope"}, 400)
        ts = int(time.time() * 1000)
        key = f"msg:{addr}:{ts:013d}:{uuid.uuid4().hex[:12]}"
        self._store()[key] = envelope
        return self._json({"stored": key, "ts": ts}, 201)

    def do_DELETE(self):
        m = ADDR_RE.match(self.path.split("?")[0])
        if not m:
            return self._json({"error": "not found"}, 404)
        addr = m.group(1)
        from urllib.parse import parse_qs, urlparse

        qs = parse_qs(urlparse(self.path).query)
        if "before" not in qs:
            return self._json({"error": "invalid before parameter"}, 400)
        before = int(qs["before"][0])
        prefix = f"msg:{addr}:"
        doomed = [
            k
            for k in self._store()
            if k.startswith(prefix) and int(k[len(prefix) :][:13]) <= before
        ]
        for k in doomed:
            del self._store()[k]
        return self._json({"deleted": len(doomed), "has_more": False})


def start_mock_relay() -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.store = {}
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server
