"""进程内 Mock 中继：与 worker/src/index.js + inbox.js 相同的语义（用于 Python 端测试）。

协议版本 relay_api = 2：
  POST   /relay/{addr}            裸 body（armored 密文）或 JSON {"envelope":...}
  GET    /relay/{addr}?since=<游标> 自增游标分页，响应带 next_cursor
  DELETE /relay/{addr}            JSON body {"keys":[...]}；兼容 ?before=<ts>
  POST   /relay/{addr}/token      签发信箱密钥
  DELETE /relay/{addr}/token      吊销信箱密钥
认证：节点令牌（server.node_token）或本信箱密钥，二者其一即可。
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ADDR_RE = re.compile(r"^/relay/([0-9a-f]{16})(/token)?$")
ARMOR_HEADER = "-----BEGIN PGP MESSAGE-----"

MAX_ENVELOPE_BYTES = 1024 * 1024
MAX_GET_MESSAGES = 200
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_DELETE_KEYS = 500
MAX_JSON_BODY_BYTES = 64 * 1024

LIMITS = {
    "max_envelope_bytes": MAX_ENVELOPE_BYTES,
    "max_response_bytes": MAX_RESPONSE_BYTES,
    "max_get_messages": MAX_GET_MESSAGES,
    "max_delete_keys": MAX_DELETE_KEYS,
}


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # 静默
        pass

    def _json(self, obj, status=200):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # ---- 存储（模拟一个 Inbox DO：每个信箱一份带游标的消息表） ----

    def _inbox(self, addr: str) -> dict:
        store = self.server.store
        return store.setdefault(
            addr,
            {"messages": {}, "next_seq": 1, "token_hash": None},
        )

    def _bearer(self) -> str:
        auth = self.headers.get("Authorization") or ""
        m = re.match(r"^Bearer\s+(.+)$", auth.strip(), re.I)
        return m.group(1).strip() if m else ""

    def _authorized(self, addr: str) -> bool:
        node = getattr(self.server, "node_token", None)
        inbox = self._inbox(addr)["token_hash"]
        presented = self._bearer()
        # 节点与本信箱都没配令牌 → 完全开放（与 worker/src/inbox.js 同规则）
        if not node and not inbox:
            return True
        if not presented:
            return False
        if node and _hash(presented) == _hash(node):
            return True
        if inbox and _hash(presented) == inbox:
            return True
        return False

    def _node_authorized(self) -> bool:
        node = getattr(self.server, "node_token", None)
        if not node:
            return False
        presented = self._bearer()
        return bool(presented) and _hash(presented) == _hash(node)

    def _read_body(self) -> bytes:
        length = int(self.headers.get("content-length", 0) or 0)
        return self.rfile.read(length) if length else b""

    # ---- 路由 ----

    def _record(self) -> None:
        log = getattr(self.server, "auth_log", None)
        if log is not None:
            log.append(
                {
                    "method": self.command,
                    "path": urlparse(self.path).path,
                    "auth": self.headers.get("Authorization") or "",
                }
            )

    def do_GET(self):
        self._record()
        path = urlparse(self.path).path
        if path == "/health":
            return self._json(
                {
                    "status": "ok",
                    "service": "windhears-relay",
                    "wh_version": 1,
                    "relay_api": 2,
                    "storage": "durable-objects",
                    "storage_bound": True,
                    "node_token_set": bool(getattr(self.server, "node_token", None)),
                    "limits": LIMITS,
                    "time": int(time.time() * 1000),
                }
            )
        m = ADDR_RE.match(path)
        if not m or m.group(2):
            return self._json({"error": "not found"}, 404)
        addr = m.group(1)
        if not self._authorized(addr):
            return self._json({"error": "unauthorized"}, 401)

        qs = parse_qs(urlparse(self.path).query)
        since = int(qs.get("since", ["0"])[0])
        inbox = self._inbox(addr)
        msgs = []
        total = 0
        for seq in sorted(inbox["messages"]):
            if seq <= since:
                continue
            total += 1
            if len(msgs) >= MAX_GET_MESSAGES:
                continue
            item = inbox["messages"][seq]
            msgs.append({"key": item["id"], "ts": item["ts"], "cursor": seq, "envelope": item["envelope"]})
        has_more = total > len(msgs)
        next_cursor = msgs[-1]["cursor"] if msgs else since
        return self._json({"messages": msgs, "has_more": has_more, "next_cursor": next_cursor})

    def do_POST(self):
        self._record()
        path = urlparse(self.path).path
        m = ADDR_RE.match(path)
        if not m:
            return self._json({"error": "not found"}, 404)
        addr = m.group(1)

        # 信箱密钥管理（节点级）
        if m.group(2) == "/token":
            if not getattr(self.server, "node_token", None):
                return self._json({"error": "node token not configured"}, 403)
            if not self._node_authorized():
                return self._json({"error": "unauthorized"}, 401)
            token = secrets.token_urlsafe(24).replace("-", "").replace("_", "")[:32]
            self._inbox(addr)["token_hash"] = _hash(token)
            return self._json({"token": token, "created_at": int(time.time() * 1000)})

        if not self._authorized(addr):
            return self._json({"error": "unauthorized"}, 401)

        raw = self._read_body()
        ctype = (self.headers.get("content-type") or "").split(";")[0].strip()
        if ctype == "application/json":
            if len(raw) > MAX_JSON_BODY_BYTES:
                return self._json({"error": "json body too large"}, 413)
            try:
                body = json.loads(raw)
            except json.JSONDecodeError:
                return self._json({"error": "invalid JSON body"}, 400)
            envelope = body.get("envelope") if isinstance(body, dict) else None
        else:
            try:
                envelope = raw.decode("utf-8")
            except UnicodeDecodeError:
                return self._json({"error": "invalid UTF-8 body"}, 400)

        if not isinstance(envelope, str) or not envelope.startswith(ARMOR_HEADER):
            return self._json({"error": "missing or malformed envelope"}, 400)
        if len(envelope.encode("utf-8")) > MAX_ENVELOPE_BYTES:
            return self._json({"error": "envelope too large"}, 413)

        inbox = self._inbox(addr)
        seq = inbox["next_seq"]
        inbox["next_seq"] = seq + 1
        ts = int(time.time() * 1000)
        key = f"msg:{addr}:{ts:013d}:{uuid.uuid4().hex[:12]}"
        inbox["messages"][seq] = {"id": key, "ts": ts, "envelope": envelope}
        return self._json({"stored": key, "ts": ts, "cursor": seq}, 201)

    def do_DELETE(self):
        self._record()
        path = urlparse(self.path).path
        m = ADDR_RE.match(path)
        if not m:
            return self._json({"error": "not found"}, 404)
        addr = m.group(1)

        if m.group(2) == "/token":
            if not getattr(self.server, "node_token", None):
                return self._json({"error": "node token not configured"}, 403)
            if not self._node_authorized():
                return self._json({"error": "unauthorized"}, 401)
            self._inbox(addr)["token_hash"] = None
            return self._json({"revoked": True})

        if not self._authorized(addr):
            return self._json({"error": "unauthorized"}, 401)

        inbox = self._inbox(addr)
        qs = parse_qs(urlparse(self.path).query)
        raw = self._read_body()

        if "before" in qs:  # 兼容老路径：按时间水位批量删
            before = int(qs["before"][0])
            doomed = [s for s, it in inbox["messages"].items() if it["ts"] <= before]
            for s in doomed:
                del inbox["messages"][s]
            return self._json({"deleted": len(doomed), "has_more": bool(inbox["messages"])})

        keys = []
        if raw:
            try:
                body = json.loads(raw)
            except json.JSONDecodeError:
                return self._json({"error": "invalid JSON body"}, 400)
            if not isinstance(body, dict) or not isinstance(body.get("keys"), list):
                return self._json({"error": "expected { keys: [...] }"}, 400)
            keys = body["keys"]
        if len(keys) > MAX_DELETE_KEYS:
            return self._json({"error": "too many keys"}, 413)

        by_id = {it["id"]: s for s, it in inbox["messages"].items()}
        deleted = 0
        for key in keys:
            seq = by_id.get(key)
            if seq is not None:
                del inbox["messages"][seq]
                deleted += 1
        return self._json({"deleted": deleted, "has_more": bool(inbox["messages"])})


def start_mock_relay(node_token: str | None = None) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.store = {}
    server.node_token = node_token
    server.auth_log = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


# ------------------------------------------------------------------
# 测试辅助：Mock 中继的存储形状是「信箱 → {messages, next_seq, token_hash}」，
# 这里提供几个好用的读写入口，避免测试里到处翻字典。
# ------------------------------------------------------------------


def inbox_of(server, addr: str) -> dict:
    """取某个信箱的状态字典（不存在则创建）。"""
    return server.store.setdefault(addr, {"messages": {}, "next_seq": 1, "token_hash": None})


def message_count(server) -> int:
    """整个 Mock 中继里还存着的密文总条数。"""
    return sum(len(v.get("messages", {})) for v in server.store.values())


def inject_message(server, addr: str, envelope: str, ts: int | None = None) -> dict:
    """绕过 armor 校验直接塞一条消息（用来构造「损坏密文」等场景）。"""
    import time as _time
    import uuid as _uuid

    inbox = inbox_of(server, addr)
    seq = inbox["next_seq"]
    inbox["next_seq"] = seq + 1
    ts = ts if ts is not None else int(_time.time() * 1000)
    key = f"msg:{addr}:{ts:013d}:{_uuid.uuid4().hex[:12]}"
    inbox["messages"][seq] = {"id": key, "ts": ts, "envelope": envelope}
    return {"key": key, "ts": ts, "cursor": seq}
