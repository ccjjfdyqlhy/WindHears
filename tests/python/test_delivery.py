"""投递目标解析与两级认证的测试。

覆盖 idea.md 对应的三种形态与两条安全约束：
  1. 共享中继：所有联系人共用一个 Worker URL + 节点令牌
  2. 个人节点：每个联系人有自己的 Worker URL + 对方的信箱密钥
  3. 安全约束 A：**本机节点令牌绝不发给第三方 URL**（对方名片里的 worker_url 是可控字段）
  4. 安全约束 B：信箱密钥只通行一个信箱，节点令牌通行全部信箱
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import pytest  # noqa: E402

from mock_relay import start_mock_relay  # noqa: E402
from windhears.relay import RelayClient, RelayIncompatible  # noqa: E402


# ------------------------------------------------------------------
# 安全约束 A：节点令牌不外泄
# ------------------------------------------------------------------


def test_node_token_never_sent_to_third_party_relay(make_client, relay_server):
    """对方的名片指向第三方中继时，我们的节点令牌不能跟过去。

    早期实现把 self.relay.token 一起 POST 到了对方指定的 URL ——
    对方只要把 worker_url 改成自己的服务器，就能收走我们的节点令牌。
    """
    alice = make_client("alice")
    bob = make_client("bob")
    alice.db.set_config("worker_token", "node-secret")

    # 第三方中继（Bob 自己控制的地址）
    third = start_mock_relay()
    third_url = f"http://127.0.0.1:{third.server_address[1]}"
    try:
        alice.import_card(bob.export_card(worker_url=third_url))
        alice.send_text(bob.identity.comm_addr, "你好")

        posts = [e for e in third.auth_log if e["method"] == "POST"]
        assert posts, "应该真的投到了第三方中继（否则这个测试没有意义）"
        for entry in posts:
            assert entry["auth"] == "", f"节点令牌泄漏给了第三方：{entry['auth']!r}"
    finally:
        third.shutdown()


def test_shared_relay_still_uses_node_token(make_client, relay_server):
    """共享中继形态：目标就是本机中继时，照旧使用节点令牌。"""
    alice = make_client("alice")
    bob = make_client("bob")
    alice.db.set_config("worker_token", "node-secret")
    alice.import_card(bob.export_card())  # worker_url 与本机相同

    relay_server.auth_log.clear()
    alice.send_text(bob.identity.comm_addr, "你好")

    posts = [e for e in relay_server.auth_log if e["method"] == "POST"]
    assert posts
    assert posts[0]["auth"] == "Bearer node-secret"


def test_contact_inbox_token_is_used_when_present(make_client, relay_server):
    """个人节点形态：联系人有信箱密钥时用它投递，而不是本机节点令牌。"""
    alice = make_client("alice")
    bob = make_client("bob")
    alice.db.set_config("worker_token", "node-secret")
    alice.import_card(bob.export_card())
    alice.db.set_contact_inbox_token(bob.identity.comm_addr, "bob-inbox-secret")

    relay_server.auth_log.clear()
    alice.send_text(bob.identity.comm_addr, "你好")

    posts = [e for e in relay_server.auth_log if e["method"] == "POST"]
    assert posts
    assert posts[0]["auth"] == "Bearer bob-inbox-secret", "应优先用对方的信箱密钥"


# ------------------------------------------------------------------
# 安全约束 B：两级认证的作用域
# ------------------------------------------------------------------


def test_inbox_token_only_opens_one_inbox(tmp_path):
    """信箱密钥只通行一个信箱；节点令牌通行全部信箱。"""
    secure = start_mock_relay(node_token="node-secret")
    url = f"http://127.0.0.1:{secure.server_address[1]}"
    addr_a = "a1b2c3d4e5f6a7b8"
    addr_b = "f7e6d5c4b3a29180"
    try:
        admin = RelayClient(url, "node-secret")
        token = admin.issue_inbox_token(addr_a)

        # 信箱密钥：能开 A，开不了 B
        inbox_client = RelayClient(url, token)
        assert inbox_client.get_messages(addr_a, 0)["messages"] == []
        with pytest.raises(Exception):
            inbox_client.get_messages(addr_b, 0)

        # 节点令牌：两个信箱都能开
        node_client = RelayClient(url, "node-secret")
        assert node_client.get_messages(addr_a, 0)["messages"] == []
        assert node_client.get_messages(addr_b, 0)["messages"] == []

        # 吊销后信箱密钥立即失效
        admin.revoke_inbox_token(addr_a)
        with pytest.raises(Exception):
            RelayClient(url, token).get_messages(addr_a, 0)
    finally:
        secure.shutdown()


def test_relay_without_node_token_cannot_manage_inbox_tokens(tmp_path):
    """没配节点令牌时禁止签发信箱密钥 —— 否则任何人都能改别人信箱的密钥。"""
    open_relay = start_mock_relay()
    url = f"http://127.0.0.1:{open_relay.server_address[1]}"
    try:
        with pytest.raises(Exception):
            RelayClient(url).issue_inbox_token("a1b2c3d4e5f6a7b8")
    finally:
        open_relay.shutdown()


# ------------------------------------------------------------------
# 版本协商
# ------------------------------------------------------------------


def test_incompatible_relay_reports_clear_error(tmp_path, monkeypatch):
    """老中继（KV 架构，relay_api=1）要给出可操作的错误，而不是静默出错。"""
    import json
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import threading

    class OldHandler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = json.dumps({"status": "ok", "kv_bound": True}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), OldHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}"
        client = RelayClient(url)
        with pytest.raises(RelayIncompatible) as ei:
            client.relay_api()
        assert "relay_api" in str(ei.value)
        assert "DEPLOY.md" in str(ei.value), "错误信息应指向重新部署的文档"
    finally:
        server.shutdown()
