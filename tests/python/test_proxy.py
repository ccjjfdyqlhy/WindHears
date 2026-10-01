"""出站代理解析与归一化测试（httpx 不认 socks:// 等常见误配）。"""

from __future__ import annotations

import pytest

from windhears.relay import RelayClient, RelayError, normalize_proxy_url, resolve_proxy

PROXY_VARS = ("ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy")


@pytest.fixture(autouse=True)
def clean_proxy_env(monkeypatch):
    """隔离全局代理环境变量，逐测试显式设置。"""
    for var in PROXY_VARS:
        monkeypatch.delenv(var, raising=False)


def test_normalize_socks_scheme():
    assert normalize_proxy_url("socks://127.0.0.1:10808") == "socks5://127.0.0.1:10808"
    assert normalize_proxy_url("SOCKS://127.0.0.1:10808") == "socks5://127.0.0.1:10808"
    assert normalize_proxy_url("socks5://127.0.0.1:10808") == "socks5://127.0.0.1:10808"
    assert normalize_proxy_url("socks5h://127.0.0.1:10808") == "socks5h://127.0.0.1:10808"
    assert normalize_proxy_url("http://127.0.0.1:10809") == "http://127.0.0.1:10809"
    assert normalize_proxy_url(" direct ") == "direct"
    assert normalize_proxy_url("none") == "direct"


def test_explicit_proxy_wins_and_normalizes():
    assert resolve_proxy(explicit="socks://10.0.0.1:1080", host="example.com") == "socks5://10.0.0.1:1080"
    # 显式 direct：无视环境变量强制直连
    assert resolve_proxy(explicit="direct", host="example.com") is None


def test_loopback_always_direct(monkeypatch):
    monkeypatch.setenv("ALL_PROXY", "socks5://10.0.0.1:1080")
    assert resolve_proxy(host="127.0.0.1") is None
    assert resolve_proxy(host="localhost") is None
    assert resolve_proxy(host="::1") is None
    assert resolve_proxy(host="example.com") == "socks5://10.0.0.1:1080"


def test_no_proxy_env(monkeypatch):
    monkeypatch.setenv("ALL_PROXY", "socks5://10.0.0.1:1080")
    monkeypatch.setenv("NO_PROXY", "internal.corp,example.com")
    assert resolve_proxy(host="example.com") is None
    assert resolve_proxy(host="www.example.com") is None  # 域名后缀
    assert resolve_proxy(host="other.com") == "socks5://10.0.0.1:1080"
    monkeypatch.setenv("NO_PROXY", "*")
    assert resolve_proxy(host="anything.io") is None


def test_env_precedence(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://p3:3")
    assert resolve_proxy(host="example.com") == "http://p3:3"
    monkeypatch.setenv("ALL_PROXY", "socks://p2:2")
    assert resolve_proxy(host="example.com") == "socks5://p2:2"  # 同时归一化
    monkeypatch.setenv("https_proxy", "socks5h://p1:1")  # 小写也认，HTTPS 最优先
    assert resolve_proxy(host="example.com") == "socks5h://p1:1"


def test_relayclient_uses_normalized_proxy(monkeypatch):
    monkeypatch.setenv("ALL_PROXY", "socks://10.0.0.1:10808")
    c = RelayClient("https://relay.example.com")
    assert c.proxy == "socks5://10.0.0.1:10808"

    c2 = RelayClient("https://relay.example.com", proxy="socks://10.0.0.2:1080")
    assert c2.proxy == "socks5://10.0.0.2:1080"

    # 回环 worker：即使全局代理存在也直连
    c3 = RelayClient("http://127.0.0.1:9999")
    assert c3.proxy is None


def test_invalid_proxy_scheme_gives_actionable_error():
    c = RelayClient("https://relay.example.com", proxy="ftp://10.0.0.1:21")
    with pytest.raises(RelayError) as ei:
        c.health()
    assert "socks5" in str(ei.value)
    assert "direct" in str(ei.value)


def test_health_via_mock_relay_with_hostile_proxy_env(monkeypatch, relay_server):
    """全局环境是被误配的 socks:// 时，回环 Mock 中继仍应直连可达。"""
    from mock_relay import start_mock_relay  # noqa: F401

    monkeypatch.setenv("ALL_PROXY", "socks://10.9.9.9:1080")
    import threading
    from http.server import ThreadingHTTPServer

    import sys
    sys.path.insert(0, "tests/python")
    from mock_relay import _Handler

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.store = {}
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}"
        assert RelayClient(url).health()["status"] == "ok"
    finally:
        server.shutdown()
