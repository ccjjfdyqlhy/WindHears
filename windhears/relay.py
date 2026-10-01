"""Worker 中继客户端：四个 REST 端点的薄封装，全部只传输密文。"""

from __future__ import annotations

import os
from urllib.parse import urlparse

import httpx

from .crypto import valid_comm_addr

LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}


class RelayError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


def normalize_proxy_url(url: str) -> str:
    """httpx 只认 http(s):// 与 socks5://、socks5h:// 代理协议头。

    常见客户端（如部分 v2rayN 版本）导出的 socks:// 会被 httpx 拒绝，
    这里归一化为等价的 socks5://。填写 direct/none 表示强制直连。
    """
    u = (url or "").strip()
    if u.lower() in ("direct", "none", "off"):
        return "direct"
    if u.lower().startswith("socks://"):
        return "socks5://" + u[len("socks://") :]
    return u


def _host_matches_no_proxy(host: str, no_proxy: str) -> bool:
    for entry in no_proxy.split(","):
        entry = entry.strip().lower().lstrip(".")
        if not entry:
            continue
        if entry == "*" or host == entry or host.endswith("." + entry):
            return True
    return False


def resolve_proxy(explicit: str | None = None, host: str | None = None) -> str | None:
    """解析出站代理：显式配置优先；否则跟随常见环境变量（并归一化）。

    - 回环地址永远直连（本机 Mock 中继/本地调试不受全局代理影响）；
    - 显式填 direct/none 可无视环境变量强制直连；
    - 环境变量优先级：HTTPS_PROXY > ALL_PROXY > HTTP_PROXY（大小写均可）。
    """
    if explicit is not None:
        normalized = normalize_proxy_url(explicit)
        return None if normalized == "direct" else normalized
    if host:
        host = host.lower().rstrip(".")
        if host in LOOPBACK_HOSTS:
            return None
        no_proxy = os.environ.get("NO_PROXY", "") or os.environ.get("no_proxy", "")
        if no_proxy and _host_matches_no_proxy(host, no_proxy):
            return None
    for var in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"):
        value = os.environ.get(var)
        if value:
            return normalize_proxy_url(value) or None
    return None


def _proxy_config_hint(exc: Exception) -> str:
    """把代理配置类异常翻译成可操作的提示。"""
    return (
        f"代理配置无效：{exc}。"
        "支持的格式：http://host:port、socks5://host:port、socks5h://host:port（由代理端解析域名，"
        "workers.dev 存在 DNS 污染时推荐）。注意不是 socks://；"
        "SOCKS 代理需要 pip install 'httpx[socks]'；也可在 设置→Worker→出站代理 填 direct 强制直连。"
    )


class RelayClient:
    def __init__(self, worker_url: str, token: str | None = None, timeout: float = 15.0, proxy: str | None = None):
        self.worker_url = worker_url.rstrip("/")
        self.token = token or None
        self.timeout = timeout
        # 显式传入的 proxy 视为"用户配置"（含 direct 语义）；未传则按环境解析
        if proxy is not None:
            normalized = normalize_proxy_url(proxy)
            self.proxy = None if normalized == "direct" else normalized
        else:
            self.proxy = resolve_proxy(host=urlparse(self.worker_url).hostname)

    def _client(self) -> httpx.Client:
        headers = {"user-agent": "windhears/1.0"}
        if self.token:
            headers["authorization"] = f"Bearer {self.token}"
        kwargs: dict = {"base_url": self.worker_url, "timeout": self.timeout, "headers": headers}
        if self.proxy:
            kwargs["proxy"] = self.proxy
        else:
            # 代理已明确为"直连"：关闭环境代理探测，保证行为确定
            kwargs["trust_env"] = False
        try:
            return httpx.Client(**kwargs)
        except (ValueError, ImportError) as exc:
            raise RelayError(_proxy_config_hint(exc)) from exc

    def _request(self, method: str, path: str, **kwargs) -> httpx.Response:
        try:
            with self._client() as client:
                resp = client.request(method, path, **kwargs)
        except RelayError:
            raise
        except ImportError as exc:  # SOCKS 代理但缺 socksio
            raise RelayError(_proxy_config_hint(exc)) from exc
        except (ValueError, httpx.UnsupportedProtocol) as exc:
            raise RelayError(_proxy_config_hint(exc)) from exc
        except httpx.HTTPError as exc:
            raise RelayError(f"无法连接中继: {exc}") from exc
        if resp.status_code >= 400:
            detail = ""
            try:
                detail = resp.json().get("error", "")
            except Exception:
                detail = resp.text[:200]
            raise RelayError(f"中继返回 {resp.status_code}: {detail}", status=resp.status_code)
        return resp

    def health(self) -> dict:
        return self._request("GET", "/health").json()

    def post_message(self, comm_addr: str, envelope: str) -> dict:
        if not valid_comm_addr(comm_addr):
            raise RelayError(f"非法 comm_addr: {comm_addr!r}")
        return self._request("POST", f"/relay/{comm_addr}", json={"envelope": envelope}).json()

    def get_messages(self, comm_addr: str, since: int = 0) -> dict:
        if not valid_comm_addr(comm_addr):
            raise RelayError(f"非法 comm_addr: {comm_addr!r}")
        return self._request("GET", f"/relay/{comm_addr}", params={"since": since}).json()

    def delete_before(self, comm_addr: str, before: int) -> dict:
        if not valid_comm_addr(comm_addr):
            raise RelayError(f"非法 comm_addr: {comm_addr!r}")
        return self._request("DELETE", f"/relay/{comm_addr}", params={"before": before}).json()
