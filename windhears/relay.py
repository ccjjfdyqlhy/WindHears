"""Worker 中继客户端：盲中继 REST 端点的薄封装，全部只传输密文。

对应 Worker 的 relay_api = 2：
  POST   /relay/{addr}            body 直接是 armored 密文（裸 body，不做 JSON 包装）
  GET    /relay/{addr}?since=<游标> 按自增游标分页，响应带 next_cursor
  DELETE /relay/{addr}            body {"keys":[...]} 精确删除已确认消费的密文
  POST   /relay/{addr}/token      签发本信箱密钥（需节点令牌）
  DELETE /relay/{addr}/token      吊销本信箱密钥（需节点令牌）

为什么投递用裸 body：Workers 免费版每次请求只有 10ms CPU，JSON.parse 会在大密文上
额外吃掉可观的时间（实测约 1ms/MB）。裸 body 路径只多一次字符串读取，省掉整串解析。
"""

from __future__ import annotations

import os
from urllib.parse import urlparse

import httpx

from .crypto import valid_comm_addr

LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}

# 客户端要求的中继协议版本。relay_api < 2 的中继是 KV 架构，
# 游标分页与精确删除都不可用，与其静默出错不如直接报明确错误。
RELAY_API_MIN = 2


class RelayError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class RelayIncompatible(RelayError):
    """中继版本与客户端不兼容。"""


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
        "支持的格式：http://host:port、socks5://host:port、socks5h://host:port（由代理解析域名，"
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
        self._api_version: int | None = None
        self._health_cache: dict | None = None
        self._health_at: float = 0.0

    def _client(self) -> httpx.Client:
        headers = {"user-agent": "windhears/2.0"}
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

    # ---- 健康检查与版本协商 ----

    def health(self, refresh: bool = False) -> dict:
        """健康检查（默认缓存 60 秒，避免每次同步都多打一次请求）。"""
        import time as _time

        if not refresh and self._health_cache is not None and (_time.monotonic() - self._health_at) < 60:
            return self._health_cache
        data = self._request("GET", "/health").json()
        self._health_cache = data
        self._health_at = _time.monotonic()
        return data

    def relay_api(self) -> int:
        """中继协议版本（带缓存）。低于 RELAY_API_MIN 时抛 RelayIncompatible。"""
        if self._api_version is None:
            data = self.health()
            self._api_version = int(data.get("relay_api", 1) or 1)
        if self._api_version < RELAY_API_MIN:
            raise RelayIncompatible(
                f"中继版本过旧（relay_api={self._api_version}，需要 ≥{RELAY_API_MIN}）。"
                "请重新部署 Worker（见 DEPLOY.md），或把设置里的 Worker URL 换回新版中继。"
            )
        return self._api_version

    def limits(self) -> dict:
        """中继声明的容量上限（单条密文字节数等）。拿不到时返回空 dict。"""
        try:
            return dict(self.health().get("limits") or {})
        except RelayError:
            return {}

    # ---- 消息 ----

    def post_message(self, comm_addr: str, envelope: str) -> dict:
        if not valid_comm_addr(comm_addr):
            raise RelayError(f"非法 comm_addr: {comm_addr!r}")
        # 裸 body：armored 密文本身，不做 JSON 包装（省掉 Worker 端的 JSON 解析 CPU）
        resp = self._request(
            "POST",
            f"/relay/{comm_addr}",
            content=envelope.encode("utf-8"),
            headers={"content-type": "application/octet-stream"},
        )
        return resp.json()

    def get_messages(self, comm_addr: str, since: int = 0) -> dict:
        if not valid_comm_addr(comm_addr):
            raise RelayError(f"非法 comm_addr: {comm_addr!r}")
        return self._request("GET", f"/relay/{comm_addr}", params={"since": int(since)}).json()

    def delete_messages(self, comm_addr: str, keys: list[str]) -> dict:
        """精确删除已确认消费的密文。

        用 key 列表而不是时间水位：时间水位会连带删掉并发到达、还没被我们看到的消息。
        """
        if not valid_comm_addr(comm_addr):
            raise RelayError(f"非法 comm_addr: {comm_addr!r}")
        if not keys:
            return {"deleted": 0, "has_more": False}
        return self._request(
            "DELETE", f"/relay/{comm_addr}", json={"keys": list(keys)}
        ).json()

    # ---- 信箱密钥（节点级令牌管理） ----

    def issue_inbox_token(self, comm_addr: str) -> str:
        """签发本信箱密钥。明文只在这里返回一次，中继侧只留哈希。"""
        if not valid_comm_addr(comm_addr):
            raise RelayError(f"非法 comm_addr: {comm_addr!r}")
        data = self._request("POST", f"/relay/{comm_addr}/token").json()
        token = data.get("token")
        if not token:
            raise RelayError("中继未返回信箱密钥")
        return token

    def revoke_inbox_token(self, comm_addr: str) -> None:
        if not valid_comm_addr(comm_addr):
            raise RelayError(f"非法 comm_addr: {comm_addr!r}")
        self._request("DELETE", f"/relay/{comm_addr}/token")
