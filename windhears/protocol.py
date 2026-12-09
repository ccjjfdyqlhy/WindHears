"""消息协议：GPG 信封内的明文 JSON 结构与校验。"""

from __future__ import annotations

import json
import time
import uuid
from typing import Any

from . import WH_VERSION
from .crypto import Identity

CONTENT_TEXT = "text/plain"
CONTENT_IMAGE_PNG = "image/png"
CONTENT_IMAGE_JPEG = "image/jpeg"

IMAGE_TYPES = {CONTENT_IMAGE_PNG, CONTENT_IMAGE_JPEG}

# GPG ASCII armor 相对原文的膨胀系数：base64 是 4/3，再加每 64 字符一个换行、
# 以及 armor 头尾固定开销。用于把「中继允许的密文字节数」换算成「原文上限」。
ARMOR_OVERHEAD_RATIO = 1.34
ARMOR_FIXED_BYTES = 512

# 默认上限（尚未拿到中继声明时用）。真正生效的上限由中继 /health 的 limits 决定，
# 因为 Workers 免费版 10ms CPU 决定了密文不能太大（实测 1.2ms/MB）。
DEFAULT_MAX_ENVELOPE_BYTES = 1024 * 1024

# 兜底的原文上限（客户端侧硬上限，实际会被中继声明的上限进一步收紧）。
MAX_TEXT_BYTES = 512 * 1024
MAX_IMAGE_BYTES = 700 * 1024


def max_raw_bytes(envelope_limit: int | None = None) -> int:
    """给定密文字节上限，算出能塞下的原文上限。"""
    limit = envelope_limit or DEFAULT_MAX_ENVELOPE_BYTES
    return max(1024, int((limit - ARMOR_FIXED_BYTES) / ARMOR_OVERHEAD_RATIO))


class ProtocolError(Exception):
    pass


def build_payload(
    sender: Identity, recipient_comm_addr: str, content_type: str, content: str, attachments: list | None = None
) -> dict[str, Any]:
    return {
        "wh_version": WH_VERSION,
        "sender_display_id": sender.display_id,
        "sender_comm_addr": sender.comm_addr,
        "recipient_comm_addr": recipient_comm_addr,
        "timestamp_ms": int(time.time() * 1000),
        "msg_id": uuid.uuid4().hex,
        "content_type": content_type,
        "content": content,
        "attachments": attachments or [],
    }


def payload_to_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def parse_payload(raw: str) -> dict[str, Any]:
    """解析并校验信封明文。失败抛 ProtocolError。"""
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ProtocolError(f"信封明文不是有效 JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ProtocolError("信封明文结构不正确")
    if payload.get("wh_version") != WH_VERSION:
        raise ProtocolError(f"不支持的协议版本: {payload.get('wh_version')}")
    required = ["sender_comm_addr", "msg_id", "content_type", "content", "timestamp_ms"]
    missing = [k for k in required if k not in payload]
    if missing:
        raise ProtocolError(f"信封缺少字段: {', '.join(missing)}")
    if not isinstance(payload["content"], str):
        raise ProtocolError("content 必须是字符串")
    return payload
