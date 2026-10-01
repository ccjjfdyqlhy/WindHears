"""名片（.whcard）：不含秘密的 JSON + GPG 分离签名。

签名对象是除 sig 外所有字段的规范 JSON 字符串
（sort_keys + 紧凑分隔符 + 不转义非 ASCII）。导入方用名片自带公钥即可验证，
确认名片在传播中未被篡改。
"""

from __future__ import annotations

import json
import time
from typing import Any

from . import WH_VERSION
from .crypto import (
    Identity,
    comm_addr_from_fingerprint,
    format_fingerprint,
    normalize_fingerprint,
    valid_comm_addr,
)


class CardError(Exception):
    """名片解析或验证失败。"""


def canonical_json(card: dict[str, Any]) -> str:
    unsigned = {k: v for k, v in card.items() if k != "sig"}
    return json.dumps(unsigned, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def build_card(identity: Identity, worker_url: str, public_key_armored: str, sign_fn) -> dict[str, Any]:
    """生成名片。sign_fn(canonical_data) 返回 GPG 分离签名 armor。"""
    card = {
        "wh_version": WH_VERSION,
        "display_id": identity.display_id,
        "comm_addr": identity.comm_addr,
        "key_fingerprint": format_fingerprint(identity.fingerprint),
        "public_key_armored": public_key_armored,
        "worker_url": worker_url.rstrip("/"),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    card["sig"] = sign_fn(canonical_json(card))
    return card


def serialize_card(card: dict[str, Any]) -> str:
    return json.dumps(card, ensure_ascii=False, indent=2)


def parse_card(text: str) -> dict[str, Any]:
    try:
        card = json.loads(text)
    except json.JSONDecodeError as exc:
        raise CardError(f"不是有效的 JSON: {exc}") from exc
    if not isinstance(card, dict):
        raise CardError("名片格式不正确")
    required = ["wh_version", "display_id", "comm_addr", "key_fingerprint", "public_key_armored", "sig"]
    missing = [k for k in required if k not in card]
    if missing:
        raise CardError(f"缺少字段: {', '.join(missing)}")
    if card["wh_version"] != WH_VERSION:
        raise CardError(f"不支持的版本: {card['wh_version']}")
    fp = normalize_fingerprint(card["key_fingerprint"])
    if not fp:
        raise CardError("指纹为空")
    if not valid_comm_addr(card.get("comm_addr", "")):
        raise CardError("comm_addr 格式不合法")
    # 一致性自检：comm_addr 必须能从指纹派生出来，防止被拆开替换。
    if comm_addr_from_fingerprint(fp) != card["comm_addr"]:
        raise CardError("comm_addr 与公钥指纹不匹配（名片可疑）")
    return card


def verify_card(card: dict[str, Any], verify_fn) -> str:
    """验证名片签名。verify_fn(sig, data, pubkey) -> (valid, signer_fp)。

    返回验证者的指纹；失败抛 CardError。
    """
    sig = card.get("sig", "")
    if "BEGIN PGP SIGNATURE" not in sig:
        raise CardError("缺少 PGP 签名")
    data = canonical_json(card)
    ok, signer_fp = verify_fn(sig, data, card["public_key_armored"])
    if not ok:
        raise CardError("签名验证失败：名片可能被篡改")
    if signer_fp and signer_fp != normalize_fingerprint(card["key_fingerprint"]):
        raise CardError("签名者与名片指纹不一致")
    return signer_fp


def card_comm_addr8(card: dict[str, Any]) -> str:
    return (card.get("comm_addr") or "")[:8]
