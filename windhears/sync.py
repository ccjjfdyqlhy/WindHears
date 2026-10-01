"""启动同步管线（设计文档第八节）。

纯函数式实现，方便在 Textual thread worker 中调用与测试：
    健康检查 → 拉取新消息 → 解密验签入库 → 确认删除 → 本地保留期清理
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from .crypto import CryptoError, GpgManager, Identity
from .database import Database
from .protocol import ProtocolError, parse_payload
from .relay import RelayClient, RelayError

# 单轮同步最多翻页次数，防止异常情况下无限循环（KV 免费额度保护）。
MAX_SYNC_PAGES = 30


@dataclass
class SyncStats:
    offline: bool = False
    error: str = ""
    fetched: int = 0        # 从中继拉到的密文条数
    decrypted: int = 0      # 成功解密入库条数
    undecryptable: int = 0  # 解密失败暂存条数
    deleted: int = 0        # 从中继确认删除条数
    pages: int = 0
    messages_by_peer: dict = field(default_factory=dict)  # 本轮有新消息的 peer -> 条数
    purged_local: int = 0


def process_envelope(gpg: GpgManager, identity: Identity, armored: str, known_fingerprints: dict[str, str]):
    """解密 + 验签 + 解析单个信封。

    返回 (payload, verified) 或抛异常（CryptoError/ProtocolError）。
    verified=True 表示签名指纹与本地已知联系人指纹一致。
    """
    plaintext, sigs = gpg.decrypt_envelope(armored, identity.passphrase)
    payload = parse_payload(plaintext)
    valid_fps = {s["fingerprint"] for s in sigs if s["valid"]}
    expected_fp = known_fingerprints.get(payload["sender_comm_addr"], "")
    verified = bool(expected_fp and expected_fp in valid_fps)
    return payload, verified


def run_sync(gpg: GpgManager, identity: Identity, db: Database, relay: RelayClient) -> SyncStats:
    stats = SyncStats()
    my_addr = identity.comm_addr

    # ---- 第二步：健康检查 ----
    try:
        relay.health()
    except RelayError as exc:
        stats.offline = True
        stats.error = str(exc)
        return stats

    known_fingerprints = {c["comm_addr"]: c["fingerprint"] for c in db.list_contacts()}
    last_sync = int(db.get_config("last_sync_ts", "0") or 0)
    watermark = last_sync  # 已确认处理到的时间位（用于 since 续传）

    # ---- 第三至五步：拉取 → 解密入库 → 确认删除（逐页） ----
    for _ in range(MAX_SYNC_PAGES):
        try:
            page = relay.get_messages(my_addr, since=watermark)
        except RelayError as exc:
            stats.error = str(exc)
            break
        stats.pages += 1
        if not page.get("messages"):
            break
        page_max_dec = 0  # 本页成功解密的最大 KV 时间戳
        for item in page.get("messages", []):
            stats.fetched += 1
            relay_key = item["key"]
            ts = int(item["ts"])
            watermark = max(watermark, ts)
            if db.has_relay_key(relay_key):
                continue  # 上轮已入库但未及删除的密文
            try:
                payload, verified = process_envelope(gpg, identity, item["envelope"], known_fingerprints)
            except (CryptoError, ProtocolError) as exc:
                db.add_undecryptable(relay_key, item["envelope"], ts, str(exc))
                stats.undecryptable += 1
                continue
            peer = payload["sender_comm_addr"]
            inserted = db.add_message(
                msg_id=payload["msg_id"],
                peer_comm_addr=peer,
                direction="in",
                content_type=payload["content_type"],
                plaintext_content=payload["content"],
                timestamp_ms=int(payload["timestamp_ms"]),
                relay_key=relay_key,
                sender_verified=verified,
            )
            if inserted:
                stats.decrypted += 1
                stats.messages_by_peer[peer] = stats.messages_by_peer.get(peer, 0) + 1
            page_max_dec = max(page_max_dec, ts)

        # ---- 第五步：确认删除（只按成功解密的最高水位） ----
        if page_max_dec > 0:
            try:
                result = relay.delete_before(my_addr, before=page_max_dec)
                stats.deleted += int(result.get("deleted", 0))
            except RelayError as exc:
                stats.error = str(exc)
                # 删除失败不中断：下轮同步 has_relay_key 去重，不会重复入库

        db.set_config("last_sync_ts", str(watermark))
        if not page.get("has_more"):
            break

    # ---- 第六步：本地保留期清理 ----
    stats.purged_local = apply_retention(db)
    return stats


def apply_retention(db: Database) -> int:
    """本地消息保留期清理；-1 表示永久保留。"""
    hours = int(db.get_config("retention_hours", "720") or 720)
    if hours < 0:
        return 0
    cutoff = int(time.time() * 1000) - hours * 3600 * 1000
    return db.purge_before(cutoff)
