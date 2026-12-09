"""启动同步管线（游标分页 → 解密验签入库 → 精确确认删除 → 本地保留期清理）。

纯函数式实现，方便在 Textual thread worker 中调用与测试：
    版本协商 → 健康检查 → 拉取新消息 → 解密验签入库 → 精确删除 → 本地保留期清理

两处与 KV 版的关键差异：
1. 水位用中继侧的自增游标（cursor），不是时间戳。时间戳水位会漏掉「同一毫秒
   到达的多条消息」——DO 强一致后这个碰撞从罕见变成常见。
2. 确认删除用 key 列表，不用 ?before= 时间水位。时间水位会连带删掉并发到达、
   还没被我们看到的消息。
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from .crypto import CryptoError, GpgManager, Identity
from .database import Database
from .protocol import ProtocolError, parse_payload
from .relay import RelayClient, RelayError, RelayIncompatible

# 单轮同步最多翻页次数，防止异常情况下无限循环（KV 免费额度保护）。
MAX_SYNC_PAGES = 30


@dataclass
class SyncStats:
    offline: bool = False
    incompatible: bool = False
    error: str = ""
    fetched: int = 0        # 从中继拉到的密文条数
    decrypted: int = 0      # 成功解密入库条数
    undecryptable: int = 0  # 解密失败暂存条数
    deleted: int = 0        # 从中继确认删除条数
    pages: int = 0
    cursor: int = 0         # 本轮结束时的同步游标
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

    # ---- 版本协商 + 健康检查 ----
    try:
        relay.relay_api()
    except RelayIncompatible as exc:
        stats.incompatible = True
        stats.error = str(exc)
        return stats
    except RelayError as exc:
        stats.offline = True
        stats.error = str(exc)
        return stats

    known_fingerprints = {c["comm_addr"]: c["fingerprint"] for c in db.list_contacts()}
    cursor = db.get_relay_cursor(relay.worker_url, my_addr)

    # ---- 拉取 → 解密入库 → 精确删除（逐页） ----
    for _ in range(MAX_SYNC_PAGES):
        try:
            page = relay.get_messages(my_addr, since=cursor)
        except RelayError as exc:
            stats.error = str(exc)
            break
        stats.pages += 1
        messages = page.get("messages") or []
        if not messages:
            break

        # 本页我们「接手」过的 key：无论是解密成功、还是解密失败已本地留底，
        # 都要从中继删掉 —— 否则会烂在中继里（KV 版的老 bug：水位推进了但删除
        # 水位只跟成功解密者走，解不开的密文既删不掉也再也拉不到）。
        handled_keys: list[str] = []

        for item in messages:
            stats.fetched += 1
            relay_key = item.get("key") or ""
            ts = int(item.get("ts") or 0)
            item_cursor = int(item.get("cursor") or 0)
            if item_cursor > cursor:
                cursor = item_cursor
            if not relay_key:
                continue
            if db.has_relay_key(relay_key):
                # 之前已入库但没删成功（上次同步中途失败）：这次一并删掉
                handled_keys.append(relay_key)
                continue
            try:
                payload, verified = process_envelope(gpg, identity, item.get("envelope", ""), known_fingerprints)
            except (CryptoError, ProtocolError) as exc:
                # 本地留底（undecryptable 表里存着密文本身），所以可以从中继删掉
                db.add_undecryptable(relay_key, item.get("envelope", ""), ts, str(exc))
                stats.undecryptable += 1
                handled_keys.append(relay_key)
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
            handled_keys.append(relay_key)

        # ---- 精确删除：只删我们明确处理过的 key ----
        if handled_keys:
            try:
                result = relay.delete_messages(my_addr, handled_keys)
                stats.deleted += int(result.get("deleted", 0))
            except RelayError as exc:
                stats.error = str(exc)
                # 删除失败不中断：下轮同步 has_relay_key 去重，不会重复入库

        db.set_relay_cursor(relay.worker_url, my_addr, cursor)
        stats.cursor = cursor
        if not page.get("has_more"):
            break

    # ---- 本地保留期清理 ----
    stats.purged_local = apply_retention(db)
    return stats


def apply_retention(db: Database) -> int:
    """本地消息保留期清理；-1 表示永久保留。"""
    hours = int(db.get_config("retention_hours", "720") or 720)
    if hours < 0:
        return 0
    cutoff = int(time.time() * 1000) - hours * 3600 * 1000
    return db.purge_before(cutoff)
