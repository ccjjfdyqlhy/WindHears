"""双端端到端测试：alice ↔ bob 通过 Mock 中继完整收发，覆盖同步、精确确认删除、
无法解密密文暂存、未验证发件人等路径。"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from mock_relay import inject_message, message_count  # noqa: E402

GARBAGE = "-----BEGIN PGP MESSAGE-----\n\ngarbage\n=xxxx\n-----END PGP MESSAGE-----"


def test_full_exchange_between_two_clients(make_client, relay_server):
    alice = make_client("alice")
    bob = make_client("bob")

    # 交换名片
    bob.import_card(alice.export_card())
    alice.import_card(bob.export_card())

    # alice → bob
    alice.send_text(bob.identity.comm_addr, "你好 bob，这是第一条 WindHears 消息")
    assert message_count(relay_server) == 1  # bob 的收件箱里有一封密文

    stats = bob.sync()
    assert stats.decrypted == 1
    assert stats.offline is False
    msgs = bob.db.list_messages(alice.identity.comm_addr)
    assert len(msgs) == 1
    assert msgs[0]["plaintext_content"] == "你好 bob，这是第一条 WindHears 消息"
    assert msgs[0]["sender_verified"] == 1  # alice 的签名与名片指纹一致
    assert msgs[0]["direction"] == "in"

    # 确认删除——中继上 bob 的密文应已被精确清掉
    assert message_count(relay_server) == 0
    # 第二次同步不应重复入库
    assert bob.sync().decrypted == 0

    # bob → alice 回信
    bob.send_text(alice.identity.comm_addr, "收到，alice！")
    stats = alice.sync()
    assert stats.decrypted == 1
    reply = alice.db.list_messages(bob.identity.comm_addr)
    assert reply[-1]["plaintext_content"] == "收到，alice！"
    assert message_count(relay_server) == 0


def test_sync_offline_when_relay_down(make_client, relay_server):
    alice = make_client("alice")
    relay_server.shutdown()
    stats = alice.sync()
    assert stats.offline is True
    assert stats.error


def test_undecryptable_envelope_is_quarantined(make_client, relay_server):
    """解不开的密文：本地留底（undecryptable 表），并从中继清掉。

    KV 版的老行为是「解不开的密文永远删不掉、又因为水位推进而再也拉不到」，
    结果就是烂在中继里占空间。游标 + 精确删除的版本修掉了这一点：
    我们既然已经在本地留了密文副本，就可以放心从中继删除。
    """
    alice = make_client("alice")
    bob = make_client("bob")

    inject_message(relay_server, bob.identity.comm_addr, GARBAGE)
    assert message_count(relay_server) == 1

    stats = bob.sync()
    assert stats.undecryptable == 1
    assert stats.decrypted == 0
    assert bob.db.undecryptable_count() == 1
    # 暂存后不重复处理
    assert bob.sync().undecryptable == 0
    # 密文副本留在了本地，中继上不再占位
    assert message_count(relay_server) == 0
    assert bob.db.undecryptable_count() == 1


def test_delete_is_exact_not_time_watermark(make_client, relay_server):
    """精确删除：只删我们明确处理过的 key。

    老实现按时间水位删（?before=ts），会把并发到达、还没被我们看到的消息一起删掉。
    """
    alice = make_client("alice")
    bob = make_client("bob")
    alice.import_card(bob.export_card())  # alice 需要 bob 的公钥才能加密
    bob.import_card(alice.export_card())

    inject_message(relay_server, bob.identity.comm_addr, GARBAGE)
    alice.send_text(bob.identity.comm_addr, "good one")

    stats = bob.sync()
    assert stats.decrypted == 1 and stats.undecryptable == 1
    # 两条都被我们接手过（一条解密成功、一条本地留底），因此都从中继清掉
    assert message_count(relay_server) == 0
    assert bob.db.undecryptable_count() == 1
    # 再次同步不会重复处理
    again = bob.sync()
    assert again.decrypted == 0 and again.undecryptable == 0


def test_unverified_sender_flagged(make_client, relay_server):
    """没有交换名片时，消息能解密但会被标记为未验证。

    （alice 持有 bob 的名片所以能加密投递；bob 没有 alice 的名片，
    解密后无法把签名指纹对应到已知联系人。）"""
    alice = make_client("alice")
    bob = make_client("bob")
    alice.import_card(bob.export_card())
    alice.send_text(bob.identity.comm_addr, "stranger message")
    stats = bob.sync()
    assert stats.decrypted == 1
    msgs = bob.db.list_messages(alice.identity.comm_addr)
    assert msgs[0]["sender_verified"] == 0
