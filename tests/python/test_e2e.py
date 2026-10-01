"""双端端到端测试：alice ↔ bob 通过 Mock 中继完整收发，覆盖同步、确认删除、
无法解密密文暂存、未验证发件人等路径。"""

from __future__ import annotations

import time


def test_full_exchange_between_two_clients(make_client, relay_server):
    alice = make_client("alice")
    bob = make_client("bob")

    # 交换名片
    bob.import_card(alice.export_card())
    alice.import_card(bob.export_card())

    # alice → bob
    alice.send_text(bob.identity.comm_addr, "你好 bob，这是第一条 WindHears 消息")
    assert len(relay_server.store) == 1  # bob 的收件箱里有一封密文

    stats = bob.sync()
    assert stats.decrypted == 1
    assert stats.offline is False
    msgs = bob.db.list_messages(alice.identity.comm_addr)
    assert len(msgs) == 1
    assert msgs[0]["plaintext_content"] == "你好 bob，这是第一条 WindHears 消息"
    assert msgs[0]["sender_verified"] == 1  # alice 的签名与名片指纹一致
    assert msgs[0]["direction"] == "in"

    # 第五步：确认删除——中继上 bob 的密文应已被清掉
    assert len(relay_server.store) == 0
    # 第二次同步不应重复入库
    assert bob.sync().decrypted == 0

    # bob → alice 回信
    bob.send_text(alice.identity.comm_addr, "收到，alice！")
    stats = alice.sync()
    assert stats.decrypted == 1
    reply = alice.db.list_messages(bob.identity.comm_addr)
    assert reply[-1]["plaintext_content"] == "收到，alice！"
    assert len(relay_server.store) == 0


def test_sync_offline_when_relay_down(make_client, relay_server):
    alice = make_client("alice")
    relay_server.shutdown()
    stats = alice.sync()
    assert stats.offline is True
    assert stats.error


def test_undecryptable_envelope_is_quarantined(make_client, relay_server):
    alice = make_client("alice")
    bob = make_client("bob")
    bob_addr = bob.identity.comm_addr

    # 直接往 bob 的收件箱投一封"损坏"的密文（armor 头合法但内容无效）
    ts = int(time.time() * 1000)
    relay_server.store[f"msg:{bob_addr}:{ts:013d}:deadbeefdead"] = (
        "-----BEGIN PGP MESSAGE-----\n\ngarbage\n=xxxx\n-----END PGP MESSAGE-----"
    )
    stats = bob.sync()
    assert stats.undecryptable == 1
    assert stats.decrypted == 0
    assert bob.db.undecryptable_count() == 1
    # 暂存后不重复处理
    assert bob.sync().undecryptable == 0
    # 无法解密的密文不会被确认删除（低于解密水位才清理；这里没有解密任何消息）
    assert len(relay_server.store) == 1


def test_delete_confirmed_only_up_to_decrypted_watermark(make_client, relay_server):
    """按解密水位确认删除：水位线（含更早的坏消息）都会从中继清除，
    坏消息的密文副本保留在本地 undecryptable 表中供检查。"""
    alice = make_client("alice")
    bob = make_client("bob")
    alice.import_card(bob.export_card())  # alice 需要 bob 的公钥才能加密
    bob.import_card(alice.export_card())
    bob_addr = bob.identity.comm_addr

    bad_ts = int(time.time() * 1000)
    relay_server.store[f"msg:{bob_addr}:{bad_ts:013d}:badbadbadba"] = (
        "-----BEGIN PGP MESSAGE-----\n\ngarbage\n=xxxx\n-----END PGP MESSAGE-----"
    )
    alice.send_text(bob_addr, "good one")
    stats = bob.sync()
    assert stats.decrypted == 1 and stats.undecryptable == 1
    # 中继上已按水位清空，坏消息副本在本地
    assert len(relay_server.store) == 0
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
