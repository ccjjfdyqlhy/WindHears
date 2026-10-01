"""核心单元测试：comm_addr、密钥生成、信封加解密验签、名片签名、SQLCipher、保留期。"""

from __future__ import annotations

import base64
import json
import time

import pytest

from windhears import config
from windhears.card import CardError, build_card, canonical_json, parse_card, serialize_card, verify_card
from windhears.crypto import (
    CryptoError,
    GpgManager,
    comm_addr_from_fingerprint,
    normalize_fingerprint,
)
from windhears.database import Database, WrongPassphrase
from windhears.paths import db_path
from windhears.protocol import CONTENT_TEXT, ProtocolError, parse_payload
from windhears.sync import apply_retention


def test_comm_addr_is_sha256_prefix_of_fingerprint():
    fp = "A1B2C3D4E5F67890A1B2C3D4E5F67890A1B2C3D4"
    addr = comm_addr_from_fingerprint(fp)
    import hashlib

    assert addr == hashlib.sha256(fp.encode()).hexdigest()[:16]
    # 指纹带空格/小写也能归一
    assert comm_addr_from_fingerprint("a1b2 c3d4 e5f6 7890 a1b2 c3d4 e5f6 7890 a1b2 c3d4") == addr


def test_identity_generation_and_persistence(wh_home):
    gpg = GpgManager()
    identity = gpg.create_identity("alice", "password123")
    assert len(identity.fingerprint) == 40
    assert len(identity.comm_addr) == 16
    # 重新加载：口令正确可解锁
    again = gpg.load_identity("alice", "password123")
    assert again.fingerprint == identity.fingerprint
    assert again.comm_addr == identity.comm_addr
    # 错误口令的拒绝由数据库层权威保证（见 test_sqlcipher_wrong_passphrase_rejected）；
    # GPG 层受 gpg-agent 口令缓存影响，不做确定性断言。


def test_envelope_roundtrip_with_signature(wh_home):
    gpg = GpgManager()
    alice = gpg.create_identity("alice", "pw-alice-123")
    bob = gpg.create_identity("bob", "pw-bob-1234")
    gpg.import_public(gpg.export_public_armored(alice.fingerprint))  # bob 的 keyring 需要 alice 公钥

    payload = {
        "wh_version": 1,
        "sender_comm_addr": alice.comm_addr,
        "msg_id": "abc123",
        "content_type": CONTENT_TEXT,
        "content": "你好，WindHears",
        "timestamp_ms": int(time.time() * 1000),
    }
    armored = gpg.encrypt_envelope(json.dumps(payload, ensure_ascii=False), bob.fingerprint, alice)
    assert armored.startswith("-----BEGIN PGP MESSAGE-----")

    plaintext, sigs = gpg.decrypt_envelope(armored, "pw-bob-1234")
    parsed = parse_payload(plaintext)
    assert parsed["content"] == "你好，WindHears"
    assert normalize_fingerprint(alice.fingerprint) in {s["fingerprint"] for s in sigs if s["valid"]}


def test_tampered_envelope_fails(wh_home):
    gpg = GpgManager()
    alice = gpg.create_identity("alice", "pw-alice-123")
    bob = gpg.create_identity("bob", "pw-bob-1234")
    armored = gpg.encrypt_envelope("hello", bob.fingerprint, alice)
    lines = armored.splitlines()
    # 篡改密文体中间一行
    body_idx = 4
    corrupted = armored.replace(lines[body_idx], lines[body_idx][::-1], 1)
    with pytest.raises(CryptoError):
        gpg.decrypt_envelope(corrupted, "pw-bob-1234")


def test_payload_validation(wh_home):
    with pytest.raises(ProtocolError):
        parse_payload("not json")
    with pytest.raises(ProtocolError):
        parse_payload(json.dumps({"wh_version": 2, "msg_id": "x", "content": "y", "content_type": "t", "timestamp_ms": 1, "sender_comm_addr": "0" * 16}))
    ok = parse_payload(
        json.dumps({"wh_version": 1, "msg_id": "x", "content": "y", "content_type": "text/plain", "timestamp_ms": 1, "sender_comm_addr": "0" * 16})
    )
    assert ok["msg_id"] == "x"


def test_card_sign_verify_and_tamper_detection(wh_home):
    gpg = GpgManager()
    alice = gpg.create_identity("alice", "pw-alice-123")
    bob = gpg.create_identity("bob", "pw-bob-1234")

    pubkey = gpg.export_public_armored(alice.fingerprint)
    card = build_card(
        alice, "https://relay.example.com", pubkey, lambda d: gpg.sign_detached(d, alice)
    )
    # bob 用名片自带公钥即可验证
    parsed = parse_card(serialize_card(card))
    verify_card(parsed, gpg.verify_detached)
    assert canonical_json(parsed).startswith("{")

    # 篡改 worker_url → 签名失效
    tampered = dict(card)
    tampered["worker_url"] = "https://evil.example.com"
    with pytest.raises(CardError):
        verify_card(tampered, gpg.verify_detached)

    # comm_addr 与指纹不匹配 → 解析即拒绝
    bad = dict(card)
    bad["comm_addr"] = "0" * 16
    with pytest.raises(CardError):
        parse_card(serialize_card(bad))


def test_sqlcipher_wrong_passphrase_rejected(wh_home):
    sidecar = config.create_sidecar("alice", "F" * 40, "a" * 16)
    hex_key = config.derive_db_key("correct-horse", sidecar.argon2)
    db = Database(db_path(), hex_key)
    db.set_config("k", "v")
    db.close()

    bad_key = config.derive_db_key("wrong-pass", sidecar.argon2)
    with pytest.raises(WrongPassphrase):
        Database(db_path(), bad_key)

    db2 = Database(db_path(), hex_key)
    assert db2.get_config("k") == "v"
    db2.close()


def test_contact_and_message_crud(wh_home):
    db = Database(db_path(), "ab" * 32)
    db.upsert_contact("a" * 16, "alice", "F" * 40, "PUBKEY", "https://r1")
    db.upsert_contact("a" * 16, "alice2", "F" * 40, "PUBKEY", "https://r2")  # upsert 覆盖
    contacts = db.list_contacts()
    assert len(contacts) == 1 and contacts[0]["display_id"] == "alice2"

    now = int(time.time() * 1000)
    assert db.add_message("m1", "a" * 16, "in", "text/plain", "hi", now, "rk1", True)
    assert not db.add_message("m1", "a" * 16, "in", "text/plain", "hi", now, "rk1", True)  # 去重
    assert db.has_relay_key("rk1")
    assert len(db.list_messages("a" * 16)) == 1
    db.close()


def test_retention_purge(wh_home):
    db = Database(db_path(), "ab" * 32)
    now = int(time.time() * 1000)
    db.add_message("old", "a" * 16, "in", "text/plain", "old", now - 48 * 3600 * 1000, "rk-old", True)
    db.add_message("new", "a" * 16, "in", "text/plain", "new", now, "rk-new", True)
    db.set_config("retention_hours", "24")
    purged = apply_retention(db)
    assert purged == 1
    assert [m["msg_id"] for m in db.list_messages("a" * 16)] == ["new"]
    # 永久模式
    db.set_config("retention_hours", "-1")
    assert apply_retention(db) == 0
    db.close()
