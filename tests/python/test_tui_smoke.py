"""TUI 冒烟测试：用 Textual pilot 无头驱动完整用户流程。

覆盖：首次启动向导创建身份 → Ctrl+, 设置页 → 导入名片（含签名验证与确认弹窗）
→ 输入消息 Ctrl+Enter 发送 → 对端（无 UI 客户端）解密回信 → 重开应用解锁 →
自动同步收到回复。
"""

from __future__ import annotations

import asyncio
import time

from textual.widgets import Input

from mock_relay import message_count, start_mock_relay  # noqa: F401  (conftest 已注入路径)

from windhears import paths
from windhears.app import WindHearsApp
from windhears.card import serialize_card
from windhears.crypto import GpgManager
from windhears.ui.dialogs import ImportPreviewModal, PathPromptModal
from windhears.ui.screens import SettingsScreen, UnlockScreen, WelcomeScreen
from windhears.ui.widgets import MsgInput
from windhears.ui.chat import ChatScreen

ALICE_PW = "alice-pass-123"
BOB_PW = "bob-pass-456"
REPLY = "收到！这是 bob 的回复"


async def wait_for(predicate, pilot, timeout=20.0, interval=0.1) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        await pilot.pause(interval)
        try:
            if predicate():
                return True
        except Exception:
            pass
    return False


def test_tui_full_flow(tmp_path, monkeypatch, relay_server, make_client):
    relay_url = f"http://127.0.0.1:{relay_server.server_address[1]}"
    alice_home = tmp_path / "alice_home"
    monkeypatch.setenv("WINDHEARS_HOME", str(alice_home))
    paths.ensure_dirs()

    # bob（无 UI）：提前建好身份与名片文件
    bob = make_client("bob", BOB_PW)
    card_file = tmp_path / "bob.whcard"
    card_file.write_text(serialize_card(bob.export_card()), encoding="utf-8")

    async def scenario():
        # ---------- 第一次启动：向导 ----------
        app = WindHearsApp()
        async with app.run_test(size=(120, 40)) as pilot:
            assert await wait_for(lambda: isinstance(app.screen, WelcomeScreen), pilot), "应显示欢迎向导"

            app.screen.query_one("#display-id", Input).value = "alice"
            app.screen.query_one("#pw1", Input).value = ALICE_PW
            app.screen.query_one("#pw2", Input).value = ALICE_PW
            app.screen.query_one("#worker-url", Input).value = relay_url
            await pilot.click("#create")
            assert await wait_for(
                lambda: isinstance(app.screen, ChatScreen), pilot, timeout=30
            ), "创建身份后应进入聊天页"
            assert app.identity.display_id == "alice"

            # ---------- Ctrl+, 打开设置 ----------
            await pilot.press("ctrl+comma")
            assert await wait_for(lambda: isinstance(app.screen, SettingsScreen), pilot), "Ctrl+, 应打开设置页"

            # ---------- 导入 bob 的名片 ----------
            await pilot.click("#import-card")
            assert await wait_for(lambda: isinstance(app.screen, PathPromptModal), pilot)
            app.screen.query_one("#path-input", Input).value = str(card_file)
            await pilot.click("#ok")
            assert await wait_for(lambda: isinstance(app.screen, ImportPreviewModal), pilot), "应弹出名片确认页"
            await pilot.click("#yes")
            assert await wait_for(lambda: app.db.contact_count() == 1, pilot), "确认后应写入联系人"
            assert await wait_for(lambda: isinstance(app.screen, SettingsScreen) or isinstance(app.screen, ChatScreen), pilot)

            await pilot.press("escape")
            assert await wait_for(lambda: isinstance(app.screen, ChatScreen), pilot)

            # 侧栏应有 bob
            assert await wait_for(
                lambda: app.current_peer == bob.identity.comm_addr, pilot
            ), "联系人应被自动选中"

            # ---------- 发送消息 ----------
            await pilot.click("#input")
            app.screen.query_one("#input", MsgInput).load_text("你好 bob，来自 TUI 的第一条消息")
            await pilot.press("ctrl+enter")
            assert await wait_for(lambda: message_count(relay_server) == 1, pilot), "密文应到达中继"

        # ---------- bob 解密并回复 ----------
        stats = bob.sync()
        assert stats.decrypted == 1, "bob 应能解密 TUI 发出的消息"
        inbox = bob.db.list_messages(app.identity.comm_addr)
        assert inbox[-1]["plaintext_content"] == "你好 bob，来自 TUI 的第一条消息"

        # bob 回信需要 alice 的名片（headless 生成）
        alice_gpg = GpgManager()
        alice_identity = alice_gpg.load_identity("alice", ALICE_PW)
        from windhears.card import build_card

        alice_card = build_card(
            alice_identity,
            relay_url,
            alice_gpg.export_public_armored(alice_identity.fingerprint),
            lambda d: alice_gpg.sign_detached(d, alice_identity),
        )
        bob.import_card(alice_card)
        bob.send_text(app.identity.comm_addr, REPLY)

        # ---------- 第二次启动：解锁 + 自动同步 ----------
        app2 = WindHearsApp()
        async with app2.run_test(size=(120, 40)) as pilot:
            assert await wait_for(lambda: isinstance(app2.screen, UnlockScreen), pilot), "重开应显示解锁页"
            app2.screen.query_one("#pw", Input).value = ALICE_PW
            await pilot.click("#unlock")
            assert await wait_for(lambda: isinstance(app2.screen, ChatScreen), pilot, timeout=30)
            assert await wait_for(
                lambda: any(
                    m["plaintext_content"] == REPLY
                    for m in app2.db.list_messages(bob.identity.comm_addr)
                ),
                pilot,
                timeout=25,
            ), "自动同步后应收到 bob 的回复"
            # 中继应已被确认删除清空（删除发生在解密入库之后，所以要等它跑完）
            assert await wait_for(lambda: message_count(relay_server) == 0, pilot, timeout=25), (
                "同步完成后中继应被精确清空"
            )

    asyncio.run(scenario())
