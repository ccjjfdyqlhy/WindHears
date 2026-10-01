"""可复用 UI 组件：消息气泡、状态栏、输入框（发送键模式可切换）。"""

from __future__ import annotations

from datetime import datetime

from rich.markup import escape
from textual.containers import Horizontal, Vertical
from textual.widgets import Label, Markdown, Static, TextArea

from ..imaging import make_image_widget
from ..protocol import IMAGE_TYPES


def format_ts(ms: int) -> str:
    dt = datetime.fromtimestamp(ms / 1000)
    now = datetime.now()
    if dt.date() == now.date():
        return dt.strftime("%H:%M")
    if dt.year == now.year:
        return dt.strftime("%m-%d %H:%M")
    return dt.strftime("%Y-%m-%d %H:%M")


def build_message_row(msg: dict, peer_label: str, my_display_id: str) -> Horizontal:
    """构造一条消息气泡行。自己的消息靠右，对方靠左。"""
    mine = msg["direction"] == "out"
    name = my_display_id if mine else peer_label
    badge = ""
    if not mine and not msg.get("sender_verified", 0):
        badge = " ⚠未验证"
    meta = f"{escape(name)} · {format_ts(msg['timestamp_ms'])}{badge}"

    if msg["content_type"] in IMAGE_TYPES:
        body = make_image_widget(msg["msg_id"], msg["content_type"], msg["plaintext_content"])
    else:
        body = Markdown(msg["plaintext_content"] or " ", classes="bubble-body")

    bubble = Vertical(
        Label(meta, classes="msg-meta"),
        body,
        classes="bubble " + ("mine" if mine else "theirs"),
    )
    if mine:
        return Horizontal(Horizontal(classes="msg-spacer"), bubble, classes="msg-row mine")
    return Horizontal(bubble, Horizontal(classes="msg-spacer"), classes="msg-row theirs")


class StatusBar(Static):
    """Footer 上方的一行状态：左侧应用状态，右侧同步状态。"""

    def set_parts(self, left: str, right: str) -> None:
        self.update(f"{escape(left)}  [dim]│[/dim]  {escape(right)}")


class MsgInput(TextArea):
    """多行输入框。发送键模式由 App 的 send_mode 决定：

    - 模式 A（默认）：Ctrl+Enter 发送，Enter 换行
    - 模式 B：Enter 发送，Ctrl+Enter 换行
    注意：Ctrl+Enter 需要终端支持 Kitty keyboard protocol 才能与 Enter 区分；
    不支持的终端上请改用模式 B。
    """

    def _on_key(self, event) -> None:  # noqa: N802 (textual 私有事件约定)
        app = self.app
        key = event.key
        mode = getattr(app, "send_mode", "a")
        if mode == "a" and key == "ctrl+enter":
            event.stop()
            event.prevent_default()
            app.action_submit_message()
            return
        if mode == "b":
            if key == "enter":
                event.stop()
                event.prevent_default()
                app.action_submit_message()
                return
            if key == "ctrl+enter":
                event.stop()
                event.prevent_default()
                self.insert("\n")
                return
        super()._on_key(event)
