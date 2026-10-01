"""主聊天界面：Header → 联系人侧栏 + 聊天容器 → 输入区 → 状态栏 → Footer。"""

from __future__ import annotations

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import Screen
from textual.widgets import Footer, Header, ListItem, ListView, Static
from .widgets import MsgInput, StatusBar


class ChatScreen(Screen):
    BINDINGS = [
        Binding("ctrl+s", "sync_now", "立即同步"),
        Binding("ctrl+o", "attach_image", "发图片"),
    ]

    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal(id="main-split"):
            with Vertical(id="sidebar"):
                yield Static("联系人", id="sidebar-title")
                yield ListView(id="contact-list")
            with Vertical(id="chat-pane"):
                yield Static("WindHears", id="chat-title")
                yield VerticalScroll(id="messages")
        yield Static("", id="input-hint")
        yield MsgInput(id="input")
        yield StatusBar("", id="status")
        yield Footer()

    def on_mount(self) -> None:
        # DOM 挂载完成后才做首次渲染（push_screen 的挂载是异步的）
        self.app.refresh_contacts()
        self.app._update_input_hint()
        self.app.set_status()

    def on_list_view_highlighted(self, event: ListView.Highlighted) -> None:
        addr = getattr(event.item, "addr", None)
        if addr and addr != self.app.current_peer:
            self.app.open_contact(addr)

    def action_sync_now(self) -> None:
        self.app.action_sync_now()

    def action_attach_image(self) -> None:
        self.app.prompt_attach_image()
