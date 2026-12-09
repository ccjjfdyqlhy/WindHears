"""通用对话框：提示 / 确认 / 路径输入 / 口令输入 / 名片预览。"""

from __future__ import annotations

from rich.markup import escape
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, Static
from ..crypto import format_fingerprint


class NoticeModal(ModalScreen[None]):
    def __init__(self, message: str, title: str = "提示"):
        super().__init__()
        self.message = message
        self.title_text = title

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Label(f"[b]{escape(self.title_text)}[/b]\n\n{escape(self.message)}")
            yield Button("确定", id="ok", variant="primary")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(None)

    def on_key(self, event) -> None:  # escape 关闭
        if event.key == "escape":
            self.dismiss(None)


class ConfirmModal(ModalScreen[bool]):
    def __init__(self, message: str, title: str = "确认", ok_label: str = "确认"):
        super().__init__()
        self.message = message
        self.title_text = title
        self.ok_label = ok_label

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Label(f"[b]{escape(self.title_text)}[/b]\n\n{escape(self.message)}")
            with Horizontal(classes="dialog-buttons"):
                yield Button(self.ok_label, id="yes", variant="primary")
                yield Button("取消", id="no")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "yes")

    def on_key(self, event) -> None:
        if event.key == "escape":
            self.dismiss(False)


class PathPromptModal(ModalScreen[str | None]):
    """输入一个文件路径（Textual 无原生文件选择器，用路径输入代替）。"""

    def __init__(self, title: str, default: str = "", placeholder: str = ""):
        super().__init__()
        self.title_text = title
        self.default = default
        self.placeholder = placeholder

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog dialog-wide"):
            yield Label(f"[b]{escape(self.title_text)}[/b]")
            yield Input(value=self.default, placeholder=self.placeholder, id="path-input")
            with Horizontal(classes="dialog-buttons"):
                yield Button("确定", id="ok", variant="primary")
                yield Button("取消", id="cancel")

    def on_mount(self) -> None:
        self.query_one("#path-input", Input).focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.dismiss(event.value.strip() or None)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "ok":
            self.dismiss(self.query_one("#path-input", Input).value.strip() or None)
        else:
            self.dismiss(None)

    def on_key(self, event) -> None:
        if event.key == "escape":
            self.dismiss(None)


class PassphraseModal(ModalScreen[str | None]):
    """要求用户显式输入口令（如导出私钥备份时）。"""

    def __init__(self, title: str):
        super().__init__()
        self.title_text = title

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Label(f"[b]{escape(self.title_text)}[/b]")
            yield Input(password=True, placeholder="输入口令", id="pw-input")
            with Horizontal(classes="dialog-buttons"):
                yield Button("确定", id="ok", variant="primary")
                yield Button("取消", id="cancel")

    def on_mount(self) -> None:
        self.query_one("#pw-input", Input).focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.dismiss(event.value or None)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "ok":
            self.dismiss(self.query_one("#pw-input", Input).value or None)
        else:
            self.dismiss(None)


class ImportPreviewModal(ModalScreen[bool]):
    """导入名片前的确认页：展示对方信息，由用户决定是否加入联系人。"""

    def __init__(self, card: dict):
        super().__init__()
        self.card = card

    def compose(self) -> ComposeResult:
        card = self.card
        text = (
            "[b]确认导入以下名片？[/b]\n\n"
            f"  Display ID : {escape(card['display_id'])}\n"
            f"  Comm Addr  : {escape(card['comm_addr'])}（前 8 位 {escape(card['comm_addr'][:8])}）\n"
            f"  指纹        : {escape(format_fingerprint(card['key_fingerprint']))}\n"
            f"  Worker     : {escape(card.get('worker_url') or '(未提供)')}\n\n"
            "[green]✔ 签名验证通过[/green]（以名片自带公钥验证，确认文件未被篡改）"
        )
        with Vertical(classes="dialog dialog-wide"):
            yield Static(text)
            with Horizontal(classes="dialog-buttons"):
                yield Button("确认导入", id="yes", variant="primary")
                yield Button("取消", id="no")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "yes")

    def on_key(self, event) -> None:
        if event.key == "escape":
            self.dismiss(False)


class ContactPickerModal(ModalScreen[str | None]):
    """从联系人里挑一个（用于设置该联系人的信箱密钥）。"""

    def __init__(self, title: str, contacts: list[dict]):
        super().__init__()
        self.title_text = title
        # [(显示文本, comm_addr), ...]；空列表时禁用选择
        self.options = [
            (f"{c['display_id']} ({c['comm_addr'][:8]})", c["comm_addr"]) for c in contacts
        ]

    def compose(self) -> ComposeResult:
        from textual.widgets import Select

        with Vertical(classes="dialog dialog-wide"):
            yield Label(f"[b]{escape(self.title_text)}[/b]")
            if not self.options:
                yield Label("[yellow]还没有联系人。先导入对方的名片。[/yellow]")
                yield Button("关闭", id="cancel")
                return
            yield Select(self.options, id="contact-select", prompt="选择联系人", allow_blank=True)
            with Horizontal(classes="dialog-buttons"):
                yield Button("确定", id="ok", variant="primary")
                yield Button("取消", id="cancel")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "ok":
            value = self.query_one("#contact-select", Select).value
            self.dismiss(value if isinstance(value, str) else None)
        else:
            self.dismiss(None)

    def on_key(self, event) -> None:
        if event.key == "escape":
            self.dismiss(None)


class TokenPromptModal(ModalScreen[str | None]):
    """输入/查看一个信箱密钥。

    返回值语义：
      - 字符串 → 保存为该联系人的信箱密钥
      - 空串   → 清除该联系人的信箱密钥
      - None   → 取消，什么都不改
    """

    def __init__(self, title: str, current: str = "", hint: str = ""):
        super().__init__()
        self.title_text = title
        self.current = current or ""
        self.hint = hint

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog dialog-wide"):
            yield Label(f"[b]{escape(self.title_text)}[/b]")
            if self.hint:
                yield Label(escape(self.hint))
            yield Input(
                value=self.current,
                placeholder="对方的信箱密钥（对方在 WindHears 里签发后给你）",
                id="token-input",
            )
            with Horizontal(classes="dialog-buttons"):
                yield Button("保存", id="ok", variant="primary")
                yield Button("清除", id="clear")
                yield Button("取消", id="cancel")

    def on_mount(self) -> None:
        self.query_one("#token-input", Input).focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.dismiss(event.value.strip())

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id
        if bid == "ok":
            self.dismiss(self.query_one("#token-input", Input).value.strip())
        elif bid == "clear":
            self.dismiss("")
        else:
            self.dismiss(None)

    def on_key(self, event) -> None:
        if event.key == "escape":
            self.dismiss(None)
