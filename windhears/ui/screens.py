"""首次启动向导、解锁页与设置页。"""

from __future__ import annotations

from rich.markup import escape
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import Screen
from textual.widgets import Button, Input, Label, Rule, Select, Static, Switch

from ..crypto import format_fingerprint

try:  # 系统钥匙串为可选能力
    import keyring  # type: ignore

    KEYRING_AVAILABLE = True
except Exception:  # pragma: no cover
    KEYRING_AVAILABLE = False

RETENTION_OPTIONS = [("1 天", 24), ("7 天", 168), ("30 天", 720), ("永久", -1)]
SEND_MODE_OPTIONS = [
    ("Ctrl+Enter 发送（Enter 换行）", "a"),
    ("Enter 发送（Ctrl+Enter 换行）", "b"),
]


class WelcomeScreen(Screen):
    """首次启动：创建身份（生成 GPG 密钥 + 加密数据库）。"""

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog dialog-wide dialog-center"):
            yield Static(
                "[b]欢迎使用 WindHears[/b]\n\n"
                "即将在本机生成一对 GPG 密钥并创建加密数据库。\n"
                "私钥永远不会离开这台设备。",
                id="welcome-intro",
            )
            yield Input(placeholder="Display ID（你的昵称，可重复）", id="display-id")
            yield Input(password=True, placeholder="本地口令（至少 8 位，解锁数据库与密钥）", id="pw1")
            yield Input(password=True, placeholder="再输入一遍口令", id="pw2")
            yield Input(placeholder="Worker URL（可留空，稍后在设置里填）", id="worker-url")
            yield Button("创建身份", id="create", variant="primary")
            yield Static("", id="welcome-progress")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "create":
            self._submit()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self._submit()

    def _submit(self) -> None:
        display_id = self.query_one("#display-id", Input).value.strip()
        pw1 = self.query_one("#pw1", Input).value
        pw2 = self.query_one("#pw2", Input).value
        worker_url = self.query_one("#worker-url", Input).value.strip()
        progress = self.query_one("#welcome-progress", Static)
        if not display_id:
            progress.update("[red]请输入 Display ID[/red]")
            return
        if len(pw1) < 8:
            progress.update("[red]口令至少 8 位[/red]")
            return
        if pw1 != pw2:
            progress.update("[red]两次输入的口令不一致[/red]")
            return
        if worker_url and not worker_url.startswith(("http://", "https://")):
            progress.update("[red]Worker URL 需以 http(s):// 开头[/red]")
            return
        self.query_one("#create", Button).disabled = True
        self.app.start_create_identity(display_id, pw1, worker_url)


class UnlockScreen(Screen):
    """每次启动：输入本地口令解锁数据库与 GPG 密钥。"""

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog dialog-center"):
            sidecar = self.app.sidecar
            who = sidecar.display_id if sidecar else ""
            yield Static(f"[b]解锁 WindHears[/b]\n\n身份：{escape(who)}", id="unlock-intro")
            yield Input(password=True, placeholder="本地口令", id="pw")
            if KEYRING_AVAILABLE:
                with Horizontal(classes="dialog-buttons"):
                    yield Switch(id="remember")
                    yield Label("记住口令（存入系统钥匙串）", classes="switch-label")
            yield Button("解锁", id="unlock", variant="primary")
            yield Static("", id="unlock-error")

    def on_mount(self) -> None:
        if KEYRING_AVAILABLE:
            stored = self.app.load_passphrase_from_keyring()
            if stored:
                self.query_one("#pw", Input).value = stored
        self.query_one("#pw", Input).focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self._submit()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "unlock":
            self._submit()

    def _submit(self) -> None:
        pw = self.query_one("#pw", Input).value
        remember = bool(KEYRING_AVAILABLE and self.query("#remember").first().value)
        if not pw:
            self.query_one("#unlock-error", Static).update("[red]请输入口令[/red]")
            return
        self.query_one("#unlock", Button).disabled = True
        self.app.start_unlock(pw, remember)


class SettingsScreen(Screen):
    """配置页（Ctrl+, 进入）：身份信息 / 名片管理 / 发送偏好 / 隐私 / Worker。"""

    BINDINGS = [Binding("escape", "close", "返回")]

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="settings"):
            yield Static("[b]身份信息[/b]", classes="section-title")
            yield Static("", id="identity-info")
            with Horizontal(classes="settings-buttons"):
                yield Button("导出名片", id="export-card")
                yield Button("导入名片", id="import-card")
                yield Button("备份私钥", id="backup-key")
            yield Rule()
            yield Static("[b]发送偏好[/b]", classes="section-title")
            yield Select(SEND_MODE_OPTIONS, id="send-mode", prompt="发送快捷键", allow_blank=False)
            yield Rule()
            yield Static("[b]隐私设置[/b]", classes="section-title")
            yield Select(RETENTION_OPTIONS, id="retention", prompt="本地消息保留时长", allow_blank=False)
            with Horizontal(classes="settings-buttons"):
                yield Switch(id="auto-sync")
                yield Label("启动时自动同步", classes="switch-label")
            yield Rule()
            yield Static("[b]Worker 设置[/b]", classes="section-title")
            yield Input(placeholder="Worker URL（https://…）", id="worker-url")
            yield Input(placeholder="实例令牌（可选，仅部署方设置了 RELAY_TOKEN 时填写）", id="worker-token")
            yield Input(placeholder="我的信箱密钥（可选；节点没设令牌时用它读自己的信箱）", id="own-inbox-token")
            yield Input(placeholder="出站代理（可选，如 socks5://127.0.0.1:10808；direct=强制直连；留空=跟随系统）", id="proxy-url")
            yield Static(
                "[dim]切换 Worker 后，请重新导出名片并分发给联系人，"
                "否则对方的消息仍会投递到旧中继。[/dim]",
                classes="muted",
            )
            with Horizontal(classes="settings-buttons"):
                yield Button("签发我的信箱密钥", id="issue-token")
                yield Button("吊销我的信箱密钥", id="revoke-token")
            yield Static("", id="own-token-info")
            yield Rule()
            yield Static("[b]联系人信箱密钥[/b]", classes="section-title")
            yield Static(
                "[dim]两种部署形态都靠这一栏打通：\n"
                "· 共享中继：所有联系人用同一个 Worker URL，实例令牌即可，无需填这里；\n"
                "· 每人一个节点：联系人有自己的 Worker URL，需要把他的信箱密钥填在这里，"
                "发消息时才会带上（也不会把你的实例令牌带出去）。[/dim]",
                classes="muted",
            )
            with Horizontal(classes="settings-buttons"):
                yield Button("设置联系人信箱密钥…", id="set-contact-token")
            with Horizontal(classes="settings-buttons"):
                yield Button("保存设置", id="save", variant="primary")

    def on_mount(self) -> None:
        app = self.app
        ident = app.identity
        info = (
            f"Display ID : {escape(ident.display_id)}\n"
            f"Comm Addr  : {escape(ident.comm_addr)}\n"
            f"GPG 指纹    : {escape(format_fingerprint(ident.fingerprint))}"
        )
        self.query_one("#identity-info", Static).update(info)
        self.query_one("#send-mode", Select).value = app.send_mode
        self.query_one("#retention", Select).value = int(app.cfg("retention_hours", "720"))
        self.query_one("#auto-sync", Switch).value = app.cfg("auto_sync", "1") == "1"
        self.query_one("#worker-url", Input).value = app.cfg("worker_url", "") or ""
        self.query_one("#worker-token", Input).value = app.cfg("worker_token", "") or ""
        self.query_one("#own-inbox-token", Input).value = app.cfg("own_inbox_token", "") or ""
        self.query_one("#proxy-url", Input).value = app.cfg("proxy_url", "") or ""
        own = (app.cfg("own_inbox_token", "") or "").strip()
        self.query_one("#own-token-info", Static).update(
            "[dim]已保存的信箱密钥：[/dim]" + (f"[green]{own[:8]}…[/green]" if own else "[dim]（未签发）[/dim]")
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id
        if bid == "export-card":
            self.app.export_card_flow()
        elif bid == "import-card":
            self.app.import_card_flow()
        elif bid == "backup-key":
            self.app.backup_key_flow()
        elif bid == "issue-token":
            self.app.issue_own_inbox_token()
        elif bid == "revoke-token":
            self.app.revoke_own_inbox_token()
        elif bid == "set-contact-token":
            self.app.set_contact_token_flow()
        elif bid == "save":
            self._save()

    def _save(self) -> None:
        self.app.apply_settings(
            {
                "send_mode": self.query_one("#send-mode", Select).value,
                "retention": int(self.query_one("#retention", Select).value),
                "auto_sync": self.query_one("#auto-sync", Switch).value,
                "worker_url": self.query_one("#worker-url", Input).value.strip(),
                "worker_token": self.query_one("#worker-token", Input).value.strip(),
                "own_inbox_token": self.query_one("#own-inbox-token", Input).value.strip(),
                "proxy_url": self.query_one("#proxy-url", Input).value.strip(),
            }
        )
        self.app.notify("设置已保存", title="WindHears")
        self.app.pop_screen()

    def action_close(self) -> None:
        self.app.pop_screen()
