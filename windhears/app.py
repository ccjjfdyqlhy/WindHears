"""WindHears TUI 应用：编排 GPG、加密数据库、中继客户端与界面。"""

from __future__ import annotations

import base64
import io
from pathlib import Path
from rich.markup import escape

from textual import work
from textual.app import App
from textual.binding import Binding
from textual.widgets import Label, ListItem, ListView, Static

from . import config, paths, protocol
from .card import CardError, build_card, parse_card, serialize_card, verify_card
from .crypto import CryptoError, GpgManager, Identity, normalize_fingerprint
from .database import Database, DatabaseError, WrongPassphrase
from .protocol import CONTENT_IMAGE_JPEG, CONTENT_IMAGE_PNG, CONTENT_TEXT, build_payload, payload_to_json
from .relay import RelayClient, RelayError
from .sync import SyncStats, apply_retention, run_sync
from .ui.chat import ChatScreen
from .ui.dialogs import ImportPreviewModal, NoticeModal, PassphraseModal, PathPromptModal
from .ui.screens import SettingsScreen, UnlockScreen, WelcomeScreen
from .ui.widgets import MsgInput, StatusBar, build_message_row

KEYRING_SERVICE = "windhears"


class WindHearsApp(App):
    TITLE = "WindHears · 端到端加密通信"
    BINDINGS = [
        Binding("ctrl+comma", "settings", "设置"),
        Binding("ctrl+q", "quit", "退出", priority=True),
    ]

    CSS = """
    Screen { background: $surface; }

    #main-split { height: 1fr; }
    #sidebar { width: 30; min-width: 22; background: $panel; border-right: solid $primary; }
    #sidebar-title { height: 1; padding: 0 1; color: $text-muted; background: $panel; }
    #contact-list { height: 1fr; background: $panel; }
    #contact-list > ListItem { padding: 0 1; }
    .unknown-peer { color: $text-muted; }

    #chat-pane { width: 1fr; }
    #chat-title { height: 1; padding: 0 1; background: $panel; color: $text-muted; }
    #messages { height: 1fr; padding: 0 1 1 1; }
    .empty-hint { color: $text-muted; padding: 1 2; }

    .msg-row { height: auto; width: 1fr; }
    .msg-spacer { width: 1fr; height: auto; }
    .bubble { width: 72%; height: auto; padding: 0 1; margin-bottom: 1; }
    .bubble.theirs { border-left: thick $success; background: $panel; }
    .bubble.mine { border-right: thick $primary; background: $panel-lighten-1; }
    .msg-meta { color: $text-muted; text-style: dim; }
    .bubble-body { height: auto; }

    #input-hint { height: 1; padding: 0 1; color: $text-muted; background: $panel; }
    #input { height: 6; border: round $primary; }
    #status { height: 1; background: $panel; color: $text-muted; padding: 0 1; }

    ModalScreen { align: center middle; }
    .dialog { width: 52; max-width: 90%; height: auto; max-height: 90%;
              border: round $accent; background: $surface; padding: 1 2; }
    .dialog-wide { width: 68; }
    .dialog-center { width: 60; }
    .dialog-buttons { height: auto; margin-top: 1; }
    .dialog-buttons Button { margin-right: 1; }
    .switch-label { padding: 0 1; }
    #welcome-intro, #unlock-intro { margin-bottom: 1; }
    #welcome-progress, #unlock-error { margin-top: 1; min-height: 1; }

    #settings { padding: 1 2; }
    .section-title { margin-top: 1; }
    .settings-buttons { height: auto; margin: 1 0; }
    .settings-buttons Button { margin-right: 1; }
    .muted { color: $text-muted; }
    """

    def __init__(self) -> None:
        super().__init__()
        self.sidecar: config.Sidecar | None = None
        self.gpg: GpgManager | None = None
        self.identity: Identity | None = None
        self.db: Database | None = None
        self.relay: RelayClient | None = None
        self.current_peer: str | None = None
        self.send_mode: str = "a"

    # ---- 生命周期 ----

    def on_mount(self) -> None:
        paths.ensure_dirs()
        self.sidecar = config.load_sidecar()
        if self.sidecar and self.sidecar.onboarded:
            self.push_screen(UnlockScreen())
        else:
            self.push_screen(WelcomeScreen())

    def on_unmount(self) -> None:
        if self.db:
            try:
                self.db.close()
            except Exception:
                pass

    # ---- 配置 ----

    def cfg(self, key: str, default: str | None = None) -> str | None:
        return self.db.get_config(key, default) if self.db else default

    def apply_settings(self, values: dict) -> None:
        self.db.set_config("worker_url", values["worker_url"].rstrip("/"))
        self.db.set_config("worker_token", values["worker_token"])
        self.db.set_config("proxy_url", values["proxy_url"].strip())
        self.db.set_config("send_mode", values["send_mode"])
        self.db.set_config("retention_hours", str(values["retention"]))
        self.db.set_config("auto_sync", "1" if values["auto_sync"] else "0")
        self.send_mode = values["send_mode"]
        url = values["worker_url"]
        self.relay = (
            RelayClient(url, values["worker_token"] or None, proxy=values["proxy_url"] or None) if url else None
        )
        self._update_input_hint()

    # ---- 首次启动：创建身份 ----

    @work(thread=True, group="boot", exclusive=True)
    def start_create_identity(self, display_id: str, passphrase: str, worker_url: str) -> None:
        self.call_from_thread(self._boot_progress, "正在生成 GPG 密钥（几秒钟，ed25519…）")
        try:
            gpg = GpgManager()
            identity = gpg.create_identity(display_id, passphrase)
            self.call_from_thread(self._boot_progress, "正在初始化 SQLCipher 加密数据库…")
            sidecar = config.create_sidecar(display_id, identity.fingerprint, identity.comm_addr)
            hex_key = config.derive_db_key(passphrase, sidecar.argon2)
            db = Database(paths.db_path(), hex_key)
        except Exception as exc:
            self.call_from_thread(self._boot_failed, f"创建失败：{exc}")
            return
        self.gpg, self.identity, self.db, self.sidecar = gpg, identity, db, sidecar
        db.set_config("worker_url", (worker_url or "").rstrip("/"))
        db.set_config("send_mode", "a")
        db.set_config("retention_hours", "720")
        db.set_config("auto_sync", "1")
        self.send_mode = "a"
        self.call_from_thread(self._enter_chat)

    # ---- 每次启动：解锁 ----

    @work(thread=True, group="boot", exclusive=True)
    def start_unlock(self, passphrase: str, remember: bool) -> None:
        try:
            hex_key = config.derive_db_key(passphrase, self.sidecar.argon2)
            db = Database(paths.db_path(), hex_key)
            gpg = GpgManager()
            identity = gpg.load_identity(self.sidecar.display_id, passphrase)
        except WrongPassphrase:
            self.call_from_thread(self._boot_failed, "口令错误，数据库解锁失败。")
            return
        except CryptoError as exc:
            self.call_from_thread(self._boot_failed, f"GPG 密钥解锁失败：{exc}")
            return
        except DatabaseError as exc:
            self.call_from_thread(self._boot_failed, str(exc))
            return
        self.gpg, self.identity, self.db = gpg, identity, db
        if remember:
            self.store_passphrase_in_keyring(passphrase)
        self.call_from_thread(self._enter_chat)

    def store_passphrase_in_keyring(self, passphrase: str) -> None:
        try:
            import keyring

            keyring.set_password(KEYRING_SERVICE, self.identity.display_id, passphrase)
        except Exception:
            pass

    def load_passphrase_from_keyring(self) -> str | None:
        try:
            import keyring

            return keyring.get_password(KEYRING_SERVICE, self.sidecar.display_id)
        except Exception:
            return None

    def _boot_progress(self, text: str) -> None:
        try:
            self.screen.query_one("#welcome-progress", Static).update(text)
        except Exception:
            pass

    def _boot_failed(self, text: str) -> None:
        try:
            screen = self.screen
            if isinstance(screen, UnlockScreen):
                screen.query_one("#unlock-error", Static).update(f"[red]{escape(text)}[/red]")
                screen.query_one("#unlock").disabled = False
            elif isinstance(screen, WelcomeScreen):
                screen.query_one("#welcome-progress", Static).update(f"[red]{escape(text)}[/red]")
                screen.query_one("#create").disabled = False
        except Exception:
            self.notify(text, severity="error")

    # ---- 进入主界面 ----

    def _enter_chat(self) -> None:
        self.send_mode = self.cfg("send_mode", "a") or "a"
        url = (self.cfg("worker_url") or "").strip()
        self.relay = (
            RelayClient(url, self.cfg("worker_token") or None, proxy=self.cfg("proxy_url") or None) if url else None
        )
        apply_retention(self.db)
        try:
            self.pop_screen()
        except Exception:
            pass
        self.push_screen(ChatScreen())  # 首次渲染在 ChatScreen.on_mount 中触发
        if self.cfg("auto_sync", "1") == "1":
            self.action_sync_now()
        else:
            self.set_status(right="未同步（可按 Ctrl+S 手动同步）")

    # ---- 同步 ----

    def action_sync_now(self) -> None:
        if not self.db:
            return
        self.run_sync_worker()

    @work(thread=True, group="sync", exclusive=True)
    def run_sync_worker(self) -> None:
        self.call_from_thread(self.set_status, right="正在同步…")
        if self.relay is None:
            stats = SyncStats(offline=True, error="未配置 Worker URL")
        else:
            try:
                stats = run_sync(self.gpg, self.identity, self.db, self.relay)
            except Exception as exc:  # 防御：任何异常都表现为同步失败而不是崩溃
                stats = SyncStats(error=f"同步异常: {exc}")
        self.call_from_thread(self._sync_finished, stats)

    def _sync_finished(self, stats: SyncStats) -> None:
        self.refresh_contacts()
        if self.current_peer:
            self.render_messages(self.current_peer)
        if stats.offline:
            self.set_status(right=f"离线模式 · {stats.error}")
            self.notify(f"中继不可达，进入离线模式：{stats.error}", title="离线", severity="warning")
        elif stats.error:
            self.set_status(right=f"同步失败 · {stats.error}")
            self.notify(stats.error, title="同步失败", severity="error")
        else:
            extra = f"，{stats.undecryptable} 条无法解密" if stats.undecryptable else ""
            self.set_status(right=f"同步完成，收到 {stats.decrypted} 条新消息{extra}")
            if stats.decrypted:
                self.notify(f"收到 {stats.decrypted} 条新消息", title="同步完成")

    # ---- 发送 ----

    def action_submit_message(self) -> None:
        if not (self.db and self.identity and isinstance(self.screen, ChatScreen)):
            return
        if not self.current_peer:
            self.notify("先在左侧选择一个联系人", severity="warning")
            return
        text = self.screen.query_one("#input", MsgInput).text.strip("\n")
        if not text.strip():
            return
        self.screen.query_one("#input", MsgInput).load_text("")
        self.send_text_worker(self.current_peer, text)

    @work(thread=True, group="send")
    def send_text_worker(self, peer: str, text: str) -> None:
        ok, err = self._do_send(peer, CONTENT_TEXT, text, [])
        self.call_from_thread(self._send_done, peer, text, ok, err)

    def prompt_attach_image(self) -> None:
        if not (self.db and self.identity and isinstance(self.screen, ChatScreen)):
            return
        if not self.current_peer:
            self.notify("先在左侧选择一个联系人", severity="warning")
            return

        def _cb(path) -> None:
            if path:
                self.send_image_worker(self.current_peer, path)

        self.push_screen(PathPromptModal("发送图片（输入文件路径）"), _cb)

    @work(thread=True, group="send")
    def send_image_worker(self, peer: str, path: str) -> None:
        p = Path(path).expanduser()
        ctype = {".png": CONTENT_IMAGE_PNG, ".jpg": CONTENT_IMAGE_JPEG, ".jpeg": CONTENT_IMAGE_JPEG}.get(
            p.suffix.lower()
        )
        if ctype is None:
            self.call_from_thread(self.notify, "仅支持 .png / .jpg / .jpeg 图片", severity="error")
            return
        try:
            raw = p.read_bytes()
        except OSError as exc:
            self.call_from_thread(self.notify, f"读取失败：{exc}", severity="error")
            return
        if len(raw) > protocol.MAX_IMAGE_BYTES:
            self.call_from_thread(
                self.notify,
                f"图片超过 {protocol.MAX_IMAGE_BYTES // (1024 * 1024)} MB 上限（密文会超出 KV 限制）",
                severity="error",
            )
            return
        b64 = base64.b64encode(raw).decode()
        attachments = []
        thumb = self._thumbnail_b64(p)
        if thumb:
            attachments.append({"content_type": CONTENT_IMAGE_JPEG, "content": thumb})
        ok, err = self._do_send(peer, ctype, b64, attachments)
        self.call_from_thread(self._send_done, peer, f"[图片 {p.name}]", ok, err)

    @staticmethod
    def _thumbnail_b64(path: Path) -> str | None:
        try:
            from PIL import Image as PILImage  # type: ignore

            im = PILImage.open(path)
            im.thumbnail((256, 256))
            buf = io.BytesIO()
            im.convert("RGB").save(buf, "JPEG", quality=70)
            return base64.b64encode(buf.getvalue()).decode()
        except Exception:
            return None

    def _do_send(self, peer: str, content_type: str, content: str, attachments: list) -> tuple[bool, str]:
        contact = self.db.get_contact(peer)
        if not contact:
            return False, "本地没有该联系人的公钥（请先导入名片）"
        payload = build_payload(self.identity, peer, content_type, content, attachments)
        try:
            armored = self._encrypt_to(contact, payload)
            url = (contact.get("worker_url") or "").rstrip("/")
            if self.relay is None:
                return False, "未配置 Worker URL（设置 → Worker）"
            client = self.relay
            if url and url != self.relay.worker_url:
                client = RelayClient(url, self.relay.token, proxy=self.relay.proxy)
            client.post_message(peer, armored)
        except (CryptoError, RelayError) as exc:
            return False, str(exc)
        self.db.add_message(
            msg_id=payload["msg_id"],
            peer_comm_addr=peer,
            direction="out",
            content_type=content_type,
            plaintext_content=content,
            timestamp_ms=payload["timestamp_ms"],
            relay_key=None,
            sender_verified=True,
        )
        return True, ""

    def _encrypt_to(self, contact: dict, payload: dict) -> str:
        """用联系人公钥加密；keyring 缺钥（重装/换机）时自动从数据库补导一次。"""
        plaintext = payload_to_json(payload)
        try:
            return self.gpg.encrypt_envelope(plaintext, contact["fingerprint"], self.identity)
        except CryptoError as exc:
            if "invalid recipient" not in str(exc).lower() and "no public key" not in str(exc).lower():
                raise
            self.gpg.import_public(contact["public_key_armored"])
            return self.gpg.encrypt_envelope(plaintext, contact["fingerprint"], self.identity)

    def _send_done(self, peer: str, text: str, ok: bool, err: str) -> None:
        if ok:
            self.render_messages(peer)
            self.set_status(right=f"已发送给 {(self.db.get_contact(peer) or {}).get('display_id', peer[:8])}")
        else:
            self.notify(f"发送失败：{err}", severity="error")
            # 失败时把文本放回输入框，避免丢失
            if isinstance(self.screen, ChatScreen):
                inp = self.screen.query_one("#input", MsgInput)
                if not inp.text.strip():
                    inp.load_text(text)

    # ---- 联系人与消息渲染 ----

    def _chat_screen(self) -> ChatScreen | None:
        """聊天屏即使被设置页/对话框覆盖，也仍在屏幕栈中保持挂载。"""
        for s in self.screen_stack:
            if isinstance(s, ChatScreen):
                return s
        return None

    def refresh_contacts(self) -> None:
        if not self.db:
            return
        chat = self._chat_screen()
        if chat is None:
            return
        try:
            lv = chat.query_one("#contact-list", ListView)
        except Exception:
            # DOM 尚未挂载完成：下一帧重试
            self.call_after_refresh(self.refresh_contacts)
            return
        lv.clear()
        contacts = self.db.list_contacts()
        known = set()
        for c in contacts:
            known.add(c["comm_addr"])
            item = ListItem(Label(f"{c['display_id']} ({c['comm_addr'][:8]})"))
            item.addr = c["comm_addr"]
            lv.append(item)
        for addr in self.db.list_peer_addrs():
            if addr not in known:
                item = ListItem(Label(f"未知 ({addr[:8]})", classes="unknown-peer"))
                item.addr = addr
                lv.append(item)
        if not contacts and not self._unknown_count():
            chat.query_one("#chat-title", Static).update("WindHears — 还没有联系人，Ctrl+, 打开设置导入名片")
        try:
            if lv.index is None and len(lv) > 0:
                lv.index = 0
        except Exception:
            pass

    def _unknown_count(self) -> int:
        contacts = {c["comm_addr"] for c in self.db.list_contacts()}
        return len([a for a in self.db.list_peer_addrs() if a not in contacts])

    def open_contact(self, addr: str) -> None:
        if not self.db:
            return
        self.current_peer = addr
        contact = self.db.get_contact(addr)
        label = contact["display_id"] if contact else f"未知 ({addr[:8]})"
        chat = self._chat_screen()
        if chat is not None:
            chat.query_one("#chat-title", Static).update(f"与 {escape(label)} ({addr[:8]}) 的对话")
        self.render_messages(addr)

    def render_messages(self, addr: str) -> None:
        chat = self._chat_screen()
        if chat is None or self.identity is None:
            return
        scroll = chat.query_one("#messages")
        scroll.remove_children()
        contact = self.db.get_contact(addr)
        peer_label = contact["display_id"] if contact else f"未知 ({addr[:8]})"
        msgs = self.db.list_messages(addr, limit=200)
        if not msgs:
            scroll.mount(Static("还没有消息。在下方输入框写信，Ctrl+Enter 发送。", classes="empty-hint"))
        else:
            scroll.mount(*[build_message_row(m, peer_label, self.identity.display_id) for m in msgs])
        scroll.scroll_end(animate=False)

    # ---- 状态栏 / 提示 ----

    def set_status(self, left: str | None = None, right: str | None = None) -> None:
        chat = self._chat_screen()
        if chat is None:
            return
        bar = chat.query_one("#status", StatusBar)
        if self.identity:
            default_left = f"{self.identity.display_id} ({self.identity.comm_addr[:8]})"
        else:
            default_left = "WindHears"
        bar.set_parts(left if left is not None else default_left, right if right is not None else "就绪")

    def _update_input_hint(self) -> None:
        chat = self._chat_screen()
        if chat is None:
            return
        hint = chat.query_one("#input-hint", Static)
        if self.send_mode == "b":
            hint.update("Enter 发送 · Ctrl+Enter 换行（Ctrl+Enter 需终端支持 Kitty keyboard protocol）")
        else:
            hint.update("Enter 换行 · Ctrl+Enter 发送（Ctrl+Enter 需终端支持 Kitty keyboard protocol）")

    # ---- 设置入口 ----

    def action_settings(self) -> None:
        if not self.db:
            self.notify("请先解锁", severity="warning")
            return
        if isinstance(self.screen, SettingsScreen):
            return
        self.push_screen(SettingsScreen())

    # ---- 名片：导出 ----

    def export_card_flow(self) -> None:
        default = str(Path.home() / f"{self.identity.display_id}.whcard")

        def _cb(path) -> None:
            if path:
                self.export_card_worker(path)

        self.push_screen(PathPromptModal("导出名片到（.whcard 文件）", default=default), _cb)

    @work(thread=True, group="card")
    def export_card_worker(self, path: str) -> None:
        try:
            pubkey = self.gpg.export_public_armored(self.identity.fingerprint)
            worker_url = (self.cfg("worker_url") or "").rstrip("/")
            card = build_card(
                self.identity, worker_url, pubkey, lambda data: self.gpg.sign_detached(data, self.identity)
            )
            out = Path(path).expanduser()
            out.write_text(serialize_card(card), encoding="utf-8")
            out.chmod(0o644)
        except Exception as exc:
            self.call_from_thread(self.notify, f"导出失败：{exc}", severity="error")
            return
        self.call_from_thread(
            self.notify, f"名片已导出：{path}\n通过任意渠道发给对方即可", title="导出成功"
        )

    # ---- 名片：导入 ----

    def import_card_flow(self) -> None:
        def _cb(path) -> None:
            if path:
                self.import_card_worker(path)

        self.push_screen(PathPromptModal("导入名片（.whcard 文件路径）"), _cb)

    @work(thread=True, group="card")
    def import_card_worker(self, path: str) -> None:
        try:
            text = Path(path).expanduser().read_text(encoding="utf-8")
            card = parse_card(text)
            verify_card(card, self.gpg.verify_detached)
        except (CardError, OSError) as exc:
            self.call_from_thread(self._import_rejected, str(exc))
            return
        existing = self.db.get_contact(card["comm_addr"])
        if existing and existing["fingerprint"] != normalize_fingerprint(card["key_fingerprint"]):
            self.call_from_thread(
                self._import_rejected,
                "comm_addr 已存在但公钥指纹不同——名片可疑，已拒绝导入。",
            )
            return
        self.call_from_thread(self._confirm_import, card)

    def _import_rejected(self, reason: str) -> None:
        self.push_screen(NoticeModal(reason, title="导入被拒绝"))

    def _confirm_import(self, card: dict) -> None:
        def _cb(confirmed: bool) -> None:
            if confirmed:
                self.import_finish_worker(card)

        self.push_screen(ImportPreviewModal(card), _cb)

    @work(thread=True, group="card")
    def import_finish_worker(self, card: dict) -> None:
        self.db.upsert_contact(
            card["comm_addr"],
            card["display_id"],
            normalize_fingerprint(card["key_fingerprint"]),
            card["public_key_armored"],
            (card.get("worker_url") or "").rstrip("/"),
        )
        try:  # 公钥入 keyring，供加密与验签使用
            self.gpg.import_public(card["public_key_armored"])
        except CryptoError:
            pass  # keyring 缺失时发送路径会自动补导
        self.call_from_thread(self._import_done, card)

    def _import_done(self, card: dict) -> None:
        self.refresh_contacts()
        self.notify(f"已导入 {card['display_id']}（{card['comm_addr'][:8]}）", title="导入成功")

    # ---- 私钥备份 ----

    def backup_key_flow(self) -> None:
        def _cb(pw) -> None:
            if not pw:
                return

            def _cb2(path) -> None:
                if path:
                    self.backup_key_worker(path, pw)

            self.push_screen(
                PathPromptModal(
                    "私钥备份保存到（.asc 文件）",
                    default=str(Path.home() / f"windhears-{self.identity.display_id}-secret.asc"),
                ),
                _cb2,
            )

        self.push_screen(PassphraseModal("导出私钥备份：请显式输入口令"), _cb)

    @work(thread=True, group="card")
    def backup_key_worker(self, path: str, passphrase: str) -> None:
        try:
            armor = self.gpg.export_private_armored(self.identity.fingerprint, passphrase)
        except CryptoError as exc:
            self.call_from_thread(self.notify, str(exc), severity="error")
            return
        out = Path(path).expanduser()
        out.write_text(armor, encoding="utf-8")
        try:
            out.chmod(0o600)
        except OSError:
            pass
        self.call_from_thread(
            self.notify,
            f"私钥已备份到 {path}\n⚠ 该文件含私钥，请妥善保管",
            title="备份完成",
        )
