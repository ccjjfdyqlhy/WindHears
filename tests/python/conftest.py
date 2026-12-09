"""pytest 夹具：隔离的 WINDHEARS_HOME 与 Mock 中继、测试用客户端。"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from mock_relay import start_mock_relay  # noqa: E402

from windhears import config, paths  # noqa: E402
from windhears.card import build_card  # noqa: E402
from windhears.crypto import GpgManager  # noqa: E402
from windhears.database import Database  # noqa: E402
from windhears.relay import RelayClient  # noqa: E402
from windhears.sync import run_sync  # noqa: E402


@pytest.fixture
def wh_home(tmp_path, monkeypatch):
    home = tmp_path / "whhome"
    monkeypatch.setenv("WINDHEARS_HOME", str(home))
    paths.ensure_dirs()
    return home


@pytest.fixture
def relay_server():
    server = start_mock_relay()
    yield server
    server.shutdown()


class Client:
    """无 UI 的完整客户端（真实 GPG + SQLCipher + HTTP 中继）。"""

    def __init__(self, display_id: str, passphrase: str, relay_url: str):
        self.gpg = GpgManager()
        self.identity = self.gpg.create_identity(display_id, passphrase)
        self.sidecar = config.create_sidecar(display_id, self.identity.fingerprint, self.identity.comm_addr)
        hex_key = config.derive_db_key(passphrase, self.sidecar.argon2)
        self.db = Database(paths.db_path(), hex_key)
        self.db.set_config("worker_url", relay_url)
        self.relay = RelayClient(relay_url)
        self.passphrase = passphrase

    def export_card(self, worker_url: str | None = None) -> dict:
        pubkey = self.gpg.export_public_armored(self.identity.fingerprint)
        return build_card(
            self.identity,
            worker_url or self.relay.worker_url,
            pubkey,
            lambda data: self.gpg.sign_detached(data, self.identity),
        )

    def import_card(self, card: dict) -> None:
        from windhears.card import parse_card, serialize_card, verify_card
        from windhears.crypto import normalize_fingerprint

        card = parse_card(serialize_card(card))
        verify_card(card, self.gpg.verify_detached)
        existing = self.db.get_contact(card["comm_addr"])
        if existing and existing["fingerprint"] != normalize_fingerprint(card["key_fingerprint"]):
            raise ValueError("comm_addr 冲突")
        self.db.upsert_contact(
            card["comm_addr"],
            card["display_id"],
            normalize_fingerprint(card["key_fingerprint"]),
            card["public_key_armored"],
            card.get("worker_url", ""),
        )
        self.gpg.import_public(card["public_key_armored"])  # 公钥入 keyring，供加密与验签

    def send_text(self, peer_addr: str, text: str):
        """走 App 的真实发送路径（不启动 UI）。"""
        from windhears.app import WindHearsApp
        from windhears.protocol import CONTENT_TEXT

        app = self._app()
        ok, err = app._do_send(peer_addr, CONTENT_TEXT, text, [])
        if not ok:
            raise AssertionError(f"send failed: {err}")

    def sync(self):
        return run_sync(self.gpg, self.identity, self.db, self.relay)

    def _app(self) -> WindHearsApp:
        from windhears.app import WindHearsApp

        app = WindHearsApp()
        app.gpg = self.gpg
        app.identity = self.identity
        app.db = self.db
        app.sidecar = self.sidecar
        app.relay = self.relay
        app.send_mode = "a"
        return app


@pytest.fixture
def make_client(tmp_path, relay_server):
    """工厂：每个客户端有自己独立的 WINDHEARS_HOME（独立 GPG keyring 与数据库），
    但共享同一个 Mock 中继实例。"""
    import os

    url = f"http://127.0.0.1:{relay_server.server_address[1]}"
    created = []

    def _make(display_id: str, passphrase: str = "password123") -> Client:
        home = tmp_path / "homes" / display_id
        old = os.environ.get("WINDHEARS_HOME")
        os.environ["WINDHEARS_HOME"] = str(home)
        try:
            paths.ensure_dirs()
            client = Client(display_id, passphrase, url)
        finally:
            if old is None:
                os.environ.pop("WINDHEARS_HOME", None)
            else:
                os.environ["WINDHEARS_HOME"] = old
        created.append(client)
        return client

    yield _make
    for c in created:
        try:
            c.db.close()
        except Exception:
            pass
