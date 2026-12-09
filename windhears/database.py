"""SQLCipher 加密本地数据库（联系人 / 消息 / 配置 / 无法解密密文暂存）。

驱动选择顺序：sqlcipher3-binary → sqlcipher3 → pysqlcipher3。
三者都不可用时，必须显式设置 WINDHEARS_INSECURE_PLAINTEXT_DB=1 才会退化为
明文 sqlite3（仅供开发调试，会在启动时打警告），否则直接抛错拒绝启动。
"""

from __future__ import annotations

import os
import sqlite3
import threading
import time
from pathlib import Path


class DatabaseError(Exception):
    pass


class WrongPassphrase(DatabaseError):
    pass


class DatabaseClosed(DatabaseError):
    """数据库已关闭（通常是应用正在退出，后台线程还没跑完）。"""


def _load_driver():
    try:
        import sqlcipher3  # noqa: F401  (sqlcipher3-binary 提供同名模块)

        return sqlcipher3
    except ImportError:
        pass
    try:
        from pysqlcipher3 import dbapi2 as pysqlcipher3  # type: ignore

        return pysqlcipher3
    except ImportError:
        pass
    return None


SCHEMA = """
CREATE TABLE IF NOT EXISTS contacts(
    comm_addr TEXT PRIMARY KEY,
    display_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    public_key_armored TEXT NOT NULL,
    worker_url TEXT,
    inbox_token TEXT,
    added_at INTEGER
);
CREATE TABLE IF NOT EXISTS messages(
    msg_id TEXT PRIMARY KEY,
    peer_comm_addr TEXT NOT NULL,
    direction TEXT NOT NULL,
    content_type TEXT NOT NULL DEFAULT 'text/plain',
    plaintext_content TEXT NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    decrypted_at INTEGER NOT NULL,
    relay_key TEXT,
    sender_verified INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_messages_peer ON messages(peer_comm_addr, timestamp_ms);
CREATE TABLE IF NOT EXISTS undecryptable(
    relay_key TEXT PRIMARY KEY,
    envelope TEXT NOT NULL,
    received_ts INTEGER,
    reason TEXT,
    fetched_at INTEGER
);
CREATE TABLE IF NOT EXISTS config(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS relay_state(
    worker_url TEXT NOT NULL,
    comm_addr TEXT NOT NULL,
    cursor INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER,
    PRIMARY KEY (worker_url, comm_addr)
);
"""

PLAINTEXT_WARNING = (
    "[!] 警告：未找到 SQLCipher 驱动，数据库将以【明文 sqlite】运行（仅限开发调试）。\n"
    "    正式使用请安装：pip install sqlcipher3-binary\n"
)


class Database:
    """线程安全封装：Textual 的 thread worker 与 UI 线程都会访问。"""

    def __init__(self, path: Path, hex_key: str | None = None):
        self.path = Path(path)
        self.lock = threading.RLock()
        self.plaintext_mode = False
        self.closed = False
        driver = _load_driver()
        if driver is not None:
            # 线程 worker 与 UI 线程共用连接，由 self.lock 串行化
            self.conn = driver.connect(str(self.path), check_same_thread=False)
            row_factory = getattr(driver, "Row", None)
            if row_factory is not None:
                self.conn.row_factory = row_factory
            if hex_key:
                if not _is_hex(hex_key):
                    raise DatabaseError("数据库密钥必须是十六进制字符串")
                # SQLCipher 原始密钥语法：PRAGMA key = "x'HEX'"（避免引号注入，密钥为纯 hex）
                self.conn.execute(f'PRAGMA key = "x\'{hex_key}\'";')
            try:
                self.conn.execute("SELECT count(*) FROM sqlite_master").fetchall()
            except Exception as exc:
                raise WrongPassphrase(f"数据库解锁失败：{exc}") from exc
        else:
            if os.environ.get("WINDHEARS_INSECURE_PLAINTEXT_DB") == "1":
                import sys

                print(PLAINTEXT_WARNING, file=sys.stderr)
                self.plaintext_mode = True
                self.conn = sqlite3.connect(str(self.path), check_same_thread=False)
                self.conn.row_factory = sqlite3.Row
            else:
                raise DatabaseError(
                    "未找到 SQLCipher 驱动。请安装：pip install sqlcipher3-binary\n"
                    "（开发调试可设 WINDHEARS_INSECURE_PLAINTEXT_DB=1 使用明文数据库）"
                )
        with self.lock:
            self.conn.executescript(SCHEMA)
            self._migrate()
            self.conn.commit()

    def _migrate(self) -> None:
        """给早期版本建库补字段（CREATE TABLE IF NOT EXISTS 不会给已存在的表加列）。"""
        cols = {row[1] for row in self.conn.execute("PRAGMA table_info(contacts)").fetchall()}
        if "inbox_token" not in cols:
            self.conn.execute("ALTER TABLE contacts ADD COLUMN inbox_token TEXT")

    def _check_open(self) -> None:
        """在持锁状态下检查连接是否仍然可用。

        必须在锁内调用，这样「检查 + 执行」与 close() 互斥，
        不会出现检查通过后连接被关掉的窗口。
        """
        if self.closed:
            raise DatabaseClosed("数据库已关闭")

    # ---- 配置 ----

    def get_config(self, key: str, default: str | None = None) -> str | None:
        with self.lock:
            self._check_open()
            row = self.conn.execute("SELECT value FROM config WHERE key=?", (key,)).fetchone()
        return row[0] if row else default

    def set_config(self, key: str, value: str) -> None:
        with self.lock:
            self._check_open()
            self.conn.execute(
                "INSERT INTO config(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )
            self.conn.commit()

    # ---- 联系人 ----

    def upsert_contact(
        self, comm_addr: str, display_id: str, fingerprint: str, public_key_armored: str, worker_url: str
    ) -> None:
        with self.lock:
            self._check_open()
            self.conn.execute(
                """INSERT INTO contacts(comm_addr, display_id, fingerprint, public_key_armored, worker_url, added_at)
                   VALUES(?,?,?,?,?,?)
                   ON CONFLICT(comm_addr) DO UPDATE SET
                     display_id=excluded.display_id,
                     fingerprint=excluded.fingerprint,
                     public_key_armored=excluded.public_key_armored,
                     worker_url=excluded.worker_url""",
                (comm_addr, display_id, fingerprint, public_key_armored, worker_url, int(time.time() * 1000)),
            )
            self.conn.commit()

    def get_contact(self, comm_addr: str) -> dict | None:
        with self.lock:
            self._check_open()
            row = self.conn.execute("SELECT * FROM contacts WHERE comm_addr=?", (comm_addr,)).fetchone()
        return dict(row) if row else None

    def list_contacts(self) -> list[dict]:
        with self.lock:
            self._check_open()
            rows = self.conn.execute("SELECT * FROM contacts ORDER BY display_id COLLATE NOCASE").fetchall()
        return [dict(r) for r in rows]

    def set_contact_inbox_token(self, comm_addr: str, token: str | None) -> None:
        """设置/清除某个联系人的信箱密钥。

        信箱密钥只通行对方那一个信箱，与节点令牌（通行整节点）是两级不同的东西。
        """
        with self.lock:
            self._check_open()
            self.conn.execute(
                "UPDATE contacts SET inbox_token=? WHERE comm_addr=?",
                (token or None, comm_addr),
            )
            self.conn.commit()

    def contact_count(self) -> int:
        with self.lock:
            self._check_open()
            return self.conn.execute("SELECT count(*) FROM contacts").fetchone()[0]

    # ---- 消息 ----

    def add_message(
        self,
        msg_id: str,
        peer_comm_addr: str,
        direction: str,
        content_type: str,
        plaintext_content: str,
        timestamp_ms: int,
        relay_key: str | None,
        sender_verified: bool,
    ) -> bool:
        """INSERT OR IGNORE（msg_id 去重）。返回是否新插入。"""
        with self.lock:
            self._check_open()
            cur = self.conn.execute(
                """INSERT OR IGNORE INTO messages(
                       msg_id, peer_comm_addr, direction, content_type, plaintext_content,
                       timestamp_ms, decrypted_at, relay_key, sender_verified)
                   VALUES(?,?,?,?,?,?,?,?,?)""",
                (
                    msg_id,
                    peer_comm_addr,
                    direction,
                    content_type,
                    plaintext_content,
                    int(timestamp_ms),
                    int(time.time() * 1000),
                    relay_key,
                    1 if sender_verified else 0,
                ),
            )
            self.conn.commit()
        return cur.rowcount > 0

    def list_messages(self, peer_comm_addr: str, limit: int = 200) -> list[dict]:
        """某联系人的最近消息，按时间升序返回。"""
        with self.lock:
            self._check_open()
            rows = self.conn.execute(
                """SELECT * FROM messages WHERE peer_comm_addr=?
                   ORDER BY timestamp_ms DESC, rowid DESC LIMIT ?""",
                (peer_comm_addr, limit),
            ).fetchall()
        return [dict(r) for r in reversed(rows)]

    def list_peer_addrs(self) -> list[str]:
        with self.lock:
            self._check_open()
            rows = self.conn.execute("SELECT DISTINCT peer_comm_addr FROM messages").fetchall()
        return [r[0] for r in rows]

    def purge_before(self, ts_ms: int) -> int:
        with self.lock:
            self._check_open()
            cur = self.conn.execute("DELETE FROM messages WHERE timestamp_ms < ?", (ts_ms,))
            self.conn.commit()
        return cur.rowcount

    # ---- 中继同步游标 ----

    def get_relay_cursor(self, worker_url: str, comm_addr: str) -> int:
        """取某个 (中继, 信箱) 的同步游标。

        游标是中继侧的自增序号，不是时间戳：时间戳水位会漏掉同一毫秒到达的多条消息。
        """
        with self.lock:
            self._check_open()
            row = self.conn.execute(
                "SELECT cursor FROM relay_state WHERE worker_url=? AND comm_addr=?",
                (worker_url, comm_addr),
            ).fetchone()
            return int(row[0]) if row else 0

    def set_relay_cursor(self, worker_url: str, comm_addr: str, cursor: int) -> None:
        with self.lock:
            self._check_open()
            self.conn.execute(
                """INSERT INTO relay_state(worker_url, comm_addr, cursor, updated_at)
                   VALUES(?, ?, ?, ?)
                   ON CONFLICT(worker_url, comm_addr) DO UPDATE SET
                     cursor=excluded.cursor, updated_at=excluded.updated_at""",
                (worker_url, comm_addr, int(cursor), int(time.time() * 1000)),
            )
            self.conn.commit()

    # ---- 无法解密的密文 ----

    def add_undecryptable(self, relay_key: str, envelope: str, received_ts: int, reason: str) -> None:
        with self.lock:
            self._check_open()
            self.conn.execute(
                """INSERT OR IGNORE INTO undecryptable(relay_key, envelope, received_ts, reason, fetched_at)
                   VALUES(?,?,?,?,?)""",
                (relay_key, envelope, received_ts, reason, int(time.time() * 1000)),
            )
            self.conn.commit()

    def has_relay_key(self, relay_key: str) -> bool:
        with self.lock:
            self._check_open()
            row = self.conn.execute(
                "SELECT 1 FROM undecryptable WHERE relay_key=? UNION SELECT 1 FROM messages WHERE relay_key=?",
                (relay_key, relay_key),
            ).fetchone()
        return row is not None

    def undecryptable_count(self) -> int:
        with self.lock:
            self._check_open()
            return self.conn.execute("SELECT count(*) FROM undecryptable").fetchone()[0]

    def close(self) -> None:
        with self.lock:
            if self.closed:
                return
            self.closed = True
            try:
                self.conn.close()
            except Exception:
                pass


def _is_hex(s: str) -> bool:
    try:
        int(s, 16)
    except (TypeError, ValueError):
        return False
    return len(s) % 2 == 0
