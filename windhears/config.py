"""侧车配置（config.json）与本地口令 → 数据库密钥派生。

config.json 有意保持明文：数据库打开之前就要读取 Argon2 盐，因此它不能放进
加密库。这里只存放非秘密信息（盐、参数、Display ID、指纹、Comm Address）。
"""

from __future__ import annotations

import base64
import json
import os
import time
from dataclasses import dataclass, field

from argon2.low_level import Type, hash_secret_raw

from . import paths

# Argon2id 参数：64 MiB / 3 轮 / 4 并行，桌面端一次解锁在 1 秒内。
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 65536
ARGON2_PARALLELISM = 4


@dataclass
class Sidecar:
    display_id: str = ""
    fingerprint: str = ""
    comm_addr: str = ""
    created_at: int = 0
    onboarded: bool = False
    argon2: dict = field(default_factory=dict)


def _random_salt() -> bytes:
    return os.urandom(16)


def create_sidecar(display_id: str, fingerprint: str, comm_addr: str) -> Sidecar:
    sc = Sidecar(
        display_id=display_id,
        fingerprint=fingerprint,
        comm_addr=comm_addr,
        created_at=int(time.time()),
        onboarded=True,
        argon2={
            "salt_b64": base64.b64encode(_random_salt()).decode(),
            "time_cost": ARGON2_TIME_COST,
            "memory_cost": ARGON2_MEMORY_COST,
            "parallelism": ARGON2_PARALLELISM,
        },
    )
    save_sidecar(sc)
    return sc


def load_sidecar() -> Sidecar | None:
    p = paths.sidecar_path()
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None
    sc = Sidecar(
        display_id=data.get("display_id", ""),
        fingerprint=data.get("fingerprint", ""),
        comm_addr=data.get("comm_addr", ""),
        created_at=data.get("created_at", 0),
        onboarded=bool(data.get("onboarded", False)),
        argon2=data.get("argon2", {}),
    )
    return sc if sc.fingerprint else None


def save_sidecar(sc: Sidecar) -> None:
    paths.ensure_dirs()
    payload = {
        "version": 1,
        "display_id": sc.display_id,
        "fingerprint": sc.fingerprint,
        "comm_addr": sc.comm_addr,
        "created_at": sc.created_at,
        "onboarded": sc.onboarded,
        "argon2": sc.argon2,
    }
    paths.sidecar_path().write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def derive_db_key(passphrase: str, argon2_params: dict) -> str:
    """从用户口令派生 32 字节 SQLCipher 密钥，返回 hex 字符串。"""
    salt = base64.b64decode(argon2_params.get("salt_b64", ""))
    if not salt:
        raise ValueError("missing argon2 salt in sidecar config")
    raw = hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=int(argon2_params.get("time_cost", ARGON2_TIME_COST)),
        memory_cost=int(argon2_params.get("memory_cost", ARGON2_MEMORY_COST)),
        parallelism=int(argon2_params.get("parallelism", ARGON2_PARALLELISM)),
        hash_len=32,
        type=Type.ID,
    )
    return raw.hex()
