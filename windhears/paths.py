"""WindHears 本地数据目录布局。

默认位于 ~/.config/windhears/：
    windhears.db    SQLCipher 加密数据库（联系人/消息/配置）
    config.json     明文侧车配置（仅存 Argon2 盐等非密信息，DB 解锁前需要）
    gnupg/          专用 GNUPGHOME，与系统 GPG 隔离
    media/          收到的图片附件落盘副本

通过环境变量 WINDHEARS_HOME 可整体重定向（测试与多实例使用）。
"""

import os
from pathlib import Path


def config_dir() -> Path:
    env = os.environ.get("WINDHEARS_HOME")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".config" / "windhears"


def gnupg_home() -> Path:
    return config_dir() / "gnupg"


def db_path() -> Path:
    return config_dir() / "windhears.db"


def sidecar_path() -> Path:
    return config_dir() / "config.json"


def media_dir() -> Path:
    return config_dir() / "media"


def ensure_dirs() -> None:
    for d in (config_dir(), gnupg_home(), media_dir()):
        d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(config_dir(), 0o700)
        os.chmod(gnupg_home(), 0o700)
    except OSError:
        pass
