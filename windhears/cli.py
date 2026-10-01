"""命令行入口：环境检查后启动 TUI。"""

from __future__ import annotations

import os
import shutil
import sys


def main() -> None:
    if not shutil.which("gpg"):
        print("错误：未找到 gpg 可执行文件。请先安装 GnuPG：", file=sys.stderr)
        print("  Debian/Ubuntu: sudo apt install gnupg", file=sys.stderr)
        print("  macOS:         brew install gnupg", file=sys.stderr)
        sys.exit(1)
    from . import paths
    from .database import _load_driver

    if _load_driver() is None and os.environ.get("WINDHEARS_INSECURE_PLAINTEXT_DB") != "1":
        print("错误：未找到 SQLCipher 驱动（sqlcipher3-binary）。", file=sys.stderr)
        print("  请执行: pip install sqlcipher3-binary", file=sys.stderr)
        print("  （开发调试可设 WINDHEARS_INSECURE_PLAINTEXT_DB=1 使用明文库）", file=sys.stderr)
        sys.exit(1)

    from .app import WindHearsApp

    paths.ensure_dirs()
    WindHearsApp().run()


if __name__ == "__main__":
    main()
