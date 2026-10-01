"""图片消息的终端能力检测与渲染回退。

Textual 本身不渲染图片：终端支持 Kitty graphics / iTerm2 协议且安装了
textual-image 扩展时尝试内联渲染；否则回退为「已落盘 + 路径」的提示。
"""

from __future__ import annotations

import base64
import binascii
import os
from pathlib import Path

from textual.widget import Widget
from textual.widgets import Static

from . import paths

EXT_BY_TYPE = {"image/png": "png", "image/jpeg": "jpg"}


def detect_image_protocol() -> str:
    """返回 'kitty' | 'iterm2' | 'none'（设计文档 6.1 的终端能力检测）。"""
    if os.environ.get("KITTY_WINDOW_ID"):
        return "kitty"
    if os.environ.get("TERM_PROGRAM") in ("iTerm.app", "WezTerm", "vscode"):
        return "iterm2"
    if os.environ.get("TERM", "").startswith("xterm-kitty"):
        return "kitty"
    return "none"


def save_media(msg_id: str, content_type: str, content_b64: str) -> Path | None:
    """把图片内容落盘到 media/ 目录，返回路径；数据损坏返回 None。"""
    try:
        raw = base64.b64decode(content_b64, validate=True)
    except (binascii.Error, ValueError):
        return None
    ext = EXT_BY_TYPE.get(content_type, "bin")
    out = paths.media_dir() / f"{msg_id}.{ext}"
    try:
        out.write_bytes(raw)
    except OSError:
        return None
    return out


def human_size(num: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if num < 1024:
            return f"{num:.1f} {unit}" if unit != "B" else f"{num} B"
        num /= 1024
    return f"{num:.1f} TB"


def make_image_widget(msg_id: str, content_type: str, content_b64: str) -> Widget:
    """优先内联渲染，失败回退为落盘提示。"""
    saved = save_media(msg_id, content_type, content_b64)
    try:
        from textual_image.widget import Image  # type: ignore

        raw = base64.b64decode(content_b64, validate=True)
        return Image(raw, id=f"img-{msg_id}")
    except Exception:
        pass
    size = human_size(len(content_b64) * 3 // 4)
    proto = detect_image_protocol()
    hint = f"（终端支持 {proto} 但未安装图片扩展，可 pip install 'windhears[images]'）" if proto != "none" else ""
    where = str(saved) if saved else "保存失败"
    return Static(f"🖼 [图片 {content_type}, {size}]\n已保存至: {where}\n{hint}", markup=True)
