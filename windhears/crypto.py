"""GPG 身份与加密信封。

- 专用 GNUPG_HOME（与系统 GPG 隔离），私钥永不出本地。
- 首次启动生成 ed25519/cv25519 密钥（老 gpg 回退 RSA-3072）。
- 信封 = 收件人公钥加密 + 发件人私钥签名（单条 PGP MESSAGE）。
"""

from __future__ import annotations

import hashlib
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path

import gnupg

from . import paths

GPG_CONF = """\
# WindHears 专用 gpg 配置：缩短口令缓存驻留时间，关闭版本信息泄露。
default-cache-ttl 300
max-cache-ttl 600
no-emit-version
"""


class CryptoError(Exception):
    """GPG 操作失败。"""


@dataclass
class Identity:
    display_id: str
    fingerprint: str  # 规范形式：无空格、大写
    comm_addr: str
    passphrase: str  # 仅存内存，进程退出即消失


def normalize_fingerprint(fp: str) -> str:
    return re.sub(r"\s+", "", fp or "").upper()


def format_fingerprint(fp: str) -> str:
    """显示用：每 4 位一组空格分隔。"""
    n = normalize_fingerprint(fp)
    return " ".join(n[i : i + 4] for i in range(0, len(n), 4))


def comm_addr_from_fingerprint(fingerprint: str) -> str:
    """通信地址 = SHA256(指纹) 前 16 个十六进制字符。"""
    normalized = normalize_fingerprint(fingerprint)
    return hashlib.sha256(normalized.encode("ascii")).hexdigest()[:16]


def valid_comm_addr(addr: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-f]{16}", addr or ""))


class GpgManager:
    def __init__(self, home: Path | None = None):
        self.home = Path(home) if home else paths.gnupg_home()

    # ---- 内部 ----

    def ensure_home(self) -> None:
        self.home.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.home, 0o700)
        except OSError:
            pass
        conf = self.home / "gpg.conf"
        if not conf.exists():
            conf.write_text(GPG_CONF, encoding="utf-8")

    def _gpg(self) -> gnupg.GPG:
        """新起一个 GPG 上下文（口令按调用逐个传入，便于线程安全）。"""
        self.ensure_home()
        gpg = gnupg.GPG(gnupghome=str(self.home))
        gpg.encoding = "utf-8"  # 消息内容含非 ASCII（中文）时必须显式指定
        return gpg

    # ---- 身份管理 ----

    def has_identity(self) -> bool:
        gpg = self._gpg()
        return len(gpg.list_keys(secret=True)) > 0

    def create_identity(self, display_id: str, passphrase: str) -> Identity:
        """生成新密钥对。ed25519 失败（老版本 gpg）时回退 RSA-3072。"""
        self.ensure_home()
        gpg = self._gpg()
        params = gpg.gen_key_input(
            key_type="eddsa",
            key_curve="ed25519",
            subkey_type="ecdh",
            subkey_curve="cv25519",
            name_real=f"WindHears {display_id}",
            name_email=f"{display_id}@windhears.local",
            passphrase=passphrase,
        )
        key = gpg.gen_key(params)
        if not key.fingerprint:
            params = gpg.gen_key_input(
                key_type="RSA",
                key_length=3072,
                name_real=f"WindHears {display_id}",
                name_email=f"{display_id}@windhears.local",
                passphrase=passphrase,
            )
            key = gpg.gen_key(params)
        if not key.fingerprint:
            raise CryptoError(f"密钥生成失败: {getattr(key, 'status', 'unknown')}")
        return Identity(
            display_id=display_id,
            fingerprint=normalize_fingerprint(key.fingerprint),
            comm_addr=comm_addr_from_fingerprint(key.fingerprint),
            passphrase=passphrase,
        )

    def load_identity(self, display_id: str, passphrase: str) -> Identity:
        """读取已有私钥身份，并验证口令可用（做一次试探性签名）。"""
        gpg = self._gpg()
        secret_keys = gpg.list_keys(secret=True)
        if not secret_keys:
            raise CryptoError("GNUPGHOME 中没有私钥")
        fingerprint = normalize_fingerprint(secret_keys[0]["fingerprint"])
        probe = gpg.sign("windhears-probe", keyid=fingerprint, passphrase=passphrase, detach=True)
        if not probe.status or "created" not in probe.status:
            raise CryptoError("口令不正确（GPG 签名测试失败）")
        return Identity(
            display_id=display_id,
            fingerprint=fingerprint,
            comm_addr=comm_addr_from_fingerprint(fingerprint),
            passphrase=passphrase,
        )

    # ---- 导出 ----

    def export_public_armored(self, fingerprint: str) -> str:
        armor = self._gpg().export_keys(fingerprint)
        if "BEGIN PGP PUBLIC KEY BLOCK" not in armor:
            raise CryptoError("公钥导出失败")
        return armor

    def export_private_armored(self, fingerprint: str, passphrase: str) -> str:
        """私钥备份：需要显式口令。结果只写调用方指定的位置。"""
        armor = self._gpg().export_keys(fingerprint, secret=True, passphrase=passphrase)
        if "BEGIN PGP PRIVATE KEY BLOCK" not in armor:
            raise CryptoError("私钥导出失败（口令错误？）")
        return armor

    def import_public(self, armored: str) -> str:
        result = self._gpg().import_keys(armored)
        fps = [normalize_fingerprint(f) for f in result.fingerprints]
        if not fps:
            raise CryptoError("公钥导入失败")
        return fps[0]

    # ---- 信封 ----

    def encrypt_envelope(self, plaintext: str, recipient_fingerprint: str, sender: Identity) -> str:
        """收件人公钥加密 + 发件人私钥签名，输出 armored 密文。"""
        gpg = self._gpg()
        result = gpg.encrypt(
            plaintext,
            recipients=[recipient_fingerprint],
            sign=sender.fingerprint,
            always_trust=True,
            armor=True,
            passphrase=sender.passphrase,
        )
        if not result.ok:
            raise CryptoError(f"加密失败: {result.status}")
        return str(result)

    def decrypt_envelope(self, armored: str, passphrase: str):
        """解密信封。返回 (明文, 签名条目列表)；签名校验由调用方按发件人比对。"""
        gpg = self._gpg()
        result = gpg.decrypt(armored, passphrase=passphrase)
        if not result.ok:
            raise CryptoError(f"解密失败: {result.status}")
        sigs = []
        for entry in (result.sig_info or {}).values():
            sigs.append(
                {
                    "fingerprint": normalize_fingerprint(entry.get("fingerprint", "")),
                    "valid": "valid" in (entry.get("status") or ""),
                }
            )
        return result.data.decode("utf-8", errors="replace"), sigs

    # ---- 名片签名 ----

    def sign_detached(self, data: str, sender: Identity) -> str:
        gpg = self._gpg()
        result = gpg.sign(data, keyid=sender.fingerprint, passphrase=sender.passphrase, detach=True)
        if "BEGIN PGP SIGNATURE" not in str(result):
            raise CryptoError(f"签名失败: {result.status}")
        return str(result)

    def verify_detached(self, signature: str, data: str, public_key_armored: str) -> tuple[bool, str]:
        """在一次性临时 keyring 中用名片自带公钥验证签名。

        返回 (是否有效, 说明)。公钥本身是公开信息，用临时 keyring 避免把
        未经确认的第三方公钥提前写进主 keyring。
        """
        with tempfile.TemporaryDirectory(prefix="wh-verify-") as td:
            try:
                vgpg = gnupg.GPG(gnupghome=td)
            except Exception as exc:  # pragma: no cover
                return False, f"无法创建临时 keyring: {exc}"
            vgpg.import_keys(public_key_armored)
            payload = Path(td) / "payload"
            payload.write_text(data, encoding="utf-8")
            try:
                result = vgpg.verify(signature, data_filename=str(payload))
            except Exception as exc:
                return False, f"签名验证异常: {exc}"
            fp = normalize_fingerprint(getattr(result, "fingerprint", "") or "")
            return bool(result.valid), fp
