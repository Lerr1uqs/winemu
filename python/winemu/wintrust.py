"""本地 WinVerifyTrust 文件策略，验证仅使用 guest 的信任锚。"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
import subprocess
from struct import pack, unpack
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING
from uuid import UUID

from asn1crypto import pem

if TYPE_CHECKING:
    from . import CallContext, Emulator, PathArg

_GENERIC_VERIFY_V2 = UUID("00aac56b-cd44-11d0-8cc2-00c04fc295ee").bytes_le
_PROVIDER_UNKNOWN = 0x800B0001
_NO_SIGNATURE = 0x800B0100
_UNTRUSTED_ROOT = 0x800B0109
_UNTRUSTED_SUBJECT = 0x800B0004
_BAD_DIGEST = 0x80096010
_REVOCATION_FAILURE = 0x800B010E


class WinTrust:
    """在只读、无界面的文件策略中管理 WinVerifyTrust 状态。"""

    def __init__(
        self,
        emulator: Emulator,
        *,
        read_file: Callable[[CallContext, int], bytes | None],
        find_signing_certificates: Callable[[bytes], tuple[bytes, ...]],
        trust_anchors: Callable[[], tuple[bytes, ...]],
    ):
        """连接 guest VFS、签名解析和当前 guest 的根证书。"""
        self._read_file = read_file
        self._signers = find_signing_certificates
        self._roots = trust_anchors
        self._states: set[int] = set()
        self._next = 0x65000000
        self._verifier: Path | None = None
        emulator.hook_api("wintrust.dll", "WinVerifyTrust")(self._verify)

    def configure(self, verifier: PathArg) -> None:
        """设置由宿主明确提供的 osslsigncode CLI 路径。"""
        path = Path(verifier).resolve(strict=True)
        if not path.is_file():
            raise ValueError("Authenticode 验证器必须是可执行文件路径")
        self._verifier = path

    def _verify(self, context: CallContext) -> int:
        """解析 x64 WINTRUST_DATA，处理实际文件验证和状态关闭。"""
        action, data = context.arg(1), context.arg(2)
        if not action or not data:
            return 0x80070057
        if context.read(action, 16) != _GENERIC_VERIFY_V2:
            return 0x800B0002  # TRUST_E_ACTION_UNKNOWN
        (size,) = unpack("<I", context.read(data, 4))
        if size not in (80, 88):
            return 0x80070057
        policy, callbacks, ui, revocation, subject, file, state, previous, _, flags, _ = unpack(
            "<QQIII4xQI4xQQII", context.read(data + 8, 72),
        )
        if state == 2:
            if previous and previous not in self._states:
                return 0x80070006
            self._states.discard(previous)
            context.write(data + 56, bytes(8))
            return 0
        if subject != 1 or not file:
            return 0x800B0003  # TRUST_E_SUBJECT_FORM_UNKNOWN
        if ui != 2 or policy or callbacks or state not in (0, 1) or previous:
            return 0x80070057
        if flags & ~0x1010 or (size == 88 and unpack("<Q", context.read(data + 80, 8))[0]):
            return _PROVIDER_UNKNOWN
        file_size, path, handle, known = unpack("<I4xQQQ", context.read(file, 32))
        if file_size != 32 or not path or handle or known:
            return 0x80070057
        payload = self._read_file(context, path)
        if payload is None:
            return 0x80070000 | (context.last_error & 0xFFFF)
        status = self._verify_file(payload, revocation)
        if state:
            self._states.add(self._next)
            context.write(data + 56, pack("<Q", self._next))
            self._next += 1
        return status

    def _verify_file(self, payload: bytes, revocation: int) -> int:
        """信任验证使用真实 Authenticode 校验器，并限定在配置的根证书内。"""
        signers = self._signers(payload)
        if not signers:
            return _NO_SIGNATURE
        anchors = self._roots()
        if not anchors:
            return _UNTRUSTED_ROOT
        if revocation:
            return _REVOCATION_FAILURE
        if self._verifier is None:
            return _PROVIDER_UNKNOWN
        with TemporaryDirectory(prefix="winemu-trust-") as temporary:
            directory = Path(temporary)
            image = directory / "image.exe"
            roots = directory / "roots.pem"
            image.write_bytes(payload)
            roots.write_bytes(b"".join(pem.armor("CERTIFICATE", der) for der in anchors))
            result = subprocess.run(
                [self._verifier, "verify", "-in", image.name, "-CAfile", roots.name,
                 "-TSA-CAfile", roots.name, "-ignore-cdp", "-index", "0"],
                cwd=directory, capture_output=True, check=False, timeout=30,
            )
        if result.returncode == 0:
            return 0
        diagnostics = result.stdout + result.stderr
        if b"MISMATCH" in diagnostics or b"message digest verification: failed" in diagnostics:
            return _BAD_DIGEST
        return _UNTRUSTED_SUBJECT
