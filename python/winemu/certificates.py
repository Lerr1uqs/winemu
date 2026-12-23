"""只读 CryptoAPI 证书存储与 PKCS#7 文件解析。"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from struct import Struct, error as StructError, pack, pack_into, unpack, unpack_from
from typing import TYPE_CHECKING

from asn1crypto import cms, x509

from ._abi import read_wide, wide_z
from .catalog import Catalogs
from .wintrust import WinTrust

if TYPE_CHECKING:
    from . import CallContext, Emulator

_ENCODING = 0x00010001
_NO_MATCH = 0x80092009
_NOT_FOUND = 0x80092004
_BAD_MSG = 0x8009200D
_BLOB = Struct("<I4xQ")
_BIT_BLOB = Struct("<I4xQI4x")
_CONTEXT = Struct("<I4xQI4xQQ")
_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_MAX_OBJECT = 64 * 1024 * 1024


class _Buffer:
    """在 Windows 固定结构后附加数据，并重定位其中的 guest 指针。"""

    def __init__(self, address: int, header_size: int):
        """预留固定布局头，后续附加字段统一按 8 字节对齐。"""
        self.address = address
        self.data = bytearray(header_size)

    def append(self, value: bytes) -> int:
        """追加数据并返回 guest 地址，空数据使用 NULL。"""
        if not value:
            return 0
        self.data.extend(bytes((-len(self.data)) % 8))
        offset = len(self.data)
        self.data.extend(value)
        return self.address + offset

    def blob(self, value: bytes) -> bytes:
        """序列化 Windows 的长度及字节指针结构。"""
        return _BLOB.pack(len(value), self.append(value))

    def algorithm(self, oid: str, parameters: bytes) -> bytes:
        """序列化底层签名算法的实际标识及参数。"""
        return pack("<Q", self.append(oid.encode("ascii") + b"\0")) + self.blob(parameters)

    def bit_blob(self, value: bytes) -> bytes:
        """从 ASN.1 BIT STRING 提取首字节的尾位数及有效数据。"""
        if not value:
            return bytes(_BIT_BLOB.size)
        return _BIT_BLOB.pack(len(value) - 1, self.append(value[1:]), value[0])


@dataclass(frozen=True)
class _Certificate:
    """从实际 DER 解码的证书及其在 CryptoAPI 中的标识。"""

    der: bytes
    parsed: x509.Certificate

    def information(self, address: int) -> bytes:
        """用 CERT_INFO 的原生 x64 布局回写实际证书字段。"""
        tbs = self.parsed["tbs_certificate"]
        buffer = _Buffer(address, 208)
        serial = buffer.blob(tbs["serial_number"].contents[::-1])
        signature = tbs["signature"]
        algorithm = buffer.algorithm(signature["algorithm"].dotted, signature["parameters"].dump())
        issuer = buffer.blob(self.parsed.issuer.dump())
        subject = buffer.blob(self.parsed.subject.dump())
        validity = tbs["validity"]
        not_before, not_after = [
            int((validity[field].native - _EPOCH).total_seconds()) * 10_000_000
            for field in ("not_before", "not_after")
        ]
        public = tbs["subject_public_key_info"]
        public_algorithm = buffer.algorithm(public["algorithm"]["algorithm"].dotted, public["algorithm"]["parameters"].dump())
        public_key = buffer.bit_blob(public["public_key"].contents)
        issuer_id = buffer.bit_blob(tbs["issuer_unique_id"].contents)
        subject_id = buffer.bit_blob(tbs["subject_unique_id"].contents)
        extensions = bytearray()
        for extension in tbs["extensions"]:
            oid = buffer.append(extension["extn_id"].dotted.encode("ascii") + b"\0")
            extensions.extend(pack("<QI4x", oid, int(extension["critical"].native)))
            extensions.extend(buffer.blob(extension["extn_value"].contents))
        extension_pointer = buffer.append(bytes(extensions))
        version = int(tbs["version"].native[1:]) - 1
        buffer.data[:208] = (
            pack("<I4x", version) + serial + algorithm + issuer + pack("<QQ", not_before, not_after)
            + subject + public_algorithm + public_key + issuer_id + subject_id
            + pack("<I4xQ", len(extensions) // 32, extension_pointer)
        )
        return bytes(buffer.data)


@dataclass(frozen=True)
class _Message:
    """PKCS#7 的实际二进制内容、证书及 signer 信息。"""

    der: bytes
    signed: cms.SignedData
    certificates: tuple[_Certificate, ...]

    def signer_information(self, index: int, address: int) -> bytes:
        """把标准 CMSG_SIGNER_INFO 和属性数组按原生 x64 布局序列化。"""
        signer = self.signed["signer_infos"][index]
        sid = signer["sid"].chosen
        if signer["sid"].name != "issuer_and_serial_number":
            raise ValueError("CMSG_SIGNER_INFO 需要 issuer_and_serial_number")
        buf = _Buffer(address, 136)
        issuer = buf.blob(sid["issuer"].dump())
        serial = buf.blob(sid["serial_number"].contents[::-1])
        digest = signer["digest_algorithm"]
        signature = signer["signature_algorithm"]
        digest_alg = buf.algorithm(digest["algorithm"].dotted, digest["parameters"].dump())
        sign_alg = buf.algorithm(signature["algorithm"].dotted, signature["parameters"].dump())
        signature_blob = buf.blob(signer["signature"].native)
        attributes = bytearray()
        for field in ("signed_attrs", "unsigned_attrs"):
            rows = bytearray()
            for attribute in signer[field]:
                oid = buf.append(attribute["type"].dotted.encode("ascii") + b"\0")
                values = b"".join(buf.blob(value.dump()) for value in attribute["values"])
                rows.extend(pack("<QI4xQ", oid, len(values) // _BLOB.size, buf.append(values)))
            attributes.extend(pack("<I4xQ", len(rows) // 24, buf.append(bytes(rows))))
        buf.data[:136] = (
            pack("<I4x", int(signer["version"].native[1:])) + issuer + serial
            + digest_alg + sign_alg + signature_blob + attributes
        )
        return bytes(buf.data)


@dataclass(frozen=True)
class _CertContext:
    """Guest 证书上下文持有自身 DER、信息和所属存储索引。"""

    store: int
    index: int
    cert: _Certificate


def _pe_certificate_messages(image: bytes) -> Iterable[bytes]:
    """遍历 PE Security Directory 中对齐的 WIN_CERTIFICATE 记录。"""
    if image[:2] != b"MZ":
        return
    offset = unpack_from("<I", image, 0x3C)[0]
    if image[offset:offset + 4] != b"PE\0\0":
        return
    optional_size = unpack_from("<H", image, offset + 20)[0]
    optional = offset + 24
    magic = unpack_from("<H", image, optional)[0]
    directory_offset = {0x10B: 96, 0x20B: 112}.get(magic)
    if directory_offset is None or optional_size < directory_offset + 40:
        return
    directories = unpack_from("<I", image, optional + directory_offset - 4)[0]
    if directories < 5:
        return
    # 安全目录使用文件偏移，证书表内容无需映射到 guest PE 的节内。
    start, size = unpack_from("<II", image, optional + directory_offset + 32)
    end = start + size
    if start == 0 or end > len(image):
        return
    while start + 8 <= end:
        length, revision, kind = unpack_from("<IHH", image, start)
        if length < 8 or start + length > end:
            return
        if revision == 0x0200 and kind == 2:
            yield image[start + 8:start + length]
        start += (length + 7) & ~7


class Certificates:
    """管理 guest 系统证书存储、文件查询和只读消息句柄。"""

    def __init__(self, emulator: Emulator):
        """建立独立的证书与消息对象表并安装兼容入口。"""
        self._emulator = emulator
        self._stores: dict[str, tuple[_Certificate, ...]] = {}
        self._opened: dict[int, tuple[_Certificate, ...]] = {}
        self._messages: dict[int, _Message] = {}
        self._contexts: dict[int, _CertContext] = {}
        self._next = 0x64000000
        self.trust = WinTrust(
            emulator, read_file=self._guest_file, find_signing_certificates=self._code_signers,
            trust_anchors=self._trust_anchors,
        )
        self.catalogs = Catalogs(emulator, self._guest_handle)
        for name, method in {
            "CertOpenSystemStoreW": self._open_store,
            "CertCloseStore": self._close_store,
            "CertEnumCertificatesInStore": self._enum_certificates,
            "CertFindCertificateInStore": self._find_certificate,
            "CertFreeCertificateContext": self._free_certificate,
            "CertGetNameStringW": self._cert_name,
            "CryptQueryObject": self._query_object,
            "CryptMsgGetParam": self._msg_param,
            "CryptMsgClose": self._msg_close,
        }.items():
            emulator.hook_api("crypt32.dll", name)(method)

    def configure(self, name: str, certificates: Iterable[bytes]) -> None:
        """以脚本提供的 DER 证书配置一个 guest 存储。"""
        if not name or "\0" in name:
            raise ValueError("证书存储名称无效")
        self._stores[name.casefold()] = tuple(
            _Certificate(der, x509.Certificate.load(der, strict=True)) for der in certificates
        )

    def _trust_anchors(self) -> tuple[bytes, ...]:
        """提供当前 guest 显式配置的唯一根证书来源。"""
        return tuple(cert.der for cert in self._stores.get("root", ()))

    def _code_signers(self, data: bytes) -> tuple[bytes, ...]:
        """从第一条内嵌签名取代码签名证书，只接受实际匹配的签名者。"""
        try:
            signed = self._signed_data(data, 1 << 10)
            if signed is None:
                return ()
            _, message = signed
            if message.signed["encap_content_info"]["content_type"].dotted != "1.3.6.1.4.1.311.2.1.4":
                return ()
            signers = []
            for signer in message.signed["signer_infos"]:
                if signer["sid"].name != "issuer_and_serial_number":
                    continue
                sid = signer["sid"].chosen
                for cert in message.certificates:
                    if cert.parsed.serial_number != sid["serial_number"].native or cert.parsed.issuer != sid["issuer"]:
                        continue
                    eku = cert.parsed.extended_key_usage_value
                    usage = cert.parsed.key_usage_value
                    if (eku is None or "code_signing" in eku.native) and (usage is None or "digital_signature" in usage.native):
                        signers.append(cert.der)
            return tuple(signers)
        except (StructError, ValueError, TypeError, KeyError, IndexError, OverflowError):
            return ()

    def _new_handle(self) -> int:
        """为 guest 证书存储或消息分配新的对象句柄。"""
        handle = self._next
        self._next += 1
        return handle

    def _new_store(self, certificates: tuple[_Certificate, ...]) -> int:
        """登记来自环境配置或消息内容的独立证书存储。"""
        handle = self._new_handle()
        self._opened[handle] = certificates
        return handle

    def _open_store(self, context: CallContext) -> int:
        """打开本地系统证书存储；未预置证书的存储为空。"""
        name = read_wide(context, context.arg(1)).casefold()
        if not name or context.arg(0):
            context.last_error = 87
            return 0
        return self._new_store(self._stores.get(name, ()))

    def _close_store(self, context: CallContext) -> int:
        """关闭存储句柄，已返回的上下文仍保持独立引用。"""
        handle, flags = context.arg(0), context.arg(1) & 0xFFFFFFFF
        if handle == 0:
            return 1
        if handle not in self._opened or flags & ~3 or flags == 3:
            context.last_error = 6 if handle not in self._opened else 87
            return 0
        del self._opened[handle]
        remaining = [address for address, cert in self._contexts.items() if cert.store == handle]
        if flags & 1:
            for address in remaining:
                self._drop_context(address)
        if flags & 2 and remaining:
            context.last_error = 0x8009200F  # CRYPT_E_PENDING_CLOSE
            return 0
        return 1

    def _make_context(self, handle: int, index: int, value: _Certificate) -> int:
        """分配 CERT_CONTEXT 及它拥有的 DER 与 CERT_INFO。"""
        emu = self._emulator
        info_offset = (_CONTEXT.size + len(value.der) + 7) & ~7
        size = info_offset + len(value.information(0))
        address = emu.allocate(size)
        encoded = address + _CONTEXT.size
        info = address + info_offset
        emu.write(address, _CONTEXT.pack(1, encoded, len(value.der), info, handle))
        emu.write(encoded, value.der)
        emu.write(info, value.information(info))
        self._contexts[address] = _CertContext(handle, index, value)
        return address

    def _drop_context(self, address: int) -> None:
        """释放证书上下文拥有的单一 guest 分配。"""
        self._emulator.free(address)
        del self._contexts[address]

    def _free_certificate(self, context: CallContext) -> int:
        """归还证书指针及其相关数据。"""
        address = context.arg(0)
        if address:
            if address not in self._contexts:
                context.last_error = 87
                return 0
            self._drop_context(address)
        return 1

    def _enum_certificates(self, context: CallContext) -> int:
        """按存储顺序取下一张证书，并释放上一次枚举结果。"""
        handle, previous = context.arg(0), context.arg(1)
        certificates = self._opened.get(handle)
        prior = self._contexts.get(previous)
        if certificates is None or (previous and (prior is None or prior.store != handle)):
            context.last_error = 6 if certificates is None else 87
            return 0
        index = prior.index + 1 if prior is not None else 0
        if previous:
            self._drop_context(previous)
        if index >= len(certificates):
            context.last_error = _NOT_FOUND
            return 0
        return self._make_context(handle, index, certificates[index])

    def _find_certificate(self, context: CallContext) -> int:
        """按实际颁发者和证书序列号查找签名者证书。"""
        handle, _, _, kind, parameter, previous = (context.arg(i) for i in range(6))
        certificates = self._opened.get(handle)
        prior = self._contexts.get(previous)
        if certificates is None or (previous and (prior is None or prior.store != handle)):
            context.last_error = 6 if certificates is None else 87
            return 0
        start = prior.index + 1 if prior is not None else 0
        if previous:
            self._drop_context(previous)
        if kind & 0xFFFFFFFF == 0x000B0000 and parameter:
            # CERT_FIND_SUBJECT_CERT 的参数是 CERT_INFO，匹配其中的 Issuer 和 SerialNumber。
            serial_length, serial = _BLOB.unpack(context.read(parameter + 8, _BLOB.size))
            issuer_length, issuer = _BLOB.unpack(context.read(parameter + 48, _BLOB.size))
            serial_value = int.from_bytes(context.read(serial, serial_length), "little")
            issuer_value = context.read(issuer, issuer_length)
            for index, value in enumerate(certificates[start:], start):
                if value.parsed.issuer.dump() == issuer_value and value.parsed.serial_number == serial_value:
                    return self._make_context(handle, index, value)
        elif kind & 0xFFFFFFFF != 0:
            context.last_error = 87
            return 0
        elif start < len(certificates):
            return self._make_context(handle, start, certificates[start])
        context.last_error = _NOT_FOUND
        return 0

    def _cert_name(self, context: CallContext) -> int:
        """从证书的真实 Subject 或 Issuer 提取简单显示名。"""
        pointer, kind, flags, _, output, count = (context.arg(i) for i in range(6))
        value = self._contexts.get(pointer)
        if value is None or kind & 0xFFFFFFFF != 4 or flags & 0xFFFFFFFF not in (0, 1):
            context.last_error = 87
            return 0
        name = value.cert.parsed.issuer if flags & 1 else value.cert.parsed.subject
        fields = name.native
        display = next(
            (field[0] if isinstance(field, list) else field
             for attr in ("common_name", "organizational_unit_name", "organization_name", "email_address")
             if (field := fields.get(attr))),
            "",
        )
        data = wide_z(display)
        required = len(data) // 2
        count &= 0xFFFFFFFF
        if output and count:
            # CertGetNameStringW writes a truncated, terminated name for a short buffer.
            data = data[:max(0, min(count, required) - 1) * 2] + bytes(2)
            context.write(output, data)
            return len(data) // 2
        return required

    def _guest_file(self, context: CallContext, path: int) -> bytes | None:
        """只通过已有 guest VFS 加载被查询的文件字节。"""
        emu = self._emulator
        create = emu.resolve("kernel32.dll", "CreateFileW")
        handle = context.call(create, path, 0x80000000, 1, 0, 3, 0, 0)
        if handle == 0xFFFFFFFFFFFFFFFF:
            return None
        try:
            return self._guest_handle(context, handle)
        finally:
            context.call(emu.resolve("kernel32.dll", "CloseHandle"), handle)

    def _guest_handle(self, context: CallContext, handle: int) -> bytes | None:
        """读取虚拟文件句柄的全量内容，归还给调用方时保留原有游标。"""
        emu = self._emulator
        scratch = emu.allocate(16)
        seek = emu.resolve("kernel32.dll", "SetFilePointerEx")
        position = None
        try:
            if not context.call(emu.resolve("kernel32.dll", "GetFileSizeEx"), handle, scratch):
                return None
            size = unpack("<Q", context.read(scratch, 8))[0]
            if not size:
                return b""
            if size > _MAX_OBJECT:
                context.last_error = 223  # ERROR_FILE_TOO_LARGE
                return None
            if not context.call(seek, handle, 0, scratch, 1):
                return None
            position = unpack("<Q", context.read(scratch, 8))[0]
            if not context.call(seek, handle, 0, 0, 0):
                return None
            buffer = emu.allocate(size)
            try:
                read = context.call(emu.resolve("kernel32.dll", "ReadFile"), handle, buffer, size, scratch + 8, 0)
                if not read:
                    return None
                count = unpack("<I", context.read(scratch + 8, 4))[0]
                return context.read(buffer, count)
            finally:
                emu.free(buffer)
        finally:
            if position is not None:
                error = context.last_error
                context.call(seek, handle, position, 0, 0)
                context.last_error = error
            emu.free(scratch)

    def _query_object(self, context: CallContext) -> int:
        """解析实际的内嵌或独立 PKCS#7 SignedData，发布存储与消息句柄。"""
        object_type, source, content, format_type, flags, enc, kind, fmt, store, message, pointer = (
            context.arg(i) for i in range(11)
        )
        if not source or not format_type & 2 or flags & 0xFFFFFFFF:
            context.last_error = 87
            return 0
        for slot in (store, message, pointer):
            if slot:
                context.write(slot, bytes(8))
        if object_type & 0xFFFFFFFF == 1:
            data = self._guest_file(context, source)
            if data is None:
                return 0
        elif object_type & 0xFFFFFFFF == 2:
            size, address = _BLOB.unpack(context.read(source, _BLOB.size))
            if not address or size > _MAX_OBJECT:
                context.last_error = 87
                return 0
            data = context.read(address, size)
        else:
            context.last_error = 87
            return 0
        try:
            found = self._signed_data(data, content & 0xFFFFFFFF)
        except (StructError, ValueError, TypeError, KeyError, IndexError, OverflowError):
            context.last_error = _BAD_MSG
            return 0
        if found is None:
            context.last_error = _NO_MATCH
            return 0
        data_type, signed = found
        for out, value in ((enc, _ENCODING), (kind, data_type), (fmt, 1)):
            if out:
                context.write(out, pack("<I", value))
        if store:
            context.write(store, pack("<Q", self._new_store(signed.certificates)))
        if message:
            handle = self._new_handle()
            self._messages[handle] = signed
            context.write(message, pack("<Q", handle))
        return 1

    def _signed_data(self, data: bytes, content: int) -> tuple[int, _Message] | None:
        """识别 PE 证书条目或原始 DER SignedData，并复用成熟 ASN.1 解析器。"""
        if data.startswith(b"MZ") and content & (1 << 10):
            data_type, candidates = 10, _pe_certificate_messages(data)
        elif data.startswith(b"\x30") and content & (1 << 8):
            data_type, candidates = 8, (data,)
        else:
            return None
        for der in candidates:
            info = cms.ContentInfo.load(der, strict=data_type == 8)
            if info["content_type"].native != "signed_data" or not info["content"]["signer_infos"]:
                continue
            signed = info["content"]
            certificates = tuple(
                _Certificate(cert.chosen.dump(), cert.chosen)
                for cert in signed["certificates"] if cert.name == "certificate"
            )
            return data_type, _Message(info.dump(), signed, certificates)
        return None

    def _msg_param(self, context: CallContext) -> int:
        """读取实际 signer、证书或完整消息，并支持缓冲区长度探测。"""
        handle, kind, index, output, length = (context.arg(i) for i in range(5))
        message = self._messages.get(handle)
        if message is None or not length:
            context.last_error = 6 if message is None else 87
            return 0
        kind &= 0xFFFFFFFF
        index &= 0xFFFFFFFF
        try:
            match kind:
                case 1:
                    data = pack("<I", 2)  # CMSG_SIGNED
                case 5:
                    data = pack("<I", len(message.signed["signer_infos"]))
                case 6:
                    data = message.signer_information(index, output)
                case 11:
                    data = pack("<I", len(message.certificates))
                case 12:
                    data = message.certificates[index].der
                case 28:
                    data = message.signed["signer_infos"][index].dump()
                case 29:
                    data = message.der
                case _:
                    context.last_error = 0x80091004  # CRYPT_E_INVALID_MSG_TYPE
                    return 0
        except IndexError:
            context.last_error = 0x80091008  # CRYPT_E_INVALID_INDEX
            return 0
        except (ValueError, TypeError, KeyError, OverflowError):
            context.last_error = _BAD_MSG
            return 0
        capacity = unpack("<I", context.read(length, 4))[0] if output else 0
        context.write(length, pack("<I", len(data)))
        if output:
            if capacity < len(data):
                context.last_error = 234
                return 0
            context.write(output, data)
        return 1

    def _msg_close(self, context: CallContext) -> int:
        """释放消息句柄，其证书存储是单独拥有的对象。"""
        handle = context.arg(0)
        if handle and self._messages.pop(handle, None) is None:
            context.last_error = 6
            return 0
        return 1
