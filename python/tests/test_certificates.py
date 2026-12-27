"""从真实签名 DER 验收只读 CryptoAPI 互操作。"""

from pathlib import Path
from shutil import which
from struct import pack, pack_into, unpack, unpack_from
import subprocess

import pytest

from winemu import Emulator


@pytest.fixture
def signed_data(tmp_path: Path) -> tuple[bytes, bytes]:
    """[TEST] 由 OpenSSL 生成隔离测试证书和真实 CMS SignedData。"""
    openssl = which("openssl")
    if openssl is None:
        pytest.skip("该证书测试使用 OpenSSL 生成隔离测试资产")
    payload = tmp_path / "data"
    payload.write_bytes(b"WinEmu CryptoAPI ABI test")
    subprocess.run([
        openssl, "req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", "key.pem", "-out", "cert.pem", "-days", "1", "-subj", "/CN=WinEmu Test Root",
    ], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run([
        openssl, "cms", "-sign", "-binary", "-in", "data", "-signer", "cert.pem", "-inkey", "key.pem",
        "-outform", "DER", "-out", "signed.der", "-nodetach", "-nosmimecap",
    ], cwd=tmp_path, check=True, capture_output=True)
    cert = subprocess.run([openssl, "x509", "-in", "cert.pem", "-outform", "DER"],
                          cwd=tmp_path, check=True, capture_output=True).stdout
    return (tmp_path / "signed.der").read_bytes(), cert


def test_query_embedded_signed_object_and_find_its_certificate(signed_data: tuple[bytes, bytes]) -> None:
    """[TEST] 查询 PE Security Directory、签名人和证书，验证指针位于 guest 缓冲区。"""
    signed, cert = signed_data
    image = bytearray(512)
    image[:2] = b"MZ"
    pack_into("<I", image, 0x3C, 0x80)
    image[0x80:0x84] = b"PE\0\0"
    pack_into("<H", image, 0x80 + 20, 240)
    opt = 0x80 + 24
    pack_into("<H", image, opt, 0x20B)
    pack_into("<I", image, opt + 108, 16)
    embedded = pack("<IHH", len(signed) + 8, 0x200, 2) + signed
    embedded += bytes((-len(embedded)) % 8)
    pack_into("<II", image, opt + 112 + 32, len(image), len(embedded))

    emu = Emulator()
    emu.configure_certificate_store("ROOT", [cert])
    guest_path = r"C:\Test\signed.exe"
    emu.mount_file(guest_path, bytes(image) + embedded)
    emu.mount_file(r"C:\Test\unsigned.exe", bytes(image[:128]))
    query = emu.resolve("crypt32.dll", "CryptQueryObject")
    get_param = emu.resolve("crypt32.dll", "CryptMsgGetParam")
    enum_certs = emu.resolve("crypt32.dll", "CertEnumCertificatesInStore")
    close = emu.resolve("crypt32.dll", "CertCloseStore")
    free = emu.resolve("crypt32.dll", "CertFreeCertificateContext")
    name = emu.resolve("crypt32.dll", "CertGetNameStringW")
    base = emu.allocate(2048)
    enc, kind, fmt, store_slot, msg_slot = (base + offset for offset in (128, 132, 136, 144, 152))
    emu.write(base, (guest_path + "\0").encode("utf-16-le"))
    assert emu.call(query, 1, base, 1 << 10, 2, 0, enc, kind, fmt, store_slot, msg_slot, 0) == 1
    assert unpack("<III", emu.read(enc, 12)) == (0x10001, 10, 1)
    store, message = unpack("<QQ", emu.read(store_slot, 16))
    assert store and message
    assert emu.call(get_param, message, 6, 0, 0, enc) == 1
    size = int.from_bytes(emu.read(enc, 4), "little")
    signer = emu.allocate(size + 1)
    emu.write(signer + size, b"\xa5")
    assert emu.call(get_param, message, 6, 0, signer, enc) == 1
    issuer_size, issuer = unpack("<I4xQ", emu.read(signer + 8, 16))
    assert signer < issuer <= signer + size - issuer_size
    assert emu.read(signer + size, 1) == b"\xa5"

    context = emu.call(enum_certs, store, 0)
    assert context
    encoding, encoded, cert_size, info, associated = unpack("<I4xQI4xQQ", emu.read(context, 40))
    assert encoding == 1 and associated == store and emu.read(encoded, cert_size) == cert
    found = emu.call(emu.resolve("crypt32.dll", "CertFindCertificateInStore"), store, 1, 0, 0xB0000, info, 0)
    assert found
    assert emu.call(close, store, 0) == 1
    assert emu.call(name, found, 4, 0, 0, base, 128) == 17
    assert emu.read(base, 34).decode("utf-16-le") == "WinEmu Test Root\0"
    assert emu.call(free, found) == 1 and emu.call(free, context) == 1
    assert emu.call(emu.resolve("crypt32.dll", "CryptMsgClose"), message) == 1

    emu.write(base, "ROOT\0".encode("utf-16-le"))
    root = emu.call(emu.resolve("crypt32.dll", "CertOpenSystemStoreW"), 0, base)
    root_cert = emu.call(enum_certs, root, 0)
    assert root_cert and emu.call(enum_certs, root, root_cert) == 0
    assert emu.call(emu.resolve("kernel32.dll", "GetLastError")) == 0x80092004
    assert emu.call(close, root, 0) == 1


def test_winverifytrust_uses_guest_roots_and_detects_tamper(tmp_path: Path) -> None:
    """[TEST] 使用真实签名校验，覆盖空 ROOT、受信任链、文件篡改和状态关闭。"""
    import os
    from uuid import UUID

    verifier = which(os.environ.get("WINEMU_TRUST_VERIFIER") or "osslsigncode")
    openssl = which("openssl")
    clang = which(os.environ.get("WINEMU_CLANG", "clang"))
    linker = which(os.environ.get("WINEMU_LLD_LINK", "lld-link"))
    if not verifier or not openssl or not clang or not linker:
        pytest.skip("需要 osslsigncode、OpenSSL 和 PE fixture 工具")
    # 工具用绝对路径启动，因为签名流程的工作目录是临时目录。
    verifier, openssl, clang, linker = (str(Path(tool).absolute()) for tool in (verifier, openssl, clang, linker))

    def run(*args: str) -> bytes:
        """[TEST] 生成独立可验证的 PE、CA 及 Authenticode 签名。"""
        return subprocess.run(args, cwd=tmp_path, check=True, capture_output=True).stdout

    (tmp_path / "tiny.c").write_text("int entry(void) { return 7; }\n", encoding="utf-8")
    run(clang, "--target=x86_64-pc-windows-msvc", "-c", "tiny.c", "-o", "tiny.obj")
    run(linker, "/nologo", "/nodefaultlib", "/subsystem:console", "/entry:entry", "/out:plain.exe", "tiny.obj")
    run(openssl, "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
        "-subj", "/CN=WinEmu Test CA", "-addext", "basicConstraints=critical,CA:true",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", "ca.key", "-out", "ca.pem")
    run(openssl, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=WinEmu Code Signing",
        "-keyout", "leaf.key", "-out", "leaf.csr")
    (tmp_path / "usage.ext").write_text(
        "basicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n",
        encoding="utf-8",
    )
    run(openssl, "x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-CAcreateserial", "-days", "1", "-extfile", "usage.ext", "-out", "leaf.pem")
    run(verifier, "sign", "-certs", "leaf.pem", "-key", "leaf.key", "-h", "sha256",
        "-in", "plain.exe", "-out", "signed.exe")

    original = (tmp_path / "signed.exe").read_bytes()
    changed = bytearray(original)
    pe_offset = unpack_from("<I", changed, 0x3C)[0]
    section = pe_offset + 24 + unpack_from("<H", changed, pe_offset + 20)[0]
    raw_offset = unpack_from("<I", changed, section + 20)[0]
    changed[raw_offset] ^= 1

    emu = Emulator()
    emu.configure_certificate_store("ROOT", ())
    emu.configure_authenticode_verifier(verifier)
    emu.mount_file(r"C:\Test\signed.exe", original)
    emu.mount_file(r"C:\Test\changed.exe", bytes(changed))
    emu.mount_file(r"C:\Test\plain.exe", (tmp_path / "plain.exe").read_bytes())
    verify = emu.resolve("wintrust.dll", "WinVerifyTrust")
    base = emu.allocate(512)
    data, file, path = base + 32, base + 128, base + 176
    emu.write(base, UUID("00aac56b-cd44-11d0-8cc2-00c04fc295ee").bytes_le)
    emu.write(file, pack("<I4xQQQ", 32, path, 0, 0))

    def verify_and_close(name: str) -> int:
        """[TEST] 执行文件策略并要求关闭时回收真实状态句柄。"""
        emu.write(path, (name + "\0").encode("utf-16-le"))
        options = bytearray(88)
        pack_into("<I", options, 0, 88)
        pack_into("<III4xQI", options, 24, 2, 0, 1, file, 1)
        pack_into("<I", options, 72, 0x1010)
        emu.write(data, bytes(options))
        result = emu.call(verify, 2**64 - 1, base, data)
        assert unpack("<Q", emu.read(data + 56, 8))[0]
        emu.write(data + 48, pack("<I", 2))
        assert emu.call(verify, 2**64 - 1, base, data) == 0
        assert emu.read(data + 56, 8) == bytes(8)
        return result

    assert verify_and_close(r"C:\Test\plain.exe") == 0x800B0100
    assert verify_and_close(r"C:\Test\signed.exe") == 0x800B0109
    root = run(openssl, "x509", "-in", "ca.pem", "-outform", "DER")
    emu.configure_certificate_store("ROOT", [root])
    assert verify_and_close(r"C:\Test\signed.exe") == 0
    assert verify_and_close(r"C:\Test\changed.exe") == 0x80096010


def test_catalog_uses_guest_file_digest_and_restores_cursor() -> None:
    """[TEST] 目录查找使用实际文件字节，枚举句柄仅对所属管理员有效。"""
    from hashlib import sha1

    emu = Emulator()
    payload = b"WinEmu Catalog Member"
    digest = sha1(payload).digest()
    emu.mount_file(r"C:\Test\member.bin", payload)
    emu.configure_catalogs({digest: [r"C:\Test\a.cat", r"C:\Test\b.cat"]})
    base = emu.allocate(1024)
    emu.write(base, "C:\\Test\\member.bin\0".encode("utf-16-le"))
    file = emu.call(emu.resolve("kernel32.dll", "CreateFileW"), base, 0x80000000, 1, 0, 3, 0, 0)
    seek = emu.resolve("kernel32.dll", "SetFilePointerEx")
    assert emu.call(seek, file, 2, 0, 0) == 1
    length, output, admin_slot, prior, entry = (base + n for n in (80, 96, 128, 136, 256))
    cat_hash = emu.resolve("wintrust.dll", "CryptCATAdminCalcHashFromFileHandle")
    assert emu.call(cat_hash, file, length, 0, 0) == 1
    assert unpack("<I", emu.read(length, 4)) == (20,)
    assert emu.call(cat_hash, file, length, output, 0) == 1
    assert emu.read(output, 20) == digest
    assert emu.call(seek, file, 0, length, 1) == 1
    assert unpack("<Q", emu.read(length, 8)) == (2,)
    assert emu.call(emu.resolve("wintrust.dll", "CryptCATAdminAcquireContext"), admin_slot, 0, 0) == 1
    admin = unpack("<Q", emu.read(admin_slot, 8))[0]
    enumerate_catalogs = emu.resolve("wintrust.dll", "CryptCATAdminEnumCatalogFromHash")
    read_info = emu.resolve("wintrust.dll", "CryptCATCatalogInfoFromContext")
    first = emu.call(enumerate_catalogs, admin, output, 20, 0, 0)
    assert first
    emu.write(entry, pack("<I", 524))
    assert emu.call(read_info, first, entry, 0) == 1
    assert emu.read(entry + 4, 520).decode("utf-16-le").rstrip("\0") == r"C:\Test\a.cat"
    emu.write(prior, pack("<Q", first))
    second = emu.call(enumerate_catalogs, admin, output, 20, 0, prior)
    assert second and first != second
    assert emu.call(read_info, first, entry, 0) == 0
    assert emu.call(read_info, second, entry, 0) == 1
    assert emu.read(entry + 4, 520).decode("utf-16-le").rstrip("\0") == r"C:\Test\b.cat"
    assert emu.call(emu.resolve("wintrust.dll", "CryptCATAdminReleaseContext"), admin, 0) == 1
    assert emu.call(read_info, second, entry, 0) == 0
