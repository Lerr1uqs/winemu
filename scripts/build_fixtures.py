"""用 Clang 和 LLD 从 C 源码构建 Windows x64 验收 PE，无需 Windows SDK。"""

import os
from pathlib import Path
import subprocess

import click

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"


def build(output: Path) -> None:
    """编译 DLL、导入库与 EXE，产物集中在指定目录。"""
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    clang = os.environ.get("WINEMU_CLANG", "clang")
    link = os.environ.get("WINEMU_LLD_LINK", "lld-link")
    dlltool = os.environ.get("WINEMU_DLLTOOL", "llvm-dlltool")

    def run(*args: str) -> None:
        """以构建目录作为工作目录运行一个 LLVM 工具。"""
        subprocess.run(args, cwd=output, check=True)

    for name in ("kernel32", "advapi32", "shim", "ntdll", "ole32", "oleaut32"):
        run(dlltool, "-m", "i386:x86-64", "-d", str(FIXTURES / f"{name}.def"), "-l", f"{name}.lib")

    for name in (
        "leaf",
        "bridge",
        "dynamic",
        "delay_target",
        "tls_fixture",
        "main",
        "native_system",
        "native_heap",
        "commands",
        "com_server",
        "wmi",
        "init_once",
        "native_integration",
    ):
        # 调试 DLL 需要保留可用于回溯的 Windows x64 异常目录。
        unwind = ("-funwind-tables",) if name == "native_integration" else ()
        run(
            clang, "--target=x86_64-pc-windows-msvc", "-O2", "-ffreestanding",
            "-fno-stack-protector", *unwind, "-c", str(FIXTURES / f"{name}.c"), "-o", f"{name}.obj",
        )

    run(link, "/nologo", "/nodefaultlib", "/dll", "/entry:DllMain", "/base:0x180000000",
        f"/def:{FIXTURES / 'leaf.def'}", "/out:leaf.dll", "leaf.obj")
    run(link, "/nologo", "/nodefaultlib", "/dll", "/entry:DllMain", "/base:0x180000000",
        f"/def:{FIXTURES / 'bridge.def'}", "/out:bridge.dll", "bridge.obj", "leaf.lib", "kernel32.lib")
    run(link, "/nologo", "/nodefaultlib", "/dll", "/entry:DllMain", "/base:0x190000000",
        "/out:dynamic.dll", "dynamic.obj")
    run(link, "/nologo", "/nodefaultlib", "/dll", "/entry:DllMain", "/base:0x1b0000000",
        f"/def:{FIXTURES / 'delay_target.def'}", "/out:delay_target.dll", "delay_target.obj")
    for name, defines in (("delay_import", ()), ("delay_guest_helper", ("-DWINEMU_GUEST_DELAY_HELPER",))):
        # 让链接器生成实际的延迟目录、IAT、跳板和基址重定位。
        run(
            clang, "--target=x86_64-pc-windows-msvc", "-O2", "-ffreestanding", "-fno-stack-protector",
            *defines, "-c", str(FIXTURES / "delay_import.c"), "-o", f"{name}.obj",
        )
        run(link, "/nologo", "/nodefaultlib", "/dll", "/noentry",
            "/delayload:delay_target.dll", "/delayload:LEAF.dll",
            f"/out:{name}.dll", f"{name}.obj", "delay_target.lib", "leaf.lib", "kernel32.lib")
    run(link, "/nologo", "/nodefaultlib", "/dll", "/entry:DllMain", "/base:0x1a0000000",
        "/include:_tls_used", "/out:tls_fixture.dll", "tls_fixture.obj")
    run(link, "/nologo", "/nodefaultlib", "/subsystem:console", "/entry:entry",
        "/out:main.exe", "main.obj", "bridge.lib", "tls_fixture.lib", "kernel32.lib", "advapi32.lib", "shim.lib")
    run(link, "/nologo", "/nodefaultlib", "/subsystem:console", "/entry:entry",
        "/out:native_system.exe", "native_system.obj", "ntdll.lib")
    run(link, "/nologo", "/nodefaultlib", "/subsystem:console", "/entry:entry",
        "/out:native_heap.exe", "native_heap.obj", "kernel32.lib")

    run(link, "/nologo", "/nodefaultlib", "/dll", "/noentry",
        "/out:native_integration.dll", "native_integration.obj", "ntdll.lib", "kernel32.lib")

    run(link, "/nologo", "/nodefaultlib", "/subsystem:console", "/entry:entry",
        "/out:commands.exe", "commands.obj", "kernel32.lib")
    run(link, "/nologo", "/nodefaultlib", "/dll", "/noentry",
        "/out:com_server.dll", "com_server.obj")
    run(link, "/nologo", "/nodefaultlib", "/subsystem:console", "/entry:entry",
        "/out:wmi.exe", "wmi.obj", "ole32.lib", "oleaut32.lib")
    run(link, "/nologo", "/nodefaultlib", "/subsystem:console", "/entry:entry",
        "/out:init_once.exe", "init_once.obj", "kernel32.lib")


@click.command(help=__doc__)
@click.option("--output", type=click.Path(file_okay=False, path_type=Path), default=ROOT / "build" / "fixtures",
              show_default=True, help="验收 PE 的输出目录")
def main(output: Path) -> None:
    """构建并保存 Windows x64 验收样本。"""
    build(output)


if __name__ == "__main__":
    main()
