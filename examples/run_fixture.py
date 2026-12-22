"""驱动自编译的 Windows x64 多 DLL、多线程验收 EXE。"""

import argparse
from pathlib import Path

from winemu import CallContext, Emulator, Hive


def main() -> None:
    """配置程序预期的虚拟环境并打印 guest 执行结果。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    args = parser.parse_args()

    emu = Emulator(
        environment={"MODE": "test"}, command_line="winemu fixture", current_directory=r"C:\assets",
    )
    emu.mount_file("data.bin", b"abcde")
    emu.set_registry(Hive.CURRENT_USER, r"Software\WinEmu", "Score", 23)

    @emu.hook_api("script-shim.dll", "Score")
    def score(ctx: CallContext) -> int:
        """读取六个 Win64 参数，为 caller 补充输出内存。"""
        malloc = emu.resolve("bridge.dll", "WinFixtureMalloc")
        ptr = ctx.call(malloc, 32)
        ctx.write(ptr, b"winemu")
        return sum(ctx.arg(i) for i in range(6))

    exe = emu.load(args.exe)
    with emu.trace(limit=30_000) as capture:
        status = emu.run(exe)
    events, dropped = emu.take_events()
    for event in events:
        if event.kind == "output" and event.data is not None:
            print(event.data.decode("utf-8"))
    print("modules", ", ".join(module.name for module in emu.modules))
    print("trace", len(capture.instructions), "events", len(events), "dropped", dropped)
    print("exit", status)
    if status != 42:
        raise SystemExit(status or 1)


if __name__ == "__main__":
    main()
