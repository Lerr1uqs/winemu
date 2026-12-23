"""构建 PE 验收样本并运行 WinEmu 的 Rust 和 Python 测试。"""

import argparse
import os
from pathlib import Path
import subprocess

from winemu.system_libraries import configured_system32

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    """按依赖顺序构建 Python 扩展、运行 Rust 测试并验证 Python 入口。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--system32", type=Path, help="可选的真实 Windows x64 System32 路径")
    parser.add_argument("--keep-logs", action="store_true")
    args = parser.parse_args()
    env = dict(os.environ)
    env.pop("VIRTUAL_ENV", None)
    system32 = configured_system32(args.system32)
    if system32 is not None:
        env["WINEMU_SYSTEM32"] = str(system32.resolve())

    commands = (
        ("install", ["uv", "sync", "--locked", "--reinstall-package", "winemu"]),
        ("rust", ["rtk", "cargo", "test", "--workspace"]),
        ("python", ["uv", "run", "--no-sync", "pytest", "-q"]),
    )
    for name, command in commands:
        print("$", subprocess.list2cmdline(command), flush=True)
        if args.keep_logs:
            result = subprocess.run(
                command, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                encoding="utf-8", errors="replace", check=False,
            )
            log_dir = ROOT / "build" / "logs"
            log_dir.mkdir(parents=True, exist_ok=True)
            (log_dir / f"{name}.log").write_text(result.stdout, encoding="utf-8")
            print(result.stdout, end="", flush=True)
            result.check_returncode()
        else:
            subprocess.run(command, cwd=ROOT, env=env, check=True)


if __name__ == "__main__":
    main()
