"""构建 PE 验收样本并运行 WinEmu 的 Rust 和 Python 测试。"""

import os
from pathlib import Path
from shutil import which
import subprocess

import click

from winemu.system_libraries import AssetError, configured_system32

ROOT = Path(__file__).resolve().parents[1]


@click.command(help=__doc__)
@click.option("--system32", type=click.Path(path_type=Path, file_okay=False), help="覆盖 Windows x64 System32 缓存路径")
@click.option("--keep-logs", is_flag=True, help="把测试日志保存到 build/logs")
def main(system32: Path | None, keep_logs: bool) -> None:
    """按依赖顺序构建 Python 扩展、运行 Rust 测试并验证 Python 入口。"""
    env = dict(os.environ)
    env.pop("VIRTUAL_ENV", None)

    # 全量验收需要覆盖 PE 签名和验签，提前指出缺少的宿主工具。
    signing_tools = (
        "openssl",
        env.get("WINEMU_TRUST_VERIFIER") or "osslsigncode",
        env.get("WINEMU_CLANG", "clang"),
        env.get("WINEMU_LLD_LINK", "lld-link"),
    )
    missing = [tool for tool in signing_tools if which(tool) is None]
    if missing:
        raise click.ClickException(f"缺少 Authenticode 测试所需的宿主工具：{'、'.join(missing)}。见 README 的安装和验收章节。")

    try:
        env["WINEMU_SYSTEM32"] = str(configured_system32(system32).resolve())
    except (AssetError, OSError) as error:
        raise click.ClickException(str(error)) from error

    commands = (
        ("install", ["uv", "sync", "--locked", "--reinstall-package", "winemu"]),
        ("python-format", ["uv", "run", "--no-sync", "ruff", "format", "--check", "cases"]),
        ("python-lint", ["uv", "run", "--no-sync", "ruff", "check", "cases"]),
        ("rust", ["rtk", "cargo", "test", "--workspace"]),
        ("python", ["uv", "run", "--no-sync", "pytest", "-q"]),
    )
    for name, command in commands:
        print("$", subprocess.list2cmdline(command), flush=True)
        if keep_logs:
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
