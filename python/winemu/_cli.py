"""运行示例共用的 JSON 报告和终端 API 显示。"""

from collections.abc import Mapping
from dataclasses import asdict
import json
from pathlib import Path

import click

from ._debug import GuestSnapshot


def write_json_report(path: Path, payload: dict[str, object], *, human: bool) -> None:
    """写入结构化报告，并在 Agent 模式把报告路径交给调用方。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if not human:
        click.echo(path.resolve())


def echo_api(name: str, result: str = "", *, indent: str = "") -> None:
    """用不同颜色显示 API 名称和已记录的返回值。"""
    label = click.style(name, fg="cyan")
    suffix = " -> " + click.style(result, fg="yellow") if result else ""
    click.echo(f"{indent}{label}{suffix}")


def failure_payload(error: BaseException) -> dict[str, object]:
    """提取原始错误和可选的 guest 现场，供 JSON 和终端复用。"""
    snapshot = GuestSnapshot.from_error(error)
    return {"error": str(error), "guest": asdict(snapshot) if snapshot else None}


def echo_guest(snapshot: GuestSnapshot) -> None:
    """在错误输出中显示发生故障的线程、访存位置和调用链。"""
    click.secho(
        f"Guest TID {snapshot.thread}  RIP={snapshot.registers['rip']:#x}", fg="red", err=True
    )
    if snapshot.access is not None:
        access = snapshot.access
        click.echo(f"  {access.kind} {access.address:#x}，{access.size} 字节", err=True)
    for index, frame in enumerate(snapshot.frames):
        module = f" {frame.module}+{frame.rva:#x}" if frame.rva is not None else ""
        symbol = f" {frame.symbol}" if frame.symbol else ""
        click.echo(f"  #{index} {frame.address:#x}{module}{symbol}", err=True)
    click.echo(f"  回溯结束 {snapshot.unwind_end}", err=True)


def report_failure(
    error: BaseException,
    report: Path | None,
    *,
    human: bool,
    context: Mapping[str, object] | None = None,
) -> None:
    """失败沿用成功报告的输出目的地和人类视图。"""
    if report is not None:
        write_json_report(report, {**(context or {}), **failure_payload(error)}, human=human)
    if human:
        snapshot = GuestSnapshot.from_error(error)
        if snapshot is not None:
            echo_guest(snapshot)
