"""运行示例共用的 JSON 报告和终端 API 显示。"""

import json
from pathlib import Path

import click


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
