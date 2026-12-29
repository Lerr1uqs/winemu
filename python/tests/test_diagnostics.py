"""验证诊断选项在不同输出模式共用同一组记录。"""

import logging
import os
from pathlib import Path
from time import time
from typing import cast

import click
from click.testing import CliRunner
import pytest

from winemu._diagnostics import diagnostic_options


@pytest.fixture
def diagnostic_command(tmp_path: Path) -> click.Command:
    """[TEST] 生成所有级别的稳定消息并模拟 Agent 报告输出。"""

    @click.command()
    @click.option("--report", type=click.Path(path_type=Path))
    @diagnostic_options(tmp_path / "result.json")
    def command(report: Path | None) -> None:
        """发出各级别的诊断日志。"""
        host = logging.getLogger("winemu.tests")
        for level in (
            logging.DEBUG,
            logging.INFO,
            logging.WARNING,
            logging.ERROR,
            logging.CRITICAL,
        ):
            host.log(level, "level=%d %s", level, "x" * 96)
        click.echo(report or (tmp_path / "result.json"))

    return cast(click.Command, command)


def test_diagnostic_thresholds_and_report_stdout(
    diagnostic_command: click.Command,
    tmp_path: Path,
) -> None:
    """[TEST] stderr 按级别过滤，stdout 始终只有报告路径。"""
    runner = CliRunner()
    for name, expected in (
        ("off", ()),
        ("debug", (10, 20, 30, 40, 50)),
        ("info", (20, 30, 40, 50)),
        ("warning", (30, 40, 50)),
        ("error", (40, 50)),
        ("fatal", (50,)),
    ):
        result = runner.invoke(diagnostic_command, ["--log-level", name])
        assert result.exit_code == 0, result.output
        assert result.stdout.strip() == str(tmp_path / "result.json")
        assert [n for n in (10, 20, 30, 40, 50) if f"level={n}" in result.stderr] == list(expected)
        assert ("winemu.tests" in result.stderr) == bool(expected)


def test_diagnostic_files_conflicts_and_rotation(
    diagnostic_command: click.Command,
    tmp_path: Path,
) -> None:
    """[TEST] 验证关闭时不创建文件、路径拒绝和轮转保留行为。"""
    runner = CliRunner()
    path = tmp_path / "run.log"
    assert runner.invoke(diagnostic_command, ["--log-file", str(path)]).exit_code == 0
    assert not path.exists()
    conflicting = runner.invoke(
        diagnostic_command,
        [
            "--log-level",
            "debug",
            "--log-file",
            str(tmp_path / "result.json"),
        ],
    )
    assert conflicting.exit_code != 0
    assert "相同路径" in conflicting.stderr
    invalid = runner.invoke(
        diagnostic_command,
        [
            "--log-level",
            "debug",
            "--log-file",
            str(tmp_path),
        ],
    )
    assert invalid.exit_code != 0
    assert "--log-file" in invalid.stderr
    common = ["--log-level", "debug", "--log-file", str(path)]
    for _ in range(2):
        result = runner.invoke(diagnostic_command, common)
        assert result.exit_code == 0, result.output
        assert result.stderr == ""
    assert path.read_text().count("level=10") == 2
    result = runner.invoke(
        diagnostic_command,
        [
            *common,
            "--log-rotation",
            "150 B",
            "--log-rotation",
            "1 day",
            "--log-retention",
            "1",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "level=50" in path.read_text()
    assert len(list(tmp_path.glob("run.*.log"))) == 1


def test_diagnostic_time_rotation_and_age_retention(
    diagnostic_command: click.Command,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """[TEST] 用过期的文件创建时间验证时间轮转以及按年龄保留。"""
    from loguru import _file_sink

    log = tmp_path / "timed.log"
    prior = tmp_path / "timed.old.log"
    log.write_text("old active log")
    prior.write_text("old rotated log")
    old = time() - 96 * 3600
    os.utime(prior, (old, old))
    # 只回拨轮转用的创建时间，采集的消息保持真实时间。
    monkeypatch.setattr(_file_sink, "get_ctime", lambda _: time() - 2)
    result = CliRunner().invoke(
        diagnostic_command,
        [
            "--log-level",
            "info",
            "--log-file",
            str(log),
            "--log-rotation",
            "100 MB",
            "--log-rotation",
            "1 second",
            "--log-retention",
            "2 days",
        ],
    )
    assert result.exit_code == 0, result.output
    assert not prior.exists()
    rotated = list(tmp_path.glob("timed.*.log"))
    assert "old active log" in [item.read_text() for item in rotated]
    assert "level=50" in log.read_text()
