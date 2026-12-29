"""运行命令共用的宿主日志配置。"""

from collections.abc import Callable, Mapping
from functools import wraps
import logging
from pathlib import Path
import sys
from typing import ParamSpec, TypeVar

import click
from loguru import logger

from ._winemu import configure_native_logging

_P = ParamSpec("_P")
_T = TypeVar("_T")
_LEVELS = {
    "off": logging.CRITICAL + 1,
    "debug": logging.DEBUG,
    "info": logging.INFO,
    "warning": logging.WARNING,
    "error": logging.ERROR,
    "fatal": logging.CRITICAL,
}
_FORMAT = "{time:YYYY-MM-DD HH:mm:ss.SSS Z} {level:<8} {extra[source]} {message}"


class _LoguruHandler(logging.Handler):
    """将 Python 和 PyO3 转发的记录写入同一个 Loguru sink。"""

    def emit(self, record: logging.LogRecord) -> None:
        """保留标准 logging 的记录来源和阈值。"""
        logger.bind(source=record.name).log(record.levelname, record.getMessage())


def diagnostic_options(
    default_report: Path | Callable[[Mapping[str, object]], Path | None],
) -> Callable[[Callable[_P, _T]], Callable[_P, _T]]:
    """为 Click 执行入口添加诊断参数，并在开始执行前验证日志目标。"""

    def decorate(command: Callable[_P, _T]) -> Callable[_P, _T]:
        """配置单次命令的 sink，退出时恢复标准 logging。"""

        @click.option(
            "--log-level", type=click.Choice(tuple(_LEVELS)), default="off", show_default=True
        )
        @click.option("--log-file", type=click.Path(path_type=Path, dir_okay=False))
        @click.option("--log-rotation", multiple=True, metavar="RULE")
        @click.option("--log-retention", metavar="RULE")
        @wraps(command)
        def wrapped(
            *args: _P.args,
            **kwargs: _P.kwargs,
        ) -> _T:
            """从 Click 提取日志参数并调用实际运行入口。"""
            level = str(kwargs.pop("log_level"))
            path = kwargs.pop("log_file")
            rotation = kwargs.pop("log_rotation")
            retention = kwargs.pop("log_retention")
            if level == "off":
                return command(*args, **kwargs)
            if not isinstance(path, Path) and (rotation or retention):
                raise click.UsageError("--log-rotation 和 --log-retention 需要 --log-file")
            if isinstance(path, Path):
                report = kwargs.get("report")
                if report is None and not kwargs.get("human"):
                    report = default_report(kwargs) if callable(default_report) else default_report
                if isinstance(report, Path) and report.resolve() == path.resolve():
                    raise click.BadParameter(f"与报告使用相同路径 {path}", param_hint="--log-file")

            # Loguru 默认 sink 与本命令的显式 sink 会同时输出，先关闭默认 sink。
            try:
                logger.remove(0)
            except ValueError:
                pass
            try:
                if isinstance(path, Path):
                    rule = str(retention) if retention else None
                    keep = int(rule) if rule is not None and rule.isdecimal() else rule
                    rules = (
                        tuple(str(rule) for rule in rotation) if isinstance(rotation, tuple) else ()
                    )
                    sink = logger.add(
                        path,
                        format=_FORMAT,
                        level=_LEVELS[level],
                        encoding="utf-8",
                        mode="a",
                        rotation=list(rules) if rules else None,
                        retention=keep,
                        filter=lambda record: "source" in record["extra"],
                    )
                else:
                    sink = logger.add(
                        sys.stderr,
                        format=_FORMAT,
                        level=_LEVELS[level],
                        filter=lambda record: "source" in record["extra"],
                    )
            except (OSError, ValueError, TypeError) as error:
                raise click.BadParameter(
                    f"{path}: {error}", param_hint="--log-file/--log-rotation/--log-retention"
                ) from error

            host = logging.getLogger("winemu")
            handler = _LoguruHandler()
            prior_level, prior_propagation = host.level, host.propagate
            host.setLevel(_LEVELS[level])
            host.propagate = False
            host.addHandler(handler)
            configure_native_logging(level)
            try:
                host.info("run %s", command.__name__)
                host.debug("entry module %s", command.__module__)
                return command(*args, **kwargs)
            except click.ClickException as error:
                host.critical("%s", error)
                raise
            finally:
                configure_native_logging("off")
                host.removeHandler(handler)
                host.setLevel(prior_level)
                host.propagate = prior_propagation
                logger.remove(sink)

        return wrapped

    return decorate
