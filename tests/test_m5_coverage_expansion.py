"""M5 coverage expansion tests for logging_config, BackgroundMonitor, and CLI subcommands."""

from __future__ import annotations

import json
import logging
import pathlib

import pytest

from tracelens.cli import main as cli_main
from tracelens.logging_config import RedactingFilter, configure_logging
from tracelens.monitor import BackgroundMonitor
from tracelens.storage import TraceLensStore


def test_logging_redacting_filter_and_configure() -> None:
    logger = configure_logging(level=logging.DEBUG)
    assert logger.name == "tracelens"
    filt = RedactingFilter()
    rec = logging.LogRecord(
        name="tracelens.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="auth failed for {'password': 'hunter2secret'} token=%s",
        args=("sk-AbCdEfGhIjKlMnOpQrStUvWx",),
        exc_info=None,
    )
    assert filt.filter(rec) is True
    rendered = rec.getMessage()
    assert "hunter2secret" not in rendered
    assert "sk-AbCdEfGhIjKlMnOpQrStUvWx" not in rendered
    assert "[REDACTED]" in rendered


def test_background_monitor_lifecycle_and_validation(tmp_path: pathlib.Path) -> None:
    store = TraceLensStore(str(tmp_path / "m5.db"))
    with pytest.raises(ValueError):
        BackgroundMonitor(store, interval_s=0)
    with pytest.raises(ValueError):
        BackgroundMonitor(store, interval_s=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        BackgroundMonitor(store, interval_s=float("nan"))

    mon = BackgroundMonitor(store, interval_s=0.5)
    assert mon.interval_s == 1.0  # clamped minimum 1.0s
    assert mon.set_interval(5.0) == 5.0
    st0 = mon.status()
    assert st0["running"] is False
    assert st0["allow_execution"] is False

    st_run = mon.start()
    assert st_run["running"] is True
    st_stop = mon.stop()
    assert st_stop["running"] is False


def test_cli_check_expr_and_capsule_subcommands(tmp_path: pathlib.Path, capsys) -> None:
    rc_eq = cli_main(["check-expr", "x + 1", "1 + x", "--json"])
    assert rc_eq == 0
    eq_data = json.loads(capsys.readouterr().out)
    assert eq_data["status"] == "EQUIVALENT"

    rc_diff = cli_main(["check-expr", "x > 0", "x >= 0", "--json"])
    assert rc_diff == 0
    diff_data = json.loads(capsys.readouterr().out)
    assert diff_data["status"] == "DIFFERENT"
    assert diff_data["verified_witness"] == {"x": 0}

    rc_unsup = cli_main(["check-expr", "await foo()", "bar()", "--json"])
    assert rc_unsup == 0
    unsup_data = json.loads(capsys.readouterr().out)
    assert unsup_data["status"] in ("UNSUPPORTED", "ERROR")
