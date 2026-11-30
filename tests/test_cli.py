import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from portscan_ids import cli
from portscan_ids.logging_config import verbosity_to_level
from portscan_ids.scanner import PortState, ScanReport, ScanResult


def fake_report(target: str, ports: list[int], **kwargs: Any) -> ScanReport:
    results = [ScanResult(p, PortState.OPEN if p == 22 else PortState.CLOSED) for p in ports]
    return ScanReport(target, "127.0.0.1", datetime.now(UTC), 0.01, results)


@pytest.fixture
def mocked_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli.scanner, "run_scan", fake_report)


def test_subcommand_is_required() -> None:
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args([])


def test_scan_defaults() -> None:
    args = cli.build_parser().parse_args(["scan", "127.0.0.1"])
    assert args.ports == list(range(1, 1025))
    assert args.timeout == 1.0
    assert args.format == "table"


@pytest.mark.parametrize(
    "extra", [["-p", "0"], ["-p", "abc"], ["-c", "0"], ["-c", "5000"], ["-t", "-1"]]
)
def test_scan_rejects_invalid_arguments(extra: list[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        cli.build_parser().parse_args(["scan", "127.0.0.1", *extra])
    assert exc_info.value.code == 2


@pytest.mark.usefixtures("mocked_scan")
def test_scan_prints_table(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["scan", "127.0.0.1", "-p", "22-23"]) == 0
    out = capsys.readouterr().out
    assert "22/tcp" in out
    assert "23/tcp" not in out


@pytest.mark.usefixtures("mocked_scan")
def test_scan_json_output(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["scan", "127.0.0.1", "-p", "22-23", "-f", "json", "--all"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert [r["port"] for r in data["results"]] == [22, 23]


@pytest.mark.usefixtures("mocked_scan")
def test_scan_writes_file(tmp_path: Path) -> None:
    target = tmp_path / "report.json"
    assert cli.main(["scan", "127.0.0.1", "-p", "22", "-f", "json", "-o", str(target)]) == 0
    assert json.loads(target.read_text(encoding="utf-8"))["summary"]["open"] == 1


def test_scan_unresolvable_host_returns_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*args: Any, **kwargs: Any) -> ScanReport:
        raise ValueError("cannot resolve host 'nope'")

    monkeypatch.setattr(cli.scanner, "run_scan", fail)
    assert cli.main(["scan", "nope", "-p", "22"]) == 2


@pytest.mark.parametrize(
    ("verbose", "quiet", "expected"),
    [(0, False, logging.INFO), (1, False, logging.DEBUG), (0, True, logging.WARNING)],
)
def test_verbosity_to_level(verbose: int, quiet: bool, expected: int) -> None:
    assert verbosity_to_level(verbose, quiet) == expected
