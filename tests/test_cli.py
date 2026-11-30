import logging

import pytest

from portscan_ids import cli
from portscan_ids.logging_config import verbosity_to_level


def test_subcommand_is_required() -> None:
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args([])


def test_scan_arguments_are_parsed() -> None:
    args = cli.build_parser().parse_args(["scan", "-H", "127.0.0.1", "-s", "20", "-e", "25"])
    assert args.command == "scan"
    assert (args.host, args.start, args.end) == ("127.0.0.1", 20, 25)


def test_scan_prints_table(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(
        cli.scanner, "scan_range", lambda host, start, end: [(22, "OPEN"), (23, "CLOSED")]
    )
    assert cli.main(["scan", "-H", "127.0.0.1", "-s", "22", "-e", "23"]) == 0
    out = capsys.readouterr().out
    assert "22     OPEN" in out
    assert "23     CLOSED" in out


@pytest.mark.parametrize(
    ("verbose", "quiet", "expected"),
    [(0, False, logging.INFO), (1, False, logging.DEBUG), (0, True, logging.WARNING)],
)
def test_verbosity_to_level(verbose: int, quiet: bool, expected: int) -> None:
    assert verbosity_to_level(verbose, quiet) == expected
