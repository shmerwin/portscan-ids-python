import json
from datetime import UTC, datetime

from portscan_ids import output
from portscan_ids.scanner import PortState, ScanReport, ScanResult

REPORT = ScanReport(
    target="localhost",
    address="127.0.0.1",
    started_at=datetime(2026, 1, 1, 12, 0, tzinfo=UTC),
    duration_seconds=0.42,
    results=[
        ScanResult(22, PortState.OPEN, "ssh", "SSH-2.0-OpenSSH_9.6"),
        ScanResult(23, PortState.CLOSED),
        ScanResult(80, PortState.FILTERED),
    ],
)


def test_table_lists_only_open_ports_by_default() -> None:
    table = output.format_table(REPORT)
    assert "22/tcp" in table
    assert "SSH-2.0-OpenSSH_9.6" in table
    assert "23/tcp" not in table
    assert "3 ports scanned in 0.42s: 1 open, 1 closed, 1 filtered" in table


def test_table_with_all_ports() -> None:
    table = output.format_table(REPORT, include_closed=True)
    assert "23/tcp" in table
    assert "80/tcp" in table


def test_table_without_open_ports() -> None:
    report = ScanReport("h", "10.0.0.1", REPORT.started_at, 0.1, [ScanResult(1, PortState.CLOSED)])
    assert "No open ports found." in output.format_table(report)


def test_json_structure() -> None:
    data = json.loads(output.format_json(REPORT))
    assert data["summary"] == {"scanned": 3, "open": 1, "closed": 1, "filtered": 1}
    assert data["started_at"] == "2026-01-01T12:00:00+00:00"
    assert data["results"] == [
        {
            "port": 22,
            "protocol": "tcp",
            "state": "open",
            "service": "ssh",
            "banner": "SSH-2.0-OpenSSH_9.6",
        }
    ]
