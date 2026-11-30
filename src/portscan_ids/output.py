"""Render scan reports as a human-readable table or as JSON."""

from __future__ import annotations

import json
from typing import Any

from portscan_ids.scanner import PortState, ScanReport, ScanResult


def _visible(report: ScanReport, include_closed: bool) -> list[ScanResult]:
    return [r for r in report.results if include_closed or r.state is PortState.OPEN]


def summary(report: ScanReport) -> dict[str, int]:
    return {
        "scanned": len(report.results),
        "open": report.count(PortState.OPEN),
        "closed": report.count(PortState.CLOSED),
        "filtered": report.count(PortState.FILTERED),
    }


def report_to_dict(report: ScanReport, include_closed: bool = False) -> dict[str, Any]:
    return {
        "target": report.target,
        "address": report.address,
        "started_at": report.started_at.isoformat(),
        "duration_seconds": round(report.duration_seconds, 3),
        "summary": summary(report),
        "results": [
            {
                "port": r.port,
                "protocol": "tcp",
                "state": r.state.value,
                "service": r.service,
                "banner": r.banner,
            }
            for r in _visible(report, include_closed)
        ],
    }


def format_json(report: ScanReport, include_closed: bool = False) -> str:
    return json.dumps(report_to_dict(report, include_closed), indent=2)


def format_table(report: ScanReport, include_closed: bool = False) -> str:
    rows = _visible(report, include_closed)
    lines = [f"Scan report for {report.target} ({report.address})", ""]
    if rows:
        lines.append(f"{'PORT':<10}{'STATE':<10}{'SERVICE':<14}BANNER")
        for r in rows:
            lines.append(
                f"{f'{r.port}/tcp':<10}{r.state.value:<10}{r.service or '-':<14}{r.banner or ''}"
            )
    else:
        lines.append("No open ports found.")
    counts = summary(report)
    lines.append("")
    lines.append(
        f"{counts['scanned']} ports scanned in {report.duration_seconds:.2f}s: "
        f"{counts['open']} open, {counts['closed']} closed, {counts['filtered']} filtered"
    )
    return "\n".join(line.rstrip() for line in lines)
