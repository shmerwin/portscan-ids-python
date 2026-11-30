"""Command line interface: ``portscan-ids scan ...`` and ``portscan-ids monitor ...``."""

from __future__ import annotations

import argparse
import dataclasses
import logging
import os
from collections.abc import Callable, Sequence
from pathlib import Path

from dotenv import load_dotenv

from portscan_ids import __version__, monitor, output, scanner
from portscan_ids.config import ConfigError, MonitorSettings, load_settings
from portscan_ids.logging_config import setup_logging, verbosity_to_level

logger = logging.getLogger("portscan_ids")

AUTHORIZATION_NOTICE = "Only scan systems you own or are explicitly authorized to test."
MAX_CONCURRENCY = 1000


def _port_spec(value: str) -> list[int]:
    try:
        return scanner.parse_ports(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _positive_float(value: str) -> float:
    number = float(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return number


def _int_between(low: int, high: int) -> Callable[[str], int]:
    def check(value: str) -> int:
        number = int(value)
        if not low <= number <= high:
            raise argparse.ArgumentTypeError(f"must be between {low} and {high}")
        return number

    return check


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="portscan-ids",
        description="Learning project: TCP port scanner and port-scan detector.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-v", "--verbose", action="count", default=0, help="show debug output")
    parser.add_argument("-q", "--quiet", action="store_true", help="only show warnings and errors")

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser(
        "scan",
        help="scan a host for open TCP ports (TCP connect scan)",
        description="Scan a host for open TCP ports using a full TCP connect.",
        epilog=AUTHORIZATION_NOTICE,
    )
    scan.add_argument("target", help="host name or IP address, e.g. 127.0.0.1")
    scan.add_argument(
        "-p",
        "--ports",
        type=_port_spec,
        default=scanner.parse_ports(scanner.DEFAULT_PORTS),
        metavar="SPEC",
        help=f"ports to scan, e.g. '22,80,8000-8100' (default: {scanner.DEFAULT_PORTS})",
    )
    scan.add_argument(
        "-t",
        "--timeout",
        type=_positive_float,
        default=1.0,
        help="connect timeout per port in seconds (default: 1.0)",
    )
    scan.add_argument(
        "-c",
        "--concurrency",
        type=_int_between(1, MAX_CONCURRENCY),
        default=200,
        help=f"parallel connections, 1-{MAX_CONCURRENCY} (default: 200)",
    )
    scan.add_argument(
        "--no-banner", action="store_true", help="do not read service banners from open ports"
    )
    scan.add_argument(
        "-f", "--format", choices=["table", "json"], default="table", help="output format"
    )
    scan.add_argument(
        "-a", "--all", action="store_true", help="also list closed and filtered ports"
    )
    scan.add_argument("-o", "--output", type=Path, help="write the report to a file")
    scan.set_defaults(handler=cmd_scan)

    mon = subparsers.add_parser(
        "monitor",
        help="watch an interface for SYN port scans and send alerts",
        description=(
            "Detect SYN port scans per source IP and alert via log, e-mail and/or webhook. "
            "Settings come from PSIDS_* environment variables or a .env file; command line "
            "options override them. Needs root or CAP_NET_RAW."
        ),
    )
    mon.add_argument(
        "--env-file",
        type=Path,
        help="load settings from this file (default: .env in the current directory, if present)",
    )
    mon.add_argument("-i", "--iface", help="network interface (env: PSIDS_INTERFACE)")
    mon.add_argument(
        "-w",
        "--window",
        type=_positive_float,
        help="time window in seconds (env: PSIDS_WINDOW_SECONDS, default 10)",
    )
    mon.add_argument(
        "-n",
        "--threshold",
        type=_int_between(2, scanner.MAX_PORT),
        help="distinct ports per source that trigger an alert (env: PSIDS_PORT_THRESHOLD, "
        "default 10)",
    )
    mon.add_argument(
        "--cooldown",
        type=float,
        help="seconds before the same source can alert again (env: PSIDS_COOLDOWN_SECONDS, "
        "default 300)",
    )
    mon.add_argument(
        "--test-alert",
        action="store_true",
        help="send one test alert through all configured channels and exit",
    )
    mon.set_defaults(handler=cmd_monitor)

    return parser


def cmd_scan(args: argparse.Namespace) -> int:
    logger.warning(AUTHORIZATION_NOTICE)
    try:
        report = scanner.run_scan(
            args.target,
            args.ports,
            timeout=args.timeout,
            concurrency=args.concurrency,
            grab_banner=not args.no_banner,
        )
    except ValueError as exc:
        logger.error("%s", exc)
        return 2

    if args.format == "json":
        text = output.format_json(report, include_closed=args.all)
    else:
        text = output.format_table(report, include_closed=args.all)

    if args.output:
        args.output.write_text(text + "\n", encoding="utf-8")
        logger.info("Report written to %s", args.output)
    else:
        print(text)
    return 0


def monitor_settings(args: argparse.Namespace) -> MonitorSettings:
    """Combine environment / .env settings with command line overrides."""
    if args.env_file is not None:
        if not args.env_file.is_file():
            raise ConfigError(f"env file {args.env_file} not found")
        load_dotenv(args.env_file, override=False)
    else:
        load_dotenv(Path.cwd() / ".env", override=False)

    settings = load_settings(os.environ)
    detection_overrides = {
        name: value
        for name, value in (
            ("window_seconds", args.window),
            ("port_threshold", args.threshold),
            ("cooldown_seconds", args.cooldown),
        )
        if value is not None
    }
    detection = dataclasses.replace(settings.detection, **detection_overrides)
    capture = settings.capture
    if args.iface:
        capture = dataclasses.replace(capture, interface=args.iface)
    return dataclasses.replace(settings, detection=detection, capture=capture)


def cmd_monitor(args: argparse.Namespace) -> int:
    try:
        settings = monitor_settings(args)
    except ConfigError as exc:
        logger.error("Configuration error: %s", exc)
        return 2

    if args.test_alert:
        return 0 if monitor.send_test_alert(settings) else 1

    try:
        monitor.run_monitor(settings)
    except monitor.MonitorError as exc:
        logger.error("%s", exc)
        return 1
    except KeyboardInterrupt:
        logger.info("Stopped by user")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    setup_logging(verbosity_to_level(args.verbose, args.quiet))
    exit_code: int = args.handler(args)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
