"""Command line interface: ``portscan-ids scan ...`` and ``portscan-ids monitor ...``."""

from __future__ import annotations

import argparse
import logging
import time
from collections.abc import Sequence

from portscan_ids import __version__, ids, scanner
from portscan_ids.logging_config import setup_logging, verbosity_to_level

logger = logging.getLogger("portscan_ids")

AUTHORIZATION_NOTICE = "Only scan systems you own or are explicitly authorized to test."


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
        "scan", help="scan a host for open TCP ports", epilog=AUTHORIZATION_NOTICE
    )
    scan.add_argument("-H", "--host", required=True, help="target host, e.g. 127.0.0.1")
    scan.add_argument("-s", "--start", type=int, required=True, help="first port, e.g. 20")
    scan.add_argument("-e", "--end", type=int, required=True, help="last port, e.g. 100")
    scan.set_defaults(handler=cmd_scan)

    monitor = subparsers.add_parser("monitor", help="watch an interface for port scans")
    monitor.add_argument("-i", "--iface", default="lo", help="network interface (default: lo)")
    monitor.set_defaults(handler=cmd_monitor)

    return parser


def cmd_scan(args: argparse.Namespace) -> int:
    logger.warning(AUTHORIZATION_NOTICE)
    started = time.perf_counter()
    results = scanner.scan_range(args.host, args.start, args.end)
    duration = time.perf_counter() - started

    print("Port   Status")
    for port, status in results:
        print(f"{port:<6} {status}")
    logger.info("Finished in %.2f seconds", duration)
    return 0


def cmd_monitor(args: argparse.Namespace) -> int:
    try:
        ids.run(iface=args.iface)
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
