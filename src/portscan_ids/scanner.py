"""Multi-threaded TCP connect port scanner.

Only use this against systems you own or are explicitly authorized to test.
"""

from __future__ import annotations

import concurrent.futures
import logging
import socket

logger = logging.getLogger(__name__)

OPEN = "OPEN"
CLOSED = "CLOSED"


def scan_port(host: str, port: int, timeout: float = 1.0) -> tuple[int, str]:
    """Try a full TCP connect to ``host:port``.

    Returns ``(port, "OPEN")`` if the handshake succeeds, otherwise ``(port, "CLOSED")``.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.connect((host, port))
        except OSError:
            return port, CLOSED
        return port, OPEN


def scan_range(
    host: str, start: int, end: int, *, workers: int = 100, timeout: float = 1.0
) -> list[tuple[int, str]]:
    """Scan all ports from ``start`` to ``end`` (inclusive) in parallel threads."""
    logger.info("Scanning %s, ports %d-%d", host, start, end)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [
            executor.submit(scan_port, host, port, timeout) for port in range(start, end + 1)
        ]
        results = [future.result() for future in concurrent.futures.as_completed(futures)]
    return sorted(results)
