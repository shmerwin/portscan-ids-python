"""Asynchronous TCP connect port scanner with simple banner-based service detection.

A *connect scan* completes the normal TCP three-way handshake through the operating
system's socket API. It needs no special privileges and is clearly visible in the
target's logs. It is meant for learning, not for stealth.

Only use it against systems you own or are explicitly authorized to test.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import socket
import time
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

logger = logging.getLogger(__name__)

MIN_PORT = 1
MAX_PORT = 65535
DEFAULT_PORTS = "1-1024"
MAX_BANNER_LENGTH = 80

# Fallback names for well-known ports; socket.getservbyport() is tried afterwards,
# but its database (/etc/services) is often missing in containers.
COMMON_SERVICES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    80: "http",
    110: "pop3",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    587: "submission",
    993: "imaps",
    995: "pop3s",
    1433: "ms-sql",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8000: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
    27017: "mongodb",
}

# Many protocols (SSH, FTP, SMTP, ...) greet the client first. HTTP servers wait for a
# request, so on typical HTTP ports we send a harmless HEAD request if nothing arrives.
HTTP_PROBE_PORTS = frozenset({80, 8000, 8008, 8080, 8888})
HTTP_PROBE = b"HEAD / HTTP/1.0\r\n\r\n"

BANNER_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("SSH-", "ssh"),
    ("HTTP/", "http"),
    ("+OK", "pop3"),
    ("* OK", "imap"),
    ("RFB ", "vnc"),
)


class PortState(StrEnum):
    OPEN = "open"  # handshake completed
    CLOSED = "closed"  # target answered with RST (connection refused)
    FILTERED = "filtered"  # no answer within the timeout, or the network rejected us


@dataclass(frozen=True)
class ScanResult:
    port: int
    state: PortState
    service: str | None = None
    banner: str | None = None


@dataclass(frozen=True)
class ScanReport:
    target: str
    address: str
    started_at: datetime
    duration_seconds: float
    results: list[ScanResult]

    def count(self, state: PortState) -> int:
        return sum(1 for result in self.results if result.state is state)


def parse_ports(spec: str) -> list[int]:
    """Parse a port specification such as ``"22,80,8000-8100"`` into a sorted list."""
    ports: set[int] = set()
    for raw_part in spec.split(","):
        part = raw_part.strip()
        if not part:
            raise ValueError(f"empty entry in port list {spec!r}")
        if "-" in part:
            start_text, _, end_text = part.partition("-")
            start, end = _parse_port(start_text), _parse_port(end_text)
            if start > end:
                raise ValueError(f"invalid range {part!r}: start is greater than end")
            ports.update(range(start, end + 1))
        else:
            ports.add(_parse_port(part))
    return sorted(ports)


def _parse_port(text: str) -> int:
    try:
        port = int(text.strip())
    except ValueError:
        raise ValueError(f"{text.strip()!r} is not a port number") from None
    if not MIN_PORT <= port <= MAX_PORT:
        raise ValueError(f"port {port} is outside {MIN_PORT}-{MAX_PORT}")
    return port


def identify_service(port: int, banner: str | None) -> str | None:
    """Guess the service from its banner, falling back to the well-known port number."""
    if banner:
        for prefix, name in BANNER_SIGNATURES:
            if banner.startswith(prefix):
                return name
        if banner.startswith("220"):  # both FTP and SMTP greet with code 220
            return "smtp" if "SMTP" in banner.upper() else "ftp"
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]
    with contextlib.suppress(OSError):
        return socket.getservbyport(port, "tcp")
    return None


def clean_banner(data: bytes) -> str | None:
    """Return the first line of a banner with non-printable characters replaced.

    Banners come from untrusted remote services, so control characters (e.g. terminal
    escape sequences) are never passed through to the user's terminal.
    """
    text = data.decode("utf-8", errors="replace").strip()
    if not text:
        return None
    first_line = text.splitlines()[0]
    cleaned = "".join(ch if ch.isprintable() else "?" for ch in first_line)
    return cleaned[:MAX_BANNER_LENGTH]


async def _read_banner(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, port: int, timeout: float
) -> str | None:
    try:
        try:
            data = await asyncio.wait_for(reader.read(1024), timeout)
        except TimeoutError:
            if port not in HTTP_PROBE_PORTS:
                return None
            writer.write(HTTP_PROBE)
            await writer.drain()
            data = await asyncio.wait_for(reader.read(1024), timeout)
    except (TimeoutError, OSError):
        return None
    return clean_banner(data)


async def probe_port(
    host: str,
    port: int,
    *,
    timeout: float = 1.0,
    grab_banner: bool = True,
    banner_timeout: float = 2.0,
) -> ScanResult:
    """Try a TCP connect to ``host:port`` and classify the result."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except TimeoutError:
        return ScanResult(port, PortState.FILTERED)
    except ConnectionRefusedError:
        return ScanResult(port, PortState.CLOSED)
    except OSError as exc:  # e.g. "no route to host"
        logger.debug("Port %d: %s", port, exc)
        return ScanResult(port, PortState.FILTERED)

    banner = None
    try:
        if grab_banner:
            banner = await _read_banner(reader, writer, port, banner_timeout)
    finally:
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()
    return ScanResult(port, PortState.OPEN, identify_service(port, banner), banner)


async def scan_host(
    host: str,
    ports: Iterable[int],
    *,
    timeout: float = 1.0,
    concurrency: int = 200,
    grab_banner: bool = True,
    banner_timeout: float = 2.0,
) -> list[ScanResult]:
    """Scan ``ports`` on ``host`` with at most ``concurrency`` connections at a time."""
    semaphore = asyncio.Semaphore(concurrency)

    async def limited(port: int) -> ScanResult:
        async with semaphore:
            return await probe_port(
                host,
                port,
                timeout=timeout,
                grab_banner=grab_banner,
                banner_timeout=banner_timeout,
            )

    results = await asyncio.gather(*(limited(port) for port in ports))
    return sorted(results, key=lambda result: result.port)


def resolve(target: str) -> str:
    """Resolve a host name once, so DNS is not queried for every single port.

    IPv4 is preferred when a name has both address families: many local services only
    listen on 127.0.0.1, while "localhost" often resolves to ::1 first.
    """
    try:
        infos = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"cannot resolve host {target!r}: {exc}") from exc
    ipv4 = [info for info in infos if info[0] == socket.AF_INET]
    return str((ipv4 or infos)[0][4][0])


def run_scan(
    target: str,
    ports: list[int],
    *,
    timeout: float = 1.0,
    concurrency: int = 200,
    grab_banner: bool = True,
) -> ScanReport:
    """Synchronous entry point used by the CLI."""
    address = resolve(target)
    logger.info(
        "Scanning %s (%s): %d ports, concurrency %d", target, address, len(ports), concurrency
    )
    started_at = datetime.now(UTC)
    start = time.perf_counter()
    results = asyncio.run(
        scan_host(address, ports, timeout=timeout, concurrency=concurrency, grab_banner=grab_banner)
    )
    return ScanReport(target, address, started_at, time.perf_counter() - start, results)
