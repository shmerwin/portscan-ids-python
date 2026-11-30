from __future__ import annotations

import asyncio
from typing import Any

import pytest

from portscan_ids import scanner
from portscan_ids.scanner import PortState, ScanResult


class FakeReader:
    """Replaces asyncio.StreamReader. ``data=None`` simulates a silent service."""

    def __init__(self, data: bytes | None = None, after_probe: bytes | None = None) -> None:
        self.data = data
        self.after_probe = after_probe
        self.probed = False

    async def read(self, n: int) -> bytes:
        if self.probed and self.after_probe is not None:
            return self.after_probe
        if self.data is None:
            await asyncio.sleep(10)
        return self.data or b""


class FakeWriter:
    def __init__(self, reader: FakeReader) -> None:
        self.reader = reader
        self.sent = b""
        self.closed = False

    def write(self, data: bytes) -> None:
        self.sent += data
        self.reader.probed = True

    async def drain(self) -> None:
        pass

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        pass


def fake_open_connection(behaviour: dict[int, Any]) -> Any:
    """Build a stand-in for asyncio.open_connection: port -> exception or FakeReader."""

    async def open_connection(host: str, port: int) -> tuple[FakeReader, FakeWriter]:
        outcome = behaviour.get(port, ConnectionRefusedError())
        if outcome == "hang":
            await asyncio.sleep(10)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome, FakeWriter(outcome)

    return open_connection


# --- port parsing -----------------------------------------------------------


def test_parse_ports_mixed_spec() -> None:
    assert scanner.parse_ports("80, 20-22,22") == [20, 21, 22, 80]


@pytest.mark.parametrize("spec", ["0", "65536", "http", "10-5", "1,,2", "1-", ""])
def test_parse_ports_rejects_invalid(spec: str) -> None:
    with pytest.raises(ValueError):
        scanner.parse_ports(spec)


# --- service detection ----------------------------------------------------------


@pytest.mark.parametrize(
    ("port", "banner", "expected"),
    [
        (2222, "SSH-2.0-OpenSSH_9.6", "ssh"),
        (25, "220 mail.example.org ESMTP Postfix", "smtp"),
        (21, "220 ProFTPD Server ready", "ftp"),
        (8081, "HTTP/1.1 200 OK", "http"),
        (443, None, "https"),
    ],
)
def test_identify_service(port: int, banner: str | None, expected: str) -> None:
    assert scanner.identify_service(port, banner) == expected


def test_identify_service_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_entry(port: int, proto: str) -> str:
        raise OSError("port not found")

    monkeypatch.setattr(scanner.socket, "getservbyport", no_entry)
    assert scanner.identify_service(40000, None) is None


def test_clean_banner_strips_control_characters() -> None:
    assert scanner.clean_banner(b"SSH-2.0-x\x1b[31mred\r\nsecond line") == "SSH-2.0-x?[31mred"
    assert scanner.clean_banner(b"  \r\n") is None
    assert len(scanner.clean_banner(b"A" * 500) or "") == scanner.MAX_BANNER_LENGTH


# --- probing with mocked connections ---------------------------------------------


def probe(monkeypatch: pytest.MonkeyPatch, behaviour: dict[int, Any], port: int) -> ScanResult:
    monkeypatch.setattr(scanner.asyncio, "open_connection", fake_open_connection(behaviour))
    return asyncio.run(scanner.probe_port("192.0.2.1", port, timeout=0.05, banner_timeout=0.05))


def test_probe_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    assert probe(monkeypatch, {}, 23).state is PortState.CLOSED


def test_probe_filtered_on_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    assert probe(monkeypatch, {23: "hang"}, 23).state is PortState.FILTERED


def test_probe_filtered_on_network_error(monkeypatch: pytest.MonkeyPatch) -> None:
    error = OSError(113, "No route to host")
    assert probe(monkeypatch, {23: error}, 23).state is PortState.FILTERED


def test_probe_open_with_banner(monkeypatch: pytest.MonkeyPatch) -> None:
    result = probe(monkeypatch, {2222: FakeReader(b"SSH-2.0-OpenSSH_9.6\r\n")}, 2222)
    assert result == ScanResult(2222, PortState.OPEN, "ssh", "SSH-2.0-OpenSSH_9.6")


def test_probe_sends_http_request_to_silent_web_port(monkeypatch: pytest.MonkeyPatch) -> None:
    reader = FakeReader(None, after_probe=b"HTTP/1.0 200 OK\r\nServer: test\r\n")
    result = probe(monkeypatch, {8080: reader}, 8080)
    assert result.banner == "HTTP/1.0 200 OK"
    assert result.service == "http"


def test_probe_open_silent_service_has_no_banner(monkeypatch: pytest.MonkeyPatch) -> None:
    result = probe(monkeypatch, {3306: FakeReader(None)}, 3306)
    assert result == ScanResult(3306, PortState.OPEN, "mysql", None)


def test_scan_host_returns_sorted_results(monkeypatch: pytest.MonkeyPatch) -> None:
    behaviour = {22: FakeReader(b"SSH-2.0-test"), 80: FakeReader(b"HTTP/1.1 200 OK")}
    monkeypatch.setattr(scanner.asyncio, "open_connection", fake_open_connection(behaviour))
    results = asyncio.run(scanner.scan_host("192.0.2.1", [80, 23, 22], concurrency=2))
    assert [(r.port, r.state) for r in results] == [
        (22, PortState.OPEN),
        (23, PortState.CLOSED),
        (80, PortState.OPEN),
    ]


def test_resolve_prefers_ipv4(monkeypatch: pytest.MonkeyPatch) -> None:
    v6 = (scanner.socket.AF_INET6, scanner.socket.SOCK_STREAM, 6, "", ("::1", 0, 0, 0))
    v4 = (scanner.socket.AF_INET, scanner.socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))
    monkeypatch.setattr(scanner.socket, "getaddrinfo", lambda *a, **k: [v6, v4])
    assert scanner.resolve("localhost") == "127.0.0.1"
    monkeypatch.setattr(scanner.socket, "getaddrinfo", lambda *a, **k: [v6])
    assert scanner.resolve("ip6-only.example") == "::1"


def test_resolve_unknown_host() -> None:
    with pytest.raises(ValueError, match="cannot resolve"):
        scanner.resolve("does-not-exist.invalid")


# --- real loopback connection ---------------------------------------------------


def test_scan_against_local_test_server() -> None:
    """End-to-end check against a throwaway server on 127.0.0.1 (no external traffic)."""

    async def scenario() -> list[ScanResult]:
        async def greet(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            writer.write(b"SSH-2.0-TestServer\r\n")
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(greet, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            return await scanner.scan_host("127.0.0.1", [port], timeout=2.0)

    [result] = asyncio.run(scenario())
    assert result.state is PortState.OPEN
    assert result.service == "ssh"
    assert result.banner == "SSH-2.0-TestServer"
