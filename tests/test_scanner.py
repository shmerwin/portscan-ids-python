from __future__ import annotations

from typing import Any, ClassVar

import pytest

from portscan_ids import scanner


class FakeSocket:
    """Stands in for socket.socket so no real network traffic happens."""

    open_ports: ClassVar[set[int]] = set()

    def __init__(self, *args: Any) -> None:
        pass

    def __enter__(self) -> FakeSocket:
        return self

    def __exit__(self, *exc: object) -> None:
        pass

    def settimeout(self, timeout: float) -> None:
        pass

    def connect(self, address: tuple[str, int]) -> None:
        if address[1] not in self.open_ports:
            raise ConnectionRefusedError


@pytest.fixture
def fake_socket(monkeypatch: pytest.MonkeyPatch) -> type[FakeSocket]:
    FakeSocket.open_ports = {22, 80}
    monkeypatch.setattr(scanner.socket, "socket", FakeSocket)
    return FakeSocket


def test_scan_port_open(fake_socket: type[FakeSocket]) -> None:
    assert scanner.scan_port("127.0.0.1", 22) == (22, scanner.OPEN)


def test_scan_port_closed(fake_socket: type[FakeSocket]) -> None:
    assert scanner.scan_port("127.0.0.1", 23) == (23, scanner.CLOSED)


def test_scan_range_is_sorted(fake_socket: type[FakeSocket]) -> None:
    results = scanner.scan_range("127.0.0.1", 20, 81, workers=8)
    assert [port for port, _ in results] == list(range(20, 82))
    assert {port for port, status in results if status == scanner.OPEN} == {22, 80}
