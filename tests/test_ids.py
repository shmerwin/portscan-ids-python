from __future__ import annotations

from typing import Any

import pytest

from portscan_ids import ids


class FakeLayer:
    def __init__(self, **fields: Any) -> None:
        self.__dict__.update(fields)


class FakePacket:
    """Minimal object with the parts of the scapy packet API that the monitor uses."""

    def __init__(self, src: str, dport: int) -> None:
        self.layers = {"IP": FakeLayer(src=src), "TCP": FakeLayer(dport=dport)}

    def haslayer(self, name: str) -> bool:
        return name in self.layers

    def __getitem__(self, name: str) -> FakeLayer:
        return self.layers[name]


def test_alert_after_threshold(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[str] = []
    monitor = ids.PortScanMonitor(window=5, threshold=3)
    monkeypatch.setattr(monitor, "send_alert_mail", lambda subject, body: sent.append(subject))

    for port in range(1, 4):
        monitor.handle_packet(FakePacket("10.0.0.5", port))
    assert sent == []

    monitor.handle_packet(FakePacket("10.0.0.5", 4))
    assert sent == ["ALERT: Portscan detected from 10.0.0.5"]


def test_repeated_port_is_counted_once(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[str] = []
    monitor = ids.PortScanMonitor(window=5, threshold=3)
    monkeypatch.setattr(monitor, "send_alert_mail", lambda subject, body: sent.append(subject))

    for _ in range(10):
        monitor.handle_packet(FakePacket("10.0.0.5", 443))
    assert sent == []
