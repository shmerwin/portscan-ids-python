"""Tests for the scapy glue. Packets are built in memory; nothing is sent or captured."""

from __future__ import annotations

from concurrent.futures import Future

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6

from portscan_ids import monitor
from portscan_ids.alerts import AlertDispatcher, LogSink
from portscan_ids.config import DetectionSettings, MonitorSettings, SmtpSettings, WebhookSettings
from portscan_ids.detector import Alert, SynScanDetector


def packet(flags: str, dport: int = 22, src: str = "203.0.113.7", time: float = 100.0) -> IP:
    pkt = IP(src=src, dst="192.0.2.10") / TCP(sport=40000, dport=dport, flags=flags)
    pkt.time = time
    return pkt


def test_syn_packet_becomes_event() -> None:
    event = monitor.packet_to_event(packet("S", dport=8080))
    assert event is not None
    assert (event.src_ip, event.dst_ip, event.dst_port, event.timestamp) == (
        "203.0.113.7",
        "192.0.2.10",
        8080,
        100.0,
    )


def test_ipv6_syn_packet_becomes_event() -> None:
    pkt = IPv6(src="2001:db8::7", dst="2001:db8::10") / TCP(dport=443, flags="S")
    event = monitor.packet_to_event(pkt)
    assert event is not None
    assert event.src_ip == "2001:db8::7"


def test_other_packets_are_ignored() -> None:
    assert monitor.packet_to_event(packet("SA")) is None  # server answer
    assert monitor.packet_to_event(packet("A")) is None
    assert monitor.packet_to_event(packet("R")) is None
    assert monitor.packet_to_event(IP() / UDP(dport=53)) is None


class RecordingDispatcher(AlertDispatcher):
    def __init__(self) -> None:
        super().__init__([])
        self.alerts: list[Alert] = []

    def dispatch(self, alert: Alert) -> list[Future[bool]]:
        self.alerts.append(alert)
        return []


def test_handler_detects_scan_from_packets() -> None:
    dispatcher = RecordingDispatcher()
    handler = monitor.PacketHandler(
        SynScanDetector(DetectionSettings(window_seconds=5, port_threshold=5)), dispatcher
    )
    for port in range(20, 30):
        handler(packet("S", dport=port, time=100 + port * 0.01))
        handler(packet("SA", dport=port, time=100 + port * 0.01))  # must not count
    dispatcher.close()

    [alert] = dispatcher.alerts
    assert alert.dst_ports == (20, 21, 22, 23, 24)


def test_build_sinks_depends_on_configuration() -> None:
    assert [s.name for s in monitor.build_sinks(MonitorSettings())] == ["log"]
    settings = MonitorSettings(
        smtp=SmtpSettings("smtp.example.org", "ids@example.org", ("a@example.org",)),
        webhook=WebhookSettings("https://hooks.example.org/x"),
    )
    assert [s.name for s in monitor.build_sinks(settings)] == ["log", "email", "webhook"]


def test_send_test_alert_with_log_only() -> None:
    assert isinstance(monitor.build_sinks(MonitorSettings())[0], LogSink)
    assert monitor.send_test_alert(MonitorSettings()) is True
