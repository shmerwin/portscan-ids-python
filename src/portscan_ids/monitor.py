"""Glue between packet capture (scapy) and the detector / alert channels.

Capturing packets requires root, or on Linux the capability CAP_NET_RAW
(plus CAP_NET_ADMIN when promiscuous mode is enabled).
"""

from __future__ import annotations

import logging
import time
from typing import Any

from portscan_ids.alerts import AlertDispatcher, AlertSink, EmailSink, LogSink, WebhookSink
from portscan_ids.config import MonitorSettings
from portscan_ids.detector import Alert, SynEvent, SynScanDetector

logger = logging.getLogger(__name__)

TCP_SYN = 0x02
TCP_ACK = 0x10


class MonitorError(RuntimeError):
    pass


def packet_to_event(packet: Any) -> SynEvent | None:
    """Return a :class:`SynEvent` for TCP packets with SYN set and ACK cleared.

    SYN+ACK (a server's answer) and all other packets are ignored. Layers are accessed
    by name, so this module does not need to import scapy itself.
    """
    if not packet.haslayer("TCP"):
        return None
    tcp = packet["TCP"]
    if int(tcp.flags) & (TCP_SYN | TCP_ACK) != TCP_SYN:
        return None
    ip_layer = next((packet[name] for name in ("IP", "IPv6") if packet.haslayer(name)), None)
    if ip_layer is None:
        return None
    return SynEvent(
        src_ip=str(ip_layer.src),
        dst_ip=str(ip_layer.dst),
        dst_port=int(tcp.dport),
        timestamp=float(packet.time),
    )


class PacketHandler:
    """Scapy ``prn`` callback: packet -> event -> detector -> alert channels."""

    def __init__(self, detector: SynScanDetector, dispatcher: AlertDispatcher) -> None:
        self.detector = detector
        self.dispatcher = dispatcher

    def __call__(self, packet: Any) -> None:
        event = packet_to_event(packet)
        if event is None:
            return
        alert = self.detector.observe(event)
        if alert is not None:
            self.dispatcher.dispatch(alert)


def build_sinks(settings: MonitorSettings) -> list[AlertSink]:
    sinks: list[AlertSink] = [LogSink()]
    if settings.smtp:
        sinks.append(EmailSink(settings.smtp))
    if settings.webhook:
        sinks.append(WebhookSink(settings.webhook))
    return sinks


def send_test_alert(settings: MonitorSettings) -> bool:
    """Send a synthetic alert through all configured channels; True if all succeeded."""
    now = time.time()
    window = settings.detection.window_seconds
    # 192.0.2.0/24 is reserved for documentation, so the test alert cannot be mistaken
    # for a real source address
    alert = Alert("192.0.2.1", (22, 80, 443), ("192.0.2.10",), window, now - 1, now)
    logger.info("Sending test alert (source 192.0.2.1 is a documentation address)")
    dispatcher = AlertDispatcher(build_sinks(settings))
    futures = dispatcher.dispatch(alert)
    dispatcher.close()
    return all(f.result() for f in futures)


def run_monitor(settings: MonitorSettings) -> None:
    """Capture packets until interrupted. Blocks."""
    from scapy.all import sniff  # imported lazily: scapy is slow to import

    detection, capture = settings.detection, settings.capture
    sinks = build_sinks(settings)
    dispatcher = AlertDispatcher(sinks)
    handler = PacketHandler(SynScanDetector(detection), dispatcher)

    logger.info(
        "Monitoring %s (filter %r): alert when one source sends SYNs to >= %d ports "
        "within %gs, cooldown %gs, channels: %s",
        capture.interface or "default interface",
        capture.bpf_filter,
        detection.port_threshold,
        detection.window_seconds,
        detection.cooldown_seconds,
        ", ".join(sink.name for sink in sinks),
    )
    try:
        sniff(
            iface=capture.interface,
            filter=capture.bpf_filter,
            prn=handler,
            store=False,
            promisc=capture.promiscuous,
        )
    except PermissionError as exc:
        raise MonitorError(
            "Packet capture needs root or the CAP_NET_RAW capability "
            "(run with sudo, or see the Docker section of the README)."
        ) from exc
    finally:
        dispatcher.close()
