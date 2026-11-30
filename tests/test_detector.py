from portscan_ids.config import DetectionSettings
from portscan_ids.detector import Alert, SynEvent, SynScanDetector

T0 = 1_700_000_000.0
SCANNER = "203.0.113.7"
HOST = "192.0.2.10"


def detector(window: float = 5, threshold: int = 4, cooldown: float = 60) -> SynScanDetector:
    return SynScanDetector(DetectionSettings(window, threshold, cooldown))


def syn(port: int, t: float, src: str = SCANNER, dst: str = HOST) -> SynEvent:
    return SynEvent(src, dst, port, T0 + t)


def feed(d: SynScanDetector, events: list[SynEvent]) -> list[Alert]:
    return [alert for e in events if (alert := d.observe(e)) is not None]


def test_alert_when_threshold_is_reached() -> None:
    d = detector(threshold=4)
    assert feed(d, [syn(21, 0.0), syn(22, 0.5), syn(23, 1.0)]) == []
    alert = d.observe(syn(25, 1.5))
    assert alert is not None
    assert alert.src_ip == SCANNER
    assert alert.dst_ports == (21, 22, 23, 25)
    assert alert.targets == (HOST,)
    assert (alert.first_seen, alert.last_seen) == (T0, T0 + 1.5)


def test_repeated_connections_to_one_port_are_normal() -> None:
    d = detector(threshold=4)
    assert feed(d, [syn(443, t) for t in range(100)]) == []


def test_slow_scan_outside_window_is_not_detected() -> None:
    d = detector(window=5, threshold=4)
    assert feed(d, [syn(port, t * 3.0) for t, port in enumerate(range(1000, 1010))]) == []


def test_sources_are_counted_separately() -> None:
    d = detector(threshold=4)
    events = [syn(p, 0, src=f"198.51.100.{p}") for p in range(1, 20)]
    assert feed(d, events) == []


def test_cooldown_suppresses_repeated_alerts() -> None:
    d = detector(window=5, threshold=3, cooldown=60)
    alerts = feed(d, [syn(p, p * 0.01) for p in range(1, 50)])
    assert len(alerts) == 1

    # still scanning after the cooldown -> alert again
    alerts = feed(d, [syn(p, 61 + p * 0.01) for p in range(1, 5)])
    assert len(alerts) == 1


def test_idle_sources_are_forgotten() -> None:
    d = detector(window=5)
    d.observe(syn(22, 0, src="198.51.100.1"))
    assert d.tracked_sources == 1
    d.observe(syn(22, 100, src="198.51.100.2"))
    assert d.tracked_sources == 1


def test_alert_serialisation() -> None:
    alert = Alert(SCANNER, (22, 80), (HOST,), 5.0, T0, T0 + 1)
    data = alert.to_dict()
    assert data["event"] == "portscan_detected"
    assert data["port_count"] == 2
    assert data["first_seen"] == "2023-11-14T22:13:20+00:00"
    assert "2 distinct ports within 5s" in alert.summary()
