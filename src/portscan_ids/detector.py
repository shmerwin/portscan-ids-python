"""Sliding-window detection of SYN port scans, independent of any capture library.

Idea: a normal client opens connections to a handful of ports. A port scanner sends
connection requests (TCP SYN) to many *different* ports in a short time. So for every
source IP we remember which destination ports it sent a SYN to within the last
``window_seconds``. Once that number reaches ``port_threshold``, an alert is raised.
A per-source cooldown avoids flooding the operator with alerts for the same scan.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from portscan_ids.config import DetectionSettings


@dataclass(frozen=True)
class SynEvent:
    """A TCP packet with SYN set and ACK cleared, i.e. a new connection attempt."""

    src_ip: str
    dst_ip: str
    dst_port: int
    timestamp: float  # seconds since the epoch (packet capture time)


@dataclass(frozen=True)
class Alert:
    src_ip: str
    dst_ports: tuple[int, ...]
    targets: tuple[str, ...]
    window_seconds: float
    first_seen: float
    last_seen: float

    def summary(self) -> str:
        return (
            f"Possible port scan from {self.src_ip}: SYN packets to {len(self.dst_ports)} "
            f"distinct ports within {self.window_seconds:g}s"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "event": "portscan_detected",
            "source_ip": self.src_ip,
            "port_count": len(self.dst_ports),
            "ports": list(self.dst_ports),
            "targets": list(self.targets),
            "window_seconds": self.window_seconds,
            "first_seen": _iso(self.first_seen),
            "last_seen": _iso(self.last_seen),
        }


def _iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, UTC).isoformat()


class SynScanDetector:
    def __init__(self, settings: DetectionSettings) -> None:
        self.settings = settings
        # source IP -> {(destination IP, destination port): last time a SYN was seen}
        self._seen: dict[str, dict[tuple[str, int], float]] = {}
        self._last_alert: dict[str, float] = {}
        self._last_cleanup = 0.0

    @property
    def tracked_sources(self) -> int:
        return len(self._seen)

    def observe(self, event: SynEvent) -> Alert | None:
        """Record one SYN and return an :class:`Alert` if the source crossed the threshold."""
        now = event.timestamp
        window = self.settings.window_seconds
        self._cleanup(now)

        seen = self._seen.setdefault(event.src_ip, {})
        seen[(event.dst_ip, event.dst_port)] = now
        for key in [k for k, ts in seen.items() if ts < now - window]:
            del seen[key]

        ports = sorted({port for _, port in seen})
        if len(ports) < self.settings.port_threshold:
            return None

        last_alert = self._last_alert.get(event.src_ip)
        if last_alert is not None and now - last_alert < self.settings.cooldown_seconds:
            return None
        self._last_alert[event.src_ip] = now

        return Alert(
            src_ip=event.src_ip,
            dst_ports=tuple(ports),
            targets=tuple(sorted({ip for ip, _ in seen})),
            window_seconds=window,
            first_seen=min(seen.values()),
            last_seen=now,
        )

    def _cleanup(self, now: float) -> None:
        """Forget idle sources so memory does not grow with every IP ever seen."""
        if now - self._last_cleanup < self.settings.window_seconds:
            return
        self._last_cleanup = now
        cutoff = now - self.settings.window_seconds
        for src in [s for s, seen in self._seen.items() if max(seen.values(), default=0) < cutoff]:
            del self._seen[src]
        cooldown_cutoff = now - self.settings.cooldown_seconds
        for src in [s for s, ts in self._last_alert.items() if ts < cooldown_cutoff]:
            del self._last_alert[src]
