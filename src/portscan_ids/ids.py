"""Simple IDS that detects port scans by counting distinct destination ports per source IP.

Sends at most one alert e-mail per run when a possible scan is detected.
Sniffing requires root privileges (or CAP_NET_RAW on Linux).
"""

from __future__ import annotations

import logging
import smtplib
import time
from email.mime.text import MIMEText
from typing import Any

logger = logging.getLogger(__name__)

# Mail settings (still hard-coded placeholders; moved to environment variables later)
SENDER = ""
RECIPIENT = ""
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587
SMTP_USER = SENDER
SMTP_PASS = ""

# Detection settings
PORTSCAN_WINDOW = 5  # seconds
PORTSCAN_THRESHOLD = 10  # distinct ports within the window that trigger an alert


class PortScanMonitor:
    """Keeps per-source state and raises an alert once a source touches too many ports."""

    def __init__(self, window: float = PORTSCAN_WINDOW, threshold: int = PORTSCAN_THRESHOLD):
        self.window = window
        self.threshold = threshold
        self.ports: dict[str, list[tuple[int, float]]] = {}
        self.mail_sent = False

    def handle_packet(self, packet: Any) -> None:
        """Scapy callback: record the destination port and check the threshold."""
        if not (packet.haslayer("IP") and packet.haslayer("TCP")):
            return
        src_ip: str = packet["IP"].src
        dst_port: int = packet["TCP"].dport
        now = time.time()

        entries = self.ports.setdefault(src_ip, [])
        entries.append((dst_port, now))
        # Drop entries that fell out of the time window
        self.ports[src_ip] = [(p, t) for p, t in entries if t > now - self.window]

        unique_ports = sorted({p for p, _ in self.ports[src_ip]})
        if len(unique_ports) > self.threshold and not self.mail_sent:
            logger.warning("Possible port scan from %s! Ports: %s", src_ip, unique_ports)
            subject = f"ALERT: Portscan detected from {src_ip}"
            body = (
                f"Port scan from {src_ip} detected!\n"
                f"Destination ports: {unique_ports}\n"
                f"Time: {time.ctime(now)}"
            )
            self.send_alert_mail(subject, body)

    def send_alert_mail(self, subject: str, body: str) -> None:
        """Send an alert e-mail; at most one per run."""
        if self.mail_sent:
            return
        msg = MIMEText(body)
        msg["Subject"] = subject
        msg["From"] = SENDER
        msg["To"] = RECIPIENT
        try:
            with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
                server.starttls()
                server.login(SMTP_USER, SMTP_PASS)
                server.sendmail(SENDER, RECIPIENT, msg.as_string())
        except (OSError, smtplib.SMTPException) as exc:
            logger.error("Sending alert mail failed: %s", exc)
            return
        logger.info("Alert mail sent to %s", RECIPIENT)
        self.mail_sent = True


def run(iface: str = "lo") -> None:
    """Start sniffing TCP packets on ``iface``. Blocks until interrupted."""
    from scapy.all import sniff  # imported lazily: scapy is slow to import

    monitor = PortScanMonitor()
    logger.info(
        "Starting IDS on %s: alert when more than %d ports are hit within %d seconds",
        iface,
        monitor.threshold,
        monitor.window,
    )
    sniff(filter="tcp", prn=monitor.handle_packet, iface=iface, store=False)
