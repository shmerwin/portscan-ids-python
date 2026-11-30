"""Alert delivery: log, e-mail (SMTP) and generic JSON webhook.

Delivery runs in a background thread so a slow mail server never blocks packet capture.
A failing channel is logged and does not affect the other channels.
"""

from __future__ import annotations

import json
import logging
import smtplib
import socket
import ssl
import urllib.request
from collections.abc import Callable, Iterable
from concurrent.futures import Future, ThreadPoolExecutor
from email.message import EmailMessage
from typing import Any, Protocol

from portscan_ids import __version__
from portscan_ids.config import SmtpSettings, WebhookSettings
from portscan_ids.detector import Alert

logger = logging.getLogger(__name__)

MAX_PORTS_IN_MAIL = 50


class AlertSink(Protocol):
    name: str

    def send(self, alert: Alert) -> None: ...


class LogSink:
    name = "log"

    def send(self, alert: Alert) -> None:
        logger.warning("ALERT %s", alert.summary())


def _format_ports(ports: tuple[int, ...]) -> str:
    shown = ", ".join(str(p) for p in ports[:MAX_PORTS_IN_MAIL])
    if len(ports) > MAX_PORTS_IN_MAIL:
        shown += f", ... ({len(ports) - MAX_PORTS_IN_MAIL} more)"
    return shown


class EmailSink:
    name = "email"

    def __init__(
        self,
        settings: SmtpSettings,
        smtp_factory: Callable[..., smtplib.SMTP] = smtplib.SMTP,
        smtp_ssl_factory: Callable[..., smtplib.SMTP] = smtplib.SMTP_SSL,
    ) -> None:
        self.settings = settings
        self._smtp_factory = smtp_factory
        self._smtp_ssl_factory = smtp_ssl_factory

    def build_message(self, alert: Alert) -> EmailMessage:
        data = alert.to_dict()
        msg = EmailMessage()
        msg["Subject"] = f"[portscan-ids] Possible port scan from {alert.src_ip}"
        msg["From"] = self.settings.sender
        msg["To"] = ", ".join(self.settings.recipients)
        msg.set_content(
            f"{alert.summary()}\n\n"
            f"Source IP:   {alert.src_ip}\n"
            f"Targets:     {', '.join(alert.targets)}\n"
            f"Ports:       {_format_ports(alert.dst_ports)}\n"
            f"First seen:  {data['first_seen']}\n"
            f"Last seen:   {data['last_seen']}\n"
            f"Sensor host: {socket.gethostname()}\n"
        )
        return msg

    def send(self, alert: Alert) -> None:
        s = self.settings
        context = ssl.create_default_context()
        if s.security == "ssl":
            server = self._smtp_ssl_factory(s.host, s.port, timeout=s.timeout, context=context)
        else:
            server = self._smtp_factory(s.host, s.port, timeout=s.timeout)
        with server:
            if s.security == "starttls":
                server.starttls(context=context)
            if s.username:
                server.login(s.username, s.password or "")
            server.send_message(self.build_message(alert))


class WebhookSink:
    """POSTs the alert as JSON.

    The payload contains a ``text`` field, which Slack- and Mattermost-style incoming
    webhooks display directly; other receivers can use the structured fields.
    """

    name = "webhook"

    def __init__(
        self,
        settings: WebhookSettings,
        opener: Callable[..., Any] = urllib.request.urlopen,
    ) -> None:
        self.settings = settings
        self._opener = opener

    def build_request(self, alert: Alert) -> urllib.request.Request:
        payload = {**alert.to_dict(), "text": alert.summary()}
        return urllib.request.Request(
            self.settings.url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "User-Agent": f"portscan-ids/{__version__}",
            },
            method="POST",
        )

    def send(self, alert: Alert) -> None:
        # urlopen raises HTTPError for 4xx/5xx responses
        with self._opener(self.build_request(alert), timeout=self.settings.timeout):
            pass


class AlertDispatcher:
    """Hands alerts to all sinks on a single background worker thread."""

    def __init__(self, sinks: Iterable[AlertSink]) -> None:
        self.sinks = list(sinks)
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="alerts")

    def dispatch(self, alert: Alert) -> list[Future[bool]]:
        return [self._executor.submit(self._deliver, sink, alert) for sink in self.sinks]

    @staticmethod
    def _deliver(sink: AlertSink, alert: Alert) -> bool:
        try:
            sink.send(alert)
        except Exception as exc:  # one broken channel must not stop the others
            logger.error("Alert delivery via %s failed: %s", sink.name, exc)
            return False
        if sink.name != "log":
            logger.info("Alert for %s delivered via %s", alert.src_ip, sink.name)
        return True

    def close(self) -> None:
        """Wait for pending deliveries, then stop the worker thread."""
        self._executor.shutdown(wait=True)
