from __future__ import annotations

import json
import logging
from email.message import EmailMessage
from typing import Any

import pytest

from portscan_ids.alerts import AlertDispatcher, EmailSink, LogSink, WebhookSink
from portscan_ids.config import SmtpSettings, WebhookSettings
from portscan_ids.detector import Alert

ALERT = Alert(
    "203.0.113.7", tuple(range(1, 61)), ("192.0.2.10",), 10.0, 1_700_000_000, 1_700_000_005
)
SMTP = SmtpSettings(
    host="smtp.example.org",
    sender="ids@example.org",
    recipients=("a@example.org", "b@example.org"),
    username="ids",
    password="app-password",
)


class FakeSMTP:
    """Records the calls EmailSink makes instead of talking to a mail server."""

    instances: list[FakeSMTP] = []  # noqa: RUF012

    def __init__(self, host: str, port: int, **kwargs: Any) -> None:
        self.address = (host, port)
        self.kwargs = kwargs
        self.calls: list[str] = []
        self.sent: list[EmailMessage] = []
        FakeSMTP.instances.append(self)

    def __enter__(self) -> FakeSMTP:
        return self

    def __exit__(self, *exc: object) -> None:
        self.calls.append("quit")

    def starttls(self, **kwargs: Any) -> None:
        self.calls.append("starttls")

    def login(self, user: str, password: str) -> None:
        self.calls.append(f"login:{user}:{password}")

    def send_message(self, msg: EmailMessage) -> None:
        self.calls.append("send")
        self.sent.append(msg)


@pytest.fixture(autouse=True)
def reset_fake_smtp() -> None:
    FakeSMTP.instances = []


def test_email_uses_starttls_and_login() -> None:
    EmailSink(SMTP, smtp_factory=FakeSMTP).send(ALERT)
    [server] = FakeSMTP.instances
    assert server.address == ("smtp.example.org", 587)
    assert server.calls == ["starttls", "login:ids:app-password", "send", "quit"]


def test_email_over_ssl_skips_starttls() -> None:
    settings = SmtpSettings(
        "smtp.example.org", "ids@example.org", ("a@example.org",), port=465, security="ssl"
    )
    EmailSink(settings, smtp_ssl_factory=FakeSMTP).send(ALERT)
    [server] = FakeSMTP.instances
    assert "context" in server.kwargs
    assert server.calls == ["send", "quit"]  # no credentials configured -> no login


def test_email_content() -> None:
    msg = EmailSink(SMTP).build_message(ALERT)
    assert msg["Subject"] == "[portscan-ids] Possible port scan from 203.0.113.7"
    assert msg["To"] == "a@example.org, b@example.org"
    body = msg.get_content()
    assert "60 distinct ports" in body
    assert "(10 more)" in body  # long port lists are shortened


def test_webhook_posts_json() -> None:
    captured: dict[str, Any] = {}

    class Response:
        def __enter__(self) -> Response:
            return self

        def __exit__(self, *exc: object) -> None:
            pass

    def opener(request: Any, timeout: float) -> Response:
        captured["request"], captured["timeout"] = request, timeout
        return Response()

    WebhookSink(WebhookSettings("https://hooks.example.org/x", timeout=3), opener).send(ALERT)
    request = captured["request"]
    assert request.full_url == "https://hooks.example.org/x"
    assert request.get_method() == "POST"
    assert request.get_header("Content-type") == "application/json"
    assert captured["timeout"] == 3
    payload = json.loads(request.data)
    assert payload["source_ip"] == "203.0.113.7"
    assert payload["port_count"] == 60
    assert payload["text"].startswith("Possible port scan from 203.0.113.7")


class BrokenSink:
    name = "broken"

    def send(self, alert: Alert) -> None:
        raise ConnectionError("mail server down")


class RecordingSink:
    name = "recording"

    def __init__(self) -> None:
        self.received: list[Alert] = []

    def send(self, alert: Alert) -> None:
        self.received.append(alert)


def test_failing_sink_does_not_block_others(caplog: pytest.LogCaptureFixture) -> None:
    recorder = RecordingSink()
    dispatcher = AlertDispatcher([BrokenSink(), recorder])
    futures = dispatcher.dispatch(ALERT)
    dispatcher.close()

    assert [f.result() for f in futures] == [False, True]
    assert recorder.received == [ALERT]
    assert "Alert delivery via broken failed: mail server down" in caplog.text


def test_log_sink_writes_warning(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        LogSink().send(ALERT)
    assert "ALERT Possible port scan from 203.0.113.7" in caplog.text
