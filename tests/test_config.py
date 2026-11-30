import pytest

from portscan_ids.config import (
    ConfigError,
    DetectionSettings,
    WebhookSettings,
    load_settings,
)


def test_defaults_without_environment() -> None:
    settings = load_settings({})
    assert settings.detection == DetectionSettings(10.0, 10, 300.0)
    assert settings.capture.interface is None
    assert settings.capture.promiscuous is False
    assert settings.smtp is None
    assert settings.webhook is None


def test_values_from_environment() -> None:
    settings = load_settings(
        {
            "PSIDS_WINDOW_SECONDS": "2.5",
            "PSIDS_PORT_THRESHOLD": "20",
            "PSIDS_INTERFACE": "eth0",
            "PSIDS_PROMISCUOUS": "yes",
            "PSIDS_SMTP_HOST": "smtp.example.org",
            "PSIDS_SMTP_SENDER": "ids@example.org",
            "PSIDS_SMTP_RECIPIENTS": "a@example.org, b@example.org,",
            "PSIDS_SMTP_PASSWORD": "secret",
            "PSIDS_WEBHOOK_URL": "https://hooks.example.org/abc",
        }
    )
    assert settings.detection.window_seconds == 2.5
    assert settings.detection.port_threshold == 20
    assert settings.capture.interface == "eth0"
    assert settings.capture.promiscuous is True
    assert settings.smtp is not None
    assert settings.smtp.recipients == ("a@example.org", "b@example.org")
    assert settings.smtp.port == 587
    assert settings.webhook == WebhookSettings("https://hooks.example.org/abc")


def test_password_is_not_in_repr() -> None:
    settings = load_settings(
        {
            "PSIDS_SMTP_HOST": "smtp.example.org",
            "PSIDS_SMTP_SENDER": "ids@example.org",
            "PSIDS_SMTP_RECIPIENTS": "a@example.org",
            "PSIDS_SMTP_PASSWORD": "super-secret",
        }
    )
    assert "super-secret" not in repr(settings)


def test_ssl_uses_port_465_by_default() -> None:
    settings = load_settings(
        {
            "PSIDS_SMTP_HOST": "smtp.example.org",
            "PSIDS_SMTP_SENDER": "ids@example.org",
            "PSIDS_SMTP_RECIPIENTS": "a@example.org",
            "PSIDS_SMTP_SECURITY": "SSL",
        }
    )
    assert settings.smtp is not None
    assert (settings.smtp.security, settings.smtp.port) == ("ssl", 465)


@pytest.mark.parametrize(
    "env",
    [
        {"PSIDS_PORT_THRESHOLD": "many"},
        {"PSIDS_PORT_THRESHOLD": "1"},
        {"PSIDS_WINDOW_SECONDS": "0"},
        {"PSIDS_PROMISCUOUS": "maybe"},
        {"PSIDS_SMTP_HOST": "smtp.example.org"},  # sender / recipients missing
        {
            "PSIDS_SMTP_HOST": "smtp.example.org",
            "PSIDS_SMTP_SENDER": "ids@example.org",
            "PSIDS_SMTP_RECIPIENTS": "a@example.org",
            "PSIDS_SMTP_SECURITY": "tls13",
        },
        {"PSIDS_WEBHOOK_URL": "file:///etc/passwd"},
        {"PSIDS_WEBHOOK_URL": "not a url"},
    ],
)
def test_invalid_configuration(env: dict[str, str]) -> None:
    with pytest.raises(ConfigError):
        load_settings(env)
