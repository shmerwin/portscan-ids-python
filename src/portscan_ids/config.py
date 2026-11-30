"""IDS configuration from environment variables (optionally loaded from a ``.env`` file).

All variables use the ``PSIDS_`` prefix; see ``.env.example`` for a documented template.
Credentials are only ever read from the environment and never written to logs.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Literal, cast
from urllib.parse import urlparse

PREFIX = "PSIDS_"
SmtpSecurity = Literal["starttls", "ssl", "none"]


class ConfigError(ValueError):
    """Raised for missing or invalid configuration values."""


@dataclass(frozen=True)
class DetectionSettings:
    window_seconds: float = 10.0
    port_threshold: int = 10
    cooldown_seconds: float = 300.0

    def __post_init__(self) -> None:
        if self.window_seconds <= 0:
            raise ConfigError("window must be greater than 0 seconds")
        if self.port_threshold < 2:
            raise ConfigError("port threshold must be at least 2")
        if self.cooldown_seconds < 0:
            raise ConfigError("cooldown must not be negative")


@dataclass(frozen=True)
class CaptureSettings:
    interface: str | None = None  # None = scapy's default interface
    bpf_filter: str = "tcp"
    promiscuous: bool = False


@dataclass(frozen=True)
class SmtpSettings:
    host: str
    sender: str
    recipients: tuple[str, ...]
    port: int = 587
    username: str | None = None
    password: str | None = field(default=None, repr=False)  # keep it out of repr()/logs
    security: SmtpSecurity = "starttls"
    timeout: float = 10.0


@dataclass(frozen=True)
class WebhookSettings:
    url: str
    timeout: float = 10.0

    def __post_init__(self) -> None:
        parsed = urlparse(self.url)
        # urllib would also accept file:// or ftp:// URLs, so restrict the scheme explicitly
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ConfigError("webhook URL must be an http:// or https:// URL")


@dataclass(frozen=True)
class MonitorSettings:
    detection: DetectionSettings = field(default_factory=DetectionSettings)
    capture: CaptureSettings = field(default_factory=CaptureSettings)
    smtp: SmtpSettings | None = None
    webhook: WebhookSettings | None = None


class _Env:
    """Typed accessors for prefixed environment variables."""

    def __init__(self, env: Mapping[str, str]) -> None:
        self._env = env

    def get_str(self, name: str) -> str | None:
        value = self._env.get(PREFIX + name, "").strip()
        return value or None

    def get_int(self, name: str, default: int) -> int:
        raw = self.get_str(name)
        if raw is None:
            return default
        try:
            return int(raw)
        except ValueError:
            raise ConfigError(f"{PREFIX}{name} must be an integer, got {raw!r}") from None

    def get_float(self, name: str, default: float) -> float:
        raw = self.get_str(name)
        if raw is None:
            return default
        try:
            return float(raw)
        except ValueError:
            raise ConfigError(f"{PREFIX}{name} must be a number, got {raw!r}") from None

    def get_bool(self, name: str, default: bool) -> bool:
        raw = self.get_str(name)
        if raw is None:
            return default
        if raw.lower() in {"1", "true", "yes", "on"}:
            return True
        if raw.lower() in {"0", "false", "no", "off"}:
            return False
        raise ConfigError(f"{PREFIX}{name} must be true or false, got {raw!r}")


def _load_smtp(env: _Env) -> SmtpSettings | None:
    host = env.get_str("SMTP_HOST")
    if host is None:
        return None  # e-mail alerts disabled
    sender = env.get_str("SMTP_SENDER")
    recipients = tuple(
        r.strip() for r in (env.get_str("SMTP_RECIPIENTS") or "").split(",") if r.strip()
    )
    if not sender or not recipients:
        raise ConfigError(
            f"{PREFIX}SMTP_SENDER and {PREFIX}SMTP_RECIPIENTS are required when "
            f"{PREFIX}SMTP_HOST is set"
        )
    security = (env.get_str("SMTP_SECURITY") or "starttls").lower()
    if security not in {"starttls", "ssl", "none"}:
        raise ConfigError(f"{PREFIX}SMTP_SECURITY must be starttls, ssl or none")
    return SmtpSettings(
        host=host,
        sender=sender,
        recipients=recipients,
        port=env.get_int("SMTP_PORT", 465 if security == "ssl" else 587),
        username=env.get_str("SMTP_USERNAME"),
        password=env.get_str("SMTP_PASSWORD"),
        security=cast(SmtpSecurity, security),
        timeout=env.get_float("SMTP_TIMEOUT", 10.0),
    )


def _load_webhook(env: _Env) -> WebhookSettings | None:
    url = env.get_str("WEBHOOK_URL")
    if url is None:
        return None
    return WebhookSettings(url=url, timeout=env.get_float("WEBHOOK_TIMEOUT", 10.0))


def load_settings(env: Mapping[str, str]) -> MonitorSettings:
    """Build the monitor configuration from a mapping such as ``os.environ``."""
    e = _Env(env)
    defaults = DetectionSettings()
    return MonitorSettings(
        detection=DetectionSettings(
            window_seconds=e.get_float("WINDOW_SECONDS", defaults.window_seconds),
            port_threshold=e.get_int("PORT_THRESHOLD", defaults.port_threshold),
            cooldown_seconds=e.get_float("COOLDOWN_SECONDS", defaults.cooldown_seconds),
        ),
        capture=CaptureSettings(
            interface=e.get_str("INTERFACE"),
            bpf_filter=e.get_str("BPF_FILTER") or "tcp",
            promiscuous=e.get_bool("PROMISCUOUS", False),
        ),
        smtp=_load_smtp(e),
        webhook=_load_webhook(e),
    )
