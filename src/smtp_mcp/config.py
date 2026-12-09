"""Validated environment configuration."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from email.utils import parseaddr

ADDR_RE = re.compile(
    r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+\Z"
)


def bare_address(value: str) -> bool:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or any(c.isspace() for c in value)
        or "," in value
    ):
        return False
    name, parsed = parseaddr(value)
    return not name and parsed == value and ADDR_RE.fullmatch(value) is not None


@dataclass(frozen=True)
class Settings:
    smtp_host: str
    smtp_port: int
    smtp_timeout: float
    smtp_username: str
    smtp_password: str
    smtp_from: str
    smtp_from_name: str
    smtp_starttls: bool
    allowlist: tuple[str, ...]
    max_recipients: int
    host: str
    port: int
    log_level: str


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    env = os.environ if env is None else env

    def required(key: str) -> str:
        value = env.get(key, "").strip()
        if not value:
            raise ValueError(f"{key} is required and must be non-empty.")
        return value

    def integer(key: str, default: int) -> int:
        try:
            value = int(env.get(key, str(default)))
        except ValueError:
            raise ValueError(f"{key} must be an integer.") from None
        if value <= 0:
            raise ValueError(f"{key} must be positive.")
        return value

    raw = env.get("RECIPIENT_ALLOWLIST")
    if raw is None:
        raise ValueError("RECIPIENT_ALLOWLIST is required (JSON array of strings).")
    try:
        entries = json.loads(raw)
    except json.JSONDecodeError:
        raise ValueError("RECIPIENT_ALLOWLIST must be a JSON array of strings.") from None
    if not isinstance(entries, list) or not all(isinstance(item, str) for item in entries):
        raise ValueError("RECIPIENT_ALLOWLIST must be a JSON array of strings.")
    if not entries:
        raise ValueError("RECIPIENT_ALLOWLIST must not be empty.")
    for entry in entries:
        if entry.startswith("re:"):
            try:
                re.compile(entry[3:], re.IGNORECASE)
            except re.error:
                raise ValueError("RECIPIENT_ALLOWLIST contains an invalid regex entry.") from None
        elif not bare_address(entry):
            raise ValueError("RECIPIENT_ALLOWLIST exact entries must be bare email addresses.")
    sender = required("SMTP_FROM")
    if not bare_address(sender):
        raise ValueError("SMTP_FROM must be a bare valid email address.")
    tls = env.get("SMTP_STARTTLS", "true").lower()
    if tls not in {"true", "false"}:
        raise ValueError("SMTP_STARTTLS must be true or false.")
    try:
        timeout = float(env.get("SMTP_TIMEOUT", "30"))
    except ValueError:
        raise ValueError("SMTP_TIMEOUT must be a number.") from None
    if timeout <= 0:
        raise ValueError("SMTP_TIMEOUT must be positive.")
    return Settings(
        env.get("SMTP_HOST", "smtp.migadu.com"),
        integer("SMTP_PORT", 587),
        timeout,
        required("SMTP_USERNAME"),
        required("SMTP_PASSWORD"),
        sender,
        env.get("SMTP_FROM_NAME", ""),
        tls == "true",
        tuple(entries),
        integer("MAX_RECIPIENTS", 10),
        env.get("HOST", "0.0.0.0"),
        integer("PORT", 8080),
        env.get("LOG_LEVEL", "INFO"),
    )
