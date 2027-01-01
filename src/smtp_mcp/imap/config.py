"""Environment configuration for imap-mcp. Independent of the SMTP settings."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, field

from ..config import bare_address

DEFAULT_EXCLUDED = ("Junk", "Trash", "Drafts")


@dataclass(frozen=True)
class Settings:
    imap_username: str
    imap_password: str = field(repr=False)
    auth_token: str = field(repr=False)
    imap_host: str = "imap.migadu.com"
    imap_port: int = 993
    imap_timeout: float = 30.0
    excluded_folders: tuple[str, ...] = DEFAULT_EXCLUDED
    hidden_senders: tuple[str, ...] = ()
    max_message_bytes: int = 15_000_000
    max_attachment_bytes: int = 5_000_000
    max_text_chars: int = 20_000
    max_results: int = 50
    max_scan: int = 200
    max_search_bytes: int = 100_000_000
    host: str = "0.0.0.0"
    port: int = 8080
    log_level: str = "INFO"


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    env = os.environ if env is None else env

    def required(key: str) -> str:
        value = env.get(key, "").strip()
        if not value:
            raise ValueError(f"{key} is required and must be non-empty.")
        return value

    def number(key: str, default, cast=int):
        try:
            value = cast(env.get(key, str(default)))
        except ValueError:
            raise ValueError(f"{key} must be a number.") from None
        if not value > 0:
            raise ValueError(f"{key} must be positive.")
        return value

    def string_list(key: str, default: tuple[str, ...]) -> tuple[str, ...]:
        raw = env.get(key)
        if raw is None:
            return default
        try:
            entries = json.loads(raw)
        except json.JSONDecodeError:
            raise ValueError(f"{key} must be a JSON array of strings.") from None
        if not isinstance(entries, list) or not all(isinstance(e, str) and e.strip() for e in entries):
            raise ValueError(f"{key} must be a JSON array of non-empty strings.")
        return tuple(e.strip() for e in entries)

    hidden = string_list("IMAP_HIDDEN_SENDERS", ())
    for entry in hidden:
        address = "x" + entry if entry.startswith("@") else entry
        if not bare_address(address):
            raise ValueError("IMAP_HIDDEN_SENDERS entries must be a bare address or @domain.")

    return Settings(
        imap_username=required("IMAP_USERNAME"),
        imap_password=required("IMAP_PASSWORD"),
        auth_token=required("MCP_AUTH_TOKEN"),
        imap_host=env.get("IMAP_HOST", "imap.migadu.com"),
        imap_port=number("IMAP_PORT", 993),
        imap_timeout=number("IMAP_TIMEOUT", 30, float),
        excluded_folders=string_list("IMAP_EXCLUDED_FOLDERS", DEFAULT_EXCLUDED),
        hidden_senders=tuple(e.casefold() for e in hidden),
        max_message_bytes=number("IMAP_MAX_MESSAGE_BYTES", 15_000_000),
        max_attachment_bytes=number("IMAP_MAX_ATTACHMENT_BYTES", 5_000_000),
        max_text_chars=number("IMAP_MAX_TEXT_CHARS", 20_000),
        max_results=number("IMAP_MAX_RESULTS", 50),
        max_scan=number("IMAP_MAX_SCAN", 200),
        max_search_bytes=number("IMAP_MAX_SEARCH_BYTES", 100_000_000),
        host=env.get("HOST", "0.0.0.0"),
        port=number("PORT", 8080),
        log_level=env.get("LOG_LEVEL", "INFO"),
    )
