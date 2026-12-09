"""Email validation, allowlisting, and SMTP delivery."""

from __future__ import annotations

import contextlib
import re
import smtplib
import ssl
from collections.abc import Callable
from datetime import UTC, datetime
from email.message import EmailMessage
from email.utils import formataddr, make_msgid
from typing import Any

from mcp.server.mcpserver.exceptions import ToolError

from .config import Settings, bare_address


def send_email(
    settings: Settings,
    to: list[str],
    subject: str,
    body: str,
    cc: list[str] | None = None,
    bcc: list[str] | None = None,
    smtp_factory: Callable[..., Any] = smtplib.SMTP,
) -> dict[str, Any]:
    cc, bcc = cc or [], bcc or []
    if not to:
        raise ToolError("to must contain at least one recipient.")
    if not subject or len(subject) > 500:
        raise ToolError("subject must be non-empty and at most 500 characters.")
    if "\r" in subject or "\n" in subject:
        raise ToolError("subject must not contain line breaks.")
    if len(body) > 100000:
        raise ToolError("body must be at most 100000 characters.")
    all_addresses = to + cc + bcc
    for address in all_addresses:
        if not bare_address(address):
            raise ToolError(f"Invalid bare email address: {address!r}.")
    seen: set[str] = set()
    for address in all_addresses:
        key = address.casefold()
        if key in seen:
            raise ToolError(f"Duplicate recipient address: {address}.")
        seen.add(key)
    if len(all_addresses) > settings.max_recipients:
        raise ToolError(f"Recipient count exceeds MAX_RECIPIENTS ({settings.max_recipients}).")
    refused = [
        a
        for a in all_addresses
        if not any(
            (
                re.fullmatch(entry[3:], a, re.IGNORECASE)
                if entry.startswith("re:")
                else entry.casefold() == a.casefold()
            )
            for entry in settings.allowlist
        )
    ]
    if refused:
        raise ToolError("Recipient allowlist refused: " + ", ".join(refused))

    message = EmailMessage()
    message["From"] = (
        formataddr((settings.smtp_from_name, settings.smtp_from))
        if settings.smtp_from_name
        else settings.smtp_from
    )
    message["To"] = ", ".join(to)
    if cc:
        message["Cc"] = ", ".join(cc)
    message["Subject"] = subject
    message["Date"] = datetime.now(UTC).strftime("%a, %d %b %Y %H:%M:%S +0000")
    message["Message-ID"] = make_msgid()
    message.set_content(body, charset="utf-8")
    client = None
    try:
        client = smtp_factory(settings.smtp_host, settings.smtp_port, timeout=settings.smtp_timeout)
        if settings.smtp_starttls:
            client.ehlo()
            client.starttls(context=ssl.create_default_context())
            client.ehlo()
        client.login(settings.smtp_username, settings.smtp_password)
        # Relays like Migadu require MAIL FROM to match the authenticated user;
        # the From header may still use an alias.
        client.send_message(message, from_addr=settings.smtp_username, to_addrs=all_addresses)
        with contextlib.suppress(Exception):
            client.quit()
    except (smtplib.SMTPException, OSError) as exc:
        if client is not None:
            with contextlib.suppress(Exception):
                client.close()
        reply = getattr(exc, "smtp_code", None)
        raise ToolError(
            f"SMTP delivery failed ({type(exc).__name__}{f', reply {reply}' if reply else ''})."
        ) from None
    return {
        "message_id": message["Message-ID"],
        "sent_at": datetime.now(UTC).isoformat(),
        "subject": subject,
        "recipients": {"to": to, "cc": cc, "bcc": bcc},
    }
