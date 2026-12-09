"""MCP server entrypoint."""

from __future__ import annotations

import logging
import os
import smtplib
from collections.abc import Callable
from typing import Any

import starlette.requests
import starlette.responses
import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp_types import ToolAnnotations

from .config import Settings, load_settings
from .logic import send_email as deliver

INSTRUCTIONS = (
    "Send-only email. Recipients are restricted by a server-side allowlist; From is fixed. "
    "On refusal, report the refused addresses to the user."
)


def create_server(settings: Settings, smtp_factory: Callable[..., Any] = smtplib.SMTP) -> MCPServer:
    server = MCPServer(name="smtp", instructions=INSTRUCTIONS)

    @server.tool(
        name="send_email",
        title="Send email",
        description=(
            "Send a plain-text email through the configured SMTP relay. Every to/cc/bcc address must be "
            "on the server-side recipient allowlist. From is fixed by server configuration and cannot be "
            "chosen or spoofed by the caller. If refused, tell the user exactly which addresses were "
            "refused; "
            "do not retry with address variations. This is an irreversible external side effect."
        ),
        annotations=ToolAnnotations(
            read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=True
        ),
        structured_output=True,
    )
    def send_email(
        to: list[str], subject: str, body: str, cc: list[str] | None = None, bcc: list[str] | None = None
    ) -> dict[str, Any]:
        """Send plain-text mail to approved recipients only.

        From is fixed; report refused addresses to the user.
        """
        return deliver(settings, to, subject, body, cc, bcc, smtp_factory)

    @server.custom_route("/healthz", methods=["GET"])
    async def healthz(request: starlette.requests.Request) -> starlette.responses.Response:
        return starlette.responses.JSONResponse({"status": "ok"})

    return server


def create_app(settings: Settings, smtp_factory: Callable[..., Any] = smtplib.SMTP) -> Any:
    return create_server(settings, smtp_factory).streamable_http_app(
        streamable_http_path="/mcp", stateless_http=True, json_response=True, host=settings.host
    )


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    settings = load_settings()
    logging.getLogger(__name__).info(
        "Starting smtp MCP server host=%s port=%d smtp_host=%s",
        settings.host,
        settings.port,
        settings.smtp_host,
    )
    uvicorn.run(create_app(settings), host=settings.host, port=settings.port)
