# smtp-mcp

A small send-only MCP server for authenticated SMTP relays (default: Migadu STARTTLS). It lets agents send notifications and summaries without granting mailbox access.

## Tool

`send_email(to, subject, body, cc?, bcc?)` sends plain-text UTF-8 mail. The From identity is fixed by server config. All recipients are checked against the server-side allowlist before any connection; a refusal names the rejected address(es), and no partial send occurs.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `SMTP_HOST` | `smtp.migadu.com` | Relay hostname |
| `SMTP_PORT` | `587` | Relay port |
| `SMTP_TIMEOUT` | `30` | Connection timeout, seconds |
| `SMTP_USERNAME` | required | SMTP login |
| `SMTP_PASSWORD` | required | SMTP password (never logged) |
| `SMTP_FROM` | required | Fixed bare From address |
| `SMTP_FROM_NAME` | empty | Optional display name |
| `SMTP_STARTTLS` | `true` | Upgrade connection using STARTTLS |
| `RECIPIENT_ALLOWLIST` | required | JSON array of exact addresses and/or `re:` regexes |
| `MAX_RECIPIENTS` | `10` | Maximum total To/Cc/Bcc |
| `HOST` | `0.0.0.0` | HTTP bind host |
| `PORT` | `8080` | HTTP port |
| `LOG_LEVEL` | `INFO` | Logging level |

Allowlist entries match case-insensitively. Regexes use full-address matching, e.g. `RECIPIENT_ALLOWLIST='["mircea@mirceanton.com","re:.*@mirceanton\\.com"]'`. JSON encoding avoids comma parsing ambiguities. Empty allowlists and malformed entries fail startup.

## Security model

This server is send-only: it cannot read mail or access mailboxes. The envelope sender is always `SMTP_USERNAME` (the authenticated mailbox); `SMTP_FROM` sets the From header and may be an alias of that mailbox. Every To/Cc/Bcc address is filtered server-side. Any refusal blocks the complete message (never partial sends). Never give the relay password to an agent.

## Run

```sh
SMTP_USERNAME=agents@example.com SMTP_PASSWORD=secret SMTP_FROM=agents@example.com \
RECIPIENT_ALLOWLIST='["person@example.com"]' uv run smtp-mcp
```

Or build/run with Docker, passing the same required environment variables.

OpenCode v2 remote server configuration:

```json
{"mcp":{"servers":{"smtp":{"type":"remote","url":"http://localhost:8080/mcp","oauth":false}}}}
```

## Development

```sh
uv sync
uv run ruff check .
uv run ruff format --check .
uv run pytest -q
```
