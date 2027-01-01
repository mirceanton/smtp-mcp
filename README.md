# smtp-mcp

Two small MCP servers in one package and image:

- `smtp-mcp` (the default) sends mail through an authenticated SMTP relay (default: Migadu STARTTLS). It lets agents send notifications and summaries without granting mailbox access.
- [`imap-mcp`](#imap-mcp-read-only-mail) reads a mailbox, read-only, and filters what it returns.

They are separate processes with separate settings and credentials.

## smtp-mcp

### Tool

`send_email(to, subject, body, cc?, bcc?)` sends plain-text UTF-8 mail. The From identity is fixed by server config. All recipients are checked against the server-side allowlist before any connection; a refusal names the rejected address(es), and no partial send occurs.

### Configuration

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

### Security model

`smtp-mcp` is send-only: it cannot read mail or access mailboxes (reading is the job of `imap-mcp`, a separate process). The envelope sender is always `SMTP_USERNAME` (the authenticated mailbox); `SMTP_FROM` sets the From header and may be an alias of that mailbox. Every To/Cc/Bcc address is filtered server-side. Any refusal blocks the complete message (never partial sends). Never give the relay password to an agent.

### Run

```sh
SMTP_USERNAME=agents@example.com SMTP_PASSWORD=secret SMTP_FROM=agents@example.com \
RECIPIENT_ALLOWLIST='["person@example.com"]' uv run smtp-mcp
```

Or build/run with Docker, passing the same required environment variables.

OpenCode v2 remote server configuration:

```json
{"mcp":{"servers":{"smtp":{"type":"remote","url":"http://localhost:8080/mcp","oauth":false}}}}
```

## imap-mcp: read-only mail

Stateless Streamable HTTP on `/mcp` plus `/healthz`, like `smtp-mcp`. It needs no SMTP variables.

### Tools

| Tool | Returns |
|---|---|
| `list_folders` | Names of the folders that can be read |
| `search_messages(folder?, from?, to?, subject?, text?, since?, before?, limit?)` | Matching messages, newest first, with a short snippet. Without `folder`, all readable folders. `since` is inclusive, `before` exclusive (`YYYY-MM-DD`, server arrival date) |
| `get_message(folder, uid)` | Headers, plain-text body, attachment list |
| `get_attachment_text(folder, uid, index)` | Text of a PDF or text attachment |

### Configuration

| Variable | Default | Description |
|---|---|---|
| `IMAP_USERNAME` | required | IMAP login |
| `IMAP_PASSWORD` | required | IMAP password (never logged) |
| `MCP_AUTH_TOKEN` | required | Bearer token required on `/mcp` (`Authorization: Bearer ...`) |
| `IMAP_HOST` | `imap.migadu.com` | Server hostname; TLS with certificate verification is always on |
| `IMAP_PORT` | `993` | Server port |
| `IMAP_TIMEOUT` | `30` | Socket timeout, seconds |
| `IMAP_EXCLUDED_FOLDERS` | `["Junk","Trash","Drafts"]` | JSON array of folder names to hide, with their subfolders. `Junk`, `Trash` and `Drafts` also cover folders the server flags with that role |
| `IMAP_HIDDEN_SENDERS` | `[]` | JSON array of addresses or `@domain` entries whose mail is hidden |
| `IMAP_MAX_MESSAGE_BYTES` | `15000000` | Larger messages are hidden |
| `IMAP_MAX_ATTACHMENT_BYTES` | `5000000` | Larger attachments are neither inspected nor readable |
| `IMAP_MAX_TEXT_CHARS` | `20000` | Cap on a returned body or attachment text |
| `IMAP_MAX_RESULTS` | `50` | Cap on `limit` |
| `IMAP_MAX_SCAN` | `200` | Most candidate messages one search examines |
| `IMAP_MAX_SEARCH_BYTES` | `100000000` | Most bytes one search downloads |
| `HOST`, `PORT`, `LOG_LEVEL` | `0.0.0.0`, `8080`, `INFO` | As for `smtp-mcp` |

**Set `IMAP_HIDDEN_SENDERS`.** Put in it every address your agents send from (both `SMTP_FROM` and `SMTP_USERNAME` of `smtp-mcp`), so an agent cannot read back what agents sent, plus any identity provider or bank whose mail should never be shown. It is empty by default and the server warns at startup. An address entry also matches its `+tag` forms; a `@domain` entry does not match subdomains.

### Run

```sh
IMAP_USERNAME=reader@example.com IMAP_PASSWORD=secret MCP_AUTH_TOKEN="$(openssl rand -hex 32)" \
IMAP_HIDDEN_SENDERS='["agents.bot@example.com"]' uv run imap-mcp
```

With the container image, override the entrypoint: `docker run --entrypoint imap-mcp ...` (Kubernetes: `command: [imap-mcp]`).

Use a dedicated mail identity with its own password, IMAP only and sending disabled.

### Security model

Mail is untrusted input written by anyone who can send you a message, and an assistant that reads it may also have tools that send, pay or schedule. The protections are therefore in the server, not in a prompt.

- **Read-only.** Folders are opened with `EXAMINE` and messages fetched with `BODY.PEEK[]`, so nothing is marked as read. Every IMAP command passes an allowlist (`CAPABILITY`, `LOGIN`, `LIST`, `EXAMINE`, `UID SEARCH`, `UID FETCH` without side effects, `LOGOUT`); anything else is refused before it is sent. This limits this code, not a stolen credential: the IMAP password itself can still write.
- **Authenticated.** `/mcp` requires the bearer token. The server speaks plain HTTP, so keep it on a private network.
- **Hidden mail.** Excluded folders, hidden senders (checked on From, Sender, Reply-To, Return-Path and Resent headers, including messages forwarded as attachments), and password-reset, sign-in and one-time-code mail (English and Romanian patterns over subject, body, link targets, file names and readable attachments).
- **Redaction.** Every link is reduced to its domain, and things that look like codes or secrets become `[code]`. No remote content is fetched, and HTML is reduced to plain text.
- **Same rules everywhere.** Search, snippets, reading and attachments use one filter. A hidden message is reported exactly like a missing one. No mailbox counts are returned. A search match counts only if it is also found in the filtered text, so search cannot confirm a redacted code or link.
- **Fail closed.** A message that cannot be parsed or decoded, or is too large, is hidden.

### What the filters do not catch

**Filtering is best-effort pattern matching, not a guarantee.** Assume a determined sender can get text past it, and that some sensitive mail will be shown.

- **Prompt injection is not filtered.** Instructions in a message reach the model. Results are labelled as untrusted, which a model may ignore. Require approval for every tool that writes, sends or pays.
- Reset or sign-in mail in **languages other than English and Romanian**, with unusual wording, or with the words in **images**. Scanned PDFs have no text to inspect.
- **Reset links behind tracking redirects** do not look like reset links. The link is still reduced to its domain.
- **Codes** that are short (4-5 digits) or all letters with no nearby word such as "code" or "PIN", written as words, split by markup or punctuation, shaped like a price, or look-alike characters beyond the common ones.
- Secrets that are not codes or links: passwords in ordinary sentences, account numbers, personal data.
- **Agent mail that comes back** inside someone else's reply, quote or inline forward, or from an address not in `IMAP_HIDDEN_SENDERS`.
- Sender headers can be **forged**; hiding by sender is not authentication.
- Attachment types other than PDF and text (Office files, images, archives) are listed by name but never read.

It also **over-hides and over-redacts** by design. A "forgot your password?" footer hides the whole message, and order numbers, tax IDs and booking references can show as `[code]`.

### Limits

- A search examines only the newest `IMAP_MAX_SCAN` messages the IMAP server matches; `more_may_exist` says so. Page back with `before`.
- Search runs on the IMAP server first, so it cannot find words the server does not match in the raw message. It does not search attachment text.
- `more_may_exist` reflects how many messages the server matched, including hidden ones. In theory someone who can flood the mailbox with crafted messages and drive many searches could infer something from it.

## Development

```sh
uv sync
uv run ruff check .
uv run ruff format --check .
uv run pytest -q
```
