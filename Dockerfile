# syntax=docker/dockerfile:1
FROM python:3.15-slim-bookworm AS builder
COPY --from=ghcr.io/astral-sh/uv:0.14.0 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PYTHON=/usr/local/bin/python3
WORKDIR /app
COPY pyproject.toml uv.lock ./
COPY README.md ./
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv uv sync --locked --no-dev --no-editable
FROM python:3.15-slim-bookworm AS runtime
LABEL org.opencontainers.image.title="smtp-mcp" org.opencontainers.image.description="Send-only SMTP and read-only IMAP MCP servers" org.opencontainers.image.source="https://github.com/mirceanton/smtp-mcp"
ENV PATH="/app/.venv/bin:$PATH" PYTHONUNBUFFERED=1
WORKDIR /app
COPY --from=builder --chown=1000:1000 /app/.venv /app/.venv
USER 1000:1000
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.getenv(\"PORT\", \"8080\")}/healthz', timeout=2).read()"
ENTRYPOINT ["smtp-mcp"]
