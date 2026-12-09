import json
import smtplib

import pytest
from mcp.server.mcpserver.exceptions import ToolError
from starlette.testclient import TestClient

from smtp_mcp.config import load_settings
from smtp_mcp.logic import send_email
from smtp_mcp.server import create_app

ENV = {
    "SMTP_USERNAME": "bot@example.com",
    "SMTP_PASSWORD": "s3cret",
    "SMTP_FROM": "agents@example.com",
    "RECIPIENT_ALLOWLIST": json.dumps(["allowed@example.com", r"re:.*@mirceanton\.com"]),
}


class FakeSMTP:
    def __init__(self, *args, **kwargs):
        self.calls = []
        self.message = None

    def ehlo(self):
        self.calls.append(("ehlo",))

    def starttls(self, **kwargs):
        self.calls.append(("starttls", kwargs))

    def login(self, *args):
        self.calls.append(("login", args))
        if getattr(self, "auth_failure", False):
            raise smtplib.SMTPAuthenticationError(535, b"bad credentials")

    def send_message(self, msg, **kwargs):
        self.calls.append(("send", kwargs))
        self.message = msg

    def quit(self):
        self.calls.append(("quit",))

    def close(self):
        pass


def settings(**updates):
    env = ENV | updates
    return load_settings(env)


def test_send_envelope_headers_and_utf8():
    fake = FakeSMTP()
    result = send_email(
        settings(SMTP_FROM_NAME="Trusted Sender"),
        ["allowed@example.com"],
        "héllo",
        "café",
        ["other@mirceanton.com"],
        ["blind@mirceanton.com"],
        lambda *a, **k: fake,
    )
    assert result["subject"] == "héllo"
    assert fake.calls[-2][0] == "send"
    assert fake.calls[-2][1]["to_addrs"] == [
        "allowed@example.com",
        "other@mirceanton.com",
        "blind@mirceanton.com",
    ]
    assert fake.calls[-2][1]["from_addr"] == "bot@example.com"
    assert "blind@mirceanton.com" not in str(fake.message)
    assert fake.message["From"] == "Trusted Sender <agents@example.com>"
    assert fake.message["To"] == "allowed@example.com"
    assert fake.message["Cc"] == "other@mirceanton.com"
    assert str(fake.message["Subject"]) == "héllo"
    assert fake.message.get_content().strip() == "café"


def test_subject_line_break_rejected_before_connection():
    with pytest.raises(ToolError, match="subject must not contain line breaks"):
        send_email(
            settings(),
            ["allowed@example.com"],
            "hi\r\nBcc: evil@x.com",
            "body",
            smtp_factory=lambda *a, **k: pytest.fail("connected"),
        )


def test_quit_failure_after_send_is_still_success():
    class QuitFailure(FakeSMTP):
        def quit(self):
            self.calls.append(("quit",))
            raise smtplib.SMTPServerDisconnected("connection closed after delivery")

    fake = QuitFailure()
    result = send_email(
        settings(),
        ["allowed@example.com"],
        "subject",
        "body",
        smtp_factory=lambda *a, **k: fake,
    )
    assert result["subject"] == "subject"
    assert any(call[0] == "send" for call in fake.calls)


def test_allowlist_exact_regex_fullmatch_and_atomic_refusal():
    fake = FakeSMTP()
    send_email(
        settings(), ["ALLOWED@example.com", "a@mirceanton.com"], "x", "y", smtp_factory=lambda *a, **k: fake
    )
    assert any(c[0] == "send" for c in fake.calls)
    fake.calls.clear()
    with pytest.raises(ToolError, match="evil@notmirceanton.com"):
        send_email(
            settings(),
            ["allowed@example.com"],
            "x",
            "y",
            bcc=["evil@notmirceanton.com"],
            smtp_factory=lambda *a, **k: fake,
        )
    assert not any(c[0] == "send" for c in fake.calls)


@pytest.mark.parametrize(
    "address", ["Name <a@b.com>", "a@b.com, c@d.com", "not-an-address", "", "bad address@example.com"]
)
def test_rejects_non_bare_addresses(address):
    with pytest.raises(ToolError):
        send_email(settings(), [address], "x", "y", smtp_factory=lambda *a, **k: pytest.fail("connected"))


def test_limits_before_connection():
    for args in [
        ([], "x", "y"),
        (["allowed@example.com"], "x" * 501, "y"),
        (["allowed@example.com"], "x", "y" * 100001),
        (["allowed@example.com", "allowed2@example.com"], "x", "y"),
    ]:
        with pytest.raises(ToolError):
            send_email(
                settings(MAX_RECIPIENTS="1"), *args, smtp_factory=lambda *a, **k: pytest.fail("connected")
            )


def test_auth_error_sanitized():
    class BadAuth(FakeSMTP):
        auth_failure = True

    with pytest.raises(ToolError) as error:
        send_email(settings(), ["allowed@example.com"], "x", "y", smtp_factory=lambda *a, **k: BadAuth())
    assert "s3cret" not in str(error.value)


@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"RECIPIENT_ALLOWLIST": "oops"},
        {"RECIPIENT_ALLOWLIST": "[]"},
        {"RECIPIENT_ALLOWLIST": '["re:["]'},
        {"RECIPIENT_ALLOWLIST": '["Name <a@example.com>"]'},
        {"SMTP_FROM": ""},
    ],
)
def test_config_errors(changes):
    env = ENV | changes
    if not changes:
        env.pop("RECIPIENT_ALLOWLIST")
    with pytest.raises(ValueError):
        load_settings(env)


def test_http_health_success_and_refusal():
    fake = FakeSMTP()
    base = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "send_email",
            "arguments": {"to": ["allowed@example.com"], "subject": "ok", "body": "hi"},
        },
    }
    with TestClient(create_app(settings(), lambda *a, **k: fake)) as client:
        assert client.get("/healthz").json() == {"status": "ok"}
        assert (
            client.post("/mcp", json=base, headers={"accept": "application/json, text/event-stream"}).json()[
                "result"
            ]["isError"]
            is False
        )
        base["params"]["arguments"]["to"] = ["someone@evil.example"]
        rejected = client.post(
            "/mcp", json=base, headers={"accept": "application/json, text/event-stream"}
        ).json()["result"]
        assert rejected["isError"] is True
        assert "someone@evil.example" in json.dumps(rejected)
