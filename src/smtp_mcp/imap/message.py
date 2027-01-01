"""Turn a raw message into the sanitized view callers may see, or withhold it.

``evaluate`` is the only way message content leaves this package: search, reading and attachments all
use it, so they agree on what is hidden. Anything it cannot fully parse is withheld.
"""

from __future__ import annotations

import io
import logging
import re
from dataclasses import dataclass
from email import message_from_bytes, policy
from email.message import EmailMessage
from html.parser import HTMLParser

from pypdf import PdfReader

from .config import Settings
from .filters import is_sensitive, sanitize

logger = logging.getLogger(__name__)

MAX_PARTS = 200
MAX_INSPECTED_CHARS = 1_000_000
MAX_PDF_PAGES = 50
MAX_ATTACHMENTS = 50
MAX_HEADER_CHARS = 500
SENDER_HEADERS = ("from", "sender", "reply-to", "return-path", "resent-from", "resent-sender")
TEXT_EXTENSIONS = (".txt", ".csv", ".tsv", ".md", ".log", ".ics", ".json", ".xml", ".htm", ".html")
_ENCODINGS = {"", "7bit", "8bit", "binary", "base64", "quoted-printable"}
_UNDECODED = re.compile("�|[\ud800-\udfff]|=\\?[^?\\s]+\\?[bqBQ]\\?")


class Withheld(Exception):
    """The message must not be shown."""


@dataclass(frozen=True)
class Attachment:
    name: str
    content_type: str
    size: int
    text: str | None  # sanitized; None when it is not a readable type


@dataclass(frozen=True)
class View:
    subject: str
    sender: str
    to: str
    cc: str
    body: str
    attachments: tuple[Attachment, ...]


class _HTMLText(HTMLParser):
    BLOCK = frozenset(
        {
            "address",
            "article",
            "blockquote",
            "br",
            "div",
            "dl",
            "dt",
            "dd",
            "footer",
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
            "h6",
            "header",
            "hr",
            "li",
            "main",
            "nav",
            "ol",
            "p",
            "pre",
            "section",
            "table",
            "tbody",
            "td",
            "th",
            "thead",
            "tr",
            "ul",
        }
    )
    SKIP = frozenset({"script", "style", "template"})

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.urls: list[str] = []
        self._skipping = 0
        self._href: str | None = None

    def handle_starttag(self, tag, attrs):
        values = {key: value for key, value in attrs if value}
        if tag in self.SKIP:
            self._skipping += 1
        if tag in self.BLOCK:
            self.parts.append("\n")
        for key in ("href", "action", "src", "content"):
            if key in values:
                url = "".join(values[key].split())
                if key != "content" or "url=" in url.lower():
                    self.urls.append(url)
        if tag in ("a", "area"):
            self._flush_link()
            self._href = "".join(values.get("href", "").split())
        if "alt" in values:
            self.parts.append(f" {values['alt']} ")

    def handle_endtag(self, tag):
        if tag in self.SKIP and self._skipping:
            self._skipping -= 1
        if tag == "a":
            self._flush_link()
        if tag in self.BLOCK:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self._skipping:
            self.parts.append(data)

    def _flush_link(self):
        href, self._href = self._href, None
        if href and re.match(r"(?i)(?:[a-z][a-z0-9+.-]*:|//|www\.)", href):
            self.parts.append(f" <{href}> ")

    def text(self) -> str:
        self._flush_link()
        text = re.sub(r"[^\S\n]+", " ", "".join(self.parts))
        return re.sub(r"\s*\n\s*", "\n", text).strip()


def html_to_text(html: str) -> tuple[str, list[str]]:
    parser = _HTMLText()
    parser.feed(html)
    parser.close()
    return parser.text(), parser.urls


def _decode(data: bytes, charset: str | None) -> str:
    if charset in (None, "", "us-ascii", "ascii"):
        charset = "utf-8"  # undeclared 8-bit text is common; anything else that fails is withheld
    return data.decode(charset)


def _unflow(text: str, delsp: bool) -> str:
    """Undo RFC 3676 format=flowed, which can split a link or code across lines."""
    out: list[list[str]] = []
    joining = False
    for line in text.split("\n"):
        flowed = line.endswith(" ") and line != "-- "
        if flowed and delsp:
            line = line[:-1]
        if joining:
            out[-1].append(line.removeprefix(" "))
        else:
            out.append([line])
        joining = flowed
    return "\n".join("".join(pieces) for pieces in out)


def _part_text(part: EmailMessage) -> str:
    if str(part.get("content-transfer-encoding", "")).strip().lower() not in _ENCODINGS:
        raise Withheld
    data = part.get_payload(decode=True)
    if data is None or part.defects:
        raise Withheld
    text = _decode(data, part.get_content_charset()).replace("\r\n", "\n")
    if str(part.get_param("format", "")).lower() == "flowed":
        text = _unflow(text, str(part.get_param("delsp", "")).lower() == "yes")
    return text


def _pdf_text(data: bytes) -> str | None:
    try:
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            return None
        pages, total = [], 0
        for number, page in enumerate(reader.pages):
            if number >= MAX_PDF_PAGES or total > MAX_INSPECTED_CHARS // 2:
                break
            text = page.extract_text() or ""
            pages.append(text)
            total += len(text)
        return "\n".join(pages)
    except Exception:  # pypdf raises many types on hostile files; the text is then simply unavailable
        return None


def _attachment_text(part: EmailMessage, name: str, data: bytes) -> tuple[str | None, list[str]]:
    content_type, lower = part.get_content_type(), name.lower()
    if content_type == "application/pdf" or lower.endswith(".pdf") or data.startswith(b"%PDF"):
        return _pdf_text(data), []
    generic = content_type == "application/octet-stream"
    if not (content_type.startswith("text/") or (generic and lower.endswith(TEXT_EXTENSIONS))):
        return None, []
    try:
        text = _decode(data, part.get_content_charset())
    except (ValueError, LookupError):
        return None, []
    if content_type == "text/html" or lower.endswith((".htm", ".html")):
        return html_to_text(text)
    return text, []


def _header(part: EmailMessage, name: str) -> str:
    values = part.get_all(name, [])
    text = ", ".join(str(value) for value in values)
    if _UNDECODED.search(text):
        raise Withheld
    return text


def _sender_is_hidden(values: list[str], addresses: list[str], hidden: tuple[str, ...]) -> bool:
    for entry in hidden:
        local, _, domain = entry.rpartition("@")
        for address in addresses:
            user, _, host = address.casefold().rpartition("@")
            if host.rstrip(".") == domain and (not local or user.split("+")[0] == local.split("+")[0]):
                return True
        # Also match the raw header, so that an address parser disagreement cannot reveal a message.
        pattern = (
            rf"{re.escape(entry)}(?![\w.-])" if not local else rf"(?<![\w.+-]){re.escape(entry)}(?![\w.-])"
        )
        if any(re.search(pattern, value.casefold()) for value in values):
            return True
    return False


def _inspect(raw: bytes, settings: Settings) -> View:
    message = message_from_bytes(raw, policy=policy.default)
    parts = []
    for part in message.walk():
        parts.append(part)
        if len(parts) > MAX_PARTS:
            raise Withheld

    subjects: list[str] = []
    sender_values: list[str] = []
    addresses: list[str] = []
    bodies_plain: list[str] = []
    bodies_html: list[str] = []
    urls: list[str] = []
    inspected: list[str] = []
    attachments: list[tuple[str, str, int, str | None]] = []

    for name in ("from", "subject"):
        if len(message.get_all(name, [])) > 1:
            raise Withheld
    if not any("@" in a.addr_spec for a in getattr(message["from"], "addresses", ())):
        raise Withheld

    for part in parts:
        if part.defects or len(part.get_all("content-type", [])) > 1:
            raise Withheld
        content_type = part.get_content_type()
        if content_type in ("message/partial", "message/external-body"):
            raise Withheld
        if part.get("subject") is not None:
            subjects.append(_header(part, "subject"))
        for name in SENDER_HEADERS:
            for value in part.get_all(name, []):
                sender_values.append(str(value))
                addresses += [a.addr_spec for a in getattr(value, "addresses", ())]
        sender_values += [str(v) for k, v in part.raw_items() if k.lower() in SENDER_HEADERS]

        if part.is_multipart():
            continue
        filename = part.get_filename() or ""
        disposition = part.get_content_disposition()
        if content_type in ("text/plain", "text/html") and disposition != "attachment" and not filename:
            text = _part_text(part)
            if content_type == "text/html":
                text, found = html_to_text(text)
                urls += found
                bodies_html.append(text)
            else:
                bodies_plain.append(text)
        elif content_type.startswith("message/"):
            continue
        else:
            data = part.get_payload(decode=True) or b""
            text = None
            if len(data) <= settings.max_attachment_bytes:
                text, found = _attachment_text(part, filename, data)
                urls += found
            attachments.append((filename, content_type, len(data), text))

    if _sender_is_hidden(sender_values, addresses, settings.hidden_senders):
        raise Withheld

    sender = _header(message, "from")
    to = _header(message, "to")
    cc = _header(message, "cc")
    inspected += bodies_plain + bodies_html + [sender, to, cc]
    for name, _, _, text in attachments:
        inspected += [name, text or ""]
    if sum(map(len, inspected + subjects)) > MAX_INSPECTED_CHARS:
        raise Withheld
    if is_sensitive(subjects, inspected, urls):
        raise Withheld

    plain = "\n\n".join(t for t in bodies_plain if t.strip())
    body = plain or "\n\n".join(bodies_html)

    def header(value: str) -> str:
        return " ".join(sanitize(value).split())[:MAX_HEADER_CHARS]

    return View(
        subject=header(_header(message, "subject")),
        sender=header(sender),
        to=header(to),
        cc=header(cc),
        body=sanitize(body).strip(),
        attachments=tuple(
            Attachment(
                name=header(name),
                content_type=content_type
                if re.fullmatch(r"[\w.+-]{1,60}/[\w.+-]{1,80}", content_type)
                else "unknown",
                size=size,
                text=None if text is None else sanitize(text).strip(),
            )
            for name, content_type, size, text in attachments[:MAX_ATTACHMENTS]
        ),
    )


def evaluate(raw: bytes, settings: Settings) -> View | None:
    """The sanitized view of a message, or None when it is hidden or cannot be parsed."""
    if len(raw) > settings.max_message_bytes:
        return None
    try:
        return _inspect(raw, settings)
    except Withheld:
        return None
    except Exception as exc:  # fail closed; the exception text may quote mail, so log only its type
        logger.warning("Withheld an unparseable message (%s)", type(exc).__name__)
        return None
