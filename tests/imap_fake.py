"""A fake IMAP server on a local socket, so tests drive the real imaplib and record every command."""

from __future__ import annotations

import imaplib
import re
import socketserver
import threading
from dataclasses import dataclass, field
from datetime import datetime
from email import message_from_bytes, policy

from smtp_mcp.imap.client import ReadOnlyCommands


class PlainReadOnlyIMAP(ReadOnlyCommands, imaplib.IMAP4):
    """The production command guard without TLS."""


@dataclass
class Mail:
    raw: bytes
    date: str = "2026-06-15"
    size: int | None = None  # override to simulate a huge message


@dataclass
class Box:
    flags: str = "\\HasNoChildren"
    mails: dict[int, Mail] = field(default_factory=dict)


def _searchable(raw: bytes, key: str) -> str:
    """Roughly what a real server matches: decoded headers and decoded bodies, attachments included."""
    message = message_from_bytes(raw, policy=policy.default)
    if key in ("FROM", "TO", "CC", "SUBJECT"):
        return str(message.get(key, ""))
    chunks = [raw.decode("utf-8", "replace")]
    for part in message.walk():
        chunks += [str(value) for value in part.values()]
        if not part.is_multipart():
            chunks.append((part.get_payload(decode=True) or b"").decode("utf-8", "replace"))
    return "\n".join(chunks)


class _Handler(socketserver.StreamRequestHandler):
    def send(self, line: str | bytes) -> None:
        self.wfile.write((line.encode() if isinstance(line, str) else line) + b"\r\n")

    def handle(self) -> None:
        server: FakeIMAP = self.server
        selected: Box | None = None
        self.send("* OK fake ready")
        while line := self.rfile.readline():
            line = line.rstrip(b"\r\n")
            literal = None
            if match := re.search(rb" \{(\d+)\}$", line):
                self.send("+ go ahead")
                literal = self.rfile.read(int(match[1])).decode()
                self.rfile.readline()
                line = line[: match.start()]
            tag, _, rest = line.decode().partition(" ")
            server.commands.append(rest)
            verb, _, args = rest.partition(" ")
            if verb == "CAPABILITY":
                self.send("* CAPABILITY IMAP4rev1")
            elif verb == "LIST":
                for name, box in server.boxes.items():
                    self.send(f'* LIST ({box.flags}) "/" "{name}"')
            elif verb == "EXAMINE":
                selected = server.boxes[args.strip('"')]
                self.send(f"* {len(selected.mails)} EXISTS")
                self.send(f"{tag} OK [READ-ONLY] done")
                continue
            elif verb == "UID" and args.startswith("SEARCH"):
                self.send("* SEARCH " + " ".join(map(str, self.search(selected, args, literal))))
            elif verb == "UID" and args.startswith("FETCH"):
                _, uids, items = args.split(" ", 2)
                for uid in map(int, uids.split(",")):
                    mail = selected.mails.get(uid)
                    if mail is None:
                        continue
                    size = mail.size or len(mail.raw)
                    if "BODY.PEEK[]" in items:
                        self.send(f"* 1 FETCH (UID {uid} BODY[] {{{len(mail.raw)}}}")
                        self.wfile.write(mail.raw)
                        self.send(")")
                    else:
                        stamp = datetime.fromisoformat(mail.date).strftime("%d-%b-%Y 12:00:00 +0000")
                        self.send(f'* 1 FETCH (UID {uid} RFC822.SIZE {size} INTERNALDATE "{stamp}")')
            elif verb == "LOGOUT":
                self.send("* BYE")
                self.send(f"{tag} OK done")
                return
            elif verb != "LOGIN":
                self.send(f"{tag} BAD not supported")
                continue
            self.send(f"{tag} OK done")

    def search(self, box: Box, args: str, literal: str | None) -> list[int]:
        words = args.split()[1:]
        window = dict(re.findall(r"(SINCE|BEFORE) (\S+)", args))
        found = []
        for uid, mail in box.mails.items():
            day = datetime.fromisoformat(mail.date)
            if "SINCE" in window and day < datetime.strptime(window["SINCE"], "%d-%b-%Y"):
                continue
            if "BEFORE" in window and day >= datetime.strptime(window["BEFORE"], "%d-%b-%Y"):
                continue
            if literal is not None and literal.casefold() not in _searchable(mail.raw, words[-1]).casefold():
                continue
            found.append(uid)
        return found


class FakeIMAP(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, boxes: dict[str, Box]):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.boxes = boxes
        self.commands: list[str] = []
        threading.Thread(target=self.serve_forever, args=(0.01,), daemon=True).start()

    def connect(self, host: str, port: int, timeout: float) -> imaplib.IMAP4:
        return PlainReadOnlyIMAP("127.0.0.1", self.server_address[1], timeout=5)
