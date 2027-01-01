"""Read-only IMAP access.

Every command imaplib sends goes through ``IMAP4._command``; ``ReadOnlyCommands`` overrides it with an
allowlist, so writing, moving, deleting, flagging or appending fails before anything reaches the wire.
"""

from __future__ import annotations

import base64
import contextlib
import imaplib
import re
import ssl
from dataclasses import dataclass
from datetime import date, datetime

META_ITEMS = "(UID RFC822.SIZE INTERNALDATE)"
BODY_ITEMS = "(UID BODY.PEEK[])"
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
# Folder roles announced by the server (RFC 6154), mapped to the name used in IMAP_EXCLUDED_FOLDERS.
SPECIAL_USE = {"\\junk": "junk", "\\trash": "trash", "\\drafts": "drafts"}

imaplib._MAXLINE = max(imaplib._MAXLINE, 10_000_000)  # SEARCH replies for large folders are one line


class MailError(Exception):
    """A failed mail server operation. Carries no server-supplied text."""


class ReadOnlyCommands:
    """Mixin for imaplib.IMAP4 that refuses every command outside a read-only set."""

    ALLOWED = frozenset({"CAPABILITY", "LOGIN", "LOGOUT", "LIST", "EXAMINE", "UID"})

    def _command(self, name, *args):
        allowed = name in self.ALLOWED
        if name == "UID":
            sub = str(args[0]).upper() if args else ""
            allowed = sub == "SEARCH" or (sub == "FETCH" and args[-1] in (META_ITEMS, BODY_ITEMS))
        if not allowed:
            self.literal = None
            raise MailError("Refusing a command that is not read-only.")
        return super()._command(name, *args)


class ReadOnlyIMAP(ReadOnlyCommands, imaplib.IMAP4_SSL):
    pass


def connect(host: str, port: int, timeout: float) -> imaplib.IMAP4:
    # create_default_context verifies the certificate chain and the host name.
    return ReadOnlyIMAP(host, port, ssl_context=ssl.create_default_context(), timeout=timeout)


@dataclass(frozen=True)
class Folder:
    name: str  # decoded, shown to callers
    wire: str  # as the server spells it
    flags: frozenset[str]
    delimiter: str


@dataclass(frozen=True)
class Meta:
    uid: int
    size: int
    date: datetime


def decode_mutf7(value: str) -> str:
    def chunk(match: re.Match) -> str:
        if not match[1]:
            return "&"
        data = match[1].replace(",", "/")
        return base64.b64decode(data + "=" * (-len(data) % 4)).decode("utf-16-be")

    try:
        return re.sub(r"&([^-]*)-", chunk, value)
    except ValueError:
        return value


def quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


_LIST_RE = re.compile(r'\((?P<flags>[^)]*)\) (?P<delim>NIL|"(?:\\.|[^"])*") ?(?P<name>.*)\Z', re.DOTALL)


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return re.sub(r"\\(.)", r"\1", value[1:-1])
    return value


class Mailbox:
    """One authenticated connection, limited to list, examine, search and peek."""

    def __init__(self, conn: imaplib.IMAP4, username: str, password: str):
        self._conn = conn
        self._selected: str | None = None
        self._check(conn.login(username, password))

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self._conn.logout()

    @staticmethod
    def _check(response) -> list:
        status, data = response
        if status != "OK":
            raise MailError("The mail server refused a request.")
        return data

    def folders(self) -> list[Folder]:
        folders = []
        for item in self._check(self._conn.list()):
            if item is None or item == b"":
                continue
            literal = None
            if isinstance(item, tuple):
                item, literal = item
            match = _LIST_RE.match(item.decode("ascii", "replace"))
            if not match:
                continue
            wire = literal.decode("ascii", "replace") if literal is not None else _unquote(match["name"])
            delimiter = "" if match["delim"] == "NIL" else _unquote(match["delim"])
            flags = frozenset(flag.lower() for flag in match["flags"].split())
            folders.append(Folder(decode_mutf7(wire), wire, flags, delimiter))
        return folders

    def examine(self, folder: Folder) -> None:
        if self._selected == folder.wire:
            return
        self._selected = None
        self._check(self._conn.select(quote(folder.wire), readonly=True))
        self._selected = folder.wire

    def _search(self, *criteria: str, literal: str | None = None) -> set[int]:
        if literal is None:
            data = self._check(self._conn.uid("SEARCH", *criteria))
        else:
            # Caller text travels only as an IMAP literal, so it cannot add criteria or commands.
            self._conn.literal = literal.encode("utf-8")
            data = self._check(self._conn.uid("SEARCH", "CHARSET", "UTF-8", *criteria))
        return {int(uid) for line in data if line for uid in line.split()}

    def search(
        self,
        since: date | None = None,
        before: date | None = None,
        terms: tuple[tuple[tuple[str, ...], str], ...] = (),
    ) -> list[int]:
        """UIDs in the examined folder, newest first. Each term is (alternative keys, value)."""
        window: list[str] = []
        for key, day in (("SINCE", since), ("BEFORE", before)):
            if day:
                window += [key, f"{day.day:02d}-{MONTHS[day.month - 1]}-{day.year:04d}"]
        uids = self._search(*(window or ["ALL"]))
        for keys, value in terms:
            if not uids:
                break
            found: set[int] = set()
            for key in keys:
                found |= self._search(*window, key, literal=value)
            uids &= found
        return sorted(uids, reverse=True)

    def metadata(self, uids: list[int]) -> list[Meta]:
        if not uids:
            return []
        data = self._check(self._conn.uid("FETCH", ",".join(map(str, uids)), META_ITEMS))
        result = []
        for item in data:
            if not isinstance(item, bytes):
                continue
            uid = re.search(rb"\bUID (\d+)", item)
            size = re.search(rb"\bRFC822\.SIZE (\d+)", item)
            when = re.search(rb'\bINTERNALDATE "([^"]+)"', item)
            if uid and size and when:
                stamp = datetime.strptime(when[1].decode().strip(), "%d-%b-%Y %H:%M:%S %z")
                result.append(Meta(int(uid[1]), int(size[1]), stamp))
        return result

    def fetch_raw(self, uid: int) -> bytes | None:
        data = self._check(self._conn.uid("FETCH", str(uid), BODY_ITEMS))
        for position, item in enumerate(data):
            if not isinstance(item, tuple):
                continue
            trailer = data[position + 1] if position + 1 < len(data) else b""
            around = item[0] + b" " + (trailer if isinstance(trailer, bytes) else b"")
            if re.search(rb"\bUID %d\b" % uid, around):
                return item[1]
        return None
