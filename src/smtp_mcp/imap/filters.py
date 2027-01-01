"""Text normalisation, sensitive-mail detection, and redaction of links and codes.

Everything here is best-effort pattern matching over hostile input. Patterns keep their repetitions
bounded so that crafted text cannot cause catastrophic backtracking.
"""

from __future__ import annotations

import re
import unicodedata
from urllib.parse import unquote, urlsplit

_INVISIBLE = {0x034F, 0x115F, 0x1160, 0x3164, 0xFFA0, *range(0xFE00, 0xFE10), *range(0xE0100, 0xE01F0)}
# Cyrillic and Greek letters that look like Latin ones, used only for matching.
_CONFUSABLES = str.maketrans("аеорсухіјѕԁһӏοανρτιкм", "aeopcyxijsdhloavptikm")


def normalize(text: str) -> str:
    """NFKC, no invisible or control characters, ASCII digits, Unix newlines."""
    text = unicodedata.normalize("NFKC", text.replace("\r\n", "\n").replace("\r", "\n"))
    if text.isascii():
        return "".join(c for c in text if c >= " " or c in "\n\t")
    out = []
    for char in text:
        if char in "\n\t":
            out.append(char)
            continue
        category = unicodedata.category(char)
        if category in ("Cc", "Cf", "Cs", "Co") or ord(char) in _INVISIBLE:
            continue
        if category == "Nd":
            char = str(unicodedata.digit(char))
        elif category in ("Zl", "Zp"):
            char = "\n"
        out.append(char)
    return "".join(out)


def fold(text: str) -> str:
    """Case-, diacritic- and whitespace-insensitive form, for matching only."""
    text = unicodedata.normalize("NFKD", normalize(text))
    text = "".join(c for c in text if unicodedata.category(c) != "Mn")
    text = text.casefold().translate(_CONFUSABLES)
    text = re.sub(r"[‐-―−]", "-", text).replace("’", "'")
    return re.sub(r"\s+", " ", text).strip()


# --- password reset, sign-in and one-time-code mail ------------------------------------------------

_GAP = r"[^.!?]{0,30}?"
_SIGN = r"(?:sign|log)[ -]?(?:in|on)"

_ANYWHERE = [
    # English
    rf"\b(?:reset(?:ting)?|change|set|create|recover|forgot(?:ten)?|new)\b{_GAP}\bpass ?word\b",
    rf"\bpass ?word\b{_GAP}\b(?:reset|recovery|change)\b",
    r"\bmagic[ -]?link\b",
    rf"\b(?:{_SIGN}|verification|activation|authentication) link\b",
    rf"\blink to (?:securely )?{_SIGN}\b",
    r"\b(?:one[ -]?time|single[ -]?use|temporary) (?:pass ?(?:code|word)|code|pin|link|token)\b",
    rf"\b(?:verification|security|{_SIGN}|authentication|2fa|mfa|otp|activation|verify) (?:code|pin)\b",
    r"\b(?:two|2)[ -](?:factor|step)\b",
    r"\botp\b",
    r"\b(?:verify|confirm) (?:that )?it'?s (?:really )?you\b",
    r"\b(?:your|use|enter) code[: ]{1,3}(?:is )?(?:[a-z]{1,3}-)?\d{4,8}\b",
    r"\bpasscode\b",
    r"\b(?:verify|confirm|validate) (?:your |the |this )?(?:new )?"
    rf"(?:e-?mail|account|identity|{_SIGN}|device)\b",
    rf"\bnew {_SIGN}\b",
    rf"\b{_SIGN} (?:attempt|request|detected|approval|code)\b",
    rf"\b(?:unusual|suspicious) {_SIGN}\b",
    rf"\b{_SIGN}\b{_GAP}\bcode\b",
    rf"\bcode\b{_GAP}\b{_SIGN}\b",
    r"\b(?:enter|use|type) (?:the|this) (?:following )?code\b",
    r"\bcode (?:will )?expires?\b",
    r"\bcode is valid\b",
    rf"\byour\b{_GAP}\bcode is\b",
    rf"\bis your\b{_GAP}\bcode\b",
    # Romanian (diacritics are folded away before matching)
    rf"\b(?:reset|schimb|recuper|modific|seteaz|setare)\w{{0,12}}\b{_GAP}\bparol\w{{0,6}}",
    rf"\bparol\w{{0,6}}\b{_GAP}\b(?:uitat\w{{0,3}}|noua|temporara|resetat\w{{0,3}})\b",
    r"\buitat parola\b",
    r"\bcod(?:ul)?(?: (?:tau|dvs\.?|dumneavoastra))?(?: de)? "
    r"(?:verificare|securitate|autentificare|conectare|confirmare|activare|acces|logare)\b",
    r"\bcod(?:ul)? unic\b(?! de (?:inregistrare|identificare))",
    r"\b(?:parola|cod(?:ul)?) (?:de )?(?:unica folosinta|o singura (?:folosinta|utilizare))\b",
    r"\b(?:link|legatura)(?:ul)? (?:de|pentru) "
    r"(?:autentificare|conectare|logare|resetare|verificare|activare|confirmare)\b",
    r"\b(?:verific|confirm|valid)[a-z]{0,8}(?:-ti| va)? (?:adresa de e-?mail|e-?mailul|contul|identitatea)",
    r"\b(?:conectare|autentificare|logare) (?:noua|suspecta|neobisnuita)\b",
    r"\b(?:incercare|cerere) de (?:conectare|autentificare|logare)\b",
    r"\b(?:introdu|introduceti|foloseste|folositi|utilizeaza|utilizati) (?:acest |urmatorul )?cod(?:ul)?\b",
    r"\bcod(?:ul)? (?:expira|este valabil)\b",
    r"\bcodul (?:tau|dvs\.?|dumneavoastra) este\b",
    r"\b3[ -]?d[ -]?secure\b",
]
_SUBJECT_ONLY = [
    rf"\b{_SIGN} to\b",
    r"\bverification\b",
    r"\bit'?s (?:really )?you\b",
    rf"^(?:(?:re|fwd?): )?{_SIGN}\b",
    r"\byour (?:\w{1,20} )?code\b",
    r"\bcode\b.{0,10}\b\d{4,8}\b",
    r"\b\d{4,8}\b.{0,20}\bcod(?:e|ul)?\b",
    r"^(?:(?:re|fwd?): )?(?:conectare|autentificare|logare)\b",
    r"\bconecteaza-?te la\b",
    r"\bcodul (?:tau|dvs)\b",
]
_SENSITIVE_URL = re.compile(
    r"(?:reset|forgot|recover)[-_/.]?(?:password|passwd|pwd)|password[-_/.]?(?:reset|recovery)"
    r"|magic[-_]?link|[/=?&]magic(?:[/=?&]|$)|(?:verify|confirm|activate)[-_/]?(?:email|account)"
    r"|(?:log[-_]?in|sign[-_]?in|auth|sso)[^\s]{0,100}?[?&](?:token|code|otp|key|ticket)="
)
_ANYWHERE_RE = [re.compile(p) for p in _ANYWHERE]
_SUBJECT_RE = [re.compile(p) for p in _SUBJECT_ONLY]


def is_sensitive(subjects: list[str], texts: list[str], urls: list[str]) -> bool:
    for subject in map(fold, subjects):
        if any(p.search(subject) for p in _SUBJECT_RE + _ANYWHERE_RE):
            return True
    for text in map(fold, texts):
        if any(p.search(text) for p in _ANYWHERE_RE):
            return True
        urls = urls + [m[0] for m in _URL.finditer(text)]
    return any(_SENSITIVE_URL.search(unquote(url).casefold()) for url in urls)


# --- links -------------------------------------------------------------------------------------------

_STOP = r"\s<>\""
_URL = re.compile(
    rf"\b[a-z][a-z0-9+.-]{{1,30}}://[^{_STOP}]*"
    rf"|\b(?:mailto|javascript|sms|otpauth):[^{_STOP}]+"
    rf"|\bdata:[a-z]+/[^{_STOP}]*"
    rf"|\bwww\.[^{_STOP}]+"
    # scheme-less "host.tld/path" or "host.tld?query"
    rf"|(?<![@\w.%+-])(?:[\w-]{{1,63}}\.){{1,10}}[^\W\d_]{{2,24}}(?::\d{{1,5}})?[/?#][^{_STOP}]*"
    rf"|(?<![\w.])(?:\d{{1,3}}\.){{3}}\d{{1,3}}(?::\d{{1,5}})?/[^{_STOP}]*",
    re.IGNORECASE,
)
_BRACKETED = re.compile(r"<\s*((?:https?://|www\.)[^<>]{0,4000})>", re.IGNORECASE)


def _domain(match: re.Match) -> str:
    url = match[0].rstrip(".,;:!?)]}'`")
    tail = match[0][len(url) :]
    scheme = url.split(":", 1)[0].lower()
    try:
        if scheme == "mailto":
            host = url.split(":", 1)[1].split("?")[0].rpartition("@")[2]
        elif "://" in url:
            host = urlsplit(url).hostname
        elif scheme in ("javascript", "sms", "otpauth", "data"):
            host = None
        else:
            host = urlsplit("//" + url).hostname
    except ValueError:
        host = None
    if not host or len(host) > 100 or not re.fullmatch(r"[\w.-]+", host):
        return "[link]" + tail
    return f"[link: {host.rstrip('.')}]{tail}"


def strip_links(text: str) -> str:
    text = _BRACKETED.sub(lambda m: "<" + "".join(m[1].split()) + ">", text)
    return _URL.sub(_domain, text)


# --- codes -------------------------------------------------------------------------------------------

_KEYWORD = re.compile(
    r"\b(?:codes?|cod|codul|coduri|otp|pin|passcode|pass ?word|parola|parolei|token|cvv|cvc)\b", re.IGNORECASE
)
# "code: XYZ", "password is hunter2", "parola este ..." - redact whatever follows.
_ASSIGNED = re.compile(
    r"(\b(?:code|cod|codul|pin|passcode|password|parola|otp|token)\b"
    r"(?:[ \t]{0,3}(?:is|este)\b[ \t]{0,3}[:=]?|[ \t]{0,3}[:=])\s{0,6})([^\s\[\]]{3,})",
    re.IGNORECASE,
)
_LONG_TOKEN = re.compile(r"[A-Za-z0-9_+=-]{16,}")
_DIGIT_RUN = re.compile(r"(?<![\w.,])\d(?:[ -]?\d){3,11}(?!\w|[.,]\d)")
_MIXED = re.compile(r"(?<!\w)(?=[A-Za-z-]{0,12}\d)(?=[\d-]{0,12}[A-Za-z])[A-Za-z0-9-]{4,13}(?!\w)")
_SIX_TO_EIGHT = re.compile(r"(?<![\w.,])\d{6,8}(?!\w|[.,]\d)")
_SPLIT = re.compile(r"(?<!\d )(?<![\w.,+-])(?:\d{3}[ -]\d{3}|\d{4}[ -]\d{4})(?![ -]?\d)(?!\w|[.,]\d)")
_SPACED = re.compile(r"(?<![\w.,])(?:\d ){3,7}\d(?!\w|[.,]\d)")
_ALONE = re.compile(r"^([ \t>*|]{0,8})(?=[A-Z-]{0,10}\d)([A-Z0-9-]{4,10})([ \t*|.]{0,8})$", re.MULTILINE)
_YEAR = re.compile(r"(?:19|20)\d\d(?:-(?:19|20)\d\d)?\Z")
_MONEY_AFTER = re.compile(r"[ \t]?(?:ron|lei|eur|euro|usd|gbp|chf|huf|€|\$|£)(?![a-z])", re.IGNORECASE)
_MONEY_BEFORE = re.compile(r"(?:\b(?:ron|lei|eur|usd|gbp|chf|huf)|[€$£])[ \t]?\Z", re.IGNORECASE)


def _is_money(match: re.Match) -> bool:
    text = match.string
    return bool(
        _MONEY_AFTER.match(text, match.end())
        or _MONEY_BEFORE.search(text, max(0, match.start() - 5), match.start())
    )


def _redact_near_keywords(text: str) -> str:
    spans: list[list[int]] = []
    for match in _KEYWORD.finditer(text):
        start, end = max(0, match.start() - 40), min(len(text), match.end() + 80)
        if spans and start <= spans[-1][1]:
            spans[-1][1] = end
        else:
            spans.append([start, end])

    def token(match: re.Match) -> str:
        return match[0] if _YEAR.match(match[0]) else "[code]"

    out, last = [], 0
    for start, end in spans:
        # Widen to whitespace so a span edge never splits a code in two.
        while start > last and not text[start - 1].isspace():
            start -= 1
        while end < len(text) and not text[end].isspace():
            end += 1
        start = max(start, last)
        out.append(text[last:start])
        out.append(_MIXED.sub(token, _DIGIT_RUN.sub(token, text[start:end])))
        last = max(end, start)
    out.append(text[last:])
    return "".join(out)


def redact_codes(text: str) -> str:
    def long_token(match: re.Match) -> str:
        value = match[0]
        secret = sum(c.isdigit() for c in value) >= 3 and any(c.isalpha() for c in value)
        return "[code]" if secret else value

    def unless_money(match: re.Match) -> str:
        return match[0] if _is_money(match) else "[code]"

    text = _LONG_TOKEN.sub(long_token, text)
    text = _ASSIGNED.sub(lambda m: m[1] + "[code]", text)
    text = _redact_near_keywords(text)
    text = _SPACED.sub("[code]", text)
    text = _SPLIT.sub(unless_money, text)
    text = _SIX_TO_EIGHT.sub(unless_money, text)
    return _ALONE.sub(lambda m: m[0] if _YEAR.match(m[2]) else m[1] + "[code]" + m[3], text)


def sanitize(text: str) -> str:
    return redact_codes(strip_links(normalize(text)))
