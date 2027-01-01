"""Decoding, canonicalization and redaction of request values.

Every pattern in this package either matches deterministically or has bounded
repeats, so the cost of inspecting a value does not explode on crafted input.
"""

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import List, Match

SAMPLE_CONTEXT = 40
SAMPLE_MAX = 160
# A single dotted word can be longer than SAMPLE_MAX.
SAMPLE_HARD_MAX = 400

_NOT_PLAIN = re.compile(r"[^A-Za-z0-9_-]")
_PERCENT = re.compile(r"%[uU]([0-9a-fA-F]{4})|(?:%[0-9a-fA-F]{2})+")
_ESCAPE_PATTERN = (
    r"\\[uU](?P<u>[0-9a-fA-F]{4})"
    r"|\\[xX](?P<x>[0-9a-fA-F]{2})"
    r"|&\#(?:[xX](?P<hex>[0-9a-fA-F]{1,8})|(?P<dec>[0-9]{1,8}));?"
    r"|&(?P<name>[a-zA-Z]{2,8});"
)
_ESCAPES = re.compile(
    # MySQL runs the content of /*!50000 ... */: only the markers are dropped.
    _ESCAPE_PATTERN + r"|(?P<comment>/\*![0-9]*|/\*(?:.*?\*/|.*)|\*/)",
    re.DOTALL,
)
_KEEP_COMMENTS = re.compile(_ESCAPE_PATTERN + r"|/\*![0-9]*|/\*\s*\*/|/\*|\*/")
_COMMENT = re.compile(r"/\*(?!!|\s*(?:\*/|\Z))")
# Separates comments from the text around them, which would otherwise read as one
# (`'Arial'; /* #333 */`). No pattern accepts it as whitespace.
BARRIER = " \x1f "
_JSON_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|(.))", re.DOTALL)
_JSON_SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "u": "\\u"}
_SURROGATE = re.compile("[\ud800-\udfff]")

_ENTITIES = {
    "lt": "<",
    "gt": ">",
    "quot": '"',
    "apos": "'",
    "amp": "&",
    "nbsp": " ",
    "colon": ":",
    "sol": "/",
    "bsol": "\\",
    "lpar": "(",
    "rpar": ")",
    "semi": ";",
    "tab": "\t",
    "newline": "\n",
    "lsqb": "[",
    "rsqb": "]",
    "lbrace": "{",
    "rbrace": "}",
    "dollar": "$",
    "period": ".",
    "equals": "=",
    "num": "#",
    "excl": "!",
    "grave": "`",
    "vert": "|",
    "ast": "*",
}

_SPACES = {ord("\t"): " ", ord("\f"): " ", ord("\v"): " ", ord("\r"): "\n"}
# str.lower() is not used on non-ASCII text: it folds other letters to ASCII ones.
_UNICODE = dict(_SPACES)
_UNICODE.update({c: chr(c + 32) for c in range(ord("A"), ord("Z") + 1)})
_UNICODE.update({c: chr(c - 0xFEE0).lower() for c in range(0xFF01, 0xFF5F)})
_UNICODE.update({c: "\n" for c in (0x85, 0x2028, 0x2029)})
_UNICODE.update(
    {c: " " for c in (0xA0, 0x2000, 0x2001, 0x2002, 0x2003, 0x2009, 0x200A, 0x3000)}
)
_UNICODE.update({c: "" for c in (0x200B, 0xFEFF)})

_SPACE_RUN = re.compile("  +")
_NEWLINE_RUN = re.compile(" ?\n[ \n]*")

_SAMPLE_WORD = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_\-.@%+]*")
_TOKEN = re.compile(r"[A-Za-z0-9_-]+")
_EMAIL = re.compile(r"[^@]+@[^.]*\.")
_WORD_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.@%+"
)


def is_plain(s: str) -> bool:
    """
    Whether a value only has letters, digits, '_' and '-'. No rule can match it
    and it cannot change the structure of a statement, a command or a path, so
    it is neither scanned nor kept as taint.
    """
    return _NOT_PLAIN.search(s) is None


def _char(code: int) -> str:
    if 0xD800 <= code <= 0xDFFF or code > 0x10FFFF:
        return "\ufffd"
    return chr(code)


def _percent(m: "Match[str]") -> str:
    if m.group(1):
        return _char(int(m.group(1), 16))
    return bytes.fromhex(m.group().replace("%", "")).decode("utf-8", "replace")


def decode(s: str, plus: bool = False) -> str:
    """Decodes %XX and %uXXXX once and, with plus, '+' as a space."""
    if plus:
        s = s.replace("+", " ")
    if "%" in s:
        s = _PERCENT.sub(_percent, s)
    return s


def _escape(m: "Match[str]") -> str:
    kind = m.lastgroup
    if kind == "comment":
        return " "
    if kind == "name":
        return _ENTITIES.get(m.group("name").lower(), m.group())
    code = int(m.group(kind or 0), 10 if kind == "dec" else 16)
    return m.group() if code > 0x10FFFF else _char(code)


def _canonical(s: str) -> str:
    if s.isascii():
        s = s.lower()
        if "\t" in s or "\r" in s or "\f" in s or "\v" in s:
            s = s.translate(_SPACES)
    else:
        s = s.translate(_UNICODE)
    if "  " in s:
        s = _SPACE_RUN.sub(" ", s)
    if "\n" in s:
        s = _NEWLINE_RUN.sub("\n", s)
    return s


def _keep_comments(s: str) -> str:
    """
    s with only the delimiters of its comments replaced: by a space where the
    comment is empty or MySQL runs its content, else by BARRIER.
    """
    executable = False

    def replace(m: "Match[str]") -> str:
        nonlocal executable
        token = m.group()
        if token[0] != "/" and token[0] != "*":
            return _escape(m)
        if token.startswith("/*!"):
            executable = True
            return " "
        if token == "*/":
            space, executable = executable, False
            return " " if space else BARRIER
        return " " if len(token) > 2 else BARRIER

    return _KEEP_COMMENTS.sub(replace, s)


def normalize(s: str) -> "List[str]":
    """
    Canonical forms of a value: percent-decoded twice (double encoding), script
    escapes and HTML entities decoded, fullwidth forms folded, ASCII lowercased,
    SQL comments replaced by a space and every whitespace run collapsed to a
    single ' ' or '\\n'. The detectors rely on that last property.

    A value with a comment that is not empty has a second form, with the content
    of the comments: only SQL ignores it, and not inside a string literal.
    """
    if "%" in s:
        s = decode(decode(s))
    commented = "/*" in s and _COMMENT.search(s) is not None
    forms = [s]
    if "\\" in s or "&" in s or "/*" in s or "*/" in s:
        forms = [_ESCAPES.sub(_escape, s)]
        if commented:
            forms.append(_keep_comments(s))
    return [_canonical(form) for form in forms]


def _json_escape(m: "Match[str]") -> str:
    if m.group(1):
        return chr(int(m.group(1), 16))
    return _JSON_SIMPLE.get(m.group(2), m.group(2))


def unescape_json(s: str) -> str:
    if "\\" not in s:
        return s
    s = _JSON_ESCAPE.sub(_json_escape, s)
    if _SURROGATE.search(s):
        s = s.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")
    return s


def _mask(m: "Match[str]") -> str:
    run = m.group()
    if len(run) >= 6 and run.isdigit():
        return run[:2] + "****"
    if len(run) >= 24:
        return run[:4] + "***"
    return run


def sample(text: str, start: int, end: int) -> str:
    """
    The match with a little context, without emails, long tokens or long digit
    runs, truncated.
    """
    a = max(start - SAMPLE_CONTEXT, 0)
    b = min(end + SAMPLE_CONTEXT, len(text))
    # Widen to whole words so that redaction sees complete emails and tokens.
    while a > 0 and (text[a - 1] in _WORD_CHARS or text[a - 1] >= "\x80"):
        a -= 1
    while b < len(text) and (text[b] in _WORD_CHARS or text[b] >= "\x80"):
        b += 1

    out = ["…"] if a > 0 else []
    i = a
    while i < b and i - a < SAMPLE_MAX:
        m = _SAMPLE_WORD.match(text, i, b)
        if m:
            word = m.group()
            out.append("***@***" if _EMAIL.match(word) else _TOKEN.sub(_mask, word))
            i = m.end()
            continue
        c = text[i]
        out.append(" " if c < " " or c == "\x7f" else c)
        i += 1
    s = "".join(out)
    if b < len(text) or i < b or len(s) > SAMPLE_HARD_MAX:
        s = s[:SAMPLE_HARD_MAX] + "…"
    return s
