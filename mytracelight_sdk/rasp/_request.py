"""Inspection of one HTTP request."""

import ipaddress
import json
import re
from base64 import b64decode
from codecs import BOM_UTF16_BE, BOM_UTF16_LE
from typing import TYPE_CHECKING

from mytracelight_sdk.rasp._agent import hash_decoy_path, hash_decoy_value
from mytracelight_sdk.rasp._detect import (
    HEADER,
    INPUT,
    RULES,
    USER_AGENT,
    resolve_lookups,
    unmap,
)
from mytracelight_sdk.rasp._normalize import (
    decode,
    is_plain,
    normalize,
    sample,
    unescape_json,
)

if TYPE_CHECKING:
    from typing import Any, Dict, Iterator, List, Optional, Tuple

    from mytracelight_sdk.rasp._agent import Agent, Detection
    from mytracelight_sdk.rasp._detect import IPAddress, Rule

# Never inspected or kept. Cookies are inspected one by one.
CREDENTIAL_HEADERS = frozenset(
    (
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-xsrf-token",
    )
)
# Credentials that are hashed to compare them with the decoys.
DECOY_HEADERS = frozenset(("authorization", "x-api-key", "x-auth-token"))
MAX_HITS = 8
MAX_JSON_NAME_DEPTH = 32
MAX_NAME_LENGTH = 200
# Hashed per request, not counting credential headers.
MAX_DECOY_CANDIDATES = 200

_JSON_TOKEN = re.compile(
    r'"(?P<string>[^"\\]*(?:\\.[^"\\]*)*)"?|(?P<open>[{\[])|(?P<close>[}\]])|,',
    re.DOTALL,
)
_PART_DISPOSITION = re.compile(
    rb"^content-disposition[ \t]*:(.*(?:\n[ \t].*)*)", re.IGNORECASE | re.MULTILINE
)
_PART_BASE64 = re.compile(
    rb"^content-transfer-encoding[ \t]*:[ \t]*base64", re.IGNORECASE | re.MULTILINE
)
_HEADER_PARAM = re.compile(
    r';\s*([A-Za-z0-9_*-]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^;]*))', re.DOTALL
)
_HEADER_END = re.compile(rb"\r?\n\r?\n")
_QUOTED_PAIR = re.compile(r'\\(["\\])')


def _header_params(value: str) -> "Dict[str, str]":
    """
    Parameters of a header value. RFC 2231 forms (`name*=utf-8''x`, `name*0=`) are
    decoded and joined under "name*".
    """
    params: "Dict[str, str]" = {}
    for m in _HEADER_PARAM.finditer(value):
        key = m.group(1).lower()
        if m.group(2) is not None:
            text = _QUOTED_PAIR.sub(r"\1", m.group(2))
        else:
            text = m.group(3).strip()
        name, star, _ = key.partition("*")
        if star:
            if key.endswith("*"):
                text = decode(text.split("'", 2)[-1])
            params[name + "*"] = params.get(name + "*", "") + text
        else:
            params.setdefault(name, text)
    return params


def _text(body: bytes) -> str:
    if body.startswith((BOM_UTF16_LE, BOM_UTF16_BE)):
        return body.decode("utf-16", "replace")
    return body.decode("utf-8", "replace")


def media_type(content_type: str) -> str:
    return content_type.partition(";")[0].strip().lower()


def inspects_body(content_type: str) -> bool:
    """Whether a body of this content type is inspected."""
    ct = media_type(content_type)
    return (
        not ct
        or ct.endswith(("+json", "/xml", "+xml"))
        or ct.startswith(
            (
                "application/json",
                "application/x-www-form-urlencoded",
                "multipart/form-data",
                "text/",
                "application/graphql",
            )
        )
    )


def parse_client_ip(remote: str, header: str = "") -> "Optional[IPAddress]":
    """The first entry of the client address header, else the peer address."""
    for candidate in (header.partition(",")[0].strip(), remote):
        try:
            return unmap(ipaddress.ip_address(candidate.partition("%")[0]))
        except ValueError:
            pass
    return None


class Request:
    """
    Carries one HTTP request through inspection and keeps its inputs (taint) for
    the sink checks.
    """

    def __init__(
        self, agent: "Agent", method: str, route: str, ip: "Optional[IPAddress]"
    ) -> None:
        self.agent = agent
        self.state = agent.state
        self.method = method
        self.route = route
        self.ip = ip
        self.user_agent = ""
        #: (location, name, value) of every input that can matter to a sink.
        self.inputs: "List[Tuple[str, str, str]]" = []
        self.hits: "List[Tuple[Rule, str, str, str]]" = []
        self._seen: "set[str]" = set()
        self._decoy_hits: "List[Tuple[Rule, str, str, str]]" = []
        self._decoy_candidates = 0

    @classmethod
    def begin(
        cls, agent: "Agent", method: str, route: str, ip: "Optional[IPAddress]"
    ) -> "Optional[Request]":
        """None when every category is off or the allowlist exempts the request."""
        agent.ensure_polling()
        state = agent.state
        if state.all_off or state.skip_request(method, route, ip):
            return None
        return cls(agent, method, route, ip)

    def _scan(self, location: str, name: str, value: str, kind: str) -> None:
        if not value or len(self.hits) >= MAX_HITS:
            return
        for text in normalize(value):
            self._match(location, name, text, kind)

    def _match(self, location: str, name: str, text: str, kind: str) -> None:
        for rule in self.state.rules[kind]:
            if rule.id in self._seen or rule.detect is None:
                continue
            subject = text
            if rule.id == "jndi.lookup":
                if "${" not in text:
                    continue
                subject = resolve_lookups(text)
            found = rule.detect(subject)
            if found is None or self.state.allowed(
                rule, location, name, self.method, self.route, self.ip, False
            ):
                continue
            self._seen.add(rule.id)
            self.hits.append(
                (rule, location, name[:MAX_NAME_LENGTH], sample(subject, *found))
            )

    def _decoy(self, location: str, name: str, value: str) -> None:
        """Compares a value with the decoy credentials."""
        counted = location != "header"
        if "decoy.credential" in self._seen or (
            counted and self._decoy_candidates >= MAX_DECOY_CANDIDATES
        ):
            return
        digest = hash_decoy_value(value)
        if digest is None:
            return
        self._decoy_candidates += counted
        if digest in self.state.decoy_values:
            self._seen.add("decoy.credential")
            self._decoy_hits.append(
                (
                    RULES["decoy.credential"],
                    location,
                    name[:MAX_NAME_LENGTH],
                    "[decoy credential]",
                )
            )

    def _decoy_header(self, name: str, value: str) -> None:
        if name != "authorization":
            self._decoy("header", name, value)
            return
        scheme, _, credentials = value.strip().partition(" ")
        if scheme.lower() == "bearer":
            self._decoy("header", name, credentials)
        elif scheme.lower() == "basic":
            try:
                pair = b64decode(credentials.strip()).decode("utf-8", "replace")
            except ValueError:
                return
            user, _, password = pair.partition(":")
            self._decoy("header", name, user)
            self._decoy("header", name, password)

    def _field(self, location: str, name: str, value: str) -> None:
        if value and not is_plain(value):
            self.inputs.append((location, name, value))
            self._scan(location, name, value, INPUT)

    def inspect_path(self, raw: str) -> None:
        """Inspects the raw (still percent-encoded) path."""
        if self.state.decoy_paths and not self.state.decoy_paths.isdisjoint(
            (hash_decoy_path(raw), hash_decoy_path(decode(raw)))
        ):
            self._decoy_hits.append(
                (RULES["decoy.path"], "path", "path", sample(raw, 0, len(raw)))
            )
        if is_plain(raw.replace("/", "")):
            return
        for segment in raw.split("/"):
            if not is_plain(segment):
                self.inputs.append(("path", "path", decode(segment)))
        self._scan("path", "path", raw, INPUT)

    def inspect_query(self, raw: str) -> None:
        self._pairs("query", raw)

    def _pairs(self, location: str, raw: str) -> None:
        for pair in raw.split("&"):
            if is_plain(pair):
                continue
            k, _, v = pair.partition("=")
            name = decode(k, plus=True)
            value = decode(v, plus=True)
            if self.state.decoy_values:
                self._decoy(location, name, value)
            self._field(location, name, value)
            if not is_plain(name):
                # Payloads in parameter names (`?<script>=1`).
                self._scan(location, name, name, INPUT)

    def inspect_header(self, name: str, value: str) -> None:
        name = name.lower()
        if name in DECOY_HEADERS and self.state.decoy_values:
            self._decoy_header(name, value)
        if not value or name in CREDENTIAL_HEADERS:
            return
        if name == "user-agent":
            self.inputs.append(("header", name, value))
            self.user_agent = value
            self._scan("header", name, value, USER_AGENT)
        elif name in self.state.inspect_headers:
            self._field("header", name, value)
        elif "${" in value or "()" in value:
            # Only the payloads that target the server itself (Log4Shell,
            # Shellshock).
            self._scan("header", name, value, HEADER)

    def inspect_cookies(self, header: str) -> None:
        for cookie in header.split(";"):
            name, _, value = cookie.strip().partition("=")
            if self.state.decoy_values:
                self._decoy("cookie", name, value.strip('"'))
            self._field("cookie", name, value)

    def inspect_body(self, content_type: str, body: bytes) -> None:
        """
        Inspects a body, possibly cut at the size limit. Multipart fields and file
        names are inspected, file contents and binary bodies are not.
        """
        if not body or self.state.max_body < 0:
            return
        body = body[: self.state.max_body]
        ct = media_type(content_type)
        if (
            ct.startswith("application/json")
            or ct.endswith("+json")
            or (not ct and body.lstrip()[:1] in (b"{", b"["))
        ):
            # json.loads accepts UTF-16 and UTF-32 too.
            self._json(body.decode(json.detect_encoding(body), "replace"))
        elif ct.startswith("application/x-www-form-urlencoded"):
            self._pairs("form", _text(body))
        elif ct.startswith("multipart/form-data"):
            self._multipart(content_type, body)
        elif ct and inspects_body(ct):
            self._field("body", "body", _text(body))

    def _json(self, text: str) -> None:
        # [is an object, next string is a key, current key] of the open containers.
        stack: "List[List[Any]]" = []
        for m in _JSON_TOKEN.finditer(text):
            kind = m.lastgroup
            if kind == "open":
                is_object = m.group() == "{"
                stack.append([is_object, is_object, ""])
            elif kind == "close":
                if not stack:
                    return
                stack.pop()
            elif kind is None:
                if stack:
                    stack[-1][1] = stack[-1][0]
            else:
                raw = m.group("string")
                if stack and stack[-1][1]:
                    stack[-1][1] = False
                    stack[-1][2] = unescape_json(raw[:MAX_NAME_LENGTH])
                elif self.state.decoy_values or not is_plain(raw):
                    keys = [f[2] for f in stack[:MAX_JSON_NAME_DEPTH] if f[2]]
                    name = ".".join(keys)[:MAX_NAME_LENGTH]
                    value = unescape_json(raw)
                    if self.state.decoy_values:
                        self._decoy("json", name, value)
                    self._field("json", name, value)

    def _multipart(self, content_type: str, body: bytes) -> None:
        for disposition, encoded, content in _parts(content_type, body):
            params = _header_params(disposition)
            name = params.get("name") or params.get("name*") or ""
            file_names = [params[k] for k in ("filename", "filename*") if k in params]
            for file_name in file_names:
                self._field("form", name + ".filename", file_name)
            if file_names:
                continue
            if encoded:
                try:
                    content = b64decode(content[: len(content) // 4 * 4])
                except ValueError:
                    pass
            value = content.decode("utf-8", "replace")
            if self.state.decoy_values:
                self._decoy("form", name, value)
            self._field("form", name, value)

    def evaluate(self) -> "Optional[Detection]":
        """Reports the hits and returns the one that blocks the request, if any."""
        blocked = None
        for rule, location, param, snippet in self._decoy_hits + self.hits:
            detection = self.agent.detect(self, rule, location, param, snippet)
            if detection.blocked and blocked is None:
                blocked = detection
        return blocked


def _parts(content_type: str, body: bytes) -> "Iterator[Tuple[str, bool, bytes]]":
    """
    (content disposition, is base64, content) of the parts of a multipart body. A
    part cut by the size limit is the last one.
    """
    boundary = _header_params(content_type[content_type.find(";") :]).get("boundary")
    if not boundary:
        return
    delimiter = re.compile(
        rb"(?:\A|\r?\n)--"
        + re.escape(boundary.encode("latin-1", "replace"))
        + rb"(?=--|[ \t]*(?:\r?\n|\Z))"
    )
    start = delimiter.search(body)
    while start and not body.startswith(b"--", start.end()):
        end = delimiter.search(body, start.end())
        part = body[start.end() : end.start() if end else len(body)]
        header_end = _HEADER_END.search(part)
        if header_end:
            headers = part[: header_end.start()]
            disposition = _PART_DISPOSITION.search(headers)
            if disposition:
                yield (
                    disposition.group(1).decode("utf-8", "replace"),
                    _PART_BASE64.search(headers) is not None,
                    part[header_end.end() :],
                )
        start = end
