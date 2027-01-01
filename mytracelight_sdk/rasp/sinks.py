"""
Checks of what actually reaches dangerous operations. They know the inputs of the
request being handled (kept by the middlewares in a context variable), which
makes them more precise than the inspection of the request.

In block mode they raise :py:class:`RaspBlocked`, otherwise they only report.
"""

import os
import re
import socket
import subprocess
import sys
import unicodedata
from bisect import bisect_right
from typing import TYPE_CHECKING
from urllib.parse import unquote, urlsplit

from mytracelight_sdk.rasp._agent import RaspBlocked, current_request, get_agent
from mytracelight_sdk.rasp._detect import (
    RULES,
    classify_host,
    classify_ip,
    parse_host_ip,
    url_host,
)
from mytracelight_sdk.rasp._normalize import is_plain, sample
from mytracelight_sdk.utils import capture_internal_exceptions

if TYPE_CHECKING:
    from typing import (
        IO,
        Any,
        Callable,
        Iterator,
        List,
        Optional,
        Sequence,
        Tuple,
        Union,
    )

    from mytracelight_sdk.rasp._agent import Agent
    from mytracelight_sdk.rasp._request import Request

    # (rule id, location, parameter, redacted sample)
    Hit = Tuple[str, str, str, str]
    Path = Union[str, bytes, "os.PathLike[Any]"]

MAX_OCCURRENCES = 16


def _check(
    sink: str, find: "Callable[[Agent, Optional[Request]], Iterator[Hit]]"
) -> None:
    """
    Reports the first hit of find that is neither off nor allowlisted, and raises
    when its mode is block.
    """
    detection = None
    with capture_internal_exceptions():
        request = current_request.get()
        agent = request.agent if request else get_agent()
        if request is None:
            agent.ensure_polling()
        state = agent.state
        for rule_id, location, param, snippet in find(agent, request):
            rule = RULES[rule_id]
            if state.modes[rule_id] != "off" and not state.allowed(
                rule,
                location,
                param,
                request.method if request else "",
                request.route if request else "",
                request.ip if request else None,
                True,
            ):
                detection = agent.detect(request, rule, location, param, snippet, sink)
                break
    if detection is not None and detection.blocked:
        raise RaspBlocked(detection)


def _occurrences(text: str, value: str) -> "Iterator[int]":
    i = text.find(value)
    for _ in range(MAX_OCCURRENCES):
        if i < 0:
            return
        yield i
        i = text.find(value, i + 1)


# ------------------------------------------------------------ SQL

_SQL_TOKEN = re.compile(
    r"(?P<space>[ \t\n\r\f]+)"
    r"|(?P<comment>--[^\n]*|\#[^\n]*|/\*(?:.*?\*/|.*))"
    r"|(?P<string>'[^'\\]*(?:(?:\\.|'')[^'\\]*)*(?:'|\\?\Z)"
    r"|(?P<tag>\$(?![0-9])[A-Za-z0-9_]*\$)(?:.*?(?P=tag)|.*))"
    r'|(?P<quoted>"[^"\\]*(?:(?:\\.|"")[^"\\]*)*(?:"|\\?\Z)|`[^`]*(?:``[^`]*)*(?:`|\Z))'
    r"|(?P<param>\$[0-9]+|\?|(?:(?<!:):|@)[A-Za-z0-9_]+)"
    r"|(?P<number>\.?[0-9][A-Za-z0-9.]*)"
    r"|(?P<word>[A-Za-z_\x80-\U0010ffff][A-Za-z0-9_$\x80-\U0010ffff]*)"
    r"|(?P<punct>.)",
    re.DOTALL,
)
_SQL_WORDS = frozenset(
    "or and xor not union select insert update delete drop truncate alter create exec"
    " execute sleep pg_sleep benchmark waitfor delay having from where into load_file"
    " outfile dumpfile information_schema case when then if like rlike regexp is null"
    " true false declare shutdown grant revoke limit offset procedure call handler"
    " set".split()
)


def _sql_changed(
    query: str, tokens: "List[Tuple[str, int]]", ends: "List[int]", start: int, end: int
) -> bool:
    """
    Whether an input at [start, end) changes the structure of the statement: it
    spans several tokens and one of them is an operator, a comment, a broken
    string literal or a dangerous keyword.
    """
    count = 0
    dangerous = False
    for i in range(bisect_right(ends, start), len(tokens)):
        kind, token_start = tokens[i]
        if token_start >= end:
            break
        count += 1
        text = query[token_start : ends[i]]
        if kind in ("comment", "param"):
            dangerous = True
        elif kind in ("string", "quoted"):
            dangerous = dangerous or token_start < start or ends[i] > end
        elif kind == "punct":
            dangerous = dangerous or text not in ",."
        elif kind == "word":
            dangerous = dangerous or text.lower() in _SQL_WORDS
        if count > 1 and dangerous:
            return True
    return False


def check_sql(query: "Any") -> None:
    """
    Checks a statement about to be executed: an input of the current request must
    stay inside one token (a literal, a number, an identifier) of it.
    """

    def find(agent: "Agent", request: "Optional[Request]") -> "Iterator[Hit]":
        if request is None or not request.inputs:
            return
        text = (
            query.decode("utf-8", "replace") if isinstance(query, bytes) else str(query)
        )
        tokens: "List[Tuple[str, int]]" = []
        ends: "List[int]" = []
        for location, name, value in request.inputs:
            if len(value) < 2 or is_plain(value):
                continue
            for start in _occurrences(text, value):
                if not tokens:
                    for m in _SQL_TOKEN.finditer(text):
                        tokens.append((m.lastgroup or "", m.start()))
                        ends.append(m.end())
                end = start + len(value)
                if _sql_changed(text, tokens, ends, start, end):
                    yield (
                        "sqli.sink_structure",
                        location,
                        name,
                        sample(text, start, end),
                    )

    _check("sql", find)


# ------------------------------------------------------------ commands

# Selects the quoting rules of the command sink.
_windows = sys.platform == "win32"

_SHELLS = frozenset(
    "sh bash zsh dash ksh ash busybox cmd cmd.exe powershell powershell.exe pwsh"
    " pwsh.exe".split()
)
_SCRIPT_FLAGS = ("-c", "/c", "/k", "-command", "-encodedcommand")
_OPTION = re.compile(r"-(?:[A-Za-z]|-.)", re.DOTALL)


def _cmd_breakout(script: str, start: int, end: int) -> bool:
    """
    _shell_breakout for cmd.exe: & | < > ^ are special outside double quotes,
    % (variable expansion), a double quote and line breaks anywhere; '^' escapes
    the next character, single quotes and backslashes are ordinary.
    """
    quoted = False
    i = 0
    while i < end:
        c = script[i]
        inside = i >= start
        if c == '"':
            if inside:
                return True
            quoted = not quoted
        elif inside and c in "%\n\r":
            return True
        elif not quoted:
            if inside and c in "&|<>^":
                return True
            if c == "^":
                i += 1
        i += 1
    return False


def _shell_breakout(script: str, start: int, end: int) -> bool:
    """
    Whether an input at [start, end) of a POSIX shell script escapes its quoting:
    a metacharacter outside quotes, a closing quote, or an expansion inside
    double quotes.
    """
    quote = ""
    i = 0
    while i < end:
        c = script[i]
        inside = i >= start
        if quote == "'":
            if c == "'":
                if inside:
                    return True
                quote = ""
        elif quote:
            if inside and c in '"`$':
                return True
            if c == '"':
                quote = ""
            elif c == "\\":
                i += 1
        else:
            if inside and c in ";|&`$()<>\n\r":
                return True
            if c in "'\"":
                quote = c
            elif c == "\\":
                i += 1
        i += 1
    return False


def _command_line(
    args: "Any", shell: bool
) -> "Tuple[str, List[str], Optional[str], bool]":
    """
    (program, arguments, shell script, script is parsed by cmd.exe) of a command
    given like to subprocess.run.
    """
    single = isinstance(args, (str, bytes)) or hasattr(args, "__fspath__")
    parts = [os.fsdecode(a) for a in ([args] if single else args)]
    if shell:
        script = subprocess.list2cmdline(parts) if _windows and not single else parts[0]
        return "", [], script, _windows
    if single and _windows:
        # CreateProcess splits the string itself.
        text = parts[0].lstrip()
        if text.startswith('"'):
            program, _, rest = text[1:].partition('"')
        else:
            program, _, rest = text.partition(" ")
        parts = [program, *rest.split(" ")]
    program, arguments = parts[0], parts[1:]
    base = re.split(r"[/\\]", program)[-1].lower()
    cmd_rules = _windows and (
        base in ("cmd", "cmd.exe") or base.endswith((".bat", ".cmd"))
    )
    if base in _SHELLS:
        for i, argument in enumerate(arguments[:-1]):
            if argument.lower() in _SCRIPT_FLAGS:
                return program, arguments, " ".join(arguments[i + 1 :]), cmd_rules
    elif cmd_rules:
        # Windows runs batch files through cmd.exe.
        return program, arguments, " ".join(arguments), True
    return program, arguments, None, False


def check_command(args: "Union[Path, Sequence[Path]]", shell: bool = False) -> None:
    """
    Checks a command about to run, given like to subprocess.run: an input of the
    current request that reaches a shell script with metacharacters, names the
    program, or is passed as an option ("-o...").
    """

    def find(agent: "Agent", request: "Optional[Request]") -> "Iterator[Hit]":
        if request is None or not request.inputs:
            return
        program, arguments, script, cmd_rules = _command_line(args, shell)
        breakout = _cmd_breakout if cmd_rules else _shell_breakout
        for location, name, value in request.inputs:
            if not value:
                continue
            if value == program or (shell and value == script):
                yield "cmdi.sink_binary", location, name, sample(value, 0, len(value))
            if script is not None:
                for start in _occurrences(script, value):
                    end = start + len(value)
                    if breakout(script, start, end):
                        yield (
                            "cmdi.sink_shell",
                            location,
                            name,
                            sample(script, start, end),
                        )
            elif value in arguments and _OPTION.match(value):
                yield (
                    "cmdi.sink_argument",
                    location,
                    name,
                    sample(value, 0, len(value)),
                )

    _check("exec", find)


def run(args: "Any", **kwargs: "Any") -> "subprocess.CompletedProcess[Any]":
    """subprocess.run after :py:func:`check_command`."""
    check_command(args, shell=bool(kwargs.get("shell")))
    return subprocess.run(args, **kwargs)


def popen(args: "Any", **kwargs: "Any") -> "subprocess.Popen[Any]":
    """subprocess.Popen after :py:func:`check_command`."""
    check_command(args, shell=bool(kwargs.get("shell")))
    return subprocess.Popen(args, **kwargs)


# ------------------------------------------------------------ files


def _path_taints(
    request: "Optional[Request]", path: str, harmful: "Callable[[str], bool]"
) -> "List[Tuple[str, str]]":
    """
    The inputs contained in a path, longest first: those that are harmful by
    themselves, or else the longest one.
    """
    found = sorted(
        (e for e in request.inputs if len(e[2]) >= 2 and e[2] in path)
        if request
        else (),
        key=lambda e: -len(e[2]),
    )
    chosen = [e for e in found if harmful(e[2])] or found[:1]
    return [(location, name) for location, name, _ in chosen]


def _leaves_directory(value: str) -> bool:
    return os.path.isabs(value) or ".." in re.split(r"[/\\]", value)


def _is_under(path: str, root: str) -> bool:
    path, root = os.path.normcase(path), os.path.normcase(root)
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def check_path(path: "Path", base: "Optional[Path]" = None) -> str:
    """
    Returns the cleaned path, joined to base when there is one. A path that leaves
    base (also through a symbolic link) or contains a NUL byte is a detection
    whether or not it came from the request. Without a base only NUL bytes and
    ".." segments that came from the request are.
    """
    name = os.fsdecode(path)
    root = os.path.abspath(os.fsdecode(base)) if base else ""
    full = os.path.normpath(os.path.join(root, name))

    def find_null(agent: "Agent", request: "Optional[Request]") -> "Iterator[Hit]":
        if "\0" not in name:
            return
        taints = _path_taints(request, name, lambda value: "\0" in value)
        for location, param in taints or [("", "")]:
            yield (
                "traversal.sink_null_byte",
                location,
                param,
                sample(name, 0, len(name)),
            )

    def find_escape(agent: "Agent", request: "Optional[Request]") -> "Iterator[Hit]":
        taints = _path_taints(request, name, _leaves_directory)
        if not root:
            escapes = bool(taints) and ".." in re.split(r"[/\\]", name)
        else:
            escapes = not _is_under(full, root) or (
                "\0" not in name
                and not _is_under(os.path.realpath(full), os.path.realpath(root))
            )
        if not escapes:
            return
        for location, param in taints or [("", "")]:
            yield "traversal.sink_escape", location, param, sample(name, 0, len(name))

    _check("file", find_null)
    _check("file", find_escape)
    return full


def open_file(
    path: "Path", mode: str = "r", base: "Optional[Path]" = None, **kwargs: "Any"
) -> "IO[Any]":
    """The built-in open after :py:func:`check_path`."""
    return open(check_path(path, base), mode, **kwargs)


# ------------------------------------------------------------ outgoing HTTP


def _hosts(url: str) -> "List[str]":
    """
    The host of a URL as the common clients may read it: they disagree about
    backslashes, percent-encoding and Unicode digits.
    """
    hosts = []
    try:
        hosts.append(urlsplit(url).hostname)
    except ValueError:
        pass
    found = url_host(url.strip().lower())
    hosts.append(found[0] if found else None)
    hosts += [unicodedata.normalize("NFKC", unquote(h)) for h in hosts if h]
    return list(dict.fromkeys(h for h in hosts if h))


def _host_taints(request: "Optional[Request]", host: str) -> "List[Tuple[str, str]]":
    """
    The inputs a host came from: one that contains it ("http://169.254.169.254/")
    or a dotted one that it contains ("evil.example").
    """
    taints = []
    for location, name, value in request.inputs if request else ():
        v = value.lower()
        if host in v or (len(v) >= 4 and ("." in v or ":" in v) and v in host):
            taints.append((location, name))
    return taints


def check_url(url: "Any", resolve: bool = True) -> None:
    """
    Checks the URL of an outgoing request whose host came from the current request
    (every one with ``ssrf="always"``): it must not point to a loopback, private,
    link-local or cloud metadata address.

    With resolve, the addresses of a host name are checked too. That is a blocking
    DNS lookup, only made for the hosts described above. The HTTP client resolves
    the name again, so a name that changes in between is not detected.
    """

    def find(agent: "Agent", request: "Optional[Request]") -> "Iterator[Hit]":
        text = str(url)
        for host in _hosts(text):
            host = host.lower()
            taints = _host_taints(request, host)
            if not taints and agent.state.ssrf != "always":
                continue
            internal, metadata = classify_host(host)
            snippet = text
            if not internal and resolve and parse_host_ip(host) is None:
                try:
                    found = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
                except (OSError, UnicodeError):
                    continue
                for address in {str(info[4][0]) for info in found}:
                    ip = parse_host_ip(address)
                    if ip is not None and classify_ip(ip)[0]:
                        internal, metadata = classify_ip(ip)
                        snippet = "%s -> %s" % (text, ip)
                        break
            if internal:
                rule = "ssrf.sink_metadata" if metadata else "ssrf.sink_internal"
                for location, param in taints or [("", "")]:
                    yield rule, location, param, sample(snippet, 0, len(snippet))

    _check("http", find)
