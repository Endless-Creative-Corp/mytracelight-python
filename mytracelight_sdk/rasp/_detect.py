"""Rules of the request inspection and of the sink checks.

Detectors run on normalized text (see ``normalize``): ASCII lowercase, decoded,
whitespace runs collapsed to one character. Each returns the (start, end) of its
first match or None. They are kept narrow: a rule needs syntax that ordinary
text does not have (quote + operator, tag + handler, separator + command).
"""

import ipaddress
import re
from typing import TYPE_CHECKING, NamedTuple

if TYPE_CHECKING:
    from typing import Callable, Dict, Optional, Pattern, Tuple, Union

    Span = Optional[Tuple[int, int]]
    Detector = Callable[[str], Span]
    IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

CATEGORIES = (
    "sqli",
    "xss",
    "path_traversal",
    "cmd_injection",
    "ssrf",
    "jndi",
    "template_injection",
    "xxe",
    "scanner",
    "decoy",
)

# Word boundaries for [a-z0-9_]; \b would also treat non-ASCII letters as words.
_B = r"(?<![a-z0-9_])"
_E = r"(?![a-z0-9_])"


def _regex(pattern: str, *needles: str) -> "Detector":
    """Detector of a pattern; the needles are a cheap precondition (any of them)."""
    search = re.compile(pattern, re.DOTALL).search

    def detect(t: str) -> "Span":
        if needles:
            for needle in needles:
                if needle in t:
                    break
            else:
                return None
        m = search(t)
        return m.span(1 if m.re.groups else 0) if m else None

    return detect


def _first(*detectors: "Detector") -> "Detector":
    def detect(t: str) -> "Span":
        for detector in detectors:
            found = detector(t)
            if found:
                return found
        return None

    return detect


# ------------------------------------------------------------ SQL injection

_detect_union = _regex(
    _B + r"union[ \n(]+(?:(?:all|distinct)" + _E + r"[ \n(]*)?select" + _E, "union"
)

_DIGITS = re.compile(r"[0-9]+")
_IDENT = re.compile(r"[a-z_][a-z0-9_]{0,29}")
_COMPARATOR = re.compile(r"[ \n]?(?:!=|<>|<=|>=|==|=|<|>|like" + _E + r")[ \n]?")
_QUOTED_BOOL = re.compile(r"['\"`)][ \n]?(?:(?:or|and|xor)" + _E + r"|\|\||&&)[ \n(]*")
_BARE_OR = re.compile(_B + r"or[ \n](?:(true)" + _E + r"[ \n]?|(?=[0-9]))")


def _operand(t: str, i: int) -> "Tuple[int, bool]":
    """End of a quoted string (maybe left open), number or identifier at i, and
    whether it is an identifier. The end is i when there is none."""
    c = t[i : i + 1]
    if c in ("'", '"'):
        k = t.find(c, i + 1, i + 25)
        if k >= 0:
            return k + 1, False
        return (len(t) if len(t) - i <= 24 else i), False
    m = _DIGITS.match(t, i)
    if m:
        return m.end(), False
    m = _IDENT.match(t, i)
    return (m.end(), True) if m else (i, False)


def _unquote(s: str) -> str:
    if s[:1] in ("'", '"'):
        return s[1:-1] if len(s) >= 2 and s[-1] == s[0] else s[1:]
    return s


def _comparison(t: str, i: int, need_equal: bool) -> "Optional[int]":
    """End of a tautology-shaped `a <op> b` at i."""
    left_end, left_ident = _operand(t, i)
    if left_end == i:
        return None
    op = _COMPARATOR.match(t, left_end)
    if not op:
        return None
    right_end, right_ident = _operand(t, op.end())
    if right_end == op.end():
        return None
    if left_ident or right_ident or need_equal:
        # Identifiers compared with each other are only a test when both sides
        # are the same (`x=x`).
        if _unquote(t[i:left_end]) != _unquote(t[op.end() : right_end]):
            return None
    return right_end


def _detect_tautology(t: str) -> "Span":
    for m in _QUOTED_BOOL.finditer(t):
        end = _comparison(t, m.end(), False)
        if end is not None:
            return m.start(), end
    if "or" not in t:
        return None
    # Unquoted numeric context: `1 or 1=1`, `x or true--`.
    for m in _BARE_OR.finditer(t):
        if m.group(1):
            if m.end() == len(t) or t.startswith(("--", "#", ";"), m.end()):
                return m.span()
        else:
            end = _comparison(t, m.end(), True)
            if end is not None:
                return m.start(), end
    return None


_COMMENT_END = re.compile(
    r"['\"](?<=[a-z0-9_)].)[ );]*(?:--(?=[ \n-]|\Z)|\#)", re.DOTALL
)


def _detect_comment(t: str) -> "Span":
    if "--" not in t and "#" not in t:
        return None
    for m in _COMMENT_END.finditer(t):
        # A real terminator comments out the rest of the statement: little or
        # nothing follows it.
        if len(t) - m.end() <= 16:
            return m.start(), len(t)
    return None


_detect_stacked = _regex(
    r"[;'\"][ \n]?(?:drop|truncate|alter)[ \n](?:table|database|schema)"
    + _E
    + r"|;[ \n]?(?:shutdown"
    + _E
    + r"|(?=exec(?:ute)?"
    + _E
    + r")exec[ \n]?[a-z( ]{0,7}?xp_"
    + r"|insert[ \n]into"
    + _E
    + r"|delete[ \n]from"
    + _E
    + r"|update[ \n][a-z_][a-z0-9_]{0,29}[ \n]set"
    + _E
    + r")"
)

_SLEEP = re.compile(r"sleep[ \n]?\([ \n]?[0-9]")
_TIME_CONTEXT = ("and", "or", "select", "if", "xor", "then", "else", "when")
_TIME_OTHERS = _first(
    _regex(r"benchmark[ \n]?\([ \n]?[0-9]{4,}[ \n]?,", "benchmark"),
    _regex(r"waitfor[ \n]delay[ \n]?'", "waitfor"),
    _regex(r"dbms_pipe\.receive_message", "dbms_pipe"),
)


def _detect_time(t: str) -> "Span":
    if "sleep" in t:
        for m in _SLEEP.finditer(t):
            i = m.start()
            if t.startswith("pg_", max(i - 3, 0)) and i >= 3:
                return i - 3, m.end()
            p = i - 1
            if p >= 0 and (t[p] == "_" or t[p].isalnum() and t[p].isascii()):
                continue
            while p >= 0 and t[p] in " (\n":
                p -= 1
            if p < 0 or t[p] in "'\";|,=":
                return i, m.end()
            # The word before, up to one letter more than the longest keyword.
            q = p
            while q >= 0 and p - q < 7 and "a" <= t[q] <= "z":
                q -= 1
            if t[q + 1 : p + 1] in _TIME_CONTEXT:
                return i, m.end()
    return _TIME_OTHERS(t)


_detect_schema = _first(
    _regex(
        r"information_schema[ \n]?\.[ \n]?(?:tables|columns|schemata|routines)" + _E,
        "information_schema",
    ),
    _regex(
        _B + r"from[ \n](?:mysql\.user|pg_shadow|pg_user|pg_authid|sqlite_master"
        r"|sqlite_schema|sys\.sysobjects|sysobjects|all_tables)" + _E,
        "from",
    ),
    _regex(r"load_file[ \n]?\(", "load_file"),
    _regex(_B + r"into[ \n](?:outfile|dumpfile)" + _E, "into"),
    _regex(r"@@(?:version|datadir)", "@@"),
)

# ------------------------------------------------------------ XSS

_detect_script = _regex(r"<[ \n]?(?:/[ \n]?)?script(?![a-z])", "script")

_HANDLER = re.compile(r"[ /\"'\n]on[a-z]{3,24}[ \n]?=")
_TAG_OPEN = re.compile(r"<[a-z]")


def _detect_handler(t: str) -> "Span":
    if "<" not in t or "on" not in t:
        return None
    for m in _HANDLER.finditer(t):
        # The handler must be inside a tag opened shortly before it.
        low = max(m.start() - 1024, 0)
        tag = _TAG_OPEN.search(t, max(low, t.rfind(">", low, m.start())), m.start())
        if tag:
            return tag.start(), m.end()
    return None


_JS_URI = _regex(
    r"javascript[ \n]?:[ \n]?(?:alert|prompt|confirm|eval|fetch"
    r"|(?:document|window|top|this|self|parent)\.|location|atob|import\("
    r"|settimeout|setinterval|void|[\[('\"`/])",
    "javascript",
)
_VB_URI = _regex(r"vbscript[ \n]?:", "vbscript")
_SRCDOC = re.compile(r"srcdoc[ \n]?=")


def _detect_srcdoc(t: str) -> "Span":
    frame = t.find("<iframe")
    m = _SRCDOC.search(t, frame + 7) if frame >= 0 else None
    return m.span() if m else None


_detect_dom = _first(
    _regex(
        r"document[ \n]?\.[ \n]?(?:(?:cookie|domain)" + _E + r"|write[ \n]?\()",
        "document",
    ),
    _regex(r"\. ?(fromcharcode[ \n]?\()", "fromcharcode"),
)
_detect_data_uri = _regex(
    r"data:(?:text/html|image/svg\+xml|application/x-javascript)", "data:"
)

# ------------------------------------------------------------ path traversal

_SENSITIVE = re.compile(
    r"(?:\A/?|(?<=[/=: \n.])/|(?<=[=: \n.]))"
    r"((?:etc/(?:passwd|shadow|group|hosts)|proc/self/(?:environ|cmdline|maps)"
    r"|windows/win\.ini|boot\.ini|\.ssh/(?:id_rsa|id_ed25519|id_ecdsa|authorized_keys)"
    r"|\.aws/credentials|\.git/config|web-inf/web\.xml|\.htpasswd)"
    + _E
    + r"|windows/system32/)"
)


def _detect_sensitive(t: str) -> "Span":
    if "/" not in t and "\\" not in t and "boot.ini" not in t and ".htpa" not in t:
        return None
    m = _SENSITIVE.search(t.replace("\\", "/"))
    return m.span(1) if m else None


def _detect_deep(t: str) -> "Span":
    if ".." not in t:
        return None
    u = t.replace("\\", "/")
    for needle in ("../../../", "..;/..;/"):
        i = u.find(needle)
        if i >= 0:
            return i, i + len(needle)
    return None


# ------------------------------------------------------------ command injection

_COMMANDS = (
    r"(?:cat[ \n]/(?:etc|proc)/"
    r"|id(?=[;`)&]|\Z)"
    r"|(?:whoami|ifconfig|ipconfig)" + _E + r"|uname[ \n]-[a-z]"
    # Bounded: an unbounded option list would be quadratic on crafted input.
    r"|(?:wget|curl)[ \n](?:-[^ ]{0,128} ){0,8}(?:https?|ftp)://"
    r"|(?:nc|ncat|netcat)[ \n]-[a-z]"
    r"|(?:bash|sh|zsh|dash)[ \n]-[ci]" + _E + r"|(?:powershell|pwsh)[a-z0-9_.]*[ \n]-"
    r"|cmd(?:\.exe)?[ \n]/[ck]" + _E + r"|ping[ \n]-[cn][ \n][0-9]"
    r"|sleep[ \n][0-9]"
    r"|(?:python3?|perl|ruby|php|node)[ \n]-[cer]"
    + _E
    + r"|rm[ \n]-(?:rf|fr)"
    + _E
    + r")"
)
_detect_chain = _regex(
    r"(?:\|\|?|&&?|[;`]|\$\()[ \n]?" + _COMMANDS, ";", "|", "&", "`", "$("
)
_detect_reverse = _first(
    _regex(r"/dev/(?:tcp|udp)/[0-9]", "/dev/"),
    _regex(r"\$\{ifs\}|\$ifs\$9", "ifs"),
    _regex(r"mkfifo[ \n]/tmp/", "mkfifo"),
)
_detect_shellshock = _regex(r"\(\)[ \n]?\{[ \n]?(?::[ \n]?)?;[ \n]?\}[ \n]?;", "()")

# ------------------------------------------------------------ SSRF

_detect_metadata = _regex(
    r"(?<![0-9])(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal"
    r"|100\.100\.100\.200|fd00:ec2::254|2852039166|0xa9fea9fe"
    r"|0251\.0376\.0251\.0376|instance-data\.ec2\.internal)(?![0-9])"
)
_detect_scheme = _regex(
    _B + r"(?:(?:gopher|dict|tftp|file|ldaps?|rmi|expect|phar)://|jar:(?:http|file)"
    r"|netdoc:)",
    ":",
)

_SCHEME = re.compile(r"[a-z0-9+.-]{1,12}://|//")
_HOST_END = re.compile(r"[/?#\\]")


def url_host(t: str) -> "Optional[Tuple[str, int]]":
    """Host, and its end, of a value that is a single absolute or scheme-relative
    URL. ``t`` must be lowercase."""
    t = t.rstrip(" \n")
    m = _SCHEME.match(t)
    if not m or " " in t or "\n" in t:
        return None
    stop = _HOST_END.search(t, m.end())
    end = stop.start() if stop else len(t)
    host = t[m.end() : end].rpartition("@")[2]
    if host.startswith("["):
        host = host[1:].partition("]")[0]
    elif host.count(":") == 1:
        host = host.partition(":")[0]
    return (host, end) if host else None


def _detect_internal(t: str) -> "Span":
    found = url_host(t)
    if found and classify_host(found[0])[0]:
        return 0, found[1]
    return None


_INTERNAL_V4 = tuple(
    ipaddress.IPv4Network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "224.0.0.0/24",
    )
)
_INTERNAL_V6 = tuple(
    ipaddress.IPv6Network(n) for n in ("::/127", "fc00::/7", "fe80::/10")
)
_NAT64 = ipaddress.IPv6Network("64:ff9b::/96")
_METADATA_IPS = frozenset(
    ipaddress.ip_address(a)
    for a in ("169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254")
)
_METADATA_HOSTS = frozenset(
    (
        "metadata.google.internal",
        "metadata",
        "instance-data",
        "instance-data.ec2.internal",
    )
)
_LOCAL_HOSTS = frozenset(
    ("localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback")
)


def unmap(ip: "IPAddress") -> "IPAddress":
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            return ip.ipv4_mapped
        if ip in _NAT64:
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip


def classify_ip(ip: "IPAddress") -> "Tuple[bool, bool]":
    """Whether an address is not public, and whether it is a cloud metadata one."""
    ip = unmap(ip)
    if ip in _METADATA_IPS:
        return True, True
    if isinstance(ip, ipaddress.IPv4Address):
        return any(ip in n for n in _INTERNAL_V4), False
    # Interface-local (ffx1::) and link-local (ffx2::) multicast.
    multicast = ip.packed[0] == 0xFF and ip.packed[1] & 0x0F in (1, 2)
    return multicast or any(ip in n for n in _INTERNAL_V6), False


_V4_PART = re.compile(
    r"0x(?P<hex>[0-9a-f]{1,10})|0(?P<oct>[0-7]{1,11})|(?P<dec>0|[1-9][0-9]{0,11})"
)


def parse_host_ip(host: str) -> "Optional[IPAddress]":
    """An IP literal, including the forms inet_aton accepts (2130706433,
    0x7f000001, 0177.0.0.1, 127.1)."""
    host = host.strip("[]").lower().partition("%")[0]
    if host.endswith("."):
        host = host[:-1]
    if ":" in host:
        try:
            return ipaddress.IPv6Address(host)
        except ValueError:
            return None
    # ipaddress is not used for IPv4: depending on the Python version it reads
    # octal parts as decimal.
    parts = []
    for part in host.split(".", 4):
        m = _V4_PART.fullmatch(part)
        if not m:
            return None
        base = {"hex": 16, "oct": 8, "dec": 10}[m.lastgroup or "dec"]
        parts.append(int(m.group(m.lastgroup or 0), base))
    if len(parts) > 4 or any(p > 0xFF for p in parts[:-1]):
        return None
    if parts[-1] >= 1 << (8 * (5 - len(parts))):
        return None
    value = parts[-1]
    for i, p in enumerate(parts[:-1]):
        value |= p << (24 - 8 * i)
    return ipaddress.IPv4Address(value)


def classify_host(host: str) -> "Tuple[bool, bool]":
    """Whether a host name or IP literal is internal, and whether it is a cloud
    metadata endpoint."""
    h = host.lower()
    if h.endswith("."):
        h = h[:-1]
    if h in _METADATA_HOSTS:
        return True, True
    if h in _LOCAL_HOSTS or h.endswith((".localhost", ".internal", ".local")):
        return True, False
    ip = parse_host_ip(h)
    return classify_ip(ip) if ip else (False, False)


# ------------------------------------------------------------ Log4Shell

_LOOKUP = re.compile(r"\$\{([^{}$]*)\}")


def resolve_lookups(t: str) -> str:
    """Folds Log4j lookups that only produce text (`${lower:j}`, `${::-n}`,
    `${env:X:-d}`) so that an obfuscated `${jndi:` appears verbatim."""
    for _ in range(6):
        changed = False

        def fold(m: "re.Match[str]") -> str:
            nonlocal changed
            inner = m.group(1)
            if inner.startswith(("lower:", "upper:")):
                value = inner[6:]
            elif inner.startswith("date:'") and inner.endswith("'") and len(inner) > 7:
                value = inner[6:-1]
            elif ":-" in inner:
                value = inner.partition(":-")[2]
            else:
                return m.group()
            changed = True
            return value

        t = _LOOKUP.sub(fold, t)
        if not changed:
            break
    return t


def _detect_jndi(t: str) -> "Span":
    i = t.find("${jndi:")
    return (i, i + 7) if i >= 0 else None


# ------------------------------------------------------------ template injection

# `7*7`, `7 * '7'`: the canonical template probe.
_ARITHMETIC = r"[0-9][ '\"]*\*[ '\"]*[0-9]"
_JINJA = re.compile(
    _ARITHMETIC + r"|__|config|self\.|request\.|lipsum|cycler|joiner|namespace"
    r"|\.constructor|\|attr|getattr|popen|subprocess"
    r"|registerundefinedfiltercallback"
)
_EL = re.compile(
    _ARITHMETIC + r"|t\(java|java\.lang|runtime|getclass|forname|processbuilder"
    r"|new java|@java|freemarker"
)
_ERB = re.compile(_ARITHMETIC + r"|system|`|exec|eval|popen|file\.read|io\.|runtime|%x")
_TEMPLATES: "Tuple[Tuple[str, str, int, Pattern[str]], ...]" = (
    ("{{", "}}", 120, _JINJA),
    ("{%", "%}", 120, _JINJA),
    ("${", "}", 120, _EL),
    ("#{", "}", 120, _EL),
    ("*{", "}", 120, _EL),
    ("<%", "%>", 200, _ERB),
)
_TEMPLATE_OTHERS = _first(
    _regex(r"freemarker\.template\.utility\.execute", "freemarker"),
    _regex(r"\?new\(", "?new("),
)


def _detect_template(t: str) -> "Span":
    for open_, close, limit, suspicious in _TEMPLATES:
        i = t.find(open_)
        while i >= 0:
            start = i + len(open_)
            k = t.find(close, start, start + limit + len(close))
            if k >= 0 and suspicious.search(t, start, k):
                if open_ != "${" or not t[start:k].lstrip(" ").startswith("jndi"):
                    return i, k + len(close)
            i = t.find(open_, i + 1)
    return _TEMPLATE_OTHERS(t)


# ------------------------------------------------------------ rules

_SCANNERS = (
    "sqlmap|nikto|nmap scripting engine|masscan|zgrab|nuclei|wpscan|acunetix|netsparker"
    "|dirbuster|gobuster|feroxbuster|fuzz faster u fool|openvas|w3af|arachni|jaeles"
    "|commix|xsstrike|wfuzz|whatweb|havij|appscan|burpcollaborator|dirsearch|nessus"
    "|qualys|skipfish"
)

# Values a rule applies to. INPUT: path, query, form, JSON and text bodies,
# cookies and Config.inspect_headers. HEADER: INPUT plus every non-credential
# header. SINK rules are raised by sink checks, never by request inspection.
INPUT = "input"
HEADER = "header"
USER_AGENT = "user_agent"
SINK = "sink"
# Raised by comparing hashes, without a detector.
DECOY = "decoy"


class Rule(NamedTuple):
    id: str
    category: str
    severity: str
    score: int
    scope: str
    detect: "Optional[Detector]" = None


RULES: "Dict[str, Rule]" = {
    rule.id: rule
    for rule in (
        Rule("sqli.union_select", "sqli", "high", 80, INPUT, _detect_union),
        Rule("sqli.tautology", "sqli", "high", 70, INPUT, _detect_tautology),
        Rule("sqli.stacked_query", "sqli", "high", 85, INPUT, _detect_stacked),
        Rule("sqli.time_based", "sqli", "high", 75, INPUT, _detect_time),
        Rule("sqli.schema_probe", "sqli", "high", 75, INPUT, _detect_schema),
        Rule("sqli.comment_terminator", "sqli", "medium", 55, INPUT, _detect_comment),
        Rule("xss.script_tag", "xss", "high", 70, INPUT, _detect_script),
        Rule("xss.event_handler", "xss", "high", 70, INPUT, _detect_handler),
        Rule(
            "xss.javascript_uri",
            "xss",
            "medium",
            55,
            INPUT,
            _first(_JS_URI, _VB_URI, _detect_srcdoc),
        ),
        Rule("xss.dom_sink", "xss", "medium", 50, INPUT, _detect_dom),
        Rule("xss.data_uri", "xss", "medium", 50, INPUT, _detect_data_uri),
        Rule(
            "traversal.sensitive_file",
            "path_traversal",
            "high",
            85,
            INPUT,
            _detect_sensitive,
        ),
        Rule("traversal.deep", "path_traversal", "medium", 50, INPUT, _detect_deep),
        Rule(
            "traversal.null_byte", "path_traversal", "medium", 55, INPUT, _regex("\0")
        ),
        Rule("cmdi.shell_chain", "cmd_injection", "high", 80, INPUT, _detect_chain),
        Rule(
            "cmdi.reverse_shell",
            "cmd_injection",
            "critical",
            90,
            INPUT,
            _detect_reverse,
        ),
        Rule(
            "cmdi.shellshock",
            "cmd_injection",
            "critical",
            90,
            HEADER,
            _detect_shellshock,
        ),
        Rule("ssrf.cloud_metadata", "ssrf", "high", 80, INPUT, _detect_metadata),
        Rule("ssrf.internal_target", "ssrf", "medium", 60, INPUT, _detect_internal),
        Rule("ssrf.dangerous_scheme", "ssrf", "medium", 60, INPUT, _detect_scheme),
        Rule("jndi.lookup", "jndi", "critical", 95, HEADER, _detect_jndi),
        Rule(
            "ssti.expression", "template_injection", "high", 75, INPUT, _detect_template
        ),
        Rule(
            "xxe.external_entity",
            "xxe",
            "high",
            80,
            INPUT,
            _regex(r"<!entity[^>]{0,385}? (?:system|public)", "<!entity"),
        ),
        Rule("scanner.user_agent", "scanner", "low", 20, USER_AGENT, _regex(_SCANNERS)),
        Rule("sqli.sink_structure", "sqli", "critical", 95, SINK),
        Rule("cmdi.sink_shell", "cmd_injection", "critical", 95, SINK),
        Rule("cmdi.sink_binary", "cmd_injection", "high", 85, SINK),
        Rule("cmdi.sink_argument", "cmd_injection", "medium", 60, SINK),
        Rule("traversal.sink_escape", "path_traversal", "critical", 90, SINK),
        Rule("traversal.sink_null_byte", "path_traversal", "high", 80, SINK),
        Rule("ssrf.sink_internal", "ssrf", "high", 85, SINK),
        Rule("ssrf.sink_metadata", "ssrf", "critical", 95, SINK),
        Rule("decoy.path", "decoy", "critical", 100, DECOY),
        Rule("decoy.credential", "decoy", "critical", 100, DECOY),
    )
}
