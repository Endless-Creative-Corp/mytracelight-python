"""Configuration, remote settings and reporting of the runtime protection."""

import hashlib
import ipaddress
import json
import os
import re
import time
import uuid
import weakref
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from threading import Event, Lock, Thread
from typing import TYPE_CHECKING
from urllib.parse import quote
from urllib.request import getproxies, proxy_bypass

import certifi
import urllib3

import mytracelight_sdk
from mytracelight_sdk.rasp._detect import (
    CATEGORIES,
    DECOY,
    HEADER,
    INPUT,
    RULES,
    SINK,
    USER_AGENT,
)
from mytracelight_sdk.rasp._normalize import decode
from mytracelight_sdk.utils import Dsn, capture_internal_exceptions, logger

if TYPE_CHECKING:
    from typing import (
        Any,
        Callable,
        Dict,
        List,
        Mapping,
        Optional,
        Sequence,
        Tuple,
        Union,
    )

    from mytracelight_sdk._types import Event as MyTraceLightEvent
    from mytracelight_sdk.rasp._detect import IPAddress, Rule
    from mytracelight_sdk.rasp._request import Request

MODES = ("off", "monitor", "block")
DEFAULT_MAX_BODY_BYTES = 64 * 1024
DEFAULT_INSPECT_HEADERS = (
    "referer",
    "x-forwarded-host",
    "x-original-url",
    "x-rewrite-url",
)
LOCATIONS = ("query", "path", "header", "cookie", "form", "json", "body")
MAX_REMOTE_CONFIG_BYTES = 1 << 20
MAX_DECOYS = 500
DECOY_VALUE_LENGTH = (16, 256)

_TRIM = " \t\r\n\f\v"
_ASCII_LOWER = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")

# Set on the segment of a request with a detection, so that server-side
# scanning can skip requests that were already reported.
REPORTED_ATTRIBUTE = "mytracelight.rasp.reported"


def parse_mode(value: "Any") -> str:
    mode = value.strip().lower() if isinstance(value, str) else value
    mode = {"": "monitor", "report": "monitor", "disabled": "off"}.get(mode, mode)
    if mode not in MODES:
        raise ValueError("rasp: unknown mode %r" % (value,))
    return mode


def _parse_ssrf(value: "Any") -> str:
    if value not in ("tainted", "always"):
        raise ValueError("rasp: unknown ssrf policy %r" % (value,))
    return value


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def decoy_path(path: str) -> str:
    """The form in which decoy paths are compared."""
    return path.strip(_TRIM).translate(_ASCII_LOWER).rstrip("/") or "/"


def hash_decoy_path(path: str) -> str:
    return _sha256(decoy_path(path))


def hash_decoy_value(value: str) -> "Optional[str]":
    """None when the length rules the value out."""
    value = value.strip(_TRIM)
    shortest, longest = DECOY_VALUE_LENGTH
    return _sha256(value) if shortest <= len(value) <= longest else None


@dataclass(frozen=True)
class AllowRule:
    """
    Suppresses detections. Every non-empty field must match. An entry with only
    a route, method or IP skips the inspection of matching requests entirely.
    """

    #: Exact path, or a prefix when it ends with "*" ("/blog/*").
    route: str = ""
    method: str = ""
    #: Client address or CIDR ("10.0.0.0/8").
    ip: str = ""
    #: "location:name" ("json:post.body", "query:q", "header:referer") or a bare
    #: name matching any location. A trailing "*" matches a prefix.
    param: str = ""
    #: Restrict the entry to some detections; empty means all.
    categories: "Sequence[str]" = ()
    rules: "Sequence[str]" = ()
    #: Also apply the entry to sink checks. By default an allowlisted parameter
    #: is not reported by request inspection but still guarded at the sinks.
    include_sinks: bool = False


@dataclass(frozen=True)
class Decoys:
    """
    Bait that no legitimate client uses: paths that nothing links to, and
    credentials of 16 to 256 characters planted where an intruder finds them.
    """

    paths: "Sequence[str]" = ()
    values: "Sequence[str]" = ()


@dataclass(frozen=True)
class RemoteConfig:
    """Polling of the project's runtime protection settings."""

    org: str
    project: str
    #: Seconds between polls.
    interval: float = 60.0
    #: Defaults to the DSN the SDK was initialized with.
    dsn: "Optional[str]" = None
    timeout: float = 10.0


@dataclass(frozen=True)
class Detection:
    """One rule hit."""

    rule: str
    category: str
    severity: str
    score: int
    #: The input ("query", "q"); for sink detections, the one that reached the
    #: sink (empty when none did).
    location: str
    param: str
    #: Redacted snippet of the payload.
    sample: str
    #: "sql", "exec", "file" or "http"; empty for request inspection.
    sink: str
    mode: str
    blocked: bool
    method: str
    route: str
    client_ip: str
    user_agent: str
    #: Id of the reported event, also returned to blocked clients as request_id.
    event_id: str


class RaspBlocked(Exception):
    """Raised by the sink checks in block mode."""

    def __init__(self, detection: "Detection") -> None:
        super().__init__(
            "rasp: %s blocked by rule %s (request_id %s)"
            % (detection.sink, detection.rule, detection.event_id)
        )
        self.detection = detection


@dataclass(frozen=True)
class Config:
    """The defaults monitor every category."""

    #: "off", "monitor" or "block", for every category without an entry in
    #: ``categories``.
    mode: str = "monitor"
    categories: "Mapping[str, str]" = field(default_factory=dict)
    #: Rule ids ("xss.dom_sink").
    disabled_rules: "Sequence[str]" = ()
    allowlist: "Sequence[AllowRule]" = ()
    #: Inspected prefix of a body. 0 is the default, a negative value disables
    #: body inspection.
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    #: Headers that get every rule. Other headers, except credentials, are only
    #: checked for Log4Shell and Shellshock, and User-Agent for scanners.
    inspect_headers: "Sequence[str]" = DEFAULT_INSPECT_HEADERS
    #: Header with the client address (first entry), e.g. "X-Forwarded-For". Only
    #: set it behind a proxy that overwrites the header.
    client_ip_header: "Optional[str]" = None
    #: "tainted" checks outgoing requests whose host came from the current
    #: request, "always" checks every one.
    ssrf: str = "tainted"
    #: Bounds of the events sent (0 is the default, negative is unlimited).
    #: Detection and blocking are never rate limited.
    reports_per_minute: int = 60
    report_burst: int = 20
    #: One event per rule, route and parameter in this many seconds.
    dedupe_window: float = 30.0
    block_status: int = 403
    #: Left out of the repr, which may end up in logs.
    decoys: "Decoys" = field(default_factory=Decoys, repr=False)
    remote: "Optional[RemoteConfig]" = None
    #: Called for every detection, including those that are not reported.
    on_detection: "Optional[Callable[[Detection], None]]" = None

    def __post_init__(self) -> None:
        for category in self.categories:
            if category not in CATEGORIES:
                raise ValueError("rasp: unknown category %r" % (category,))
            parse_mode(self.categories[category])
        parse_mode(self.mode)
        _parse_ssrf(self.ssrf)


class _AllowEntry:
    """A compiled AllowRule."""

    def __init__(self, rule: "AllowRule") -> None:
        self.method = rule.method.upper()
        self.prefix = rule.route.endswith("*")
        self.route = rule.route[:-1] if self.prefix else rule.route
        self.network = (
            ipaddress.ip_network(rule.ip.strip(), strict=False) if rule.ip else None
        )
        location, colon, name = rule.param.lower().partition(":")
        if not colon or location not in LOCATIONS:
            location, name = "", rule.param.lower()
        self.location = location
        self.param_prefix = name.endswith("*")
        self.param = name[:-1] if self.param_prefix else name
        self.categories = frozenset(rule.categories)
        self.rules = frozenset(rule.rules)
        self.include_sinks = rule.include_sinks
        self.request_only = not (rule.param or rule.categories or rule.rules)

    def match_request(self, method: str, route: str, ip: "Optional[IPAddress]") -> bool:
        if self.method and self.method != method.upper():
            return False
        if self.prefix:
            if not route.startswith(self.route):
                return False
        elif self.route and route != self.route:
            return False
        return self.network is None or (ip is not None and ip in self.network)

    def match_detection(
        self, rule: "Rule", location: str, param: str, sink: bool
    ) -> bool:
        if sink and not self.include_sinks:
            return False
        if self.categories and rule.category not in self.categories:
            return False
        if self.rules and rule.id not in self.rules:
            return False
        if self.location and self.location != location:
            return False
        if self.param_prefix:
            return param.lower().startswith(self.param)
        if self.param or self.location:
            return param.lower() == self.param
        return True


class State:
    """The compiled, immutable effective configuration."""

    def __init__(
        self, config: "Config", decoys: "Optional[Tuple[List[str], List[str]]]" = None
    ) -> None:
        """decoys: hashes of paths and values that replace those of the config."""
        self.max_body = config.max_body_bytes or DEFAULT_MAX_BODY_BYTES
        self.ssrf = config.ssrf
        self.block_status = config.block_status
        self.client_ip_header = (config.client_ip_header or "").lower()
        self.inspect_headers = frozenset(h.lower() for h in config.inspect_headers)

        default = parse_mode(config.mode)
        by_category = {
            c: parse_mode(config.categories.get(c, default)) for c in CATEGORIES
        }
        disabled = frozenset(config.disabled_rules)
        self.modes: "Dict[str, str]" = {
            rule.id: "off" if rule.id in disabled else by_category[rule.category]
            for rule in RULES.values()
        }

        paths, values = decoys or _hash_decoys(config.decoys)
        self.decoy_paths = frozenset(paths if self.modes["decoy.path"] != "off" else ())
        self.decoy_values = frozenset(
            values if self.modes["decoy.credential"] != "off" else ()
        )
        self.all_off = not (self.decoy_paths or self.decoy_values) and all(
            m == "off" for c, m in by_category.items() if c != "decoy"
        )

        active = [
            r for r in RULES.values() if r.scope != SINK and self.modes[r.id] != "off"
        ]
        any_header = [r for r in active if r.scope == HEADER]
        #: Active rules by kind of value.
        self.rules: "Dict[str, List[Rule]]" = {
            INPUT: [r for r in active if r.scope in (INPUT, HEADER)],
            HEADER: any_header,
            USER_AGENT: any_header + [r for r in active if r.scope == USER_AGENT],
        }

        self.allow: "List[_AllowEntry]" = []
        for rule in config.allowlist:
            try:
                self.allow.append(_AllowEntry(rule))
            except ValueError as e:
                logger.warning("[RASP] Ignoring allowlist entry: %s", e)

    def skip_request(self, method: str, route: str, ip: "Optional[IPAddress]") -> bool:
        return any(
            e.request_only and e.match_request(method, route, ip) for e in self.allow
        )

    def allowed(
        self,
        rule: "Rule",
        location: str,
        param: str,
        method: str,
        route: str,
        ip: "Optional[IPAddress]",
        sink: bool,
    ) -> bool:
        return any(
            e.match_detection(rule, location, param, sink)
            and e.match_request(method, route, ip)
            for e in self.allow
        )


def _strings(value: "Any") -> "Tuple[str, ...]":
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError("rasp: expected a list of strings")
    return tuple(value)


def _hash_decoys(decoys: "Decoys") -> "Tuple[List[str], List[str]]":
    paths = [hash_decoy_path(p) for p in decoys.paths]
    values = [h for h in map(hash_decoy_value, decoys.values) if h]
    if len(values) < len(decoys.values):
        logger.warning("[RASP] Ignoring decoy values not 16 to 256 characters long")
    if max(len(paths), len(values)) > MAX_DECOYS:
        logger.warning("[RASP] Only the first %d decoys are used", MAX_DECOYS)
    return paths[:MAX_DECOYS], values[:MAX_DECOYS]


def _remote_decoys(
    doc: "Dict[str, Any]",
) -> "Optional[Tuple[List[str], List[str]]]":
    decoys = doc.get("decoys")
    if not isinstance(decoys, dict):
        return None

    def hashes(key: str) -> "List[str]":
        entries = decoys.get(key)
        valid = [
            e
            for e in (entries if isinstance(entries, list) else ())
            if isinstance(e, str) and _SHA256_HEX.fullmatch(e)
        ]
        return valid[:MAX_DECOYS]

    return hashes("paths"), hashes("values")


def _merge_remote(local: "Config", doc: "Dict[str, Any]") -> "Config":
    """
    Applies the server's settings. Absent fields keep the local value; the
    allowlist and disabled rules are added to the local ones.
    """
    changes: "Dict[str, Any]" = {}
    mode = doc.get("mode")
    categories = doc.get("categories") or {}
    if mode is not None or categories:
        # A remote default mode overrides local per-category modes unless the
        # server sets them too.
        merged = {} if mode is not None else dict(local.categories)
        merged.update({c: m for c, m in categories.items() if c in CATEGORIES})
        changes["categories"] = merged
    if mode is not None:
        changes["mode"] = mode
    changes["disabled_rules"] = (
        *local.disabled_rules,
        *_strings(doc.get("disabledRules")),
    )
    allowlist = list(local.allowlist)
    for entry in doc.get("allowlist") or ():
        text = {k: entry.get(k) or "" for k in ("route", "method", "ip", "param")}
        if not all(isinstance(v, str) for v in text.values()):
            raise ValueError("rasp: invalid allowlist entry")
        allowlist.append(
            AllowRule(
                categories=_strings(entry.get("categories")),
                rules=_strings(entry.get("rules")),
                include_sinks=entry.get("includeSinks") is True,
                **text,
            )
        )
    changes["allowlist"] = tuple(allowlist)
    if doc.get("ssrf") is not None:
        changes["ssrf"] = doc["ssrf"]
    if doc.get("maxBodyBytes") is not None:
        changes["max_body_bytes"] = int(doc["maxBodyBytes"])
    return replace(local, **changes)


class Limiter:
    """
    Bounds the events sent: one per key in the dedupe window, and a token bucket
    overall.
    """

    def __init__(self, config: "Config") -> None:
        self.rate = (config.reports_per_minute or 60) / 60.0
        self.burst = float(config.report_burst or 20)
        self.window = config.dedupe_window or 30.0
        self._tokens = self.burst
        self._last: "Optional[float]" = None
        # key -> [end of the window, suppressed hits]
        self._seen: "Dict[Any, List[Any]]" = {}
        self.reset_lock()

    def reset_lock(self) -> None:
        self._lock = Lock()

    def allow(self, key: "Any", now: float, always: bool = False) -> "Tuple[bool, int]":
        """
        Whether to send, and the number of hits suppressed since the last event.
        With always only the dedupe window applies.
        """
        if self.rate < 0 and not always:
            return True, 0
        with self._lock:
            if self._last is not None:
                elapsed = now - self._last
                self._tokens = min(self.burst, self._tokens + elapsed * self.rate)
            self._last = now
            entry = self._seen.get(key)
            if entry is None:
                if len(self._seen) >= 4096:
                    self._seen = {k: e for k, e in self._seen.items() if e[0] >= now}
                    if len(self._seen) >= 16384:
                        self._seen = {}
                entry = self._seen[key] = [now, 0]
            if now < entry[0] or (self._tokens < 1 and not always):
                entry[1] += 1
                return False, 0
            if not always:
                self._tokens -= 1
            suppressed = entry[1]
            entry[0], entry[1] = now + self.window, 0
            return True, suppressed


_agents: "weakref.WeakSet[Agent]" = weakref.WeakSet()


def _reset_agents_after_fork() -> None:
    for agent in list(_agents):
        agent._reset_after_fork()


# The child of a fork has no polling thread and may inherit held locks.
if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_agents_after_fork)


class Agent:
    """Holds the effective configuration and reports detections."""

    def __init__(self, config: "Optional[Config]" = None) -> None:
        self._config = config or Config()
        self._remote_doc: "Optional[Dict[str, Any]]" = None
        self._limiter = Limiter(self._config)
        self._closed = False
        self._reset_after_fork()
        self.state = State(self._config)
        _agents.add(self)
        self.ensure_polling()

    def _reset_after_fork(self) -> None:
        self._lock = Lock()
        self._stop = Event()
        self._thread: "Optional[Thread]" = None
        self._limiter.reset_lock()

    def update(self, config: "Config") -> None:
        """Replaces the local configuration; remote settings still apply."""
        with self._lock:
            self._apply(config, self._remote_doc)
            self._limiter = Limiter(config)
        self.ensure_polling()

    def _apply(self, config: "Config", doc: "Optional[Dict[str, Any]]") -> None:
        # Compiled first: invalid settings must leave everything unchanged.
        self.state = (
            State(_merge_remote(config, doc), _remote_decoys(doc))
            if doc
            else State(config)
        )
        self._config = config
        self._remote_doc = doc

    def close(self) -> None:
        """Stops polling the remote settings."""
        self._closed = True
        self._stop.set()

    def ensure_polling(self) -> None:
        """Starts the polling thread when this process has none."""
        if self._config.remote is None or self._thread is not None or self._closed:
            return
        with self._lock:
            if self._thread is not None:
                return
            self._thread = Thread(
                name="mytracelight.rasp", target=self._poll, args=(self._stop,)
            )
            self._thread.daemon = True
            try:
                self._thread.start()
            except RuntimeError:
                # The interpreter is shutting down.
                self._closed = True

    def _poll(self, stop: "Event") -> None:
        while not stop.is_set():
            try:
                self.refresh()
            except Exception as e:
                logger.debug("[RASP] Remote configuration not loaded: %s", e)
            remote = self._config.remote
            interval = remote.interval if remote else 0
            stop.wait(interval if interval > 0 else 60.0)

    def refresh(self) -> None:
        """
        Fetches the remote settings once. Raises on failure, and the current
        configuration (local, or the last remote one received) stays in effect.
        """
        remote = self._config.remote
        if remote is None:
            raise ValueError("rasp: no remote configuration")
        doc = _fetch_config(remote)
        with self._lock:
            self._apply(self._config, doc)

    def detect(
        self,
        request: "Optional[Request]",
        rule: "Rule",
        location: str,
        param: str,
        sample: str,
        sink: str = "",
    ) -> "Detection":
        """Applies the mode to a rule hit and reports it."""
        mode = self.state.modes[rule.id]
        detection = Detection(
            rule=rule.id,
            category=rule.category,
            severity=rule.severity,
            score=rule.score,
            location=location,
            param=param,
            sample=sample,
            sink=sink,
            mode=mode,
            blocked=mode == "block",
            method=request.method if request else "",
            route=request.route if request else "",
            client_ip=str(request.ip) if request and request.ip else "",
            user_agent=request.user_agent if request else "",
            event_id=uuid.uuid4().hex,
        )
        # A failure to report must not undo the decision to block.
        with capture_internal_exceptions():
            # Marked even when the event itself is rate limited: an earlier event
            # already covers the attack.
            span = mytracelight_sdk.get_current_scope().span
            segment = getattr(span, "_segment", span)
            if segment is not None:
                segment.set_attribute(REPORTED_ATTRIBUTE, "1")
        with capture_internal_exceptions():
            if self._config.on_detection is not None:
                self._config.on_detection(detection)
        with capture_internal_exceptions():
            route = detection.route
            decoy = rule.scope == DECOY
            if decoy:
                # Spellings of one path must not each get past the report limit.
                route = decoy_path(decode(route))
            key = (detection.rule, route[:200], detection.param[:200])
            send, suppressed = self._limiter.allow(key, time.monotonic(), decoy)
            if send:
                _send(detection, suppressed)
        return detection


def _fetch_config(remote: "RemoteConfig") -> "Dict[str, Any]":
    options = mytracelight_sdk.get_client().options
    dsn = remote.dsn or options.get("dsn")
    if not dsn:
        raise ValueError("rasp: remote config needs a DSN")
    parsed = Dsn(dsn)
    url = "%s://%s%sapi/0/projects/%s/%s/rasp/config/" % (
        parsed.scheme,
        parsed.netloc,
        parsed.path,
        quote(remote.org, safe=""),
        quote(remote.project, safe=""),
    )

    pool_options: "Dict[str, Any]" = {
        "cert_reqs": "CERT_REQUIRED",
        "ca_certs": options.get("ca_certs") or certifi.where(),
        "timeout": urllib3.Timeout(total=remote.timeout),
        "retries": urllib3.Retry(total=3, connect=0, read=0, status=0, other=0),
    }
    proxy = options.get("%s_proxy" % parsed.scheme)
    if proxy is None and not proxy_bypass(parsed.host):
        proxy = getproxies().get(parsed.scheme)
    pool: "Union[urllib3.PoolManager, urllib3.ProxyManager]" = (
        urllib3.ProxyManager(proxy, **pool_options)
        if proxy
        else urllib3.PoolManager(**pool_options)
    )
    with pool:
        response = pool.request(
            "GET",
            url,
            headers={"Authorization": "DSN %s" % dsn, "Accept": "application/json"},
            preload_content=False,
        )
        try:
            if response.status != 200:
                raise ValueError("rasp: remote config: HTTP %s" % response.status)
            body = response.read(MAX_REMOTE_CONFIG_BYTES, decode_content=True)
        finally:
            response.close()
    doc = json.loads(body.decode("utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("rasp: remote config: expected an object")
    return doc


def _send(d: "Detection", suppressed: int) -> None:
    if not mytracelight_sdk.get_client().is_active():
        return
    action = "blocked" if d.blocked else "detected"
    tags = {
        "mytracelight.rasp": "1",
        "rasp.rule": d.rule,
        "rasp.category": d.category,
        "rasp.blocked": "true" if d.blocked else "false",
    }
    if d.sink:
        tags["rasp.sink"] = d.sink
    context: "Dict[str, Any]" = {
        "rule": d.rule,
        "category": d.category,
        "severity": d.severity,
        "score": d.score,
        "blocked": d.blocked,
        "mode": d.mode,
        "location": d.location,
        "param": d.param,
        "sample": d.sample,
        "sink": d.sink,
        "route": d.route,
        "method": d.method,
        "client_ip": d.client_ip,
        "user_agent": d.user_agent,
        "suppressed": suppressed,
    }
    event: "MyTraceLightEvent" = {
        "event_id": d.event_id,
        "level": "warning",
        "logger": "mytracelight.rasp",
        "message": "RASP %s %s in %s" % (action, d.rule, d.sink or d.location),
        "fingerprint": ["mytracelight-rasp", d.rule, d.route],
        "tags": tags,
        "contexts": {"rasp": context},
        # Keeps attach_stacktrace from adding local variables with raw request data.
        "threads": {"values": []},
    }
    if d.client_ip:
        event["user"] = {"ip_address": d.client_ip}

    def only_redacted_request(
        event: "MyTraceLightEvent", hint: "Dict[str, Any]"
    ) -> "MyTraceLightEvent":
        # The framework integrations attach the URL, headers and body, which
        # hold the payload that the sample redacts.
        event.pop("request", None)
        if d.route:
            event["request"] = {"method": d.method, "url": d.route}
            event["transaction"] = "%s %s" % (d.method, d.route)
        return event

    with mytracelight_sdk.new_scope() as scope:
        trace = scope.get_trace_context()
        context["trace_id"] = trace.get("trace_id")
        context["span_id"] = trace.get("span_id")
        scope.add_event_processor(only_redacted_request)
        scope.capture_event(event)


_default_agent: "Optional[Agent]" = None
_default_lock = Lock()

#: The request being handled, for the sink checks.
current_request: "ContextVar[Optional[Request]]" = ContextVar(
    "mytracelight_rasp_request", default=None
)


def init(config: "Optional[Config]" = None, **options: "Any") -> "Agent":
    """
    Creates the default agent, used by the sink checks outside a request and by
    the middlewares without an explicit agent. Takes a :py:class:`Config` or its
    fields as keyword arguments.
    """
    global _default_agent
    if config is not None and options:
        raise TypeError("rasp: pass either a Config or its fields")
    agent = Agent(config or Config(**options))
    previous, _default_agent = _default_agent, agent
    if previous is not None:
        previous.close()
    return agent


def get_agent() -> "Agent":
    """The default agent; without :py:func:`init`, one that monitors everything."""
    global _default_agent
    if _default_agent is None:
        with _default_lock:
            if _default_agent is None:
                _default_agent = Agent()
    return _default_agent
