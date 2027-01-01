"""WSGI and ASGI middlewares."""

import io
import json
import sys
from http.client import responses
from typing import TYPE_CHECKING, NamedTuple
from urllib.parse import quote

from mytracelight_sdk._werkzeug import _get_headers
from mytracelight_sdk.rasp._agent import RaspBlocked, current_request, get_agent
from mytracelight_sdk.rasp._request import Request, inspects_body, parse_client_ip
from mytracelight_sdk.utils import capture_internal_exceptions

if TYPE_CHECKING:
    from typing import (
        Any,
        Awaitable,
        Callable,
        Dict,
        Iterable,
        Iterator,
        List,
        Optional,
        Tuple,
    )

    from mytracelight_sdk.rasp._agent import Agent, Detection

REQUEST_ID_HEADER = "X-MyTraceLight-Request-Id"
READ_SIZE = 64 * 1024


class BlockResponse(NamedTuple):
    """The response to a blocked request. Flask views can return it as it is."""

    body: bytes
    status: int
    headers: "Dict[str, str]"


def _block_response(agent: "Agent", detection: "Detection") -> "BlockResponse":
    body = json.dumps(
        {
            "error": "request blocked by application security policy",
            "request_id": detection.event_id,
        },
        separators=(",", ":"),
    ).encode("ascii")
    headers = {
        "Content-Type": "application/json",
        "Content-Length": str(len(body)),
        REQUEST_ID_HEADER: detection.event_id,
    }
    return BlockResponse(body, agent.state.block_status, headers)


def block_response(error: "RaspBlocked") -> "BlockResponse":
    """
    The response for a blocked sink check, for the error handler of frameworks
    that turn exceptions into a 500 before the middleware sees them.
    """
    request = current_request.get()
    return _block_response(request.agent if request else get_agent(), error.detection)


def _query_text(raw: bytes) -> str:
    return raw.decode("utf-8", "replace")


# ------------------------------------------------------------ WSGI


class _ReplayInput:
    """wsgi.input with the bytes already read put back in front."""

    def __init__(self, head: bytes, tail: "Any") -> None:
        self._head = io.BytesIO(head)
        self._tail = tail

    def read(self, size: "Optional[int]" = -1) -> bytes:
        if size is None or size < 0:
            return self._head.read() + self._tail.read()
        data = self._head.read(size)
        if len(data) < size:
            data += self._tail.read(size - len(data))
        return data

    def readline(self, size: "Optional[int]" = -1) -> bytes:
        limit = -1 if size is None else size
        line = self._head.readline(limit)
        if line.endswith(b"\n") or len(line) == limit:
            return line
        if limit < 0:
            return line + self._tail.readline()
        return line + self._tail.readline(limit - len(line))

    def readlines(self, hint: "Optional[int]" = -1) -> "List[bytes]":
        lines = []
        total = 0
        for line in self:
            lines.append(line)
            total += len(line)
            if hint is not None and 0 < hint <= total:
                break
        return lines

    def __iter__(self) -> "Iterator[bytes]":
        return iter(self.readline, b"")


def _read_wsgi_body(environ: "Dict[str, Any]", limit: int) -> bytes:
    """Reads up to limit bytes of the body and puts them back."""
    stream = environ.get("wsgi.input")
    if stream is None:
        return b""
    try:
        length = int(environ.get("CONTENT_LENGTH") or -1)
    except ValueError:
        length = -1
    if length < 0 and not environ.get("wsgi.input_terminated"):
        # The server does not mark the end of the body: reading could block
        # forever. Frameworks treat such a body as empty.
        return b""
    wanted = limit if length < 0 else min(limit, length)

    chunks: "List[bytes]" = []
    size = 0
    ended = False
    try:
        while size < wanted and not ended:
            chunk = stream.read(min(wanted - size, READ_SIZE))
            chunks.append(chunk)
            size += len(chunk)
            ended = not chunk
    except Exception:
        # A broken connection or encoding: the app gets the same error when it
        # reads past what was received.
        pass
    body = b"".join(chunks)
    if ended or size == length:
        environ["wsgi.input"] = io.BytesIO(body)
    elif body:
        environ["wsgi.input"] = _ReplayInput(body, stream)
    return body


def _begin_wsgi(agent: "Agent", environ: "Dict[str, Any]") -> "Optional[Request]":
    """Inspects everything but the body."""
    path = environ.get("RAW_URI") or environ.get("REQUEST_URI") or ""
    if not path.startswith("/"):
        path = quote(
            (environ.get("SCRIPT_NAME", "") + environ.get("PATH_INFO", "")).encode(
                "latin-1", "replace"
            )
        )
    path = path.partition("?")[0]
    headers = [(name.lower(), value) for name, value in _get_headers(environ)]
    ip_header = agent.state.client_ip_header
    request = Request.begin(
        agent,
        environ.get("REQUEST_METHOD", ""),
        path,
        parse_client_ip(
            environ.get("REMOTE_ADDR") or "",
            dict(headers).get(ip_header, "") if ip_header else "",
        ),
    )
    if request is None:
        return None
    request.inspect_path(path)
    request.inspect_query(
        _query_text(environ.get("QUERY_STRING", "").encode("latin-1", "replace"))
    )
    for name, value in headers:
        if name == "cookie":
            request.inspect_cookies(value)
        else:
            request.inspect_header(name, value)
    return request


class RaspWsgiMiddleware:
    """
    Inspects requests before they reach a WSGI application (Flask, Django). Place
    it inside ``MyTraceLightWsgiMiddleware``, or an integration that installs it,
    so that detections carry the trace of the request.
    """

    def __init__(
        self, app: "Callable[..., Any]", agent: "Optional[Agent]" = None
    ) -> None:
        self.app = app
        self.agent = agent

    def __call__(
        self, environ: "Dict[str, Any]", start_response: "Callable[..., Any]"
    ) -> "Iterable[bytes]":
        agent = self.agent or get_agent()
        request = blocked = None
        with capture_internal_exceptions():
            request = _begin_wsgi(agent, environ)
        if request is None:
            return self.app(environ, start_response)
        with capture_internal_exceptions():
            content_type = environ.get("CONTENT_TYPE") or ""
            if request.state.max_body >= 0 and inspects_body(content_type):
                body = _read_wsgi_body(environ, request.state.max_body)
                request.inspect_body(content_type, body)
        with capture_internal_exceptions():
            blocked = request.evaluate()
        if blocked is not None:
            return _start_blocked(agent, blocked, start_response)

        token = current_request.set(request)
        try:
            response = self.app(environ, start_response)
        except RaspBlocked as e:
            return _start_blocked(
                agent, e.detection, start_response, exc_info=sys.exc_info()
            )
        finally:
            current_request.reset(token)
        if isinstance(response, (list, tuple)) or (
            # Servers compare the response by identity to send files directly.
            environ.get("wsgi.file_wrapper") and hasattr(response, "fileno")
        ):
            return response
        return _Response(response, request, start_response)


def _start_blocked(
    agent: "Agent",
    detection: "Detection",
    start_response: "Callable[..., Any]",
    exc_info: "Any" = None,
) -> "List[bytes]":
    body, status, headers = _block_response(agent, detection)
    line = "%d %s" % (status, responses.get(status, "Blocked"))
    if exc_info is None:
        start_response(line, list(headers.items()))
    else:
        # The app may have called it already; this replaces unsent headers.
        start_response(line, list(headers.items()), exc_info)
    return [body]


class _Response:
    """Keeps the request available to sink checks while the body is generated."""

    def __init__(
        self, response: "Any", request: "Request", start_response: "Callable[..., Any]"
    ) -> None:
        self._response = response
        self._request = request
        self._start_response = start_response

    def __iter__(self) -> "Iterator[bytes]":
        started = False
        iterator = None
        while True:
            token = current_request.set(self._request)
            try:
                if iterator is None:
                    iterator = iter(self._response)
                chunk = next(iterator)
            except StopIteration:
                return
            except RaspBlocked as e:
                if started:
                    raise
                chunks = _start_blocked(
                    self._request.agent,
                    e.detection,
                    self._start_response,
                    exc_info=sys.exc_info(),
                )
                yield chunks[0]
                return
            finally:
                current_request.reset(token)
            started = started or bool(chunk)
            yield chunk

    def close(self) -> None:
        close = getattr(self._response, "close", None)
        if close is not None:
            token = current_request.set(self._request)
            try:
                close()
            finally:
                current_request.reset(token)


# ------------------------------------------------------------ ASGI


async def _read_asgi_body(
    receive: "Callable[[], Awaitable[Any]]", limit: int
) -> "Tuple[bytes, Callable[[], Awaitable[Any]]]":
    """
    Receives up to limit bytes of the body. Returns them with a receive that
    replays the messages and then goes on with the original one.
    """
    messages: "List[Any]" = []
    chunks: "List[bytes]" = []
    size = 0
    while size < limit:
        message = await receive()
        messages.append(message)
        if message.get("type") != "http.request":
            break
        chunk = message.get("body") or b""
        chunks.append(chunk)
        size += len(chunk)
        if not message.get("more_body"):
            break

    async def replay() -> "Any":
        if messages:
            return messages.pop(0)
        return await receive()

    return b"".join(chunks), replay


def _begin_asgi(
    agent: "Agent", scope: "Dict[str, Any]"
) -> "Tuple[Optional[Request], str]":
    """Inspects everything but the body. Returns the content type too."""
    raw_path = scope.get("raw_path")
    if raw_path:
        path = raw_path.decode("latin-1").partition("?")[0]
    else:
        path = quote(scope.get("path", ""))
    headers = [
        (name.decode("latin-1").lower(), value.decode("latin-1"))
        for name, value in scope.get("headers") or ()
    ]
    by_name = dict(headers)
    ip_header = agent.state.client_ip_header
    client = scope.get("client")
    request = Request.begin(
        agent,
        scope.get("method", ""),
        path,
        parse_client_ip(
            str(client[0]) if client else "",
            by_name.get(ip_header, "") if ip_header else "",
        ),
    )
    if request is not None:
        request.inspect_path(path)
        request.inspect_query(_query_text(scope.get("query_string") or b""))
        for name, value in headers:
            if name == "cookie":
                request.inspect_cookies(value)
            else:
                request.inspect_header(name, value)
    return request, by_name.get("content-type", "")


class RaspAsgiMiddleware:
    """
    Inspects requests before they reach an ASGI application (FastAPI, Starlette,
    Django). Websocket and lifespan scopes are passed through.
    """

    def __init__(
        self, app: "Callable[..., Any]", agent: "Optional[Agent]" = None
    ) -> None:
        self.app = app
        self.agent = agent

    async def __call__(
        self,
        scope: "Dict[str, Any]",
        receive: "Callable[[], Awaitable[Any]]",
        send: "Callable[[Any], Awaitable[None]]",
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        agent = self.agent or get_agent()
        request = blocked = None
        content_type = ""
        with capture_internal_exceptions():
            request, content_type = _begin_asgi(agent, scope)
        if request is None:
            await self.app(scope, receive, send)
            return
        if request.state.max_body >= 0 and inspects_body(content_type):
            body, receive = await _read_asgi_body(receive, request.state.max_body)
            with capture_internal_exceptions():
                request.inspect_body(content_type, body)
        with capture_internal_exceptions():
            blocked = request.evaluate()
        if blocked is not None:
            await _send_blocked(agent, blocked, send)
            return

        started = False

        async def tracking_send(message: "Any") -> None:
            nonlocal started
            started = started or message.get("type") == "http.response.start"
            await send(message)

        token = current_request.set(request)
        try:
            await self.app(scope, receive, tracking_send)
        except RaspBlocked as e:
            if started:
                raise
            await _send_blocked(agent, e.detection, send)
        finally:
            current_request.reset(token)


async def _send_blocked(
    agent: "Agent",
    detection: "Detection",
    send: "Callable[[Any], Awaitable[None]]",
) -> None:
    body, status, headers = _block_response(agent, detection)
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (name.lower().encode("ascii"), value.encode("ascii"))
                for name, value in headers.items()
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})
