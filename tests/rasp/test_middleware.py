import asyncio
import contextvars
import io
import json
import threading

import pytest

try:
    import fastapi
    from fastapi.testclient import TestClient
except ImportError:
    fastapi = None  # type: ignore[assignment, unused-ignore]

import mytracelight_sdk
from mytracelight_sdk import rasp
from mytracelight_sdk.integrations.wsgi import MyTraceLightWsgiMiddleware
from mytracelight_sdk.rasp import (
    REQUEST_ID_HEADER,
    Agent,
    Config,
    RaspAsgiMiddleware,
    RaspWsgiMiddleware,
)
from mytracelight_sdk.rasp import _request as request_module
from mytracelight_sdk.rasp._agent import Limiter

SCRIPT = b"<script>alert(1)</script>"


class Input(io.BytesIO):
    """A socket-like input: reading past the body would block forever."""

    def __init__(self, body, terminated=False):
        super().__init__(body)
        self.terminated = terminated

    def read(self, size=-1):
        if not self.terminated:
            left = len(self.getvalue()) - self.tell()
            assert 0 <= size <= left, "read past the end of the body"
        # Sockets return less than asked for.
        return super().read(min(size, 1000) if size >= 0 else size)


def wsgi(app, method="GET", target="/", body=None, chunked=False, headers=()):
    path, _, query = target.partition("?")
    environ = {
        "REQUEST_METHOD": method,
        "SCRIPT_NAME": "",
        "PATH_INFO": path,
        "RAW_URI": target,
        "QUERY_STRING": query,
        "REMOTE_ADDR": "192.0.2.1",
        "SERVER_NAME": "localhost",
        "SERVER_PORT": "80",
        "wsgi.url_scheme": "http",
        "wsgi.input": Input(body or b"", terminated=chunked),
    }
    if chunked:
        environ["wsgi.input_terminated"] = True
    elif body is not None:
        environ["CONTENT_LENGTH"] = str(len(body))
    for name, value in dict(headers).items():
        key = name.upper().replace("-", "_")
        environ[key if key == "CONTENT_TYPE" else "HTTP_" + key] = value
    started = []

    def start_response(status, headers, exc_info=None):
        started[:] = [int(status.split()[0]), dict(headers)]

    response = app(environ, start_response)
    data = b"".join(response)
    if hasattr(response, "close"):
        response.close()
    return started[0], started[1], data


def asgi(app, method="GET", target="/", body=None, chunked=False, headers=()):
    path, _, query = target.partition("?")
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "raw_path": path.encode(),
        "query_string": query.encode(),
        "client": ("192.0.2.1", 1234),
        "headers": [(k.lower().encode(), v.encode()) for k, v in dict(headers).items()],
    }
    body = body or b""
    size = 1000 if chunked else max(len(body), 1)
    parts = [body[i : i + size] for i in range(0, len(body), size)] or [b""]
    messages = [
        {"type": "http.request", "body": p, "more_body": i < len(parts) - 1}
        for i, p in enumerate(parts)
    ] + [{"type": "http.disconnect"}]
    sent = []

    async def receive():
        return messages.pop(0)

    async def send(message):
        sent.append(message)

    asyncio.run(app(scope, receive, send))
    data = b"".join(m["body"] for m in sent[1:])
    headers = {k.decode().lower(): v.decode() for k, v in sent[0]["headers"]}
    return sent[0]["status"], headers, data


def wsgi_app(handler, agent):
    def app(environ, start_response):
        length = environ.get("CONTENT_LENGTH")
        stream = environ["wsgi.input"]
        if length is not None:
            # Short reads are fine, reads past the end are not.
            body = b""
            while len(body) < int(length):
                body += stream.read(int(length) - len(body))
        else:
            body = stream.read() if environ.get("wsgi.input_terminated") else b""
        result = handler(body)
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [result]

    return RaspWsgiMiddleware(app, agent)


def asgi_app(handler, agent):
    async def app(scope, receive, send):
        body = b""
        while True:
            message = await receive()
            body += message["body"]
            if not message["more_body"]:
                break
        result = handler(body)
        assert (await receive())["type"] == "http.disconnect"
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": result})

    return RaspAsgiMiddleware(app, agent)


@pytest.fixture(params=["wsgi", "asgi"])
def serve(request):
    """serve(config, **request) -> (status, headers, body, handled bodies)"""
    call, wrap = {"wsgi": (wsgi, wsgi_app), "asgi": (asgi, asgi_app)}[request.param]

    def inner(config, handler=lambda body: body, agent=None, **kwargs):
        handled = []

        def handle(body):
            handled.append(body)
            return handler(body)

        status, headers, data = call(wrap(handle, agent or Agent(config)), **kwargs)
        return status, {k.lower(): v for k, v in headers.items()}, data, handled

    return inner


def test_monitor_reports(mytracelight_init, capture_events, serve):
    mytracelight_init()
    events = capture_events()
    status, _, data, _ = serve(
        Config(),
        method="POST",
        target="/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--",
        body=b'{"comment":"hello"}',
        headers={
            "Content-Type": "application/json",
            "User-Agent": "sqlmap/1.7",
            "Authorization": "Bearer ${jndi:ldap://x/a}",
            "X-Api-Key": "${jndi:ldap://x/a}",
        },
    )
    assert (status, data) == (200, b'{"comment":"hello"}')

    by_rule = {e["tags"]["rasp.rule"]: e for e in events}
    assert "scanner.user_agent" in by_rule
    assert "jndi.lookup" not in by_rule, "credentials must not be inspected"
    event = by_rule["sqli.union_select"]
    assert event["tags"]["mytracelight.rasp"] == "1"
    assert event["tags"]["rasp.category"] == "sqli"
    assert event["tags"]["rasp.blocked"] == "false"
    assert event["level"] == "warning"
    assert event["message"] == "RASP detected sqli.union_select in query"
    assert event["transaction"] == "POST /search"
    assert event["request"] == {"method": "POST", "url": "/search"}
    assert "stacktrace" not in json.dumps(event)
    assert event["user"]["ip_address"] == "192.0.2.1"
    assert event["fingerprint"] == ["mytracelight-rasp", "sqli.union_select", "/search"]
    context = event["contexts"]["rasp"]
    assert len(context.pop("trace_id")) == 32
    assert len(context.pop("span_id")) == 16
    assert "union select password" in context.pop("sample")
    assert context == {
        "rule": "sqli.union_select",
        "category": "sqli",
        "severity": "high",
        "score": 80,
        "blocked": False,
        "mode": "monitor",
        "location": "query",
        "param": "q",
        "sink": "",
        "route": "/search",
        "method": "POST",
        "client_ip": "192.0.2.1",
        "user_agent": "sqlmap/1.7",
        "suppressed": 0,
    }


def test_block(mytracelight_init, capture_events, serve):
    mytracelight_init()
    events = capture_events()
    config = Config(mode="block", categories={"scanner": "monitor"})
    status, headers, data, handled = serve(
        config,
        method="POST",
        target="/comments",
        body=b"text=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert status == 403
    assert handled == []
    assert headers["content-type"] == "application/json"
    (event,) = events
    assert json.loads(data) == {
        "error": "request blocked by application security policy",
        "request_id": event["event_id"],
    }
    assert headers[REQUEST_ID_HEADER.lower()] == event["event_id"]
    assert event["contexts"]["rasp"]["blocked"] is True

    # The scanner category only monitors.
    status, _, _, handled = serve(config, headers={"User-Agent": "Nikto/2.5"})
    assert (status, len(handled)) == (200, 1)

    status, _, _, _ = serve(
        config,
        method="POST",
        target="/users?page=2",
        body=b'{"name":"Conan O\'Brien","bio":"I like SQL; see https://example.com"}',
        headers={
            "Content-Type": "application/json",
            "Cookie": "session=abc123; theme=dark",
        },
    )
    assert status == 200
    assert len(events) == 2


@pytest.mark.parametrize("chunked", [False, True])
@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 2500, 200000])
def test_body_is_replayed_intact(serve, chunked, size):
    body = (b"line of text\n" * (size // 13 + 1))[:size]
    for limit in (16, 1000, 1 << 20, -1):
        status, _, data, _ = serve(
            Config(mode="block", max_body_bytes=limit),
            method="POST",
            body=body,
            chunked=chunked,
            headers={"Content-Type": "text/plain"},
        )
        assert (status, data) == (200, body)


@pytest.mark.parametrize("chunked", [False, True])
def test_body_limit(serve, chunked):
    def status(body, content_type="text/plain", limit=1500):
        config = Config(mode="block", max_body_bytes=limit)
        headers = {"Content-Type": content_type}
        status, _, data, _ = serve(
            config, method="POST", body=body, chunked=chunked, headers=headers
        )
        assert status == 403 or data == body
        return status

    assert status(b"a" * 1200 + SCRIPT) == 403
    assert status(b"a" * 1600 + SCRIPT) == 200
    assert status(SCRIPT, limit=-1) == 200
    assert status(SCRIPT, content_type="application/octet-stream") == 200


def test_wsgi_body_without_length_is_not_read():
    # Neither a length nor an end marker: reading could block.
    def app(environ, start_response):
        assert type(environ["wsgi.input"]) is Input
        start_response("200 OK", [])
        return []

    assert wsgi(RaspWsgiMiddleware(app, Agent()), method="POST")[0] == 200


def test_wsgi_replayed_input_reads_lines():
    body = b"first\nsecond line\n\nlast"
    seen = []

    def app(environ, start_response):
        stream = environ["wsgi.input"]
        seen.append([stream.readline(), stream.readline(3), stream.read(4)])
        seen.append(list(stream))
        start_response("200 OK", [])
        return []

    agent = Agent(Config(max_body_bytes=8))
    wsgi(RaspWsgiMiddleware(app, agent), method="POST", body=body, chunked=True)
    assert seen == [[b"first\n", b"sec", b"ond "], [b"line\n", b"\n", b"last"]]


def multipart(name, content, filename=None):
    disposition = 'form-data; name="%s"' % name
    if filename is not None:
        disposition += '; filename="%s"' % filename
    return (
        ("--BOUND\r\nContent-Disposition: %s\r\n\r\n" % disposition).encode()
        + content
        + b"\r\n--BOUND--\r\n"
    )


@pytest.mark.parametrize(
    "body,limit,status,param",
    [
        (multipart("upload", SCRIPT, "../../etc/passwd"), 0, 403, "upload.filename"),
        (multipart("upload", SCRIPT, "..\\..\\windows\\win.ini"), 0, 403, "upload.filename"),
        (multipart("upload", SCRIPT, "photo.png"), 0, 200, None),
        (multipart("upload", b"A" * 4096 + SCRIPT, "x.bin"), 512, 200, None),
        (multipart("comment", SCRIPT), 0, 403, "comment"),
        (multipart("comment", SCRIPT + b"A" * 4096), 512, 403, "comment"),
    ],
)  # fmt: skip
def test_multipart(serve, body, limit, status, param):
    detections = []
    got, _, data, _ = serve(
        Config(mode="block", max_body_bytes=limit, on_detection=detections.append),
        method="POST",
        body=body,
        headers={"Content-Type": "multipart/form-data; boundary=BOUND"},
    )
    assert got == status
    if status == 200:
        assert data == body
        assert detections == []
    else:
        assert {(d.location, d.param) for d in detections} == {("form", param)}


def test_blocked_sink_check_becomes_403(serve):
    agent = Agent(Config(categories={"sqli": "monitor"}))

    def handler(body):
        agent.update(Config(mode="block"))  # the inspection only monitored
        rasp.check_sql("SELECT * FROM t WHERE name = 'x' or 'a'='a'")
        return b"not reached"

    status, headers, data, _ = serve(
        None, handler, agent, target="/t?name=x%27%20or%20%27a%27%3D%27a"
    )
    assert status == 403
    assert json.loads(data)["request_id"] == headers[REQUEST_ID_HEADER.lower()]


def test_wsgi_sink_checks_while_streaming():
    agent = Agent(Config(mode="block", categories={"sqli": "monitor"}))

    def app(environ, start_response):
        start_response("200 OK", [])
        rasp.check_sql("SELECT 1")
        agent.update(Config(mode="block"))
        rasp.check_sql("SELECT * FROM t WHERE id = 1 or 1=1")
        yield b"not reached"

    status, _, data = wsgi(RaspWsgiMiddleware(app, agent), target="/?id=1%20or%201%3D1")
    assert status == 403
    assert b"request_id" in data


def test_request_is_visible_in_copied_context_only_during_the_request():
    detections = []
    agent = Agent(Config(on_detection=detections.append))

    async def app(scope, receive, send):
        loop = asyncio.get_running_loop()
        context = contextvars.copy_context()
        await loop.run_in_executor(None, context.run, rasp.check_sql, "SELECT 1 or 1=1")
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    asgi(RaspAsgiMiddleware(app, agent), target="/?id=1%20or%201%3D1")
    assert [d.sink for d in detections] == ["", "sql"]
    rasp.check_sql("SELECT 1 or 1=1")
    assert len(detections) == 2


@pytest.mark.parametrize("scope_type", ["websocket", "lifespan"])
def test_asgi_other_scopes_are_left_alone(scope_type):
    calls = []

    async def app(*args):
        calls.append(args)

    args = ({"type": scope_type, "path": "/<script>"}, object(), object())
    asyncio.run(RaspAsgiMiddleware(app, Agent(Config(mode="block")))(*args))
    ((scope, receive, send),) = calls
    assert (scope, receive, send) == args


def test_reports_are_rate_limited_blocking_is_not(
    mytracelight_init, capture_events, serve
):
    mytracelight_init()
    events = capture_events()
    detections = []
    agent = Agent(
        Config(
            mode="block",
            report_burst=3,
            reports_per_minute=1,
            dedupe_window=3600,
            on_detection=detections.append,
        )
    )
    targets = ["/a?x=%3Cscript%3E"] * 20 + ["/b?x=%3Cscript%3E"] * 5
    for target in targets:
        assert serve(None, agent=agent, target=target)[0] == 403
    assert len(detections) == 25
    assert len(events) == 2


def test_limiter():
    limiter = Limiter(Config(report_burst=2, dedupe_window=1))
    assert limiter.allow("a", 0) == (True, 0)
    assert limiter.allow("a", 0) == (False, 0)
    assert limiter.allow("b", 0) == (True, 0)
    assert limiter.allow("c", 0) == (False, 0)
    assert limiter.allow("a", 2) == (True, 1)


@pytest.mark.tests_internal_exceptions
@pytest.mark.parametrize("broken", ["inspect_path", "inspect_body", "evaluate"])
def test_fails_open(monkeypatch, serve, broken):
    def bug(*args):
        raise RuntimeError("bug")

    monkeypatch.setattr(request_module.Request, broken, bug)
    status, _, data, _ = serve(
        Config(mode="block", max_body_bytes=10),
        method="POST",
        target="/a.b",
        body=b"some longer text",
        headers={"Content-Type": "text/plain"},
    )
    assert (status, data) == (200, b"some longer text")


@pytest.mark.tests_internal_exceptions
def test_failing_callback_does_not_undo_the_block(serve):
    def bug(detection):
        raise RuntimeError("bug")

    config = Config(mode="block", on_detection=bug)
    assert serve(config, target="/?x=%3Cscript%3E")[0] == 403


def test_application_errors_propagate(serve):
    def handler(body):
        raise ZeroDivisionError

    with pytest.raises(ZeroDivisionError):
        serve(Config(), handler)


def test_client_ip_header(serve):
    detections = []
    headers = {"X-Forwarded-For": "203.0.113.5, 10.0.0.1"}
    for header in (None, "X-Forwarded-For"):
        config = Config(client_ip_header=header, on_detection=detections.append)
        serve(config, target="/?x=%3Cscript%3E", headers=headers)
    assert [d.client_ip for d in detections] == ["192.0.2.1", "203.0.113.5"]


def test_detection_marks_the_segment(mytracelight_init, capture_events, capture_items):
    mytracelight_init(traces_sample_rate=1.0)
    items = capture_items("event", "span")
    app = MyTraceLightWsgiMiddleware(wsgi_app(lambda body: body, Agent()))
    wsgi(app, target="/?q=%3Cscript%3E")
    wsgi(app, target="/?q=blue%20shirt")
    mytracelight_sdk.flush()

    (event,) = [i.payload for i in items if i.type == "event"]
    # The order in which segments are flushed is not defined.
    spans = {i.payload["trace_id"]: i.payload for i in items if i.type == "span"}
    attacked = spans.pop(event["contexts"]["rasp"]["trace_id"])
    (benign,) = spans.values()
    assert attacked["attributes"]["mytracelight.rasp.reported"] == "1"
    assert "mytracelight.rasp.reported" not in benign["attributes"]
    assert event["contexts"]["rasp"]["span_id"] == attacked["span_id"]
    # The integration's request data, with the raw payload, is not sent.
    assert event["request"] == {"method": "GET", "url": "/"}


def test_flask(mytracelight_init, capture_events):
    flask = pytest.importorskip("flask")
    mytracelight_init()
    events = capture_events()
    agent = Agent(
        Config(
            mode="block", max_body_bytes=100, categories={"cmd_injection": "monitor"}
        )
    )
    app = flask.Flask(__name__)
    app.wsgi_app = RaspWsgiMiddleware(app.wsgi_app, agent)

    @app.errorhandler(rasp.RaspBlocked)
    def blocked(error):
        return rasp.block_response(error)

    @app.route("/echo", methods=["POST"])
    def echo():
        if flask.request.files:
            return flask.request.files["f"].read()
        return flask.request.get_data()

    @app.route("/ping")
    def ping():
        agent.update(Config(mode="block"))
        rasp.check_command("ping -c 1 " + flask.request.args["host"], shell=True)
        return "not reached"

    client = app.test_client()
    big = b"0123456789" * 50000
    assert client.post("/echo", data=big, content_type="text/plain").data == big
    upload = {"f": (io.BytesIO(big), "f.bin")}
    assert client.post("/echo", data=upload).data == big
    response = client.post("/echo", json={"q": "<script>alert(1)</script>"})
    assert response.status_code == 403

    response = client.get("/ping", query_string={"host": "1.1.1.1 & id"})
    assert response.status_code == 403
    assert response.json["request_id"] == response.headers[REQUEST_ID_HEADER]
    assert events[-1]["event_id"] == response.json["request_id"]
    assert events[-1]["contexts"]["rasp"]["sink"] == "exec"


@pytest.mark.skipif(fastapi is None, reason="needs fastapi and httpx")
def test_fastapi(mytracelight_init, capture_events):
    mytracelight_init()
    events = capture_events()
    agent = Agent(
        Config(mode="block", max_body_bytes=100, categories={"sqli": "monitor"})
    )
    app = fastapi.FastAPI()
    app.add_middleware(RaspAsgiMiddleware, agent=agent)
    threads = []

    @app.post("/echo")
    async def echo(request: fastapi.Request):
        return fastapi.Response(await request.body())

    # Not a coroutine: runs in a thread pool.
    @app.get("/orders")
    def orders(ref: str):
        threads.append(threading.current_thread())
        agent.update(Config(mode="block"))
        rasp.check_sql("SELECT id FROM orders WHERE ref = '" + ref + "'")
        return "not reached"

    @app.websocket("/ws")
    async def websocket(ws: fastapi.WebSocket):
        await ws.accept()
        await ws.send_text(await ws.receive_text())
        await ws.close()

    client = TestClient(app)
    big = b"0123456789" * 50000
    headers = {"Content-Type": "text/plain"}
    assert client.post("/echo", content=big, headers=headers).content == big
    chunks = iter([big, big])
    response = client.post("/echo", content=chunks, headers=headers)
    assert response.content == big + big
    response = client.post("/echo", json={"q": "<script>alert(1)</script>"})
    assert response.status_code == 403
    with client.websocket_connect("/ws?q=<script>") as ws:
        ws.send_text("<script>")
        assert ws.receive_text() == "<script>"

    response = client.get("/orders", params={"ref": "x' or 'a'='a"})
    assert threads[0] is not threading.main_thread()
    assert response.status_code == 403
    assert response.json()["request_id"] == response.headers[REQUEST_ID_HEADER]
    assert events[-1]["contexts"]["rasp"]["rule"] == "sqli.sink_structure"
