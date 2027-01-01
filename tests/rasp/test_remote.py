import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from mytracelight_sdk.rasp import Agent, Config, RemoteConfig

SETTINGS = {
    "mode": "block",
    "categories": {"scanner": "off"},
    "disabledRules": ["xss.dom_sink"],
    "allowlist": [{"route": "/cms/*", "param": "json:html", "categories": ["xss"]}],
    "ssrf": "always",
    "maxBodyBytes": 1024,
}


@pytest.fixture
def server():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.server.seen.append((self.path, self.headers["Authorization"]))
            status, body = self.server.answer
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    httpd.seen = []
    httpd.answer = (200, json.dumps(SETTINGS).encode())
    httpd.dsn = "http://pubkey@127.0.0.1:%d/42" % httpd.server_port
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


def wait_for(condition):
    deadline = time.time() + 5
    while not condition() and time.time() < deadline:
        time.sleep(0.01)
    assert condition()


def remote(server, **kwargs):
    return RemoteConfig(org="acme", project="my shop", interval=3600, **kwargs)


def test_remote_settings(server):
    agent = Agent(
        Config(categories={"sqli": "monitor"}, remote=remote(server, dsn=server.dsn))
    )
    wait_for(lambda: agent.state.modes["sqli.union_select"] == "block")
    state = agent.state
    assert state.modes["scanner.user_agent"] == "off"
    assert state.modes["xss.dom_sink"] == "off"
    assert state.ssrf == "always"
    assert state.max_body == 1024
    assert len(state.allow) == 1
    assert server.seen == [
        ("/api/0/projects/acme/my%20shop/rasp/config/", "DSN " + server.dsn)
    ]
    assert agent._thread.daemon

    # On any failure the last settings received stay.
    for answer in (
        (502, b""),
        (200, b"not json"),
        (200, b"[]"),
        (200, b'{"mode": "panic"}'),
        (200, b'{"allowlist": [1]}'),
    ):
        server.answer = answer
        with pytest.raises(Exception):  # noqa: PT011
            agent.refresh()
        assert agent.state is state

    # Settings removed on the server give the local configuration back.
    server.answer = (200, b"{}")
    agent.refresh()
    assert agent.state.modes["sqli.union_select"] == "monitor"
    agent.close()


def test_dsn_defaults_to_the_client(mytracelight_init, server):
    mytracelight_init(dsn=server.dsn)
    agent = Agent(Config(remote=remote(server)))
    wait_for(lambda: agent.state.modes["sqli.union_select"] == "block")
    agent.close()


def test_unreachable_server_keeps_the_local_configuration():
    agent = Agent(
        Config(
            categories={"xss": "block"},
            remote=RemoteConfig(org="a", project="b", dsn="http://k@127.0.0.1:1/1"),
        )
    )
    with pytest.raises(Exception):  # noqa: PT011
        agent.refresh()
    assert agent.state.modes["xss.script_tag"] == "block"
    assert agent.state.modes["sqli.union_select"] == "monitor"
    agent.close()


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork")
@pytest.mark.filterwarnings("ignore:.*fork.*:DeprecationWarning")
def test_polls_again_after_fork(server):
    agent = Agent(Config(remote=remote(server, dsn=server.dsn)))
    wait_for(lambda: len(server.seen) == 1)

    # Locks held at the time of the fork must not block the child.
    agent._lock.acquire()
    agent._limiter._lock.acquire()
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            agent.ensure_polling()
            agent._thread.join(0.5)
            agent._limiter.allow("k", 1.0)
            code = 0 if agent._thread.is_alive() else 2
        finally:
            os._exit(code)
    agent._lock.release()
    agent._limiter._lock.release()
    assert os.waitpid(pid, 0)[1] == 0
    assert len(server.seen) == 2
    agent.close()
