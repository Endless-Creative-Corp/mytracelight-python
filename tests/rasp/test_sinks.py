import contextlib
import os
import socket
import subprocess
import sys

import pytest

from mytracelight_sdk import rasp
from mytracelight_sdk.rasp import Agent, AllowRule, Config, RaspBlocked, sinks
from mytracelight_sdk.rasp._agent import current_request
from mytracelight_sdk.rasp._request import Request, parse_client_ip


@contextlib.contextmanager
def handling(agent, query="", json_body=b""):
    request = Request.begin(agent, "POST", "/t", parse_client_ip("198.51.100.7"))
    request.inspect_query(query)
    request.inspect_body("application/json", json_body)
    token = current_request.set(request)
    try:
        yield
    finally:
        current_request.reset(token)


@pytest.fixture
def default_agent():
    yield rasp.init
    rasp.init()


def blocks(check, *args, **kwargs):
    try:
        check(*args, **kwargs)
    except RaspBlocked as e:
        return e.detection
    return None


@pytest.mark.parametrize(
    "query,sql,injected",
    [
        (
            "name=x%27%20OR%20%271%27%3D%271",
            "SELECT * FROM u WHERE name = 'x' OR '1'='1'",
            True,
        ),
        (
            "id=1%20UNION%20SELECT%20pass%20FROM%20users",
            "SELECT * FROM t WHERE id = 1 UNION SELECT pass FROM users",
            True,
        ),
        ("id=1;DROP%20TABLE%20t", "SELECT * FROM t WHERE id = 1;DROP TABLE t", True),
        (
            "u=admin%27--",
            "SELECT * FROM u WHERE user = 'admin'--' AND pw = 'x'",
            True,
        ),
        ("id=5%20or%201%3D1", "DELETE FROM t WHERE id = 5 or 1=1", True),
        ("name=O%27Brien", "SELECT * FROM u WHERE name = 'O''Brien'", False),
        ("name=O%27Brien", "SELECT * FROM u WHERE name = 'O\\'Brien'", False),
        ("name=x%27%20OR%20%271%27%3D%271", "SELECT * FROM u WHERE name = $1", False),
        ("name=x%27%20OR%20%271%27%3D%271", "SELECT * FROM u WHERE name = %s", False),
        ("q=a%20or%20b", "SELECT * FROM posts WHERE body LIKE '%a or b%'", False),
        ("sort=created_at%20desc", "SELECT * FROM t ORDER BY created_at desc", False),
        ("ids=1,2,3", "SELECT * FROM t WHERE id IN (1,2,3)", False),
        ("col=t.name", "SELECT t.name FROM t", False),
        ("q=x%27%20or%20%271", "SELECT $$x' or '1$$", False),
        ("q=a%20or%20b", "SELECT 1 /* a or b */", False),
    ],
)
def test_sql(query, sql, injected):
    with handling(Agent(Config(mode="block")), query):
        assert bool(blocks(rasp.check_sql, sql)) is injected
        assert bool(blocks(rasp.check_sql, sql.encode())) is injected


def test_monitor_mode_reports_without_raising():
    detections = []
    agent = Agent(Config(on_detection=detections.append))
    with handling(agent, json_body=b"""{"filter":{"name":"x' OR '1'='1"}}"""):
        rasp.check_sql("SELECT * FROM u WHERE name = 'x' OR '1'='1'")
    (d,) = detections
    assert (d.rule, d.sink, d.location, d.param, d.blocked) == (
        "sqli.sink_structure",
        "sql",
        "json",
        "filter.name",
        False,
    )


def test_no_request_no_taint():
    rasp.check_sql("SELECT 1 or 1=1")
    rasp.check_command("echo a; id", shell=True)
    rasp.check_url("http://127.0.0.1/")


def test_sink_allowlist():
    agent = Agent(
        Config(
            mode="block",
            allowlist=[
                AllowRule(param="query:raw", include_sinks=True),
                AllowRule(param="query:q"),
            ],
        )
    )
    with handling(agent, "raw=1%20or%201%3D1&q=2%20or%202%3D2"):
        assert not blocks(rasp.check_sql, "SELECT * FROM t WHERE a = 1 or 1=1")
        assert blocks(rasp.check_sql, "SELECT * FROM t WHERE a = 2 or 2=2")


@pytest.mark.parametrize(
    "query,check,args",
    [
        ("ok=1%20or%201%3D1&bad=2%20or%202%3D2", "sql", ["SELECT 1 or 1=1, 2 or 2=2"]),
        ("ok=a%3Bid&bad=b%3Bid", "command", [["sh", "-c", "echo a;id b;id"]]),
        ("ok=--a%3D1&bad=--b%3D1", "command", [["curl", "--a=1", "--b=1"]]),
        ("ok=../../long&bad=../x", "path", ["../../long/../x", "base"]),
        ("ok=127.0.0.1&bad=http%3A%2F%2F127.0.0.1", "url", ["http://127.0.0.1/"]),
    ],
)
def test_allowlisted_input_does_not_hide_another(query, check, args):
    agent = Agent(
        Config(
            mode="block", allowlist=[AllowRule(param="query:ok", include_sinks=True)]
        )
    )
    with handling(agent, query):
        detection = blocks(getattr(rasp, "check_" + check), *args)
    assert detection is not None
    assert detection.param == "bad"
    with handling(agent, query.partition("&")[0]):
        assert not blocks(getattr(rasp, "check_" + check), *args)


@pytest.mark.parametrize(
    "windows,query,args,shell,rule",
    [
        # POSIX
        (False, "h=8.8.8.8%3B%20cat%20/etc/passwd", ["sh", "-c", "ping -c 1 8.8.8.8; cat /etc/passwd"], False, "cmdi.sink_shell"),
        (False, "f=%24(id)", ["bash", "-c", 'echo "$(id)"'], False, "cmdi.sink_shell"),
        (False, "f=x%27%3Bid%3B%27", ["sh", "-c", "echo 'x';id;''"], False, "cmdi.sink_shell"),
        (False, "f=a%3Bb", ["sh", "-c", "echo 'a;b'"], False, None),
        (False, "h=8.8.8.8%3Bid", ["ping", "-c", "1", "8.8.8.8;id"], False, None),
        (False, "b=/bin/sh%20", ["/bin/sh "], False, "cmdi.sink_binary"),
        (False, "n=--output%3D/etc/cron.d/x", ["curl", "--output=/etc/cron.d/x", "https://x"], False, "cmdi.sink_argument"),
        (False, "n=-5", ["seq", "-5", "5"], False, None),
        (False, "d=x%26whoami", ["cmd.exe", "/c", "dir x&whoami"], False, "cmdi.sink_shell"),
        (False, "f=x%26whoami", ["run.bat", "x&whoami"], False, None),
        (False, "f=a%3Bb", ["cmd", "/c", "type a;b"], False, "cmdi.sink_shell"),
        (False, "f=a%3Bid", "echo a;id", True, "cmdi.sink_shell"),
        (False, "f=a%3Bid", "echo 'a;id'", True, None),
        (False, "c=ls%20-la", "ls -la", True, "cmdi.sink_binary"),
        # Windows
        (True, "f=a.txt%20%26%20whoami", ["C:\\Windows\\System32\\cmd.exe", "/c", "type a.txt & whoami"], False, "cmdi.sink_shell"),
        (True, "f=a%7Cb", ["cmd", "/C", "type a|b"], False, "cmdi.sink_shell"),
        (True, "f=a%5Eb", ["cmd.exe", "/c", "echo a^b"], False, "cmdi.sink_shell"),
        (True, "f=%25USERPROFILE%25", ["cmd.exe", "/c", 'type "%USERPROFILE%"'], False, "cmdi.sink_shell"),
        (True, "f=x%3Eout.txt", ["cmd.exe", "/c", "echo x>out.txt"], False, "cmdi.sink_shell"),
        (True, "f=a%22%20%26%20whoami%20%22", ["cmd.exe", "/c", 'type "a" & whoami ""'], False, "cmdi.sink_shell"),
        (True, "f=a%20%26%20b.txt", ["cmd.exe", "/c", 'type "a & b.txt"'], False, None),
        (True, "f=a%3Bb.txt", ["cmd.exe", "/c", "type a;b.txt"], False, None),
        (True, "f=%24(id)%60x%60", ["cmd.exe", "/c", "echo $(id)`x`"], False, None),
        (True, "f=a%26b", ["cmd.exe", "/c", "echo pre^ a&b"], False, "cmdi.sink_shell"),
        (True, "f=x%26whoami", ["C:\\scripts\\run.bat", "x&whoami"], False, "cmdi.sink_shell"),
        (True, "f=x%26whoami", ["run.cmd", '"x&whoami"'], False, None),
        (True, "f=a%3Bid", ["sh", "-c", "echo a;id"], False, "cmdi.sink_shell"),
        (True, "f=a%26whoami", "type a&whoami", True, "cmdi.sink_shell"),
        (True, "f=a%26whoami", "cmd /c type a&whoami", False, "cmdi.sink_shell"),
    ],
)  # fmt: skip
def test_command(monkeypatch, windows, query, args, shell, rule):
    monkeypatch.setattr(sinks, "_windows", windows)
    with handling(Agent(Config(mode="block")), query):
        detection = blocks(rasp.check_command, args, shell=shell)
    assert (detection and detection.rule) == rule


def test_subprocess_helpers():
    with handling(Agent(Config(mode="block")), "n=--version%3D1"):
        args = [sys.executable, "-c", "print('ok')"]
        result = rasp.run(args, stdout=subprocess.PIPE)
        assert result.stdout.strip() == b"ok"
        with rasp.popen(args, stdout=subprocess.PIPE) as process:
            assert process.communicate()[0].strip() == b"ok"
        assert blocks(rasp.run, ["tool", "--version=1"])
        assert blocks(rasp.popen, ["tool", "--version=1"])


def test_files(tmp_path, default_agent):
    base = tmp_path / "base"
    base.mkdir()
    (base / "ok.txt").write_text("hi")
    (tmp_path / "base-other").write_text("no")

    with handling(Agent(Config(mode="block")), "name=..%2F..%2Fetc%2Fpasswd"):
        with rasp.open_file("ok.txt", base=base) as f:
            assert f.read() == "hi"
        detection = blocks(rasp.open_file, "../../etc/passwd", base=base)
        assert (detection.rule, detection.param) == ("traversal.sink_escape", "name")
        assert blocks(rasp.check_path, "../../etc/passwd").param == "name"

        path = rasp.check_path("sub/../ok.txt", base)
        assert path == os.path.join(str(base), "ok.txt")
        assert blocks(rasp.check_path, "../base-other", base)
        assert blocks(rasp.check_path, str(tmp_path / "base-other"), base)
        assert not blocks(rasp.check_path, str(base / "ok.txt"), base)
        detection = blocks(rasp.check_path, "ok.txt\0.png", base)
        assert detection.rule == "traversal.sink_null_byte"
        # The application's own path, without a base.
        assert not blocks(rasp.check_path, "../own/file")

    # Outside a request the default agent monitors, unless told to block.
    rasp.check_path("../outside", base)
    default_agent(mode="block")
    assert blocks(rasp.check_path, "../outside", base)


def test_symlink_out_of_base(tmp_path):
    base = tmp_path / "base"
    base.mkdir()
    (tmp_path / "secret").write_text("no")
    try:
        (base / "link").symlink_to(tmp_path / "secret")
    except OSError:
        pytest.skip("symbolic links are not permitted")
    with handling(Agent(Config(mode="block"))):
        assert blocks(rasp.check_path, "link", base)


@pytest.mark.parametrize(
    "query,url,rule",
    [
        ("u=http%3A%2F%2F169.254.169.254%2Flatest", "http://169.254.169.254/latest", "ssrf.sink_metadata"),
        ("u=http%3A%2F%2F127.0.0.1%3A8080%2Fx", "http://127.0.0.1:8080/x", "ssrf.sink_internal"),
        ("u=http%3A%2F%2F%5B::1%5D%2F", "http://[::1]/", "ssrf.sink_internal"),
        ("u=http%3A%2F%2F0x7f.1%2F", "http://0x7f.1/", "ssrf.sink_internal"),
        ("h=10.0.0.5", "https://10.0.0.5/health", "ssrf.sink_internal"),
        ("u=http%3A%2F%2Fevil.example%5C%40127.0.0.1%2F", "http://evil.example\\@127.0.0.1/", "ssrf.sink_internal"),
        ("u=http%3A%2F%2F8.8.8.8%2F", "http://8.8.8.8/", None),
        # The application's own call to an internal service.
        ("q=hello%20world", "http://127.0.0.1:8080/x", None),
    ],
)  # fmt: skip
def test_url(query, url, rule):
    with handling(Agent(Config(mode="block")), query):
        detection = blocks(rasp.check_url, url, resolve=False)
    assert (detection and detection.rule) == rule


def test_url_always_policy():
    with handling(Agent(Config(mode="block", ssrf="always")), "q=hello%20world"):
        assert blocks(rasp.check_url, "http://127.0.0.1/x")


def test_url_resolves_tainted_names_only(monkeypatch):
    lookups = []

    def getaddrinfo(host, *args, **kwargs):
        lookups.append(host)
        if host == "gone.example":
            raise socket.gaierror("no such host")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    query = "u=http%3A%2F%2Frebind.example%2F&v=http%3A%2F%2Fgone.example%2F"
    with handling(Agent(Config(mode="block")), query):
        detection = blocks(rasp.check_url, "http://rebind.example/")
        assert detection.rule == "ssrf.sink_internal"
        assert "10.1.2.3" in detection.sample
        rasp.check_url("http://gone.example/")
        rasp.check_url("http://own.example/")
        rasp.check_url("http://rebind.example/", resolve=False)
    assert lookups == ["rebind.example", "gone.example"]


@pytest.mark.tests_internal_exceptions
def test_internal_error_does_not_reach_the_application(monkeypatch):
    def broken(*args):
        raise RuntimeError("bug")

    monkeypatch.setattr(sinks, "_occurrences", broken)
    with handling(Agent(Config(mode="block")), "id=5%20or%201%3D1"):
        rasp.check_sql("SELECT 5 or 1=1")
