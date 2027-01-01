import base64
import hashlib
import json

import pytest

from mytracelight_sdk.rasp import Agent, AllowRule, Config, Decoys, RaspWsgiMiddleware
from mytracelight_sdk.rasp._agent import State, _merge_remote, _remote_decoys
from tests.rasp.test_middleware import wsgi

VALUE = "key_live_0123456789abcdef0123456789abcdef"
DECOYS = Decoys(paths=["/Internal/Backup/"], values=[VALUE])
OTHER = "key_live_ffffffffffffffffffffffffffffffff"


def app(environ, start_response):
    start_response("200 OK", [])
    return [b"ok"]


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def call(config, **request):
    detections = []
    agent = Agent(config)
    object.__setattr__(agent._config, "on_detection", detections.append)
    status, _, data = wsgi(RaspWsgiMiddleware(app, agent), **request)
    return status, data, detections


@pytest.mark.parametrize(
    "target,hit",
    [
        ("/internal/backup", True),
        ("/Internal/Backup/?x=1", True),
        ("/INTERNAL/backup//", True),
        ("/internal%2Fbackup", True),
        ("/%69nternal/backup", True),
        ("/%2569nternal/backup", False),
        ("/internal/backups", False),
        ("/", False),
    ],
)
def test_path(target, hit):
    status, _, detections = call(Config(decoys=DECOYS), target=target)
    assert status == 200
    assert [(d.rule, d.route) for d in detections] == (
        [("decoy.path", target.partition("?")[0])] if hit else []
    )


def test_root_path():
    assert call(Config(decoys=Decoys(paths=[""])), target="/")[2]


def form(body, content_type):
    return {"method": "POST", "body": body, "headers": {"Content-Type": content_type}}


def basic(user, password):
    pair = ("%s:%s" % (user, password)).encode()
    return {"headers": {"Authorization": "Basic " + base64.b64encode(pair).decode()}}


@pytest.mark.parametrize(
    "request_,location,param",
    [
        ({"headers": {"Authorization": "bearer " + VALUE}}, "header", "authorization"),
        (basic(VALUE, "x"), "header", "authorization"),
        (basic("admin", VALUE), "header", "authorization"),
        ({"headers": {"X-Api-Key": " " + VALUE}}, "header", "x-api-key"),
        ({"headers": {"X-Auth-Token": VALUE}}, "header", "x-auth-token"),
        ({"headers": {"Cookie": "a=b; s=" + VALUE}}, "cookie", "s"),
        ({"target": "/?token=" + VALUE}, "query", "token"),
        (
            form(b"t=" + VALUE.encode(), "application/x-www-form-urlencoded"),
            "form",
            "t",
        ),
        (
            form(json.dumps({"a": [{"k": VALUE}]}).encode(), "application/json"),
            "json",
            "a.k",
        ),
        (
            form(
                b'--B\r\nContent-Disposition: form-data; name="t"\r\n\r\n'
                + VALUE.encode()
                + b"\r\n--B--",
                "multipart/form-data; boundary=B",
            ),
            "form",
            "t",
        ),
    ],
)
def test_value(mytracelight_init, capture_events, request_, location, param):
    mytracelight_init()
    events = capture_events()
    status, data, detections = call(Config(mode="block", decoys=DECOYS), **request_)
    (d,) = detections
    assert (d.rule, d.category, d.severity, d.score) == (
        "decoy.credential",
        "decoy",
        "critical",
        100,
    )
    assert (d.location, d.param, d.sample) == (location, param, "[decoy credential]")
    assert status == 403
    assert json.loads(data)["request_id"] == d.event_id
    (event,) = events
    for text in (json.dumps(event), data.decode(), repr(d)):
        assert VALUE not in text
        assert "key_live" not in text


def test_other_values_do_not_match():
    for value in (OTHER, VALUE + "0", VALUE[:-1]):
        headers = {"Authorization": "Bearer " + value, "X-Api-Key": value}
        target = "/?a=%s" % value
        assert call(Config(decoys=DECOYS), target=target, headers=headers)[2] == []
    bad = {"headers": {"Authorization": "Basic not*base64"}}
    assert call(Config(decoys=DECOYS), **bad)[2] == []


def test_decoys_do_not_show_in_the_config():
    config = Config(decoys=DECOYS)
    assert VALUE not in repr(config)
    assert sha(VALUE) in Agent(config).state.decoy_values


def test_modes_and_allowlist():
    def status(**options):
        response = call(Config(decoys=DECOYS, **options), target="/internal/backup")
        return response[0], len(response[2])

    assert status() == (200, 1)
    assert status(mode="block") == (403, 1)
    assert status(mode="off") == (200, 0)
    assert status(mode="off", categories={"decoy": "block"}) == (403, 1)
    assert status(mode="block", categories={"decoy": "off"}) == (200, 0)
    assert status(mode="block", allowlist=[AllowRule(ip="192.0.2.0/24")]) == (200, 0)


def test_many_candidates_do_not_hide_a_credential_header():
    target = "/?" + "&".join("a=%s%d" % (OTHER, i) for i in range(300))
    _, _, detections = call(
        Config(decoys=DECOYS), target=target, headers={"X-Api-Key": VALUE}
    )
    assert [d.rule for d in detections] == ["decoy.credential"]


def test_reports_bypass_the_rate_limit_but_not_dedup(mytracelight_init, capture_events):
    mytracelight_init()
    events = capture_events()
    agent = Agent(Config(decoys=DECOYS, report_burst=1, reports_per_minute=1))
    middleware = RaspWsgiMiddleware(app, agent)
    for target in (
        "/a?x=<script>",
        "/b?x=<script>",
        "/internal/backup",
        "/INTERNAL/backup/",
        "/c?token=" + VALUE,
        "/c?token=" + VALUE,
    ):
        wsgi(middleware, target=target)
    assert [e["tags"]["rasp.rule"] for e in events] == [
        "xss.script_tag",
        "decoy.path",
        "decoy.credential",
    ]


def test_remote_decoys():
    def state(doc):
        config = Config(decoys=DECOYS)
        return State(_merge_remote(config, doc), _remote_decoys(doc))

    remote = {"paths": [sha("/remote"), "nope", 7], "values": "broken"}
    assert state({"decoys": remote}).decoy_paths == {sha("/remote")}
    assert state({"decoys": remote}).decoy_values == frozenset()
    for doc in ({}, {"decoys": None}, {"decoys": [1]}):
        assert state(doc).decoy_paths == {sha("/internal/backup")}
        assert state(doc).decoy_values == {sha(VALUE)}
    many = {"paths": ["x"] + [sha(str(i)) for i in range(600)]}
    assert len(state({"decoys": many}).decoy_paths) == 500
