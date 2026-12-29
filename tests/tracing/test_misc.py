from unittest.mock import MagicMock

import pytest

import mytracelight_sdk
from mytracelight_sdk.consts import MATCH_ALL
from mytracelight_sdk.traces import Span
from mytracelight_sdk.tracing_utils import should_propagate_trace
from mytracelight_sdk.utils import Dsn


def test_finds_segment_on_scope(mytracelight_init):
    mytracelight_init(
        traces_sample_rate=1.0,
    )

    with mytracelight_sdk.start_span(name="dogpark"):
        scope = mytracelight_sdk.get_current_scope()
        assert scope.span is not None
        assert isinstance(scope.span, Span)
        assert scope.span.name == "dogpark"

        assert scope._span is not None
        assert isinstance(scope._span, Span)
        assert scope._span.name == "dogpark"


def test_finds_span_on_scope(mytracelight_init):
    mytracelight_init(
        traces_sample_rate=1.0,
    )

    segment = mytracelight_sdk.start_span(name="dogpark")
    mytracelight_sdk.start_span(name="sniffing", parent_span=segment)

    scope = mytracelight_sdk.get_current_scope()

    assert scope._span is not None
    assert isinstance(scope._span, Span)
    assert scope._span.name == "sniffing"


@pytest.mark.parametrize(
    "trace_propagation_targets,url,expected_propagation_decision",
    [
        (None, "http://example.com", False),
        ([], "http://example.com", False),
        ([MATCH_ALL], "http://example.com", True),
        (["localhost"], "http://localhost:8443/api/users", True),
        (["localhost"], "mylocalhost:8080/api/users", True),
        ([r"^/api"], "/api/envelopes", True),
        ([r"^/api"], "/backend/api/envelopes", False),
        ([r"myApi.com/v[2-4]"], "myApi.com/v2/projects", True),
        ([r"myApi.com/v[2-4]"], "myApi.com/v1/projects", False),
        ([r"https://.*"], "https://example.com", True),
        ([r"https://.*"], "http://example.com/insecure/", False),
    ],
)
def test_should_propagate_trace(
    trace_propagation_targets, url, expected_propagation_decision
):
    client = MagicMock()

    # This test assumes the urls are not MyTraceLight URLs. Use test_should_propagate_trace_to_mytracelight for mytracelight URLs.
    client.is_mytracelight_url = lambda _: False

    client.options = {"trace_propagation_targets": trace_propagation_targets}
    client.transport = MagicMock()
    client.transport.parsed_dsn = Dsn("https://bla@xxx.mytracelight.my.id/12312012")

    assert should_propagate_trace(client, url) == expected_propagation_decision


@pytest.mark.parametrize(
    "dsn,url,expected_propagation_decision",
    [
        (
            "https://dogsarebadatkeepingsecrets@squirrelchasers.ingest.mytracelight.my.id/12312012",
            "http://example.com",
            True,
        ),
        (
            "https://dogsarebadatkeepingsecrets@squirrelchasers.ingest.mytracelight.my.id/12312012",
            "https://dogsarebadatkeepingsecrets@squirrelchasers.ingest.mytracelight.my.id/12312012",
            False,
        ),
        (
            "https://dogsarebadatkeepingsecrets@squirrelchasers.ingest.mytracelight.my.id/12312012",
            "http://squirrelchasers.ingest.mytracelight.my.id/12312012",
            False,
        ),
        (
            "https://dogsarebadatkeepingsecrets@squirrelchasers.ingest.mytracelight.my.id/12312012",
            "https://SQUIRRELCHASERS.INGEST.MYTRACELIGHT.MY.ID/12312012",
            False,
        ),
        (
            "https://dogsarebadatkeepingsecrets@squirrelchasers.ingest.mytracelight.my.id/12312012",
            "https://squirrelchasers.ingest.mytracelight.my.id.evil.test/12312012",
            True,
        ),
        (
            "https://dogsarebadatkeepingsecrets@squirrelchasers.ingest.mytracelight.my.id/12312012",
            "https://squirrelchasers.ingest.mytracelight.my.id@attacker.test/12312012",
            True,
        ),
        (
            "https://dogsarebadatkeepingsecrets@squirrelchasers.ingest.mytracelight.my.id/12312012",
            "https://attacker.test/?next=squirrelchasers.ingest.mytracelight.my.id",
            True,
        ),
        (
            "https://dogsarebadatkeepingsecrets@squirrelchasers.ingest.mytracelight.my.id/12312012",
            "http://ingest.mytracelight.my.id/12312012",
            True,
        ),
        (
            "https://abc@localmytracelight.example.com/12312012",
            "http://localmytracelight.example.com",
            False,
        ),
    ],
)
def test_should_propagate_trace_to_mytracelight(
    mytracelight_init, dsn, url, expected_propagation_decision
):
    mytracelight_init(
        dsn=dsn,
        traces_sample_rate=1.0,
    )

    client = mytracelight_sdk.get_client()
    client.transport.parsed_dsn = Dsn(dsn)

    assert should_propagate_trace(client, url) == expected_propagation_decision


def test_start_span_segment_updates_scope_name(mytracelight_init):
    mytracelight_init(traces_sample_rate=1.0)

    scope = mytracelight_sdk.get_current_scope()

    with mytracelight_sdk.start_span(
        name="foobar", attributes={"mytracelight.segment.name.source": "test"}
    ):
        assert scope._transaction == "foobar"
        assert scope._transaction_info == {"source": "test"}
