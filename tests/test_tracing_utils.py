from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional
from unittest import mock

import pytest

import mytracelight_sdk
from mytracelight_sdk.tracing_utils import (
    Baggage,
    _should_be_included,
    _should_continue_trace,
    record_sql_queries,
)
from tests.conftest import TestTransportWithOptions


def id_function(val: object) -> "Optional[str]":
    if isinstance(val, ShouldBeIncludedTestCase):
        return val.id
    return None


@dataclass(frozen=True)
class ShouldBeIncludedTestCase:
    id: str
    is_mytracelight_sdk_frame: bool
    namespace: Optional[str] = None
    in_app_include: Optional[List[str]] = None
    in_app_exclude: Optional[List[str]] = None
    abs_path: Optional[str] = None
    project_root: Optional[str] = None


@pytest.mark.parametrize(
    "test_case, expected",
    [
        (
            ShouldBeIncludedTestCase(
                id="Frame from MyTraceLight SDK",
                is_mytracelight_sdk_frame=True,
            ),
            False,
        ),
        (
            ShouldBeIncludedTestCase(
                id="Frame from Django installed in virtualenv inside project root",
                is_mytracelight_sdk_frame=False,
                abs_path="/home/username/some_project/.venv/lib/python3.12/site-packages/django/db/models/sql/compiler",
                project_root="/home/username/some_project",
                namespace="django.db.models.sql.compiler",
                in_app_include=["django"],
            ),
            True,
        ),
        (
            ShouldBeIncludedTestCase(
                id="Frame from project",
                is_mytracelight_sdk_frame=False,
                abs_path="/home/username/some_project/some_project/__init__.py",
                project_root="/home/username/some_project",
                namespace="some_project",
            ),
            True,
        ),
        (
            ShouldBeIncludedTestCase(
                id="Frame from project module in `in_app_exclude`",
                is_mytracelight_sdk_frame=False,
                abs_path="/home/username/some_project/some_project/exclude_me/some_module.py",
                project_root="/home/username/some_project",
                namespace="some_project.exclude_me.some_module",
                in_app_exclude=["some_project.exclude_me"],
            ),
            False,
        ),
        (
            ShouldBeIncludedTestCase(
                id="Frame from system-wide installed Django",
                is_mytracelight_sdk_frame=False,
                abs_path="/usr/lib/python3.12/site-packages/django/db/models/sql/compiler",
                project_root="/home/username/some_project",
                namespace="django.db.models.sql.compiler",
            ),
            False,
        ),
        (
            ShouldBeIncludedTestCase(
                id="Frame from system-wide installed Django with `django` in `in_app_include`",
                is_mytracelight_sdk_frame=False,
                abs_path="/usr/lib/python3.12/site-packages/django/db/models/sql/compiler",
                project_root="/home/username/some_project",
                namespace="django.db.models.sql.compiler",
                in_app_include=["django"],
            ),
            True,
        ),
    ],
    ids=id_function,
)
def test_should_be_included(
    test_case: "ShouldBeIncludedTestCase", expected: bool
) -> None:
    """Checks the in_app include/exclude logic."""
    kwargs = asdict(test_case)
    kwargs.pop("id")
    assert _should_be_included(**kwargs) == expected


@pytest.mark.parametrize(
    ("header", "expected"),
    (
        ("", ""),
        ("foo=bar", "foo=bar"),
        (" foo=bar, baz =  qux ", " foo=bar, baz =  qux "),
        ("mytracelight-trace_id=123", ""),
        ("  mytracelight-trace_id = 123  ", ""),
        ("mytracelight-trace_id=123,mytracelight-public_key=456", ""),
        ("foo=bar,mytracelight-trace_id=123", "foo=bar"),
        ("foo=bar,mytracelight-trace_id=123,baz=qux", "foo=bar,baz=qux"),
        (
            "foo=bar,mytracelight-trace_id=123,baz=qux,mytracelight-public_key=456",
            "foo=bar,baz=qux",
        ),
    ),
)
def test_strip_mytracelight_baggage(header, expected):
    assert Baggage.strip_mytracelight_baggage(header) == expected


@pytest.mark.parametrize(
    ("baggage", "expected_repr"),
    (
        (Baggage(mytracelight_items={}), '<Baggage "", mutable=True>'),
        (Baggage(mytracelight_items={}, mutable=False), '<Baggage "", mutable=False>'),
        (
            Baggage(mytracelight_items={"foo": "bar"}),
            '<Baggage "mytracelight-foo=bar", mutable=True>',
        ),
        (
            Baggage(mytracelight_items={"foo": "bar"}, mutable=False),
            '<Baggage "mytracelight-foo=bar", mutable=False>',
        ),
        (
            Baggage(mytracelight_items={"foo": "bar"}, third_party_items="asdf=1234,"),
            '<Baggage "mytracelight-foo=bar,asdf=1234,", mutable=True>',
        ),
        (
            Baggage(
                mytracelight_items={"foo": "bar"},
                third_party_items="asdf=1234,",
                mutable=False,
            ),
            '<Baggage "mytracelight-foo=bar,asdf=1234,", mutable=False>',
        ),
    ),
)
def test_baggage_repr(baggage, expected_repr):
    assert repr(baggage) == expected_repr


@pytest.mark.parametrize(
    (
        "baggage_header",
        "dsn",
        "explicit_org_id",
        "strict_trace_continuation",
        "should_continue_trace",
    ),
    (
        # continue cases when strict_trace_continuation=False
        (
            "mytracelight-trace_id=771a43a4192642f0b136d5159a501700, mytracelight-org_id=1234",
            "https://mysecret@o1234.ingest.mytracelight.my.id/12312012",
            None,
            False,
            True,
        ),
        (
            "mytracelight-trace_id=771a43a4192642f0b136d5159a501700",
            "https://mysecret@o1234.ingest.mytracelight.my.id/12312012",
            None,
            False,
            True,
        ),
        (
            "mytracelight-trace_id=771a43a4192642f0b136d5159a501700, mytracelight-org_id=1234",
            None,
            None,
            False,
            True,
        ),
        (
            "mytracelight-trace_id=771a43a4192642f0b136d5159a501700, mytracelight-org_id=1234",
            None,
            "1234",
            False,
            True,
        ),
        (
            "mytracelight-trace_id=771a43a4192642f0b136d5159a501700, mytracelight-org_id=1234",
            "https://mysecret@not_org_id.ingest.mytracelight.my.id/12312012",
            None,
            False,
            True,
        ),
        # start new cases when strict_trace_continuation=False
        (
            "mytracelight-trace_id=771a43a4192642f0b136d5159a501700, mytracelight-org_id=1234",
            "https://mysecret@o9999.ingest.mytracelight.my.id/12312012",
            None,
            False,
            False,
        ),
        (
            "mytracelight-trace_id=771a43a4192642f0b136d5159a501700, mytracelight-org_id=1234",
            "https://mysecret@o1234.ingest.mytracelight.my.id/12312012",
            "9999",
            False,
            False,
        ),
        # continue cases when strict_trace_continuation=True
        (
            "mytracelight-trace_id=771a43a4192642f0b136d5159a501700, mytracelight-org_id=1234",
            "https://mysecret@o1234.ingest.mytracelight.my.id/12312012",
            None,
            True,
            True,
        ),
        ("mytracelight-trace_id=771a43a4192642f0b136d5159a501700", None, None, True, True),
        # start new cases when strict_trace_continuation=True
        (
            "mytracelight-trace_id=771a43a4192642f0b136d5159a501700",
            "https://mysecret@o1234.ingest.mytracelight.my.id/12312012",
            None,
            True,
            False,
        ),
        (
            "mytracelight-trace_id=771a43a4192642f0b136d5159a501700, mytracelight-org_id=1234",
            None,
            None,
            True,
            False,
        ),
        (
            "mytracelight-trace_id=771a43a4192642f0b136d5159a501700, mytracelight-org_id=1234",
            "https://mysecret@not_org_id.ingest.mytracelight.my.id/12312012",
            None,
            True,
            False,
        ),
        (
            "mytracelight-trace_id=771a43a4192642f0b136d5159a501700, mytracelight-org_id=1234",
            "https://mysecret@o9999.ingest.mytracelight.my.id/12312012",
            None,
            True,
            False,
        ),
        (
            "mytracelight-trace_id=771a43a4192642f0b136d5159a501700, mytracelight-org_id=1234",
            "https://mysecret@o1234.ingest.mytracelight.my.id/12312012",
            "9999",
            True,
            False,
        ),
    ),
)
def test_should_continue_trace(
    mytracelight_init,
    baggage_header,
    dsn,
    explicit_org_id,
    strict_trace_continuation,
    should_continue_trace,
):
    mytracelight_init(
        dsn=dsn,
        org_id=explicit_org_id,
        strict_trace_continuation=strict_trace_continuation,
        traces_sample_rate=1.0,
        transport=TestTransportWithOptions,
    )

    baggage = Baggage.from_incoming_header(baggage_header) if baggage_header else None
    assert _should_continue_trace(baggage) == should_continue_trace


def test_baggage_from_incoming_header_value_with_equals_sign():
    # Baggage values that legitimately contain '=' (e.g. base64) must not be dropped
    header = "mytracelight-release=v1.0==1,mytracelight-trace_id=abc123"
    baggage = Baggage.from_incoming_header(header)
    assert baggage.mytracelight_items == {"release": "v1.0==1", "trace_id": "abc123"}


def _get_query_breadcrumb_data(
    mytracelight_init,
    capture_events,
    mytracelight_options: "Dict[str, Any]",
    params_list: "Any" = [1, 2],
    paramstyle: "Optional[str]" = "pyformat",
) -> "Dict[str, Any]":
    mytracelight_init(**mytracelight_options)
    events = capture_events()

    with record_sql_queries(
        cursor=mock.MagicMock(),
        query="SELECT * FROM users WHERE id IN (%s, %s)",
        params_list=params_list,
        paramstyle=paramstyle,
        executemany=False,
    ):
        pass

    mytracelight_sdk.capture_message("hi")
    (event,) = events
    (crumb,) = event["breadcrumbs"]["values"]
    assert crumb["category"] == "query"
    return crumb["data"]


@pytest.mark.parametrize(
    "mytracelight_options, expected_data",
    (
        pytest.param(
            {"data_collection": {"database_query_data": True}},
            {"db.params": [1, 2], "db.paramstyle": "format"},
            id="data_collection_on_records_params",
        ),
        pytest.param(
            {"data_collection": {"database_query_data": False}},
            {},
            id="data_collection_off_strips_params",
        ),
        pytest.param(
            {"data_collection": {}},
            {"db.params": [1, 2], "db.paramstyle": "format"},
            id="data_collection_default_records_params",
        ),
    ),
)
def test_record_sql_queries_data_collection(
    mytracelight_init, capture_events, mytracelight_options, expected_data
):
    assert (
        _get_query_breadcrumb_data(mytracelight_init, capture_events, mytracelight_options)
        == expected_data
    )


@pytest.mark.parametrize("params_list", (None, [], [None]))
def test_record_sql_queries_empty_params_not_recorded(
    mytracelight_init, capture_events, params_list
):
    data = _get_query_breadcrumb_data(
        mytracelight_init,
        capture_events,
        {"data_collection": {"database_query_data": True}},
        params_list=params_list,
    )
    assert "db.params" not in data


def test_record_sql_queries_paramstyle_passthrough(mytracelight_init, capture_events):
    data = _get_query_breadcrumb_data(
        mytracelight_init,
        capture_events,
        {"data_collection": {"database_query_data": True}},
        paramstyle="qmark",
    )
    assert data["db.paramstyle"] == "qmark"


def test_record_sql_queries_paramstyle_dropped_when_collection_off(
    mytracelight_init, capture_events
):
    data = _get_query_breadcrumb_data(
        mytracelight_init,
        capture_events,
        {"data_collection": {"database_query_data": False}},
        paramstyle="qmark",
    )
    assert "db.paramstyle" not in data
