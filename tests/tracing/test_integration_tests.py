import gc
import re
import sys
import weakref
from unittest import mock

import pytest

import mytracelight_sdk
from mytracelight_sdk import capture_message
from mytracelight_sdk.transport import Transport
from tests.conftest import TestTransportWithOptions


@pytest.mark.parametrize("sample_rate", [0.0, 1.0])
def test_basic(mytracelight_init, capture_items, sample_rate):
    mytracelight_init(traces_sample_rate=sample_rate)
    items = capture_items()

    with mytracelight_sdk.start_span(name="hi"):
        with pytest.raises(ZeroDivisionError):
            with mytracelight_sdk.start_span(name="foo"):
                1 / 0

        with mytracelight_sdk.start_span(name="bar"):
            pass

    mytracelight_sdk.flush()

    if sample_rate:
        assert len(items) == 3
        span1, span2, parent_span = [item.payload for item in items]

        assert parent_span["name"] == "hi"
        assert parent_span["attributes"]["mytracelight.segment.name.source"] == "custom"

        assert span1["status"] == "error"
        assert span1["name"] == "foo"
        assert span1["attributes"]["mytracelight.segment.id"] == parent_span["span_id"]
        assert span1["attributes"]["mytracelight.segment.name"] == "hi"

        assert span2["status"] == "ok"
        assert span2["name"] == "bar"
        assert span2["attributes"]["mytracelight.segment.id"] == parent_span["span_id"]
        assert span2["attributes"]["mytracelight.segment.name"] == "hi"
    else:
        assert not items


def test_error_event_linked_without_performance(mytracelight_init, capture_items):
    mytracelight_init(traces_sample_rate=None)
    items = capture_items("event")

    with mytracelight_sdk.start_span(
        name="no-op span",
        attributes={"mytracelight.segment.name.source": "custom segment source"},
    ):
        mytracelight_sdk.capture_message("hi")

    mytracelight_sdk.flush()

    (event,) = (item.payload for item in items)
    assert event["transaction"] == "no-op span"
    assert event["transaction_info"] == {"source": "custom segment source"}


@pytest.mark.parametrize("parent_sampled", [True, False, None])
@pytest.mark.parametrize("sample_rate", [0.0, 1.0])
def test_continue_trace(mytracelight_init, capture_items, parent_sampled, sample_rate):
    """
    Ensure data is actually passed along via headers, and that they are read
    correctly.
    """
    mytracelight_init(
        traces_sample_rate=sample_rate,
    )
    items = capture_items()

    # Simulate incoming headers from another service
    trace_id = "771a43a4192642f0b136d5159a501700"
    parent_span_id = "1234567890abcdef"

    if parent_sampled is True:
        sampled_flag = "-1"
        parent_sample_rate = "0.5"
    elif parent_sampled is False:
        sampled_flag = "-0"
        parent_sample_rate = "0.001"
    elif parent_sampled is None:
        sampled_flag = ""
        parent_sample_rate = "0.001"

    headers = {
        "mytracelight-trace": f"{trace_id}-{parent_span_id}{sampled_flag}",
        "baggage": (
            "other-vendor-value-1=foo;bar;baz,"
            f"mytracelight-trace_id={trace_id},"
            "mytracelight-public_key=49d0f7386ad645858ae85020e393bef3,"
            f"mytracelight-sample_rate={parent_sample_rate},"
            "mytracelight-user_id=Amelie,"
            "mytracelight-sample_rand=0.250000,"
            "other-vendor-value-2=foo;bar;"
        ),
    }

    mytracelight_sdk.continue_trace(headers)

    # child segment, to prove that we can read 'mytracelight-trace' header data correctly
    with mytracelight_sdk.start_span(name="WRONG") as child_segment:
        assert child_segment is not None
        assert child_segment._parent_sampled == parent_sampled
        assert child_segment.trace_id == trace_id
        assert child_segment._parent_span_id == parent_span_id
        assert child_segment.span_id != parent_span_id

        baggage = child_segment._baggage
        assert baggage
        assert not baggage.mutable

        if parent_sampled is not None:
            expected_sample_rate = parent_sample_rate
        else:
            if sample_rate is None:
                expected_sample_rate = parent_sample_rate
            else:
                expected_sample_rate = str(sample_rate)

        assert baggage.mytracelight_items == {
            "public_key": "49d0f7386ad645858ae85020e393bef3",
            "trace_id": trace_id,
            "user_id": "Amelie",
            "sample_rand": "0.250000",
            "sample_rate": expected_sample_rate,
        }

        # change the segment name from "WRONG" to make sure the change
        # is reflected in the final data
        child_segment.name = "ho"
        capture_message("hello")

    mytracelight_sdk.flush()

    child_sampled = parent_sampled is True or (
        parent_sampled is None and sample_rate > 0
    )

    if not child_sampled:
        # the child segment won't be captured
        messages = [item for item in items if item.type != "span"]
        assert len(messages) == 1
        assert messages[0].payload["message"] == "hello"
    else:
        spans = [item for item in items if item.type == "span"]
        messages = [item for item in items if item.type != "span"]

        assert len(spans) == 1
        assert len(messages) == 1

        child_span_payload = spans[0].payload
        message_payload = messages[0].payload

        assert child_span_payload["attributes"]["mytracelight.segment.name"] == "ho"

        assert (
            child_span_payload["trace_id"]
            == child_segment.trace_id
            == message_payload["contexts"]["trace"]["trace_id"]
        )

        if parent_sampled is not None:
            expected_sample_rate = parent_sample_rate
        else:
            if sample_rate is None:
                expected_sample_rate = parent_sample_rate
            else:
                expected_sample_rate = str(sample_rate)

        assert baggage.dynamic_sampling_context() == {
            "public_key": "49d0f7386ad645858ae85020e393bef3",
            "trace_id": trace_id,
            "user_id": "Amelie",
            "sample_rand": "0.250000",
            "sample_rate": expected_sample_rate,
        }

        assert message_payload["message"] == "hello"


@pytest.mark.parametrize("sample_rate", [0.5, 1.0])
def test_dynamic_sampling_head_sdk_creates_dsc(
    mytracelight_init, capture_envelopes, sample_rate
):
    mytracelight_init(
        traces_sample_rate=sample_rate,
        release="foo",
    )
    envelopes = capture_envelopes()

    # make sure segment is sampled for both cases
    with mock.patch("mytracelight_sdk.tracing_utils.Random.randrange", return_value=250000):
        mytracelight_sdk.new_trace()
        with mytracelight_sdk.start_span(name="Head SDK segment") as segment:
            baggage = segment._baggage
            assert baggage is None

            with mytracelight_sdk.start_span(name="foo"):
                pass

    mytracelight_sdk.flush()

    baggage = segment._baggage
    trace_id = segment.trace_id

    assert baggage
    assert not baggage.mutable
    assert baggage.third_party_items == ""
    assert baggage.mytracelight_items == {
        "environment": "production",
        "release": "foo",
        "sample_rate": str(sample_rate),
        "sampled": "true" if segment.sampled else "false",
        "sample_rand": "0.250000",
        "transaction": "Head SDK segment",
        "trace_id": trace_id,
    }

    expected_baggage = (
        f"mytracelight-trace_id={trace_id},"
        "mytracelight-sample_rand=0.250000,"
        "mytracelight-environment=production,"
        "mytracelight-release=foo,"
        "mytracelight-transaction=Head%20SDK%20segment,"
        f"mytracelight-sample_rate={sample_rate},"
        f"mytracelight-sampled={'true' if segment.sampled else 'false'}"
    )
    assert baggage.serialize() == expected_baggage

    (envelope,) = envelopes
    assert envelope.headers["trace"] == baggage.dynamic_sampling_context()
    assert envelope.headers["trace"] == {
        "environment": "production",
        "release": "foo",
        "sample_rate": str(sample_rate),
        "sample_rand": "0.250000",
        "sampled": "true" if segment.sampled else "false",
        "transaction": "Head SDK segment",
        "trace_id": trace_id,
    }


@pytest.mark.parametrize(
    "args",
    [{"traces_sample_rate": 1.0}, {"traces_sample_rate": 0.0}],
)
def test_memory_usage(mytracelight_init, args):
    mytracelight_init(**args)

    references = weakref.WeakSet()

    with mytracelight_sdk.start_span(name="hi"):
        for i in range(100):
            with mytracelight_sdk.start_span(name=f"hi {i}") as span:

                def foo():
                    pass

                references.add(foo)
                span.set_attribute("foo", foo)

        mytracelight_sdk.flush()

        del foo
        del span

        # required only for pypy (cpython frees immediately)
        gc.collect()

        assert len(references) == 0


def test_segments_do_not_go_through_before_send(mytracelight_init, capture_items):
    def before_send(event, hint):
        raise RuntimeError("should not be called")

    mytracelight_init(
        traces_sample_rate=1.0,
        before_send=before_send,
    )
    items = capture_items()

    with mytracelight_sdk.start_span(name="/"):
        pass

    mytracelight_sdk.flush()

    assert len(items) == 1


def test_start_span_after_finish(mytracelight_init, capture_items):
    class CustomTransport(Transport):
        def capture_envelope(self, envelope):
            with mytracelight_sdk.start_span(name="toolate"):
                pass
            mytracelight_sdk.flush()

        def capture_event(self, event):
            with mytracelight_sdk.start_span(name="justdont"):
                pass
            mytracelight_sdk.flush()

    mytracelight_init(
        traces_sample_rate=1,
        transport=CustomTransport(),
    )
    items = capture_items()

    with mytracelight_sdk.start_span(name="hi"):
        pass

    mytracelight_sdk.flush()

    assert len(items) == 1


def test_trace_propagation_meta_head_sdk(mytracelight_init):
    mytracelight_init(
        traces_sample_rate=1.0,
        release="foo",
    )

    mytracelight_sdk.new_trace()

    meta = None
    span = None

    with mytracelight_sdk.start_span(name="Head SDK segment") as segment:
        with mytracelight_sdk.start_span(name="foo") as current_span:
            span = current_span
            meta = mytracelight_sdk.get_current_scope().trace_propagation_meta()

    ind = meta.find(">") + 1
    mytracelight_trace, baggage = meta[:ind], meta[ind:]

    assert 'meta name="mytracelight-trace"' in mytracelight_trace
    mytracelight_trace_content = re.findall('content="([^"]*)"', mytracelight_trace)[0]
    assert mytracelight_trace_content == span._to_traceparent()

    assert 'meta name="baggage"' in baggage
    baggage_content = re.findall('content="([^"]*)"', baggage)[0]
    assert baggage_content == segment._get_baggage().serialize()


@pytest.mark.parametrize(
    "exception_cls,exception_value",
    [
        (SystemExit, 0),
    ],
)
def test_non_error_exceptions(
    mytracelight_init, capture_items, exception_cls, exception_value
):
    mytracelight_init(traces_sample_rate=1.0)
    items = capture_items()

    with mytracelight_sdk.start_span(name="hi"):
        with pytest.raises(exception_cls):
            with mytracelight_sdk.start_span(name="foo"):
                raise exception_cls(exception_value)

    mytracelight_sdk.flush()

    assert len(items) == 2
    span1, span2 = [i.payload for i in items]

    assert span1["status"] == "ok"
    assert span2["status"] == "ok"


@pytest.mark.parametrize("exception_value", [None, 0, False])
def test_good_sysexit_doesnt_fail_segment(mytracelight_init, capture_items, exception_value):
    mytracelight_init(traces_sample_rate=1.0)
    items = capture_items()

    with mytracelight_sdk.start_span(name="hi"):
        with pytest.raises(SystemExit):
            with mytracelight_sdk.start_span(name="foo"):
                if exception_value is not False:
                    sys.exit(exception_value)
                else:
                    sys.exit()

    mytracelight_sdk.flush()

    assert len(items) == 2

    span1, span2 = [i.payload for i in items]
    assert span1["status"] == "ok"
    assert span2["status"] == "ok"


@pytest.mark.parametrize(
    "strict_trace_continuation,baggage_org_id,dsn_org_id,should_continue_trace",
    (
        (True, "mytracelight-org_id=1234", "o1234", True),
        (True, "mytracelight-org_id=1234", "o9999", False),
        (True, "mytracelight-org_id=9999", "o1234", False),
        (False, "mytracelight-org_id=1234", "o1234", True),
        (False, "mytracelight-org_id=9999", "o1234", False),
        (False, "mytracelight-org_id=1234", "o9999", False),
        (False, "mytracelight-org_id=1234", "not_org_id", True),
        (False, "", "o1234", True),
    ),
)
def test_continue_trace_strict_trace_continuation(
    mytracelight_init,
    strict_trace_continuation,
    baggage_org_id,
    dsn_org_id,
    should_continue_trace,
):
    mytracelight_init(
        dsn=f"https://mysecret@{dsn_org_id}.ingest.mytracelight.my.id/12312012",
        strict_trace_continuation=strict_trace_continuation,
        traces_sample_rate=1.0,
        transport=TestTransportWithOptions,
    )

    headers = {
        "mytracelight-trace": "771a43a4192642f0b136d5159a501700-1234567890abcdef-1",
        "baggage": (
            "other-vendor-value-1=foo;bar;baz,"
            "mytracelight-trace_id=771a43a4192642f0b136d5159a501700,"
            f"{baggage_org_id},"
            "mytracelight-public_key=49d0f7386ad645858ae85020e393bef3,"
            "mytracelight-sample_rate=0.01337,"
            "mytracelight-user_id=Am%C3%A9lie,"
            "other-vendor-value-2=foo;bar;"
        ),
    }

    mytracelight_sdk.continue_trace(headers)

    with mytracelight_sdk.start_span(name="strict trace") as segment:
        headers = mytracelight_sdk.get_current_scope().iter_trace_propagation_headers(segment)

        if should_continue_trace:
            assert segment.trace_id == "771a43a4192642f0b136d5159a501700"
            assert segment._parent_span_id == "1234567890abcdef"
            assert segment._parent_sampled is True

        else:
            assert segment.trace_id != "771a43a4192642f0b136d5159a501700"
            assert segment._parent_span_id != "1234567890abcdef"
            assert segment._parent_sampled is None


def test_continue_trace_forces_new_traces_when_no_propagation(
    mytracelight_init,
):
    """This is to make sure we don't have a long running trace because of TWP logic for the no propagation case."""

    mytracelight_init(traces_sample_rate=1.0)

    mytracelight_sdk.continue_trace({})
    with mytracelight_sdk.start_span(name="segment1") as segment1:
        pass

    mytracelight_sdk.continue_trace({})
    with mytracelight_sdk.start_span(name="segment2") as segment2:
        pass

    assert segment1.trace_id != segment2.trace_id


def test_continue_trace_forces_new_traces_when_no_propagation_with_new_trace(
    mytracelight_init,
):
    mytracelight_init(traces_sample_rate=1.0)

    mytracelight_sdk.new_trace()
    with mytracelight_sdk.start_span(name="segment1") as segment1:
        pass

    mytracelight_sdk.new_trace()
    with mytracelight_sdk.start_span(name="segment2") as segment2:
        pass

    assert segment1.trace_id != segment2.trace_id
