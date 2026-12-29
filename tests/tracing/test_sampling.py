import random
from collections import Counter
from unittest import mock

import pytest

import mytracelight_sdk
from mytracelight_sdk import capture_exception
from mytracelight_sdk.utils import logger


def test_sampling_decided_only_for_segments(mytracelight_init):
    mytracelight_init(
        traces_sample_rate=0.5,
    )

    with mytracelight_sdk.start_span(name="hi") as segment:
        assert segment.sampled is not None

        with mytracelight_sdk.start_span(name="hey") as span:
            assert span.sampled == segment.sampled


def test_no_double_sampling(mytracelight_init, capture_items):
    # Segments should not be subject to the global/error sample rate.
    # Only the traces_sample_rate should apply.
    mytracelight_init(
        traces_sample_rate=1.0,
        sample_rate=0.0,
    )
    items = capture_items()

    with mytracelight_sdk.start_span(name="/"):
        pass

    mytracelight_sdk.flush()

    assert len(items) == 1


@pytest.mark.parametrize("sampling_decision", [True, False])
def test_get_span_from_scope_regardless_of_sampling_decision(
    mytracelight_init, sampling_decision
):
    mytracelight_init(traces_sample_rate=1.0)

    mytracelight_sdk.continue_trace(
        {
            "mytracelight-trace": f"0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-{int(sampling_decision)}"
        }
    )

    with mytracelight_sdk.start_span(name="/"):
        with mytracelight_sdk.start_span(name="child-span"):
            with mytracelight_sdk.start_span(name="child-child-span"):
                scope = mytracelight_sdk.get_current_scope()
                if sampling_decision is True:
                    assert scope.span.name == "child-child-span"
                else:
                    # noop spans are not set on the scope unless they're segments
                    assert scope.span.name == "/"
                assert scope._transaction == "/"


@pytest.mark.parametrize(
    "traces_sample_rate,expected_decision",
    [(0.0, False), (0.25, False), (0.75, True), (1.00, True)],
)
def test_uses_traces_sample_rate_correctly(
    mytracelight_init,
    traces_sample_rate,
    expected_decision,
):
    mytracelight_init(
        traces_sample_rate=traces_sample_rate,
    )

    mytracelight_sdk.continue_trace(
        {
            "mytracelight-trace": "0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331",
            "baggage": "mytracelight-sample_rand=0.500000",
        }
    )

    with mytracelight_sdk.start_span(name="dogpark") as span:
        assert span.sampled is expected_decision


@pytest.mark.parametrize(
    "traces_sampler_return_value,expected_decision",
    [(0.0, False), (0.25, False), (0.75, True), (1.00, True)],
)
def test_uses_traces_sampler_return_value_correctly(
    mytracelight_init,
    traces_sampler_return_value,
    expected_decision,
):
    mytracelight_init(
        traces_sampler=mock.Mock(return_value=traces_sampler_return_value),
    )

    mytracelight_sdk.continue_trace(
        {
            "mytracelight-trace": "0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331",
            "baggage": "mytracelight-sample_rand=0.500000",
        }
    )

    with mytracelight_sdk.start_span(name="dogpark") as span:
        assert span.sampled is expected_decision


@pytest.mark.parametrize("traces_sampler_return_value", [True, False])
def test_tolerates_traces_sampler_returning_a_boolean(
    mytracelight_init, traces_sampler_return_value
):
    mytracelight_init(
        traces_sampler=mock.Mock(return_value=traces_sampler_return_value),
    )

    with mytracelight_sdk.start_span(name="dogpark") as span:
        assert span.sampled is traces_sampler_return_value


@pytest.mark.parametrize("sampling_decision", [True, False])
def test_only_captures_segment_when_sampled_is_true(
    mytracelight_init, sampling_decision, capture_items
):
    mytracelight_init(
        traces_sampler=mock.Mock(
            return_value=sampling_decision,
        ),
    )
    items = capture_items()

    span = mytracelight_sdk.start_span(name="dogpark")
    span.end()

    mytracelight_sdk.flush()

    assert len(items) == (1 if sampling_decision else 0)


@pytest.mark.parametrize(
    "traces_sample_rate,traces_sampler_return_value", [(0, True), (1, False)]
)
def test_prefers_traces_sampler_to_traces_sample_rate(
    mytracelight_init,
    traces_sample_rate,
    traces_sampler_return_value,
):
    # make traces_sample_rate imply the opposite of traces_sampler, to prove
    # that traces_sampler takes precedence
    traces_sampler = mock.Mock(return_value=traces_sampler_return_value)
    mytracelight_init(
        traces_sample_rate=traces_sample_rate,
        traces_sampler=traces_sampler,
    )

    span = mytracelight_sdk.start_span(name="dogpark")
    assert traces_sampler.called is True
    assert span.sampled is traces_sampler_return_value


@pytest.mark.parametrize("parent_sampling_decision", ["1", "0"])
def test_ignores_inherited_sample_decision_when_traces_sampler_defined(
    mytracelight_init, parent_sampling_decision
):
    # make traces_sampler pick the opposite of the inherited decision, to prove
    # that traces_sampler takes precedence
    traces_sampler = mock.Mock(return_value=not bool(int(parent_sampling_decision)))
    mytracelight_init(
        traces_sampler=traces_sampler,
    )

    mytracelight_sdk.continue_trace(
        {
            "mytracelight-trace": f"0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-{parent_sampling_decision}"
        }
    )
    span = mytracelight_sdk.start_span(name="dogpark")
    assert span.sampled is not bool(int(parent_sampling_decision))


@pytest.mark.parametrize("parent_sampling_decision", ["1", "0"])
def test_inherits_parent_sampling_decision_when_traces_sampler_undefined(
    mytracelight_init, parent_sampling_decision
):
    mytracelight_init(
        traces_sample_rate=0.5,
    )

    mytracelight_sdk.continue_trace(
        {
            "mytracelight-trace": f"0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-{parent_sampling_decision}"
        }
    )

    # make sure the parent sampling decision is the opposite of what
    # traces_sample_rate would produce, to prove the inheritance takes
    # precedence
    mock_random_value = 0.25 if parent_sampling_decision == "0" else 0.75
    with mock.patch.object(random, "random", return_value=mock_random_value):
        span = mytracelight_sdk.start_span(name="dogpark")
        assert span.sampled is bool(int(parent_sampling_decision))


def test_custom_sampling_context(mytracelight_init):
    class MyClass: ...

    my_class = MyClass()

    def traces_sampler(sampling_context):
        assert "class" in sampling_context
        assert "string" in sampling_context
        assert sampling_context["class"] == my_class
        assert sampling_context["string"] == "my string"
        return 1.0

    mytracelight_init(
        traces_sampler=traces_sampler,
    )

    mytracelight_sdk.get_current_scope().set_custom_sampling_context(
        {
            "class": my_class,
            "string": "my string",
        }
    )

    with mytracelight_sdk.start_span(name="span"):
        ...


def test_custom_sampling_context_update_to_context_value_persists(mytracelight_init):
    def traces_sampler(sampling_context):
        if sampling_context["transaction_context"]["data"]["first"] is True:
            assert sampling_context["custom_value"] == 1
        else:
            assert sampling_context["custom_value"] == 2
        return 1.0

    mytracelight_init(
        traces_sampler=traces_sampler,
    )

    mytracelight_sdk.new_trace()

    mytracelight_sdk.get_current_scope().set_custom_sampling_context({"custom_value": 1})

    with mytracelight_sdk.start_span(name="span", attributes={"first": True}):
        ...

    mytracelight_sdk.new_trace()

    mytracelight_sdk.get_current_scope().set_custom_sampling_context({"custom_value": 2})

    with mytracelight_sdk.start_span(name="span", attributes={"first": False}):
        ...


def test_sample_rate_affects_errors(mytracelight_init, capture_events):
    mytracelight_init(sample_rate=0)
    events = capture_events()

    try:
        1 / 0
    except Exception:
        capture_exception()

    assert len(events) == 0


@pytest.mark.parametrize(
    "traces_sampler_return_value",
    [
        "dogs are great",  # wrong type
        None,  # wrong type
        float("NaN"),  # wrong type (edge: float, but not a valid rate)
        -1.121,  # wrong value
        1.231,  # wrong value
    ],
)
def test_warns_and_sets_sampled_to_false_on_invalid_traces_sampler_return_value(
    mytracelight_init,
    traces_sampler_return_value,
    StringContaining,
):
    mytracelight_init(
        traces_sampler=mock.Mock(return_value=traces_sampler_return_value),
    )

    with mock.patch.object(logger, "warning", mock.Mock()):
        span = mytracelight_sdk.start_span(name="dogpark")
        logger.warning.assert_any_call(StringContaining("Given sample rate is invalid"))
        assert span.sampled is False


@pytest.mark.parametrize(
    "traces_sample_rate,sampled_output,expected_record_lost_event_calls",
    [
        (None, None, []),
        (
            0.0,
            False,
            [("sample_rate", "span", None, 1)],
        ),
        (1.0, True, []),
    ],
)
def test_records_lost_event_only_if_traces_sample_rate_enabled(
    mytracelight_init,
    capture_record_lost_event_calls,
    traces_sample_rate,
    sampled_output,
    expected_record_lost_event_calls,
):
    mytracelight_init(traces_sample_rate=traces_sample_rate)
    record_lost_event_calls = capture_record_lost_event_calls()

    span = mytracelight_sdk.start_span(name="dogpark")
    assert span.sampled is sampled_output
    span.end()

    # Use Counter because order of calls does not matter
    assert Counter(record_lost_event_calls) == Counter(expected_record_lost_event_calls)


@pytest.mark.parametrize(
    "traces_sampler,sampled_output,expected_record_lost_event_calls",
    [
        (None, None, []),
        (
            lambda _x: 0.0,
            False,
            [("sample_rate", "span", None, 1)],
        ),
        (lambda _x: 1.0, True, []),
    ],
)
def test_records_lost_event_only_if_traces_sampler_enabled(
    mytracelight_init,
    capture_record_lost_event_calls,
    traces_sampler,
    sampled_output,
    expected_record_lost_event_calls,
):
    mytracelight_init(traces_sampler=traces_sampler)
    record_lost_event_calls = capture_record_lost_event_calls()

    segment = mytracelight_sdk.start_span(name="dogpark")
    assert segment.sampled is sampled_output
    segment.end()

    # Use Counter because order of calls does not matter
    assert Counter(record_lost_event_calls) == Counter(expected_record_lost_event_calls)


def test_unsampled_spans_produce_client_report_if_traces_sample_rate_defined(
    mytracelight_init, capture_items, capture_record_lost_event_calls
):
    mytracelight_init(
        traces_sample_rate=0.0,
    )

    items = capture_items("span")
    record_lost_event_calls = capture_record_lost_event_calls()

    with mytracelight_sdk.start_span(name="segment"):
        with mytracelight_sdk.start_span(name="child1"):
            pass
        with mytracelight_sdk.start_span(name="child2"):
            pass

    mytracelight_sdk.flush()

    spans = [item.payload for item in items]
    assert not spans

    assert record_lost_event_calls == [
        ("sample_rate", "span", None, 1),
        ("sample_rate", "span", None, 1),
        ("sample_rate", "span", None, 1),
    ]


def test_unsampled_spans_produce_client_report_if_traces_sampler_defined(
    mytracelight_init, capture_items, capture_record_lost_event_calls
):
    mytracelight_init(
        traces_sampler=lambda _: 0.0,
    )

    items = capture_items("span")
    record_lost_event_calls = capture_record_lost_event_calls()

    with mytracelight_sdk.start_span(name="segment"):
        with mytracelight_sdk.start_span(name="child1"):
            pass
        with mytracelight_sdk.start_span(name="child2"):
            pass

    mytracelight_sdk.flush()

    spans = [item.payload for item in items]
    assert not spans

    assert record_lost_event_calls == [
        ("sample_rate", "span", None, 1),
        ("sample_rate", "span", None, 1),
        ("sample_rate", "span", None, 1),
    ]


def test_no_client_reports_if_tracing_is_off(
    mytracelight_init, capture_items, capture_record_lost_event_calls
):
    mytracelight_init(
        traces_sample_rate=None,
    )

    items = capture_items("span")
    record_lost_event_calls = capture_record_lost_event_calls()

    with mytracelight_sdk.start_span(name="segment"):
        with mytracelight_sdk.start_span(name="child1"):
            pass
        with mytracelight_sdk.start_span(name="child2"):
            pass

    mytracelight_sdk.flush()

    spans = [item.payload for item in items]
    assert not spans
    assert not record_lost_event_calls
