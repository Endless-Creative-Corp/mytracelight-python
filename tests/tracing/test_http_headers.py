from unittest import mock

import pytest

import mytracelight_sdk
from mytracelight_sdk.traces import Span
from mytracelight_sdk.tracing_utils import extract_mytracelighttrace_data


@pytest.mark.parametrize("traces_sample_rate", [1.0, 0.0, None])
def test_to_traceparent(mytracelight_init, traces_sample_rate):
    mytracelight_init(
        traces_sample_rate=traces_sample_rate,
    )

    with mytracelight_sdk.start_span(name="/interactions/other-dogs/new-dog") as span:
        traceparent = mytracelight_sdk.get_traceparent()

        parts = traceparent.split("-")
        if traces_sample_rate is None:
            propagation_context = (
                mytracelight_sdk.get_current_scope().get_active_propagation_context()
            )
            assert parts[0] == propagation_context.trace_id  # trace_id
            assert parts[1] == propagation_context.span_id  # parent_span_id
            assert len(parts) == 2
        else:
            assert parts[0] == span.trace_id  # trace_id
            assert parts[1] == span.span_id  # parent_span_id
            if traces_sample_rate == 1.0:
                assert parts[2] == "1"
            else:
                assert parts[2] == "0"


@pytest.mark.parametrize("sampling_decision", [True, False])
def test_mytracelighttrace_extraction(sampling_decision):
    mytracelighttrace_header = "12312012123120121231201212312012-0415201309082013-{}".format(
        1 if sampling_decision is True else 0
    )
    assert extract_mytracelighttrace_data(mytracelighttrace_header) == {
        "trace_id": "12312012123120121231201212312012",
        "parent_span_id": "0415201309082013",
        "parent_sampled": sampling_decision,
    }


def test_mytracelighttrace_extraction_multiple_headers():
    mytracelighttrace_header = (
        "12312012123120121231201212312012-0415201309082013-1,"
        "12312012123120121231201212312012-0000000000000000-0"
    )
    assert extract_mytracelighttrace_data(mytracelighttrace_header) == {
        "trace_id": "12312012123120121231201212312012",
        "parent_span_id": "0415201309082013",
        "parent_sampled": True,
    }


def test_mytracelighttrace_extraction_leading_empty_fragment():
    mytracelighttrace_header = ",12312012123120121231201212312012-0415201309082013-1"
    assert extract_mytracelighttrace_data(mytracelighttrace_header) == {
        "trace_id": "12312012123120121231201212312012",
        "parent_span_id": "0415201309082013",
        "parent_sampled": True,
    }


def test_iter_headers(mytracelight_init, monkeypatch):
    mytracelight_init(
        traces_sample_rate=0.0,
    )
    monkeypatch.setattr(
        Span,
        "_to_traceparent",
        mock.Mock(return_value="12312012123120121231201212312012-0415201309082013-0"),
    )

    with mytracelight_sdk.start_span(name="/interactions/other-dogs/new-dog") as span:
        headers = dict(span._iter_headers())
        assert (
            headers["mytracelight-trace"]
            == "12312012123120121231201212312012-0415201309082013-0"
        )
