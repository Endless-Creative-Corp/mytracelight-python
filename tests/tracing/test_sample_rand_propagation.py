"""
These tests exist to verify that Scope.continue_trace() correctly propagates the
sample_rand value onto the transaction's baggage.

We check both the case where there is an incoming sample_rand, as well as the case
where we need to compute it because it is missing.
"""

from unittest import mock
from unittest.mock import Mock

import mytracelight_sdk


def test_continue_trace_with_sample_rand(mytracelight_init):
    """
    Test that an incoming sample_rand is propagated onto the segment's baggage.
    """
    mytracelight_init(traces_sample_rate=1.0)

    headers = {
        "mytracelight-trace": "00000000000000000000000000000000-0000000000000000-1",
        "baggage": "mytracelight-sample_rand=0.100000,mytracelight-sample_rate=0.5",
    }

    mytracelight_sdk.continue_trace(headers)
    with mytracelight_sdk.start_span(name="span") as segment:
        assert segment._get_baggage().mytracelight_items["sample_rand"] == "0.100000"


def test_continue_trace_missing_sample_rand(mytracelight_init):
    """
    Test that a missing sample_rand is filled in onto the segment's baggage.
    """

    mytracelight_init(traces_sample_rate=1.0)

    headers = {
        "mytracelight-trace": "00000000000000000000000000000000-0000000000000000",
        "baggage": "mytracelight-placeholder=asdf",
    }

    with mock.patch(
        "mytracelight_sdk.tracing_utils.Random.randrange", Mock(return_value=500000)
    ):
        mytracelight_sdk.continue_trace(headers)
        with mytracelight_sdk.start_span(name="span") as span:
            assert span._get_baggage().mytracelight_items["sample_rand"] == "0.500000"
