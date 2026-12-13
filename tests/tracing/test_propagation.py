import mytracelight_sdk


def test_span_in_segment(mytracelight_init):
    mytracelight_init(traces_sample_rate=1.0)

    with mytracelight_sdk.start_span(name="test"):
        with mytracelight_sdk.start_span(name="test2") as span:
            # Ensure the headers are there
            next(span._iter_headers())


def test_span_in_span_in_segment(mytracelight_init):
    mytracelight_init(traces_sample_rate=1.0)

    with mytracelight_sdk.start_span(name="test"):
        with mytracelight_sdk.start_span(name="test2"):
            with mytracelight_sdk.start_span(name="test3") as span_inner:
                # Ensure the headers are there
                next(span_inner._iter_headers())
