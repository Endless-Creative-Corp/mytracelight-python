import mytracelight_sdk


def test_span_origin_manual(mytracelight_init, capture_items):
    mytracelight_init(traces_sample_rate=1.0)
    items = capture_items("span")

    with mytracelight_sdk.start_span(name="hi"):
        pass

    mytracelight_sdk.flush()

    (span,) = [item.payload for item in items]

    assert len(items) == 1
    assert span["attributes"]["mytracelight.origin"] == "manual"


def test_span_origin_custom(mytracelight_init, capture_items):
    mytracelight_init(traces_sample_rate=1.0)
    items = capture_items("span")

    with mytracelight_sdk.start_span(
        name="hi", attributes={"mytracelight.origin": "foo.foo2.foo3"}
    ):
        pass

    with mytracelight_sdk.start_span(
        name="ho", attributes={"mytracelight.origin": "baz.baz2.baz3"}
    ):
        pass

    mytracelight_sdk.flush()

    (span1, span2) = [item.payload for item in items]

    assert len(items) == 2
    assert span1["attributes"]["mytracelight.origin"] == "foo.foo2.foo3"
    assert span2["attributes"]["mytracelight.origin"] == "baz.baz2.baz3"
