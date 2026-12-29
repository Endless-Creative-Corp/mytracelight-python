import mytracelight_sdk


def test_conversation_id_propagates_to_span_with_gen_ai_operation_name(
    mytracelight_init, capture_items
):
    """Span with gen_ai.operation.name attribute should get conversation_id."""
    mytracelight_init(traces_sample_rate=1.0)
    items = capture_items("span")

    scope = mytracelight_sdk.get_current_scope()
    scope.set_conversation_id("conv-op-name-test")

    with mytracelight_sdk.start_span(name="test-sg"):
        with mytracelight_sdk.start_span(
            name="client", attributes={"mytracelight.op": "http.client"}
        ) as span:
            span.set_attribute("gen_ai.operation.name", "chat")

    mytracelight_sdk.flush()

    (
        span,
        segment,
    ) = [item.payload for item in items]
    assert span["attributes"].get("gen_ai.conversation.id") == "conv-op-name-test"
    assert "gen_ai.conversation.id" not in segment["attributes"]


def test_conversation_id_propagates_to_span_with_ai_op(mytracelight_init, capture_items):
    """Span with ai.* op should get conversation_id."""
    mytracelight_init(traces_sample_rate=1.0)
    items = capture_items("span")

    scope = mytracelight_sdk.get_current_scope()
    scope.set_conversation_id("conv-ai-op-test")

    with mytracelight_sdk.start_span(name="test-tx"):
        with mytracelight_sdk.start_span(
            name="completion", attributes={"mytracelight.op": "ai.chat.completions"}
        ):
            pass

    mytracelight_sdk.flush()

    (
        span,
        segment,
    ) = [item.payload for item in items]
    assert span["attributes"].get("gen_ai.conversation.id") == "conv-ai-op-test"
    assert "gen_ai.conversation.id" not in segment["attributes"]


def test_conversation_id_propagates_to_span_with_gen_ai_op(
    mytracelight_init,
    capture_items,
):
    """Span with gen_ai.* op should get conversation_id."""
    mytracelight_init(
        traces_sample_rate=1.0,
    )

    items = capture_items("span")

    scope = mytracelight_sdk.get_current_scope()
    scope.set_conversation_id("conv-gen-ai-op-test")

    with mytracelight_sdk.start_span(name="test-tx"):
        with mytracelight_sdk.start_span(
            name="invoke", attributes={"mytracelight.op": "gen_ai.invoke_agent"}
        ):
            pass

    mytracelight_sdk.flush()

    span, segment = [item.payload for item in items]

    assert span["attributes"].get("gen_ai.conversation.id") == "conv-gen-ai-op-test"
    assert "gen_ai.conversation.id" not in segment["attributes"]


def test_conversation_id_not_propagated_to_non_ai_span(mytracelight_init, capture_items):
    """Non-AI span should NOT get conversation_id."""
    mytracelight_init(traces_sample_rate=1.0)
    items = capture_items("span")

    scope = mytracelight_sdk.get_current_scope()
    scope.set_conversation_id("conv-should-not-appear")

    with mytracelight_sdk.start_span(name="test-sg"):
        with mytracelight_sdk.start_span(
            name="client", attributes={"mytracelight.op": "http.client"}
        ) as span:
            span.set_attribute("some.other.data", "value")

    mytracelight_sdk.flush()

    (
        span,
        segment,
    ) = [item.payload for item in items]
    assert "gen_ai.conversation.id" not in span["attributes"]
    assert "gen_ai.conversation.id" not in segment["attributes"]


def test_conversation_id_not_propagated_when_not_set(mytracelight_init, capture_items):
    """AI span should not have conversation_id if not set on scope."""
    mytracelight_init(traces_sample_rate=1.0)
    items = capture_items("span")

    scope = mytracelight_sdk.get_current_scope()
    scope.remove_conversation_id()

    with mytracelight_sdk.start_span(name="test-sg"):
        with mytracelight_sdk.start_span(
            name="completion", attributes={"mytracelight.op": "ai.chat.completions"}
        ):
            pass

    mytracelight_sdk.flush()

    (
        span,
        segment,
    ) = [item.payload for item in items]
    assert "gen_ai.conversation.id" not in span["attributes"]
    assert "gen_ai.conversation.id" not in segment["attributes"]


def test_conversation_id_not_propagated_to_span_without_op(mytracelight_init, capture_items):
    """Span without op and without gen_ai.operation.name should NOT get conversation_id."""
    mytracelight_init(traces_sample_rate=1.0)
    items = capture_items("span")

    scope = mytracelight_sdk.get_current_scope()
    scope.set_conversation_id("conv-no-op-test")

    with mytracelight_sdk.start_span(name="test-sg"):
        with mytracelight_sdk.start_span(name="unnamed-span") as span:
            span.set_attribute("regular.data", "value")

    mytracelight_sdk.flush()

    (
        span,
        segment,
    ) = [item.payload for item in items]
    assert "gen_ai.conversation.id" not in span["attributes"]
    assert "gen_ai.conversation.id" not in segment["attributes"]


def test_conversation_id_propagates_with_gen_ai_operation_name_no_op(
    mytracelight_init, capture_items
):
    """Span with gen_ai.operation.name but no op should still get conversation_id."""
    mytracelight_init(traces_sample_rate=1.0)
    items = capture_items("span")

    scope = mytracelight_sdk.get_current_scope()
    scope.set_conversation_id("conv-no-op-but-data-test")

    with mytracelight_sdk.start_span(name="test-sg"):
        with mytracelight_sdk.start_span(name="unnamed-span") as span:
            span.set_attribute("gen_ai.operation.name", "embedding")

    mytracelight_sdk.flush()

    (
        span,
        segment,
    ) = [item.payload for item in items]
    assert (
        span["attributes"].get("gen_ai.conversation.id") == "conv-no-op-but-data-test"
    )
    assert "gen_ai.conversation.id" not in segment["attributes"]


def test_conversation_id_propagates_to_segment_with_ai_op(mytracelight_init, capture_items):
    """Segment with ai.* op should get conversation_id."""
    mytracelight_init(traces_sample_rate=1.0)
    items = capture_items("span")

    scope = mytracelight_sdk.get_current_scope()
    scope.set_conversation_id("conv-tx-ai-op-test")

    with mytracelight_sdk.start_span(
        name="AI Workflow", attributes={"mytracelight.op": "ai.workflow"}
    ):
        pass

    mytracelight_sdk.flush()

    (segment,) = [item.payload for item in items]
    assert segment["attributes"].get("gen_ai.conversation.id") == "conv-tx-ai-op-test"


def test_conversation_id_not_propagated_to_non_ai_segment(mytracelight_init, capture_items):
    """Non-AI segment should NOT get conversation_id."""
    mytracelight_init(traces_sample_rate=1.0)
    items = capture_items("span")

    scope = mytracelight_sdk.get_current_scope()
    scope.set_conversation_id("conv-tx-should-not-appear")

    with mytracelight_sdk.start_span(
        name="HTTP Request", attributes={"mytracelight.op": "http.server"}
    ):
        pass

    mytracelight_sdk.flush()

    (segment,) = [item.payload for item in items]
    assert "gen_ai.conversation.id" not in segment["attributes"]
