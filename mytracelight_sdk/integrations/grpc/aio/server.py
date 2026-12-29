from typing import TYPE_CHECKING

import mytracelight_sdk
from mytracelight_sdk.consts import OP
from mytracelight_sdk.integrations import DidNotEnable
from mytracelight_sdk.integrations.grpc.consts import SPAN_ORIGIN
from mytracelight_sdk.traces import SegmentNameSource
from mytracelight_sdk.utils import event_from_exception

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable
    from typing import Any, Optional


try:
    import grpc
    from grpc import HandlerCallDetails, RpcMethodHandler
    from grpc.aio import AbortError, ServicerContext
except ImportError:
    raise DidNotEnable("grpcio is not installed")


class ServerInterceptor(grpc.aio.ServerInterceptor):  # type: ignore
    def __init__(
        self: "ServerInterceptor",
        find_name: "Callable[[ServicerContext], str] | None" = None,
    ) -> None:
        self._custom_find_name = find_name

        super().__init__()

    async def intercept_service(
        self: "ServerInterceptor",
        continuation: "Callable[[HandlerCallDetails], Awaitable[RpcMethodHandler]]",
        handler_call_details: "HandlerCallDetails",
    ) -> "Optional[Awaitable[RpcMethodHandler]]":
        handler = await continuation(handler_call_details)
        if handler is None:
            return None

        method_name = handler_call_details.method
        custom_find_name = self._custom_find_name

        if not handler.request_streaming and not handler.response_streaming:
            handler_factory = grpc.unary_unary_rpc_method_handler

            async def wrapped(request: "Any", context: "ServicerContext") -> "Any":
                with mytracelight_sdk.isolation_scope():
                    name = (
                        custom_find_name(context) if custom_find_name else method_name
                    )
                    if not name:
                        return await handler(request, context)

                    # What if the headers are empty?
                    mytracelight_sdk.continue_trace(dict(context.invocation_metadata()))

                    with mytracelight_sdk.start_span(
                        name=name,
                        attributes={
                            "mytracelight.op": OP.GRPC_SERVER,
                            "mytracelight.segment.name.source": SegmentNameSource.CUSTOM.value,
                            "mytracelight.origin": SPAN_ORIGIN,
                        },
                        parent_span=None,
                    ):
                        try:
                            return await handler.unary_unary(request, context)
                        except AbortError:
                            raise
                        except Exception as exc:
                            event, hint = event_from_exception(
                                exc,
                                mechanism={"type": "grpc", "handled": False},
                            )
                            mytracelight_sdk.capture_event(event, hint=hint)
                            raise

        elif not handler.request_streaming and handler.response_streaming:
            handler_factory = grpc.unary_stream_rpc_method_handler

            async def wrapped(request: "Any", context: "ServicerContext") -> "Any":  # type: ignore
                async for r in handler.unary_stream(request, context):
                    yield r

        elif handler.request_streaming and not handler.response_streaming:
            handler_factory = grpc.stream_unary_rpc_method_handler

            async def wrapped(request: "Any", context: "ServicerContext") -> "Any":
                response = handler.stream_unary(request, context)
                return await response

        elif handler.request_streaming and handler.response_streaming:
            handler_factory = grpc.stream_stream_rpc_method_handler

            async def wrapped(request: "Any", context: "ServicerContext") -> "Any":  # type: ignore
                async for r in handler.stream_stream(request, context):
                    yield r

        # The four branches above cover every streaming combination, so both
        # names are always bound here.
        return handler_factory(  # type: ignore[possibly-undefined]
            wrapped,  # type: ignore[possibly-undefined]
            request_deserializer=handler.request_deserializer,
            response_serializer=handler.response_serializer,
        )
