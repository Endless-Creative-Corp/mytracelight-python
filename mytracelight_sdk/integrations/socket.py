import socket

import mytracelight_sdk
from mytracelight_sdk._types import MYPY
from mytracelight_sdk.consts import OP, SPANDATA
from mytracelight_sdk.integrations import Integration

if MYPY:
    from socket import AddressFamily, SocketKind
    from typing import List, Literal, Optional, Tuple, Union

__all__ = ["SocketIntegration"]


class SocketIntegration(Integration):
    identifier = "socket"
    origin = f"auto.socket.{identifier}"

    @staticmethod
    def setup_once() -> None:
        """
        patches two of the most used functions of socket: create_connection and getaddrinfo(dns resolver)
        """
        _patch_create_connection()
        _patch_getaddrinfo()


def _get_span_description(
    host: "Union[bytes, str, None]", port: "Union[bytes, str, int, None]"
) -> str:
    try:
        host = host.decode()  # type: ignore
    except (UnicodeDecodeError, AttributeError):
        pass

    try:
        port = port.decode()  # type: ignore
    except (UnicodeDecodeError, AttributeError):
        pass

    description = "%s:%s" % (host, port)  # type: ignore
    return description


def _patch_create_connection() -> None:
    real_create_connection = socket.create_connection

    def create_connection(
        address: "Tuple[Optional[str], int]",
        timeout: "Optional[float]" = socket._GLOBAL_DEFAULT_TIMEOUT,  # type: ignore
        source_address: "Optional[Tuple[Union[bytearray, bytes, str], int]]" = None,
    ) -> "socket.socket":
        client = mytracelight_sdk.get_client()
        integration = client.get_integration(SocketIntegration)
        if integration is None:
            return real_create_connection(address, timeout, source_address)

        if mytracelight_sdk.get_current_span() is None:
            return real_create_connection(address, timeout, source_address)

        with mytracelight_sdk.start_span(
            name=_get_span_description(address[0], address[1]),
            attributes={
                "mytracelight.op": OP.SOCKET_CONNECTION,
                "mytracelight.origin": SocketIntegration.origin,
            },
        ) as span:
            if address[0] is not None:
                span.set_attribute(SPANDATA.SERVER_ADDRESS, address[0])
            span.set_attribute(SPANDATA.SERVER_PORT, address[1])

            return real_create_connection(
                address=address, timeout=timeout, source_address=source_address
            )

    socket.create_connection = create_connection  # type: ignore


def _patch_getaddrinfo() -> None:
    real_getaddrinfo = socket.getaddrinfo

    def getaddrinfo(
        host: "Union[bytes, str, None]",
        port: "Union[bytes, str, int, None]",
        family: int = 0,
        type: int = 0,
        proto: int = 0,
        flags: int = 0,
    ) -> "List[Tuple[Literal[AddressFamily.AF_INET], SocketKind, int, str, Tuple[str, int]] | Tuple[Literal[AddressFamily.AF_INET6], SocketKind, int, str, Union[Tuple[str, int, int, int], Tuple[int, bytes]]]]":
        client = mytracelight_sdk.get_client()
        integration = client.get_integration(SocketIntegration)
        if integration is None:
            return real_getaddrinfo(host, port, family, type, proto, flags)

        if mytracelight_sdk.get_current_span() is None:
            return real_getaddrinfo(host, port, family, type, proto, flags)

        with mytracelight_sdk.start_span(
            name=_get_span_description(host, port),
            attributes={
                "mytracelight.op": OP.SOCKET_DNS,
                "mytracelight.origin": SocketIntegration.origin,
            },
        ) as span:
            if isinstance(host, str):
                span.set_attribute(SPANDATA.SERVER_ADDRESS, host)
            elif isinstance(host, bytes):
                span.set_attribute(
                    SPANDATA.SERVER_ADDRESS, host.decode(errors="replace")
                )

            if isinstance(port, int):
                span.set_attribute(SPANDATA.SERVER_PORT, port)
            elif port is not None:
                try:
                    span.set_attribute(SPANDATA.SERVER_PORT, int(port))
                except (ValueError, TypeError):
                    pass

            return real_getaddrinfo(host, port, family, type, proto, flags)

    socket.getaddrinfo = getaddrinfo
