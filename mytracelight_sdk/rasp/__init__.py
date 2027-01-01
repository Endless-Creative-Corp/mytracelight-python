"""
Runtime application self-protection.

It works at two levels:

- Request inspection (a web application firewall in the process):
  :py:class:`RaspWsgiMiddleware` and :py:class:`RaspAsgiMiddleware` decode and
  inspect the path, query, selected headers, cookies and the form, JSON or text
  body of a request.
- Sink checks (higher precision): the inputs of the request are kept and checked
  where they are used, by :py:func:`check_sql`, :py:func:`check_command`,
  :py:func:`check_path` and :py:func:`check_url`. Nothing is patched: call them, or
  the helpers :py:func:`run`, :py:func:`popen` and :py:func:`open_file`, where your
  application reaches such an operation.

Each category runs in the mode "off", "monitor" (report only, the default) or
"block" (a 403 response with a request id, or :py:class:`RaspBlocked` from the sink
checks)::

    from mytracelight_sdk import rasp

    rasp.init(mode="monitor", categories={"sqli": "block"})

    app.wsgi_app = rasp.RaspWsgiMiddleware(app.wsgi_app)  # Flask
    app.add_middleware(rasp.RaspAsgiMiddleware)  # FastAPI, Starlette

The sink checks find the request in a context variable. asyncio tasks and the
thread pools of ASGI frameworks inherit it; a thread you start yourself does so only
when you run it in ``contextvars.copy_context()``.
"""

from mytracelight_sdk.rasp._agent import (
    Agent,
    AllowRule,
    Config,
    Decoys,
    Detection,
    RaspBlocked,
    RemoteConfig,
    get_agent,
    init,
)
from mytracelight_sdk.rasp._detect import CATEGORIES
from mytracelight_sdk.rasp.middleware import (
    REQUEST_ID_HEADER,
    BlockResponse,
    RaspAsgiMiddleware,
    RaspWsgiMiddleware,
    block_response,
)
from mytracelight_sdk.rasp.sinks import (
    check_command,
    check_path,
    check_sql,
    check_url,
    open_file,
    popen,
    run,
)

__all__ = [
    "CATEGORIES",
    "REQUEST_ID_HEADER",
    "Agent",
    "AllowRule",
    "BlockResponse",
    "Config",
    "Decoys",
    "Detection",
    "RaspAsgiMiddleware",
    "RaspBlocked",
    "RaspWsgiMiddleware",
    "RemoteConfig",
    "block_response",
    "check_command",
    "check_path",
    "check_sql",
    "check_url",
    "get_agent",
    "init",
    "open_file",
    "popen",
    "run",
]
