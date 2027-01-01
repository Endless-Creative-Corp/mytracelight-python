# Changelog

## 1.1.0

- Runtime protection (`mytracelight_sdk.rasp`): WSGI and ASGI middleware that detects attacks in requests, and checks for SQL, shell, file and URL sinks. It reports by default (`monitor`) and rejects attacks in `block` mode. Nothing is active until you add it.
- Decoys: paths and API keys no legitimate client uses, from your MyTraceLight settings. Using one is reported as a critical detection.

## 1.0.0

First MyTraceLight release.

The SDK uses these names on the wire:

- Trace propagation: the `mytracelight-trace` header and `mytracelight-*` members in the `baggage` header. W3C `traceparent` is supported through OpenTelemetry with `OTLPIntegration`.
- Requests to the server: the `X-MyTraceLight-Auth` header, and the content types `application/x-mytracelight-envelope` and `application/vnd.mytracelight.items.*+json`.
- Responses of the server: the `X-MyTraceLight-Rate-Limits` header.
- Attributes of spans, logs and metrics: `mytracelight.*`, for example `mytracelight.op` and `mytracelight.origin`.
