# MyTraceLight SDK for Python

The Python SDK for **[MyTraceLight](https://mytracelight.my.id/)**: errors, traces, logs, metrics, profiles and cron monitoring for Python 3.7 and newer.


## Getting Started

### Prerequisites

You need a MyTraceLight [account](https://app.mytracelight.my.id/signup) and a project. The DSN is shown in the settings of the project.

### Installation

```bash
pip install "git+https://github.com/Endless-Creative-Corp/mytracelight-python.git@v1.0.0"
```

### Basic Configuration

```python
import mytracelight_sdk

mytracelight_sdk.init(
    "https://12927b5f211046b575ee51fd8b1ac34f@o1.ingest.mytracelight.my.id/1",  # Your DSN here
    # Set traces_sample_rate to 1.0 to capture 100%
    # of traces for performance monitoring.
    traces_sample_rate=1.0,
    # To disable sending user data and HTTP request/response bodies, uncomment
    # the line below.
    # data_collection={"user_info": False, "http_bodies": []},
)
```

With this configuration, MyTraceLight will monitor for exceptions and performance issues.

### Quick Usage Example

To generate some events that will show up in MyTraceLight, you can log messages or capture errors:

```python
import mytracelight_sdk

mytracelight_sdk.init(...)  # same as above

# You'll see this in your MyTraceLight dashboard.
mytracelight_sdk.capture_message("Hello MyTraceLight!")

# This will create an error event in MyTraceLight.
raise ValueError("Oops, something went wrong!")
```


## Integrations

The SDK integrates with many popular Python libraries and frameworks, including FastAPI, Django, Flask, Celery, SQLAlchemy, Redis and OpenAI. Most integrations are enabled automatically when the library is installed. The modules are in [`mytracelight_sdk/integrations`](mytracelight_sdk/integrations).


## Distributed Tracing

Traces continue between services through the `mytracelight-trace` and `baggage` headers. Both sides need a MyTraceLight SDK.


## Documentation

The documentation is at [https://app.mytracelight.my.id/docs](https://app.mytracelight.my.id/docs).


## Contributing

See the [contribution guide](CONTRIBUTING.md) and the [open issues](https://github.com/Endless-Creative-Corp/mytracelight-python/issues).


## License

Licensed under the MIT License. See LICENSE for copyright notices.
