<b>MyTraceLight</b>
<div align="center">


[![PyPi page link -- version](https://img.shields.io/pypi/v/mytracelight-sdk.svg)](https://pypi.python.org/pypi/mytracelight-sdk)
<img src="https://img.shields.io/badge/python-3.7 | 3.8 | 3.9 | 3.10 | 3.11 | 3.12 | 3.13 | 3.14-blue.svg" alt="python">

<br/>

</div>


# Official MyTraceLight SDK for Python

Welcome to the official Python SDK for **[MyTraceLight](http://mytracelight.my.id/)**.


## 📦 Getting Started

### Prerequisites

You need a MyTraceLight [account](https://mytracelight.my.id/signup/) and [project](https://docs.mytracelight.my.id/product/projects/).

### Installation

Getting MyTraceLight into your project is straightforward. Just run this command in your terminal:

```bash
pip install --upgrade mytracelight-sdk
```

### Basic Configuration

Here's a quick configuration example to get MyTraceLight up and running:

```python
import mytracelight_sdk

mytracelight_sdk.init(
    "https://12927b5f211046b575ee51fd8b1ac34f@o1.ingest.mytracelight.my.id/1",  # Your DSN here

    # Set traces_sample_rate to 1.0 to capture 100%
    # of traces for performance monitoring.
    traces_sample_rate=1.0,

    # To disable sending user data and HTTP request/response bodies, uncomment
    # the line below. For more info visit:
    # https://docs.mytracelight.my.id/platforms/python/configuration/options/#data_collection
    # data_collection={"user_info": False, "http_bodies": []},
)
```

With this configuration, MyTraceLight will monitor for exceptions and performance issues.

### Quick Usage Example

To generate some events that will show up in MyTraceLight, you can log messages or capture errors:

```python
import mytracelight_sdk
mytracelight_sdk.init(...)  # same as above

mytracelight_sdk.capture_message("Hello MyTraceLight!")  # You'll see this in your MyTraceLight dashboard.

raise ValueError("Oops, something went wrong!")  # This will create an error event in MyTraceLight.
```


## 📚 Documentation

For more details on advanced usage, integrations, and customization, check out the full documentation on [https://docs.mytracelight.my.id](https://docs.mytracelight.my.id/).


## 🧩 Integrations

MyTraceLight integrates with a ton of popular Python libraries and frameworks, including [FastAPI](https://docs.mytracelight.my.id/platforms/python/integrations/fastapi/), [Django](https://docs.mytracelight.my.id/platforms/python/integrations/django/), [Celery](https://docs.mytracelight.my.id/platforms/python/integrations/celery/), [OpenAI](https://docs.mytracelight.my.id/platforms/python/integrations/openai/) and many, many more.  Check out the [full list of integrations](https://docs.mytracelight.my.id/platforms/python/integrations/) to get the full picture.


## 🚧 Migrating Between Versions?

### From `1.x` to `2.x`

If you're using the older `1.x` version of the SDK, now's the time to upgrade to `2.x`. It includes significant upgrades and new features. Check our [migration guide](https://docs.mytracelight.my.id/platforms/python/migration/1.x-to-2.x) for assistance.

### From `raven-python`

Using the legacy `raven-python` client? It's now in maintenance mode, and we recommend migrating to the new SDK for an improved experience. Get all the details in our [migration guide](https://docs.mytracelight.my.id/platforms/python/migration/raven-to-mytracelight-sdk/).


## 🙌 Want to Contribute?

We'd love your help in improving the MyTraceLight SDK! Whether it's fixing bugs, adding features, writing new integrations, or enhancing documentation, every contribution is valuable.

For details on how to contribute, please read our [contribution guide](CONTRIBUTING.md) and explore the [open issues](https://github.com/Endless-Creative-Corp/mytracelight-python/issues).


## 🛟 Need Help?



## 🔗 Resources

Here are all resources to help you make the most of MyTraceLight:

- [Documentation](https://docs.mytracelight.my.id/platforms/python/) - Official documentation to get started.
- [Stack Overflow](https://stackoverflow.com/questions/tagged/mytracelight) - Questions and answers related to MyTraceLight.

<a name="license"></a>
## 📃 License

The SDK is open-source and available under the MIT license. Check out the [LICENSE](LICENSE) file for more information.


## 😘 Contributors

Thanks to everyone who has helped improve the SDK!

<a href="https://github.com/Endless-Creative-Corp/mytracelight-python/graphs/contributors">
  <img src="https://contributors-img.web.app/image?repo=Endless-Creative-Corp/mytracelight-python" />
</a>
