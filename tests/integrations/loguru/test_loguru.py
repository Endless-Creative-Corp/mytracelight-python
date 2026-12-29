import re
from unittest.mock import ANY, MagicMock, patch

import pytest
from loguru import logger
from loguru._recattrs import RecordFile, RecordLevel

import mytracelight_sdk
from mytracelight_sdk.consts import VERSION
from mytracelight_sdk.integrations.loguru import LoggingLevels, LoguruIntegration

logger.remove(0)  # don't print to console


def test_defaults(mytracelight_init, capture_events):
    """No logs, events, breadcrumbs captured by default."""
    mytracelight_init()

    events = capture_events()

    logger.error("test")

    assert not events


def test_defaults_enabled(mytracelight_init, capture_items):
    """Logs and breadcrumbs captured by default if integration is enabled."""
    mytracelight_init(integrations=[LoguruIntegration()])

    items = capture_items()

    logger.error("test")
    mytracelight_sdk.capture_message("oh no")

    mytracelight_sdk.flush()

    events = [item for item in items if item.type == "event"]
    logs = [item for item in items if item.type == "log"]

    assert len(events) == 1
    assert events[0].payload["message"] == "oh no"

    breadcrumbs = events[0].payload["breadcrumbs"]["values"]
    assert len(breadcrumbs) == 1
    assert breadcrumbs[0]["level"] == "error"
    assert breadcrumbs[0]["category"] == "tests.integrations.loguru.test_loguru"

    assert len(logs) == 1
    assert logs[0].payload["body"] == "test"
    assert logs[0].payload["level"] == "error"
    assert logs[0].payload["attributes"]["mytracelight.origin"] == "auto.log.loguru"


@pytest.mark.parametrize(
    "level,created_event,created_breadcrumb,created_log,expected_event_level,expected_log_level",
    [
        (LoggingLevels.TRACE, False, False, False, "debug", "trace"),
        (LoggingLevels.DEBUG, False, False, False, "debug", "debug"),
        (LoggingLevels.INFO, False, True, True, "info", "info"),
        (LoggingLevels.SUCCESS, False, True, True, "info", "info"),
        (LoggingLevels.WARNING, False, True, True, "warning", "warn"),
        (LoggingLevels.ERROR, True, True, True, "error", "error"),
        (LoggingLevels.CRITICAL, True, True, True, "critical", "fatal"),
    ],
)
@pytest.mark.parametrize("disable_breadcrumbs", [True, False])
@pytest.mark.parametrize("disable_events", [True, False])
@pytest.mark.parametrize("disable_logs", [True, False])
def test_levels(
    mytracelight_init,
    capture_items,
    level,
    created_event,
    created_breadcrumb,
    created_log,
    expected_event_level,
    expected_log_level,
    disable_breadcrumbs,
    disable_events,
    disable_logs,
    uninstall_integration,
    request,
):
    uninstall_integration("loguru")
    request.addfinalizer(logger.remove)

    mytracelight_init(
        integrations=[
            LoguruIntegration(
                breadcrumb_level=None
                if disable_breadcrumbs
                else LoggingLevels.INFO.value,
                event_level=None if disable_events else LoggingLevels.ERROR.value,
                level=None if disable_logs else LoggingLevels.INFO.value,
            )
        ],
    )
    items = capture_items()

    getattr(logger, level.name.lower())("test")

    mytracelight_sdk.flush()

    expected_pattern = (
        r" \| "
        + r"{:9}".format(level.name.upper())
        + r"\| tests\.integrations\.loguru\.test_loguru:test_levels:\d+ - test$"
    )

    breadcrumbs = mytracelight_sdk.get_isolation_scope()._breadcrumbs
    if not disable_breadcrumbs and created_breadcrumb:
        (breadcrumb,) = breadcrumbs
        assert breadcrumb["level"] == expected_event_level
        assert breadcrumb["category"] == "tests.integrations.loguru.test_loguru"
        assert re.search(expected_pattern, breadcrumb["message"])
    else:
        assert not breadcrumbs

    events = [item for item in items if item.type == "event"]
    if disable_events or not created_event:
        assert not events

    logs = [item for item in items if item.type == "log"]
    if disable_logs or not created_log:
        assert not logs

    for event in events:
        assert event.payload["level"] == expected_event_level
        assert event.payload["logger"] == "tests.integrations.loguru.test_loguru"
        assert re.search(expected_pattern, event.payload["logentry"]["message"])

    for log in logs:
        assert log.payload["level"] == expected_log_level
        assert log.payload["body"] == "test"
        assert log.payload["attributes"]["mytracelight.origin"] == "auto.log.loguru"


def test_breadcrumb_format(mytracelight_init, uninstall_integration, request):
    uninstall_integration("loguru")
    request.addfinalizer(logger.remove)

    mytracelight_init(
        integrations=[
            LoguruIntegration(
                breadcrumb_level=LoggingLevels.INFO.value,
                breadcrumb_format="{message}",
                level=None,
                event_level=None,
            )
        ],
    )

    logger.info("test")
    formatted_message = "test"

    breadcrumbs = mytracelight_sdk.get_isolation_scope()._breadcrumbs
    (breadcrumb,) = breadcrumbs
    assert breadcrumb["message"] == formatted_message


def test_event_format(mytracelight_init, capture_events, uninstall_integration, request):
    uninstall_integration("loguru")
    request.addfinalizer(logger.remove)

    mytracelight_init(
        integrations=[
            LoguruIntegration(
                level=None,
                breadcrumb_level=None,
                event_level=LoggingLevels.ERROR.value,
                event_format="{message}",
            )
        ],
    )
    events = capture_events()

    logger.error("test")
    formatted_message = "test"

    (event,) = events
    assert event["logentry"]["message"] == formatted_message


def test_mytracelight_logs_warning(
    mytracelight_init, capture_items, uninstall_integration, request
):
    uninstall_integration("loguru")
    request.addfinalizer(logger.remove)

    mytracelight_init(integrations=[LoguruIntegration()])
    items = capture_items("log")

    logger.warning("this is {} a {}", "just", "template")

    mytracelight_sdk.flush()
    logs = [item.payload for item in items]

    attrs = logs[0]["attributes"]
    assert "code.file.path" in attrs
    assert "code.line.number" in attrs
    assert attrs["logger.name"] == "tests.integrations.loguru.test_loguru"
    assert attrs["mytracelight.environment"] == "production"
    assert attrs["mytracelight.origin"] == "auto.log.loguru"
    assert logs[0]["attributes"]["mytracelight.severity_number"] == 13
    assert logs[0]["attributes"]["mytracelight.severity_text"] == "warn"


def test_mytracelight_logs_debug(
    mytracelight_init, capture_envelopes, uninstall_integration, request
):
    uninstall_integration("loguru")
    request.addfinalizer(logger.remove)

    mytracelight_init(integrations=[LoguruIntegration()])
    envelopes = capture_envelopes()

    logger.debug("this is %s a template %s", "1", "2")
    mytracelight_sdk.flush()

    assert len(envelopes) == 0


def test_mytracelight_log_levels(mytracelight_init, capture_items, uninstall_integration, request):
    uninstall_integration("loguru")
    request.addfinalizer(logger.remove)

    mytracelight_init(
        integrations=[LoguruIntegration(level=LoggingLevels.SUCCESS)],
    )
    items = capture_items("log")

    logger.trace("this is a log")
    logger.debug("this is a log")
    logger.info("this is a log")
    logger.success("this is a log")
    logger.warning("this is a log")
    logger.error("this is a log")
    logger.critical("this is a log")

    mytracelight_sdk.flush()
    logs = [item.payload for item in items]
    assert len(logs) == 4

    assert logs[0]["attributes"]["mytracelight.severity_number"] == 11
    assert logs[0]["attributes"]["mytracelight.severity_text"] == "info"
    assert logs[1]["attributes"]["mytracelight.severity_number"] == 13
    assert logs[1]["attributes"]["mytracelight.severity_text"] == "warn"
    assert logs[2]["attributes"]["mytracelight.severity_number"] == 17
    assert logs[2]["attributes"]["mytracelight.severity_text"] == "error"
    assert logs[3]["attributes"]["mytracelight.severity_number"] == 21
    assert logs[3]["attributes"]["mytracelight.severity_text"] == "fatal"


def test_disable_loguru_logs(
    mytracelight_init, capture_items, uninstall_integration, request
):
    uninstall_integration("loguru")
    request.addfinalizer(logger.remove)

    mytracelight_init(
        integrations=[LoguruIntegration(level=None)],
    )
    items = capture_items("log")

    logger.trace("this is a log")
    logger.debug("this is a log")
    logger.info("this is a log")
    logger.success("this is a log")
    logger.warning("this is a log")
    logger.error("this is a log")
    logger.critical("this is a log")

    mytracelight_sdk.flush()
    logs = [item.payload for item in items]
    assert len(logs) == 0


def test_disable_mytracelight_logs_by_default(
    mytracelight_init, capture_items, uninstall_integration, request
):
    uninstall_integration("loguru")
    request.addfinalizer(logger.remove)

    mytracelight_init()
    items = capture_items("log")

    logger.trace("this is a log")
    logger.debug("this is a log")
    logger.info("this is a log")
    logger.success("this is a log")
    logger.warning("this is a log")
    logger.error("this is a log")
    logger.critical("this is a log")

    mytracelight_sdk.flush()
    logs = [item.payload for item in items]
    assert len(logs) == 0


def test_no_log_infinite_loop(
    mytracelight_init, capture_envelopes, uninstall_integration, request
):
    """
    In debug mode, there should be no infinite loops even when a low log level is set.
    """
    uninstall_integration("loguru")
    request.addfinalizer(logger.remove)

    mytracelight_init(
        integrations=[LoguruIntegration(level=LoggingLevels.DEBUG)],
        debug=True,
    )
    envelopes = capture_envelopes()

    logger.debug("this is %s a template %s", "1", "2")
    mytracelight_sdk.flush()

    assert len(envelopes) == 1


def test_logging_errors(
    mytracelight_init, capture_envelopes, capture_items, uninstall_integration, request
):
    """We're able to log errors without erroring."""
    uninstall_integration("loguru")
    request.addfinalizer(logger.remove)

    mytracelight_init(
        integrations=[
            LoguruIntegration(
                level=LoggingLevels.INFO.value, event_level=LoggingLevels.ERROR.value
            )
        ]
    )
    envelopes = capture_envelopes()
    items = capture_items("log")

    logger.error(Exception("test exc 1"))
    logger.error("error is %s", Exception("test exc 2"))
    mytracelight_sdk.flush()

    error_event_1 = envelopes[0].items[0].payload.json
    assert error_event_1["level"] == "error"
    error_event_2 = envelopes[1].items[0].payload.json
    assert error_event_2["level"] == "error"

    logs = [item.payload for item in items]
    assert logs[0]["attributes"]["mytracelight.severity_text"] == "error"
    assert "code.line.number" in logs[0]["attributes"]

    assert logs[1]["attributes"]["mytracelight.severity_text"] == "error"
    assert "code.line.number" in logs[1]["attributes"]

    assert len(logs) == 2


def test_log_strips_project_root(
    mytracelight_init, capture_items, uninstall_integration, request
):
    uninstall_integration("loguru")
    request.addfinalizer(logger.remove)

    mytracelight_init(
        integrations=[LoguruIntegration()],
        project_root="/custom/test",
    )
    items = capture_items("log")

    class FakeMessage:
        def __init__(self, *args, **kwargs):
            pass

        @property
        def record(self):
            return {
                "elapsed": MagicMock(),
                "exception": None,
                "file": RecordFile(name="app.py", path="/custom/test/blah/path.py"),
                "function": "<module>",
                "level": RecordLevel(name="ERROR", no=20, icon=""),
                "line": 35,
                "message": "some message",
                "module": "app",
                "name": "__main__",
                "process": MagicMock(),
                "thread": MagicMock(),
                "time": MagicMock(),
                "extra": MagicMock(),
            }

        @record.setter
        def record(self, val):
            pass

    with patch("loguru._handler.Message", FakeMessage):
        logger.error("some message")

    mytracelight_sdk.flush()

    logs = [item.payload for item in items]
    assert len(logs) == 1
    attrs = logs[0]["attributes"]
    assert attrs["code.file.path"] == "blah/path.py"


def test_log_keeps_full_path_if_not_in_project_root(
    mytracelight_init, capture_items, uninstall_integration, request
):
    uninstall_integration("loguru")
    request.addfinalizer(logger.remove)

    mytracelight_init(
        integrations=[LoguruIntegration()],
        project_root="/custom/test",
    )
    items = capture_items("log")

    class FakeMessage:
        def __init__(self, *args, **kwargs):
            pass

        @property
        def record(self):
            return {
                "elapsed": MagicMock(),
                "exception": None,
                "file": RecordFile(name="app.py", path="/blah/path.py"),
                "function": "<module>",
                "level": RecordLevel(name="ERROR", no=20, icon=""),
                "line": 35,
                "message": "some message",
                "module": "app",
                "name": "__main__",
                "process": MagicMock(),
                "thread": MagicMock(),
                "time": MagicMock(),
                "extra": MagicMock(),
            }

        @record.setter
        def record(self, val):
            pass

    with patch("loguru._handler.Message", FakeMessage):
        logger.error("some message")

    mytracelight_sdk.flush()

    logs = [item.payload for item in items]
    assert len(logs) == 1
    attrs = logs[0]["attributes"]
    assert attrs["code.file.path"] == "/blah/path.py"


def test_logger_with_all_attributes(
    mytracelight_init, capture_items, uninstall_integration, request
):
    uninstall_integration("loguru")
    request.addfinalizer(logger.remove)

    mytracelight_init(integrations=[LoguruIntegration()])
    items = capture_items("log")

    logger.warning("log #{}", 1)
    mytracelight_sdk.flush()

    logs = [item.payload for item in items]

    assert "span_id" not in logs[0]

    attributes = logs[0]["attributes"]

    assert "process.pid" in attributes
    assert isinstance(attributes["process.pid"], int)
    del attributes["process.pid"]

    assert "mytracelight.release" in attributes
    assert isinstance(attributes["mytracelight.release"], str)
    del attributes["mytracelight.release"]

    assert "server.address" in attributes
    assert isinstance(attributes["server.address"], str)
    del attributes["server.address"]

    assert "thread.id" in attributes
    assert isinstance(attributes["thread.id"], int)
    del attributes["thread.id"]

    assert "code.file.path" in attributes
    assert isinstance(attributes["code.file.path"], str)
    del attributes["code.file.path"]

    assert "code.function.name" in attributes
    assert isinstance(attributes["code.function.name"], str)
    del attributes["code.function.name"]

    assert "code.line.number" in attributes
    assert isinstance(attributes["code.line.number"], int)
    del attributes["code.line.number"]

    assert "process.executable.name" in attributes
    assert isinstance(attributes["process.executable.name"], str)
    del attributes["process.executable.name"]

    assert "thread.name" in attributes
    assert isinstance(attributes["thread.name"], str)
    del attributes["thread.name"]

    assert attributes.pop("mytracelight.sdk.name").startswith("mytracelight.python")

    # Assert on the remaining non-dynamic attributes.
    assert attributes == {
        "logger.name": "tests.integrations.loguru.test_loguru",
        "mytracelight.origin": "auto.log.loguru",
        "mytracelight.environment": "production",
        "process.runtime.name": ANY,
        "process.runtime.version": ANY,
        "mytracelight.sdk.version": VERSION,
        "mytracelight.severity_number": 13,
        "mytracelight.severity_text": "warn",
    }


def test_logger_capture_parameters_from_args(
    mytracelight_init, capture_items, uninstall_integration, request
):
    # This is currently not supported as regular args don't get added to extra
    # (which we use for populating parameters). Adding this test to make that
    # explicit and so that it's easy to change later.
    uninstall_integration("loguru")
    request.addfinalizer(logger.remove)

    mytracelight_init(integrations=[LoguruIntegration()])
    items = capture_items("log")

    logger.warning("Task ID: {}", 123)

    mytracelight_sdk.flush()

    logs = [item.payload for item in items]

    attributes = logs[0]["attributes"]
    assert "mytracelight.message.parameter.0" not in attributes


def test_logger_capture_parameters_from_kwargs(
    mytracelight_init, capture_items, uninstall_integration, request
):
    uninstall_integration("loguru")
    request.addfinalizer(logger.remove)

    mytracelight_init(integrations=[LoguruIntegration()])
    items = capture_items("log")

    logger.warning("Task ID: {task_id}", task_id=123)

    mytracelight_sdk.flush()

    logs = [item.payload for item in items]

    attributes = logs[0]["attributes"]
    assert attributes["mytracelight.message.parameter.task_id"] == 123


def test_logger_capture_parameters_from_contextualize(
    mytracelight_init, capture_items, uninstall_integration, request
):
    uninstall_integration("loguru")
    request.addfinalizer(logger.remove)

    mytracelight_init(integrations=[LoguruIntegration()])
    items = capture_items("log")

    with logger.contextualize(task_id=123):
        logger.warning("Log")

    mytracelight_sdk.flush()

    logs = [item.payload for item in items]

    attributes = logs[0]["attributes"]
    assert attributes["mytracelight.message.parameter.task_id"] == 123


def test_logger_capture_parameters_from_bind(
    mytracelight_init, capture_items, uninstall_integration, request
):
    uninstall_integration("loguru")
    request.addfinalizer(logger.remove)

    mytracelight_init(integrations=[LoguruIntegration()])
    items = capture_items("log")

    logger.bind(task_id=123).warning("Log")
    mytracelight_sdk.flush()

    logs = [item.payload for item in items]

    attributes = logs[0]["attributes"]
    assert attributes["mytracelight.message.parameter.task_id"] == 123


def test_logger_capture_parameters_from_patch(
    mytracelight_init, capture_items, uninstall_integration, request
):
    uninstall_integration("loguru")
    request.addfinalizer(logger.remove)

    mytracelight_init(integrations=[LoguruIntegration()])
    items = capture_items("log")

    logger.patch(lambda record: record["extra"].update(task_id=123)).warning("Log")
    mytracelight_sdk.flush()

    logs = [item.payload for item in items]

    attributes = logs[0]["attributes"]
    assert attributes["mytracelight.message.parameter.task_id"] == 123


def test_no_parameters_no_template(
    mytracelight_init, capture_items, uninstall_integration, request
):
    uninstall_integration("loguru")
    request.addfinalizer(logger.remove)

    mytracelight_init(integrations=[LoguruIntegration()])
    items = capture_items("log")

    logger.warning("Logging a hardcoded warning")
    mytracelight_sdk.flush()

    logs = [item.payload for item in items]

    attributes = logs[0]["attributes"]
    assert "mytracelight.message.template" not in attributes
