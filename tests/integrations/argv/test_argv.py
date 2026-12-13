import sys

from mytracelight_sdk import capture_message
from mytracelight_sdk.integrations.argv import ArgvIntegration


def test_basic(mytracelight_init, capture_events, monkeypatch):
    mytracelight_init(integrations=[ArgvIntegration()])

    argv = ["foo", "bar", "baz"]
    monkeypatch.setattr(sys, "argv", argv)

    events = capture_events()
    capture_message("hi")
    (event,) = events
    assert event["extra"]["sys.argv"] == argv
