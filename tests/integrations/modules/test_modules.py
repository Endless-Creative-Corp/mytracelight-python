import mytracelight_sdk
from mytracelight_sdk.integrations.modules import ModulesIntegration


def test_basic(mytracelight_init, capture_events):
    mytracelight_init(integrations=[ModulesIntegration()])
    events = capture_events()

    mytracelight_sdk.capture_exception(ValueError())

    (event,) = events
    assert "mytracelight-sdk" in event["modules"]
    assert "pytest" in event["modules"]
