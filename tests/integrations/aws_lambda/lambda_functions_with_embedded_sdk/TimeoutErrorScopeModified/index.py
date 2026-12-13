import os
import time

import mytracelight_sdk
from mytracelight_sdk.integrations.aws_lambda import AwsLambdaIntegration

mytracelight_sdk.init(
    dsn=os.environ.get("MYTRACELIGHT_DSN"),
    traces_sample_rate=1.0,
    integrations=[AwsLambdaIntegration(timeout_warning=True)],
)


def handler(event, context):
    mytracelight_sdk.set_tag("custom_tag", "custom_value")
    time.sleep(15)
    return {
        "event": event,
    }
