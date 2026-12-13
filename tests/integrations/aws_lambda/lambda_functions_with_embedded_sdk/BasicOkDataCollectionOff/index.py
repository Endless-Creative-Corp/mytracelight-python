import os

import mytracelight_sdk
from mytracelight_sdk.integrations.aws_lambda import AwsLambdaIntegration

mytracelight_sdk.init(
    dsn=os.environ.get("MYTRACELIGHT_DSN"),
    traces_sample_rate=1.0,
    integrations=[AwsLambdaIntegration()],
    data_collection={
        "http_headers": {
            "request": {"mode": "off"},
        }
    },
)


def handler(event, context):
    return {"event": event}
