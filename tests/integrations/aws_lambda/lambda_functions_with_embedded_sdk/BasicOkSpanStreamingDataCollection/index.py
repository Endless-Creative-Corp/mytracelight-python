import os

import mytracelight_sdk
from mytracelight_sdk.integrations.aws_lambda import AwsLambdaIntegration

# the alias is only in the name to get a qualified invoked ARN.
os.environ["AWS_LAMBDA_FUNCTION_NAME"] = os.environ["AWS_LAMBDA_FUNCTION_NAME"].split(
    ":"
)[0]

mytracelight_sdk.init(
    dsn=os.environ.get("MYTRACELIGHT_DSN"),
    traces_sample_rate=1.0,
    integrations=[AwsLambdaIntegration()],
    data_collection={
        "url_query_params": {
            "mode": "denylist",
            "terms": ["tracking"],
        }
    },
)


def handler(event, context):
    return {"event": event}
