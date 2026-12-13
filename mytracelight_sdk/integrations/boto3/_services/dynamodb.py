from typing import TYPE_CHECKING

from mytracelight_sdk.integrations.boto3._services.base import _ServiceExtension
from mytracelight_sdk.integrations.boto3._utils import _get_aws_arn_attributes
from mytracelight_sdk.utils import capture_internal_exceptions

if TYPE_CHECKING:
    from typing import Any

    from mytracelight_sdk._types import Attributes
    from mytracelight_sdk.integrations.boto3._context import AwsCallContext
    from mytracelight_sdk.traces import Span


class _DynamoDBExtension(_ServiceExtension):
    def get_request_attributes(self, ctx: "AwsCallContext") -> "Attributes":
        attributes: "Attributes" = {}
        with capture_internal_exceptions():
            attributes.update(
                _get_aws_arn_attributes(
                    (
                        ctx.params.get("ResourceArn"),
                        ctx.params.get("TableArn"),
                        ctx.params.get("TableName"),
                    ),
                    ("dynamodb",),
                )
            )
        return attributes

    def on_success_response(
        self, ctx: "AwsCallContext", response: "Any", span: "Span"
    ) -> None:
        span.end()
