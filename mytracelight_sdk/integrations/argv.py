import sys
from typing import TYPE_CHECKING

import mytracelight_sdk
from mytracelight_sdk.integrations import Integration
from mytracelight_sdk.scope import add_global_event_processor

if TYPE_CHECKING:
    from typing import Optional

    from mytracelight_sdk._types import Event, Hint


class ArgvIntegration(Integration):
    identifier = "argv"

    @staticmethod
    def setup_once() -> None:
        @add_global_event_processor
        def processor(event: "Event", hint: "Optional[Hint]") -> "Optional[Event]":
            if mytracelight_sdk.get_client().get_integration(ArgvIntegration) is not None:
                extra = event.setdefault("extra", {})
                # If some event processor decided to set extra to e.g. an
                # `int`, don't crash. Not here.
                if isinstance(extra, dict):
                    extra["sys.argv"] = sys.argv

            return event
