from typing import TYPE_CHECKING

import mytracelight_sdk
from mytracelight_sdk.integrations import Integration
from mytracelight_sdk.scope import add_global_event_processor
from mytracelight_sdk.utils import _get_installed_modules

if TYPE_CHECKING:
    from typing import Any

    from mytracelight_sdk._types import Event


class ModulesIntegration(Integration):
    identifier = "modules"

    @staticmethod
    def setup_once() -> None:
        @add_global_event_processor
        def processor(event: "Event", hint: "Any") -> "Event":
            if event.get("type") == "transaction":
                return event

            if mytracelight_sdk.get_client().get_integration(ModulesIntegration) is None:
                return event

            event["modules"] = _get_installed_modules()
            return event
