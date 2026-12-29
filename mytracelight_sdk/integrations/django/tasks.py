from functools import wraps

import mytracelight_sdk
from mytracelight_sdk.consts import OP
from mytracelight_sdk.utils import qualname_from_function

try:
    # django.tasks were added in Django 6.0
    from django.tasks.base import Task
except ImportError:
    Task = None

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any


def patch_tasks() -> None:
    if Task is None:
        return

    old_task_enqueue = Task.enqueue

    @wraps(old_task_enqueue)
    def _mytracelight_enqueue(self: "Any", *args: "Any", **kwargs: "Any") -> "Any":
        from mytracelight_sdk.integrations.django import DjangoIntegration  # noqa: PLC0415

        integration = mytracelight_sdk.get_client().get_integration(DjangoIntegration)
        if integration is None:
            return old_task_enqueue(self, *args, **kwargs)

        name = qualname_from_function(self.func) or "<unknown Django task>"

        if mytracelight_sdk.get_current_span() is None:
            return old_task_enqueue(self, *args, **kwargs)

        with mytracelight_sdk.start_span(
            name=name,
            attributes={
                "mytracelight.op": OP.QUEUE_PUBLISH,
                "mytracelight.origin": DjangoIntegration.origin,
            },
        ):
            return old_task_enqueue(self, *args, **kwargs)

    Task.enqueue = _mytracelight_enqueue
