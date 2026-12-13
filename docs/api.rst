=============
Top Level API
=============

This is the user facing API of the SDK. It's exposed as ``mytracelight_sdk``.
With this API you can implement a custom performance monitoring or error reporting solution.

Initializing the SDK
====================

.. autoclass:: mytracelight_sdk.client.ClientConstructor
   :members:
   :undoc-members:
   :special-members: __init__
   :noindex:

Capturing Data
==============

.. autofunction:: mytracelight_sdk.api.capture_event
.. autofunction:: mytracelight_sdk.api.capture_exception
.. autofunction:: mytracelight_sdk.api.capture_message


Enriching Events
================

.. autofunction:: mytracelight_sdk.api.add_attachment
.. autofunction:: mytracelight_sdk.api.add_breadcrumb
.. autofunction:: mytracelight_sdk.api.set_context
.. autofunction:: mytracelight_sdk.api.set_extra
.. autofunction:: mytracelight_sdk.api.set_level
.. autofunction:: mytracelight_sdk.api.set_tag
.. autofunction:: mytracelight_sdk.api.set_user


Performance Monitoring
======================

.. autofunction:: mytracelight_sdk.api.trace
.. autofunction:: mytracelight_sdk.api.continue_trace
.. autofunction:: mytracelight_sdk.api.new_trace
.. autofunction:: mytracelight_sdk.api.get_current_span
.. autofunction:: mytracelight_sdk.api.start_span


Distributed Tracing
===================

.. autofunction:: mytracelight_sdk.api.get_baggage
.. autofunction:: mytracelight_sdk.api.get_traceparent


Client Management
=================

.. autofunction:: mytracelight_sdk.api.is_initialized
.. autofunction:: mytracelight_sdk.api.get_client


Managing Scope (advanced)
=========================

.. autofunction:: mytracelight_sdk.api.new_scope
