"""Public host-application adapter API."""

from contextlatch_core.integration import SessionContextGate, observe_request

__all__ = ["SessionContextGate", "observe_request"]
