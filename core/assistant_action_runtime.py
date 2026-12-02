"""Protocol-neutral request/response boundary for assistant action brokers."""
from __future__ import annotations

import json
import re
import secrets
from collections.abc import Mapping

from .assistant_actions import (
    ActionDenied, ActionUnavailable, AssistantActionBroker, AssistantActionError,
)


_CORRELATION = re.compile(r"[0-9a-f]{32}\Z")
_OPERATION = re.compile(r"[0-9a-f]{32}\Z")
_REQUEST_FIELDS = frozenset({
    "parameters", "resource_id", "idempotency_key",
})


class AssistantActionRuntime:
    """Normalize catalog, invocation and approval-resume calls for any protocol.

    This class deliberately knows nothing about Flask, MCP, a model vendor, or
    plugin business logic. It forwards validated envelope data to the Core
    broker and leaves every authorization decision there.
    """

    def __init__(self, broker: AssistantActionBroker, *, clock=None):
        if not isinstance(broker, AssistantActionBroker):
            raise TypeError("assistant_action_broker_required")
        self.broker = broker
        self.clock = clock

    @staticmethod
    def _correlation():
        return secrets.token_hex(16)

    def list_actions(self) -> dict:
        correlation_id = self._correlation()
        try:
            actions = self.broker.discover(correlation_id=correlation_id)
            return {"status": "ok", "correlation_id": correlation_id,
                    "actions": [dict(item) for item in actions]}
        except ActionDenied:
            return self._failure("denied", "authorization_denied", correlation_id)
        except Exception:
            return self._failure("unavailable", "catalog_unavailable", correlation_id)

    def call_action(self, action_id: str, request: Mapping) -> dict:
        correlation_id = self._correlation()
        if not isinstance(request, Mapping) or set(request) - _REQUEST_FIELDS:
            return self._failure("invalid_request", "request_shape_invalid", correlation_id)
        try:
            parameters = request.get("parameters", {})
            if not isinstance(parameters, Mapping):
                return self._failure("invalid_request", "parameters_invalid", correlation_id)
            action = next((row for row in self.broker.discover(
                correlation_id=correlation_id) if row.get("id") == action_id), None)
            if action is None:
                return self._failure("denied", "action_unavailable", correlation_id)
            args = {
                "resource_id": request.get("resource_id"),
                "idempotency_key": request.get("idempotency_key"),
                "correlation_id": correlation_id,
            }
            if action.get("confirmation_required") is True:
                ticket = self.broker.request_confirmation(
                    action_id, parameters, **args)
                if ticket.replayed:
                    return {"status": "completed", "correlation_id": correlation_id,
                            "replayed": True,
                            "result_digest": ticket.result_digest}
                return {"status": "awaiting_confirmation",
                        "correlation_id": correlation_id,
                        "operation_id": ticket.operation_id,
                        "expires_at": ticket.expires_at}
            result = self.broker.invoke(action_id, parameters, **args)
            if isinstance(result, Mapping) and result.get("replayed") is True:
                return {"status": "completed", "correlation_id": correlation_id,
                        "replayed": True,
                        "result_digest": result.get("result_digest")}
            # Validate that the result can cross JSON-RPC/HTTP boundaries. The
            # plugin's result schema is checked by the broker before this point.
            json.dumps(result, ensure_ascii=False, sort_keys=True, allow_nan=False)
            return {"status": "completed", "correlation_id": correlation_id,
                    "result": result}
        except ActionDenied:
            return self._failure("denied", "authorization_denied", correlation_id)
        except ActionUnavailable:
            return self._failure("unavailable", "action_unavailable", correlation_id)
        except AssistantActionError:
            return self._failure("rejected", "action_request_rejected", correlation_id)
        except (TypeError, ValueError):
            return self._failure("invalid_request", "action_request_invalid", correlation_id)
        except Exception:
            return self._failure("failed", "action_execution_failed", correlation_id)

    def execute_approved(self, operation_id: str) -> dict:
        correlation_id = self._correlation()
        if not isinstance(operation_id, str) or _OPERATION.fullmatch(operation_id) is None:
            return self._failure("invalid_request", "operation_reference_invalid", correlation_id)
        try:
            result = self.broker.execute_approved(operation_id)
            json.dumps(result, ensure_ascii=False, sort_keys=True, allow_nan=False)
            return {"status": "completed", "correlation_id": correlation_id,
                    "result": result}
        except ActionDenied:
            return self._failure("denied", "authorization_denied", correlation_id)
        except ActionUnavailable:
            return self._failure("unavailable", "action_unavailable", correlation_id)
        except AssistantActionError:
            return self._failure("rejected", "approved_operation_rejected", correlation_id)
        except Exception:
            return self._failure("failed", "action_execution_failed", correlation_id)

    @staticmethod
    def _failure(status: str, reason_code: str, correlation_id: str) -> dict:
        return {"status": status, "reason_code": reason_code,
                "correlation_id": correlation_id}
