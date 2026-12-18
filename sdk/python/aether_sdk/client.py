"""Aether action client — the five-minute install.

Two calls: `declare()` states the intent with an idempotency key, the API answers with a verdict
(allow / deny / escalate / duplicate), and `execute()` runs the action once. Only executed actions
are billable; a blocked, escalated or duplicated action never is.

Standard library only — no dependencies.

    from aether_sdk.client import AetherClient
    client = AetherClient("http://127.0.0.1:8799", key)
    action = client.declare("issue_credit", "cust_42", amount_cents=12000,
                            idempotency_key="order-8812")
    if action["status"] == "executed":          # allow: already ran, receipt is signed
        receipt = client.receipt(action["id"])
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
import uuid
from typing import Any, Dict, Optional


class AetherError(Exception):
    """Any non-2xx answer that is not a duplicate."""

    def __init__(self, message: str, code: Optional[str] = None, status: Optional[int] = None):
        super().__init__(message)
        self.code = code
        self.status = status


class QuotaExceeded(AetherError):
    """402 — the plan's monthly allowance of executed actions is used up."""


class DuplicateAction(AetherError):
    """409 — the idempotency key was already used; `action` carries the original record."""

    def __init__(self, message: str, action: Dict[str, Any]):
        super().__init__(message, code="duplicate", status=409)
        self.action = action

    @property
    def original_action_id(self) -> Optional[str]:
        return self.action.get("original_action_id")


class AetherClient:
    def __init__(self, api: str, key: str, timeout: float = 15.0, agent: str = "agent"):
        self.api = api.rstrip("/")
        self.key = key
        self.timeout = timeout
        self.agent = agent

    # -- transport -----------------------------------------------------------------
    def _call(self, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            self.api + path,
            data=data,
            method=method,
            headers={
                "authorization": "Bearer " + self.key,
                "content-type": "application/json",
                "accept": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as res:
                raw = res.read().decode() or "{}"
                return json.loads(raw)
        except urllib.error.HTTPError as e:
            raw = e.read().decode()
            payload: Dict[str, Any] = json.loads(raw) if raw else {}
            err = payload.get("error") or {}
            message = err.get("message") or str(payload) or f"HTTP {e.code}"
            if e.code == 402:
                raise QuotaExceeded(message, err.get("code"), 402) from None
            if e.code == 409:
                # A duplicate answers with the action itself, not with an error envelope.
                raise DuplicateAction(message if err else "duplicate idempotency key", payload) from None
            raise AetherError(message, err.get("code"), e.code) from None
        except urllib.error.URLError as e:
            raise AetherError(f"network: {e.reason}") from None

    # -- the two calls -------------------------------------------------------------
    def declare(
        self,
        action: str,
        target: str,
        amount_cents: int = 0,
        effect: str = "",
        idempotency_key: Optional[str] = None,
        agent: Optional[str] = None,
    ) -> Dict[str, Any]:
        """State the intent. Returns the action with `verdict` and `status`."""
        key = idempotency_key or f"{action}-{uuid.uuid4().hex}"
        return self._call(
            "POST",
            "/v1/actions",
            {
                "agent": agent or self.agent,
                "action": action,
                "target": target,
                "amount_cents": amount_cents,
                "effect": effect,
                "idempotency_key": key,
            },
        )

    def execute(self, action_id: str) -> Dict[str, Any]:
        """Run an escalated action (status `pending`). A no-op for an already executed one."""
        return self._call("POST", f"/v1/actions/{action_id}/execute")

    # -- evidence ------------------------------------------------------------------
    def get(self, action_id: str) -> Dict[str, Any]:
        return self._call("GET", f"/v1/actions/{action_id}")

    def receipt(self, action_id: str) -> Dict[str, Any]:
        """The signed receipt of an executed action."""
        return self._call("GET", f"/v1/actions/{action_id}/receipt")

    def verify(self, document: Dict[str, Any]) -> Dict[str, Any]:
        """Re-check a receipt offline-style: no key needed, the server only recomputes hashes."""
        return self._call("POST", "/v1/documents/verify", document)
