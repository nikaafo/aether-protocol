"""OpenTelemetry attribute names for governed actions — a convention, not a spec.

The trace answers "why was this tool call allowed?" for an operator. It is **not**
evidence: spans are sampled, mutable, and stored by an observability vendor. The
action receipt (`aether-action-receipt/0.1`) is the evidence, and only it is
canonical. This module exists so two services spell the attributes the same way.

    from aether_sdk.otel import span_attributes

    decision = post("/access/v1/evaluation", request)   # the AuthZEN body
    span.set_attributes(span_attributes(decision, org="org_acme"))

    receipt = get(f"/v1/actions/{decision['context']['aether']['action_id']}/receipt")
    span.set_attribute("aether.receipt.digest", receipt["proof"]["hash"])

Inputs are the objects a PEP already holds: the AuthZEN decision body returned by
`aether-control` and, after execution, the receipt. Values are primitives only —
OpenTelemetry attributes cannot be nested maps, and a nested policy object would
also be unqueryable.

Note the direction of the link: from a trace you can find the receipt by digest;
from a receipt you cannot find the trace, because we do not write trace ids into
evidence. That asymmetry is deliberate: evidence must not depend on an
observability vendor's retention.
"""

from __future__ import annotations

from typing import Any, Mapping

#: The action the receipt will describe. High cardinality: span attribute only.
ACTION_ID = "aether.action.id"
#: `allow` | `deny` | `escalate` | `pass_through` as reported by the PDP.
VERDICT = "aether.verdict"
#: The rule text that produced the verdict (the same string the receipt carries).
RULE = "aether.rule"
POLICY_ID = "aether.policy.id"
POLICY_VERSION = "aether.policy.version"
#: Whether the caller asked the PDP to record the action.
RECORDED = "aether.recorded"
#: SHA-256 of the canonical receipt, lowercase hex (receipt `proof.hash`).
RECEIPT_DIGEST = "aether.receipt.digest"
RECEIPT_SPEC = "aether.receipt.spec"
#: The boolean the PEP enforced.
ALLOWED = "aether.allowed"
#: Decision latency measured by the engine, milliseconds.
DECISION_LATENCY_MS = "aether.decision.latency_ms"
ORG = "aether.org"
WORKFLOW = "aether.workflow"

ATTRIBUTE_NAMES = (
    ACTION_ID,
    VERDICT,
    RULE,
    POLICY_ID,
    POLICY_VERSION,
    RECORDED,
    RECEIPT_DIGEST,
    RECEIPT_SPEC,
    ALLOWED,
    DECISION_LATENCY_MS,
    ORG,
    WORKFLOW,
)


def _digest(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    digest = value[2:] if value[:2].lower() == "0x" else value
    return digest.lower() or None


def span_attributes(
    decision: Mapping,
    receipt: Mapping | None = None,
    *,
    org: str | None = None,
    workflow: str | None = None,
) -> dict[str, Any]:
    """Map an AuthZEN decision body (and optionally a receipt) to span attributes.

    Only fields that are present are returned, so an evaluation that did not
    record an action does not get an invented `aether.action.id`.
    """
    if not isinstance(decision, Mapping):
        raise TypeError("decision must be a mapping (the AuthZEN decision body)")

    attributes: dict[str, Any] = {}

    allowed = decision.get("decision")
    if isinstance(allowed, bool):
        attributes[ALLOWED] = allowed

    context = decision.get("context")
    aether = context.get("aether") if isinstance(context, Mapping) else None
    if isinstance(aether, Mapping):
        verdict = aether.get("verdict")
        if isinstance(verdict, str) and verdict:
            attributes[VERDICT] = verdict
        rule = aether.get("rule")
        if isinstance(rule, str) and rule:
            attributes[RULE] = rule
        policy = aether.get("policy")
        if isinstance(policy, Mapping):
            if isinstance(policy.get("id"), str):
                attributes[POLICY_ID] = policy["id"]
            if isinstance(policy.get("version"), str):
                attributes[POLICY_VERSION] = policy["version"]
        latency = aether.get("latency_ms")
        if isinstance(latency, int) and not isinstance(latency, bool):
            attributes[DECISION_LATENCY_MS] = latency

        action_id = aether.get("action_id")
        if isinstance(action_id, str) and action_id:
            attributes[ACTION_ID] = action_id
            attributes[RECORDED] = True
        else:
            attributes[RECORDED] = False

    if receipt is not None:
        if not isinstance(receipt, Mapping):
            raise TypeError("receipt must be a mapping (an action receipt)")
        proof = receipt.get("proof")
        digest = _digest(proof.get("hash")) if isinstance(proof, Mapping) else None
        if digest:
            attributes[RECEIPT_DIGEST] = digest
        spec = receipt.get("spec")
        if isinstance(spec, str) and spec:
            attributes[RECEIPT_SPEC] = spec

    if isinstance(org, str) and org:
        attributes[ORG] = org
    if isinstance(workflow, str) and workflow:
        attributes[WORKFLOW] = workflow

    return attributes
