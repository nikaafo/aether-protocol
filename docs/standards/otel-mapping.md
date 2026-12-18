# OpenTelemetry Mapping — traces for operators, receipts for auditors

> Status: working convention · 2026-11 · not a registered OpenTelemetry semantic convention
> Scope: the `aether.*` attributes a policy enforcement point sets on the span that wraps one
> governed action.

## 1. Why this exists, and what a trace is not

An operator debugging "why did this tool call get blocked?" already has a trace. Without these
attributes the trace ends at an HTTP 200 and the reason lives in a ledger nobody has open. With
them, the span answers the question in place: the verdict, the rule that produced it, the policy
version, and the digest that points at the receipt.

That is the whole value. A span is **not** evidence:

| | Trace | Receipt |
|---|---|---|
| Sampled | yes, usually | never |
| Mutable / vendor-held | yes | hash + signature |
| Canonical form | no | yes (`spec/action-receipt-v1.0.md`) |
| Accepted by an auditor | no | yes, offline |
| Answers "why" | yes, immediately | yes, after reading |

We publish one direction of the link: given a span, `aether.receipt.digest` finds the receipt.
Given a receipt, you cannot find the span — we do not write trace ids into evidence, because
evidence must not depend on an observability vendor's retention window.

## 2. Attributes

| Attribute | Type | Source | Example |
|---|---|---|---|
| `aether.allowed` | bool | `decision` | `true` |
| `aether.verdict` | string enum | `context.aether.verdict` | `allow` / `deny` / `escalate` |
| `aether.rule` | string | `context.aether.rule` | `amount $2500.00 exceeds hard cap $2000.00` |
| `aether.policy.id` | string | `context.aether.policy.id` | `refunds-limit-v3` |
| `aether.policy.version` | string | `context.aether.policy.version` | `v3` |
| `aether.action.id` | string | `context.aether.action_id` | `act-1101` |
| `aether.recorded` | bool | `action_id` present | `true` |
| `aether.decision.latency_ms` | int | `context.aether.latency_ms` | `2` |
| `aether.receipt.digest` | string | `receipt.proof.hash`, lowercase, no `0x` | `9f2c…` (64 hex) |
| `aether.receipt.spec` | string | `receipt.spec` | `aether-action-receipt/0.1` |
| `aether.org` | string | PEP configuration | `org_acme` |
| `aether.workflow` | string | PEP configuration / decision context | `Refunds & credits` |

The first eight come from the AuthZEN decision body that `aether-control` returns; a PEP does not
parse receipts to get them. The digest and spec are added after the action executed and the receipt
was issued.

`aether.verdict = escalate` is not an error: the boolean was `false` and a human has to decide. The
span should be marked as an escalation (an event, or an attribute of your choosing), never as a
failure of the PDP.

## 3. Span shape

```
span  tools/call issue_credit            (the PEP's own span, e.g. gen_ai.tool.name)
└── span aether.action                  attrs: allowed, verdict, rule, policy.*, action.id, recorded
        after execution:                attrs: receipt.digest, receipt.spec
```

One `aether.action` span per governed action, child of the span that represents the tool call.
Do not create a parallel trace hierarchy: these attributes belong on the span the operator already
looks at, and a second tree splits the story in two.

## 4. Rules

1. **Primitives only.** OpenTelemetry attributes cannot be nested maps; flatten the policy into
   `aether.policy.id` and `aether.policy.version` instead of shipping an object.
2. **`aether.action.id` is high cardinality.** It belongs on spans, never on metric labels — it
   will melt a Prometheus instance.
3. **No arguments, no `basis`.** Ticket ids and customer identifiers are PII-adjacent; a trace
   backend is not the place for them. `aether.rule` is engine-generated text and may contain
   amounts (`$2500.00`), which are business data, not personal data.
4. **Sampling does not make evidence.** A 1% trace sample is a debugging aid. The receipt is issued
   for every recorded action and is never sampled.
5. **Additive only.** Adding an attribute is backward compatible; renaming one breaks dashboards
   and must be called out in the changelog.
6. **Fail-open instrumentation.** Telemetry must never block or deny an action: if the exporter is
   down, the decision stands. The receipt is written by the control plane, not by the tracer.

## 5. Emit it

```python
from aether_sdk.otel import span_attributes

decision = guard.check(message, token, tools)          # examples/mcp-guard
span.set_attributes(span_attributes(decision.to_json(), org="org_acme"))

receipt = get(f"/v1/actions/{decision.action_id}/receipt")
span.set_attributes(span_attributes(decision.to_json(), receipt, org="org_acme"))
```

`aether_sdk.otel.span_attributes` returns only the attributes that exist, so an evaluation that did
not record an action gets `aether.recorded = false` and no invented `aether.action.id`.

## 6. Verify it

The digest attribute must equal the receipt's `proof.hash`, and the receipt must verify on its own:

```bash
PYTHONPATH=sdk/python python3 -m aether_sdk.receipt verify receipt.json
PYTHONPATH=sdk/python python3 sdk/python/tests/test_otel.py
```

If the verifier fails, the digest on the span is a random hex string — fix the receipt first, then
the trace. A trace that disagrees with the evidence is worse than no trace.

## 7. Relationship to OpenTelemetry GenAI

When the span already carries `gen_ai.*` attributes (tool name, model, token counts), add `aether.*`
to that same span rather than creating a new one. We do not define, and will not register, any
`gen_ai.*` name: that namespace belongs to the OpenTelemetry GenAI semantic conventions. If the
GenAI SIG ever defines action-governance attributes, we adopt theirs and deprecate ours — the same
"glue, not a new standard" rule as everywhere else ([position paper](glue-not-a-standard.md)).

## 8. Adoption status

Internal convention, nothing registered, no vendor dependency. It is documented because our own
guard and adapter use it, and because a buyer asking "will this show up in Datadog?" deserves a
straight answer: yes, as twelve span attributes and one digest, not as a proprietary agent.

Related: [glue, not a new standard](glue-not-a-standard.md) ·
[action receipt](../../spec/action-receipt-v1.0.md) ·
[MCP guard](../../examples/mcp-guard/README.md) ·
scope and metrics

