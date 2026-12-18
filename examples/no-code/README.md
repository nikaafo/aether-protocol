# No-code / low-code recipes — connect Aether without an SDK

Aether is one layer: **decision before execution + offline-verifiable receipt**. It does not need
an SDK — any builder that can send an HTTP request, or wrap a tool call, can use the same policy,
the same journal and the same receipt. Initiator can be an AI agent, a no-code automation or an
approved human.

## What you call

1. `POST /v1/actions` — declare the intent (action, target, amount, effect class, idempotency key,
   basis). Response: `{ id, verdict: "allow" | "deny" | "escalate", rule, policyVersion }`.
2. If `verdict == "allow"` → `POST /v1/actions/{id}/execute` (executes exactly once; a retry with the
   same idempotency key is a duplicate and returns `409` with `originalActionId`).
3. If `verdict == "escalate"` → wait for a human decision in the cabinet (`/dashboard`, queue
   "needs you now"); then execute or stop.
4. If `verdict == "deny"` → stop the automation; the decision is recorded with the rule that denied.

Headers: `Authorization: Bearer <api key>`; `Content-Type: application/json`.
Base URL: `http://<your-control>:8081` (or `/control` behind the cabinet).

## Zapier

- Use **Webhooks by Zapier → Custom Request** (or the built-in HTTP step) as the **first step
  before** the action that changes money / a person / a record.
- Step A: `POST /v1/actions` with the body below; Step B: **Filter** — continue only when
  `verdict` equals `allow`; Step C: `POST /v1/actions/{{id}}/execute`; Step D: the real action.
- Branch `escalate` → send a Slack/email notification; the human approves in the cabinet.
- No custom app required. A native Zapier app listing is a distribution step for later, not a
  prerequisite.

```json
{
  "agent": "zapier-refunds",
  "workflow": "Refunds & credits",
  "action": "issue_credit",
  "target": "order-778",
  "amountCents": 42000,
  "effect": "irreversible",
  "basis": ["ticket:TCK-4412", "zap:8241"],
  "idempotencyKey": "idem-order-778"
}
```

## Make (Integromat)

- **HTTP → Make a request** (POST JSON) → **Router** on `verdict`:
  - `allow` → HTTP `POST /v1/actions/{id}/execute` → your module (Stripe, CRM, etc.);
  - `escalate` → Slack / email; approval happens in the cabinet;
  - `deny` → stop (`Break` / `Ignore`).
- Use the `idempotencyKey` = the automation run id + target; a Make retry then replays the same
  decision instead of acting twice.

## n8n

- **HTTP Request** node (POST JSON) → **IF** `{{ $json.verdict === "allow" }}` → **HTTP Request**
  to `/v1/actions/{{ $json.id }}/execute` → your action node (Stripe, Postgres, CRM…).
- `escalate` branch → Slack + wait; `deny` branch → **Stop and Error**.
- Alternative: set `connectorUrl` in the policy and let Aether call your webhook after `allow`
  (deny / duplicate / shadow never call it; see `docs/CONNECTOR.md`,
  `examples/stripe-connector/`).

## MCP tools (AI steps and assistants)

- `examples/mcp-guard` implements a COAZ-MCP enforcement point: one `tools/call` in → one policy
  decision out, fail-closed. Use it in an MCP gateway or server; it does not own the transport.

## Gateways and custom PEPs

- `POST /access/v1/evaluation` answers AuthZEN 1.0: `subject × action × resource × context →
  {decision}`. Any PEP that already speaks AuthZEN can ask Aether without adopting another API.

## Safe adoption: shadow first

- Create a policy in `enforce` mode only after a `shadow` period: during shadow Aether records and
  evaluates, blocks nothing (`would deny` is written to the rule result). Then switch one rule to
  `enforce`, replay history if you have it, and keep false positives under 3 %.

## Not in scope

- No-code builders and AI site builders are not replaced by Aether — Aether is the step/gateway in
  front of the action. Sites/forms that never change money, people or records are not a use case.
