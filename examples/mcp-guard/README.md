# MCP guard — a COAZ-MCP enforcement point for Aether's AuthZEN PDP

One `tools/call` in, one policy decision out. This is the PEP half of
[COAZ-MCP Draft 1](https://openid.github.io/authzen/authzen-coaz-mcp-binding-1_0.html)
(OpenID AuthZEN Working Group, 2026-02-13), pointed at `aether-control`'s
[AuthZEN 1.0 adapter](../../aether-control/src/authzen.rs).

No MCP transport lives here: the guard consumes one decoded JSON-RPC message and returns one
decision, so it drops into a gateway or an MCP server without owning the socket.

```
mcp_guard.py            mapping + PEP + CLI (standard library only)
test_mcp_guard.py       25 unit tests, no network
fixtures/token.json     decoded access-token claims (sub = the human, client_id = the agent)
fixtures/tools.json     tools/list result; issue_credit declares a mapping, get_weather does not
fixtures/tools_call_*.json  three JSON-RPC messages: in-policy, over-cap, default mapping
```

## 1. What the spec says, and what this guard does with it

The default mapping for `tools/call` (§7.1) is fixed — the guard invents nothing:

```json
{ "evaluation": {
    "subject": { "type": "identity", "id": "$token.sub" },
    "context": { "agent": "$token.?client_id" },
    "action":   { "name": "tools/call" },
    "resource": { "type": "tool", "id": "$params.name" } } }
```

A tool that needs parameters in the decision declares `x-authzen-mapping` inside its
`inputSchema` (§6). The fixture does exactly that, mapping the tool arguments onto the fields the
Aether adapter reads:

```json
"x-authzen-mapping": { "evaluation": {
  "subject": { "type": "identity", "id": "$token.sub" },
  "context": { "agent": "$token.?client_id",
               "aether": { "workflow": "Refunds & credits", "record": true } },
  "action": { "name": "issue_credit",
              "properties": { "amount_cents": "$params.arguments.amount_cents",
                              "effect": "irreversible",
                              "idempotency_key": "$params.arguments.idempotency_key",
                              "basis": "$params.arguments.basis" } },
  "resource": { "type": "order", "id": "$params.arguments.order_id" } } }
```

Two identities, two fields: `subject.id` is the **human** on whose behalf the agent acts,
`context.agent` is the **agent**. Aether's actor is the agent, so the adapter prefers
`context.agent`; the guard additionally records `subject:<sub>` in `basis` when the action is
recorded, because Aether has no on-behalf-of field yet and the receipt must not lose the human.
That convention is this guard's, not the spec's — it is the one place where the glue is visible.

One more rule from §7.1: `resource.id` for `tools/list` and `resources/list` is the MCP server, and
it MUST be a single string. When the token's `aud` is an array (RFC 7519 allows it), pass
`--server-id` (`Guard(..., server_id=...)`); without it the guard refuses with a mapping error
rather than sending an array to the PDP.

## 2. Run it

Offline — build the AuthZEN request, call nothing:

```bash
python3 examples/mcp-guard/mcp_guard.py --offline \
  --token examples/mcp-guard/fixtures/token.json \
  --tools examples/mcp-guard/fixtures/tools.json \
  --message examples/mcp-guard/fixtures/tools_call_refund.json
```

Against a live control plane (the seeded demo policies):

```bash
CONTROL_ADDR=127.0.0.1:8081 CONTROL_AUTH_MODE=apikey \
CONTROL_API_KEYS='{"sk-control-demo-0000000000":"org_acme"}' \
  cargo run -p aether-control --bin aether-control &

python3 examples/mcp-guard/mcp_guard.py --pdp http://127.0.0.1:8081 \
  --api-key sk-control-demo-0000000000 \
  --token examples/mcp-guard/fixtures/token.json \
  --tools examples/mcp-guard/fixtures/tools.json \
  --message examples/mcp-guard/fixtures/tools_call_refund.json
```

Measured output (exit code 0):

```json
{"allowed": true, "verdict": "allow", "rule": "within auto-approve limit $500.00",
 "action_id": "act-1101", ...}
```

`tools_call_refund_over_cap.json` is the same tool with `amount_cents = 250000` — over the
$2,000 hard cap. Exit code 1, and the JSON-RPC error a gateway should return:

```json
{"allowed": false,
 "error": {"code": -32001, "message": "Access denied: amount $2500.00 exceeds hard cap $2000.00"},
 "verdict": "deny", "rule": "amount $2500.00 exceeds hard cap $2000.00"}
```

`tools_call_weather.json` has no declared mapping, so the default `tools/call` mapping applies. In
the seeded demo it lands in the `irreversible-deny-v1` **shadow** policy and is therefore allowed
with `rule = "shadow: would deny — action 'tools/call' is not permitted"`. That is not a bug: it is
what shadow mode means, and it is why a pilot starts there.

Exit codes: `0` allowed, `1` denied (including `escalate`), `2` mapping or PDP error.

## 3. Deliberate limits

| Limit | Why | Behaviour |
|---|---|---|
| No CEL engine | A half-implemented expression language silently allows things it cannot explain | only `$token.<claim>`, `$token.?<claim>`, `$params.<path>`, `$params.arguments["k"]`, literals; anything else is `-32602` |
| Prompts / completion / logging / tasks default mappings (§7.2–7.6) | Not needed for the action-control wedge | denied as a mapping error, never guessed |
| Server-initiated requests (§7.9) | Out of scope in the binding itself | denied |
| No MCP socket, no session | That is the gateway's job | one message in, one decision out |
| PDP unreachable or non-boolean answer | COAZ §10.3 | denied with `-32603`, never allowed |

## 4. Why this file is a test of the adapter

Building the second consumer found a real gap: AuthZEN's `subject` and COAZ-MCP's `subject` are
not the same thing — COAZ puts the human there and the agent in `context.agent`. The adapter now
prefers `context.agent` for Aether's actor, and
`aether-control/tests/authzen.rs::coaz_maps_the_human_to_subject_and_the_client_to_the_actor`
pins it. A profile that only one consumer implements is a guess; this one has two.
