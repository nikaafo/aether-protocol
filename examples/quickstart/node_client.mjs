// Ask, execute once, prove. Node 18+ (global fetch).
//
//   cargo run --bin aether-control
//   node examples/quickstart/node_client.mjs

const CONTROL = process.env.CONTROL ?? "http://127.0.0.1:8081";

const intent = {
  agentId: "refund-agent",
  action: "issue_credit",
  target: "order-778",
  amountCents: 42000,
  effect: "irreversible",
  basis: ["ticket:TCK-4412"],
  // A fresh key per run: the same intent sent twice with one key is a replay.
  idempotencyKey: `demo-${Date.now()}-${process.pid}`,
};

async function call(path, body, method = "POST") {
  const response = await fetch(CONTROL + path, {
    method,
    headers: { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return { status: response.status, json: await response.json().catch(() => ({})) };
}

const asked = await call("/v1/actions", intent);
if (asked.status !== 200 && asked.status !== 201) {
  throw new Error(`ask failed: ${asked.status} ${JSON.stringify(asked.json)}`);
}
console.log("ask:", asked.status, "| verdict:", asked.json.verdict,
  "| status:", asked.json.status, "| rule:", asked.json.rule);

if (asked.json.verdict === "allow") {
  const done = await call(`/v1/actions/${asked.json.id}/execute`);
  console.log("execute:", done.status, "| status:", done.json.action?.status,
    "| receipt:", done.json.receiptId);

  const twice = await call(`/v1/actions/${asked.json.id}/execute`);
  console.log("execute twice:", twice.status, "|", twice.json.error?.message);
}

const replay = await call("/v1/actions", intent);
console.log("same key:", replay.status, "| same action", replay.json.id,
  "in status", replay.json.status);

