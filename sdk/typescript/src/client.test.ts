import assert from "node:assert/strict";
import test from "node:test";

import { AetherClient, AetherError, DuplicateAction, QuotaExceeded } from "./client.ts";

// The client is a thin shell over the public API: these tests pin the contract a developer feels —
// which errors are which, and that a duplicate answers with the original action instead of a crash.

const client = new AetherClient("http://api.test", "sk-test");

function mockFetch(status: number, body: unknown) {
  const calls: { url: string; init: any }[] = [];
  (globalThis as any).fetch = async (url: string, init: any) => {
    calls.push({ url, init });
    return {
      ok: status >= 200 && status < 300,
      status,
      statusText: "x",
      text: async () => JSON.stringify(body),
    } as any;
  };
  return calls;
}

test("declare posts the intent with an idempotency key", async () => {
  const calls = mockFetch(201, { id: "act_1", status: "executed", verdict: "allow" });
  const action = await client.declare("issue_credit", "cust_42", { amountCents: 12000, idempotencyKey: "order-1" });
  assert.equal(action.status, "executed");
  const body = JSON.parse(calls[0].init.body);
  assert.equal(body.idempotency_key, "order-1");
  assert.equal(body.amount_cents, 12000);
  assert.equal(body.target, "cust_42");
  assert.equal(calls[0].init.headers.authorization, "Bearer sk-test");
});

test("a retry with the same key surfaces the original action as DuplicateAction", async () => {
  mockFetch(409, { id: "act_2", status: "blocked", verdict: "deny", original_action_id: "act_1" });
  await assert.rejects(
    () => client.declare("issue_credit", "cust_42", { idempotencyKey: "order-1" }),
    (e: unknown) => {
      assert.ok(e instanceof DuplicateAction);
      assert.equal(e.originalActionId, "act_1");
      return true;
    },
  );
});

test("a full plan is a QuotaExceeded, not a generic error", async () => {
  mockFetch(402, { error: { code: "period_limit_reached", message: "plan limit reached" } });
  await assert.rejects(() => client.declare("issue_credit", "cust_42"), (e: unknown) => e instanceof QuotaExceeded);
});

test("an unknown failure keeps the code and the status", async () => {
  mockFetch(500, { error: { code: "error", message: "boom" } });
  await assert.rejects(() => client.get("act_1"), (e: unknown) => {
    assert.ok(e instanceof AetherError);
    assert.equal(e.status, 500);
    assert.equal(e.code, "error");
    return true;
  });
});

test("execute and receipt hit the action endpoints", async () => {
  const calls = mockFetch(200, { id: "act_1", status: "executed" });
  await client.execute("act_1");
  await client.receipt("act_1");
  assert.match(calls[0].url, /\/v1\/actions\/act_1\/execute$/);
  assert.match(calls[1].url, /\/v1\/actions\/act_1\/receipt$/);
});
