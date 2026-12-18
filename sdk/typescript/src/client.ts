/**
 * Aether action client — five-minute install for TypeScript / Node 22+.
 *
 *   const client = new AetherClient("http://127.0.0.1:8799", process.env.AETHER_KEY!);
 *   const action = await client.declare("issue_credit", "cust_42", { amountCents: 12000, idempotencyKey: "order-8812" });
 *   if (action.status === "executed") console.log(await client.receipt(action.id));
 *
 * Only executed actions are billable; a blocked, escalated or duplicated action never is.
 */

export interface Action {
  id: string;
  org_id: string;
  agent: string;
  action: string;
  target: string;
  amount_cents: number;
  effect: string;
  verdict: string;
  rule: string;
  status: string;
  mode: string;
  idempotency_key: string;
  receipt_doc_id?: string | null;
  original_action_id?: string | null;
}

export interface Document {
  id: string;
  org_id: string;
  profile: string;
  payload: unknown;
  digest: string;
  signature?: string | null;
  key_id?: string | null;
}

export class AetherError extends Error {
  code?: string;
  status?: number;
  constructor(message: string, code?: string, status?: number) {
    super(message);
    this.name = "AetherError";
    this.code = code;
    this.status = status;
  }
}

/** 402 — the monthly allowance of executed actions is used up. */
export class QuotaExceeded extends AetherError {
  constructor(message: string) {
    super(message, "quota", 402);
    this.name = "QuotaExceeded";
  }
}

/** 409 — the idempotency key was already used; `action` carries the original record. */
export class DuplicateAction extends AetherError {
  action: Action;
  constructor(message: string, action: Action) {
    super(message, "duplicate", 409);
    this.name = "DuplicateAction";
    this.action = action;
  }
  get originalActionId(): string | null {
    return this.action.original_action_id ?? null;
  }
}

export interface DeclareOptions {
  amountCents?: number;
  effect?: string;
  idempotencyKey?: string;
  agent?: string;
}

export class AetherClient {
  private readonly api: string;
  private readonly key: string;
  private readonly agent: string;

  constructor(api: string, key: string, agent = "agent") {
    this.api = api.replace(/\/$/, "");
    this.key = key;
    this.agent = agent;
  }

  private async call<T>(method: string, path: string, body?: unknown): Promise<T> {
    let res: Response;
    try {
      res = await fetch(this.api + path, {
        method,
        headers: {
          authorization: "Bearer " + this.key,
          "content-type": "application/json",
          accept: "application/json",
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    } catch (e) {
      throw new AetherError("network: " + String(e));
    }
    const text = await res.text();
    const data: any = text ? JSON.parse(text) : {};
    if (res.ok) return data as T;
    const err = data?.error ?? {};
    const message = err.message || JSON.stringify(data) || res.statusText;
    if (res.status === 402) throw new QuotaExceeded(message);
    // A duplicate answers with the action itself, not with an error envelope.
    if (res.status === 409) throw new DuplicateAction(message, data as Action);
    throw new AetherError(message, err.code, res.status);
  }

  /** State the intent. Returns the action with `verdict` and `status`. */
  declare(action: string, target: string, opts: DeclareOptions = {}): Promise<Action> {
    return this.call<Action>("POST", "/v1/actions", {
      agent: opts.agent ?? this.agent,
      action,
      target,
      amount_cents: opts.amountCents ?? 0,
      effect: opts.effect ?? "",
      idempotency_key: opts.idempotencyKey ?? `${action}-${crypto.randomUUID()}`,
    });
  }

  /** Run an escalated action (`status: "pending"`); a no-op for an executed one. */
  execute(actionId: string): Promise<Action> {
    return this.call<Action>("POST", `/v1/actions/${actionId}/execute`);
  }

  get(actionId: string): Promise<Action> {
    return this.call<Action>("GET", `/v1/actions/${actionId}`);
  }

  /** The signed receipt of an executed action. */
  receipt(actionId: string): Promise<Document> {
    return this.call<Document>("GET", `/v1/actions/${actionId}/receipt`);
  }

  /** Re-check a receipt without an account: the server recomputes the digest and signature. */
  verify(document: Document): Promise<{ ok: boolean; problems: string[] }> {
    return this.call("POST", "/v1/documents/verify", document);
  }
}
