const cloudUrl = process.env.AETHER_CLOUD_URL || "http://127.0.0.1:8080";
const orgId = process.env.AETHER_CLOUD_ORG_ID || "org_public";

/** Ответ `GET /v1/usage/quota/:org_id` (snake_case — wire-формат control plane). */
interface QuotaSnapshot {
  plan_code: string;
  used_tokens: number;
  included_tokens_per_month: number;
  remaining_tokens: number;
  over_quota: boolean;
}

async function main() {
  const url = cloudUrl + "/v1/usage/quota/" + orgId;
  const res = await fetch(url);
  if (!res.ok) throw new Error("quota request failed: " + res.status);
  // `res.json()` типизирован как `unknown`: форма ответа объявлена контрактом
  // control plane, поэтому приводим её явно, а не полагаемся на `any`.
  const body = (await res.json()) as { data: QuotaSnapshot };
  const quota = body.data;
  console.log("plan", quota.plan_code);
  console.log("used", quota.used_tokens);
  console.log("included", quota.included_tokens_per_month);
  console.log("remaining", quota.remaining_tokens);
  if (quota.over_quota) {
    console.error("quota exceeded; stop sending traffic");
    process.exit(1);
  }
  console.log("quota ok; continue streaming");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
