/**
 * Aether Action Receipt v0.1 — canonical form, digest and offline verification.
 *
 * Reference: `spec/action-receipt-v0.1.md` (profile of IETF SCITT signed
 * statements, expressible as a W3C Verifiable Credential).
 *
 * Dependency-free apart from `node:crypto`. Runs under Node 22 with type
 * stripping, so CI needs no build step:
 *
 *     node --experimental-strip-types --test sdk/typescript/src/receipt.test.ts
 *
 * Digest scope (spec §3.1): the seven required members plus `human_decision`,
 * `evidence_refs` and `ext`. `issued_at`, `proof` and `signature` are excluded.
 */
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign,
  verify,
  type KeyObject,
} from "node:crypto";

export const SPEC = "aether-action-receipt/0.1";
export const SPEC_V02 = "aether-action-receipt/0.2";
export const SPEC_V03 = "aether-action-receipt/0.3";
export const SPEC_V04 = "aether-action-receipt/0.4";
export const SPEC_V10 = "aether-action-receipt/1.0";
// 0.2 and 0.3 add only `ext.*` members (never descended into); 0.4 adds
// `proof.canon`, which PROOF_KEYS already allows. The 0.1-family profile keys
// therefore cover every legacy profile.
export const KNOWN_SPECS: readonly string[] = [SPEC, SPEC_V02, SPEC_V03, SPEC_V04, SPEC_V10];

export const MAX_BYTES = 1 << 20;
export const MAX_JOURNAL = 1024;

export const JOURNAL_STATUSES: readonly string[] = [
  "Sent",
  "Acknowledged",
  "Executed",
  "Failed",
  "Recovered",
  "Escalated",
  "Denied",
];
export const TERMINAL_STATUSES: readonly string[] = [
  "Executed",
  "Denied",
  "Escalated",
  "Failed",
  "Recovered",
];
export const VERDICTS: readonly string[] = ["allow", "deny", "escalate"];
export const EFFECTS: readonly string[] = ["reversible", "irreversible"];

export const DIGEST_EXCLUDED: readonly string[] = ["issued_at", "proof", "signature"];

/** The canonicalisation this verifier implements; `proof.canon` names it. */
export const CANONICAL_VERSION = "evidence-core/1";

/** Above ±(2^53 − 1) a JS JSON parser loses precision, so the digest is unreproducible. */
export const MAX_SAFE_INTEGER = 9007199254740991;

/** A scheme, then something, and no whitespace. Mirrors `is_uri` in `evidence-core`. */
const URI_RE = /^[A-Za-z][A-Za-z0-9+.-]*:\S+$/;

/** Identity methods this verifier can resolve; an unknown one is refused, not guessed. */
export const SUPPORTED_AGENT_ID_METHODS: readonly string[] = ["did:key"];

// Required members per profile. v1.0 makes the idempotency key optional and adds
// alternatives to it, so "required" and "allowed" are separate lists: treating one
// as the other is how a port refuses a perfectly valid receipt.
const ACTOR_REQUIRED = ["agent", "org"] as const;
const INTENT_REQUIRED = [
  "action",
  "target",
  "amount_cents",
  "effect",
  "basis",
] as const;
const POLICY_REQUIRED = ["id", "version", "verdict", "rule"] as const;
const JOURNAL_KEYS = ["agent", "attempt", "status", "reason"] as const;
const HUMAN_DECISION_KEYS = ["by", "at", "decision", "note"] as const;
const SIGNATURE_KEYS = ["alg", "key_id", "value"] as const;
const PROOF_KEYS = ["alg", "canon", "hash"] as const;

const IDEMPOTENCY_KEY = "idempotency_key";
const IDEMPOTENCY_KEY_HASH = "idempotency_key_sha256";

const V10_ACTOR = ["agent_id", "agent_id_method"] as const;
const V10_INTENT = [IDEMPOTENCY_KEY_HASH] as const;
const V10_POLICY = ["rule_id", "rule_text_sha256"] as const;
const V10_TOP = ["links"] as const;
const LINKS_KEYS = [
  "delegation_sha256",
  "approval_sha256",
  "execution_sha256",
] as const;

/** Top-level members an action-receipt profile defines. `ext` is never descended into. */
const TOP_BASE = [
  "spec",
  "task_id",
  "action_id",
  "actor",
  "intent",
  "policy",
  "journal",
  "issued_at",
  "proof",
  "human_decision",
  "evidence_refs",
  "signature",
  "ext",
] as const;

const SHA256_RE = /^(?:0x)?([0-9a-fA-F]{64})$/;
const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

export class ReceiptError extends Error {}

/**
 * One reason a receipt is not acceptable: a stable code plus free text.
 *
 * The code is the contract (`spec/errors-v1.md`); the message may be reworded. A
 * verifier that reports only prose cannot be compared with another one, which is
 * why this SDK used to be `informational` in the conformance matrix.
 */
export type Problem = { code: string; message: string; path?: string };

function problem(code: string, message: string, path?: string): Problem {
  return path === undefined ? { code, message } : { code, message, path };
}

/** `CODE: message`, or `CODE at path: message` when the problem names a JSON path. */
export function formatProblem(entry: Problem): string {
  return entry.path
    ? `${entry.code} at ${entry.path}: ${entry.message}`
    : `${entry.code}: ${entry.message}`;
}

export type JsonObject = Record<string, unknown>;
export type ConformanceVector = {
  description?: string;
  receipt: JsonObject;
  canonical?: string;
  sha256?: string;
  _path?: string;
};

function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Object keys must be ASCII; only values may carry non-ASCII text (`errors-v1.md`). */
function isAscii(text: string): boolean {
  return /^[\x00-\x7F]*$/.test(text);
}

/** Deterministic JSON: sorted keys, no whitespace, integers unquoted. */
export function canonicalJson(value: unknown): string {
  if (value === null) return "null";
  const kind = typeof value;
  if (kind === "boolean") return value ? "true" : "false";
  if (kind === "number") {
    if (!Number.isInteger(value)) {
      throw new ReceiptError("floating point numbers are not allowed in a receipt");
    }
    return String(value);
  }
  if (kind === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalJson(item)).join(",") + "]";
  }
  if (isObject(value)) {
    const keys = Object.keys(value)
      .filter((key) => value[key] !== undefined)
      .sort();
    const members = keys.map(
      (key) => JSON.stringify(key) + ":" + canonicalJson(value[key]),
    );
    return "{" + members.join(",") + "}";
  }
  throw new ReceiptError(`unsupported JSON value: ${kind}`);
}

function pick(value: unknown, keys: readonly string[], where: string): JsonObject {
  if (!isObject(value)) throw new ReceiptError(`${where} MUST be a JSON object`);
  const out: JsonObject = {};
  const missing: string[] = [];
  for (const key of keys) {
    if (value[key] === undefined || value[key] === null) {
      missing.push(key);
    } else {
      out[key] = value[key];
    }
  }
  if (missing.length > 0) {
    throw new ReceiptError(`${where} is missing ${missing.join(", ")}`);
  }
  return out;
}

/**
 * Project a receipt onto the closed v0.1 schema (the digest scope).
 *
 * Unknown members are dropped: the digest covers exactly the fields defined by
 * the specification, so a vendor extension cannot silently change a digest
 * computed by another implementation. Vendor data that needs to be
 * integrity-protected belongs in `ext`.
 */
/** Which members a profile requires, and which it merely allows. */
function profileKeys(spec: unknown) {
  const v10 = spec === SPEC_V10;
  return {
    v10,
    top: [...TOP_BASE, ...(v10 ? V10_TOP : [])] as readonly string[],
    actor: [
      ACTOR_REQUIRED as readonly string[],
      (v10 ? V10_ACTOR : []) as readonly string[],
    ] as const,
    intent: [
      (v10
        ? INTENT_REQUIRED
        : [...INTENT_REQUIRED, IDEMPOTENCY_KEY]) as readonly string[],
      (v10 ? [IDEMPOTENCY_KEY, IDEMPOTENCY_KEY_HASH] : []) as readonly string[],
    ] as const,
    policy: [
      POLICY_REQUIRED as readonly string[],
      (v10 ? V10_POLICY : []) as readonly string[],
    ] as const,
  };
}

/**
 * Every member the profile does not define, as JSON paths (`spec/action-receipt-v1.0.md`
 * §5.1). Mirrors `check_known_members` in `evidence-core/src/check.rs`: the digest
 * covers the document, so a member one implementation drops and another digests gives
 * one receipt two digests.
 */
function unknownMembers(receipt: JsonObject, spec: unknown): string[] {
  const keys = profileKeys(spec);
  const bad: string[] = [];
  for (const key of Object.keys(receipt)) {
    if (!keys.top.includes(key)) bad.push(`$.${key}`);
  }

  const nested: [string, readonly string[]][] = [
    ["actor", [...keys.actor[0], ...keys.actor[1]]],
    ["intent", [...keys.intent[0], ...keys.intent[1]]],
    ["policy", [...keys.policy[0], ...keys.policy[1]]],
    ["human_decision", HUMAN_DECISION_KEYS],
    ["proof", PROOF_KEYS],
    ["signature", SIGNATURE_KEYS],
  ];
  if (keys.v10) nested.push(["links", LINKS_KEYS]);

  for (const [member, allowed] of nested) {
    const value = receipt[member];
    if (!isObject(value)) continue;
    for (const key of Object.keys(value)) {
      if (!allowed.includes(key)) bad.push(`$.${member}.${key}`);
    }
  }

  const journal = receipt["journal"];
  if (Array.isArray(journal)) {
    journal.forEach((entry, index) => {
      if (!isObject(entry)) return;
      for (const key of Object.keys(entry)) {
        if (!(JOURNAL_KEYS as readonly string[]).includes(key)) {
          bad.push(`$.journal[${index}].${key}`);
        }
      }
    });
  }
  return bad;
}

/** Keep exactly the members the profile defines; demand the required ones. */
function project(
  value: unknown,
  required: readonly string[],
  optional: readonly string[],
  where: string,
): JsonObject {
  if (!isObject(value)) throw new ReceiptError(`${where} MUST be a JSON object`);
  const out: JsonObject = {};
  for (const key of [...required, ...optional]) {
    if (value[key] !== undefined && value[key] !== null) out[key] = value[key];
  }
  const missing = required.filter((key) => out[key] === undefined);
  if (missing.length) {
    throw new ReceiptError(`${where} is missing ${missing.join(", ")}`);
  }
  return out;
}

/**
 * Project a receipt onto the closed schema of its profile (the digest scope).
 *
 * The projection is the *document minus the digest scope* expressed as a closed
 * schema, not a filter that drops what it does not recognise: an undefined member is
 * an error, so two implementations cannot compute two different digests for the same
 * receipt (`spec/action-receipt-v1.0.md` §5.1).
 */
export function canonicalObject(receipt: unknown): JsonObject {
  if (!isObject(receipt)) throw new ReceiptError("receipt MUST be a JSON object");

  const spec = receipt["spec"];
  if (!KNOWN_SPECS.includes(spec as string)) {
    throw new ReceiptError(
      `unsupported spec ${JSON.stringify(spec)} (this verifier implements ${KNOWN_SPECS.join(", ")})`,
    );
  }
  const keys = profileKeys(spec);

  const journal = receipt["journal"];
  if (!Array.isArray(journal)) throw new ReceiptError("journal MUST be an array");

  const out: JsonObject = {
    spec,
    task_id: receipt["task_id"],
    action_id: receipt["action_id"],
    actor: project(receipt["actor"], keys.actor[0], keys.actor[1], "actor"),
    intent: project(receipt["intent"], keys.intent[0], keys.intent[1], "intent"),
    policy: project(receipt["policy"], keys.policy[0], keys.policy[1], "policy"),
    journal: journal.map((entry, index) =>
      project(entry, JOURNAL_KEYS, [], `journal[${index}]`),
    ),
  };

  const humanDecision = receipt["human_decision"];
  if (humanDecision !== undefined && humanDecision !== null) {
    out["human_decision"] = project(
      humanDecision,
      ["by", "at", "decision"],
      ["note"],
      "human_decision",
    );
  }

  const evidenceRefs = receipt["evidence_refs"];
  if (evidenceRefs !== undefined && evidenceRefs !== null) {
    out["evidence_refs"] = evidenceRefs;
  }

  if (keys.v10) {
    const links = receipt["links"];
    if (links !== undefined && links !== null) {
      out["links"] = project(links, [], LINKS_KEYS, "links");
    }
  }

  const ext = receipt["ext"];
  if (ext !== undefined && ext !== null) out["ext"] = ext;

  return out;
}

export function canonicalBytes(receipt: unknown): Buffer {
  return Buffer.from(canonicalJson(canonicalObject(receipt)), "utf8");
}

/**
 * Bytes the issuer signs (spec §4 step 4): the closed schema **plus**
 * `issued_at` and `proof`, minus `signature`.
 *
 * The timestamp and the digest are inside the signature — otherwise a receipt
 * could be moved in time or re-pointed at another digest with the signature
 * still valid.
 */
export function signableObject(receipt: unknown): JsonObject {
  const out = canonicalObject(receipt);
  if (isObject(receipt)) {
    const issuedAt = receipt["issued_at"];
    if (issuedAt !== undefined && issuedAt !== null) out["issued_at"] = issuedAt;
    const proof = receipt["proof"];
    if (isObject(proof)) {
      out["proof"] = { alg: proof["alg"], hash: proof["hash"] };
    }
  }
  return out;
}

export function signableBytes(receipt: unknown): Buffer {
  return Buffer.from(canonicalJson(signableObject(receipt)), "utf8");
}

/** `sha256` over the canonical form, lowercase hex without a prefix. */
export function digest(receipt: unknown): string {
  return createHash("sha256").update(canonicalBytes(receipt)).digest("hex");
}

// ─── Ed25519 (spec §4 step 4) ─────────────────────────────────────────────────

// DER-обёртки для raw 32-байтовых ключей — так `node:crypto` понимает Ed25519
// без внешних зависимостей и без PEM-файлов в репозитории.
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

function toPublicKey(key: string | Buffer): KeyObject {
  const raw =
    typeof key === "string" ? Buffer.from(key.replace(/^0x/i, ""), "hex") : key;
  if (raw.length !== 32) {
    throw new Error(`public key must be 32 bytes, got ${raw.length}`);
  }
  return createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
    format: "der",
    type: "spki",
  });
}

function toPrivateKey(seed: Buffer): KeyObject {
  if (seed.length !== 32) throw new Error(`seed must be 32 bytes, got ${seed.length}`);
  return createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
}

/** Sign a receipt; returns the signed copy and the published public key (hex). */
export function signReceipt(
  receipt: unknown,
  seed: Buffer | string,
  keyId: string,
): { receipt: JsonObject; publicKey: string } {
  if (!isObject(receipt)) throw new ReceiptError("receipt MUST be a JSON object");
  const seedBuffer = typeof seed === "string" ? Buffer.from(seed, "hex") : seed;
  const privateKey = toPrivateKey(seedBuffer);

  const unsigned: JsonObject = { ...receipt };
  if (!isObject(unsigned["proof"])) {
    unsigned["proof"] = { alg: "sha256", hash: digest(unsigned) };
  }
  const signature = sign(null, signableBytes(unsigned), privateKey);
  const spki = createPublicKey(privateKey).export({ format: "der", type: "spki" });
  unsigned["signature"] = {
    alg: "ed25519",
    key_id: keyId,
    value: signature.toString("base64"),
  };
  return {
    receipt: unsigned,
    publicKey: Buffer.from(spki).subarray(ED25519_SPKI_PREFIX.length).toString("hex"),
  };
}

/** Verify the Ed25519 signature against a published public key. */
export function verifySignature(
  receipt: unknown,
  publicKey: string | Buffer,
): string[] {
  if (!isObject(receipt)) return ["receipt MUST be a JSON object"];
  const signature = receipt["signature"];
  if (!isObject(signature)) return ["signature is missing"];
  if (signature["alg"] !== "ed25519") {
    return [`unsupported signature alg ${JSON.stringify(signature["alg"])}`];
  }
  const value = signature["value"];
  if (typeof value !== "string") return ["signature.value MUST be base64"];
  const raw = Buffer.from(value, "base64");
  if (raw.length !== 64) {
    return [`signature.value MUST decode to 64 bytes, got ${raw.length}`];
  }
  let key: KeyObject;
  try {
    key = toPublicKey(publicKey);
  } catch (error) {
    return [`public key is invalid: ${(error as Error).message}`];
  }
  try {
    return verify(null, signableBytes(receipt), key, raw)
      ? []
      : ["signature does not verify against the issuer public key"];
  } catch (error) {
    return [`signature verification failed: ${(error as Error).message}`];
  }
}

function isInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value);
}

function normalizeHash(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const match = SHA256_RE.exec(value);
  return match ? match[1].toLowerCase() : null;
}

// ─── verification ────────────────────────────────────────────────────────────

/**
 * The canonical rules of `spec/errors-v1.md`, over the parsed document.
 *
 * Rust applies these while canonicalising; a JS JSON parser is happy with a float
 * and with a key that is not ASCII, so this verifier walks the value first.
 */
function checkCanonical(value: unknown, problems: Problem[], path = "$", depth = 0): void {
  if (depth > 64) {
    problems.push(problem("E_LIMIT_DEPTH", "nesting deeper than 64 levels", path));
    return;
  }
  if (value === null || typeof value === "boolean") return;
  if (typeof value === "number") {
    if (!Number.isInteger(value)) {
      problems.push(
        problem(
          "E_CANON_FLOAT",
          "floating point numbers are invalid in receipts (money is integer cents)",
          path,
        ),
      );
    } else if (Math.abs(value) > MAX_SAFE_INTEGER) {
      problems.push(problem("E_CANON_INT_RANGE", "integer outside the safe range ±(2^53 − 1)", path));
    }
    return;
  }
  if (typeof value === "string") return;
  if (Array.isArray(value)) {
    value.forEach((item, index) => checkCanonical(item, problems, `${path}[${index}]`, depth + 1));
    return;
  }
  if (isObject(value)) {
    for (const key of Object.keys(value)) {
      if (!isAscii(key)) {
        problems.push(problem("E_CANON_NON_ASCII", "object keys must be ASCII", path));
      }
      checkCanonical(value[key], problems, `${path}.${key}`, depth + 1);
    }
  }
}

function checkShape(receipt: JsonObject, problems: Problem[]): void {
  const problem = (code: string, message: string, path?: string) =>
    problems.push(path === undefined ? { code, message } : { code, message, path });

  const spec = receipt["spec"];
  if (spec === undefined || spec === null) {
    problem("E_SPEC_MISSING", "a receipt must name its profile in `spec`");
  } else if (!KNOWN_SPECS.includes(spec as string)) {
    problem(
      "E_SPEC_UNSUPPORTED",
      `unsupported spec ${JSON.stringify(spec)} (this verifier implements ${KNOWN_SPECS.join(", ")})`,
    );
  } else {
    // §5.1: an undefined member makes the document invalid. Dropping it instead is how
    // two implementations produced two different digests for one receipt.
    for (const path of unknownMembers(receipt, spec)) {
      problem("E_MEMBER_UNKNOWN", `${path} is not defined by this profile; put it in \`ext\``, path);
    }
  }
  const v10 = spec === SPEC_V10;
  if (!isInteger(receipt["task_id"]) || (receipt["task_id"] as number) < 0) {
    problem("E_CANON_INT_RANGE", "task_id MUST be a non-negative integer");
  }
  const actionId = receipt["action_id"];
  if (typeof actionId !== "string" || actionId.trim() === "") {
    problem("E_JSON_INVALID", "action_id MUST be a non-empty string");
  }

  const actor = receipt["actor"];
  const actorObj = isObject(actor) ? actor : null;
  const actorOk =
    actorObj !== null &&
    ACTOR_REQUIRED.every(
      (key) => typeof actorObj[key] === "string" && (actorObj[key] as string) !== "",
    );
  if (!actorOk) {
    problem("E_JSON_INVALID", "actor MUST contain non-empty agent and org strings");
  } else if (v10) {
    const agentId = actorObj!["agent_id"];
    if (agentId !== undefined && agentId !== null && !URI_RE.test(String(agentId))) {
      problem("E_ACTOR_ID", "actor.agent_id must be a URI", "$.actor.agent_id");
    }
    const method = actorObj!["agent_id_method"];
    if (typeof method === "string" && !SUPPORTED_AGENT_ID_METHODS.includes(method)) {
      problem(
        "E_ACTOR_METHOD_UNSUPPORTED",
        `unsupported agent id method ${JSON.stringify(method)}`,
        "$.actor.agent_id_method",
      );
    }
  }

  const intent = receipt["intent"];
  if (!isObject(intent)) {
    problem("E_JSON_INVALID", "intent MUST be an object");
  } else {
    if (typeof intent["action"] !== "string" || intent["action"] === "") {
      problem("E_JSON_INVALID", "intent.action MUST be a non-empty string");
    }
    if (typeof intent["target"] !== "string" || intent["target"] === "") {
      problem("E_JSON_INVALID", "intent.target MUST be a non-empty string");
    }
    if (!isInteger(intent["amount_cents"]) || (intent["amount_cents"] as number) < 0) {
      problem("E_CANON_INT_RANGE", "intent.amount_cents MUST be a non-negative integer");
    }
    if (!EFFECTS.includes(intent["effect"] as string)) {
      problem("E_JSON_INVALID", `intent.effect MUST be one of ${EFFECTS.join(", ")}`);
    }
    const basis = intent["basis"];
    if (!Array.isArray(basis) || !basis.every((item) => typeof item === "string")) {
      problem("E_JSON_INVALID", "intent.basis MUST be an array of strings");
    }
    const key = intent[IDEMPOTENCY_KEY];
    const keyHash = intent[IDEMPOTENCY_KEY_HASH];
    const hasKey = typeof key === "string" && key.trim() !== "";
    if (v10) {
      // §3.3: either the key or its hash is required, and the hash must be a digest.
      const hasHash = typeof keyHash === "string" && keyHash.trim() !== "";
      if (!hasKey && !hasHash) {
        problem(
          "E_INTENT_KEY_MISSING",
          "one of idempotency_key or idempotency_key_sha256 is required",
          "$.intent",
        );
      }
      if (typeof keyHash === "string" && normalizeHash(keyHash) === null) {
        problem(
          "E_INTENT_KEY_HASH",
          "the idempotency key hash must be 64 hex characters",
          `$.intent.${IDEMPOTENCY_KEY_HASH}`,
        );
      }
    } else if (!hasKey) {
      problem("E_JSON_INVALID", "intent.idempotency_key MUST be a non-empty string");
    }
  }

  const policy = receipt["policy"];
  if (!isObject(policy)) {
    problem("E_JSON_INVALID", "policy MUST be an object");
  } else {
    for (const key of ["id", "version", "rule"] as const) {
      if (typeof policy[key] !== "string" || policy[key] === "") {
        problem("E_JSON_INVALID", `policy.${key} MUST be a non-empty string`);
      }
    }
    if (!VERDICTS.includes(policy["verdict"] as string)) {
      problem("E_JSON_INVALID", `policy.verdict MUST be one of ${VERDICTS.join(", ")}`);
    }
    if (v10) {
      const ruleHash = policy["rule_text_sha256"];
      if (typeof ruleHash === "string" && normalizeHash(ruleHash) === null) {
        problem(
          "E_POLICY_RULE_HASH",
          "the rule text hash must be 64 hex characters",
          "$.policy.rule_text_sha256",
        );
      }
    }
  }

  const journal = receipt["journal"];
  if (!Array.isArray(journal) || journal.length === 0) {
    problem("E_JSON_INVALID", "journal MUST be a non-empty array");
  } else if (journal.length > MAX_JOURNAL) {
    problem("E_LIMIT_SIZE", `journal exceeds ${MAX_JOURNAL} entries`);
  } else {
    journal.forEach((entry, index) => {
      const where = `journal[${index}]`;
      if (!isObject(entry)) {
        problem("E_JSON_INVALID", `${where} MUST be an object`);
        return;
      }
      if (!isInteger(entry["agent"]) || (entry["agent"] as number) < 0) {
        problem("E_CANON_INT_RANGE", `${where}.agent MUST be a non-negative integer`);
      }
      if (!isInteger(entry["attempt"]) || (entry["attempt"] as number) < 1) {
        problem("E_CANON_INT_RANGE", `${where}.attempt MUST be an integer >= 1`);
      }
      if (!JOURNAL_STATUSES.includes(entry["status"] as string)) {
        problem("E_JSON_INVALID", `${where}.status MUST be one of ${JOURNAL_STATUSES.join(", ")}`);
      }
      if (typeof entry["reason"] !== "string") problem("E_JSON_INVALID", `${where}.reason MUST be a string`);
    });
    const last = journal[journal.length - 1];
    if (isObject(last) && !TERMINAL_STATUSES.includes(last["status"] as string)) {
      problem(
        "E_JSON_INVALID",
        `last journal entry MUST be terminal (${TERMINAL_STATUSES.join(", ")}), got ${JSON.stringify(last["status"])}`,
      );
    }
  }

  const links = receipt["links"];
  if (v10 && isObject(links)) {
    for (const name of Object.keys(links).sort()) {
      const value = links[name];
      if (typeof value !== "string" || normalizeHash(value) === null) {
        problem(
          "E_LINKS_MISMATCH",
          "a link must be a 64-hex-digit digest of the referenced artifact",
          `$.links.${name}`,
        );
      }
    }
  }

  const issuedAt = receipt["issued_at"];
  if (issuedAt !== undefined && issuedAt !== null) {
    if (typeof issuedAt !== "string" || !RFC3339_RE.test(issuedAt)) {
      problem("E_JSON_INVALID", "issued_at MUST be an RFC 3339 timestamp");
    }
  }
}

const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

/**
 * Ed25519-проверка, если подпись присутствует. Без ключа это проблема, а не
 * «наверное, всё хорошо»: верификатор не должен подтверждать то, что не проверил.
 */
function verifySignatureCrypto(
  receipt: JsonObject,
  problems: Problem[],
  publicKey?: string | Buffer,
): void {
  const signature = receipt["signature"];
  if (!isObject(signature) || signature["alg"] !== "ed25519") return;
  const value = signature["value"];
  if (typeof value !== "string") return;
  const raw = Buffer.from(value, "base64");
  if (raw.length !== 64) return;

  if (publicKey === undefined || publicKey === null) {
    problems.push(
      problem(
        "E_KEY_UNKNOWN",
        "signature is present but no issuer public key was provided: it cannot be verified offline (pass publicKey)",
      ),
    );
    return;
  }
  let key: KeyObject;
  try {
    key = toPublicKey(publicKey);
  } catch (error) {
    problems.push(problem("E_KEY_UNKNOWN", `public key is invalid: ${(error as Error).message}`));
    return;
  }
  try {
    if (!verify(null, signableBytes(receipt), key, raw)) {
      problems.push(
        problem("E_SIG_INVALID", "signature does not verify against the issuer public key"),
      );
    }
  } catch (error) {
    problems.push(
      problem("E_SIG_INVALID", `signature verification failed: ${(error as Error).message}`),
    );
  }
}

function checkSignature(
  receipt: JsonObject,
  problems: Problem[],
  requireSignature: boolean,
  expectedKeyId?: string,
): void {
  const signature = receipt["signature"];
  if (signature === undefined || signature === null) {
    if (requireSignature) {
      problems.push(problem("E_SIG_MISSING", "signature is required but the receipt is unsigned"));
    }
    return;
  }
  if (!isObject(signature)) {
    problems.push(problem("E_SIG_MISSING", "signature MUST be an object"));
    return;
  }
  for (const key of SIGNATURE_KEYS) {
    if (typeof signature[key] !== "string" || signature[key] === "") {
      problems.push(problem("E_SIG_INVALID", `signature.${key} MUST be a non-empty string`));
    }
  }
  if (signature["alg"] !== "ed25519") {
    problems.push(
      problem(
        "E_SIG_ALG",
        `signature.alg MUST be 'ed25519', got ${JSON.stringify(signature["alg"])}`,
      ),
    );
  }
  if (expectedKeyId !== undefined && signature["key_id"] !== expectedKeyId) {
    problems.push(
      problem(
        "E_KEY_MISMATCH",
        `signature.key_id ${JSON.stringify(signature["key_id"])} is not the expected issuer ${JSON.stringify(expectedKeyId)}`,
      ),
    );
  }
  const value = signature["value"];
  if (typeof value === "string") {
    if (!BASE64_RE.test(value) || value.length % 4 !== 0) {
      problems.push(problem("E_SIG_INVALID", "signature.value MUST be base64"));
    } else if (Buffer.from(value, "base64").length !== 64) {
      problems.push(
        problem(
          "E_SIG_INVALID",
          `signature.value MUST decode to 64 bytes, got ${Buffer.from(value, "base64").length}`,
        ),
      );
    }
  }
}

/** The policy a caller verifies under. */
export type VerifyOptions = {
  requireSignature?: boolean;
  publicKey?: string | Buffer;
  expectedKeyId?: string;
};

/**
 * Return a list of `Problem`: a stable code from `spec/errors-v1.md` plus text. An
 * empty list means the receipt verifies.
 *
 * This is the function a conformance run compares against `expect.errors`: the codes
 * are the contract, so two implementations can be checked against each other. It
 * checks the canonical rules, the closed schema, the digest in `proof`, and the
 * Ed25519 signature when one is present. Pass `publicKey` (32 raw bytes or 64 hex
 * chars) to verify the signature cryptographically; without it a signed receipt is
 * reported as a problem, because a verifier that cannot check a signature must not
 * claim the receipt is authentic.
 */
export function verifyCoded(receipt: unknown, options: VerifyOptions = {}): Problem[] {
  const problems: Problem[] = [];
  // Canonical rules first, and on any JSON value: a document that is not an object at
  // all can still be too deep, and "not an object" is not the only defect it has.
  checkCanonical(receipt, problems);

  if (!isObject(receipt)) {
    problems.push(problem("E_JSON_INVALID", "receipt MUST be a JSON object"));
    return problems;
  }

  let encoded: Buffer;
  try {
    encoded = Buffer.from(canonicalJson(receipt), "utf8");
  } catch (error) {
    // The canonicaliser refused the document (a float). `checkCanonical` has already
    // reported why, so this is not a second defect.
    if (problems.length === 0) {
      problems.push(problem("E_JSON_INVALID", (error as Error).message));
    }
    return problems;
  }
  if (encoded.length > MAX_BYTES) {
    problems.push(problem("E_LIMIT_SIZE", `receipt exceeds ${MAX_BYTES} bytes`));
    return problems;
  }

  checkShape(receipt, problems);
  checkSignature(receipt, problems, options.requireSignature === true, options.expectedKeyId);
  verifySignatureCrypto(receipt, problems, options.publicKey);

  const proof = receipt["proof"];
  if (!isObject(proof)) {
    problems.push(
      problem("E_PROOF_MISSING", "proof is missing: an unsealed receipt cannot be verified"),
    );
    return problems;
  }
  if (proof["alg"] !== "sha256") {
    problems.push(
      problem("E_PROOF_ALG", `proof.alg MUST be 'sha256', got ${JSON.stringify(proof["alg"])}`),
    );
    return problems;
  }
  const canon = proof["canon"];
  if (canon !== undefined && canon !== null && canon !== CANONICAL_VERSION) {
    problems.push(
      problem("E_PROOF_CANON", `proof.canon ${JSON.stringify(canon)} is not ${CANONICAL_VERSION}`),
    );
  }
  const stored = normalizeHash(proof["hash"]);
  if (stored === null) {
    problems.push(problem("E_PROOF_HASH", "proof.hash MUST be 64 hex digits (0x prefix optional)"));
    return problems;
  }
  let computed: string;
  try {
    computed = digest(receipt);
  } catch (error) {
    // An unimplemented profile, or a document the projection refuses (an undefined
    // member). Reported, not thrown: a caller reads `problems`, and a verifier that
    // throws where another reports is not interchangeable with it.
    const message = (error as Error).message;
    const code = message.includes("does not define") ? "E_MEMBER_UNKNOWN" : "E_JSON_INVALID";
    problems.push(problem(code, message));
    return problems;
  }
  if (computed !== stored) {
    problems.push(
      problem(
        "E_DIGEST_MISMATCH",
        `digest mismatch: proof.hash=${stored} recomputed=${computed} (the receipt changed after issuance)`,
      ),
    );
  }
  return problems;
}

/** The same problems as strings (`CODE: message`), for callers that predate codes. */
export function verifyReceipt(receipt: unknown, options: VerifyOptions = {}): string[] {
  return verifyCoded(receipt, options).map(formatProblem);
}

export function isValidReceipt(receipt: unknown, requireSignature = false): boolean {
  return verifyReceipt(receipt, { requireSignature }).length === 0;
}

/** Return a copy of the receipt with `proof` set. `issued_at` is kept. */
export function sealReceipt(receipt: JsonObject): JsonObject {
  return { ...receipt, proof: { alg: "sha256", hash: digest(receipt) } };
}

// ─── conformance vectors ─────────────────────────────────────────────────────

export const DEFAULT_VECTOR_DIR = new URL(
  "../../../spec/vectors/action-receipt/",
  import.meta.url,
);

export async function loadVectors(
  directory: URL | string = DEFAULT_VECTOR_DIR,
): Promise<ConformanceVector[]> {
  const { readdir, readFile } = await import("node:fs/promises");
  const dir = directory instanceof URL ? directory : new URL(directory, import.meta.url);
  const names = (await readdir(dir)).filter((name) => name.endsWith(".json")).sort();
  if (names.length === 0) throw new ReceiptError(`no vectors in ${dir.pathname}`);
  const vectors: ConformanceVector[] = [];
  for (const name of names) {
    const text = await readFile(new URL(name, dir), "utf8");
    const vector = JSON.parse(text) as ConformanceVector;
    vector._path = new URL(name, dir).pathname;
    vectors.push(vector);
  }
  return vectors;
}

/** Return a list of problems for one conformance vector. */
export function checkVector(vector: ConformanceVector): string[] {
  const path = vector._path ?? "<vector>";
  const receipt = vector.receipt;
  if (!isObject(receipt)) return [`${path}: missing 'receipt'`];

  let canonical: string;
  try {
    canonical = canonicalJson(canonicalObject(receipt));
  } catch (error) {
    return [`${path}: ${(error as Error).message}`];
  }

  const problems: string[] = [];
  if (vector.canonical !== undefined && canonical !== vector.canonical) {
    problems.push(
      `${path}: canonical form differs\n  expected: ${vector.canonical}\n  computed: ${canonical}`,
    );
  }
  const computed = createHash("sha256").update(canonical, "utf8").digest("hex");
  const expected = normalizeHash(vector.sha256);
  if (expected !== computed) {
    problems.push(
      `${path}: sha256 mismatch\n  expected: ${vector.sha256}\n  computed: ${computed}`,
    );
  }
  for (const problem of verifyReceipt(sealReceipt(receipt))) {
    problems.push(`${path}: ${problem}`);
  }
  return problems;
}

export async function runVectors(
  directory?: URL | string,
): Promise<{ vectors: ConformanceVector[]; problems: string[] }> {
  const vectors = await loadVectors(directory);
  const problems = vectors.flatMap((vector) => checkVector(vector));
  return { vectors, problems };
}
