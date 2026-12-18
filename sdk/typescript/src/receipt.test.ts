/**
 * Conformance tests for the TypeScript Action Receipt verifier.
 *
 * Run: `node --experimental-strip-types --test sdk/typescript/src/receipt.test.ts`
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import {
  canonicalJson,
  canonicalObject,
  checkVector,
  digest,
  KNOWN_SPECS,
  loadVectors,
  runVectors,
  sealReceipt,
  signReceipt,
  signableBytes,
  verifyReceipt,
  verifySignature,
} from "./receipt.ts";

const VECTOR_SHA = "51d7f93065673a98f7125eab44ff9fca521473ed74ff8255e83b2304e439b6c0";

async function firstReceipt() {
  const vectors = await loadVectors();
  return structuredClone(vectors[0].receipt);
}

test("all supported conformance vectors pass", async () => {
  const { vectors, problems } = await runVectors();
  assert.ok(vectors.length >= 3, "expected at least 3 vectors");
  // The repo also carries vectors for profiles this verifier does not implement (0.2 / 0.3).
  // They must be REPORTED as unsupported — never silently ignored and never passed as valid.
  const unsupported = problems.filter((p) => p.includes("unsupported spec"));
  const real = problems.filter((p) => !p.includes("unsupported spec"));
  assert.deepEqual(real, [], "a supported vector must verify cleanly");
  // Only the profile this verifier implements is checked for conformance; the rest are reported
  // above as unsupported (the profile id lives in the receipt itself).
  const supported = vectors.filter((v) => (v.receipt as { spec?: string }).spec === "aether-action-receipt/0.1");
  assert.ok(supported.length >= 3, "expected at least 3 supported vectors");
  for (const vector of supported) assert.deepEqual(checkVector(vector), []);
});

test("vector digests are stable", async () => {
  const vectors = await loadVectors();
  assert.equal(digest(vectors[0].receipt), VECTOR_SHA);
  // Only the profiles this verifier implements: `canonicalObject` refuses an unknown
  // profile rather than guessing its member set, so 0.2 / 0.3 cannot be digested here.
  const supported = vectors.filter((v) =>
    KNOWN_SPECS.includes((v.receipt as { spec?: string }).spec ?? ""),
  );
  assert.ok(supported.length >= 3, "expected at least 3 supported vectors");
  for (const vector of supported) {
    assert.equal(digest(vector.receipt), vector.sha256);
  }
});

test("key order and whitespace do not matter", async () => {
  const receipt = await firstReceipt();
  const reordered = Object.fromEntries(Object.entries(receipt).reverse());
  assert.equal(digest(receipt), digest(reordered));
  assert.equal(
    canonicalJson({ b: 1, a: [{ d: 2, c: [3, 4] }] }),
    '{"a":[{"c":[3,4],"d":2}],"b":1}',
  );
});

test("issued_at, proof and signature are excluded from the digest", async () => {
  const receipt = await firstReceipt();
  const moved = structuredClone(receipt);
  moved.issued_at = "2030-01-01T00:00:00Z";
  moved.proof = { alg: "sha256", hash: "0".repeat(64) };
  moved.signature = { alg: "ed25519", key_id: "acme-2026", value: "A".repeat(86) + "==" };
  assert.equal(digest(receipt), digest(moved));
});

test("unknown members stay outside the digest, ext stays inside", async () => {
  const receipt = await firstReceipt();
  const extended = structuredClone(receipt);
  extended.vendor_note = "not part of the v0.1 schema";
  assert.equal(digest(receipt), digest(extended));

  extended.ext = { branch: "b-1" };
  const changed = structuredClone(extended);
  (changed.ext as Record<string, string>).branch = "b-2";
  assert.notEqual(digest(extended), digest(changed));
  assert.notEqual(digest(extended), digest(receipt));
});

test("canonical form drops excluded members", async () => {
  const receipt = await firstReceipt();
  const projected = canonicalObject(receipt);
  assert.equal("issued_at" in projected, false);
  assert.deepEqual(Object.keys(projected).sort(), [
    "action_id",
    "actor",
    "intent",
    "journal",
    "policy",
    "spec",
    "task_id",
  ]);
});

test("an unsealed receipt does not verify", async () => {
  const receipt = await firstReceipt();
  const problems = verifyReceipt(receipt);
  assert.ok(problems.some((problem) => problem.includes("proof is missing")));
});

test("a sealed receipt verifies, tampering is detected", async () => {
  const vectors = await loadVectors();
  const sealed = sealReceipt(vectors[2].receipt);
  assert.deepEqual(verifyReceipt(sealed), []);

  const tampered = structuredClone(sealed);
  (tampered.policy as Record<string, unknown>).rule = "within auto-approve limit $5,000.00";
  assert.ok(verifyReceipt(tampered).some((problem) => problem.includes("digest mismatch")));
});

test("0x prefixed hashes are accepted", async () => {
  const vectors = await loadVectors();
  const sealed = sealReceipt(vectors[1].receipt);
  const proof = sealed.proof as Record<string, unknown>;
  proof.hash = "0x" + proof.hash;
  assert.deepEqual(verifyReceipt(sealed), []);
});

test("unsupported spec is reported", async () => {
  const vectors = await loadVectors();
  const sealed = sealReceipt(vectors[0].receipt);
  sealed.spec = "aether-action-receipt/9.9";
  assert.ok(verifyReceipt(sealed).some((problem) => problem.includes("unsupported spec")));
});

test("non-terminal journal is rejected", async () => {
  const vectors = await loadVectors();
  const broken = structuredClone(vectors[2].receipt);
  broken.journal = (broken.journal as unknown[]).slice(0, -1);
  const sealed = sealReceipt(broken);
  assert.ok(verifyReceipt(sealed).some((problem) => problem.includes("terminal")));
});

test("signature shape is checked, but shape is not a signature", async () => {
  const vectors = await loadVectors();
  const sealed = sealReceipt(vectors[0].receipt);
  assert.ok(
    verifyReceipt(sealed, { requireSignature: true }).some((problem) =>
      problem.includes("unsigned"),
    ),
  );

  const forged = structuredClone(sealed);
  forged.signature = {
    alg: "ed25519",
    key_id: "northwind-control-2026",
    value: "A".repeat(86) + "==",
  };
  // Раньше эта «подпись» считалась валидной. Теперь без ключа —
  // честная проблема «проверить нечем», а с ключом — «не сходится».
  const withoutKey = verifyReceipt(forged, { requireSignature: true });
  assert.ok(
    withoutKey.some((problem) => problem.includes("no issuer public key")),
    withoutKey.join("; "),
  );
  const withKey = verifyReceipt(forged, { publicKey: "11".repeat(32) });
  assert.ok(
    withKey.some((problem) => problem.includes("does not verify")),
    withKey.join("; "),
  );

  const broken = structuredClone(sealed);
  broken.signature = { alg: "rsa", key_id: "", value: "not-base64!" };
  const problems = verifyReceipt(broken);
  assert.ok(problems.some((problem) => problem.includes("signature.alg")));
  assert.ok(problems.some((problem) => problem.includes("signature.key_id")));
  assert.ok(problems.some((problem) => problem.includes("signature.value")));
});

test("a real Ed25519 signature verifies and covers issued_at", async () => {
  const vectors = await loadVectors();
  const seeded = signReceipt(vectors[0].receipt, Buffer.alloc(32, 5), "ts-key-1");

  assert.equal(seeded.publicKey.length, 64);
  const signature = seeded.receipt["signature"] as Record<string, unknown>;
  assert.equal(signature["alg"], "ed25519");
  assert.equal(signature["key_id"], "ts-key-1");
  assert.deepEqual(verifyReceipt(seeded.receipt, { requireSignature: true, publicKey: seeded.publicKey }), []);
  assert.deepEqual(verifySignature(seeded.receipt, seeded.publicKey), []);

  // подпись не входит в digest
  assert.equal(digest(seeded.receipt), digest(vectors[0].receipt));

  // issued_at вне digest, но внутри подписи
  const moved = structuredClone(seeded.receipt);
  moved.issued_at = "2030-01-01T00:00:00Z";
  assert.equal(digest(moved), digest(seeded.receipt));
  assert.ok(
    verifyReceipt(moved, { publicKey: seeded.publicKey }).some((problem) =>
      problem.includes("does not verify"),
    ),
  );

  // подмена суммы ломает и digest, и подпись
  const tampered = structuredClone(seeded.receipt);
  (tampered.intent as Record<string, unknown>).amount_cents = 1;
  const problems = verifyReceipt(tampered, { publicKey: seeded.publicKey });
  assert.ok(problems.some((problem) => problem.includes("digest mismatch")), problems.join("; "));
  assert.ok(problems.some((problem) => problem.includes("does not verify")), problems.join("; "));

  // чужой ключ не проходит
  assert.ok(
    verifyReceipt(seeded.receipt, { publicKey: "22".repeat(32) }).some((problem) =>
      problem.includes("does not verify"),
    ),
  );

  // битый ключ — явная ошибка
  assert.ok(
    verifyReceipt(seeded.receipt, { publicKey: "zz" }).some((problem) =>
      problem.includes("public key is invalid"),
    ),
  );
});

test("signable scope matches the spec (issued_at and proof inside)", async () => {
  const vectors = await loadVectors();
  const seeded = signReceipt(vectors[0].receipt, Buffer.alloc(32, 5), "k");
  const signable = JSON.parse(signableBytes(seeded.receipt).toString("utf8")) as Record<string, unknown>;
  assert.ok("issued_at" in signable);
  assert.ok("proof" in signable);
  assert.ok(!("signature" in signable));

  const canonical = canonicalObject(seeded.receipt);
  assert.equal("issued_at" in canonical, false);
  assert.equal("proof" in canonical, false);
});

test("floating point numbers are rejected", async () => {
  assert.throws(() => canonicalJson({ amount: 1.5 }), /floating point/);
});

test("cross-implementation: the Python-signed example verifies here", async () => {
  const { readFile } = await import("node:fs/promises");
  const url = new URL(
    "../../../examples/policy-gate/receipts/act-5001.json",
    import.meta.url,
  );
  const receipt = JSON.parse(await readFile(url, "utf8")) as Record<string, unknown>;
  const publicKey = "66dab217a3ebf510eab576e25405499c70beb64bfe1ab526e0c348fe13f2b9e3";

  assert.deepEqual(verifyReceipt(receipt, { requireSignature: true, publicKey }), []);

  // seed выводится из публичной фразы — тот же ключ, что у Python/Rust.
  const seed = createHash("sha256").update("aether-demo-signing-key-v1").digest();
  const resigned = signReceipt(receipt, seed, "aether-demo-2026");
  assert.equal(resigned.publicKey, publicKey);

  // Ed25519 детерминирован: совпали байты подписи — значит все три реализации
  // канонизируют "signable" форму одинаково (spec §4 шаг 4).
  assert.deepEqual(resigned.receipt["signature"], receipt["signature"]);
});
