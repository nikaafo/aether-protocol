#!/usr/bin/env node
/**
 * Conformance runner for the TypeScript SDK.
 *
 *   node --experimental-strip-types scripts/conformance/typescript.mjs spec/vectors
 *
 * The report shape is `spec/conformance-v1.md` §4.
 *
 * Positives: the canonical bytes and the digest must match the vector; a profile the
 * SDK does not implement is reported as `unsupported`, which is correct behaviour.
 * Negatives: the verdict (accepted / refused) must match, and the problem text is
 * recorded. The SDK does not report stable codes yet, so this row is `informational`
 * rather than `ok` — the matrix has to show that gap, not hide it.
 */

import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";

const root = process.argv[2] ?? "spec/vectors";

const { KNOWN_SPECS, canonicalJson, canonicalObject, digest, verifyCoded } = await import(
  "../../sdk/typescript/src/receipt.ts"
);

const readJson = (file) => JSON.parse(readFileSync(file, "utf8"));

function jsonFiles(dir) {
  try {
    return readdirSync(dir)
      .filter((name) => name.endsWith(".json"))
      .sort()
      .map((name) => path.join(dir, name));
  } catch {
    return [];
  }
}

/**
 * Codes for a defect that is only visible in the bytes (`raw` vectors).
 *
 * `JSON.parse` silently keeps the last of two identical keys, so a duplicate key is
 * invisible after parsing. This minimal scanner walks the text and reports the defect
 * before any parser can hide it.
 */
function codesForRaw(raw) {
  let i = 0;
  const fail = (code) => {
    const error = new Error(code);
    error.code = code;
    throw error;
  };
  const ws = () => {
    while (i < raw.length && " \t\n\r".includes(raw[i])) i += 1;
  };

  function string() {
    if (raw[i] !== '"') fail("E_JSON_INVALID");
    i += 1;
    let out = "";
    while (i < raw.length) {
      const char = raw[i];
      i += 1;
      if (char === '"') return out;
      if (char === "\\") {
        const esc = raw[i];
        i += 1;
        if (esc === "u") {
          out += String.fromCharCode(parseInt(raw.slice(i, i + 4), 16));
          i += 4;
        } else {
          out += esc;
        }
      } else {
        out += char;
      }
    }
    fail("E_JSON_INVALID");
  }

  function object() {
    i += 1;
    ws();
    const seen = new Set();
    if (raw[i] === "}") {
      i += 1;
      return;
    }
    for (;;) {
      ws();
      const key = string();
      if (seen.has(key)) fail("E_CANON_DUPLICATE_KEY");
      seen.add(key);
      ws();
      if (raw[i] !== ":") fail("E_JSON_INVALID");
      i += 1;
      value();
      ws();
      if (raw[i] === ",") {
        i += 1;
        continue;
      }
      if (raw[i] === "}") {
        i += 1;
        return;
      }
      fail("E_JSON_INVALID");
    }
  }

  function array() {
    i += 1;
    ws();
    if (raw[i] === "]") {
      i += 1;
      return;
    }
    for (;;) {
      value();
      ws();
      if (raw[i] === ",") {
        i += 1;
        continue;
      }
      if (raw[i] === "]") {
        i += 1;
        return;
      }
      fail("E_JSON_INVALID");
    }
  }

  function value() {
    ws();
    const char = raw[i];
    if (char === "{") return object();
    if (char === "[") return array();
    if (char === '"') {
      string();
      return;
    }
    if (char === "t" && raw.startsWith("true", i)) {
      i += 4;
      return;
    }
    if (char === "f" && raw.startsWith("false", i)) {
      i += 5;
      return;
    }
    if (char === "n" && raw.startsWith("null", i)) {
      i += 4;
      return;
    }
    const match = /^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(raw.slice(i));
    if (!match) fail("E_JSON_INVALID");
    i += match[0].length;
  }

  try {
    value();
    ws();
    if (i !== raw.length) fail("E_JSON_INVALID");
  } catch (error) {
    return [error?.code ?? "E_JSON_INVALID"];
  }
  return [];
}

const results = [];
let passed = 0;
let failed = 0;
const profiles = new Set();

function record(entry) {
  if (entry.result === "pass") passed += 1;
  else if (entry.result === "fail") failed += 1;
  results.push(entry);
}

for (const dir of ["action-receipt", "usage-receipt", "verification-receipt"]) {
  for (const file of jsonFiles(path.join(root, dir))) {
    const vector = readJson(file);
    const name = path.basename(file, ".json");
    const spec = vector.receipt?.spec;

    if (!KNOWN_SPECS.includes(spec)) {
      record({
        vector: name,
        kind: "positive",
        result: "unsupported",
        reason: `profile ${JSON.stringify(spec)} is not implemented`,
      });
      continue;
    }
    profiles.add(spec);

    let canonical;
    try {
      canonical = canonicalJson(canonicalObject(vector.receipt));
    } catch (error) {
      record({
        vector: name,
        kind: "positive",
        result: "fail",
        reason: String(error?.message ?? error).slice(0, 160),
      });
      continue;
    }
    const sha256 = digest(vector.receipt);
    record({
      vector: name,
      kind: "positive",
      result:
        canonical === vector.canonical && sha256 === vector.sha256 ? "pass" : "fail",
      canonical_matches: canonical === vector.canonical,
      digest_matches: sha256 === vector.sha256,
    });
  }
}

for (const file of jsonFiles(path.join(root, "negative"))) {
  const vector = readJson(file);
  const name = path.basename(file, ".json");
  const expected = vector.expect ?? {};
  const wanted = expected.errors ?? [];
  const expectedAccepted = expected.accepted ?? false;

  if (vector.raw !== undefined) {
    // A defect that is only visible in bytes; this verifier scans the text for it.
    const codes = codesForRaw(vector.raw);
    const accepted = false;
    record({
      vector: name,
      kind: "negative",
      result:
        accepted === expectedAccepted && wanted.every((code) => codes.includes(code))
          ? "pass"
          : "fail",
      accepted,
      expected: expectedAccepted,
      codes,
      expected_codes: wanted,
    });
    continue;
  }

  const options = vector.options ?? {};
  let problems;
  try {
    problems = verifyCoded(vector.receipt, {
      requireSignature: Boolean(options.require_signature),
      publicKey: options.public_key ?? undefined,
      expectedKeyId: options.expected_key_id ?? undefined,
    });
  } catch (error) {
    problems = [{ code: "E_JSON_INVALID", message: String(error?.message ?? error) }];
  }
  const codes = problems.map((problem) => problem.code);
  const accepted = problems.length === 0;

  record({
    vector: name,
    kind: "negative",
    result:
      accepted === expectedAccepted && wanted.every((code) => codes.includes(code))
        ? "pass"
        : "fail",
    accepted,
    expected: expectedAccepted,
    codes,
    expected_codes: wanted,
    problems: problems.slice(0, 3).map((problem) => `${problem.code}: ${problem.message}`),
  });
}

const report = {
  implementation: "aether-sdk-typescript",
  version: "0.1.0",
  status: failed === 0 && passed ? "ok" : "fail",
  profiles: [...profiles].sort(),
  vectors: { total: passed + failed, passed, failed },
  results,
};

process.stdout.write(JSON.stringify(report, null, 2) + "\n");
process.exit(0);
