/**
 * Verify an Action Ledger receipt offline.
 *
 *   node --experimental-strip-types sdk/typescript/examples/verify.ts \
 *     receipt.json <public-key-hex>
 *
 * Exit code 0 when the receipt verifies, 1 when it does not, 2 on usage error.
 */

import { readFileSync } from "node:fs";

import { verifyReceipt } from "../src/receipt.ts";

const [file, publicKey] = process.argv.slice(2);
if (!file) {
  console.error(
    "usage: node --experimental-strip-types verify.ts <receipt.json> [public-key-hex]",
  );
  process.exit(2);
}

const receipt = JSON.parse(readFileSync(file, "utf8")) as unknown;
const problems = verifyReceipt(receipt, { publicKey });

if (problems.length > 0) {
  for (const problem of problems) console.error(`- ${problem}`);
  process.exit(1);
}
console.log("receipt verifies");
