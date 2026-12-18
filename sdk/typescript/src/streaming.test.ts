/**
 * Regression tests for the SSE client (`streaming.ts`).
 *
 * Bug history: `buf.split(+chr(92)+n)` threw `ReferenceError: chr is not
 * defined` on the very first chunk, so every streamed call failed. There were
 * no tests over this path, which is why it survived; these tests run a real
 * local HTTP server so the split/accumulate logic is exercised end-to-end.
 *
 * Run: `node --experimental-strip-types --test sdk/typescript/src/streaming.test.ts`
 */
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import test from "node:test";

import { streamChat } from "./streaming.ts";

function chunk(content: string): string {
  return `data: {"choices":[{"delta":{"content":${JSON.stringify(content)}}}]}\n\n`;
}

/** Поднимает SSE-сервер на loopback:0 и возвращает его адрес + функцию stop. */
async function startSseServer(
  payload: string[],
  status = 200,
): Promise<{ url: string; stop: () => Promise<void> }> {
  const server = createServer((_req, res) => {
    if (status !== 200) {
      res.writeHead(status, { "Content-Type": "text/plain" });
      res.end(payload.join(""));
      return;
    }
    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache",
      Connection: "keep-alive",
    });
    for (const part of payload) res.write(part);
    res.end();
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}/v1/chat/completions`,
    stop: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
      }),
  };
}

test("streams two SSE chunks and accumulates text, tokens and chars", async () => {
  const sse = await startSseServer([
    chunk("Hello"),
    chunk(" world"),
    "data: [DONE]\n\n",
  ]);
  try {
    const result = await streamChat({
      url: sse.url,
      model: "m1",
      prompt: "hi",
      maxTokens: 16,
      temperature: 0,
    });

    assert.equal(result.status, 200);
    assert.equal(result.error, undefined);
    assert.equal(result.text, "Hello world");
    assert.equal(result.tokens, 2);
    assert.equal(result.chars, 11);
    assert.ok(result.ttftMs !== null, "ttft must be measured");
    assert.ok(result.totalMs >= 0);
  } finally {
    await sse.stop();
  }
});

test("a chunk split across TCP reads is reassembled", async () => {
  // Один SSE-фрейм, разрезанный посередине JSON-пейлоада: split("\n") оставит
  // хвост в буфере, и вторая половина дособерётся на следующем чанке.
  const sse = await startSseServer([
    'data: {"choices":[{"delta":{"content":"par',
    'tial"}}]}\n\n',
    chunk("!"),
  ]);
  try {
    const result = await streamChat({ url: sse.url, model: "m1", prompt: "hi" });
    assert.equal(result.text, "partial!");
    assert.equal(result.tokens, 2);
  } finally {
    await sse.stop();
  }
});

test("CRLF-framed SSE is handled (proxies may normalise line endings)", async () => {
  const sse = await startSseServer([
    'data: {"choices":[{"delta":{"content":"crlf"}}]}\r\n\r\n',
  ]);
  try {
    const result = await streamChat({ url: sse.url, model: "m1", prompt: "hi" });
    assert.equal(result.text, "crlf");
    assert.equal(result.tokens, 1);
  } finally {
    await sse.stop();
  }
});

test("a non-2xx response surfaces the body as error, not a throw", async () => {
  const sse = await startSseServer(["quota exceeded"], 402);
  try {
    const result = await streamChat({ url: sse.url, model: "m1", prompt: "hi" });
    assert.equal(result.status, 402);
    assert.equal(result.tokens, 0);
    assert.equal(result.text, "");
    assert.equal(result.error, "quota exceeded");
  } finally {
    await sse.stop();
  }
});
