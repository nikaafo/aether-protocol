export interface StreamChatOptions {
  url: string;
  model: string;
  prompt: string;
  apiKey?: string;
  maxTokens?: number;
  temperature?: number;
}

export interface StreamChatResult {
  status: number;
  tokens: number;
  chars: number;
  ttftMs: number | null;
  totalMs: number;
  text: string;
  error?: string;
}

export async function streamChat(opts: StreamChatOptions): Promise<StreamChatResult> {
  const start = performance.now();
  let firstTokenAt: number | null = null;
  let tokens = 0;
  let chars = 0;
  let text = "";
  const body = {
    model: opts.model,
    stream: true,
    max_tokens: opts.maxTokens ?? 256,
    temperature: opts.temperature ?? 0.3,
    messages: [{ role: "user", content: opts.prompt }],
  };
  const headers: Record<string, string> = { "Content-Type": "application/json", Accept: "text/event-stream" };
  if (opts.apiKey) headers.Authorization = `Bearer ${opts.apiKey}`;

  try {
    const res = await fetch(opts.url, { method: "POST", headers, body: JSON.stringify(body) });
    if (!res.ok) {
      return { status: res.status, tokens: 0, chars: 0, ttftMs: null, totalMs: performance.now() - start, text: "", error: await res.text() };
    }
    const reader = res.body?.getReader();
    if (!reader) throw new Error("response body is not readable");
    const decoder = new TextDecoder();
    let buf = "";
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      // SSE разбит переводами строк: `\r\n` или `\n` между событиями.
      // Осколок последней строки остаётся в `buf` до следующего чанка.
      const lines = buf.split("\n");

      buf = lines.pop() || "";
      for (const raw of lines) {
        const line = raw.trim();
        if (!line.startsWith("data:")) continue;
        const payload = line.slice(5).trim();
        if (!payload || payload === "[DONE]") continue;
        try {
          const parsed = JSON.parse(payload);
          const content = parsed?.choices?.[0]?.delta?.content;
          if (content) {
            if (firstTokenAt === null) firstTokenAt = performance.now();
            tokens += 1;
            chars += content.length;
            text += content;
          }
        } catch {
          // ignore partial chunks
        }
      }
    }
    return { status: res.status, tokens, chars, ttftMs: firstTokenAt ? firstTokenAt - start : null, totalMs: performance.now() - start, text };
  } catch (e) {
    return { status: 0, tokens, chars, ttftMs: firstTokenAt ? firstTokenAt - start : null, totalMs: performance.now() - start, text, error: (e as Error).message };
  }
}
