/**
 * Pluggable LLM backends. Every provider declares its locality: "local"
 * providers (Ollama, llama.cpp server, LM Studio on this machine/LAN) see raw
 * text; "cloud" providers only ever receive policy-filtered, redacted context.
 */

export interface ChatMessage { role: "system" | "user" | "assistant"; content: string }

export interface ChatProvider {
  readonly name: string;
  readonly locality: "local" | "cloud";
  chat(messages: ChatMessage[], opts?: { temperature?: number; json?: boolean; signal?: AbortSignal }): Promise<string>;
}

export interface Embedder {
  readonly name: string;
  readonly locality: "local" | "cloud";
  embed(texts: string[]): Promise<number[][]>;
}

/** Ollama (https://ollama.com) — the default, fully offline. */
export class OllamaProvider implements ChatProvider, Embedder {
  readonly locality = "local" as const;
  constructor(private opts: { baseUrl?: string; model?: string; embedModel?: string } = {}) {}
  get name() { return `ollama:${this.opts.model ?? "llama3.1:8b"}`; }
  private get url() { return (this.opts.baseUrl ?? "http://127.0.0.1:11434").replace(/\/$/, ""); }

  async chat(messages: ChatMessage[], o: { temperature?: number; json?: boolean; signal?: AbortSignal } = {}) {
    const r = await post(`${this.url}/api/chat`, {
      model: this.opts.model ?? "llama3.1:8b", messages, stream: false,
      format: o.json ? "json" : undefined, options: { temperature: o.temperature ?? 0.2 },
    }, {}, o.signal);
    return r.message?.content ?? "";
  }

  async embed(texts: string[]) {
    const r = await post(`${this.url}/api/embed`, { model: this.opts.embedModel ?? "nomic-embed-text", input: texts });
    return r.embeddings as number[][];
  }
}

/**
 * Any OpenAI-compatible endpoint: OpenAI, Azure OpenAI (v1 endpoint), Mistral,
 * Groq, OpenRouter — and local servers such as llama.cpp `llama-server`,
 * LM Studio or vLLM (set locality "local" for those).
 */
export class OpenAICompatibleProvider implements ChatProvider, Embedder {
  constructor(private opts: { baseUrl: string; apiKey?: string; model: string; embedModel?: string; locality: "local" | "cloud"; headers?: Record<string, string> }) {}
  get name() { return `openai-compat:${this.opts.model}`; }
  get locality() { return this.opts.locality; }
  private headers() {
    return { ...(this.opts.apiKey ? { Authorization: `Bearer ${this.opts.apiKey}` } : {}), ...this.opts.headers };
  }

  async chat(messages: ChatMessage[], o: { temperature?: number; json?: boolean; signal?: AbortSignal } = {}) {
    const r = await post(`${this.opts.baseUrl.replace(/\/$/, "")}/chat/completions`, {
      model: this.opts.model, messages, temperature: o.temperature ?? 0.2,
      response_format: o.json ? { type: "json_object" } : undefined,
    }, this.headers(), o.signal);
    return r.choices?.[0]?.message?.content ?? "";
  }

  async embed(texts: string[]) {
    if (!this.opts.embedModel) throw new Error("no embedding model configured");
    const r = await post(`${this.opts.baseUrl.replace(/\/$/, "")}/embeddings`, { model: this.opts.embedModel, input: texts }, this.headers());
    return (r.data as { embedding: number[] }[]).map((d) => d.embedding);
  }
}

async function post(url: string, body: unknown, headers: Record<string, string> = {}, signal?: AbortSignal): Promise<any> {
  const res = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json", ...headers }, body: JSON.stringify(body), signal });
  if (!res.ok) throw new Error(`LLM request failed: ${res.status} ${(await res.text()).slice(0, 200)}`);
  return res.json();
}
