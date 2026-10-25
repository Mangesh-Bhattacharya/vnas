#!/usr/bin/env node
/**
 * vnas-agent — the always-on AI assistant.
 *
 * Least privilege by construction: the agent signs in as its OWN vNAS account
 * (e.g. "alice-assistant@home"), and the user shares only the spaces they want
 * it to know about (viewer role). It never holds the user's master key, cannot
 * see their vault unless explicitly shared (it refuses to index secrets), and
 * revoking it is just "unshare". One agent per user, so answers can never mix
 * users' data. See docs/AI.md.
 */
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { join } from "node:path";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { Api, MemoryStore, SyncEngine, Vnas, directoryData, fullName, isDirectoryEntry, ready, roleLabel, type RawItem, type RecordPayload } from "@vnas/core";
import { Assistant, OllamaProvider, OpenAICompatibleProvider, type ChatProvider, type Embedder, type Policy } from "@vnas/ai";

const env = (k: string, d?: string) => process.env[k] ?? d;
const secretFrom = (k: string) => (process.env[`${k}_FILE`] ? readFileSync(process.env[`${k}_FILE`]!, "utf8").trim() : process.env[k]);

const stateDir = env("AGENT_STATE_DIR", "./agent-state")!;
mkdirSync(stateDir, { recursive: true, mode: 0o700 });

function persisted(name: string, make: () => string): string {
  const p = join(stateDir, name);
  if (existsSync(p)) return readFileSync(p, "utf8").trim();
  const v = make();
  writeFileSync(p, v, { mode: 0o600 });
  return v;
}

const deviceId = persisted("device-id", () => randomBytes(16).toString("hex"));
const clientToken = persisted("client-token", () => randomBytes(32).toString("base64url"));

function provider(): { llm: ChatProvider; embed: Embedder | null } {
  const kind = env("LLM_PROVIDER", "ollama");
  if (kind === "ollama") {
    const o = new OllamaProvider({ baseUrl: env("LLM_BASE_URL"), model: env("LLM_MODEL"), embedModel: env("EMBED_MODEL") });
    return { llm: o, embed: env("EMBED_MODEL") === "none" ? null : o };
  }
  const o = new OpenAICompatibleProvider({
    baseUrl: env("LLM_BASE_URL")!, apiKey: secretFrom("LLM_API_KEY"), model: env("LLM_MODEL")!,
    embedModel: env("EMBED_MODEL"), locality: env("LLM_LOCALITY", "cloud") as "local" | "cloud",
  });
  return { llm: o, embed: env("EMBED_MODEL") ? o : null };
}

const policy: Policy = {
  cloudAllowed: env("AI_CLOUD_ALLOWED", "false") === "true",
  cloudSpaces: (env("AI_CLOUD_SPACES", "") ?? "").split(",").filter(Boolean),
  redact: env("AI_REDACT", "true") !== "false",
  maxContextChars: Number(env("AI_MAX_CONTEXT_CHARS", "12000")),
};

const TEXT_MIME = /^(text\/|application\/(json|xml|x-yaml|yaml|javascript|toml|csv)|.*\+xml$)/;
const MAX_FILE_BYTES = 2 * 1024 * 1024;

async function main() {
  await ready();
  const { llm, embed } = provider();
  if (llm.locality === "cloud" && !policy.cloudAllowed) {
    throw new Error("LLM is a cloud provider but AI_CLOUD_ALLOWED is not true — refusing to start");
  }
  const assistant = new Assistant(llm, embed, policy);
  const api = new Api(env("VNAS_URL", "http://127.0.0.1:8080")!);
  const res = await Vnas.login(api, {
    email: env("AGENT_EMAIL")!, password: secretFrom("AGENT_PASSWORD")!,
    device: { id: deviceId, name: "AI assistant", platform: "agent", isAgent: true },
  });
  if (res.kind !== "ok") throw new Error("the agent account must not use MFA; protect it with a long random password and network isolation instead");
  const client = res.client;
  const store = new MemoryStore();
  const spaces = new Map<string, string>(); // id → name

  const reindex = async (spaceIds: Set<string>) => {
    for (const sp of await client.spaces()) spaces.set(sp.id, sp.name);
    for (const sid of spaceIds) {
      const items = await store.itemsInSpace(sid);
      const byId = new Map(items.map((i) => [i.id, i]));
      for (const raw of items) {
        if (raw.deletedAt || raw.kind === "folder") { assistant.remove(raw.id); continue; }
        if (raw.kind === "secret") continue; // never indexed, even if a vault was shared
        if (!raw.aiIndexable) { assistant.remove(raw.id); continue; } // excluded by the user, or a pending/unreviewed intake submission
        if (assistant.has(raw.id, raw.updatedAt)) continue;
        try {
          const text = await extractText(client, raw);
          if (text === null) continue;
          const d = client.decrypt(raw);
          await assistant.index({ id: raw.id, spaceId: raw.spaceId, kind: raw.kind as any, title: d.meta.name, tags: d.meta.tags, text, path: pathOf(client, raw, byId, spaces), updatedAt: raw.updatedAt });
        } catch (e) {
          console.error(`index ${raw.id}:`, (e as Error).message);
        }
      }
    }
    console.log(`indexed ${assistant.size} documents across ${spaces.size} spaces`);
  };

  const engine = new SyncEngine(client, store, { onChange: (s) => void reindex(s) });
  await client.spaces();
  engine.start(Number(env("AGENT_SYNC_MS", "60000")));

  const listen = env("AGENT_LISTEN", "127.0.0.1:7801")!;
  const [host, port] = [listen.slice(0, listen.lastIndexOf(":")), Number(listen.slice(listen.lastIndexOf(":") + 1))];
  const origins = new Set((env("AGENT_ALLOWED_ORIGINS", "tauri://localhost,http://tauri.localhost") ?? "").split(",").filter(Boolean));

  createServer(async (req, res) => {
    const origin = req.headers.origin;
    if (origin && origins.has(origin)) {
      // Echoed only after an exact match against the AGENT_ALLOWED_ORIGINS allowlist.
      res.setHeader("Access-Control-Allow-Origin", origin); // nosemgrep: javascript.express.security.cors-misconfiguration.cors-misconfiguration
      res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type");
      res.setHeader("Vary", "Origin");
    }
    res.setHeader("Cache-Control", "no-store");
    if (req.method === "OPTIONS") return void res.writeHead(204).end();
    if (!authorized(req)) return send(res, 401, { error: "unauthorized" });
    try {
      const allowed = new Set(spaces.keys());
      const url = new URL(req.url ?? "/", "http://agent");
      if (req.method === "GET" && url.pathname === "/v1/status") {
        return send(res, 200, { documents: assistant.size, spaces: [...spaces].map(([id, name]) => ({ id, name })), provider: llm.name, locality: llm.locality, online: engine.online, policy });
      }
      if (req.method === "POST" && url.pathname === "/v1/chat") {
        const b = await body(req);
        const scope = Array.isArray(b.spaces) ? new Set((b.spaces as string[]).filter((s) => allowed.has(s))) : allowed;
        return send(res, 200, await assistant.ask(String(b.message ?? "").slice(0, 4000), scope, Array.isArray(b.history) ? b.history : []));
      }
      if (req.method === "POST" && url.pathname === "/v1/summarize") {
        const b = await body(req);
        return send(res, 200, { summary: await assistant.summarize(String(b.itemId), allowed) });
      }
      if (req.method === "GET" && url.pathname === "/v1/suggestions") {
        const items = [...store.items.values()].filter((i) => !i.deletedAt && i.kind !== "secret" && i.aiIndexable && allowed.has(i.spaceId))
          .map((i) => { const d = client.decrypt(i); return { id: i.id, title: d.meta.name, kind: i.kind, tags: d.meta.tags }; });
        return send(res, 200, { suggestions: await assistant.suggestOrganization(items) });
      }
      if (req.method === "POST" && url.pathname === "/v1/coach") {
        const b = await body(req); // findings computed on the user's device (core/hygiene) — no secret values
        return send(res, 200, { advice: await assistant.coach(Array.isArray(b.findings) ? b.findings : []) });
      }
      if (req.method === "GET" && url.pathname === "/v1/insights") {
        return send(res, 200, { findings: await sharingInsights(client, [...spaces.keys()]) });
      }
      send(res, 404, { error: "not found" });
    } catch (e) {
      console.error(e);
      send(res, 500, { error: (e as Error).message });
    }
  }).listen(port, host, () => {
    console.log(`vnas-agent listening on http://${host}:${port} (LLM ${llm.name}, ${llm.locality})`);
    console.log(`client token file: ${join(stateDir, "client-token")}`);
  });
}

function authorized(req: IncomingMessage): boolean {
  const h = req.headers.authorization ?? "";
  const given = Buffer.from(h.startsWith("Bearer ") ? h.slice(7) : "");
  const want = Buffer.from(clientToken);
  return given.length === want.length && timingSafeEqual(given, want);
}

async function body(req: IncomingMessage): Promise<any> {
  let size = 0;
  const chunks: Buffer[] = [];
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > 1 << 20) throw new Error("body too large");
    chunks.push(c as Buffer);
  }
  return chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : {};
}

function send(res: ServerResponse, status: number, v: unknown) {
  res.writeHead(status, { "Content-Type": "application/json" }).end(JSON.stringify(v));
}

async function extractText(client: Vnas, raw: RawItem): Promise<string | null> {
  const d = client.decrypt<any>(raw);
  if (raw.kind === "note") return String(d.payload?.body ?? "");
  if (raw.kind === "record") {
    const payload = d.payload as RecordPayload | undefined;
    if (payload && isDirectoryEntry(payload)) return formatDirectoryEntry(payload);
    return JSON.stringify(payload?.data ?? {}, null, 1);
  }
  if (raw.kind === "file") {
    if (raw.currentVersion === 0 || raw.sizeBytes > MAX_FILE_BYTES) return `${d.meta.name} (${d.meta.mime ?? "file"}, ${raw.sizeBytes} bytes)`;
    if (!TEXT_MIME.test(d.meta.mime ?? "") && !/\.(md|txt|csv|json|ya?ml|log|ini|toml)$/i.test(d.meta.name)) {
      return `${d.meta.name} (${d.meta.mime ?? "file"})`; // metadata only; add PDF/OCR extractors here
    }
    return new TextDecoder().decode(await client.downloadFile(raw));
  }
  return null;
}

// Organization directory entries (packages/core/src/directory.ts) read as prose
// instead of a raw JSON dump — both so the assistant's answers read naturally
// ("Jane Doe is the IT contact, reachable at ...") and so lexical search scores
// a question like "who is our IT contact" against real matching words.
function formatDirectoryEntry(payload: RecordPayload): string {
  const entry = directoryData(payload);
  if (!entry) return JSON.stringify(payload.data ?? {}, null, 1); // defensive fallback; isDirectoryEntry already checked this
  const lines = [`${fullName(entry)} — ${roleLabel(entry.role)}`];
  if (entry.email) lines.push(`Email: ${entry.email}`);
  if (entry.phones.length) lines.push(`Phone: ${entry.phones.map((p) => `${p.number} (${p.label})`).join(", ")}`);
  if (entry.address) {
    const parts = [entry.address.line1, entry.address.line2, entry.address.city, entry.address.region, entry.address.postalCode, entry.address.country].filter(Boolean);
    lines.push(`Address (${entry.address.type}): ${parts.join(", ")}`);
  }
  if (entry.role === "client" && entry.companySize) lines.push(`Company size: ${entry.companySize}`);
  if (entry.notes) lines.push(`Notes: ${entry.notes}`);
  return lines.join("\n");
}

function pathOf(client: Vnas, raw: RawItem, byId: Map<string, RawItem>, spaces: Map<string, string>): string {
  const parts: string[] = [];
  let p = raw.parentId ? byId.get(raw.parentId) : undefined;
  for (let depth = 0; p && depth < 32; depth++) {
    parts.unshift(client.decrypt(p).meta.name);
    p = p.parentId ? byId.get(p.parentId) : undefined;
  }
  return [spaces.get(raw.spaceId) ?? "", ...parts].join("/");
}

async function sharingInsights(client: Vnas, spaceIds: string[]) {
  const out: { severity: string; kind: string; message: string }[] = [];
  for (const sid of spaceIds) {
    try {
      const { members } = await client.api.members(sid);
      const editors = members.filter((m) => m.role === "editor").length;
      if (members.length > 6) out.push({ severity: "warning", kind: "broad_share", message: `A space is shared with ${members.length} people (${editors} can edit). Review whether all still need access.` });
    } catch { /* not visible */ }
  }
  return out;
}

main().catch((e) => {
  console.error("fatal:", e.message);
  process.exit(1);
});
