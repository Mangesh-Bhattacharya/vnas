import { useState } from "react";
import type { Session } from "../session";

const agentUrl = () => localStorage.getItem("vnas.agentUrl") || "http://127.0.0.1:7801";
// The agent token is a per-device bearer for your own assistant; it grants no access to vNAS itself.
const agentToken = () => localStorage.getItem("vnas.agentToken") || "";

export async function askAgent(path: string, body?: unknown): Promise<any> {
  const res = await fetch(agentUrl() + path, {
    method: body === undefined ? "GET" : "POST",
    headers: { Authorization: `Bearer ${agentToken()}`, "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`assistant: ${res.status}`);
  return res.json();
}

interface Msg { role: "user" | "assistant"; content: string; cites?: { title: string; path?: string }[]; meta?: string }

export function Assistant({ s: _s }: { s: Session }) {
  const [msgs, setMsgs] = useState<Msg[]>([]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [cfg, setCfg] = useState(!agentToken());
  const [url, setUrl] = useState(agentUrl());
  const [tok, setTok] = useState(agentToken());

  async function send(e: React.FormEvent) {
    e.preventDefault();
    if (!input.trim()) return;
    const next = [...msgs, { role: "user" as const, content: input }];
    setMsgs(next); setInput(""); setBusy(true);
    try {
      const r = await askAgent("/v1/chat", { message: input, history: next.slice(-6).map(({ role, content }) => ({ role, content })) });
      setMsgs([...next, { role: "assistant", content: r.answer, cites: r.citations, meta: `${r.provider}${r.usedCloud ? ` · cloud · ${r.redactions} value(s) redacted` : " · local"}` }]);
    } catch (x) {
      setMsgs([...next, { role: "assistant", content: `Could not reach your assistant (${(x as Error).message}). Check Settings below.` }]);
    } finally { setBusy(false); }
  }

  return (
    <section className="chat">
      <header className="bar">
        <h2>Assistant</h2>
        <div className="grow" />
        <button onClick={() => setCfg(!cfg)}>Connection</button>
      </header>
      {cfg && (
        <div className="card">
          <p className="small">The assistant runs as its own vNAS account and only sees spaces you share with it. Paste its address and the token from its <code>client-token</code> file.</p>
          <label>Agent URL<input value={url} onChange={(e) => setUrl(e.target.value)} /></label>
          <label>Token<input type="password" value={tok} onChange={(e) => setTok(e.target.value)} /></label>
          <button onClick={() => { localStorage.setItem("vnas.agentUrl", url); localStorage.setItem("vnas.agentToken", tok); setCfg(false); }}>Save</button>
        </div>
      )}
      <div className="messages">
        {msgs.map((m, i) => (
          <div key={i} className={`msg ${m.role}`}>
            <div className="bubble">{m.content}</div>
            {m.cites?.length ? <div className="small muted">Sources: {m.cites.map((c) => c.path ? `${c.path}/${c.title}` : c.title).join(" · ")}</div> : null}
            {m.meta && <div className="small muted">{m.meta}</div>}
          </div>
        ))}
        {!msgs.length && <p className="muted">Ask about your files and notes: “When was the boiler last serviced?”, “Summarize my tax notes”, “How should I organize my scans?”</p>}
      </div>
      <form className="bar" onSubmit={send}>
        <input className="grow" value={input} onChange={(e) => setInput(e.target.value)} placeholder="Ask anything about your stored data…" disabled={busy} />
        <button disabled={busy}>{busy ? "Thinking…" : "Send"}</button>
      </form>
    </section>
  );
}
