import { useCallback, useEffect, useState } from "react";
import type { DecryptedItem, NotePayload, RawItem } from "@vnas/core";
import type { Session } from "../session";
import { fmtDate, useItems } from "../hooks";

export function Notes({ s }: { s: Session }) {
  const space = s.space("notes");
  const filter = useCallback((r: RawItem) => r.kind === "note" && r.deletedAt === null, []);
  const notes = useItems<NotePayload>(s, space?.id, filter);
  const [sel, setSel] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const current = notes.find((n) => n.raw.id === sel);

  const shown = notes.filter((n) => !q || `${n.meta.name} ${n.meta.tags?.join(" ")} ${n.payload?.body}`.toLowerCase().includes(q.toLowerCase()));

  async function create() {
    if (!space) return;
    const op = s.client.prepareCreate(space.id, "note", { name: "Untitled", tags: [] }, { format: "markdown", body: "" });
    await s.engine.enqueue(op);
    setSel(op.type === "create" ? op.itemId : null);
  }

  return (
    <section className="split">
      <aside className="listpane">
        <div className="bar">
          <input placeholder="Search notes" value={q} onChange={(e) => setQ(e.target.value)} />
          <button onClick={create}>New</button>
        </div>
        {shown.map((n) => (
          <button key={n.raw.id} className={n.raw.id === sel ? "row active" : "row"} onClick={() => setSel(n.raw.id)}>
            <strong>{n.meta.name}</strong>
            <span className="muted small">{fmtDate(n.raw.updatedAt)} {n.meta.tags?.map((t) => `#${t}`).join(" ")}</span>
          </button>
        ))}
      </aside>
      {current ? <Editor key={current.raw.id} s={s} note={current} /> : <div className="muted pad">Select or create a note.</div>}
    </section>
  );
}

function Editor({ s, note }: { s: Session; note: DecryptedItem<NotePayload> }) {
  const [title, setTitle] = useState(note.meta.name);
  const [tags, setTags] = useState((note.meta.tags ?? []).join(", "));
  const [body, setBody] = useState(note.payload?.body ?? "");
  const dirty = title !== note.meta.name || body !== (note.payload?.body ?? "") || tags !== (note.meta.tags ?? []).join(", ");

  // Autosave 1.5s after typing stops; queued through the outbox so it also works offline.
  useEffect(() => {
    if (!dirty) return;
    const t = setTimeout(async () => {
      const raw = (await s.store.getItem(note.raw.id)) ?? note.raw;
      await s.engine.enqueue(s.client.prepareUpdate(raw, {
        meta: { ...note.meta, name: title || "Untitled", tags: tags.split(",").map((x) => x.trim()).filter(Boolean) },
        payload: { format: "markdown", body },
      }));
    }, 1500);
    return () => clearTimeout(t);
  }, [title, body, tags]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <div className="editor">
      <div className="bar">
        <input className="title" value={title} onChange={(e) => setTitle(e.target.value)} />
        <span className="muted small">{dirty ? "Saving…" : "Saved"}</span>
        <button className="danger" onClick={() => void s.engine.enqueue(s.client.prepareDelete(note.raw))}>Trash</button>
      </div>
      <input placeholder="tags, comma separated" value={tags} onChange={(e) => setTags(e.target.value)} />
      <textarea value={body} onChange={(e) => setBody(e.target.value)} placeholder="Write in Markdown…" />
    </div>
  );
}
