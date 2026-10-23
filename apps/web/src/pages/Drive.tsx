import { useCallback, useEffect, useRef, useState } from "react";
import type { DecryptedItem, RawItem } from "@vnas/core";
import { notify, type Session } from "../session";
import { fmtBytes, fmtDate, useItems } from "../hooks";
import { IntakeManager } from "./IntakeManager";

export function Drive({ s }: { s: Session }) {
  // "records" spaces have no schema/table editor yet (docs/ROADMAP.md), but
  // they're browsable here too so intake submissions into them can be reviewed.
  const shared = s.spaces.filter((x) => x.kind === "drive" || x.kind === "records");
  const [spaceId, setSpaceId] = useState(s.space("drive")?.id ?? shared[0]?.id);
  const [path, setPath] = useState<{ id: string | null; name: string }[]>([{ id: null, name: "Root" }]);
  const [trash, setTrash] = useState(false);
  const [pending, setPending] = useState(false);
  const [showIntake, setShowIntake] = useState(false);
  const parent = path[path.length - 1]!.id;
  const filter = useCallback(
    (r: RawItem) => (trash ? r.deletedAt !== null : pending ? r.intakeStatus === "pending" && r.parentId === parent : r.deletedAt === null && r.parentId === parent && r.intakeStatus !== "pending"),
    [parent, trash, pending],
  );
  const items = useItems(s, spaceId, filter);
  const fileInput = useRef<HTMLInputElement>(null);
  const space = s.spaces.find((x) => x.id === spaceId);
  const canWrite = space?.role !== "viewer";

  // Pending intake submissions can only be decrypted once this device has
  // unwrapped the relevant intake link's private key.
  useEffect(() => {
    if (!spaceId) return;
    void s.client.listIntakeLinks(spaceId).then(({ links }) => {
      for (const link of links) { try { s.client.ingestIntakeLink(spaceId, link); } catch { /* ignore */ } }
    }).catch(() => {});
  }, [s, spaceId]);

  async function promote(it: DecryptedItem) {
    const aiOk = confirm("Let the AI assistant index this once accepted?");
    try { await s.client.promoteSubmission(it.raw, { aiIndexable: aiOk }); notify("Submission accepted"); void s.engine.sync(); }
    catch (e) { notify(`Could not promote: ${(e as Error).message}`); }
  }

  async function upload(files: FileList | null) {
    if (!files || !spaceId) return;
    for (const f of Array.from(files)) {
      const existing = items.find((i) => i.raw.kind === "file" && i.meta.name === f.name)?.raw;
      const { create, commit } = await s.client.prepareFile(spaceId, f.name, f, { parentId: parent, existing });
      if (create) await s.engine.enqueue(create);
      await s.engine.enqueue(commit); // queued: survives going offline mid-upload
    }
    notify(`${files.length} file(s) queued — encrypted on this device before upload`);
  }

  async function download(it: DecryptedItem) {
    try {
      const data = await s.client.downloadFile(it.raw);
      const url = URL.createObjectURL(new Blob([data], { type: it.meta.mime }));
      Object.assign(document.createElement("a"), { href: url, download: it.meta.name }).click();
      setTimeout(() => URL.revokeObjectURL(url), 30_000);
    } catch (e) { notify(`Download failed: ${(e as Error).message}`); }
  }

  async function newFolder() {
    const name = prompt("Folder name");
    if (name && spaceId) await s.engine.enqueue(s.client.prepareCreate(spaceId, "folder", { name }, undefined, parent));
  }

  async function rename(it: DecryptedItem) {
    const name = prompt("New name", it.meta.name);
    if (name && name !== it.meta.name) await s.engine.enqueue(s.client.prepareUpdate(it.raw, { meta: { ...it.meta, name } }));
  }

  async function link(it: DecryptedItem) {
    const hours = Number(prompt("Link valid for how many hours? (max 2160)", "72"));
    if (!hours) return;
    const url = await s.client.createLink(it.raw, Math.min(hours, 2160));
    await navigator.clipboard.writeText(url).catch(() => {});
    prompt("End-to-end encrypted link (copied). The key is after # and never reaches the server:", url);
  }

  async function share() {
    if (!spaceId) return;
    const email = prompt("Share this whole drive with (email):");
    if (!email) return;
    const role = confirm("Allow editing? OK = editor, Cancel = viewer") ? "editor" : "viewer";
    try { await s.client.share(spaceId, email, role); notify(`Shared with ${email} as ${role}`); } catch (e) { notify((e as Error).message); }
  }

  function view(it: DecryptedItem) {
    alert(JSON.stringify((it.payload as { data?: unknown } | undefined)?.data ?? it.payload ?? {}, null, 2));
  }

  return (
    <section>
      <header className="bar">
        <select value={spaceId} onChange={(e) => { setSpaceId(e.target.value); setPath([{ id: null, name: "Root" }]); }}>
          {shared.map((sp) => <option key={sp.id} value={sp.id}>{sp.name}{sp.ownerId !== s.client.userId ? " (shared with me)" : ""}</option>)}
        </select>
        <nav className="crumbs">
          {path.map((p, i) => <button key={i} className="link" onClick={() => setPath(path.slice(0, i + 1))}>{p.name}</button>)}
        </nav>
        <div className="grow" />
        <label className="check"><input type="checkbox" checked={trash} onChange={(e) => { setTrash(e.target.checked); if (e.target.checked) setPending(false); }} /> Trash</label>
        {canWrite && <label className="check"><input type="checkbox" checked={pending} onChange={(e) => { setPending(e.target.checked); if (e.target.checked) setTrash(false); }} /> Pending submissions</label>}
        {canWrite && !trash && !pending && <>
          <button onClick={newFolder}>New folder</button>
          <button onClick={() => fileInput.current?.click()}>Upload</button>
          {space?.role === "owner" && <button onClick={share}>Share</button>}
          <button onClick={() => setShowIntake(true)}>Intake links</button>
        </>}
        <input ref={fileInput} type="file" multiple hidden onChange={(e) => void upload(e.target.files)} />
      </header>
      <div
        className="drop"
        onDragOver={(e) => e.preventDefault()}
        onDrop={(e) => { e.preventDefault(); if (canWrite) void upload(e.dataTransfer.files); }}
      >
        <table className="list">
          <thead><tr><th>Name</th><th>Size</th><th>Modified</th><th /></tr></thead>
          <tbody>
            {items.map((it) => (
              <tr key={it.raw.id}>
                <td>
                  {it.raw.kind === "folder" && !trash && !pending
                    ? <button className="link" onClick={() => setPath([...path, { id: it.raw.id, name: it.meta.name }])}>📁 {it.meta.name}</button>
                    : <span>{it.raw.kind === "folder" ? "📁" : it.raw.kind === "record" ? "📝" : "📄"} {it.meta.name}{it.raw.revision === -1 ? " ⏳" : ""}</span>}
                </td>
                <td>{it.raw.kind === "file" ? fmtBytes(it.raw.sizeBytes) : ""}</td>
                <td>{fmtDate(it.raw.updatedAt)}</td>
                <td className="actions">
                  {trash ? <>
                    <button onClick={async () => { await s.client.restore(it); void s.engine.sync(); }}>Restore</button>
                    <button className="danger" onClick={() => confirm("Delete forever?") && void s.engine.enqueue(s.client.prepareDelete(it.raw, true))}>Delete forever</button>
                  </> : pending ? <>
                    {it.raw.kind === "record" && <button onClick={() => view(it)}>View</button>}
                    <button onClick={() => void promote(it)}>Accept</button>
                    <button className="danger" onClick={() => confirm("Reject this submission?") && void s.engine.enqueue(s.client.prepareDelete(it.raw))}>Reject</button>
                  </> : <>
                    {it.raw.kind === "record" && <button onClick={() => view(it)}>View</button>}
                    {it.raw.kind === "file" && it.raw.currentVersion > 0 && <button onClick={() => void download(it)}>Download</button>}
                    {canWrite && <button onClick={() => void rename(it)}>Rename</button>}
                    {canWrite && it.raw.kind === "file" && <button onClick={() => void link(it)}>Link</button>}
                    {canWrite && <button className="danger" onClick={() => void s.engine.enqueue(s.client.prepareDelete(it.raw))}>Trash</button>}
                  </>}
                </td>
              </tr>
            ))}
            {!items.length && <tr><td colSpan={4} className="muted">{trash ? "Trash is empty." : pending ? "No pending submissions in this folder." : "Empty. Drop files here to upload."}</td></tr>}
          </tbody>
        </table>
      </div>
      {showIntake && spaceId && space && (
        <IntakeManager s={s} spaceId={spaceId} spaceKind={space.kind as "drive" | "records"} parentId={parent} onClose={() => setShowIntake(false)} />
      )}
    </section>
  );
}
