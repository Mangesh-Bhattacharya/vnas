import { useCallback, useRef, useState } from "react";
import type { DecryptedItem, RawItem } from "@vnas/core";
import { notify, type Session } from "../session";
import { fmtBytes, fmtDate, useItems } from "../hooks";

export function Drive({ s }: { s: Session }) {
  const shared = s.spaces.filter((x) => x.kind === "drive");
  const [spaceId, setSpaceId] = useState(s.space("drive")?.id);
  const [path, setPath] = useState<{ id: string | null; name: string }[]>([{ id: null, name: "Root" }]);
  const [trash, setTrash] = useState(false);
  const parent = path[path.length - 1]!.id;
  const filter = useCallback((r: RawItem) => (trash ? r.deletedAt !== null : r.deletedAt === null && r.parentId === parent), [parent, trash]);
  const items = useItems(s, spaceId, filter);
  const fileInput = useRef<HTMLInputElement>(null);
  const space = s.spaces.find((x) => x.id === spaceId);
  const canWrite = space?.role !== "viewer";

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
        <label className="check"><input type="checkbox" checked={trash} onChange={(e) => setTrash(e.target.checked)} /> Trash</label>
        {canWrite && !trash && <>
          <button onClick={newFolder}>New folder</button>
          <button onClick={() => fileInput.current?.click()}>Upload</button>
          {space?.role === "owner" && <button onClick={share}>Share</button>}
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
                  {it.raw.kind === "folder" && !trash
                    ? <button className="link" onClick={() => setPath([...path, { id: it.raw.id, name: it.meta.name }])}>📁 {it.meta.name}</button>
                    : <span>{it.raw.kind === "folder" ? "📁" : "📄"} {it.meta.name}{it.raw.revision === -1 ? " ⏳" : ""}</span>}
                </td>
                <td>{it.raw.kind === "file" ? fmtBytes(it.raw.sizeBytes) : ""}</td>
                <td>{fmtDate(it.raw.updatedAt)}</td>
                <td className="actions">
                  {trash ? <>
                    <button onClick={async () => { await s.client.restore(it); void s.engine.sync(); }}>Restore</button>
                    <button className="danger" onClick={() => confirm("Delete forever?") && void s.engine.enqueue(s.client.prepareDelete(it.raw, true))}>Delete forever</button>
                  </> : <>
                    {it.raw.kind === "file" && it.raw.currentVersion > 0 && <button onClick={() => void download(it)}>Download</button>}
                    {canWrite && <button onClick={() => void rename(it)}>Rename</button>}
                    {canWrite && it.raw.kind === "file" && <button onClick={() => void link(it)}>Link</button>}
                    {canWrite && <button className="danger" onClick={() => void s.engine.enqueue(s.client.prepareDelete(it.raw))}>Trash</button>}
                  </>}
                </td>
              </tr>
            ))}
            {!items.length && <tr><td colSpan={4} className="muted">{trash ? "Trash is empty." : "Empty. Drop files here to upload."}</td></tr>}
          </tbody>
        </table>
      </div>
    </section>
  );
}
