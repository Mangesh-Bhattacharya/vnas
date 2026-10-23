import { useEffect, useState } from "react";
import type { RawIntakeLink } from "@vnas/core";
import { notify, type Session } from "../session";

/** Create and manage intake links for one space — the owner-side counterpart
 * to the public /intake/<token> page. Mounted from Drive.tsx as a modal. */
export function IntakeManager({ s, spaceId, spaceKind, parentId, onClose }: {
  s: Session; spaceId: string; spaceKind: "drive" | "records"; parentId: string | null; onClose: () => void;
}) {
  const [links, setLinks] = useState<RawIntakeLink[]>([]);
  const [loading, setLoading] = useState(true);
  const [fields, setFields] = useState(spaceKind === "records" ? "name, email, message" : "name, email");
  const [maxMb, setMaxMb] = useState(25);
  const [maxSubs, setMaxSubs] = useState(0);
  const [days, setDays] = useState(30);

  async function load() {
    setLoading(true);
    try { setLinks((await s.client.listIntakeLinks(spaceId)).links); } finally { setLoading(false); }
  }
  useEffect(() => { void load(); }, [spaceId]);

  async function create() {
    if (!parentId) { notify("Open or create a folder first — intake links target a specific folder"); return; }
    const schema = { fields: fields.split(",").map((f) => f.trim()).filter(Boolean) };
    try {
      const link = await s.client.createIntakeLink(spaceId, parentId, schema, {
        expiresInHours: Math.max(1, days) * 24, maxSubmissions: Math.max(0, maxSubs), maxSubmissionBytes: Math.max(1, maxMb) * 1024 * 1024,
      });
      await navigator.clipboard.writeText(link.url).catch(() => {});
      notify("Intake link created and copied to the clipboard");
      await load();
    } catch (e) { notify(`Could not create link: ${(e as Error).message}`); }
  }

  async function revoke(id: string) {
    if (!confirm("Revoke this link? Anyone still holding the URL will no longer be able to submit.")) return;
    await s.client.revokeIntakeLink(id);
    await load();
  }

  return (
    <div className="modal" role="dialog">
      <div className="card">
        <h3>Intake links</h3>
        <p className="small muted">
          Anyone with the link can submit {spaceKind === "records" ? "a short form" : "documents"} here with no account —
          encrypted in their browser, same as everything else in vNAS. Submissions stay hidden until you review and accept them.
        </p>

        {!parentId && <p className="small muted">Open or create a folder in the list behind this dialog, then reopen Intake links to target it.</p>}

        <label>Fields to collect (comma-separated)<input value={fields} onChange={(e) => setFields(e.target.value)} /></label>
        <div className="row-inline">
          <label>Max size per submission (MB)<input type="number" min={1} value={maxMb} onChange={(e) => setMaxMb(Number(e.target.value))} /></label>
          <label>Max submissions (0 = unlimited)<input type="number" min={0} value={maxSubs} onChange={(e) => setMaxSubs(Number(e.target.value))} /></label>
          <label>Expires in (days)<input type="number" min={1} max={30} value={days} onChange={(e) => setDays(Number(e.target.value))} /></label>
        </div>
        <button type="button" disabled={!parentId} onClick={() => void create()}>Create link for this folder</button>

        <hr />
        {loading ? <p className="muted">Loading…</p> : links.length === 0 ? <p className="muted">No intake links yet.</p> : (
          <table className="list">
            <thead><tr><th>Target</th><th>Submissions</th><th>Expires</th><th /></tr></thead>
            <tbody>
              {links.map((l) => (
                <tr key={l.id}>
                  <td>{l.parentId === parentId ? "this folder" : `folder ${l.parentId.slice(0, 8)}…`}</td>
                  <td>{l.submissionsCount}{l.maxSubmissions ? ` / ${l.maxSubmissions}` : ""}</td>
                  <td>{l.revoked ? "revoked" : new Date(l.expiresAt * 1000).toLocaleDateString()}</td>
                  <td className="actions">{!l.revoked && <button className="danger" onClick={() => void revoke(l.id)}>Revoke</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <div className="bar">
          <div className="grow" />
          <button type="button" onClick={onClose}>Close</button>
        </div>
      </div>
    </div>
  );
}
