import { useCallback, useState } from "react";
import { auditVault, generatePassword, passwordStrength, type DecryptedItem, type Finding, type RawItem, type SecretPayload } from "@vnas/core";
import { notify, type Session } from "../session";
import { useItems } from "../hooks";
import { askAgent } from "./Assistant";

const FIELDS = ["username", "password", "url", "totp", "notes"] as const;

export function Vault({ s }: { s: Session }) {
  const vaults = s.spaces.filter((x) => x.kind === "vault");
  const [spaceId, setSpaceId] = useState(s.space("vault")?.id);
  const filter = useCallback((r: RawItem) => r.kind === "secret" && r.deletedAt === null, []);
  const entries = useItems<SecretPayload>(s, spaceId, filter);
  const [edit, setEdit] = useState<DecryptedItem<SecretPayload> | "new" | null>(null);
  const [q, setQ] = useState("");
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [advice, setAdvice] = useState("");

  const shown = entries.filter((e) => !q || `${e.meta.name} ${e.payload?.fields.username?.value ?? ""} ${e.payload?.fields.url?.value ?? ""}`.toLowerCase().includes(q.toLowerCase()));

  async function check() {
    const f = auditVault(entries); // runs locally; secrets never leave the device
    setFindings(f);
    setAdvice("");
    try { setAdvice((await askAgent("/v1/coach", { findings: f.map(({ severity, kind, message }) => ({ severity, kind, message })) })).advice); } catch { /* agent optional */ }
  }

  return (
    <section>
      <header className="bar">
        <select value={spaceId} onChange={(e) => setSpaceId(e.target.value)}>
          {vaults.map((v) => <option key={v.id} value={v.id}>{v.name}{v.ownerId !== s.client.userId ? " (shared)" : ""}</option>)}
        </select>
        <input placeholder="Search" value={q} onChange={(e) => setQ(e.target.value)} />
        <div className="grow" />
        <button onClick={check}>Security check</button>
        <button onClick={() => setEdit("new")}>Add</button>
      </header>
      {findings && (
        <div className="card">
          <h3>Security check: {findings.length ? `${findings.length} finding(s)` : "all good"}</h3>
          <ul>{findings.map((f, i) => <li key={i} className={f.severity}>⚠ {f.message}</li>)}</ul>
          {advice && <p className="advice">{advice}</p>}
        </div>
      )}
      <table className="list">
        <thead><tr><th>Name</th><th>Username</th><th>Strength</th><th /></tr></thead>
        <tbody>
          {shown.map((e) => {
            const pw = e.payload?.fields.password?.value ?? "";
            const bits = passwordStrength(pw);
            return (
              <tr key={e.raw.id}>
                <td>{e.meta.name}</td>
                <td>{e.payload?.fields.username?.value}</td>
                <td><meter min={0} max={100} low={40} high={60} optimum={90} value={Math.min(bits, 100)} title={`${bits} bits`} /></td>
                <td className="actions">
                  <button onClick={() => copy(pw)}>Copy password</button>
                  <button onClick={() => setEdit(e)}>Edit</button>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {edit && spaceId && <EntryForm s={s} spaceId={spaceId} entry={edit === "new" ? null : edit} onClose={() => setEdit(null)} />}
    </section>
  );
}

/** Copy, then clear the clipboard after 30s. */
function copy(v: string) {
  void navigator.clipboard.writeText(v).then(() => {
    notify("Copied — clipboard clears in 30 seconds");
    setTimeout(() => void navigator.clipboard.writeText(""), 30_000);
  });
}

function EntryForm({ s, spaceId, entry, onClose }: { s: Session; spaceId: string; entry: DecryptedItem<SecretPayload> | null; onClose: () => void }) {
  const [name, setName] = useState(entry?.meta.name ?? "");
  const [vals, setVals] = useState<Record<string, string>>(Object.fromEntries(FIELDS.map((f) => [f, entry?.payload?.fields[f]?.value ?? ""])));
  const [reveal, setReveal] = useState(false);

  async function save(e: React.FormEvent) {
    e.preventDefault();
    const now = Date.now();
    const old = entry?.payload?.fields ?? {};
    const fields: SecretPayload["fields"] = {};
    for (const f of FIELDS) {
      if (!vals[f] && !old[f]) continue;
      // keep the old timestamp for unchanged fields so concurrent edits merge correctly
      fields[f] = old[f]?.value === vals[f] ? old[f]! : { value: vals[f] ?? "", updatedAt: now, concealed: f === "password" || f === "totp" };
    }
    const payload: SecretPayload = { type: "login", fields };
    const meta = { ...(entry?.meta ?? {}), name: name || "Untitled", url: vals.url };
    if (entry) {
      const raw = (await s.store.getItem(entry.raw.id)) ?? entry.raw;
      await s.engine.enqueue(s.client.prepareUpdate(raw, { meta, payload }));
    } else {
      await s.engine.enqueue(s.client.prepareCreate(spaceId, "secret", meta, payload));
    }
    onClose();
  }

  return (
    <div className="modal" role="dialog">
      <form className="card" onSubmit={save}>
        <h3>{entry ? "Edit entry" : "New entry"}</h3>
        <label>Name<input required value={name} onChange={(e) => setName(e.target.value)} /></label>
        {FIELDS.map((f) => (
          <label key={f}>{f}
            {f === "notes" ? <textarea value={vals[f]} onChange={(e) => setVals({ ...vals, [f]: e.target.value })} />
              : <span className="row-inline">
                  <input type={(f === "password" || f === "totp") && !reveal ? "password" : "text"} autoComplete="off" value={vals[f]} onChange={(e) => setVals({ ...vals, [f]: e.target.value })} />
                  {f === "password" && <>
                    <button type="button" onClick={() => setReveal(!reveal)}>{reveal ? "Hide" : "Show"}</button>
                    <button type="button" onClick={() => setVals({ ...vals, password: generatePassword(20) })}>Generate</button>
                  </>}
                </span>}
          </label>
        ))}
        <div className="bar">
          {entry && <button type="button" className="danger" onClick={() => { void s.engine.enqueue(s.client.prepareDelete(entry.raw)); onClose(); }}>Delete</button>}
          <div className="grow" />
          <button type="button" onClick={onClose}>Cancel</button>
          <button>Save</button>
        </div>
      </form>
    </div>
  );
}
