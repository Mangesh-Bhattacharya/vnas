import { useCallback, useState } from "react";
import {
  DIRECTORY_ROLES, directoryData, directoryMeta, directoryPayload, fullName, isDirectoryEntry, roleLabel, validateDirectoryEntry,
  type DecryptedItem, type DirectoryEntryData, type DirectoryRole, type Phone, type PhoneLabel, type RawItem, type RecordPayload,
} from "@vnas/core";
import { type Session } from "../session";
import { useItems } from "../hooks";

const PHONE_LABELS: PhoneLabel[] = ["mobile", "office", "home", "other"];

/** The organization's people — admins, the board, IT, on-site and off-site
 * technicians, and clients — stored like any other encrypted record (see
 * @vnas/core's directory.ts for the schema). One "records" space per
 * organization, created on demand the first time someone adds an entry. */
export function Directory({ s }: { s: Session }) {
  const space = s.space("records");
  const [roleFilter, setRoleFilter] = useState<DirectoryRole | "all">("all");
  const [q, setQ] = useState("");
  const [edit, setEdit] = useState<DecryptedItem<RecordPayload> | "new" | null>(null);
  const filter = useCallback((r: RawItem) => r.kind === "record" && r.deletedAt === null, []);
  const entries = useItems<RecordPayload>(s, space?.id, filter).filter((e) => isDirectoryEntry(e.payload));
  const canWrite = space?.role !== "viewer";

  async function ensureSpace(): Promise<string> {
    if (space) return space.id;
    const created = await s.client.createSpace("records", "Directory");
    return created.id;
  }

  const needle = q.trim().toLowerCase();
  const shown = entries
    .map((e) => ({ e, d: directoryData(e.payload)! }))
    .filter(({ d }) => roleFilter === "all" || d.role === roleFilter)
    .filter(({ d }) => !needle || `${fullName(d)} ${d.email ?? ""} ${d.phones.map((p) => p.number).join(" ")}`.toLowerCase().includes(needle))
    .sort((a, b) => fullName(a.d).localeCompare(fullName(b.d)));

  return (
    <section>
      <header className="bar">
        <select value={roleFilter} onChange={(e) => setRoleFilter(e.target.value as DirectoryRole | "all")}>
          <option value="all">All roles</option>
          {DIRECTORY_ROLES.map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}
        </select>
        <input placeholder="Search name, email, phone" value={q} onChange={(e) => setQ(e.target.value)} />
        <div className="grow" />
        {canWrite && <button onClick={() => setEdit("new")}>Add person</button>}
      </header>
      <table className="list">
        <thead><tr><th>Name</th><th>Role</th><th>Phone</th><th>Email</th><th>Company size</th><th /></tr></thead>
        <tbody>
          {shown.map(({ e, d }) => (
            <tr key={e.raw.id}>
              <td>{fullName(d)}</td>
              <td>{roleLabel(d.role)}</td>
              <td>{d.phones[0] ? `${d.phones[0].number}${d.phones.length > 1 ? ` (+${d.phones.length - 1})` : ""}` : ""}</td>
              <td>{d.email ?? ""}</td>
              <td>{d.role === "client" ? d.companySize ?? "" : ""}</td>
              <td className="actions">
                {canWrite && <button onClick={() => setEdit(e)}>Edit</button>}
                {canWrite && <button className="danger" onClick={() => void s.engine.enqueue(s.client.prepareDelete(e.raw))}>Remove</button>}
              </td>
            </tr>
          ))}
          {!shown.length && <tr><td colSpan={6} className="muted">{space ? "No matching entries." : "No directory yet — add the first person to create it."}</td></tr>}
        </tbody>
      </table>
      {edit && <EntryForm s={s} entry={edit === "new" ? null : edit} ensureSpace={ensureSpace} onClose={() => setEdit(null)} />}
    </section>
  );
}

function EntryForm({ s, entry, ensureSpace, onClose }: {
  s: Session; entry: DecryptedItem<RecordPayload> | null; ensureSpace: () => Promise<string>; onClose: () => void;
}) {
  const existing = entry ? directoryData(entry.payload) : undefined;
  const [role, setRole] = useState<DirectoryRole>(existing?.role ?? "client");
  const [firstName, setFirstName] = useState(existing?.firstName ?? "");
  const [lastName, setLastName] = useState(existing?.lastName ?? "");
  const [email, setEmail] = useState(existing?.email ?? "");
  const [companySize, setCompanySize] = useState(existing?.companySize ?? "");
  const [addrType, setAddrType] = useState<"home" | "office">(existing?.address?.type ?? "office");
  const [addrLine1, setAddrLine1] = useState(existing?.address?.line1 ?? "");
  const [addrCity, setAddrCity] = useState(existing?.address?.city ?? "");
  const [phones, setPhones] = useState<Phone[]>(existing?.phones.length ? existing.phones : [{ label: "mobile", number: "" }]);
  const [notes, setNotes] = useState(existing?.notes ?? "");
  const [errors, setErrors] = useState<string[]>([]);
  const [saving, setSaving] = useState(false);

  const updatePhone = (i: number, patch: Partial<Phone>) => setPhones(phones.map((p, idx) => (idx === i ? { ...p, ...patch } : p)));

  async function save(e: React.FormEvent) {
    e.preventDefault();
    const data: DirectoryEntryData = {
      role, firstName, lastName,
      email: email.trim() || undefined,
      companySize: role === "client" ? companySize.trim() || undefined : undefined,
      phones: phones.filter((p) => p.number.trim()),
      address: addrLine1.trim() ? { type: addrType, line1: addrLine1.trim(), city: addrCity.trim() || undefined } : undefined,
      notes: notes.trim() || undefined,
    };
    const problems = validateDirectoryEntry(data);
    if (problems.length) { setErrors(problems); return; }
    setSaving(true);
    try {
      const payload = directoryPayload(data);
      const meta = directoryMeta(data);
      if (entry) {
        await s.engine.enqueue(s.client.prepareUpdate(entry.raw, { meta, payload }));
      } else {
        const spaceId = await ensureSpace();
        await s.engine.enqueue(s.client.prepareCreate(spaceId, "record", meta, payload));
      }
      onClose();
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="modal" role="dialog">
      <form className="card" onSubmit={(e) => void save(e)}>
        <h3>{entry ? "Edit person" : "Add person"}</h3>
        {errors.length > 0 && <ul className="danger">{errors.map((er, i) => <li key={i}>{er}</li>)}</ul>}

        <label>Role
          <select value={role} onChange={(e) => setRole(e.target.value as DirectoryRole)}>
            {DIRECTORY_ROLES.map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}
          </select>
        </label>
        <div className="row-inline">
          <label>First name<input required value={firstName} onChange={(e) => setFirstName(e.target.value)} /></label>
          <label>Last name<input required value={lastName} onChange={(e) => setLastName(e.target.value)} /></label>
        </div>
        <label>Email<input type="email" value={email} onChange={(e) => setEmail(e.target.value)} /></label>

        <label>Phone numbers</label>
        {phones.map((p, i) => (
          <div key={i} className="row-inline">
            <select value={p.label} onChange={(e) => updatePhone(i, { label: e.target.value as PhoneLabel })}>
              {PHONE_LABELS.map((l) => <option key={l} value={l}>{l}</option>)}
            </select>
            <input value={p.number} onChange={(e) => updatePhone(i, { number: e.target.value })} placeholder="+1 555 123 4567" />
            <button type="button" onClick={() => setPhones(phones.filter((_, idx) => idx !== i))}>Remove</button>
          </div>
        ))}
        <button type="button" onClick={() => setPhones([...phones, { label: "mobile", number: "" }])}>Add phone number</button>

        <label>Address type
          <select value={addrType} onChange={(e) => setAddrType(e.target.value as "home" | "office")}>
            <option value="office">Office</option>
            <option value="home">Home</option>
          </select>
        </label>
        <label>Street address<input value={addrLine1} onChange={(e) => setAddrLine1(e.target.value)} /></label>
        <label>City<input value={addrCity} onChange={(e) => setAddrCity(e.target.value)} /></label>

        {role === "client" && (
          <label>Company size<input value={companySize} onChange={(e) => setCompanySize(e.target.value)} placeholder="e.g. 1–10, 50–200, 500+" /></label>
        )}
        <label>Notes<textarea value={notes} onChange={(e) => setNotes(e.target.value)} /></label>

        <div className="bar">
          {entry && <button type="button" className="danger" onClick={() => { void s.engine.enqueue(s.client.prepareDelete(entry.raw)); onClose(); }}>Remove</button>}
          <div className="grow" />
          <button type="button" onClick={onClose}>Cancel</button>
          <button disabled={saving}>{saving ? "Saving…" : "Save"}</button>
        </div>
      </form>
    </div>
  );
}
