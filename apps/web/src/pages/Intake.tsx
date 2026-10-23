import { useEffect, useState } from "react";
import { Api, getIntakeConfig, ready, submitIntakeFiles, submitIntakeRecord, type IntakeConfig } from "@vnas/core";

interface FormSchema { fields?: string[] }

/** Public /intake/<token> page: a vendor shares this link with a customer
 * (e.g. a fire-alarm or security company collecting an inspection report).
 * No account is needed — everything is encrypted in the browser before it's
 * sent, exactly like the rest of vNAS, so the server never sees plaintext. */
export function Intake() {
  const token = location.pathname.split("/").pop() ?? "";
  const [api] = useState(() => new Api(location.origin));
  const [cfg, setCfg] = useState<IntakeConfig | null>(null);
  const [err, setErr] = useState("");
  const [values, setValues] = useState<Record<string, string>>({});
  const [files, setFiles] = useState<File[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const [done, setDone] = useState(false);

  useEffect(() => {
    void ready().then(() => getIntakeConfig(api, token)).then(setCfg, (e) => setErr((e as Error).message || "This link isn't available"));
  }, [api, token]);

  if (err) return <div className="center card"><h1>This link isn't available</h1><p>{err}</p><p className="small muted">It may have expired, been revoked, or reached its submission limit.</p></div>;
  if (!cfg) return <div className="center card">Loading…</div>;
  if (done) return <div className="center card"><h1>Thank you</h1><p>Your submission was received.</p><p className="small muted">It was encrypted in your browser before it was sent — only the recipient can read it.</p></div>;

  const schema = (cfg.formSchema as FormSchema) ?? {};
  const fields = schema.fields?.length ? schema.fields : ["name", "email", "message"];
  const totalBytes = files.reduce((n, f) => n + f.size, 0);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setErr("");
    if (cfg!.spaceKind === "drive" && files.length > cfg!.maxFiles) { setErr(`At most ${cfg!.maxFiles} files per submission`); return; }
    if (cfg!.spaceKind === "drive" && totalBytes > cfg!.maxSubmissionBytes) { setErr("That's too much data for this link — remove a file and try again"); return; }
    setSubmitting(true);
    try {
      if (cfg!.spaceKind === "records") {
        await submitIntakeRecord(api, token, cfg!.publicKey, values);
      } else {
        const payload = await Promise.all(files.map(async (f) => ({ name: f.name, mime: f.type, data: new Uint8Array(await f.arrayBuffer()) })));
        await submitIntakeFiles(api, token, cfg!.publicKey, values.name || "Submission", payload);
      }
      setDone(true);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="center card">
      <h1>Secure submission</h1>
      <p className="small muted">Everything below is encrypted in your browser before it's sent — no one running this server, including its administrator, can read it.</p>
      {err && <p className="danger">{err}</p>}
      <form onSubmit={(e) => void submit(e)}>
        {fields.map((f) => (
          <label key={f}>
            {f.charAt(0).toUpperCase() + f.slice(1)}
            {f === "message" || f === "notes"
              ? <textarea value={values[f] ?? ""} onChange={(e) => setValues({ ...values, [f]: e.target.value })} />
              : <input type={f === "email" ? "email" : "text"} value={values[f] ?? ""} onChange={(e) => setValues({ ...values, [f]: e.target.value })} />}
          </label>
        ))}
        {cfg.spaceKind === "drive" && (
          <label>
            Documents (up to {cfg.maxFiles} files)
            <input type="file" multiple onChange={(e) => setFiles(Array.from(e.target.files ?? []))} />
          </label>
        )}
        <button type="submit" disabled={submitting}>{submitting ? "Sending…" : "Submit"}</button>
      </form>
    </div>
  );
}
