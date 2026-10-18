import { useEffect, useState } from "react";
import { notify, type Session } from "../session";
import { fmtBytes, fmtDate } from "../hooks";

/** Admins manage accounts and review the audit log. They hold no keys and cannot read user data. */
export function Admin({ s }: { s: Session }) {
  const api = s.client.api;
  const [users, setUsers] = useState<any[]>([]);
  const [audit, setAudit] = useState<any[]>([]);
  const [stats, setStats] = useState<any>(null);
  const load = () => {
    void api.request("GET", "/admin/users").then((r: any) => setUsers(r.users));
    void api.request("GET", "/admin/audit?limit=100").then((r: any) => setAudit(r.entries));
    void api.request("GET", "/admin/stats").then(setStats);
  };
  useEffect(load, [s]);

  async function patch(id: string, body: object) {
    try { await api.request("PATCH", `/admin/users/${id}`, body); load(); } catch (x) { notify((x as Error).message); }
  }

  async function invite() {
    const role = prompt("Role for the invite: user, readonly, guest, admin", "user");
    if (!role) return;
    const r: any = await api.request("POST", "/admin/invites", { role, ttlHours: 72 });
    prompt("One-time invite code (valid 72h):", r.code);
  }

  return (
    <section>
      <header className="bar"><h2>Administration</h2><div className="grow" /><button onClick={invite}>Create invite</button></header>
      {stats && <p className="muted">{stats.users} users · {stats.devices} devices · {stats.items} items · {fmtBytes(stats.storedBytes)} stored · {fmtBytes(stats.diskFreeBytes)} free of {fmtBytes(stats.diskTotalBytes)}</p>}
      <table className="list">
        <thead><tr><th>User</th><th>Role</th><th>Status</th><th>MFA</th><th>Used</th><th>Quota</th></tr></thead>
        <tbody>
          {users.map((u) => (
            <tr key={u.id}>
              <td>{u.email}</td>
              <td><select value={u.role} onChange={(e) => void patch(u.id, { role: e.target.value })}>{["admin", "user", "readonly", "guest"].map((r) => <option key={r}>{r}</option>)}</select></td>
              <td><button onClick={() => void patch(u.id, { status: u.status === "active" ? "disabled" : "active" })}>{u.status}</button></td>
              <td>{u.mfaEnabled ? "✅" : "—"}</td>
              <td>{fmtBytes(u.usedBytes)}</td>
              <td><button onClick={() => { const gb = prompt("Quota in GB (0 = unlimited)", String(u.quotaBytes / 2 ** 30)); if (gb !== null) void patch(u.id, { quotaBytes: Math.round(Number(gb) * 2 ** 30) }); }}>{u.quotaBytes ? fmtBytes(u.quotaBytes) : "∞"}</button></td>
            </tr>
          ))}
        </tbody>
      </table>
      <h3>Audit log</h3>
      <table className="list small">
        <tbody>
          {audit.map((e) => (
            <tr key={e.seq} className={/fail|revoke|disable/.test(e.action) ? "warning" : ""}>
              <td>{fmtDate(e.at)}</td><td>{e.action}</td><td>{users.find((u) => u.id === e.actorUser)?.email ?? e.actorUser ?? "—"}</td><td>{e.ip}</td><td><code>{e.details && Object.keys(e.details).length ? JSON.stringify(e.details) : ""}</code></td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
